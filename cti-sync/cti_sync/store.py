"""Elasticsearch indicator store (bulk upsert, deletes, enrich policy execution)."""
from __future__ import annotations

import json
import logging
import ssl
from datetime import datetime
from itertools import islice
from typing import Iterable, Iterator

import httpx

log = logging.getLogger(__name__)

POLICIES = ("ti-ip", "ti-domain", "ti-url", "ti-hash-sha256", "ti-hash-md5", "ti-hash-sha1")
CHUNK = 500


class IndexMissing(Exception):
    """The indicator index does not exist (Terraform has not been applied)."""


def es_client(url: str, user: str, password: str, ca: str, transport=None) -> httpx.Client:
    kwargs: dict = {"base_url": url, "auth": (user, password), "timeout": 60.0}
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs["verify"] = ssl.create_default_context(cafile=ca)
    return httpx.Client(**kwargs)


def _chunks(it: Iterable, n: int) -> Iterator[list]:
    it = iter(it)
    while chunk := list(islice(it, n)):
        yield chunk


class IndicatorStore:
    def __init__(self, client: httpx.Client, index: str = "ti-indicators"):
        self.client = client
        self.index = index
        self._index_ok = False

    def ensure_index(self) -> None:
        r = self.client.head(f"/{self.index}")
        if r.status_code == 404:
            raise IndexMissing(self.index)
        r.raise_for_status()
        self._index_ok = True

    def _bulk(self, lines: list[dict]) -> dict:
        if not self._index_ok:
            self.ensure_index()  # never let a bulk request auto-create the index
        body = "".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines)
        # wait_for: the enrich policies run right after, and must see these writes.
        r = self.client.post("/_bulk", params={"refresh": "wait_for"}, content=body,
                             headers={"Content-Type": "application/x-ndjson"})
        r.raise_for_status()
        return r.json()

    def upsert(self, docs: Iterable[tuple[str, dict]]) -> int:
        """Bulk index docs. Verifies the index exists once per store instance
        (cached on success) before the first bulk request; raises IndexMissing
        so a bulk write can never auto-create the index."""
        total = 0
        for chunk in _chunks(docs, CHUNK):
            lines: list[dict] = []
            for doc_id, doc in chunk:
                lines.append({"index": {"_index": self.index, "_id": doc_id}})
                lines.append(doc)
            res = self._bulk(lines)
            failed = 0
            if res.get("errors"):
                seen: set[tuple] = set()
                for item in res.get("items", []):
                    op = next(iter(item.values()))
                    if "error" in op:
                        failed += 1
                        err = op["error"]
                        key = (err.get("type"), err.get("reason"))
                        if key not in seen:
                            seen.add(key)
                            log.warning("bulk index failure: %s: %s", *key)
            total += len(chunk) - failed
        return total

    def delete_ids(self, ids: Iterable[str]) -> int:
        """Bulk delete ids. Same index-existence guard as upsert (IndexMissing)."""
        total = 0
        for chunk in _chunks(ids, CHUNK):
            res = self._bulk([{"delete": {"_index": self.index, "_id": i}} for i in chunk])
            for item in res.get("items", []):
                if item.get("delete", {}).get("result") == "deleted":
                    total += 1
        return total

    def _delete_by_query(self, query: dict) -> int:
        # refresh: the enrich policies run right after, and must not see removed docs.
        r = self.client.post(f"/{self.index}/_delete_by_query",
                             params={"conflicts": "proceed", "refresh": "true"},
                             json={"query": query})
        if r.status_code == 404:
            return 0
        r.raise_for_status()
        return int(r.json().get("deleted", 0))

    def delete_stale(self, platform: str, sync_run: str) -> int:
        return self._delete_by_query({"bool": {
            "filter": [{"term": {"cti.platform": platform}}],
            "must_not": [{"term": {"cti.sync_run": sync_run}}]}})

    def delete_other_platforms(self, platform: str) -> int:
        """Remove docs another platform left behind (e.g. after a mode switch)."""
        return self._delete_by_query({"bool": {
            "must_not": [{"term": {"cti.platform": platform}}]}})

    def delete_expired(self, now: datetime) -> int:
        return self._delete_by_query({"range": {"cti.valid_until": {"lt": now.isoformat()}}})

    def execute_policies(self) -> list[str]:
        done = []
        for name in POLICIES:
            r = self.client.post(f"/_enrich/policy/{name}/_execute", params={"wait_for_completion": "true"})
            if r.status_code == 404:
                log.info("enrich policy %s missing; skipped", name)
                continue
            r.raise_for_status()
            done.append(name)
        return done
