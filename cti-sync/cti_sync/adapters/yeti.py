"""YETI (v2 REST API) adapter."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterator, Sequence

import httpx

from cti_sync.model import Indicator, IndicatorType

# REST contract pinned against YETI tag 2.13.1 (core/web/apiv2/auth.py,
# observables.py, core/schemas/model.py, core/database_arango.py).
API_PREFIX = "/api/v2"
# POST, header `x-yeti-apikey: <api key>` -> {"access_token", "token_type": "bearer"}
AUTH_PATH = "/auth/api-token"
API_KEY_HEADER = "x-yeti-apikey"
# POST {"query": {...}, "type": str|None, "sorting": [[field, asc]], "count": n, "page": n}
#   -> {"observables": [...], "total": n}. Paging is page * count. The query key
#   "modified" takes ">ISO8601" (server evaluates it as >=). Observables carry
#   id, type, value, created, modified and tags: [{name, last_seen, expires, fresh}].
SEARCH_PATH = "/observables/search"
# POST {"value", "type", "tags": [names]} -> observable; 400 if it already exists.
ADD_PATH = "/observables/"
# POST {"ids": [observable ids], "tags": [names], "strict": false}
TAG_PATH = "/observables/tag"

_FROM_YETI: dict[str, tuple[IndicatorType, str | None]] = {
    "ipv4": ("ipv4-addr", None),
    "ipv6": ("ipv6-addr", None),
    "hostname": ("domain-name", None),
    "url": ("url", None),
    "sha256": ("file", "sha256"),
    "md5": ("file", "md5"),
    "sha1": ("file", "sha1"),
}
_TO_YETI = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "hostname", "url": "url"}


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class YetiAdapter:
    platform = "yeti"

    def __init__(
        self,
        url: str,
        token: str,
        transport: httpx.BaseTransport | None = None,
        tag_filter: Sequence[str] = (),
        page_size: int = 500,
    ):
        self.url = url.rstrip("/")
        self.page_size = page_size
        self.tag_filter = {t.lower() for t in tag_filter}
        self.skipped = 0
        self._api_key = token
        self._access_token: str | None = None
        self._client = httpx.Client(transport=transport, timeout=30)

    def _login(self) -> None:
        r = self._client.post(
            f"{self.url}{API_PREFIX}{AUTH_PATH}", headers={API_KEY_HEADER: self._api_key}
        )
        r.raise_for_status()
        self._access_token = r.json()["access_token"]

    def _post(self, path: str, body: dict) -> httpx.Response:
        if self._access_token is None:
            self._login()
        for attempt in (0, 1):
            r = self._client.post(
                f"{self.url}{API_PREFIX}{path}",
                json=body,
                headers={"Authorization": f"Bearer {self._access_token}"},
            )
            if r.status_code == 401 and attempt == 0:
                self._login()  # access tokens are short-lived
                continue
            r.raise_for_status()
            return r
        raise AssertionError("unreachable")

    def _search(self, query: dict, type_: str | None = None) -> Iterator[dict]:
        """Yield raw observables matching `query`, following pagination."""
        page = 0
        while True:
            body: dict = {
                "query": query,
                "sorting": [["modified", True]],
                "count": self.page_size,
                "page": page,
            }
            if type_:
                body["type"] = type_
            data = self._post(SEARCH_PATH, body).json()
            batch = data["observables"]
            yield from batch
            page += 1
            if len(batch) < self.page_size or page * self.page_size >= data["total"]:
                return

    def fetch(self, since: datetime | None) -> Iterator[Indicator]:
        self.skipped = 0
        query: dict = {}
        if since is not None:
            query["modified"] = ">" + since.isoformat()
        for o in self._search(query):
            ind = self._to_indicator(o)
            if ind is None:
                continue
            # The server filter is inclusive (>=); enforce strict > here.
            if since is not None and ind.modified_at <= since:
                continue
            yield ind

    def _to_indicator(self, o: dict) -> Indicator | None:
        """Map an observable, or None when it is out of scope.

        Only fresh tags count (a tag without a `fresh` field is taken as fresh)
        and, with a tag filter, only fresh tags matching it. An observable with
        no such tag is simply excluded, like an untagged one: it is not counted
        in `skipped`, and a full run removes its doc as stale. valid_until is
        the latest expiry of those tags, or None if any of them never expires.
        """
        tags = [
            t for t in o.get("tags") or []
            if t.get("name") and t.get("fresh", True) is not False
            and (not self.tag_filter or t["name"].lower() in self.tag_filter)
        ]
        if not tags:
            return None
        names = [t["name"] for t in tags]
        mapped = _FROM_YETI.get(o.get("type"))
        value = (o.get("value") or "").strip()
        if mapped is None or not value:
            self.skipped += 1
            return None
        seen = [d for d in (_dt(t.get("last_seen")) for t in tags) if d is not None]
        modified = _dt(o.get("modified")) or (max(seen) if seen else None)
        if modified is None:  # no usable timestamp
            self.skipped += 1
            return None
        expiries = [_dt(t.get("expires")) for t in tags]
        valid_until = None if None in expiries else max(expiries)
        return Indicator(
            platform=self.platform,
            source_id=str(o["id"]),
            type=mapped[0],
            value=value,
            hash_algo=mapped[1],
            modified_at=modified,
            valid_until=valid_until,
            confidence="Not Specified",
            reference=f"{self.url}/observables/{o['id']}",
            labels=tuple(names),
        )

    def create_indicator(self, value: str, type: IndicatorType, labels: Sequence[str]) -> bool:
        if type not in _TO_YETI:
            raise ValueError(f"cannot create indicator of type {type!r}")
        ytype = _TO_YETI[type]
        # Client-side exact match: the server-side value filter is a substring match.
        existing = next(
            (o for o in self._search({"value": value}, ytype) if o.get("value") == value), None
        )
        if existing is None:
            try:
                self._post(ADD_PATH, {"value": value, "type": ytype, "tags": list(labels)})
                return True
            except httpx.HTTPStatusError as e:
                if e.response.status_code != 400 or "already exists" not in e.response.text:
                    raise
                existing = next(
                    (o for o in self._search({"value": value}, ytype) if o.get("value") == value),
                    None,
                )
                if existing is None:
                    raise
        have = {t["name"].lower() for t in existing.get("tags") or []}
        missing = [l for l in labels if l.lower() not in have]
        if not missing:
            return False
        self._post(TAG_PATH, {"ids": [existing["id"]], "tags": missing, "strict": False})
        return True
