"""OpenCTI GraphQL adapter."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterator, Sequence

import httpx

from cti_sync.model import Indicator, IndicatorType, score_to_confidence
from cti_sync.stix import parse_pattern

# GraphQL contract pinned against OpenCTI tag 6.9.29
# (opencti-graphql/config/schema/opencti.graphql and
# src/modules/indicator/indicator.graphql).
INDICATORS_QUERY = """
query Indicators($first: Int, $after: ID, $filters: FilterGroup, $orderBy: IndicatorsOrdering, $orderMode: OrderingMode) {
  indicators(first: $first, after: $after, filters: $filters, orderBy: $orderBy, orderMode: $orderMode) {
    pageInfo { hasNextPage endCursor }
    edges {
      node {
        id standard_id pattern_type pattern valid_from valid_until revoked
        x_opencti_score description updated_at
        createdBy { name }
        objectMarking { definition }
        objectLabel { value }
      }
    }
  }
}
"""

LOOKUP_QUERY = """
query Lookup($pattern: Any!, $tlp: Any!) {
  indicators(first: 50, filters: {mode: and, filters: [{key: ["pattern"], values: [$pattern], operator: eq}], filterGroups: []}) {
    edges { node { id pattern } }
  }
  markingDefinitions(first: 1, filters: {mode: and, filters: [{key: ["definition"], values: [$tlp], operator: eq}], filterGroups: []}) {
    edges { node { id } }
  }
}
"""

LABEL_ADD_MUTATION = """
mutation LabelAdd($input: LabelAddInput!) {
  labelAdd(input: $input) { id value }
}
"""

INDICATOR_ADD_MUTATION = """
mutation IndicatorAdd($input: IndicatorAddInput!) {
  indicatorAdd(input: $input) { id }
}
"""

TLP_LABEL = "TLP:CLEAR"
_OBSERVABLE_TYPES = {
    "ipv4-addr": "IPv4-Addr",
    "ipv6-addr": "IPv6-Addr",
    "domain-name": "Domain-Name",
    "url": "Url",
}


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class OpenCTIAdapter:
    platform = "opencti"

    def __init__(
        self,
        url: str,
        token: str,
        transport: httpx.BaseTransport | None = None,
        page_size: int = 500,
    ):
        self.url = url.rstrip("/")
        self.page_size = page_size
        self.skipped = 0
        self._client = httpx.Client(
            transport=transport,
            timeout=30,
            headers={"Authorization": f"Bearer {token}"},
        )

    def _gql(self, query: str, variables: dict) -> dict:
        r = self._client.post(f"{self.url}/graphql", json={"query": query, "variables": variables})
        r.raise_for_status()
        body = r.json()
        if body.get("errors"):
            raise RuntimeError(f"OpenCTI GraphQL error: {body['errors'][0].get('message')}")
        return body["data"]

    def fetch(self, since: datetime | None) -> Iterator[Indicator]:
        self.skipped = 0
        filters = None
        if since is not None:
            filters = {
                "mode": "and",
                "filters": [{"key": ["updated_at"], "values": [since.isoformat()], "operator": "gt"}],
                "filterGroups": [],
            }
        after = None
        while True:
            data = self._gql(
                INDICATORS_QUERY,
                {
                    "first": self.page_size,
                    "after": after,
                    "filters": filters,
                    "orderBy": "updated_at",
                    "orderMode": "asc",
                },
            )["indicators"]
            for edge in data["edges"] or []:
                ind = self._to_indicator(edge["node"])
                if ind is None:
                    self.skipped += 1
                else:
                    yield ind
            page = data["pageInfo"]
            if not page["hasNextPage"]:
                return
            after = page["endCursor"]

    def _to_indicator(self, n: dict) -> Indicator | None:
        if n.get("pattern_type") != "stix":
            return None
        parsed = parse_pattern(n.get("pattern") or "")
        if parsed is None or not parsed[1]:
            return None
        type_, value, algo = parsed
        tlp = None
        for m in n.get("objectMarking") or []:
            d = m.get("definition") or ""
            if d.startswith("TLP:"):
                tlp = d[4:]
                break
        return Indicator(
            platform=self.platform,
            source_id=n["id"],
            type=type_,
            value=value,
            hash_algo=algo,
            modified_at=_dt(n["updated_at"]),
            first_seen=_dt(n.get("valid_from")),
            valid_until=_dt(n.get("valid_until")),
            confidence=score_to_confidence(n.get("x_opencti_score")),
            description=n.get("description"),
            provider=(n.get("createdBy") or {}).get("name"),
            tlp=tlp,
            reference=f"{self.url}/dashboard/observations/indicators/{n['id']}",
            labels=tuple(l["value"] for l in n.get("objectLabel") or []),
            revoked=bool(n.get("revoked")),
        )

    def create_indicator(self, value: str, type: IndicatorType, labels: Sequence[str]) -> bool:
        if type not in _OBSERVABLE_TYPES:
            raise ValueError(f"cannot create indicator of type {type!r}")
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        pattern = f"[{type}:value = '{escaped}']"
        found = self._gql(LOOKUP_QUERY, {"pattern": pattern, "tlp": TLP_LABEL})
        # Client-side exact match: the server-side filter may be fuzzy.
        if any((e["node"].get("pattern") == pattern) for e in found["indicators"]["edges"]):
            return False
        markings = [e["node"]["id"] for e in found["markingDefinitions"]["edges"]]
        if not markings:
            raise RuntimeError(f"OpenCTI marking definition {TLP_LABEL} not found; cannot seed indicator")
        label_ids = [
            self._gql(LABEL_ADD_MUTATION, {"input": {"value": lab}})["labelAdd"]["id"]
            for lab in labels
        ]
        self._gql(
            INDICATOR_ADD_MUTATION,
            {
                "input": {
                    "name": value,
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "x_opencti_main_observable_type": _OBSERVABLE_TYPES[type],
                    "objectMarking": markings,
                    "objectLabel": label_ids,
                }
            },
        )
        return True
