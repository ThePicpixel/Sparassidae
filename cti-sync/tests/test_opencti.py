import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from cti_sync.adapters import make_adapter
from cti_sync.adapters.opencti import OpenCTIAdapter

FIX = Path(__file__).parent / "fixtures"
P1 = json.loads((FIX / "opencti_indicators_page1.json").read_text())
P2 = json.loads((FIX / "opencti_indicators_page2.json").read_text())
URL = "http://opencti:8080"


def paged_transport(captured=None):
    def handler(req: httpx.Request):
        body = json.loads(req.content)
        if captured is not None:
            captured.append((req, body))
        return httpx.Response(200, json=P2 if body["variables"].get("after") else P1)

    return httpx.MockTransport(handler)


def test_fetch_paginates_and_maps():
    a = OpenCTIAdapter(URL, "tok", transport=paged_transport())
    inds = list(a.fetch(None))
    assert [i.type for i in inds] == ["ipv4-addr", "domain-name", "file"]
    ip = inds[0]
    assert ip.platform == "opencti" and ip.value == "198.51.100.23"
    assert ip.confidence == "High"
    assert ip.tlp == "CLEAR"
    assert ip.reference == URL + "/dashboard/observations/indicators/" + ip.source_id
    assert ip.labels == ("lab-seed", "mocker")
    assert ip.provider == "Lab Feed"
    assert ip.modified_at == datetime(2026, 11, 30, 10, tzinfo=timezone.utc)
    assert inds[1].revoked is True and inds[1].tlp is None and inds[1].provider is None
    assert inds[2].hash_algo == "sha256" and inds[2].tlp == "AMBER"


def test_fetch_skips_non_stix_and_resets():
    a = OpenCTIAdapter(URL, "tok", transport=paged_transport())
    list(a.fetch(None))
    assert a.skipped == 1
    list(a.fetch(None))
    assert a.skipped == 1


def test_empty_value_skipped():
    page = json.loads(json.dumps(P2))
    page["data"]["indicators"]["edges"][0]["node"]["pattern"] = "[ipv4-addr:value = '']"
    t = httpx.MockTransport(lambda r: httpx.Response(200, json=page))
    a = OpenCTIAdapter(URL, "tok", transport=t)
    assert list(a.fetch(None)) == [] and a.skipped == 1


def test_fetch_sends_bearer_and_since_filter():
    cap = []
    a = OpenCTIAdapter(URL, "tok", transport=paged_transport(cap))
    list(a.fetch(datetime(2026, 12, 1, tzinfo=timezone.utc)))
    req, body = cap[0]
    assert req.headers["Authorization"] == "Bearer tok"
    assert str(req.url) == URL + "/graphql"
    assert {"key": ["updated_at"], "values": ["2026-12-01T00:00:00+00:00"], "operator": "gt"} in body["variables"]["filters"]["filters"]
    assert body["variables"]["orderBy"] == "updated_at"
    assert body["variables"]["orderMode"] == "asc"
    assert cap[1][1]["variables"]["after"] == "c-3"


def create_transport(existing, sent, no_marking=False):
    def handler(req):
        body = json.loads(req.content)
        q = body["query"]
        sent.append(body)
        if "labelAdd" in q:
            return httpx.Response(200, json={"data": {"labelAdd": {"id": "L-" + body["variables"]["input"]["value"], "value": "x"}}})
        if "indicatorAdd" in q:
            return httpx.Response(200, json={"data": {"indicatorAdd": {"id": "new"}}})
        if isinstance(existing, list):
            pats = existing
        elif isinstance(existing, str):
            pats = [existing]
        else:
            pats = ["[ipv4-addr:value = '198.51.100.23']"] if existing else []
        edges = [{"node": {"id": f"i{n}", "pattern": p}} for n, p in enumerate(pats)]
        marks = [] if no_marking else [{"node": {"id": "M-clear"}}]
        return httpx.Response(200, json={"data": {"indicators": {"edges": edges}, "markingDefinitions": {"edges": marks}}})

    return httpx.MockTransport(handler)


def test_create_indicator_idempotent():
    sent = []
    a = OpenCTIAdapter(URL, "tok", transport=create_transport(False, sent))
    assert a.create_indicator("198.51.100.23", "ipv4-addr", ["lab-seed", "mocker"]) is True
    assert sum("labelAdd" in b["query"] for b in sent) == 2
    inp = [b for b in sent if "indicatorAdd" in b["query"]][0]["variables"]["input"]
    assert inp["pattern"] == "[ipv4-addr:value = '198.51.100.23']"
    assert inp["pattern_type"] == "stix"
    assert inp["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert "M-clear" in inp["objectMarking"]
    assert inp["objectLabel"] == ["L-lab-seed", "L-mocker"]

    sent2 = []
    b = OpenCTIAdapter(URL, "tok", transport=create_transport(True, sent2))
    assert b.create_indicator("198.51.100.23", "ipv4-addr", ["lab-seed"]) is False
    assert len(sent2) == 1


def test_http_error_raises_httpx_error():
    a = OpenCTIAdapter(URL, "tok", transport=httpx.MockTransport(lambda r: httpx.Response(502)))
    with pytest.raises(httpx.HTTPStatusError):
        list(a.fetch(None))
    t = httpx.MockTransport(lambda r: httpx.Response(200, json={"errors": [{"message": "boom"}]}))
    with pytest.raises(RuntimeError, match="boom"):
        list(OpenCTIAdapter(URL, "tok", transport=t).fetch(None))


def test_make_adapter():
    assert make_adapter("opencti", URL, "t").platform == "opencti"
    with pytest.raises(ValueError):
        make_adapter("nope", URL, "t")


def test_create_indicator_fuzzy_lookup_match_still_creates():
    sent = []
    t = create_transport("[ipv4-addr:value = '198.51.100.230']", sent)
    assert OpenCTIAdapter(URL, "tok", transport=t).create_indicator("198.51.100.23", "ipv4-addr", ["lab-seed"]) is True
    assert any("indicatorAdd" in b["query"] for b in sent)


def test_create_indicator_missing_tlp_marking_raises():
    sent = []
    a = OpenCTIAdapter(URL, "tok", transport=create_transport(False, sent, no_marking=True))
    with pytest.raises(RuntimeError, match="TLP:CLEAR"):
        a.create_indicator("198.51.100.23", "ipv4-addr", ["lab-seed"])
    assert not any("labelAdd" in b["query"] or "indicatorAdd" in b["query"] for b in sent)


def test_create_indicator_exact_match_as_second_edge_is_found():
    sent = []
    t = create_transport(["[ipv4-addr:value = '198.51.100.230']", "[ipv4-addr:value = '198.51.100.23']"], sent)
    assert OpenCTIAdapter(URL, "tok", transport=t).create_indicator("198.51.100.23", "ipv4-addr", ["lab-seed"]) is False
    assert not any("labelAdd" in b["query"] or "indicatorAdd" in b["query"] for b in sent)
