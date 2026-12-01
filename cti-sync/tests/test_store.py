import json
import logging
from datetime import datetime, timezone

import httpx
import pytest

from cti_sync.store import POLICIES, IndexMissing, IndicatorStore, es_client


def make(handler, head_ok=True):
    def wrapped(req):
        if head_ok and req.method == "HEAD":
            return httpx.Response(200)
        return handler(req)

    client = es_client("https://es01:9200", "cti_sync", "pw", "ca.pem", transport=httpx.MockTransport(wrapped))
    return IndicatorStore(client)


def bulk_ok(req: httpx.Request):
    lines = req.content.decode().splitlines()
    n = len(lines) // 2 if "index" in json.loads(lines[0]) else len(lines)
    action = next(iter(json.loads(lines[0])))
    res = "deleted" if action == "delete" else "created"
    return httpx.Response(200, json={"errors": False, "items": [{action: {"status": 200, "result": res}}] * n})


def test_es_client_config():
    c = es_client("https://es01:9200", "u", "p", "x", transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    assert str(c.base_url).startswith("https://es01:9200")
    assert c.timeout.read == 60
    assert c.auth is not None


def test_ensure_index_missing_raises():
    s = make(lambda r: httpx.Response(404), head_ok=False)
    with pytest.raises(IndexMissing):
        s.ensure_index()


def test_ensure_index_ok():
    seen = []
    s = make(lambda r: (seen.append((r.method, r.url.path)), httpx.Response(200))[1], head_ok=False)
    s.ensure_index()
    assert seen == [("HEAD", "/ti-indicators")]


def test_upsert_sends_ndjson_bulk_in_chunks():
    reqs = []

    def h(req):
        reqs.append(req)
        return bulk_ok(req)

    s = make(h)
    docs = [(f"id{i}", {"v": i}) for i in range(1200)]
    assert s.upsert(docs) == 1200
    assert len(reqs) == 3
    for r in reqs:
        assert r.method == "POST" and r.url.path == "/_bulk"
        assert r.url.params["refresh"] == "wait_for"
        assert r.headers["content-type"] == "application/x-ndjson"
        assert r.content.endswith(b"\n")
    lines = reqs[0].content.decode().splitlines()
    assert len(lines) == 1000
    assert json.loads(lines[0]) == {"index": {"_index": "ti-indicators", "_id": "id0"}}
    assert json.loads(lines[1]) == {"v": 0}
    assert len(reqs[2].content.decode().splitlines()) == 400


def test_upsert_item_errors_counted_not_raised(caplog):
    def h(req):
        return httpx.Response(200, json={"errors": True, "items": [
            {"index": {"status": 201}},
            {"index": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "bad field"}}},
        ]})

    s = make(h)
    with caplog.at_level(logging.WARNING):
        assert s.upsert([("a", {}), ("b", {})]) == 1
    assert "mapper_parsing_exception" in caplog.text and "bad field" in caplog.text


def test_upsert_empty_makes_no_request():
    s = make(lambda r: pytest.fail("no request expected"))
    assert s.upsert([]) == 0


def test_delete_ids_bulk_delete_not_found_ignored():
    reqs = []

    def h(req):
        reqs.append(req)
        return httpx.Response(200, json={"errors": False, "items": [
            {"delete": {"status": 200, "result": "deleted"}},
            {"delete": {"status": 404, "result": "not_found"}},
        ]})

    s = make(h)
    assert s.delete_ids(["a", "b"]) == 1
    lines = reqs[0].content.decode().splitlines()
    assert [json.loads(x) for x in lines] == [
        {"delete": {"_index": "ti-indicators", "_id": "a"}},
        {"delete": {"_index": "ti-indicators", "_id": "b"}},
    ]


def test_delete_stale_query():
    reqs = []

    def h(req):
        reqs.append(req)
        return httpx.Response(200, json={"deleted": 7})

    assert make(h).delete_stale("opencti", "run-2") == 7
    r = reqs[0]
    assert r.method == "POST" and r.url.path == "/ti-indicators/_delete_by_query"
    assert r.url.query == b"conflicts=proceed&refresh=true"
    assert json.loads(r.content) == {"query": {"bool": {
        "filter": [{"term": {"cti.platform": "opencti"}}],
        "must_not": [{"term": {"cti.sync_run": "run-2"}}]}}}


def test_delete_expired_query():
    reqs = []

    def h(req):
        reqs.append(req)
        return httpx.Response(200, json={"deleted": 2})

    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert make(h).delete_expired(now) == 2
    assert json.loads(reqs[0].content) == {"query": {"range": {"cti.valid_until": {"lt": now.isoformat()}}}}
    assert reqs[0].url.query == b"conflicts=proceed&refresh=true"


def test_delete_other_platforms_query():
    reqs = []

    def h(req):
        reqs.append(req)
        return httpx.Response(200, json={"deleted": 3})

    assert make(h).delete_other_platforms("yeti") == 3
    r = reqs[0]
    assert r.method == "POST" and r.url.path == "/ti-indicators/_delete_by_query"
    assert r.url.query == b"conflicts=proceed&refresh=true"
    assert json.loads(r.content) == {"query": {"bool": {
        "must_not": [{"term": {"cti.platform": "yeti"}}]}}}


def test_delete_by_query_404_returns_zero():
    s = make(lambda r: httpx.Response(404))
    assert s.delete_stale("opencti", "r") == 0
    assert s.delete_other_platforms("opencti") == 0
    assert s.delete_expired(datetime.now(timezone.utc)) == 0


def test_execute_policies_skips_missing():
    seen = []

    def h(req):
        seen.append((req.method, req.url.path, req.url.query))
        return httpx.Response(404 if "ti-url" in req.url.path else 200, json={})

    done = make(h).execute_policies()
    assert done == [p for p in POLICIES if p != "ti-url"]
    assert len(seen) == 6
    assert seen[0] == ("POST", "/_enrich/policy/ti-ip/_execute", b"wait_for_completion=true")


def test_execute_policies_other_error_raises():
    s = make(lambda r: httpx.Response(500))
    with pytest.raises(httpx.HTTPStatusError):
        s.execute_policies()


def test_5xx_raises():
    s = make(lambda r: httpx.Response(503))
    with pytest.raises(httpx.HTTPStatusError):
        s.upsert([("a", {})])


def test_writes_raise_index_missing_without_bulk():
    seen = []

    def h(req):
        seen.append(req.method)
        return httpx.Response(404)

    s = make(h, head_ok=False)
    with pytest.raises(IndexMissing):
        s.upsert([("a", {})])
    with pytest.raises(IndexMissing):
        s.delete_ids(["a"])
    assert seen == ["HEAD", "HEAD"]


def test_head_sent_once_across_upserts():
    seen = []

    def h(req):
        seen.append(req.method)
        return httpx.Response(200) if req.method == "HEAD" else bulk_ok(req)

    s = make(h, head_ok=False)
    s.upsert([("a", {})])
    s.upsert([("b", {})])
    assert seen == ["HEAD", "POST", "POST"]
