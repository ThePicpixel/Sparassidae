import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from cti_sync.adapters import make_adapter
from cti_sync.adapters.yeti import YetiAdapter

FIX = json.loads((Path(__file__).parent / "fixtures" / "yeti_search.json").read_text())
URL = "http://yeti:8000"


def transport(captured=None, search=None, extra=None):
    def handler(req: httpx.Request):
        body = json.loads(req.content) if req.content else None
        if captured is not None:
            captured.append((req, body))
        path = req.url.path
        if path == "/api/v2/auth/api-token":
            return httpx.Response(200, json={"access_token": "jwt", "token_type": "bearer"})
        if path == "/api/v2/observables/search":
            return httpx.Response(200, json=search(body) if search else FIX)
        if extra:
            return extra(req, body)
        return httpx.Response(200, json={})

    return httpx.MockTransport(handler)


def test_exchanges_api_key_then_uses_bearer():
    cap = []
    list(YetiAdapter(URL, "KEY", transport=transport(cap)).fetch(None))
    assert cap[0][0].url.path == "/api/v2/auth/api-token"
    assert cap[0][0].headers["x-yeti-apikey"] == "KEY"
    assert cap[1][0].headers["authorization"] == "Bearer jwt"


def test_fetch_only_tagged_supported_observables():
    inds = list(YetiAdapter(URL, "k", transport=transport()).fetch(None))
    assert [(i.type, i.value) for i in inds] == [("ipv4-addr", "198.51.100.47"), ("domain-name", "Evil.Example")]
    assert inds[0].labels == ("mocker",)
    assert inds[0].valid_until == datetime(2027, 2, 28, 8, tzinfo=timezone.utc)
    assert inds[1].valid_until == datetime(2027, 1, 15, tzinfo=timezone.utc)
    assert inds[0].source_id == "1001" and inds[0].platform == "yeti"
    assert inds[0].modified_at == datetime(2026, 11, 30, 8, tzinfo=timezone.utc)
    assert inds[0].reference == URL + "/observables/1001"
    assert inds[0].confidence == "Not Specified"


def test_tag_filter_restricts():
    a = make_adapter("yeti", URL, "k", transport=transport(), yeti_tags=("lab-seed",))
    assert [i.value for i in a.fetch(None)] == ["Evil.Example"]


def test_since_filters_on_modified():
    cap = []
    since = datetime(2026, 11, 30, 8, tzinfo=timezone.utc)
    inds = list(YetiAdapter(URL, "k", transport=transport(cap)).fetch(since))
    assert cap[1][1]["query"] == {"modified": ">2026-11-30T08:00:00+00:00"}
    # server filter is inclusive; the boundary observable is dropped client-side
    assert [i.source_id for i in inds] == ["1003"]


def test_paginates():
    pages = []

    def search(body):
        pages.append(body["page"])
        obs = FIX["observables"]
        return {"observables": obs[body["page"] * 2 : body["page"] * 2 + 2], "total": 4}

    a = YetiAdapter(URL, "k", transport=transport(search=search), page_size=2)
    assert len(list(a.fetch(None))) == 2
    assert pages == [0, 1]


def test_unsupported_counted_and_reset():
    a = YetiAdapter(URL, "k", transport=transport())
    list(a.fetch(None))
    assert a.skipped == 1
    list(a.fetch(None))
    assert a.skipped == 1


def test_reauth_on_401():
    state = {"n": 0}

    def search(body):
        return FIX

    def handler(req):
        if req.url.path.endswith("api-token"):
            return httpx.Response(200, json={"access_token": f"jwt{state['n']}"})
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(401)
        return httpx.Response(200, json=FIX)

    a = YetiAdapter(URL, "k", transport=httpx.MockTransport(handler))
    assert len(list(a.fetch(None))) == 2


def test_create_indicator_new_adds_with_tags():
    cap = []
    a = YetiAdapter(URL, "k", transport=transport(cap, search=lambda b: {"observables": [], "total": 0},
                                                  extra=lambda r, b: httpx.Response(200, json={"id": "9"})))
    assert a.create_indicator("203.0.113.5", "ipv4-addr", ["lab-seed", "mocker"]) is True
    req, body = cap[-1]
    assert req.url.path == "/api/v2/observables/"
    assert body == {"value": "203.0.113.5", "type": "ipv4", "tags": ["lab-seed", "mocker"]}


def test_create_indicator_existing_all_tags_is_false():
    cap = []
    a = YetiAdapter(URL, "k", transport=transport(cap))
    assert a.create_indicator("198.51.100.47", "ipv4-addr", ["mocker"]) is False
    assert all(r.url.path != "/api/v2/observables/tag" for r, _ in cap)


def test_create_indicator_existing_missing_tag_tags_it():
    cap = []
    a = YetiAdapter(URL, "k", transport=transport(cap))
    assert a.create_indicator("198.51.100.47", "ipv4-addr", ["mocker", "lab-seed"]) is True
    req, body = cap[-1]
    assert req.url.path == "/api/v2/observables/tag"
    assert body["ids"] == ["1001"] and body["tags"] == ["lab-seed"]


def test_create_indicator_rejects_file():
    with pytest.raises(ValueError):
        YetiAdapter(URL, "k", transport=transport()).create_indicator("a" * 64, "file", [])


def test_no_usable_timestamp_skipped_and_fetch_continues():
    bad = {"id": "7", "type": "ipv4", "value": "192.0.2.7", "tags": [{"name": "x", "fresh": True}]}
    data = {"observables": [bad] + FIX["observables"], "total": 5}
    a = YetiAdapter(URL, "k", transport=transport(search=lambda b: data))
    assert len(list(a.fetch(None))) == 2
    assert a.skipped == 2


def test_create_indicator_lookup_pages_to_exact_match():
    cap = []
    target = {"id": "55", "type": "ipv4", "value": "10.0.0.1", "tags": [{"name": "mocker", "last_seen": "2026-11-30T08:00:00Z"}]}
    other = {"id": "54", "type": "ipv4", "value": "10.0.0.10", "tags": []}

    def search(body):
        return {"observables": [other] if body["page"] == 0 else [target], "total": 2}

    a = YetiAdapter(URL, "k", transport=transport(cap, search=search), page_size=1)
    assert a.create_indicator("10.0.0.1", "ipv4-addr", ["mocker"]) is False
    assert all(r.url.path != "/api/v2/observables/" for r, _ in cap)


def test_create_indicator_duplicate_400_treated_as_existing():
    cap = []
    state = {"n": 0}

    def search(body):
        state["n"] += 1  # first lookup misses, the retry lookup finds it
        obs = [] if state["n"] == 1 else [{"id": "8", "type": "ipv4", "value": "10.0.0.8", "tags": []}]
        return {"observables": obs, "total": len(obs)}

    def extra(req, body):
        if req.url.path == "/api/v2/observables/":
            return httpx.Response(400, json={"detail": "Observable with value 10.0.0.8 already exists"})
        return httpx.Response(200, json={})

    a = YetiAdapter(URL, "k", transport=transport(cap, search=search, extra=extra))
    assert a.create_indicator("10.0.0.8", "ipv4-addr", ["mocker"]) is True
    assert cap[-1][0].url.path == "/api/v2/observables/tag" and cap[-1][1]["ids"] == ["8"]
