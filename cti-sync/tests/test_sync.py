import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from cti_sync import sync
from cti_sync.model import Indicator, doc_id
from cti_sync.store import IndexMissing
from cti_sync.sync import SyncState, load_state, run_once, save_state

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
FULL = timedelta(hours=24)


def ind(sid, mod, revoked=False):
    return Indicator("opencti", sid, "ipv4-addr", f"198.51.100.{sid}", mod, revoked=revoked)


class FakeAdapter:
    platform = "opencti"

    def __init__(self, items=(), exc=None):
        self.items, self.exc, self.skipped, self.since = list(items), exc, 2, "unset"

    def fetch(self, since):
        self.since = since
        if self.exc:
            raise self.exc
        yield from self.items


class FakeStore:
    def __init__(self, missing=False):
        self.missing, self.calls = missing, []

    def ensure_index(self):
        if self.missing:
            raise IndexMissing()

    def upsert(self, docs):
        docs = list(docs)
        self.calls.append(("upsert", [d[0] for d in docs]))
        return len(docs)

    def delete_ids(self, ids):
        ids = list(ids)
        self.calls.append(("delete_ids", ids))
        return len(ids)

    def delete_stale(self, platform, run):
        self.calls.append(("delete_stale", platform, run))
        return 0

    def delete_other_platforms(self, platform):
        self.calls.append(("delete_other_platforms", platform))
        return 4

    def delete_expired(self, now):
        self.calls.append(("delete_expired", now))
        return 0

    def execute_policies(self):
        self.calls.append(("execute_policies",))
        return ["ti-ip"]

    def names(self):
        return [c[0] for c in self.calls]


T1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)


def test_first_run_is_full():
    a, s = FakeAdapter([ind("1", T1)]), FakeStore()
    st, stats = run_once(a, s, SyncState(), NOW, FULL, "r1")
    assert a.since is None
    assert ("delete_stale", "opencti", "r1") in s.calls
    assert ("delete_other_platforms", "opencti") in s.calls
    assert st.last_full == NOW
    assert stats.skipped == 2 and stats.upserted == 1 and stats.fetched == 1
    assert stats.deleted == 4


def test_incremental_uses_cursor():
    a, s = FakeAdapter(), FakeStore()
    st, _ = run_once(a, s, SyncState(T1, NOW - timedelta(hours=1)), NOW, FULL, "r")
    assert a.since == T1
    assert "delete_stale" not in s.names()
    assert "delete_other_platforms" not in s.names()
    assert st.last_full == NOW - timedelta(hours=1)


def test_full_after_interval():
    a, s = FakeAdapter([ind("1", T1)]), FakeStore()
    run_once(a, s, SyncState(T1, NOW - timedelta(hours=25)), NOW, FULL, "r")
    assert a.since is None and "delete_stale" in s.names()


def test_cursor_is_max_modified_at():
    a = FakeAdapter([ind("1", T1), ind("2", T2)])
    st, _ = run_once(a, FakeStore(), SyncState(T1, NOW), NOW, FULL, "r")
    assert st.cursor == T2


def test_cursor_kept_when_nothing_fetched():
    st, _ = run_once(FakeAdapter(), FakeStore(), SyncState(T1, NOW), NOW, FULL, "r")
    assert st.cursor == T1


def test_revoked_deleted_not_upserted():
    rev, live = ind("1", T1, True), ind("2", T1)
    s = FakeStore()
    _, stats = run_once(FakeAdapter([rev, live]), s, SyncState(T1, NOW), NOW, FULL, "r")
    assert ("delete_ids", [doc_id(rev)]) in s.calls
    assert ("upsert", [doc_id(live)]) in s.calls
    assert stats.deleted == 1 and stats.upserted == 1


def test_expired_purged_each_run():
    for state in (SyncState(), SyncState(T1, NOW)):
        s = FakeStore()
        run_once(FakeAdapter(), s, state, NOW, FULL, "r")
        assert ("delete_expired", NOW) in s.calls


def test_policies_executed_only_on_change():
    s = FakeStore()
    run_once(FakeAdapter(), s, SyncState(T1, NOW), NOW, FULL, "r")
    assert "execute_policies" not in s.names()
    s = FakeStore()
    _, stats = run_once(FakeAdapter([ind("1", T1)]), s, SyncState(T1, NOW), NOW, FULL, "r")
    assert "execute_policies" in s.names() and stats.policies == ["ti-ip"]


def test_index_missing_skips_without_advancing(caplog):
    state = SyncState(T1, NOW)
    a = FakeAdapter([ind("1", T1)])
    st, stats = run_once(a, FakeStore(missing=True), state, NOW, FULL, "r")
    assert st == state and stats.upserted == 0 and stats.fetched == 0
    assert "ti-indicators missing; apply examples/terraform/cti" in caplog.text


def test_adapter_error_propagates():
    s = FakeStore()
    with pytest.raises(httpx.ConnectError):
        run_once(FakeAdapter(exc=httpx.ConnectError("x")), s, SyncState(), NOW, FULL, "r")
    assert "upsert" not in s.names()


def test_platform_down_keeps_cursor(tmp_path, monkeypatch):
    cfg = sync.Config("opencti", "u", "t", "e", "x", "y", "ca", state_path=tmp_path / "s.json")
    monkeypatch.setattr(sync, "make_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(sync, "es_client", lambda *a, **k: object())
    monkeypatch.setattr(sync, "IndicatorStore", lambda c: FakeStore())
    seen = []

    def fake_run_once(adapter, store, state, now, full_every, run_id):
        seen.append(run_id)
        if len(seen) == 1:
            assert not (tmp_path / "s.json").exists()
            raise httpx.ConnectError("down")
        return SyncState(T1, now), sync.SyncStats(fetched=1)

    monkeypatch.setattr(sync, "run_once", fake_run_once)
    sleeps = []
    sync.run_forever(cfg, sleep=sleeps.append, max_iterations=2)
    assert len(set(seen)) == 2
    assert sleeps == [30, 900]
    assert load_state(tmp_path / "s.json").cursor == T1


def test_state_roundtrip_and_corrupt(tmp_path):
    p = tmp_path / "state.json"
    assert load_state(p) == SyncState()
    st = SyncState(T1, T2)
    save_state(p, st)
    assert load_state(p) == st
    assert not list(tmp_path.glob("*.tmp"))
    p.write_text("{not json")
    assert load_state(p) == SyncState()
    p.write_text(json.dumps({"cursor": "garbage"}))
    assert load_state(p) == SyncState()


def test_full_run_short_upsert_keeps_stale_and_last_full(caplog):
    class Short(FakeStore):
        def upsert(self, docs):
            super().upsert(docs)
            return 1

    s = Short()
    st, _ = run_once(FakeAdapter([ind("1", T1), ind("2", T2)]), s, SyncState(), NOW, FULL, "r")
    assert "delete_stale" not in s.names()
    assert "delete_other_platforms" not in s.names()
    assert st.last_full is None and st.cursor == T2
    assert "skipping stale deletion" in caplog.text


def test_full_run_empty_fetch_keeps_stale_and_last_full(caplog):
    s = FakeStore()
    old = NOW - timedelta(hours=30)
    st, _ = run_once(FakeAdapter(), s, SyncState(T1, old), NOW, FULL, "r")
    assert "delete_stale" not in s.names()
    assert "delete_other_platforms" not in s.names()
    assert st.last_full == old
    assert "skipping stale deletion" in caplog.text


def test_state_tied_to_platform_and_url(tmp_path):
    p = tmp_path / "state.json"
    st = SyncState(T1, T2)
    save_state(p, st, "yeti", "http://yeti-api:8000")
    assert json.loads(p.read_text())["platform"] == "yeti"
    assert load_state(p, "yeti", "http://yeti-api:8000") == st
    # a different platform or URL forces a fresh state (hence a full run)
    assert load_state(p, "opencti", "http://opencti:8080") == SyncState()
    assert load_state(p, "yeti", "http://other:8000") == SyncState()


def test_state_without_platform_is_discarded_when_checked(tmp_path):
    p = tmp_path / "state.json"
    p.write_text(json.dumps({"cursor": T1.isoformat(), "last_full": T2.isoformat()}))
    assert load_state(p) == SyncState(T1, T2)
    assert load_state(p, "yeti", "http://yeti-api:8000") == SyncState()


def test_run_forever_uses_platform_bound_state(tmp_path, monkeypatch):
    p = tmp_path / "s.json"
    save_state(p, SyncState(T1, NOW), "opencti", "http://opencti:8080")
    cfg = sync.Config("yeti", "http://yeti-api:8000", "t", "e", "x", "y", "ca", state_path=p)
    monkeypatch.setattr(sync, "make_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(sync, "es_client", lambda *a, **k: object())
    monkeypatch.setattr(sync, "IndicatorStore", lambda c: FakeStore())
    seen = []

    def fake_run_once(adapter, store, state, now, full_every, run_id):
        seen.append(state)
        return SyncState(T2, now), sync.SyncStats()

    monkeypatch.setattr(sync, "run_once", fake_run_once)
    sync.run_forever(cfg, sleep=lambda d: None, max_iterations=1)
    assert seen == [SyncState()]
    raw = json.loads(p.read_text())
    assert (raw["platform"], raw["url"]) == ("yeti", "http://yeti-api:8000")


def test_run_forever_survives_unexpected_exception(tmp_path, monkeypatch, caplog):
    cfg = sync.Config("opencti", "u", "t", "e", "x", "y", "ca", state_path=tmp_path / "s.json")
    monkeypatch.setattr(sync, "make_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(sync, "es_client", lambda *a, **k: object())
    monkeypatch.setattr(sync, "IndicatorStore", lambda c: FakeStore())
    calls = []

    def fake_run_once(*a):
        calls.append(1)
        if len(calls) == 1:
            raise KeyError("threat")
        if len(calls) == 2:
            raise ValueError("bad date")
        return SyncState(T1, NOW), sync.SyncStats()

    monkeypatch.setattr(sync, "run_once", fake_run_once)
    sleeps = []
    sync.run_forever(cfg, sleep=sleeps.append, max_iterations=3)
    assert sleeps == [30, 60, 900]
    assert "sync failed (KeyError)" in caplog.text and "sync failed (ValueError): bad date" in caplog.text


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
def test_run_forever_lets_interrupts_propagate(tmp_path, monkeypatch, exc):
    cfg = sync.Config("opencti", "u", "t", "e", "x", "y", "ca", state_path=tmp_path / "s.json")
    monkeypatch.setattr(sync, "make_adapter", lambda *a, **k: FakeAdapter())
    monkeypatch.setattr(sync, "es_client", lambda *a, **k: object())
    monkeypatch.setattr(sync, "IndicatorStore", lambda c: FakeStore())

    def boom(*a):
        raise exc()

    monkeypatch.setattr(sync, "run_once", boom)
    with pytest.raises(exc):
        sync.run_forever(cfg, sleep=lambda d: None, max_iterations=3)
