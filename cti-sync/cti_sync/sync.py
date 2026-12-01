"""Sync loop: pull indicators from a CTI platform into Elasticsearch."""
from __future__ import annotations

import json
import logging
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, NoReturn

from cti_sync.adapters import Adapter, make_adapter
from cti_sync.config import Config
from cti_sync.model import doc_id, to_doc
from cti_sync.store import IndexMissing, IndicatorStore, es_client

log = logging.getLogger("cti_sync")


@dataclass
class SyncState:
    cursor: datetime | None = None
    last_full: datetime | None = None


@dataclass
class SyncStats:
    fetched: int = 0
    upserted: int = 0
    deleted: int = 0
    skipped: int = 0
    policies: list[str] = field(default_factory=list)


def load_state(path: Path, platform: str | None = None, url: str | None = None) -> SyncState:
    """Load the saved state. With platform/url given, state saved for a
    different platform or URL (or by a version that did not record them) is
    discarded, so the next run is a full one."""
    try:
        raw = json.loads(Path(path).read_text())
        if platform is not None and (raw.get("platform"), raw.get("url")) != (platform, url):
            log.info("state was saved for another CTI platform or URL; starting a full sync")
            return SyncState()
        return SyncState(
            cursor=datetime.fromisoformat(raw["cursor"]) if raw.get("cursor") else None,
            last_full=datetime.fromisoformat(raw["last_full"]) if raw.get("last_full") else None,
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return SyncState()


def save_state(path: Path, state: SyncState, platform: str | None = None, url: str | None = None) -> None:
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({
        "platform": platform,
        "url": url,
        "cursor": state.cursor.isoformat() if state.cursor else None,
        "last_full": state.last_full.isoformat() if state.last_full else None,
    }))
    os.replace(tmp, path)


def run_once(
    adapter: Adapter,
    store: IndicatorStore,
    state: SyncState,
    now: datetime,
    full_every: timedelta,
    run_id: str,
) -> tuple[SyncState, SyncStats]:
    try:
        store.ensure_index()
    except IndexMissing:
        log.warning("ti-indicators missing; apply examples/terraform/cti")
        return state, SyncStats()

    full = state.last_full is None or now - state.last_full >= full_every
    since = None if full else state.cursor
    # Consume the whole fetch before writing: a mid-fetch failure leaves index and cursor untouched.
    items = list(adapter.fetch(since))
    stats = SyncStats(fetched=len(items))

    revoked = [doc_id(i) for i in items if i.revoked]
    live = [(doc_id(i), to_doc(i, run_id, now)) for i in items if not i.revoked]
    if live:
        stats.upserted = store.upsert(live)
    if revoked:
        stats.deleted += store.delete_ids(revoked)
    full_done = full
    if full:
        if live and stats.upserted == len(live):
            stats.deleted += store.delete_stale(adapter.platform, run_id)
            # Docs from a platform this deployment no longer syncs (mode switch).
            stats.deleted += store.delete_other_platforms(adapter.platform)
        else:
            full_done = False
            log.warning(
                "skipping stale deletion and not advancing last_full: %s",
                "full fetch returned no live indicators" if not live
                else f"only {stats.upserted}/{len(live)} indicators were upserted",
            )
    stats.deleted += store.delete_expired(now)
    stats.skipped = adapter.skipped
    if stats.upserted + stats.deleted > 0:
        stats.policies = store.execute_policies()

    cursor = max((i.modified_at for i in items), default=state.cursor)
    return SyncState(cursor=cursor, last_full=now if full_done else state.last_full), stats


def run_forever(
    cfg: Config,
    sleep: Callable[[float], None] = time.sleep,
    max_iterations: int | None = None,
) -> NoReturn:
    adapter = make_adapter(cfg.platform, cfg.cti_url, cfg.token, yeti_tags=cfg.yeti_tags)
    store = IndicatorStore(es_client(cfg.es_url, cfg.es_user, cfg.es_password, cfg.es_ca))
    state = load_state(cfg.state_path, cfg.platform, cfg.cti_url)
    failures = 0
    n = 0
    while max_iterations is None or n < max_iterations:
        n += 1
        try:
            state, stats = run_once(
                adapter, store, state, datetime.now(timezone.utc),
                timedelta(seconds=cfg.full_resync), uuid.uuid4().hex,
            )
            save_state(cfg.state_path, state, cfg.platform, cfg.cti_url)
            log.info(json.dumps(asdict(stats)))
            failures = 0
            delay = cfg.interval
        except Exception as exc:  # noqa: BLE001 -- keep looping; KeyboardInterrupt/SystemExit propagate
            failures += 1
            delay = min(cfg.interval, 30 * 2 ** (failures - 1))
            log.error("sync failed (%s): %s; retrying in %ss", type(exc).__name__, exc, delay)
        sleep(delay)
