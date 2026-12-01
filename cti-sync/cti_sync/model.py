"""Indicator model and ECS document mapping."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

IndicatorType = Literal["ipv4-addr", "ipv6-addr", "domain-name", "url", "file"]


@dataclass(frozen=True)
class Indicator:
    platform: str  # "opencti" | "yeti"
    source_id: str
    type: IndicatorType
    value: str
    modified_at: datetime  # tz-aware UTC
    hash_algo: str | None = None  # "sha256" | "md5" | "sha1" when type == "file"
    first_seen: datetime | None = None
    valid_until: datetime | None = None
    confidence: str = "Not Specified"
    description: str | None = None
    provider: str | None = None
    tlp: str | None = None
    reference: str | None = None
    labels: tuple[str, ...] = ()
    revoked: bool = False


def score_to_confidence(score: int | None) -> str:
    if score is None:
        return "Not Specified"
    if score == 0:
        return "None"
    if score < 30:
        return "Low"
    if score < 70:
        return "Medium"
    return "High"


def doc_id(ind: Indicator) -> str:
    return f"{ind.platform}:{ind.source_id}:{ind.value}"


def to_doc(ind: Indicator, sync_run: str, now: datetime) -> dict:
    indicator: dict = {
        "type": ind.type,
        "confidence": ind.confidence,
        "modified_at": ind.modified_at.isoformat(),
    }
    if ind.type in ("ipv4-addr", "ipv6-addr"):
        indicator["ip"] = ind.value
    elif ind.type == "domain-name":
        indicator["url"] = {"domain": ind.value.lower()}
    elif ind.type == "url":
        indicator["url"] = {"full": ind.value}
    elif ind.type == "file":
        indicator["file"] = {"hash": {ind.hash_algo: ind.value.lower()}}

    if ind.description is not None:
        indicator["description"] = ind.description
    if ind.provider is not None:
        indicator["provider"] = ind.provider
    if ind.reference is not None:
        indicator["reference"] = ind.reference
    if ind.first_seen is not None:
        indicator["first_seen"] = ind.first_seen.isoformat()
    if ind.tlp is not None:
        indicator["marking"] = {"tlp": ind.tlp}

    cti: dict = {"platform": ind.platform, "source_id": ind.source_id}
    if ind.valid_until is not None:
        cti["valid_until"] = ind.valid_until.isoformat()
    cti["sync_run"] = sync_run

    return {
        "@timestamp": now.isoformat(),
        "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]},
        "threat": {"indicator": indicator, "feed": {"name": ind.platform}},
        "labels": list(ind.labels),
        "cti": cti,
    }
