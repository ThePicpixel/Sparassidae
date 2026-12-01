"""CTI platform adapters."""
from __future__ import annotations

from datetime import datetime
from typing import Iterator, Protocol, Sequence

import httpx

from cti_sync.model import Indicator, IndicatorType


class Adapter(Protocol):
    platform: str
    skipped: int  # unsupported indicators seen in the last fetch

    def fetch(self, since: datetime | None) -> Iterator[Indicator]:
        """Yield indicators updated after `since` (None => everything)."""
        ...

    def create_indicator(self, value: str, type: IndicatorType, labels: Sequence[str]) -> bool:
        """Create an indicator; False if it already existed."""
        ...


def make_adapter(
    platform: str,
    url: str,
    token: str,
    transport: httpx.BaseTransport | None = None,
    yeti_tags: Sequence[str] = (),
) -> Adapter:
    if platform == "opencti":
        from cti_sync.adapters.opencti import OpenCTIAdapter

        return OpenCTIAdapter(url, token, transport=transport)
    if platform == "yeti":
        from cti_sync.adapters.yeti import YetiAdapter

        return YetiAdapter(url, token, transport=transport, tag_filter=yeti_tags)
    raise ValueError(f"unknown platform: {platform!r}")
