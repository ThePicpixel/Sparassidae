"""Environment-driven configuration."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


@dataclass(frozen=True)
class Config:
    platform: str
    cti_url: str
    token: str
    es_url: str
    es_user: str
    es_password: str
    es_ca: str
    interval: int = 900
    full_resync: int = 86400
    state_path: Path = Path("/state/state.json")
    yeti_tags: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> "Config":
        def req(key: str) -> str:
            val = environ.get(key)
            if not val:
                raise ValueError(f"missing required environment variable {key}")
            return val

        token = Path(environ.get("CTI_TOKEN_FILE", "/run/secrets/cti_token")).read_text().strip()
        tags = tuple(t.strip() for t in environ.get("YETI_TAGS", "").split(",") if t.strip())
        return cls(
            platform=req("CTI_PLATFORM"),
            cti_url=req("CTI_URL"),
            token=token,
            es_url=req("ES_URL"),
            es_user=req("ES_USER"),
            es_password=req("ES_PASSWORD"),
            es_ca=req("ES_CA"),
            interval=int(environ.get("CTI_SYNC_INTERVAL", 900)),
            full_resync=int(environ.get("CTI_FULL_RESYNC", 86400)),
            state_path=Path(environ.get("CTI_STATE", "/state/state.json")),
            yeti_tags=tags,
        )
