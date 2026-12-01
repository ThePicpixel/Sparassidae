"""Seed the CTI platform with the mocker's attacker IPs."""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Sequence

import yaml

from cti_sync.adapters import Adapter

SEED_LABELS = ["lab-seed", "mocker"]


def load_mocker_attacker_ips(path: Path) -> list[str]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return [str(ip) for ip in (data.get("network") or {}).get("attacker_ips") or []]


def seed(adapter: Adapter, ips: Sequence[str]) -> int:
    parsed = []
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(f"not a valid IP address: {ip!r}") from None
        parsed.append((ip, "ipv6-addr" if addr.version == 6 else "ipv4-addr"))
    return sum(adapter.create_indicator(ip, t, SEED_LABELS) for ip, t in parsed)
