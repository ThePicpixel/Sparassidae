"""cti-sync command line."""
from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from pathlib import Path

from cti_sync.adapters import make_adapter
from cti_sync.config import Config
from cti_sync.seed import load_mocker_attacker_ips, seed
from cti_sync.sync import run_forever


def _exit_on_sigterm(signum, frame) -> None:
    # cti-sync is PID 1 in its container, where SIGTERM has no default action;
    # turn it into a clean exit so `stop`/`restart` do not wait for SIGKILL.
    # SystemExit is not caught by the sync loop, and the state file is only
    # ever replaced atomically, so exiting mid-run is safe.
    logging.getLogger("cti_sync").info("SIGTERM received; exiting")
    sys.exit(0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cti-sync", description="Sync CTI indicators into Elasticsearch")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="run the sync loop")
    sp = sub.add_parser("seed", help="create mocker attacker IPs in the CTI platform")
    sp.add_argument("--mocker-org", required=True, type=Path, help="path to the mocker org.yaml")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _exit_on_sigterm)
    if args.command == "run":
        run_forever(Config.from_env(os.environ))
        return 0
    cfg = Config.from_env(os.environ, require_es=False)
    adapter = make_adapter(cfg.platform, cfg.cti_url, cfg.token, yeti_tags=cfg.yeti_tags)
    n = seed(adapter, load_mocker_attacker_ips(args.mocker_org))
    print(f"seeded {n} new indicator(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
