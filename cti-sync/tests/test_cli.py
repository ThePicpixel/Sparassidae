import os
import signal

import pytest

from cti_sync import cli


def test_help_exits_zero():
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0


def test_seed_needs_only_cti_env(tmp_path, monkeypatch, capsys):
    tok = tmp_path / "tok"
    tok.write_text("t\n")
    org = tmp_path / "org.yaml"
    org.write_text("network:\n  attacker_ips: [198.51.100.23, 198.51.100.47]\n")
    for k in ("ES_URL", "ES_USER", "ES_PASSWORD", "ES_CA"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CTI_PLATFORM", "opencti")
    monkeypatch.setenv("CTI_URL", "http://x")
    monkeypatch.setenv("CTI_TOKEN_FILE", str(tok))
    monkeypatch.setattr(cli, "make_adapter", lambda *a, **k: "adapter")
    calls = []
    monkeypatch.setattr(cli, "seed", lambda a, ips: calls.append((a, ips)) or 2)
    monkeypatch.setattr(cli, "run_forever", lambda c: pytest.fail("run_forever called"))
    assert cli.main(["seed", "--mocker-org", str(org)]) == 0
    assert calls == [("adapter", ["198.51.100.23", "198.51.100.47"])]
    assert "seeded 2 new indicator(s)" in capsys.readouterr().out


def test_run_calls_run_forever_not_seed(tmp_path, monkeypatch):
    tok = tmp_path / "tok"
    tok.write_text("t")
    for k, v in {"CTI_PLATFORM": "yeti", "CTI_URL": "u", "CTI_TOKEN_FILE": str(tok),
                 "ES_URL": "e", "ES_USER": "u", "ES_PASSWORD": "p", "ES_CA": "c"}.items():
        monkeypatch.setenv(k, v)
    ran = []
    monkeypatch.setattr(cli, "run_forever", lambda c: ran.append(c))
    monkeypatch.setattr(cli, "seed", lambda *a: pytest.fail("seed called"))
    assert cli.main(["run"]) == 0
    assert len(ran) == 1


def test_sigterm_exits_cleanly(tmp_path, monkeypatch):
    tok = tmp_path / "tok"
    tok.write_text("t")
    for k, v in {"CTI_PLATFORM": "yeti", "CTI_URL": "u", "CTI_TOKEN_FILE": str(tok),
                 "ES_URL": "e", "ES_USER": "u", "ES_PASSWORD": "p", "ES_CA": "c"}.items():
        monkeypatch.setenv(k, v)
    previous = signal.getsignal(signal.SIGTERM)

    def fake_run_forever(cfg):
        os.kill(os.getpid(), signal.SIGTERM)
        pytest.fail("SIGTERM did not stop the loop")

    monkeypatch.setattr(cli, "run_forever", fake_run_forever)
    try:
        with pytest.raises(SystemExit) as e:
            cli.main(["run"])
        assert e.value.code == 0
    finally:
        signal.signal(signal.SIGTERM, previous)
