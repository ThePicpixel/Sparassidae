import pytest

from cti_sync.config import Config
from cti_sync.seed import load_mocker_attacker_ips, seed


class Rec:
    def __init__(self, existing=()):
        self.calls, self.existing = [], set(existing)

    def create_indicator(self, value, type, labels):
        self.calls.append((value, type, list(labels)))
        return value not in self.existing


def test_load_mocker_attacker_ips(tmp_path):
    p = tmp_path / "org.yaml"
    p.write_text("network:\n  attacker_ips:\n    - 198.51.100.23\n    - 198.51.100.47\n")
    assert load_mocker_attacker_ips(p) == ["198.51.100.23", "198.51.100.47"]


def test_seed_creates_with_labels():
    a = Rec(existing=["198.51.100.47"])
    assert seed(a, ["198.51.100.23", "198.51.100.47", "2001:db8::1"]) == 2
    assert a.calls[0] == ("198.51.100.23", "ipv4-addr", ["lab-seed", "mocker"])
    assert a.calls[2][1] == "ipv6-addr"


def test_seed_rejects_non_ip():
    a = Rec()
    with pytest.raises(ValueError, match="not-an-ip"):
        seed(a, ["198.51.100.23", "not-an-ip"])
    assert a.calls == []


def test_config_reads_token_file(tmp_path):
    tf = tmp_path / "tok"
    tf.write_text("  secret\n")
    env = {"CTI_PLATFORM": "yeti", "CTI_URL": "http://y", "CTI_TOKEN_FILE": str(tf),
           "ES_URL": "https://es", "ES_USER": "u", "ES_PASSWORD": "p", "ES_CA": "/ca",
           "YETI_TAGS": "a, b", "CTI_SYNC_INTERVAL": "60"}
    c = Config.from_env(env)
    assert c.token == "secret" and c.yeti_tags == ("a", "b") and c.interval == 60
    assert c.full_resync == 86400
    del env["CTI_PLATFORM"]
    with pytest.raises(ValueError, match="CTI_PLATFORM"):
        Config.from_env(env)
