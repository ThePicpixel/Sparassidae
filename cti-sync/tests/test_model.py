from datetime import UTC, datetime, timedelta

import pytest

from cti_sync.model import Indicator, doc_id, score_to_confidence, to_doc

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def test_doc_id_format():
    ind = Indicator("opencti", "ind--1", "ipv4-addr", "198.51.100.23", NOW)
    assert doc_id(ind) == "opencti:ind--1:198.51.100.23"


def test_ip_doc_shape():
    ind = Indicator("opencti", "ind--1", "ipv4-addr", "198.51.100.23", NOW,
                    confidence="High", tlp="CLEAR", labels=("lab-seed", "mocker"),
                    valid_until=NOW + timedelta(days=30))
    d = to_doc(ind, "run-1", NOW)
    assert d["threat"]["indicator"]["ip"] == "198.51.100.23"
    assert d["threat"]["indicator"]["type"] == "ipv4-addr"
    assert d["threat"]["indicator"]["modified_at"] == "2026-12-01T12:00:00+00:00"
    assert d["threat"]["feed"]["name"] == "opencti"
    assert d["threat"]["indicator"]["marking"]["tlp"] == "CLEAR"
    assert d["event"] == {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]}
    assert d["labels"] == ["lab-seed", "mocker"]
    assert d["cti"] == {"platform": "opencti", "source_id": "ind--1",
                        "valid_until": "2026-12-31T12:00:00+00:00", "sync_run": "run-1"}
    assert d["@timestamp"] == "2026-12-01T12:00:00+00:00"


def test_value_lands_in_type_specific_field():
    assert to_doc(Indicator("y", "1", "domain-name", "evil.example", NOW), "r", NOW)["threat"]["indicator"]["url"]["domain"] == "evil.example"
    assert to_doc(Indicator("y", "1", "url", "http://evil.example/x", NOW), "r", NOW)["threat"]["indicator"]["url"]["full"] == "http://evil.example/x"
    assert to_doc(Indicator("y", "1", "file", "ab" * 32, NOW, hash_algo="sha256"), "r", NOW)["threat"]["indicator"]["file"]["hash"]["sha256"] == "ab" * 32


def test_ipv6_goes_to_ip_field():
    d = to_doc(Indicator("y", "1", "ipv6-addr", "2001:db8::1", NOW), "r", NOW)
    assert d["threat"]["indicator"]["ip"] == "2001:db8::1"


def test_domain_and_hash_lowercased():
    assert to_doc(Indicator("y", "1", "domain-name", "EVIL.Example.COM", NOW), "r", NOW)["threat"]["indicator"]["url"]["domain"] == "evil.example.com"
    assert to_doc(Indicator("y", "1", "file", "AB" * 16, NOW, hash_algo="md5"), "r", NOW)["threat"]["indicator"]["file"]["hash"]["md5"] == "ab" * 16


def test_none_fields_omitted():
    d = to_doc(Indicator("y", "1", "ipv4-addr", "1.2.3.4", NOW), "r", NOW)
    assert "description" not in d["threat"]["indicator"]
    assert "valid_until" not in d["cti"]


@pytest.mark.parametrize("score,expected", [(None, "Not Specified"), (0, "None"), (29, "Low"), (30, "Medium"), (69, "Medium"), (70, "High"), (100, "High")])
def test_score_to_confidence(score, expected):
    assert score_to_confidence(score) == expected
