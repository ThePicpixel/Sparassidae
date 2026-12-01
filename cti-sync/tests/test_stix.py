import pytest

from cti_sync.stix import parse_pattern


@pytest.mark.parametrize("pattern,expected", [
    ("[ipv4-addr:value = '198.51.100.23']", ("ipv4-addr", "198.51.100.23", None)),
    ("[ipv6-addr:value = '2001:db8::1']",   ("ipv6-addr", "2001:db8::1", None)),
    ("[domain-name:value = 'evil.example']", ("domain-name", "evil.example", None)),
    ("[url:value = 'http://evil.example/a?b=\\'c\\'']", ("url", "http://evil.example/a?b='c'", None)),
    ("[file:hashes.'SHA-256' = '" + "a"*64 + "']", ("file", "a"*64, "sha256")),
    ("[file:hashes.MD5 = '" + "b"*32 + "']",        ("file", "b"*32, "md5")),
    ("[file:hashes.'SHA-1' = '" + "c"*40 + "']",    ("file", "c"*40, "sha1")),
    ("  [ipv4-addr:value='1.2.3.4']  ",              ("ipv4-addr", "1.2.3.4", None)),
])
def test_supported(pattern, expected):
    assert parse_pattern(pattern) == expected


@pytest.mark.parametrize("pattern", [
    "[ipv4-addr:value = '1.2.3.4'] OR [ipv4-addr:value = '5.6.7.8']",
    "[ipv4-addr:value = '1.2.3.4' AND network-traffic:dst_port = 443]",
    "[ipv4-addr:value ISSUBSET '10.0.0.0/8']",
    "[email-addr:value = 'a@b.c']",
    "rule x { condition: true }",
    "",
])
def test_compound_pattern_is_none(pattern):
    assert parse_pattern(pattern) is None


def test_cidr_value_is_none():
    assert parse_pattern("[ipv4-addr:value = '10.0.0.0/8']") is None
    assert parse_pattern("[ipv6-addr:value = '2001:db8::/32']") is None
