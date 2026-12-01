"""Parser for single-comparison STIX patterns."""
import re

from cti_sync.model import IndicatorType

_PATTERN = re.compile(
    r"^\[\s*(ipv4-addr|ipv6-addr|domain-name|url|file)"
    r":(value|hashes\.(?:'[A-Za-z0-9-]+'|[A-Za-z0-9-]+))"
    r"\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$"
)

_HASH_ALGOS = {
    "SHA-256": "sha256", "SHA256": "sha256",
    "MD5": "md5",
    "SHA-1": "sha1", "SHA1": "sha1",
}


def parse_pattern(pattern: str) -> tuple[IndicatorType, str, str | None] | None:
    """Return (type, value, hash_algo), or None if the pattern is unsupported."""
    m = _PATTERN.match(pattern.strip())
    if not m:
        return None
    obj, path, raw = m.groups()
    value = re.sub(r"\\(['\\])", r"\1", raw)
    if obj == "file":
        if not path.startswith("hashes."):
            return None
        algo = _HASH_ALGOS.get(path[len("hashes."):].strip("'"))
        return ("file", value, algo) if algo else None
    if path != "value":
        return None
    if obj in ("ipv4-addr", "ipv6-addr") and "/" in value:
        return None
    return (obj, value, None)  # type: ignore[return-value]
