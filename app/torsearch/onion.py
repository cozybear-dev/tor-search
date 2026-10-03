"""v3 onion address handling. A 'label' is the 56-char base32 part without '.onion'."""
import base64
import binascii
import hashlib
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

ONION_RE = re.compile(r"(?<![a-z2-7])([a-z2-7]{56})\.onion\b", re.IGNORECASE)
_CHECKSUM_PREFIX = b".onion checksum"
_VERSION = b"\x03"


def encode_v3(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise ValueError("pubkey must be 32 bytes")
    checksum = hashlib.sha3_256(_CHECKSUM_PREFIX + pubkey + _VERSION).digest()[:2]
    return base64.b32encode(pubkey + checksum + _VERSION).decode().lower()


def is_valid_v3(label: str) -> bool:
    if len(label) != 56:
        return False
    try:
        raw = base64.b32decode(label.upper())
    except (binascii.Error, ValueError):
        return False
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != _VERSION:
        return False
    return hashlib.sha3_256(_CHECKSUM_PREFIX + pubkey + version).digest()[:2] == checksum


def extract_onions(text: str) -> set[str]:
    return {m.lower() for m in ONION_RE.findall(text) if is_valid_v3(m.lower())}


def onion_host(host: str | None) -> str | None:
    """Return the v3 label for hosts like 'www.<label>.onion', else None."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    if not host.endswith(".onion"):
        return None
    label = host[: -len(".onion")].rsplit(".", 1)[-1]
    return label if is_valid_v3(label) else None


def label_of(url: str) -> str | None:
    try:
        return onion_host(urlsplit(url).hostname)
    except ValueError:
        return None


def root_url(label: str) -> str:
    return f"http://{label}.onion/"


def normalize_url(url: str, base: str | None = None) -> str | None:
    """Canonical absolute http(s) URL on a valid v3 onion, or None."""
    try:
        url = url.strip()
        if base:
            url = urljoin(base, url)
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    label = onion_host(parts.hostname)
    if not label:
        return None
    default = 80 if parts.scheme == "http" else 443
    netloc = f"{label}.onion" if port in (None, default) else f"{label}.onion:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
