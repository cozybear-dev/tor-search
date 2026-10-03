"""Extract OSINT indicators from page text."""
import base64
import binascii
import hashlib
import ipaddress
import re
from urllib.parse import parse_qs, urlencode, urlsplit

from torsearch.onion import extract_onions
from torsearch.parse import ParsedPage
from torsearch.social import SOCIAL_KINDS, extract_social

ENTITY_KINDS = (
    "btc", "xmr", "eth", "email", "pgp", "onion", "telegram", "xmpp", "session", "magnet", "ip", *SOCIAL_KINDS,
)

# (kind, value) -> metadata about that sighting, e.g. a magnet's claimed name. Mostly {}.
Entities = dict[tuple[str, str], dict]

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

_BTC_LEGACY = re.compile(r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])")
_BTC_BECH32 = re.compile(r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])", re.IGNORECASE)
_XMR = re.compile(r"(?<![A-Za-z0-9])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![A-Za-z0-9])")
_ETH = re.compile(r"(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])")
# "@" in the lookbehind leaves @user@host fediverse handles to social.py.
_EMAIL = re.compile(r"(?<![\w.+@-])[\w.+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}(?![\w-])", re.IGNORECASE)
_TELEGRAM = re.compile(r"(?:t\.me|telegram\.me)/(?!joinchat\b|\+|s/)([A-Za-z][A-Za-z0-9_]{4,31})", re.IGNORECASE)
_XMPP = re.compile(r"(?:xmpp|jabber)\s*[:\-]?\s*([\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24})", re.IGNORECASE)
_SESSION = re.compile(r"(?<![0-9a-fA-F])05[0-9a-f]{64}(?![0-9a-fA-F])")
_PGP = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", re.DOTALL
)
_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")
_MAGNET = re.compile(r"magnet:\?[^\s\"'<>]+", re.IGNORECASE)
_BTIH = re.compile(r"urn:btih:([0-9a-f]{40}|[a-z2-7]{32})", re.IGNORECASE)
_BTMH = re.compile(r"urn:btmh:(1220[0-9a-f]{64})", re.IGNORECASE)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# Guards keep version strings out: v1.2.3.4, jquery-1.2.3.4, 5.15.153.1.2.
_IPV4 = re.compile(rf"(?<![\w.-]){_OCTET}(?:\.{_OCTET}){{3}}(?![\w-]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:.])", re.IGNORECASE)
_GLOBAL_UNICAST_V6 = ipaddress.IPv6Network("2000::/3")
_GENERIC_ANCHORS = frozenset({
    "", "click here", "download", "download magnet", "get", "here", "link", "magnet", "magnet download",
    "magnet link", "torrent",
})


def b58check_valid(s: str) -> bool:
    n = 0
    for ch in s:
        i = _B58.find(ch)
        if i < 0:
            return False
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


def _polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def bech32_valid(addr: str) -> bool:
    addr = addr.lower()
    hrp, _, data = addr.rpartition("1")
    if hrp != "bc" or len(data) < 6:
        return False
    try:
        values = [_BECH32.index(c) for c in data]
    except ValueError:
        return False
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    return _polymod(expanded + values) in (1, 0x2BC830A3)  # bech32, bech32m


def pgp_fingerprint(armor_body: str) -> str | None:
    lines = [line.strip() for line in armor_body.splitlines()]
    b64 = "".join(
        line for line in lines
        if line and ":" not in line and not (line.startswith("=") and len(line) == 5)
    )
    try:
        data = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(data) < 3 or not data[0] & 0x80:
        return None
    first = data[0]
    if first & 0x40:  # new-format packet header
        tag = first & 0x3F
        l0 = data[1]
        if l0 < 192:
            length, hdr = l0, 2
        elif l0 < 224:
            length, hdr = ((l0 - 192) << 8) + data[2] + 192, 3
        elif l0 == 255:
            length, hdr = int.from_bytes(data[2:6], "big"), 6
        else:
            return None
    else:  # old-format packet header
        tag = (first >> 2) & 0x0F
        size = {0: 1, 1: 2, 2: 4}.get(first & 3)
        if size is None:
            return None
        length, hdr = int.from_bytes(data[1:1 + size], "big"), 1 + size
    body = data[hdr:hdr + length]
    if tag != 6 or not body or len(body) != length:
        return None
    if body[0] == 4:
        return hashlib.sha1(b"\x99" + length.to_bytes(2, "big") + body).hexdigest().upper()
    if body[0] == 6:
        return hashlib.sha256(b"\x9b" + length.to_bytes(4, "big") + body).hexdigest().upper()
    return None


def parse_magnet(uri: str) -> tuple[str, dict] | None:
    """(infohash, metadata the link claims) for a magnet URI, or None without a BitTorrent hash."""
    params = parse_qs(urlsplit(uri).query)
    v1 = v2 = None
    for xt in params.get("xt", []):
        if not v1 and (m := _BTIH.fullmatch(xt)):
            h = m.group(1)
            v1 = (h if len(h) == 40 else base64.b32decode(h.upper()).hex()).lower()
        elif not v2 and (m := _BTMH.fullmatch(xt)):
            v2 = m.group(1).lower()
    if not (v1 or v2):
        return None
    meta: dict = {}
    if name := params.get("dn", [""])[0].strip():
        meta["name"] = name[:300]
    if (size := params.get("xl", [""])[0]).isascii() and size.isdigit():
        meta["size"] = int(size)
    if trackers := [t[:200] for t in params.get("tr", [])[:10]]:
        meta["trackers"] = trackers
    return v1 or v2, meta


def magnet_uri(infohash: str, name: str | None = None, trackers: list[str] = ()) -> str:
    """A magnet URI for a stored infohash (40-hex v1, or a 1220… v2 multihash)."""
    urn = "btmh" if len(infohash) == 68 else "btih"
    params = [("dn", name)] if name else []
    params += [("tr", t) for t in trackers]
    return f"magnet:?xt=urn:{urn}:{infohash}" + (f"&{urlencode(params)}" if params else "")


def _looks_like_version(ip: ipaddress.IPv4Address) -> bool:
    """Four-part version numbers (Proxy Goblin 2.5.9.1, (version 1.9.0.187), openresty/1.27.1.2)
    are mostly small parts; only ~0.2% of addresses have three or more octets below 32.
    Also drops 1.1.1.1 / 8.8.8.8-style resolvers, which are noise rather than leads."""
    return sum(octet < 32 for octet in ip.packed) >= 3


def _public_ips(text: str) -> set[str]:
    found = set()
    for candidate in _IPV4.findall(text) + _IPV6.findall(text):
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global and not ip.is_multicast and not _looks_like_version(ip):
            found.add(str(ip))
        elif ip.version == 6 and ip in _GLOBAL_UNICAST_V6 and ip.is_global:
            found.add(str(ip))
    return found


def extract_entities(text: str) -> Entities:
    found: set[tuple[str, str]] = set()
    found |= {("btc", m) for m in _BTC_LEGACY.findall(text) if b58check_valid(m)}
    found |= {("btc", m.lower()) for m in _BTC_BECH32.findall(text) if bech32_valid(m)}
    found |= {("xmr", m) for m in _XMR.findall(text)}
    found |= {("eth", m.lower()) for m in _ETH.findall(text)}
    found |= {
        ("email", m.lower()) for m in _EMAIL.findall(text) if not m.lower().endswith(_IMAGE_SUFFIXES)
    }
    found |= {("telegram", m.lower()) for m in _TELEGRAM.findall(text)}
    found |= {("xmpp", m.lower()) for m in _XMPP.findall(text)}
    found |= {("session", m) for m in _SESSION.findall(text)}
    found |= {("onion", o) for o in extract_onions(text)}
    found |= {("ip", ip) for ip in _public_ips(text)}
    found |= extract_social(text)
    for block in _PGP.findall(text):
        fp = pgp_fingerprint(block)
        if fp:
            found.add(("pgp", fp))
    entities: Entities = {key: {} for key in found}
    for m in _MAGNET.finditer(text):
        if magnet := parse_magnet(m.group(0).rstrip(".,;:!?")):
            entities.setdefault(("magnet", magnet[0]), magnet[1])
    return entities


def _merge(into: Entities, found: Entities) -> None:
    """Add found to into; metadata already in into wins key by key."""
    for key, meta in found.items():
        into[key] = {**meta, **into.get(key, {})}


def extract_page_entities(parsed: ParsedPage, headers: dict[str, str]) -> Entities:
    """Entities in a page's response headers (IPs only), link targets and visible text.
    Metadata from earlier sources wins: a header IP leak is the strongest evidence, and a
    magnet link's anchor text names it better than a bare URI in the text."""
    found: Entities = {}
    for name, value in headers.items():
        _merge(found, {("ip", ip): {"in": f"header:{name.lower()}"} for ip in _public_ips(value)})
    for url, anchor in parsed.hrefs:
        link = extract_entities(url)
        for (kind, _), meta in link.items():
            if kind == "ip":
                meta["in"] = "link"
            elif kind == "magnet" and "name" not in meta and anchor.strip().lower() not in _GENERIC_ANCHORS:
                meta["name"] = anchor.strip()[:300]
        _merge(found, link)
    _merge(found, extract_entities(parsed.text))
    return found
