import base64
import hashlib
import re

import mmh3

NEAR_DUP_DISTANCE = 6
_TOKEN = re.compile(r"\w+", re.UNICODE)
_MASK64 = (1 << 64) - 1
_MAX_TOKENS = 20_000


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


# content_hash of a page with no title and no text: matches every other empty page, so it
# never makes two onions mirrors of each other.
EMPTY_PAGE_HASH = content_hash("\n")


def _signed64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


def simhash64(text: str) -> int:
    tokens = [t.lower() for t in _TOKEN.findall(text)[:_MAX_TOKENS]]
    if not tokens:
        return 0
    shingles = [" ".join(tokens[i:i + 3]) for i in range(max(1, len(tokens) - 2))]
    weights = [0] * 64
    for sh in shingles:
        h = int.from_bytes(hashlib.blake2b(sh.encode(), digest_size=8).digest(), "big")
        for i in range(64):
            weights[i] += 1 if (h >> i) & 1 else -1
    value = 0
    for i, w in enumerate(weights):
        if w > 0:
            value |= 1 << i
    return _signed64(value)


def hamming(a: int, b: int) -> int:
    return ((a ^ b) & _MASK64).bit_count()


def favicon_hash(data: bytes) -> int:
    return mmh3.hash(base64.encodebytes(data))
