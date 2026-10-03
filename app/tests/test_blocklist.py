import hashlib

from helpers import label
from torsearch.blocklist import Blocklist, Rule, load_blocklist, parse_entry
from torsearch.cache import TTLCache

A = label(1)
B = label(2)


def test_parse_entry_recognises_formats():
    assert parse_entry(f"{A}\n") == (A, "addr")
    assert parse_entry(f"http://www.{A.upper()}.onion/path # comment") == (A, "addr")
    md5 = hashlib.md5(f"{B}.onion".encode()).hexdigest()
    assert parse_entry(md5.upper()) == (md5, "md5")
    sha = hashlib.sha256(b"x").hexdigest()
    assert parse_entry(sha) == (sha, "sha256")
    assert parse_entry("# comment") is None
    assert parse_entry("") is None
    assert parse_entry("garbage") is None


def test_address_blocked_by_address_md5_or_sha256():
    md5_full = hashlib.md5(f"{B}.onion".encode()).hexdigest()
    bl = Blocklist({(A, "addr"), (md5_full, "md5")})
    assert bl.address_blocked(A)
    assert bl.address_blocked(B)
    assert not bl.address_blocked(label(3))
    sha_bare = hashlib.sha256(label(3).encode()).hexdigest()
    assert Blocklist({(sha_bare, "sha256")}).address_blocked(label(3))


def test_empty_blocklist_blocks_nothing():
    bl = Blocklist()
    assert bl.empty
    assert not bl.address_blocked(A)
    assert bl.check_content("anything", "at all") == []


def test_check_content_keyword_uses_word_boundaries_and_regex_rules():
    bl = Blocklist(rules=[
        Rule(1, "keyword", "gun", "flag"),
        Rule(2, "regex", r"bad\s+stuff", "block"),
        Rule(3, "regex", "([unclosed", "block"),  # invalid regex: ignored, not raised
    ])
    assert bl.check_content("", "it has begun") == []
    assert [h.rule_id for h in bl.check_content("Gun shop", "")] == [1]
    hits = bl.check_content("t", "some BAD   stuff here")
    assert [(h.rule_id, h.action) for h in hits] == [(2, "block")]


async def test_load_blocklist_from_db(db):
    async with db.acquire() as c:
        await c.execute("INSERT INTO blocklist_entries(value, algo) VALUES ($1, 'addr')", A)
        await c.execute("INSERT INTO blocklist_rules(kind, pattern, action) VALUES ('keyword', 'foo', 'flag')")
        bl = await load_blocklist(c)
    assert bl.address_blocked(A)
    assert [h.pattern for h in bl.check_content("foo", "")] == ["foo"]


async def test_ttl_cache_reloads_after_ttl_and_on_invalidate():
    now = [0.0]
    calls = []

    async def loader():
        calls.append(1)
        return len(calls)

    cache = TTLCache(loader, ttl=10, clock=lambda: now[0])
    assert await cache.get() == 1
    assert await cache.get() == 1
    now[0] = 11
    assert await cache.get() == 2
    cache.invalidate()
    assert await cache.get() == 3
