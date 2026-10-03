import httpx

from torsearch.blocklist import Blocklist
from torsearch.fetch import Fetcher
from torsearch.hashing import content_hash, simhash64
from torsearch.novelty import mark_first_reach
from torsearch.onion import encode_v3
from torsearch.parse import ParsedPage
from torsearch.store import register_onions, save_snapshot, upsert_page
from torsearch.tor_pool import TorEndpoint, TorPool


def label(n: int) -> str:
    """A deterministic, valid v3 onion label."""
    return encode_v3(bytes([n]) * 32)


def make_fetcher(handler, *, names=("t1",), max_bytes=10_000, used=None) -> Fetcher:
    """Fetcher whose every session is served by httpx.MockTransport(handler)."""
    pool = TorPool([TorEndpoint(n, n, 9050) for n in names])

    def factory(ep, key):
        if used is not None:
            used.append(ep.name)
        return httpx.MockTransport(handler)

    return Fetcher(pool, timeout=5, max_bytes=max_bytes, user_agent="test", transport_factory=factory)


async def onion_id(pool, lbl: str) -> int:
    async with pool.acquire() as c:
        await register_onions(c, [(lbl, "test", None)], Blocklist())
        return await c.fetchval("SELECT id FROM onions WHERE address = $1", lbl)


async def seed_page(pool, lbl, *, path="/", title="T", text="body", depth=0, meta=None, lang="en"):
    oid = await onion_id(pool, lbl)
    async with pool.acquire() as c:
        pid, _ = await upsert_page(c, oid, f"http://{lbl}.onion{path}", depth)
        parsed = ParsedPage(title=title, text=text, meta=meta or {}, lang=lang)
        sid = await save_snapshot(
            c, pid, status=200, headers={"server": "nginx"}, parsed=parsed, raw_html=None,
            content_hash=content_hash(title + "\n" + text), simhash=simhash64(text), flags=[],
        )
    return oid, pid, sid


async def reach(pool, lbl, chash=None, shash=0, *, hours_ago=0):
    """Give lbl a front page with these root hashes (a unique one by default) and mark it first
    reached as the crawler does, hours_ago. Returns its id, first_reached_at and mirror_of."""
    oid = await onion_id(pool, lbl)
    async with pool.acquire() as c:
        await c.execute(
            "UPDATE onions SET root_content_hash = $2, root_simhash = $3 WHERE id = $1",
            oid, chash or f"hash-{lbl}", shash,
        )
        await mark_first_reach(c, oid)
        if hours_ago:
            await c.execute(
                "UPDATE onions SET first_reached_at = now() - make_interval(hours => $2) WHERE id = $1", oid, hours_ago,
            )
        return await c.fetchrow("SELECT id, first_reached_at, mirror_of FROM onions WHERE id = $1", oid)


async def sources_of(pool, source: str) -> set[str]:
    """Onion labels registered under one onion_sources.source."""
    async with pool.acquire() as c:
        return {r["address"] for r in await c.fetch(
            "SELECT o.address FROM onion_sources s JOIN onions o ON o.id = s.onion_id WHERE s.source = $1", source,
        )}
