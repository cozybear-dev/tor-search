from dataclasses import dataclass, field

import zstandard

from torsearch.blocklist import Blocklist
from torsearch.entities import extract_page_entities
from torsearch.fetch import FetchResult
from torsearch.hashing import content_hash, simhash64
from torsearch.novelty import mark_first_reach
from torsearch.onion import extract_onions, label_of
from torsearch.parse import ParsedPage, parse_html, parse_text
from torsearch.store import (
    block_onion, onion_ids, register_onions, replace_links, save_entities, save_snapshot,
    touch_page, upsert_page,
)
from torsearch.watchlists import Watchlist, evaluate

_ZSTD = zstandard.ZstdCompressor(level=10)


@dataclass
class OnionCtx:
    id: int
    label: str
    is_hub: bool


@dataclass
class PageOutcome:
    internal_links: list[str] = field(default_factory=list)
    blocked: bool = False
    changed: bool = False
    snapshot_id: int | None = None
    favicon_url: str | None = None


def parse_result(res: FetchResult) -> tuple[str, ParsedPage]:
    body = res.text()
    return body, parse_text(body) if res.content_type == "text/plain" else parse_html(body, res.final_url)


def text_onions(parsed: ParsedPage, own: str) -> set[str]:
    """Onions a page links to or mentions in its visible text."""
    return ({label_of(u) for u, _ in parsed.links} | extract_onions(parsed.text)) - {own, None}


def markup_onions(body: str, headers: dict, found: set[str], own: str) -> set[str]:
    """Onions in a page's raw markup or response headers that links and visible text
    (found) missed: <script> blocks, comments, src/action/data attributes, CSP headers."""
    return (extract_onions(body) | extract_onions(" ".join(headers.values()))) - found - {own}


async def process_page(
    conn, onion: OnionCtx, url: str, depth: int, res: FetchResult, *,
    blocklist: Blocklist, watchlists: list[Watchlist], store_raw_html: bool, hub_threshold: int,
) -> PageOutcome:
    body, parsed = parse_result(res)

    hits = blocklist.check_content(parsed.title, parsed.text)
    block = next((h for h in hits if h.action == "block"), None)
    if block is not None:
        await block_onion(conn, onion.id, f"rule:{block.rule_id}")
        return PageOutcome(blocked=True)
    flags = [f"rule:{h.rule_id}" for h in hits]

    internal = [u for u, _ in parsed.links if label_of(u) == onion.label]
    external = [(u, a) for u, a in parsed.links if label_of(u) != onion.label]
    other_labels = text_onions(parsed, onion.label)
    hidden_labels = markup_onions(body, res.headers, other_labels, onion.label)

    chash = content_hash(parsed.title + "\n" + parsed.text)
    shash = simhash64(parsed.text)
    outcome = PageOutcome(internal_links=internal, favicon_url=parsed.favicon_url if depth == 0 else None)

    async with conn.transaction():
        await register_onions(
            conn,
            [(lbl, f"crawl:{onion.label}", url) for lbl in other_labels]
            + [(lbl, f"markup:{onion.label}", url) for lbl in hidden_labels],
            blocklist,
        )
        page_id, latest_hash = await upsert_page(conn, onion.id, url, depth)
        if chash == latest_hash:
            await touch_page(conn, page_id)
        else:
            sid = await save_snapshot(
                conn, page_id, status=res.status, headers=res.headers, parsed=parsed,
                raw_html=_ZSTD.compress(res.body) if store_raw_html else None,
                content_hash=chash, simhash=shash, flags=flags,
            )
            await replace_links(conn, page_id, external, await onion_ids(conn, other_labels))
            entities = {
                k: m for k, m in extract_page_entities(parsed, res.headers).items() if k != ("onion", onion.label)
            }
            await save_entities(conn, onion.id, page_id, entities)
            await evaluate(conn, sid, parsed.title + "\n" + parsed.text, watchlists)
            outcome.changed = True
            outcome.snapshot_id = sid
        if depth == 0:
            await conn.execute(
                "UPDATE onions SET title = $2, root_content_hash = $3, root_simhash = $4, "
                "is_hub = is_hub OR $5 WHERE id = $1",
                onion.id, parsed.title or None, chash, shash, len(other_labels) >= hub_threshold,
            )
            await mark_first_reach(conn, onion.id)
    return outcome
