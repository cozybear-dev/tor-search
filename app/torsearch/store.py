"""Database write helpers shared by the crawler, seeder and web admin."""
import json
from datetime import datetime
from typing import Iterable

from torsearch.blocklist import Blocklist
from torsearch.onion import is_valid_v3, label_of
from torsearch.parse import ParsedPage

TSV_MAX_CHARS = 200_000


def _denul(s: str | None) -> str | None:
    """Postgres text/jsonb reject "\\x00" outright (CharacterNotInRepertoireError /
    UntranslatableCharacterError). Binary-ish text/plain dumps (leaks, pastes) routinely
    contain it, so every string that reaches storage is scrubbed here, at the single
    parse/store boundary (I4).
    """
    return s.replace("\x00", "") if isinstance(s, str) else s


def _denul_json(v):
    """_denul through nested lists/dicts (jsonb rejects \\u0000 as well)."""
    if isinstance(v, dict):
        return {_denul(k): _denul_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_denul_json(x) for x in v]
    return _denul(v)


async def register_onions(conn, items: Iterable[tuple[str, str, str | None]], blocklist: Blocklist) -> int:
    rows: dict[tuple[str, str], str | None] = {}
    for label, source, ref in items:
        label = label.lower()
        if not is_valid_v3(label) or blocklist.address_blocked(label):
            continue
        rows.setdefault((label, source), ref)
    if not rows:
        return 0
    labels = sorted({lbl for lbl, _ in rows})
    async with conn.transaction():
        inserted = await conn.fetch(
            "INSERT INTO onions(address) SELECT unnest($1::text[]) ON CONFLICT (address) DO NOTHING RETURNING id",
            labels,
        )
        ids = await onion_ids(conn, labels)
        await conn.executemany(
            "INSERT INTO onion_sources(onion_id, source, ref_url) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            [(ids[lbl], src, ref) for (lbl, src), ref in sorted(rows.items())],
        )
    return len(inserted)


async def onion_ids(conn, labels: Iterable[str]) -> dict[str, int]:
    labels = list(labels)
    if not labels:
        return {}
    rows = await conn.fetch("SELECT address, id FROM onions WHERE address = ANY($1::text[])", labels)
    return {r["address"]: r["id"] for r in rows}


async def upsert_page(conn, onion_id: int, url: str, depth: int) -> tuple[int, str | None]:
    row = await conn.fetchrow(
        """
        INSERT INTO pages(onion_id, url, depth) VALUES ($1, $2, $3)
        ON CONFLICT (url) DO UPDATE SET depth = LEAST(pages.depth, EXCLUDED.depth)
        RETURNING id, (SELECT content_hash FROM snapshots s WHERE s.id = pages.latest_snapshot_id) AS latest_hash
        """,
        onion_id, url, depth,
    )
    return row["id"], row["latest_hash"]


async def save_snapshot(
    conn, page_id: int, *, status: int | None, headers: dict, parsed: ParsedPage,
    raw_html: bytes | None, content_hash: str, simhash: int, flags: list[str],
) -> int:
    headers = {_denul(k): _denul(v) for k, v in headers.items()}
    meta = {_denul(k): _denul(v) for k, v in parsed.meta.items()}
    title = _denul(parsed.title)
    text = _denul(parsed.text)
    description = meta.get("description") or meta.get("og:description") or ""
    sid = await conn.fetchval(
        """
        INSERT INTO snapshots(page_id, status_code, headers, meta, lang, server, title, body_text,
                              raw_html, content_hash, simhash, flags)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id
        """,
        page_id, status, headers, meta, parsed.lang, (headers.get("server") or "")[:200] or None,
        title, text, raw_html, content_hash, simhash, flags,
    )
    await conn.execute(
        f"""
        UPDATE pages SET latest_snapshot_id = $2, title = $3, last_crawled = now(),
          tsv = setweight(to_tsvector('english', coalesce($3, '')), 'A')
             || setweight(to_tsvector('english', $4), 'B')
             || setweight(to_tsvector('english', left($5, {TSV_MAX_CHARS})), 'C')
        WHERE id = $1
        """,
        page_id, sid, title, description, text,
    )
    return sid


async def touch_page(conn, page_id: int) -> None:
    await conn.execute("UPDATE pages SET last_crawled = now() WHERE id = $1", page_id)


def link_path(url: str, label: str) -> str:
    """links.to_path: url without its http://<label>.onion origin, which the link's to_onion_id
    already gives (frontier._ENTRY puts it back), or the whole url when it's https or on
    another port (009_compact_links.sql)."""
    origin = f"http://{label}.onion"
    return url[len(origin):] if url.startswith(origin + "/") else url


async def replace_links(conn, page_id: int, links: list[tuple[str, str]], ids: dict[str, int]) -> None:
    await conn.execute("DELETE FROM links WHERE from_page_id = $1", page_id)
    rows: dict[str, tuple[int, str, str]] = {}  # one link per URL: links has no key to enforce it
    for url, anchor in links:
        if (lbl := label_of(url)) in ids:
            rows.setdefault(url, (ids[lbl], link_path(url, lbl), anchor))
    if rows:
        # One statement, so the onion_links trigger runs once per page rather than per link.
        to_ids, paths, anchors = (list(col) for col in zip(*rows.values()))
        await conn.execute(
            "INSERT INTO links(from_page_id, to_onion_id, to_path, anchor) "
            "SELECT $1, * FROM unnest($2::bigint[], $3::text[], $4::text[])",
            page_id, to_ids, paths, anchors,
        )


async def save_entities(
    conn, onion_id: int, page_id: int, entities: dict[tuple[str, str], dict], seen_at: datetime | None = None,
) -> None:
    """Record entities seen on a page with each sighting's metadata. seen_at (default now)
    lets a backfill date sightings by the snapshot they came from; last_seen never moves back."""
    if not entities:
        return
    keys = sorted(entities)
    kinds, values = [k for k, _ in keys], [v for _, v in keys]
    metas = [json.dumps(_denul_json(entities[k])) for k in keys]
    await conn.execute(
        "INSERT INTO entities(kind, value) SELECT * FROM unnest($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
        kinds, values,
    )
    await conn.execute(
        """
        INSERT INTO entity_sightings(entity_id, onion_id, page_id, meta, first_seen, last_seen)
        SELECT e.id, $4, $5, t.meta::jsonb, coalesce($6, now()), coalesce($6, now()) FROM entities e
        JOIN unnest($1::text[], $2::text[], $3::text[]) AS t(kind, value, meta) USING (kind, value)
        ON CONFLICT (entity_id, page_id) DO UPDATE
          SET last_seen = GREATEST(entity_sightings.last_seen, EXCLUDED.last_seen), meta = EXCLUDED.meta
        """,
        kinds, values, metas, onion_id, page_id, seen_at,
    )


async def block_onion(conn, onion_id: int, reason: str) -> None:
    async with conn.transaction():
        await conn.execute(
            "UPDATE onions SET blocked = true, block_reason = $2, title = NULL, root_content_hash = NULL, "
            "root_simhash = NULL, favicon_hash = NULL, locked_until = NULL WHERE id = $1",
            onion_id, reason,
        )
        await conn.execute("DELETE FROM pages WHERE onion_id = $1", onion_id)
        # The pages' links cascade after the pages are gone, too late for the links triggers
        # to tell which onion they were on (007_query_performance.sql).
        await conn.execute("DELETE FROM onion_links WHERE from_onion_id = $1", onion_id)
        await conn.execute("DELETE FROM screenshots WHERE onion_id = $1", onion_id)


async def apply_address_blocklist(conn, blocklist: Blocklist) -> int:
    if not blocklist.entries:
        return 0
    rows = await conn.fetch("SELECT id, address FROM onions WHERE NOT blocked")
    hits = [r["id"] for r in rows if blocklist.address_blocked(r["address"])]
    for oid in hits:
        await block_onion(conn, oid, "blocklist")
    return len(hits)


async def apply_content_rules(conn, blocklist: Blocklist) -> int:
    """Block onions whose latest snapshot text matches a 'block' rule. Returns onions blocked."""
    block_rules = [r for r in blocklist.rules if r.action == "block"]
    if not block_rules:
        return 0
    matcher = Blocklist(rules=block_rules)
    to_block: dict[int, int] = {}
    async with conn.transaction():
        async for row in conn.cursor(
            "SELECT p.onion_id, s.title, s.body_text FROM pages p "
            "JOIN snapshots s ON s.id = p.latest_snapshot_id JOIN onions o ON o.id = p.onion_id "
            "WHERE NOT o.blocked"
        ):
            if row["onion_id"] in to_block:
                continue
            hits = matcher.check_content(row["title"] or "", row["body_text"])
            if hits:
                to_block[row["onion_id"]] = hits[0].rule_id
    for oid, rule_id in to_block.items():
        await block_onion(conn, oid, f"rule:{rule_id}")
    return len(to_block)
