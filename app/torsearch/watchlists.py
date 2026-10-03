import re
from dataclasses import dataclass

FTS_MAX_CHARS = 200_000


@dataclass(frozen=True)
class Watchlist:
    id: int
    name: str
    kind: str      # keyword | regex | fts
    pattern: str


def match_local(watchlists: list[Watchlist], text: str) -> list[int]:
    lowered = text.lower()
    ids = []
    for w in watchlists:
        if w.kind == "keyword" and w.pattern.lower() in lowered:
            ids.append(w.id)
        elif w.kind == "regex":
            try:
                if re.search(w.pattern, text, re.IGNORECASE):
                    ids.append(w.id)
            except re.error:
                continue
    return ids


async def evaluate(conn, snapshot_id: int, text: str, watchlists: list[Watchlist]) -> list[int]:
    ids = set(match_local(watchlists, text))
    fts = [w for w in watchlists if w.kind == "fts"]
    if fts:
        rows = await conn.fetch(
            f"""
            SELECT w.id FROM unnest($1::int[], $2::text[]) AS w(id, q)
            WHERE to_tsvector('english', left($3, {FTS_MAX_CHARS})) @@ websearch_to_tsquery('english', w.q)
            """,
            [w.id for w in fts], [w.pattern for w in fts], text,
        )
        ids |= {r["id"] for r in rows}
    if ids:
        await conn.executemany(
            "INSERT INTO alerts(watchlist_id, snapshot_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            [(i, snapshot_id) for i in sorted(ids)],
        )
    return sorted(ids)


async def load_watchlists(conn) -> list[Watchlist]:
    rows = await conn.fetch("SELECT id, name, kind, pattern FROM watchlists WHERE enabled ORDER BY id")
    return [Watchlist(r["id"], r["name"], r["kind"], r["pattern"]) for r in rows]
