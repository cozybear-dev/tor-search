"""Read-side SQL for the web UI."""
import difflib
import html
import re
from contextlib import asynccontextmanager
from datetime import timedelta

import asyncpg
from markupsafe import Markup

from torsearch.hashing import EMPTY_PAGE_HASH, NEAR_DUP_DISTANCE
from torsearch.screenshot.queue import MAX_ATTEMPTS as SCREENSHOT_MAX_ATTEMPTS
from torsearch.screenshot.queue import SKIPPED as SCREENSHOT_SKIPPED

PAGE_SIZE = 20
COUNT_CAP = 1000  # a word search's result count reads "1000+" beyond this
_HL_START, _HL_STOP = "[[[", "]]]"

_COMMON_FILTERS = """
  NOT o.blocked
  AND ($2::bool IS NOT TRUE OR o.status = 'up')
  AND ($3::text IS NULL OR s.lang LIKE $3 || '%')
  AND ($4::text IS NULL OR EXISTS (
        SELECT 1 FROM entity_sightings es JOIN entities e ON e.id = es.entity_id
        WHERE es.page_id = p.id AND e.kind = $4))
"""

# Ranking detoasts each match's tsvector (~20 kB), and a common word matches most of the
# index, so ranking every match reads nearly all of it. Only the RANK_CANDIDATES matches on
# the most reliable onions (online first) are ranked. Queries with fewer matches rank
# exactly as before. Must cover the deepest reachable page (50 pages of PAGE_SIZE) and
# COUNT_CAP, which is counted from the candidates.
RANK_CANDIDATES = 2000

# Finding the candidates among all matches read every match's row for its onion: most of
# the pages table for a common word. They are looked for first among the SEARCH_TIERS best
# onions (with any tied with the last of them), where the text and onion indexes intersect
# before any row is read. A tier holding RANK_CANDIDATES matches holds exactly the ones all
# matches would give; a rarer word falls through to the next tier, and at last to all onions.
SEARCH_TIERS = (50, 400, 3200)

# The (online, reliability) of the SEARCH_TIERS-th best onions, where they exist: a tier is
# every onion ranked at or above its cutoff (onions_rank_idx).
_TIER_CUTOFFS = """
SELECT up, reliability FROM (
  SELECT status = 'up' AS up, reliability,
         row_number() OVER (ORDER BY status = 'up' DESC, reliability DESC) AS n
  FROM onions WHERE NOT blocked AND ($1::bool IS NOT TRUE OR status = 'up')
  ORDER BY status = 'up' DESC, reliability DESC LIMIT $2
) t WHERE n = ANY ($3::int[]) ORDER BY n
"""


def _candidates_sql(tiered: bool) -> str:
    """Matches on eligible onions, best onions first, up to RANK_CANDIDATES.

    $1 = query, $2-$4 = common filters, $5 = RANK_CANDIDATES, tiered: $6/$7 = tier cutoff.
    Same filters as _COMMON_FILTERS, but without joining snapshots per match (a page has a
    snapshot iff latest_snapshot_id is set). `q` is MATERIALIZED so the planner can't tell
    how common its words are: sure that a word matched most pages, it filtered each tier
    page's tsvector (a TOAST read it doesn't cost) instead of intersecting the two indexes,
    and one search read a gigabyte. `eligible` is MATERIALIZED so matches hash-join against
    it instead of probing onions once per match.
    """
    tier = "AND ((status = 'up'), reliability) >= ($6::bool, $7::real)" if tiered else ""
    in_tier = "AND p.onion_id = ANY (ARRAY(SELECT id FROM eligible))" if tiered else ""
    return f"""
WITH q AS MATERIALIZED (SELECT websearch_to_tsquery('english', $1) AS query),
eligible AS MATERIALIZED (
  SELECT id, reliability, status FROM onions
  WHERE NOT blocked AND ($2::bool IS NOT TRUE OR status = 'up') {tier}
)
SELECT p.id
FROM pages p
JOIN eligible o ON o.id = p.onion_id
CROSS JOIN q
WHERE p.tsv @@ q.query {in_tier} AND p.latest_snapshot_id IS NOT NULL
  AND ($3::text IS NULL OR EXISTS (
        SELECT 1 FROM snapshots s WHERE s.id = p.latest_snapshot_id AND s.lang LIKE $3 || '%'))
  AND ($4::text IS NULL OR EXISTS (
        SELECT 1 FROM entity_sightings es JOIN entities e ON e.id = es.entity_id
        WHERE es.page_id = p.id AND e.kind = $4))
ORDER BY (o.status = 'up') DESC, o.reliability DESC, p.id
LIMIT $5
"""


_CANDIDATES_IN_TIER = _candidates_sql(tiered=True)
_CANDIDATES = _candidates_sql(tiered=False)

# $1 = query, $2 = candidate page ids.
_RANK = """
WITH q AS (SELECT websearch_to_tsquery('english', $1) AS query)
SELECT p.id
FROM pages p
JOIN onions o ON o.id = p.onion_id
CROSS JOIN q
WHERE p.id = ANY ($2::bigint[])
ORDER BY ts_rank_cd(p.tsv, q.query) * (0.5 + o.reliability)
           * CASE WHEN o.status = 'up' THEN 1.2 ELSE 1 END DESC, p.id
"""

# $1 = query, $2 = the page ids to show, in order. substr() decompresses only the start of
# a long body, where left() decompresses all of it.
_RESULTS = """
WITH q AS (SELECT websearch_to_tsquery('english', $1) AS query)
SELECT p.id AS page_id, p.url, p.title, o.address, o.status, o.reliability, o.last_seen_up,
       ts_headline('english', substr(s.body_text, 1, 50000), q.query,
                   'StartSel="[[[", StopSel="]]]", MaxFragments=2, MaxWords=30, MinWords=12') AS snippet
FROM unnest($2::bigint[]) WITH ORDINALITY AS h(id, n)
JOIN pages p ON p.id = h.id
JOIN onions o ON o.id = p.onion_id
JOIN snapshots s ON s.id = p.latest_snapshot_id
CROSS JOIN q
WHERE NOT o.blocked
ORDER BY h.n
"""


def render_snippet(raw: str | None) -> Markup:
    escaped = html.escape(raw or "")
    return Markup(escaped.replace(_HL_START, "<mark>").replace(_HL_STOP, "</mark>"))


async def _candidates(conn, q: str, online_only, lang, entity_kind) -> list[int]:
    args = (q, online_only, lang, entity_kind, RANK_CANDIDATES)
    cutoffs = await conn.fetch(_TIER_CUTOFFS, online_only, max(SEARCH_TIERS), list(SEARCH_TIERS))
    for cutoff in dict.fromkeys(tuple(c) for c in cutoffs):  # tied cutoffs make the same tier
        ids = [r["id"] for r in await conn.fetch(_CANDIDATES_IN_TIER, *args, *cutoff)]
        if len(ids) >= RANK_CANDIDATES:
            return ids
    return [r["id"] for r in await conn.fetch(_CANDIDATES, *args)]


async def search(conn, q: str, *, online_only=False, lang=None, entity_kind=None, limit=PAGE_SIZE, offset=0,
                 cache=None) -> tuple[list[dict], bool, int]:
    """(results, has_next, matches up to COUNT_CAP) for one page of a word search.

    The ranked candidates are kept in `cache` (an ExpiringLRU) by query and filters, so
    turning a page only fetches that page's rows.
    """
    key = (q, online_only, lang, entity_kind)
    ranked = cache.get(key) if cache is not None else None
    async with _search_timeout(conn):
        if ranked is None:
            ids = await _candidates(conn, q, online_only, lang, entity_kind)
            ranked = [r["id"] for r in await conn.fetch(_RANK, q, ids)] if ids else []
            if cache is not None:
                cache.put(key, ranked)
        shown = ranked[offset:offset + limit]
        rows = await conn.fetch(_RESULTS, q, shown) if shown else []
    results = [dict(r) | {"snippet_html": render_snippet(r["snippet"])} for r in rows]
    return results, len(ranked) > offset + limit, min(len(ranked), COUNT_CAP)


MIN_CONTAINS_CHARS = 3  # trigram indexes need 3 characters to narrow anything down
SEARCH_TIMEOUT_MS = 20_000
_EXCERPT_BEFORE, _EXCERPT_LEN = 150, 400

# $1 = ILIKE pattern, $2-$4 = common filters, $5/$6 = limit/offset, $7 = raw query text.
_CONTAINS_FROM = f"""
FROM snapshots s
JOIN pages p ON p.latest_snapshot_id = s.id
JOIN onions o ON o.id = p.onion_id
WHERE (s.title ILIKE $1 OR s.body_text ILIKE $1) AND {_COMMON_FILTERS}
"""

_CONTAINS_SEARCH = f"""
WITH hits AS (
  SELECT p.id, s.id AS snapshot_id
  {_CONTAINS_FROM}
  ORDER BY (o.status = 'up') DESC, o.reliability DESC, p.last_crawled DESC NULLS LAST, p.id
  LIMIT $5 OFFSET $6
), located AS (
  SELECT h.id, h.snapshot_id, strpos(lower(s.body_text), lower($7)) AS pos, length(s.body_text) AS body_len
  FROM hits h JOIN snapshots s ON s.id = h.snapshot_id
)
SELECT p.id AS page_id, p.url, p.title, o.address, o.status, o.reliability, o.last_seen_up,
       greatest(1, l.pos - {_EXCERPT_BEFORE}) AS excerpt_start, l.body_len,
       substr(s.body_text, greatest(1, l.pos - {_EXCERPT_BEFORE}), {_EXCERPT_LEN}) AS excerpt
FROM located l
JOIN pages p ON p.id = l.id
JOIN onions o ON o.id = p.onion_id
JOIN snapshots s ON s.id = l.snapshot_id
ORDER BY (o.status = 'up') DESC, o.reliability DESC, p.last_crawled DESC NULLS LAST, p.id
"""


class SearchTimeout(Exception):
    pass


@asynccontextmanager
async def _search_timeout(conn):
    """Run the search statements inside, raising SearchTimeout once one takes over
    SEARCH_TIMEOUT_MS. A query otherwise keeps running (and reading disk) long after the
    browser has given up on it."""
    try:
        async with conn.transaction():
            await conn.execute(f"SET LOCAL statement_timeout = {SEARCH_TIMEOUT_MS}")
            yield
    except asyncpg.QueryCanceledError as exc:
        raise SearchTimeout from exc


def like_pattern(q: str) -> str:
    """ILIKE pattern matching q literally anywhere (backslash is ILIKE's default escape)."""
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def highlight_contains(text: str, q: str) -> Markup:
    parts = re.split(f"({re.escape(q)})", text, flags=re.IGNORECASE)
    return Markup("".join(
        f"<mark>{html.escape(part)}</mark>" if i % 2 else html.escape(part) for i, part in enumerate(parts)
    ))


async def search_contains(conn, q: str, *, online_only=False, lang=None, entity_kind=None,
                          limit=PAGE_SIZE, offset=0) -> tuple[list[dict], bool]:
    """Literal case-insensitive substring search. Returns (results, has_next).

    No total count: counting re-checks every candidate page's full text, which doubles
    the cost of mid-frequency fragments.
    """
    pattern = like_pattern(q)
    async with _search_timeout(conn):
        rows = await conn.fetch(_CONTAINS_SEARCH, pattern, online_only, lang, entity_kind, limit + 1, offset, q)
    results = []
    for r in rows[:limit]:
        excerpt = r["excerpt"] or ""
        snippet = highlight_contains(excerpt, q)
        if r["excerpt_start"] > 1:
            snippet = Markup("…") + snippet
        if r["excerpt_start"] - 1 + len(excerpt) < (r["body_len"] or 0):
            snippet = snippet + Markup("…")
        results.append(dict(r) | {"snippet_html": snippet})
    return results, len(rows) > limit


# Counting a table of a million rows or more meant scanning an index that size on every
# visit to the home page; above ESTIMATE_ABOVE rows, the planner's estimate (kept current by
# autovacuum) is shown instead.
ESTIMATE_ABOVE = 100_000
_ESTIMATED = ("pages", "snapshots", "entities")


def _count_or_estimate(table: str) -> str:
    return (f"(SELECT CASE WHEN c.reltuples >= {ESTIMATE_ABOVE} THEN c.reltuples::bigint "
            f"ELSE (SELECT count(*) FROM {table}) END FROM pg_class c WHERE c.oid = '{table}'::regclass) AS {table}")


_STATS = f"""
SELECT count(*) FILTER (WHERE NOT blocked) AS onions,
       count(*) FILTER (WHERE NOT blocked AND status = 'up') AS up,
       count(*) FILTER (WHERE NOT blocked AND status = 'down') AS down,
       count(*) FILTER (WHERE NOT blocked AND status = 'dead') AS dead,
       count(*) FILTER (WHERE blocked) AS blocked,
       {", ".join(_count_or_estimate(t) for t in _ESTIMATED)},
       count(*) FILTER (WHERE first_seen > now() - interval '24 hours') AS new_24h,
       (SELECT count(*) FROM probes WHERE ts > now() - interval '24 hours') AS probes_24h
FROM onions
"""


async def stats(conn) -> dict:
    """Index-wide counts; `approx` names those that are estimates."""
    row = dict(await conn.fetchrow(_STATS))
    return row | {"approx": {t for t in _ESTIMATED if row[t] >= ESTIMATE_ABOVE}}


async def seed_runs(conn):
    return await conn.fetch("SELECT source, last_run, found, error FROM seed_runs ORDER BY source")


# Provenance written by the crawler itself: links and text (crawl:), page markup and
# headers (markup:), and cross-onion redirects (redirect:).
def _crawl_derived(alias: str) -> str:
    return f"({alias}.source LIKE 'crawl:%' OR {alias}.source LIKE 'markup:%' OR {alias}.source LIKE 'redirect:%')"


# Crawl-derived rows are nearly all of onion_sources, so seed-source rows are read through
# the partial onion_sources_seed_idx (005_seed_source_index.sql), whose predicate the
# NOT {_crawl_derived("s")} filter must match. The filter doesn't change the result: a
# crawl-derived row is its own match in the NOT EXISTS.
_SEED_YIELD = f"""
WITH only_here AS (
  SELECT s.source, count(*) AS n, count(*) FILTER (WHERE o.last_seen_up IS NOT NULL) AS up
  FROM onion_sources s JOIN onions o ON o.id = s.onion_id
  WHERE NOT {_crawl_derived("s")}
    AND NOT EXISTS (SELECT 1 FROM onion_sources c WHERE c.onion_id = s.onion_id AND {_crawl_derived("c")})
  GROUP BY s.source
)
SELECT r.source, r.last_run, r.found, r.error,
       coalesce(h.n, 0) AS only_here, coalesce(h.up, 0) AS only_here_up
FROM seed_runs r LEFT JOIN only_here h USING (source)
ORDER BY r.source
"""


async def seed_runs_with_yield(conn):
    """seed_runs plus, per source, the onions no crawl-derived source has reached (only_here)
    and how many of those were ever up (only_here_up): what would be lost without it."""
    return await conn.fetch(_SEED_YIELD)


ONION_SORTS = {
    "reliability": "reliability DESC",
    "first_seen": "first_seen DESC",
    "last_seen": "last_seen_up DESC NULLS LAST",
    "sources": "source_count DESC",
}


def uptime_class(ratio: float | None) -> str:
    if ratio is None:
        return "none"
    if ratio >= 0.95:
        return "good"
    if ratio >= 0.5:
        return "mid"
    return "bad"


async def list_onions(conn, status: str | None, sort: str, *, offset: int = 0, limit: int = 50):
    order = ONION_SORTS.get(sort, ONION_SORTS["reliability"])
    rows = await conn.fetch(
        f"""
        SELECT address, title, status, reliability, source_count, first_seen, last_seen_up, is_hub
        FROM onions WHERE NOT blocked AND ($1::text IS NULL OR status = $1)
        ORDER BY {order}, id LIMIT $2 OFFSET $3
        """,
        status, limit + 1, offset,
    )
    return rows[:limit], len(rows) > limit


NEW_WINDOWS = {24: "24 hours", 72: "3 days", 168: "7 days"}
NEW_PAGE_SIZE = 60
_EXCERPT_CHARS = 300

# The New tab: onions first reached within the window whose front page matched none reached
# before them (mirror_of IS NULL, decided by torsearch/novelty.py). Later addresses of the
# same site point at it, so they are counted on its card instead of listed.
_NEW_ONIONS = f"""
SELECT o.id, o.address, o.title, o.status, o.first_seen, o.first_reached_at,
       o.first_reached_at - o.first_seen > interval '1 hour' AS found_earlier,
       (SELECT count(*) FROM onions m WHERE m.mirror_of = o.id AND NOT m.blocked) AS mirrors,
       src.source, root.lang, left(root.body_text, {_EXCERPT_CHARS}) AS excerpt,
       length(root.body_text) > {_EXCERPT_CHARS} AS truncated,
       sh.thumb IS NOT NULL AS has_shot, sh.error AS shot_error, coalesce(sh.attempts, 0) AS shot_attempts
FROM onions o
LEFT JOIN LATERAL (
  SELECT source FROM onion_sources WHERE onion_id = o.id ORDER BY first_seen, source LIMIT 1
) src ON true
LEFT JOIN LATERAL (
  SELECT s.lang, s.body_text FROM pages p JOIN snapshots s ON s.id = p.latest_snapshot_id
  WHERE p.onion_id = o.id ORDER BY p.depth, p.id LIMIT 1
) root ON true
LEFT JOIN screenshots sh ON sh.onion_id = o.id
WHERE o.first_reached_at > now() - make_interval(hours => $1) AND o.mirror_of IS NULL AND NOT o.blocked
ORDER BY o.first_reached_at DESC, o.id DESC
LIMIT $2 OFFSET $3
"""

# Onions reached within the window that are new addresses of a site reached before it
# (known_mirrors) or within it (new_mirrors), and onions discovered in it but never reached.
_NEW_SUMMARY = """
SELECT count(*) FILTER (WHERE o.mirror_of IS NULL) AS new_sites,
       count(*) FILTER (WHERE t.first_reached_at <= now() - make_interval(hours => $1)) AS known_mirrors,
       count(*) FILTER (WHERE t.first_reached_at > now() - make_interval(hours => $1)) AS new_mirrors,
       (SELECT count(*) FROM onions u
        WHERE u.first_seen > now() - make_interval(hours => $1) AND u.first_reached_at IS NULL
          AND NOT u.blocked) AS unreached
FROM onions o LEFT JOIN onions t ON t.id = o.mirror_of
WHERE o.first_reached_at > now() - make_interval(hours => $1) AND NOT o.blocked
"""

_FOUND_VIA = {"crawl": "linked from", "markup": "in the markup of", "redirect": "redirected from"}


def found_via(source: str | None) -> dict | None:
    """How an onion was first found: another onion the crawl found it on, or a seed source."""
    if not source:
        return None
    kind, _, onion = source.partition(":")
    if kind in _FOUND_VIA and onion:
        return {"verb": _FOUND_VIA[kind], "onion": onion}
    return {"verb": "listed by", "source": source}


def screenshot_state(row) -> str:
    if row["has_shot"]:
        return "ready"
    if row["shot_error"] == SCREENSHOT_SKIPPED:
        return "skipped"
    if row["shot_error"] and row["shot_attempts"] >= SCREENSHOT_MAX_ATTEMPTS:
        return "failed"
    return "pending"


async def new_onions(conn, hours: int, *, offset: int = 0, limit: int = NEW_PAGE_SIZE):
    rows = await conn.fetch(_NEW_ONIONS, hours, limit + 1, offset)
    cards = [dict(r) | {"via": found_via(r["source"]), "shot": screenshot_state(r)} for r in rows[:limit]]
    return cards, len(rows) > limit


async def new_onion_summary(conn, hours: int) -> dict:
    return dict(await conn.fetchrow(_NEW_SUMMARY, hours))


async def screenshot(conn, address: str, *, thumb: bool) -> bytes | None:
    return await conn.fetchval(
        f"SELECT s.{'thumb' if thumb else 'image'} FROM screenshots s JOIN onions o ON o.id = s.onion_id "
        "WHERE o.address = $1 AND NOT o.blocked",
        address,
    )


async def find_mirrors(conn, onion) -> list:
    return await conn.fetch(
        """
        SELECT address, title, status,
               coalesce(root_content_hash = $2, false) AS same_content,
               coalesce(favicon_hash = $3, false) AS same_favicon,
               CASE WHEN $4::bigint IS NOT NULL AND $4::bigint <> 0 AND root_simhash IS NOT NULL AND root_simhash <> 0
                    THEN bit_count((root_simhash # $4::bigint)::bit(64)) END AS distance
        FROM onions
        WHERE id <> $1 AND NOT blocked AND (
              root_content_hash = $2 OR favicon_hash = $3
              OR ($4::bigint IS NOT NULL AND $4::bigint <> 0 AND root_simhash IS NOT NULL AND root_simhash <> 0
                  AND bit_count((root_simhash # $4::bigint)::bit(64)) <= $5))
        ORDER BY same_content DESC, distance NULLS LAST
        LIMIT 50
        """,
        onion["id"], onion["root_content_hash"], onion["favicon_hash"], onion["root_simhash"], NEAR_DUP_DISTANCE,
    )


async def onion_detail(conn, address: str) -> dict | None:
    o = await conn.fetchrow("SELECT * FROM onions WHERE address = $1", address)
    if o is None:
        return None
    oid = o["id"]
    daily = {
        r["day"]: r for r in await conn.fetch(
            "SELECT day, checks, ok FROM uptime_daily WHERE onion_id = $1 AND day > current_date - 90", oid
        )
    }
    today = await conn.fetchval("SELECT current_date")
    heatmap = []
    for back in range(89, -1, -1):
        day = today - timedelta(days=back)
        r = daily.get(day)
        ratio = r["ok"] / r["checks"] if r and r["checks"] else None
        heatmap.append({"day": day, "ratio": ratio, "cls": uptime_class(ratio)})
    root = await conn.fetchrow(
        "SELECT s.meta, s.headers FROM pages p JOIN snapshots s ON s.id = p.latest_snapshot_id "
        "WHERE p.onion_id = $1 ORDER BY p.depth, p.id LIMIT 1", oid,
    )
    return {
        "o": o,
        "heatmap": heatmap,
        "meta": root["meta"] if root else {},
        "headers": root["headers"] if root else {},
        "pages": await conn.fetch(
            "SELECT p.id, p.url, p.title, p.depth, p.last_crawled, "
            "(SELECT count(*) FROM snapshots s WHERE s.page_id = p.id) AS versions "
            "FROM pages p WHERE p.onion_id = $1 ORDER BY p.depth, p.url LIMIT 200", oid,
        ),
        "sources": await conn.fetch(
            "SELECT source, ref_url, first_seen FROM onion_sources WHERE onion_id = $1 ORDER BY first_seen LIMIT 100", oid
        ),
        "probes": await conn.fetch(
            "SELECT ts, ok, status_code, latency_ms, error, socks_error, tor_instance FROM probes "
            "WHERE onion_id = $1 ORDER BY ts DESC LIMIT 20", oid,
        ),
        # Onions per entity are counted once per listed entity: joining every sighting here to
        # every sighting of its entity multiplied into millions of rows on entity-heavy onions.
        "entities": await conn.fetch(
            """
            SELECT t.*, (SELECT count(DISTINCT es.onion_id) FROM entity_sightings es WHERE es.entity_id = t.id) AS onions
            FROM (
              SELECT e.id, e.kind, e.value, m.name
              FROM (SELECT entity_id, (array_agg(meta->>'name') FILTER (WHERE meta ? 'name'))[1] AS name
                    FROM entity_sightings WHERE onion_id = $1 GROUP BY entity_id) m
              JOIN entities e ON e.id = m.entity_id
              ORDER BY e.kind, e.value LIMIT 500
            ) t
            ORDER BY t.kind, t.value
            """, oid,
        ),
        # Links per pair of onions (onion_links, kept by triggers on links): grouping a popular
        # onion's links by linking onion read tens of thousands of scattered link rows.
        "inbound": await conn.fetch(
            "SELECT o.address, o.title FROM onion_links k JOIN onions o ON o.id = k.from_onion_id "
            "WHERE k.to_onion_id = $1 AND k.n > 0 AND NOT o.blocked ORDER BY k.n DESC, o.address LIMIT 100", oid,
        ),
        "outbound": await conn.fetch(
            "SELECT o.address, o.title, o.status, k.n FROM onion_links k JOIN onions o ON o.id = k.to_onion_id "
            "WHERE k.from_onion_id = $1 AND k.n > 0 AND NOT o.blocked ORDER BY k.n DESC, o.address LIMIT 100", oid,
        ),
        "mirrors": await find_mirrors(conn, o),
    }


async def page_history(conn, page_id: int):
    page = await conn.fetchrow(
        "SELECT p.id, p.url, p.title, o.address FROM pages p JOIN onions o ON o.id = p.onion_id "
        "WHERE p.id = $1 AND NOT o.blocked", page_id,
    )
    if page is None:
        return None, []
    snapshots = await conn.fetch(
        "SELECT id, fetched_at, status_code, title, length(body_text) AS size, flags FROM snapshots "
        "WHERE page_id = $1 ORDER BY fetched_at DESC, id DESC LIMIT 200", page_id,
    )
    return page, snapshots


async def get_snapshot(conn, snapshot_id: int):
    return await conn.fetchrow(
        """
        SELECT s.id, s.page_id, s.fetched_at, s.status_code, s.headers, s.meta, s.lang, s.server, s.title,
               s.body_text, s.content_hash, s.flags, p.url, o.address
        FROM snapshots s JOIN pages p ON p.id = s.page_id JOIN onions o ON o.id = p.onion_id
        WHERE s.id = $1 AND NOT o.blocked
        """,
        snapshot_id,
    )


def diff_lines(a: str, b: str) -> list[tuple[str, str]]:
    out = []
    for line in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=3):
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("@@"):
            cls = "hunk"
        elif line.startswith("+"):
            cls = "add"
        elif line.startswith("-"):
            cls = "del"
        else:
            cls = "ctx"
        out.append((cls, line))
    return out


WATCHLIST_KINDS = ("keyword", "regex", "fts")


async def list_entities(conn, kind: str | None, q: str | None, limit: int = 200):
    """Entities by the onions they were seen on, from entity_stats (refreshed by the monitor)."""
    return await conn.fetch(
        """
        SELECT e.id, e.kind, e.value, st.onions, st.last_seen, st.name
        FROM entity_stats st JOIN entities e ON e.id = st.id
        WHERE ($1::text IS NULL OR st.kind = $1) AND ($2::text IS NULL OR e.value ILIKE '%' || $2 || '%')
        ORDER BY st.onions DESC, st.last_seen DESC, st.id LIMIT $3
        """,
        kind, q, limit,
    )


async def entity_detail(conn, entity_id: int):
    entity = await conn.fetchrow("SELECT id, kind, value FROM entities WHERE id = $1", entity_id)
    if entity is None:
        return None, []
    sightings = await conn.fetch(
        """
        SELECT o.address, o.title, o.status, p.id AS page_id, p.url, es.first_seen, es.last_seen, es.meta
        FROM entity_sightings es JOIN onions o ON o.id = es.onion_id JOIN pages p ON p.id = es.page_id
        WHERE es.entity_id = $1 AND NOT o.blocked ORDER BY es.last_seen DESC LIMIT 500
        """,
        entity_id,
    )
    return entity, sightings


async def list_watchlists(conn):
    return await conn.fetch(
        "SELECT w.id, w.name, w.kind, w.pattern, w.enabled, w.created_at, "
        "(SELECT count(*) FROM alerts a WHERE a.watchlist_id = w.id) AS alerts "
        "FROM watchlists w ORDER BY w.created_at DESC"
    )


def validate_watchlist(name: str, kind: str, pattern: str) -> str | None:
    if not name.strip() or not pattern.strip():
        return "Name and pattern are required."
    if kind not in WATCHLIST_KINDS:
        return f"Kind must be one of: {', '.join(WATCHLIST_KINDS)}."
    if kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"Invalid regex: {exc}"
    return None


async def create_watchlist(conn, name: str, kind: str, pattern: str) -> int:
    return await conn.fetchval(
        "INSERT INTO watchlists(name, kind, pattern) VALUES ($1, $2, $3) RETURNING id", name, kind, pattern
    )


async def backfill_watchlist(conn, watchlist_id: int) -> int:
    w = await conn.fetchrow("SELECT kind, pattern FROM watchlists WHERE id = $1", watchlist_id)
    condition = {
        "fts": "p.tsv @@ websearch_to_tsquery('english', $2)",
        "keyword": "strpos(lower(coalesce(s.title, '') || ' ' || s.body_text), lower($2)) > 0",
        "regex": "(coalesce(s.title, '') || ' ' || s.body_text) ~* $2",
    }[w["kind"]]
    try:
        async with conn.transaction():
            result = await conn.execute(
                f"INSERT INTO alerts(watchlist_id, snapshot_id) SELECT $1, s.id FROM pages p "
                f"JOIN snapshots s ON s.id = p.latest_snapshot_id WHERE {condition} ON CONFLICT DO NOTHING",
                watchlist_id, w["pattern"],
            )
    except asyncpg.PostgresError:
        return 0
    return int(result.split()[-1])


async def delete_watchlist(conn, watchlist_id: int) -> None:
    await conn.execute("DELETE FROM watchlists WHERE id = $1", watchlist_id)


async def list_alerts(conn, limit: int = 300):
    return await conn.fetch(
        """
        SELECT a.id, a.created_at, a.seen, w.name AS watchlist, s.id AS snapshot_id, s.title, p.url, o.address
        FROM alerts a
        JOIN watchlists w ON w.id = a.watchlist_id
        JOIN snapshots s ON s.id = a.snapshot_id
        JOIN pages p ON p.id = s.page_id
        JOIN onions o ON o.id = p.onion_id
        WHERE NOT o.blocked
        ORDER BY a.seen, a.created_at DESC LIMIT $1
        """,
        limit,
    )


async def mark_alerts_seen(conn) -> None:
    await conn.execute("UPDATE alerts SET seen = true WHERE NOT seen")


MIRROR_MEMBERS_SHOWN = 20  # a shared default favicon groups thousands of onions


async def mirror_groups(conn) -> dict:
    content = await conn.fetch(
        f"""
        SELECT root_content_hash AS key, count(*) AS n, max(title) AS title,
               (array_agg(address ORDER BY first_seen))[:{MIRROR_MEMBERS_SHOWN}] AS addresses
        FROM onions WHERE NOT blocked AND root_content_hash IS NOT NULL AND root_content_hash <> $1
        GROUP BY root_content_hash HAVING count(*) > 1 ORDER BY n DESC LIMIT 100
        """,
        EMPTY_PAGE_HASH,
    )
    favicon = await conn.fetch(
        f"""
        SELECT favicon_hash AS key, count(*) AS n, max(title) AS title,
               (array_agg(address ORDER BY first_seen))[:{MIRROR_MEMBERS_SHOWN}] AS addresses
        FROM onions WHERE NOT blocked AND favicon_hash IS NOT NULL
        GROUP BY favicon_hash HAVING count(*) > 1 ORDER BY n DESC LIMIT 100
        """
    )
    return {"content": content, "favicon": favicon}


async def admin_overview(conn) -> dict:
    return {
        "rules": await conn.fetch("SELECT id, kind, pattern, action, created_at FROM blocklist_rules ORDER BY id"),
        "sources": await conn.fetch("SELECT id, location, last_loaded, entry_count FROM blocklist_sources ORDER BY id"),
        "manual_entries": await conn.fetch(
            "SELECT value, algo FROM blocklist_entries WHERE source_id IS NULL ORDER BY value LIMIT 500"
        ),
        "runs": await seed_runs_with_yield(conn),
    }
