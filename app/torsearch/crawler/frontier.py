from datetime import timedelta

from torsearch.crawler.pipeline import OnionCtx

LEASE = timedelta(minutes=30)
RECRAWL = timedelta(days=7)
HUB_RECRAWL = timedelta(days=1)
RETRY_UNREACHABLE = timedelta(hours=6)

_CLAIM = """
UPDATE onions SET locked_until = now() + $1::interval
WHERE id = (
  SELECT id FROM onions
  WHERE NOT blocked AND status <> 'dead' AND next_crawl_at <= now()
    AND (locked_until IS NULL OR locked_until < now())
    AND NOT (status = 'down' AND down_since < now() - interval '1 day')
  ORDER BY is_hub DESC, reliability DESC, next_crawl_at
  LIMIT 1 FOR UPDATE SKIP LOCKED
)
RETURNING id, address, is_hub
"""

_FINISH = """
UPDATE onions SET
  locked_until = NULL,
  next_crawl_at = now() + CASE WHEN NOT $2::bool THEN $5::interval
                               WHEN is_hub THEN $4::interval ELSE $3::interval END,
  last_crawled = CASE WHEN $2::bool THEN now() ELSE last_crawled END,
  last_seen_up = CASE WHEN $2::bool THEN now() ELSE last_seen_up END,
  status = CASE WHEN $2::bool THEN 'up' ELSE status END,
  down_since = CASE WHEN $2::bool THEN NULL ELSE down_since END
WHERE id = $1
"""


# A link's to_path is a path on its onion's http origin, or a whole URL (store.link_path).
_ENTRY = """
SELECT u.url FROM (
  SELECT CASE WHEN l.to_path LIKE '/%' THEN o.origin || l.to_path ELSE l.to_path END AS url, count(*) AS n
  FROM links l CROSS JOIN (SELECT 'http://' || address || '.onion' AS origin FROM onions WHERE id = $1) o
  WHERE l.to_onion_id = $1
  GROUP BY 1
) u
WHERE NOT EXISTS (SELECT 1 FROM pages p WHERE p.url = u.url)
ORDER BY u.n DESC, u.url
LIMIT $2
"""


async def load_frontier(conn, onion_id: int, limit: int) -> tuple[set[str], list[str]]:
    """URLs of this onion already stored, and the most-linked known URLs never fetched."""
    fetched = {r["url"] for r in await conn.fetch("SELECT url FROM pages WHERE onion_id = $1", onion_id)}
    entry = [r["url"] for r in await conn.fetch(_ENTRY, onion_id, limit)]
    return fetched, entry


async def claim_onion(conn, lease: timedelta = LEASE) -> OnionCtx | None:
    row = await conn.fetchrow(_CLAIM, lease)
    return OnionCtx(row["id"], row["address"], row["is_hub"]) if row else None


async def finish_onion(conn, onion_id: int, *, reachable: bool) -> None:
    await conn.execute(_FINISH, onion_id, reachable, RECRAWL, HUB_RECRAWL, RETRY_UNREACHABLE)
