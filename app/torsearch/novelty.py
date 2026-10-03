"""Which newly reached onions are new sites, and which are new addresses of known ones."""
from torsearch.hashing import EMPTY_PAGE_HASH, NEAR_DUP_DISTANCE

# Front pages match when their content is identical (empty pages match nothing) or their text
# is a near-duplicate (simhash 0, no text, matches nothing). 006_new_onions.sql backfills with
# the same match; keep the two in step.
_MARK_FIRST_REACH = """
UPDATE onions o SET first_reached_at = now(), mirror_of = (
  SELECT coalesce(k.mirror_of, k.id) FROM onions k
  WHERE k.id <> o.id AND k.first_reached_at IS NOT NULL
    AND ((o.root_content_hash <> $2 AND k.root_content_hash = o.root_content_hash)
      OR (o.root_simhash <> 0 AND k.root_simhash <> 0
          AND bit_count((k.root_simhash # o.root_simhash)::bit(64)) <= $3))
  ORDER BY k.first_reached_at, k.id LIMIT 1)
WHERE o.id = $1 AND o.first_reached_at IS NULL
"""


async def mark_first_reach(conn, onion_id: int) -> None:
    """Record the first time the crawler reached this onion's front page (root hashes already
    stored), and whether that page matches one reached before. mirror_of then points at the
    first-reached onion of that site, so a whole cluster of addresses leads back to one.
    A no-op once the onion has been reached."""
    await conn.execute(_MARK_FIRST_REACH, onion_id, EMPTY_PAGE_HASH, NEAR_DUP_DISTANCE)
