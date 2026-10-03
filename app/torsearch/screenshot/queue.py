"""Which new sites the screenshotter previews next, and what it recorded for them."""
import re
from dataclasses import dataclass
from datetime import timedelta

MAX_ATTEMPTS = 3
LEASE = timedelta(minutes=10)  # longer than a render can take (SCREENSHOT_TIMEOUT)
RETRY = timedelta(minutes=30)  # times the attempts so far
HORIZON = timedelta(days=7)  # the widest window the New tab offers
SKIPPED = "skipped: content filter"

# Defence in depth for the one kind of content where a failure of render.py's image blocking
# would be catastrophic: a front page advertising child sexual abuse material is never
# rendered at all, whatever render.py would have loaded. "cp" counts next to digits (365CP,
# CP4U) but not inside words (cPanel, scp), nor as "NO CP", which directories and hosts use
# to state their rules.
_ABUSE_TERMS = re.compile(
    r"(?<![a-z])(?<!\bno\s)cp(?![a-z])"
    r"|\b(pthc|hurtcore|pedo\w*|paedo\w*|loli\w*|preteen\w*|jailbait|underage\w*"
    r"|(child|kid|bab(y|ies)|toddler|infant)\w*\W{0,3}(porn|sex|nude|naked)\w*)\b",
    re.IGNORECASE,
)


def content_filtered(text: str) -> bool:
    return _ABUSE_TERMS.search(text) is not None


@dataclass
class Job:
    onion_id: int
    label: str
    attempt: int
    text: str  # title and front-page text, for content_filtered


# Every new site (first reached within HORIZON, not a mirror, not blocked) gets a row to claim.
# Inserted in id order so concurrent enqueues can't deadlock.
_ENQUEUE = """
INSERT INTO screenshots(onion_id)
SELECT o.id FROM onions o
WHERE o.first_reached_at > now() - $1::interval AND o.mirror_of IS NULL AND NOT o.blocked
  AND NOT EXISTS (SELECT 1 FROM screenshots s WHERE s.onion_id = o.id)
ORDER BY o.id
ON CONFLICT (onion_id) DO NOTHING
"""

# The newest row not screenshotted yet and due: claiming bumps attempts and holds it for LEASE.
# FOR UPDATE re-checks a row another worker changed after this snapshot, so no two claim it.
_CLAIM = """
UPDATE screenshots SET attempts = attempts + 1, next_attempt_at = now() + $3::interval
WHERE onion_id = (
  SELECT s.onion_id FROM screenshots s JOIN onions o ON o.id = s.onion_id
  WHERE s.image IS NULL AND s.attempts < $2 AND s.next_attempt_at <= now()
    AND o.first_reached_at > now() - $1::interval AND NOT o.blocked
  ORDER BY o.first_reached_at DESC
  LIMIT 1 FOR UPDATE OF s SKIP LOCKED
)
RETURNING onion_id, attempts
"""

# Title and the start of the front page's text, what content_filtered checks.
_FRONT_PAGE = """
concat_ws(E'\n', coalesce(fp.title, o.title), left(fp.body_text, 5000)) AS text
FROM onions o
LEFT JOIN LATERAL (
  SELECT sn.title, sn.body_text FROM pages p JOIN snapshots sn ON sn.id = p.latest_snapshot_id
  WHERE p.onion_id = o.id AND p.depth = 0 ORDER BY p.id LIMIT 1
) fp ON true
"""
_JOB = f"SELECT o.address, {_FRONT_PAGE} WHERE o.id = $1"
_TAKEN = f"SELECT o.id, {_FRONT_PAGE} JOIN screenshots s ON s.onion_id = o.id WHERE s.image IS NOT NULL"


async def claim(conn) -> Job | None:
    await conn.execute(_ENQUEUE, HORIZON)
    row = await conn.fetchrow(_CLAIM, HORIZON, MAX_ATTEMPTS, LEASE)
    if row is None:
        return None
    info = await conn.fetchrow(_JOB, row["onion_id"])
    return Job(row["onion_id"], info["address"], row["attempts"], info["text"])


async def purge_filtered(conn) -> int:
    """Drop taken previews whose front page the content filter matches as it is now, so a
    widened term list also covers screenshots taken before. Returns how many were dropped."""
    hits = [r["id"] for r in await conn.fetch(_TAKEN) if content_filtered(r["text"])]
    await conn.execute(
        "UPDATE screenshots SET image = NULL, thumb = NULL, taken_at = NULL, error = $2, "
        "attempts = greatest(attempts, $3) WHERE onion_id = ANY($1::bigint[])",
        hits, SKIPPED, MAX_ATTEMPTS,
    )
    return len(hits)


async def save_shot(conn, onion_id: int, image: bytes, thumb: bytes) -> None:
    # No row left means the onion was blocked mid-render (block_onion deletes it): keep it gone.
    await conn.execute(
        "UPDATE screenshots SET image = $2, thumb = $3, taken_at = now(), error = NULL WHERE onion_id = $1",
        onion_id, image, thumb,
    )


async def save_failure(conn, onion_id: int, error: str, *, final: bool = False) -> None:
    """Record a failed attempt; it's retried after RETRY x attempts, never once final."""
    await conn.execute(
        """
        UPDATE screenshots SET error = $2,
          attempts = CASE WHEN $3::bool THEN greatest(attempts, $4) ELSE attempts END,
          next_attempt_at = now() + $5::interval * attempts
        WHERE onion_id = $1
        """,
        onion_id, error[:500], final, MAX_ATTEMPTS, RETRY,
    )
