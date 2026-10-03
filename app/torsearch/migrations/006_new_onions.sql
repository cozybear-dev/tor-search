-- The New tab (/new): an onion is new when the crawler first reaches its front page, and a
-- new address of a known site when that page matches one reached before it (mirror_of).
ALTER TABLE onions
  ADD COLUMN first_reached_at timestamptz,
  ADD COLUMN mirror_of bigint REFERENCES onions(id) ON DELETE SET NULL;

-- A root (depth 0) page is stored only after a 2xx fetch, so its first_seen is the first reach.
UPDATE onions o SET first_reached_at = r.reached
FROM (SELECT onion_id, min(first_seen) AS reached FROM pages WHERE depth = 0 GROUP BY onion_id) r
WHERE r.onion_id = o.id;
UPDATE onions SET first_reached_at = coalesce(last_crawled, first_seen)
WHERE first_reached_at IS NULL AND root_content_hash IS NOT NULL;

-- mirror_of over the widest window the tab offers (7 days), one onion at a time in reach order
-- so each one sees its predecessors' mirror_of, as mark_first_reach would have. The match must
-- stay the same as _MARK_FIRST_REACH in torsearch/novelty.py (6 = hashing.NEAR_DUP_DISTANCE,
-- the digest = hashing.EMPTY_PAGE_HASH).
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT id, first_reached_at, root_content_hash, root_simhash FROM onions
           WHERE first_reached_at > now() - interval '7 days' ORDER BY first_reached_at, id
  LOOP
    UPDATE onions SET mirror_of = (
      SELECT coalesce(k.mirror_of, k.id) FROM onions k
      WHERE (k.first_reached_at, k.id) < (r.first_reached_at, r.id)
        AND ((r.root_content_hash <> encode(sha256(E'\n'::bytea), 'hex')
              AND k.root_content_hash = r.root_content_hash)
          OR (r.root_simhash <> 0 AND k.root_simhash <> 0
              AND bit_count((k.root_simhash # r.root_simhash)::bit(64)) <= 6))
      ORDER BY k.first_reached_at, k.id LIMIT 1)
    WHERE id = r.id;
  END LOOP;
END $$;

CREATE INDEX onions_first_reached_idx ON onions (first_reached_at) WHERE first_reached_at IS NOT NULL;
CREATE INDEX onions_mirror_of_idx ON onions (mirror_of) WHERE mirror_of IS NOT NULL;

-- Front-page previews of new sites, taken by the screenshotter with images, media, fonts,
-- frames and JavaScript off (torsearch/screenshot/render.py). JPEGs; thumb is 400 px wide.
CREATE TABLE screenshots (
  onion_id bigint PRIMARY KEY REFERENCES onions(id) ON DELETE CASCADE,
  taken_at timestamptz,
  image bytea,
  thumb bytea,
  error text,
  attempts smallint NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now()
);
