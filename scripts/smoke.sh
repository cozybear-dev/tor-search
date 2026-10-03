#!/usr/bin/env bash
# End-to-end smoke test: brings the stack up, seeds two long-lived onions,
# waits for Tor + crawl, and checks DB state and the web UI.
set -euo pipefail
cd "$(dirname "$0")/.."

cat > seeds/smoke.txt <<'EOF'
# Written by scripts/smoke.sh - well-known, long-lived onions
duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion
2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion
EOF

docker compose up -d --build

sql() { docker compose exec -T postgres psql -U torsearch -d torsearch -tAc "$1"; }

echo "waiting for at least one healthy Tor instance (up to 10 min)..."
healthy=0
for _ in $(seq 1 60); do
  healthy=$(docker compose ps --format '{{.Service}} {{.Health}}' | grep -c '^tor[0-9] healthy' || true)
  [ "$healthy" -ge 1 ] && break
  sleep 10
done
echo "healthy tor instances: $healthy"

SMOKE="'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad','2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid'"
echo "waiting for smoke onions to be crawled (up to 15 min)..."
crawled=0
for _ in $(seq 1 90); do
  crawled=$(sql "SELECT count(*) FROM onions WHERE address IN ($SMOKE) AND last_crawled IS NOT NULL")
  [ "$crawled" -ge 1 ] && break
  sleep 10
done

echo "--- seed runs";      sql "SELECT source, found, coalesce(error, '') FROM seed_runs ORDER BY source"
echo "--- onion status";   sql "SELECT status, count(*) FROM onions GROUP BY status"
echo "--- pages";          sql "SELECT count(*) FROM pages"
echo "--- probes";         sql "SELECT count(*) FROM probes"

curl -sf "http://127.0.0.1:8080/" > /dev/null && echo "web: home OK"
curl -sf "http://127.0.0.1:8080/search?q=duckduckgo" | grep -qi duckduckgo && echo "web: search OK"

if [ "$crawled" -lt 1 ]; then
  echo "FAIL: no smoke onion was crawled"; exit 1
fi
echo "SMOKE PASSED"
