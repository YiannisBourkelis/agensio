#!/usr/bin/env bash
# The A/B's password row (bench/ab.sh -A: [[site.auth]] on the whole site, 127.0.0.1:8096, a remembered
# login with every request) counted as bench/rewrite/instructions.sh counts: base and new alternated,
# perf stat on the server alone, user instructions, user cycles, L1i misses, kernel instructions a request.
# usage, as root in agensio-devbox-perf: run.sh BASE_BINARY RAW_DIR [ROUNDS]
set -uo pipefail
export LC_ALL=C
BASE=$(readlink -f "$1"); RAW=$2; ROUNDS=${3:-5}; NEW=$(pwd)/build/agensio; CFG=$(pwd)/bench/tmp/ab-agensio.toml
URL=http://127.0.0.1:8096/
measure() {  # side round binary
  local pid req
  "$3" -c "$CFG" > "$RAW/$1-server.log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null -H "Authorization: Basic YW5uYTpzZWNyZXQ=" "$URL" && break; sleep 0.05; done
  wrk -t4 -c64 -d1s -H "Authorization: Basic YW5uYTpzZWNyZXQ=" "$URL" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-r$2.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p "$pid" -- \
    wrk -t4 -c64 -d4s -H "Authorization: Basic YW5uYTpzZWNyZXQ=" "$URL" > "$RAW/$1-r$2.txt" 2>&1
  kill -TERM "$pid"; wait "$pid" 2>/dev/null
  req=$(awk '/requests in/{print $1}' "$RAW/$1-r$2.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1} $3 ~ /instructions:k/{ik=$1}
    END { printf "%.0f %.0f %.1f %.0f\n", iu/req, cu/req, l1/req, ik/req }' "$RAW/$1-r$2.csv" >> "$RAW/$1.rows"
}
for r in $(seq 1 "$ROUNDS"); do measure base "$r" "$BASE"; measure new "$r" "$NEW"; done
echo "status: $(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Basic YW5uYTpzZWNyZXQ=' $URL) (no server now: 000 expected)"
paste "$RAW/base.rows" "$RAW/new.rows"
