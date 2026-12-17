#!/usr/bin/env bash
# Instructions a request on the rewrite rows, both binaries with the same ten rules: what the walk's
# exact-width back rows change. instructions.sh's method (perf stat on the server alone while wrk
# loads it), alternated, each side ROUNDS times. As root in agensio-devbox-perf with SYS_ADMIN, PERFMON.
#   bench/tmp/linre-mem/d/count.sh BASE_BINARY OUT_DIR [ROUNDS]
set -uo pipefail
export LC_ALL=C
BASE=$(readlink -f "${1:?base binary}"); RAW=${2:?out dir}; ROUNDS=${3:-5}
ROOT=$(pwd); NEW=$ROOT/build/agensio; B=$ROOT/bench/tmp
mkdir -p "$RAW"
cat "$B/ab-agensio.toml" "$B/ab-rw-rules.toml" > "$RAW/rules.toml"
chown --reference="$B/ab-agensio.toml" "$RAW/rules.toml"
"$NEW" -t -c "$RAW/rules.toml" > "$RAW/rules.check" 2>&1 || { echo "rules.toml does not load"; exit 1; }
measure() {  # row side round binary url
  local pid req
  "$4" -c "$RAW/rules.toml" > "$RAW/$1-$2-server.log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null "$5" && break; sleep 0.05; done
  wrk -t4 -c64 -d1s "$5" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u -p "$pid" -- \
    wrk -t4 -c64 -d4s "$5" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$pid"; wait "$pid" 2>/dev/null
  req=$(awk '/requests in/{print $1}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1}
    END { printf "%.0f %.0f %.1f\n", iu/req, cu/req, l1/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
for r in $(seq 1 "$ROUNDS"); do
  while read -r name url; do
    set -- "$name" "$url"
    if [ $((r % 2)) = 1 ]; then measure "$1" base "$r" "$BASE" "$2"; measure "$1" new "$r" "$NEW" "$2"
    else measure "$1" new "$r" "$NEW" "$2"; measure "$1" base "$r" "$BASE" "$2"; fi
  done <<< "${ROWS:-rw-miss http://127.0.0.1:8086/sub/index.html
rw-hit http://127.0.0.1:8086/2-small_default/shirt.jpg}"
done
for f in "$RAW"/*.rows; do
  printf '%s: ' "$(basename "$f" .rows)"
  for col in 1 2 3; do cut -d' ' -f$col "$f" | sort -n | sed -n "$(( (ROUNDS + 1) / 2 ))p"; done | paste -sd' '
done
