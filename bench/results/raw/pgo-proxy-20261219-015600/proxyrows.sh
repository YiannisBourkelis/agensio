#!/usr/bin/env bash
# proxyrows.sh BASE NEW: the A/B's HTTP/1 and proxy rows counted with perf stat, pinned: the server
# alone on CPU 2 (sibling 14 idle), the benchmark upstream on CPU 1, wrk on 3,4,5,16; alternated,
# three rounds, medians. Root in agensio-devbox-perf, after bench/ab.sh <base> -P.
set -uo pipefail
export LC_ALL=C
ROOT=$(pwd); BASE=$(readlink -f "$1"); NEW=$(readlink -f "$2"); B=$ROOT/bench/tmp
STAMP=$(date -u +%Y%m%d-%H%M%S); RAW=$ROOT/bench/results/raw/pgo-proxy-$STAMP; mkdir -p "$RAW"
cp "$0" "$RAW/"
taskset -c 1 "$ROOT/build/agensio_upstream" -p 9100 -w 1 > "$RAW/upstream.log" 2>&1 & UP=$!
trap 'kill -TERM $UP 2>/dev/null' EXIT
sleep 0.5
echo "load average before: $(cut -d' ' -f1 /proc/loadavg)" > "$RAW/load"
measure() {  # row side round binary url conns
  local pid req
  (cd "$ROOT/bench" && exec taskset -c 2 "$4" -c "$B/ab-agensio-proxy.toml") > "$RAW/$2-server.log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do curl -sk -o /dev/null "$5" && break; sleep 0.05; done
  taskset -c 3,4,5,16 wrk -t4 -c"$6" -d1s "$5" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k,cycles:k -p "$pid" -- \
    taskset -c 3,4,5,16 wrk -t4 -c"$6" -d4s "$5" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$pid"; wait "$pid" 2>/dev/null
  req=$(awk '/requests in/{print $1}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1} $3 ~ /instructions:k/{ik=$1} $3 ~ /cycles:k/{ck=$1}
    END { printf "%.0f %.0f %.1f %.0f %.0f\n", iu/req, cu/req, l1/req, ik/req, ck/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
: > "$RAW/table.md"
row() {  # name label url conns
  local r side
  for r in 1 2 3; do measure "$1" base "$r" "$BASE" "$3" "$4"; measure "$1" new "$r" "$NEW" "$3" "$4"; done
  for side in base new; do
    for col in 1 2 3 4 5; do cut -d' ' -f$col "$RAW/$1-$side.rows" | sort -n | sed -n 2p; done | paste -sd' ' > "$RAW/$1-$side.median"
    cut -d' ' -f2 "$RAW/$1-$side.rows" | paste -sd/ | sed 's#/# / #g' > "$RAW/$1-$side.cycles"
  done
  awk -v label="$2" -v bc="$(cat "$RAW/$1-base.cycles")" -v nc="$(cat "$RAW/$1-new.cycles")" 'NR==FNR { for (i = 1; i <= 5; i++) b[i] = $i; next }
    { printf "| %s | %d / %d | %d / %d (%s; %s) | **%.3f** | %.1f / %.1f | %d / %d | %d / %d | **%.3f** |\n", label, b[1], $1, b[2], $2, bc, nc, $2 / b[2], b[3], $3, b[4], $4, b[5], $5, ($2 + $5) / (b[2] + b[5]) }' \
    "$RAW/$1-base.median" "$RAW/$1-new.median" >> "$RAW/table.md"
  tail -1 "$RAW/table.md"
}
row http "HTTP/1, 1 KB, 64 connections" http://127.0.0.1:8080/ 64
row https "HTTPS, 1 KB, 64 connections" https://127.0.0.1:8443/ 64
row pjson "proxy /json, 64 connections" http://127.0.0.1:8093/json 64
row pbig "proxy /big (100 KB), 64 connections" http://127.0.0.1:8093/big 64
row pslow "proxy /slow?ms=20, 256 connections" "http://127.0.0.1:8093/slow?ms=20" 256
echo "load average after: $(cut -d' ' -f1 /proc/loadavg)" >> "$RAW/load"
chown -R --reference="$ROOT/bench/results" "$RAW"
