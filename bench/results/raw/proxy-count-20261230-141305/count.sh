#!/usr/bin/env bash
# count.sh BASE NEW ROUNDS: what a proxied request costs, counted with perf stat on the server alone, pinned on core 2, a
# fresh copy of each binary every round, base and new in turn; the application on cores 6 and 7, the load on 3,4,5,16.
# Rows: a proxied JSON answer; the same behind a remembered password; the same, the application told the user (base by the
# rule's forward_user, new by request_headers with $remote_user); a cached 1 KB file. Medians of the rounds. Root, agensio-devbox-perf.
set -uo pipefail
export LC_ALL=C
BASE=$(readlink -f "$1"); NEW=$(readlink -f "$2"); ROUNDS=$3; ROOT=$(pwd); CFG=$ROOT/bench/tmp/ab-agensio-proxy.toml
STAMP=$(date -u +%Y%m%d-%H%M%S); RAW=$ROOT/bench/results/raw/proxy-count-$STAMP; OUT=$ROOT/bench/results/proxy-count-$STAMP.md; mkdir -p "$RAW"
taskset -c 6,7 build/agensio_upstream -p 9100 -w 1 > "$RAW/upstream.log" 2>&1 & UP=$!
W=$(mktemp -d)
echo secret | "$BASE" passwd --method bcrypt --cost 4 ada > "$W/users"; chmod 600 "$W/users"
LOGIN="Authorization: Basic $(printf 'ada:secret' | base64)"
protected() {  # FILE PROXY RULE
  printf '[server]\nworkers = 1\nstate_dir = "%s/s"\nmax_requests_per_connection = 1000000\n[log]\naccess = "off"\n[[site]]\nlisten = ["127.0.0.1:9144"]\nserver_name = ["*"]\napp = "proxy"\nupstream = "http://127.0.0.1:9100"\n%s\n[[site.auth]]\npath = "/"\nusers = "%s/users"\n%s\n' "$W" "$2" "$W" "$3" > "$W/$1.toml"
}
protected plain "" ""
protected told-base "" 'forward_user = "X-Remote-User"'
protected told-new 'proxy = { request_headers = { "X-Remote-User" = "$remote_user" } }' ""
PID=""; trap 'kill -TERM $UP $PID 2>/dev/null; rm -rf "$W"' EXIT; sleep 0.5
measure() {  # row side round binary url
  local copy=$RAW/copy req
  rm -f "$copy"; cp "$4" "$copy"
  (cd "$ROOT/bench" && exec taskset -c 2 "$copy" -c "$6") > "$RAW/server.log" 2>&1 & PID=$!
  for _ in $(seq 1 100); do curl -sk -o /dev/null -H "$LOGIN" "$5" && break; sleep 0.05; done
  taskset -c 3,4,5,16 wrk -t4 -c64 -d1s -H "$LOGIN" "$5" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k,cycles:k -p "$PID" -- \
    taskset -c 3,4,5,16 wrk -t4 -c64 -d2s -H "$LOGIN" "$5" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$PID"; wait "$PID" 2>/dev/null; PID=""; rm -f "$copy"
  req=$(awk '/requests in/{print $1}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{a=$1} $3 ~ /cycles:u/{b=$1} $3 ~ /L1-icache/{c=$1} $3 ~ /instructions:k/{d=$1} $3 ~ /cycles:k/{e=$1}
    END { printf "%.0f %.0f %.1f %.0f %.0f\n", a/req, (b+e)/req, c/req, d/req, b/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
{ echo "# A proxied request counted, $STAMP: base \`$1\` vs new \`$2\`"; echo
  echo "- machine: $(lscpu | sed -n 's/^Model name: *//p'), $(uname -sr); $ROUNDS rounds in turn, a fresh copy of each binary every round, medians"
  echo "- server alone on core 2 (one worker), the application on 6 and 7, wrk 4 threads and 64 connections on 3, 4, 5, 16; perf stat on the server alone"; echo
  echo "| row | instructions a request (user) base / new | difference | whole cycles, user and kernel, base / new | new/base | L1i misses base / new | kernel instructions base / new |"; echo "|---|---|---|---|---|---|---|"; } > "$OUT"
row() {
  local r side col
  for r in $(seq 1 "$ROUNDS"); do measure "$1" base "$r" "$BASE" "$3" "${4:-$CFG}"; measure "$1" new "$r" "$NEW" "$3" "${5:-${4:-$CFG}}"; done
  for side in base new; do for col in 1 2 3 4 5; do cut -d' ' -f$col "$RAW/$1-$side.rows" | sort -n | sed -n "$(((ROUNDS + 1) / 2))p"; done | paste -sd' ' > "$RAW/$1-$side.median"; done
  awk -v n="$2" 'NR==FNR { for (i = 1; i <= 5; i++) b[i] = $i; next }
    { printf "| %s | %d / %d | %+d | %d / %d | %.3f | %.0f / %.0f | %d / %d |\n", n, b[1], $1, $1 - b[1], b[2], $2, $2 / b[2], b[3], $3, b[4], $4 }' "$RAW/$1-base.median" "$RAW/$1-new.median" | tee -a "$OUT"
}
row json "proxied JSON" http://127.0.0.1:8093/json
row login "proxied JSON, a remembered password" http://127.0.0.1:9144/json "$W/plain.toml"
row told "the same, the application told the user" http://127.0.0.1:9144/json "$W/told-base.toml" "$W/told-new.toml"
row static "cached 1 KB file" http://127.0.0.1:8080/
echo "$OUT"
