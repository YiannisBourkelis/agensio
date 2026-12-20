#!/usr/bin/env bash
# What a request costs with the hidden rule about never-served names gone (docs/design-preset-keys.md 6),
# and the rows of the gate that read above 1.03 in ab-20261220-031201.md: the base binary and the new one
# alternated, perf stat on the server alone, the server pinned on a core with its SMT sibling idle and the
# load on other cores, as bench/layout.sh does; user instructions, user cycles, L1i misses and kernel
# instructions per request, medians of the rounds.
# usage, from the repository's root, as root in agensio-devbox-perf with --cap-add SYS_ADMIN --cap-add PERFMON:
#   count-rows.sh BASE_BINARY OUT_DIR ROUNDS
# OUT_DIR holds gate.toml (bench/tmp/ab-side-hdr.toml as bench/ab.sh -A -2 left it); names.toml is written here.
set -uo pipefail
export LC_ALL=C
BASE=$(readlink -f "$1"); RAW=$(readlink -f "$2"); ROUNDS=$3; ROOT=$(pwd); NEW=$ROOT/build/agensio; SCPU=2; LCPUS=3,4,5,16
W=$ROOT/bench/tmp/never-served-bed; rm -rf "$W"; mkdir -p "$W/wp-content/uploads/2026"
for f in index.html style.css wp-content/uploads/2026/photo.css; do head -c 1024 /dev/urandom | base64 -w 76 | head -c 1024 > "$W/$f"; done
touch -d '-1 hour' $(find "$W" -type f)   # settled: served from the cache (file_settled)
printf '%s' "[server]
workers = 1
idle_timeout = 65
max_requests_per_connection = 1000000
reuse_port = \"auto\"
tcp_nodelay = true
[log]
access = \"off\"
[[site]]
listen = [\"127.0.0.1:8090\"]
default = true
root = \"$W\"
app = \"wordpress\"
php = { socket = \"unix:$W/no-fpm.sock\" }
[[site]]
listen = [\"127.0.0.1:8091\"]
default = true
root = \"$W\"
" > "$RAW/names.toml"
PID=""; trap '[ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null' EXIT
measure() {  # row side round binary config tool url
  local req load
  (cd "$ROOT/bench" && exec taskset -c "$SCPU" "$4" -c "$RAW/$5") > "$RAW/$1-$2-server.log" 2>&1 & PID=$!
  for _ in $(seq 1 100); do curl -sk -o /dev/null "$7" && break; sleep 0.05; done
  if [ "$6" = wrk ]; then load=(taskset -c "$LCPUS" wrk -t4 -c64); else load=(taskset -c "$LCPUS" h2load -c64 -m"${6#h2c}" -t4); fi
  if [ "$6" = wrk ]; then "${load[@]}" -d1s "$7" > /dev/null 2>&1; load+=(-d4s "$7"); else "${load[@]}" -D 1 "$7" > /dev/null 2>&1; load+=(-D 4 "$7"); fi
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p "$PID" -- "${load[@]}" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$PID"; wait "$PID" 2>/dev/null; PID=""
  req=$(awk '/requests in/{print $1} /^requests:/{print $6}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1} $3 ~ /instructions:k/{ik=$1}
    END { printf "%.0f %.0f %.1f %.0f\n", iu/req, cu/req, l1/req, ik/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
row() {  # name config tool url
  local r side col
  for r in $(seq 1 "$ROUNDS"); do measure "$1" base "$r" "$BASE" "$2" "$3" "$4"; measure "$1" new "$r" "$NEW" "$2" "$3" "$4"; done
  for side in base new; do
    for col in 1 2 3 4; do cut -d' ' -f$col "$RAW/$1-$side.rows" | sort -n | sed -n "$(((ROUNDS + 1) / 2))p"; done | paste -sd' ' > "$RAW/$1-$side.median"
  done
  awk -v n="$1" 'NR==FNR { for (i = 1; i <= 4; i++) b[i] = $i; next }
    { printf "| %s | %d / %d | %+d | %d / %d | %.3f | %.0f / %.0f | %d / %d |\n", n, b[1], $1, $1 - b[1], b[2], $2, $2 / b[2], b[3], $3, b[4], $4 }' "$RAW/$1-base.median" "$RAW/$1-new.median" | tee -a "$RAW/table.md"
}
for b in "$BASE" "$NEW"; do for c in names gate; do (cd bench && "$b" -t -c "$RAW/$c.toml") > "$RAW/check.txt" 2>&1 || { echo "$b: $c.toml does not load"; head -3 "$RAW/check.txt"; exit 1; }; done; done
rm -f "$RAW/check.txt"
row no-preset   names.toml wrk http://127.0.0.1:8091/
row wp-root     names.toml wrk http://127.0.0.1:8090/style.css
row wp-uploads  names.toml wrk http://127.0.0.1:8090/wp-content/uploads/2026/photo.css
row h2c-1       gate.toml  h2c1 http://127.0.0.1:8080/
row access-all  gate.toml  wrk http://127.0.0.1:8095/
row refuse      gate.toml  wrk http://127.0.0.1:8097/sub/index.html
row hsts        gate.toml  wrk https://127.0.0.1:8449/
row nf-found    gate.toml  wrk http://127.0.0.1:8081/static/version1702/a.css
row nf-alone    gate.toml  wrk http://127.0.0.1:8083/sub/index.html
