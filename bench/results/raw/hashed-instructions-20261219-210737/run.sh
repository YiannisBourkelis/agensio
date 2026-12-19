#!/usr/bin/env bash
# What hashed_names costs a request (docs/design-preset-keys.md 5), counted as bench/rewrite/instructions.sh
# counts: the base binary and the working tree's, alternated, perf stat on the server alone while wrk
# loads it; user instructions, user cycles, L1i misses, kernel instructions per request, medians of the rounds.
# Rows: a Django site's /static/ with a hashed name and a plain one (the base: the presets' built-in test,
# the new side: the pattern), the cached 1 KB page of a location without the key, and a Vite /build/
# location with the key against the same location without it (the base cannot read the key).
# usage, from the repository's root, as root in agensio-devbox-perf with --cap-add SYS_ADMIN --cap-add PERFMON:
#   hashed-instructions.sh BASE_BINARY OUT_DIR [ROUNDS] [SECONDS]
set -uo pipefail
export LC_ALL=C
BASE=$(readlink -f "${1:?the binary of the commit before}"); RAW=${2:?the raw output directory}; ROUNDS=${3:-5}; SECS=${4:-4}
ROOT=$(pwd); NEW=$ROOT/build/agensio
mkdir -p "$RAW"; RAW=$(readlink -f "$RAW"); W=$ROOT/bench/tmp/hashed-bed   # the files served, outside the results
rm -rf "$W"; mkdir -p "$W/static/css" "$W/build/assets"
head -c 1024 /dev/urandom | base64 -w 76 | head -c 1024 > "$W/index.html"
for f in static/css/app.55e7cbb9ba48.css static/css/app.css build/assets/app-B-Oa6b95.css build/manifest.json; do head -c 1024 /dev/urandom | base64 -w 76 | head -c 1024 > "$W/$f"; done
touch -d '-1 hour' $(find "$W" -type f)   # settled: served from the cache (file_settled)
head='[server]
workers = 1
idle_timeout = 65
max_requests_per_connection = 1000000
reuse_port = "auto"
tcp_nodelay = true
[log]
access = "off"
'
django="[[site]]
listen = [\"127.0.0.1:8090\"]
default = true
root = \"$W\"
app = \"django\"
project = \"blog\"
upstream = \"http://127.0.0.1:3009\"
"
plain="[[site]]
listen = [\"127.0.0.1:8091\"]
default = true
root = \"$W\"
[[site.location]]
path = \"/build/\"
add_headers = { \"Cache-Control\" = \"public, max-age=300\" }
"
vite="hashed_names = '^.+-[A-Za-z0-9_-]{8}\\.[a-z0-9]+\$'
add_headers_hashed = { \"Cache-Control\" = \"public, max-age=31536000, immutable\" }
"
printf '%s%s%s' "$head" "$django" "$plain" > "$RAW/base.toml"
printf '%s%s%s%s' "$head" "$django" "$plain" "$vite" > "$RAW/new.toml"
"$BASE" -t -c "$RAW/base.toml" > "$RAW/base.check" 2>&1 || { echo "base.toml does not load in the base:"; head -n 3 "$RAW/base.check"; exit 1; }
"$NEW" -t -c "$RAW/new.toml" > "$RAW/new.check" 2>&1 || { echo "new.toml does not load:"; head -n 3 "$RAW/new.check"; exit 1; }
measure() {  # row side round binary config url
  local pid req
  "$4" -c "$5" > "$RAW/$1-$2-server.log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null "$6" && break; sleep 0.05; done
  wrk -t4 -c64 -d1s "$6" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p "$pid" -- \
    wrk -t4 -c64 -d"${SECS}s" "$6" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$pid"; wait "$pid" 2>/dev/null
  req=$(awk '/requests in/{print $1}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1} $3 ~ /instructions:k/{ik=$1}
    END { printf "%.0f %.0f %.1f %.0f\n", iu/req, cu/req, l1/req, ik/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
: > "$RAW/table.md"
row() {  # name label url
  local r side
  for r in $(seq 1 "$ROUNDS"); do
    measure "$1" base "$r" "$BASE" "$RAW/base.toml" "$3"
    measure "$1" new "$r" "$NEW" "$RAW/new.toml" "$3"
  done
  for side in base new; do
    for col in 1 2 3 4; do cut -d' ' -f$col "$RAW/$1-$side.rows" | sort -n | sed -n "$(( (ROUNDS + 1) / 2 ))p"; done | paste -sd' ' > "$RAW/$1-$side.median"
  done
  awk -v label="$2" 'NR==FNR { for (i = 1; i <= 4; i++) b[i] = $i; next }
    { printf "| %s | %d | %d | %+d | %d / %d | %.0f / %.0f | %d / %d |\n", label, b[1], $1, $1 - b[1], b[2], $2, b[3], $3, b[4], $4 }' "$RAW/$1-base.median" "$RAW/$1-new.median" >> "$RAW/table.md"
  echo "  $2: base $(cat "$RAW/$1-base.median") new $(cat "$RAW/$1-new.median")"
}
row page     "no key, the cached 1 KB page"                                  http://127.0.0.1:8091/
row dj-hash  "Django /static/, a hashed name (base: the built-in test)"      http://127.0.0.1:8090/static/css/app.55e7cbb9ba48.css
row dj-plain "Django /static/, a plain name (base: the built-in test)"       http://127.0.0.1:8090/static/css/app.css
row vite     "Vite /build/, a hashed name (base: the location without the key)" http://127.0.0.1:8091/build/assets/app-B-Oa6b95.css
row vite-man "Vite /build/, manifest.json (base: the location without the key)" http://127.0.0.1:8091/build/manifest.json
for u in http://127.0.0.1:8090/static/css/app.55e7cbb9ba48.css http://127.0.0.1:8090/static/css/app.css \
         http://127.0.0.1:8091/build/assets/app-B-Oa6b95.css http://127.0.0.1:8091/build/manifest.json; do
  for side in base new; do
    bin=$BASE; [ $side = new ] && bin=$NEW
    "$bin" -c "$RAW/$side.toml" > /dev/null 2>&1 & pid=$!
    for _ in $(seq 1 100); do curl -s -o /dev/null "$u" && break; sleep 0.05; done
    echo "$side $u $(curl -sI "$u" | tr -d '\r' | awk -F': ' 'tolower($1)=="cache-control"{print $2}')" >> "$RAW/fields.txt"
    kill -TERM $pid; wait $pid 2>/dev/null
  done
done
cat "$RAW/fields.txt"
