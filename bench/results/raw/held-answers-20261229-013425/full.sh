#!/usr/bin/env bash
# full.sh BASE NEW ROUNDS: what a 100 KB page of an application costs while other visitors hold more than the worker's 64 MB (8 connections of 128 pages not
# taken, 102 MB), so that with NEW it goes by a temporary file. CPU a request of the server alone. "alone" is the same without the holders.
set -uo pipefail; export LC_ALL=C
R=$PWD; O=$(dirname "$0"); W=$(mktemp -d -p /var/tmp); build/agensio_upstream -p 9100 -w 4 > /dev/null 2>&1 & UP=$!
site() { printf '[[site]]\nlisten = ["127.0.0.1:%s"]\nserver_name = ["*"]\napp = "proxy"\nupstream = "http://127.0.0.1:9100"\n%s\n' "$1" "$2"; }
{ printf '[server]\nworkers = 1\nstate_dir = "%s/s"\nprotocols = ["h2", "h1"]\nidle_timeout = 600\nmax_requests_per_connection = 100000000\nhttp2 = { max_concurrent_streams = 128 }\n[log]\naccess = "off"\n' "$W"
  site 9144 "tls = { cert = \"$R/bench/certs/cert.pem\", key = \"$R/bench/certs/key.pem\" }"; site 9145 "http = \"serve\""; } > "$W/a.toml"
sed -i '/^http = /d' "$W/a.toml"
trap 'kill $UP 2>/dev/null; rm -rf "$W"' EXIT; sleep 0.5
one() {
  "$1" -c "$W/a.toml" > "$W/log" 2>&1 & local p=$!; sleep 0.7
  local h= a b out req; kill -0 "$p" 2> /dev/null || { cat "$W/log"; exit 1; }
  if [ "$3" = held ]; then mkfifo "$W/f"; python3 "$O/full-hold.py" 9144 8 < "$W/f" > "$W/held" 2>&1 & h=$!; exec 7> "$W/f"; until grep -q held "$W/held" || ! kill -0 $h 2> /dev/null; do sleep 0.1; done; grep -q '^held' "$W/held" || cat "$W/held"; fi
  local mem files; mem=$(awk '/RssAnon/{print int($2/1024)}' /proc/$p/status); files=$(ls -l /proc/$p/fd | grep -c '/var/tmp/')
  for row in plain tls-h2; do
    a=$(awk '{print $14+$15}' /proc/$p/stat)
    if [ $row = plain ]; then out=$(wrk -t4 -c64 -d4s http://127.0.0.1:9145/big); req=$(awk '/requests in/{print $1}' <<< "$out")
    else out=$(h2load -t4 -c64 -m2 -D 4 --warm-up-time=0 https://127.0.0.1:9144/big 2>&1); req=$(awk '/^requests:/{print $8}' <<< "$out"); fi
    b=$(awk '{print $14+$15}' /proc/$p/stat)
    awk -v t=$((b - a)) -v r="$req" -v n="$2" -v w="$3" -v row=$row -v m="$mem" -v f="$files" 'BEGIN { printf "%-4s %-5s %-6s: %7.2f us/req %8d req/s (before the row: %d MB, %d files)\n", n, w, row, t * 10000 / r, r / 4, m, f }'
  done
  [ -n "$h" ] && { exec 7>&-; wait $h; rm -f "$W/f" "$W/held"; }
  kill "$p"; wait "$p" 2> /dev/null
}
for r in $(seq "$3"); do for w in alone held; do one "$1" base $w; one "$2" new $w; done; done
