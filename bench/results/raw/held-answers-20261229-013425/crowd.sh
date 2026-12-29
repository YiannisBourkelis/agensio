#!/usr/bin/env bash
# crowd.sh BASE NEW ROUNDS: more large pages in flight than the worker's 64 MB (HTTP/2 over TLS, 100 KB pages of an application, 64
# connections with 2, 16 and 32 streams: 13, 102 and 205 MB asked for at a time). CPU a request of the server alone, requests a second, its memory.
set -uo pipefail; export LC_ALL=C
R=$PWD; W=$(mktemp -d); build/agensio_upstream -p 9100 -w 4 > /dev/null 2>&1 & UP=$!
printf '[server]\nworkers = 1\nstate_dir = "%s/s"\nprotocols = ["h2", "h1"]\nmax_requests_per_connection = 1000000\nhttp2 = { max_concurrent_streams = 128 }\n[log]\naccess = "off"\n[[site]]\nlisten = ["127.0.0.1:9144"]\nserver_name = ["*"]\napp = "proxy"\nupstream = "http://127.0.0.1:9100"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$W" "$R" "$R" > "$W/a.toml"
trap 'kill $UP 2>/dev/null; rm -rf "$W"' EXIT; sleep 0.5
one() {
  "$1" -c "$W/a.toml" > /dev/null 2>&1 & local p=$!; sleep 0.7
  local a b out req peak
  a=$(awk '{print $14+$15}' /proc/$p/stat)
  out=$(h2load -t4 -c64 -m"$3" -D 4 --warm-up-time=0 https://127.0.0.1:9144/big 2>&1)
  b=$(awk '{print $14+$15}' /proc/$p/stat); peak=$(awk '/VmHWM/{print int($2/1024)}' /proc/$p/status)
  req=$(awk '/^requests:/{print $8}' <<< "$out"); fail=$(awk '/^requests:/{print $10}' <<< "$out")
  awk -v t=$((b - a)) -v r="$req" -v f="$fail" -v m="$3" -v n="$2" -v pk="$peak" 'BEGIN { printf "%-5s streams %3d: %7.2f us/req %8d req/s, failed %s, peak %d MB\n", n, m, t * 10000 / r, r / 4, f, pk }'
  kill "$p"; wait "$p" 2> /dev/null
}
for r in $(seq "$3"); do for m in 2 16 32; do one "$1" base "$m"; one "$2" new "$m"; done; done
