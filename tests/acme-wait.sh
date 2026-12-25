#!/usr/bin/env bash
# How long an automatic certificate's order waits for the CA (docs/tls.md 2.2), against tests/acme-ca.py, a CA that
# takes its time: a stop of the server ends the wait at once, and Retry-After says when to ask again about an order
# (RFC 8555 7.4) and no more than suggests it about a name's validation (7.5.1).
# usage: tests/acme-wait.sh build/agensio   (python3, openssl; no docker, no network; the cases run side by side, a minute and a quarter)
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/agensio-acme-wait.XXXXXX")
pass=0; fail=0; : > "$T/pids"
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
trap 'xargs -r kill < "$T/pids" 2>/dev/null; wait 2>/dev/null; rm -rf -- "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" 2>/dev/null
# start CASE VALIDATION PROCESSING [hold]: a CA of the case's own that takes the order, and a server with two sites to order for.
start() {
  local d=$T/$1 port; mkdir -p "$d/www" "$d/ca"; echo taken > "$d/ca/order_error"; echo "$2" > "$d/ca/validation"; echo "$3" > "$d/ca/processing"
  [ -z "${4:-}" ] || touch "$d/ca/hold"
  python3 "$ROOT/tests/acme-ca.py" "$T/ca.pem" "$T/ca.key" "$d/ca" > "$d/ca.port" 2> "$d/ca.err" & echo $! >> "$T/pids"
  for _ in $(seq 1 100); do [ -s "$d/ca.port" ] && break; sleep 0.05; done
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
  cat > "$d/agensio.toml" <<CFG
[server]
workers = 1
pid_file = "$d/agensio.pid"
acme = { email = "admin@example.test", directory = "https://localhost:$(cat "$d/ca.port")/dir", ca = "$T/ca.pem", storage = "$d/certs" }
[log]
access = "off"
error = "$d/error.log"
level = "info"
[[site]]
server_name = ["a.test"]
listen = ["127.0.0.1:$port"]
root = "$d/www"
tls = "auto"
[[site]]
server_name = ["b.test"]
listen = ["127.0.0.1:$port"]
root = "$d/www"
tls = "auto"
CFG
  "$BIN" -c "$d/agensio.toml" > "$d/out" 2>&1 & SRV=$!; echo $SRV >> "$T/pids"
}
# reached CASE PATH: waits for the CA to have had this request.
reached() { for _ in $(seq 1 200); do grep -q "^$2 ok" "$T/$1/ca/requests" 2>/dev/null && return; sleep 0.05; done; echo "no request for $2"; }
# stopped CASE PATH: SIGTERM while the order waits behind that request; how soon the server is gone, and what it said and asked for.
stopped() {
  local t; reached "$1" "$2"; sleep 0.3; t=$(date +%s%N); kill "$SRV"; wait "$SRV"
  [ $(( ($(date +%s%N) - t) / 1000000 )) -lt 2000 ] && echo -n "at once" || echo -n "after $(( ($(date +%s%N) - t) / 1000000000 )) s"
  echo ", $(grep -c '^/order ok' "$T/$1/ca/requests") order, $(grep -c 'error.*acme: ' "$T/$1/error.log") failed, $(grep -c 'acme: a.test: the server stops, and this order with it' "$T/$1/error.log") given up"
}
# ended CASE PATH: waits for a.test's order to end; the seconds before each of its requests for PATH since the one before, and the end.
ended() {
  local end; for _ in $(seq 1 900); do end=$(grep -m1 -o 'certificate issued for a.test\|error.*acme: a.test: .*' "$T/$1/error.log" 2>/dev/null) && break; sleep 0.1; done
  LC_ALL=C awk -v p="$2" '$1 == "/order" && n++ {exit} $1 == p {printf "%.0f ", $2}' "$T/$1/ca/times"; sed 's/.*acme: a.test: //; s#https://[^/]*##' <<< "$end"
}
cases=()
( start silent "0" "0" hold; stopped silent /order > "$T/silent.got" ) & cases+=($!)
( start asking "9 30" "0"; stopped asking /challenge > "$T/asking.got" ) & cases+=($!)
( start name "1 86400" "0"; ended name /authz > "$T/name.got" ) & cases+=($!)
( start order "0" "1 3"; ended order /order/1 > "$T/order.got" ) & cases+=($!)
( start slow "0" "7 10"; ended slow /order/1 > "$T/slow.got" ) & cases+=($!)
# The order's five minutes are a twelfth of the schedule's hour: 20 seconds with an hour of 240.
( export AGENSIO_ACME_RETRY_SECONDS=240; start late "0" "99 7200"; ended late /order/1 > "$T/late.got" ) & cases+=($!)
wait "${cases[@]}"
check "a stop while the CA leaves a request without an answer: the server is gone at once, no order is failed and no other begins" \
  "at once, 1 order, 0 failed, 1 given up" "$(cat "$T/silent.got")"
check "  the same while the order waits to ask again" "at once, 1 order, 0 failed, 1 given up" "$(cat "$T/asking.got")"
check "a validation the CA suggests to ask about in a day: asked again ten seconds later, and the certificate is issued" \
  "0 0 10 certificate issued for a.test" "$(head -c 200 "$T/name.got")"
check "an order the CA says to ask about in 3 seconds: asked then, not before" "3 certificate issued for a.test" "$(head -c 200 "$T/order.got")"
check "an order the CA works on for more than a minute: its certificate is collected when it is ready" \
  "10 10 10 10 10 10 10 certificate issued for a.test" "$(head -c 200 "$T/slow.got")"
check "an order the CA says to ask about in two hours: asked once more when its time is over, and the next order waits those two hours" \
  "20 timed out waiting for /order/1 (next try in 2 hours)" "$(head -c 200 "$T/late.got")"
echo "acme-wait: $pass passed, $fail failed"
[ $fail = 0 ]
