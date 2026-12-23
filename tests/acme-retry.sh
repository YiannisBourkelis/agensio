#!/usr/bin/env bash
# What an automatic certificate's order does when the CA refuses it (docs/tls.md 2.2), against tests/acme-ca.py, a CA
# that refuses as it is told: a nonce is tried again with the one the refusal gave (RFC 8555 6.5), five times a request.
# usage: tests/acme-retry.sh build/agensio   (python3, openssl; no docker, no network)
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/agensio-acme-retry.XXXXXX"); mkdir -p "$T/www" "$T/ca"
pass=0; fail=0; SRV=; CA=
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
trap '[ -z "$SRV" ] || kill "$SRV" 2>/dev/null; [ -z "$CA" ] || kill "$CA" 2>/dev/null; wait 2>/dev/null; rm -rf -- "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" 2>/dev/null
python3 "$ROOT/tests/acme-ca.py" "$T/ca.pem" "$T/ca.key" "$T/ca" > "$T/ca.port" 2> "$T/ca.err" & CA=$!
for _ in $(seq 1 100); do [ -s "$T/ca.port" ] && break; sleep 0.05; done
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
cat > "$T/agensio.toml" <<CFG
[server]
workers = 1
pid_file = "$T/agensio.pid"
acme = { email = "admin@example.test", directory = "https://localhost:$(cat "$T/ca.port")/dir", ca = "$T/ca.pem", storage = "$T/certs" }
[log]
access = "off"
error = "$T/error.log"
level = "info"
[control]
socket = "$T/c.sock"
provision = false
[[site]]
server_name = ["a.test"]
listen = ["127.0.0.1:$PORT"]
root = "$T/www"
tls = "auto"
CFG
# order BAD_NONCES ORDER_ERROR: a fresh start, whose order goes out at once and fails; then the CA's requests and the log line.
order() {
  [ -z "$SRV" ] || { kill "$SRV"; wait "$SRV" 2>/dev/null; }
  rm -rf -- "$T/certs"; : > "$T/error.log"; : > "$T/ca/requests"; echo "$1" > "$T/ca/bad_nonces"; echo "$2" > "$T/ca/order_error"
  "$BIN" -c "$T/agensio.toml" > "$T/out" 2>&1 & SRV=$!
  failed 1
}
failed() { for _ in $(seq 1 200); do [ "$(grep -c 'error.*acme: a.test: ' "$T/error.log")" -ge "$1" ] && break; sleep 0.05; done; }
asked() { sort "$T/ca/requests" | uniq -c | awk '{printf "%s%s %s %s", (NR > 1 ? ", " : ""), $1, $2, $3}'; }

order 4 "403 unauthorized"
check "four refused nonces a request: each is sent again with the nonce the refusal gave, and the order is placed" \
  "4 /account badNonce, 1 /account ok, 4 /order badNonce, 1 /order ok" "$(asked)"
check "  and what is logged is the CA's answer to the order" "yes" "$(grep -q 'acme: a.test: newOrder: HTTP 403 urn:ietf:params:acme:error:unauthorized' "$T/error.log" && echo yes)"
order 99 "403 unauthorized"
check "a CA that takes no nonce is asked five times and no more" "5 /account badNonce" "$(asked)"
check "  and the log says so" "yes" "$(grep -q 'acme: a.test: .*/account refused five nonces in a row (badNonce)' "$T/error.log" && echo yes)"
echo "acme-retry: $pass passed, $fail failed"
[ $fail = 0 ]
