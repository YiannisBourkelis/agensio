#!/usr/bin/env bash
# Reload without restart (H1): the configuration file is rewritten and the running server
# is told to switch (`agensio reload`, i.e. SIGHUP). Checks that a keep-alive connection
# opened before the reload serves the new configuration on its next request without
# reconnecting, that a request in flight during the reload finishes, that a listener can
# be added and removed, that a connection on a removed listener finishes its request and
# is then closed, that a broken file is refused and the old configuration keeps serving,
# and that a wrk load across a reload sees no error at all.
# usage: tests/reload.sh build/agensio   (needs build/agensio_upstream and wrk)
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
T=$ROOT/bench/tmp/reload; rm -rf "$T"; mkdir -p "$T/v1" "$T/v2" "$T/logs"
echo "version one" > "$T/v1/index.html"; echo "version two" > "$T/v2/index.html"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
write_config() {  # root [extra-site-toml]
  cat > "$T/agensio.toml" <<EOF
[server]
workers = 2
pid_file = "$T/agensio.pid"
protocols = ["h2c", "h2", "h1"]
${SERVER_EXTRA:-}
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/control.sock"
audit = "$T/logs/audit.log"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:8097"]
root = "$1"
${2:-}
EOF
}
# The file the cache rows below warm up, written now: a file modified within the last two seconds is
# served uncached (file_settled), so it must be older than that by the time it is asked for.
for i in $(seq 1 200); do echo "body { margin: 0; padding: 0; color: #333; } .k$i { display: block; }"; done > "$T/v2/warm.css"
printf '/* one */ body { margin: 0 }\n' > "$T/v1/warm.css"
"$ROOT/build/agensio_upstream" -p 9110 >/dev/null 2>&1 & UP=$!
write_config "$T/v1"
"$BIN" -c "$T/agensio.toml" > "$T/server.out" 2>&1 & SRV=$!
trap 'kill $SRV $UP 2>/dev/null; wait $SRV $UP 2>/dev/null' EXIT
for _ in $(seq 1 50); do nc -z 127.0.0.1 8097 2>/dev/null && break; sleep 0.1; done
B=http://127.0.0.1:8097
check "v1 served" "version one" "$(curl -sS $B/)"
check "pid file written" "$SRV" "$(cat "$T/agensio.pid")"

# A keep-alive connection across the reload: opened on v1, second request after the switch.
write_config "$T/v2" "
[[site.location]]
path = \"/slow/\"
upstream = \"http://127.0.0.1:9110/\"

[[site]]
server_name = [\"*\"]
listen = [\"127.0.0.1:8098\"]
root = \"$T/v2\"
access_log = \"$T/logs/site8098.log\""
ka=$(python3 - <<PYT
import socket, subprocess, time
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(5)
def get(path):
    s.sendall(("GET %s HTTP/1.1\\r\\nHost: k\\r\\n\\r\\n" % path).encode())
    data = b""
    while b"\\r\\n\\r\\n" not in data: data += s.recv(4096)
    head, body = data.split(b"\\r\\n\\r\\n", 1)
    length = int([l for l in head.decode().split("\\r\\n") if l.lower().startswith("content-length")][0].split(":")[1])
    while len(body) < length: body += s.recv(4096)
    return head.split(b"\\r\\n")[0].decode(), body.decode().strip(), b"connection: close" in head.lower()
first = get("/")
r = subprocess.run(["$BIN", "reload", "-c", "$T/agensio.toml"], capture_output=True, text=True)
time.sleep(0.5)
second = get("/")
print(first[1], "|", second[1], "|", "closed" if second[2] else "kept", "|", r.returncode)
PYT
)
check "keep-alive connection serves v2 after the reload, no close" "version one | version two | kept | 0" "$ka"
check "new listener 8098 answers" "version two" "$(curl -sS http://127.0.0.1:8098/)"
# The same over HTTP/2 (phase G): the connection picks up the new generation at its next
# stream, without a GOAWAY, and stays open. Reloading back and forth keeps the file valid.
if python3 -c 'import h2' 2>/dev/null; then
  write_config "$T/v1"
  h2ka=$(python3 tests/h2/reload_client.py 8097 / -- "$BIN" reload -c "$T/agensio.toml")
  check "h2: a connection serves the new configuration after the reload, no GOAWAY, stays open" "version two | version one | none | open | 0" "$h2ka"
  write_config "$T/v2" "
[[site.location]]
path = \"/slow/\"
upstream = \"http://127.0.0.1:9110/\"

[[site]]
server_name = [\"*\"]
listen = [\"127.0.0.1:8098\"]
root = \"$T/v2\"
access_log = \"$T/logs/site8098.log\""
  "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1
fi
curl -sS -o /dev/null "http://127.0.0.1:8098/?marker=reload-added-log"; sleep 1.3
check "a log file the reload added receives the requests (no silent drop)" "1" "$(grep -c 'marker=reload-added-log' "$T/logs/site8098.log" 2>/dev/null)"
# Without -c only the system's places are looked at (docs/security-findings.md L10), never this folder. Asked of -t,
# since a reload would reach the server of a machine that has one.
check "without -c the agensio.toml of the current folder is not taken" "0" "$(cd "$T" && "$BIN" -t 2>&1 | grep -c -e "$T" -e ': agensio.toml')"
check "new proxy location works" '{"ok":true,"service":"upstream"}' "$(curl -sS $B/slow/json)"
check "reload logged" "yes" "$(grep -q 'reloaded .*2 site(s), 2 listener(s), 2 bound, 0 closed' "$T/logs/error.log" && echo yes)"

# A request in flight (1.5 s at the origin) survives a reload that removes its location
# and the 8098 listener; a keep-alive connection on 8098 finishes and is then closed.
write_config "$T/v2"
inflight=$(python3 - <<PYT
import socket, subprocess, time
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(10)
s.sendall(b"GET /slow/slow?ms=1500 HTTP/1.1\\r\\nHost: i\\r\\n\\r\\n")
r = socket.create_connection(("127.0.0.1", 8098)); r.settimeout(5)
r.sendall(b"GET / HTTP/1.1\\r\\nHost: r\\r\\n\\r\\n")
d = b""
while b"version two" not in d: d += r.recv(4096)
time.sleep(0.2)
subprocess.run(["$BIN", "reload", "-c", "$T/agensio.toml"], capture_output=True)
time.sleep(0.3)
data = b""
while b"\\r\\n\\r\\n" not in data: data += s.recv(4096)
status = data.split(b"\\r\\n")[0].decode()
r.sendall(b"GET / HTTP/1.1\\r\\nHost: r\\r\\n\\r\\n")
d = b""
try:
    while True:
        c = r.recv(4096)
        if not c: break
        d += c
    closed = "then closed"
except socket.timeout:
    closed = "still open"
served = "served" if b"version two" in d else "not served"
print(status, "|", "close-header" if b"connection: close" in d.lower() else "no-close-header", served, closed)
PYT
)
check "in-flight request finished on the old configuration; removed listener's connection served once, told to close, closed" "HTTP/1.1 200 OK | close-header served then closed" "$inflight"
check "removed listener refuses new connections" "000" "$(code --max-time 2 http://127.0.0.1:8098/ 2>/dev/null)"
# Over HTTP/2 a connection on a removed listener serves its next stream from the old
# configuration, then gets a GOAWAY and is closed.
if python3 -c 'import h2' 2>/dev/null; then
  write_config "$T/v2" "
[[site]]
server_name = [\"*\"]
listen = [\"127.0.0.1:8098\"]
root = \"$T/v2\""
  "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1
  for _ in $(seq 1 30); do nc -z 127.0.0.1 8098 2>/dev/null && break; sleep 0.1; done
  write_config "$T/v2"
  h2rm=$(python3 tests/h2/reload_client.py 8098 / -- "$BIN" reload -c "$T/agensio.toml")
  check "h2: a connection on a removed listener is served once more, then GOAWAY and closed" "version two | version two | goaway | closed | 0" "$h2rm"
  check "h2: the removed listener is gone again" "000" "$(code --max-time 2 http://127.0.0.1:8098/ 2>/dev/null)"
fi
check "removed location is gone" "404" "$(code $B/slow/json)"

# The file cache across a reload (2026-11-02, the alpha.119 report): a location whose serving did
# not change keeps its entries and their compressed copies, so the first answer after the reload is
# the copy, made before it; a changed root starts that location over, and the entries of the
# generation that ended are dropped at once (status's cache.entries), not left to the LRU.
CS=$T/control.sock
cache_config() { SERVER_EXTRA="${2:-}" write_config "$1" 'response_compression = { enabled = true, codings = ["gzip"] }'; }  # root [server extra]
enc() { curl -sS -o /dev/null -D - -H 'Accept-Encoding: gzip' "$B/warm.css" | tr -d '\r' | awk 'tolower($1) == "content-encoding:" {print $2; f=1} END {if (!f) print "identity"}'; }
cache_entries() { curl -sS --unix-socket "$CS" http://control/v1/status | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["cache"]["entries"]))'; }
cache_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3
first=$(enc); sleep 0.6; warm=$(enc)
logged_since() { tail -n +"$(($1 + 1))" "$T/logs/error.log" | grep -c "$2"; }  # lines the log gained after line $1
mark=$(wc -l < "$T/logs/error.log")
cache_config "$T/v2" 'server_header = "web"'  # a change elsewhere: the location's serving is the same
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3
check "cache kept across a reload that changed nothing of the location: the copy answers at once, the log says so" \
  "identity gzip gzip web 1" "$first $warm $(enc) $(curl -sS -o /dev/null -D - "$B/" | tr -d '\r' | awk 'tolower($1) == "server:" {print $2}') $(logged_since "$mark" 'cache kept across the reload for 1 site(s), 1 location(s)$')"
entries_v2=$(cache_entries)
mark=$(wc -l < "$T/logs/error.log")
cache_config "$T/v1"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5
check "a changed root starts the location over: its old entries dropped before any request, the new file served, the log names the change" \
  "yes 0 /* one */ 1 1" "$([ "$entries_v2" -ge 2 ] && echo yes || echo "$entries_v2") $(cache_entries) $(curl -sS "$B/warm.css" | head -c 9) $(logged_since "$mark" 'started over where the serving changed: \* (/: root)') $(logged_since "$mark" 'entries of locations the reload replaced dropped')"
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3
check "back on v2" "version two" "$(curl -sS $B/)"

# The server's addresses are restart-only (docs/configuration.md 1c): a reload that finds listen_plain
# in the file keeps the running addresses, names the keys, and binds nothing.
mark=$(wc -l < "$T/logs/error.log")
SERVER_EXTRA='listen_plain = ["127.0.0.1:18097"]' write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3
check "1c: listen_plain added to the main file is a restart-only change: the reload names that key alone (not listen_tls: a flag per key since alpha.121) and opens nothing" "1 closed version two" \
  "$(logged_since "$mark" 'reload: listen_plain changed on disk and take effect at a restart') $(nc -z 127.0.0.1 18097 2>/dev/null && echo open || echo closed) $(curl -sS $B/)"
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3

# The connection limits apply on reload (audit 2026-10-07, item 2.7): a connection
# opened after a reload that lowers idle_timeout from the boot value (15 s) to 2 s is
# closed about 2 s after its response, over HTTP/1 and over HTTP/2. Before the fix both
# protocols kept the boot value until a restart.
SERVER_EXTRA="idle_timeout = 2" write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5
idle_h1=$(python3 - <<'PYT'
import socket, time
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(9)
s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
data = b""
while b"version two" not in data: data += s.recv(4096)
t0 = time.monotonic()
try:
    while s.recv(4096): pass
    took = time.monotonic() - t0
    print("closed within 4 s" if took < 4 else "closed after %d s" % took)
except socket.timeout:
    print("still open after 9 s")
PYT
)
check "h1: idle_timeout lowered by a reload applies to a new connection" "closed within 4 s" "$idle_h1"
if python3 -c 'import h2' 2>/dev/null; then
idle_h2=$(python3 - <<'PYT'
import socket, time
import h2.connection, h2.config, h2.events
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(9)
c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
c.initiate_connection()
c.send_headers(1, [(":method", "GET"), (":path", "/"), (":scheme", "http"), (":authority", "t")], end_stream=True)
s.sendall(c.data_to_send())
done = False
while not done:
    for e in c.receive_data(s.recv(65536)):
        if isinstance(e, h2.events.StreamEnded): done = True
    s.sendall(c.data_to_send())
t0 = time.monotonic()
try:
    while s.recv(65536): pass
    took = time.monotonic() - t0
    print("closed within 4 s" if took < 4 else "closed after %d s" % took)
except socket.timeout:
    print("still open after 9 s")
PYT
)
check "h2: idle_timeout lowered by a reload applies to a new connection" "closed within 4 s" "$idle_h2"
fi
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3

# A reload that changes trusted_proxies applies to the connections already open (2026-10-07).
# Two bugs: the verdict "this peer is a trusted proxy" was cached per connection and kept
# across reloads (a proxy taken off the list kept choosing the client address, h1 and h2),
# and with the list emptied an HTTP/1 connection kept the previous request's forwarded
# address. One keep-alive connection, a request before and one after the reload.
trust_case() {  # protocol marker replacement-for-the-trusted-line
  SERVER_EXTRA='trusted_proxies = ["127.0.0.1"]' write_config "$T/v2"
  "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5
  python3 - "$BIN" "$T" "$1" "$2" "$3" <<'PYT'
import socket, subprocess, sys, time
bin_, t, proto, marker, repl = sys.argv[1:6]
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(5)
if proto == "h2":
    import h2.connection, h2.config, h2.events
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    c.initiate_connection(); s.sendall(c.data_to_send())
    sid = [1]
def get(path, xff):
    if proto == "h1":
        s.sendall(("GET %s HTTP/1.1\r\nHost: k\r\nX-Forwarded-For: %s\r\n\r\n" % (path, xff)).encode())
        data = b""
        while b"version two" not in data: data += s.recv(4096)
        return
    n = sid[0]; sid[0] += 2
    c.send_headers(n, [(":method", "GET"), (":path", path), (":scheme", "http"), (":authority", "k"), ("x-forwarded-for", xff)], end_stream=True)
    s.sendall(c.data_to_send())
    done = False
    while not done:
        for e in c.receive_data(s.recv(65536)):
            if isinstance(e, h2.events.StreamEnded) and e.stream_id == n: done = True
        s.sendall(c.data_to_send())
get("/?%s-before" % marker, "203.0.113.30")
cfg = open(t + "/agensio.toml").read().replace('trusted_proxies = ["127.0.0.1"]', repl)
open(t + "/agensio.toml", "w").write(cfg)
subprocess.run([bin_, "reload", "-c", t + "/agensio.toml"], capture_output=True); time.sleep(0.5)
get("/?%s-after" % marker, "203.0.113.31")
print("ok")
PYT
}
first() { grep -F "$1" "$T/logs/access.log" | tail -1 | cut -d' ' -f2; }  # the client: the second field of a vhost_combined line (host:port first)
r1=$(trust_case h1 trust-h1-other 'trusted_proxies = ["10.255.255.1"]')
r2=$(trust_case h1 trust-h1-none '')
if python3 -c 'import h2' 2>/dev/null; then r3=$(trust_case h2 trust-h2-other 'trusted_proxies = ["10.255.255.1"]'); fi
sleep 1.3
check "h1: a reload that takes the peer off trusted_proxies applies to its open connection" "ok 203.0.113.30 127.0.0.1" "$r1 $(first trust-h1-other-before) $(first trust-h1-other-after)"
check "h1: a reload that empties trusted_proxies leaves no forwarded address behind on an open connection" "ok 203.0.113.30 127.0.0.1" "$r2 $(first trust-h1-none-before) $(first trust-h1-none-after)"
if python3 -c 'import h2' 2>/dev/null; then
check "h2: a reload that takes the peer off trusted_proxies applies to its open connection" "ok 203.0.113.30 127.0.0.1" "$r3 $(first trust-h2-other-before) $(first trust-h2-other-after)"
fi
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3

# What a script is told of the server's own address comes from the configuration the request is served with:
# before 0.1.0-alpha.174 a kept HTTP/1.1 connection went on with the one of its first request, freed by the
# reload, and 20 of 50 scripts got other bytes for SERVER_ADDR.
mkdir -p "$T/cgi"; printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\n$SERVER_ADDR $SERVER_PORT\\n"\n' > "$T/cgi/addr.cgi"; chmod +x "$T/cgi/addr.cgi"
addr=$(python3 - "$BIN" "$T" <<'PYT'
import http.client, subprocess, sys, time
bin_, t = sys.argv[1:]
text = open(t + "/agensio.toml").read()
c, seen = http.client.HTTPConnection("127.0.0.1", 8097, timeout=5), {}
for n in range(8):
    open(t + "/agensio.toml", "w").write(text + '[[site.location]]\npath = "/cgi/"\nalias = "%s/cgi"\ncgi = { env = { N = "%d" } }\n' % (t, n))
    subprocess.run([bin_, "reload", "-c", t + "/agensio.toml"], capture_output=True); time.sleep(0.2)
    try:
        for _ in range(5):
            c.request("GET", "/cgi/addr.cgi"); said = c.getresponse().read()
            seen[said] = seen.get(said, 0) + 1
    except (OSError, http.client.HTTPException) as e:
        seen[repr(e)] = 1
        break
print(seen)
PYT
)
check "h1: a script asked over a connection older than the reload is told the server's own address" "{b'127.0.0.1 8097\n': 40}" "$addr"
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3

# A kept HTTP/1 connection takes a shorter idle_timeout from its next request after a reload
# (alpha.51 VPS report): idle 15 s at boot, a request at T0, a reload to 2 s, a request at
# T0+4.7 (after the 2 s shed tick armed the timer for the old deadline, T0+15), then idle. The
# connection closed 10.5 s after that request; HTTP/2 closed 2 s after it.
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5
kept_idle=$(python3 - "$BIN" "$T" <<'PYT'
import socket, subprocess, sys, time
bin_, t = sys.argv[1], sys.argv[2]
s = socket.create_connection(("127.0.0.1", 8097)); s.settimeout(20)
def get():
    s.sendall(b"GET / HTTP/1.1\r\nHost: k\r\n\r\n")
    data = b""
    while b"version two" not in data: data += s.recv(4096)
t0 = time.monotonic()
get()
cfg = open(t + "/agensio.toml").read().replace("[server]\n", "[server]\nidle_timeout = 2\n", 1)
open(t + "/agensio.toml", "w").write(cfg)
subprocess.run([bin_, "reload", "-c", t + "/agensio.toml"], capture_output=True)
time.sleep(max(0.0, t0 + 4.7 - time.monotonic()))
get()
t1 = time.monotonic()
try:
    while s.recv(4096): pass
    took = time.monotonic() - t1
    print("closed within 3.5 s" if took < 3.5 else "closed after %.1f s" % took)
except socket.timeout:
    print("still open after 20 s")
PYT
)
check "h1: a kept connection takes a shorter idle_timeout from its next request after a reload, not from the timer armed before it" "closed within 3.5 s" "$kept_idle"
write_config "$T/v2"
"$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.3

# A broken file is refused by the command before signalling, and by the server if signalled.
printf '[[site]]\nlisten = ["127.0.0.1:8097"]\nroot = "%s"\n[[site]\n' "$T/v2" > "$T/agensio.toml"
"$BIN" reload -c "$T/agensio.toml" > "$T/reload.out" 2>&1; rc=$?
check "reload command refuses a broken file" "1" "$rc"
kill -HUP $SRV; sleep 0.3
check "server refuses a broken file on SIGHUP, keeps serving" "version two yes" "$(curl -sS $B/) $(grep -q 'reload refused' "$T/logs/error.log" && echo yes)"
# A privileged port as an unprivileged user cannot be bound (the upstream's port would
# bind: both sides set SO_REUSEPORT).
printf '[[site]]\nlisten = ["127.0.0.1:8097"]\nroot = "%s"\n[[site]]\nlisten = ["127.0.0.1:80"]\nroot = "%s"\n' "$T/v2" "$T/v2" > "$T/agensio.toml"
kill -HUP $SRV; sleep 0.3
# Only where port 80 is privileged: a container (Docker sets ip_unprivileged_port_start = 0)
# lets anyone bind it, and the reload then succeeds, which is not what is under test.
if [ "$(id -u)" != 0 ] && [ "$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)" -gt 80 ]; then
check "a listener that cannot bind refuses the reload, nothing changed" "version two yes" "$(curl -sS $B/) $(grep -q 'reload refused: cannot bind 127.0.0.1:80' "$T/logs/error.log" && echo yes)"
else
echo "skip a listener that cannot bind refuses the reload (port 80 is not privileged here)"
fi

# [server] server_header on reload (the alpha.109 report): the reference says a reload applies it,
# and before alpha.110 every answer kept the value the server started with. Each step over
# HTTP/1, over HTTP/2 (h2c) and on a 404.
server_of() { curl -sS -D - -o /dev/null "$@" | tr -d '\r' | awk 'tolower($1)=="server:"{v=$2} END{print v==""?"-":v}'; }
servers() { echo "$(server_of $B/) $(server_of --http2-prior-knowledge $B/) $(server_of $B/nothing)"; }
SERVER_EXTRA='server_header = ""' write_config "$T/v2"; "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5; s1=$(servers)
SERVER_EXTRA='server_header = "web"' write_config "$T/v2"; "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5; s2=$(servers)
write_config "$T/v2"; "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1; sleep 0.5; s3=$(servers)
check "server_header follows a reload: none, then web, then agensio again; HTTP/1, HTTP/2 and a 404 alike" \
  "- - - | web web web | agensio agensio agensio" "$s1 | $s2 | $s3"

# Listeners added while every worker accepts (the memory-safety review of 2026-11-19, M11). With
# SO_REUSEPORT every worker has an acceptor per listener, all kept in one table. A reload that adds a
# listener grows that table on worker 0, and until 0.1.0-alpha.152 every worker looked its acceptor up
# in the table by index at each accept: a read of storage the growth had just released. Here wrk opens
# a connection per request (Connection: close), so both workers accept without pause, while eight
# reloads add a listener each (the table grows from 2 acceptors to 18, moving four times), one reload
# removes the eight, and one adds them again, into the places the closed acceptors left. What any
# build holds: every listener answers at once when added, is closed when removed, no request fails,
# the server lives. The race itself is ThreadSanitizer's to show (scripts/tsan-check.sh reload):
# Server::open_acceptor against Server::start_accept.
# Each added site has an access log of its own, so each reload also adds a file to the table of log
# files while both workers write their lines of the load through it: the same flaw there (M12,
# LogRegistry::add against LogRegistry::sink), shown the same way.
wrk -t4 -c32 -d10s -H 'Connection: close' $B/ > "$T/wrk-accept.txt" 2>&1 &
W=$!
answers_on() { curl -sS --max-time 2 "http://127.0.0.1:$1/" 2>/dev/null | grep -c 'version two'; }
reload_and_wait() {  # the port that must answer (or, with "closed", refuse) once the reload is in
  "$BIN" reload -c "$T/agensio.toml" > /dev/null 2>&1
  for _ in $(seq 1 60); do
    if nc -z 127.0.0.1 "$1" 2>/dev/null; then [ "${2:-}" = closed ] || break; else [ "${2:-}" = closed ] && break; fi
    sleep 0.05
  done
}
added=""; answers=""
for p in 8201 8202 8203 8204 8205 8206 8207 8208; do
  added="$added
[[site]]
server_name = [\"*\"]
listen = [\"127.0.0.1:$p\"]
root = \"$T/v2\"
access_log = \"$T/logs/added-$p.log\""
  sleep 0.4
  write_config "$T/v2" "$added"
  reload_and_wait $p
  answers="$answers$(answers_on $p)"
done
write_config "$T/v2"
reload_and_wait 8208 closed
gone="$(code --max-time 2 http://127.0.0.1:8201/ 2>/dev/null) $(code --max-time 2 http://127.0.0.1:8208/ 2>/dev/null)"
sleep 0.3
write_config "$T/v2" "$added"
reload_and_wait 8208
again="$(answers_on 8201)$(answers_on 8208)"
wait $W
check "eight listeners added one by one while both workers accept a connection per request, removed, added again: each answers at once, the removed are closed, no request fails" \
  "11111111 | 000 000 | 11 | yes" \
  "$answers | $gone | $again | $(grep -qE 'Socket errors|Non-2xx' "$T/wrk-accept.txt" && echo "errors: $(grep -E 'Socket errors|Non-2xx' "$T/wrk-accept.txt" | tr -s ' ' | tr '\n' ' ')" || { awk '/requests in/{print ($1 > 2000) ? "yes" : "too few: " $1}' "$T/wrk-accept.txt"; })"
write_config "$T/v2"
reload_and_wait 8208 closed
check "the site still answers once the eight are removed for good" "version two" "$(curl -sS $B/)"

# Without SO_REUSEPORT (reuse_port = "off", what macOS and the BSDs have by default) one acceptor on
# worker 0 hands each connection to the workers in turn. Until 0.1.0-alpha.152 its handler, on worker
# 0's loop, read the other worker's configuration pointer, which that worker replaces on its own loop
# at every reload (the memory-safety review of 2026-11-19, M15). A server of its own with two workers,
# a connection per request, a reload every 30 ms that flips the root (the two accesses meet only when
# an accept is being handled while the other worker switches, a window of microseconds a reload). What
# any build holds: no request fails and the last root answers; the race is ThreadSanitizer's to show
# (Server::start_accept's handler against the switch in Server::switch_to).
N=$T/noreuse; mkdir -p "$N"
noreuse_config() {  # root
  cat > "$N/agensio.toml" <<EOF
[server]
workers = 2
reuse_port = "off"
pid_file = "$N/agensio.pid"
[log]
access = "off"
error = "$N/error.log"
level = "info"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:8297"]
root = "$1"
EOF
}
noreuse_config "$T/v1"
"$BIN" -c "$N/agensio.toml" > "$N/server.out" 2>&1 & NSRV=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8297 2>/dev/null && break; sleep 0.1; done
wrk -t2 -c16 -d6s -H 'Connection: close' http://127.0.0.1:8297/ > "$N/wrk.txt" 2>&1 &
W=$!
for i in $(seq 1 75); do noreuse_config "$T/v2"; kill -HUP $NSRV; sleep 0.03; noreuse_config "$T/v1"; kill -HUP $NSRV; sleep 0.03; done
noreuse_config "$T/v2"; kill -HUP $NSRV
wait $W
for _ in $(seq 1 40); do [ "$(curl -sS http://127.0.0.1:8297/ 2>/dev/null)" = "version two" ] && break; sleep 0.05; done
check "a shared acceptor across reloads, a connection per request: no request fails, the last root answers" "yes version two" \
  "$(grep -qE 'Socket errors|Non-2xx' "$N/wrk.txt" && echo "errors: $(grep -E 'Socket errors|Non-2xx' "$N/wrk.txt" | tr -s ' ' | tr '\n' ' ')" || { awk '/requests in/{print ($1 > 1000) ? "yes" : "too few: " $1}' "$N/wrk.txt"; }) $(curl -sS http://127.0.0.1:8297/)"
kill $NSRV; wait $NSRV 2>/dev/null
check "the shared-acceptor server stops on SIGTERM" "0" "$?"

# Load across reloads: wrk hammers 8097 while the configuration flips between v1 and v2
# three times; every response is a 2xx and no socket error happens.
write_config "$T/v2"
wrk -t4 -c64 -d6s --latency $B/ > "$T/wrk.txt" 2>&1 &
W=$!
for i in 1 2 3; do sleep 1; write_config "$T/v1"; kill -HUP $SRV; sleep 1; write_config "$T/v2"; kill -HUP $SRV; done
wait $W
check "wrk across six reloads: no errors, no non-2xx, enough requests" "yes" "$(grep -qE 'Socket errors|Non-2xx' "$T/wrk.txt" && echo no || { awk '/requests in/{print ($1 > 10000) ? "yes" : "too few"}' "$T/wrk.txt"; })"
check "the server survived" "version two" "$(curl -sS $B/)"
echo "reload: $pass passed, $fail failed  ($(awk '/Requests\/sec/{print $2}' "$T/wrk.txt") req/s during the reload storm)"
[ $fail = 0 ]
