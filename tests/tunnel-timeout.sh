#!/usr/bin/env bash
# A tunnel write that does not finish within proxy.send_timeout ends the tunnel (the follow-up of the 2026-10-04
# incident): before, a client that stopped reading held its connection and the origin's until the kernel gave
# up, fifteen minutes. A private instance with send_timeout = 2 and an origin with three paths: /flood sends
# without pause (its client stops reading), /sink never reads (its client sends without pause), /quiet only
# waits (its client sends four bytes after 5 s): the first two are cut, in each direction (the flood's origin
# within 10 s, while its client still holds the connection for 14), the quiet one, with nothing waiting to be
# written, stays.
# usage: tests/tunnel-timeout.sh build/agensio   (python3; the origin and the server on ports 18448, 18449 and 18991)
set -uo pipefail
BIN="${1:-build/agensio}"
T=$(mktemp -d "${TMPDIR:-/tmp}/agensio-tunnel.XXXXXX")
printf '[server]\nworkers = 1\n[log]\naccess = "off"\nerror = "%s/error.log"\nlevel = "info"\n[[site]]\nserver_name = ["tun.test"]\nlisten = ["127.0.0.1:18448"]\napp = "proxy"\nupstream = "http://127.0.0.1:18991"\nproxy = { send_timeout = 2 }\n[[site]]\nserver_name = ["idle.test"]\nlisten = ["127.0.0.1:18449"]\napp = "proxy"\nupstream = "http://127.0.0.1:18991"\nproxy = { tunnel_timeout = 2 }\n' "$T" > "$T/agensio.toml"
python3 - > "$T/origin.log" 2>&1 <<'PYT' &
import socket, threading, time
def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d: return
        buf += d
    path = buf.split(b" ")[1]
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
    if path == b"/flood":
        t0 = time.time()
        try:
            while True: c.sendall(b"x" * 65536)
        except OSError:
            print("flood closed after", "early" if time.time() - t0 < 10 else "late", flush=True)  # its client lets go after 14 s
    elif path == b"/quiet":
        while True:
            d = c.recv(4096)
            if not d: break
            print("quiet got", len(d), flush=True)
    else:
        time.sleep(60)  # /sink: never reads
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18991)); s.listen(8)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
PYT
TUO=$!
"$BIN" -c "$T/agensio.toml" > "$T/server.out" 2>&1 & TUP=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18448 2>/dev/null && nc -z 127.0.0.1 18991 2>/dev/null && break; sleep 0.1; done
python3 - > "$T/clients.log" 2>&1 <<'PYT'
import socket, threading, time
def upgrade(path, rcvbuf=None, port=18448, host=b"tun.test"):
    s = socket.socket()
    if rcvbuf: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.connect(("127.0.0.1", port))
    s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(1)  # byte by byte: nothing past the head is taken
        if not d: break
        head += d
    return s, head.split(b" ")[1] if b" " in head else b"-"
out = {}
def flood():  # reads the 101 and stops: the origin's bytes pile up towards it
    s, code = upgrade(b"/flood", 4096)
    out["flood"] = code.decode()
    time.sleep(14)
def sink():  # sends without pause towards an origin that never reads
    s, code = upgrade(b"/sink")
    s.settimeout(0.5)
    end = time.time() + 14
    state = "open"
    while time.time() < end:
        try:
            s.send(b"y" * 65536)
        except socket.timeout:
            continue
        except OSError:
            state = "closed"
            break
    out["sink"] = code.decode() + ":" + state
def quiet():  # nothing either way for 5 s, then four bytes: the tunnel still carries them
    s, code = upgrade(b"/quiet")
    time.sleep(5)
    try:
        s.sendall(b"ping")
        out["quiet"] = code.decode() + ":sent"
    except OSError:
        out["quiet"] = code.decode() + ":closed"
    time.sleep(1)
def idle():  # tunnel_timeout = 2 on its site: nothing moves, so the tunnel ends after 2 s
    s, code = upgrade(b"/quiet", port=18449, host=b"idle.test")
    s.settimeout(6)
    try:
        out["idle"] = code.decode() + (":closed" if s.recv(16) == b"" else ":data")
    except socket.timeout:
        out["idle"] = code.decode() + ":open"
    except OSError:
        out["idle"] = code.decode() + ":closed"
ts = [threading.Thread(target=f) for f in (flood, sink, quiet, idle)]
for t in ts: t.start()
for t in ts: t.join()
print("flood", out.get("flood"), "sink", out.get("sink"), "quiet", out.get("quiet"), "idle", out.get("idle"), flush=True)
PYT
want="flood 101 sink 101:closed quiet 101:sent idle 101:closed|flood closed after early|quiet got 4|yes yes"
got="$(cat "$T/clients.log")|$(grep -m1 '^flood closed' "$T/origin.log")|$(grep -m1 '^quiet got' "$T/origin.log")|$(grep -q 'the client took nothing for 2 s, a write of [0-9]* bytes waiting' "$T/error.log" && echo yes || echo no) $(grep -q 'the origin took nothing for 2 s, a write of [0-9]* bytes waiting' "$T/error.log" && echo yes || echo no)"
kill -INT $TUP 2>/dev/null; kill $TUO 2>/dev/null; wait $TUP $TUO 2>/dev/null
rm -rf -- "$T"
[ "$got" = "$want" ] || { echo "FAIL expected [$want] got [$got]"; exit 1; }
