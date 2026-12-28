#!/usr/bin/env python3
"""What is meant for one connection alone does not cross the proxy, in either direction.

RFC 9110 7.6.1: an intermediary "MUST parse a received Connection header field before a message is forwarded and, for each
connection-option in this field, remove any header or trailer field(s) from the message with the same name as the
connection-option", and Connection itself; it SHOULD remove Proxy-Connection, Keep-Alive, TE, Transfer-Encoding and Upgrade
whether they are named or not. Several Connection lines are one list (5.3). Upgrade stays where it is what the answer says: a
101 (7.8) and a 426 (15.5.22), over HTTP/1.1, with "Connection: upgrade". Before 0.1.0-alpha.175 an answer kept its Upgrade
over HTTP/1.1 and the fields its Connection named over every protocol, and a request those of its second Connection line
(asked with Caddy's CVE-2026-55458).

- answer: an application's answer, whole and streamed, over HTTP/1.1, HTTP/2 and HTTP/3.
- 426 and 101: over HTTP/1.1; the 101's tunnel carries bytes.
- request: what a visitor sends over HTTP/1.1, in one Connection line and in two.

usage: python3 tests/connection-fields.py BINARY
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import importlib.util
from pathlib import Path
import socketserver
import sys
import tempfile
import threading

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server and its clients

OURS = ("Keep-Alive: timeout=5", "Proxy-Connection: keep-alive", "TE: trailers", "Trailer: X-T", "X-One: 1", "x-two: 2", "X-Three: 3")  # no Upgrade: each row says its own
LINES = ("Connection: Keep-Alive, X-One", "Connection:X-TWO ,, x-three")  # any case, any spaces, an empty element (5.6.1.2)
KEPT = ("X-Four: 4", "X-One-More: 5", "Set-Cookie: a=1")
GONE = {line.split(":")[0].lower() for line in OURS} | {"connection", "upgrade"}


class Application(socketserver.StreamRequestHandler):
    def handle(self):
        while self.rfile.readline():
            fields = []
            while (line := self.rfile.readline()) not in (b"\r\n", b""):
                fields.append(line.decode().rstrip())
            self.server.asked = fields
            switch = any(f.lower() == "upgrade: websocket" for f in fields)
            must = any(f.lower() == "x-must: 1" for f in fields)
            first = "101 Switching Protocols" if switch else "426 Upgrade Required" if must else "200 OK"
            upgrade = "websocket" if switch or must else "h2,h2c"
            self.wfile.write("\r\n".join([f"HTTP/1.1 {first}", *(() if switch else ("Content-Length: 2",)), KEPT[0], f"Upgrade: {upgrade}", *LINES, "Connection: Upgrade", *OURS, *KEPT[1:], "", "" if switch else "ok"]).encode())
            if switch:
                self.wfile.write(b"echo " + self.rfile.read(5))
                return


def fields_of(head):
    return [(n.strip().lower(), v.strip()) for n, _, v in (line.partition(": ") for line in head.partition("\r\n\r\n")[0].split("\r\n")[1:])]


def wrong(fields, allowed=()):
    """What is there and should not be, or is not there and should; `allowed` are the connection's fields the row expects."""
    here = [f for f in fields if f[0] in GONE and f not in allowed]
    missing = [f for f in (*fields_of("\r\n" + "\r\n".join(KEPT)), *allowed) if f not in fields]
    return " and ".join([*(f"{n}: {v} is there" for n, v in here), *(f"{n}: {v} is missing" for n, v in missing)]) or None


def switched(srv):
    with h2o.connect(srv) as sock:
        sock.sendall(b"GET / HTTP/1.1\r\nHost: hop-whole.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        got = h2o.head_of(sock)
        sock.sendall(b"hello")
        while b"echo hello" not in got and (more := sock.recv(4096)):
            got += more
    if not got.startswith(b"HTTP/1.1 101 ") or not got.endswith(b"\r\n\r\necho hello"):
        return f"no tunnel: {got!r}"
    return wrong(fields_of(got.decode()), (("upgrade", "websocket"), ("connection", "upgrade")))


def request(srv, app, lines):
    status = h2o.h1(srv, "GET", "/", [tuple(line.split(":", 1)) for line in (*KEPT[:2], "Upgrade: h2c", *lines, *OURS)], host="hop-whole.test")
    seen = {f.split(":")[0].lower() for f in app.asked}
    if status != 200 or GONE & seen or not {"x-four", "x-one-more"} <= seen:
        return f"answered {status}; at the application: {app.asked}"
    return None


def main():
    app = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Application)
    app.daemon_threads = True
    threading.Thread(target=app.serve_forever, daemon=True).start()
    site = lambda name, more: f'[[site]]\nserver_name = ["hop-{name}.test"]\n@COMMON@app = "proxy"\nupstream = "http://127.0.0.1:{app.server_address[1]}"\n{more}'
    with tempfile.TemporaryDirectory(prefix="agensio-fields-") as folder:
        srv = h2o.Server(sys.argv[1], folder, more=site("whole", "") + site("streamed", "proxy = { buffering = false }\n"))
        rows = {}
        for ask in (h2o.h1, h2o.h2, h2o.h3):
            for name in ("whole", "streamed"):
                rows[f"answer, {name}, over {ask.__name__}"] = lambda ask=ask, name=name: wrong(fields_of(ask(srv, "GET", "/", host=f"hop-{name}.test", whole=True)[1]))
            offered = (("upgrade", "websocket"), ("connection", "upgrade")) if ask is h2o.h1 else ()
            rows[f"426 over {ask.__name__}"] = lambda ask=ask, offered=offered: wrong(fields_of(ask(srv, "GET", "/", [("X-Must", "1")], host="hop-whole.test", whole=True)[1]), offered)
        rows["101"] = lambda: switched(srv)
        rows["request, one Connection line"] = lambda: request(srv, app, ["Connection: x-one,X-Two , X-THREE"])
        rows["request, two Connection lines"] = lambda: request(srv, app, LINES)
        failed = 0
        for name, row in rows.items():
            fail = row()
            print(f"{'ok   ' if fail is None else 'FAIL '} {name}{'' if fail is None else ': ' + fail}", flush=True)
            failed += fail is not None
        if fail := srv.stop():
            failed += 1
            print("FAIL ", fail)
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
