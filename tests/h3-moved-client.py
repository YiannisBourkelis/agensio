#!/usr/bin/env python3
"""HTTP/3: whose request it is, once its client has moved to another address.

A QUIC connection goes on when its client's address changes, as a phone's does from wifi to its network (RFC 9000 9). A packet
from the new address proves nothing: its source can be anybody's (9.3.1). The server asks with a PATH_CHALLENGE and the address
is the client's once the answer has come (8.2). So an address rule, both logs, fail2ban behind them and the application go by the
first address before that answer (nginx went by the new one at once, CVE-2026-40460) and by the new one after it: before
0.1.0-alpha.176 agensio went by the first for the connection's life.

Clients at 127.0.0.1 that move to 127.0.0.2, a server for each row:
- moved: address rules for the one and for the other, a wrong password's line in the error log, the access log, and what a
  proxied application and a script are told, before the move and after it, and after one more, back again.
- unproven: requests sent from 127.0.0.2 by somebody who does not answer there: judged and logged as the first address's, and
  the client goes on.
- running: an upload begun before the move and ended after it: the application and the access log name the address it began
  with, the next request's the new one.
- trusted: 127.0.0.2 is a trusted proxy, 127.0.0.1 is not: X-Forwarded-For is believed after the move alone.

usage: python3 tests/h3-moved-client.py BINARY [--rows a,b]
Requires aioquic, hyperframe, hpack (python3-h2) and openssl. Exit 1 on any failed row.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
from pathlib import Path
import re
import socket
import tempfile
import time

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server, with an application and a script behind it

ONE, TWO = "127.0.0.1", "127.0.0.2"
SITE = "".join([f"""[[site]]
server_name = ["moves.test"]
@COMMON@
@PHP@
[[site.location]]
path = "/app/"
upstream = "http://@APP@"
proxy = {{ max_connections = {h2o.PLACES}, max_fails = 1000 }}
""", *(f'[[site.access]]\npath = "/{name}/"\nallow = ["{address}"]\n' for name, address in (("one", ONE), ("two", TWO))), """[[site.auth]]
path = "/private/"
users = "@ROOT@/users"
"""])
WRONG = [(b"authorization", b"Basic " + base64.b64encode(b"ada:wrong"))]


def at(address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 0))
    sock.setblocking(False)
    return sock


def send(c, method, path, fields=(), end=True):
    sid = c.quic.get_next_available_stream_id()
    c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in h2o.pseudo(method, path, "moves.test")] + list(fields), end_stream=end)
    return sid


def answer(c, sid):
    c.pump(5, lambda: c.status(sid) is not None)
    return c.status(sid)


def ask(c, path, fields=()):
    return answer(c, send(c, "GET", path, fields))


def move(c, address):
    """The client at another address, which it has shown to be its own: the server's question has been answered."""
    c.sock = at(address)
    answer(c, send(c, "GET", "/index.html"))
    c.pump(0.3)


def told(srv, path):
    """What the application was sent with the request for `path`: X-Forwarded-For and X-Real-IP, or a script's REMOTE_ADDR."""
    if path.endswith(".php"):
        params = next(p for p, _ in srv.php.asked if path.encode() in p)
        return re.search(rb"REMOTE_ADDR([\d.]+)", params)[1].decode()
    fields = next(f for t, f in srv.app.asked if t == path)
    return tuple(fields[n].decode() for n in (b"x-forwarded-for", b"x-real-ip"))


def logged(srv, c, path):
    """The clients the access log names for `path`: a line comes once the client has acknowledged the answer, and to the file within a second."""
    c.pump(0.3)
    time.sleep(1.2)
    return [line.split()[1] for line in (srv.root / "access.log").read_text().splitlines() if f" {path} " in line]


def expect(what, got, want):
    return None if got == want else f"{what}: {got}, not {want}"


def row_moved(srv):
    c = h2o.sections.connected(srv.port)
    for i, address in enumerate((ONE, TWO, ONE)):
        if i:
            move(c, address)
        (srv.root / "www" / f"who{i}.php").write_text("<?php\n")
        got = [ask(c, f"/one/x?{i}"), ask(c, f"/two/x?{i}"), ask(c, f"/private/x?{i}", WRONG), ask(c, f"/app/{i}"), ask(c, f"/who{i}.php")]
        fail = (expect(f"at {address}, the rules' and the applications' answers", got, [200, 403, 401, 200, 200] if address == ONE else [403, 200, 401, 200, 200])
                or expect(f"at {address}, the application is told of", told(srv, f"/app/{i}"), (address, address))
                or expect(f"at {address}, the script is told of", told(srv, f"/who{i}.php"), address)
                or expect(f"at {address}, the access log names", logged(srv, c, f"/two/x?{i}"), [address])
                or expect(f"at {address}, the last wrong password's line names", re.findall(r"auth failed: client ([\d.]+)", srv.said())[-1:], [address]))
        if fail:
            return fail
    c.close()
    return None


def row_unproven(srv):
    c = h2o.sections.connected(srv.port)
    ask(c, "/one/x")
    c.pump(0.2)
    paths = ("/two/x?forged", "/one/x?forged", "/private/x?forged")
    sids = [send(c, "GET", path, WRONG if "private" in path else ()) for path in paths]
    forged = at(TWO)
    for data, address in c.quic.datagrams_to_send(c.now()):
        forged.sendto(data, address)
    fail = expect("asked from an address nobody answers at", [answer(c, sid) for sid in sids], [403, 200, 401])
    fail = fail or expect("the client afterwards", [ask(c, "/one/x?then"), ask(c, "/two/x?then")], [200, 403])
    for path in (*paths, "/one/x?then"):
        fail = fail or expect(f"the access log names for {path}", logged(srv, c, path), [ONE])
    c.close()
    return fail or expect("the error log names", re.findall(r"auth failed: client ([\d.]+)", srv.said()), [ONE])


def row_running(srv):
    c = h2o.sections.connected(srv.port)
    upload = send(c, "POST", "/app/upload", end=False)
    c.h3.send_data(upload, b"half ", end_stream=False)
    c.pump(0.2)
    move(c, TWO)
    after = ask(c, "/app/after")
    c.h3.send_data(upload, b"whole", end_stream=True)
    fail = expect("the upload and the request after the move", [answer(c, upload), after], [200, 200])
    for path, address in (("/app/upload", ONE), ("/app/after", TWO)):
        fail = fail or expect(f"{path}: the application is told of", told(srv, path), (address, address)) or expect(f"{path}: the access log names", logged(srv, c, path), [address])
    c.close()
    return fail


def row_trusted(srv):
    c = h2o.sections.connected(srv.port)
    field = [(b"x-forwarded-for", b"203.0.113.9")]
    before = ask(c, "/app/before", field)
    move(c, TWO)
    fail = expect("the answers", [before, ask(c, "/app/after", field)], [200, 200])
    fail = (fail or expect("before the move the application is told of", told(srv, "/app/before"), (ONE, ONE))
            or expect("after the move the application is told of", told(srv, "/app/after"), (f"203.0.113.9, {TWO}", "203.0.113.9"))
            or expect("after the move the access log names", logged(srv, c, "/app/after"), ["203.0.113.9"]))
    c.close()
    return fail


ROWS = {"moved": (row_moved, ""), "unproven": (row_unproven, ""), "running": (row_running, ""), "trusted": (row_trusted, f'trusted_proxies = ["{TWO}"]\n')}


def run(binary, name):
    what, extra = ROWS[name]
    with tempfile.TemporaryDirectory(prefix="agensio-moved-") as directory:
        srv = h2o.Server(binary, directory, extra, more=SITE)
        for folder in ("one", "two"):
            (srv.root / "www" / folder).mkdir()
            (srv.root / "www" / folder / "x").write_text(folder)
        fail = what(srv) or srv.well()
        return srv.stop() if fail is None else (srv.stop() and fail) or fail


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    failed, rows = 0, args.rows.split(",")
    with ThreadPoolExecutor(len(rows)) as pool:  # each with a server of its own, side by side
        for name, fail in zip(rows, pool.map(lambda name: run(args.binary, name), rows)):
            print(f"{'ok   ' if fail is None else 'FAIL '} {name}{'' if fail is None else ': ' + fail}", flush=True)
            failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
