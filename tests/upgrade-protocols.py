#!/usr/bin/env python3
"""A visitor's Upgrade to a protocol that carries HTTP requests is not passed on to an application.

After an application's 101 the server only copies bytes. That is right for a WebSocket. Inside HTTP/2 the visitor could
ask the application for any path, and the site's rules, its passwords and its access log would see nothing of it (CWE-444;
Hypercorn agrees to h2c with its defaults). RFC 9113 3.1 and 11.2: the h2c token is obsolete; RFC 9110 7.8: a server may
ignore an Upgrade. Before 0.1.0-alpha.174 the field was passed on whatever it named.

The application here agrees to whatever it is offered. Each row is one Upgrade:
- not passed on (h2c, h2, HTTP/2.0, TLS/1.2, one of them in a list or on a line of its own): the application sees no such
  Upgrade and no HTTP2-Settings, the answer is an ordinary one, and the request sent with it in one write, for a path the
  site refuses, gets its 404 and never reaches the application.
- passed on (websocket, and what other applications use: Docker, Kubernetes, Headscale): 101, and the bytes go both ways.
- declined: the application answers a WebSocket's request with a 200. There is no tunnel, and the request sent with it in
  one write meets the site's rules (h2o's GHSA-7vg6-f5pg-mf8h, where it went on to the application unread).

usage: python3 tests/upgrade-protocols.py BINARY
Exit 1 on any failed row.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from ports import free_port

SETTINGS = b"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"
NOT_PASSED_ON = [b"Upgrade: h2c\r\n", b"Upgrade: H2C\r\n", b"Upgrade: h2\r\n", b"Upgrade: h2c, websocket\r\n", b"Upgrade: websocket,h2c\r\n",
                 b"Upgrade: HTTP/2.0\r\n", b"Upgrade: TLS/1.2, HTTP/1.1\r\n", b"Upgrade: h2c;x\r\n", b"Upgrade: h2c\r\nUpgrade: websocket\r\n"]
PASSED_ON = [b"Upgrade: websocket\r\n", b"Upgrade: tcp\r\n", b"Upgrade: SPDY/3.1\r\n", b"Upgrade: tailscale-control-protocol\r\n",
             b"Upgrade: websocket\r\nUpgrade: h2c\r\n"]  # the first line alone goes on
NEXT = b"GET /private/x HTTP/1.1\r\nHost: localhost\r\n\r\n"


def head(sock):
    got = b""
    while b"\r\n\r\n" not in got and (piece := sock.recv(1)):
        got += piece
    return got


class Application(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        self.asked = []
        super().__init__(("127.0.0.1", 0), Connection)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Connection(socketserver.BaseRequestHandler):
    def handle(self):
        while request := head(self.request):
            self.server.asked.append(request)
            offered = [line[8:].strip() for line in request.split(b"\r\n") if line.lower().startswith(b"upgrade:")]
            if not offered or b"/declined" in request:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                continue
            self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + offered[0] + b"\r\n\r\n")
            while data := self.request.recv(65536):
                self.request.sendall(data)
            return


def problem(port, application, number, upgrade, tunnel):
    path = b"/%s%d" % (b"declined" if tunnel is None else b"row", number)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\n" + upgrade + SETTINGS + b"\r\n" + NEXT)
        answer = head(s)
        if not answer.startswith(b"HTTP/1.1 101 " if tunnel else b"HTTP/1.1 200 "):
            return f"answered {answer[:40]!r}"
        got = b""
        if tunnel:
            while len(got) < len(NEXT) and (piece := s.recv(4096)):
                got += piece
            if got != NEXT:
                return f"the tunnel's bytes came back as {got[:60]!r}"
        else:
            s.recv(2)
            if not (got := head(s)).startswith(b"HTTP/1.1 404 "):
                return f"the refused path behind it: {got[:40]!r}"
    seen = b"".join(a for a in application.asked if a.startswith(b"GET " + path + b" ")).lower()
    if not seen or b"h2c" in seen or b"http2-settings" in seen or (tunnel is False and b"upgrade" in seen):
        return f"the application was asked {seen!r}"
    return None


def main():
    application, port = Application(), free_port()
    rows = [(u, False) for u in NOT_PASSED_ON] + [(u, True) for u in PASSED_ON] + [(b"Upgrade: websocket\r\n", None)]
    with tempfile.TemporaryDirectory(prefix="agensio-upgrade-") as directory:
        root = Path(directory)
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\n'
            f'app = "proxy"\nupstream = "http://127.0.0.1:{application.server_address[1]}"\nrefuse = ["/private/"]\n')
        with (root / "log").open("w+") as log:
            server = subprocess.Popen([sys.argv[1], "-c", root / "agensio.toml"], stdout=log, stderr=subprocess.STDOUT)
            end = time.monotonic() + 10
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    assert server.poll() is None and time.monotonic() < end, (root / "log").read_text()
                    time.sleep(0.02)

            def one(numbered):
                number, (upgrade, tunnel) = numbered
                try:
                    return problem(port, application, number, upgrade, tunnel)
                except OSError as e:
                    return f"client error: {e!r}"
            failed = 0
            with ThreadPoolExecutor(len(rows)) as side_by_side:
                for (upgrade, tunnel), wrong in zip(rows, side_by_side.map(one, enumerate(rows))):
                    name = f"{'passed on' if tunnel else 'declined' if tunnel is None else 'not passed on'}: {upgrade.decode().strip()!r}"
                    print(f"{name}: {'ok' if wrong is None else 'FAIL ' + wrong}", flush=True)
                    failed += wrong is not None
            if any(b"/private/" in a for a in application.asked):
                print("FAIL the application was asked for the refused path")
                failed += 1
            alive = server.poll() is None
            server.terminate()
            code = server.wait(10)
            said = (root / "log").read_text()
        if not alive or code != 0 or "Sanitizer" in said or "runtime error:" in said:
            print(f"FAIL the server: {'alive' if alive else 'gone'} after the rows, exit {code}\n{said[-3000:]}")
            failed += 1
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
