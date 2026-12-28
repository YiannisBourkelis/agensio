#!/usr/bin/env python3
"""An application behind TLS 1.2 that asks for a new handshake while agensio reads from it and writes to it at once.

RFC 5246 7.4.1.1: a server may send a HelloRequest at any time. The handshake then runs beside the application's data, and a
write may have to wait for bytes that the read takes: both go through the TLS stream's one read buffer. Before 0.1.0-alpha.174
each took its own bytes into it, and from then on nothing passed the connection in either direction.

The application is `openssl s_server`, told by its standard input what to send and when to ask. A relay in front of it holds
its bytes back in the middle of the handshake, so that the write surely comes then.
- tunnel: a WebSocket's; what the visitor writes then arrives, what the application writes after it too, and three times.
- upload: a request whose body goes out then, over a connection kept from the one before; the body arrives whole and the
  answer comes.

usage: python3 tests/tls-renegotiation.py BINARY
Requires openssl. Exit 1 on any failed row.
"""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from ports import free_port


class Relay:
    """Copies bytes between agensio and the application; `open` cleared, the application's wait."""

    def __init__(self, to):
        self.to, self.open, self.waiting = to, threading.Event(), threading.Event()
        self.open.set()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            front, _ = self.listener.accept()
            back = socket.create_connection(("127.0.0.1", self.to))
            for a, b, held in ((front, back, False), (back, front, True)):
                threading.Thread(target=self.copy, args=(a, b, held), daemon=True).start()

    def copy(self, a, b, held):
        try:
            while data := a.recv(65536):
                if held and not self.open.is_set():
                    self.waiting.set()
                    self.open.wait()
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Application:
    def __init__(self, root):
        port = free_port()
        self.said = b""
        self.process = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_2", "-cert", str(root / "cert.pem"), "-key", str(root / "key.pem")],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        threading.Thread(target=self.listen, daemon=True).start()
        self.wait(b"ACCEPT")
        self.relay = Relay(port)

    def listen(self):
        while data := self.process.stdout.read1(65536):
            self.said += data

    def wait(self, words, seconds=5):
        end = time.monotonic() + seconds
        while words not in self.said:
            if time.monotonic() > end:
                raise AssertionError(f"the application did not get or say {words[:40]!r}; it said {self.said[-300:]!r}")
            time.sleep(0.005)

    def send(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()
        time.sleep(0.05)  # s_server takes one read of its input for one command or one piece to send

    def ask(self):
        """Asks for a new handshake; its question is held back by the relay."""
        self.relay.waiting.clear()
        self.relay.open.clear()
        self.process.stdin.write(b"r\n")
        self.process.stdin.flush()
        assert self.relay.waiting.wait(5), "no handshake was asked for"

    def ask_and_hold(self):
        """Asks for a new handshake and holds what follows agensio's answer: agensio is in the middle of it."""
        self.ask()
        self.relay.waiting.clear()
        self.relay.open.set()
        self.relay.open.clear()
        assert self.relay.waiting.wait(5), "the new handshake was not answered"


def answer(s, words):
    got = b""
    while words not in got:
        piece = s.recv(65536)
        assert piece, f"the connection ended after {got[-100:]!r}"
        got += piece


def row_tunnel(app, port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        app.wait(b"GET /ws")
        app.send(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        answer(s, b"\r\n\r\n")
        for n in range(3):
            app.ask_and_hold()
            s.sendall(b"visitor-%d\n" % n)
            time.sleep(0.1)
            app.relay.open.set()
            app.wait(b"visitor-%d" % n)
            app.send(b"application-%d\n" % n)
            answer(s, b"application-%d" % n)


def row_upload(app, port):
    body = b"".join(b"line %06d\n" % n for n in range(40000))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n")
        app.wait(b"GET /one")
        app.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")
        answer(s, b"\r\n\r\nno")
        s.sendall(b"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(body) + body[:1000])
        app.wait(b"line 000050")
        app.ask()
        s.sendall(body[1000:200000])
        time.sleep(0.1)
        app.relay.open.set()
        s.sendall(body[200000:])
        app.wait(b"line 039999\n")
        said = app.said.replace(b"SSL_do_handshake -> 1\n", b"").replace(b"Read BLOCK\n", b"")  # s_server's own words, among the body's
        assert body in said, f"the body did not arrive as it was sent: {said.count(b'line 0')} of its 40000 lines"
        assert app.said.count(b"CIPHER is") == 1, "the upload did not go over the connection that was kept"
        app.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        answer(s, b"\r\n\r\nok")


def main():
    failed = 0
    for name, row in (("tunnel", row_tunnel), ("upload", row_upload)):
        with tempfile.TemporaryDirectory(prefix="agensio-reneg-") as d:
            root, port = Path(d), free_port()
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                            "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")], check=True, capture_output=True)
            app = Application(root)
            (root / "agensio.toml").write_text(
                f'[server]\nworkers = 1\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{port}"]\n'
                f'app = "proxy"\nupstream = "https://127.0.0.1:{app.relay.port}"\nproxy = {{ request_buffering = false, buffering = false, tls = {{ verify = false }} }}\n')
            log = (root / "log").open("w+")
            server = subprocess.Popen([sys.argv[1], "-c", str(root / "agensio.toml")], stdout=log, stderr=subprocess.STDOUT)
            bad = None
            try:
                for _ in range(400):
                    with socket.socket() as probe:
                        if probe.connect_ex(("127.0.0.1", port)) == 0:
                            break
                    time.sleep(0.02)
                row(app, port)
                assert server.poll() is None, "the server ended"
            except (AssertionError, OSError) as e:
                bad = str(e) or type(e).__name__
            finally:
                server.terminate()
                server.wait()
                app.process.kill()
                app.process.wait()
            log.seek(0)
            said = log.read()
            if "Sanitizer" in said or "runtime error" in said:
                bad = f"{bad}; a sanitizer's report:\n{said[-3000:]}"
        failed += bool(bad)
        print(f"FAIL {name}: {bad}" if bad else f"ok   {name}", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
