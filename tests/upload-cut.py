#!/usr/bin/env python3
"""An upload that ends while its bytes are on their way to the application.

A body goes to the application in pieces, a piece in more than one step, and a request may end between two of
them: the connection to the application is closed there and then. Every way a request can end so must leave
the server up and its other visitors served, and give the connection's place back.

One single-worker server over plain HTTP/2, max_body_size = "8MB", with /stream sent on as it arrives
(request_buffering = false) to an application of the test's own that reads slowly, and .php to a FastCGI one
with the settings as they come: a body over 256 KB is collected in a file first. Each row does its part 40
times, a connection each, and asks for a file after every one.
- over-limit: 9 MB without a content-length on /stream: 413.
- reset: DATA and the RST_STREAM(CANCEL) behind it in one write, in 40 sizes from 200 KB to 8 MB.
- left: the same sizes, the client's connection closed behind the DATA.
- php-reset: a whole upload of 8 MB, reset while the server sends it to the FastCGI application.
Then four times as many whole uploads as the applications may be sent at a time: each 200, so no place was
lost.

usage: python3 tests/upload-cut.py BINARY [--rows a,b]
Requires the h2 library. Exit 1 on any failed row. The sanitizer build is the stricter judge.
"""
import argparse
import http.client
from pathlib import Path
import select
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions

LIMIT = 8 << 20
PLACES = 4  # proxy.max_connections


class Application(socketserver.StreamRequestHandler):
    """Reads a request's chunked body, 64 KB each half a millisecond, and answers its size."""

    def handle(self):
        while self.rfile.readline(65537) not in (b"\r\n", b""):
            pass
        total = 0
        try:
            while size := int(self.rfile.readline(100) or b"0", 16):
                left = size + 2
                while left and (data := self.rfile.read1(min(left, 65536))):
                    left -= len(data)
                    time.sleep(0.0005)
                if left:
                    return  # the server closed the connection
                total += size
            self.rfile.readline(100)
            body = str(total).encode()
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass


class FastCgi(socketserver.StreamRequestHandler):
    """Reads a request's records and answers the size of its body (the FastCGI specification, 3.3 and 5)."""
    called = threading.Event()  # a request's connection is here

    def handle(self):
        FastCgi.called.set()
        total = 0
        try:
            while True:
                _, kind, _, length, padding, _ = struct.unpack(">BBHHBB", self.rfile.read(8))
                content = self.rfile.read(length + padding)
                if kind == 5:  # STDIN; an empty one ends the body
                    total += length
                    if not length:
                        break
            answer = b"Content-Type: text/plain\r\n\r\n%d" % total
            self.wfile.write(struct.pack(">BBHHBB", 1, 6, 1, len(answer), 0, 0) + answer +  # STDOUT
                             struct.pack(">BBHHBB", 1, 3, 1, 8, 0, 0) + bytes(8))  # END_REQUEST
        except (OSError, struct.error):
            pass  # the server closed the connection


class Client:
    """One HTTP/2 connection with prior knowledge."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration())
        self.conn.initiate_connection()
        self.status, self.body, self.ended = None, b"", False
        self.flush()
        self.pump(5, lambda: self.conn.outbound_flow_control_window > 65535)  # the server's windows are known

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def pump(self, seconds, until):
        """Takes what the server sends until `until()` or for `seconds`."""
        end = time.monotonic() + seconds
        while not until() and (left := end - time.monotonic()) > 0:
            if not select.select([self.sock], [], [], left)[0]:
                break
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError("the server closed the connection")
            for e in self.conn.receive_data(data):
                if isinstance(e, h2.events.ResponseReceived):
                    self.status = int(dict(e.headers)[b":status"])
                elif isinstance(e, h2.events.DataReceived):
                    self.body += e.data
                elif isinstance(e, h2.events.StreamEnded):
                    self.ended = True
            self.flush()
        return until()

    def post(self, size, end, path="/stream"):
        """`size` bytes on `path`, as far as the windows let them; with `end` the request ends there."""
        self.conn.send_headers(1, [(":method", "POST"), (":scheme", "http"), (":authority", "localhost"), (":path", path)])
        left = size
        while left and self.status is None:
            while left and (n := min(left, self.conn.local_flow_control_window(1), 16384)) > 0:
                left -= n
                self.conn.send_data(1, bytes(n), end_stream=end and not left)
            if left:
                self.flush()
                self.pump(10, lambda: self.status or self.conn.local_flow_control_window(1) > 0)


class Server:
    def __init__(self, binary, root):
        (root / "www").mkdir()
        (root / "www" / "ok.txt").write_text("ok\n")
        (root / "www" / "app.php").write_text("the FastCGI application answers\n")
        self.applications = [socketserver.ThreadingTCPServer(("127.0.0.1", 0), a) for a in (Application, FastCgi)]
        for a in self.applications:
            a.daemon_threads = True
            threading.Thread(target=a.serve_forever, daemon=True).start()
        proxied, fastcgi = (a.server_address[1] for a in self.applications)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2c"]\nmax_body_size = "{LIMIT >> 20}MB"\n'
            f'pid_file = "{root}/agensio.pid"\n[log]\naccess = "off"\nerror = "{root}/error.log"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.port}"]\nroot = "{root}/www"\n'
            f'[[site.location]]\npath = "/stream"\nupstream = "http://127.0.0.1:{proxied}"\n'
            f'proxy = {{ request_buffering = false, max_connections = {PLACES} }}\n'
            f'[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\n'
            f'fastcgi = {{ socket = "127.0.0.1:{fastcgi}", max_connections = {PLACES} }}\n')
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.monotonic() + 10
        while not self.serves():
            assert self.process.poll() is None and time.monotonic() < end, "the server did not come up"
            time.sleep(0.05)

    def serves(self):
        try:
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.request("GET", "/ok.txt", headers={"Host": "localhost"})
            return c.getresponse().read() == b"ok\n"
        except (OSError, http.client.HTTPException):
            return False
        finally:
            c.close()

    def stop(self):
        running = self.process.poll() is None
        if running:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        for a in self.applications:
            a.shutdown()
        self.log.seek(0)
        out = self.log.read()
        assert "Sanitizer" not in out and "runtime error:" not in out, "sanitizer report:\n" + out[:4000]
        assert not running or self.process.returncode == 0, f"the stop ended with {self.process.returncode}"


def over_limit(port, _):
    c = Client(port)
    c.post(LIMIT + (1 << 20), end=False)
    c.pump(10, lambda: c.status)
    c.sock.close()
    return None if c.status == 413 else f"status {c.status}, 413 expected"


def reset(port, i):
    c = Client(port)
    c.post((i + 1) * LIMIT // 40, end=False)
    c.conn.reset_stream(1, h2.errors.ErrorCodes.CANCEL)
    c.flush()
    c.sock.close()


def left(port, i):
    c = Client(port)
    c.post((i + 1) * LIMIT // 40, end=False)
    c.flush()
    c.sock.close()


def php_reset(port, i):
    FastCgi.called.clear()
    c = Client(port)
    c.post(LIMIT, end=True, path="/app.php")
    c.flush()
    FastCgi.called.wait(10)
    time.sleep(i % 8 * 0.0001)
    c.conn.reset_stream(1, h2.errors.ErrorCodes.CANCEL)
    c.flush()
    c.sock.close()


def whole(port, i):
    path = "/app.php" if i % 2 else "/stream"
    c = Client(port)
    c.post(1 << 20, end=True, path=path)
    c.flush()
    c.pump(10, lambda: c.ended)
    c.sock.close()
    return None if (c.status, c.body) == (200, b"1048576") else f"a whole upload to {path}: status {c.status}, body {c.body!r}"


ROWS = {"over-limit": over_limit, "reset": reset, "left": left, "php-reset": php_reset}
TIMES = 40


def run(srv, part, times):
    for i in range(times):
        try:
            fail = part(srv.port, i)
        except (OSError, h2.exceptions.H2Error) as e:
            fail = repr(e)
        if not srv.serves():
            try:
                return f"time {i + 1}: the server ended with {srv.process.wait(timeout=10)}"
            except subprocess.TimeoutExpired:
                return f"time {i + 1}: the server does not answer"
        if fail:
            return f"time {i + 1}: {fail}"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    rows = args.rows.split(",")
    failed = 0
    for name in rows:  # a server each: one that ended tells nothing about the next row
        with tempfile.TemporaryDirectory(prefix="agensio-upload-cut-") as directory:
            srv = Server(args.binary, Path(directory))
            try:
                fail = run(srv, ROWS[name], TIMES) or run(srv, whole, PLACES * 4)
            finally:
                try:
                    srv.stop()
                except AssertionError as e:
                    fail = str(e)
        print(f"{name}: {'ok' if fail is None else 'FAIL ' + fail}", flush=True)
        failed += fail is not None
    print("all rows passed" if not failed else f"{failed} of {len(rows)} rows failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
