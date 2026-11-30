#!/usr/bin/env python3
"""A body that arrives over TLS in very small records, all of them at once (the memory-safety review
of 2026-11-19, M16): every read of a record that is already there completes inside the handler of the
read before it, so a body of N one-byte records nested N levels deep, the worker's stack ran out and
the server ended, for a request body (read by a handler or drained after an answer) and for an
origin's answer alike. Since 0.1.0-alpha.151 every eighth read goes through the event loop.

Run inside the Linux devbox: python3 tests/tls-small-records.py BINARY [--rows a,b]
One single-worker server with a TLS site (a file, a CGI script that echoes its input) and a plain site
that proxies to a TLS origin in this script. The records are made with an in-memory TLS object and sent
in one write, so they are all in the kernel when the server gets to them. Rows:
- drained: a POST the server answers without reading its body (405 for a file), the body's 200,000
  bytes one record each: the server lives and the connection answers its next request.
- collected: the same body to the echo script: it comes back whole.
- origin-buffered: the origin answers 200,000 bytes with their length, one record each, through a
  buffering location: the body arrives whole.
- origin-streamed: the same through buffering = false.
On 0.1.0-alpha.150 the server exits with a segmentation fault in the first row that reaches it.

A TLS origin left behind (the same review, M20): the TLS stream's own completions (the socket read it
arms for OpenSSL) hold the stream by address and touch it when they run, an aborted read included. On
the origin's side the stream belongs to the upstream connection, which was destroyed at once when a
tunnel ended or an exchange was cancelled, with that read still queued. Since 0.1.0-alpha.151 the
connection closes its socket and leaves the stream to the loop, which frees it after them.
- origin-tunnel-timed: an Upgrade through to the TLS origin, answered 101, on a location with
  tunnel_timeout = 1; nobody sends anything, and the server ends the tunnel with both reads out.
- origin-read-cancelled: a request the origin takes two seconds over; the client leaves after 0.7 s
  (the server watches a client whose application is slow, and cancels the exchange).
The sanitizer build is the judge of both (heap-use-after-free on 0.1.0-alpha.150); a release build
passes them either way."""
import argparse
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

N = 200_000


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tls:
    """A TLS client or server end over a plain socket, the records made in memory so that many of them
    can go out in one write."""

    def __init__(self, sock, ctx, server_side=False):
        self.sock, self.inc, self.out = sock, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.inc, self.out, server_side=server_side, server_hostname=None if server_side else "localhost")
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                self.fill()
        self.flush()

    def flush(self):
        data = self.out.read()
        if data:
            self.sock.sendall(data)

    def fill(self):
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionError("closed")
        self.inc.write(data)

    def read(self):
        while True:
            try:
                return self.tls.read(65536)
            except ssl.SSLWantReadError:
                self.fill()
            except ssl.SSLZeroReturnError:
                return b""

    def write_whole(self, data):
        self.tls.write(data)
        self.flush()

    def write_in_records(self, data):
        """One record for every byte, and all of them to the socket in one write."""
        for i in range(len(data)):
            self.tls.write(data[i:i + 1])
        self.flush()

    def response(self, seconds=20):
        """(status line, body) of one answer with a Content-Length."""
        self.sock.settimeout(seconds)
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = self.read()
            if not d:
                return buf.split(b"\r\n")[0].decode(errors="replace") or "closed", b""
            buf += d
        head, body = buf.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                length = int(v)
        while len(body) < length:
            d = self.read()
            if not d:
                break
            body += d
        return head.split(b"\r\n")[0].decode(), body


def origin(listener, ctx):
    """Answers every request with N bytes and their length, the body one record a byte, in one write."""
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            conn.settimeout(10)
            t = Tls(conn, ctx, server_side=True)
            req = b""
            while b"\r\n\r\n" not in req:
                d = t.read()
                if not d:
                    break
                req += d
            target = req.split(b" ")[1] if req.count(b" ") >= 2 else b"/"
            if target.endswith(b"/ws"):  # a tunnel: 101, then quiet until the other side goes
                t.write_whole(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
                while t.read():
                    pass
                continue
            if target.endswith(b"/slow"):  # an application that takes its time
                time.sleep(2)
                t.write_whole(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                continue
            t.tls.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % N)
            t.write_in_records(b"y" * N)
            time.sleep(0.2)
        except (OSError, ssl.SSLError, ConnectionError):
            pass
        finally:
            conn.close()


class Server:
    def __init__(self, binary, root):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")],
                       check=True, capture_output=True)
        (root / "www").mkdir()
        (root / "www" / "small.txt").write_text("small\n")
        (root / "cgi").mkdir()
        echo = root / "cgi" / "echo.cgi"
        echo.write_text("#!/bin/sh\nprintf 'Content-Type: application/octet-stream\\r\\n\\r\\n'\ncat\n")
        echo.chmod(0o755)
        octx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        octx.load_cert_chain(str(root / "cert.pem"), str(root / "key.pem"))
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        threading.Thread(target=origin, args=(self.listener, octx), daemon=True).start()
        self.tls_port, self.proxy_port = free_port(), free_port()
        up = f'https://127.0.0.1:{self.listener.getsockname()[1]}'
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1"]\npid_file = "{root}/agensio.pid"\nstate_dir = "{root}/state"\n'
            f'[log]\naccess = "off"\nerror = "{root}/error.log"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.tls_port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/cgi/"\nalias = "{root}/cgi"\nhandler = "cgi"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.proxy_port}"]\nroot = "{root}/www"\n'
            f'[[site.location]]\npath = "/buffered/"\nupstream = "{up}"\nproxy = {{ tls = {{ verify = false }} }}\n'
            f'[[site.location]]\npath = "/streamed/"\nupstream = "{up}"\nproxy = {{ buffering = false, tls = {{ verify = false }} }}\n'
            f'[[site.location]]\npath = "/timed/"\nupstream = "{up}"\nproxy = {{ tunnel_timeout = 1, tls = {{ verify = false }} }}\n')
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.proxy_port), timeout=0.2).close()
                socket.create_connection(("127.0.0.1", self.tls_port), timeout=0.2).close()
                break
            except OSError:
                if self.process.poll() is not None or time.monotonic() > end:
                    self.log.seek(0)
                    raise AssertionError("the server did not come up:\n" + self.log.read()[-2048:])
                time.sleep(0.05)
        self.cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.cctx.check_hostname = False
        self.cctx.verify_mode = ssl.CERT_NONE

    def client(self):
        s = socket.create_connection(("127.0.0.1", self.tls_port))
        s.settimeout(20)
        return Tls(s, self.cctx)

    def gone(self):
        time.sleep(0.3)
        return None if self.process.poll() is None else f"the server exited ({self.process.returncode})"

    def stop(self):
        self.listener.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.log.seek(0)
        out = self.log.read()
        assert "Sanitizer" not in out and "runtime error:" not in out, "sanitizer report:\n" + out[-4096:]


def row_drained(srv):
    c = srv.client()
    try:
        c.write_whole(b"POST /small.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % N)
        first, _ = c.response()
        c.write_in_records(b"x" * N)
        c.write_whole(b"GET /small.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
        status, body = c.response()
    except (OSError, ssl.SSLError, ConnectionError) as e:
        return srv.gone() or f"the connection after a drained body: {e!r}"
    finally:
        c.sock.close()
    return srv.gone() or (None if first.startswith("HTTP/1.1 405") and status == "HTTP/1.1 200 OK" and body == b"small\n"
                          else f"the POST: {first}; the request after its body: {status}, {body[:32]!r}")


def row_collected(srv):
    want = bytes(range(256)) * (N // 256) + bytes(N % 256)
    c = srv.client()
    try:
        c.write_whole(b"POST /cgi/echo.cgi HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % N)
        c.write_in_records(want)
        buf = b""
        while True:
            d = c.read()
            if not d:
                break
            buf += d
    except (OSError, ssl.SSLError, ConnectionError) as e:
        return srv.gone() or f"the echo: {e!r}"
    finally:
        c.sock.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    if b"chunked" in head.lower():  # the script declares no length: the answer may come chunked
        out, rest = b"", body
        while rest:
            line, _, rest = rest.partition(b"\r\n")
            size = int(line.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    line = head.split(b"\r\n")[0].decode(errors="replace")
    return srv.gone() or (None if head.startswith(b"HTTP/1.1 200") and body == want
                          else f"the echo: {line}, {len(body)} of {N} bytes" + ("" if body == want[:len(body)] else ", not the bytes sent"))


def through_origin(srv, path):
    try:
        with socket.create_connection(("127.0.0.1", srv.proxy_port), timeout=20) as s:
            s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            buf = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                buf += d
    except OSError as e:
        return srv.gone() or f"the proxied answer: {e!r}"
    head, _, body = buf.partition(b"\r\n\r\n")
    line = head.split(b"\r\n")[0].decode(errors="replace")
    return srv.gone() or (None if head.startswith(b"HTTP/1.1 200") and body == b"y" * N
                          else f"the proxied answer: {line}, {len(body)} of {N} bytes")


def row_origin_buffered(srv):
    return through_origin(srv, b"/buffered/x")


def row_origin_streamed(srv):
    return through_origin(srv, b"/streamed/x")


def row_origin_tunnel_timed(srv):
    closed = False
    try:
        with socket.create_connection(("127.0.0.1", srv.proxy_port), timeout=5) as s:
            s.sendall(b"GET /timed/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                d = s.recv(4096)
                if not d:
                    break
                head += d
            s.settimeout(3)
            try:
                closed = s.recv(4096) == b""  # nothing moves: the server ends the tunnel after a second
            except OSError:
                closed = False
    except OSError as e:
        return srv.gone() or f"the tunnel: {e!r}"
    time.sleep(0.3)
    line = head.split(b"\r\n")[0].decode(errors="replace")
    return srv.gone() or (None if line.startswith("HTTP/1.1 101") and closed else f"the upgrade: {line}; ended by the server: {closed}")


def row_origin_read_cancelled(srv):
    try:
        with socket.create_connection(("127.0.0.1", srv.proxy_port), timeout=5) as s:
            s.sendall(b"GET /buffered/slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            time.sleep(0.7)  # past a pool tick: the client is watched, and leaves
    except OSError as e:
        return srv.gone() or f"the request: {e!r}"
    time.sleep(0.5)
    return srv.gone()


ROWS = {
    "drained": row_drained,
    "collected": row_collected,
    "origin-buffered": row_origin_buffered,
    "origin-streamed": row_origin_streamed,
    "origin-tunnel-timed": row_origin_tunnel_timed,
    "origin-read-cancelled": row_origin_read_cancelled,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    rows = [r for r in args.rows.split(",") if r]
    for r in rows:
        if r not in ROWS:
            raise SystemExit(f"unknown row {r}; rows: {','.join(ROWS)}")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="agensio-records-") as directory:
        srv = Server(args.binary, Path(directory))
        try:
            for r in rows:
                if srv.process.poll() is not None:
                    fail = f"the server exited ({srv.process.returncode}) before this row"
                else:
                    try:
                        fail = ROWS[r](srv)
                    except Exception as e:  # noqa: BLE001: a client that could not do its part fails the row
                        fail = f"client error: {e!r}"
                print(f"{r}: {'ok' if fail is None else 'FAIL ' + fail}", flush=True)
                failed += fail is not None
        finally:
            srv.stop()
    print("all rows passed" if not failed else f"{failed} of {len(rows)} rows failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
