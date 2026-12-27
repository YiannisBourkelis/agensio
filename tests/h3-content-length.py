#!/usr/bin/env python3
"""HTTP/3: a request whose content-length disagrees with its DATA frames is malformed.

RFC 9114 4.1.2: "A request or response that is defined as having content when it contains a
Content-Length header field ... is malformed if the value of the Content-Length header field does not
equal the sum of the DATA frame lengths received." and "Intermediaries that process HTTP requests or
responses (i.e., any intermediary not acting as a tunnel) MUST NOT forward a malformed request or
response. Malformed requests or responses that are detected MUST be treated as a stream error of type
H3_MESSAGE_ERROR." HTTP/2 holds the same rule (RFC 9113 8.1.1); without it, an HTTP/1.1 origin behind
the proxy reads the bytes past the declared length as a request of their own.

One single-worker server over QUIC, /upload proxied to an origin of the test's own (the request body
collected first, the default), /stream proxied with request_buffering = false (the body forwarded as it
arrives, behind the declared content-length). The origin reads HTTP/1.1 requests one after the other on
each connection and records every request line it parses.
- excess-streamed: POST /stream announcing 5 bytes, DATA "hello", then a second DATA frame holding an
  HTTP/1.1 request; the stream is reset with H3_MESSAGE_ERROR and the origin never parses that request.
- excess-buffered: POST /upload announcing 5 bytes, one DATA frame of 40; reset with H3_MESSAGE_ERROR, and
  nothing reaches the origin.
- short-buffered: POST /upload announcing 100 bytes, DATA of 10 and the FIN; reset with H3_MESSAGE_ERROR,
  and nothing reaches the origin.
- short-streamed: POST /stream announcing 100 bytes, DATA of 10 and the FIN; reset with H3_MESSAGE_ERROR
  at once (the origin, holding a head that announced 100, would otherwise wait for the rest, and the
  client for proxy.read_timeout).
- excess-password: excess-buffered to a path of [[site.auth]], found while the request's password is being
  verified, by a client that has not acknowledged the reset when the password is known: nothing reaches the
  origin (until 0.1.0-alpha.174 the request was passed on then, without its body).
- cancelled-password: the first 14 of 100 bytes to the same path, then the client's RESET_STREAM, while the
  password is being verified: nothing reaches the origin (until 0.1.0-alpha.174 it was given the 14 bytes as
  a whole body).
- exact: the declared length in two DATA frames, to either location: 200, the origin given the body.
- no-length: a body without content-length: 200, the origin given its 12 bytes.
Every row then asks for / on the same connection: a stream error, never the connection's. The five malformed
ones each have an info line in the error log with the client, the request and the reason (none until
0.1.0-alpha.171: the test VPS's report on alpha.170, F2).

usage: python3 tests/h3-content-length.py BINARY [--rows a,b]
Requires aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
import base64
from contextlib import contextmanager
from pathlib import Path
import selectors
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time

from aioquic.h3 import connection as h3c
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic import events as qe
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

H3_MESSAGE_ERROR = 0x10E
SMUGGLED = b"GET /smuggled HTTP/1.1\r\nHost: origin\r\n\r\n"

seen = []  # (request line, body) of every request the origin parsed
seen_lock = threading.Lock()
error_log = None  # the server's output, its error log among it


def free_port():
    """A port free for both TCP and UDP (the listener takes both)."""
    while True:
        with socket.socket() as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError:
                    continue
            return port


def listening(port):
    with socket.socket() as sock:
        sock.settimeout(0.1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


class Origin(socketserver.StreamRequestHandler):
    """HTTP/1.1 requests one after the other on a connection, each recorded and answered with its body's
    length; a connection that ends inside a body records nothing for it."""

    def handle(self):
        while True:
            line = self.rfile.readline()
            if not line:
                return
            length = 0
            while True:
                field = self.rfile.readline()
                if not field or field in (b"\r\n", b"\n"):
                    break
                name, _, value = field.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            if not field:
                return
            body = self.rfile.read(length) if length else b""
            if len(body) < length:
                return
            with seen_lock:
                seen.append((line.rstrip(b"\r\n"), body))
            answer = str(len(body)).encode()
            self.wfile.write(b"HTTP/1.1 200 OK\r\ncontent-length: " + str(len(answer)).encode() + b"\r\n\r\n" + answer)
            self.wfile.flush()


class OriginServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # a connection the server closed under a request (a cancelled exchange) is no finding here


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="agensio-h3-content-length-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        # A hash that takes about 0.2 s to check: what the client sends meanwhile arrives first.
        (root / "users").write_text("".join(
            subprocess.run([binary, "passwd", "--method", "sha512", "--cost", "500000", user], input="secret\n",
                           check=True, capture_output=True, text=True).stdout for user in ("ada", "bob")))
        (root / "users").chmod(0o600)
        origin = OriginServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        upstream = f"http://127.0.0.1:{origin.server_address[1]}"
        port = free_port()
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h3"]\n'
            f'pid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "off"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "{upstream}"\n'
            f'[[site.location]]\npath = "/stream"\nupstream = "{upstream}"\nproxy = {{ request_buffering = false }}\n'
            f'[[site.auth]]\npath = "/upload/private"\nusers = "{root}/users"\nrealm = "test"\n')
        global error_log
        error_log = root / "server.log"
        with error_log.open("w+") as log:
            process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not listening(port):
                    assert process.poll() is None, f"server exited with {process.returncode} before listening"
                    assert time.monotonic() < deadline, "server not listening within 10 s"
                    time.sleep(0.05)
                yield port
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
                origin.shutdown()
                log.seek(0)
                output = log.read()
                reports = output.count("Sanitizer") + output.count("runtime error")
                assert reports == 0, f"{reports} sanitizer reports in the server's output:\n{output[-4000:]}"


class Client:
    """One QUIC connection driven by hand over its own UDP socket."""

    def __init__(self, port):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="localhost")
        cfg.idle_timeout = 30.0
        self.server = ("127.0.0.1", port)
        self.quic = QuicConnection(configuration=cfg)
        self.h3 = h3c.H3Connection(self.quic)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.setblocking(False)
        self.events = []
        self.h3_events = []
        self.terminated = None

    def now(self):
        return time.monotonic()

    def pump(self, timeout, until=None):
        """Runs the connection for `timeout` seconds or until `until()` is true."""
        end = self.now() + timeout
        with selectors.DefaultSelector() as poller:
            poller.register(self.sock, selectors.EVENT_READ)
            while True:
                for data, addr in self.quic.datagrams_to_send(self.now()):
                    self.sock.sendto(data, addr)
                while (ev := self.quic.next_event()) is not None:
                    self.events.append(ev)
                    if isinstance(ev, qe.ConnectionTerminated):
                        self.terminated = ev
                    self.h3_events.extend(self.h3.handle_event(ev))
                if until and until():
                    return True
                if self.terminated:
                    return False
                now = self.now()
                if now >= end:
                    return False
                t = self.quic.get_timer()
                wait = end - now if t is None else max(0.0, min(end - now, t - now))
                if poller.select(wait):
                    for _ in range(256):
                        try:
                            data, addr = self.sock.recvfrom(65536)
                        except BlockingIOError:
                            break
                        self.quic.receive_datagram(data, addr, self.now())
                else:
                    t = self.quic.get_timer()
                    if t is not None and self.now() >= t:
                        self.quic.handle_timer(self.now())

    def flush_silent(self, seconds):
        """Sends what waits and takes nothing for `seconds`: the server's frames stay unacknowledged."""
        for data, addr in self.quic.datagrams_to_send(self.now()):
            self.sock.sendto(data, addr)
        time.sleep(seconds)

    def connect(self):
        self.quic.connect(self.server, self.now())
        return self.pump(5.0, lambda: any(isinstance(e, qe.HandshakeCompleted) for e in self.events))

    def open(self, method, path, extra=(), end_stream=False):
        sid = self.quic.get_next_available_stream_id()
        fields = [(b":method", method.encode()), (b":scheme", b"https"), (b":authority", b"localhost"),
                  (b":path", path.encode())] + list(extra)
        self.h3.send_headers(sid, fields, end_stream=end_stream)
        return sid

    def status(self, sid):
        for ev in self.h3_events:
            if isinstance(ev, HeadersReceived) and ev.stream_id == sid:
                return int(dict(ev.headers).get(b":status", b"0"))
        return None

    def ended(self, sid):
        return any(isinstance(ev, (HeadersReceived, DataReceived)) and ev.stream_id == sid and ev.stream_ended
                   for ev in self.h3_events)

    def reset_code(self, sid):
        """The code of the server's RESET_STREAM for the stream, or None."""
        for ev in self.events:
            if isinstance(ev, qe.StreamReset) and ev.stream_id == sid:
                return ev.error_code
        return None

    def outcome(self, sid, timeout):
        """('reset', code), ('answer', status) or ('nothing', None) within `timeout` seconds."""
        self.pump(timeout, lambda: self.reset_code(sid) is not None or self.ended(sid) or self.terminated is not None)
        if self.reset_code(sid) is not None:
            return "reset", self.reset_code(sid)
        if self.ended(sid):
            return "answer", self.status(sid)
        return "nothing", None

    def close(self):
        try:
            self.quic.close()
            self.pump(0.3)
        finally:
            self.sock.close()


def origin_seen():
    with seen_lock:
        return list(seen)


def serves_on(c):
    """A GET / on the same connection: the malformed request was a stream error only."""
    if c.terminated:
        return f"the connection closed: 0x{c.terminated.error_code:x} {c.terminated.reason_phrase}"
    sid = c.open("GET", "/", end_stream=True)
    kind, value = c.outcome(sid, 5.0)
    if (kind, value) != ("answer", 200):
        return f"GET / on the same connection afterwards: {kind} {value}"
    return None


def malformed(c, path, length, frames, end_stream=True, timeout=5.0, extra=(), silent=0.0):
    """Sends a POST announcing `length` with `frames` as its DATA frames; the outcome, and what the origin
    parsed meanwhile (given a moment for anything forwarded to arrive). `silent`: flush_silent's seconds."""
    before = len(origin_seen())
    sid = c.open("POST", path, [(b"content-length", str(length).encode()), *extra])
    for i, frame in enumerate(frames):
        c.h3.send_data(sid, frame, end_stream=end_stream and i == len(frames) - 1)
    if silent:
        c.flush_silent(silent)
    got = c.outcome(sid, timeout)
    c.pump(0.5)
    return got, origin_seen()[before:]


def expect_message_error(c, got, parsed, forbid, request, reason):
    """The reset, nothing `forbid` names parsed by the origin, the line of the error log, the connection alive."""
    if got != ("reset", H3_MESSAGE_ERROR):
        what = f"reset 0x{got[1]:x}" if got[0] == "reset" else f"{got[0]} {got[1]}"
        lines = [f"{line.decode(errors='replace')} ({len(body)} bytes)" for line, body in parsed]
        return False, f"the server's outcome: {what}, not a reset with H3_MESSAGE_ERROR (0x10e); the origin parsed {lines}"
    bad = [line.decode(errors="replace") for line, _ in parsed if forbid(line)]
    if bad:
        return False, f"the origin parsed {bad}"
    line = f"http3 127.0.0.1 (localhost {request}): stream reset, H3_MESSAGE_ERROR: {reason}"
    if not any(text.endswith(line) for text in error_log.read_text().splitlines()):
        return False, f"no line in the error log ending in: {line}"
    problem = serves_on(c)
    if problem:
        return False, problem
    return True, "reset with H3_MESSAGE_ERROR and a log line, nothing of it parsed by the origin, the connection serves on"


def row_excess_streamed(c):
    got, parsed = malformed(c, "/stream", 5, [b"hello", SMUGGLED])
    return expect_message_error(c, got, parsed, lambda line: b"/smuggled" in line, "POST /stream", "more DATA than content-length")


def row_excess_buffered(c):
    got, parsed = malformed(c, "/upload", 5, [b"hello" + bytes(35)])
    return expect_message_error(c, got, parsed, lambda line: True, "POST /upload", "more DATA than content-length")


def login(user):
    """A user of one row alone: a password verified once is remembered."""
    return b"authorization", b"Basic " + base64.b64encode(user + b":secret")


def row_excess_password(c):
    got, parsed = malformed(c, "/upload/private", 5, [b"hello" + bytes(35)], extra=[login(b"ada")], silent=0.6)
    return expect_message_error(c, got, parsed, lambda line: True, "POST /upload/private", "more DATA than content-length")


def row_cancelled_password(c):
    before = len(origin_seen())
    sid = c.open("POST", "/upload/private", [(b"content-length", b"100"), login(b"bob")])
    c.h3.send_data(sid, b"the first part", end_stream=False)
    c.pump(0)
    c.quic.reset_stream(sid, 0x10C)  # H3_REQUEST_CANCELLED
    c.flush_silent(0.6)
    c.pump(0.5)
    if parsed := origin_seen()[before:]:
        return False, f"the origin was given {parsed}"
    problem = serves_on(c)
    return (False, problem) if problem else (True, "nothing of it reached the origin, the connection serves on")


def row_short_buffered(c):
    got, parsed = malformed(c, "/upload", 100, [bytes(10)])
    return expect_message_error(c, got, parsed, lambda line: True, "POST /upload", "stream ended before content-length bytes")


def row_short_streamed(c):
    got, parsed = malformed(c, "/stream", 100, [bytes(10)], timeout=3.0)
    return expect_message_error(c, got, parsed, lambda line: True, "POST /stream", "stream ended before content-length bytes")


def row_exact(c):
    for path in ("/upload", "/stream"):
        before = len(origin_seen())
        sid = c.open("POST", path, [(b"content-length", b"5")])
        c.h3.send_data(sid, b"hel", end_stream=False)
        c.h3.send_data(sid, b"lo", end_stream=True)
        got = c.outcome(sid, 5.0)
        parsed = origin_seen()[before:]
        if got != ("answer", 200):
            return False, f"POST {path} of 5 bytes in two frames: {got[0]} {got[1]}"
        if [body for _, body in parsed] != [b"hello"]:
            return False, f"POST {path}: the origin was given {parsed}"
    problem = serves_on(c)
    return (False, problem) if problem else (True, "200 from both locations, the origin given the 5 bytes")


def row_no_length(c):
    before = len(origin_seen())
    sid = c.open("POST", "/upload")
    c.h3.send_data(sid, b"twelve bytes", end_stream=True)
    got = c.outcome(sid, 5.0)
    parsed = origin_seen()[before:]
    if got != ("answer", 200) or [body for _, body in parsed] != [b"twelve bytes"]:
        return False, f"a body without content-length: {got[0]} {got[1]}, the origin given {parsed}"
    problem = serves_on(c)
    return (False, problem) if problem else (True, "200, the origin given the 12 bytes")


ROWS = [
    ("excess-streamed", row_excess_streamed),
    ("excess-buffered", row_excess_buffered),
    ("excess-password", row_excess_password),
    ("cancelled-password", row_cancelled_password),
    ("short-buffered", row_short_buffered),
    ("short-streamed", row_short_streamed),
    ("exact", row_exact),
    ("no-length", row_no_length),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default="")
    args = ap.parse_args()
    want = set(args.rows.split(",")) if args.rows else None
    failed = 0
    with server(args.binary) as port:
        for name, fn in ROWS:
            if want and name not in want:
                continue
            c = Client(port)
            try:
                if not c.connect():
                    ok, msg = False, "handshake did not complete"
                else:
                    ok, msg = fn(c)
            except Exception as e:  # a row that blew up is a failure with the reason
                ok, msg = False, f"exception: {e!r}"
            finally:
                c.close()
            print(f"{'ok  ' if ok else 'FAIL'} {name:18} {msg}", flush=True)
            failed += not ok
    print(f"{failed} row(s) failed" if failed else "all rows passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
