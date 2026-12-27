#!/usr/bin/env python3
"""HTTP/3: the connection's credit, bytes and streams, for request bodies the server never reads.

RFC 9000 4.5: "The receiver MUST use the final size of the stream to account for all bytes sent on
the stream in its connection-level flow controller", and 3.5: "STREAM frames received after sending
a STOP_SENDING frame are still counted toward connection and stream flow control, even though these
frames can be discarded upon receipt." A client counts every byte it sent on a stream, up to the
stream's final size, against the connection's MAX_DATA (4.1); bytes the server drops, or buffers and
never reads, must still come back in its MAX_DATA, or the client's room for every later request body
on the connection shrinks for good. So it is with the streams themselves: a client may open 128 requests,
and one more for each that closes (4.6: "Implementations might choose to increase limits as streams are
closed, to keep the number of streams available to peers roughly consistent"); a stream closes when both its
parts are over (3.4), the request's too.

One single-worker server over QUIC, max_body_size 1 MB, /upload proxied to an origin of the test's own
that reads the body, /denied refused by an address rule (403) without reading it. Each row runs its
requests on one connection, then asks for / and uploads 512 KB to /upload, which the origin answers
200; the client's room under the server's MAX_DATA (aioquic's own count) must be back to at least
512 KB once the refused requests are over, and every one of their streams given back in MAX_STREAMS.
- refused-uploads: five POSTs of 512 KB to /denied, each body given to the client at once; the 403
  comes first, the server drains the body for 64 KB and asks the client to stop (STOP_SENDING), and
  the client resets its side with the bytes it sent as the final size.
- over-limit: five POSTs to /upload announcing 4 MB (413 at the header section), 512 KB of body given
  to the client, the rest as above.
- cancelled-in-flight: three POSTs to /upload without a length whose client, once the server has
  opened the body's window, resets the stream with 400 KB more as the final size than reached the
  server, as a client does whose last packets were lost when it gave up (RFC 9000 4.5: the final size
  is what the client sent).
- small-forms: 128 POSTs of 8 KB to /denied, each body whole with its FIN, as a browser sends a form.
- wrong-passwords: 140 small forms to /private with a wrong password: each has arrived whole when its 401 is
  made, and nothing reads it. Before 0.1.0-alpha.174 the 129th was never sent.
- application-down: eight small forms to /down, streamed to an application that is not there: 502.
- cancelled-forms: eight POSTs to /slow, whose password takes a fifth of a second to verify, the client asking
  meanwhile for no answer (STOP_SENDING, RFC 9114 4.1.1): four whole, four whose rest follows after that.

usage: python3 tests/h3-body-credit.py BINARY [--rows a,b]
Requires aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
import base64
from contextlib import contextmanager
import http.server
from pathlib import Path
import random
import selectors
import socket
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
from aioquic.quic.stream import QuicStreamSender

# aioquic 1.2.0 asserts when a second STOP_SENDING arrives for a stream ("cannot call reset() more
# than once"), which a lost and repeated frame makes legitimate (RFC 9000 13.3); the rows count the
# frames themselves (StopSendingReceived), so the client takes the second as a no-op.
_reset = QuicStreamSender.reset


def _reset_once(self, error_code):
    if self._reset_error_code is None:
        _reset(self, error_code)


QuicStreamSender.reset = _reset_once

LIMIT = 1 << 20
STREAMS = 128  # the requests a client may have open (http2.max_concurrent_streams, by default)
H3_REQUEST_CANCELLED = 0x10C


def login(password):
    return (b"authorization", b"Basic " + base64.b64encode(b"ada:" + password))


# Below the ports the kernel gives to a client's socket and to port 0: one of those is taken again by any
# connection before the server listens on it. Each is given once, to the rows that run side by side too.
PORTS = iter(random.sample(range(20000, 32000), 2000))


def free_port():
    """A port free for both TCP and UDP (the listener takes both)."""
    for port in PORTS:
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise OSError("no free port")


def listening(port):
    with socket.socket() as sock:
        sock.settimeout(0.1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


class Origin(http.server.BaseHTTPRequestHandler):
    """Reads a request's body and answers with its length."""
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        left = int(self.headers.get("content-length", "0"))
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                return
            left -= len(chunk)
        body = self.headers.get("content-length", "0").encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="agensio-h3-body-credit-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        for name, how in (("users", []), ("slow-users", ["--method", "sha512", "--cost", "500000"])):
            line = subprocess.run([binary, "passwd", *how, "ada"], input="secret\n", check=True, capture_output=True, text=True)
            (root / name).write_text(line.stdout)
            (root / name).chmod(0o600)
        port, nobody = free_port(), free_port()
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h3"]\nmax_body_size = "1MB"\n'
            f'pid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "off"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "http://127.0.0.1:{origin.server_address[1]}"\n'
            f'[[site.location]]\npath = "/down"\nupstream = "http://127.0.0.1:{nobody}"\nproxy = {{ request_buffering = false }}\n'
            f'[[site.access]]\npath = "/denied"\nallow = ["192.0.2.1"]\n'
            f'[[site.auth]]\npath = "/private"\nusers = "{root}/users"\n'
            f'[[site.auth]]\npath = "/slow"\nusers = "{root}/slow-users"\n')
        with (root / "server.log").open("w+") as log:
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

    def connect(self):
        self.quic.connect(self.server, self.now())
        return self.pump(5.0, lambda: any(isinstance(e, qe.HandshakeCompleted) for e in self.events))

    def credit(self):
        """The client's room under the server's MAX_DATA, by its own count of what it sent."""
        return self.quic._remote_max_data - self.quic._remote_max_data_used

    def streams_left(self):
        """The requests the client may still open, by its own count of the server's MAX_STREAMS."""
        return self.quic._remote_max_streams_bidi - self.quic.get_next_available_stream_id() // 4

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

    def sent_or_reset(self, sid):
        """The client has nothing more to send on the stream: all of it in packets, or reset."""
        st = self.quic._streams.get(sid)
        return st is None or st.sender.buffer_is_empty

    def stops(self, sid):
        """The STOP_SENDING frames the server sent for the stream."""
        return sum(1 for e in self.events if isinstance(e, qe.StopSendingReceived) and e.stream_id == sid)

    def answer(self, sid, timeout=10.0):
        self.pump(timeout, lambda: self.ended(sid) or self.terminated is not None)
        return self.status(sid) if self.ended(sid) else None

    def close(self):
        try:
            self.quic.close()
            self.pump(0.3)
        finally:
            self.sock.close()


def settle(c, sids, timeout=10.0):
    """Every stream answered and done sending, then a moment for the server's MAX_DATA."""
    c.pump(timeout, lambda: c.terminated is not None or all(c.ended(s) and c.sent_or_reset(s) for s in sids))
    c.pump(0.5)


def finish(c, statuses, want, sids=()):
    """The common end of a row: the refused requests' answers, one STOP_SENDING for each of `sids` (two
    when one was lost), the room under MAX_DATA, then a GET and a 512 KB upload on the same connection, and
    the streams given back (those of the last two may still be on their way)."""
    bad = [s for s in statuses if s != want]
    if bad:
        return False, f"the refused requests were answered {statuses}, not {want}"
    if c.terminated:
        return False, f"the connection closed: 0x{c.terminated.error_code:x} {c.terminated.reason_phrase}"
    stops = [c.stops(s) for s in sids]
    if any(n < 1 or n > 2 for n in stops):
        return False, f"STOP_SENDING frames per refused request: {stops} (one each, two when one was lost)"
    room = c.credit()
    sid = c.open("GET", "/", end_stream=True)
    got = c.answer(sid)
    if got != 200:
        return False, (f"GET / after the refused requests was {'answered ' + str(got) if got else 'never answered'}; "
                       f"the client's room under MAX_DATA was {room // 1024} KB")
    body = bytes(512 * 1024)
    sid = c.open("POST", "/upload", [(b"content-length", str(len(body)).encode())])
    c.h3.send_data(sid, body, end_stream=True)
    got = c.answer(sid, timeout=10.0)
    if c.terminated:
        return False, f"the connection closed during the upload: 0x{c.terminated.error_code:x} {c.terminated.reason_phrase}"
    if got != 200:
        return False, (f"a 512 KB upload after the refused requests was {'answered ' + str(got) if got else 'never answered'}; "
                       f"the client's room under MAX_DATA was {room // 1024} KB before it, {c.credit() // 1024} KB now")
    if room < 512 * 1024:
        return False, f"the client's room under MAX_DATA after the refused requests is {room // 1024} KB"
    if (left := c.streams_left()) < STREAMS - 2:
        return False, f"the client may open {left} more requests, not {STREAMS}: streams of answered requests stayed open"
    return True, (f"room under MAX_DATA {room // 1024} KB after the refused requests; GET and the upload answered 200; "
                  f"room for {left} more requests")


def row_refused_uploads(c):
    statuses, sids = [], []
    for _ in range(5):
        sid = c.open("POST", "/denied", [(b"content-length", b"524288")])
        c.h3.send_data(sid, bytes(512 * 1024), end_stream=True)
        settle(c, [sid])
        statuses.append(c.status(sid))
        sids.append(sid)
    return finish(c, statuses, 403, sids)


def row_over_limit(c):
    statuses, sids = [], []
    for _ in range(5):
        sid = c.open("POST", "/upload", [(b"content-length", str(4 * LIMIT).encode())])
        c.h3.send_data(sid, bytes(512 * 1024), end_stream=False)
        settle(c, [sid])
        statuses.append(c.status(sid))
        sids.append(sid)
    return finish(c, statuses, 413, sids)


def row_cancelled_in_flight(c):
    lost = 400 * 1024
    for _ in range(3):
        sid = c.open("POST", "/upload")
        # The server opens the body's window once it has the header section (RFC 9000 4.1).
        c.pump(5.0, lambda: c.quic._streams[sid].max_stream_data_remote > lost + 1024 or c.terminated is not None)
        if c.terminated:
            break
        st = c.quic._streams[sid]
        # What a client whose last packets were lost counts as sent: the final size it gives, and its
        # own use of the connection's credit (RFC 9000 4.5).
        st.sender.highest_offset += lost
        c.quic._remote_max_data_used += lost
        c.quic.reset_stream(sid, H3_REQUEST_CANCELLED)
        c.pump(5.0, lambda: c.status(sid) is not None or any(
            isinstance(e, qe.StreamReset) and e.stream_id == sid for e in c.events) or c.terminated is not None)
        c.pump(0.5)
    return finish(c, [], None)


def row_small_forms(c):
    statuses = []
    for batch in range(8):
        sids = []
        for _ in range(16):
            sid = c.open("POST", "/denied", [(b"content-length", b"8192")])
            c.h3.send_data(sid, bytes(8192), end_stream=True)
            sids.append(sid)
        settle(c, sids)
        statuses += [c.status(s) for s in sids]
    return finish(c, statuses, 403)


def row_wrong_passwords(c):
    for i in range(STREAMS + 12):
        sid = c.open("POST", "/private/form", [login(b"no%d" % i)])
        c.h3.send_data(sid, b"a=1&b=2", end_stream=True)
        if (got := c.answer(sid, timeout=3.0)) != 401:
            return False, f"form {i + 1} was {'answered ' + str(got) if got else 'never answered'}, not 401"
    return finish(c, [], None)


def row_application_down(c):
    statuses = []
    for _ in range(8):
        sid = c.open("POST", "/down/form")
        c.h3.send_data(sid, b"a=1&b=2", end_stream=True)
        statuses.append(c.answer(sid))
    return finish(c, statuses, 502)


def row_cancelled_forms(c):
    for i in range(8):
        whole = i % 2 == 0
        sid = c.open("POST", "/slow/form", [login(b"no%d" % i)])
        c.h3.send_data(sid, b"a=1&b=2", end_stream=whole)
        c.pump(0.03)
        c.quic.stop_stream(sid, H3_REQUEST_CANCELLED)
        if not c.pump(5.0, lambda: any(isinstance(e, qe.StreamReset) and e.stream_id == sid for e in c.events)):
            return False, f"form {i + 1}: STOP_SENDING was not answered with RESET_STREAM (RFC 9000 3.5)"
        if not whole:
            c.pump(0.03)
            st = c.quic._streams.get(sid)
            if st and st.sender._reset_error_code is None:  # not asked to stop: the rest goes on
                c.h3.send_data(sid, b"&c=3", end_stream=True)
        c.pump(0.4)  # the password's verification ends
    return finish(c, [], None)


ROWS = [
    ("refused-uploads", row_refused_uploads),
    ("over-limit", row_over_limit),
    ("cancelled-in-flight", row_cancelled_in_flight),
    ("small-forms", row_small_forms),
    ("wrong-passwords", row_wrong_passwords),
    ("application-down", row_application_down),
    ("cancelled-forms", row_cancelled_forms),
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
            print(f"{'ok  ' if ok else 'FAIL'} {name:20} {msg}", flush=True)
            failed += not ok
    print(f"{failed} row(s) failed" if failed else "all rows passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
