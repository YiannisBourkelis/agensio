#!/usr/bin/env python3
"""HTTP/2: the streams a client opens once the connection is ending (its request cap reached, our GOAWAY
sent, or the client's own GOAWAY).

RFC 9113 6.8: the GOAWAY names "the last peer-initiated stream that was or might be processed"; "Once the
GOAWAY is sent, the sender will ignore frames sent on streams initiated by the receiver if the stream has
an identifier higher than the included last stream identifier", and the client "can treat the streams as
though they had never been created at all, thereby allowing those streams to be retried later on a new
connection". 10.5: "An invalid request ... can cause a peer to send RST_STREAM frames in response", and an
endpoint "that constructs and remembers frames for sending without considering TCP limits might be subject
to resource exhaustion". What nginx 1.26.3 and Apache 2.4.71 do is in
bench/results/h2-goaway-refusals-20261206-170115.md (bench/h2/goaway-refusals.sh): nginx sends its GOAWAY
when the cap's stream opens and skips the HEADERS after it; nghttp2, under Apache, ignores the streams
after its GOAWAY.

Up to 0.1.0-alpha.157 agensio sent the cap's GOAWAY only once the streams in flight had ended (python-h2,
under httpx, fails on any frame after a GOAWAY: python-hyper/h2 issues 1181 and 1199) and answered every
stream opened meanwhile, and every stream after any GOAWAY, with RST_STREAM(REFUSED_STREAM), counted
nowhere. A browser retries a refused stream on the same connection (Chromium: twice, then the request
fails), so a page's requests behind a slow answer at the cap failed; a client reading nothing made the
server queue a reset for each stream it opened, without bound.

One single-worker server over TLS (ALPN h2), max_requests_per_connection 10, max_body_size 1 MB, /slow
and /upload proxied to an origin of the test's own (/slow?ms=N answers after N ms; /upload reads the
body and answers its length).
- burst-at-cap: 9 GETs one after the other, then in one write the 10th (/slow?ms=1500) and 19 GETs: the
  GOAWAY (NO_ERROR, naming the 10th) comes before the slow answer, no stream is reset, the slow answer
  is whole, then the connection closes. A browser moves the 19 to a new connection.
- sequential-at-cap: 10 GETs, each sent once the one before was answered (python-h2's way): no GOAWAY
  before the 10th answer has ended; the GOAWAY (NO_ERROR, naming the 10th) after it, then the close.
  The same before and after the change: what 0.1.0-alpha.20 deferred the GOAWAY for.
- frames-after-goaway: 9 GETs, the 10th a POST of 512 KB to /upload whose body waits; then 16 POSTs past
  the cap with 64 KB of body each (1 MB, the connection's whole window; the second carries a field the
  client's HPACK encoder indexes), their trailers, 2,000 new streams, 100 RST_STREAM and 100
  WINDOW_UPDATE frames on the ignored streams; then the 10th's body and its trailers, which name the
  indexed field: one GOAWAY (NO_ERROR, naming the 10th), no RST_STREAM, the upload answered 200 with
  its length (the ignored bytes gave the connection's credit back, their header blocks were decoded),
  then the close.
- after-glitch-goaway: a GET of /slow?ms=2000, then 75 PRIORITY frames (the glitch budget's GOAWAY,
  ENHANCE_YOUR_CALM, naming the slow stream), then 500 new streams: none reset, no second GOAWAY, the
  slow answer whole.
- client-goaway: a GET of /slow?ms=1500, the client's GOAWAY, then a GET on a new stream: our GOAWAY
  (NO_ERROR, naming the slow stream) and no RST_STREAM; the slow answer whole.
- stalled-control (its own server: max_concurrent_streams 10,000, no request cap): a GET of a 64 MB file the
  client does not read, so the server's write stops once the sockets' buffers are full, then 6,000 POSTs
  without their body, each of which the server answers with a WINDOW_UPDATE (78 KB of control frames
  behind the stopped write): the connection closes within 5 s, the error log says why, and a new
  connection is served. Before 0.1.0-alpha.158 the control frames had no bound but the stopped write's,
  closed after four idle timeouts (a minute by default).
- stop: SIGTERM with connections at rest and with one waiting for /slow?ms=4000, over TLS and over h2c: each gets
  a GOAWAY (NO_ERROR, naming its last stream) and then its end (6.8: "Endpoints SHOULD always send a GOAWAY
  frame before closing a connection so that the remote peer can know whether a stream has been partially
  processed or not"). Before 0.1.0-alpha.174 the end came alone.

usage: python3 tests/h2-goaway.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2) and openssl. Exit 1 on any failed row.
"""
import argparse
from contextlib import contextmanager
import http.server
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse

import hpack
from hyperframe.frame import (DataFrame, Frame, GoAwayFrame, HeadersFrame, PingFrame, PriorityFrame, RstStreamFrame,
                              SettingsFrame, WindowUpdateFrame)

from ports import free_port

ERRORS = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR", 5: "STREAM_CLOSED",
          7: "REFUSED_STREAM", 8: "CANCEL", 9: "COMPRESSION_ERROR", 11: "ENHANCE_YOUR_CALM"}
CAP = 10


def listening(port):
    with socket.socket() as sock:
        sock.settimeout(0.1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


class Origin(http.server.BaseHTTPRequestHandler):
    """/slow?ms=N answers after N ms; a POST reads the body and answers with its length."""
    protocol_version = "HTTP/1.1"

    def answer(self, body):
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        time.sleep(int(query.get("ms", ["0"])[0]) / 1000)
        self.answer(b"slow\n")

    def do_POST(self):
        left = int(self.headers.get("content-length", "0"))
        got = 0
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                return
            left -= len(chunk)
            got += len(chunk)
        self.answer(str(got).encode())

    def log_message(self, *args):
        pass


@contextmanager
def server(binary, extra="", cap=CAP):
    with tempfile.TemporaryDirectory(prefix="agensio-h2-goaway-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        upstream = f"http://127.0.0.1:{origin.server_address[1]}"
        port, plain = free_port(), free_port()
        (root / "plain").write_text(str(plain))
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h2c"]\nmax_body_size = "1MB"\n'
            f'max_requests_per_connection = {cap}\npid_file = "{root}/agensio.pid"\n{extra}'
            f'[log]\naccess = "off"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/slow"\nupstream = "{upstream}"\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "{upstream}"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{plain}"]\nroot = "{root}/www"\n'
            f'[[site.location]]\npath = "/slow"\nupstream = "{upstream}"\n')
        with (root / "server.log").open("w+") as log:
            process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not listening(port):
                    assert process.poll() is None, f"server exited with {process.returncode} before listening"
                    assert time.monotonic() < deadline, "server not listening within 10 s"
                    time.sleep(0.05)
                yield port, root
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
                lines = [line for line in output.splitlines() if "RST_STREAM" in line or "GOAWAY" in line
                         or "closing" in line or "glitch" in line or "control frames" in line]
                for line in lines[:12]:
                    print("  server: " + line, flush=True)
                if len(lines) > 12:
                    print(f"  server: ... {len(lines) - 12} more such lines", flush=True)
                assert "Sanitizer" not in output and "runtime error:" not in output, "sanitizer report"
                assert process.returncode in (0, -15, -9), f"server exited with {process.returncode}"


class Client:
    """HTTP/2 over TLS with ALPN h2, or over a plain connection (h2c), frames written by hand (hyperframe, hpack)."""

    def __init__(self, port, tls=True, credit=2**31 - 1 - 65535):  # added to the connection's window of 64 KB
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            self.sock = ctx.wrap_socket(self.sock, server_hostname="localhost")
            assert self.sock.selected_alpn_protocol() == "h2", "no h2 by ALPN"
        self.pending = self.sock.pending if tls else int  # bytes TLS has read and not handed over: none without it
        self.buf, self.eof = bytearray(), False
        self.enc, self.dec = hpack.Encoder(), hpack.Decoder()
        self.conn_window, self.initial, self.windows = 65535, 65535, {}
        self.next_id, self.pings = 1, 0
        self.goaway, self.resets, self.frames = [], {}, []
        self.sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                          SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 2**31 - 1,
                                                     SettingsFrame.ENABLE_PUSH: 0}).serialize() +
                          WindowUpdateFrame(0, window_increment=credit).serialize())
        self.barrier()

    def send(self, data):
        try:
            self.sock.sendall(data)
            return True
        except OSError:
            self.eof = True
            return False

    def read(self, seconds, until=None):
        """Frames received within `seconds`, or up to the first for which until(frame) holds."""
        out = []
        end = time.monotonic() + seconds
        while True:
            while len(self.buf) >= 9:
                frame, length = Frame.parse_frame_header(memoryview(self.buf[:9]))
                if len(self.buf) < 9 + length:
                    break
                frame.parse_body(memoryview(self.buf[9:9 + length]))
                del self.buf[:9 + length]
                self.handle(frame)
                out.append(frame)
                if until and until(frame):
                    return out
            if self.eof or time.monotonic() >= end:
                return out
            if not self.pending():
                ready, _, _ = select.select([self.sock], [], [], max(0.0, end - time.monotonic()))
                if not ready:
                    continue
            try:
                data = self.sock.recv(1 << 20)
            except (ConnectionResetError, ssl.SSLError, OSError):
                data = b""
            if not data:
                self.eof = True
            self.buf += data

    def handle(self, f):
        self.frames.append(f)
        if isinstance(f, SettingsFrame) and "ACK" not in f.flags:
            if SettingsFrame.INITIAL_WINDOW_SIZE in f.settings:
                delta = f.settings[SettingsFrame.INITIAL_WINDOW_SIZE] - self.initial
                self.initial += delta
                for sid in self.windows:
                    self.windows[sid] += delta
            ack = SettingsFrame(0)
            ack.flags.add("ACK")
            self.send(ack.serialize())
        elif isinstance(f, WindowUpdateFrame):
            if f.stream_id == 0:
                self.conn_window += f.window_increment
            elif f.stream_id in self.windows:
                self.windows[f.stream_id] += f.window_increment
        elif isinstance(f, HeadersFrame):
            assert "END_HEADERS" in f.flags, "a header block in more than one frame"
            f.fields = dict(self.dec.decode(f.data, raw=False))
        elif isinstance(f, PingFrame) and "ACK" not in f.flags:
            pong = PingFrame(0, opaque_data=f.opaque_data)
            pong.flags.add("ACK")
            self.send(pong.serialize())
        elif isinstance(f, GoAwayFrame):
            self.goaway.append(f)
        elif isinstance(f, RstStreamFrame):
            self.resets.setdefault(f.stream_id, []).append(f.error_code)

    def barrier(self, seconds=5):
        """A PING, and the frames up to its ACK: the server has handled everything sent before it."""
        self.pings += 1
        data = self.pings.to_bytes(8, "big")
        self.send(PingFrame(0, opaque_data=data).serialize())
        return self.read(seconds, lambda f: isinstance(f, PingFrame) and "ACK" in f.flags and f.opaque_data == data)

    def headers_frame(self, fields, end_stream, sid=None):
        if sid is None:
            sid = self.next_id
            self.next_id += 2
            self.windows[sid] = self.initial
        f = HeadersFrame(sid, data=self.enc.encode(fields))
        f.flags.add("END_HEADERS")
        if end_stream:
            f.flags.add("END_STREAM")
        return sid, f.serialize()

    def headers(self, fields, end_stream, sid=None):
        sid, frame = self.headers_frame(fields, end_stream, sid)
        self.send(frame)
        return sid

    def data(self, sid, amount, size=16384):
        """Up to `amount` bytes of DATA frames of `size`, within the windows, in one write: what was sent."""
        n = max(0, min(amount, self.windows[sid], self.conn_window))
        out = bytearray()
        sent = 0
        while sent < n:
            chunk = min(size, n - sent)
            out += DataFrame(sid, data=b"x" * chunk).serialize()
            sent += chunk
        if out and not self.send(bytes(out)):
            return 0
        self.windows[sid] -= sent
        self.conn_window -= sent
        return sent

    def answer(self, sid, seconds=5):
        """The status and body of stream `sid`, once it ended (None when it did not)."""
        status, body = None, b""
        for f in self.frames:
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            elif f.stream_id == sid and isinstance(f, DataFrame):
                body += bytes(f.data)
        if any(f.stream_id == sid and "END_STREAM" in f.flags for f in self.frames):
            return status, body
        for f in self.read(seconds, lambda f: f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame))):
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            elif f.stream_id == sid and isinstance(f, DataFrame):
                body += bytes(f.data)
        if any(f.stream_id == sid and "END_STREAM" in f.flags for f in self.frames):
            return status, body
        return None, body


def get(path):
    return [(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", path)]


def describe_goaway(frames):
    return ", ".join(f"{ERRORS.get(g.error_code, g.error_code)} last {g.last_stream_id}" for g in frames) or "none"


def describe_resets(resets):
    if not resets:
        return "none"
    shown = ", ".join(f"{sid}: {'/'.join(ERRORS.get(c, str(c)) for c in codes)}" for sid, codes in list(resets.items())[:5])
    return f"{len(resets)} streams ({shown}{', ...' if len(resets) > 5 else ''})"


def served_before_cap(c, n):
    for _ in range(n):
        sid = c.headers(get("/index.html"), True)
        status, _ = c.answer(sid)
        assert status == "200", f"a GET before the cap was answered {status}"


def closes(c, seconds=3):
    c.read(seconds, lambda f: False)
    return c.eof


def burst_at_cap(port, _root):
    c = Client(port)
    served_before_cap(c, CAP - 1)
    out = bytearray()
    slow, frame = c.headers_frame(get("/slow?ms=1500"), True)
    out += frame
    others = []
    for _ in range(19):
        sid, frame = c.headers_frame(get("/index.html"), True)
        others.append(sid)
        out += frame
    c.send(bytes(out))
    first = len(c.frames)
    status, body = c.answer(slow, 5)
    print(f"  GOAWAY {describe_goaway(c.goaway)}; resets {describe_resets(c.resets)}; slow answer {status}", flush=True)
    assert status == "200" and body == b"slow\n", f"the slow answer was {status} {body!r}"
    later = c.frames[first:]
    head = next(i for i, f in enumerate(later) if f.stream_id == slow and isinstance(f, HeadersFrame))
    early = [f for f in later[:head] if isinstance(f, GoAwayFrame)]
    assert early, f"no GOAWAY before the slow answer: {describe_goaway(c.goaway)}"
    assert early[0].error_code == 0 and early[0].last_stream_id == slow, \
        f"the GOAWAY was {describe_goaway(early)}, not NO_ERROR naming the {CAP}th stream ({slow})"
    assert closes(c), "the connection did not close after the slow answer"
    assert not c.resets, f"streams were reset: {describe_resets(c.resets)}"
    assert len(c.goaway) == 1, f"GOAWAY frames: {describe_goaway(c.goaway)}"


def sequential_at_cap(port, _root):
    c = Client(port)
    served_before_cap(c, CAP - 1)
    first = len(c.frames)
    last = c.headers(get("/index.html"), True)
    status, _ = c.answer(last)
    upto = next(i for i, f in enumerate(c.frames[first:]) if f.stream_id == last and "END_STREAM" in f.flags)
    before = [f for f in c.frames[first:first + upto] if isinstance(f, GoAwayFrame)]
    assert status == "200", f"the {CAP}th answer was {status}"
    assert not before, f"a GOAWAY came before the {CAP}th answer ended: {describe_goaway(before)}"
    assert closes(c), "the connection did not close after the last answer"
    print(f"  GOAWAY {describe_goaway(c.goaway)}", flush=True)
    assert len(c.goaway) == 1 and c.goaway[0].error_code == 0 and c.goaway[0].last_stream_id == last, \
        f"the GOAWAY was {describe_goaway(c.goaway)}, not NO_ERROR naming {last}"
    assert not c.resets, f"streams were reset: {describe_resets(c.resets)}"


def frames_after_goaway(port, _root):
    c = Client(port)
    served_before_cap(c, CAP - 1)
    total = 512 * 1024
    up = c.headers([(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", "/upload"),
                    ("content-length", str(total))], False)
    c.barrier()
    assert not c.goaway, f"a GOAWAY before any stream past the cap: {describe_goaway(c.goaway)}"
    # Sixteen POSTs past the cap, each with the stream's 64 KB window of body: the connection's 1 MB.
    # The second, which comes after the GOAWAY was sent, carries a field the client's encoder adds to
    # its dynamic table: the server must decode the block it ignores.
    ignored = []
    for i in range(16):
        fields = [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", "/upload"),
                  ("content-length", str(1 << 20))]
        if i == 1:
            fields.append(("x-trace", "ignored-stream-field"))
        sid = c.headers(fields, False)
        ignored.append(sid)
        c.read(0.05)
        c.data(sid, 65536)
    c.barrier()
    print(f"  after the streams past the cap: GOAWAY {describe_goaway(c.goaway)}; resets {describe_resets(c.resets)}; "
          f"connection window {c.conn_window}", flush=True)
    assert c.goaway and c.goaway[0].error_code == 0 and c.goaway[0].last_stream_id == up, \
        f"the GOAWAY was {describe_goaway(c.goaway)}, not NO_ERROR naming the {CAP}th stream ({up})"
    # Their trailers, then frames on them and 2,000 new streams.
    out = bytearray()
    for sid in ignored:
        out += c.headers_frame([("x-end", "1")], True, sid)[1]
    for sid in (ignored * 7)[:100]:
        out += RstStreamFrame(sid, error_code=8).serialize()
    for sid in (ignored * 7)[:100]:
        out += WindowUpdateFrame(sid, window_increment=65536).serialize()
    for _ in range(2000):
        out += c.headers_frame(get("/index.html"), True)[1]
    c.send(bytes(out))
    c.barrier()
    # The 10th stream's body and its trailers, whose field is the one the first ignored stream indexed.
    sent = 0
    deadline = time.monotonic() + 10
    while sent < total and not c.eof and time.monotonic() < deadline:
        sent += c.data(up, total - sent)
        if sent < total:
            c.read(0.1)
    assert sent == total, f"only {sent} of the upload's {total} bytes could be sent: the connection's window was not given back"
    c.headers([("x-trace", "ignored-stream-field")], True, up)
    status, body = c.answer(up, 10)
    print(f"  upload {status} {body!r}; GOAWAY {describe_goaway(c.goaway)}; resets {describe_resets(c.resets)}", flush=True)
    assert status == "200" and body == str(total).encode(), f"the upload was answered {status} {body!r}"
    assert closes(c), "the connection did not close after the upload's answer"
    assert not c.resets, f"streams were reset: {describe_resets(c.resets)}"
    assert len(c.goaway) == 1, f"GOAWAY frames: {describe_goaway(c.goaway)}"


def after_glitch_goaway(port, _root):
    c = Client(port)
    slow = c.headers(get("/slow?ms=2000"), True)
    out = bytearray()
    for _ in range(75):
        out += PriorityFrame(slow, depends_on=0, stream_weight=15).serialize()
    c.send(bytes(out))
    c.barrier()
    assert c.goaway and c.goaway[0].error_code == 11 and c.goaway[0].last_stream_id == slow, \
        f"the glitch budget's GOAWAY was {describe_goaway(c.goaway)}"
    out = bytearray()
    for _ in range(500):
        out += c.headers_frame(get("/index.html"), True)[1]
    c.send(bytes(out))
    c.barrier()
    status, body = c.answer(slow)
    print(f"  slow answer {status}; GOAWAY {describe_goaway(c.goaway)}; resets {describe_resets(c.resets)}", flush=True)
    assert status == "200" and body == b"slow\n", f"the slow answer was {status} {body!r}"
    assert not c.resets, f"streams were reset: {describe_resets(c.resets)}"
    assert len(c.goaway) == 1, f"GOAWAY frames: {describe_goaway(c.goaway)}"


def client_goaway(port, _root):
    c = Client(port)
    slow = c.headers(get("/slow?ms=1500"), True)
    c.barrier()
    c.send(GoAwayFrame(0, last_stream_id=0, error_code=0).serialize())
    c.headers(get("/index.html"), True)
    c.barrier()
    status, body = c.answer(slow)
    print(f"  slow answer {status}; GOAWAY {describe_goaway(c.goaway)}; resets {describe_resets(c.resets)}", flush=True)
    assert status == "200" and body == b"slow\n", f"the slow answer was {status} {body!r}"
    assert not c.resets, f"streams were reset: {describe_resets(c.resets)}"
    assert len(c.goaway) == 1 and c.goaway[0].error_code == 0 and c.goaway[0].last_stream_id == slow, \
        f"the GOAWAY was {describe_goaway(c.goaway)}, not NO_ERROR naming {slow}"


STALLED_STREAMS = 6000


def stalled_control(port, root):
    # Larger than what the two sockets' buffers hold on loopback (the client's receive buffer grows to
    # tcp_rmem's 6 MB, the server's send buffer to tcp_wmem's 4 MB): sparse, read as zeros.
    with (root / "www" / "big.bin").open("wb") as f:
        f.truncate(64 << 20)
    c = Client(port)
    c.headers(get("/big.bin"), True)
    time.sleep(1.0)  # the server writes until the buffers are full; the client reads nothing from here
    post = [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", "/index.html")]
    out = bytearray()
    for _ in range(STALLED_STREAMS):
        out += c.headers_frame(post, False)[1]
    start = time.monotonic()
    c.send(bytes(out))
    # Not a byte is read before the server has decided: read earlier, on a busy machine before it had seen the
    # requests, they free the write it waits for, and nothing is there to be cut.
    def decided():
        return next((l for l in (root / "server.log").read_text(errors="replace").splitlines() if "control frames" in l), None)
    while not (line := decided()) and time.monotonic() < start + 5:
        time.sleep(0.05)
    # Now read and drop what comes: the file's bytes in the buffers, then the end of the connection.
    received = 0
    while line and not c.eof and time.monotonic() < start + 10:
        ready, _, _ = select.select([c.sock], [], [], 0.2)
        if not ready and not c.sock.pending():
            continue
        try:
            data = c.sock.recv(1 << 20)
        except (ConnectionResetError, ssl.SSLError, OSError):
            data = b""
        if not data:
            c.eof = True
        received += len(data)
    ended = time.monotonic() - start
    print(f"  {STALLED_STREAMS} POSTs behind a stopped write: connection {'closed after %.1f s' % ended if c.eof else 'open'}, "
          f"{received / 1e6:.1f} MB read; log: {line or 'no line'}", flush=True)
    assert line, "no error-log line names the control frames queued within 5 s"
    assert c.eof, "the connection was still open after the control frames passed their bound"
    again = Client(port)
    status, body = again.answer(again.headers(get("/index.html"), True))
    assert status == "200" and body == b"hello\n", f"a new connection was answered {status} {body!r}"


def stop(port, root):
    plain = int((root / "plain").read_text())
    clients = [(f"{'TLS' if tls else 'h2c'}, {'waiting' if waiting else 'at rest'}", waiting, Client(port if tls else plain, tls))
               for tls in (True, False) for waiting in (False, True, False)]
    for _, waiting, c in clients:
        served_before_cap(c, 2)
        if waiting:
            c.headers(get("/slow?ms=4000"), True)
            c.barrier()
    os.kill(int((root / "agensio.pid").read_text()), signal.SIGTERM)
    wrong = []
    for name, waiting, c in clients:
        c.read(5)
        told = describe_goaway(c.goaway)
        print(f"  {name}: GOAWAY {told}, connection {'closed' if c.eof else 'open'}", flush=True)
        if told != f"NO_ERROR last {5 if waiting else 3}" or not c.eof:
            wrong.append(f"{name}: GOAWAY {told}")
    assert not wrong, "; ".join(wrong)


ROWS = {"burst-at-cap": burst_at_cap, "sequential-at-cap": sequential_at_cap, "frames-after-goaway": frames_after_goaway,
        "after-glitch-goaway": after_glitch_goaway, "client-goaway": client_goaway, "stalled-control": stalled_control,
        "stop": stop}
# Rows that need a server of their own settings.
SERVERS = {"stalled-control": {"extra": "http2 = { max_concurrent_streams = 10000 }\n", "cap": 0}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    rows = args.rows.split(",")
    if any(row not in ROWS for row in rows):
        parser.error(f"rows must be chosen from {','.join(ROWS)}")
    binary = str(Path(args.binary).resolve())
    failed = []
    for row in rows:
        print(f"RUN {row}", flush=True)
        try:
            with server(binary, **SERVERS.get(row, {})) as (port, root):
                ROWS[row](port, root)
        except (AssertionError, OSError, subprocess.SubprocessError, StopIteration) as error:
            print(f"FAIL {row}: {error}", flush=True)
            failed.append(row)
        else:
            print(f"PASS {row}", flush=True)
    print(f"h2 goaway: {len(rows) - len(failed)}/{len(rows)} passed", flush=True)
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
