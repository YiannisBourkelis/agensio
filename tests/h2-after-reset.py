#!/usr/bin/env python3
"""HTTP/2: request DATA that reaches the server after its answer and its RST_STREAM.

RFC 9113 5.1, "closed": an endpoint that sent RST_STREAM "MUST minimally process and then discard any
frames it receives in this state" (DATA still counts toward the connection's flow control, 6.9), and
8.1.1: a server that answers before the request is complete MAY ask the client to stop with
RST_STREAM(NO_ERROR). A client uploading on a real network has up to the stream's window of DATA on
the wire when the server's answer arrives; on loopback a burst reaches the server before it has
answered, so these rows send the frames a client has in flight once the answer has arrived. What
nginx 1.26.3 and Apache 2.4.71 do with them is in bench/results/h2-data-after-reset-20261206-001834.md
(bench/h2/data-after-reset.sh): one RST_STREAM(NO_ERROR) with the answer, the frames in flight
discarded, the connection served.

One single-worker server over TLS (ALPN h2), max_body_size 1 MB, /upload proxied to an origin of the
test's own that reads the body, /denied refused by an address rule (403) without reading it. Each
upload row runs five uploads on one connection (a user retrying), then a GET and a PING on it.
Every row asserts: each answer's status and one head, one RST_STREAM on the upload's stream and NO_ERROR,
no GOAWAY, the connection open and served.
- declared-16k, declared-1k: a POST to /upload announcing 4 MB (413 at its HEADERS), one DATA frame
  of 16 KB or 1 KB, then, once the answer is in, the rest of the stream's window.
- early-16k, early-1k: a POST of 512 KB to /denied (403), one DATA frame, then the rest of the body.
On 0.1.0-alpha.157 every frame in flight drew a RST_STREAM(STREAM_CLOSED) and a glitch: 1 KB frames
reached the glitch budget (GOAWAY ENHANCE_YOUR_CALM) within one or two uploads.
- streamed-16k, streamed-1k: a POST to /upload of 4 MB without content-length, sent as the windows
  allow, so the server reads it until the limit is crossed (413), then the rest of the windows. On
  0.1.0-alpha.157 the stream turned half-closed at the 413, so every frame after the limit was a
  stream error (RST_STREAM(STREAM_CLOSED), a glitch) and none was a RST_STREAM(NO_ERROR): with 1 KB
  frames the glitch budget closed the connection before the 413 was sent.
- credit-after-refusals: 128 POSTs of 8 KB to /denied, each HEADERS and its whole body (END_STREAM) in
  one TLS record, as a browser sends a small form, so the server reads the body's end before it
  writes the 403; then an upload of 512 KB to /upload on the same connection, which the origin
  answers 200. On 0.1.0-alpha.157 a body that had ended and was never read kept its share of the
  connection's window when its stream closed: after 1 MB of them the window was spent, and the upload
  could send nothing and was never answered.
- trailers-after-reset: the declared upload of 16 KB frames, then, in flight with the rest of its
  window, its trailers (a HEADERS frame with END_STREAM, a field the client's HPACK encoder adds to
  its dynamic table), then a GET that names the field by its index there. RFC 9113 5.1: a HEADERS frame
  on a stream the server reset is decoded, to keep the header compression in step, and discarded. On
  0.1.0-alpha.157 the server had released the stream and took the trailers for a new request on a
  lower id: GOAWAY PROTOCOL_ERROR, the connection closed.

usage: python3 tests/h2-after-reset.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2) and openssl. Exit 1 on any failed row.
"""
import argparse
from contextlib import contextmanager
import http.server
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import hpack
from hyperframe.frame import (DataFrame, Frame, GoAwayFrame, HeadersFrame, PingFrame, RstStreamFrame,
                              SettingsFrame, WindowUpdateFrame)

LIMIT = 1 << 20
ERRORS = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR", 5: "STREAM_CLOSED",
          7: "REFUSED_STREAM", 8: "CANCEL", 11: "ENHANCE_YOUR_CALM"}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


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
    with tempfile.TemporaryDirectory(prefix="agensio-h2-after-reset-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        port = free_port()
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2"]\nmax_body_size = "1MB"\n'
            f'pid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "off"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "http://127.0.0.1:{origin.server_address[1]}"\n'
            f'[[site.access]]\npath = "/denied"\nallow = ["192.0.2.1"]\n')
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
                lines = [line for line in output.splitlines() if "RST_STREAM" in line or "GOAWAY" in line
                         or "closing" in line or "glitch" in line]
                for line in lines[:12]:
                    print("  server: " + line, flush=True)
                if len(lines) > 12:
                    print(f"  server: ... {len(lines) - 12} more such lines", flush=True)
                assert "Sanitizer" not in output and "runtime error:" not in output, "sanitizer report"
                assert process.returncode in (0, -15, -9), f"server exited with {process.returncode}"


class Client:
    """HTTP/2 over TLS with ALPN h2, frames written by hand (hyperframe, hpack)."""

    def __init__(self, port):
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
        assert self.sock.selected_alpn_protocol() == "h2", "no h2 by ALPN"
        self.buf, self.eof = bytearray(), False
        self.enc, self.dec = hpack.Encoder(), hpack.Decoder()
        self.conn_window, self.initial, self.windows = 65535, 65535, {}
        self.next_id, self.pings = 1, 0
        self.goaway, self.resets = [], {}
        self.sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                          SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 2**31 - 1,
                                                     SettingsFrame.ENABLE_PUSH: 0}).serialize() +
                          WindowUpdateFrame(0, window_increment=2**31 - 1 - 65535).serialize())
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
            if not self.sock.pending():
                ready, _, _ = select.select([self.sock], [], [], max(0.0, end - time.monotonic()))
                if not ready:
                    continue
            try:
                data = self.sock.recv(65536)
            except (ConnectionResetError, ssl.SSLError, OSError):
                data = b""
            if not data:
                self.eof = True
            self.buf += data

    def handle(self, f):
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

    def barrier(self, seconds=3):
        """A PING, and the frames up to its ACK: the server has handled everything sent before it."""
        self.pings += 1
        data = self.pings.to_bytes(8, "big")
        self.send(PingFrame(0, opaque_data=data).serialize())
        return self.read(seconds, lambda f: isinstance(f, PingFrame) and "ACK" in f.flags and f.opaque_data == data)

    def headers(self, fields, end_stream):
        sid = self.next_id
        self.next_id += 2
        self.windows[sid] = self.initial
        f = HeadersFrame(sid, data=self.enc.encode(fields))
        f.flags.add("END_HEADERS")
        if end_stream:
            f.flags.add("END_STREAM")
        self.send(f.serialize())
        return sid

    def data(self, sid, amount, size, last=False):
        """Up to `amount` bytes of DATA frames of `size`, within the windows, in one write: what was sent."""
        n = max(0, min(amount, self.windows[sid], self.conn_window))
        out = bytearray()
        sent = 0
        while sent < n:
            chunk = min(size, n - sent)
            f = DataFrame(sid, data=b"x" * chunk)
            if last and sent + chunk == n:
                f.flags.add("END_STREAM")
            out += f.serialize()
            sent += chunk
        if out and not self.send(bytes(out)):
            return 0
        self.windows[sid] -= sent
        self.conn_window -= sent
        return sent

    def served(self, path="/index.html", extra=()):
        """The status of a GET of `path` on this connection and whether a PING is answered."""
        if self.eof:
            return "closed", False
        sid = self.headers([(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", path),
                            *extra], True)
        status, ended = None, False
        frames = self.barrier()
        frames += self.read(3, lambda f: f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame)))
        pong = any(isinstance(f, PingFrame) and "ACK" in f.flags for f in frames)
        for f in frames:
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            if f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame)):
                ended = True
        if status is None and self.eof:
            return "closed", pong
        return (status if ended else f"{status} unfinished"), pong


def upload(c, path, total, size, declared):
    """One refused upload: its status, and the frames sent once the answer was in (the frames in flight)."""
    fields = [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", path),
              ("content-type", "application/octet-stream")]
    if declared:
        fields.append(("content-length", str(total)))
    sid = c.headers(fields, False)
    sent = c.data(sid, size, size)
    status, answered, heads = None, False, 0

    def note(frames):
        nonlocal status, answered, heads
        for f in frames:
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
                heads += 1
            if f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame)):
                answered = True

    end = time.monotonic() + 10
    while not answered and not c.eof and time.monotonic() < end:
        if not declared and sent < total:  # a streamed upload goes on as the windows allow
            sent += c.data(sid, total - sent, size)
        note(c.read(0.05))
    note(c.barrier())  # the RST_STREAM(NO_ERROR) behind the answer
    in_flight = 0 if c.eof else c.data(sid, total - sent, size)
    note(c.barrier())  # what the server did with them
    return sid, status, in_flight, heads


def describe(codes):
    counts = {}
    for code in codes:
        counts[ERRORS.get(code, str(code))] = counts.get(ERRORS.get(code, str(code)), 0) + 1
    return ", ".join(name if n == 1 else f"{n} x {name}" for name, n in counts.items()) or "none"


def uploads(port, path, total, size, declared, want, in_flight_expected):
    c = Client(port)
    try:
        for n in range(5):
            assert not c.eof, f"upload {n + 1}: connection closed ({describe(g.error_code for g in c.goaway)})"
            sid, status, in_flight, heads = upload(c, path, total, size, declared)
            print(f"  upload {n + 1}: {status}, {in_flight // 1024} KB in flight, resets on its stream: "
                  f"{describe(c.resets.get(sid, []))}", flush=True)
            assert status == want, f"upload {n + 1}: answer {status}, expected {want}"
            assert heads == 1, f"upload {n + 1}: {heads} HEADERS frames on its stream, expected one"
            assert not in_flight_expected or in_flight > 0, f"upload {n + 1}: nothing in flight (the test sent no frames)"
            assert c.resets.get(sid, []) == [0], \
                f"upload {n + 1}: RST_STREAM on its stream {describe(c.resets.get(sid, []))}, expected one NO_ERROR"
        assert not c.goaway, f"GOAWAY {describe(g.error_code for g in c.goaway)}"
        status, pong = c.served()
        assert status == "200" and pong, f"after the uploads: GET {status}, PING {'answered' if pong else 'not answered'}"
    finally:
        c.sock.close()


def declared_16k(port):
    uploads(port, "/upload", 4 * LIMIT, 16384, True, "413", True)


def declared_1k(port):
    uploads(port, "/upload", 4 * LIMIT, 1024, True, "413", True)


def early_16k(port):
    uploads(port, "/denied", LIMIT // 2, 16384, True, "403", True)


def early_1k(port):
    uploads(port, "/denied", LIMIT // 2, 1024, True, "403", True)


def streamed_16k(port):
    uploads(port, "/upload", 4 * LIMIT, 16384, False, "413", False)


def streamed_1k(port):
    uploads(port, "/upload", 4 * LIMIT, 1024, False, "413", False)


def send_body(c, sid, total, size=16384, seconds=10):
    """The body of stream `sid` as the windows allow, END_STREAM on its last frame, and the frames up to
    the stream's end (or `seconds`): the answer's status."""
    sent, status, ended = 0, None, False
    end = time.monotonic() + seconds
    while not ended and not c.eof and time.monotonic() < end:
        if sent < total:
            n = min(total - sent, c.windows[sid], c.conn_window)
            if n > 0:
                sent += c.data(sid, n, size, last=sent + n == total)
        for f in c.read(0.05):
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            if f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame)):
                ended = True
    return status if ended else f"{status} unfinished, {sent // 1024} KB of {total // 1024} sent"


def post(c, path, total):
    sid = c.headers([(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", path),
                     ("content-type", "application/octet-stream"), ("content-length", str(total))], False)
    return sid


def credit_after_refusals(port):
    c = Client(port)
    try:
        for n in range(128):
            size = 8 * 1024
            assert c.windows.get(c.next_id, c.initial) >= size and c.conn_window >= size, \
                f"refusal {n + 1}: the client's windows are used up ({c.conn_window // 1024} KB left on the connection)"
            # HEADERS and the whole body in one write under 16 KB, one TLS record: one read for the server.
            sid = c.next_id
            c.next_id += 2
            c.windows[sid] = c.initial
            head = HeadersFrame(sid, data=c.enc.encode([(":method", "POST"), (":scheme", "https"), (":authority", "localhost"),
                                                        (":path", "/denied"), ("content-length", str(size))]))
            head.flags.add("END_HEADERS")
            frames = head.serialize()
            for at in range(0, size, 16384):
                d = DataFrame(sid, data=b"x" * min(16384, size - at))
                if at + 16384 >= size:
                    d.flags.add("END_STREAM")
                frames += d.serialize()
            c.windows[sid] -= size
            c.conn_window -= size
            c.send(frames)
            status = None
            for f in c.read(3, lambda f: f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame))):
                if f.stream_id == sid and isinstance(f, HeadersFrame):
                    status = f.fields.get(":status")
            assert status == "403", f"refusal {n + 1}: {status}, expected 403"
        c.barrier()
        window = c.conn_window
        print(f"  the connection's window after 128 bodies of 8 KB refused: {window // 1024} KB", flush=True)
        sid = post(c, "/upload", 512 * 1024)
        status = send_body(c, sid, 512 * 1024)
        print(f"  then an upload of 512 KB: {status}", flush=True)
        assert window >= 512 * 1024, f"the connection's window after the refusals: {window // 1024} KB, expected 512 or more"
        assert status == "200", f"the upload after the refusals: {status}, expected 200"
        assert not c.goaway, f"GOAWAY {describe(g.error_code for g in c.goaway)}"
    finally:
        c.sock.close()


def trailers_after_reset(port):
    c = Client(port)
    try:
        for n in range(5):
            sid, status, in_flight, heads = upload(c, "/upload", 4 * LIMIT, 16384, True)
            assert status == "413" and heads == 1, f"upload {n + 1}: {status}, {heads} heads, expected one 413"
            field = ("x-upload-digest", f"sha-256=round-{n}")
            trailers = HeadersFrame(sid, data=c.enc.encode([field]))  # added to the encoder's dynamic table
            trailers.flags.add("END_HEADERS")
            trailers.flags.add("END_STREAM")
            c.send(trailers.serialize())
            c.barrier()
            print(f"  upload {n + 1}: {status}, {in_flight // 1024} KB in flight and the trailers, resets on its stream: "
                  f"{describe(c.resets.get(sid, []))}; GOAWAY: {describe(g.error_code for g in c.goaway)}", flush=True)
            assert not c.goaway and not c.eof, f"upload {n + 1}: GOAWAY {describe(g.error_code for g in c.goaway)}"
            assert c.resets.get(sid, []) == [0], f"upload {n + 1}: RST_STREAM on its stream {describe(c.resets.get(sid, []))}"
            status, pong = c.served(extra=[field])  # the field by its index in the dynamic table
            assert status == "200" and pong, f"upload {n + 1}: then GET {status}, PING {'answered' if pong else 'not answered'}"
    finally:
        c.sock.close()


ROWS = {"declared-16k": declared_16k, "declared-1k": declared_1k, "early-16k": early_16k, "early-1k": early_1k,
        "streamed-16k": streamed_16k, "streamed-1k": streamed_1k, "credit-after-refusals": credit_after_refusals,
        "trailers-after-reset": trailers_after_reset}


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
            with server(binary) as port:
                ROWS[row](port)
        except (AssertionError, OSError, subprocess.SubprocessError) as error:
            print(f"FAIL {row}: {error}", flush=True)
            failed.append(row)
        else:
            print(f"PASS {row}", flush=True)
    print(f"h2 after reset: {len(rows) - len(failed)}/{len(rows)} passed", flush=True)
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
