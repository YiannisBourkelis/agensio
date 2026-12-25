#!/usr/bin/env python3
"""Answers pulled from a source over HTTP/2 (and HTTP/1.1, HTTP/3): whole, in order, and every pull answered.

The test VPS's report on 0.1.0-alpha.138 (F1): answers compressed in pieces arrived corrupt over
HTTP/2, on h2c and over TLS, and decoded whole over HTTP/1.1 and HTTP/3. Faults of the HTTP/2
writer (src/http2/writer.hpp), older than the compression, which made them common:
- h2c: a DATA payload above 2 KB is written from the stream's chunk, and once the chunk was framed
  the same cycle pulled the next one into it, before the write took the first (row h2c-pieces).
- h2 and h2c: a WINDOW_UPDATE (or a SETTINGS change of the initial window) re-queues every answering
  stream, also one whose pull is in flight, and the writer pulled it again: a second read on the
  same source into the same buffer. The upstream keeps one waiter, so the first read was never
  answered, and the connection's next answer got a second HEADERS frame
  after its END_STREAM, which the client takes as a protocol error (row h2-window-during-pull); an
  answer compressed in pieces, whose read yields through the loop every 256 KB, was answered twice
  and its bytes mixed (row h2-tls-pieces).
- A cycle whose only work was a pull answered inline (the source's last read, 0 bytes) wrote
  nothing and ran no next cycle: the END_STREAM waited until the client sent something. A client's
  WINDOW_UPDATE used to come in time; with the first fault fixed, h2c-pieces waited for good.
On 0.1.0-alpha.138 h2c-pieces, h2-window-during-pull and h2-tls-pieces fail;
h2-window-during-pull-compressed passes there too and stays as a guard.

A client that leaves a streamed answer (found by fuzz_h2_bodies, 2026-11-07): the exchange behind it
read on up to its 256 KB of read-ahead, stopped, and was freed without giving its slot back to the
location's pool, so after max_connections such clients (16 per worker by default) every request to
that origin waited queue_wait and got 503, until a restart; and while the exchange lived it held its
origin connection open, past the client's RST_STREAM or close. On 0.1.0-alpha.139 every left-* row
fails.

A request cancelled while its script works (the memory-safety review of 2026-11-19, M2): a FastCGI or
CGI request with a body was unknown to its connection until the body had been collected, so a stream
that was reset meanwhile cancelled nothing, and the script's answer was later written into the stream's
object: in use by another request by then (its response replaced under its writer), or freed by the
idle shed.
- h2-cancelled-post: over h2c, a POST with a body to a script that answers a second later, reset once
  the body is sent; the next request on the connection takes the cancelled stream's object: a 3 MB file,
  left waiting on its stream's window (64 KB taken) while the script answers, then given its credit.
  The file arrives whole. On 0.1.0-alpha.150 the script's answer replaced the file's response under the
  writer, and the worker left its loop with an exception (the server exits).
- h3-cancelled-post: the same over HTTP/3 (STOP_SENDING after the body's end), the second request a
  1.5 MB answer of another script, held in memory, waiting on its credit (1 MB taken): on
  0.1.0-alpha.150 the cancelled script's answer freed that buffer under the transport (the sanitizer
  build: heap-use-after-free; a release build may send it whole all the same).

A script's own name (the same review, N1): the FastCGI and CGI parameters SCRIPT_FILENAME, SCRIPT_NAME
and DOCUMENT_URI were written when the request's body had been collected, from the worker's scratch,
which holds the path of whichever request the worker routed last. A request routed between a POST's
head and its body gave the POST's script that request's name and file; php-fpm executes
SCRIPT_FILENAME, so it ran another file or answered "Primary script unknown".
- script-own-name: over h2c on one connection, the head of a POST to a script, a whole GET of a
  file, then the POST's body; and over HTTP/1.1 the same from two connections (the server has one
  worker). The script prints its SCRIPT_NAME, SCRIPT_FILENAME and DOCUMENT_URI: its own both times.
  On 0.1.0-alpha.150 it prints the file's.

A reload under a stream in flight (the same review, M4): an HTTP/2 or HTTP/3 connection took the
worker's new configuration at its next stream and let go of the old one, its only reference, while
older streams still pointed into it (their site, their location, their exchange's origin group): once
no other connection held it, it was freed under them.
- h2-reload-under-stream: over h2c, a request whose origin takes 1.8 s (buffered), a reload (SIGHUP)
  0.3 s in, a second request on the connection 0.6 s later, which takes the new configuration; the
  first answer then arrives whole and the server lives. The sanitizer build is the judge: on
  0.1.0-alpha.150 it reports a heap-use-after-free when the first exchange ends (a release build
  usually reads the freed configuration without a sign).
- h3-reload-under-stream: the same over HTTP/3.

A stream parked for the pull budget, then reset (the same review, M21): the HTTP/2 writer pulls from
at most eight sources at once and keeps a ninth stream in a list of its own until a pull is free.
Such a stream is in no ready list, and the writer's dequeue() returned before it reached that list,
so a reset stream stayed in it: at the next completed write the writer queued the stream's object,
released by then, and sent a head from it; the next request to take the object found it marked as
answered.
- h2-parked-then-reset: twelve streamed answers on one h2c connection, all reset once each has begun,
  a PING, one request, then twelve requests at once: each answered whole.
- h2-parked-then-shed: the same resets on a server of its own (idle_timeout 15), four idle seconds
  (the connection frees its pooled streams), then two requests: each answered whole and the server
  still there with no sanitizer report (the sanitizer build's row).
- h2-parked-window-updates: a hundred streamed answers quiet on their origin, 300,000 WINDOW_UPDATE
  frames for the connection, each in a write of its own: the server's memory stays where it was (a
  waiting stream is listed once).
- h2-parked-after-resets: twelve streamed answers whose origin is quiet for two seconds after a piece;
  all deliver their piece, eight are reset, and the other four end whole when their origin ends.
- h2-quiet-streams-all-read: a hundred streamed answers quiet on their origin, on one connection: each
  delivers its piece, and none is reset while idle_timeout passes (docs/design-streamed-reads.md).
- h3-quiet-streams-all-read: ninety such answers on one HTTP/3 connection, more than its sixty-four
  send blocks: each delivers its piece and none is reset.
  On 0.1.0-alpha.150 one of them is not.

An upload over HTTP/3 to an application that reads it slowly (found 2026-12-02 while writing the test
of the memory-safety review's M9): the server read the next piece of the body once its write to the
application had finished, outside the handling of a packet, and the credit that read gave back waited
for the client's next packet, which a client out of credit never sends.
- h3-slow-upload: 32 MB through a proxy location that streams the request body (request_buffering =
  false) to an origin reading 8 MB a second: the answer counts every byte. On 0.1.0-alpha.151 the
  upload stopped after 5 to 7 MB and the connection ended idle.

Run inside the Linux devbox: python3 tests/h2-streamed-bodies.py BINARY [--rows a,b]
One single-worker server, an origin in this script: /rnd/N answers N bytes of base64 (seeded) with
its length, /pause/K answers K pieces of 20 KB chunked, 0.3 s apart. Rows:
- h2c-pieces: 400 KB, 1 MB and 5 MB of base64 compressed in pieces (gzip, and zstd and brotli when
  their command-line tools are installed) over h2c, decoded and compared.
- h2-window-during-pull: ten streamed answers in turn on one h2c connection, a WINDOW_UPDATE for the
  connection and for the stream sent while each waits on the origin's pause: each whole and in time.
- h2-window-during-pull-compressed: the same, compressed (gzip) as it streams.
- h2-tls-pieces: 5 MB compressed in pieces over TLS, a WINDOW_UPDATE after every DATA frame, three times.
- left-h2-reset, left-h2-close, left-h2-reset-compressed, left-h1-close: on a site whose location has
  one upstream slot (max_connections = 1, queue_wait = 2), a client takes an event stream and leaves
  after its first DATA (RST_STREAM, the connection closed; over HTTP/1 the connection closed while
  the origin keeps sending): the origin's connection closes within 2 s (HTTP/2: the origin quiet
  after its first event), and the next request through the slot is answered 200.

HTTP/1 during a streamed answer (2026-11-08): nothing read from the client while the answer streamed
unless the origin had taken a tick (250 ms) to send its head, and the idle timer counted a stream
waiting on its origin as an idle connection.
- left-h1-quiet: the HTTP/1 client leaves after the first event of an origin that then sends nothing:
  the origin's connection closes within 2 s, the next request through the slot is answered 200.
  On 0.1.0-alpha.140 it closed only at idle_timeout.
- h1-quiet-stream: an event stream over HTTP/1.1 whose origin is quiet for 5 s, longer than the
  server's idle_timeout (3 s here), gets its second event and its end. On 0.1.0-alpha.140 it was cut
  at idle_timeout (HTTP/2 was not).
- left-h1-cgi: a CGI script on a streaming location (buffering = false) prints its whole answer with
  its length and runs on for a second; its client takes the answer and leaves at once, three times;
  the server lives on. On 0.1.0-alpha.140 the exchange, still waiting for the script's end, called its
  freed connection at its slow tick (the sanitizer build: heap-use-after-free in on_slow_exchange).

A streamed answer cut on its application's side (the alpha.141 report, F3): the client saw the cut
(HTTP/1: no last chunk; HTTP/2: RST_STREAM), and the error log said nothing over HTTP/1 and only
"response body failed mid-stream" at info over HTTP/2, where a buffered answer's 504 names the
failure and the key.
- cut-h1-logged: an origin quiet past proxy.read_timeout (1 s here) and a CGI script quiet past
  cgi.read_timeout, over HTTP/1.1: the answer ends without its last chunk and an error-log line
  names the path, read_timeout and the key. On 0.1.0-alpha.141 no line.
- cut-h2-logged: the same origin over h2c. On 0.1.0-alpha.141 only the info line, not written at the
  default level.

Streamed answers over HTTP/3 (the alpha.141 report, F1; docs/design-http3.md 7.3): on 0.1.0-alpha.141
every one was reset with H3_INTERNAL_ERROR (0x102) once its application had answered, so every h3 row
fails there before any byte. The TLS sites answer HTTP/3 too (aioquic, driven by hand; the rows are
skipped where it is not installed).
- h3-streamed: /rnd/100000 and /rnd/5000000 with their content-length, /pause/3 chunked without one,
  through buffering = false: each whole.
- h3-cgi: left-h1-cgi over HTTP/3, the client gone as soon as it has the answer, three times.
- h3-quiet-stream: h1-quiet-stream over HTTP/3: five seconds of a quiet origin, past idle_timeout, and
  the answer is whole; the server sends nothing meanwhile, since keeping the connection open is the
  client's to do (RFC 9114 5.1). Until 0.1.0-alpha.170 it sent a PING at half the idle timeout.
- h3-backpressure: a flood through the one-slot origin while the client reads and acknowledges nothing
  for 2 s: the server's RSS grows less than 32 MB, the answer goes on after, the slot comes back.
- left-h3-stop, left-h3-close: left-h2-* over HTTP/3, the client's STOP_SENDING or close.
- cut-h3-logged: cut-h1-logged over HTTP/3: the stream reset with H3_REQUEST_CANCELLED, the line written.
- h3-compressed-pieces: h2c-pieces over HTTP/3 (the TLS site, buffered), and /pause/3 compressed as it
  streams: each decodes to what was sent. Before 0.1.0-alpha.142 these went as they came.

A streamed answer's end over HTTP/3 (the alpha.142 report, F2): when the source ended (a CGI script's
exit) or failed (an origin that closed early, read_timeout) on a read answered later, its FIN or
RESET_STREAM was queued and nothing sent it until the connection's next turn: the PING it then sent at
half the idle timeout, or a packet from the client (curl's acknowledgements came in time, aioquic's do
not).
- h3-ends-on-time: a CGI event stream whose script exits after 0.3 s ends within 1 s, and an origin
  that closes without its last chunk after 0.3 s is reset (H3_REQUEST_CANCELLED) within 1 s; on
  0.1.0-alpha.142 both waited for the PING, about 1.5 s here (idle_timeout 3 s).

A client that holds a streamed answer back (the alpha.142 report, F3): the application's read_timeout
ran while agensio, its read-ahead full, read nothing more, cut the answer and blamed the application;
HTTP/3 had no bound of its own on a client that takes nothing.
On 0.1.0-alpha.142 each of these fails.
- slow-reader-whole: 2 s of no reading against a read_timeout of 1 s (/burst/K: K events of 64 KB at
  once) over HTTP/1.1, HTTP/2 and HTTP/3: the whole answer.
- h3-stalled-reader: an HTTP/3 client that acknowledges but grants no credit, on the one-slot origin:
  cancelled with H3_REQUEST_CANCELLED within idle_timeout plus the 2 s check, an info line, the slot back.
- h1-stalled-reader: an HTTP/1.1 client that stops reading: closed at the idle timeout, with an info
  line saying the client took nothing.
- h2-stalled-reader: an HTTP/2 client that grants its stream no more credit: RST_STREAM CANCEL within
  idle_timeout plus a check, with the same info line as the other two. Until 0.1.0-alpha.144 HTTP/2's
  line said only "no progress, cancelled" (the alpha.143 report, N1).

An HTTP/3 connection that ends idle with an answer unfinished (the alpha.143 report, O3): a download
alone on its connection whose client announced an idle timeout shorter than idle_timeout (2 s), grants
no more credit and sends nothing more. Nothing moves either way, so QUIC's idle timeout ends the
connection, silently on the wire (RFC 9000 10.1; keeping it open while an answer is outstanding is the
client's to do, RFC 9114 5.1), before the no-progress check reaches the stream.
- h3-idle-unfinished: the connection ends idle, and an info line names the client and the request.
  Until 0.1.0-alpha.144 the error log said nothing.
Requires python3-h2 and openssl (aioquic for the h3 rows). Exit 1 on any failed row.
"""
import argparse
import base64
import random
import re
import select
import signal
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.exceptions

try:  # the HTTP/3 rows (the devbox image has aioquic); without it they are skipped
    from aioquic.h3 import connection as h3c
    from aioquic.h3.events import DataReceived as H3Data, HeadersReceived as H3Headers
    from aioquic.quic import events as qe
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
except ImportError:
    QuicConnection = None

PIECE = 20 * 1024
PAUSE_S = 0.3


def rnd_body(n):
    return base64.b64encode(random.Random(n).randbytes(n * 3 // 4 + 3))[:n]


def pause_piece(i):
    line = f"piece {i} of the streamed answer, paused between pieces\n".encode()
    return (line * (PIECE // len(line) + 1))[:PIECE]


def pause_body(k):
    return b"".join(pause_piece(i) for i in range(k))


class Origin(socketserver.BaseRequestHandler):
    """HTTP/1.1 keep-alive origin: /rnd/N with a length, /pause/K chunked with pauses, /quiet/S chunked,
    one piece and then S seconds of nothing before its end."""

    def handle(self):
        try:
            self.answer()
        except OSError:  # the server closed the connection under an answer (its client left): nothing more to send
            pass

    def answer(self):
        sock = self.request
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                data = sock.recv(65536)
                if not data:
                    return
                buf += data
            head, buf = buf.split(b"\r\n\r\n", 1)
            target = head.split(b"\r\n", 1)[0].split(b" ")[1].decode()
            m = re.fullmatch(r"/(rnd|pause|quiet)/(\d+)", target)
            if not m:
                sock.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                continue
            n = int(m.group(2))
            if m.group(1) == "rnd":
                body = rnd_body(n)
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                continue
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
            if m.group(1) == "quiet":
                piece = pause_piece(0)
                sock.sendall(b"%x\r\n" % len(piece) + piece + b"\r\n")
                time.sleep(n)
                sock.sendall(b"0\r\n\r\n")
                continue
            for i in range(n):
                if i:
                    time.sleep(PAUSE_S)
                piece = pause_piece(i)
                sock.sendall(b"%x\r\n" % len(piece) + piece + b"\r\n")
            sock.sendall(b"0\r\n\r\n")


SINK_READ, SINK_PAUSE = 16 * 1024, 0.002  # about 8 MB a second


class SinkOrigin(socketserver.BaseRequestHandler):
    """An application that reads an upload slowly: SINK_READ bytes, then SINK_PAUSE, until the request's
    Content-Length; then 200 with the count, and the connection closed."""

    def handle(self):
        sock = self.request
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                data = sock.recv(65536)
                if not data:
                    return
                buf += data
            head, body = buf.split(b"\r\n\r\n", 1)
            length = 0
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            got = len(body)
            while got < length:
                time.sleep(SINK_PAUSE)
                data = sock.recv(SINK_READ)
                if not data:
                    return
                got += len(data)
            text = str(got).encode()
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(text) + text)
        except OSError:
            pass


class Listener(socketserver.ThreadingTCPServer):
    request_queue_size = 256  # a hundred exchanges opened at once all connect at once (the default of 5 has the rest retry for seconds)
    daemon_threads = True


HOLD_CLOSED = {}  # /hold/NAME: when the server closed the origin's connection


class SlotOrigin(socketserver.BaseRequestHandler):
    """One answer per connection: /quick at once; /hold/NAME an event stream's head and one event,
    then quiet until the server closes; /flood/S events of 64 KB back to back for S seconds; /later/S
    one event, S seconds of quiet, a second event and the stream's end; /gone/MS one event, MS
    milliseconds, then the connection closed without the last chunk; /burst/K K events of 64 KB as fast
    as the socket takes them, then the end."""

    def handle(self):
        sock = self.request
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = sock.recv(65536)
            if not data:
                return
            buf += data
        target = buf.split(b"\r\n", 1)[0].split(b" ")[1].decode()
        if target == "/quick":
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            return
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
        event = b"data: " + b"e" * 2000 + b"\n\n"
        m = re.fullmatch(r"/(hold|flood|later|gone|burst)/(\w+)", target)
        if not m:
            return
        if m.group(1) == "gone":
            sock.sendall(b"%x\r\n" % len(event) + event + b"\r\n")
            time.sleep(int(m.group(2)) / 1000)
            return
        if m.group(1) == "later":
            sock.sendall(b"%x\r\n" % len(event) + event + b"\r\n")
            time.sleep(int(m.group(2)))
            last = b"data: two\n\n"
            try:
                sock.sendall(b"%x\r\n" % len(last) + last + b"\r\n0\r\n\r\n")
            except OSError:
                pass
            return
        if m.group(1) == "hold":
            sock.sendall(b"%x\r\n" % len(event) + event + b"\r\n")
            sock.settimeout(10)
            try:
                while sock.recv(65536):
                    pass
            except OSError:
                pass
            HOLD_CLOSED[m.group(2)] = time.monotonic()
            return
        event = b"data: " + b"f" * 65536 + b"\n\n"
        if m.group(1) == "burst":
            try:
                for _ in range(int(m.group(2))):
                    sock.sendall(b"%x\r\n" % len(event) + event + b"\r\n")
                sock.sendall(b"0\r\n\r\n")
            except OSError:
                pass
            return
        end = time.monotonic() + int(m.group(2))
        try:
            while time.monotonic() < end:
                sock.sendall(b"%x\r\n" % len(event) + event + b"\r\n")
        except OSError:
            pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port):
    with socket.socket() as s:
        s.settimeout(0.1)
        return s.connect_ex(("127.0.0.1", port)) == 0


class H2:
    """One HTTP/2 connection: h2c with prior knowledge, or TLS with ALPN h2."""

    def __init__(self, port, tls=False):
        s = socket.create_connection(("127.0.0.1", port))
        s.settimeout(5)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            s = ctx.wrap_socket(s, server_hostname="localhost")
        self.sock, self.tls = s, tls
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.conn.increment_flow_control_window(16 * 1024 * 1024)  # the connection never limits the answers
        self.flush()

    def flush(self):
        data = self.conn.data_to_send()
        if data:
            self.sock.sendall(data)

    def get(self, path, encoding=None, seconds=10, on_data=None, more=None, fields=None):
        """(status, content-encoding, body) of one GET; status None when it did not end in time.
        `more`: further request fields; `fields`: a dict that takes the answer's."""
        sid = self.conn.get_next_available_stream_id()
        headers = [(":method", "GET"), (":scheme", "https" if self.tls else "http"), (":authority", "localhost"), (":path", path)]
        if encoding:
            headers.append(("accept-encoding", encoding))
        if more:
            headers += more
        self.conn.send_headers(sid, headers, end_stream=True)
        self.flush()
        status, coding, body, ended = None, None, b"", False
        end = time.monotonic() + seconds
        while not ended and time.monotonic() < end:
            if not (self.tls and self.sock.pending()):
                r, _, _ = select.select([self.sock], [], [], max(0.0, end - time.monotonic()))
                if not r:
                    continue
            data = self.sock.recv(65536)
            if not data:
                break
            for ev in self.conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == sid:
                    h = dict(ev.headers)
                    status, coding = int(h[":status"]), h.get("content-encoding")
                    if fields is not None:
                        fields.update(h)
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid:
                    body += ev.data
                    self.conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                    if on_data:
                        on_data(self, sid, len(body))
                elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == sid:
                    ended = True
                elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                    return f"reset {ev.error_code}", coding, body
            self.flush()
        return (status if ended else None), coding, body

    def close(self):
        self.sock.close()


class H3:
    """One HTTP/3 connection over aioquic, driven by hand as tests/h3-attacks.py drives it; the
    answers per stream as they arrive (status, fields, body, ended, the reset code)."""

    def __init__(self, port, idle=10.0):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="localhost")
        cfg.idle_timeout = idle
        self.quic = QuicConnection(configuration=cfg)
        self.h3 = h3c.H3Connection(self.quic)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.setblocking(False)
        self.streams, self.terminated = {}, None
        self.arrivals = []  # when each datagram came
        self.quic.connect(("127.0.0.1", port), time.monotonic())
        handshake = []
        self.on_event = lambda ev: handshake.append(ev) if isinstance(ev, qe.HandshakeCompleted) else None
        if not self.pump(5, lambda: handshake):
            raise AssertionError("no HTTP/3 handshake")

    def stream(self, sid):
        return self.streams.setdefault(sid, {"status": None, "fields": {}, "body": bytearray(), "ended": False, "reset": None})

    def pump(self, seconds, until=None):
        """Runs the connection for `seconds` or until `until()` is true; False when it ran out."""
        end = time.monotonic() + seconds
        while True:
            now = time.monotonic()
            for data, addr in self.quic.datagrams_to_send(now):
                self.sock.sendto(data, addr)
            while (ev := self.quic.next_event()) is not None:
                self.on_event(ev)
                if isinstance(ev, qe.ConnectionTerminated):
                    self.terminated = ev
                elif isinstance(ev, qe.StreamReset):
                    self.stream(ev.stream_id)["reset"] = ev.error_code
                for h in self.h3.handle_event(ev):
                    if isinstance(h, (H3Headers, H3Data)):
                        st = self.stream(h.stream_id)
                        if isinstance(h, H3Headers):
                            st["fields"] = {k.decode(): v.decode() for k, v in h.headers}
                            st["status"] = int(st["fields"].get(":status", 0))
                        else:
                            st["body"] += h.data
                        st["ended"] = st["ended"] or h.stream_ended
            if until and until():
                return True
            if self.terminated or now >= end:
                return False
            t = self.quic.get_timer()
            wait = end - now if t is None else max(0.0, min(end, t) - now)
            r, _, _ = select.select([self.sock], [], [], wait)
            if r:
                for _ in range(256):
                    try:
                        data, addr = self.sock.recvfrom(65536)
                    except BlockingIOError:
                        break
                    self.arrivals.append(time.monotonic())
                    self.quic.receive_datagram(data, addr, time.monotonic())
            elif (t := self.quic.get_timer()) is not None and time.monotonic() >= t:
                self.quic.handle_timer(time.monotonic())

    def request(self, path, encoding=None):
        sid = self.quic.get_next_available_stream_id()
        fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path.encode())]
        if encoding:
            fields.append((b"accept-encoding", encoding.encode()))
        self.h3.send_headers(sid, fields, end_stream=True)
        return self.stream(sid), sid

    def post(self, path, body):
        """A POST with a Content-Length; aioquic sends the body as the server's credit allows."""
        sid = self.quic.get_next_available_stream_id()
        fields = [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path.encode()),
                  (b"content-length", str(len(body)).encode())]
        self.h3.send_headers(sid, fields)
        self.h3.send_data(sid, body, end_stream=True)
        return self.stream(sid), sid

    def get(self, path, encoding=None, seconds=10):
        """The stream's answer once it ended, was reset or the time ran out (then neither is set)."""
        st, _ = self.request(path, encoding)
        self.pump(seconds, lambda: st["ended"] or st["reset"] is not None)
        return st

    def close(self):
        try:
            self.quic.close()
            self.pump(0.2)
        finally:
            self.sock.close()


def h3_text(st):
    """What an answer that is not whole looks like, for a row's message."""
    if st["reset"] is not None:
        return f"reset 0x{st['reset']:x} after {len(st['body'])} bytes (status {st['status']})"
    return f"status {st['status']}, {len(st['body'])} bytes, {'ended' if st['ended'] else 'not ended'}"


def decode(coding, data):
    if coding == "gzip":
        return zlib.decompress(data, 31)
    tool = {"zstd": ["zstd", "-dqc"], "br": ["brotli", "-dc"]}.get(coding)
    if not tool:
        raise ValueError(f"coding {coding}")
    out = subprocess.run(tool, input=data, capture_output=True)
    if out.returncode:
        raise ValueError(out.stderr.decode(errors="replace").strip())
    return out.stdout


def compare(what, want, coding, got_coding, raw):
    """None when raw, in coding, decodes to want; else what went wrong."""
    if got_coding != coding:
        return f"{what}: content-encoding {got_coding} (want {coding})"
    try:
        body = decode(coding, raw) if coding else raw
    except Exception as e:  # noqa: BLE001: the decoder's message is the finding
        return f"{what}: {coding} did not decode ({len(raw)} bytes): {e}"
    if body == want:
        return None
    at = next((i for i, (a, b) in enumerate(zip(body, want)) if a != b), min(len(body), len(want)))
    return f"{what}: {len(body)} bytes decoded, {len(want)} sent, the first difference at byte {at}"


# ---- the server ----

class Server:
    def __init__(self, binary, root, idle_timeout=3):
        self.binary, self.root = binary, root
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        self.origin = Listener(("127.0.0.1", 0), Origin)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        upstream = f'upstream = "http://127.0.0.1:{self.origin.server_address[1]}"\napp = "proxy"\n'
        self.slot_origin = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SlotOrigin)
        self.slot_origin.daemon_threads = True
        threading.Thread(target=self.slot_origin.serve_forever, daemon=True).start()
        self.cut_origin = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SlotOrigin)  # a pool of its own
        self.cut_origin.daemon_threads = True
        threading.Thread(target=self.cut_origin.serve_forever, daemon=True).start()
        self.sink_origin = Listener(("127.0.0.1", 0), SinkOrigin)
        threading.Thread(target=self.sink_origin.serve_forever, daemon=True).start()
        slots = (f'upstream = "http://127.0.0.1:{self.slot_origin.server_address[1]}"\napp = "proxy"\n'
                 'proxy = { buffering = false, max_connections = 1, queue_wait = 2 }\n')
        self.ports = {}
        sites = ""
        # The TLS sites also answer HTTP/3 (h3 in protocols opens every TLS listener's port over UDP):
        # the h3 rows use them; the slots and the cut origin's pools are shared with the plain sites.
        tls = f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
        for name, extra in (("buffered", 'response_compression = { enabled = true }\n'),
                            ("streamed", 'proxy = { buffering = false }\n'),
                            ("streamed-compressed", 'proxy = { buffering = false }\nresponse_compression = { enabled = true }\n'),
                            ("tls", tls + 'response_compression = { enabled = true }\n'),
                            ("h3", tls + 'proxy = { buffering = false }\n'),
                            ("h3-streamed-compressed", tls + 'proxy = { buffering = false }\nresponse_compression = { enabled = true }\n'),
                            ("slots", None),
                            ("slots-compressed", 'response_compression = { enabled = true, compress_event_streams = true }\n'),
                            ("h3-slots", tls),
                            ("cut", None),
                            ("h3-cut", tls)):
            port = free_port()
            while port in self.ports.values():
                port = free_port()
            self.ports[name] = port
            if "slots" in name:
                sites += f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\n' + slots + (extra or "")
                continue
            if "cut" in name:  # a streamed answer whose origin goes quiet past read_timeout
                sites += (f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\n'
                          f'upstream = "http://127.0.0.1:{self.cut_origin.server_address[1]}"\napp = "proxy"\n'
                          'proxy = { buffering = false, read_timeout = 1 }\n' + (extra or ""))
                continue
            sites += f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\n' + upstream + extra
        # An upload streamed to an application that reads it slowly (the request body is not collected
        # first): over HTTP/3 the client keeps the stream's window full the whole time.
        port = free_port()
        while port in self.ports.values():
            port = free_port()
        self.ports["h3-upload"] = port
        sites += (f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\n' + tls +
                  f'upstream = "http://127.0.0.1:{self.sink_origin.server_address[1]}"\napp = "proxy"\n'
                  'max_body_size = "64MB"\nproxy = { request_buffering = false }\n')
        # A CGI script that prints its whole answer, with its length, and runs on for a second with its
        # output still open, on a location that streams: the client has the answer at once, and the
        # exchange's end (the child's exit) comes after the client is gone.
        (root / "www").mkdir()
        (root / "www" / "large.bin").write_bytes(b"x" * (3 << 20))  # more than a client's first credit (1 MB)
        (root / "www" / "small.txt").write_text("small\n")
        (root / "cgi").mkdir()
        script = root / "cgi" / "linger.cgi"
        script.write_text("#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\nContent-Length: 2\\r\\n\\r\\nok'\nsleep 1\n")
        script.chmod(0o755)
        quiet = root / "cgi" / "quiet.cgi"  # its head and a line, then quiet past cgi.read_timeout
        quiet.write_text("#!/bin/sh\nprintf 'Content-Type: text/event-stream\\r\\n\\r\\ndata: one\\n\\n'\nsleep 3\n")
        quiet.chmod(0o755)
        ends = root / "cgi" / "ends.cgi"  # its head and a line, then its end 0.3 s later
        ends.write_text("#!/bin/sh\nprintf 'Content-Type: text/event-stream\\r\\n\\r\\ndata: one\\n\\n'\nsleep 0.3\n")
        ends.chmod(0o755)
        # A script that reads its request body, answers a second later (2.5 s: later.cgi) and names
        # itself in a field: its answer must reach its own request or nobody.
        for name, seconds in (("late.cgi", "1"), ("later.cgi", "2.5")):
            late = root / "cgi" / name
            late.write_text("#!/bin/sh\ncat > /dev/null\nsleep " + seconds +
                            "\nprintf 'Content-Type: text/plain\\r\\nX-From-Script: late\\r\\n\\r\\nfrom the script\\n'\n")
            late.chmod(0o755)
        name = root / "cgi" / "name.cgi"  # reads its body, then says which script it was started as
        name.write_text("#!/bin/sh\ncat > /dev/null\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
                        "printf 'script=%s\\nfile=%s\\nuri=%s\\n' \"$SCRIPT_NAME\" \"$SCRIPT_FILENAME\" \"$DOCUMENT_URI\"\n")
        name.chmod(0o755)
        self.cgi_dir = root / "cgi"
        big = root / "cgi" / "big.cgi"  # 1.5 MB at once, with its length: more than an HTTP/3 client's first credit
        big.write_text("#!/bin/sh\nprintf 'Content-Type: application/octet-stream\\r\\nContent-Length: 1572864\\r\\n\\r\\n'\n"
                       "head -c 1572864 /dev/zero | tr '\\000' y\n")
        big.chmod(0o755)
        for name, extra in (("cgi", ""), ("h3-cgi", tls)):
            self.ports[name] = free_port()
            while list(self.ports.values()).count(self.ports[name]) > 1:
                self.ports[name] = free_port()
            sites += (f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.ports[name]}"]\nroot = "{root}/www"\n' + extra +
                      f'[[site.location]]\npath = "/cgi/"\nalias = "{root}/cgi"\ncgi = {{ buffering = false }}\n'
                      f'[[site.location]]\npath = "/cgi-cut/"\nalias = "{root}/cgi"\ncgi = {{ buffering = false, read_timeout = 1 }}\n'
                      f'[[site.location]]\npath = "/cgi-post/"\nalias = "{root}/cgi"\nhandler = "cgi"\n')
        # idle_timeout below the quiet of /later/5, so that the HTTP/1 rows tell a stream waiting on its
        # origin from an idle connection quickly (and HTTP/3's idle timeout is the same 3 s).
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h2c", "h3"]\nidle_timeout = {idle_timeout}\n'
            f'pid_file = "{root}/agensio.pid"\nstate_dir = "{root}/state"\n'
            f'[log]\naccess = "off"\nerror = "{root}/error.log"\nlevel = "info"\n' + sites)
        self.error_log = root / "error.log"
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.monotonic() + 10
        while not all(listening(p) for p in self.ports.values()):
            if self.process.poll() is not None or time.monotonic() > end:
                self.log.seek(0)
                raise AssertionError("the server did not come up:\n" + self.log.read()[-2048:])
            time.sleep(0.05)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.origin.shutdown()
        self.slot_origin.shutdown()
        self.cut_origin.shutdown()
        self.sink_origin.shutdown()
        self.log.seek(0)
        out = self.log.read()
        assert "Sanitizer" not in out and "runtime error:" not in out, "sanitizer report:\n" + out[-4096:]


# ---- rows: each returns None or what failed ----

def codings():
    found = ["gzip"]
    if shutil.which("zstd"):
        found.append("zstd")
    if shutil.which("brotli"):
        found.append("br")
    return found


def row_h2c_pieces(srv):
    c = H2(srv.ports["buffered"])
    try:
        for n in (400_000, 1_000_000, 5_000_000):
            for coding in codings():
                status, got, raw = c.get(f"/rnd/{n}", coding)
                if status != 200:
                    return f"/rnd/{n} {coding}: status {status}"
                fail = compare(f"/rnd/{n} {coding}", rnd_body(n), coding, got, raw)
                if fail:
                    return fail
    finally:
        c.close()
    return None


def window_during_pause(conn, sid, received):
    """After each piece: a WINDOW_UPDATE for the connection and the stream, while the next is paused."""
    conn.conn.increment_flow_control_window(65536)
    try:
        conn.conn.increment_flow_control_window(65536, stream_id=sid)
    except h2.exceptions.StreamClosedError:  # the last piece came with the stream's end
        pass
    conn.flush()


def streamed_turns(srv, site, coding):
    c = H2(srv.ports[site])
    try:
        for turn in range(10):  # past the connection's pull budget of eight
            status, got, raw = c.get("/pause/3", coding, seconds=5, on_data=window_during_pause)
            if status != 200:
                return f"answer {turn + 1} of 10 on one connection: status {status} after {len(raw)} bytes"
            fail = compare(f"answer {turn + 1} of 10", pause_body(3), coding, got, raw)
            if fail:
                return fail
    finally:
        c.close()
    return None


def row_h2_window_during_pull(srv):
    return streamed_turns(srv, "streamed", None)


def row_h2_window_during_pull_compressed(srv):
    return streamed_turns(srv, "streamed-compressed", "gzip")


def row_h2_tls_pieces(srv):
    def every_frame(conn, sid, received):
        conn.conn.increment_flow_control_window(16384)
        conn.flush()
    for attempt in range(3):
        c = H2(srv.ports["tls"], tls=True)
        try:
            status, got, raw = c.get("/rnd/5000000", "gzip", seconds=20, on_data=every_frame)
        finally:
            c.close()
        if status != 200:
            return f"attempt {attempt + 1}: status {status} after {len(raw)} bytes"
        fail = compare(f"attempt {attempt + 1}", rnd_body(5_000_000), "gzip", got, raw)
        if fail:
            return fail
    return None


def quick(port):
    """The status line of GET /quick over HTTP/1.1, or what went wrong."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /quick HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            data = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                data += d
    except OSError as e:
        return f"no answer ({e})"
    return data.split(b"\r\n", 1)[0].decode(errors="replace")


def left_h2(srv, site, name, how, coding=None):
    c = H2(srv.ports[site])
    try:
        sid = c.conn.get_next_available_stream_id()
        headers = [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", f"/hold/{name}")]
        if coding:
            headers.append(("accept-encoding", coding))
        c.conn.send_headers(sid, headers, end_stream=True)
        c.flush()
        end = time.monotonic() + 5
        got = False
        while not got and time.monotonic() < end:
            for ev in c.conn.receive_data(c.sock.recv(65536)):
                got = got or (isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid)
            c.flush()
        if not got:
            return "no DATA from the event stream"
        left = time.monotonic()
        if how == "reset":
            c.conn.reset_stream(sid)
            c.flush()
        else:
            c.close()
        while name not in HOLD_CLOSED and time.monotonic() < left + 3:
            time.sleep(0.05)
        closed = HOLD_CLOSED.get(name)
        if closed is None or closed - left > 2:
            return f"the origin's connection still open {time.monotonic() - left:.1f} s after the client's {how}"
    finally:
        c.close()
    status = quick(srv.ports[site])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_left_h2_reset(srv):
    return left_h2(srv, "slots", "r", "reset")


def row_left_h2_close(srv):
    return left_h2(srv, "slots", "c", "close")


def row_left_h2_reset_compressed(srv):
    return left_h2(srv, "slots-compressed", "rc", "reset", "gzip")


def row_left_h1_close(srv):
    with socket.create_connection(("127.0.0.1", srv.ports["slots"]), timeout=5) as s:
        s.sendall(b"GET /flood/8 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while b"\r\n\r\n" not in data or len(data) < 8192:
            d = s.recv(65536)
            if not d:
                break
            data += d
            if b"\r\n\r\n" in data and not data.startswith(b"HTTP/1.1 200"):
                return "the event stream itself: " + data.split(b"\r\n", 1)[0].decode(errors="replace")
    time.sleep(1)  # the origin keeps sending: the server's next write to the client fails
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_left_h1_quiet(srv):
    with socket.create_connection(("127.0.0.1", srv.ports["slots"]), timeout=5) as s:
        s.sendall(b"GET /hold/h1q HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while b"data: " not in data:  # the head and the first event
            d = s.recv(65536)
            if not d:
                break
            data += d
        if not data.startswith(b"HTTP/1.1 200"):
            return "the event stream itself: " + data.split(b"\r\n", 1)[0].decode(errors="replace")
    left = time.monotonic()  # the origin sends nothing more: only a watch of the client sees it leave
    while "h1q" not in HOLD_CLOSED and time.monotonic() < left + 4:
        time.sleep(0.05)
    closed = HOLD_CLOSED.get("h1q")
    if closed is None or closed - left > 2:
        return f"the origin's connection still open {time.monotonic() - left:.1f} s after the client left"
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_h1_quiet_stream(srv):
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", srv.ports["slots"]), timeout=10) as s:
        s.sendall(b"GET /later/5 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while not data.endswith(b"\r\n0\r\n\r\n"):
            d = s.recv(65536)
            if not d:
                break
            data += d
    if not data.startswith(b"HTTP/1.1 200"):
        return "the event stream itself: " + data.split(b"\r\n", 1)[0].decode(errors="replace")
    if b"data: two" not in data or not data.endswith(b"\r\n0\r\n\r\n"):
        return f"cut after {time.monotonic() - start:.1f} s, before the origin's second event (idle_timeout 3 s)"
    return None


def row_left_h1_cgi(srv):
    for _ in range(3):
        with socket.create_connection(("127.0.0.1", srv.ports["cgi"]), timeout=5) as s:
            s.sendall(b"GET /cgi/linger.cgi HTTP/1.1\r\nHost: localhost\r\n\r\n")
            data = b""
            while not data.endswith(b"\r\n\r\nok"):
                d = s.recv(65536)
                if not d:
                    break
                data += d
        if not data.startswith(b"HTTP/1.1 200"):
            return "the CGI answer: " + data.split(b"\r\n", 1)[0].decode(errors="replace")
    time.sleep(1.5)  # past the exchanges' slow tick and the scripts' end
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}) after clients left lingering CGI answers"
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request afterwards: {status}"


def post_then_reset(c, path):
    """A POST whose five body bytes arrive in a later read than its head (so the handler collects
    them before it starts its script), reset 0.2 s after the body's end."""
    sid = c.conn.get_next_available_stream_id()
    c.conn.send_headers(sid, [(":method", "POST"), (":scheme", "http"), (":authority", "localhost"), (":path", path),
                              ("content-length", "5")])
    c.flush()
    time.sleep(0.2)
    c.conn.send_data(sid, b"hello", end_stream=True)
    c.flush()
    time.sleep(0.2)
    c.conn.reset_stream(sid)
    c.flush()


def row_h2_cancelled_post(srv):
    want = b"x" * (3 << 20)
    c = H2(srv.ports["cgi"])
    got, status, ended, unacked = bytearray(), None, False, 0
    try:
        st, _, body = c.get("/small.txt")  # one stream object, back in the pool
        if st != 200 or body != b"small\n":
            return f"the file before anything else: {st}, {body!r}"
        post_then_reset(c, "/cgi-post/late.cgi")  # its script answers a second after the body: to nobody
        sid = c.conn.get_next_available_stream_id()  # takes the cancelled stream's object
        c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/large.bin")],
                            end_stream=True)
        c.flush()

        def take(seconds, credit):
            nonlocal status, ended, unacked
            end = time.monotonic() + seconds
            while not ended and time.monotonic() < end:
                r, _, _ = select.select([c.sock], [], [], max(0.0, end - time.monotonic()))
                if not r:
                    continue
                data = c.sock.recv(65536)
                if not data:
                    return False
                for ev in c.conn.receive_data(data):
                    if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == sid:
                        status = int(dict(ev.headers)[":status"])
                    elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid:
                        got.extend(ev.data)
                        if credit:
                            c.conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                        else:
                            unacked += ev.flow_controlled_length  # the stream's window stays used up
                    elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == sid:
                        ended = True
                    elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                        return False
                c.flush()
            return True

        open_still = take(1.5, credit=False)  # the first 64 KB, then nothing while the script answers
        if open_still and not ended:
            c.conn.acknowledge_received_data(unacked, sid)
            c.flush()
            take(10, credit=True)
    finally:
        c.close()
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}): a cancelled POST's script answered into another request's stream"
    if status != 200 or bytes(got) != want:
        return (f"the file requested after a cancelled POST: {status}, {len(got)} of {len(want)} bytes"
                + ("" if bytes(got) == want[:len(got)] else ", not the file's") + (", ended" if ended else ", not ended"))
    return None


def row_h3_cancelled_post(srv):
    want = b"y" * 1572864
    c = H3(srv.ports["h3-cgi"])
    try:
        first = c.get("/small.txt")  # one stream object, back in the pool
        if first["status"] != 200 or bytes(first["body"]) != b"small\n":
            return "the file before anything else: " + h3_text(first)
        sid = c.quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"localhost"),
                                (b":path", b"/cgi-post/late.cgi"), (b"content-length", b"5")])
        c.pump(0.2)
        c.h3.send_data(sid, b"hello", end_stream=True)
        c.pump(0.2)
        c.quic.stop_stream(sid, 0x10C)  # H3_REQUEST_CANCELLED: the answer is not wanted any more
        c.pump(0.3)  # the server's RESET_STREAM acknowledged: the stream's object is back in the pool
        limits = c.quic._write_connection_limits, c.quic._write_stream_limits
        c.quic._write_connection_limits = lambda *a, **k: None  # no MAX_DATA, no MAX_STREAM_DATA: the answer
        c.quic._write_stream_limits = lambda *a, **k: None      # waits on its first credit (1 MB)
        st, _ = c.request("/cgi-post/big.cgi")  # takes the cancelled stream's object
        c.pump(1.2)  # the cancelled script has answered meanwhile
        c.quic._write_connection_limits, c.quic._write_stream_limits = limits
        c.pump(10, lambda: st["ended"] or st["reset"] is not None)
    finally:
        c.close()
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}): a cancelled POST's script answered into another request's stream"
    if st["status"] != 200 or bytes(st["body"]) != want or not st["ended"]:
        return ("the answer requested after a cancelled POST: " + h3_text(st)
                + ("" if bytes(st["body"]) == want[:len(st["body"])] else ", not the script's bytes"))
    return None


def row_script_own_name(srv):
    want = f"script=/cgi-post/name.cgi\nfile={srv.cgi_dir}/name.cgi\nuri=/cgi-post/name.cgi\n".encode()
    # HTTP/2: the POST's head, a whole GET, then the POST's body, on one connection.
    c = H2(srv.ports["cgi"])
    bodies, ended = {}, set()
    try:
        post = c.conn.get_next_available_stream_id()
        c.conn.send_headers(post, [(":method", "POST"), (":scheme", "http"), (":authority", "localhost"),
                                   (":path", "/cgi-post/name.cgi"), ("content-length", "5")])
        get = c.conn.get_next_available_stream_id()
        c.conn.send_headers(get, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/small.txt")],
                            end_stream=True)
        c.flush()
        time.sleep(0.2)
        c.conn.send_data(post, b"hello", end_stream=True)
        c.flush()
        end = time.monotonic() + 5
        while len(ended) < 2 and time.monotonic() < end:
            r, _, _ = select.select([c.sock], [], [], 0.5)
            if not r:
                continue
            data = c.sock.recv(65536)
            if not data:
                break
            for ev in c.conn.receive_data(data):
                if isinstance(ev, h2.events.DataReceived):
                    bodies[ev.stream_id] = bodies.get(ev.stream_id, b"") + ev.data
                    c.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                    ended.add(ev.stream_id)
            c.flush()
    finally:
        c.close()
    if bodies.get(post) != want or bodies.get(get) != b"small\n":
        return f"over HTTP/2 the script said {bodies.get(post)!r} (the file's request got {bodies.get(get)!r})"
    # HTTP/1.1: the POST's head on one connection, a whole GET on another, then the POST's body.
    with socket.create_connection(("127.0.0.1", srv.ports["cgi"]), timeout=5) as a:
        a.sendall(b"POST /cgi-post/name.cgi HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
        time.sleep(0.2)
        with socket.create_connection(("127.0.0.1", srv.ports["cgi"]), timeout=5) as b:
            b.sendall(b"GET /small.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            while b.recv(65536):
                pass
        a.sendall(b"hello")
        data = b""
        while True:
            d = a.recv(65536)
            if not d:
                break
            data += d
    said = b"".join(line + b"\n" for line in data.split(b"\n") if line.startswith((b"script=", b"file=", b"uri=")))
    return None if said == want else f"over HTTP/1.1 the script said {said!r}"


def row_h2_reload_under_stream(srv):
    want = pause_body(6)
    c = H2(srv.ports["buffered"])
    status, body, ended = None, b"", False
    try:
        slow = c.conn.get_next_available_stream_id()
        c.conn.send_headers(slow, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/pause/6")],
                            end_stream=True)
        c.flush()
        time.sleep(0.3)
        srv.process.send_signal(signal.SIGHUP)  # a new configuration for the worker
        time.sleep(0.6)
        st, _, quick_body = c.get("/rnd/100")  # a new stream: the connection takes the new configuration
        if st != 200 or quick_body != rnd_body(100):
            return f"the request after the reload: {st}, {len(quick_body)} bytes"
        end = time.monotonic() + 6
        while not ended and time.monotonic() < end:
            r, _, _ = select.select([c.sock], [], [], 0.5)
            if not r:
                continue
            data = c.sock.recv(65536)
            if not data:
                break
            for ev in c.conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == slow:
                    status = int(dict(ev.headers)[":status"])
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == slow:
                    body += ev.data
                    c.conn.acknowledge_received_data(ev.flow_controlled_length, slow)
                elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)) and ev.stream_id == slow:
                    ended = True
            c.flush()
    finally:
        c.close()
    time.sleep(0.3)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}) when a request older than a reload ended"
    return None if status == 200 and body == want else f"the request in flight across the reload: {status}, {len(body)} of {len(want)} bytes"


def row_h3_reload_under_stream(srv):
    want = pause_body(6)
    c = H3(srv.ports["tls"])
    try:
        slow, _ = c.request("/pause/6")
        c.pump(0.3)
        srv.process.send_signal(signal.SIGHUP)
        c.pump(0.6)
        quick_answer = c.get("/rnd/100")
        if quick_answer["status"] != 200 or bytes(quick_answer["body"]) != rnd_body(100):
            return "the request after the reload: " + h3_text(quick_answer)
        c.pump(6, lambda: slow["ended"] or slow["reset"] is not None)
    finally:
        c.close()
    time.sleep(0.3)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}) when a request older than a reload ended"
    return None if slow["status"] == 200 and bytes(slow["body"]) == want else "the request in flight across the reload: " + h3_text(slow)


PARKED_STREAMS = 12  # more than eight: until 0.1.0-alpha.151 the writer read from eight sources at once and the rest waited


def park_then_reset(c):
    """Twelve streamed answers on the connection, each begun, then every stream reset and a PING
    answered. Each stream has a read on its source (docs/design-streamed-reads.md; before, eight had
    one and four waited in the writer's list, where a reset left them). None, or what went wrong."""
    sids, answering, gone = [], set(), False
    for _ in range(PARKED_STREAMS):
        sid = c.conn.get_next_available_stream_id()
        c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/pause/40")],
                            end_stream=True)
        sids.append(sid)
    c.flush()

    def take(seconds, until=None):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (until and until()):
            r, _, _ = select.select([c.sock], [], [], max(0.0, end - time.monotonic()))
            if not r:
                continue
            data = c.sock.recv(65536)
            if not data:
                return
            for ev in c.conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    answering.add(ev.stream_id)
                elif isinstance(ev, h2.events.DataReceived) and not gone:  # a reset stream takes no credit
                    c.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            c.flush()

    take(5, lambda: len(answering) == PARKED_STREAMS)  # every answer has begun (each runs for twelve seconds)
    if len(answering) != PARKED_STREAMS:
        return f"only {len(answering)} of {PARKED_STREAMS} streamed answers began"
    take(0.25)  # every stream's read is out now
    gone = True
    for sid in sids:
        c.conn.reset_stream(sid)
    c.conn.ping(b"parked-9")
    c.flush()
    take(0.4)
    return None


def together(c, path, count, seconds=6):
    """`count` GETs of `path` open at once on the connection: [(status, body, ended)] in the order sent."""
    got = {}
    for _ in range(count):
        sid = c.conn.get_next_available_stream_id()
        c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", path)], end_stream=True)
        got[sid] = [None, b"", False]
    c.flush()
    end = time.monotonic() + seconds
    while time.monotonic() < end and not all(g[2] for g in got.values()):
        r, _, _ = select.select([c.sock], [], [], max(0.0, end - time.monotonic()))
        if not r:
            continue
        data = c.sock.recv(65536)
        if not data:
            break
        for ev in c.conn.receive_data(data):
            g = got.get(getattr(ev, "stream_id", None))
            if g is None:
                continue
            if isinstance(ev, h2.events.ResponseReceived):
                g[0] = int(dict(ev.headers)[":status"])
            elif isinstance(ev, h2.events.DataReceived):
                g[1] += ev.data
                c.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                g[2] = True
        c.flush()
    return [tuple(g) for g in got.values()]


def row_h2_parked_then_reset(srv):
    c = H2(srv.ports["streamed"])
    try:
        fail = park_then_reset(c)
        if fail:
            return fail
        try:
            # One answer first (its write is where the writer looks at its waiting list), then as many
            # requests at once as there were streams: every stream object the connection has is in use.
            st, _, body = c.get("/rnd/100", seconds=4)
            if st != 200 or body != rnd_body(100):
                return f"the first request after the resets: {st}, {len(body)} of 100 bytes"
            for i, (st, body, ended) in enumerate(together(c, "/rnd/100", PARKED_STREAMS)):
                if st != 200 or body != rnd_body(100) or not ended:
                    return f"request {i + 1} of {PARKED_STREAMS} at once after the resets: {st}, {len(body)} of 100 bytes, ended {ended}"
        except h2.exceptions.ProtocolError as e:
            return f"after the resets the connection's frames broke the protocol: {e!r}"
    finally:
        c.close()
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode})"
    return None


def row_h2_parked_then_shed(srv):
    # A server of its own: the suite's closes an idle connection after three seconds, about when it
    # would shed (two seconds idle, seen by a timer that runs every two).
    with tempfile.TemporaryDirectory(prefix="agensio-h2-shed-") as directory:
        own = Server(srv.binary, Path(directory), idle_timeout=15)
        fail = None
        try:
            c = H2(own.ports["streamed"])
            try:
                fail = park_then_reset(c)
                if fail is None:
                    time.sleep(4.3)  # idle: the connection frees its pooled stream objects
                    for i in range(2):
                        st, _, body = c.get("/rnd/100", seconds=4)
                        if st != 200 or body != rnd_body(100):
                            fail = f"request {i + 1} after the idle shed: {st}, {len(body)} of 100 bytes"
                            break
            except h2.exceptions.ProtocolError as e:
                fail = f"after the idle shed the connection's frames broke the protocol: {e!r}"
            finally:
                c.close()
            time.sleep(0.2)
            if fail is None and own.process.poll() is not None:
                fail = f"the server exited ({own.process.returncode})"
        finally:
            try:
                own.stop()  # also reads the server's output for a sanitizer's report
            except AssertionError as e:
                fail = fail or str(e)[:600]
    return fail


def row_h2_parked_window_updates(srv):
    streams, frames = 100, 300_000
    c = H2(srv.ports["streamed"])
    try:
        answering, acked = set(), []

        def take(seconds, until):
            end = time.monotonic() + seconds
            while time.monotonic() < end and not until():
                r, _, _ = select.select([c.sock], [], [], max(0.0, end - time.monotonic()))
                if not r:
                    continue
                data = c.sock.recv(65536)
                if not data:
                    return
                for ev in c.conn.receive_data(data):
                    if isinstance(ev, h2.events.ResponseReceived):
                        answering.add(ev.stream_id)
                    elif isinstance(ev, h2.events.DataReceived):
                        c.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.PingAckReceived):
                        acked.append(ev.ping_data)
                c.flush()

        # Each origin sends its head and a piece and is quiet for forty seconds: eight streams have a
        # read on their source and the others, their head sent, wait their turn in the writer's list.
        for _ in range(streams):
            sid = c.conn.get_next_available_stream_id()
            c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/quiet/40")],
                                end_stream=True)
        c.flush()
        take(8, lambda: len(answering) == streams)
        if len(answering) != streams:
            return f"only {len(answering)} of {streams} streamed answers began"
        time.sleep(0.3)
        before = rss_kb(srv.process.pid)
        # WINDOW_UPDATE for the connection, 1 KB each (below that it would count against the client),
        # each in a write of its own: after every read of the socket the writer looks at each
        # answering stream again, and a stream still waiting was listed once more.
        c.sock.settimeout(60)
        c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        frame = b"\x00\x00\x04\x08\x00\x00\x00\x00\x00" + (1024).to_bytes(4, "big")
        for _ in range(frames):
            c.sock.sendall(frame)
        c.conn.ping(b"updates!")
        c.flush()
        take(60, lambda: bool(acked))  # the server has read them all
        if not acked:
            return "the PING behind the WINDOW_UPDATE frames was not answered in a minute"
        grew = rss_kb(srv.process.pid) - before
        if grew > 8 * 1024:
            return f"the server's memory grew by {grew // 1024} MB under {frames} WINDOW_UPDATE frames with {streams - 8} streams waiting their turn"
    finally:
        c.close()
    time.sleep(0.2)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode})"
    return None


class Watched:
    """Streams opened together on one H2 connection, and what each has received so far."""

    def __init__(self, c, path, count):
        self.c, self.heads, self.pieces, self.bodies, self.ended, self.reset, self.gone = c, set(), set(), {}, set(), {}, set()
        self.sids = []
        for _ in range(count):
            sid = c.conn.get_next_available_stream_id()
            c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", path)], end_stream=True)
            self.sids.append(sid)
        c.flush()

    def take(self, seconds, until=None):
        c, end = self.c, time.monotonic() + seconds
        while time.monotonic() < end and not (until and until()):
            r, _, _ = select.select([c.sock], [], [], max(0.0, end - time.monotonic()))
            if not r:
                continue
            data = c.sock.recv(65536)
            if not data:
                return
            for ev in c.conn.receive_data(data):
                sid = getattr(ev, "stream_id", None)
                if isinstance(ev, h2.events.ResponseReceived):
                    self.heads.add(sid)
                elif isinstance(ev, h2.events.DataReceived) and sid not in self.gone:
                    self.pieces.add(sid)
                    self.bodies[sid] = self.bodies.get(sid, b"") + ev.data
                    c.conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                elif isinstance(ev, h2.events.StreamEnded):
                    self.ended.add(sid)
                elif isinstance(ev, h2.events.StreamReset):
                    self.reset[sid] = int(ev.error_code)
            c.flush()

    def leave(self, sids):
        self.gone.update(sids)
        for sid in sids:
            self.c.conn.reset_stream(sid)
        self.c.flush()


def row_h2_quiet_streams_all_read(srv):
    streams = 100
    c = H2(srv.ports["streamed"])
    try:
        # Each origin sends its head and a piece and is quiet for twelve seconds. Every answer's piece
        # must arrive: a stream whose source has nothing yet takes nothing another stream needs.
        w = Watched(c, "/quiet/12", streams)
        w.take(4, lambda: len(w.pieces) == streams)
        if len(w.pieces) != streams:
            return f"{len(w.heads)} of {streams} quiet answers began and only {len(w.pieces)} delivered their piece within four seconds"
        # And none is cut for the client's sake while it waits on its origin: idle_timeout is 3 s
        # here, and a stream that was offered nothing used to be reset at about 4 s.
        w.take(5.5, lambda: bool(w.reset))
        if w.reset:
            sid, code = next(iter(w.reset.items()))
            return f"{len(w.reset)} of {streams} quiet answers were reset while their origin was quiet (stream {sid}: code {code})"
    finally:
        c.close()
    time.sleep(0.2)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode})"
    return None


def row_h3_quiet_streams_all_read(srv):
    streams = 90  # more than the connection's sixty-four send blocks, fewer than the streams it allows (128)
    c = H3(srv.ports["h3"], idle=30)
    try:
        sts = [c.request("/quiet/12")[0] for _ in range(streams)]
        c.pump(5, lambda: all(st["body"] or st["reset"] is not None for st in sts))
        delivered = sum(1 for st in sts if st["body"])
        if delivered != streams:
            heads = sum(1 for st in sts if st["status"] is not None)
            return f"{heads} of {streams} quiet answers began and only {delivered} delivered their piece within five seconds"
        # None is cut for the client's sake while its origin is quiet: idle_timeout is 3 s here,
        # and a stream that was offered nothing used to be reset from about 6 s on.
        c.pump(7, lambda: any(st["reset"] is not None for st in sts))
        resets = [st["reset"] for st in sts if st["reset"] is not None]
        if resets:
            return f"{len(resets)} of {streams} quiet answers were reset while their origin was quiet (code {resets[0]:#x})"
        if c.terminated:
            return f"the connection ended: {c.terminated.error_code:#x} {c.terminated.reason_phrase}"
    finally:
        c.close()
    time.sleep(0.2)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode})"
    return None


def row_h3_slow_upload(srv):
    size = 32 << 20
    c = H3(srv.ports["h3-upload"])
    try:
        st, _ = c.post("/upload", bytes(size))
        c.pump(60, lambda: st["ended"] or st["reset"] is not None)
        if st["status"] != 200 or bytes(st["body"]) != str(size).encode():
            return f"a {size >> 20} MB upload: {h3_text(st)}, body {bytes(st['body'][:40])!r}"
    finally:
        c.close()
    return None


def row_h2_parked_after_resets(srv):
    c = H2(srv.ports["streamed"])
    try:
        # Twelve answers whose origin sends a piece, is quiet for two seconds and ends. All deliver
        # their piece; eight leave; the other four end whole when their origin does.
        w = Watched(c, "/quiet/2", PARKED_STREAMS)
        w.take(1.5, lambda: len(w.pieces) == PARKED_STREAMS)
        if len(w.pieces) != PARKED_STREAMS:
            return f"{len(w.heads)} of {PARKED_STREAMS} answers began and only {len(w.pieces)} delivered their piece before any reset"
        left, stay = w.sids[:8], w.sids[8:]
        w.leave(left)
        w.take(5, lambda: all(sid in w.ended or sid in w.reset for sid in stay))
        whole = [sid for sid in stay if sid in w.ended and w.bodies.get(sid) == pause_piece(0)]
        if len(whole) != len(stay):
            return (f"only {len(whole)} of the {len(stay)} answers that stayed ended whole after the other eight were reset "
                    f"({len([s for s in stay if s in w.reset])} reset)")
    finally:
        c.close()
    time.sleep(0.2)
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode})"
    return None


def logged(srv, words, seconds=4):
    """The error log's line holding every one of words, waited for; None when none came."""
    end = time.monotonic() + seconds
    while True:
        try:
            for line in srv.error_log.read_text(errors="replace").splitlines():
                if all(w in line for w in words):
                    return line
        except OSError:
            pass
        if time.monotonic() > end:
            return None
        time.sleep(0.1)


def row_cut_h1_logged(srv):
    for port, path, words in ((srv.ports["cut"], "/later/3", ["/later/3", "read_timeout", "(proxy.read_timeout)"]),
                              (srv.ports["cgi"], "/cgi-cut/quiet.cgi", ["/cgi-cut/quiet.cgi", "read_timeout", "(cgi.read_timeout)"])):
        with socket.create_connection(("127.0.0.1", port), timeout=6) as s:
            s.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
            data = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                data += d
        if not data.startswith(b"HTTP/1.1 200"):
            return f"{path}: " + data.split(b"\r\n", 1)[0].decode(errors="replace")
        if data.endswith(b"\r\n0\r\n\r\n"):
            return f"{path}: the answer ended whole, though its application went quiet past read_timeout"
        line = logged(srv, words)
        if line is None:
            return f"{path}: cut by read_timeout, and no error-log line names it"
        print("  " + line)
    return None


def row_cut_h2_logged(srv):
    c = H2(srv.ports["cut"])
    status, _, _ = c.get("/later/4", seconds=4)
    c.close()
    if not str(status).startswith("reset"):
        return f"/later/4 over h2c: {status}, not a reset, though its origin went quiet past read_timeout"
    line = logged(srv, ["/later/4", "read_timeout", "(proxy.read_timeout)"])
    if line is None:
        return "/later/4 over h2c: cut by read_timeout, and no error-log line names why"
    print("  " + line)
    return None


# ---- HTTP/3: before 0.1.0-alpha.142 every streamed answer was reset with H3_INTERNAL_ERROR after its
# application had run (the alpha.141 report's F1) ----

def rss_kb(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def row_h3_streamed(srv):
    c = H3(srv.ports["h3"])
    try:
        for path, want in (("/rnd/100000", rnd_body(100_000)), ("/rnd/5000000", rnd_body(5_000_000)), ("/pause/3", pause_body(3))):
            st = c.get(path, seconds=20)
            if st["status"] != 200 or not st["ended"]:
                return f"{path}: {h3_text(st)}"
            fail = compare(path, want, None, st["fields"].get("content-encoding"), bytes(st["body"]))
            if fail:
                return fail
            length = st["fields"].get("content-length")
            if path.startswith("/rnd/") and length != str(len(want)):
                return f"{path}: content-length {length} (the origin sent {len(want)})"
            if path.startswith("/pause/") and length is not None:
                return f"{path}: content-length {length} on an answer of unknown length"
    finally:
        c.close()
    return None


def row_h3_cgi(srv):
    for _ in range(3):
        c = H3(srv.ports["h3-cgi"])
        try:
            st = c.get("/cgi/linger.cgi")
        finally:
            c.close()  # the client leaves at once; the script runs on for a second
        if st["status"] != 200 or bytes(st["body"]) != b"ok" or not st["ended"]:
            return "the CGI answer: " + h3_text(st)
    time.sleep(1.5)  # past the exchanges' slow tick and the scripts' end
    if srv.process.poll() is not None:
        return f"the server exited ({srv.process.returncode}) after clients left lingering CGI answers"
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request afterwards: {status}"


def row_h3_quiet_stream(srv):
    c = H3(srv.ports["h3-slots"], idle=30)
    start = time.monotonic()
    try:
        st = c.get("/later/5", seconds=10)
    finally:
        c.close()
    if st["status"] != 200:
        return "the event stream itself: " + h3_text(st)
    if b"data: two" not in st["body"] or not st["ended"]:
        why = f"the connection closed (0x{c.terminated.error_code:x})" if c.terminated else h3_text(st)
        return f"cut after {time.monotonic() - start:.1f} s, before the origin's second event (idle_timeout 3 s): {why}"
    meanwhile = [at - start for at in c.arrivals if 1 < at - start < 4.5]
    if meanwhile:
        return f"the server sent {len(meanwhile)} datagrams while the origin was quiet, the first after {meanwhile[0]:.1f} s"
    return None


def row_h3_backpressure(srv):
    c = H3(srv.ports["h3-slots"])
    try:
        st, _ = c.request("/flood/6")
        if not c.pump(5, lambda: len(st["body"]) >= 256 * 1024):
            return "the flood: " + h3_text(st)
        before = rss_kb(srv.process.pid)
        time.sleep(2)  # the client reads and acknowledges nothing; the origin goes on sending
        grown = rss_kb(srv.process.pid) - before
        got = len(st["body"])
        resumed = c.pump(8, lambda: len(st["body"]) >= got + 256 * 1024)
    finally:
        c.close()
    if grown > 32 * 1024:
        return f"the server grew {grown // 1024} MB in 2 s while its client read nothing"
    print(f"  the server's RSS {grown:+d} KB while the client read nothing for 2 s; {len(st['body'])} bytes in all")
    if not resumed:
        return "the answer did not go on once the client read again: " + h3_text(st)
    time.sleep(0.5)
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_slow_reader_whole(srv):
    """A client that stops reading for 2 s, twice the location's read_timeout (1 s) and under the idle
    timeout (3 s), while its origin has 16 MB (HTTP/1.1, behind a 32 KB receive buffer) or 8 MB (HTTP/2,
    HTTP/3, behind their flow control) to send, gets the whole answer over HTTP/1.1, HTTP/2 and
    HTTP/3: the origin's timer waits while the client holds the answer back. On 0.1.0-alpha.142 each
    was cut at 1 s, and the error log blamed the origin (the alpha.142 report, F3)."""
    want = 128 * (len(b"data: ") + 65536 + 2)
    fails = []
    with socket.socket() as s:  # a small receive buffer and 16 MB, so the kernel's buffers do not hide the pause
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        s.settimeout(10)
        s.connect(("127.0.0.1", srv.ports["cut"]))
        s.sendall(b"GET /burst/256 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data, paused = bytearray(), False
        while not data.endswith(b"\r\n0\r\n\r\n"):
            d = s.recv(65536)
            if not d:
                break
            data += d
            if not paused and len(data) >= 1 << 20:
                paused = True
                time.sleep(2)
    if not data.endswith(b"\r\n0\r\n\r\n"):
        fails.append(f"http/1.1: cut after {len(data)} bytes")
    c = H2(srv.ports["cut"])
    paused = []

    def pause(conn, sid, n):
        if not paused and n >= 1 << 20:
            paused.append(n)
            time.sleep(2)

    try:
        status, _, body = c.get("/burst/128", seconds=20, on_data=pause)
    finally:
        c.sock.close()
    if status != 200 or len(body) != want:
        fails.append(f"http/2: {status}, {len(body)} of {want} bytes")
    if QuicConnection is not None:
        c3 = H3(srv.ports["h3-cut"])
        try:
            st, _ = c3.request("/burst/128")
            c3.pump(5, lambda: len(st["body"]) >= 1 << 20 or st["reset"] is not None)
            time.sleep(2)  # nothing read, nothing acknowledged
            c3.pump(20, lambda: st["ended"] or st["reset"] is not None)
        finally:
            c3.close()
        if not st["ended"] or st["reset"] is not None or len(st["body"]) != want:
            fails.append("http/3: " + h3_text(st))
    return "; ".join(fails) or None


def row_h1_stalled_reader(srv):
    """An HTTP/1.1 client that stops reading while its answer streams (16 MB through the one-slot origin,
    whose read_timeout is 60 s): the connection closes at the idle timeout (3 s here) as before, and an
    info line says the client took nothing of the answer, as HTTP/2's and HTTP/3's do. Until
    0.1.0-alpha.143 the close said nothing (the alpha.142 report, F3)."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    s.settimeout(15)
    try:
        s.connect(("127.0.0.1", srv.ports["slots"]))
        s.sendall(b"GET /burst/256 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        got = 0
        while got < 1 << 20:
            d = s.recv(65536)
            if not d:
                return f"the answer ended after {got} bytes"
            got += len(d)
        time.sleep(6)  # nothing read
        try:
            while s.recv(1 << 20):
                pass
        except (ConnectionResetError, socket.timeout):
            pass
    finally:
        s.close()
    line = logged(srv, ["http1", "/burst/256", "no progress"])
    if line is None:
        return "the client that took nothing was closed, and no line says so"
    print("  " + line)
    time.sleep(0.5)
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_h2_stalled_reader(srv):
    """An HTTP/2 client that takes the first 64 KB of an event stream and sends no WINDOW_UPDATE for
    the stream: the server cancels it (RST_STREAM CANCEL) once nothing moved for the idle timeout
    (3 s here), as before, and the info line says how long and why, in the words HTTP/1.1's and
    HTTP/3's use. Until 0.1.0-alpha.144 it read "no progress, cancelled" (the alpha.143 report, N1)."""
    c = H2(srv.ports["slots"])
    reset, got, start = None, 0, time.monotonic()
    try:
        sid = c.conn.get_next_available_stream_id()
        c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/flood/30")], end_stream=True)
        c.flush()
        while reset is None and time.monotonic() < start + 12:
            r, _, _ = select.select([c.sock], [], [], 0.5)
            if not r:
                continue
            data = c.sock.recv(65536)
            if not data:
                break
            for ev in c.conn.receive_data(data):
                if isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid:
                    got += len(ev.data)  # never acknowledged: the stream's window stays used up
                elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                    reset = ev.error_code
            c.flush()
        took = time.monotonic() - start
    finally:
        c.sock.close()
    if reset != 8:
        return f"after {took:.1f} s and {got} bytes: reset {reset}, not cancelled though the client granted no credit"
    print(f"  cancelled after {took:.1f} s, {got} bytes taken")
    line = logged(srv, ["http2", "/flood/30", "no progress for", "the client took nothing of the answer (idle_timeout); cancelled"])
    if line is None:
        return "cancelled, but the info line is not the one the other protocols write: " + str(logged(srv, ["http2", "/flood/30"], seconds=0))
    print("  " + line)
    time.sleep(0.5)
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_h3_stalled_reader(srv):
    """A client that acknowledges what arrives but grants no more credit, on an event stream through the one-slot origin: the answer is cancelled
    within the idle timeout (3 s here) plus a check, the slot comes back. On 0.1.0-alpha.142 nothing but
    the origin's read_timeout (60 s by default) ended it, and once that no longer runs while the client
    holds the answer back (F3), nothing would."""
    c = H3(srv.ports["h3-slots"])
    try:
        c.quic._write_connection_limits = lambda *a, **k: None  # aioquic's MAX_DATA and MAX_STREAM_DATA
        c.quic._write_stream_limits = lambda *a, **k: None
        start = time.monotonic()
        st, _ = c.request("/flood/30")
        c.pump(12, lambda: st["reset"] is not None or st["ended"])
        took = time.monotonic() - start
    finally:
        c.close()
    if st["reset"] != 0x10C:
        return f"after {took:.1f} s: {h3_text(st)}, not cancelled though the client granted no credit"
    if took > 8:
        return f"cancelled after {took:.1f} s (idle_timeout 3 s)"
    print(f"  cancelled after {took:.1f} s, {len(st['body'])} bytes taken")
    line = logged(srv, ["http3", "/flood/30", "no progress"])
    if line is None:
        return "cancelled, and no info line names the client"
    time.sleep(0.5)
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_h3_idle_unfinished(srv):
    """A 3 MB file over HTTP/3, alone on its connection, to a client that announced an idle timeout of
    2 s, takes its first credit (1 MB) and grants no more: the server has nothing it may send and the
    client sends nothing, so the connection ends idle before idle_timeout (3 s here) cancels the
    answer, and an info line says which request was left unfinished. Until
    0.1.0-alpha.144 nothing in the error log did (the alpha.143 report, O3). A connection whose answer
    was whole ends idle beside it and leaves no line."""
    whole = H3(srv.ports["h3-cgi"], idle=2)  # left open, never pumped again: it ends idle on the server too
    done = whole.get("/small.txt")
    if done["status"] != 200 or not done["ended"]:
        whole.close()
        return "the small file: " + h3_text(done)
    c = H3(srv.ports["h3-cgi"], idle=2)
    try:
        c.quic._write_connection_limits = lambda *a, **k: None  # aioquic's MAX_DATA and MAX_STREAM_DATA
        c.quic._write_stream_limits = lambda *a, **k: None
        start = time.monotonic()
        st, _ = c.request("/large.bin")
        c.pump(8, lambda: st["reset"] is not None or st["ended"])
        took = time.monotonic() - start
        ended_idle = c.terminated is not None
    finally:
        c.close()
        whole.sock.close()
    if st["ended"] or st["reset"] is not None:
        return f"after {took:.1f} s: {h3_text(st)}; the row wants a download that stays unfinished"
    if not ended_idle:
        return f"the connection did not end idle within {took:.1f} s (the client's idle timeout 2 s): {h3_text(st)}"
    print(f"  the connection ended idle after {took:.1f} s, {len(st['body'])} bytes taken")
    line = logged(srv, ["http3", "/large.bin", "answer unfinished"])
    if line is None:
        return "the connection ended idle with the download unfinished, and no line says so"
    print("  " + line)
    if (extra := logged(srv, ["http3", "/small.txt"], seconds=1)) is not None:
        return "a connection that ended idle after a whole answer left a line: " + extra
    return None


def left_h3(srv, name, how):
    c = H3(srv.ports["h3-slots"])
    try:
        st, sid = c.request(f"/hold/{name}")
        if not c.pump(5, lambda: len(st["body"]) > 0):
            return "no DATA from the event stream: " + h3_text(st)
        left = time.monotonic()
        if how == "stop":  # a browser's cancel of a GET: STOP_SENDING with H3_REQUEST_CANCELLED
            c.quic.stop_stream(sid, 0x10C)
            c.pump(0.2)
    finally:
        c.close()  # "close": the connection's CONNECTION_CLOSE
    while name not in HOLD_CLOSED and time.monotonic() < left + 3:
        time.sleep(0.05)
    closed = HOLD_CLOSED.get(name)
    if closed is None or closed - left > 2:
        return f"the origin's connection still open {time.monotonic() - left:.1f} s after the client's {how}"
    status = quick(srv.ports["slots"])
    return None if status.startswith("HTTP/1.1 200") else f"the next request through the slot: {status}"


def row_left_h3_stop(srv):
    return left_h3(srv, "h3s", "stop")


def row_left_h3_close(srv):
    return left_h3(srv, "h3c", "close")


def row_cut_h3_logged(srv):
    for port, path, key in ((srv.ports["h3-cut"], "/later/4", "(proxy.read_timeout)"),
                            (srv.ports["h3-cgi"], "/cgi-cut/quiet.cgi", "(cgi.read_timeout)")):
        c = H3(port)
        try:
            st = c.get(path, seconds=6)
        finally:
            c.close()
        if st["status"] != 200 or not st["body"]:
            return f"{path}: {h3_text(st)}"
        if st["reset"] != 0x10C:
            return f"{path}: {h3_text(st)}, not H3_REQUEST_CANCELLED, though its application went quiet past read_timeout"
        line = logged(srv, ["http3", path, "read_timeout", key])
        if line is None:
            return f"{path}: cut by read_timeout, and no error-log line names it"
        print("  " + line)
    return None


def row_h3_ends_on_time(srv):
    fails = []
    for port, path, how in ((srv.ports["h3-cgi"], "/cgi/ends.cgi", "end"), (srv.ports["h3-slots"], "/gone/300", "reset")):
        c = H3(port)
        start = time.monotonic()
        try:
            st, _ = c.request(path)
            c.pump(5, lambda: st["ended"] or st["reset"] is not None)
            took = time.monotonic() - start
        finally:
            c.close()
        if st["status"] != 200 or b"data: " not in st["body"]:
            fails.append(f"{path}: {h3_text(st)}")
        elif how == "end" and not st["ended"]:
            fails.append(f"{path}: {h3_text(st)}, not ended though the script exited")
        elif how == "reset" and st["reset"] != 0x10C:
            fails.append(f"{path}: {h3_text(st)}, not H3_REQUEST_CANCELLED though the origin closed early")
        elif took > 1.0:
            fails.append(f"{path}: the {how} reached the client {took:.2f} s after the request; the source ended at 0.3 s")
    return "; ".join(fails) or None


def row_h3_compressed_pieces(srv):
    """Answers compressed in pieces over HTTP/3: buffered past the 256 KB whole-answer limit, and
    streamed. Before 0.1.0-alpha.142 HTTP/3 took no streamed body, so these went as they came."""
    c = H3(srv.ports["tls"])
    try:
        for n in (400_000, 1_000_000, 5_000_000):
            for coding in codings():
                st = c.get(f"/rnd/{n}", coding, seconds=20)
                if st["status"] != 200 or not st["ended"]:
                    return f"/rnd/{n} {coding}: {h3_text(st)}"
                fail = compare(f"/rnd/{n} {coding} over HTTP/3", rnd_body(n), coding, st["fields"].get("content-encoding"), bytes(st["body"]))
                if fail:
                    return fail
    finally:
        c.close()
    c = H3(srv.ports["h3-streamed-compressed"])
    try:
        st = c.get("/pause/3", "gzip", seconds=10)
    finally:
        c.close()
    if st["status"] != 200 or not st["ended"]:
        return "/pause/3 gzip: " + h3_text(st)
    return compare("/pause/3 gzip over HTTP/3", pause_body(3), "gzip", st["fields"].get("content-encoding"), bytes(st["body"]))


ROWS = {
    "h2c-pieces": row_h2c_pieces,
    "h2-window-during-pull": row_h2_window_during_pull,
    "h2-window-during-pull-compressed": row_h2_window_during_pull_compressed,
    "h2-tls-pieces": row_h2_tls_pieces,
    "left-h2-reset": row_left_h2_reset,
    "left-h2-close": row_left_h2_close,
    "left-h2-reset-compressed": row_left_h2_reset_compressed,
    "left-h1-close": row_left_h1_close,
    "left-h1-quiet": row_left_h1_quiet,
    "h1-quiet-stream": row_h1_quiet_stream,
    "left-h1-cgi": row_left_h1_cgi,
    "h2-cancelled-post": row_h2_cancelled_post,
    "h3-cancelled-post": row_h3_cancelled_post,
    "script-own-name": row_script_own_name,
    "h2-reload-under-stream": row_h2_reload_under_stream,
    "h3-reload-under-stream": row_h3_reload_under_stream,
    "h2-parked-then-reset": row_h2_parked_then_reset,
    "h2-parked-then-shed": row_h2_parked_then_shed,
    "h2-parked-window-updates": row_h2_parked_window_updates,
    "h2-parked-after-resets": row_h2_parked_after_resets,
    "h2-quiet-streams-all-read": row_h2_quiet_streams_all_read,
    "h3-quiet-streams-all-read": row_h3_quiet_streams_all_read,
    "h3-slow-upload": row_h3_slow_upload,
    "cut-h1-logged": row_cut_h1_logged,
    "cut-h2-logged": row_cut_h2_logged,
    "h3-streamed": row_h3_streamed,
    "h3-cgi": row_h3_cgi,
    "h3-quiet-stream": row_h3_quiet_stream,
    "h3-backpressure": row_h3_backpressure,
    "left-h3-stop": row_left_h3_stop,
    "left-h3-close": row_left_h3_close,
    "cut-h3-logged": row_cut_h3_logged,
    "h3-compressed-pieces": row_h3_compressed_pieces,
    "h3-ends-on-time": row_h3_ends_on_time,
    "h3-stalled-reader": row_h3_stalled_reader,
    "slow-reader-whole": row_slow_reader_whole,
    "h1-stalled-reader": row_h1_stalled_reader,
    "h2-stalled-reader": row_h2_stalled_reader,
    "h3-idle-unfinished": row_h3_idle_unfinished,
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
    with tempfile.TemporaryDirectory(prefix="agensio-h2-streamed-") as directory:
        srv = Server(args.binary, Path(directory))
        try:
            for r in rows:
                if "h3" in r and QuicConnection is None:
                    print(f"{r}: skip (aioquic is not installed)", flush=True)
                    continue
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
