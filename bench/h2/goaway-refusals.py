#!/usr/bin/env python3
"""What an HTTP/2 server does with streams a client opens once the connection has reached its request
cap (agensio's max_requests_per_connection, nginx's keepalive_requests, Apache's MaxKeepAliveRequests).

RFC 9113 6.8: a server that stops taking streams says so with GOAWAY, naming the last stream it might
process; "Once the GOAWAY is sent, the sender will ignore frames sent on streams initiated by the
receiver if the stream has an identifier higher than the included last stream identifier", and the
client retries those on a new connection. 8.7: REFUSED_STREAM on one stream says the same of that
stream. 10.5: "An invalid request ... can cause a peer to send RST_STREAM frames in response", and an
endpoint "that constructs and remembers frames for sending without considering TCP limits might be
subject to resource exhaustion".

usage: goaway-refusals.py HOST:PORT --cap N [--name NAME] [--cases burst,flood] [--pids PID,...]
                          [--flood N] [--graceful PID]

Over TLS with ALPN h2, frames written by hand (hyperframe, hpack). Cases:
- burst (a browser loading a page when the cap falls): N-1 GETs of /json one after the other, then at
  once a GET of /slow?ms=1500 (the Nth, an application still working) and 19 GETs of /json. The client
  acts as Chromium's network stack does (net/http/http_network_transaction.cc, HandleIOError): a stream
  reset with REFUSED_STREAM is retried, at most twice, on the same connection while no GOAWAY has come
  (nothing in that path marks the session unavailable), and a stream above a GOAWAY's last id goes to a
  new connection. Reports what was answered there, refused, failed after three refusals (the request's
  error in the browser) and moved, and when the GOAWAY came.
- flood (a client that goes on opening streams): N-1 GETs of /json, a GET of /slow?ms=20000 that holds
  the connection open, then FLOOD header blocks on new streams in a few large writes while the client
  reads nothing; the resident memory of PIDS (summed) before and after, with the client still not
  reading, and then what came back: RST_STREAM frames and bytes. --graceful sends SIGUSR1 (Apache's
  graceful restart) to PID before the flood, for a server without a request cap on HTTP/2.
Prints one markdown row per case.
"""
import argparse
import os
import select
import signal
import socket
import ssl
import struct
import time

import hpack
from hyperframe.frame import (DataFrame, Frame, GoAwayFrame, HeadersFrame, PingFrame, RstStreamFrame,
                              SettingsFrame, WindowUpdateFrame)

ERRORS = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR", 5: "STREAM_CLOSED",
          7: "REFUSED_STREAM", 8: "CANCEL", 11: "ENHANCE_YOUR_CALM"}


class Client:
    def __init__(self, host, port):
        raw = socket.create_connection((host, port), timeout=10)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
        assert self.sock.selected_alpn_protocol() == "h2", "no h2 by ALPN"
        self.buf, self.eof, self.received = bytearray(), False, 0
        self.enc, self.dec = hpack.Encoder(), hpack.Decoder()
        self.next_id = 1
        self.goaway = []
        self.sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                          SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 2**31 - 1,
                                                     SettingsFrame.ENABLE_PUSH: 0}).serialize() +
                          WindowUpdateFrame(0, window_increment=2**31 - 1 - 65535).serialize())
        self.read(0.3)

    def send(self, data):
        try:
            self.sock.sendall(data)
            return True
        except OSError:
            self.eof = True
            return False

    def read(self, seconds, until=None):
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
                data = self.sock.recv(1 << 20)
            except (ConnectionResetError, ssl.SSLError, OSError):
                data = b""
            if not data:
                self.eof = True
            self.received += len(data)
            self.buf += data

    def handle(self, f):
        if isinstance(f, SettingsFrame) and "ACK" not in f.flags:
            ack = SettingsFrame(0)
            ack.flags.add("ACK")
            self.send(ack.serialize())
        elif isinstance(f, HeadersFrame):
            f.fields = dict(self.dec.decode(f.data, raw=False))
        elif isinstance(f, PingFrame) and "ACK" not in f.flags:
            pong = PingFrame(0, opaque_data=f.opaque_data)
            pong.flags.add("ACK")
            self.send(pong.serialize())
        elif isinstance(f, GoAwayFrame):
            f.at = time.monotonic()
            self.goaway.append(f)

    def get(self, path, write=True):
        sid = self.next_id
        self.next_id += 2
        f = HeadersFrame(sid, data=self.enc.encode([(":method", "GET"), (":scheme", "https"),
                                                     (":authority", "localhost"), (":path", path)]))
        f.flags.add("END_HEADERS")
        f.flags.add("END_STREAM")
        if write:
            self.send(f.serialize())
            return sid
        return sid, f.serialize()

    def fetch(self, path):
        """One GET answered: its status, or the reset, or None when the connection ended first."""
        sid = self.get(path)
        status = None
        for f in self.read(10, until=lambda f: f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame))):
            if f.stream_id == sid and isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            if f.stream_id == sid and isinstance(f, RstStreamFrame):
                status = "reset " + ERRORS.get(f.error_code, str(f.error_code))
        return status


def burst(host, port, cap):
    c = Client(host, port)
    for _ in range(cap - 1):
        assert c.fetch("/json") == "200", "a GET before the cap was not answered"
    start = time.monotonic()
    pending = {}  # stream id -> (path, attempts)
    out = bytearray()
    for path in ["/slow?ms=1500"] + ["/json"] * 19:
        sid, frame = c.get(path, write=False)
        pending[sid] = (path, 1)
        out += frame
    c.send(bytes(out))
    answered = refused = failed = moved = 0
    goaway_ms = None
    goaway_last = None
    end = start + 8
    while pending and not c.eof and time.monotonic() < end:
        for f in c.read(0.05):
            if isinstance(f, GoAwayFrame) and goaway_ms is None:
                goaway_ms = round((f.at - start) * 1000)
                goaway_last = f.last_stream_id
            if f.stream_id not in pending:
                continue
            path, attempts = pending[f.stream_id]
            if isinstance(f, RstStreamFrame):
                del pending[f.stream_id]
                if f.error_code != 7:
                    failed += 1
                    continue
                refused += 1
                if c.goaway:  # the session is going away: Chromium takes another
                    moved += 1
                elif attempts >= 3:  # kMaxRetryAttempts = 2: the third refusal is the request's error
                    failed += 1
                else:
                    sid = c.get(path)
                    pending[sid] = (path, attempts + 1)
            elif "END_STREAM" in f.flags:
                del pending[f.stream_id]
                answered += 1
        if c.goaway:  # streams above the last id are not processed: a new connection for them
            last = c.goaway[-1].last_stream_id
            for sid in [s for s in pending if s > last]:
                del pending[sid]
                moved += 1
    left = len(pending)
    c.sock.close()
    goaway = (f"after {goaway_ms} ms, last id {goaway_last}" if goaway_ms is not None else "none")
    return (f"{answered} | {refused} | {failed} | {moved} | {goaway}" + (f" | {left} unanswered" if left else " | none"))


def rss(pids):
    total = 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        total += int(line.split()[1])
        except OSError:
            pass
    return total


def flood(host, port, cap, count, pids, graceful):
    c = Client(host, port)
    for _ in range(cap - 1):
        assert c.fetch("/json") == "200", "a GET before the cap was not answered"
    slow = c.get("/slow?ms=20000")
    c.read(0.5)
    if graceful:
        os.kill(graceful, signal.SIGUSR1)
        c.read(1.0)
    before = rss(pids)
    # The smallest header block (:method GET, :scheme https, :path /, all indexed), on new odd ids.
    block = b"\x82\x87\x84"
    first = c.next_id
    sent = 0
    chunk = 1 << 16
    t0 = time.monotonic()
    while sent < count and not c.eof:
        n = min(chunk, count - sent)
        out = bytearray()
        for i in range(n):
            sid = first + 2 * (sent + i)
            out += struct.pack(">I", len(block))[1:] + b"\x01\x05" + struct.pack(">I", sid) + block
        try:
            c.sock.settimeout(10)
            c.sock.sendall(bytes(out))
        except OSError as e:
            c.eof = True
            break
        sent += n
    c.next_id = first + 2 * sent
    elapsed = time.monotonic() - t0
    time.sleep(1.0)  # the server works through what is buffered; the client still reads nothing
    after = rss(pids)
    resets = goaways = 0
    received_before = c.received
    deadline = time.monotonic() + 30
    while not c.eof and time.monotonic() < deadline:
        frames = c.read(1.0)
        if not frames:
            break
        for f in frames:
            if isinstance(f, RstStreamFrame) and f.stream_id >= first:
                resets += 1
            elif isinstance(f, GoAwayFrame):
                goaways += 1
    rx = c.received - received_before
    gone = [f"GOAWAY {ERRORS.get(g.error_code, g.error_code)} last {g.last_stream_id}" for g in c.goaway]
    c.sock.close()
    return (f"{sent:,} in {elapsed:.1f} s ({sent * 12 / 1e6:.0f} MB) | {(after - before) / 1024:+.1f} MB | "
            f"{resets:,} | {rx / 1e6:.1f} MB | {', '.join(gone) or 'none'}{', closed' if c.eof else ''}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--cap", type=int, required=True)
    ap.add_argument("--name", default="server")
    ap.add_argument("--cases", default="burst,flood")
    ap.add_argument("--pids", default="")
    ap.add_argument("--flood", type=int, default=2_000_000)
    ap.add_argument("--graceful", type=int, default=0)
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    pids = [int(p) for p in args.pids.split(",") if p]
    for case in args.cases.split(","):
        if case == "burst":
            print(f"| {args.name} | burst | {burst(host, int(port), args.cap)} |", flush=True)
        elif case == "flood":
            print(f"| {args.name} | flood{' after a graceful restart' if args.graceful else ''} | "
                  f"{flood(host, int(port), args.cap, args.flood, pids, args.graceful)} |", flush=True)


if __name__ == "__main__":
    main()
