#!/usr/bin/env python3
"""What an HTTP/2 server does with request DATA that reaches it after it refused the request (413).

RFC 9113 5.1, "closed": an endpoint that sent RST_STREAM "MUST minimally process and then discard any
frames it receives in this state" (DATA still counts toward the connection's flow control, 6.9); and
8.1.1: a server that answers before the request is complete MAY ask the client to stop with
RST_STREAM(NO_ERROR). A client uploading on a real network has up to the stream's window of DATA on
the wire when the server's answer arrives, so these frames are what an honest uploader sends.

usage: data-after-reset.py HOST:PORT [--name NAME] [--path /json] [--limit BYTES] [--cases LIST]
                           [--early-path /denied]

Over TLS with ALPN h2, as a browser connects. Frames written by hand (hyperframe, hpack). On loopback a
burst reaches the server before it has answered, so the frames a client has in flight are sent once the
server's answer has arrived: on a real network they were sent before it and arrive after it, which is
what the server sees either way. Cases, each with 16 KB DATA frames (curl's, a browser's) and 1 KB ones:
- declared: a POST to PATH whose content-length is 4 x limit (413 expected): its HEADERS and one DATA
  frame, then, once the answer has come, the rest of the stream's window (the frames in flight).
- streamed: the same body without content-length, sent as the windows allow until the answer comes
  (413 once the limit is crossed), then the rest of the window.
- early: a POST of half the limit, with its content-length, to EARLY_PATH, which the server refuses at
  once (403) without reading the body; then the rest of the window.
Each case once on a connection of its own, then five times on one connection (a user retrying).
After each a GET of PATH and a PING on the same connection: is it still served?
Prints one markdown row per case.
"""
import argparse
import select
import socket
import ssl
import time

import hpack
from hyperframe.frame import (DataFrame, Frame, GoAwayFrame, HeadersFrame, PingFrame,
                              RstStreamFrame, SettingsFrame, WindowUpdateFrame)

ERRORS = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR", 5: "STREAM_CLOSED",
          7: "REFUSED_STREAM", 8: "CANCEL", 11: "ENHANCE_YOUR_CALM"}


class Client:
    def __init__(self, host, port):
        raw = socket.create_connection((host, port), timeout=5)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
        assert self.sock.selected_alpn_protocol() == "h2", "no h2 by ALPN"
        self.buf, self.eof = bytearray(), False
        self.enc, self.dec = hpack.Encoder(), hpack.Decoder()
        self.conn_window, self.initial, self.windows = 65535, 65535, {}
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
        """Frames received within `seconds`, or up to the first for which until(frame) holds; settings,
        windows, pings and GOAWAY are handled on the way."""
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

    def served(self, path):
        """The status of a GET of `path` and whether a PING is answered, on this connection."""
        if self.eof:
            return "closed", False
        sid = self.headers([(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", path)], True)
        ping = PingFrame(0, opaque_data=b"is-it-up")
        self.send(ping.serialize())
        status, pong, ended = None, False, False
        end = time.monotonic() + 3
        while not (ended and pong) and not self.eof and time.monotonic() < end:
            for f in self.read(0.2):
                if f.stream_id == sid and isinstance(f, HeadersFrame):
                    status = f.fields.get(":status")
                if f.stream_id == sid and "END_STREAM" in f.flags:
                    ended = True
                if f.stream_id == sid and isinstance(f, RstStreamFrame):
                    status, ended = f"reset {ERRORS.get(f.error_code, f.error_code)}", True
                if isinstance(f, PingFrame) and "ACK" in f.flags and f.opaque_data == b"is-it-up":
                    pong = True
        if status is None and self.eof:
            return "closed", pong
        return (status if ended else f"{status} unfinished"), pong


def upload(c, path, total, size, declared):
    """One refused upload: what the server answered, and what it did with the frames in flight."""
    fields = [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", path),
              ("content-type", "application/octet-stream")]
    if declared:
        fields.append(("content-length", str(total)))
    sid = c.headers(fields, False)
    sent = c.data(sid, size, size)
    status, resets, answered = None, [], False

    def note(frames):
        nonlocal status, answered
        for f in frames:
            if f.stream_id != sid:
                continue
            if isinstance(f, HeadersFrame):
                status = f.fields.get(":status")
            if "END_STREAM" in f.flags or isinstance(f, RstStreamFrame):
                answered = True
            if isinstance(f, RstStreamFrame):
                resets.append(f.error_code)

    # Until the answer: a streamed upload goes on as the windows allow (one write per opening).
    end = time.monotonic() + 10
    while not answered and not c.eof and time.monotonic() < end:
        if not declared and sent < total:
            sent += c.data(sid, total - sent, size)
        note(c.read(0.05))
    note(c.read(0.3))  # the reset, when the server sends one behind its answer
    before = len(resets)
    # The frames in flight: the rest of the stream's window (and of the connection's).
    in_flight = 0 if c.eof else c.data(sid, total - sent, size)
    after = c.read(1.5)
    note(after)
    later = resets[before:]
    goaway = [f for f in after if isinstance(f, GoAwayFrame)]
    return {"status": status, "first_resets": resets[:before], "in_flight": in_flight, "frames": -(-in_flight // size) if in_flight else 0,
            "later_resets": later, "goaway": goaway, "eof": c.eof}


def describe_resets(codes):
    if not codes:
        return "none"
    counts = {}
    for code in codes:
        counts[ERRORS.get(code, code)] = counts.get(ERRORS.get(code, code), 0) + 1
    return ", ".join(f"{n} x {name}" for name, n in counts.items())


def describe_goaway(frames, eof):
    text = "; ".join(f"GOAWAY {ERRORS.get(g.error_code, g.error_code)}"
                     + (f" \"{bytes(g.additional_data).decode(errors='replace')}\"" if g.additional_data else "") for g in frames)
    return (text + ", " if text else "") + ("closed" if eof else "open")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--name", default="server")
    ap.add_argument("--path", default="/json")
    ap.add_argument("--early-path", default="/denied")
    ap.add_argument("--limit", type=int, default=1 << 20)
    ap.add_argument("--cases", default="declared,streamed,early")
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    cases = {"declared": (args.path, 4 * args.limit, True), "streamed": (args.path, 4 * args.limit, False),
             "early": (args.early_path, args.limit // 2, True)}
    for size in (16384, 1024):
        for name in args.cases.split(","):
            path, total, declared = cases[name]
            c = Client(host, int(port))
            r = upload(c, path, total, size, declared)
            status, pong = c.served(args.path)
            print(f"| {args.name} | {name} | {size // 1024} KB | {r['status']} | "
                  f"{describe_resets(r['first_resets'])} | {r['in_flight'] // 1024} KB in {r['frames']} | "
                  f"{describe_resets(r['later_resets'])} | {describe_goaway(r['goaway'], r['eof'])} | "
                  f"{status}, PING {'answered' if pong else 'not answered'} |", flush=True)
            c.sock.close()
            c = Client(host, int(port))
            rounds = []
            for _ in range(5):
                if c.eof:
                    break
                r = upload(c, path, total, size, declared)
                rounds.append(f"{r['status']}: {len(r['later_resets'])}")
            status, pong = c.served(args.path)
            print(f"| {args.name} | {name}, five on one connection | {size // 1024} KB | {', '.join(rounds)} | | | | "
                  f"{describe_goaway(c.goaway, c.eof)} | {status}, PING {'answered' if pong else 'not answered'} |", flush=True)
            c.sock.close()


if __name__ == "__main__":
    main()
