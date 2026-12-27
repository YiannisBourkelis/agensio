#!/usr/bin/env python3
"""HTTP/3: the field sections of a request that is answered before all of it was read.

RFC 9114 4.1: a request is its header section, its content and "optionally, the trailer section, if present,
sent as a single HEADERS frame", and "A server can send a complete response prior to the client sending an
entire request". The trailers after such an answer are as valid as any: QPACK_DECOMPRESSION_FAILED, a
connection error, is for a section the decoder "failed to interpret" (RFC 9204 6), and a section with
references to the dynamic table is acknowledged once it is decoded (2.2.2.1). One that is never decoded is
cancelled, "When an endpoint receives a stream reset before the end of a stream or before all encoded field
sections are processed on that stream, or when it abandons reading of a stream" (2.2.2.2): until then the
client may not drop the entries it refers to.

One single-worker server over QUIC (h3-body-credit.py's). The client encodes its sections by hand, so that
what it sends and what it is owed on the decoder stream are known to the byte. Each row on a connection of
its own, which must still answer afterwards:
- after-answer: four POSTs to /denied (an address rule's 403, at once), the trailers after the answer.
- with-body: the same with the trailers right behind the body.
- waiting: a POST to /private with a wrong password, without a body, whose trailers refer to a table entry that
  has not come; the 401 is made meanwhile, then the entry comes: the trailers are decoded and acknowledged.
- cancelled: requests the server reads no further, for each of its reasons: one Stream Cancellation each.
- read-whole: requests it reads to their end, answered before and after that: nothing to cancel.

usage: python3 tests/h3-field-sections.py BINARY [--rows a,b]
Requires aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
import importlib.util
from pathlib import Path
import time

from aioquic.h3.connection import FrameType, encode_frame

spec = importlib.util.spec_from_file_location("credit", Path(__file__).resolve().parent / "h3-body-credit.py")
credit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credit)  # its server, and its Client: one QUIC connection driven by hand


def prefixed(value, bits, pattern):
    """A prefixed integer (RFC 9204 4.1.1) behind the instruction's pattern."""
    top = (1 << bits) - 1
    if value < top:
        return bytes([pattern | value])
    out, value = [pattern | top], value - top
    while value >= 128:
        out.append(value % 128 + 128)
        value //= 128
    return bytes([*out, value])


class Encoder:
    """Stands in for aioquic's encoder: every field a literal, no table; keeps what the server's decoder says."""

    def __init__(self):
        self.said, self.rest = [], b""

    def encode(self, stream_id, headers):
        lines = b"".join(prefixed(len(n), 3, 0x20) + n + prefixed(len(v), 7, 0) + v for n, v in headers)
        return b"", b"\0\0" + lines  # Required Insert Count 0, Base 0 (4.5.1)

    def apply_settings(self, max_table_capacity, blocked_streams):
        return b""

    def feed_decoder(self, data):
        """The decoder's instructions (4.4), as ("acknowledged" | "cancelled", stream) and ("inserts", n)."""
        self.rest += data
        while self.rest:
            first = self.rest[0]
            what, bits = ("acknowledged", 7) if first & 0x80 else ("cancelled", 6) if first & 0x40 else ("inserts", 6)
            value, used, shift = first & ((1 << bits) - 1), 1, 0
            if value == (1 << bits) - 1:
                while True:
                    if used == len(self.rest):
                        return  # the rest of the integer is to come
                    byte = self.rest[used]
                    value, used, shift = value + ((byte & 0x7F) << shift), used + 1, shift + 7
                    if byte < 0x80:
                        break
            self.said.append((what, value))
            self.rest = self.rest[used:]


# Capacity 4096, then one entry, x-check: abc (4.3.1, 4.3.3); and the trailer section that is that entry: Required
# Insert Count 1, encoded as 2 (4.5.1.1), Base 1, the newest entry (4.5.2).
ENTRY = prefixed(4096, 5, 0x20) + prefixed(7, 5, 0x40) + b"x-check" + prefixed(3, 7, 0) + b"abc"
TRAILERS = encode_frame(FrameType.HEADERS, b"\x02\x00\x80")


def connected(port):
    c = credit.Client(port)
    c.h3._encoder = c.encoder = Encoder()
    assert c.connect(), "no HTTP/3 handshake"
    return c


def flush(c):
    """Sends what waits and reads nothing: whatever the server says is not acknowledged yet."""
    for data, addr in c.quic.datagrams_to_send(c.now()):
        c.sock.sendto(data, addr)


def cut(c):
    return f"the connection closed: 0x{c.terminated.error_code:x} {c.terminated.reason_phrase}" if c.terminated else None


def said(c, want):
    return None if c.encoder.said == want else f"the decoder said {c.encoder.said}, not {want}"


def after_answer(c, late=True):
    c.quic.send_stream_data(c.h3._local_encoder_stream_id, ENTRY)
    c.pump(0.05)
    sids = []
    for i in range(4):
        sid = c.open("POST", "/denied")
        c.h3.send_data(sid, b"a=1", end_stream=False)
        if late:
            c.pump(5, lambda: c.status(sid) is not None)
        c.quic.send_stream_data(sid, TRAILERS, True)
        got = c.answer(sid)
        c.pump(0.05)
        if c.terminated or got != 403:
            return f"request {i + 1}: {cut(c) or f'answered {got}, not 403'}"
        sids.append(sid)
    return said(c, [("inserts", 1), *(("acknowledged", sid) for sid in sids)])


def with_body(c):
    return after_answer(c, late=False)


def waiting(c):
    for _ in range(4):  # the server's own table is in use, so its sections have a prefix that is not zero
        assert c.answer(c.open("GET", "/", end_stream=True)) == 200
    sid = c.open("POST", "/private/form", [credit.login(b"no")])
    c.quic.send_stream_data(sid, TRAILERS, True)
    flush(c)
    time.sleep(0.3)  # the password's verification ends and the 401 is made
    c.quic.send_stream_data(c.h3._local_encoder_stream_id, ENTRY)
    flush(c)
    got = c.answer(sid)
    c.pump(0.2)
    if c.terminated or got != 401:
        return cut(c) or f"answered {got}, not 401"
    return said(c, [("acknowledged", sid)])


def cancelled(c):
    """Every request the server gives up, by why: the answer, if it gets one."""
    def form(sid):  # whole, and never read: its password is wrong
        c.h3.send_data(sid, b"a=1", end_stream=True)

    def upload(sid):  # refused; more of it comes than the server drains
        c.h3.send_data(sid, bytes(512 * 1024), end_stream=True)

    def reset(sid):  # by the client, halfway through its body
        c.h3.send_data(sid, b"a=1", end_stream=False)
        c.pump(0.05)
        c.quic.reset_stream(sid, credit.H3_REQUEST_CANCELLED)

    def reset_waiting(sid):  # by the client, its trailers waiting for a table entry
        c.quic.send_stream_data(sid, TRAILERS, False)
        c.pump(0.05)
        c.quic.reset_stream(sid, credit.H3_REQUEST_CANCELLED)

    def long_trailers(sid):  # over max_header_size (16 KB): skipped, never decoded
        c.quic.send_stream_data(sid, encode_frame(FrameType.HEADERS, bytes(20000)), True)

    for path, rest, status in (("/private/form", form, 401), ("/denied", upload, 403), ("/upload", reset, None),
                               ("/slow/form", reset_waiting, None), ("/denied", long_trailers, 403)):
        c.encoder.said.clear()
        sid = c.open("POST", path, [credit.login(b"no")])
        rest(sid)
        got = c.answer(sid, timeout=5.0 if status else 0.3)
        c.pump(0.2)
        if c.terminated or got != status:
            return f"{rest.__name__}: {cut(c) or f'answered {got}, not {status}'}"
        if fail := said(c, [("cancelled", sid)]):
            return f"{rest.__name__}: {fail}"
    c.encoder.said.clear()
    sid = c.quic.get_next_available_stream_id()  # a header section over max_header_size: 431, nothing of it decoded
    c.quic.send_stream_data(sid, encode_frame(FrameType.HEADERS, bytes(20000)), True)
    got = c.answer(sid)
    c.pump(0.2)
    return said(c, [("cancelled", sid)]) if got == 431 else cut(c) or f"a long head was answered {got}, not 431"


def read_whole(c):
    for method, path, body, status in (("GET", "/", b"", 200), ("POST", "/upload", b"a=1", 200), ("POST", "/denied", b"a=1", 403)):
        sid = c.open(method, path, [(b"content-length", b"%d" % len(body))] if body else [], end_stream=not body)
        if body:
            c.h3.send_data(sid, body, end_stream=True)
        if (got := c.answer(sid)) != status:
            return cut(c) or f"{method} {path} was answered {got}, not {status}"
    c.pump(0.2)
    return said(c, [])


ROWS = {"after-answer": after_answer, "with-body": with_body, "waiting": waiting, "cancelled": cancelled, "read-whole": read_whole}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    failed = 0
    with credit.server(args.binary) as port:
        for name in args.rows.split(","):
            c = None
            try:
                c = connected(port)
                fail = ROWS[name](c)
                if not fail and (got := c.answer(c.open("GET", "/", end_stream=True))) != 200:
                    fail = cut(c) or f"a GET afterwards was answered {got}, not 200"
            except Exception as e:  # a row that blew up is a failure with the reason
                fail = f"exception: {e!r}"
            finally:
                if c:
                    c.close()
            print(f"{'FAIL' if fail else 'ok  '} {name:14}{'  ' + fail if fail else ''}", flush=True)
            failed += fail is not None
    print(f"{failed} row(s) failed" if failed else "all rows passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
