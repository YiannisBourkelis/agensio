#!/usr/bin/env python3
"""HTTP/3: frames of a type the server does not know are passed over, whatever their length and wherever they stand.

RFC 9114 9: "Implementations MUST ignore unknown or unsupported values in all extensible protocol elements." 7.2.8: the types
0x1f * N + 0x21 are there to exercise it, "MAY be sent on any stream where frames are allowed to be sent", and "the payload and
length of the frames are selected in any manner the implementation chooses": none at all, too. Cloudflare's quiche sends an empty
one and one of 18 bytes in front of its first request. Before 0.1.0-alpha.175 nothing behind an empty one was read, and the
request got no answer. The same section: "Frame types that were used in HTTP/2 where there is no corresponding HTTP/3 frame"
(PRIORITY, PING, WINDOW_UPDATE, CONTINUATION) "MUST be treated as a connection error of type H3_FRAME_UNEXPECTED".

- quiche: its two frames in front of the first request, a GET and a POST: 200, the next request on the connection too.
- before, between, behind: unknown frames of 0 to 20,000 bytes in front of the HEADERS, among the DATA frames, behind them and
  around trailers, in one piece and byte by byte, the body collected and streamed: 200, and the application is given the DATA
  frames' bytes and none of theirs (nginx's CVE-2026-95101: a part of an unknown frame taken as the request's body).
- limit: 2 MB in unknown frames beside a body of 5 bytes, under a max_body_size of 1 MB: 200.
- control: behind an empty unknown frame on the control stream the next frame is read at once, not with the next packet.
- http2-types: the four types on a request stream and on the control stream: H3_FRAME_UNEXPECTED.

usage: python3 tests/h3-unknown-frames.py BINARY [--rows a,b]
Requires aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import itertools
from pathlib import Path

from aioquic.buffer import encode_uint_var as varint

spec = importlib.util.spec_from_file_location("lengths", Path(__file__).resolve().parent / "h3-content-length.py")
lengths = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lengths)  # its server, its origin and its client

H3_FRAME_UNEXPECTED = 0x105
DATA, HTTP2_TYPES = 0x00, {"PRIORITY": 0x02, "PING": 0x06, "WINDOW_UPDATE": 0x08, "CONTINUATION": 0x09}
UNKNOWN = (0x21, 0x21 + 0x1F * 1000, 0x0B, 0x21 + 0x1F * 10**15)  # reserved ones and one nobody has defined
number = itertools.count()


def frame(kind, payload=b""):
    return varint(kind) + varint(len(payload)) + payload


def unknown(size):
    """What an application would take for a request of its own, were it given to it."""
    return frame(UNKNOWN[size % len(UNKNOWN)], (lengths.SMUGGLED * (size // len(lengths.SMUGGLED) + 1))[:size])


def client(port):
    c = lengths.Client(port)
    if not c.connect():
        raise AssertionError("the handshake did not complete")
    return c


def ask(port, method, folder, before=b"", inside=(), trailers=None, cut=0, then=False):
    """A request on a connection of its own; `inside`: its DATA frames' bodies (str) and other frames (bytes). What is wrong, or None."""
    path, c = f"{folder}/{next(number)}", client(port)
    try:
        body = "".join(i for i in inside if isinstance(i, str)).encode()
        sid = c.quic.get_next_available_stream_id()
        if before:
            c.quic.send_stream_data(sid, before)
        fields = [(b":method", method.encode()), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path.encode())]
        c.h3.send_headers(sid, fields + ([(b"content-length", str(len(body)).encode())] if body else []))
        raw = b"".join(frame(DATA, i.encode()) if isinstance(i, str) else i for i in inside)
        for piece in ([raw[i:i + cut] for i in range(0, len(raw), cut)] if cut else [raw]):
            c.quic.send_stream_data(sid, piece)
            if cut:
                c.pump(0.001)
        if trailers is not None:
            c.h3.send_headers(sid, [(b"x-trailer", b"1")])
        c.quic.send_stream_data(sid, trailers or b"", True)
        got = c.outcome(sid, 5.0)
        given = [b for line, b in lengths.origin_seen() if path.encode() in line]
        if got != ("answer", 200):
            return f"{got[0]} {got[1]}"
        if given != [body]:
            return f"the application was given {[b[:60] for b in given]}"
        return lengths.serves_on(c) if then else None
    finally:
        c.close()


def together(cases):
    """Each case, (what, a function), at the same time as the others; the first few that went wrong."""
    with ThreadPoolExecutor(8) as pool:
        wrong = [f"{what}: {fail}" for (what, _), fail in zip(cases, pool.map(lambda case: case[1](), cases)) if fail]
    return f"{len(wrong)} of {len(cases)}: " + "; ".join(wrong[:4]) if wrong else None


def row_quiche(port):
    two = frame(0x21 + 0x1F * 7) + frame(0x21 + 0x1F * 9, b"GREASE is the word")
    return together([(f"{method} {folder}", lambda m=method, f=folder, i=inside: ask(port, m, f, two, i, then=True))
                     for method, inside in (("GET", ()), ("POST", ("hello",))) for folder in ("/upload", "/stream")])


def placed(port, place):
    cases = []
    for size in (0, 1, 18, 63, 64, 20000):
        for folder in ("/upload", "/stream"):
            for cut in (0, 1) if size < 100 else (0,):
                u = unknown(size)
                how = {"before": dict(before=u, inside=("hello",)), "between": dict(inside=("hel", u, u, "lo")),
                       "behind": dict(inside=("hello", u)), "trailers": dict(inside=("hello", u), trailers=u)}[place]
                cases.append((f"{size} bytes, POST {folder}{', byte by byte' if cut else ''}", lambda f=folder, h=how, c=cut: ask(port, "POST", f, cut=c, **h)))
    return together(cases)


def row_limit(port):
    return together([(folder, lambda f=folder: ask(port, "POST", f, inside=("hel", *[unknown(20000)] * 100, "lo"))) for folder in ("/upload", "/stream")])


def closes(port, control, frames, what):
    """The connection's end with H3_FRAME_UNEXPECTED, by what one packet brought."""
    c = client(port)
    try:
        c.pump(0.2)
        sid = c.h3._local_control_stream_id if control else c.open("POST", "/upload")
        c.quic.send_stream_data(sid, frames)
        c.pump(1.0, lambda: c.terminated is not None)
        if c.terminated is None:
            return f"{what}: the connection stays open"
        return None if c.terminated.error_code == H3_FRAME_UNEXPECTED else f"{what}: closed with 0x{c.terminated.error_code:x}"
    finally:
        c.close()


def row_control(port):  # a DATA frame there is an error, which shows that it was read
    return together([(f"{size} bytes", lambda s=size: closes(port, True, unknown(s) + frame(DATA), "DATA behind it")) for size in (0, 1, 18, 64)])


def row_http2_types(port):
    return together([(f"{name} on {'the control' if control else 'a request'} stream", lambda k=kind, c=control: closes(port, c, frame(k, b"12345678"), "8 bytes"))
                     for name, kind in HTTP2_TYPES.items() for control in (False, True)])


ROWS = {"quiche": row_quiche, **{p: lambda port, p=p: placed(port, p) for p in ("before", "between", "behind", "trailers")},
        "limit": row_limit, "control": row_control, "http2-types": row_http2_types}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    failed = 0
    with lengths.server(args.binary) as port:
        for name in args.rows.split(","):
            try:
                fail = ROWS[name](port)
            except (OSError, AssertionError) as e:
                fail = repr(e)
            print(f"{'ok   ' if fail is None else 'FAIL '} {name}{'' if fail is None else ': ' + fail}", flush=True)
            failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
