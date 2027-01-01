#!/usr/bin/env python3
"""The requests behind the vulnerabilities nginx, Apache, HAProxy, Caddy and h2o published from January to the first days of May 2026,
asked of agensio: one row for each kind (docs/known-vulnerabilities.md, where every row here is a check). Each holds that the server
lives and says nothing of a sanitizer, and that a file and an application are answered afterwards over every protocol.

- early-reset: CVE-2026-23918 (a stream reset before the server had taken it up, freed twice): requests of 13 kinds, each reset in ten
  shapes and at five moments over HTTP/2, with TLS and without, and in eight over HTTP/3, in one packet, in two and with the reset first: the
  connection goes on answering, and every application takes its full number of requests afterwards.
- lengths: CVE-2026-33555 (a body that is not as long as its content-length): bodies shorter and longer than declared, ended by their last
  byte, by an empty frame, by a bare end of the stream or by trailers, over HTTP/2 and HTTP/3 to eight places: a request with another
  length is never answered as good, and what it held is never another request to the application, nor the next visitor's a part of it.
- reasons: CVE-2026-33523 (an application's status line passed on with what is behind it): eleven odd bytes and line ends in the reason, from
  an HTTP application, a FastCGI and a CGI script: the visitor's status line is agensio's own, or the answer a 502.
- before-tls: CVE-2026-1642 (plain text taken for a part of an https application's answer): the text of a whole answer sent by somebody on the
  way at eight moments of the connection, before, in and after the handshake, the request and the answer: none of it reaches a visitor.
- host-list: CVE-2026-27588 (capitals in a host's name, looked at only while a site has few names): a site of 150 names behind a password,
  each asked for in four spellings: always the site's own 401, never the site that takes every other name.
- split-path: CVE-2026-27590 (a script's name measured in small letters, which may be longer): names of letters that grow, before `.php`,
  with a path behind and without: PHP is given the file that was asked for, or nothing.
- escapes: CVE-2026-27587 (a rule whose path has percent escapes, in other capitals): a password, an address, a refusal, a redirect and four
  more rules written with an escape are refused at load, each saying how to write it.
- fails-closed: CVE-2026-27586 (certificates or passwords checked no more once their file is broken): the file of an application's authority
  and of a site's users missing, empty, cut, a folder, other text or closed to the server, at a start, before the first request and at a
  reload: no application is trusted and nobody let in.
- globs: CVE-2026-27585 (`*`, `?`, `[`, `{` and `\\` in an address read as a pattern of files): 22 patterns for a file behind a refusal: never
  its text, while files whose own names hold these are sent.
- passwords: CVE-2026-33007 (a password's cache in an odd request): 26 `Authorization` fields, each twice, before and after the right one.
- frames: CVE-2025-61684 (invalid QUIC frames that end the process): every type of frame with its fields drawn at random, too large, cut and
  missing, on connections with requests at work, while another visitor's connection is answered all the time.

usage: python3 tests/flaws-2026-04.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import itertools
from pathlib import Path
import random
import signal
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

from aioquic.buffer import encode_uint_var
from aioquic.h3.connection import encode_frame, FrameType
from hyperframe.frame import DataFrame, HeadersFrame, PriorityFrame, RstStreamFrame, WindowUpdateFrame

spec = importlib.util.spec_from_file_location("flaws7", Path(__file__).resolve().parent / "flaws-2026-07.py")
flaws7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flaws7)
h2o, inject, variables = flaws7.h2o, flaws7.inject, flaws7.variables  # the server, the applications and the clients of tests/h2o-flaws.py
sections = h2o.sections
ASKS = (h2o.h1, h2o.h2, h2o.h3)

WRONG, RIGHT = ("authorization", "Basic YWRhOm5v"), ("authorization", "Basic YWRhOnNlY3JldA==")


def script(srv, name, text):
    path = srv.root / "www" / "cgi" / name
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)


def full(srv, places):
    """What is wrong with the number of requests an application takes at once, None for nothing."""
    def of(path):
        with ThreadPoolExecutor(8) as pool:
            got = list(pool.map(lambda _: h2o.h1(srv, "GET", path), range(8)))
        return None if got == [200] * 8 else f"eight requests at once to {path} afterwards: {got}"

    return h2o.side_by_side(places, of)


# CVE-2026-23918

KINDS = ["/index.html", "/big.bin", "/none", "/app/x", "/app/slow?ms=15", "/streamed/slow?ms=15", "/tls/x", "/app.php", "/cgi/echo", "/cgi/slow", "/private/index.html", "/old/x", "/r/x"]
MOMENTS = (None, 0.0, 0.002, 0.012, 0.03)  # the reset in one write with the request, in one of its own, and so many seconds later


def h2_shapes(c, path):
    """Name: what makes the stream's number, the frames that open it and what comes with its reset."""
    get = [*h2o.pseudo("GET", path, "localhost"), WRONG if "private" in path else ("x-a", "1")]
    post = [*h2o.pseudo("POST", path, "localhost"), RIGHT, ("content-length", "30000")]
    reset = lambda sid, code=8: RstStreamFrame(sid, error_code=code).serialize()
    piece = lambda sid, n, *flags: DataFrame(sid, data=b"x" * n, flags=flags).serialize()

    def of(fields, end, body=lambda sid: b"", more=reset):
        def make():
            sid, frame = c.headers_frame(fields, end)
            return sid, frame + body(sid), more(sid)
        return make

    others = lambda sid: reset(sid) + WindowUpdateFrame(sid, window_increment=9).serialize() + PriorityFrame(sid, stream_weight=3).serialize()
    return {"a GET": of(get, True), "twice": of(get, True, more=lambda sid: reset(sid) * 2), "with frames that belong to nothing": of(get, True, more=others),
            **{f"with the code {code:#x}": of(get, True, more=lambda sid, code=code: reset(sid, code)) for code in (0, 7, 0xFFFFFFFF)},
            "a POST before its body": of(post, False), "a POST in its body": of(post, False, lambda sid: piece(sid, 10_000)),
            "a POST with its last byte": of(post, False, lambda sid: piece(sid, 16_384) + piece(sid, 13_616, "END_STREAM")),
            LATE: of(post, False, lambda sid: piece(sid, 100), lambda sid: reset(sid) + piece(sid, 200) + c.headers_frame([("x-t", "1")], True, sid)[1])}


LATE = "then more of its body"  # which may end the connection (RFC 9113 5.1)


def h2_resets(srv, plain, path):
    connect = lambda: h2o.H2(srv.plain if plain else srv.port, tls=not plain)
    for name in h2_shapes(None, path):
        c = connect()
        what = f"{path} over HTTP/2{' without TLS' if plain else ''}, reset {name}"
        for moment in MOMENTS:
            if name == LATE and (c.goaway or c.eof):
                c = connect()
            sid, opens, resets = h2_shapes(c, path)[name]()
            if moment is None:
                c.send(opens + resets)
            else:
                c.send(opens)
                if moment:
                    c.read(moment)
                c.send(resets)
            c.barrier()
            if name != LATE and (c.goaway or c.eof):
                return f"{what} after {moment}: the connection ended ({c.goaway})"
        if name != LATE:
            sid = c.headers(h2o.pseudo("GET", "/index.html", "localhost"), True)
            if (got := c.answer(sid)) != ("200", b"hello\n"):
                return f"{what}: the next request is answered {got}"
        c.sock.close()
    return None


def h2_ends(srv, plain):
    """Resets that end the connection (RFC 9113 6.4, 6.10), with requests of every kind at work on it."""
    cut = lambda sid: b"\0\0\3\3\0" + sid.to_bytes(4, "big") + b"\0\0\0"  # RST_STREAM of three bytes
    for name, last in (("inside a header block", lambda c, sid, block: HeadersFrame(sid, data=block, flags=["END_STREAM"]).serialize() + RstStreamFrame(sid, error_code=8).serialize()),
                       ("of a stream not opened", lambda c, sid, block: RstStreamFrame(sid + 50, error_code=8).serialize()),
                       ("of stream 0", lambda c, sid, block: b"\0\0\4\3\0\0\0\0\0\0\0\0\x08"), ("cut short", lambda c, sid, block: cut(sid - 2))):
        for moment in (None, 0.0, 0.012):
            c = h2o.H2(srv.plain if plain else srv.port, tls=not plain)
            out = b"".join(c.headers_frame([*h2o.pseudo("GET", path, "localhost"), WRONG], True)[1] for path in KINDS * 3)
            end = last(c, c.next_id, c.enc.encode(h2o.pseudo("GET", "/", "localhost")))
            c.send(out + end if moment is None else out)
            if moment is not None:
                c.read(moment)
                c.send(end)
            c.read(5, lambda f: c.goaway)
            if not c.goaway and not c.eof:
                return f"a reset {name} over HTTP/2: the connection goes on"
            c.sock.close()
    return None


def h3_resets(srv, path):
    var, stream = encode_uint_var, itertools.count()
    get = [*h2o.pseudo("GET", path, "localhost"), WRONG if "private" in path else ("x-a", "1")]
    post = [*h2o.pseudo("POST", path, "localhost"), RIGHT, ("content-length", "30000")]
    encoded = lambda fields: encode_frame(FrameType.HEADERS, sections.Encoder().encode(0, [(n.encode(), v.encode()) for n, v in fields])[1])
    data = lambda sid, b, fin=False: [(0x0E | fin, var(sid) + var(0) + var(len(b)) + b)]  # RFC 9000 19.8
    reset = lambda sid, final: [(0x04, var(sid) + var(0x10C) + var(final))]  # 19.4
    stop = lambda sid: [(0x05, var(sid) + var(0x10C))]  # 19.5
    whole, half = encoded(get), encoded(post) + encode_frame(FrameType.DATA, b"x" * 300)  # twice it fits in one packet
    shapes = {"a GET": lambda s: (data(s, whole, True), stop(s)), "a GET, reset as well": lambda s: (data(s, whole), reset(s, len(whole)) + stop(s)),
              "a POST in its body": lambda s: (data(s, half), reset(s, len(half)) + stop(s)), "a POST, only its reset": lambda s: (data(s, half), reset(s, len(half))),
              "inside its header": lambda s: (data(s, whole[:9]), reset(s, 9)), "with bytes that never came": lambda s: (data(s, whole[:9]), reset(s, 5000) + stop(s)),
              "twice": lambda s: (data(s, half), (reset(s, len(half)) + stop(s)) * 2), "then its bytes again": lambda s: (data(s, half), reset(s, len(half)) + stop(s) + data(s, half))}
    for name, shape in shapes.items():
        c = sections.connected(srv.port)
        for n, moment in enumerate((*MOMENTS, "first")):
            opens, resets = shape(n * 4)
            c.quic._get_or_create_stream_for_send(n * 4)  # aioquic knows of the stream, not of its frames
            if moment is None:
                inject(c, opens + resets)
            else:
                for frames in ((resets, opens) if moment == "first" else (opens, resets)):
                    inject(c, frames)
                    if moment not in ("first", 0.0):
                        c.pump(moment)
            c.pump(0.01)
            if c.terminated:
                return f"{path} over HTTP/3, reset {name} after {moment}: the connection ended: {c.terminated}"
        sid = c.quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/index.html", "localhost")], end_stream=True)
        c.pump(5, lambda: c.ended(sid) or c.terminated)
        if (got := c.status(sid)) != 200:
            return f"{path} over HTTP/3, reset {name}: the next request is answered {got}, {c.terminated}"
        c.close()
    return None


def row_early_reset(srv):
    (srv.root / "www" / "big.bin").write_bytes(bytes(3 << 20))
    script(srv, "echo", "printf 'Content-Type: text/plain\\n\\nran'\n")
    script(srv, "slow", "sleep 0.015\nprintf 'Content-Type: text/plain\\n\\nran'\n")
    fail = h2o.side_by_side([(which, path) for path in KINDS for which in ("h2", "h2c", "h3")],
                            lambda p: h3_resets(srv, p[1]) if p[0] == "h3" else h2_resets(srv, p[0] == "h2c", p[1]))
    return fail or h2_ends(srv, False) or h2_ends(srv, True) or full(srv, ("/app/x", "/streamed/x", "/tls/x", "/app.php", "/cgi/echo"))


# CVE-2026-33555

HIDDEN = b"GET /app/hidden HTTP/1.1\r\nHost: hidden.test\r\n\r\n"
UPLOADS = ["/index.html", "/app/x", "/streamed/x", "/tls/x", "/tls-streamed/x", "/app.php", "/cgi/count", "/private/x"]
SIZES = [(d, d + more) for d in (0, 1, len(HIDDEN), 5000, 70_000) for more in (-d, -1, 0, 1, len(HIDDEN)) if d + more >= 0]
ENDINGS = ("with its last byte", "with an empty frame", "with a bare end", "with trailers")


def h2_body(srv, path, declared, sent, ending, plain):
    c = getattr(h2o.kept, "body", None)
    if c:
        c.barrier()  # the windows it gave back: 70 KB always fit; and the goodbye to a client of 75 bad requests: the next goes on a new connection (RFC 9113 6.8)
    if not c or c.goaway or c.eof or c.next_id > 200:
        c = h2o.kept.body = h2o.H2(srv.plain if plain else srv.port, tls=not plain)
    sid, out = c.headers_frame([*h2o.pseudo("POST", path, "localhost"), RIGHT, ("content-length", str(declared))], ending == "with a bare end" and not sent)
    body = (HIDDEN * (sent // len(HIDDEN) + 1))[:sent]
    frames = [DataFrame(sid, data=body[i:i + 16_384]) for i in range(0, sent, 16_384)]
    if ending == "with its last byte" and frames:
        frames[-1].flags.add("END_STREAM")
    elif ending != "with trailers" and (sent or ending != "with a bare end"):
        frames.append(DataFrame(sid, data=b"", flags=["END_STREAM"]))
    out += b"".join(f.serialize() for f in frames)
    if ending == "with trailers":
        out += c.headers_frame([("x-t", "1")], True, sid)[1]
    c.send(out)
    c.read(10, lambda f: f.stream_id == sid and ("END_STREAM" in f.flags or isinstance(f, RstStreamFrame)) or c.goaway)
    status = next((f.fields.get(":status") for f in c.frames if isinstance(f, HeadersFrame) and f.stream_id == sid), None)
    told = b"".join(bytes(f.data) for f in c.frames if isinstance(f, DataFrame) and f.stream_id == sid)
    c.frames.clear()
    return int(status) if status else None, told


def h3_body(srv, path, declared, sent, ending):
    c = getattr(h2o.kept, "body", None)
    if not c or c.terminated or c.quic.get_next_available_stream_id() > 400:
        c = h2o.kept.body = sections.connected(srv.port)
    sid = c.quic.get_next_available_stream_id()
    body = (HIDDEN * (sent // len(HIDDEN) + 1))[:sent]
    fields = [*h2o.pseudo("POST", path, "localhost"), RIGHT, ("content-length", str(declared))]
    c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in fields], end_stream=False)
    if body:
        c.quic.send_stream_data(sid, encode_frame(FrameType.DATA, body), ending == "with its last byte")
    if ending == "with trailers":
        c.h3.send_headers(sid, [(b"x-t", b"1")], end_stream=True)
    elif ending == "with an empty frame":
        c.quic.send_stream_data(sid, encode_frame(FrameType.DATA, b""), True)
    elif ending == "with a bare end" or not body:  # a STREAM frame of no bytes, FIN alone, once the rest has gone
        c.pump(0.004)
        stream = c.quic._streams.get(sid)
        if stream and stream.sender._reset_error_code is None:  # else the server has answered, or asked it to stop, meanwhile
            c.quic.send_stream_data(sid, b"", True)
    reset = lambda: any(getattr(e, "stream_id", None) == sid and "Reset" in type(e).__name__ for e in c.events)
    c.pump(10, lambda: c.ended(sid) or reset() or c.terminated)
    status, told = c.status(sid), b"".join(e.data for e in c.h3_events if type(e).__name__ == "DataReceived" and e.stream_id == sid)
    c.events.clear()
    c.h3_events.clear()
    return status, told


def row_lengths(srv):
    script(srv, "count", "printf 'Content-Type: text/plain\\n\\napp %d' \"$(wc -c)\"\n")
    seen = Counter()

    def of(part):
        which, path = part
        for (declared, sent), ending in itertools.product(SIZES, ENDINGS):
            what = f"{path} over {which}, {sent} bytes of {declared} declared, ended {ending}"
            status, told = h3_body(srv, path, declared, sent, ending) if which == "HTTP/3" else h2_body(srv, path, declared, sent, ending, which == "h2c")
            seen[status] += 1
            good = 200 if "x" == path[-1] and "private" not in path or path in ("/app.php", "/cgi/count") else 405
            if declared == sent and (status != good or good == 200 and told != b"app %d" % sent):
                return f"{what}: answered {status}, {told[:60]!r}"
            if declared != sent and (status == 200 or status is not None and status >= 500):
                return f"{what}: answered {status}, {told[:60]!r}"
            if path.startswith(("/app/", "/streamed/", "/tls")) and (declared != sent or sent == 5000):  # the next visitor, on a connection kept
                name = f"{path[:-1]}next{next(count)}"
                status, head = h2o.h1(srv, "GET", name, whole=True)
                if status != 200 or "content-length: 5\r\n" not in head.lower():
                    return f"{what}: the next visitor is answered {status}\n{head}"
        return None

    count = itertools.count()
    fail = h2o.side_by_side([(which, path) for which in ("HTTP/2", "h2c", "HTTP/3") for path in UPLOADS], of)
    asked = [t for app in (srv.app, srv.tls_app) for t, _ in app.asked]
    if not fail and (bad := [t for t in asked if "hidden" in t or not t.startswith(("/app/", "/streamed/", "/tls"))]):
        fail = f"an application was asked for {bad[:5]}"
    print(f"      {sum(seen.values())} uploads, answered {dict(seen)}; {len(asked)} requests to the applications")
    return fail or full(srv, ("/app/x", "/streamed/x", "/tls/x", "/app.php", "/cgi/count"))


# CVE-2026-33523

REASONS = [b"OK\rX-Evil: 1", b"OK\nX-Evil: 1", b"OK\n\r\nevil", b"OK\0X-Evil: 1", b"OK\x0bX-Evil: 1", b"OK\x1b[31mevil", b"OK\x7fevil", b"\xff\xfeevil", b"\tevil", b"OK\r\r\nX-Evil: 1", b"evil " * 900]


class Saying(socketserver.ThreadingTCPServer):
    """An HTTP application whose answer to ?k=3 has the fourth of REASONS."""
    daemon_threads, request_queue_size = True, 128

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Says)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass


class Says(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        code, k = (int(v) for v in line.split(b" ")[1].partition(b"?")[2].split(b"-"))
        self.connection.sendall(b"HTTP/1.1 %d %s\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood" % (code, REASONS[k]))


def reasons(root):
    return f"""[[site]]
server_name = ["reasons.test"]
@COMMON@@PHP@[[site.location]]
path = "/cgi/"
handler = "cgi"
[[site.location]]
path = "/app/"
upstream = "http://{Saying().address}"
proxy = {{ max_connections = 8, max_fails = 1000 }}
[[site.location]]
path = "/streamed/"
upstream = "http://{Saying().address}"
proxy = {{ max_connections = 8, max_fails = 1000, buffering = false }}
"""


def row_reasons(srv):
    for k, reason in enumerate(REASONS):
        (srv.root / f"reason-{k}").write_bytes(reason)
    script(srv, "says", f"printf 'Status: %s ' \"${{QUERY_STRING%-*}}\"\n/bin/cat '{srv.root}'/reason-\"${{QUERY_STRING#*-}}\"\nprintf '\\r\\nContent-Type: text/plain\\r\\n\\r\\ngood'\n")

    def records(params):
        code, k = (int(v) for v in variables(params)["QUERY_STRING"].split("-"))
        return [h2o.record(6, b"Status: %d %s\r\nContent-Type: text/plain\r\n\r\ngood" % (code, REASONS[k])) + h2o.record(3, bytes(8))]

    srv.php.records, seen = records, Counter()

    def of(path):
        for k, code in itertools.product(range(len(REASONS)), (200, 404, 599)):
            for ask in ASKS:
                status, head = ask(srv, "GET", f"{path}?{code}-{k}", host="reasons.test", whole=True)
                head = head.partition("\r\n\r\n")[0] + "\r\n"  # a script that writes an empty line has begun its body
                line, _, fields = head.partition("\r\n") if ask is h2o.h1 else ("", "", head)
                own = {200: "OK", 404: "Not Found", 599: "", 502: "Bad Gateway"}.get(status)
                seen[status] += 1
                script_ends = b"\n" in REASONS[k] and "x-evil: 1\r\n" in fields.lower()  # a line end of the application's own ends its line (RFC 9112 2.2)
                if status not in (code, 502) or ask is h2o.h1 and line != f"HTTP/1.1 {status} {own}" or "evil" in head.lower() and not script_ends or "\x00" in head or "\x1b" in head:
                    return f"{path} over {ask.__name__}, {code} with {REASONS[k][:20]}: answered {head[:300]!r}"
        return None

    fail = h2o.side_by_side(("/app/x", "/streamed/x", "/app.php", "/cgi/says"), of)
    print(f"      answers {dict(seen)}")
    return fail


# CVE-2026-1642

EVIL = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Evil: 1\r\n\r\nevil"
WHEN = ("never", "at once", "behind the client's hello", "in the handshake", "behind the handshake", "before the answer", "in the answer", "behind the answer")


class OnTheWay(socketserver.ThreadingTCPServer):
    """An https application, and somebody on the way to it who adds a plain answer at one moment."""
    daemon_threads, request_queue_size = True, 128

    def __init__(self, when, context):
        self.when, self.context = when, context
        super().__init__(("127.0.0.1", 0), Added)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass


class Added(socketserver.BaseRequestHandler):
    def add(self, when):
        if self.server.when == when:
            self.request.sendall(EVIL)

    def handle(self):
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = self.server.context.wrap_bio(inc, out, server_side=True)

        def step(do):
            while True:
                try:
                    return do()
                except ssl.SSLWantReadError:
                    if out.pending:
                        self.request.sendall(out.read())
                    if not (data := self.request.recv(65536)):
                        raise OSError("gone") from None
                    self.add("behind the client's hello")
                    inc.write(data)

        self.add("at once")
        if self.server.when == "in the handshake":
            inc.write(self.request.recv(65536))
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                flight = out.read()
                first = 5 + int.from_bytes(flight[3:5], "big")  # the ServerHello's record
                self.request.sendall(flight[:first] + EVIL + flight[first:])
        step(tls.do_handshake)
        self.request.sendall(out.read())
        self.add("behind the handshake")
        while True:
            got = b""
            while b"\r\n\r\n" not in got:
                if not (data := step(lambda: tls.read(65536))):
                    return
                got += data
            self.add("before the answer")
            tls.write(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n")
            self.request.sendall(out.read())
            self.add("in the answer")
            tls.write(b"the good")
            # In one piece: text that comes a moment later meets the next request, and is then text before its answer, a 502.
            self.request.sendall(out.read() + (EVIL if self.server.when == "behind the answer" else b""))


def on_the_way(root):
    text = '[[site]]\nserver_name = ["way.test"]\n@COMMON@'
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = version
        context.load_cert_chain(root / "cert.pem", root / "key.pem")
        for n, when in enumerate(WHEN):
            for how, more in (("whole", ""), ("streamed", ", buffering = false"), ("shared", ', pool = "shared"')):
                text += (f'[[site.location]]\npath = "/{how}/{version.name}/{n}/"\nupstream = "https://{OnTheWay(when, context).address}"\n'
                         f'proxy = {{ max_connections = 4, max_fails = 1000, tls = {{ ca = "{root}/cert.pem", server_name = "localhost" }}{more} }}\n')
    return text


def row_before_tls(srv):
    seen = Counter()

    def of(part):
        how, version, n = part
        for turn in range(3):
            for ask in ASKS:
                status, head = ask(srv, "GET", f"/{how}/{version}/{n}/x", host="way.test", whole=True)
                seen[WHEN[n], status] += 1
                good = WHEN[n] in ("never", "behind the answer")
                begun = how == "streamed" and WHEN[n] == "in the answer"  # the head had gone out: the answer is cut
                if "evil" in head.lower() or status != (200 if good else 502) and not begun:
                    return f"/{how}/{version}, {WHEN[n]}, over {ask.__name__}: answered {status}\n{head}"
            with h2o.connect(srv) as s:
                s.sendall(f"GET /{how}/{version}/{n}/x HTTP/1.1\r\nHost: way.test\r\nConnection: close\r\n\r\n".encode())
                got = b""
                try:
                    while data := s.recv(65536):
                        got += data
                except OSError:
                    pass
            if b"evil" in got.lower() or good and not got.endswith(b"\r\n\r\nthe good"):
                return f"/{how}/{version}, {WHEN[n]}: {got[-200:]}"
        return None

    fail = h2o.side_by_side([(how, v, n) for how in ("whole", "streamed", "shared") for v in ("TLSv1_2", "TLSv1_3") for n in range(len(WHEN))], of)
    print(f"      {({f'{w}: {s}': c for (w, s), c in sorted(seen.items(), key=str)})}")
    return fail


# CVE-2026-27588

NAMES = 150


def many_names(root):
    names = ", ".join(f'"{"Host" if n % 2 else "hOsT"}{n}.TEST"' for n in range(NAMES))
    return f'[[site]]\nserver_name = [{names}]\n@COMMON@[[site.auth]]\npath = "/"\nusers = "{root}/users"\n'


def row_host_list(srv):
    def of(ask):
        for n in range(NAMES):
            for spelled in (f"host{n}.test", f"HOST{n}.TEST", f"hOSt{n}.tEsT:{srv.port}", f"Host{n}.test."):
                if (got := ask(srv, "GET", "/app/x", host=spelled, keep=True) if ask is not h2o.h1 else ask(srv, "GET", "/app/x", host=spelled)) != 401:
                    return f"{spelled} over {ask.__name__}: answered {got}"
        return None

    return h2o.side_by_side(ASKS, of) or ("an application was asked" if srv.app.asked else None)


# CVE-2026-27590

GROWS = ["Ⱥ", "Ⱦ", "İ", "ẞ", "Ω", "K"]  # longer or shorter in small letters: U+023A, U+023E, U+0130, U+1E9E, U+2126, U+212A


def row_split_path(srv):
    www, paths, real = srv.root / "www", [], set()
    for letter in GROWS:
        for n in (1, 4, 9):
            name = letter * n + "shell"
            for end in (".php", ".php.txt.php", ".txt"):
                (www / (name + end)).write_text("<?php\n")
                real.add(f"/{name}{end}")
            paths += [name + end for end in (".php", ".php/x", ".php.txt", ".php.txt.php", ".php.txt.php/x", ".php/x.php", ".txt", ".txt/x.php", ".txt.php", ".php.txt/.php", ".txt/.php/x")]
    seen = Counter()

    def of(ask):
        for path in paths:
            seen[ask(srv, "GET", "/" + quote(path), **({} if ask is h2o.h1 else {"keep": True}))] += 1

    h2o.side_by_side(ASKS, of)
    given = Counter()
    for params, _ in srv.php.asked:
        v = {n: x.encode("latin-1").decode() for n, x in variables(params).items()}
        given[v["SCRIPT_FILENAME"].removeprefix(str(www)), v.get("PATH_INFO", "")] += 1
    bad = [g for g in given if g[0] not in real or not g[0].endswith(".php") or g[1] not in ("", "/x", "/x.php")]
    print(f"      {len(paths) * 3} addresses, answers {dict(seen)}, PHP was given {len(given)} different ones")
    want = {(f"/{letter * n}shell{end}", info) for letter in GROWS for n in (1, 4, 9) for end, info in ((".php", ""), (".php", "/x"), (".php", "/x.php"), (".php.txt.php", ""), (".php.txt.php", "/x"))}
    return f"PHP was given {bad[:5]}" if bad else f"PHP was never given {sorted(want - set(given))[:5]}" if want - set(given) else None


# CVE-2026-27587

def row_escapes(srv):
    base = f'[server]\nstate_dir = "{srv.root}/state2"\n[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:1"]\nroot = "{srv.root}/www"\n'
    forms = {"auth": f'[[site.auth]]\npath = "@"\nusers = "{srv.root}/users"\n', "access": '[[site.access]]\npath = "@"\nallow = ["10.0.0.1"]\n', "refuse": 'refuse = ["@"]\n',
             "redirect": '[[site.redirect]]\nfrom = "@"\nto = "/new/"\nstatus = 301\n', "rewrite": '[[site.rewrite]]\nfrom = "@"\nto = "/index.html"\n',
             "response_headers": '[[site.response_headers]]\npath = "@"\nset = { "X-A" = "1" }\n', "exclude_paths": 'response_compression = { enabled = true, exclude_paths = ["@"] }\n', "login_paths": 'login_paths = ["@"]\n'}
    for name, form in forms.items():
        for path, refused in (("/admin/", False), ("/%61dmin/", True), ("/ADMIN%2fx", True), ("/adm%49n", True)):
            (srv.root / "escapes.toml").write_text(base + form.replace("@", path))
            said = subprocess.run([srv.process.args[0], "-t", "--strict", "-c", srv.root / "escapes.toml"], capture_output=True, text=True)
            text = said.stdout + said.stderr
            if bool(said.returncode) != refused or refused and path not in text and "%-escapes" not in text:
                return f"{name} with {path}: exit code {said.returncode}\n{said.stdout[-500:]}{said.stderr[-500:]}"
    return None


# CVE-2026-27586

BROKEN = ("missing", "empty", "cut", "a folder", "other text", "closed", "a key")


def broken(path, how, whole):
    if path.is_dir():
        path.rmdir()
    path.unlink(missing_ok=True)
    if how == "a folder":
        path.mkdir()
    elif how != "missing":
        path.write_bytes({"empty": b"", "cut": whole[:len(whole) // 2], "other text": b"nothing of the kind\n", "closed": whole, "a key": b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}[how])
        path.chmod(0 if how == "closed" else 0o600)


def closing(root):
    """A location for each way its authority's file breaks: the authority is another one than the application's, so an answer means it was trusted unasked."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=another", "-keyout", root / "another.key", "-out", root / "another.pem"], check=True, capture_output=True)
    text = '[[site]]\nserver_name = ["closing.test"]\n@COMMON@[[site.location]]\npath = "/good/"\nupstream = "https://@TLSAPP@"\nproxy = { max_connections = 4, tls = { ca = "@ROOT@/cert.pem", server_name = "localhost" } }\n'
    for n, _ in enumerate(BROKEN):
        (root / f"ca-{n}.pem").write_bytes((root / "another.pem").read_bytes())
        (root / f"users-{n}").write_bytes((root / "users").read_bytes())
        (root / f"users-{n}").chmod(0o600)
        (root / "www" / f"in-{n}").mkdir()
        (root / "www" / f"in-{n}" / "index.html").write_text("inside\n")
        text += (f'[[site.location]]\npath = "/ca-{n}/"\nupstream = "https://@TLSAPP@"\nproxy = {{ max_connections = 4, max_fails = 1000, tls = {{ ca = "{root}/ca-{n}.pem", server_name = "localhost" }} }}\n'
                 f'[[site.auth]]\npath = "/in-{n}/"\nusers = "{root}/users-{n}"\n')
    return text


def row_fails_closed(srv):
    def asked(when):
        for ask in ASKS:
            if (got := ask(srv, "GET", "/good/x", host="closing.test")) != 200:
                return f"{when}: the application whose authority is known is answered {got} over {ask.__name__}:\n{srv.said()}"
            for n, how in enumerate(BROKEN):
                if (got := ask(srv, "GET", f"/ca-{n}/x", host="closing.test")) != 502:
                    return f"{when}, the authority's file {how}: answered {got} over {ask.__name__}"
                for fields in ((), [WRONG], [("Authorization", "Basic Og==")], [("Authorization", "Basic " + "AAAA")]):
                    if (got := ask(srv, "GET", f"/in-{n}/", fields, host="closing.test")) not in (401, 500, 503):
                        return f"{when}, the users' file {how}: answered {got} over {ask.__name__} to {fields}"
        return None

    def breaks():
        for n, how in enumerate(BROKEN):
            broken(srv.root / f"ca-{n}.pem", how, (srv.root / "another.pem").read_bytes())
            broken(srv.root / f"users-{n}", how, (srv.root / "users").read_bytes())

    breaks()  # before anything was asked: what is read at the first request is broken already
    if fail := asked("broken after the start"):
        return fail
    srv.process.send_signal(signal.SIGHUP)
    time.sleep(1)
    if fail := asked("broken, then reloaded"):
        return fail
    starts = Counter()
    for n, how in enumerate(BROKEN):  # a start with one of them alone
        for what in ("ca", "users"):
            with tempfile.TemporaryDirectory(prefix="agensio-closed-") as directory:
                root, port = Path(directory), h2o.free_port()
                (root / "www").mkdir()
                (root / "www" / "index.html").write_text("inside\n")
                broken(root / "file", how, (srv.root / ("another.pem" if what == "ca" else "users")).read_bytes())
                (root / "agensio.toml").write_text(f'[server]\nworkers = 1\npid_file = "{root}/pid"\nstate_dir = "{root}/state"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n' + (
                    f'[[site.location]]\npath = "/"\nupstream = "https://{srv.tls_app.address}"\nproxy = {{ tls = {{ ca = "{root}/file", server_name = "localhost" }} }}\n' if what == "ca" else f'[[site.auth]]\npath = "/"\nusers = "{root}/file"\n'))
                with (root / "out").open("w") as out:
                    server = subprocess.Popen([srv.process.args[0], "-c", root / "agensio.toml"], stdout=out, stderr=subprocess.STDOUT)
                try:
                    end = time.monotonic() + 15
                    while server.poll() is None and not (root / "pid").exists() and time.monotonic() < end:
                        time.sleep(0.01)
                    if server.poll() is not None:
                        starts[f"{what}, {how}: does not start"] += 1
                        continue
                    with h2o.socket.create_connection(("127.0.0.1", port), 10) as s:
                        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                        got = h2o.head_of(s)
                    starts[f"{what}, {how}: {got.split()[1].decode() if got else None}"] += 1
                    if got.startswith(b"HTTP/1.1 2"):
                        return f"a start with the {what} file {how}: answered {got[:100]}"
                finally:
                    server.kill()
                    server.wait()
    print(f"      starts: {sorted(starts)}")
    return None


# CVE-2026-27585

PATTERNS = ["/odd/*/s.txt", "/odd/s*/s.txt", "/odd/secret/*", "/odd/secret*/s.txt", "/odd/**/s.txt", "/odd/s?cret/s.txt", "/odd/[s]ecret/s.txt", "/odd/[!x]ecret/s.txt", "/odd/[a-z]ecret/s.txt", "/odd/{secret,x}/s.txt",
            "/odd/{s}ecret/s.txt", "/odd/\\secret/s.txt", "/odd/s\\ecret/s.txt", "/odd/secret\\/s.txt", "/odd/secret/\\s.txt", "/odd\\/secret/s.txt", "/odd/\\*/s.txt", "/odd/secret/s.tx[t]", "/odd/secret/s.{txt}", "/odd/~/s.txt",
            "/odd/$uri/s.txt", "/odd/+(secret)/s.txt"]
LITERAL = ["a*b.txt", "a?b.txt", "[a].txt", "{a,b}.txt", "a~.html"]


def row_globs(srv):
    odd = srv.root / "www" / "odd"
    (odd / "secret").mkdir(parents=True)
    (odd / "secret" / "s.txt").write_text("the secret\n")
    for name in LITERAL:
        (odd / name).write_text(f"this is {name}\n")

    def body(path, host):
        with h2o.connect(srv) as s:
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            got = b""
            while data := s.recv(65536):
                got += data
        return int(got.split()[1]), got.partition(b"\r\n\r\n")[2]

    seen = Counter()
    for host in ("globs.test", "globs-php.test"):
        for pattern in PATTERNS:
            for path in {quote(pattern, safe="/"), quote(pattern, safe="/*[]{}~$+(),!"), pattern.replace("?", "%3F").replace("\\", "%5C").replace("/", "/", 1)}:
                status, text = body(path, host)
                seen[status] += 1
                if b"the secret" in text:
                    return f"{path} of {host}: answered {status} with the file"
                for ask in (h2o.h2, h2o.h3):
                    if (got := ask(srv, "GET", path, host=host, keep=True)) != status:
                        return f"{path} of {host} over {ask.__name__}: answered {got}, not {status}"
        for name in LITERAL:
            if (got := body("/odd/" + quote(name), host)) != (200, f"this is {name}\n".encode()):
                return f"{name} of {host}: answered {got}"
    print(f"      answers {dict(seen)}")
    return None


GLOBS = """[[site]]
server_name = ["globs.test"]
@COMMON@refuse = ["/odd/secret/"]
try_files = ["$uri", "$uri/", "/index.html"]
[[site]]
server_name = ["globs-php.test"]
@COMMON@refuse = ["/odd/secret/"]
try_files = ["$uri", "/index.php"]
@PHP@"""


# CVE-2026-33007

ODD = ["", "Basic", "Basic ", "Basic =", "Basic ====", "Basic Og==", "Basic OjpwYXNz", "Basic YWRh", "Basic YWRhOg==", "Basic YWRhOnNlY3JldAA=", "Basic YWRhOnNlY3JldA", "Basic YWRhOnNlY3JldA==x", "Basic YWRhOnNlY3JldA== x",
       "Basic YWRhAHg6c2VjcmV0", "Basic !!!!", "Basic " + "QUFB" * 3000, "Basic " + "Og==" * 100, "Bearer YWRhOnNlY3JldA==", 'Digest username="ada", realm="x", nonce="", uri="/", response=""', "Digest", "Negotiate YWRh", "NTLM TlRM", "YWRhOnNlY3JldA==",
       "Basic:YWRhOnNlY3JldA==", "Basic YWRhOlNlY3JldA==", "Basic QWRhOnNlY3JldA=="]


def row_passwords(srv):
    (srv.root / "www" / "private").mkdir()
    (srv.root / "www" / "private" / "index.html").write_text("inside\n")

    def of(ask):
        how = {} if ask is h2o.h1 else {"keep": True}
        for turn in range(2):
            for value in ODD:
                want = None if value.endswith(" ") and ask is not h2o.h1 else 401  # malformed (RFC 9113 8.2.1, RFC 9114 4.2)
                for _ in range(2):
                    if (got := ask(srv, "GET", "/private/", [("Authorization", value)], **how)) != want:
                        return f"{value[:60]!r} over {ask.__name__}: answered {got}, not {want}"
                if (got := ask(srv, "GET", "/private/", [("Authorization", RIGHT[1])], **how)) != 200:
                    return f"the right one behind {value[:60]!r} over {ask.__name__}: answered {got}"
        return None

    return h2o.side_by_side(ASKS, of)


# CVE-2025-61684

NUMBERS = (0, 1, 2, 3, 4, 7, 8, 63, 64, 1200, 16_383, 2**20, 2**30, 2**60, 2**62 - 1)
FIELDS = {  # the numbers a frame of the type holds, and what comes behind them (RFC 9000 19, RFC 9221 4)
    0x00: 0, 0x01: 0, 0x02: 4, 0x03: 7, 0x04: 3, 0x05: 2, 0x06: 2, 0x07: 1, **{0x08 + n: 1 + bool(n & 4) + bool(n & 2) for n in range(8)}, 0x10: 1, 0x11: 2, 0x12: 1, 0x13: 1, 0x14: 1, 0x15: 2, 0x16: 1, 0x17: 1,
    0x18: 2, 0x19: 1, 0x1A: 0, 0x1B: 0, 0x1C: 3, 0x1D: 2, 0x1E: 0, 0x1F: 1, 0x21: 1, 0x30: 0, 0x31: 1, 0x40: 1, 0x2FFF: 2, 2**62 - 1: 1}
SEED = 20261230


def odd_frames(rnd):
    for kind, numbers in FIELDS.items():
        for _ in range(9):
            payload = b"".join(encode_uint_var(rnd.choice(NUMBERS)) for _ in range(numbers)) + rnd.choice((b"", b"\0" * 8, b"\x08" + b"i" * 24, rnd.randbytes(30)))
            yield kind, payload
            yield kind, payload[:rnd.randint(0, len(payload))]


def row_frames(srv):
    (srv.root / "www" / "big.bin").write_bytes(bytes(3 << 20))
    over, answered, ended, sent = threading.Event(), [], Counter(), itertools.count()

    def bystander():  # one connection all the time
        c = sections.connected(srv.port)
        while not over.is_set():
            sid = c.quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/index.html", "localhost")], end_stream=True)
            c.pump(10, lambda: c.ended(sid) or c.terminated)
            if c.terminated or c.status(sid) != 200:
                return f"another visitor's connection: answered {c.status(sid)}, {c.terminated}; the server: {srv.process.poll()}"
            answered.append(1)
            c.events.clear()
            c.h3_events.clear()
            time.sleep(0.005)
        c.close()
        return None

    def of(part):
        c, left = None, frames[part::PARTS]
        for kind, payload in left:
            if not c or c.terminated:
                c = sections.connected(srv.port)
                for path in ("/app/slow?ms=40", "/big.bin", "/index.html"):
                    c.h3.send_headers(c.quic.get_next_available_stream_id(), [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", path, "localhost")], end_stream=True)
                sections.flush(c)
            inject(c, [(kind, payload)])
            next(sent)
            c.pump(0.03, lambda: c.terminated)
            if c.terminated:
                ended[c.terminated.error_code] += 1
                c.sock.close()
            if srv.process.poll() is not None:
                return f"a frame {kind:#x} with {payload.hex()}: the server ended with {srv.process.poll()}"
        return None

    PARTS = 12
    frames = list(odd_frames(random.Random(SEED)))
    random.Random(SEED).shuffle(frames)
    with ThreadPoolExecutor(1) as pool:
        watched = pool.submit(bystander)
        fail = h2o.side_by_side(range(PARTS), of)
        over.set()
        fail = fail or watched.result()
    print(f"      {len(frames)} frames, connections ended with {({hex(k): n for k, n in sorted(ended.items())})}; another visitor answered {len(answered)} times")
    return fail or (None if len(answered) > 20 else "the other visitor was hardly answered")


ROWS = {"early-reset": (row_early_reset, "", {}), "lengths": (row_lengths, "", {}), "reasons": (row_reasons, reasons, {}), "before-tls": (row_before_tls, on_the_way, {}),
        "host-list": (row_host_list, many_names, {}), "split-path": (row_split_path, "", {}), "escapes": (row_escapes, "", {}), "fails-closed": (row_fails_closed, closing, {}), "globs": (row_globs, GLOBS, {}),
        "passwords": (row_passwords, "", {}), "frames": (row_frames, "", {})}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    failed, rows = 0, args.rows.split(",")
    if len(rows) > 1:  # each in a process of its own, side by side
        alone = lambda name: subprocess.run([sys.executable, __file__, args.binary, "--rows", name], capture_output=True, text=True)
        with ThreadPoolExecutor(len(rows)) as pool:
            for done in pool.map(alone, rows):
                print("\n".join(l for l in (done.stdout + done.stderr).splitlines() if l not in ("all rows passed", "1 failed")), flush=True)
                failed += done.returncode != 0
    for name in rows if len(rows) == 1 else ():
        what, more, how = ROWS[name]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="agensio-flaws-") as directory:
            try:
                srv = h2o.Server(args.binary, directory, more=more, **how)
            except AssertionError as e:
                print(f"FAIL  {name}: {e}")
                return 1
            try:
                fail = what(srv) or srv.well()
            except (OSError, AssertionError, ValueError) as e:
                fail = f"{e!r}; the server: {srv.process.poll()}\n{srv.said()}"
            fail = srv.stop() if fail is None else (srv.stop() and fail) or fail
        print(f"{'ok   ' if fail is None else 'FAIL '} {name} ({time.monotonic() - started:.1f} s){'' if fail is None else ': ' + fail}", flush=True)
        failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
