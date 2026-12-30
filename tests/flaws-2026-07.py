#!/usr/bin/env python3
"""The requests behind the vulnerabilities HAProxy, nginx, Caddy, h2o and Apache published in June and July 2026, asked of agensio: one row
each, named by its number (docs/known-vulnerabilities.md, where every row here is a check). Each holds that the server lives and
says nothing of a sanitizer, and that a file and an application are answered afterwards over every protocol.

- CVE-2026-49975 (the "HTTP/2 bomb"): requests of a few bytes that name one long cookie of the HPACK table again and again, on every
  stream a connection may open, their answers held by windows of nothing, over HTTP/2 and HTTP/3: what a request may hold is
  max_header_size, one that asks for more is 431, and every stream held still is ended after idle_timeout, or its connection.
- CVE-2026-55203 (a FastCGI record's length that wraps): answers in records of 0 to 65,535 bytes with 0 to 255 bytes of padding, body
  and padding both looking like records: the visitor is given every byte of the body and none of the padding.
- CVE-2026-26081 (a QUIC token shorter than it says): a Retry token of the server's own cut at every length and changed at every
  place, and Initial packets whose token's length is any number: refused or dropped.
- CVE-2026-26080 (a number cut at a packet's end read for ever): every frame of QUIC cut at every place, and its type too: the
  connection is closed with an error at once, or the frame was whole.
- CVE-2026-55204 (an entry put into a field table that has no room for it): requests of random fields of up to 8,000 bytes, new ones and
  ones of the table, whose table grows and shrinks between them, over HTTP/2 and HTTP/3: the application is given exactly those.
- CVE-2026-42533, CVE-2026-60005 (what a pattern caught changed or never written before it is used): addresses of 0 to 12,000 bytes under rewrite
  rules whose groups may catch nothing, with patterns of other rules asked between: each group is what Python's `re` says of it.
- GHSA-6365-7ppr-5r92 (a request sent on another application's connection): nine locations and seven applications, two of them one address
  over TLS under two names, each kind of pool, four workers, applications that close when they like: each request reaches its own.
- CVE-2026-77281 (an address's text taken for a variable; hidden names in capitals): addresses that spell variables and groups, through
  rewrite rules, redirects and fields for the application: passed on as text; `.GIT` and a refused `SECRETS` on the disk: 404 in any spelling.
- CVE-2026-55213 (a stack smaller than a field): instructions and fields of 100 KB to 4 MB over HTTP/3, every thread with a stack of 256 KB.
- CVE-2026-44631 (a group's name with bytes above 127): 350 such names in patterns and what refers to them: refused with a reason, or taken.

usage: python3 tests/flaws-2026-07.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import http.server
import importlib.util
import os
from pathlib import Path
import random
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote, unquote

from hyperframe.frame import GoAwayFrame, HeadersFrame, RstStreamFrame, SettingsFrame, WindowUpdateFrame

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server, its applications and its clients
spec = importlib.util.spec_from_file_location("attacks", Path(__file__).resolve().parent / "h3-attacks.py")
attacks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(attacks)
prefixed, encode_frame, FrameType, credit, varint = h2o.sections.prefixed, h2o.sections.encode_frame, h2o.sections.FrameType, h2o.sections.credit, attacks.varint

IDLE = 3  # the bomb's idle_timeout


def cpu(srv):
    """Seconds of processor the server has used."""
    f = Path(f"/proc/{srv.process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


def inject(c, frames):
    """Frames as they are given, behind a PING in one packet."""
    c.send_all = lambda: h2o.sections.flush(c)
    attacks.Client.inject(c, frames)


# CVE-2026-49975

STREAMS = 128  # what a connection may have open at a time


def bomb_h2(srv, size, times, connections):
    """Connections whose every stream names a cookie of `size` bytes `times` times and whose answers may not be sent."""
    made = []
    for _ in range(connections):
        c = h2o.H2(srv.port)
        c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 0}).serialize())
        out, first = b"", True
        for _ in range(STREAMS):
            # :method GET, :scheme https (RFC 7541 appendix A), :path and :authority without indexing, the cookie
            block = b"\x82\x87\x04\x06/large\x01\x09localhost"
            block += b"\x60" + prefixed(size, 7, 0) + b"c" * size + b"\xbe" * (times - 1) if first else b"\xbe" * times
            sid, c.next_id, first = c.next_id, c.next_id + 2, False
            out += HeadersFrame(sid, data=block, flags=["END_HEADERS", "END_STREAM"]).serialize()
        c.send(out)
        c.barrier()
        made.append((c, len(out)))
    return made


def bomb_h3(srv, size, times, connections):
    made = []
    for _ in range(connections):
        c = credit.Client(srv.port)
        c.quic._local_max_stream_data_bidi_local = 0  # nothing of an answer may come
        c.quic._write_stream_limits = lambda *a, **k: None  # aioquic lets nothing more come of its own
        c.h3._encoder = c.encoder = h2o.sections.Encoder()
        assert c.connect(), "no HTTP/3 handshake"
        # The table's capacity, and one entry: cookie (static name 5), RFC 9204 4.3.1, 4.3.2
        c.quic.send_stream_data(c.h3._local_encoder_stream_id, prefixed(4096, 5, 0x20) + prefixed(5, 6, 0xC0) + prefixed(size, 7, 0) + b"c" * size)
        c.pump(0.1)
        section = b"\x02\x00\xd1\xd7\x51\x06/large\x50\x09localhost" + b"\x80" * times
        for _ in range(STREAMS):
            c.quic.send_stream_data(c.quic.get_next_available_stream_id(), encode_frame(FrameType.HEADERS, section), True)
        c.pump(0.3)
        made.append((c, size + STREAMS * len(section)))
    return made


def row_bomb(srv):
    (srv.root / "www" / "large").write_bytes(bytes(100_000))
    os.utime(srv.root / "www" / "large", (1, 1))  # one just written is read for each request (file_settled)
    for name, bomb in (("h2", bomb_h2), ("h3", bomb_h3)):
        for size, times, taken in ((4000, 4, True), (4000, 5, False), (4000, 4000, False), (0, 400, True), (0, 2700, False), (1, 2300, False)):
            before = h2o.memory(srv)
            made = bomb(srv, size, times, 10)
            grown = h2o.memory(srv) - before
            for c, sent in made:
                refused = c.terminated is not None if name == "h3" else bool(c.goaway)
                if refused is taken:
                    return f"{name}: a cookie of {size} bytes named {times} times on {STREAMS} streams: {'refused' if refused else 'taken'}"
            if grown > 90 and not h2o.SHADOWED:  # 128 requests of 16 KB, their cookies joined beside them, and their streams: at most 6.5 MB a connection
                return f"{name}: a cookie of {size} bytes named {times} times: {grown} MB held by 10 connections that sent {sum(n for _, n in made) // 1000} KB"
            for c, _ in made:
                c.sock.close()
        # Held on purpose: two of the streams are given one byte of window twice a second, the others nothing.
        c, _ = bomb(srv, 4000, 4, 1)[0]
        ends, end = {}, time.monotonic() + IDLE + 6
        while len(ends) < STREAMS and time.monotonic() < end:
            if name == "h2":
                c.send(b"".join(WindowUpdateFrame(sid, window_increment=1).serialize() for sid in range(1, 5, 2) if sid not in c.resets))
                c.read(0.5)
                ends = c.resets
            else:
                let = 2 * IDLE + 14 - int(2 * (end - time.monotonic()))
                for sid in {0, 4} & c.quic._streams.keys():
                    c.quic._streams[sid].max_stream_data_local = let
                inject(c, [(0x11, varint(sid) + varint(let)) for sid in (0, 4)])
                c.pump(0.5)
                ends = {e.stream_id: 1 for e in c.events if type(e).__name__ == "StreamReset"}
            if c.terminated if name == "h3" else c.goaway:
                return f"{name}: held streams: the connection closed: {c.terminated if name == 'h3' else c.goaway}"
        c.sock.close()
        if len(ends) < STREAMS:
            return f"{name}: {STREAMS - len(ends)} of {STREAMS} streams still open {IDLE + 6} s after their answers were held back"
    return None


# CVE-2026-55203

END = struct.pack(">BBHHBB", 1, 3, 1, 8, 0, 0) + bytes(8)  # a FastCGI END_REQUEST record: the answer is whole
FAKE = END + struct.pack(">BBHHBB", 1, 6, 1, 3, 1, 0) + b"abc\0"  # what the padding and the bodies are made of
BODIES = {}  # by number: the records' content sizes and padding sizes, and the body


def script_records(params):
    pieces, body = BODIES[int(re.search(rb"/app\.php/(\d+)", params)[1])]
    out, at = bytearray(), 0
    whole = b"Content-Type: application/octet-stream\r\n\r\n" + body
    for size, padding in pieces:
        content = whole[at:at + size]
        at += size
        out += struct.pack(">BBHHBB", 1, 6, 1, len(content), padding, 0) + content + (FAKE * 13)[:padding]
        if len(out) % 3 == 0:  # and a line of the script's on its error output, between them
            out += struct.pack(">BBHHBB", 1, 7, 1, 4, padding, 0) + b"note" + (FAKE * 13)[:padding]
    assert at >= len(whole)
    out += END
    cut = random.Random(len(out)).choice((1 << 20, 65536 + 8, 65535, 4099))
    return [bytes(out[i:i + cut]) for i in range(0, len(out), cut)]


def row_records(srv):
    rnd = random.Random(55203)
    sizes = (1, 7, 8, 9, 255, 8183, 8192, 16383, 16384, 32768, 65280, 65281, 65282, 65527, 65528, 65534, 65535)
    plans = [[(size, padding)] * 3 for size in sizes for padding in (0, 1, 7, 8, 9, 254, 255)]
    plans += [[(rnd.choice(sizes), rnd.randrange(256)) for _ in range(rnd.randrange(2, 12))] for _ in range(80)]
    for i, plan in enumerate(plans):
        plan.insert(0, (100, 3))  # the head, whole
        room = sum(size for size, _ in plan) - 42
        BODIES[i] = plan, (FAKE * (room // len(FAKE) + 1))[rnd.randrange(8):][:room - 8]
    srv.php.records = script_records
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    def some(part):
        for host in ("localhost", "streamed.test"):
            c = http.client.HTTPSConnection("127.0.0.1", srv.port, context=ctx, timeout=20)
            for i in part:
                c.request("GET", f"/app.php/{i}", headers={"Host": host})
                answer = c.getresponse()
                got = answer.read()
                if answer.status != 200 or got != BODIES[i][1]:
                    at = next((n for n, (a, b) in enumerate(zip(got, BODIES[i][1])) if a != b), min(len(got), len(BODIES[i][1])))
                    return f"{host}: records of {BODIES[i][0][:6]}: {answer.status}, {len(got)} bytes, not {len(BODIES[i][1])}; the first other one at {at}"
            c.close()
        return None

    fail = h2o.side_by_side([range(n, len(plans), 4) for n in range(4)], some)
    srv.php.records = None
    return fail


STREAMED = """[[site]]
server_name = ["streamed.test"]
@COMMON@[[site.location]]
path = ".php"
match = "suffix"
handler = "fastcgi"
fastcgi = { socket = "@SCRIPT@", max_connections = 4, buffering = false }
"""


# CVE-2026-26081

def initial(token, dcid=None):
    """A client's first datagram, with this token."""
    cfg = h2o.sections.credit.QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="localhost")
    quic = h2o.sections.credit.QuicConnection(configuration=cfg)
    quic._peer_token = token
    if dcid:
        quic._peer_cid.cid = dcid
    quic.connect(("127.0.0.1", 1), time.monotonic())
    return quic, quic.datagrams_to_send(time.monotonic())[0][0]


def said_to(sock, server, quic, datagram):
    """What one Initial is answered: "retry", a close's code, "went on", or None for nothing."""
    sock.sendto(datagram, server)
    try:
        data = sock.recv(65536)
    except TimeoutError:
        return None
    if data[0] & 0xF0 == 0xF0:
        return "retry"
    quic.receive_datagram(data, server, time.monotonic())
    return quic._close_event.error_code if quic._close_event else "went on"


def row_tokens(srv):
    server = ("127.0.0.1", srv.port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        quic, datagram = initial(b"")
        if (got := said_to(sock, server, quic, datagram)) != "retry":
            return f"no token: {got}, not a Retry"
        sock.sendto(datagram, server)
        quic.receive_datagram(sock.recv(65536), server, time.monotonic())
        token, dcid = quic._peer_token, quic._peer_cid.cid
        tried = [(token[:n], f"its first {n} bytes") for n in range(1, len(token))]
        tried += [(token[n:], f"without its first {n}") for n in range(1, len(token))]
        tried += [(token[:n] + bytes([token[n] ^ 1]) + token[n + 1:], f"byte {n} changed") for n in range(len(token))]
        tried += [(token + bytes(n), f"{n} bytes behind it") for n in (1, 2, 11, 12, 13, 28, 100, 900)]
        tried += [(os.urandom(n), f"{n} random bytes") for n in (1, 8, 27, 28, 29, 36, 37, 57, 58, 1000)]
        for made, what in tried:
            if (got := said_to(sock, server, *initial(made, dcid))) != 0x0B:  # INVALID_TOKEN, RFC 9000 8.1.3
                return f"a token of {len(token)} bytes, {what}: {got}, not INVALID_TOKEN"
        if (got := said_to(sock, server, quic, quic.datagrams_to_send(time.monotonic())[0][0])) != "went on":
            return f"the token as it was: {got}"
        # An Initial's token length as any number in any of its four forms, and the packet cut anywhere behind it.
        rnd, before = random.Random(26081), cpu(srv)
        head = b"\xc3\x00\x00\x00\x01\x08" + bytes(8) + b"\x08" + bytes(8)
        for form, top in ((0, 63), (1, 16383), (2, 2**30 - 1), (3, 2**62 - 1)):
            for length in {0, 1, 26, 27, 28, 29, 36, 37, 38, 57, 58, 1177, 1178, 1200, top - 1, top, *(rnd.randrange(top + 1) for _ in range(60))}:
                if length <= top:
                    number = (length | form << (8 * (1 << form) - 2)).to_bytes(1 << form, "big")
                    whole = head + number + rnd.choice((bytes, os.urandom))(1200)
                    for size in (len(head), len(head) + 1, len(head) + len(number), len(head) + len(number) + 1, 1200, len(whole)):
                        sock.sendto(whole[:size], server)
        time.sleep(0.3)
    return None if cpu(srv) - before < 2 else f"{cpu(srv) - before:.1f} s of processor for a few hundred packets"


# CVE-2026-26080

def eight(value):
    return (value | 3 << 62).to_bytes(8, "big")  # a number in its longest form, RFC 9000 16


FRAMES = {  # each of RFC 9000 19, its numbers eight bytes long; the last: whether one cut inside its data is whole too
    "ACK": (b"\x02" + eight(0) + eight(0) + eight(1) + eight(0) + eight(0) + eight(0), 0), "ACK with ECN": (b"\x03" + eight(0) * 4 + eight(1) * 3, 0),
    "RESET_STREAM": (b"\x04" + eight(0) + eight(1) + eight(0), 0), "STOP_SENDING": (b"\x05" + eight(0) + eight(1), 0),
    "CRYPTO": (b"\x06" + eight(0) + eight(4) + b"abcd", 0), "NEW_TOKEN": (b"\x07" + eight(4) + b"abcd", 0),
    "STREAM": (b"\x08" + eight(0) + b"abcd", 9), "STREAM with FIN": (b"\x09" + eight(0) + b"abcd", 9),
    "STREAM with a length": (b"\x0a" + eight(0) + eight(4) + b"abcd", 0), "STREAM with an offset": (b"\x0e" + eight(0) + eight(0) + eight(4) + b"abcd", 0),
    "STREAM with all": (b"\x0f" + eight(0) + eight(0) + eight(4) + b"abcd", 0), "MAX_DATA": (b"\x10" + eight(1 << 30), 0),
    "MAX_STREAM_DATA": (b"\x11" + eight(0) + eight(1 << 30), 0), "MAX_STREAMS": (b"\x12" + eight(1000), 0), "MAX_STREAMS, one way": (b"\x13" + eight(1000), 0),
    "DATA_BLOCKED": (b"\x14" + eight(1), 0), "STREAM_DATA_BLOCKED": (b"\x15" + eight(0) + eight(1), 0), "STREAMS_BLOCKED": (b"\x16" + eight(1), 0),
    "STREAMS_BLOCKED, one way": (b"\x17" + eight(1), 0), "NEW_CONNECTION_ID": (b"\x18" + eight(9) + eight(0) + b"\x08" + bytes(range(24)), 0),
    "RETIRE_CONNECTION_ID": (b"\x19" + eight(0), 0), "PATH_CHALLENGE": (b"\x1a" + bytes(8), 0), "PATH_RESPONSE": (b"\x1b" + bytes(8), 0),
    "CONNECTION_CLOSE": (b"\x1c" + eight(1) + eight(0) + eight(4) + b"abcd", 0), "CONNECTION_CLOSE of the application": (b"\x1d" + eight(1) + eight(4) + b"abcd", 0),
    "a type of two bytes": (b"\x5f\xff", 0), "a type of four": (b"\x9f\xff\xff\xff", 0), "a type of eight": (eight(2**61), 0), "PING in eight": (eight(1), 0),
}


def row_cut_numbers(srv):
    before, closed = cpu(srv), {}
    for name, (frame, whole_from) in FRAMES.items():
        for size in range(1, len(frame) + 1):
            if size == len(frame) or whole_from and size >= whole_from:
                continue
            c = credit.Client(srv.port)
            assert c.connect(), f"no handshake before {name} cut at {size}"
            inject(c, [(0x01, frame[:size])])  # behind a PING, the last bytes of its packet
            c.pump(3, lambda: c.terminated is not None)
            if c.terminated is None:
                return f"{name} cut behind {size} of its {len(frame)} bytes: the connection goes on"
            closed.setdefault(c.terminated.error_code, []).append(f"{name}/{size}")
            c.sock.close()
    used = cpu(srv) - before
    print("      closed with:", {hex(code): len(those) if code == 7 else those for code, those in closed.items()}, f"{used:.1f} s of processor")
    return None


# CVE-2026-55204

def row_field_table(srv):
    wanted = {}

    def some(seed):
        rnd, pool = random.Random(seed), []
        text = lambda sizes, of: "".join(rnd.choices(of, k=rnd.choice(sizes)))
        ask = (h2o.h2, h2o.h3)[seed % 2]
        for i in range(120):
            fields, room = {}, 14_000
            for _ in range(rnd.randrange(1, 9)):
                if not pool or rnd.random() < 0.5:
                    pool = [*pool[-30:], ("z" + text((0, 3, 20, 200, 3000), "abcdefghij0123456789"), text((0, 1, 30, 800, 3000, 5000), "abcXYZ019 ;=%/\"").strip())]
                name, value = rnd.choice(pool)
                if name not in fields and room > len(name) + len(value) + 32:
                    fields[name], room = value, room - len(name) - len(value) - 32
            if (c := getattr(h2o.kept, "h2", None)) and rnd.random() < 0.3:
                c.enc.header_table_size = rnd.choice((0, 33, 100, 1000, 4000, 4096))
            wanted[path := f"/app/{seed}-{i}"] = fields
            if (got := ask(srv, "GET", path, fields.items(), keep=True)) != 200:
                return f"request {i} of {ask.__name__}, seed {seed}: {got}"
        return None

    if fail := h2o.side_by_side(range(12), some):
        return fail
    given = {target: {n.decode(): v.decode() for n, v in fields.items() if n.startswith(b"z")} for target, fields in srv.app.asked}
    wrong = [path for path, fields in wanted.items() if given.get(path) != fields]
    return f"{len(wrong)} of {len(wanted)} requests reached the application with other fields: {wrong[:5]}" if wrong else None


# CVE-2026-42533, CVE-2026-60005

CAUGHT = r"""[[site]]
server_name = ["caught.test"]
@COMMON@@PHP@[[site.location]]
path = "/app/"
upstream = "http://@APP@"
proxy = { max_connections = 4, max_fails = 1000 }
[[site.response_headers]]
path = '^/(app|one|three)/(.*)([0-9])$'
match = "regex"
set = { "X-Frame-Options" = "DENY" }
[[site.response_headers]]
path = '^/app/([a-c]*)([^/]*)/.*$'
match = "regex"
set = { "X-Robots-Tag" = "noindex" }
[[site.rewrite]]
from = '^/one/([a-z]*)/([0-9]*)(-.*)?$'
match = "regex"
to = "/app/$2/$1$3?a=$1&b=$2&c=$3"
[[site.rewrite]]
from = '^/two/(?<first>[^/]*)/(?<rest>.*)$'
match = "regex"
to = "/app/${rest}/${first}?${first}=${rest}"
[[site.rewrite]]
from = '^/three/([^/]*)/(x)?(.*)$'
match = "regex"
when = "no_file"
to = "/app.php?a=$1&b=$2&c=$3"
"""
RULES = {  # by the first folder: the pattern, and what it makes of a match
    "one": (re.compile(r"/one/([a-z]*)/([0-9]*)(-.*)?", re.S), lambda a, b, c: (f"/app/{b}/{a}{c}", f"a={a}&b={b}&c={c}")),
    "two": (re.compile(r"/two/([^/]*)/(.*)", re.S), lambda a, b: (f"/app/{b}/{a}", f"{a}={b}")),
    "three": (re.compile(r"/three/([^/]*)/(x)?(.*)", re.S), lambda a, b, c: ("/app.php", f"a={a}&b={b}&c={c}")),
}


def variables(params):
    """The name-value pairs of a FastCGI request (FastCGI specification 3.4)."""
    made, at = {}, 0
    while at < len(params):
        sizes = []
        for _ in range(2):
            long = params[at] >> 7
            sizes.append(int.from_bytes(params[at:at + 4], "big") & 0x7FFFFFFF if long else params[at])
            at += 4 if long else 1
        name, value = params[at:at + sizes[0]], params[at + sizes[0]:at + sum(sizes)]
        made[name.decode()], at = value.decode("latin-1"), at + sum(sizes)
    return made


def row_captures(srv):
    wanted = []

    def some(seed):
        rnd = random.Random(seed)
        ask = (h2o.h1, h2o.h2, h2o.h3)[seed % 3]
        part = lambda of: "".join(rnd.choices(of, k=rnd.choice((0, 0, 1, 2, 15, 16, 17, 255, 1000, rnd.randrange(5000)))))
        for i in range(100):
            which = rnd.choice(list(RULES))
            path = {"one": lambda: part("abcz") + "/" + part("0189") + rnd.choice(("", "-" + part("a0-/"))), "two": lambda: part("ab0. ") + "/" + part("ab0/ &"),
                    "three": lambda: part("abx") + "/" + rnd.choice(("", "x")) + part("xab0&=")}[which]()
            path = re.sub("/+", "/", f"/{which}/{path}")
            pattern, made = RULES[which]
            if any(p in (".", "..") for p in path.split("/")) or not (m := pattern.fullmatch(path)):
                continue
            target, query = made(*(g or "" for g in m.groups()))
            wanted.append((re.sub("/+", "/", target), query))
            if (got := ask(srv, "GET", quote(path), host="caught.test", **({} if ask is h2o.h1 else {"keep": True}))) != 200:
                return f"{ask.__name__} {path[:60]} of {len(path)} bytes: {got}"
        return None

    if fail := h2o.side_by_side(range(12), some):
        return fail
    given = [tuple(unquote(p) for p in target.partition("?")[::2]) for target, _ in srv.app.asked]
    for params, _ in srv.php.asked:
        given.append((v := variables(params))["SCRIPT_NAME"] and (v["SCRIPT_NAME"], unquote(v["QUERY_STRING"])))
    left, more = Counter(wanted) - Counter(given), Counter(given) - Counter(wanted)
    cut = lambda c: [(a[:80], b[:80]) for a, b in list(c)[:3]]
    return f"{left.total()} of {len(wanted)} addresses made otherwise: {cut(left)}, not {cut(more)}" if left or more else None


# GHSA-6365-7ppr-5r92

class Named(socketserver.ThreadingTCPServer):
    """An application that says who it is, by what name its connection was opened, and what it was asked."""
    daemon_threads, request_queue_size = True, 256

    def __init__(self, name, context=None):
        self.name, self.context = name, context
        super().__init__(("127.0.0.1", 0), Answers)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass


class Answers(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        if self.server.context:
            self.request = self.server.context.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        said = f"{self.server.name} {getattr(self.connection, 'opened_for', None)} {self.path} {hashlib.sha256(body).hexdigest()}\n".encode()
        said *= 1 + said[-5] * (said[-6] & 7)  # up to 80 KB
        self.close_connection = said[-7] % 5 == 0
        self.send_response(200)
        self.send_header("Content-Length", str(len(said)))
        if self.close_connection and said[-8] % 2:  # the other half close without a word of it (RFC 9112 9.8)
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(said)

    do_POST = do_GET

    def log_message(self, *_):
        pass


ORIGINS = {"a": ("a", None, "worker"), "b": ("b", None, "worker"), "c": ("c", None, "shared"), "d": ("d", None, "shared"), "e": ("a", None, "worker"),
           "ta": ("t", "a.test", "worker"), "tb": ("t", "b.test", "worker"), "ua": ("u", "a.test", "shared"), "ub": ("u", "b.test", "shared")}


def origins(root):
    """The applications and the locations that lead to them: (configuration, the servers)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "cert.pem", root / "key.pem")
    context.sni_callback = lambda sock, name, _: setattr(sock, "opened_for", name)
    apps = {name: Named(name, context if name in "tu" else None) for name in sorted({app for app, _, _ in ORIGINS.values()})}
    text = '[[site]]\nserver_name = ["origins.test"]\n@COMMON@'
    for path, (app, name, pool) in ORIGINS.items():
        tls = f', tls = {{ verify = false, server_name = "{name}" }}' if name else ""
        text += (f'[[site.location]]\npath = "/{path}/"\nupstream = "{"https" if name else "http"}://127.0.0.1:{apps[app].server_address[1]}"\n'
                 f'proxy = {{ pool = "{pool}", max_connections = 8, max_fails = 1000{tls} }}\n')
    return text


def row_upstreams(srv):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    def some(seed):
        rnd = random.Random(seed)
        for i in range(12):
            c = http.client.HTTPSConnection("127.0.0.1", srv.port, context=ctx, timeout=20)
            for j in range(rnd.randrange(1, 40)):
                path, body = f"/{rnd.choice(list(ORIGINS))}/{seed}-{i}-{j}", rnd.choice((None, b"", os.urandom(rnd.randrange(1, 40_000))))
                app, name, _ = ORIGINS[path.split("/")[1]]
                c.request("POST" if body is not None else "GET", path, body, {"Host": "origins.test"})
                answer = c.getresponse()
                got, want = answer.read(), f"{app} {name} {path} {hashlib.sha256(body or b'').hexdigest()}\n".encode()
                # A connection its application closed while an upload went out is a 502, which is no other's answer.
                if not (answer.status == 200 and got == want * (len(got) // len(want)) and got) and not (answer.status == 502 and body is not None):
                    return f"{path}: {answer.status} {got[:120]!r}, not {want!r}"
                tally[answer.status] += 1
            c.close()
        return None

    tally = Counter()
    fail = h2o.side_by_side(range(24), some)
    print(f"      {dict(tally)}")
    return fail or (f"{tally[502]} of {tally.total()} requests refused" if tally[502] * 20 > tally.total() else None)


# CVE-2026-77281

SPELT = """[[site]]
server_name = ["spelt.test"]
@COMMON@refuse = ["/secrets/", "*.key"]
[[site.location]]
path = "/app/"
upstream = "http://@APP@"
proxy = { max_connections = 4, max_fails = 1000, request_headers = { "X-Of" = "$remote_addr $host" } }
[[site.rewrite]]
from = '^/w/(.*)$'
match = "regex"
to = "/app/$1?was=$1"
[[site.redirect]]
from = "/old/"
to = "/new/"
status = 308
"""


def row_expansion(srv):
    asks = (h2o.h1, h2o.h2, h2o.h3)
    for text in ("$1", "${1}", "$0", "${was}", "$$1", "$remote_addr", "${remote_addr}", "$host", "{env.HOME}", "{http.request.body}", "{{1}}", "%{HOME}", "&1", "$1?$1"):
        for ask in asks:
            srv.app.asked.clear()
            if (got := ask(srv, "GET", "/w/" + quote(text), host="spelt.test")) != 200:
                return f"/w/{text} over {ask.__name__}: {got}"
            target, fields = srv.app.asked[0]
            path, _, query = target.partition("?")
            if (unquote(path), unquote(query), fields.get(b"x-of")) != ("/app/" + text, "was=" + text, b"127.0.0.1 spelt.test"):
                return f"/w/{text} over {ask.__name__}: the application was asked for {target} with {fields.get(b'x-of')}"
            _, head = ask(srv, "GET", "/old/" + quote(text), host="spelt.test", whole=True)
            if unquote(re.search(r"(?mi)^location: (\S+)", head)[1]) != "/new/" + text:
                return f"/old/{text} over {ask.__name__}: {head}"
    www = srv.root / "www"
    for name in (".GIT/config", ".Env", "SECRETS/x", "Secrets/x", "a.KEY", "plain/x"):
        (www / name).parent.mkdir(exist_ok=True)
        (www / name).write_text("kept\n")
    for name, want in (("plain/x", 200), *((n, 404) for n in (".GIT/config", ".git/config", ".Env", "SECRETS/x", "Secrets/x", "secrets/x", "%53ECRETS/x", "a.KEY", "a.key", "a.KEY."))):
        for ask in asks:
            if (got := ask(srv, "GET", "/" + name, host="spelt.test")) != want:
                return f"/{name} over {ask.__name__}: {got}, not {want}"
    return None


# CVE-2026-55213

def row_small_stack(srv):
    before = h2o.memory(srv)
    for size in (5_000, 60_000, 100_000, 800_000, 4_000_000):
        value = prefixed(size, 7, 0) + b"c" * size
        for what, instruction, section in (("a value for the table", prefixed(4096, 5, 0x20) + prefixed(5, 6, 0xC0) + value, None), ("a name for the table", prefixed(size, 5, 0x40) + b"c" * size, None),
                                           ("a field", None, b"\0\0\xd1\xd7\x50\x09localhost\xc1\x23\x7a\x2d\x61" + value), ("a name", None, b"\0\0\xd1\xd7\x50\x09localhost\xc1" + prefixed(size, 3, 0x20) + b"c" * size + b"\0")):
            c = h2o.sections.connected(srv.port)
            sid = c.quic.get_next_available_stream_id()
            if instruction:
                c.quic.send_stream_data(c.h3._local_encoder_stream_id, instruction)
            else:
                c.quic.send_stream_data(sid, encode_frame(FrameType.HEADERS, section), True)
            c.pump(5, lambda: c.terminated is not None or c.status(sid) is not None)
            if instruction and (c.terminated is None or c.terminated.error_code != 0x201):  # RFC 9204 7.4
                return f"{what} of {size} bytes: {c.terminated}, not QPACK_ENCODER_STREAM_ERROR; the server: {srv.process.poll()}"
            if c.terminated is None and str(c.status(sid)) != ("200" if size == 5_000 else "431"):
                return f"{what} of {size} bytes: {c.status(sid)}, the connection goes on; the server: {srv.process.poll()}"
            c.close()
        for ask in (h2o.h1, h2o.h2):
            got = ask(srv, "GET", "/app/x", [("x-a", "c" * min(size, 120_000))])
            if got not in ((200,) if size == 5_000 else (431, None)):
                return f"a field of {size} bytes over {ask.__name__}: {got}"
    return f"{h2o.memory(srv) - before} MB more" if h2o.memory(srv) - before > 40 else None


# CVE-2026-44631

def row_names(srv):
    text = (srv.root / "agensio.toml").read_text()
    chars = [chr(c) for c in range(0x80, 0x120)] + [chr(c) for c in (0x7FF, 0x800, 0xFFFD, 0x10000, 0x10FFFF, 0xD7FF, 0xE000)]
    names = [n for c in chars for n in (c, "a" + c)] + ["a" * n for n in (1, 31, 32, 33, 255, 256, 5000)] + ["é" * 5000, "", "1", "-", "a b"]
    taken = []

    def one(at):
        name = names[at]
        f = srv.root / f"names-{at}.toml"
        f.write_text(text + f"[[site.rewrite]]\nfrom = '^/n/(?<{name}>[^/]*)$'\nmatch = \"regex\"\nto = \"/app/${{{name}}}\"\n", encoding="utf-8")
        done = subprocess.run([srv.process.args[0], "-t", "-c", f], capture_output=True, text=True, errors="replace", timeout=60)
        said = done.stdout + done.stderr
        if done.returncode == 0:
            taken.append(name)
        elif done.returncode != 1 or "Sanitizer" in said or "runtime error:" in said or "rewrite" not in said:
            return f"a group named {name[:20]!r}: exit {done.returncode}: {said[-600:]}"
        return None

    with ThreadPoolExecutor(4) as pool:  # each start of a sanitizer build takes 150 MB
        fail = next((f for f in pool.map(one, range(len(names))) if f), None)
    print(f"      {len(names)} names, taken: {[n[:20] + '...' * (len(n) > 20) for n in sorted(taken)]}")
    return fail


ROWS = {"bomb": (row_bomb, "", {"extra": f"idle_timeout = {IDLE}\n"}), "records": (row_records, STREAMED, {}),
        "tokens": (row_tokens, "", {"extra": 'http3 = { retry = "always" }\n'}), "cut-numbers": (row_cut_numbers, "", {}),
        "field-table": (row_field_table, "", {}), "captures": (row_captures, CAUGHT, {"extra": 'max_header_size = "128KB"\n'}), "upstreams": (row_upstreams, origins, {"workers": 4}),
        "expansion": (row_expansion, SPELT, {}), "small-stack": (row_small_stack, "", {"stack": 256 * 1024}), "names": (row_names, "", {})}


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
            if name == "bomb":  # it looks at the memory held: the sanitizer keeps 256 MB of what is freed
                os.environ["ASAN_OPTIONS"] = ":".join(filter(None, (os.environ.get("ASAN_OPTIONS"), "quarantine_size_mb=4")))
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
