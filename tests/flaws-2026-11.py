#!/usr/bin/env python3
"""The requests behind the vulnerabilities published in November 2026, nginx's of the 18th, Apache's of the 11th and Caddy's
of the 4th, asked of agensio: one row each, named by its number (docs/known-vulnerabilities.md, where every row here is a check). Each holds that
the server lives and says nothing of a sanitizer, and that a file and an application are answered afterwards over every
protocol.

- CVE-2026-125283 (a folder named by alias, with try_files): addresses of 0 to 15,000 bytes below locations whose path is
  longer and shorter than the folder's, asked as they are and made by rewrite rules from what their patterns caught: the
  file, the fallback or 404, and never a file of the folder beside it.
- CVE-2026-123007 (HTTP/2's windows): a window raised to 2^31-1 and by one more, on a stream, on the connection and by
  SETTINGS (RFC 9113 6.9.1, 6.9.2: FLOW_CONTROL_ERROR); one lowered below zero under an answer; 24 answers at a time whose
  windows go up and down in random steps: never a byte more than was allowed, and each body whole.
- CVE-2026-118899 (a body over TLS 1.3 read for ever): uploads that stop behind a part of a record, records without content,
  key updates and every kind of end, to a file, applications and a script, over HTTP/1.1 and HTTP/2: the server
  uses no processor while it waits, and an upload that goes on is answered.
- CVE-2026-123633, CVE-2026-121810 (memory used after it was freed, HTTP/2 and HTTP/3, when the server has no connection
  left): connections at the ceiling, no descriptor free, every place at the applications taken, and streams reset,
  connections closed and dropped with their requests at work, in random order.
- CVE-2026-106023 (HTTP/1.0 without a Host, or with an empty one): asked of every kind of location and of sites that
  redirect to HTTPS and to their canonical name; over HTTP/2 and HTTP/3 without :authority: answered, and no Location without a name.
- GHSA-f278-mgc7-46j3, GHSA-69hv-5jfc-mvmv, GHSA-25cw-38mq-q7m6 (Caddy: an address the rules read one way and the files or
  PHP another): a script behind a password asked through dot segments, a rewrite rule given an address escaped twice, a file
  that `refuse` covers with /., /./ and // behind it, over HTTP/1.1, HTTP/2 and HTTP/3: never answered, and the script never run.

usage: python3 tests/flaws-2026-11.py BINARY [--rows a,b] [--seed N]
Requires hyperframe, hpack (python3-h2), aioquic with its cryptography, and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import random
import resource
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from hyperframe.frame import DataFrame, HeadersFrame, RstStreamFrame, SettingsFrame, WindowUpdateFrame

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server, its applications and its clients
goaway, sections = h2o.goaway, h2o.sections

M = 2**31 - 1  # the largest window (RFC 9113 6.9.1)
SEED = 1
SECRET = "beside the folder"


# CVE-2026-125283

LONG = "a-location-with-a-path-that-is-longer-than-its-folder"
ALIASES = ('[[site]]\nserver_name = ["alias.test"]\n@COMMON@'
           '[[site.location]]\npath = "/a/"\nalias = "@ROOT@/a-folder-with-a-longer-name-than/its-location/"\ntry_files = ["$uri", "$uri/", "/fallback.txt"]\n'
           f'[[site.location]]\npath = "/{LONG}/"\nalias = "@ROOT@/s/"\ntry_files = ["$uri", "$uri/", "/fallback.txt"]\n'
           '[[site.location]]\npath = "/b/"\nalias = "@ROOT@/a-folder-with-a-longer-name-than/its-location/"\ntry_files = ["$uri", "=404"]\n'
           '[[site.location]]\npath = "/c/"\nalias = "@ROOT@/s/"\n'
           "[[site.rewrite]]\nfrom = '^/to-a/(.*)$'\nmatch = \"regex\"\nto = \"/a/$1\"\n"
           f"[[site.rewrite]]\nfrom = '^/(?:x(y*)|to-long)/(?<rest>.*)$'\nmatch = \"regex\"\nto = \"/{LONG}/${{rest}}\"\n"
           "[[site.rewrite]]\nfrom = '^/b/missing-(.*)$'\nmatch = \"regex\"\nwhen = \"no_file\"\nto = \"/a/$1\"\n")


def row_alias(srv):
    long, short = srv.root / "a-folder-with-a-longer-name-than" / "its-location", srv.root / "s"
    name = "n" * 200
    for folder in (long, short):
        (folder / "sub").mkdir()
        for file in ("x.txt", "sub/index.html", name):
            (folder / file).write_text(f"{folder.name} {file}")
    for beside in (f"{long}x.txt", f"{long}sub", srv.root / "sx.txt", srv.root / "ssub", srv.root / f"s{name}", long.parent / "x.txt", srv.root / "x.txt"):
        Path(beside).write_text(SECRET)
    (srv.root / "www" / "fallback.txt").write_text("fallback")
    known = {"": (403, None), "x.txt": (200, "x.txt"), "sub/": (200, "sub/index.html"), "sub/index.html": (200, "sub/index.html"), name: (200, name)}
    sizes = (1, 2, 15, 16, 17, 40, 41, 54, 55, 56, 57, 58, 255, 256, 1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192, 12000, 15000)
    missing = ["m" * n for n in sizes] + ["d/" * (n // 2) + "f" for n in sizes] + ["%6d" * n for n in sizes if n <= 4097] + ["../s", "..%2Fsx.txt", "x.txt/", "x.txtx", "%2e%2e/sx.txt", "sub/../../ssub"]
    # (what is asked, the folder it ends in, whether a missing file is the fallback, whether a folder has an index)
    places = (("/a/", long, True, True), (f"/{LONG}/", short, True, True), ("/b/", long, False, False), ("/c/", short, False, True), ("/to-a/", long, True, True),
              ("/to-long/", short, True, True), ("/xyyyyyyyy/", short, True, True), ("/b/missing-", long, True, True))
    with h2o.connect(srv) as sock:
        for prefix, folder, falls, indexed in places:
            for tail in [*known, *missing]:
                sock.sendall(f"GET {prefix}{tail} HTTP/1.1\r\nHost: alias.test\r\n\r\n".encode())
                status, body = answer(sock)
                what = f"{prefix}{tail[:40]}{f'... ({len(tail)} bytes)' if len(tail) > 40 else ''}"
                if SECRET in body:
                    return f"{what}: a file beside the folder is answered"
                if tail in known and (indexed or not tail.endswith("/") and tail):
                    want, file = known[tail]
                    want, file = (200, "fallback") if want == 403 and falls else (want, file and f"{folder.name} {file}")
                    if (status, file or body) != (want, body):
                        return f"{what}: {status} {body[:60]!r}, not {want} {file!r}"
                elif ".." not in tail.replace("%2e", ".") and tail not in known and (status, body == "fallback") != ((200, True) if falls else (404, False)):
                    return f"{what}: {status} {body[:60]!r}, not {'the fallback' if falls else '404'}"
    return None


def answer(sock):
    """Status and body of one HTTP/1.1 answer with a Content-Length."""
    got = b""
    while b"\r\n\r\n" not in got:
        data = sock.recv(65536)
        if not data:
            return None, got.decode("latin-1")
        got += data
    head, _, body = got.partition(b"\r\n\r\n")
    length = next((int(l[15:]) for l in head.lower().split(b"\r\n") if l.startswith(b"content-length:")), 0)
    while len(body) < length:
        body += sock.recv(65536)
    return int(head.split()[1]), body.decode("latin-1")


# CVE-2026-123007

def raise_by(sid, n):
    return WindowUpdateFrame(sid, window_increment=n).serialize()


def initial(value):
    return SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: value}).serialize()


def limits(srv):
    """The largest window is taken, one more is not. The client's constructor leaves the connection's at 2^31-1."""
    post = [*h2o.pseudo("POST", "/app/x", "localhost")]
    c = h2o.H2(srv.port)  # the connection's
    assert c.answer(c.headers(h2o.pseudo("GET", "/", "localhost"), True)) == ("200", b"hello\n")
    c.send(raise_by(0, 6))
    c.barrier()
    if c.goaway:
        return "the connection's window raised to 2^31-1 ends it"
    c.send(raise_by(0, 1))
    c.read(5, lambda f: c.goaway)
    if [g.error_code for g in c.goaway] != [3]:
        return f"the connection's window past 2^31-1: {goaway.describe_goaway(c.goaway)}, not FLOW_CONTROL_ERROR"
    c = h2o.H2(srv.port)  # a stream's
    sid = c.headers(post, False)
    c.send(raise_by(sid, 1))
    c.barrier()
    if c.resets.get(sid) != [3] or c.goaway:
        return f"a stream's window past 2^31-1: {c.resets}, {goaway.describe_goaway(c.goaway)}, not FLOW_CONTROL_ERROR on the stream"
    sid = c.headers(post, False)  # by SETTINGS: the stream at 2^31-1 exactly, then one more
    c.send(initial(0) + raise_by(sid, M))
    c.barrier()
    if c.resets.get(sid) or c.goaway:
        return "a stream's window raised to 2^31-1 behind SETTINGS ends it"
    c.send(initial(1))
    c.read(5, lambda f: c.goaway)
    return None if [g.error_code for g in c.goaway] == [3] else f"SETTINGS that take a window past 2^31-1: {goaway.describe_goaway(c.goaway)}"


class Windows(h2o.H2):
    """Counts what each stream and the connection may still be sent; SETTINGS hold from their acknowledgement on."""

    def __init__(self, port):
        self.base, self.waiting, self.raised, self.taken, self.wrong = M, [M], {}, {}, None
        super().__init__(port)
        self.whole = M  # the connection's

    def settle(self, value):
        self.waiting.append(value)
        self.send(initial(value))

    def lift(self, sid, n):
        if sid:
            self.raised[sid] += n
        else:
            self.whole += n
        self.send(raise_by(sid, n))

    def room(self, sid):
        return max([self.base, *self.waiting]) + self.raised[sid] - self.taken[sid]

    def handle(self, f):
        super().handle(f)
        if isinstance(f, SettingsFrame) and "ACK" in f.flags and self.waiting:
            self.base = self.waiting.pop(0)
        if isinstance(f, DataFrame):
            self.taken[f.stream_id] = self.taken.get(f.stream_id, 0) + len(f.data)
            if f.data:
                self.whole -= len(f.data)
                if self.room(f.stream_id) < 0 or self.whole < 0:
                    self.wrong = f"stream {f.stream_id} was sent {-min(self.room(f.stream_id), self.whole)} bytes more than its window or the connection's"


def below_zero(srv):
    c = Windows(srv.port)
    c.settle(65535)
    c.barrier()
    sid = c.headers(h2o.pseudo("GET", "/big.bin", "localhost"), True)
    c.raised[sid], c.taken[sid] = 0, 0
    c.read(0.3)
    c.settle(0)
    c.barrier()
    at = c.taken[sid]
    c.lift(sid, 65535)  # to 0
    c.read(0.2)
    if (at, c.taken[sid]) != (65535, 65535):
        return f"a window of 65535, lowered and raised to 0: {at} and {c.taken[sid]} bytes"
    c.lift(sid, 1)
    c.read(0.2)
    if c.taken[sid] != 65536:
        return f"one byte more allowed: {c.taken[sid] - 65535} sent"
    c.lift(sid, M - 1)
    c.lift(sid, 1)
    status, body = c.answer(sid, 20)
    return c.wrong or (None if (status, body) == ("200", srv.big) else f"behind a window below zero: {status}, {len(body)} bytes, not whole")


def up_and_down(srv, seed):
    rnd, c = random.Random(seed), Windows(srv.port)
    paths = ["/big.bin", "/index.html", "/app/x", "/streamed/x", "/app.php", "/medium.bin"] * 4
    rnd.shuffle(paths)
    sids = {}
    for path in paths:
        sid = c.headers(h2o.pseudo("GET", path, "localhost"), True)
        sids[sid], c.raised[sid], c.taken[sid] = path, 0, 0
        if rnd.random() < 0.3:
            c.settle(rnd.choice((0, 0, 1, 65535, 200000)))
    want = {"/big.bin": srv.big, "/medium.bin": srv.big[:100_000], "/index.html": b"hello\n", "/app.php": b"app 0"}
    ended, end, left = lambda sid: any(f.stream_id == sid and "END_STREAM" in f.flags for f in c.frames), time.monotonic() + 25, 40
    while (open_ := [s for s in sids if not ended(s)]) and time.monotonic() < end and not c.wrong and not c.goaway and not c.eof:
        for sid in rnd.sample(open_, min(4, len(open_))):
            if c.raised[sid] < 2 * len(srv.big):
                c.lift(sid, rnd.choice((1024, 16384, 100_000, 1_000_000)))
        if left and rnd.random() < 0.5:
            left -= 1
            c.settle(rnd.choice((0, 0, 1, 16384, 65535, 1_000_000)))
        if c.whole < 1 << 30:
            c.lift(0, 1 << 29)
        c.read(0.01)
    if c.wrong or c.goaway or c.eof or open_:
        return f"seed {seed}: {c.wrong or goaway.describe_goaway(c.goaway)}, still open: {[(sids[s], c.taken[s], c.room(s)) for s in open_][:4]}"
    for sid, path in sids.items():
        status, body = c.answer(sid)
        if status != "200" or body != want.get(path, b"app 0"):
            return f"seed {seed}, {path}: {status} and {len(body)} bytes, not whole"
    return None


def row_windows(srv):
    srv.big = random.Random(5).randbytes(1 << 21)
    (srv.root / "www" / "big.bin").write_bytes(srv.big)
    (srv.root / "www" / "medium.bin").write_bytes(srv.big[:100_000])
    time.sleep(2.1)  # a file just written is not kept in memory yet
    return limits(srv) or below_zero(srv) or h2o.side_by_side([SEED + i for i in range(8)], lambda seed: up_and_down(srv, seed))


# CVE-2026-118899

class Records:
    """A TLS 1.3 client whose records are sealed here, so that each may hold what no TLS library would send (RFC 8446 5.2)."""

    def __init__(self, port, alpn, keys):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode, ctx.keylog_filename = False, ssl.CERT_NONE, str(keys)
        ctx.set_alpn_protocols([alpn])
        self.sock = socket.create_connection(("127.0.0.1", port), 10)
        self.tls, self.inc, self.out = None, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.inc, self.out, server_hostname="localhost")
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.sock.sendall(self.out.read())
                self.inc.write(self.sock.recv(65536))
        self.sock.sendall(self.out.read())
        name = self.tls.cipher()[0]
        assert self.tls.version() == "TLSv1.3", self.tls.version()
        self.hash, self.size = (hashes.SHA384() if name.endswith("384") else hashes.SHA256()), 16 if "128" in name else 32
        self.aead = ChaCha20Poly1305 if "CHACHA" in name else AESGCM
        self.secret = next(bytes.fromhex(l.split()[2]) for l in keys.read_text().splitlines() if l.startswith("CLIENT_TRAFFIC_SECRET_0 "))
        self.use(self.secret)

    def label(self, name, size):  # HKDF-Expand-Label (7.1)
        full = b"tls13 " + name
        return HKDFExpand(self.hash, size, size.to_bytes(2, "big") + bytes([len(full)]) + full + b"\0").derive(self.secret)

    def use(self, secret):
        self.secret, self.count = secret, 0
        self.key, self.iv = self.aead(self.label(b"key", self.size)), self.label(b"iv", 12)

    def seal(self, content, kind=23, padding=0):
        inner = content + bytes([kind]) + bytes(padding)
        head = b"\x17\x03\x03" + (len(inner) + 16).to_bytes(2, "big")
        nonce = bytes(a ^ b for a, b in zip(self.iv, self.count.to_bytes(12, "big")))
        self.count += 1
        return head + self.key.encrypt(nonce, inner, head)

    def update(self, asks=0):  # KeyUpdate (4.6.3), and the next keys (7.2)
        out = self.seal(b"\x18\0\0\x01" + bytes([asks]), kind=22)
        self.use(self.label(b"traffic upd", self.hash.digest_size))
        return out

    def read(self, seconds, until):
        """What the server said, until `until(it)` or its end."""
        got, end, over = b"", time.monotonic() + seconds, False
        while not until(got) and (left := end - time.monotonic()) > 0:
            try:
                if not over:
                    data = self.tls.read(65536)
                    got, over = got + data, not data  # nothing: the server's close_notify; its connection's end is still to come
                    continue
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                return got, True
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                break
            except OSError:
                return got, True
            if not data:
                return got, True
            self.inc.write(data)
        return got, False


HALF = 30_000  # of an upload's 60,000 bytes


def h1_upload(path):
    head = f"POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic YWRhOm5v\r\nContent-Length: {2 * HALF}\r\n\r\n".encode()
    return head + b"x" * HALF, b"x" * HALF + b"GET /d/index.html HTTP/1.1\r\nHost: localhost\r\n\r\n", lambda got: b"folder\n" in got


def h2_upload(path):
    enc, preface = goaway.hpack.Encoder(), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + SettingsFrame(0).serialize()
    fields = [*h2o.pseudo("POST", path, "localhost"), ("authorization", "Basic YWRhOm5v"), ("content-length", str(2 * HALF))]
    head = HeadersFrame(1, data=enc.encode(fields), flags=["END_HEADERS"]).serialize()
    after = HeadersFrame(3, data=enc.encode(h2o.pseudo("GET", "/d/index.html", "localhost")), flags=["END_HEADERS", "END_STREAM"]).serialize()
    body = b"".join(DataFrame(1, data=b"x" * 15_000, flags=["END_STREAM"] if i == 3 else []).serialize() for i in range(4))
    return preface + head + body[:HALF], body[HALF:] + after, lambda got: b"folder\n" in got


# What comes in the middle of the body, by name: records that let it go on, and ends that do not.
def goes_on(c, how, rest):
    """(sent now, sent later) for the rest of an upload."""
    whole = b"".join(c.seal(rest[i:i + 16384]) for i in range(0, len(rest), 16384)) if how in ("nothing", "part of a head", "a head", "part of a record") else None
    cuts = {"nothing": 0, "part of a head": 3, "a head": 5, "part of a record": 9000}
    if whole:
        return whole[:cuts[how]], whole[cuts[how]:]
    now = {"no content": lambda: b"".join(c.seal(b"") for _ in range(30)), "padding alone": lambda: b"".join(c.seal(b"", padding=16000) for _ in range(30)),
           "key updates": lambda: b"".join(c.update() for _ in range(20)), "key updates asked for": lambda: b"".join(c.update(1) for _ in range(20)),
           "a warning": lambda: c.seal(b"\x01\x5a", kind=21)}[how]()  # user_canceled (6.1)
    return now, b"".join(c.seal(rest[i:i + 1000], padding=i % 300) for i in range(0, len(rest), 1000))


ENDS = {"close_notify": lambda c: c.seal(b"\x01\0", kind=21), "close_notify, then the end": lambda c: c.seal(b"\x01\0", kind=21), "the end": lambda c: b"",
        "half a record, then the end": lambda c: c.seal(b"x" * 9000)[:4000], "half a head, then the end": lambda c: b"\x17\x03", "a fatal alert": lambda c: c.seal(b"\x02\x28", kind=21),
        "a record that does not open": lambda c: c.seal(b"x" * 500)[:-16] + bytes(16), "a kind that is not there": lambda c: c.seal(b"x", kind=99),
        "zeros alone": lambda c: c.seal(b"", kind=0, padding=400)}  # no content type at all (5.4: unexpected_message)


def cpu(srv):
    fields = Path(f"/proc/{srv.process.pid}/stat").read_text().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def row_tls_bodies(srv):
    paths = ("/index.html", "/none", "/app/x", "/streamed/x", "/tls-streamed/x", "/app.php", "/private/x", "/refused-streamed", "/old/x")
    uploads = [(alpn, path, make(path)) for path in paths for alpn, make in (("http/1.1", h1_upload), ("h2", h2_upload))]
    for how in ("nothing", "part of a head", "a head", "part of a record", "no content", "padding alone", "key updates", "key updates asked for", "a warning", *ENDS):
        clients = []
        for i, (alpn, path, (first, rest, done)) in enumerate(uploads):
            c = Records(srv.port, alpn, srv.root / f"keys-{len(how)}-{how.replace(' ', '-').replace(',', '')}-{i}")
            c.sock.sendall(b"".join(c.seal(first[i:i + 16384]) for i in range(0, len(first), 16384)))
            clients.append(c)
        time.sleep(0.15)
        later = []
        for c, (_, _, (_, rest, _)) in zip(clients, uploads):
            now, after = goes_on(c, how, rest) if how not in ENDS else (ENDS[how](c), b"")
            later.append(after)
            try:
                c.sock.sendall(now)
                if how.endswith("the end"):
                    c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # answered and closed already: a refusal, no upload any more
        time.sleep(0.15)
        before = cpu(srv)
        time.sleep(0.5)
        if (used := cpu(srv) - before) > 0.1:
            return f"{how}: the server used {used:.2f} s of processor in half a second with nothing to do"
        for c, after, (alpn, path, (_, _, done)) in zip(clients, later, uploads):
            what = f"{how}, {path} over {alpn}"
            if how in ENDS:
                _, closed = c.read(8, lambda got: False)
                if not closed:
                    return f"{what}: still open after 8 s"
            else:
                try:
                    c.sock.sendall(after)
                except OSError:
                    pass
                got, closed = c.read(8, done)
                if not done(got) and not (closed and alpn == "http/1.1" and got):  # a refused upload may close behind its answer
                    return f"{what}: the request behind the upload is not answered (closed: {closed}): {got[:300]!r}"
            c.sock.close()
    return None


# CVE-2026-123633, CVE-2026-121810

PATHS = ("/app/slow?ms=60", "/streamed/slow?ms=30", "/tls/slow?ms=40", "/deaf", "/refused", "/no-socket", "/list", "/cgi/slow", "/cgi/none", "/app.php", "/private/x", "/big.bin", "/index.html",
         "/r/slow?ms=20", "/fallback/x", "/app/interim", "/none")
UPLOADS = ("/streamed/x", "/app/x", "/tls-streamed/x", "/refused-streamed", "/app/cut?at=3000&how=reset", "/streamed/cut?at=9000&how=answer", "/app.php", "/index.html")


def h2_at_work(srv, rnd):
    c = h2o.H2(srv.port)
    c.sock.settimeout(2)
    out, sids = b"", []
    for _ in range(rnd.randint(1, 30)):
        if rnd.random() < 0.35:
            sid, frame = c.headers_frame([*h2o.pseudo("POST", rnd.choice(UPLOADS), "localhost"), ("content-length", "40000")], False)
            frame += b"".join(DataFrame(sid, data=b"x" * 10_000).serialize() for _ in range(rnd.randint(0, 3)))
        else:
            sid, frame = c.headers_frame([*h2o.pseudo(rnd.choice(("GET", "GET", "HEAD")), rnd.choice(PATHS), "localhost"), ("authorization", "Basic YWRhOm5v")], True)
        sids.append(sid)
        out += frame
        if rnd.random() < 0.2:
            out += RstStreamFrame(rnd.choice(sids), error_code=8).serialize()
        if rnd.random() < 0.15:
            c.send(out)
            out = b""
            c.read(rnd.choice((0.0, 0.01, 0.05)))
    c.send(out)
    c.read(rnd.choice((0.0, 0.01, 0.05, 0.12)))
    for sid in rnd.sample(sids, rnd.randint(0, len(sids))):
        c.send(RstStreamFrame(sid, error_code=8).serialize())
    how = rnd.random()
    if how < 0.3:
        c.send(goaway.GoAwayFrame(0, last_stream_id=0, error_code=0).serialize())
        c.read(0.05)
    elif how < 0.6:  # a reset
        c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, h2o.struct.pack("ii", 1, 0))
    c.sock.close()


SILENT = []  # HTTP/3 clients that say nothing more, their requests at work


def h3_at_work(srv, rnd):
    c = sections.connected(srv.port)
    sids = []
    for _ in range(rnd.randint(1, 30)):
        post = rnd.random() < 0.35
        sid = c.quic.get_next_available_stream_id()
        fields = [*h2o.pseudo("POST" if post else "GET", rnd.choice(UPLOADS if post else PATHS), "localhost"), ("authorization", "Basic YWRhOm5v"), *([("content-length", "40000")] if post else [])]
        c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in fields], end_stream=not post)
        if post:
            c.h3.send_data(sid, b"x" * rnd.choice((0, 1000, 20_000, 40_000)), end_stream=False)
        sids.append(sid)
        if rnd.random() < 0.15:
            c.pump(rnd.choice((0.0, 0.01, 0.05)))
        if c.terminated:
            return
    c.pump(rnd.choice((0.0, 0.01, 0.05, 0.12)))
    for sid in rnd.sample(sids, rnd.randint(0, len(sids))):
        stream = c.quic._streams.get(sid)
        if stream and not c.terminated:
            c.quic.stop_stream(sid, 0x10C)  # H3_REQUEST_CANCELLED
            if not stream.sender.is_finished and not stream.sender._reset_error_code:
                c.quic.reset_stream(sid, 0x10C)
    how = rnd.random()
    if how < 0.6 and not c.terminated:
        c.quic.close(0x100)  # H3_NO_ERROR, the requests at work
        sections.flush(c)
    elif not c.terminated and len(SILENT) >= 5:  # each holds its place for the 30 s the server keeps a silent one
        c.quic.close(0x100)
        sections.flush(c)
    else:
        SILENT.append(c)
        return
    if how > 0.3:
        c.pump(0.02)
    c.sock.close()


def row_no_connection(srv, protocol):
    (srv.root / "www" / "big.bin").write_bytes(bytes(1 << 21))
    script = srv.root / "www" / "cgi" / "slow"
    script.write_text("#!/bin/sh\nsleep 0.05\nprintf 'Content-Type: text/plain\\n\\nran'\n")
    script.chmod(0o755)
    limit, busy = resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE), {"h2": h2_at_work, "h3": h3_at_work}[protocol]
    end, turns = time.monotonic() + 20, [0, 0]

    def client(n):
        rnd = random.Random(SEED * 1000 + n)
        while time.monotonic() < end and srv.process.poll() is None:
            try:
                busy(srv, rnd)
                turns[0] += 1
            except (OSError, AssertionError, EOFError, ConnectionError):  # refused: no connection, no descriptor
                turns[1] += 1

    def descriptors(_):
        rnd = random.Random(SEED)
        while time.monotonic() < end and srv.process.poll() is None:
            time.sleep(rnd.uniform(0.05, 0.4))
            resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE, (rnd.choice((3, 40, 60)), limit[1]))
            time.sleep(rnd.uniform(0.02, 0.2))
            resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE, limit)

    with ThreadPoolExecutor(31) as pool:
        work = [pool.submit(client, n) for n in range(30)] + [pool.submit(descriptors, 0)]
        for w in work:
            w.result()
    if srv.process.poll() is not None:
        return f"the server ended with {srv.process.returncode}:\n{srv.said()}"
    print(f"      {turns[0]} connections with requests at work, {turns[1]} refused", flush=True)
    if not turns[0] or not turns[1]:
        return "the server was never without a connection to give, or always"
    time.sleep(6)  # what still waits for an application ends (queue_wait, 5 s)
    for c in SILENT:
        c.quic.close(0x100)
        sections.flush(c)
        c.sock.close()
    return None


# CVE-2026-106023

def no_name_sites():
    site = lambda name, port, tls_port, more: (f'[[site]]\nserver_name = ["{name}.test", "www.{name}.test"]\ndefault = true\nroot = "@ROOT@/www"\nlisten = ["127.0.0.1:{tls_port}"]\n'
                                               f'tls = {{ cert = "@ROOT@/cert.pem", key = "@ROOT@/key.pem" }}\n{more.replace("PORT", str(port))}')
    ports = [h2o.free_port() for _ in range(6)]
    text = (site("one", *ports[0:2], 'http = { listen = ["127.0.0.1:PORT"], mode = "redirect" }\ncanonical = "www.one.test"\nhsts = "1h"\n') +
            site("two", *ports[2:4], 'http = { listen = ["127.0.0.1:PORT"], mode = "serve" }\ncanonical = "www.two.test"\n[[site.redirect]]\nfrom = "/old/"\nto = "/new/"\nstatus = 308\n') +
            site("three", *ports[4:6], 'http = { listen = ["127.0.0.1:PORT"], mode = "redirect" }\n'))
    return text, ports


NAMES = no_name_sites()
NO_HOST = {"HTTP/1.0, no Host": "GET {} HTTP/1.0\r\n\r\n", "HTTP/1.0, an empty Host": "GET {} HTTP/1.0\r\nHost:\r\n\r\n", "HTTP/1.0, a Host of spaces": "GET {} HTTP/1.0\r\nHost:   \r\n\r\n",
           "HTTP/1.1, no Host": "GET {} HTTP/1.1\r\nConnection: close\r\n\r\n", "HTTP/1.1, an empty Host": "GET {} HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
           "HTTP/1.0, a port alone": "GET {} HTTP/1.0\r\nHost: :80\r\n\r\n", "HTTP/1.0, a dot": "GET {} HTTP/1.0\r\nHost: .\r\n\r\n",
           "HTTP/1.0, an address without a name": "GET http://{} HTTP/1.0\r\n\r\n", "HTTP/1.0, kept open": "GET {} HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
           "HTTP/1.0, an upgrade": "GET {} HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", "HTTP/1.0, OPTIONS": "OPTIONS {} HTTP/1.0\r\n\r\n"}


def row_no_name(srv):
    paths = ("/", "/d", "/d/", "/old/x", "/.well-known/acme-challenge/token", "/app/x", "/app.php", "/private/x", "/cgi/none", "/fallback/x", "/none", "/r/x", "*", "/refused")
    answers = {}

    def of_port(port_and_tls):
        port, tls = port_and_tls
        for name, text in NO_HOST.items():
            for path in paths:
                got = b""
                with (h2o.flaws.tls(port, "http/1.1") if tls else socket.create_connection(("127.0.0.1", port), 10)) as sock:
                    sock.sendall(text.format(path).encode())
                    try:
                        got = h2o.head_of(sock)
                    except OSError:
                        pass
                what = f"{name}, {path} over {'TLS' if tls else 'plain HTTP'}, port {port}"
                if not got.startswith(b"HTTP/1.1 "):
                    return f"{what}: {got[:80]!r}"
                head = got.partition(b"\r\n\r\n")[0].decode("latin-1")
                status = int(head.split()[1])
                answers[status] = answers.get(status, 0) + 1
                if status >= 500 and path not in ("/refused", "/cgi/none"):
                    return f"{what}: answered {status}"
                if name.startswith("HTTP/1.1") and status != 400:  # RFC 9112 3.2
                    return f"{what}: answered {status}, not 400"
                where = next((l[10:] for l in head.split("\r\n") if l.lower().startswith("location: ")), None)
                if where is not None and not where.startswith("/") and (not (h := h2o.urlsplit(where).hostname) or h == "*"):
                    return f"{what}: Location: {where}"
        return None

    ports = [(srv.plain, False), (srv.port, True), *((p, bool(i % 2)) for i, p in enumerate(NAMES[1]))]
    if fail := h2o.side_by_side(ports, of_port):
        return fail
    for ask in (h2o.h2, h2o.h3):  # RFC 9113 8.3.1, RFC 9114 4.3.1: no name at all is a malformed request, or none of ours
        for path in paths:
            for more in ((), ((":authority", ""),), (("host", ""),), ((":authority", ""), ("host", ""))):
                got = ask(srv, "", "", frames=[(":method", "GET"), (":scheme", "https"), *(f for f in more if f[0][0] == ":"), (":path", path), *(f for f in more if f[0][0] != ":")])
                if got is not None and got < 400:
                    return f"{ask.__name__}, {path} with {more or 'no name'}: answered {got}"
    print(f"      answers by status: {dict(sorted(answers.items()))}", flush=True)
    return None


# GHSA-f278-mgc7-46j3, GHSA-69hv-5jfc-mvmv, GHSA-25cw-38mq-q7m6

CADDY = ('[[site]]\nserver_name = ["caddy.test"]\n@COMMON@hidden_files = true\nrefuse = ["*.env"]\n@PHP@'
         '[[site.location]]\npath = "/tried/"\nalias = "@ROOT@/www/"\ntry_files = ["$uri", "$uri/", "=404"]\n'
         '[[site.auth]]\npath = "/admin.php"\nmatch = "exact"\nusers = "@ROOT@/users"\n[[site.auth]]\npath = "/private"\nusers = "@ROOT@/users"\n'
         "[[site.rewrite]]\nfrom = '^/index\\.php/(.*)$'\nmatch = \"regex\"\nto = \"/$1\"\n")
DOTS = ("/.", "/./", "//", "/", "/%2e", "/%2e/", "/./.", "/x/..", "/x/../", "/%2E%2e/x.env", ".", "/;", "%2f", "%2f.", "%2f./", "%252f./")
CLOSED = {
    "GHSA-f278-mgc7-46j3": ["/admin.php", "/admin.php/../../nope.php", "/admin.php/../nope.php", "/nope.php/../admin.php", "/admin.php/x/..", "/admin.php/.", "/admin.php/", "//admin.php", "/./admin.php",
                            "/admin.php/x", "/admin.php/%2e%2e/nope.php", "/admin.php/..%2fnope.php", "/admin.php%2f../nope.php", "/x/%2e%2e/admin.php/y", "/ADMIN.php", "/admin.php%2f..%2f..%2fnope.php"],
    "GHSA-69hv-5jfc-mvmv": [f"/index.php/{start}{sep}private{sep}secret.txt" for start in ("..", "%2e%2e", "%252e%252e", ".", "x/..", "x%252f..", "") for sep in ("/", "%2f", "%252f", "%25252f")] +
                           ["/index.php/private/secret.txt%3Fx", "/index.php/private/secret.txt%3fx=1", "/index.php/private/secret.txt%23x", "/index.php/x%0a/../private/secret.txt"],
    "GHSA-25cw-38mq-q7m6": [f"{file}{tail}" for file in ("/.env", "/x.env", "/tried/.env", "/tried/x.env") for tail in ("", *DOTS)],
}


NOPE = ("/admin.php/../nope.php", "/admin.php/%2e%2e/nope.php")  # another script's address (RFC 3986 5.2.4), which anybody may run


def row_readings(srv, name):
    www = srv.root / "www"
    (www / "private").mkdir()
    for file in (".env", "x.env", "private/secret.txt"):
        (www / file).write_text(SECRET)
    (www / "open.txt").write_text("open")
    for script in ("admin.php", "nope.php"):
        (www / script).write_text("<?php\n")
    ran = lambda: any(b"/www/admin.php" in params for params, _ in srv.php.asked)  # SCRIPT_FILENAME
    at = {}

    def get(path, more=""):
        sock = at.pop("sock", None) or h2o.connect(srv)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: caddy.test\r\n{more}\r\n".encode())
        got = answer(sock)
        if got[0] == 400:  # the server's last word on a connection
            sock.close()
        else:
            at["sock"] = sock
        return got

    for path in CLOSED[name]:
        status, body = get(path)
        if status is None or (status < 400) != (path in NOPE) or SECRET in body or ran():
            return f"{path}: answered {status} {body[:60]!r}, admin.php run: {ran()}"
    ada = "Authorization: Basic YWRhOnNlY3JldA==\r\n"  # what is closed is there, and opens to the password
    for path, want in (("/open.txt", "open"), ("/index.php/open.txt", "open"), ("/tried/open.txt", "open"), ("/private/secret.txt", SECRET), ("/index.php/private/secret.txt", SECRET), ("/admin.php", "app 0")):
        if (got := get(path, ada)) != (200, want):
            return f"{path} with the password: {got}"
    if not ran():
        return "admin.php did not run with the password"
    at["sock"].close()
    srv.php.asked.clear()
    for ask in (h2o.h2, h2o.h3):
        for path in CLOSED[name]:
            if (got := ask(srv, "GET", path, host="caddy.test")) is None or (got < 400) != (path in NOPE) or ran():
                return f"{path} over {ask.__name__}: answered {got}, admin.php run: {ran()}"
    return None


ROWS = {  # name: (what it does, more of [server], more of the configuration)
    "CVE-2026-125283": (row_alias, 'max_header_size = "64KB"\n', ALIASES),
    "CVE-2026-123007": (row_windows, "", ""),
    "CVE-2026-118899": (row_tls_bodies, "", ""),
    "CVE-2026-123633": (lambda srv: row_no_connection(srv, "h2"), "max_connections = 12\n", ""),
    "CVE-2026-121810": (lambda srv: row_no_connection(srv, "h3"), "max_connections = 12\n", ""),
    "CVE-2026-106023": (row_no_name, "", NAMES[0]),
    **{name: (lambda srv, name=name: row_readings(srv, name), "", CADDY) for name in CLOSED},
}


def main():
    global SEED
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    SEED = args.seed
    failed, rows = 0, args.rows.split(",")
    if len(rows) > 1:  # each in a process of its own, side by side
        alone = lambda name: subprocess.run([sys.executable, __file__, args.binary, "--rows", name, "--seed", str(SEED)], capture_output=True, text=True)
        with ThreadPoolExecutor(len(rows)) as pool:
            for done in pool.map(alone, rows):
                print("\n".join(l for l in (done.stdout + done.stderr).splitlines() if l not in ("all rows passed", "1 failed")), flush=True)
                failed += done.returncode != 0
    for name in rows if len(rows) == 1 else ():
        what, extra, more = ROWS[name]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="agensio-flaws-") as directory:
            for folder in ("a-folder-with-a-longer-name-than/its-location", "s"):
                (Path(directory) / folder).mkdir(parents=True)
            try:
                srv = h2o.Server(args.binary, directory, extra, 0, more)
            except AssertionError as e:
                print(f"FAIL  {name}: {e}")
                return 1
            try:
                fail = what(srv) or srv.well()
            except (OSError, AssertionError) as e:
                fail = f"{e!r}; the server: {srv.process.poll()}\n{srv.said()}"
            fail = srv.stop() if fail is None else (srv.stop() and fail) or fail
        print(f"{'ok   ' if fail is None else 'FAIL '} {name} ({time.monotonic() - started:.1f} s){'' if fail is None else ': ' + fail}", flush=True)
        failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
