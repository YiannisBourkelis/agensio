#!/usr/bin/env python3
"""The requests behind the vulnerabilities nginx, Apache, Caddy and h2o published from the middle of May to the first week of June 2026,
asked of agensio: one row for each kind (docs/known-vulnerabilities.md, where every row here is a check). Each holds that the server
lives and says nothing of a sanitizer, and that a file and an application are answered afterwards over every protocol. HTTP/1.1, HTTP/2
and HTTP/3 are asked alike but where a row says otherwise.

- nested: CVE-2026-9256, CVE-2026-42945 (the length of a rewritten address counted otherwise than it is written): patterns whose groups
  lie in one another, placed several times in the path and in the query, over paths of up to 13,000 bytes of `+`, `&`, `%`, `?`, UTF-8 and
  others, and results at the bound to the byte: the application is given exactly what this file's own reading of the rules makes, or 414.
- lookalikes: CVE-2026-45135 (letters that only look like `.php`, or become it in capitals): files and folders whose names end in 24 such
  spellings, at five PHP presets and a plain site: PHP is given its real scripts and no other file.
- merged-fields: CVE-2026-43951 (the fields of an answer joined with a site's own): answers of 0 to 160 fields named in any capitals, many of
  them the ones a rule sets, defaults or removes, from an application and a script: each comes with the value the rules say, others as they were.
- origin-fields: CVE-2026-34356 (a field of the application's answer mapped to the visitor's address): 136 values of `Location`, cut at each
  byte, up to 70,000 bytes long, each with four cookies, at four locations: the place the manual says, and the cookies untouched.
- long-paths: CVE-2026-44453 (a path as long as the client likes on a small stack): files and folders whose path on the disk has 4,090 to 4,099
  bytes, with and without a compressed twin, and addresses of up to 100,000 bytes at every kind of location, each thread's stack 256 KB.
- server-names: CVE-2026-44452 (the name a client asks for in TLS): the extension cut at each byte, with lengths that are wrong, names empty,
  long, of odd bytes and sent twice, over TLS 1.2, 1.3 and QUIC: a handshake or an alert, and none for an extension that is empty.
- status-lines: CVE-2026-42946 (the first line of an application's answer cut anywhere): 19 answers, whole, odd or none, over FastCGI, CGI and
  HTTP/1.1 in two pieces cut after each byte: the visitor gets the same as uncut, and never a byte the application had not sent.
- text: GHSA-wwhq-w58m-w29c (a visitor's text taken for a variable of the configuration): 21 texts such as `$host` and `{env.HOME}` as a path,
  a query, a field, a cookie and a site's name: given to the application as they are, and the site's own fields made of the right ones.

usage: python3 tests/flaws-2026-05.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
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
from urllib.parse import parse_qs, quote, quote_from_bytes, unquote_to_bytes, urlsplit

from hyperframe.frame import ContinuationFrame, HeadersFrame

spec = importlib.util.spec_from_file_location("flaws7", Path(__file__).resolve().parent / "flaws-2026-07.py")
flaws7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flaws7)
h2o, variables = flaws7.h2o, flaws7.variables  # the server, the applications and the clients of tests/h2o-flaws.py

ASKS = (h2o.h1, h2o.h2, h2o.h3)


def ask(which, srv, path, **more):
    return ASKS[which](srv, "GET", path, **({"keep": True} if which else {}), **more)


# CVE-2026-9256, CVE-2026-42945

LIMIT = 40_000
NESTED = r"""[[site]]
server_name = ["nested.test"]
@COMMON@@PHP@[[site.location]]
path = "/app/"
upstream = "http://@APP@"
proxy = { max_connections = 4, max_fails = 1000 }
[[site.rewrite]]
from = '^/n/((([^/]*)/?)(.*))$'
match = "regex"
to = "/app/$1/$2/$3/$4/$1?a=$1&b=$2&c=$3&d=$4&e=$1"
[[site.rewrite]]
from = '^/s/(((.).*))$'
match = "regex"
to = "/app.php?$1&$2&$3&$1$2$3"
[[site.rewrite]]
from = '^/c/((.)(.*))$'
match = "regex"
to = "/none/$1/$2$3?m=$1"
[[site.rewrite]]
from = '^/none/((.*)/(.*))$'
match = "regex"
when = "no_file"
to = "/app.php?one=$1&two=$2&three=$3&all=$1$1"
[[site.rewrite]]
from = '^/even/(.*)$'
match = "regex"
to = "/app.php?x=$1&y=$1"
[[site.rewrite]]
from = '^/odd/((.*))$'
match = "regex"
to = "/app/$1?x=$2"
"""


def merged(path):
    return re.sub(b"/+", b"/", path)


def in_path(b):
    return quote_from_bytes(b, "/!$&'()*+,;=:@").encode()


def in_query(b):
    return quote_from_bytes(b, "/").encode()


def made(path, asked):
    """What the rules above make of a decoded path with this query: "proxy" or "script", the path and the query; or the status."""
    kind, query = None, asked
    for step in range(2):
        if len(path) > 16_384:
            return 414
        if m := re.fullmatch(rb"/n/((([^/]*)/?)(.*))", path, re.S):
            (a, b, c, d), kind = m.groups(), "proxy"
            to, by = b"/app/%s/%s/%s/%s/%s" % (a, b, c, d, a), b"a=%s&b=%s&c=%s&d=%s&e=%s" % (*map(in_query, (a, b, c, d, a)),)
        elif m := re.fullmatch(rb"/s/(((.).*))", path, re.S):
            (a, b, c), kind = map(in_query, m.groups()), "script"
            to, by = b"/app.php", b"%s&%s&%s&%s%s%s" % (a, b, c, a, b, c)
        elif not step and (m := re.fullmatch(rb"/c/((.)(.*))", path, re.S)):
            a, b, c = m.groups()
            to, by = b"/none/%s/%s%s" % (a, b, c), b"m=" + in_query(a)
        elif step and (m := re.fullmatch(rb"/none/((.*)/(.*))", path, re.S)):
            (a, b, c), kind = map(in_query, m.groups()), "script"
            to, by = b"/app.php", b"one=%s&two=%s&three=%s&all=%s%s" % (a, b, c, a, a)
        elif m := re.fullmatch(rb"/even/(.*)", path, re.S):
            a, kind = in_query(m[1]), "script"
            to, by = b"/app.php", b"x=%s&y=%s" % (a, a)
        elif m := re.fullmatch(rb"/odd/((.*))", path, re.S):
            kind, to, by = "proxy", b"/app/" + m[1], b"x=" + in_query(m[1])
        else:
            return 404
        path, query = merged(to), by + (b"&" + query if query else b"")
        if len(path) + 1 + len(query) > LIMIT:
            return 414
        if any(p in (b".", b"..") for p in path.split(b"/")):
            return 404
        if kind:
            break
        if b"/." in path:  # a hidden name, in a location of files
            return 404
    return 414 if kind == "proxy" and len(in_path(path)) + 1 + len(query) > LIMIT else (kind, path, query)


def row_nested(srv):
    wanted, answers = [], Counter()

    def one(which, path, query):
        want = made(path, query)
        got = ask(which, srv, quote_from_bytes(path) + ("?" + query.decode() if query else ""), host="nested.test")
        if got != (want if isinstance(want, int) else 200):
            return f"{ASKS[which].__name__} {path[:60]} of {len(path)} bytes: {got}, not {want if isinstance(want, int) else 200}"
        answers[got] += 1
        if got == 200:
            wanted.append(want)
        return None

    def some(seed):
        rnd = random.Random(seed)
        which = seed % 3
        sizes = (0, 1, 2, 7, 63, 64, 255, 256, 1000, 4000, 5461, 8191, 13_000)
        for i in range(120):
            part = lambda: b"".join(rnd.choices((b"a", b"/", b"+", b"&", b"%", b"?", b"#", b" ", b"=", b"$1", b"\\"[:0], b"\xc3\xa9", b"\xff", b"\"", b"."), (9, 1, 3, 3, 3, 2, 1, 2, 1, 1, 1, 2, 2, 1, 1), k=rnd.choice(sizes)))
            path = merged(b"/" + rnd.choice((b"n", b"s", b"c")) + b"/" + part() + rnd.choice((b"", b"/" + part())))
            if len(path) > 16_300 or any(p in (b".", b"..") for p in path.split(b"/")):
                continue
            if fail := one(which, path, rnd.choice((b"", b"q=%26&q=1", b"&&"))):
                return fail
        return None

    if fail := h2o.side_by_side(range(12), some):
        return fail
    # To the byte: a result at the bound, one below and one beyond, each byte escaped or none.
    for which in range(3):
        for folder, fixed, each in (("even", len("/app.php?x=&y="), 2), ("odd", len("/app/?x="), 2)):
            for escaped in (0, 1, 2000, 4000):
                grows = 6 if folder == "even" else 4  # what a '&' adds: three bytes in a query, one in a path
                plain = (LIMIT - fixed - grows * escaped) // each
                for n in range(plain - 2, plain + 3):
                    if n + escaped + len(folder) + 2 > 16_384:
                        n = 16_384 - escaped - len(folder) - 2 + (n - plain)
                    if fail := one(which, f"/{folder}/".encode() + b"a" * n + b"&" * escaped, b""):
                        return fail
    given = [("proxy", unquote_to_bytes(t.partition("?")[0]), t.partition("?")[2].encode()) for t, _ in srv.app.asked]
    for t, _ in srv.app.asked:
        path, _, query = t.partition("?")
        if in_path(unquote_to_bytes(path)).decode() != path or len(t) > LIMIT:
            return f"the application was asked for {t[:80]} of {len(t)} bytes"
    for params, _ in srv.php.asked:
        v = variables(params)
        given.append(("script", v["SCRIPT_NAME"].encode("latin-1"), v["QUERY_STRING"].encode("latin-1")))
    left, more = Counter(wanted) - Counter(given), Counter(given) - Counter(wanted)
    cut = lambda c: [(k, a[:60], b[:60], len(a) + len(b)) for k, a, b in list(c)[:3]]
    print(f"      {len(wanted)} addresses made, answers {dict(answers)}")
    return f"{left.total()} of {len(wanted)} addresses made otherwise: {cut(left)}, not {cut(more)}" if left or more else None


# CVE-2026-45135

APPS = ("php", "wordpress", "laravel", "drupal", "grav")


def presets(root):
    (root / "www" / "public").mkdir()  # what Laravel's preset serves
    return "".join(f'[[site]]\nserver_name = ["{app}.test"]\n@COMMON@app = "{app}"\nphp = {{ socket = "@SCRIPT@", max_connections = 4 }}\n' for app in APPS)


ENDINGS = ["．php", "﹒php", "․php", ".ｐhp", ".ⓟⓗⓟ", ".𝗽𝗵𝗽", ".𝓅𝒽𝓅", ".𝖕𝖍𝖕", ".ᵖʰᵖ", ".pℎp", ".p\u200bhp", ".php\u200b", ".php\u0301", ".рhр", ".php¡", ".¡.txt", ".php ",
           b".php\xff", b".\xf0php", b".\xc1\xb0hp", b"\xc0\xaephp", b".ph\xf0", ".PHP¡", ".php7.txt"]


def row_lookalikes(srv):
    fakes = [b"poc" + (e if isinstance(e, bytes) else e.encode()) for e in ENDINGS]
    scripts = set()
    for www in (os.fsencode(srv.root / "www"), os.fsencode(srv.root / "www" / "public")):
        for name in fakes:
            os.makedirs(www + b"/in/" + name)
            for plain in (b"/" + name, b"/in/" + name + b"/plain.txt"):
                with open(www + plain, "wb") as f:
                    f.write(b"plain\n")
        for name in ("/app.php", "/index.php", "/é¡.php", "/in/poc．php/real.php"):
            with open(www + name.encode(), "w") as f:
                f.write("<?php\n")
            scripts.add(www + name.encode())
    paths = [folder + name + behind for folder in (b"/", b"/in/") for name in fakes
             for behind in (b"", b"/trigger", b".anything-after-payload.php/trigger", b".php", b"/x.php", b"/x.php/trigger", b"/plain.txt/x.php")]
    paths += [b"/app.php", "/é¡.php".encode(), "/é¡.php/trigger".encode(), "/in/poc．php/real.php".encode(), "/in/poc．php/real.php/ⓟ.ⓟⓗⓟ".encode()]
    statuses = Counter()

    def of(part):
        which, host = part
        for path in paths:
            got = ask(which, srv, quote_from_bytes(path), host=host)
            if got is None:
                return f"{path} at {host} over {ASKS[which].__name__}: no answer"
            statuses[got] += 1
        return None

    if fail := h2o.side_by_side([(which, host) for which in range(3) for host in ("localhost", *(f"{app}.test" for app in APPS))], of):
        return fail
    ran = Counter(variables(p)["SCRIPT_FILENAME"].encode("latin-1") for p, _ in srv.php.asked)
    print(f"      {statuses.total()} addresses, answers {dict(statuses)}, PHP was given {({os.fsdecode(k).partition('/www/')[2]: n for k, n in ran.items()})}")
    if other := set(ran) - scripts:
        return f"PHP was given {sorted(other)}"
    missed = {s for s in scripts - set(ran) if not s.endswith(b"/public/app.php") and b"/public/in/" not in s and "public/é".encode() not in s}  # Laravel runs index.php alone
    return f"PHP was never given {missed}" if missed else None


# CVE-2026-43951, CVE-2026-34356: an application that answers what a row told it to

class Told(socketserver.ThreadingTCPServer):
    """An HTTP application that sends, byte for byte, the answer kept under the number in the address (?k=3); with a cut
    (?k=3&cut=17) in two writes."""
    daemon_threads, request_queue_size = True, 256

    def __init__(self):
        self.answers, self.fields = {}, {}
        super().__init__(("127.0.0.1", 0), Telling)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass


class Telling(socketserver.StreamRequestHandler):
    def handle(self):
        while line := self.rfile.readline():
            fields = []
            while (field := self.rfile.readline()) not in (b"\r\n", b""):
                name, _, value = field.partition(b":")
                fields.append((name.decode("latin-1"), value.strip().decode("latin-1")))
            asked = parse_qs(urlsplit(line.split(b" ")[1].decode("latin-1")).query)
            key = int(asked["k"][0])
            self.server.fields[key] = fields
            for piece in cut_at(self.server.answers[key], int(asked.get("cut", ["0"])[0])):
                self.connection.sendall(piece)
            if "cut" in asked:
                return


def cut_at(answer, at):
    if at:
        yield answer[:at]
        time.sleep(0.01)
    yield answer[at:]


told = None  # the row's


def script_told(params):
    """The same answers from a script: the status line as a script writes it (RFC 3875 6.3.3)."""
    asked = parse_qs(variables(params)["QUERY_STRING"])
    answer = told.answers[int(asked["k"][0])]
    if "cut" not in asked:
        line, _, rest = answer.partition(b"\r\n")
        answer = b"Status: " + line.partition(b" ")[2] + b"\r\n" + rest
    for piece in cut_at(answer, int(asked.get("cut", ["0"])[0])):
        yield b"".join(h2o.record(6, piece[i:i + 65535]) for i in range(0, len(piece), 65535))
    yield h2o.record(3, bytes(8))


class Lists(h2o.H2):
    """Keeps each answer's fields as they came, one named twice too."""

    def __init__(self, *args, **kw):
        self.lists = []
        super().__init__(*args, **kw)

    def handle(self, f):
        if not hasattr(self.dec, "whole"):
            self.dec.whole = self.dec.decode
            self.dec.decode = lambda data, raw: self.lists.append(got := [(n.decode("latin-1"), v.decode("latin-1")) for n, v in self.dec.whole(data, raw=True)]) or got
        super().handle(f)


def fields_of(which, srv, path, host, asked=()):
    """The status and the fields of an answer, names in lower case, in the order they came."""
    if which == 0:
        status, head = h2o.h1(srv, "GET", path, asked, host=host, whole=True)
        return status, [(n.lower(), v[1:] if v.startswith(" ") else v) for n, _, v in (l.partition(":") for l in head.partition("\r\n\r\n")[0].split("\r\n")[1:])]
    asked = [*h2o.pseudo("GET", path, host), *((n.lower(), v) for n, v in asked)]
    if which == 1:
        if (c := getattr(h2o.kept, "lists", None)) is None or c.goaway or c.eof:
            c = h2o.kept.lists = Lists(srv.port)
        c.lists.clear()
        sid, c.next_id = c.next_id, c.next_id + 2
        block = c.enc.encode(asked, huffman=False)
        frames = [HeadersFrame(sid, data=block[:16384], flags=["END_STREAM"]), *(ContinuationFrame(sid, data=block[i:i + 16384]) for i in range(16384, len(block), 16384))]
        frames[-1].flags.add("END_HEADERS")
        c.send(b"".join(f.serialize() for f in frames))
        c.read(10, lambda f: c.goaway or sid in c.resets or c.eof or (isinstance(f, (HeadersFrame, ContinuationFrame)) and "END_HEADERS" in f.flags))
        got = c.lists[-1] if c.lists else []
    else:
        if (c := getattr(h2o.kept, "lists3", None)) is None or c.terminated:
            c = h2o.kept.lists3 = h2o.sections.connected(srv.port)
        c.h3_events.clear()
        c.events.clear()
        sid = c.quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(n.encode(), v.encode("latin-1")) for n, v in asked], end_stream=True)
        head = lambda: next((e.headers for e in c.h3_events if type(e).__name__ == "HeadersReceived" and e.stream_id == sid), None)
        c.pump(10, lambda: head() or c.terminated or any(type(e).__name__ == "StreamReset" for e in c.events))
        got = [(n.decode("latin-1"), v.decode("latin-1")) for n, v in head() or ()]
    return next((int(v) for n, v in got if n == ":status"), None), [(n, v) for n, v in got if n != ":status"]


OWN = {"server", "date", "content-length", "connection", "transfer-encoding", "alt-svc", "keep-alive"}


def merging(root):
    global told
    told = Told()
    return f"""[[site]]
server_name = ["merged.test"]
@COMMON@@PHP@[[site.location]]
path = "/told/"
upstream = "http://{told.address}"
proxy = {{ max_connections = 8, max_fails = 1000 }}
[[site.location]]
path = "/told/streamed/"
upstream = "http://{told.address}"
proxy = {{ max_connections = 8, max_fails = 1000, buffering = false }}
[[site.response_headers]]
path = "/"
set = {{ "X-Set" = "rule", "X-Set-Longer-Than-The-Application-Writes-Any" = "{'r' * 900}" }}
default = {{ "x-default" = "rule" }}
remove = ["X-GONE"]
[[site.response_headers]]
path = "/told/deep/"
when = "success"
set = {{ "X-Default" = "deep" }}
remove = ["x-deep"]
[[site.response_headers]]
path = '^/(?:told|app\\.php)/.*-x$'
match = "regex"
set = {{ "x-sEt" = "pattern" }}
"""


def ruled(path, success):
    """What the rules above say of each field at a path: set, default or removed."""
    rules = {"x-set": ("set", "rule"), "x-set-longer-than-the-application-writes-any": ("set", "r" * 900), "x-default": ("default", "rule"), "x-gone": ("remove", None)}
    if path.startswith("/told/deep/") and success:
        rules |= {"x-default": ("set", "deep"), "x-deep": ("remove", None)}
    if path.endswith("-x"):
        rules["x-set"] = ("set", "pattern")
    return rules


def by_name(fields):
    made = {}
    for n, v in fields:
        made.setdefault(n.lower(), []).append(v)
    return made


def row_merged_fields(srv):
    srv.php.records = script_told
    names = ("X-Set", "X-Default", "X-Gone", "X-Deep", "X-Free", "X-Se", "X-Setting", "Set-Cookie", "Link", "WWW-Authenticate", "X")
    answers = Counter()

    def some(seed):
        rnd = random.Random(seed)
        for i in range(150):
            key = seed * 1000 + i
            status = rnd.choice((200, 200, 201, 204, 304, 404, 500, 503))
            count, long = rnd.choice(((rnd.randrange(8), 3000), (rnd.randrange(40), 1500), (98, 600), (99, 600), (100, 600), (101, 600), (160, 300)))
            of = rnd.choice((names, names, names[:3], names[:1], names[7:8]))
            fields = [("".join(rnd.choice((c.upper(), c.lower())) for c in rnd.choice(of)), "".join(rnd.choices("ab=;, \"$1{}", k=rnd.randrange(long))).strip()) for _ in range(count)]
            length = [] if status in (204, 304) else [("Content-Length", "0")]
            told.answers[key] = f"HTTP/1.1 {status} Told\r\n".encode() + "".join(f"{n}: {v}\r\n" for n, v in fields + length).encode() + b"\r\n"
            path = rnd.choice(("/told/", "/told/deep/", "/told/streamed/", "/app.php/")) + rnd.choice(("a", "a-x"))
            got, sent = fields_of(seed % 3, srv, f"{path}?k={key}", "merged.test")
            answers[got] += 1
            whole = len(told.answers[key]) <= 65_536 - 64 and len(fields + length) <= 100
            if got != (status if whole else 502) and not (got == status and len(told.answers[key]) > 65_536 - 64):
                return f"{path} of {len(fields)} fields, {len(told.answers[key])} bytes, over {ASKS[seed % 3].__name__}: {got}, not {status if whole else 502}"
            if got != status:
                fields = []  # agensio's own error page, under the same rules
            want = by_name(fields)
            for name, (how, value) in ruled(path, got in range(200, 300) or got == 304).items():
                if how == "remove":
                    want.pop(name, None)
                elif how == "set" or name not in want:
                    want[name] = [value]
            had = {n: v for n, v in by_name(sent).items() if n not in OWN and (got == status or not n.startswith(("content-", "cache-")))}
            if had != want:
                wrong = [(n, [x[:40] for x in had.get(n, [])][:3], [x[:40] for x in want.get(n, [])][:3]) for n in had.keys() | want.keys() if had.get(n) != want.get(n)]
                return f"{path} of {len(fields)} fields, answered {got} over {ASKS[seed % 3].__name__}: (name, came, should) {wrong[:4]}"
        return None

    fail = h2o.side_by_side(range(12), some)
    print(f"      answers {dict(answers)}")
    return fail


def mapping(root):
    global told
    told = Told()
    at = lambda path, more="", host="": f'[[site.location]]\npath = "{path}"\nupstream = "http://{told.address}{more}"\nproxy = {{ max_connections = 8, max_fails = 1000{host} }}\n'
    return ('[[site]]\nserver_name = ["mapped.test"]\n@COMMON@' + at("/told/") + at("/api/", "/v1/") + at("/named/", "", ', host = "app.internal"') +
            at("/deep/er/", "/v1/base/"))


def visible(value, folder):
    """Where a Location of the application leads a visitor of mapped.test (docs/configuration.md 12), for a location's folder."""
    base = {"/api/": "/v1", "/deep/er/": "/v1/base"}.get(folder)
    m = re.match(rf"http://{re.escape(told.address)}(?=[/?#]|$)", value) or (folder == "/named/" and re.match(r"https?://(?i:app\.internal)(?=[/?#]|$)", value))
    if not m:
        return value
    rest = value[m.end():]
    if base is None:
        return "https://mapped.test" + ("" if rest.startswith("/") else "/") + rest
    if not re.match(rf"{base}(?=[/?#]|$)", rest):
        return value
    return f"https://mapped.test{folder}" + rest[len(base):].removeprefix("/")


def row_origin_fields(srv):
    origin = f"http://{told.address}"
    values = []
    for start in (origin + "/v1/base/x?y#z", "http://app.internal/v1/x", "https://APP.INTERNAL/x"):
        values += [start[:n] for n in range(len(start) + 1)]
    values += [origin + t for t in ("0/v1/", "@evil.test/", "?x", "#x", "//v1/x", "/v1", "/v1?a", "/v1#a", "/v1x", "/v1/../x", "/v1//x", "/V1/x", "/v1/base", "/v1/bas", "/v1/basex", "/v1/base//", "/%761/x", ".evil.test/", ":1/", " /x")]
    values += ["HTTP://" + told.address + "/v1/x", "https://" + told.address + "/v1/x", "//" + told.address + "/v1/x", "http:/" + told.address, "/v1/x", "v1/x", "http://", "http:///", "https://app.internal", "http://app.internal0/x", "$1", "\xff\xfe"]
    values += [origin + "/v1/" + "a" * n for n in (1, 15, 16, 17, 255, 256, 4000, 4095, 4096, 4097, 16_384, 20_000, 60_000, 65_000, 70_000)]
    values += ["/" + "b" * n for n in (4096, 16_384, 40_000, 60_000)]
    folders = ("/told/", "/api/", "/named/", "/deep/er/")
    parts = [(which, folder) for which in range(3) for folder in folders]
    answers = Counter()

    def of(part):
        which, folder = part
        for i, value in enumerate(values):
            key = i * 100 + parts.index(part)
            cookies = [f"a={value[:3000]}; Path=/v1/; Domain={told.address}", "b=" + "c" * (len(value) % 5000) + "; path=/v1", "=", ""]
            head = "HTTP/1.1 302 Found\r\n" + f"Location: {value}\r\n" + "".join(f"Set-Cookie: {c}\r\n" for c in cookies) + "Content-Length: 0\r\n\r\n"
            told.answers[key] = head.encode("latin-1")
            got, sent = fields_of(which, srv, f"{folder}x?k={key}", "mapped.test")
            answers[got] += 1
            if len(head) > 65_536 and got == 502:
                continue
            had, want = by_name(sent), visible(value.strip(), folder)
            if got != 302 or had.get("location") != [want] or had.get("set-cookie") != cookies:
                return (f"Location {value[:80]!r} of {len(value)} bytes below {folder} over {ASKS[which].__name__}: {got}, {[v[:90] for v in had.get('location', [])]}, not {want[:90]!r}; "
                        f"cookies {[c[:30] for c in had.get('set-cookie', [])]}")
        return None

    fail = h2o.side_by_side(parts, of)
    print(f"      {len(values)} places at {len(parts)} locations and protocols, answers {dict(answers)}")
    return fail


# CVE-2026-44453

STACK = 256 * 1024
PLACES = """[[site]]
server_name = ["strict.test"]
@COMMON@symlinks = "deny"
[[site]]
server_name = ["alias.test"]
@COMMON@[[site.location]]
path = "/a/longer/prefix/of/the/site/"
alias = "@ROOT@/www/"
"""


def row_long_paths(srv):
    www, name = str(srv.root / "www"), "n" * 250
    here = os.open(www, os.O_RDONLY)
    path, plain, folders = "", [("/index.html", None)], []
    for _ in range(30):  # 7,500 bytes deep; an overlay file system refuses a folder below 8,000
        os.mkdir(name, dir_fd=here)
        inner = os.open(name, os.O_RDONLY, dir_fd=here)
        os.close(here)
        here, path = inner, path + "/" + name
        os.close(os.open("f.txt", os.O_CREAT | os.O_WRONLY, 0o644, dir_fd=here))
        plain.append((path + "/f.txt", None))
        folders.append(path)
        left = 4096 - len(www) - len(path) - len("/") - len("/f.txt")  # what a name here may have for a path of 4,095 bytes and its end
        if 8 < left < 250:
            for size in range(left - 6, left + 4):
                os.mkdir("e" * size, dir_fd=here)
                for file, text in (("f.txt", b"plain"), ("f.txt.br", b"coded")):
                    fd = os.open("e" * size + "/" + file, os.O_CREAT | os.O_WRONLY, 0o644, dir_fd=here)
                    os.write(fd, text)
                    os.close(fd)
                plain.append((path + "/" + "e" * size + "/f.txt", "br"))
                folders.append(path + "/" + "e" * size)
    os.close(here)
    time.sleep(2.2)  # a file written a moment ago is not kept, and its twin not used
    answers = Counter()

    def of(part):
        which, host, before = part
        for file, twin in plain:
            size = len(www + file)
            got, sent = fields_of(which, srv, before + file, host, [("accept-encoding", "br")])
            answers[got] += 1
            fields = by_name(sent)
            coded = ["br"] if twin and size + 3 < 4096 else None
            if got != (200 if size < 4096 else 404) or (got == 200 and fields.get("content-encoding") != coded):
                return f"a file of {size} bytes of path at {host} over {ASKS[which].__name__}: {got} {fields.get('content-encoding')}"
        for folder in folders:
            size = len(www + folder)
            got, sent = fields_of(which, srv, before + folder, host)
            answers[got] += 1
            if got != (301 if size < 4096 else 404) or (got == 301 and by_name(sent)["location"] != [before + folder + "/"]):
                return f"a folder of {size} bytes of path at {host} over {ASKS[which].__name__}: {got} {str(by_name(sent).get('location'))[:80]}"
        for size in (4000, 4095, 4096, 8191, 16_384, 40_000, 100_000):
            for one in ("/" + "x" * (size - 1), "/x" * (size // 2), "/" + "%2e" * (size // 3), "/d/" + "../d/" * (size // 5), "/" + "x" * 250 + "/%41" * (size // 4)):
                got = fields_of(which, srv, before + one, host)[0]
                answers[got] += 1
                if got != (200 if "../" in one else 404):
                    return f"{one[:30]}... of {len(one)} bytes at {host} over {ASKS[which].__name__}: {got}"
        for start in ("/fallback/", "/app/", "/cgi/", "/old/", "/r/", "/private/") if host == "localhost" else ():
            for size in (4096, 16_000, 100_000):
                got = fields_of(which, srv, start + "x" * size, host)[0]
                answers[got] += 1
                want = {"/fallback/": 200, "/app/": 200, "/cgi/": 404, "/old/": 308, "/r/": 200 if size < 16_384 else 414, "/private/": 401}[start]
                if got != want:
                    return f"{start} and {size} bytes over {ASKS[which].__name__}: {got}, not {want}"
        return None

    fail = h2o.side_by_side([(which, *site) for which in range(3) for site in (("localhost", ""), ("strict.test", ""), ("alias.test", "/a/longer/prefix/of/the/site"))], of)
    print(f"      {len(plain)} files, {len(folders)} folders, answers {dict(answers)}")
    return fail


# CVE-2026-44452

def server_names():
    """Payloads of the server_name extension (RFC 6066 3), most of them none."""
    listed = lambda *names: (lambda all: struct.pack(">H", len(all)) + all)(b"".join(struct.pack(">BH", kind, len(n)) + n for kind, n in names))
    good = listed((0, b"localhost"))
    yield from (good[:n] for n in range(len(good) + 1))
    yield from (good + b"\0" * n for n in (1, 2, 200))
    yield from (struct.pack(">H", n) + good[2:] for n in (0, 1, 2, 3, 11, 13, 255, 65535))
    yield from (good[:3] + struct.pack(">H", n) + good[5:] for n in (0, 1, 8, 10, 65535))
    yield from (listed((0, name)) for name in (b"", b"\0", b".", b"..", b"localhost.", b"LOCALHOST", b"localhost\0", b"localhost\0.evil.test", b"*", b"*.test", b"a.test", b"127.0.0.1", b"::1", b"[::1]", b"\xff\xfe",
                                               b"a" * 63, b"a" * 253, b"a" * 254, b"a" * 255, b"a" * 256, b"a." * 128, b"a" * 1500, b"x.moved.test", b".moved.test", b"moved.test"))
    yield from (listed((kind, b"localhost")) for kind in (1, 255))
    yield listed((0, b"localhost"), (0, b"moved.test"))
    yield listed((0, b""), (0, b"localhost"))
    yield listed((1, b""), (0, b"localhost"))
    yield listed()


def hello(payloads, version):
    """A client's first flight over TCP whose server_name extensions are these."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode, ctx.maximum_version = False, ssl.CERT_NONE, version
    out = ssl.MemoryBIO()
    with contextlib.suppress(ssl.SSLWantReadError):
        ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname="localhost").do_handshake()
    body = out.read()[9:]  # behind the record's and the message's head
    at = 34 + 1 + body[34]  # version, random, session id
    at += 2 + int.from_bytes(body[at:at + 2], "big")  # suites
    at += 1 + body[at]  # compression
    kept, extensions = b"", body[at + 2:]
    while extensions:
        size = 4 + int.from_bytes(extensions[2:4], "big")
        kept += extensions[:size] if extensions[:2] != b"\0\0" else b""
        extensions = extensions[size:]
    made = b"".join(struct.pack(">HH", 0, len(p)) + p for p in payloads) + kept
    body = body[:at] + struct.pack(">H", len(made)) + made
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"".join(b"\x16\x03\x01" + struct.pack(">H", len(message[i:i + 16384])) + message[i:i + 16384] for i in range(0, len(message), 16384))


def row_server_names(srv):
    payloads = [[p] for p in server_names()] + [[], [next(server_names())] * 2]
    seen = Counter()

    def tcp(payloads, version):
        with socket.create_connection(("127.0.0.1", srv.port), 5) as s:
            s.sendall(hello(payloads, version))
            try:
                got = s.recv(65536)
            except ConnectionResetError:
                got = b""
        return "a hello" if got[:1] == b"\x16" and got[5:6] == b"\x02" else "an alert" if got[:1] == b"\x15" else "closed" if not got else None

    def quic(payloads):
        c = h2o.sections.credit.Client(srv.port)
        c.quic._configuration.server_name = None
        c.quic._handshake_extensions = [(0, p) for p in payloads]
        real = c.quic._serialize_transport_parameters
        c.quic._get_handshake = real
        begin = c.quic._initialize

        def initialize(peer_cid):
            begin(peer_cid)
            c.quic.tls._server_name = None
            c.quic.tls.handshake_extensions = [(0, p) for p in payloads] + c.quic.tls.handshake_extensions
        c.quic._initialize = initialize
        c.quic.connect(c.server, now=c.now())
        done = lambda: any(type(e).__name__ == "HandshakeCompleted" for e in c.events)
        c.pump(5, lambda: done() or c.terminated)
        said = "a hello" if done() else f"0x{c.terminated.error_code:x}" if c.terminated else None
        c.close()
        return said

    def one(at):
        what = payloads[at]
        for how, said in (("TLS 1.3", lambda: tcp(what, ssl.TLSVersion.TLSv1_3)), ("TLS 1.2", lambda: tcp(what, ssl.TLSVersion.TLSv1_2)), ("QUIC", lambda: quic(what))):
            if how == "QUIC" and sum(map(len, what)) > 1000:
                continue
            got = said()
            seen[how, got] += 1
            if got is None:
                return f"{[p[:40] for p in what]} over {how}: no answer"
            if got == "a hello" and any(not p for p in what):
                return f"{what} over {how}: taken"
        return None

    fail = h2o.side_by_side(range(len(payloads)), one)
    print(f"      {len(payloads)} names, answers {({f'{h}: {g}': n for (h, g), n in sorted(seen.items(), key=str)})}")
    return fail


# CVE-2026-42946

SAID = [b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-A: b\r\n\r\nthe body", b"HTTP/1.1 200\r\n\r\n", b"HTTP/1.1 200 OK\nX-A: b\n\nthe body", b"HTTP/1.1 404 Not Found", b"HTTP/1.1 ", b"H", b"HTTP: x\r\n\r\nthe body",
        b"HTTP/9.9 99999999999999999999 x\r\n\r\nthe body", b"HTTP/1.1 2\r\n\r\nthe body", b"HTTP/1.1 200 OK\r\n\r\n" + b"b" * 200, b"Status: 200 OK\r\nHTTP/1.1 200 OK\r\n\r\nthe body",
        b"Status: 404 Not Found\r\nX-A: b\r\n\r\nthe body", b"Status: 99999999999999999999\r\n\r\nthe body", b"Status:\r\n\r\nthe body", b"\r\n\r\nthe body", b"", b"X-A: b\r\n\r\n", b"HTTP/1.1 101 Switching\r\n\r\nthe body",
        b"HTTP/1.1 200 " + b"r" * 300 + b"\r\nX-A: b\r\n\r\nthe body"]


def saying(root):
    global told
    told = Told()
    told.answers = dict(enumerate(SAID))
    (root / "said").mkdir()
    for key, answer in told.answers.items():
        (root / "said" / str(key)).write_bytes(answer)
    script = root / "www" / "cgi" / "said"
    script.write_text(f"""#!/bin/sh
n=${{QUERY_STRING##*cut=}}; k=${{QUERY_STRING#k=}}; k=${{k%%&*}}
/usr/bin/head -c "$n" "{root}/said/$k"
/usr/bin/sleep 0.01
/usr/bin/tail -c +$((n + 1)) "{root}/said/$k"
""")
    script.chmod(0o755)
    limits = "max_connections = 24"
    return f"""[[site]]
server_name = ["said.test"]
@COMMON@[[site.location]]
path = ".php"
match = "suffix"
handler = "fastcgi"
fastcgi = {{ socket = "@SCRIPT@", max_connections = 4 }}
[[site.location]]
path = "/streamed.php"
match = "exact"
handler = "fastcgi"
fastcgi = {{ socket = "@SCRIPT@", max_connections = 4, buffering = false }}
[[site.location]]
path = "/cgi/"
handler = "cgi"
[[site.location]]
path = "/told/"
upstream = "http://{told.address}"
proxy = {{ {limits}, max_fails = 1000 }}
"""


def row_status_lines(srv):
    srv.php.records = script_told
    (srv.root / "www" / "streamed.php").write_text("<?php\n")
    kinds = {"FastCGI": "/app.php", "FastCGI, streamed": "/streamed.php", "CGI": "/cgi/said", "HTTP": "/told/x"}
    answers = Counter()

    def whole(path, key, cut):
        with h2o.connect(srv, plain=True) as s:
            s.sendall(f"GET {path}?k={key}&cut={cut} HTTP/1.1\r\nHost: said.test\r\nConnection: close\r\n\r\n".encode())
            got = b""
            while data := s.recv(65536):
                got += data
        head, _, body = got.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        if b"transfer-encoding: chunked" in head.lower():
            plain = b""
            while body:
                size, _, body = body.partition(b"\r\n")
                plain, body = plain + body[:int(size, 16)], body[int(size, 16) + 2:]
            body = plain
        return lines[0], tuple(l for l in lines[1:] if l.partition(b":")[0].lower().decode() not in OWN), body

    def one(part):
        kind, key = part
        said = SAID[key]
        first = None
        for cut in sorted({0, *range(1, min(len(said), 60)), *range(60, len(said), 23), max(len(said) - 1, 0)}):
            status, fields, body = got = whole(kinds[kind], key, cut)
            first = first or got
            if got != first:
                return f"{said[:50]} over {kind}, cut after {cut} bytes: {got}, not {first} as uncut"
        code = int(status.split()[1])
        answers[kind, code] += 1
        if code != 502 and (body not in said or any(f not in said.replace(b"\n", b"\r\n") for f in fields)):
            return f"{said[:50]} over {kind}: {got}"
        return None

    fail = h2o.side_by_side([(kind, key) for kind in kinds for key in range(len(SAID))], one)
    print(f"      {len(SAID)} answers, {({f'{kind}: {code}': n for (kind, code), n in sorted(answers.items())})}")
    return fail


# GHSA-wwhq-w58m-w29c

TEXTS = ["$host", "${host}", "$remote_addr", "$$host", "\\$host", "$1", "${1}", "{env.HOME}", "{http.request.host}", "{http.reverse_proxy.header.X-Of}", "%{HOME}e", "%{env:HOME}", "$ENV{HOME}", "{file./etc/passwd}", "{{.Host}}", "$(id)", "`id`",
         "$server_name$server_port", "$x-of", "%h", "%%h"]
IN_HOST = [t for t in TEXTS if re.fullmatch(r"[$\w().~-]+", t)]  # what a host's name may hold (RFC 3986 3.2.2)


def spelling(root):
    # The site takes any name: a site's own name is a host name (docs/configuration.md 1b), so the odd ones come from the visitor alone.
    return f"""[[site]]
server_name = ["plain.test", "*"]
@COMMON@@PHP@[[site.location]]
path = "/app/"
upstream = "http://@APP@"
proxy = {{ max_connections = 4, max_fails = 1000, request_headers = {{ "X-Of" = "$host|$remote_addr|$scheme|$server_name|$server_port", "X-Mine" = "a" }} }}
[[site.rewrite]]
from = '^/w/(.*)$'
match = "regex"
to = "/app/$1?was=$1"
"""


def row_text(srv):
    def of(which):
        for text in TEXTS:
            host = (text if text in IN_HOST else "plain") + ".test"
            asked = [("X-T", text), ("Referer", f"https://x/{text}"), ("User-Agent", f"{text} {text}"), ("Cookie", f"a={text}; b={text}"), ("X-Mine", text), ("X-Forwarded-For", text), ("X-Real-IP", text)]
            for path in ("/app/x?q=" + quote(text), "/w/" + quote(text), "/app.php?q=" + quote(text)):
                mark = f"{which}-{TEXTS.index(text)}-{path[1:4].strip('/.')}"
                status, _ = fields_of(which, srv, path, host, [*asked, ("X-Mark", mark)])
                if "%5C" in path and path.startswith("/w/"):  # an escaped separator is no path of a file, and is not rewritten
                    if status != 404:
                        return f"{path} at {host} over {ASKS[which].__name__}: {status}"
                    continue
                if status != 200:
                    return f"{path} at {host} over {ASKS[which].__name__}: {status}"
                script = path.startswith("/app.php")
                asks = srv.php.asked if script else srv.app.asked
                if script:
                    had = next(v for v in (variables(p) for p, _ in reversed(asks)) if v.get("HTTP_X_MARK") == mark)
                    had = {n: had.get(n) for n in ("HTTP_X_T", "HTTP_REFERER", "HTTP_USER_AGENT", "HTTP_COOKIE", "HTTP_X_MINE", "QUERY_STRING", "HTTP_HOST")}
                    want = dict(zip(had, (text, f"https://x/{text}", f"{text} {text}", f"a={text}; b={text}", text, "q=" + quote(text), host)))
                else:
                    target, had = next((t, f) for t, f in reversed(asks) if f.get(b"x-mark") == mark.encode())
                    had = {"target": target, **{n: had.get(n.encode(), b"").decode() for n in ("x-t", "referer", "user-agent", "cookie", "x-mine", "host", "x-of", "x-forwarded-for", "x-real-ip")}}
                    to = path if path.startswith("/app/") else "/app/" + had["target"][5:].partition("?")[0] + "?was=" + quote(text, safe="/")
                    if unquote_to_bytes(to.partition("?")[0]) != ("/app/" + (text if path.startswith("/w/") else "x")).encode():
                        return f"{path} over {ASKS[which].__name__}: the application was asked for {target}"
                    want = {"target": to, "x-t": text, "referer": f"https://x/{text}", "user-agent": f"{text} {text}", "cookie": f"a={text}; b={text}", "x-mine": "a", "host": host,
                            "x-of": f"{host}|127.0.0.1|https|{host}|{srv.port}", "x-forwarded-for": "127.0.0.1", "x-real-ip": "127.0.0.1"}
                if had != want:
                    return f"{path} at {host} over {ASKS[which].__name__}: " + str({n: (had[n], want[n]) for n in want if had[n] != want[n]})
        return None

    print(f"      {len(TEXTS)} texts, {len(IN_HOST)} of them in a host's name")
    return h2o.side_by_side(range(3), of)


ROWS = {"nested": (row_nested, NESTED, {"extra": f"max_header_size = {LIMIT}\n"}), "lookalikes": (row_lookalikes, presets, {}), "merged-fields": (row_merged_fields, merging, {}),
        "origin-fields": (row_origin_fields, mapping, {}), "long-paths": (row_long_paths, PLACES, {"stack": STACK, "extra": 'max_header_size = "256KB"\n'}), "server-names": (row_server_names, "", {}),
        "status-lines": (row_status_lines, saying, {}), "text": (row_text, spelling, {"catch_all": False})}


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
