#!/usr/bin/env python3
"""The requests behind the vulnerabilities h2o published on 2026-10-23, nginx on 2026-10-14 and Apache on 2026-10-01, asked of agensio: one row
each, named by its number (docs/known-vulnerabilities.md, where every row here is a check). Each holds that the server lives and
says nothing of a sanitizer, and that a file and an application are answered afterwards over every protocol.

- GHSA-8628-6j2f-ppm9 (the name of a compressed twin written past its buffer): files whose names are 200 to 255 bytes long, with
  and without twins, and paths of up to 5,000 bytes, asked for with every coding: the file, or its twin where there is one.
- CVE-2026-149023 (HTTP/2's CACHE_DIGEST frames): 32 MB of them, and digests in a field: passed over, nothing kept.
- CVE-2026-149008 (the origin's name not checked over TLS 1.3): origins whose certificate, of an authority the site trusts, is for
  another name or another address, over TLS 1.2 and TLS 1.3: 502, and the application asked nothing; the right one answers.
- CVE-2026-55368 (the access log written past its buffer): fields and addresses of 1 to 15,000 bytes that a line has to escape, in
  each of the three formats: one line a request, whole.
- CVE-2026-55367, GHSA-vp77-fwxc-6qjj (CONNECT-UDP's capsules kept; a tunnel's bytes sent before it was accepted): CONNECT
  over every protocol with bytes behind it: refused, HTTP/1.1's connection closed with nothing behind it read (RFC 9931 8), HTTP/2's
  and HTTP/3's serving on, nothing kept, the application never asked.
- GHSA-vg7p-vv4q-4272 (a stream reset while its 502 waits), CVE-2026-93479 (a value made of variables written past its buffer):
  requests to applications that are not there, reset at any moment around their answer; fields made of $-variables of 1 to 15,000 bytes.
- CVE-2026-63718 (a script's Transfer-Encoding passed on): FastCGI and CGI scripts that name a transfer coding, lengths that are not
  their body's, or bytes that look like another answer: one answer a request, framed by the server alone, and the next request on the
  connection gets its own.
- CVE-2026-63292 (a Host field of more than 8,192 bytes written past its buffer): names of 255 to 60,000 bytes under a max_header_size
  that takes them, to a redirect, a script and an application: the whole name or a refusal, never a part of it.
- CVE-2026-47360 (a credential the settings take out reaches the application behind an internal redirect): passwords on paths that
  rewrite rules, try_files and no_file rules lead into, out of and between: an application is given the Authorization only where no
  rule the request met takes it out.
- CVE-2026-42356 (the wrong handler behind an internal redirect): from a folder of CGI scripts to an executable file outside it, by a
  rewrite rule, a missing script and a script's own Location: the file is served as it is and never run; and into a script: it runs.
- CVE-2026-57941 (a buffer a connection's streams share, used by two at once): up to 60 HTTP/2 requests of eight kinds in one write, with
  resets, SETTINGS and small windows among them: every answer is the one its request asked for, byte for byte.

usage: python3 tests/flaws-2026-10.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import gzip
import importlib.util
import itertools
import json
import os
from pathlib import Path
import random
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time

from hyperframe.frame import DataFrame, HeadersFrame, PingFrame, RstStreamFrame, SettingsFrame

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server, its applications and its clients

KEPT = {"keep": True}  # HTTP/2 and HTTP/3: on the connection of the request before
SIZES = (1, 15, 16, 17, 255, 256, 1023, 1024, 4095, 4096, 4097, 8191, 8192, 15000)


# GHSA-8628-6j2f-ppm9

TWINS = ('[[site]]\nserver_name = ["twins.test"]\n@COMMON@'
         '[[site]]\nserver_name = ["made.test"]\n@COMMON@response_compression = true\n')


def row_twins(srv):
    www, text = srv.root / "www", b"the file itself\n" * 200
    names = {("n" * n) + ".css": n + 4 for n in (196, 247, 248, 249, 250, 251)}
    for name, size in names.items():
        (www / name).write_bytes(text)
        for ending, twin in ((".gz", gzip.compress(text)), (".br", b"not brotli, never read"), (".zst", b"no twin of agensio's")):
            if size + len(ending) <= 255:  # the longest name a folder takes
                (www / (name + ending)).write_bytes(twin)
    time.sleep(2.2)  # a file just written is served as it is, without a twin (file_settled)
    deep = ["d" * 200 + "/" + "x" * n for n in (1, 54, 55, 56)] + ["d/" * (n // 2) + "x" for n in (4000, 4080, 4090, 4094, 4096, 4098, 5000)]
    for host in ("twins.test", "made.test"):
        for ask, kept in ((h2o.h1, {}), (h2o.h2, KEPT), (h2o.h3, KEPT)):
            for codings in ("br", "gzip", "zstd", "br, gzip, zstd", "identity", "br;q=0, *"):
                for name, size in names.items():
                    status, head = ask(srv, "GET", f"/{name}", [("Accept-Encoding", codings)], host=host, whole=True, **kept)
                    if status != 200:
                        return f"a name of {size} bytes, {codings}, {host} over {ask.__name__}: {status}"
                    if host == "twins.test" and size + 3 > 255 and "content-encoding" in head.lower():
                        return f"a name of {size} bytes, {codings}: a twin that cannot be there"
                for path in deep:
                    if (got := ask(srv, "GET", f"/{path}", [("Accept-Encoding", codings)], host=host, **kept)) != 404:
                        return f"a path of {len(path)} bytes, {codings}, {host} over {ask.__name__}: {got}"
    return None


# CVE-2026-149023

def row_digests(srv):
    before = h2o.memory(srv)
    c = h2o.H2(srv.port)
    for i in range(2048):
        kind, stream = (0x0D, 0) if i % 2 else (0x0D, 1)
        c.send((16384).to_bytes(3, "big") + bytes([kind, 1]) + stream.to_bytes(4, "big") + os.urandom(16384))
        if c.goaway:
            break
    for ask in (h2o.h1, h2o.h2, h2o.h3):
        for size in SIZES:
            if (got := ask(srv, "GET", "/", [("Cache-Digest", "A" * size)])) != 200:
                return f"a Cache-Digest of {size} bytes over {ask.__name__}: {got}"
    grown = h2o.memory(srv) - before
    c.sock.close()
    return f"{grown} MB more memory held after 32 MB of digests" if grown > 16 else None


# CVE-2026-149008

def authority(folder):
    run = lambda *args: subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=folder)
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    run("req", "-x509", *key, "-days", "2", "-subj", "/CN=the authority", "-keyout", "ca.key", "-out", "ca.pem")
    for name, of in (("right", "DNS:right.example"), ("other", "DNS:other.example,DNS:*.right.example,DNS:right.example.net"), ("address", "IP:127.0.0.1"), ("other-address", "IP:127.0.0.2")):
        run("req", *key, "-subj", f"/CN={'right.example' if name == 'other' else name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        (folder / f"{name}.ext").write_text(f"subjectAltName={of}\n")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.pem")


def origins(folder):
    """An origin for each certificate and version of TLS, and the site's locations of them: /named/... by name, /plain/... by address."""
    made, text = {}, '[[site]]\nserver_name = ["origins.test"]\n@COMMON@'
    for name in ("right", "other", "address", "other-address"):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = version
            context.load_cert_chain(folder / f"{name}.pem", folder / f"{name}.key")
            app = h2o.Application(context=context)
            made[name, version] = app
            for how, tls in (("named", ', server_name = "right.example"'), ("plain", "")):
                for body in ("whole", "streamed"):
                    text += (f'[[site.location]]\npath = "/{how}/{name}/{version.name}/{body}/"\nupstream = "https://{app.address}"\n'
                             f'proxy = {{ tls = {{ ca = "{folder}/ca.pem"{tls} }}, max_fails = 1000{", buffering = false, request_buffering = false" if body == "streamed" else ""} }}\n')
    return made, text


def row_origin_name(srv):
    good = {("named", "right"), ("plain", "address")}

    def of_origin(part):
        (name, version), app = part
        for how in ("named", "plain"):
            for body in ("whole", "streamed"):
                for ask in (h2o.h1, h2o.h2, h2o.h3):
                    for method in ("GET", "POST"):
                        app.asked.clear()
                        want = 200 if (how, name) in good else 502
                        path = f"/{how}/{name}/{version.name}/{body}/x"
                        for _ in range(2):  # the second one would take a session of the first
                            got = ask(srv, method, path, body=b"hello" if method == "POST" else None, host="origins.test")
                            if got != want:
                                return f"{method} {path} over {ask.__name__}: {got}, not {want}"
                        if want == 502 and app.asked:
                            return f"{method} {path} over {ask.__name__}: the application was asked for {app.asked[0][0]}"
        return None

    return h2o.side_by_side(list(srv.origins.items()), of_origin)


# CVE-2026-55368

def row_log(srv):
    file, log = srv.root / "agensio.toml", srv.root / "access.log"
    text, bad = file.read_text(), {"high": "\xe9\xff\x80", "quotes": '"\\', "tab": "\t"}
    for form in ("vhost_combined", "combined", "json"):
        file.write_text(text.replace("[log]\n", f'[log]\nformat = "{form}"\n', 1))
        srv.process.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        start, asked = log.stat().st_size if log.exists() else 0, 0
        for ask in (h2o.h1, h2o.h2, h2o.h3):
            for size in SIZES:
                for value in bad.values():
                    long = "a" + (value * size)[:size - 1 if value.isascii() else size // 2] + "b"  # python-hpack writes two bytes for each of these
                    for path, fields in (("/", [("User-Agent", long)]), ("/", [("Referer", long)]), ("/" + "%e9" * (size // 3), [])):
                        ask(srv, "GET", path, fields, **(KEPT if ask is not h2o.h1 else {}))
                        asked += 1
        for ask in (h2o.h2, h2o.h3):  # the last answers are read to their end: a line is written when its request is over
            ask(srv, "GET", "/", **KEPT)
            asked += 1
        h2o.kept.h2.sock.close()
        h2o.kept.h3.pump(0.2)
        h2o.kept.h3.close()
        h2o.kept.h2 = h2o.kept.h3 = None
        time.sleep(1.5)  # a worker writes its lines once a second
        with log.open("rb") as f:
            f.seek(start)
            lines = f.read().split(b"\n")[:-1]
        if len(lines) != asked:
            return f"{form}: {len(lines)} lines for {asked} requests"
        for line in lines:
            if any(b < 32 or b == 127 for b in line) or (form != "json" and max(line) > 126):
                return f"{form}: a byte not escaped in {line[:200]!r}"
            if form == "json":
                json.loads(line)
            elif line.replace(b"\\x22", b"").count(b'"') != 6:
                return f"{form}: not three fields in quotes in {line[:200]!r}"
    return None


# CVE-2026-55367, GHSA-vp77-fwxc-6qjj

def row_connect(srv):
    inner = b"GET /app/inner HTTP/1.1\r\nHost: localhost\r\n\r\n"
    for target in ("localhost:443", "whole.test:443", "db.example:5432", "127.0.0.1:22", "[::1]:443", "localhost:", "localhost:0"):
        for fields in ("", "Content-Length: 5\r\n", "Transfer-Encoding: chunked\r\n", "Expect: 100-continue\r\n", "Connection: keep-alive\r\n"):
            with h2o.connect(srv) as s:
                s.settimeout(10)
                s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target.rpartition(':')[0]}\r\n{fields}\r\n".encode() + inner)
                got = b""
                try:
                    while data := s.recv(65536):
                        got += data
                except TimeoutError:
                    return f"CONNECT {target} with {fields!r}: the connection stays open"
                except OSError:
                    pass  # closed with bytes of ours unread
            if not got.startswith((b"HTTP/1.1 400", b"HTTP/1.1 405")) or got.count(b"HTTP/1.1 ") != 1:
                return f"CONNECT {target} with {fields!r}: {got[:80]!r}, {got.count(b'HTTP/1.1 ')} answers"
    before = h2o.memory(srv)
    for more in ([], [(":protocol", "connect-udp"), (":scheme", "https"), (":path", "/.well-known/masque/udp/192.0.2.1/443/")], [(":protocol", "websocket"), (":scheme", "https"), (":path", "/app/ws")]):
        frames = [(":method", "CONNECT"), (":authority", "localhost:443"), *more, ("capsule-protocol", "?1")]
        c = h2o.H2(srv.port)
        for _ in range(40):
            sid = c.headers(frames, False)
            for _ in range(3):
                c.send(DataFrame(sid, data=bytes(16384)).serialize())  # a capsule without an end
        c.read(0.5)
        if c.goaway or c.answer(c.headers(h2o.pseudo("GET", "/", "localhost"), True))[0] != "200":
            return f"{more or 'a plain CONNECT'} over HTTP/2: the connection serves no more: {c.goaway}"
        if any(f.fields.get(":status", "").startswith("2") for f in c.frames if hasattr(f, "fields") and f.stream_id != c.next_id - 2):
            return f"{more or 'a plain CONNECT'} over HTTP/2: accepted"
        c.sock.close()
        if (got := h2o.h3(srv, "", "", frames=frames, body=bytes(60000))) is not None and got < 400:
            return f"{more or 'a plain CONNECT'} over HTTP/3: {got}"
    if grown := max(0, h2o.memory(srv) - before - 16):
        return f"{grown + 16} MB more memory held after the capsules"
    asked = [t for t, _ in srv.app.asked]
    return f"the application was asked for {asked[:3]}" if asked else None


# GHSA-vg7p-vv4q-4272, CVE-2026-93479

VALUES = ('[[site]]\nserver_name = ["values.test"]\n@COMMON@'
          '[[site.location]]\npath = "/v/"\nupstream = "http://@APP@"\nproxy = { request_headers = { "X-One" = "$host $remote_addr $scheme", "X-Two" = "$host$host$host$host" } }\n'
          "[[site.redirect]]\nfrom = \"/from/\"\nto = \"https://www.values.test/to/\"\nstatus = 308\n")


def row_values(srv):
    for ask in (h2o.h1, h2o.h2, h2o.h3):
        for size in SIZES:
            path = "/v/" + "p" * size
            srv.app.asked.clear()
            if (got := ask(srv, "GET", path, host="values.test")) != 200:
                return f"an address of {size} bytes over {ask.__name__}: {got}"
            target, fields = srv.app.asked[-1]
            if (target, fields.get(b"x-one"), fields.get(b"x-two")) != (path, b"values.test 127.0.0.1 https", b"values.test" * 4):
                return f"over {ask.__name__} the application was given {target[:60]}, {fields.get(b'x-one')}, {fields.get(b'x-two')}"
            status, head = ask(srv, "GET", "/from/" + "%C3%A9" * (size // 6), host="values.test", whole=True)
            if status not in (301, 302, 307, 308) or f"https://www.values.test/to/{'%C3%A9' * (size // 6)}\r\n" not in head:
                return f"a redirect of {size} bytes over {ask.__name__}: {status} {head[:200]!r}"
    return None


def row_late_error(srv):
    end = time.monotonic() + 12

    def client(n):
        rnd = random.Random(n)
        while time.monotonic() < end and srv.process.poll() is None:
            c, sids = h2o.H2(srv.port), []
            for _ in range(rnd.randint(1, 20)):
                body = rnd.random() < 0.5
                sids.append(c.headers(h2o.pseudo("POST" if body else "GET", rnd.choice(("/refused", "/no-socket", "/list", "/deaf", "/refused-streamed", "/tls/x")), "localhost"), not body))
                if body and rnd.random() < 0.7:
                    c.send(DataFrame(sids[-1], data=bytes(rnd.choice((1, 5000)))).serialize())
            c.read(rnd.choice((0.0, 0.001, 0.003, 0.01, 0.98, 1.0, 1.05)))  # connect_timeout of /deaf is 1 s
            c.send(b"".join(RstStreamFrame(s, error_code=8).serialize() for s in rnd.sample(sids, rnd.randint(1, len(sids)))))
            c.read(rnd.choice((0.0, 0.01)))
            c.sock.close()

    with ThreadPoolExecutor(16) as pool:
        for w in [pool.submit(client, n) for n in range(16)]:
            w.result()
    return None


# CVE-2026-63718

SCRIPTS = "".join(f'[[site]]\nserver_name = ["{name}.test"]\n@COMMON@[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\n'
                  f'fastcgi = {{ socket = "@SCRIPT@"{more} }}\n[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n' for name, more in (("whole-script", ""), ("streamed-script", ", buffering = false")))
OTHER = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil"
CHUNKS = b"5\r\nhello\r\n0\r\n\r\n" + OTHER
SAYS = [(f"{name}: {value}", body) for name in ("Transfer-Encoding", "transfer-encoding", "TRANSFER-ENCODING")
        for value in ("chunked", "Chunked", "gzip", "identity", "chunked, chunked", "xchunked", "\tchunked", "") for body in (CHUNKS, b"hello", b"")]
SAYS += [(f"{first}\r\n{second}", CHUNKS) for a, b in (("Transfer-Encoding: chunked", "Content-Length: 3"), ("Content-Length: 3", "Content-Length: 90"), ("Content-Length: 5", "content-length: 5"))
         for first, second in ((a, b), (b, a))]
SAYS += [(f"Content-Length: {n}", CHUNKS) for n in ("0", "3", str(len(CHUNKS)), "5000", "3, 3", "-1", "+3", "0x3", "3 3", "", "99999999999999999999999")]
SAYS += [(line, CHUNKS) for line in ("Connection: close, Transfer-Encoding", "Transfer-Encoding : chunked", " Transfer-Encoding: chunked", "Upgrade: h2c", "Trailer: X-A", "Status: 204", "Status: 304", "Status: 101", "Status: 100")]


def split(got, head_only):
    """(status, names, body, whole or cut, what follows) of the first HTTP/1.1 answer, read by RFC 9112 6.3."""
    head, end, rest = got.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status, fields = int(lines[0].split()[1]), [(n.lower(), v.strip()) for n, _, v in (l.partition(":") for l in lines[1:])]
    if head_only or status in (204, 304):
        return status, fields, b"", True, rest
    if ("transfer-encoding", "chunked") in fields:
        body = b""
        while True:
            size, line, rest = rest.partition(b"\r\n")
            if not line:
                return status, fields, body, False, b""
            n = int(size, 16)
            body, rest = body + rest[:n], rest[n:]
            if len(rest) < 2:
                return status, fields, body, False, b""
            assert rest[:2] == b"\r\n", rest[:20]
            rest = rest[2:]
            if not n:
                return status, fields, body, True, rest
    if not any(f == "content-length" for f, _ in fields):  # to the connection's end
        return status, fields, rest, True, b""
    n = int(next(v for f, v in fields if f == "content-length"))
    return status, fields, rest[:n], len(rest) >= n, rest[n:]


def row_script(srv):
    www = srv.root / "www"
    (www / "cgi" / "say").write_text('#!/bin/sh\ncat "$0.txt"\n')
    (www / "cgi" / "say").chmod(0o755)
    counted = {}
    for says, body in SAYS:
        said = f"Content-Type: text/plain\r\n{says}\r\n\r\n".encode("latin-1") + body
        srv.php.says = said
        (www / "cgi" / "say.txt").write_bytes(said)
        for host in ("whole-script.test", "streamed-script.test"):
            for path in ("/app.php", "/cgi/say"):
                for method in ("GET", "HEAD"):
                    what = f"{says!r} and {len(body)} bytes, {method} {path} of {host}"
                    with h2o.connect(srv) as s:
                        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\nGET /index.html HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                        got = b""
                        while data := s.recv(65536):
                            got += data
                    status, fields, sent, whole, rest = split(got, method == "HEAD")
                    counted[status] = counted.get(status, 0) + 1
                    framing = [(n, v) for n, v in fields if n in ("transfer-encoding", "content-length")]
                    if len(framing) > 1 or any(n == "transfer-encoding" and v != "chunked" for n, v in framing) or {"upgrade", "trailer"} & {n for n, _ in fields}:
                        return f"{what}: framed by {framing}, {fields}"
                    if status == 200 and not body.startswith(sent) or (status, whole) == (200, True) and method == "GET" and sent != body and "ontent-" not in says:
                        return f"{what}: the body is {sent!r}"
                    if whole and (rest.count(b"HTTP/1.1 ") != 1 or split(rest, False)[0::2] != (200, b"hello\n", b"")):
                        return f"{what}: the next request is answered {rest[:200]!r}"
                h2 = h2o.kept.h2 = getattr(h2o.kept, "h2", None) or h2o.H2(srv.port)
                sid = h2.headers(h2o.pseudo("GET", path, host), True)
                status, sent = h2.answer(sid)
                fields = next((f.fields for f in h2.frames if isinstance(f, HeadersFrame) and f.stream_id == sid), {})
                if {"transfer-encoding", "connection", "upgrade", "trailer"} & set(fields) or status and int(fields.get("content-length", len(sent))) != len(sent) and status not in ("204", "304"):
                    return f"{says!r}, {path} of {host} over HTTP/2: {fields}, {len(sent)} bytes"
                _, head = h2o.h3(srv, "GET", path, host=host, whole=True, **KEPT)
                if re.search("(?m)^(transfer-encoding|connection|upgrade|trailer):", head):
                    return f"{says!r}, {path} of {host} over HTTP/3: {head!r}"
    srv.php.says = None
    print(f"      answers by status: {dict(sorted(counted.items()))}")
    return None if counted.get(200, 0) > 200 else "too few answers to say anything"


# CVE-2026-63292

LONG_PORTS = [(h2o.free_port(), h2o.free_port()) for _ in range(2)]  # addresses of their own, each with one site that takes every name
LONG = "".join(f'[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{port}"]\nhttp = {{ listen = ["127.0.0.1:{plain}"], mode = "{mode}" }}\n'
               'root = "@ROOT@/www"\ntls = { cert = "@ROOT@/cert.pem", key = "@ROOT@/key.pem" }\n@PHP@' for (port, plain), mode in zip(LONG_PORTS, ("redirect", "serve")))


def row_long_host(srv):
    sites = [("proxied", srv, "/x")]
    for ports, name, path in zip(LONG_PORTS, ("redirected", "script's"), ("/x", "/app.php")):
        at = copy.copy(srv)
        at.port, at.plain = ports
        sites.append((name, at, path))
    kinds = {}
    for size in (255, 8191, 8192, 8193, 60_000):
        said = {"the certificate's": "a" * (size - 5) + ".test", "labels": ("a" * 60 + ".") * (size // 61) + "test", "digits": "1." * (size // 2) + "1", "an address": "[" + "1:" * (size // 2) + "1]"}
        for (kind, name), (ask, plain, ends), (site, at, path) in itertools.product(said.items(), ((h2o.h1, True, ("", ":443", ".")), (h2o.h2, True, ("", ":443", ".")), (h2o.h1, False, ("",)), (h2o.h2, False, ("",)), (h2o.h3, False, ("",))), sites):
            for host in (name + end for end in ends):
                at.app.asked.clear()
                at.php.asked.clear()
                status, head = ask(at, "GET", path, host=host, whole=True, **({"plain": True} if plain else {}))
                what = f"{kind} of {size} bytes{host[len(name):]}, the {site} site over {ask.__name__}{' without TLS' if plain else ''}: {status}"
                kinds[status] = kinds.get(status, 0) + 1
                if status is None and (kind != "an address" or ask is h2o.h1):  # no address: a malformed request over HTTP/2 and HTTP/3
                    return f"{what}, no answer; the server: {srv.process.poll()}"
                if (to := re.search(r"(?im)^location: (.*?)\r?$", head)) and not to[1].startswith(f"https://{name}"):
                    return f"{what}, a Location of {len(to[1])} bytes, {to[1][:80]!r}"
                given = [f.get(b"host", b"") for _, f in at.app.asked] + [host.encode() if host.encode() in p else b"" for p, _ in at.php.asked]
                if given != ([host.encode()] if status == 200 else []):
                    return f"{what}, the application was given {[len(g) for g in given]} bytes of a name of {len(host)}"
    print(f"      answers by status: {dict(sorted(kinds.items(), key=str))}")
    return None if kinds[200] > 150 and kinds[308] > 80 else "too few answers to say anything"


# CVE-2026-47360

GUARDED = ('[[site]]\nserver_name = ["guarded.test"]\n@COMMON@@PHP@' +
           "".join(f'[[site.location]]\npath = "/{p}/"\nupstream = "http://@APP@"\n' for p in ("strip", "pass", "open")) +
           "".join(f'[[site.auth]]\npath = "/{p}"\nusers = "@ROOT@/users"\ncredentials = "{how}"\n' for p, how in (("strip", "strip"), ("pass", "pass"), ("php-strip", "strip"), ("php-pass", "pass"))) +
           "".join(f"[[site.rewrite]]\nfrom = '^{a}/(.*)$'\nmatch = \"regex\"\nto = \"{b}\"\n{more}" for a, b, more in (
               ("/strip/out", "/open/$1", ""), ("/pass/out", "/open/$1", ""), ("/open/in-strip", "/strip/$1", ""), ("/open/in-pass", "/pass/$1", ""), ("/pass/strip", "/strip/$1", ""), ("/strip/pass", "/pass/$1", ""),
               ("/to-strip", "/strip/$1", ""), ("/php-strip/out", "/app.php", ""), ("/php-pass/out", "/app.php", ""), ("/to-php-strip", "/php-strip/app.php", ""), ("/strip/php", "/php-pass/app.php", ""),
               ("/missing", "/strip/$1", 'when = "no_file"\n'), ("/php-strip/none", "/open/$1", 'when = "no_file"\n'))) +
           '[[site.location]]\npath = "/tried/"\ntry_files = ["$uri", "/strip/x"]\n[[site.location]]\npath = "/tried-php/"\ntry_files = ["$uri", "/php-strip/app.php"]\n')
# path: (needs the password, the application is given it)
MEETS = {"/strip/x": (True, False), "/pass/x": (True, True), "/open/x": (False, True), "/strip/out/x": (True, False), "/pass/out/x": (True, True), "/open/in-strip/x": (True, False), "/open/in-pass/x": (True, True),
         "/pass/strip/x": (True, False), "/strip/pass/x": (True, False), "/to-strip/x": (True, False), "/missing/x": (True, False), "/tried/x": (True, False), "/tried-php/x": (True, False), "/php-strip/none/x": (True, False),
         "/php-strip/app.php": (True, False), "/php-pass/app.php": (True, True), "/php-strip/out/x": (True, False), "/php-pass/out/x": (True, True), "/to-php-strip/x": (True, False), "/strip/php/x": (True, False)}


def row_credential(srv):
    for folder in ("php-strip", "php-pass"):
        (srv.root / "www" / folder).mkdir()
        (srv.root / "www" / folder / "app.php").write_text("<?php\n")
    for ask in (h2o.h1, h2o.h2, h2o.h3):
        for path, (guarded, given) in MEETS.items():
            for method, body in (("GET", None), ("POST", b"a body")):
                for value, right in (("Basic YWRhOnNlY3JldA==", True), ("Basic YWRhOm5v", False), (None, False)):
                    srv.app.asked.clear()
                    srv.php.asked.clear()
                    got = ask(srv, method, path, [("Authorization", value)] if value else [], body=body, host="guarded.test")
                    what, want = f"{method} {path} over {ask.__name__} with {value}", 200 if right or not guarded else 401
                    if got != want:
                        return f"{what}: {got}, not {want}"
                    asked = [b"authorization" in f for _, f in srv.app.asked] + [b"HTTP_AUTHORIZATION" in p or b"PHP_AUTH_PW" in p for p, _ in srv.php.asked]
                    if asked != ([value is not None and given] if want == 200 else []):
                        return f"{what}: the application was given the credential: {asked}"
    return None


# CVE-2026-42356

HANDLERS = ('[[site]]\nserver_name = ["handlers.test"]\n@COMMON@@PHP@[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n'
            '[[site.location]]\npath = "/tried/"\ntry_files = ["$uri", "/tools/tool.sh"]\n' +
            "".join(f"[[site.rewrite]]\nfrom = '{a}'\nmatch = \"regex\"\nto = \"{b}\"\n{more}" for a, b, more in (
                ("^/cgi/to-tool$", "/tools/tool.sh", ""), ("^/cgi/none-.*$", "/tools/tool.sh", 'when = "no_file"\n'), ("^/x/.*\\.php$", "/tools/tool.sh", ""), ("^/tools/to-cgi$", "/cgi/runs", ""),
                ("^/tools/to-php$", "/app.php", ""), ("^/cgi/to-php$", "/app.php", ""), ("^/tools/none-.*$", "/cgi/runs", 'when = "no_file"\n'))))


def row_handler(srv):
    www, ran = srv.root / "www", srv.root / "ran"
    (www / "tools").mkdir()
    tool, runs = f"#!/bin/sh\ntouch {ran}\necho Content-Type: text/plain\necho\necho ran\n", "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\nruns'\n"
    for path, text in (("tools/tool.sh", tool), ("cgi/runs", runs), ("cgi/goes", "#!/bin/sh\nprintf 'Location: /tools/tool.sh\\n\\n'\n")):
        (www / path).write_text(text)
        (www / path).chmod(0o755)
    wants = {"/tools/tool.sh": tool, "/cgi/to-tool": tool, "/cgi/none-x": tool, "/tried/x": tool, "/x/a.php": tool, "/cgi/runs": "runs", "/tools/to-cgi": "runs", "/tools/none-x": "runs", "/tools/to-php": "app 0", "/cgi/to-php": "app 0"}
    c = h2o.H2(srv.port)
    for path, want in wants.items():
        got = c.answer(c.headers(h2o.pseudo("GET", path, "handlers.test"), True))
        if got != ("200", want.encode()) or ran.exists():
            return f"{path}: {got}, not {want!r}; the tool ran: {ran.exists()}"
    c.sock.close()
    srv.php.says = b"Location: /tools/tool.sh\r\n\r\n"
    for path in ("/cgi/goes", "/app.php"):
        for ask in (h2o.h1, h2o.h2, h2o.h3):
            status, head = ask(srv, "GET", path, host="handlers.test", whole=True)
            if status != 302 or "/tools/tool.sh" not in head or ran.exists():
                return f"{path}, whose script answers with a Location, over {ask.__name__}: {status}; the tool ran: {ran.exists()}"
    srv.php.says = None
    return None


# CVE-2026-57941

MIXED = ('[[site]]\nserver_name = ["mixed.test"]\n@COMMON@[[site.location]]\npath = "/app/"\nupstream = "http://@APP@"\nproxy = { max_connections = 32, queue_depth = 10000, queue_wait = 60 }\n'
         '[[site.redirect]]\nfrom = "/old/"\nto = "/new/"\nstatus = 308\n[[site.auth]]\npath = "/private"\nusers = "@ROOT@/users"\n')


def row_mixed(srv):
    big = bytes(i * 7 % 251 for i in range(70_000))
    (srv.root / "www" / "big.txt").write_bytes(big)
    time.sleep(2.2)  # settled, so that it is cached
    end, answered = time.monotonic() + 10, []

    def client(n):
        rnd, count = random.Random(n), 0
        while time.monotonic() < end and srv.process.poll() is None:
            c = h2o.H2(srv.port)
            for _ in range(rnd.randint(1, 4)):
                out, want, dropped = b"", {}, set()
                for _ in range(rnd.randint(1, 60)):
                    tag, size = "%x" % rnd.getrandbits(rnd.choice((8, 64, 400, 4000))), rnd.randint(0, 3000)
                    method, path, answer = rnd.choice((
                        ("GET", "/", ("200", b"hello\n")), ("GET", "/none-" + tag, ("404", None)), ("GET", "/old/" + tag, ("308", None)), ("GET", "/big.txt?" + tag, ("200", big)),
                        ("HEAD", "/big.txt", ("200", b"")), ("POST", "/app/" + tag, ("200", b"app %d" % size)), ("GET", "/app/" + tag, ("200", b"app 0")), ("GET", "/private/" + tag, ("401", None))))
                    fields = [*h2o.pseudo(method, path, "mixed.test"), ("x-tag", tag)]
                    sid, frame = c.headers_frame(fields, method != "POST")
                    out += frame
                    if method == "POST":
                        out += DataFrame(sid, data=bytes(size), flags=["END_STREAM"]).serialize()
                    want[sid] = (*answer, tag if path.startswith("/old/") else None)
                    more = rnd.random()
                    if more < 0.1:
                        victim = rnd.choice(list(want))
                        if victim not in dropped:
                            out += RstStreamFrame(victim, error_code=8).serialize()
                            dropped.add(victim)
                    elif more < 0.2:
                        out += SettingsFrame(0, settings={SettingsFrame.HEADER_TABLE_SIZE: rnd.choice((0, 64, 300, 4096)), SettingsFrame.INITIAL_WINDOW_SIZE: rnd.choice((0, 1, 1000, 65535, 2**31 - 1))}).serialize()
                    elif more < 0.25:
                        out += PingFrame(0, opaque_data=bytes(8)).serialize()
                out += SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 2**31 - 1}).serialize()  # and what waited for a window goes on
                at = 0
                while at < len(out):
                    step = rnd.choice((len(out), 1 + rnd.randrange(5000)))
                    c.send(out[at:at + step])
                    at += step
                for sid, (status, body, to) in want.items():
                    if sid in dropped:
                        continue
                    got = c.answer(sid, 20)
                    fields = next((f.fields for f in c.frames if f.stream_id == sid and isinstance(f, HeadersFrame)), {})
                    if got[0] != status or body is not None and got[1] != body or to and not fields.get("location", "").endswith("/new/" + to):
                        return f"client {n}, stream {sid}: {got[0]} with {len(got[1])} bytes {got[1][:40]!r}, {fields.get('location', '')[:80]}, not {status} {(body or b'')[:40]!r} {(to or '')[:80]}; {c.goaway} {c.resets.get(sid)}"
                    count += 1
                c.frames.clear()
            c.sock.close()
        answered.append(count)
        return None

    with ThreadPoolExecutor(8) as pool:
        fail = next((f for f in [w.result() for w in [pool.submit(client, n) for n in range(8)]] if f), None)
    print(f"      {sum(answered)} answers compared")
    return fail


ROWS = {"twins": (row_twins, TWINS), "digests": (row_digests, ""), "origin-name": (row_origin_name, None), "log": (row_log, ""), "connect": (row_connect, ""),
        "values": (row_values, VALUES), "late-error": (row_late_error, ""), "script": (row_script, SCRIPTS), "long-host": (row_long_host, LONG), "credential": (row_credential, GUARDED),
        "handler": (row_handler, HANDLERS), "mixed": (row_mixed, MIXED)}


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
        what, more = ROWS[name]
        started, made = time.monotonic(), {}
        with tempfile.TemporaryDirectory(prefix="agensio-flaws-") as directory:
            (Path(directory) / "ca").mkdir()
            if name in ("digests", "connect"):  # these look at the memory held: the sanitizer keeps 256 MB of what is freed
                os.environ["ASAN_OPTIONS"] = ":".join(filter(None, (os.environ.get("ASAN_OPTIONS"), "quarantine_size_mb=4")))
            if more is None:
                authority(Path(directory) / "ca")
                made, more = origins(Path(directory) / "ca")
            try:
                app = script = None  # the server's own, where a row's sites name none
                if "@APP@" in more:
                    app = h2o.Application()
                    more = more.replace("@APP@", app.address)
                if "@SCRIPT@" in more:
                    script = h2o.Application(fastcgi=True)
                    more = more.replace("@SCRIPT@", script.address)
                srv = h2o.Server(args.binary, directory, 'max_header_size = "128KB"\n' if name == "long-host" else "", 0, more)
            except AssertionError as e:
                print(f"FAIL  {name}: {e}")
                return 1
            srv.origins = made
            srv.app, srv.php = app or srv.app, script or srv.php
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
