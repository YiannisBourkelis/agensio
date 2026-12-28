#!/usr/bin/env python3
"""The requests behind the vulnerabilities h2o published on 2026-10-23 and nginx on 2026-10-14, asked of agensio: one row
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

usage: python3 tests/flaws-2026-10.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import importlib.util
import json
import os
from pathlib import Path
import random
import signal
import ssl
import subprocess
import sys
import tempfile
import time

from hyperframe.frame import DataFrame, RstStreamFrame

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


ROWS = {"twins": (row_twins, TWINS), "digests": (row_digests, ""), "origin-name": (row_origin_name, None), "log": (row_log, ""), "connect": (row_connect, ""),
        "values": (row_values, VALUES), "late-error": (row_late_error, "")}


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
                if "@APP@" in more:  # the values' application is one of the test's own
                    app = h2o.Application()
                    more = more.replace("@APP@", app.address)
                srv = h2o.Server(args.binary, directory, "", 0, more)
            except AssertionError as e:
                print(f"FAIL  {name}: {e}")
                return 1
            srv.origins = made
            if "app" in locals():
                srv.app, app = app, srv.app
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
