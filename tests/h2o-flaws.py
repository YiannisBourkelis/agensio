#!/usr/bin/env python3
"""The requests and the applications behind h2o's published vulnerabilities of 2026-12-08, asked of agensio: one row each,
named by its number (docs/known-vulnerabilities.md, where every row here is a check). The advisories are known by their
titles alone, so a row takes the whole kind of request its title names. Each holds that the server lives and says nothing of
a sanitizer, and that a file and an application are answered afterwards over every protocol.

- GHSA-vfx2-6xv6-jrrq (header blocks from the application without a bound): an application whose head, chunk line or
  trailers never end, over HTTP, FastCGI and CGI: 502, or an answer cut short, and the application's connection closed
  after a few buffers' worth. One that sends interim answers (103) for ever holds its own request and nothing else, and
  that request ends with its visitor.
- GHSA-c8f9-9f3v-qwmw (memory used after it was freed when a body on its way meets an error): uploads to an application
  that closes, resets or answers and resets in the middle of the body, at 12 places, over TCP and TLS, sent on as they
  come and collected first, over HTTP/1.1, HTTP/2 and HTTP/3; then more whole uploads than the application may be sent at
  a time: each 200, so every place was given back.
- GHSA-vg62-m724-4hqw, GHSA-x544-mhr3-x6pm (a tunnel whose application cannot be reached; a connect that fails at once):
  a WebSocket and an upload to a port nobody listens on, a unix socket that is not there, a list of both, and one that
  takes no connection: 502 (504 when it says nothing), the visitor staying or gone meanwhile.
- GHSA-5j6m-jxxx-9h6g (Expect without a body): Expect: 100-continue without a body, with one, and an unknown expectation,
  to a file, an application and a script, over every protocol: answered as without it, the unknown one 417 or
  the same (RFC 9110 10.1.1), and no application is sent the field.
- GHSA-6mf6-h9vf-5cpp (a target that does not begin with a slash, where the server redirects inside itself): 17 targets
  with 5 methods to sites that redirect, rewrite, fall back and forward, over every protocol: an application is asked for
  nothing that does not begin with '/' (RFC 9112 3.2.1), "OPTIONS *" but for, and no Location is made without one.
- GHSA-hv3m-rj3x-c3qw (large headers on a small stack): heads of 130 KB to 3 MB, allowed by max_header_size, to a file, a redirect,
  a rewrite, a password, an application and a script, every thread with a stack of 512 KB.
- GHSA-hjxp-rw89-vq3p (a long authority written into a buffer for the application): names of 200 to 15,000 bytes in
  CONNECT, GET and an Upgrade to an application: it is asked with the whole name, or not at all.
- GHSA-wmr3-p9mw-g84h (a location's header settings that drop those above it): a field the site hides, one it adds for its
  application and two its response-header rules set stay on a location that writes settings of its own, over every protocol
  and on error pages.
- GHSA-78wf-9729-gw78, GHSA-77r3-j8rf-h32g (HTTP/3 datagrams after a stream's end or a socket's): agensio takes none, so
  one is a frame of an unknown type and ends its connection with FRAME_ENCODING_ERROR (RFC 9000 12.4), before, during and
  after a request; and CONNECT with
  :protocol = connect-udp is no request here (RFC 9220 3: only for a server that announced it).

usage: python3 tests/h2o-flaws.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import re
import resource
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from hyperframe.frame import ContinuationFrame, HeadersFrame

from ports import free_port

# scripts/tsan-check.sh: ThreadSanitizer keeps several bytes for each of the server's, so what the server holds is not
# judged there.
SHADOWED = "TSAN_OPTIONS" in os.environ

spec = importlib.util.spec_from_file_location("flaws", Path(__file__).resolve().parent / "other-servers-flaws.py")
flaws = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flaws)  # its clients: TLS, HTTP/2 (h2-goaway.py), HTTP/3 (h3-field-sections.py)
goaway, sections = flaws.goaway, flaws.sections

PLACES = 4  # connections an application may be sent at a time
ENDLESS = {  # what the application says first, and then for ever
    "/field": (b"HTTP/1.1 200 OK\r\nX-A: ", b"a" * 8192), "/fields": (b"HTTP/1.1 200 OK\r\n", b"X-A: aaaaaaa\r\n" * 600),
    "/status": (b"HTTP/1.1 200 ", b"a" * 8192), "/name": (b"HTTP/1.1 200 OK\r\n", b"a" * 8192),
    "/size": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"0" * 8192),
    "/extension": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;", b"a" * 8192),
    "/trailers": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n", b"X-A: aaaaaaa\r\n" * 600),
    "/interim": (b"", b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" * 200),
}


def record(kind, content):  # FastCGI specification 3.3
    return struct.pack(">BBHHBB", 1, kind, 1, len(content), 0, 0) + content


class Application(socketserver.ThreadingTCPServer):
    daemon_threads, request_queue_size = True, 128

    def __init__(self, fastcgi=False, context=None):
        self.fastcgi, self.context = fastcgi, context
        self.asked, self.sent, self.over = [], 0, threading.Event()  # targets and fields; bytes of an endless answer; its end
        self.says = None  # what a script answers, head and body, instead of its own
        self.records = None  # what its connection sends for these parameters, records and all
        super().__init__(("127.0.0.1", 0), Connection)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass


class Connection(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.sock = self.server.context.wrap_socket(self.request, server_side=True) if self.server.context else self.request
            self.file = self.sock.makefile("rb")
            if self.server.fastcgi:
                self.script()
            else:
                while self.http():
                    pass
        except (OSError, struct.error, ValueError):
            pass

    def endless(self, first, piece):
        self.server.sent = len(first)
        try:
            self.sock.sendall(first)
            while True:
                self.server.sent += self.sock.send(piece)
        finally:
            self.server.over.set()

    def http(self):
        line, fields = self.file.readline(), {}
        while (field := self.file.readline()) not in (b"\r\n", b""):
            name, _, value = field.partition(b":")
            fields[name.lower()] = value.strip()
        if not line:
            return False
        target = line.split(b" ")[1].decode("latin-1")
        self.server.asked.append((target, fields))
        url = urlsplit(target)
        kind = "/" + url.path.rsplit("/", 1)[-1]
        if kind in ENDLESS:
            self.endless(*ENDLESS[kind])
        length, chunked, got = int(fields.get(b"content-length", 0)), b"transfer-encoding" in fields, 0
        if kind == "/cut":
            query = parse_qs(url.query)
            at, how = int(query["at"][0]), query["how"][0]
            while got < at and (piece := self.file.read(min(16384, at - got))):
                got += len(piece)
            if how == "answer":
                self.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
            if how != "close":
                self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # a reset
            self.file.close()
            self.sock.close()
            return False
        if kind == "/slow":
            time.sleep(int(parse_qs(url.query)["ms"][0]) / 1000)
        if chunked:
            while n := int(self.file.readline(), 16):
                got += len(self.file.read(n))
                self.file.readline()
            self.file.readline()
        got += len(self.file.read(length))
        body = b"app %d" % got
        self.sock.sendall(b"HTTP/1.1 200 OK\r\nX-App-Secret: 1\r\nX-App-Other: 1\r\nX-App-Open: 1\r\nContent-Length: %d\r\n\r\n%s" % (len(body), b"" if line.startswith(b"HEAD ") else body))
        return True

    def script(self):
        params, got = b"", 0
        while True:
            _, kind, _, length, padding, _ = struct.unpack(">BBHHBB", self.file.read(8))
            content = self.file.read(length + padding)[:length]
            params += content if kind == 4 else b""
            got += length if kind == 5 else 0
            if kind == 5 and not length:
                break
        self.server.asked.append((params, {}))
        if b"endless-head" in params:
            self.endless(record(6, b"X-A: "), record(6, b"a" * 8192))
        if b"endless-error" in params:
            self.endless(b"", record(7, b"PHP Warning: a\n" * 500))
        if self.server.records:
            for piece in self.server.records(params):
                self.sock.sendall(piece)
            return
        self.sock.sendall(record(6, self.server.says or b"Content-Type: text/plain\r\n\r\napp %d" % got) + record(3, bytes(8)))


class Server:
    def __init__(self, binary, directory, extra="", stack=0, more="", workers=1, catch_all=True):  # more: of the configuration, behind its sites, or what makes it from the directory
        self.root, self.port, self.plain = Path(directory), free_port(), free_port()
        root = self.root
        (root / "www" / "d").mkdir(parents=True)
        (root / "www" / "cgi").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        (root / "www" / "d" / "index.html").write_text("folder\n")
        for name in ("app.php", "index.php"):
            (root / "www" / name).write_text("<?php\n")
        (root / "www" / "cgi" / "endless").write_text("#!/bin/sh\nprintf 'X-A: '\nyes a | tr -d '\\n'\n")
        (root / "www" / "cgi" / "endless").chmod(0o755)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,DNS:*.test,DNS:*.moved.test", "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, capture_output=True)
        users = subprocess.run([binary, "passwd", "--method", "bcrypt", "--cost", "4", "ada"], input="secret\n", capture_output=True, text=True).stdout
        (root / "users").write_text(users)
        (root / "users").chmod(0o600)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "cert.pem", root / "key.pem")
        self.app, self.tls_app, self.php = Application(), Application(context=context), Application(fastcgi=True)
        self.deaf = socket.socket()  # takes no connection: its queue is full
        self.deaf.bind(("127.0.0.1", 0))
        self.deaf.listen(0)
        self.queued = [socket.socket() for _ in range(4)]
        for s in self.queued:
            s.setblocking(False)
            s.connect_ex(self.deaf.getsockname())
        self.nobody = free_port()
        proxied = lambda path, upstream, more="": f'[[site.location]]\npath = "{path}"\nupstream = {upstream}\nproxy = {{ max_connections = {PLACES}, max_fails = 1000{more} }}\n'
        http, https = f'"http://{self.app.address}"', f'"https://{self.tls_app.address}"'
        dead, no_socket = f'"http://127.0.0.1:{self.nobody}"', f'"unix:{root}/none.sock"'
        common = f'listen = ["127.0.0.1:{self.port}"]\nhttp = {{ listen = ["127.0.0.1:{self.plain}"], mode = "MODE" }}\nroot = "{root}/www"\ntls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
        php = f'[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\nfastcgi = {{ socket = "{self.php.address}", max_connections = {PLACES} }}\n'
        text = (f'[server]\nworkers = {workers}\nprotocols = ["h1", "h2", "h2c", "h3"]\nmax_requests_per_connection = 1000000\nmax_body_size = "8MB"\npid_file = "{root}/agensio.pid"\nstate_dir = "{root}/state"\n{extra}'
                f'[log]\naccess = "{root}/access.log"\nlevel = "info"\n'
                f'[[site]]\nserver_name = ["localhost"]\n{common.replace("MODE", "serve")}' + php +
                proxied("/app/", http) + proxied("/streamed/", http, ", buffering = false, request_buffering = false") +
                proxied("/tls/", https, ", tls = { verify = false }") + proxied("/tls-streamed/", https, ", request_buffering = false, tls = { verify = false }") +
                proxied("/refused", dead) + proxied("/no-socket", no_socket) + proxied("/list", f"[{dead}, {no_socket}]") +
                proxied("/deaf", f'"http://127.0.0.1:{self.deaf.getsockname()[1]}"', ", connect_timeout = 1") +
                proxied("/refused-streamed", dead, ", request_buffering = false") +
                f'[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n'
                f'[[site.location]]\npath = "/fallback/"\ntry_files = ["$uri", "/index.php"]\n'
                f'[[site.redirect]]\nfrom = "/old/"\nto = "/new/"\nstatus = 308\n'
                f'[[site.rewrite]]\nfrom = \'^/r/(.*)$\'\nmatch = "regex"\nto = "/app/$1"\n'
                f'[[site.auth]]\npath = "/private"\nusers = "{root}/users"\n'
                f'[[site]]\nserver_name = ["www.moved.test", "moved.test"]\ncanonical = "www.moved.test"\n{common.replace("MODE", "redirect")}' + php +
                f'[[site.location]]\npath = "/"\ntry_files = ["$uri", "$uri/", "/index.php"]\n'
                f'[[site]]\nserver_name = ["kept.test"]\n{common.replace("MODE", "serve")}'
                f'proxy = {{ max_connections = {PLACES}, hide = ["X-App-Secret"], request_headers = {{ "X-Site" = "site" }} }}\n'
                f'[[site.location]]\npath = "/in/"\nupstream = {http}\nproxy = {{ hide = ["X-App-Other"], request_headers = {{ "X-Location" = "location" }} }}\n'
                f'[[site.location]]\npath = "/down/"\nupstream = {dead}\nproxy = {{ read_timeout = 5 }}\n'
                f'[[site.response_headers]]\npath = "/"\nset = {{ "X-Frame-Options" = "DENY", "Content-Security-Policy" = "frame-ancestors \'none\'" }}\n'
                f'[[site.response_headers]]\npath = "/in/"\nset = {{ "Permissions-Policy" = "camera=()" }}\n'
                f'[[site.response_headers]]\npath = "/down/"\nset = {{ "Permissions-Policy" = "camera=()" }}\n'
                f'[[site]]\nserver_name = ["whole.test"]\n{common.replace("MODE", "redirect")}app = "proxy"\nupstream = "http://{self.app.address}/base"\nproxy = {{ max_connections = {PLACES} }}\n' +
                (f'[[site]]\nserver_name = ["*"]\n{common.replace("MODE", "serve")}app = "proxy"\nupstream = {http}\nproxy = {{ max_connections = {PLACES} }}\n' if catch_all else "") +
                (more(root) if callable(more) else more).replace("@ROOT@", str(root)).replace("@COMMON@", common.replace("MODE", "serve")).replace("@PHP@", php).replace("@APP@", self.app.address).replace("@TLSAPP@", self.tls_app.address).replace("@SCRIPT@", self.php.address).replace("@PORT@", str(self.port)).replace("@PLAIN@", str(self.plain)))
        (root / "agensio.toml").write_text(text)
        limit = lambda: stack and resource.setrlimit(resource.RLIMIT_STACK, (stack, stack))
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", root / "agensio.toml"], stdout=self.log, stderr=subprocess.STDOUT, preexec_fn=limit)
        end = time.monotonic() + 15
        while not (root / "agensio.pid").exists():
            assert self.process.poll() is None and time.monotonic() < end, "the server did not start:\n" + self.said()
            time.sleep(0.02)

    def said(self):
        self.log.flush()
        return (self.root / "server.log").read_text()[-4000:]

    def well(self):
        """What is wrong with the server, None for nothing: a file and an application over each protocol."""
        if self.process.poll() is not None:
            return f"the server ended with {self.process.returncode}:\n{self.said()}"
        for ask in (h1, h2, h3):
            for path, want in (("/", 200), ("/app/x", 200)):
                if (got := ask(self, "GET", path)) != want:
                    return f"afterwards {path} over {ask.__name__} is answered {got}:\n{self.said()}"
        return None

    def stop(self):
        self.process.terminate()
        try:
            code = self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return "the server did not stop"
        said = self.said()
        for app in (self.app, self.tls_app, self.php):
            app.shutdown()
            app.server_close()
        return f"the server ended with {code}:\n{said}" if code or "Sanitizer" in said or "runtime error:" in said else None


def connect(srv, plain=False):
    if plain:
        return socket.create_connection(("127.0.0.1", srv.plain), 10)
    return flaws.tls(srv.port, "http/1.1")


def head_of(sock):
    """The head of the final answer, behind any 100 (RFC 9110 15.2)."""
    got = b""
    while True:
        while b"\r\n\r\n" not in got:
            if not (data := sock.recv(65536)):
                return got
            got += data
        if not got.startswith(b"HTTP/1.1 100"):
            return got
        got = got.partition(b"\r\n\r\n")[2]


def h1(srv, method, path, fields=(), body=None, host="localhost", plain=False, whole=False):
    """The status of an answer, None when there is none; with `whole`, its head as well."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", *(f"{n}: {v}" for n, v in fields)]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    got = b""
    with connect(srv, plain) as s:
        try:
            s.sendall("\r\n".join([*lines, "", ""]).encode("latin-1"))
            for i in range(0, len(body or b""), 65536):
                s.sendall(body[i:i + 65536])
        except OSError:
            pass  # answered and closed before all of it was sent: the answer is there
        try:
            got = head_of(s)
        except OSError:
            pass
    status = int(got.split()[1]) if got.startswith(b"HTTP/1.1 ") else None
    return (status, got.decode("latin-1")) if whole else status


class H2(goaway.Client):
    """Reads an answer whose fields come in more than one frame."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.dec.max_header_list_size = 1 << 30  # python-hpack's own is 64 KB

    def handle(self, f):
        if isinstance(f, HeadersFrame) and "END_HEADERS" not in f.flags:
            self.begun = f
        elif isinstance(f, ContinuationFrame):
            self.begun.data += f.data
            if "END_HEADERS" in f.flags:
                self.begun.flags.add("END_HEADERS")
                super().handle(self.begun)
        else:
            super().handle(f)


kept = threading.local()  # a thread's HTTP/2 and HTTP/3 connections, for the rows of many small requests


def pseudo(method, path, host):
    return [(":method", method), (":scheme", "https"), (":authority", host), (":path", path)]


def h2(srv, method, path, fields=(), body=None, host="localhost", whole=False, frames=None, plain=False, keep=False):
    c = getattr(kept, "h2", None) if keep else None
    c = c or H2(srv.plain if plain else srv.port, tls=not plain)
    fields = frames or [*pseudo(method, path, host), *((n.lower(), v) for n, v in fields)]
    if body is not None and not frames:
        fields.append(("content-length", str(len(body))))
    block = c.enc.encode(fields, huffman=False)
    sid, c.next_id = c.next_id, c.next_id + 2
    c.windows[sid] = c.initial
    parts = [block[i:i + 16384] for i in range(0, len(block), 16384)]
    sent = [HeadersFrame(sid, data=parts[0]), *(ContinuationFrame(sid, data=p) for p in parts[1:])]
    sent[-1].flags.add("END_HEADERS")
    if not body:
        sent[0].flags.add("END_STREAM")
    c.send(b"".join(f.serialize() for f in sent))
    left = len(body or b"")
    end = time.monotonic() + 10
    over = lambda f=None: c.goaway or sid in c.resets or c.eof or any(isinstance(f, HeadersFrame) and f.stream_id == sid for f in c.frames)
    while left and not over() and time.monotonic() < end:
        n = c.data(sid, left)
        left -= n
        if not n:
            c.read(0.05, over)
    if body and not left:
        last = goaway.DataFrame(sid, data=b"")
        last.flags.add("END_STREAM")
        c.send(last.serialize())
    if not over():
        c.read(10, over)
    kept.h2 = c if keep and not c.goaway and not c.eof else None
    if not kept.h2:
        c.sock.close()
    got = next((f.fields for f in c.frames if isinstance(f, HeadersFrame) and f.stream_id == sid), {})
    status = int(got.get(":status", 0)) or None
    return (status, "".join(f"{n}: {v}\r\n" for n, v in got.items())) if whole else status


def h3(srv, method, path, fields=(), body=None, host="localhost", whole=False, frames=None, keep=False):
    c = getattr(kept, "h3", None) if keep else None
    c = c or sections.connected(srv.port)
    sid = c.quic.get_next_available_stream_id()
    fields = frames or [*pseudo(method, path, host), *((n.lower(), v) for n, v in fields)]
    if body is not None and not frames:
        fields.append(("content-length", str(len(body))))
    c.h3.send_headers(sid, [(n.encode("latin-1"), v.encode("latin-1")) for n, v in fields], end_stream=not body)
    if body:
        c.h3.send_data(sid, body, end_stream=True)
    gone = lambda: any(getattr(e, "stream_id", None) == sid and "Reset" in type(e).__name__ for e in c.events)
    c.pump(10, lambda: c.status(sid) is not None or gone() or c.terminated is not None)
    got = next((dict(e.headers) for e in c.h3_events if type(e).__name__ == "HeadersReceived" and e.stream_id == sid), {})
    kept.h3 = c if keep and not c.terminated else None
    if not kept.h3:
        c.close()
    else:
        c.events.clear()
        c.h3_events.clear()
    status = int(got.get(b":status", 0)) or None
    return (status, "".join(f"{n.decode()}: {v.decode()}\r\n" for n, v in got.items())) if whole else status


def side_by_side(parts, what):
    """The first thing one of `parts` finds wrong, each asked in a thread of its own."""
    with ThreadPoolExecutor(len(parts)) as pool:
        return next((fail for fail in pool.map(what, parts) if fail), None)


def ends(srv, app, path):
    """An answer without an end, asked for over HTTP/1.1: (its status, bytes the application came to send, whether it was stopped)."""
    app.over.clear()
    status = h1(srv, "GET", path)
    return status, app.sent, app.over.wait(5)


def row_vfx2(srv):
    for kind in ENDLESS:
        for place in ("/app", "/streamed", "/tls"):
            app = srv.tls_app if place == "/tls" else srv.app
            if kind != "/interim":
                status, sent, stopped = ends(srv, app, place + kind)
                begun = kind in ("/size", "/extension", "/trailers") and place == "/streamed"
                if status not in ((200, 502, None) if begun else (502,)) or not stopped or sent > 24_000_000:
                    return f"{place}{kind}: answered {status}, the application {'stopped' if stopped else 'never stopped'} after {sent} bytes"
                continue
            app.over.clear()
            before = memory(srv)
            with connect(srv) as s:
                s.sendall(b"GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n" % (place + kind).encode())
                time.sleep(0.6)
                for _ in range(5):
                    started = time.monotonic()
                    if (got := h1(srv, "GET", "/")) != 200 or time.monotonic() - started > 1:
                        return f"{place}{kind}: a file asked beside it: {got} after {time.monotonic() - started:.1f} s"
                more = memory(srv) - before
            if not app.over.wait(5) or more > 40:
                return f"{place}{kind}: {app.sent} bytes, {more} MB more; {'ended' if app.over.is_set() else 'not ended'} with its visitor"
    for path in ("/app.php?endless-head",):
        status, sent, stopped = ends(srv, srv.php, path)
        if status != 502 or not stopped or sent > 24_000_000:
            return f"{path}: answered {status}, the application {'stopped' if stopped else 'never stopped'} after {sent} bytes"
    before = memory(srv)
    srv.php.over.clear()
    with connect(srv) as s:
        s.sendall(b"GET /app.php?endless-error HTTP/1.1\r\nHost: localhost\r\n\r\n")
        time.sleep(1)
    if not srv.php.over.wait(5) or memory(srv) - before > 40:
        return f"a script's endless error output: {memory(srv) - before} MB more, {'ended' if srv.php.over.is_set() else 'not ended'} with its visitor"
    if (status := h1(srv, "GET", "/cgi/endless")) != 502:
        return f"a CGI script's endless head: answered {status}"
    return None


def memory(srv):
    return int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{srv.process.pid}/status").read_text())[1]) // 1024


def row_c8f9(srv):
    size = 1_500_000
    body = bytes(size)
    for place in ("/streamed", "/app", "/tls-streamed", "/tls"):
        for ask in (h1, h2, h3):
            for i in range(12):
                how = ("close", "reset", "answer")[i % 3]
                at = (0, 1, 1000, 16384, 65537, 262144, 262145, 700_000, 1_000_000, size - 1, size, 300_000)[i]
                got = ask(srv, "POST", f"{place}/cut?at={at}&how={how}", body=body)
                if got not in ((200, 502, 504) if how == "answer" else (502,)):
                    return f"{place} over {ask.__name__}, {how} after {at} bytes: answered {got}"
            if srv.process.poll() is not None:
                return f"{place} over {ask.__name__}: the server is gone"
        answers = []
        threads = [threading.Thread(target=lambda: answers.append(h1(srv, "POST", place + "/whole", body=body))) for _ in range(PLACES * 3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if answers != [200] * (PLACES * 3):
            return f"{place}: {PLACES * 3} whole uploads at once afterwards: {answers}"
    return None


def row_dead(srv):
    upgrade = [("Connection", "Upgrade"), ("Upgrade", "websocket"), ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")]
    lines = "".join(f"{n}: {v}\r\n" for n, v in upgrade)
    def of_path(part):
        path, want = part
        for plain in (False, True):
            for stay in (True, 0.0, 0.01):
                with connect(srv, plain) as s:
                    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{lines}\r\n".encode() + b"\x81\x85\0\0\0\0hello" * 50)
                    if stay is not True:
                        time.sleep(stay)
                        continue
                    got = head_of(s)
                    if not got.startswith(b"HTTP/1.1 %d" % want):
                        return f"a WebSocket to {path}: answered {got[:60]!r}, not {want}"
        for ask in (h1, h2, h3):
            for body in (None, bytes(700_000)):
                if (got := ask(srv, "POST" if body else "GET", path, body=body)) != want:
                    return f"{path} over {ask.__name__}, a body of {len(body or b'')}: answered {got}, not {want}"
        return None

    return side_by_side((("/refused", 502), ("/no-socket", 502), ("/list", 502), ("/refused-streamed", 502), ("/deaf", 504)), of_path)


def row_5j6m(srv):
    def of_path(path):
        for ask in (h1, h2, h3):
            for method, body in (("GET", None), ("POST", b""), ("POST", b"four")):
                plain = ask(srv, method, path, body=body)
                for value in ("100-continue", "100-Continue", "something"):
                    got = ask(srv, method, path, [("Expect", value)], body=body)
                    if got != plain and (value, got) != ("something", 417):  # RFC 9110 10.1.1: MAY be 417
                        return f"{method} {path} over {ask.__name__}, Expect: {value}, a body of {body!r}: {got}, without it {plain}"
        return None

    fail = side_by_side(("/index.html", "/app/x", "/streamed/x", "/tls/x", "/app.php", "/fallback/x", "/private/x"), of_path)
    return fail or ("an application was sent an Expect" if any(b"expect" in f for app in (srv.app, srv.tls_app) for _, f in app.asked) else None)


TARGETS = ["*", "x", "x/y", "index.html", "app/x", "?a", "#", "http://localhost", "http://localhost?x", "http:/x", "http:", "://", "localhost:443", "*/x", ".", "..", "/*"]


def row_6mf6(srv):
    srv.app.asked.clear()

    def of_host(host):
        for method in ("GET", "HEAD", "POST", "OPTIONS", "CONNECT"):
            for target in TARGETS + [""]:
                for ask, how in ((h1, {}), (h1, {"plain": True}), (h2, {"keep": True}), (h3, {"keep": True})):
                    if not target and ask is h1:
                        continue
                    status, head = ask(srv, method, target.replace("//localhost", "//" + host), host=host, whole=True, **how)
                    what = f"{method} {target!r} of {host} over {ask.__name__}{' without TLS' if 'plain' in how else ''}"
                    to = re.search(r"(?im)^location: (.*?)\r?$", head)
                    if to and not re.fullmatch(r"(https?://[^/?#\s]+)?/[^\s]*", to[1]):
                        return f"{what}: a Location of {to[1]!r}"
                    if status is not None and status >= 500 and status != 501:
                        return f"{what}: answered {status}"
        return None

    fail = side_by_side(("localhost", "moved.test", "www.moved.test", "whole.test", "other.example"), of_host)
    bad = [t for t, _ in srv.app.asked if not t.startswith("/") and t != "*"]
    return fail or (f"the application was asked for {bad[:5]}" if bad else None if srv.app.asked else "the application was asked for nothing")


def row_hv3m(srv):
    def of_path(path):
        for ask in (h1, h2, h3):
            size = {h1: 3_000_000, h2: 130_000, h3: 1_000_000}[ask]  # HTTP/2: 8 CONTINUATION frames a block at most
            shapes = (([("X-A", "a" * size)], ""), ([], "?" + "a" * size), ([(f"X-{i}", "a" * (size // 90)) for i in range(90)], ""),
                      ([("Cookie", "a=b; " * (size // 5) + "c=d")], ""), ([("Authorization", "Basic " + "YWRh" * (size // 4))], ""))
            for fields, tail in shapes[:2] if ask is h3 else shapes:
                got = ask(srv, "GET", path + tail, fields)
                if srv.process.poll() is not None or got is None:
                    return f"{path} over {ask.__name__}, {len(fields)} field(s), {len(tail)} bytes of query: answered {got}, the server {srv.process.poll()}"
        return None

    return side_by_side(("/", "/app/x", "/app.php", "/old/x", "/r/y", "/private/x", "/fallback/x", "/none"), of_path)


def row_hjxp(srv):
    for size in (200, 253, 1000, 4096, 8000, 15000):
        name = ("a" * 60 + ".") * (size // 61) + "test"
        for ask in (h1, h2, h3):
            for method, path, fields in (("CONNECT", name + ":443", []), ("GET", "/x", []), ("GET", "/x", [("Connection", "Upgrade"), ("Upgrade", "websocket")])):
                if ask is not h1 and fields:
                    continue
                srv.app.asked.clear()
                how = {} if ask is h3 else {"plain": True}  # the certificate has no such name: 421 over TLS
                if method == "CONNECT" and ask is not h1:  # RFC 9113 8.5, RFC 9114 4.4: :method and :authority alone
                    got = ask(srv, "", "", frames=[(":method", "CONNECT"), (":authority", name + ":443")], **how)
                else:
                    got = ask(srv, method, path, fields, host=name, **how)
                hosts = [f.get(b"host", b"").decode() for _, f in srv.app.asked]
                if any(h != name for h in hosts) or (method == "CONNECT" and hosts) or (got is not None and 200 <= got < 300 and not hosts) or (size < 254 and ask is not h3 and method == "GET" and got != 200):
                    return f"{method} over {ask.__name__}, a name of {len(name)} bytes: answered {got}, the application asked for {[h[:20] + str(len(h)) for h in hosts]}"
    return None


def row_wmr3(srv):
    for ask in (h1, h2, h3):
        for path, want in (("/in/x", 200), ("/down/x", 502), ("/in", 404)):
            srv.app.asked.clear()
            status, head = ask(srv, "GET", path, host="kept.test", whole=True)
            head = head.lower()
            missing = [f for f in ("x-frame-options: deny", "content-security-policy: frame-ancestors 'none'") if f not in head]
            if path != "/in" and "permissions-policy: camera=()" not in head:
                missing.append("permissions-policy")
            if status != want or missing or "x-app-secret" in head or "x-app-other" in head or (want == 200) != ("x-app-open" in head):
                return f"{path} over {ask.__name__}: answered {status} without {missing}:\n{head}"
            if want == 200 and [srv.app.asked[0][1].get(n) for n in (b"x-site", b"x-location")] != [b"site", b"location"]:
                return f"{path} over {ask.__name__}: the application was sent {srv.app.asked[0][1]}"
    return None


def row_datagrams(srv):
    for when in ("before", "during", "after", "closing"):
        c = sections.connected(srv.port)
        if when != "before":
            path = b"/index.html" if when == "after" else b"/app/interim"
            sid = c.quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path)], end_stream=True)
            c.pump(0.3, lambda: c.ended(sid))
        if when == "closing":
            c.quic.close(0x100)
        for size in (0, 1, 40, 1000):
            c.quic.send_datagram_frame(b"\0" * size)
        c.pump(3, lambda: c.terminated is not None)
        if when != "closing" and (c.terminated is None or c.terminated.error_code != 0x7):
            return f"datagrams {when} a request: {c.terminated}, not FRAME_ENCODING_ERROR"
        c.close()
    udp = [(":method", "CONNECT"), (":protocol", "connect-udp"), (":scheme", "https"), (":authority", "localhost"), (":path", "/.well-known/masque/udp/127.0.0.1/53/")]
    for ask in (h2, h3):
        if (got := ask(srv, "", "", frames=udp)) is not None and got < 400:
            return f"CONNECT with connect-udp over {ask.__name__}: answered {got}"
    return None


ROWS = {  # name: (what it does, the server's stack, more of [server])
    "GHSA-vfx2-6xv6-jrrq": (row_vfx2, 0, ""), "GHSA-c8f9-9f3v-qwmw": (row_c8f9, 0, ""), "GHSA-vg62-m724-4hqw": (row_dead, 0, ""),
    "GHSA-5j6m-jxxx-9h6g": (row_5j6m, 0, ""), "GHSA-6mf6-h9vf-5cpp": (row_6mf6, 0, ""), "GHSA-hv3m-rj3x-c3qw": (row_hv3m, 512 * 1024, 'max_header_size = "4MB"\n'),
    "GHSA-hjxp-rw89-vq3p": (row_hjxp, 0, ""), "GHSA-wmr3-p9mw-g84h": (row_wmr3, 0, ""),
    "GHSA-78wf-9729-gw78": (row_datagrams, 0, ""),
}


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
        what, stack, extra = ROWS[name]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="agensio-h2o-") as directory:
            try:
                srv = Server(args.binary, directory, extra, stack)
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
