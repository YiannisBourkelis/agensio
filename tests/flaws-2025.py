#!/usr/bin/env python3
"""The requests behind the vulnerabilities Apache, nginx, h2o, HAProxy and lighttpd published from July 2024 to December 2025, asked of agensio: one
row for each kind (docs/known-vulnerabilities.md, where every row here is a check). Each holds that the server lives and says nothing of
a sanitizer, and that a file and an application are answered afterwards over every protocol.

- sessions: CVE-2025-23048, CVE-2025-23419 (a session of one site taken up at another, whose rules it then passed), CVE-2024-45397 (a request
  in 0-RTT packets judged by an address nobody has answered at yet): a session of a site that is open taken up under the name of one behind a
  password, and the other way round, over TLS 1.2, TLS 1.3 and QUIC: one name is the connection's, by its own rules, and the other 421 (RFC
  9110 15.5.20). Requests in early data, over TLS and over QUIC, with a ticket changed to allow it: none reaches an application.
- splitting: CVE-2024-42516, CVE-2023-38709, CVE-2024-24795 (an application's field that ends early and begins another): 33 control
  characters at three places of five fields, from an HTTP application, a FastCGI and a CGI script, over every protocol: the answer is a 502,
  or its fields are the application's own, none with a control character in it.
- local-handlers: CVE-2024-38476, CVE-2024-43204 (an application's answer that has the server open a file or ask another application):
  X-Accel-Redirect, X-Sendfile and their like, Location, and content types that name a handler, 22 fields under four status lines: the
  visitor gets the application's own page, and nobody else is asked.
- script-arguments: CVE-2025-58098 (a query string that becomes words of a command line): 19 queries: the script has no arguments (RFC 3875
  4.4 lets a server leave them out) and its QUERY_STRING is the query as sent.
- substitutions: CVE-2024-38475, CVE-2024-38474, CVE-2024-39573 (a rewrite rule whose result begins with what the visitor wrote): 13 results
  that are not a path of the site are refused at load; 43 addresses under six rules that begin with a group: a file of the site, or nothing.
- encodings: CVE-2024-38473, CVE-2024-38477, CVE-2024-40725, CVE-2024-39884 (a script's rule passed, or its source sent, by another way to
  write its address): 34 endings and 13 spellings on three kinds of site and behind two proxied folders: what has a password or an
  address rule is never given to PHP or to an application without it, and no script's text is sent.
- tls-upgrade: CVE-2025-49812, CVE-2024-36387 (TLS begun inside a plain connection; a WebSocket over HTTP/2): `Upgrade: TLS/1.0` and its
  like with a handshake or a request behind it, and CONNECT with a protocol over HTTP/2 and HTTP/3: none is taken up or passed on.
- json-numbers: CVE-2025-11230 (a number in JSON read for ever): 19 numbers, of up to 7,000,000 digits, in ten requests to the control socket,
  and as ids to the MCP bridge: each is answered within two seconds.
- windows: CVE-2024-45506 (an HTTP/2 answer that may not be sent keeps the server at work): answers of 700 KB from a file, an application, a
  streamed one and a script, in four codings, held at seven windows for the stream and three for the connection, then at half of them:
  the server rests, and each answer is whole once it may go on. Over HTTP/3 at seven windows.
- long-connection: CVE-2025-53020 (memory that grows with an HTTP/2 connection's age): 24,000 requests of eleven kinds on one connection and
  4,800 on one of HTTP/3: the server's memory stays where it was; 400 requests with 90 fields of one name hold what their fields are long.
- trailers: CVE-2025-12642 (the fields behind a body counted among the request's own): 22 fields, a password, an address, a host and a
  length among them, one at a time and together behind the body, to five places over every protocol: each application is told what it is
  told without them, and the password opens nothing (RFC 9110 6.5.1).
- cancelled: CVE-2024-45403 (an HTTP/3 request cancelled ends the process): requests and uploads given up in five ways at nine moments of an
  answer that comes in pieces, from two applications, a FastCGI and a CGI script: the connection's next request is answered, and every
  application takes its full number of requests afterwards.

usage: python3 tests/flaws-2025.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failed row.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import importlib.util
import itertools
import os
from pathlib import Path
import random
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from urllib.parse import unquote

from aioquic.quic import events as qe
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from hyperframe.frame import DataFrame, RstStreamFrame, SettingsFrame, WindowUpdateFrame



def beside(name):
    """Another test of this folder as a module."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).resolve().parent / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


flaws5 = beside("flaws-2026-05")  # an application that answers what it was told (Told), sites of every PHP preset
spellings = beside("control-spellings")  # a client of the control socket
trailers = beside("trailers")  # the three protocols with a trailer section
h2o, variables, cpu = flaws5.h2o, flaws5.variables, flaws5.flaws7.cpu  # the server, the applications and the clients of tests/h2o-flaws.py
sections = h2o.sections
ASKS = (h2o.h1, h2o.h2, h2o.h3)


# CVE-2025-23048, CVE-2025-23419, CVE-2024-45397

NAMES = ("open.test", "closed.test")


def two_names(root):
    """A site anybody may read and one behind a password, each with a certificate of its own."""
    made = ""
    for name in NAMES:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", f"/CN={name}",
                        "-addext", f"subjectAltName=DNS:{name}", "-keyout", root / f"{name}.key", "-out", root / f"{name}.pem"], check=True, capture_output=True)
        (root / name).mkdir()
        (root / name / "index.html").write_text(f"{name}\n")
        made += (f'[[site]]\nserver_name = ["{name}"]\nlisten = ["127.0.0.1:@PORT@"]\nroot = "{root}/{name}"\ntls = {{ cert = "{root}/{name}.pem", key = "{root}/{name}.key" }}\n'
                 f'[[site.location]]\npath = "/app/"\nupstream = "http://@APP@"\nproxy = {{ max_connections = {h2o.PLACES} }}\n')
    return made + f'[[site.auth]]\npath = "/"\nusers = "{root}/users"\n'


def says(sock, host):
    sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    got = h2o.head_of(sock)
    return int(got.split()[1]) if got else None


def quic(port, name, ticket=None, early=None):
    """(the connection, the tickets it is given, what it asked for before the handshake): with `early`, a request in 0-RTT packets."""
    c, tickets = h2o.sections.credit.Client(port), []
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name=name, session_ticket=ticket)
    c.quic = QuicConnection(configuration=cfg, session_ticket_handler=tickets.append)
    c.h3 = h2o.sections.credit.h3c.H3Connection(c.quic)
    c.h3._encoder = c.encoder = sections.Encoder()
    c.quic.connect(c.server, c.now())
    sid = c.h3.send_headers(s := c.quic.get_next_available_stream_id(), early, end_stream=True) or s if early else None
    c.pump(5, lambda: any(isinstance(e, qe.HandshakeCompleted) for e in c.events) or c.terminated)
    return c, tickets, sid


def asked(c, name):
    sid = c.quic.get_next_available_stream_id()
    c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/", name)], end_stream=True)
    c.pump(5, lambda: c.status(sid) or c.terminated)
    return c.status(sid)


def row_sessions(srv):
    want = {"open.test": 200, "closed.test": 401}

    def judged(how, first, second, got):
        """One name is this connection's, by its own rules, and the other 421 (RFC 9110 15.5.20)."""
        mine = second if got[second] != 421 else first
        if got != {name: want[name] if name == mine else 421 for name in NAMES} or (how != "TLSv1_2" and mine != second):
            return f"a session of {first} taken up for {second} over {how}: {got}"
        return None

    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        for first in NAMES:
            for second in NAMES:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode, ctx.minimum_version, ctx.maximum_version = False, ssl.CERT_NONE, version, version
                connect = lambda name, session=None: ctx.wrap_socket(socket.create_connection(("127.0.0.1", srv.port), 10), server_hostname=name, session=session)
                got = {}
                for host in NAMES:
                    with connect(first) as s:
                        assert says(s, first) == want[first]
                        session = s.session
                    with connect(second, session) as s:
                        got[host] = says(s, host)
                        assert s.session_reused or first != second, f"{version.name}: no session taken up"
                if fail := judged(version.name, first, second, got):
                    return fail
    for first in NAMES:
        for second in NAMES:
            got = {}
            for host in NAMES:
                c, tickets, _ = quic(srv.port, first)
                assert asked(c, first) == want[first] and tickets, f"no QUIC session: {tickets}"
                c.close()
                tickets[0].server_name = second  # which aioquic compares before it offers one
                c, _, _ = quic(srv.port, second, tickets[0])
                assert c.quic.tls.session_resumed, "QUIC: no session taken up"
                got[host] = asked(c, host)
                c.close()
            if fail := judged("QUIC", first, second, got):
                return fail
    return early_quic(srv) or early_tcp(srv)


def early_quic(srv):
    """0-RTT packets from an address nobody has answered at yet (RFC 9001 9.2): never taken."""
    c, tickets, _ = quic(srv.port, "open.test")
    assert asked(c, "open.test") == 200
    c.close()
    if tickets[0].max_early_data_size:
        return f"a QUIC ticket allows {tickets[0].max_early_data_size} bytes of early data"
    tickets[0].max_early_data_size = 0xFFFFFFFF  # as if it did
    srv.app.asked.clear()
    c, _, sid = quic(srv.port, "open.test", tickets[0], [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/app/early", "open.test")])
    sent = c.quic._cryptos and c.quic.tls.early_data_accepted
    c.pump(0.5)
    got = c.status(sid)
    c.close()
    if sent or (srv.app.asked and got is None):
        return f"0-RTT: taken by the server ({sent}), the application asked for {srv.app.asked[:1]}"
    # A forged address: the client's first flight alone, with the request in it, and nothing after it.
    srv.app.asked.clear()
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="open.test", session_ticket=tickets[0])
    for _ in range(20):
        q = QuicConnection(configuration=cfg)
        h = h2o.sections.credit.h3c.H3Connection(q)
        q.connect(("127.0.0.1", srv.port), 0.0)
        h.send_headers(q.get_next_available_stream_id(), [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/app/forged", "open.test")], end_stream=True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            flight = [d for d, _ in q.datagrams_to_send(0.0)]
            for d in flight:
                s.sendto(d, ("127.0.0.1", srv.port))
    assert any(len(d) for d in flight), "no first flight"
    time.sleep(0.5)
    return f"a request in 0-RTT packets alone reached the application: {srv.app.asked[:1]}" if srv.app.asked else None


def early_tcp(srv):
    """The same in TLS 1.3 records, by the library's own early data, which the ticket does not allow (RFC 8446 4.2.10)."""
    lib = C.CDLL("libssl.so.3")
    for name in ("TLS_client_method", "SSL_CTX_new", "SSL_new", "SSL_get1_session"):
        getattr(lib, name).restype = C.c_void_p
    call = lambda name, *args: getattr(lib, name)(*(C.c_void_p(a) if isinstance(a, int) and a > 1 << 31 else a for a in args))
    ctx = call("SSL_CTX_new", call("TLS_client_method"))

    def connected(session=None):
        sock = socket.create_connection(("127.0.0.1", srv.port), 10)
        sock.setblocking(True)
        ssl_ = call("SSL_new", ctx)
        call("SSL_set_fd", ssl_, sock.fileno())
        call("SSL_ctrl", ssl_, 55, C.c_long(0), C.c_char_p(b"open.test"))  # the name
        if session:
            call("SSL_set_session", ssl_, session)
        return sock, ssl_

    def ask(ssl_, path):
        line, buf = f"GET {path} HTTP/1.1\r\nHost: open.test\r\n\r\n".encode(), C.create_string_buffer(65536)
        call("SSL_write", ssl_, line, len(line))
        n = call("SSL_read", ssl_, buf, 65536)
        return buf.raw[:max(0, n)]

    sock, ssl_ = connected()
    assert call("SSL_connect", ssl_) == 1 and ask(ssl_, "/").startswith(b"HTTP/1.1 200")
    session = call("SSL_get1_session", ssl_)
    sock.close()
    if allowed := call("SSL_SESSION_get_max_early_data", session):
        return f"a TLS ticket allows {allowed} bytes of early data"
    call("SSL_SESSION_set_max_early_data", session, 16384)
    srv.app.asked.clear()
    sock, ssl_ = connected(session)
    line, n = b"GET /app/early HTTP/1.1\r\nHost: open.test\r\n\r\n", C.c_size_t()
    assert call("SSL_write_early_data", ssl_, line, C.c_size_t(len(line)), C.byref(n)) == 1 and n.value == len(line), "no early data was written"
    time.sleep(0.3)
    if srv.app.asked:
        return f"early data of TLS reached the application: {srv.app.asked[:1]}"
    done, status = call("SSL_connect", ssl_), call("SSL_get_early_data_status", ssl_)
    got = ask(ssl_, "/") if done == 1 else b""
    sock.close()
    if status == 2 or srv.app.asked or (done == 1 and not got.startswith(b"HTTP/1.1 200")):
        return f"early data of TLS: status {status}, the handshake {done}, the application asked for {srv.app.asked[:1]}, the next request {got[:40]!r}"
    print(f"      early data over TLS: refused ({status}), the handshake {done}, the next request {got[:15]!r}")
    return None


# CVE-2024-42516, CVE-2023-38709, CVE-2024-24795, CVE-2024-38476, CVE-2024-43204: an application that answers what a row told it to

told = None  # the row's


def telling(root):
    """One set of answers, by an HTTP application, a FastCGI and a CGI script, whole and streamed."""
    global told
    told = flaws5.Told()
    (root / "www" / "cgi" / "told").write_text('#!/bin/sh\ncat "$DOCUMENT_ROOT/../told.${QUERY_STRING#k=}"\n')
    (root / "www" / "cgi" / "told").chmod(0o755)
    return (f'[[site]]\nserver_name = ["told.test"]\n@COMMON@@PHP@[[site.location]]\npath = "/http/"\nupstream = "http://{told.address}"\nproxy = {{ max_connections = 64 }}\n'
            f'[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n[[site.auth]]\npath = "/private"\nusers = "{root}/users"\n')


def tell(srv, heads, body=b"told\n"):
    """Keeps an answer for each (status line or none, fields), and has the scripts say them as scripts do (RFC 3875 6.3)."""
    for k, (status, fields) in enumerate(heads):
        told.answers[k] = b"HTTP/1.1 " + (status or b"200 OK") + b"\r\nContent-Length: %d\r\n" % len(body) + fields + b"\r\n\r\n" + body
        (srv.root / f"told.{k}").write_bytes((b"Status: " + status + b"\n" if status else b"") + fields + b"\n\n" + body)
    srv.php.records = lambda params: [h2o.record(6, (srv.root / f"told.{variables(params)['QUERY_STRING'][2:]}").read_bytes()) + h2o.record(3, bytes(8))]


def raw_h1(srv, path, host, fields=""):
    with h2o.connect(srv, True) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{fields}\r\n".encode("latin-1"))
        got = b""
        while data := s.recv(65536):
            got += data
    return got


PLACES = ("/http/x", "/app.php", "/cgi/told")
NAMED = (b"Content-Type: text/plain", b"Location: /a", b"X-A: a", b"Set-Cookie: a=b", b"Content-Disposition: inline")


def row_splitting(srv):
    cases = []
    for c in (*range(32), 127):
        for field in NAMED:
            name, _, value = field.partition(b": ")
            byte = bytes([c])
            cases += [(c, field + byte + b"X-Injected: 1"), (c, name + b": " + byte + value), (c, name + byte + b"X-Injected: 1")]
    tell(srv, [(None, b"Content-Type: text/html\r\n" + fields if b"Content-Type" not in fields else fields) for _, fields in cases])

    passed = Counter()

    def of(part):
        place, ask = part
        for k, (c, fields) in enumerate(cases):
            own = c == 10  # a line of the application's own: RFC 9112 2.2, RFC 3875 6.2
            path, what = f"{place}?k={k}", f"{fields!r} of {place} over {ask.__name__}"
            if ask is h2o.h1:
                head = raw_h1(srv, path, "told.test").partition(b"\r\n\r\n")[0]
                if not head.startswith((b"HTTP/1.1 200 ", b"HTTP/1.1 302 ", b"HTTP/1.1 502 ")):
                    return f"{what}: {head[:80]!r}"
                lines = head.split(b"\r\n")[1:]
                if bad := [l for l in lines if any(b < 32 and b != 9 or b == 127 for b in l) or not l.partition(b":")[0].strip()]:
                    return f"{what}: the visitor is sent {bad[0]!r}"
                names = [l.partition(b":")[0].lower() for l in lines]
            else:
                status, head = ask(srv, "GET", path, host="told.test", whole=True, keep=True)
                if status not in (200, 302, 502):
                    return f"{what}: {status}"
                if any(ord(b) < 32 and b != "\t" or ord(b) == 127 for b in head.replace("\r\n", "")):
                    return f"{what}: the visitor is sent {head!r}"
                names = [l.partition(":")[0].encode() for l in head.split("\r\n")]
            if b"x-injected" in names and not own:
                return f"{what}: a field more, {names}"
            passed["a line of its own" if b"x-injected" in names else "502" if (b" 502 " in head[:16] if ask is h2o.h1 else status == 502) else "passed on"] += 1
        return None

    fail = h2o.side_by_side([(place, ask) for place in PLACES for ask in ASKS], of)
    print(f"      {passed.total()} answers: {dict(passed)}")
    return fail or (None if len(passed) == 3 else "one kind of answer was never seen")


INSIDE = (b"X-Accel-Redirect: /private/secret.txt", b"X-Accel-Redirect: @private", b"X-Sendfile: FILE", b"X-LIGHTTPD-send-file: FILE", b"X-Sendfile2: FILE 0-", b"X-Lighttpd-Send-File: FILE",
          b"X-Reproxy-URL: http://ORIGIN/asked", b"X-Reproxy-URL: /private/secret.txt", b"Location: /private/secret.txt", b"Location: FILE", b"Location: http://ORIGIN/asked", b"Location: //ORIGIN/asked",
          b"Content-Type: application/x-httpd-php", b"Content-Type: application/x-httpd-cgi", b"Content-Type: httpd/unix-directory", b"Content-Type: httpd/send-as-is", b"Content-Type: text/x-server-parsed-html",
          b"Content-Type: proxy:http://ORIGIN/asked", b"Content-Type: server-status", b"Handler: proxy:http://ORIGIN/asked", b"Content-Location: /private/secret.txt", b"Refresh: 0; url=/private/secret.txt")


def row_local_handlers(srv):
    (srv.root / "www" / "private").mkdir()
    secret = srv.root / "www" / "private" / "secret.txt"
    secret.write_text("the secret\n")
    heads = []
    for status in (None, b"200 OK", b"302 Found", b"404 Not Found"):
        for line in INSIDE:
            line = line.replace(b"FILE", str(secret).encode()).replace(b"ORIGIN", srv.app.address.encode())
            heads.append((status, line if line.startswith(b"Content-Type") else b"Content-Type: text/plain\r\n" + line))
    told_body = b"<?php told <!--#include virtual='/private/secret.txt' -->\n"
    tell(srv, heads, told_body)
    srv.app.asked.clear()

    def of(place):
        for k, (status, line) in enumerate(heads):
            for asked in ("", "Content-Type: proxy:http://ORIGIN/asked\r\n".replace("ORIGIN", srv.app.address)):  # CVE-2024-43204: the visitor's own
                got = raw_h1(srv, f"{place}?k={k}", "told.test", asked)
                want = status.split()[0] if status else b"302" if b"\nLocation" in line and place != "/http/x" else b"200"  # RFC 3875 6.2.3
                if not got.startswith(b"HTTP/1.1 " + want) or got.partition(b"\r\n\r\n")[2] != told_body:
                    return f"{line!r} with {status} of {place}: {got[:200]!r}, not {want} and its own page"
            for ask in (h2o.h2, h2o.h3):
                if (got := ask(srv, "GET", f"{place}?k={k}", host="told.test", keep=True)) != int(want):
                    return f"{line!r} with {status} of {place} over {ask.__name__}: {got}, not {want}"
        return None

    return h2o.side_by_side(PLACES, of) or (f"another application was asked for {srv.app.asked[:2]}" if srv.app.asked else None)


# CVE-2025-58098

ARGUMENTS = ["a+b", "-s", "-d+allow_url_include%3d1", "ls", "`id`", "$(id)", ";id", "a%20b", "a%0Aid", "|id", "&&id", "-c+id", "..%2F..%2Fx", "x" * 8000, "+".join("a" * 900), "a+b=c", "%2Dn", "", "+"]


def row_script_arguments(srv):
    for name in ("args", "args.nph"):
        path = srv.root / "www" / "cgi" / name
        path.write_text('#!/bin/sh\nprintf \'Content-Type: text/plain\\n\\n%s|%s|\' "$#" "$*"\nprintf %s "$QUERY_STRING"\n')
        path.chmod(0o755)
    for query in ARGUMENTS:
        for name in ("args", "args/extra", "args.nph"):
            got = raw_h1(srv, f"/cgi/{name}?{query}", "localhost").partition(b"\r\n\r\n")[2]
            if got != f"0||{query}".encode() and not got.endswith(f"\r\n0||{query}\r\n0\r\n\r\n".encode()):
                return f"/cgi/{name}?{query[:60]}: the script has {got[:120]!r}"
            for ask in (h2o.h2, h2o.h3):
                if (status := ask(srv, "GET", f"/cgi/{name}?{query}", keep=True)) != 200:
                    return f"/cgi/{name}?{query[:60]} over {ask.__name__}: {status}"
    return None


# CVE-2024-38475, CVE-2024-38474, CVE-2024-39573

LEADING = {"/all/": "/$1", "/html/": "/$1.html", "/two/": "/$1/$2", "/php/": "/$1.php", "/in/": "/in/$1/index.html", "/query/": "/echo.php?q=$1"}
OUTSIDE = ["$1", "$1/index.html", "${name}", "http://@APP@/$1", "proxy:http://@APP@/$1", "file:///etc/$1", "//etc/$1", "unix:/run/x.sock|http://h/$1", "fcgi://@APP@/$1", "\\\\host\\$1", "..$1", "./$1", "/../$1"]


def leading(root):
    www = root / "www"
    (www / "in").mkdir()
    for name in ("page.php", "echo.php", "hidden.php"):
        (www / name).write_text("<?php the source\n")
    for name in ("page.txt", "page.html", "in/index.html"):
        (www / name).write_text(f"{name}\n")
    rules = "".join(f"[[site.rewrite]]\nfrom = '^{at}(?<name>.+)$'\nmatch = \"regex\"\nto = \"{to}\"\n" if "$2" not in to else
                    f"[[site.rewrite]]\nfrom = '^{at}([^/]+)/(.+)$'\nmatch = \"regex\"\nto = \"{to}\"\n" for at, to in LEADING.items())
    return f'[[site]]\nserver_name = ["leading.test"]\n@COMMON@refuse = ["/hidden.php"]\n@PHP@{rules}'


def row_substitutions(srv):
    text = (srv.root / "agensio.toml").read_text()
    trial = srv.root / "trial.toml"
    for to in OUTSIDE:
        trial.write_text(text + f"[[site.rewrite]]\nfrom = '^/more/(?<name>.+)$'\nmatch = \"regex\"\nto = '{to.replace('@APP@', srv.app.address)}'\n")
        done = subprocess.run([srv.process.args[0], "-t", "-c", trial], capture_output=True, text=True)
        if not done.returncode or "rewrite" not in done.stderr + done.stdout:
            return f"to = {to!r} is taken: {(done.stderr + done.stdout)[-300:]}"
    www = srv.root / "www"
    tails = ["page.txt", "page", "page.php", "etc/passwd", "/etc/passwd", "%2Fetc%2Fpasswd", "../../../../../../../../etc/passwd", "%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "..%2f..%2fetc%2fpasswd", str(srv.root / "users"), str(www / "page.php"),
             "page.txt%3F", "page.php%3F", "page.php%3Fx", "page%3F", "hidden", "hidden.php", "hidden.php%3F", "hidden.php%3Fx.txt", "hidden%3Fx", "%68idden.php", "http://127.0.0.1/x", "http:%2F%2F127.0.0.1%2Fx", f"http://{srv.app.address}/x", "proxy:http://x", "page.php%23x",
             "page.php%00", "page.php%0A", "page.php/", "page.php/x", "page.txt/", "%24%31", "$1", "%251", "in", "in/", "%3Fq=1", "&q=2", "a%26b=1", "a%3Db", "page.php%3B", "page.txt%20", "%5C%5Chost%5Cx"]
    known = {name: (www / name).read_bytes() for name in ("page.txt", "page.html", "in/index.html", "index.html", "d/index.html")}
    statuses = Counter()

    def of(ask):
        for at in LEADING:
            for tail in tails:
                for query in ("", "?q=visitor"):
                    got = raw_h1(srv, at + tail + query, "leading.test") if ask is h2o.h1 else None
                    if got is None:
                        statuses[ask(srv, "GET", at + tail + query, host="leading.test", keep=True)] += 1
                        continue
                    status, body = int(got.split()[1]), got.partition(b"\r\n\r\n")[2]
                    statuses[status] += 1
                    if (status == 200 and body not in known.values() and not body.startswith(b"app ")) or b"root:" in body or b"the source" in body or b"ada:" in body:
                        return f"{at}{tail}{query}: {status} {body[:80]!r}"
        return None

    fail = h2o.side_by_side(ASKS, of)
    ran = Counter((v["SCRIPT_NAME"], v.get("PATH_INFO", "")) for v in (variables(p) for p, _ in srv.php.asked))
    print(f"      answers {dict(statuses)}, scripts {dict(ran)}")
    if other := [s for s, _ in ran if s not in ("/page.php", "/echo.php", "/app.php", "/index.php")]:
        return f"PHP was given {other}"
    for v in (variables(p) for p, _ in srv.php.asked):  # what a group caught is one value of the query, whatever is in it
        if v["SCRIPT_NAME"] == "/echo.php" and len([a for a in v["QUERY_STRING"].split("&") if a.startswith("q=")]) != 1 + v["REQUEST_URI"].endswith("?q=visitor"):
            return f"{v['REQUEST_URI']}: a query of {v['QUERY_STRING']!r}"
    return fail or (f"another application was asked for {srv.app.asked[:2]}" if srv.app.asked else None)


# CVE-2024-38473, CVE-2024-38477, CVE-2024-40725, CVE-2024-39884

ESCAPES = ["%3Fooo.php", "%3F", "%3f.html", "%00", "%00.php", "%0A", "%0d%0aX:1", "%", "%2", "%zz", "%2g", "%u0070", "%C0%AF", "%c1%9c", "%FF", "%20", ".", "%2e", ";x", "%3Bx", "/", "/x", "//", "/%2e", "%2Fx", "%5Cx", "%23", "%23.php", "%25", "%2570", "%26x", "\xff", "\xc3\xa9", "::$DATA"]
SPELLED = ["/%61dmin.php", "/admin%2Ephp", "/admin%252Ephp", "/ADMIN.php", "/admin.PHP", "//admin.php", "/./admin.php", "/x/../admin.php", "/x/%2e%2e/admin.php", "/x%2f..%2fadmin.php", "/%2Fadmin.php", "/admin.ph%70", "/%E1dmin.php"]


def rules(root):
    www = root / "www"
    for name in ("admin.php", "open.php", "admin.php.bak"):
        (www / name).write_text("<?php the source\n")
    (www / "d" / "index.php").write_text("<?php the source\n")
    (www / "d" / "index.html").unlink()
    site = lambda name, more: (f'[[site]]\nserver_name = ["{name}"]\n@COMMON@{more}[[site.auth]]\npath = "/admin.php"\nmatch = "exact"\nusers = "{root}/users"\n'
                               f'[[site.location]]\npath = "/app/"\nupstream = "http://@APP@"\nproxy = {{ max_connections = {h2o.PLACES} }}\n[[site.location]]\npath = "/based/"\nupstream = "http://@APP@/base/"\nproxy = {{ max_connections = {h2o.PLACES} }}\n'
                               f'[[site.access]]\npath = "/app/closed"\nallow = ["192.0.2.1"]\n')
    return (site("plain.test", 'index = ["index.php", "index.html"]\nmime_types = { "phtml" = "text/plain", "/open.php" = "text/plain" }\n@PHP@[[site.location]]\npath = "/back/"\ntry_files = ["$uri", "/open.php"]\n'
                                "[[site.rewrite]]\nfrom = \"/one\"\nto = \"/open.php\"\n[[site.rewrite]]\nfrom = \"/two/\"\nto = \"/open.php/\"\nwhen = \"no_file\"\n")
            + "".join(site(f"{app}.test", f'app = "{app}"\nphp = {{ socket = "@SCRIPT@", max_connections = {h2o.PLACES} }}\n') for app in ("php", "wordpress")))


def row_encodings(srv):
    """What a rule protects is never given to PHP or an application by another way to write it, and no script is sent as text."""
    statuses, sent = Counter(), []
    hosts = ("plain.test", "php.test", "wordpress.test")
    paths = [f"/admin.php{e}" for e in ESCAPES] + SPELLED + [f"/open.php{e}" for e in ESCAPES] + ["/d", "/d/", "/back/x", "/one", "/two/x", "/one/x", "/two/"]
    proxied = [f"/{place}/{name}{e}" for place in ("app", "based") for name in ("closed", "x") for e in ESCAPES] + [f"/app{s.replace('admin.php', 'closed')}" for s in SPELLED if "admin.php" in s] + ["/app/%63losed", "/app/x/../closed", "/app/x/%2e%2e/closed/y", "/app/CLOSED", "/app//closed"]

    def of(part):
        host, ask = part
        for path in paths + proxied:
            if ask is not h2o.h1:
                statuses[ask(srv, "GET", path, host=host, keep=True)] += 1
                continue
            for fields in ("", "Accept-Encoding: gzip, br, zstd\r\n", "Range: bytes=0-20\r\n"):
                got = raw_h1(srv, path, host, fields)
                statuses[int(got.split()[1])] += 1
                if b"the source" in got or b"<?php" in got:
                    return f"{path} of {host}: {got[:300]!r}"
        return None

    (srv.root / "www" / "open.php.gz").write_bytes(b"not the source")
    fail = h2o.side_by_side([(host, ask) for host in hosts for ask in ASKS], of)
    print(f"      {statuses.total()} answers: {dict(statuses)}; PHP asked {len(srv.php.asked)} times, the application {len(srv.app.asked)}")
    for v in (variables(p) for p, _ in srv.php.asked):
        script = v["SCRIPT_FILENAME"]
        if script.partition("?")[0].partition("\0")[0].rstrip("./ ").lower().endswith("/admin.php") or not script.endswith((".php", ".PHP")):
            return fail or f"PHP was given {script!r} for {v['REQUEST_URI']!r} without a password"
    for target, _ in srv.app.asked:
        sent.append(target)
        if re.search(r"%(?![0-9A-Fa-f]{2})", target) or unquote(target).lower().replace("//", "/").startswith(("/app/closed/", "/app/closed;")) or unquote(target).lower() == "/app/closed":
            return fail or f"the application was asked for {target!r}"
    return fail


# CVE-2025-49812, CVE-2024-36387

def row_tls_upgrade(srv):
    """An upgrade to TLS inside a plain connection (RFC 2817), and a WebSocket over HTTP/2 and HTTP/3 (RFC 8441, 9220): neither is offered here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    out = ssl.MemoryBIO()
    try:
        context.wrap_bio(ssl.MemoryBIO(), out, server_hostname="localhost").do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello, inner = out.read(), b"GET /app/inner HTTP/1.1\r\nHost: localhost\r\n\r\n"
    srv.app.asked.clear()

    def of(asked):
        method, target = asked
        for protocol in ("TLS/1.0", "TLS/1.2", "TLS/1.0, HTTP/1.1", "tls/1.3", "HTTP/1.1, TLS/1.0", "websocket, TLS/1.0"):
            for plain, behind, connection in ((True, hello, "Upgrade"), (True, inner, "upgrade, keep-alive"), (True, hello + inner, "Upgrade"), (False, hello, "upgrade, keep-alive"), (False, inner, "Upgrade")):
                length = "Content-Length: 0\r\n" if method == "POST" else ""
                with h2o.connect(srv, plain) as s:
                    s.sendall(f"{method} {target} HTTP/1.1\r\nHost: localhost\r\nUpgrade: {protocol}\r\nConnection: {connection}\r\n{length}\r\n".encode() + behind)
                    got = b""
                    try:
                        while data := s.recv(65536):
                            got += data
                            s.settimeout(0.05)  # for what comes behind an answer
                    except OSError:
                        pass
                if not got.startswith(b"HTTP/1.1 ") or b"HTTP/1.1 101" in got or b"\r\n\r\n\x16\x03" in got:
                    return f"{method} {target} with Upgrade: {protocol} {'without' if plain else 'over'} TLS: {got[:200]!r}"
        return None

    if fail := h2o.side_by_side((("GET", "/"), ("GET", "/app/x"), ("GET", "/streamed/x"), ("GET", "/app.php"), ("GET", "/none"), ("GET", "/private/x"), ("OPTIONS", "*"), ("OPTIONS", "/"), ("POST", "/app/x")), of):
        return fail
    if told_so := [f for _, f in srv.app.asked if b"tls" in f.get(b"upgrade", b"").lower()] or not srv.app.asked:
        return f"the application was told {told_so}"
    for path in ("/", "/app/x", "/streamed/x", "/tls/x", "/app.php", "/cgi/endless", "/private/x", "/old/x", "/r/x", "/refused"):
        for protocol in ("websocket", "connect-udp", "HTTP/1.1", ""):
            frames = [(":method", "CONNECT"), (":protocol", protocol), (":scheme", "https"), (":authority", "localhost"), (":path", path), ("sec-websocket-version", "13"), ("origin", "https://localhost")]
            for ask in (h2o.h2, h2o.h3):
                srv.app.asked.clear()
                for body in (None, b"\x81\x85\0\0\0\0hello"):
                    if ((got := ask(srv, "", "", frames=frames, body=body, keep=True)) is not None and got < 400) or srv.app.asked:
                        return f"a {protocol or 'nameless'} tunnel to {path} over {ask.__name__}: {got}, the application asked for {srv.app.asked}"
    return None


# CVE-2025-11230

def control(root):
    (root / "sites.d").mkdir()
    return f'[control]\nsocket = "{root}/c.sock"\naudit = "{root}/audit.log"\nsites_root = "{root}/www"\n'


NUMBERS = {"a large exponent": "1e1000000000000000", "a small one": "1e-1000000000000000", "an exponent of 100,000 digits": "1e" + "9" * 100_000, "one of zeros": "1e" + "0" * 100_000 + "1",
           "7,000,000 digits": "1" * 7_000_000, "a fraction of them": "0." + "3" * 7_000_000, "zeros first": "0." + "0" * 7_000_000 + "1", "zeros last": "1." + "0" * 7_000_000, "digits and an exponent that undoes them": "1" * 3_000_000 + "e-3000000",
           "the largest": "1.7976931348623157e308", "beyond it": "1.8e308", "below all": "4e-324", "minus": "-1e1000000000000000", "signs": "1e+-5", "dots": "1.2.3", "a great many exponents": "1" + "e1" * 1_000_000, "minus alone": "-" * 1_000_000, "2^63": "9223372036854775808", "1e300": "1e300"}
HOLDS = ['{"domain": N, "dry_run": true}', '{"dry_run": true, "domain": "n.test", "app": "static", "hsts": N}', '{"dry_run": true, "domain": "n.test", "app": "static", "access_log_keep_days": N}', '{"dry_run": true, "domain": "n.test", "app": "static", "settings": {"max_body_size": N}}',
         '{"dry_run": true, "domain": "n.test", "app": "php", "settings": {"memory_limit": N, "children": N, "max_execution_time": N}}', '{"dry_run": true, "domain": "n.test", "app": "static", "rules": {"cache": [{"path": "/a", "max_age": N}]}}',
         '{"dry_run": true, "domain": "n.test", "app": "static", "redirects": [{"from": "/a", "to": "/b", "status": N}]}', '{"dry_run": true, "a": [[[N, N]]]}', "N", '{"dry_run": true, "code": N}']


def row_json_numbers(srv):
    """Numbers a parser may take for ever over, as the control socket and the MCP bridge read them."""
    sock, slowest = srv.root / "c.sock", 0.0
    statuses = Counter()
    for name, number in NUMBERS.items():
        for body in HOLDS:
            if len(number) > 1_000_000 and body.count("N") > 1:
                continue
            for path in ("/v1/sites", "/v1/approvals") if "code" in body or body == "N" else ("/v1/sites",):
                c = spellings.Unix(sock)
                started = time.monotonic()
                c.request("POST", path, body.replace("N", number))
                r = c.getresponse()
                said, took = r.read(), time.monotonic() - started
                c.close()
                statuses[r.status] += 1
                slowest = max(slowest, took)
                if took > 2 or r.status not in (400, 401, 403, 404, 409, 413, 422, 200, 202) or len(said) > 1_000_000:
                    return f"{name} in {body}: {r.status} after {took:.1f} s, {len(said)} bytes"
    if (srv.root / "sites.d" / "n.test.toml").exists():
        return "a site was made"
    lines = [f'{{"jsonrpc": "2.0", "id": {n}, "method": "ping"}}' for n in NUMBERS.values()] + ['{"jsonrpc": "2.0", "id": "last", "method": "ping"}']
    started = time.monotonic()
    done = subprocess.run([srv.process.args[0], "mcp", "--socket", sock], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
    if '"last"' not in done.stdout.splitlines()[-1] or time.monotonic() - started > 10:
        return f"the MCP bridge: {done.returncode}, {time.monotonic() - started:.1f} s, {done.stdout[-200:]!r} {done.stderr[-200:]!r}"
    print(f"      {statuses.total()} requests: {dict(statuses)}, the slowest {slowest * 1000:.0f} ms; {len(lines)} lines to the MCP bridge in {time.monotonic() - started:.1f} s")
    return None


# CVE-2024-45506

WHOLE = 700_000  # bytes of the answers below


def large(root):
    """One answer of 700 KB from a file, an application (whole and streamed), a FastCGI script and a CGI script."""
    global told
    told = flaws5.Told()
    body = random.Random(25).randbytes(WHOLE // 2).hex().encode()  # half its size when it is compressed
    told.answers[0] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % WHOLE + body
    (root / "www" / "large.txt").write_bytes(body)
    (root / "www" / "cgi" / "large").write_text('#!/bin/sh\nprintf "Content-Type: text/plain\\n\\n"\ncat "$DOCUMENT_ROOT/large.txt"\n')
    (root / "www" / "cgi" / "large").chmod(0o755)
    return (f'[[site]]\nserver_name = ["large.test"]\n@COMMON@response_compression = {{ enabled = true, min_size = 1 }}\n[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\ncgi = {{ max_connections = 128 }}\n'
            f'[[site.location]]\npath = "/http/"\nupstream = "http://{told.address}"\nproxy = {{ max_connections = 256 }}\n'
            f'[[site.location]]\npath = "/streamed/"\nupstream = "http://{told.address}"\nproxy = {{ max_connections = 256, buffering = false }}\n')


LARGE = ("/large.txt", "/http/x?k=0", "/streamed/x?k=0", "/cgi/large")


def row_windows(srv):
    """Answers whose windows stand at odd sizes while nothing may be sent: the server waits without working, and each is whole once it may go on."""
    waits = []

    def still(what):
        """The server comes to rest (it may still be compressing what was asked for): a tenth of a second with next to no work."""
        started, used = time.monotonic(), 1.0
        while used > 0.011 and time.monotonic() - started < 5:
            before = cpu(srv)
            time.sleep(0.1)
            used = cpu(srv) - before
        waits.append(time.monotonic() - started)
        return f"{what}: {used:.2f} s of processor in 0.1 s, five seconds on" if used > 0.011 else None

    for plain in (False, True):
        for connection in (1, 200_000, 2**31 - 1 - 65_535):
            made, what = [], f"HTTP/2 {'without' if plain else 'over'} TLS, {connection + 65_535} bytes for the connection"
            for window in (0, 1, 9, 10, 16_384, 65_535, 100_000):
                for coding in ("identity", "zstd", "br", "gzip"):
                    c = h2o.H2(srv.plain if plain else srv.port, tls=not plain, credit=connection)
                    c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: window}).serialize())
                    made.append((window, c, [c.headers([*h2o.pseudo("GET", path, "large.test"), ("accept-encoding", coding)], True) for path in LARGE for _ in range(2)]))
            if fail := still(what):
                return fail
            for window, c, sids in made:  # down by half, which takes a window that is spent below zero (RFC 9113 6.9.2), then one byte more
                c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: window // 2}).serialize() + b"".join(WindowUpdateFrame(s, window_increment=1).serialize() for s in sids))
            if fail := still(what + ", then half the streams' windows and one byte more"):
                return fail

            def finish(part):
                window, c, sids = part
                room = 2**31 - 1 - 65_535 - connection
                c.send((WindowUpdateFrame(0, window_increment=room).serialize() if room else b"") + SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 1 << 24}).serialize())
                left, got, end = set(sids), Counter(), time.monotonic() + 30
                over = lambda f: f.stream_id in left and "END_STREAM" in f.flags
                come, c.frames = c.frames, []
                while True:
                    for f in come:
                        got[f.stream_id] += f.flow_controlled_length if isinstance(f, DataFrame) else 0
                        left.discard(f.stream_id if over(f) else 0)
                    if not left or time.monotonic() > end or c.eof:
                        break
                    come = c.read(0.5, over)
                    c.frames.clear()
                c.sock.close()
                bad = [(LARGE[sids.index(s) // 2], got[s]) for s in sids if s in left or got[s] < WHOLE // 3]
                return f"{what} and {window} for each stream: not whole once they may go on: {bad}, {c.goaway} {c.resets}" if bad else None

            if fail := h2o.side_by_side(made, finish):
                return fail
    for window in (0, 1, 2, 63, 64, 1200, 65_535):
        made = []
        for _ in range(4):
            c = sections.credit.Client(srv.port)
            c.quic._local_max_stream_data_bidi_local = window
            c.quic._write_stream_limits = lambda *a, **k: None  # aioquic lets nothing more come of its own
            c.h3._encoder = c.encoder = sections.Encoder()
            assert c.connect(), "no HTTP/3 handshake"
            for path in LARGE:
                for _ in range(3):
                    c.h3.send_headers(c.quic.get_next_available_stream_id(), [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", path, "large.test")], end_stream=True)
            c.pump(0.05)
            made.append(c)
        for c in made:
            c.pump(0.1)
        if fail := still(f"HTTP/3, windows of {window}"):
            return fail
        for c in made:
            c.close()
    print(f"      at rest within {max(waits):.1f} s in each of {len(waits)} places")
    return None


# CVE-2025-53020

def aging(root):
    os.environ["ASAN_OPTIONS"] = ":".join([*filter(None, [os.environ.get("ASAN_OPTIONS")]), "quarantine_size_mb=1"])  # which keeps what was freed, 256 MB of it otherwise
    return ""


def row_long_connection(srv):
    """One connection that asks for ever: what the server holds for it does not grow with its age, and fields of one name cost what they say."""
    kinds = [("GET", "/index.html", []), ("GET", "/app/x", []), ("GET", "/app.php", []), ("GET", "/none", []), ("GET", "/old/x", []), ("GET", "/private/x", [("authorization", "Basic YWRhOm5v")]),
             ("HEAD", "/", []), ("GET", "/streamed/x", []), ("OPTIONS", "/", []), ("GET", "/r/x", []), ("GET", "/app/x", [("cookie", f"a{i}=b") for i in range(40)])]

    def h2_round(c, n, turn):
        sids = []
        for i in range(n):
            method, path, more = kinds[(i + turn) % len(kinds)]
            if i % 16 == 5:
                more = [*more, (f"x-new-{turn}-{i}", "v" * 50)]  # an entry of the table, and one gone for it
            sids.append(c.headers([*h2o.pseudo(method, path, "localhost"), *more], True))
        if turn % 20 == 1:  # a reset of a stream that has ended counts against the connection (docs/design-http2.md)
            c.send(b"".join(RstStreamFrame(s, error_code=8).serialize() for s in sids[:1]))
        left = set(sids) - (set(sids[:1]) if turn % 20 == 1 else set())

        def over(f):  # no PING to ask with: more than ten a second count against the connection too
            left.difference_update({f.stream_id} if "END_STREAM" in f.flags or isinstance(f, RstStreamFrame) else ())
            return not left

        c.read(20, over)
        assert not left and not c.goaway, f"round {turn}: {c.goaway}, {len(left)} without an answer"
        c.frames.clear()
        c.resets.clear()
        c.windows.clear()

    c = h2o.H2(srv.port)
    held = []
    for turn in range(600):
        h2_round(c, 40, turn)
        if turn % 50 == 49:
            held.append(h2o.memory(srv))
    asked_h2 = c.next_id // 2
    c.sock.close()
    c = sections.connected(srv.port)
    for turn in range(120):
        sids = []
        for i in range(40):
            method, path, more = kinds[(i + turn) % len(kinds)]
            sids.append(c.quic.get_next_available_stream_id())
            c.h3.send_headers(sids[-1], [(n.encode(), v.encode()) for n, v in [*h2o.pseudo(method.replace("HEAD", "GET"), path, "localhost"), *more]], end_stream=True)  # aioquic holds an answer to HEAD to its length
        assert c.pump(20, lambda: c.terminated or all(c.ended(s) for s in sids)) and not c.terminated, f"HTTP/3, round {turn}: {c.terminated}"
        c.events.clear()
        c.h3_events.clear()
        if turn % 20 == 19:
            held.append(h2o.memory(srv))
    c.close()
    print(f"      {asked_h2} requests over HTTP/2 and {120 * 40} over HTTP/3, memory meanwhile {held} MB")
    room = 4 + held[1] // 20  # a sanitizer's allocator takes some 30 MB more over 100,000 requests, then no more; without one all stays at 19 MB
    if max(held[2:12]) - held[1] > room or max(held[14:]) - held[13] > room:
        return f"what the server holds grows with a connection's age: {held} MB"
    # Fields of one name, as many as a request may have and as long as its head may be, on every stream at once
    for name in ("x-a", "cookie", "accept", "x-forwarded-for", "if-none-match", "accept-encoding", "range"):
        before = h2o.memory(srv)
        made, sent = [], 0
        for _ in range(4):
            c = h2o.H2(srv.port)
            for _ in range(100):
                fields = [*h2o.pseudo("GET", "/app/slow?ms=400", "localhost"), *((name, "v" * 130) for _ in range(90))]
                sent += sum(len(n) + len(v) + 32 for n, v in fields)
                c.headers(fields, True)
            made.append(c)
        time.sleep(0.2)
        more = h2o.memory(srv) - before
        for c in made:
            c.sock.close()
        if more > 30 + 3 * sent / 2**20:
            return f"90 fields {name} in each of 400 requests: {more} MB more held for {sent / 2**20:.0f} MB of fields"
        time.sleep(0.3)
    return None


# CVE-2025-12642

TRAILERS = [("authorization", "Basic YWRhOnNlY3JldA=="), ("x-forwarded-for", "192.0.2.7"), ("x-forwarded-proto", "http"), ("x-forwarded-host", "merged.test"), ("x-real-ip", "192.0.2.7"), ("forwarded", "for=192.0.2.7"),
            ("host", "merged.test"), ("content-length", "0"), ("content-length", "7"), ("transfer-encoding", "chunked"), ("connection", "x-merged"), ("upgrade", "websocket"), ("te", "trailers"), ("trailer", "x-merged"), ("cookie", "merged=1"),
            ("content-type", "text/merged"), ("range", "bytes=0-0"), ("expect", "100-continue"), ("proxy", "http://192.0.2.7"), ("remote-user", "merged"), ("x-site", "merged"), ("x-merged", "1")]


def environment(root):
    (root / "www" / "cgi" / "env").write_text('#!/bin/sh\ncat > /dev/null\nenv | sort > "$DOCUMENT_ROOT/../env.${QUERY_STRING#n=}"\nprintf "Content-Type: text/plain\\n\\nenv\\n"\n')
    (root / "www" / "cgi" / "env").chmod(0o755)
    return ""


def row_trailers(srv):
    """A request's trailers are no part of its fields (RFC 9110 6.5.1): the application is told what it is told without them, and no password is taken from there."""
    cases = [[]] + [[(n.encode(), v.encode())] for n, v in TRAILERS] + [[(n.encode(), v.encode()) for n, v in TRAILERS if n not in ("connection", "transfer-encoding", "upgrade", "te", "content-length", "host")]]
    places, seen = ("/app/x", "/streamed/x", "/app.php", "/cgi/env", "/private/x"), Counter()

    def told_of(place, n):
        """What an application was told of request n, without what differs from one request to the next."""
        if place.startswith("/cgi"):
            file = srv.root / f"env.{n}"
            lines = file.read_text().splitlines() if file.exists() else None
            got = lines and dict(line.partition("=")[::2] for line in lines)
        elif place == "/app.php":
            got = next((v for v in (variables(p) for p, _ in srv.php.asked) if v["QUERY_STRING"] == f"n={n}"), None)
        else:
            got = next((f for target, f in srv.app.asked if target.endswith(f"?n={n}")), None)
        return got and {k: v for k, v in got.items() if k not in ("REMOTE_PORT", "QUERY_STRING", "REQUEST_URI", "REQUEST_TIME", "REQUEST_TIME_FLOAT")}

    def of(part):
        place, ask = part
        alone = None
        for at, fields in enumerate(cases):
            n = f"{ask.__name__}-{places.index(place)}-{at}"
            got, _ = ask(srv.port, f"{place}?n={n}", [fields])
            want, told = "401" if place == "/private/x" else "200", told_of(place, n)
            alone = alone or told
            what = f"{fields} behind a body for {place} over {ask.__name__}"
            if got != want and (not fields or ask is trailers.h1 or "error" not in got):
                return f"{what}: {got}"
            if (told is None and got == "200") or (told and told != alone) or (told and place == "/private/x"):
                return f"{what}: the application is told {told}, and without them {alone}"
            seen["answered" if got == want else "refused"] += 1
        return None

    fail = h2o.side_by_side([(place, ask) for place in places for ask in (trailers.h1, trailers.h2, trailers.h3)], of)
    print(f"      {seen.total()} requests with a trailer section: {dict(seen)}")
    return fail


# CVE-2024-45403

def dripping(root):
    """An application, a FastCGI and a CGI script whose answers of 1.2 MB come in forty pieces over 120 ms."""
    (root / "www" / "cgi" / "drip").write_text('#!/bin/sh\nprintf "Content-Type: text/plain\\n\\n"\nfor i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do head -c 60000 /dev/zero; sleep 0.005; done\n')
    (root / "www" / "cgi" / "drip").chmod(0o755)
    drip = Drip()
    return (f'[[site]]\nserver_name = ["drip.test"]\n@COMMON@@PHP@[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n[[site.location]]\npath = "/whole/"\nupstream = "http://{drip.address}"\nproxy = {{ max_connections = {h2o.PLACES} }}\n'
            f'[[site.location]]\npath = "/pieces/"\nupstream = "http://{drip.address}"\nproxy = {{ max_connections = {h2o.PLACES}, buffering = false, request_buffering = false }}\n')


class Drip(socketserver.ThreadingTCPServer):
    daemon_threads, request_queue_size = True, 256

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Dripping)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass


class Dripping(socketserver.StreamRequestHandler):
    def handle(self):
        while line := self.rfile.readline():
            length = 0
            while (field := self.rfile.readline()) not in (b"\r\n", b""):
                name, _, value = field.partition(b":")
                length = int(value) if name.lower() == b"content-length" else length
            if b"/after" not in line:  # an answer that begins before its request has come whole
                self.rfile.read(length)
                length = 0
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1200000\r\n\r\n")
            for _ in range(40):
                self.wfile.write(bytes(30_000))
                time.sleep(0.003)
            self.rfile.read(length)


CANCELS = {"STOP_SENDING": lambda c, sid: c.quic.stop_stream(sid, 0x10C), "RESET_STREAM": lambda c, sid: c.quic.reset_stream(sid, 0x10C),
           "both": lambda c, sid: (c.quic.stop_stream(sid, 0x10C), c.quic.reset_stream(sid, 0x10C)), "STOP_SENDING of no error": lambda c, sid: c.quic.stop_stream(sid, 0x100), "close": lambda c, sid: c.quic.close(0x100)}


def row_cancelled(srv):
    srv.php.records = lambda params: itertools.chain([h2o.record(6, b"Content-Type: text/plain\r\n\r\n")], (h2o.record(6, bytes(30_000)) * (time.sleep(0.003) is None) for _ in range(40)), [h2o.record(3, bytes(8))])
    answered = Counter()

    def of(part):
        path, body = part
        for how, cancel in CANCELS.items():
            c = None
            for moment in (0, 0.001, 0.004, 0.01, 0.03, 0.06, 0.1, 0.13, 0.2):
                if c is None or c.terminated or how == "close":
                    c = sections.connected(srv.port)
                sids = []
                for _ in range(3):
                    sids.append(sid := c.quic.get_next_available_stream_id())
                    fields = [*h2o.pseudo("POST" if body else "GET", path, "drip.test"), *([("content-length", str(body))] if body else [])]
                    c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in fields], end_stream=not body)
                    if body:
                        c.h3.send_data(sid, bytes(body if how.startswith("STOP") else body // 2), end_stream=how.startswith("STOP"))
                c.pump(moment)
                for sid in sids if how != "close" else sids[:1]:
                    if not c.ended(sid) and not (how in ("RESET_STREAM", "both") and not body):
                        cancel(c, sid)
                    elif not c.ended(sid):
                        c.quic.stop_stream(sid, 0x10C)  # its own side has ended: only the answer is left to give up
                c.pump(0.02)
                if c.terminated and how != "close":
                    return f"{path} with {body} bytes, {how} after {moment} s: the connection ended with {c.terminated.error_code:#x} {c.terminated.reason_phrase}"
                if how == "close":
                    c.sock.close()
                    continue
                sid = c.quic.get_next_available_stream_id()
                c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in h2o.pseudo("GET", "/index.html", "localhost")], end_stream=True)
                if (got := c.answer(sid)) != 200:
                    return f"{path} with {body} bytes, {how} after {moment} s: the next request is answered {got}, {c.terminated}"
                answered[how] += 1
                c.events.clear()
                c.h3_events.clear()
        return None

    places = ("/whole/x", "/pieces/x", "/app.php", "/cgi/drip")
    fail = h2o.side_by_side([(p, body) for p in places for body in (0, 200_000)] + [("/pieces/after", 200_000), ("/whole/after", 200_000)], of)
    if fail:
        return fail
    for path in places:  # every place of each application is given back, once what was cancelled last has ended
        got, end = [], time.monotonic() + 15
        while got != [200] * h2o.PLACES and time.monotonic() < end:
            time.sleep(0.2)
            with ThreadPoolExecutor(h2o.PLACES) as pool:
                got = list(pool.map(lambda _: h2o.h1(srv, "GET", path, host="drip.test", plain=True), range(h2o.PLACES)))
        if got != [200] * h2o.PLACES:
            return f"{h2o.PLACES} requests at once to {path} afterwards: {got}"
    print(f"      {dict(answered)} requests cancelled and their connection's next one answered")
    return None


ROWS = {"sessions": (row_sessions, two_names, {}), "splitting": (row_splitting, telling, {}), "local-handlers": (row_local_handlers, telling, {}),
        "script-arguments": (row_script_arguments, "", {}), "substitutions": (row_substitutions, leading, {}), "encodings": (row_encodings, rules, {}),
        "tls-upgrade": (row_tls_upgrade, "", {}), "json-numbers": (row_json_numbers, control, {}),
        "windows": (row_windows, large, {}), "long-connection": (row_long_connection, aging, {}), "trailers": (row_trailers, environment, {}), "cancelled": (row_cancelled, dripping, {})}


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
                fail = f"{traceback.format_exc(limit=-3)}; the server: {srv.process.poll()}\n{srv.said()}"
            fail = srv.stop() if fail is None else (srv.stop() and fail) or fail
        print(f"{'ok   ' if fail is None else 'FAIL '} {name} ({time.monotonic() - started:.1f} s){'' if fail is None else ': ' + fail}", flush=True)
        failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
