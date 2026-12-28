#!/usr/bin/env python3
"""Bytes an application sends beyond its answer never become the answer to the next visitor's request.

A kept connection to an application serves one visitor after the other. An application may send more than its answer's
length says (a wrong Content-Length, a body behind a HEAD's answer), and what is left over lies in that connection when the
next request is to be written to it. RFC 9112 9.2: data on a connection without an outstanding request MUST NOT be taken as a
valid response, and the connection SHOULD be closed; 6.3: extra data must not be processed, cached or forwarded as a separate
response. Every row has an application and a server of its own; 10 rounds of a first visitor, whose answer has a second one
behind it (LEFT), and a next one, GET and POST in turn, who must get their own answer, never LEFT and no error:
- late, long, head: LEFT comes 20 ms behind the answer; at the end of a 300,000-byte body; behind a HEAD's answer. Each buffered
  and streamed (buffering = false).
- shared: late, with proxy.pool = "shared" and two workers.
- tls-late, tls-same, tls-idle: over TLS LEFT comes later; in a record of its own in the same segment as the answer's end; the
  same and the next visitor half a second later.
- tls-part: half of LEFT's record comes before the next request, the other half after it.
- fastcgi: a STDOUT record behind END_REQUEST on a connection kept with keep_conn.
- crlf: an empty line behind the answer, which RFC 9112 2.2 lets a client ignore.
- closed: the application closes its connection behind the answer without having said so.
And what a kept connection is for:
- reuse, reuse-tls, reuse-fastcgi: an application that sends what it says serves all 40 requests on one connection.
- early: a 2 MB upload answered 413 at its first bytes, on a kept connection, buffered in a file and sent on as it comes, over
  TCP and TLS: the visitor gets the 413.
- next-member: one of two applications says nothing for read_timeout: the visitor's GET is answered by the other over the
  connection kept to it, and the read still out at the first is not taken for the other's.

usage: python3 tests/leftover-bytes.py BINARY [--rows a,b]
Requires openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from ports import free_port

ROUNDS = 10
LEFT = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot-mine"
STREAMED = "buffering = false"
FIN_WAIT1 = 4  # tcpi_state: our FIN is not acknowledged yet
ROWS = {  # name: (application, what is behind the first answer, seconds between the two visitors, the location's settings)
    "late": ("http", "late", 0.05, ""), "late-streamed": ("http", "late", 0.05, STREAMED),
    "long": ("http", "long", 0.02, ""), "long-streamed": ("http", "long", 0.02, STREAMED),
    "head": ("http", "head", 0.05, ""), "head-streamed": ("http", "head", 0.05, STREAMED),
    "shared": ("http", "late", 0.05, 'pool = "shared"'),
    "tls-late": ("tls", "late", 0.05, ""), "tls-same": ("tls", "same", 0.02, ""), "tls-idle": ("tls", "same", 0.5, ""),
    "tls-part": ("tls", "part", 0.05, ""),
    "fastcgi": ("fastcgi", "late", 0.05, "keep_conn = true"),
    "crlf": ("http", "crlf", 0.05, ""), "closed": ("http", "closed", 0.05, ""),
    "reuse": ("http", "", 0, ""), "reuse-tls": ("tls", "", 0, ""), "reuse-fastcgi": ("fastcgi", "", 0, "keep_conn = true"),
    "next-member": ("http", "silent", 0, "read_timeout = 1"),
    "early": ("http", "early", 0, ""), "early-streamed": ("http", "early", 0, "request_buffering = false"),
    "early-tls": ("tls", "early", 0, ""), "early-tls-streamed": ("tls", "early", 0, "request_buffering = false"),
}


def answer(body, status=b"200 OK"):
    return b"HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body)


def record(kind, content):  # FastCGI specification 3.3: version 1, the type, request 1
    return struct.pack(">BBHHBB", 1, kind, 1, len(content), 0, 0) + content


def stdout(body):
    return record(6, b"Content-Type: text/plain\r\n\r\n" + body)


class Application(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, kind, behind, certificate):
        self.kind, self.behind, self.connections, self.context = kind, behind, 0, None
        self.done = threading.Event()  # what is behind the first answer has gone out
        self.answered = threading.Event()  # the first visitor has its answer
        if kind == "tls":
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(certificate / "cert.pem", certificate / "key.pem")
        super().__init__(("127.0.0.1", 0), Connection)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Halves:
    """Between a TLS application and the network: `cut` set, the next thing the application sends goes out in two parts, the
    first one at once (`cut` is off again) and the second one when something has come in."""

    def __init__(self, network):
        self.network, self.cut, self.came = network, False, threading.Event()
        self.application, self.inner = socket.socketpair()
        for copy in (self.incoming, self.outgoing):
            threading.Thread(target=copy, daemon=True).start()

    def incoming(self):
        try:
            while data := self.network.recv(65536):
                self.came.set()
                self.inner.sendall(data)
            self.inner.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def outgoing(self):
        try:
            while data := self.inner.recv(65536):
                if self.cut:
                    self.came.clear()
                    self.network.sendall(data[:len(data) // 2])
                    self.cut = False
                    self.came.wait(5)
                    data = data[len(data) // 2:]
                self.network.sendall(data)
        except OSError:
            pass


class Connection(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.connections += 1
        self.sock, self.first = self.request, False
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            if self.server.behind == "part":
                self.halves = Halves(self.request)
                self.sock = self.halves.application
            if self.server.context:
                self.sock = self.server.context.wrap_socket(self.sock, server_side=True)
            self.file = self.sock.makefile("rb")
            more = True
            while more:
                self.first = False
                more = (self.fastcgi if self.server.kind == "fastcgi" else self.http)()
                if not more:
                    self.close_seen()
                if self.first:
                    self.server.done.set()
        except (OSError, struct.error):
            if self.first:  # the server closed the connection, which ends this part as well
                self.server.done.set()

    def close_seen(self):
        """Closes our side and waits until the server's kernel has it: short of memory, Linux puts the FIN on data already sent
        and only sends it when that is sent again (tcp_send_fin), 200 ms later, and nobody can see the close before."""
        self.request.shutdown(socket.SHUT_WR)
        end = time.monotonic() + 4
        while self.request.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == FIN_WAIT1 and time.monotonic() < end:
            time.sleep(0.002)

    def http(self):
        line, length, chunked = self.file.readline(), 0, False
        while (field := self.file.readline()) not in (b"\r\n", b""):
            name, value = field.lower().split(b":", 1)
            length = int(value) if name == b"content-length" else length
            chunked = chunked or name == b"transfer-encoding"
        if not line:
            return False
        self.first = first = b"/first" in line
        behind = self.server.behind
        if behind == "silent" and not first:
            time.sleep(3)
            return False
        if behind == "early" and not first:
            self.sock.sendall(answer(b"too large", b"413 Content Too Large"))
        size = 0
        while chunked and (n := int(self.file.readline(), 16)):
            size += len(self.file.read(n))
            self.file.readline()
        if chunked:
            self.file.readline()
        size += len(self.file.read(length))
        if behind == "early" and not first:
            return True
        if not first or behind in ("", "early", "silent"):
            self.sock.sendall(answer(b"first" if first else b"mine %d" % size))
        elif behind == "long":
            self.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n")
            time.sleep(0.005)
            self.sock.sendall(b"x" * 300000 + LEFT)
        elif behind == "same":
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
            self.sock.sendall(answer(b"first"))
            self.sock.sendall(LEFT)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
        else:
            self.sock.sendall(answer(LEFT)[:-len(LEFT)] if behind == "head" else answer(b"first"))
            time.sleep(0.02)
            if behind == "closed":
                return False
            if behind == "part":
                self.server.answered.wait(5)
                self.halves.cut = True
            self.sock.sendall(b"\r\n" if behind == "crlf" else LEFT)
            while behind == "part" and self.halves.cut:
                time.sleep(0.002)
        return True

    def fastcgi(self):
        params, size = b"", 0
        while True:
            _, kind, _, length, padding, _ = struct.unpack(">BBHHBB", self.file.read(8))
            content = self.file.read(length + padding)[:length]
            if kind == 4:
                params += content
            elif kind == 5:  # STDIN; an empty one ends the body
                size += length
                if not length:
                    break
        self.first = first = b"first.x" in params
        self.sock.sendall(stdout(b"first" if first else b"mine %d" % size) + record(3, bytes(8)))
        if first and self.server.behind:
            time.sleep(0.02)
            self.sock.sendall(stdout(b"not-mine") + record(3, bytes(8)))
        return True


def ask(port, method, path, body=b""):
    """The status and body of an answer, over a connection of its own."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % (method, path, len(body)) + body)
        got = b""
        while piece := s.recv(65536):
            got += piece
    head, _, content = got.partition(b"\r\n\r\n")
    return int(head.split()[1]) if head else 0, content


def start(binary, root, port, workers, location):
    (root / "www").mkdir()
    for name in ("first.x", "next.x"):
        (root / "www" / name).write_text("the application answers this\n")
    (root / "agensio.toml").write_text(
        f'[server]\nworkers = {workers}\nmax_body_size = "8MB"\nstate_dir = "{root}/state"\n[log]\naccess = "off"\nlevel = "info"\n'
        f'[[site]]\nserver_name = ["localhost"]\nroot = "{root}/www"\nlisten = ["127.0.0.1:{port}"]\n[[site.location]]\npath = "/"\n{location}\n')
    with (root / "log").open("w") as log:
        server = subprocess.Popen([binary, "-c", root / "agensio.toml"], stdout=log, stderr=subprocess.STDOUT)
    end = time.monotonic() + 10
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return server
        except OSError:
            assert server.poll() is None and time.monotonic() < end, (root / "log").read_text()
            time.sleep(0.02)


def visits(name, port, app, behind, pause):
    if name.startswith("reuse"):
        for i in range(40):
            got = ask(port, b"POST" if i % 2 else b"GET", b"/next.x", b"body" * (i % 2))
            if got != (200, b"mine %d" % (4 * (i % 2))):
                return f"request {i} got {got}"
        return None if app.connections == 1 else f"{app.connections} connections for 40 requests one after the other"
    if name == "next-member":
        got = [ask(port, b"GET", path) for path in (b"/first.x", b"/first.x", b"/next.x", b"/next.x")]  # the two take turns
        return None if got == [(200, b"first")] * 2 + [(200, b"mine 0")] * 2 else f"got {got}"
    wrong, upload = [], bytes(2_000_000)
    for i in range(ROUNDS):
        app.done.clear()
        app.answered.clear()
        status, _ = ask(port, b"HEAD" if behind == "head" else b"GET", b"/first.x")
        assert status == 200, f"the first visitor got {status}"
        app.answered.set()
        assert app.done.wait(5), "the application did not end its part"
        time.sleep(pause)
        if behind == "early":
            got, right = ask(port, b"POST", b"/next.x", upload), (413, b"too large")
        else:
            got = ask(port, b"POST" if i % 2 else b"GET", b"/next.x", b"body" * (i % 2))
            right = (200, b"mine %d" % (4 * (i % 2)))
        if got != right:
            wrong.append(got)
    return f"{len(wrong)} of {ROUNDS} next visitors got something else: {wrong[0][0]} {wrong[0][1][:20]!r}" if wrong else None


def row(binary, name, certificate):
    kind, behind, pause, settings = ROWS[name]
    app, port = Application(kind, behind, certificate), free_port()
    address = f"127.0.0.1:{app.server_address[1]}"
    if kind == "fastcgi":
        location = f'match = "prefix"\nhandler = "fastcgi"\nfastcgi = {{ socket = "{address}", {settings} }}'
    else:
        settings = ", ".join(filter(None, [settings, "tls = { verify = false }" if kind == "tls" else ""]))
        addresses = [address] + [f"127.0.0.1:{Application('http', '', certificate).server_address[1]}"] * (name == "next-member")
        location = f'upstream = {[("https://" if kind == "tls" else "http://") + a for a in addresses]}\nproxy = {{ {settings} }}'
    with tempfile.TemporaryDirectory(prefix="agensio-leftover-") as directory:
        server = start(binary, Path(directory), port, 2 if name == "shared" else 1, location)
        try:
            problem = visits(name, port, app, behind, pause)
        except (OSError, AssertionError, ValueError, IndexError) as e:
            problem = f"client error: {e!r}"
        alive = server.poll() is None
        server.terminate()
        code, said = server.wait(10), (Path(directory) / "log").read_text()
    if not alive or code != 0 or "Sanitizer" in said or "runtime error:" in said:
        return f"the server: {'alive' if alive else 'gone'} after the row, exit {code}\n{said[-3000:]}"
    return problem


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    rows, failed = args.rows.split(","), 0
    with tempfile.TemporaryDirectory(prefix="agensio-leftover-cert-") as directory, ThreadPoolExecutor(len(rows)) as side_by_side:
        certificate = Path(directory)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-keyout", certificate / "key.pem", "-out", certificate / "cert.pem"], check=True, capture_output=True)
        for name, problem in zip(rows, side_by_side.map(lambda r: row(args.binary, r, certificate), rows)):
            print(f"{name}: {'ok' if problem is None else 'FAIL ' + problem}", flush=True)
            failed += problem is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
