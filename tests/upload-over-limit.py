#!/usr/bin/env python3
"""An upload without a length that passes max_body_size while it is sent on to the application.

RFC 9110 15.5.14: 413 "indicates that the server is refusing to process a request because the request content
is larger than the server is willing or able to process"; 15.6.3: 502 is for "an invalid response from an
inbound server", which this is not. RFC 9113 8.1 and RFC 9114 4.1 let a server answer whole before the request
has ended. And the application must be able to tell a body cut short from a whole one (RFC 9112 8: a chunked
body is complete when its zero-sized chunk has been received).

One single-worker server over TLS with HTTP/1.1, HTTP/2 and HTTP/3, max_body_size = "32KB"; /stream goes to a
list of two applications of the test's own as it arrives, its answers too, and .php to a FastCGI one the same way.
- late: 32 KB, which the application has read, then 1 KB more, eight times (three failures in a row mark a member
  of a list down): 413 each time.
- php: the same once to the FastCGI application.
- behind (HTTP/2): the 413 has to wait behind a download on the same connection: still 413, never the
  application's answer to the part it was sent.
- behind-password (HTTP/2): the same while the password of the request is being verified: the application is
  never asked.
For every row: the access line has the status the client got, no application reads a complete body, nothing in
the error log says that an application failed, and none is marked down.

usage: python3 tests/upload-over-limit.py BINARY [--rows a,b]
Requires the h2 library, aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
from pathlib import Path
import re
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

import h2.config
import h2.connection
import h2.events
import h2.settings

from ports import free_port

spec = importlib.util.spec_from_file_location("credit", Path(__file__).resolve().parent / "h3-body-credit.py")
credit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credit)  # its Client: one QUIC connection driven by hand

LIMIT = 32 << 10
TIMES = 8
BIG = 32 << 20


class Seen:
    """What the applications read, by path: the bytes so far, and how the body ended ("complete" or "cut")."""
    lock = threading.Lock()
    bytes, ends = {}, {}

    @classmethod
    def read(cls, path, n):
        with cls.lock:
            cls.bytes[path] = cls.bytes.get(path, 0) + n

    @classmethod
    def ended(cls, path, how):
        with cls.lock:
            cls.ends[path] = how


class Application(socketserver.StreamRequestHandler):
    """Reads a request's chunked body and answers its size."""

    def handle(self):
        path = self.rfile.readline(65537).split(b" ")[1].decode()
        while self.rfile.readline(65537) not in (b"\r\n", b""):
            pass
        total, how = 0, "cut"
        try:
            while line := self.rfile.readline(100):
                size = int(line, 16)
                if len(self.rfile.read(size + 2)) < size + 2:
                    break
                if not size:
                    how = "complete"
                    break
                total += size
                Seen.read(path, size)
            if how == "complete":
                body = b"%d" % total
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        except (OSError, ValueError):
            pass
        Seen.ended(path, how)


class FastCgi(socketserver.StreamRequestHandler):
    """Reads a request's records (the FastCGI specification, 3.3) and answers the size of its body."""

    def handle(self):
        total, how = 0, "cut"
        try:
            while len(head := self.rfile.read(8)) == 8:
                _, kind, _, length, padding, _ = struct.unpack(">BBHHBB", head)
                if len(self.rfile.read(length + padding)) < length + padding:
                    break
                if kind == 5 and not length:  # an empty STDIN ends the body
                    how = "complete"
                    break
                if kind == 5:
                    total += length
                    Seen.read(self.server.key, length)
            if how == "complete":
                answer = b"Content-Type: text/plain\r\n\r\n%d" % total
                self.wfile.write(struct.pack(">BBHHBB", 1, 6, 1, len(answer), 0, 0) + answer +
                                 struct.pack(">BBHHBB", 1, 3, 1, 8, 0, 0) + bytes(8))
        except OSError:
            pass
        Seen.ended(self.server.key, how)


def tls_socket(port, alpn):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols([alpn])
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="localhost")
    assert s.selected_alpn_protocol() == alpn
    return s


class Http1:
    version = "HTTP/1.1"

    def __init__(self, port):
        self.sock, self.got = tls_socket(port, "http/1.1"), b""

    def post(self, path):
        self.sock.sendall(f"POST {path} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".encode())

    def send(self, n):
        self.sock.sendall(b"%x\r\n%s\r\n" % (n, bytes(n)))

    def pump(self, seconds, until):
        self.sock.settimeout(seconds)
        try:
            while not until() and (data := self.sock.recv(65536)):
                self.got += data
        except (OSError, ssl.SSLError):
            pass

    def status(self):
        return int(self.got.split(b" ")[1]) if b"\r\n\r\n" in self.got else None

    def whole(self):
        head, _, body = self.got.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)content-length: (\d+)", head)
        return len(body) == int(length[1]) if length else body.endswith(b"0\r\n\r\n")

    def close(self):
        self.sock.close()


class Http2:
    version = "HTTP/2.0"

    def __init__(self, port):
        self.sock = tls_socket(port, "h2")
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration())
        self.conn.local_settings = h2.settings.Settings(client=True, initial_values={h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: BIG * 2})
        self.conn.initiate_connection()
        self.conn.increment_flow_control_window(BIG * 2)
        self.answers, self.ends, self.sid = {}, set(), None
        self.flush()

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def request(self, method, path, extra=(), end=False):
        self.sid = self.conn.get_next_available_stream_id()
        self.conn.send_headers(self.sid, [(":method", method), (":scheme", "https"), (":authority", "localhost"),
                                          (":path", path), *extra], end_stream=end)

    def post(self, path, extra=()):
        self.request("POST", path, extra)
        self.flush()

    def send(self, n):
        while n:
            self.conn.send_data(self.sid, bytes(min(n, 16384)))
            n -= min(n, 16384)
        self.flush()

    def pump(self, seconds, until):
        end = time.monotonic() + seconds
        while not until() and (left := end - time.monotonic()) > 0:
            if not self.sock.pending() and not select.select([self.sock], [], [], left)[0]:
                return
            if not (data := self.sock.recv(65536)):
                return
            for e in self.conn.receive_data(data):
                if isinstance(e, h2.events.ResponseReceived):
                    self.answers[e.stream_id] = int(dict(e.headers)[b":status"])
                elif isinstance(e, h2.events.StreamEnded):
                    self.ends.add(e.stream_id)
            self.flush()

    def status(self):
        return self.answers.get(self.sid)

    def whole(self):
        return self.sid in self.ends

    def close(self):
        self.sock.close()


class Http3:
    version = "HTTP/3.0"

    def __init__(self, port):
        self.c = credit.Client(port)
        assert self.c.connect(), "no HTTP/3 handshake"

    def post(self, path):
        self.sid = self.c.open("POST", path)
        self.c.pump(0)

    def send(self, n):
        self.c.h3.send_data(self.sid, bytes(n), end_stream=False)
        self.c.pump(0.1)

    def pump(self, seconds, until):
        self.c.pump(seconds, until)

    def status(self):
        return self.c.status(self.sid)

    def whole(self):
        return self.c.ended(self.sid)

    def close(self):
        self.c.close()


def running(c, what, seconds=5):
    """Waits for `what` while the connection runs: a QUIC packet that was lost is sent again only by a client that does."""
    end = time.monotonic() + seconds
    while not what() and time.monotonic() < end:
        c.pump(0.02, what)
    return what()


def late(client, port, path, key, times):
    for i in range(times):
        c = client(port)
        try:
            Seen.bytes[key] = 0
            c.post(path)
            c.send(LIMIT)
            if not running(c, lambda: Seen.bytes[key] == LIMIT):
                return f"time {i + 1}: the application read {Seen.bytes[key]} of {LIMIT} bytes"
            time.sleep(0.02)  # the server's next read of the body is out
            c.send(1024)
            c.pump(5, c.whole)
            if (c.status(), c.whole()) != (413, True):
                return f"time {i + 1}: the client got {c.status()}{'' if c.whole() else ', not whole'}; 413 expected"
        finally:
            c.close()
    return None


def behind(client, port, path, key, _, extra=()):
    c = client(port)
    try:
        c.pump(0.2, lambda: False)  # the server's settings
        c.request("GET", "/big.bin", end=True)
        c.flush()
        time.sleep(0.4)  # nothing is read: the server's writes wait
        c.request("POST", path, extra)
        c.send(LIMIT + 1024)
        time.sleep(0.8)
        c.pump(15, c.whole)
        if (c.status(), c.whole()) != (413, True):
            return f"the client got {c.status()}{'' if c.whole() else ', not whole'}; 413 expected"
        if extra and (key in Seen.bytes or key in Seen.ends):
            return "the application was asked"
    finally:
        c.close()
    return None


def behind_password(client, port, path, key, times):
    return behind(client, port, path, key, times, [("authorization", "Basic " + base64.b64encode(b"ada:secret").decode())])


ROWS = {  # what runs, its path, the requests, the protocols
    "late": (late, "/stream/late", TIMES, (Http1, Http2, Http3)),
    "php": (late, "/app.php", 1, (Http1, Http2, Http3)),
    "behind": (behind, "/stream/behind", 1, (Http2,)),
    "behind-password": (behind_password, "/stream/private/x", 1, (Http2,)),
}


def config(root, port, proxied, fastcgi):
    return (f'[server]\nworkers = 1\nprotocols = ["h2", "h1", "h3"]\nmax_body_size = "{LIMIT >> 10}KB"\npid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "off"\nerror = "{root}/error.log"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\nhttp = "off"\n'
            f'access_log = "{root}/access.log"\ntls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/stream"\nupstream = ["http://127.0.0.1:{proxied[0]}", "http://127.0.0.1:{proxied[1]}"]\n'
            f'proxy = {{ request_buffering = false, buffering = false }}\n'
            f'[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\n'
            f'fastcgi = {{ socket = "127.0.0.1:{fastcgi}", request_buffering = false }}\n'
            f'[[site.auth]]\npath = "/stream/private"\nusers = "{root}/users"\nrealm = "test"\n')


def row(binary, name, client):
    """One row over one protocol on a server of its own: None, or what is wrong."""
    part, path, times, _ = ROWS[name]
    if path.startswith("/stream"):
        path += "-" + client.version.replace("/", "")
    key = f"{path} {client.version}" if path.endswith(".php") else path
    with tempfile.TemporaryDirectory(prefix="agensio-upload-over-limit-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "app.php").write_text("the FastCGI application answers\n")
        with (root / "www" / "big.bin").open("wb") as f:
            f.truncate(BIG)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", f"{root}/key.pem", "-out", f"{root}/cert.pem"], check=True, capture_output=True)
        # A hash that takes about 0.2 s to check, so that a request's body arrives meanwhile.
        user = subprocess.run([binary, "passwd", "--method", "sha512", "--cost", "500000", "ada"], input="secret\n",
                              check=True, capture_output=True, text=True).stdout
        (root / "users").write_text(user)
        (root / "users").chmod(0o600)
        apps = [socketserver.ThreadingTCPServer(("127.0.0.1", 0), a) for a in (Application, Application, FastCgi)]
        for a in apps:
            a.daemon_threads, a.key = True, key
            threading.Thread(target=a.serve_forever, daemon=True).start()
        ports = [a.server_address[1] for a in apps]
        port = free_port()
        (root / "agensio.toml").write_text(config(root, port, ports[:2], ports[2]))
        with (root / "server.log").open("w+") as log:
            process = subprocess.Popen([binary, "-c", f"{root}/agensio.toml"], stdout=log, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 10
                while not credit.listening(port):
                    if process.poll() is not None or time.monotonic() > end:
                        log.seek(0)
                        return "the server did not come up: " + log.read()[-600:]
                    time.sleep(0.05)
                try:
                    fail = part(client, port, path, key, times)
                except (OSError, AssertionError) as e:  # a connection cut: the server's end, or its report, says more
                    fail = repr(e)
                if process.poll() is not None:
                    return f"the server ended with {process.returncode}"
                time.sleep(1.4)  # what the application still gets; the logs are written once a second
            finally:
                process.terminate()
                try:
                    process.wait(10)
                except subprocess.TimeoutExpired:
                    process.kill()
                for a in apps:
                    a.shutdown()
            log.seek(0)
            out = log.read()
            if "Sanitizer" in out or "runtime error:" in out:
                return "sanitizer report:\n" + out[:4000]
        if fail:
            return fail
        logged = re.findall(rf'"POST {re.escape(path)} {re.escape(client.version)}" (\d+) ', (root / "access.log").read_text())
        if logged != ["413"] * times:
            return f"the access log has {logged}, {times} x 413 expected"
        if Seen.ends.get(key) == "complete":
            return f"the application read a complete body, of {Seen.bytes.get(key)} bytes"
        errors = (root / "error.log").read_text().splitlines()
        if bad := [line for line in errors if "[error]" in line or "marked down" in line]:
            return "the error log blames the application: " + bad[-1][20:]
        refused = [line for line in errors if "a request body of at least" in line and "refused with 413" in line]
        if len(refused) != times:
            return f"{len(refused)} lines name the refused body, {times} expected"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    runs = [(name, client) for name in args.rows.split(",") for client in ROWS[name][3]]

    failed = 0
    with ThreadPoolExecutor(len(runs)) as pool:  # a server each, at the same time
        for (name, client), fail in zip(runs, pool.map(lambda run: row(args.binary, *run), runs)):
            print(f"{'FAIL' if fail else 'ok  '} {name:16} {client.version}{'  ' + fail if fail else ''}", flush=True)
            failed += fail is not None
    print(f"{failed} row(s) failed" if failed else "all rows passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
