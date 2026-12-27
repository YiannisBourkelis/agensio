#!/usr/bin/env python3
"""The last answer of an HTTP/1.1 connection reaches a client that is still sending.

RFC 9112 9.6: when a server closes at once and the client sends on, "the server's TCP stack will send a reset packet
to the client; unfortunately, the reset packet might erase the client's unacknowledged input buffers before they can
be read". So a connection is closed in stages: the server's side first, then it reads on until the client closes or
some time has passed. "The server MUST NOT process any further requests received on that connection."

One single-worker server, max_body_size = "32KB", max_header_size 16 KB, three requests a connection; each row over
plain HTTP and over TLS. A client gets its answer, does not read it, sends on for half a second, then reads:
- declared, chunked: an upload over the limit by its Content-Length, and one that passes it on its way: 413.
- drained: a POST to a file is a 405 before its body has come, and the body passes the limit after it.
- expect: "Expect: 100-continue" gets a final answer, and the client sends its body all the same.
- head, garbage, coding: a head over the limit (431), a broken one (400), an unknown transfer coding (501).
- cap: eight requests at once, more after them: three answers, none for the others, in the access log neither.
Every row: the whole answer, then the connection's end (close_notify too), and no reset.
- curl: 60 uploads of 2 MB from a pipe, twelve at once: 413 every time.
How long the server waits: a client that says it is done ("Connection: close", no body) is closed at once, one that
sends nothing more after 5 s, one that sends for ever after 30 s; then no connection is left.

usage: python3 tests/last-answer.py BINARY
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from ports import free_port

PIECE = b"x" * 1000
CHUNK = b"3e8\r\n" + PIECE + b"\r\n"
GET = b"GET /page.txt HTTP/1.1\r\nHost: t\r\n\r\n"
UPLOAD = b"POST /app HTTP/1.1\r\nHost: t\r\n"
# name: what is sent first, what goes on being sent, the statuses expected
ROWS = {
    "declared": (UPLOAD + b"Content-Length: 5000000\r\n\r\n" + PIECE, PIECE, [413]),
    "declared-close": (UPLOAD + b"Connection: close\r\nContent-Length: 5000000\r\n\r\n" + PIECE, PIECE, [413]),
    "chunked": (UPLOAD + b"Transfer-Encoding: chunked\r\n\r\n" + CHUNK * 40, CHUNK, [413]),
    "drained": (b"POST /page.txt HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNK * 40, CHUNK, [405]),
    "expect": (b"POST /page.txt HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 30000\r\n\r\n", PIECE, [405]),
    "head": (b"GET /page.txt HTTP/1.1\r\nHost: t\r\nX-Big: " + PIECE * 17, PIECE, [431]),
    "garbage": (b"GET /page.txt HTTP/1.1\r\nHost : t\r\n\r\n", GET, [400]),
    "coding": (UPLOAD + b"Transfer-Encoding: gzip\r\n\r\n" + PIECE, PIECE, [501]),
    "cap": (GET * 8, GET, [200, 200, 200]),
}


class Server:
    def __init__(self, binary, folder):
        self.plain, self.tls = free_port(), free_port()
        self.folder = Path(folder)
        (self.folder / "page.txt").write_text("a page\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout",
                        f"{folder}/key.pem", "-out", f"{folder}/cert.pem", "-days", "2", "-subj", "/CN=t", "-addext",
                        "subjectAltName=DNS:t,IP:127.0.0.1"], check=True, capture_output=True)
        (self.folder / "agensio.toml").write_text(f"""
[server]
workers = 1
max_requests_per_connection = 3
max_body_size = "32KB"
pid_file = "{folder}/pid"
[log]
access = "{folder}/access.log"
error = "{folder}/error.log"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:{self.plain}"]
root = "{folder}"
[[site.location]]
path = "/app"
upstream = "http://127.0.0.1:1"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:{self.tls}"]
root = "{folder}"
tls = {{ cert = "{folder}/cert.pem", key = "{folder}/key.pem" }}
[[site.location]]
path = "/app"
upstream = "http://127.0.0.1:1"
""")
        self.log = open(self.folder / "out.log", "wb")
        self.process = subprocess.Popen([binary, "-c", f"{folder}/agensio.toml"], stdout=self.log, stderr=self.log)
        for port in (self.plain, self.tls):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
        time.sleep(0.2)
        self.idle = self.open_files()

    def open_files(self):
        return len(os.listdir(f"/proc/{self.process.pid}/fd"))

    def connect(self, tls):
        s = socket.create_connection(("127.0.0.1", self.tls if tls else self.plain), 10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if tls:
            context = ssl.create_default_context(cafile=str(self.folder / "cert.pem"))
            # An end without close_notify is an error, not an end.
            s = context.wrap_socket(s, server_hostname="t", suppress_ragged_eofs=False)
        return s


def read_all(s):
    got = b""
    while data := s.recv(65536):
        got += data
    return got


def statuses(got):
    """The answers' statuses, each answer held to its Content-Length."""
    found = []
    while got:
        head, _, rest = got.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        size = next(int(line.split(b":")[1]) for line in lines if line.lower().startswith(b"content-length:"))
        if len(rest) < size:
            return found + ["cut"]
        found.append(int(lines[0].split(b" ")[1]))
        got = rest[size:]
    return found


def sends_on(server, name, tls):
    first, more, want = ROWS[name]
    try:
        with server.connect(tls) as s:
            s.sendall(first)
            time.sleep(0.3)  # the answer is out
            for _ in range(10):
                s.sendall(more)
                time.sleep(0.05)
            got = statuses(read_all(s))
        return "" if got == want else f"answered {got}, expected {want}"
    except OSError as e:
        return f"{type(e).__name__}: {e}"


def curl(server, tls):
    url = f"https://127.0.0.1:{server.tls}/app" if tls else f"http://127.0.0.1:{server.plain}/app"
    line = (f"head -c 2000000 /dev/zero | curl -sk --http1.1 -o /dev/null -w '%{{http_code}}' --max-time 20 "
            f"-H 'Transfer-Encoding: chunked' --data-binary @- {url}")
    with ThreadPoolExecutor(12) as pool:
        codes = list(pool.map(lambda _: subprocess.run(line, shell=True, capture_output=True, text=True).stdout, range(60)))
    return "" if codes == ["413"] * 60 else f"{60 - codes.count('413')} of 60 got {sorted(set(codes) - {'413'})}"


def closed_after(s, limit, every):
    """Seconds until the server's whole close shows as a reset of what is sent."""
    start = time.monotonic()
    while (spent := time.monotonic() - start) < limit:
        try:
            s.sendall(b"x")
        except OSError:
            return spent
        time.sleep(every)
    return limit


def done(server, tls):
    with server.connect(tls) as s:
        s.sendall(b"GET /page.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        if (got := statuses(read_all(s))) != [200]:
            return f"answered {got}"
        spent = closed_after(s, 2, 0.05)
    return "" if spent < 0.5 else f"still open after {spent:.1f} s"


def quiet(server, tls):
    with server.connect(tls) as s:
        s.sendall(ROWS["declared"][0])
        if (got := statuses(read_all(s))) != [413]:
            return f"answered {got}"
        time.sleep(4)
        s.sendall(b"x")  # still open: the 5 s begin again
        time.sleep(6.5)
        spent = closed_after(s, 2, 0.05)
    return "" if spent < 0.5 else f"still open {6.5 + spent:.1f} s after the last byte"


def forever(server, tls):
    with server.connect(tls) as s:
        s.sendall(ROWS["declared"][0])
        if (got := statuses(read_all(s))) != [413]:
            return f"answered {got}"
        spent = closed_after(s, 40, 0.25)
    return "" if 20 < spent < 33 else f"closed after {spent:.1f} s"


def main():
    bad = 0

    def say(name, problem):
        nonlocal bad
        bad += bool(problem)
        print(f"FAIL {name}: {problem}" if problem else f"ok   {name}", flush=True)

    with tempfile.TemporaryDirectory() as folder:
        server = Server(sys.argv[1], folder)
        try:
            both = [(tls, "TLS" if tls else "plain") for tls in (False, True)]
            with ThreadPoolExecutor(32) as pool:
                rows = [(f"{name}, {over}", pool.submit(sends_on, server, name, tls)) for name in ROWS for tls, over in both]
                rows += [(f"{f.__name__}, {over}", pool.submit(f, server, tls)) for f in (done, quiet, forever) for tls, over in both]
                for name, row in rows:
                    try:
                        say(name, row.result())
                    except OSError as e:
                        say(name, f"{type(e).__name__}: {e}")
            for tls, over in both:
                say(f"curl, {over}", curl(server, tls))
            for _ in range(20):
                if server.open_files() <= server.idle:
                    break
                time.sleep(0.1)
            say("no connection left", "" if server.open_files() <= server.idle else f"{server.open_files() - server.idle} open")
            time.sleep(1.2)  # the access log is written once a second
            pages = sum("GET /page.txt" in line and '" 200 ' in line for line in open(f"{folder}/access.log"))
            say("the requests past the last answer are not in the access log", "" if pages == 8 else f"{pages} pages logged, not 8")
            say("the server is up", "" if server.process.poll() is None else f"exit {server.process.returncode}: " +
                (Path(folder) / "out.log").read_text(errors="replace")[-600:])
        finally:
            server.process.terminate()
            server.process.wait()
    return bad


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
