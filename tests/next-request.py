#!/usr/bin/env python3
"""HTTP/1.1: the requests that come right behind a body are answered, each once and in order.

An upload can be answered before it is all there: by a redirect, a password, an address rule or a file (405). RFC 9112
9.3: "A server MUST read the entire request message body or close the connection after sending its response"; agensio
reads it. The client may go on with its next request (9.3), which can reach the server in one read with the body's last
bytes, and 9.3.2 says of requests in a row that the server "MUST send the corresponding responses in the same order that
the requests were received". Before 0.1.0-alpha.175 such a request was left where the body had been read to: no answer
until the client sent more, and what it sent then was read first.

One single-worker server, over plain HTTP and over TLS; a client sends half of an upload, reads the answer, and sends the
rest of the body with what is behind it in one write. For each way to refuse one, and one that is read whole, with a
Content-Length, in chunks, and in chunks with trailers:
- in-order: a page, an upload to an application and another page behind it: four answers, each the right one.
- cut: the same, the write ending in the middle of the next request's head, the rest 50 ms later.
- many: 400 requests behind it, more than the server reads at once.
- close: the last of them says "Connection: close", and the connection ends behind its answer (9.6).
- client: Python's http.client, which knows nothing of all this: uploads of 2 MB and 20 KB to a redirect and to a
  password, each followed by a page on the same connection.

usage: python3 tests/next-request.py BINARY
The standard library and openssl. Exit 1 on any failed row.
"""
from concurrent.futures import ThreadPoolExecutor
import http.client
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from ports import free_port

HALF = 3000  # bytes of an upload before its answer is read, and behind it
ANSWERS = {"/old/x": (308, None), "/private/x": (401, None), "/denied/x": (403, None), "/page.txt": (405, None), "/app": (200, b"6000")}


class Application(socketserver.StreamRequestHandler):
    """Answers with the length of the body."""

    def handle(self):
        while line := self.rfile.readline():
            fields = {}
            while (field := self.rfile.readline()) not in (b"\r\n", b""):
                name, _, value = field.partition(b":")
                fields[name.lower()] = value.strip()
            got = len(self.rfile.read(int(fields.get(b"content-length", 0))))
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%d" % (len(str(got)), got))


class Server:
    def __init__(self, binary, folder):
        self.folder, self.plain, self.tls = Path(folder), free_port(), free_port()
        (self.folder / "www").mkdir()
        (self.folder / "www" / "page.txt").write_text("a page\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{folder}/key.pem",
                        "-out", f"{folder}/cert.pem", "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
        users = subprocess.run([binary, "passwd", "ada"], input="secret\n", check=True, capture_output=True, text=True).stdout
        (self.folder / "users").write_text(users)
        (self.folder / "users").chmod(0o600)
        socketserver.ThreadingTCPServer.daemon_threads = True
        self.app = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Application)
        threading.Thread(target=self.app.serve_forever, daemon=True).start()
        site = (f'root = "{folder}/www"\n[[site.location]]\npath = "/app"\nupstream = "http://127.0.0.1:{self.app.server_address[1]}"\n'
                f'[[site.redirect]]\nfrom = "/old/"\nto = "/new/"\nstatus = 308\n[[site.access]]\npath = "/denied"\nallow = ["192.0.2.1"]\n'
                f'[[site.auth]]\npath = "/private"\nusers = "{folder}/users"\n')
        (self.folder / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nmax_requests_per_connection = 1000000\nmax_body_size = "8MB"\npid_file = "{folder}/pid"\n[log]\naccess = "off"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.plain}"]\n{site}'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.tls}"]\ntls = {{ cert = "{folder}/cert.pem", key = "{folder}/key.pem" }}\n{site}')
        self.log = (self.folder / "log").open("w")
        self.process = subprocess.Popen([binary, "-c", f"{folder}/agensio.toml"], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.monotonic() + 10
        while not (self.folder / "pid").exists():
            assert self.process.poll() is None and time.monotonic() < end, "the server did not start:\n" + (self.folder / "log").read_text()
            time.sleep(0.02)

    def connect(self, tls):
        s = socket.create_connection(("127.0.0.1", self.tls if tls else self.plain), 5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            s = context.wrap_socket(s, server_hostname="localhost")
        return s


class Answers:
    """The answers on a connection, one after the other."""

    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def more(self):
        try:
            data = self.sock.recv(65536)
        except TimeoutError:
            raise EOFError("none for 5 s") from None
        if not data:
            raise EOFError("the connection ended")
        self.buf += data

    def next(self):
        while b"\r\n\r\n" not in self.buf:
            self.more()
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        size = next((int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")), 0)
        while len(self.buf) < size:
            self.more()
        body, self.buf = self.buf[:size], self.buf[size:]
        return int(head.split()[1]), body


def request(method, path, body=b"", more=b""):
    length = b"Content-Length: %d\r\n" % len(body) if body else b""
    return b"%s %s HTTP/1.1\r\nHost: localhost\r\n%s%s\r\n%s" % (method, path, length, more, body)


def upload(path, framing):
    """An upload in two halves."""
    head = f"POST {path} HTTP/1.1\r\nHost: localhost\r\n".encode()
    if framing == "length":
        return head + b"Content-Length: %d\r\n\r\n" % (2 * HALF) + b"x" * HALF, b"x" * HALF
    chunk = b"%x\r\n" % HALF + b"x" * HALF + b"\r\n"
    return head + b"Transfer-Encoding: chunked\r\n\r\n" + chunk, chunk + (b"0\r\nX-Sum: 1\r\n\r\n" if framing == "trailers" else b"0\r\n\r\n")


PAGE, BEHIND = (200, b"a page\n"), [(request(b"GET", b"/page.txt"), (200, b"a page\n")), (request(b"POST", b"/app", b"y" * 5000), (200, b"5000")), (request(b"GET", b"/none"), (404, None))]


def behind(server, tls, path, framing, how):
    first, rest = upload(path, framing)
    want, sent = [w for _, w in BEHIND], b"".join(r for r, _ in BEHIND)
    if how == "many":
        want, sent = [PAGE] * 400, BEHIND[0][0] * 400
    elif how == "close":
        want, sent = [PAGE, PAGE], BEHIND[0][0] + request(b"GET", b"/page.txt", more=b"Connection: close\r\n") + BEHIND[0][0]
    with server.connect(tls) as s:
        answers = Answers(s)
        s.sendall(first)
        expected = [ANSWERS[path], *want]
        try:
            for i, (status, body) in enumerate(expected):
                if i == (path != "/app"):  # the answer is read, but where the body is read first
                    cut = len(rest) + 20 if how == "cut" else len(rest) + len(sent)
                    s.sendall((rest + sent)[:cut])
                    if how == "cut":
                        time.sleep(0.05)
                        s.sendall((rest + sent)[cut:])
                got = answers.next()
                if got[0] != status or body is not None and got[1] != body:
                    return f"answer {i + 1} of {len(expected)} is {got[0]} {got[1][:40]!r}, not {status} {body}"
            if how == "close":
                try:
                    return f"an answer behind the last one: {answers.next()}"
                except EOFError as e:
                    return None if "ended" in str(e) else "open behind the last answer"
        except (EOFError, OSError) as e:
            return f"answer {i + 1} of {len(expected)}: {e!r}"
    return None


def client(server, path, status, size, rounds):
    c = http.client.HTTPConnection("localhost", server.plain, timeout=5)
    for i in range(rounds):
        try:
            c.request("POST", path, body=b"x" * size)
            r = c.getresponse()
            r.read()
            c.request("GET", "/page.txt")
            page = c.getresponse()
            if (r.status, page.status, page.read()) != (status, *PAGE):
                return f"round {i + 1}: {r.status}, then {page.status}"
        except OSError as e:
            return f"round {i + 1}: {e!r}"
    return None


def main():
    with tempfile.TemporaryDirectory(prefix="agensio-next-") as folder:
        server = Server(sys.argv[1], folder)
        rows = {f"{how}, {path}, {framing}, {'TLS' if tls else 'plain'}": (behind, server, tls, path, framing, how)
                for how in ("in-order", "cut", "many", "close") for path in ANSWERS for framing in ("length", "chunks", "trailers") for tls in (False, True)}
        rows |= {f"client, {path}, {size} bytes": (client, server, path, ANSWERS[path][0], size, rounds)
                 for path in ("/old/x", "/private/x") for size, rounds in ((2_000_000, 40), (20_000, 1000))}
        with ThreadPoolExecutor(16) as pool:
            fails = dict(zip(rows, pool.map(lambda row: row[0](*row[1:]), rows.values())))
        well = server.process.poll() is None and behind(server, False, "/app", "length", "in-order") is None
        server.process.terminate()
        code, said = server.process.wait(10), (server.folder / "log").read_text()
    for kind in dict.fromkeys(row.split(",")[0] for row in rows):
        wrong = [f"  {row}: {fail}" for row, fail in fails.items() if fail and row.split(",")[0] == kind]
        print(f"{'FAIL ' if wrong else 'ok   '} {kind}: {sum(r.split(',')[0] == kind for r in rows) - len(wrong)} of {sum(r.split(',')[0] == kind for r in rows)}", *wrong[:6], sep="\n" if wrong else "")
    end = None if well and not code and "Sanitizer" not in said and "runtime error:" not in said else f"well: {well}, its end: {code}\n{said[-2000:]}"
    print(f"FAIL  the server afterwards: {end}" if end else "ok    the server afterwards")
    failed = sum(f is not None for f in fails.values()) + (end is not None)
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
