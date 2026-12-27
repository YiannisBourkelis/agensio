#!/usr/bin/env python3
"""The requests behind other web servers' published vulnerabilities, sent to agensio: one row each, named by its
number (docs/known-vulnerabilities.md, where every row here is a check). What broke the other server is a kind of
request agensio takes too; a row holds that the server lives, says nothing of a sanitizer, answers the requests beside
and after it, and where an RFC says what the odd request itself gets, that too.

- CVE-2026-141404 (Apache httpd, an assertion): DATA on a stream that is closed, after the client's own GOAWAY: the
  stream reset by the client, or by the server (a body over the limit), with another request still answered.
- CVE-2026-138782 (Apache httpd, a null pointer): a :method longer than a request line may be, and not the first
  field of its block; over HTTP/2 and HTTP/3, in one frame and in several, below max_header_size and above it.
- CVE-2026-58577 (Apache httpd, a stream used after it was gone): a request and its RST_STREAM in one write, for a
  file, an application, an upload and a password, below the server's budget for resets, on many connections.
- CVE-2026-130807 (Apache httpd, memory used after it was freed): bytes that are no TLS record, or one that does not
  open, on a connection whose requests are being worked on; over HTTP/2 and HTTP/1.1.
- CVE-2026-141128 (nginx, memory used after it was freed): a TLS 1.3 key update that asks for one in return while an
  answer waits for a client that does not read, and the next request behind it: both answers whole.
- CVE-2026-137663 (nginx, memory used after it was freed): a body that comes after the answer that did not want it,
  the answer from a refusal, a redirect, a password or a fallback inside the site: the next request is answered.

usage: python3 tests/other-servers-flaws.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2) and openssl; the HTTP/3 row aioquic. Exit 1 on any failed row.
"""
import argparse
from contextlib import contextmanager
import ctypes as C
import http.server
import importlib.util
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from hyperframe.frame import ContinuationFrame, DataFrame, GoAwayFrame, HeadersFrame, RstStreamFrame

from ports import free_port


def beside(name):
    """Another test of this folder as a module: its client, its origin."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).resolve().parent / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


goaway = beside("h2-goaway")
records = beside("tls-small-records")
try:
    sections = beside("h3-field-sections")  # an HTTP/3 client whose fields are written as they stand, whatever their size
except ImportError:
    sections = None

BIG = 24 * 1024 * 1024  # an answer no socket buffer holds whole


class Origin(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # the server left: what these rows are about


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="agensio-others-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        (root / "www" / "big.bin").write_bytes(bytes(range(256)) * (BIG // 256))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        line = subprocess.run([binary, "passwd", "ada"], input="secret\n", check=True, capture_output=True, text=True)
        (root / "users").write_text(line.stdout)
        (root / "users").chmod(0o600)
        origin = Origin(("127.0.0.1", 0), goaway.Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        upstream = f"http://127.0.0.1:{origin.server_address[1]}"
        port = free_port()
        protocols = '"h1", "h2", "h3"' if sections else '"h1", "h2"'
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = [{protocols}]\nmax_body_size = "256KB"\npid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "{root}/access.log"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/slow"\nupstream = "{upstream}"\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "{upstream}"\n'
            f'[[site.location]]\npath = "/streamed"\nupstream = "{upstream}"\nproxy = {{ request_buffering = false }}\n'
            f'[[site.location]]\npath = "/fallback"\ntry_files = ["$uri", "/slow"]\n'
            f'[[site.redirect]]\nfrom = "/old/"\nto = "/"\nstatus = 308\n'
            f'[[site.access]]\npath = "/denied"\nallow = ["192.0.2.1"]\n'
            f'[[site.auth]]\npath = "/private"\nusers = "{root}/users"\n')
        with (root / "server.log").open("w+") as log:
            process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not goaway.listening(port):
                    assert process.poll() is None, f"server exited with {process.returncode} before listening"
                    assert time.monotonic() < deadline, "server not listening within 10 s"
                    time.sleep(0.05)
                yield port, process
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                origin.shutdown()
                log.seek(0)
                output = log.read()
                assert "Sanitizer" not in output and "runtime error" not in output, f"a sanitizer report:\n{output[-6000:]}"
                assert process.returncode in (0, -15), f"the server ended with {process.returncode}:\n{output[-2000:]}"


def tls(port, alpn, rcvbuf=None):
    raw = socket.socket()
    if rcvbuf:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    raw.settimeout(10)
    raw.connect(("127.0.0.1", port))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols([alpn])
    return ctx.wrap_socket(raw, server_hostname="localhost")


def alive(port):
    """The server answers a new connection of each protocol."""
    c = goaway.Client(port)
    status, body = c.answer(c.headers(goaway.get("/"), True))
    c.sock.close()
    if (status, body) != ("200", b"hello\n"):
        return f"a new HTTP/2 connection was answered {status} {body!r}"
    with tls(port, "http/1.1") as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        got = b""
        while data := s.recv(65536):
            got += data
    return None if got.startswith(b"HTTP/1.1 200") and got.endswith(b"hello\n") else f"a new HTTP/1.1 connection got {got[:60]!r}"


def post(path, length=None, *extra):
    fields = [(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", path), *extra]
    return fields if length is None else [*fields, ("content-length", str(length))]


def row_141404(port):
    piece = b"x" * 16384
    for reset_by_client in (True, False):
        for path in ("/upload", "/streamed", "/index.html"):
            c = goaway.Client(port)
            slow = c.headers(goaway.get("/slow?ms=400"), True)
            sid = c.headers(post(path), False)
            c.send(DataFrame(sid, data=piece).serialize())
            c.send(GoAwayFrame(0, last_stream_id=0, error_code=0).serialize())
            if reset_by_client:
                c.send(RstStreamFrame(sid, error_code=8).serialize())
            else:  # past max_body_size, 256 KB: answered 413 and, the body going on, reset (RFC 9113 8.1)
                c.send(b"".join(DataFrame(sid, data=piece).serialize() for _ in range(17)))
            time.sleep(0.05)
            for _ in range(3):
                c.send(DataFrame(sid, data=piece).serialize())
            last = DataFrame(sid, data=b"")
            last.flags.add("END_STREAM")
            c.send(last.serialize())
            status, _ = c.answer(slow)
            c.sock.close()
            # RFC 9113 5.1: DATA on a stream the client itself reset may be a connection error; one the server closed is not.
            if status != "200" and not (reset_by_client and c.goaway):
                return f"{path}, reset by the {'client' if reset_by_client else 'server'}: the request beside it was answered {status}"
    return None


METHODS = [(size, place) for size in (8191, 9000, 15000, 17000, 60000) for place in (1, 2, 3)]


def with_method(size, place):
    fields = [(":scheme", "https"), (":authority", "localhost"), (":path", "/")]
    fields.insert(place, (":method", "G" * size))
    return fields


def row_138782(port):
    for size, place in METHODS:
        for frames in (1, 5):
            c = goaway.Client(port)
            block = c.enc.encode(with_method(size, place), huffman=False)
            sid, c.next_id = c.next_id, c.next_id + 2
            step = min(16384, -(-len(block) // frames))
            parts = [block[i:i + step] for i in range(0, len(block), step)]
            sent = [HeadersFrame(sid, data=parts[0]), *(ContinuationFrame(sid, data=p) for p in parts[1:])]
            sent[0].flags.add("END_STREAM")
            sent[-1].flags.add("END_HEADERS")
            c.send(b"".join(f.serialize() for f in sent))
            status, _ = c.answer(sid)
            what = f"a :method of {size} bytes in place {place + 1}, {len(sent)} frame(s)"
            if not c.goaway and not c.resets and status not in ("400", "405", "431", "501"):
                return f"{what}: answered {status}"
            if not c.goaway:  # refused alone: the connection goes on
                after, _ = c.answer(c.headers(goaway.get("/"), True))
                if after != "200":
                    return f"{what}: the request after it was answered {after}"
            c.sock.close()
    return None


def row_138782_h3(port):
    for size, place in METHODS:
        c = sections.connected(port)
        sid = c.quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(n.encode(), v.encode()) for n, v in with_method(size, place)], end_stream=True)
        gone = lambda: any(getattr(e, "stream_id", None) == sid and "Reset" in type(e).__name__ for e in c.events)
        c.pump(5, lambda: c.ended(sid) or gone())
        status, what = c.status(sid), f"a :method of {size} bytes in place {place + 1}"
        if c.terminated or (not gone() and status not in (400, 405, 431, 501)):
            return f"{what}: {'the connection closed' if c.terminated else f'answered {status}'}"
        if (after := c.answer(c.open("GET", "/", end_stream=True))) != 200:
            return f"{what}: the request after it was answered {after}"
        c.close()
    return None


def row_58577(port):
    login = ("authorization", "Basic YWRhOm5v")  # ada:no, looked at on the verifier's threads
    kinds = [(goaway.get("/"), True), (goaway.get("/slow?ms=5"), True), (goaway.get("/big.bin"), True), (post("/upload", 5), False),
             (post("/streamed"), False), ([*goaway.get("/private/x"), login], True)]
    for round_ in range(60):
        c = goaway.Client(port)
        out = b""
        for i in range(40):
            fields, end = kinds[(round_ + i) % len(kinds)]
            sid, frame = c.headers_frame(fields, end)
            out += frame + RstStreamFrame(sid, error_code=8).serialize()
        sid, frame = c.headers_frame(goaway.get("/"), True)
        c.send(out + frame)
        if round_ % 2:  # every other client is gone at once
            c.sock.close()
            continue
        status, _ = c.answer(sid)
        c.sock.close()
        if status != "200":
            return f"round {round_ + 1}: the request behind 40 cancelled ones was answered {status}, {goaway.describe_goaway(c.goaway)}"
    return None


BROKEN = (b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",  # no record at all
          b"\x17\x03\x03\x00\x40" + bytes(range(64)),  # a record that does not open (a wrong tag)
          b"\x17\x03\x03\xff\xff" + bytes(100),  # one longer than a record may be
          b"\x15\x03\x03\x00\x02\x02\x28",  # a fatal alert nobody sealed
          b"\x17\x03\x03\x40\x00" + bytes(50))  # a record that never ends


def under(sock, broken, stay):
    """`broken` on the plain socket under a TLS connection; then the client goes, or stays: whether the server closed."""
    with socket.socket(fileno=socket.dup(sock.fileno())) as plain:
        plain.settimeout(5)
        try:
            plain.sendall(broken)
            while stay and plain.recv(1 << 20):
                pass
        except TimeoutError:
            return False
        except OSError:  # a reset is a close
            pass
    return True


def row_130807(port):
    for n, broken in enumerate(BROKEN):
        for wait in (0.0, 0.05, 0.12):
            stay = wait > 0.1 and n < 4
            c = goaway.Client(port)
            for path in ("/slow?ms=200", "/slow?ms=10", "/big.bin", "/slow?ms=300"):
                c.headers(goaway.get(path), True)
            for path, size in (("/streamed", 40000), ("/upload", 20000)):
                c.data(c.headers(post(path), False), size)
            time.sleep(wait)
            if not under(c.sock, broken, stay):
                return f"HTTP/2, the bytes {broken[:8]!r}: the connection is still open after 5 s"
            c.sock.close()
            for path in (b"GET /slow?ms=200", b"GET /big.bin", b"POST /streamed"):
                s = tls(port, "http/1.1")
                body = b"Content-Length: 50000\r\n\r\n" + b"x" * 20000 if path.startswith(b"POST") else b"\r\n"
                s.sendall(path + b" HTTP/1.1\r\nHost: localhost\r\n" + body)
                time.sleep(wait)
                if not under(s, broken, stay and path != b"GET /slow?ms=200"):  # its application is not watched yet
                    return f"HTTP/1.1, {path.decode()}, the bytes {broken[:8]!r}: the connection is still open after 5 s"
                s.close()
    time.sleep(0.5)  # the slowest application answers: into what is gone
    return None


class Updating(records.KeyUpdates):
    """A TLS 1.3 client that asks for key updates and reads again."""

    def __init__(self, port):
        super().__init__(port)
        for name, result, takes in (("SSL_read", C.c_int, (C.c_void_p, C.c_char_p, C.c_int)), ("SSL_write", C.c_int, (C.c_void_p, C.c_char_p, C.c_int)),
                                    ("SSL_get_rbio", C.c_void_p, (C.c_void_p,))):
            getattr(self.ssl, name).restype, getattr(self.ssl, name).argtypes = result, takes
        self.inc = self.ssl.SSL_get_rbio(self.conn)
        self.updates = 0  # the server's KeyUpdate messages (RFC 8446 4: handshake type 24)
        self.watch = C.CFUNCTYPE(None, C.c_int, C.c_int, C.c_int, C.POINTER(C.c_ubyte), C.c_size_t, C.c_void_p, C.c_void_p)(self.message)
        self.ssl.SSL_set_msg_callback.argtypes = (C.c_void_p, type(self.watch))
        self.ssl.SSL_set_msg_callback(self.conn, self.watch)

    def message(self, sent, version, kind, data, length, conn, arg):
        self.updates += not sent and kind == 22 and length > 0 and data[0] == 24

    def write(self, data):
        self.ssl.SSL_write(self.conn, data, len(data))
        self.sock.sendall(self.made())

    def ask(self):
        """One key update that asks the other side for one of its own (RFC 8446 4.6.3, update_requested)."""
        self.ssl.SSL_key_update(self.conn, 1)
        self.ssl.SSL_do_handshake(self.conn)
        self.sock.sendall(self.made())

    def read(self, want):
        out = bytearray()
        while len(out) < want:
            n = self.ssl.SSL_read(self.conn, self.buf, len(self.buf))
            if n > 0:
                out += self.buf.raw[:n]
                continue
            data = self.sock.recv(65536)
            if not data:
                break
            self.crypto.BIO_write(self.inc, data, len(data))
        return bytes(out)


def row_141128(port):
    body = bytes(range(256)) * (BIG // 256)
    for asks in (1, 20):
        c = Updating(port)
        c.write(b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n")
        time.sleep(0.3)  # the answer fills both sockets' buffers and waits
        for _ in range(asks):
            c.ask()
        c.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        c.ask()
        time.sleep(0.2)
        got = c.read(BIG + 100)
        head, _, rest = got.partition(b"\r\n\r\n")
        rest += c.read(BIG + len(b"hello\n") + 100 - len(rest))
        if not head.startswith(b"HTTP/1.1 200") or rest[:BIG] != body:
            return f"{asks} key updates: the large answer is not whole ({len(rest)} bytes behind {head[:40]!r})"
        if not rest[BIG:].startswith(b"HTTP/1.1 200"):
            return f"{asks} key updates: the next request was answered {rest[BIG:BIG + 40]!r}"
        if not c.updates:
            return f"{asks} key updates asked for one in return, and none came"
        c.ask()
        c.sock.close()
    return None


def one_answer(s, buf=b""):
    """(status, what came behind the answer) for an answer with a Content-Length."""
    while b"\r\n\r\n" not in buf:
        data = s.recv(65536)
        if not data:
            return None, buf
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    length = next((int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")), 0)
    while len(rest) < length:
        data = s.recv(65536)
        if not data:
            return None, rest
        rest += data
    return int(head.split(b" ")[1]), rest[length:]


def row_137663(port):
    want = {"/index.html": 405, "/none.html": 405, "/denied/x": 403, "/old/x": 308, "/private/x": 401, "/fallback/x": 200}
    n = 100_000
    for path, status in want.items():
        for pieces in (1, 10):
            with tls(port, "http/1.1") as s:
                s.sendall(b"POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % (path.encode(), n))
                for _ in range(pieces):
                    time.sleep(0.01)
                    s.sendall(b"x" * (n // pieces))
                got, rest = one_answer(s)
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                after, _ = one_answer(s, rest)
                if (got, after) != (status, 200):
                    return f"POST {path}, its body in {pieces} piece(s) after the head: answered {got}, not {status}; the next request {after}"
            with tls(port, "http/1.1") as s:  # the same, and the client gone in the middle of its body
                s.sendall(b"POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % (path.encode(), n))
                time.sleep(0.01)
                s.sendall(b"x" * (n // 2))
    return None


ROWS = {"CVE-2026-141404": row_141404, "CVE-2026-138782": row_138782, "CVE-2026-138782-h3": row_138782_h3, "CVE-2026-58577": row_58577,
        "CVE-2026-130807": row_130807, "CVE-2026-141128": row_141128, "CVE-2026-137663": row_137663}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    failed = 0
    for name in args.rows.split(","):
        if name.endswith("-h3") and not sections:
            print(f"skip  {name} (no aioquic)")
            continue
        started = time.monotonic()
        try:
            with server(args.binary) as (port, process):
                wrong = ROWS[name](port)
                if process.poll() is not None:
                    wrong = f"the server ended with {process.returncode}"
                wrong = wrong or alive(port)
        except (AssertionError, OSError) as e:
            wrong = f"{type(e).__name__}: {e}"
        print(f"{'FAIL' if wrong else 'ok  '}  {name}  {time.monotonic() - started:.1f} s{': ' + wrong if wrong else ''}", flush=True)
        failed += bool(wrong)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
