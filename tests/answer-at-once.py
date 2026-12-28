#!/usr/bin/env python3
"""An application whose answer is there at the server's first read: it is handled as one that comes later.

A server reads the application's answer right after it has sent the request. Mostly nothing is there yet and the
answer comes in a later turn of the event loop; a quick application on the same machine sometimes has it there at
once, about two times in 360. Before 0.1.0-alpha.174 the connection did not know its exchange yet at that moment:
- tunnel, tunnel-tls: an application's 101 went to the client and no tunnel was made. RFC 9110 7.8: after a 101 the
  connection speaks the new protocol. The client's bytes were read as HTTP requests and answered as such.
- refused: an application that does not agree to the tunnel (a 200) gets none: the client's next request on that connection
  meets the site's rules (Apache's CVE-2019-17567 let it through to the application). Right before too.
- quiet: an event stream over HTTP/1.1 that said nothing for idle_timeout was cut, as if the client had been idle.
- left-h1, left-h2, left-h3: a client that leaves a quiet stream ends it: the application's connection is closed at once
  and its place in the pool (max_connections) is free. RFC 9113 8.7, RFC 9114 4.1.1: a cancelled request is not
  worked on further.

Every row has an application of its own, on a unix socket, where a connection is there at once. A few lines of C, loaded
into the server (LD_PRELOAD), let each send to one end only when its answer has come: so it is always there at the first read.

usage: python3 tests/answer-at-once.py BINARY [--rows a,b]
Requires python3-h2, openssl, cc; left-h3 aioquic. Exit 1 on any failed row.
"""
import argparse
import os
from concurrent.futures import ThreadPoolExecutor
import importlib.util
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time

import h2.events

from ports import free_port

spec = importlib.util.spec_from_file_location("streamed", Path(__file__).resolve().parent / "h2-streamed-bodies.py")
streamed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(streamed)  # its H2 and H3 clients

IDLE = 2  # idle_timeout, seconds
STREAM = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\n"
NO_TUNNEL = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno"
SECOND = b"GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n"  # bytes of the tunnel that would do as a request

WAITS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
static ssize_t after(int fd, ssize_t sent) {
    struct sockaddr_un peer;
    socklen_t size = sizeof peer;
    struct pollfd answer = {fd, POLLIN, 0};
    if (sent > 0 && getpeername(fd, (struct sockaddr*)&peer, &size) == 0 && peer.sun_family == AF_UNIX) poll(&answer, 1, 1000);
    return sent;
}
ssize_t sendmsg(int fd, const struct msghdr* m, int flags) {
    return after(fd, ((ssize_t(*)(int, const struct msghdr*, int))dlsym(RTLD_NEXT, "sendmsg"))(fd, m, flags));
}
ssize_t send(int fd, const void* bytes, size_t size, int flags) {
    return after(fd, ((ssize_t(*)(int, const void*, size_t, int))dlsym(RTLD_NEXT, "send"))(fd, bytes, size, flags));
}
"""


def head(sock):
    got = b""
    while b"\r\n\r\n" not in got:
        piece = sock.recv(1)
        if not piece:
            break
        got += piece
    return got


class Application(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, row, path):
        self.row, self.ended, self.asked = row, threading.Event(), []  # ended: the server closed the stream's connection
        super().__init__(str(path), Connection)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Connection(socketserver.BaseRequestHandler):
    def handle(self):
        sock, row = self.request, self.server.row
        while request := head(sock):
            self.server.asked.append(request)
            if self.server.ended.is_set():  # the request after the client that left
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                continue
            tunnel = row.startswith("tunnel")
            sock.sendall(NO_TUNNEL if row == "refused" else
                         b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n" if tunnel else STREAM)
            if row == "refused":
                continue
            if row == "quiet":
                time.sleep(IDLE * 2)
                sock.sendall(b"b\r\ndata: two\n\n\r\n0\r\n\r\n")
                continue
            try:
                while data := sock.recv(65536):
                    if tunnel:
                        sock.sendall(data)
            except OSError:
                pass
            self.server.ended.set()
            return


def ask(port, path, extra=b"", tls=False):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        s = context.wrap_socket(s, server_hostname="localhost")
    s.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: localhost\r\n" + extra + b"\r\n")
    return s


class Rows:
    def __init__(self, plain, tls, applications):
        self.plain, self.tls, self.applications = plain, tls, applications

    def tunnel(self, row="tunnel"):
        with ask(self.tls if row == "tunnel-tls" else self.plain, f"/{row}/x", b"Connection: Upgrade\r\nUpgrade: echo\r\n", row == "tunnel-tls") as s:
            if not (answer := head(s)).startswith(b"HTTP/1.1 101 "):
                return f"no 101: {answer!r}"
            got = b""
            s.sendall(SECOND)
            try:
                while len(got) < len(SECOND) and (piece := s.recv(4096)):
                    got += piece
            except OSError:
                pass
            return None if got == SECOND else f"the tunnel's bytes came back as {got[:60]!r}"

    def tunnel_tls(self):
        return self.tunnel("tunnel-tls")

    def refused(self):
        with ask(self.plain, "/refused/x", b"Connection: Upgrade\r\nUpgrade: echo\r\n") as s:
            answer = head(s) + s.recv(2)
            if not answer.startswith(b"HTTP/1.1 200 "):
                return f"no 200: {answer!r}"
            s.sendall(b"GET /refused/closed/x HTTP/1.1\r\nHost: localhost\r\n\r\n")
            answer = head(s)
        asked = [a.split(b"\r\n")[0] for a in self.applications["refused"].asked]
        if not answer.startswith(b"HTTP/1.1 403 ") or any(b"closed" in a for a in asked):
            return f"the next request, which an address rule refuses, got {answer[:40]!r}; the application was asked {asked}"
        return None

    def quiet(self):
        with ask(self.plain, "/quiet/x") as s:
            start, got = time.monotonic(), b""
            s.settimeout(IDLE * 2 + 3)
            while not got.endswith(b"0\r\n\r\n") and (piece := s.recv(4096)):
                got += piece
            return None if b"data: two" in got else f"cut after {time.monotonic() - start:.1f} s (idle_timeout {IDLE} s)"

    def ends(self, row):
        """The client has gone: what the application sees, and whether the place is free (max_connections = 1)."""
        if not self.applications[row].ended.wait(1.5):
            return "the application's connection still open 1.5 s after the client left"
        with ask(self.plain, f"/{row}/x", b"Connection: close\r\n") as s:
            answer = head(s)
        return None if answer.startswith(b"HTTP/1.1 200 ") else f"the next request: {answer[:40]!r}"

    def left_h1(self):
        with ask(self.plain, "/left-h1/x") as s:
            got = head(s)
            while b"data: one" not in got:
                got += s.recv(4096)
        return self.ends("left-h1")

    def left_h2(self):
        c = streamed.H2(self.plain)
        try:
            c.get("/index.html")  # the connection is there and past its settings
            sid, seen = c.conn.get_next_available_stream_id(), False
            c.conn.send_headers(sid, [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", "/left-h2/x")], end_stream=True)
            c.flush()
            while not seen:
                seen = any(isinstance(e, h2.events.DataReceived) for e in c.conn.receive_data(c.sock.recv(65536)))
            c.conn.reset_stream(sid)
            c.flush()
            return self.ends("left-h2")
        finally:
            c.close()

    def left_h3(self):
        c = streamed.H3(self.tls)
        try:
            st, sid = c.request("/left-h3/x")
            if not c.pump(4, lambda: len(st["body"]) > 0):
                return "no event: " + streamed.h3_text(st)
            c.quic.stop_stream(sid, 0x10C)  # H3_REQUEST_CANCELLED, a browser's way to leave
            c.pump(0.1)
            return self.ends("left-h3")
        finally:
            c.close()


ROWS = {"tunnel": Rows.tunnel, "tunnel-tls": Rows.tunnel_tls, "refused": Rows.refused, "quiet": Rows.quiet,
        "left-h1": Rows.left_h1, "left-h2": Rows.left_h2, "left-h3": Rows.left_h3}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    rows = args.rows.split(",")
    if streamed.QuicConnection is None and "left-h3" in rows:
        rows.remove("left-h3")
        print("left-h3: skip (aioquic is not installed)")
    with tempfile.TemporaryDirectory(prefix="agensio-at-once-") as directory:
        root, plain, tls = Path(directory), free_port(), free_port()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, capture_output=True)
        (root / "index.html").write_text("page\n")
        (root / "waits.c").write_text(WAITS)
        subprocess.run(["cc", "-shared", "-fPIC", "-o", root / "waits.so", root / "waits.c", "-ldl"], check=True)
        environment = {**os.environ, "LD_PRELOAD": str(root / "waits.so"),
                       "ASAN_OPTIONS": os.environ.get("ASAN_OPTIONS", "") + ":verify_asan_link_order=0"}
        applications = {row: Application(row, root / f"{row}.sock") for row in rows}
        locations = "".join(f'[[site.location]]\npath = "/{row}/"\nupstream = "unix:{a.server_address}"\n'
                            'proxy = { buffering = false, max_connections = 1, queue_wait = 1 }\n' for row, a in applications.items())
        locations += '[[site.access]]\npath = "/refused/closed/"\nallow = ["192.0.2.1"]\n'
        protocols = '"h1", "h2", "h2c"' + (', "h3"' if "left-h3" in rows else "")
        site = f'[[site]]\nserver_name = ["localhost"]\nroot = "{root}"\nlisten = ["127.0.0.1:%d"]\n%s' + locations
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nidle_timeout = {IDLE}\nprotocols = [{protocols}]\nstate_dir = "{root}/state"\n[log]\naccess = "off"\nlevel = "info"\n' +
            site % (plain, "") + site % (tls, f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'))
        with (root / "log").open("w+") as log:
            server = subprocess.Popen([args.binary, "-c", root / "agensio.toml"], stdout=log, stderr=subprocess.STDOUT, env=environment)
            end = time.monotonic() + 10
            while not (streamed.listening(plain) and streamed.listening(tls)):
                assert server.poll() is None and time.monotonic() < end, (root / "log").read_text()
                time.sleep(0.02)

            def one(row):
                try:
                    return ROWS[row](served)
                except Exception as e:  # noqa: BLE001: a client that could not do its part fails the row
                    return f"client error: {e!r}"
            served, failed = Rows(plain, tls, applications), 0
            with ThreadPoolExecutor(len(rows)) as side_by_side:
                for row, problem in zip(rows, side_by_side.map(one, rows)):
                    print(f"{row}: {'ok' if problem is None else 'FAIL ' + problem}", flush=True)
                    failed += problem is not None
            alive = server.poll() is None
            server.terminate()
            code = server.wait(10)
            said = (root / "log").read_text()
        if not alive or code != 0 or "Sanitizer" in said or "runtime error:" in said:
            print(f"FAIL the server: {'alive' if alive else 'gone'} after the rows, exit {code}\n{said[-3000:]}")
            failed += 1
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
