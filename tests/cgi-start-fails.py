#!/usr/bin/env python3
"""CGI scripts whose process the system refuses to start: each failed start gives its place back.

A worker runs at most `cgi.max_connections` scripts at once. A start fails when the account or the unit may have no
more processes (EAGAIN from the fork of the process that starts the scripts) or no descriptor is free (the server's
socketpair and pipe: EMFILE): 502, with the reason in the error log. Before 0.1.0-alpha.175 the place of each was lost: after as many as `max_connections` every script of that worker
was a 503, until a restart.

One server with one worker and three places; the system's refusal is made with prlimit on the process that asks:
- processes, descriptors: five requests one after the other are each 502, and the first one after the limit is raised
  again is 200, as are three at once;
- waiting: three slow scripts hold the places and six requests wait; processes are refused, the slow ones end, and
  every waiting one gets its 502 then, not a 503 once `queue_wait` has passed.

usage: python3 tests/cgi-start-fails.py BINARY
Linux; the standard library only. As root the kernel refuses no process: those rows are left out. Exit 1 on any failure.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import time

from ports import free_port

PLACES, WAIT = 3, 2  # the scripts a worker runs at once, and the seconds a request waits for a place


class Client:
    """One connection of its own for a request, opened before the limits change."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), 20)
        self.ask("/a.txt")

    def ask(self, path, close=False):
        self.sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{'Connection: close' if close else 'X: y'}\r\n\r\n".encode())
        got = b""
        while b"\r\n\r\n" not in got:
            got += self.sock.recv(65536) or b"\r\n\r\n"
        head, _, body = got.partition(b"\r\n\r\n")
        length = next((int(line[15:]) for line in head.lower().split(b"\r\n") if line.startswith(b"content-length:")), 0)
        while len(body) < length:
            body += self.sock.recv(65536)
        return int((head.split() + [0, 0])[1])


def script(path, text):
    path.write_text(f"#!/bin/sh\n{text}printf 'Content-Type: text/plain\\nContent-Length: 3\\n\\nran'\n")
    path.chmod(0o755)


def main():
    failed = 0
    with tempfile.TemporaryDirectory(prefix="agensio-cgi-start-") as directory:
        root, port = Path(directory), free_port()
        (root / "www/s").mkdir(parents=True)
        (root / "www/a.txt").write_text("a\n")
        script(root / "www/s/run", "")
        script(root / "www/s/slow", "while [ ! -e ../../go ]; do sleep 0.05; done\n")
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nidle_timeout = 60\npid_file = "{root}/pid"\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'[[site.location]]\npath = "/s/"\nhandler = "cgi"\ncgi = {{ max_connections = {PLACES}, queue_wait = {WAIT} }}\n')
        log = root / "log"
        server = subprocess.Popen([sys.argv[1], "-c", root / "agensio.toml"], stdout=log.open("w"), stderr=subprocess.STDOUT)
        end = time.monotonic() + 15
        while not (root / "pid").exists():
            assert server.poll() is None and time.monotonic() < end, "the server did not start:\n" + log.read_text()
            time.sleep(0.02)

        def starter():
            """The process that starts the scripts, the server's child."""
            children = Path(f"/proc/{server.pid}/task/{server.pid}/children").read_text().split()
            return next(int(p) for p in children if b"cgi-starter" in Path(f"/proc/{p}/cmdline").read_bytes())

        @contextmanager
        def limited(what, to):
            asks = starter() if what == resource.RLIMIT_NPROC else server.pid
            soft, hard = resource.prlimit(asks, what)
            resource.prlimit(asks, what, (to, hard))
            try:
                yield
            finally:
                resource.prlimit(asks, what, (soft, hard))

        def said(row, got, want):
            nonlocal failed
            failed += got != want
            print(f"{'ok   ' if got == want else 'FAIL '} {row}{'' if got == want else f': {got}, not {want}'}", flush=True)

        try:
            clients = [Client(port) for _ in range(PLACES + 6)]
            one, pool = clients[0], ThreadPoolExecutor(len(clients))
            limits = [("descriptors", resource.RLIMIT_NOFILE, 3, "Too many open files")]
            if os.geteuid() != 0:
                limits.insert(0, ("processes", resource.RLIMIT_NPROC, 0, "Resource temporarily unavailable"))
            for name, what, to, reason in limits:
                with limited(what, to):
                    said(f"{name}: five starts refused, each 502", [one.ask("/s/run") for _ in range(PLACES + 2)], [502] * (PLACES + 2))
                said(f"{name}: allowed again, 200 at once", [one.ask("/s/run"), *pool.map(lambda c: c.ask("/s/run"), clients[:PLACES])], [200] * (1 + PLACES))
                said(f"{name}: the reason in the error log", reason in log.read_text(), True)
            if os.geteuid() != 0:
                slow = [pool.submit(c.ask, "/s/slow") for c in clients[:PLACES]]
                time.sleep(0.4)
                waiting = [pool.submit(c.ask, "/s/run") for c in clients[PLACES:]]
                time.sleep(0.4)
                with limited(resource.RLIMIT_NPROC, 0):
                    began = time.monotonic()
                    (root / "go").touch()
                    said("waiting: the slow scripts end", [f.result() for f in slow], [200] * PLACES)
                    said("waiting: each gets its 502", [f.result() for f in waiting], [502] * len(waiting))
                    said("waiting: at once", time.monotonic() - began < WAIT / 2, True)
                said("waiting: allowed again, 200", [one.ask("/s/run") for _ in range(2)], [200] * 2)
        except (OSError, AssertionError) as e:
            said("the rows", repr(e), "no error")
        server.terminate()
        code, text = server.wait(10), log.read_text()
        said("the server's end", (code, "Sanitizer" in text or "runtime error:" in text), (0, False))
        if failed:
            print(text[-2000:])
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
