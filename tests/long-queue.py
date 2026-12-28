#!/usr/bin/env python3
"""A long queue whose every start fails: the server lives and each request that waited is answered.

A request that gives its place back hands it to the next in line (`queue_depth`). When that one cannot start either, for
want of a descriptor or a process, it hands the place on at once, inside the call of the one before: a step inside a step
for every request that waits. Before 0.1.0-alpha.175 nothing bounded that, and with a queue_depth of many thousands the
worker's stack ran out, which ended the server. The bound is that of every operation that completes at once
(src/core/inline_steps.hpp).

One server with one worker whose threads have stacks of 512 KB, so that 1,000 requests do what 9,000 did on the usual
8 MB. For a proxied application and for a CGI script: one request holds the only place and 1,000 wait; no descriptor is
free from then on (prlimit); the one ends. Rows: its answer is 200, the 1,000 are 502, and with descriptors to spare
again both locations answer 200.

usage: python3 tests/long-queue.py BINARY
Linux; the standard library only. Exit 1 on any failure.
"""
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

from ports import free_port

WAITING = 1000


def origin(go):
    """An application that answers once `go` is there."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            conn, _ = listener.accept()
            conn.recv(65536)
            while not go.exists():
                time.sleep(0.02)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nran")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def ask(port, path):
    sock = socket.create_connection(("127.0.0.1", port), 30)
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    return sock


def status(sock):
    try:
        with sock:
            return int((sock.recv(65536).split() + [0, 0])[1])
    except OSError as e:
        return type(e).__name__


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))  # the test's own 1,001 connections
    failed = 0

    def said(row, got, want):
        nonlocal failed
        failed += got != want
        print(f"{'ok   ' if got == want else 'FAIL '} {row}{'' if got == want else f': {got}, not {want}'}", flush=True)

    with tempfile.TemporaryDirectory(prefix="agensio-long-queue-") as directory:
        root, port = Path(directory), free_port()
        (root / "www/cgi").mkdir(parents=True)
        script = root / "www/cgi/run"
        script.write_text("#!/bin/sh\nwhile [ ! -e ../../go-cgi ]; do sleep 0.05; done\nprintf 'Content-Type: text/plain\\n\\nran'\n")
        script.chmod(0o755)
        limits = f"max_connections = 1, queue_depth = {2 * WAITING}, queue_wait = 30"
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nmax_connections = {4 * WAITING}\npid_file = "{root}/pid"\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'[[site.location]]\npath = "/app/"\nupstream = "http://127.0.0.1:{origin(root / "go-app")}"\nproxy = {{ {limits} }}\n'
            f'[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\ncgi = {{ {limits} }}\n')
        log = root / "log"
        server = subprocess.Popen(["sh", "-c", 'ulimit -c 0; ulimit -s 512; exec "$0" -c "$1"', sys.argv[1], root / "agensio.toml"],
                                  stdout=log.open("w"), stderr=subprocess.STDOUT)
        end = time.monotonic() + 15
        while not (root / "pid").exists():
            assert server.poll() is None and time.monotonic() < end, "the server did not start:\n" + log.read_text()
            time.sleep(0.02)
        for name, path, go in (("a proxied application", "/app/run", "go-app"), ("a CGI script", "/cgi/run", "go-cgi")):
            if server.poll() is not None:
                break
            holder = ask(port, path)
            time.sleep(0.3)
            waiting = [ask(port, path) for _ in range(WAITING)]
            time.sleep(0.7)
            limit = resource.prlimit(server.pid, resource.RLIMIT_NOFILE)
            resource.prlimit(server.pid, resource.RLIMIT_NOFILE, (3, limit[1]))
            (root / go).touch()
            said(f"{name}: the one that held the place", status(holder), 200)
            answers = [status(sock) for sock in waiting]
            said(f"{name}: the {WAITING} that waited, by answer", {a: answers.count(a) for a in set(answers)}, {502: WAITING})
            if server.poll() is None:
                resource.prlimit(server.pid, resource.RLIMIT_NOFILE, limit)
                said(f"{name}: with descriptors again", status(ask(port, path)), 200)
        alive = server.poll() is None
        if alive:
            server.terminate()
        code, text = server.wait(10), log.read_text()
        # UBSan asks whether an object can be read through a pipe of its own, and with no descriptor free says of a sound one
        # that it has an "invalid vptr" (docs/third-party-bugs.md).
        said("the server's end", (alive, code, [line for line in text.splitlines() if "Sanitizer" in line
              or "runtime error:" in line and "runtime error: member call on address" not in line]), (True, 0, []))
        if failed:
            print(text[-1500:])
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
