#!/usr/bin/env python3
"""A reload or a log rotation asked for in the first moment of a start waits for its end.

The pid file is where `agensio reload` (SIGHUP) and logrotate (SIGUSR1) learn whom to send their signal to. Before
0.1.0-alpha.174 it was written before the server listened for these signals, and in between a start waits for php-fpm: one
that came then ended the server, and systemd, for which SIGHUP is a clean end, did not start it again.

Each round starts a server, sends both signals the moment its pid file names it, and asks that it serves, has loaded its
configuration again and has opened its log files again.

usage: python3 tests/start-signals.py BINARY [--rounds N]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from ports import free_port


def one(binary, number):
    with tempfile.TemporaryDirectory(prefix="agensio-start-") as directory:
        root, port = Path(directory), free_port()
        (root / "index.html").write_text("page\n")
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 8\nstate_dir = "{root}/state"\npid_file = "{root}/pid"\n[log]\naccess = "{root}/access.log"\nerror = "{root}/error.log"\n'
            f'level = "info"\n[[site]]\nserver_name = ["localhost"]\nroot = "{root}"\nlisten = ["127.0.0.1:{port}"]\n')
        with (root / "out").open("w") as out:
            server = subprocess.Popen([binary, "-c", root / "agensio.toml"], stdout=out, stderr=subprocess.STDOUT)
            try:
                end, named = time.monotonic() + 20, ""
                while not named.endswith("\n") and server.poll() is None and time.monotonic() < end:
                    try:
                        named = (root / "pid").read_text()
                    except OSError:
                        pass
                if named != f"{server.pid}\n":
                    return f"the pid file says {named!r}, the server is {server.pid}, exit {server.poll()}"
                os.kill(server.pid, signal.SIGHUP if number % 2 else signal.SIGUSR1)
                os.kill(server.pid, signal.SIGUSR1 if number % 2 else signal.SIGHUP)
                said = ""
                while time.monotonic() < end:
                    said = (root / "error.log").read_text()
                    if server.poll() is not None:
                        return f"the server ended with {server.returncode}: " + said[-300:]
                    if "reloaded " in said and "log files reopened" in said:
                        break
                    time.sleep(0.02)
                else:
                    return "not both were done: " + said[-600:]
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    answer = s.recv(4096)
                return None if answer.startswith(b"HTTP/1.1 200 ") else f"answered {answer[:60]!r}"
            finally:
                if server.poll() is None:
                    server.terminate()
                server.wait(20)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rounds", type=int, default=24)
    args = ap.parse_args()
    with ThreadPoolExecutor(4) as side_by_side:
        wrong = [w for w in side_by_side.map(lambda n: one(args.binary, n), range(args.rounds)) if w]
    for w in wrong[:5]:
        print("FAIL", w)
    print(f"start signals: {len(wrong)} of {args.rounds} failed" if wrong else f"start signals: ok ({args.rounds} starts)")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
