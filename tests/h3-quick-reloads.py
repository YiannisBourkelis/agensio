#!/usr/bin/env python3
"""HTTP/3 taken from a listener by one reload and given back by the next, while the workers are busy with other things.

RFC 9000 5.1.1: an endpoint "MUST accept packets that carry this connection ID for the duration of the connection". The
first byte of an id names the worker that gave it out, and the kernel takes that byte as the socket's place in the port's
SO_REUSEPORT group (docs/design-http3.md 6.1). Before 0.1.0-alpha.174 the second reload could open the new sockets while an
old one was still open: they joined the same group, the kernel put its last socket in the place of the one that
left, and the packets of one worker's connections went to another. HTTP/3 stayed dead there until a restart.

- busy: the workers' threads are held still (ptrace) over both reloads, all but the first worker's, which is the process's
  own and does the reloads. It waits for none of them; let go, each worker gets the packets that name it and answers.
- beside: two listeners of one port, one within the other ([::] and 127.0.0.1), without SO_REUSEPORT: both are opened at
  the start, and by a reload that gives one its HTTP/3 back.
- outlived: HTTP/3 taken away while a request's password is being verified, which keeps its connection until it is done,
  longer than the worker keeps its socket: nothing of the socket is used then (seen on the sanitizer build).

After each step no other program can open the server's UDP port. Before 0.1.0-alpha.174 the sockets kept SO_REUSEADDR, with
which Linux lets a program of any account open the same port and take its packets (CWE-605).

usage: python3 tests/h3-quick-reloads.py BINARY [--rows busy,beside,outlived]
Linux; requires aioquic, openssl and the right to ptrace a child. Exit 1 on any failed row.
"""
import argparse
from contextlib import contextmanager
import ctypes
import importlib.util
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from ports import free_port

spec = importlib.util.spec_from_file_location("credit", Path(__file__).resolve().parent / "h3-body-credit.py")
credit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credit)  # its Client: one QUIC connection driven by hand

WORKERS = 3
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
PTRACE_SEIZE, PTRACE_INTERRUPT, PTRACE_DETACH, WALL = 0x4206, 0x4207, 17, 0x40000000


def ptrace(request, thread):
    if libc.ptrace(request, thread, None, None) != 0:
        raise OSError(ctypes.get_errno(), f"ptrace of the server's thread {thread}")


@contextmanager
def workers_held(pid):
    """Every thread of the process but its first stands still."""
    threads = [int(t) for t in os.listdir(f"/proc/{pid}/task") if int(t) != pid]
    for t in threads:
        ptrace(PTRACE_SEIZE, t)
        ptrace(PTRACE_INTERRUPT, t)
        os.waitpid(t, WALL)
    try:
        yield
    finally:
        for t in threads:
            ptrace(PTRACE_DETACH, t)


class Server:
    def __init__(self, binary, root, beside):
        self.root, self.port, self.beside = root, free_port(), beside
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")], check=True, capture_output=True)
        line = subprocess.run([binary, "passwd", "--method", "sha512", "--cost", "1000000", "ada"], input="secret\n", check=True, capture_output=True, text=True)
        (root / "users").write_text(line.stdout)
        (root / "users").chmod(0o600)
        self.configure(True)
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=self.log, stderr=subprocess.STDOUT)
        self.wait_for((root / "agensio.pid").exists, "the server has opened its ports")  # TCP answers before UDP is open

    def configure(self, h3):
        more = f'tls = {{ cert = "{self.root}/cert.pem", key = "{self.root}/key.pem" }}\nroot = "{self.root}/www"\nhttp = "off"\n'
        (self.root / "next.toml").write_text(
            f'[server]\nworkers = {WORKERS}\nreuse_port = "{"off" if self.beside else "on"}"\nprotocols = ["h2", "h1"{", " + chr(34) + "h3" + chr(34) if h3 else ""}]\npid_file = "{self.root}/agensio.pid"\n'
            f'[log]\naccess = "off"\nerror = "{self.root}/error.log"\nlevel = "info"\n[control]\nsocket = "{self.root}/control.sock"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{self.port}"]\n{more}'
            f'[[site.auth]]\npath = "/private"\nusers = "{self.root}/users"\n'
            + (f'[[site]]\nserver_name = ["six.localhost"]\nlisten = ["[::]:{self.port}"]\nprotocols = ["h3", "h2", "h1"]\n{more}' if self.beside else ""))
        (self.root / "next.toml").rename(self.root / "agensio.toml")

    def said(self):
        path = self.root / "error.log"
        return path.read_text(errors="replace") if path.exists() else ""

    def wait_for(self, what, words, seconds=20):
        end = time.monotonic() + seconds
        while not what():
            assert self.process.poll() is None, f"the server ended with {self.process.returncode}"
            assert time.monotonic() < end, f"not within {seconds} s: {words}\n{self.said()[-1500:]}"
            time.sleep(0.01)

    def reload(self, h3):
        """The configuration with HTTP/3 or without, loaded by the first worker."""
        before = self.said().count("reloaded ")
        self.configure(h3)
        self.process.send_signal(signal.SIGHUP)
        self.wait_for(lambda: self.said().count("reloaded ") > before, "the reload", 5)

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.log.seek(0)
        output = self.log.read()
        assert "Sanitizer" not in output and "runtime error" not in output, f"a sanitizer's report:\n{output[-4000:]}"


def answered(port, worker):
    """The worker whose id answers a first packet that names `worker`, and the status of a request on that connection."""
    c = credit.Client(port)
    c.quic._peer_cid.cid = bytes([worker]) + os.urandom(7)  # the id a client chooses for its first packet
    c.quic._original_destination_connection_id = c.quic._peer_cid.cid
    try:
        if not c.connect():
            return None, None
        by = c.quic._peer_cid.cid[0]
        return by, c.answer(c.open("GET", "/", end_stream=True), 3.0)
    finally:
        c.close()


def opened_beside(port):
    """Whether another program can open the server's UDP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
        return True


def wrong(server):
    """What is wrong with HTTP/3 there: every worker's packets come to it, and to no other program."""
    if opened_beside(server.port):
        return "another program can open the UDP port beside the server"
    for worker in range(1 if server.beside else WORKERS):  # one socket, the first worker's, without SO_REUSEPORT
        by, status = answered(server.port, worker)
        if (by, status) != (worker, 200):
            return f"a packet that names worker {worker} " + ("is not answered" if by is None else f"is answered by worker {by}, the request with {status}")
    return None


def row_busy(server):
    for _ in range(3):
        with workers_held(server.process.pid):
            server.reload(False)
            server.reload(True)
        bad = wrong(server)
        if bad:
            return f"after two reloads: {bad}"
    return None


def row_beside(server):
    server.reload(False)
    server.reload(True)
    return "HTTP/3 was not opened again" if "is not served after this reload" in server.said() else wrong(server)


def row_outlived(server):
    clients = [credit.Client(server.port) for _ in range(4)]
    try:
        for c in clients:
            assert c.connect(), "no handshake"
        for n, c in enumerate(clients):
            c.open("GET", "/private/", [credit.login(b"guess %d" % n)], end_stream=True)
            c.pump(0)
        time.sleep(0.02)
        server.reload(False)
        for c in clients:
            c.pump(0.3)
        if any(c.quic._state.name not in ("DRAINING", "TERMINATED") for c in clients):  # the server's close has come
            return "a client was not told that HTTP/3 has gone"
        if all(c.status(0) for c in clients):
            return "every password was verified before the reload: the row held nothing"
    finally:
        for c in clients:
            c.close()
    time.sleep(2)  # the last password
    server.reload(True)
    return wrong(server)


ROWS = {"busy": row_busy, "beside": row_beside, "outlived": row_outlived}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    failed = 0
    for name in args.rows.split(","):
        with tempfile.TemporaryDirectory(prefix="agensio-h3-quick-") as directory:
            server = Server(args.binary, Path(directory), name == "beside")
            try:
                try:
                    bad = wrong(server)  # and every worker's thread runs by then
                    bad = f"at the start: {bad}" if bad else ROWS[name](server)
                finally:
                    server.stop()
            except (AssertionError, OSError) as e:
                bad = str(e)
        failed += bool(bad)
        print(f"FAIL {name}: {bad}" if bad else f"ok   {name}", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
