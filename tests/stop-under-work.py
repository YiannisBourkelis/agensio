#!/usr/bin/env python3
"""The server's own stop while it works: nothing is used after it was given back, the exit code is 0, the process gone
soon after the signal, its pid file with it. What such a mistake does shows on the sanitizer build
(build-asan/agensio); on a release build a round only holds the exit.

- command: SIGTERM while control commands are at work on threads of their own (`health`, whose requests to the sites
  wait for an application that never answers). Asked by Apache httpd's CVE-2026-138785, a thread's end beside the
  server's own: before 0.1.0-alpha.174 such a thread went on in the memory of a server that was gone.
- work: a server busy with everything at once is reloaded a few times, then stopped, at moments drawn from --seed:
  downloads, uploads (streamed and through a temporary file), slow and streamed answers, an https application, CGI
  scripts, passwords being verified, files compressed for the first time, over HTTP/1.1, HTTP/2, h2c and HTTP/3,
  tunnels, a client that hardly reads, control commands. A reload adds and removes a listener, HTTP/3, rules and a
  root. After the reloads each protocol is answered; a tunnel never carries a wrong byte; over all rounds every kind of
  request was answered and was under way at a stop, else the row held nothing and fails.
- upload: of an upload to the control socket that a stop cut nothing is left once the server has started again.

usage: python3 tests/stop-under-work.py BINARY [--rows command,work,upload] [--rounds N] [--seed N]
Requires h2load (nghttp2, with HTTP/3) for `work`. Exit 1 on any failed row.
"""
import argparse
import base64
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import contextmanager
import http.server
import os
from pathlib import Path
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from ports import free_port

H2LOAD = shutil.which("h2load", path="/opt/nghttp2/bin:" + os.environ.get("PATH", ""))  # the system's may lack HTTP/3
AT_ONCE = max(2, (os.cpu_count() or 4) // 4)  # servers side by side


class Server:
    """agensio with a configuration of its own; `stop` sends the signal and holds how the process ends."""

    def __init__(self, binary, root, text):
        self.root = root
        (root / "agensio.toml").write_text(text)
        self.log = (root / "server.log").open("w+")
        self.process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while not (root / "agensio.pid").exists() or not (root / "control.sock").exists():
            assert self.process.poll() is None, f"the server ended with {self.process.returncode} at its start:\n{self.said()}"
            assert time.monotonic() < deadline, "the server has not started within 20 s"
            time.sleep(0.02)
        # Both are there before the start is over: a stop that comes then ends the process there and then (exit code -15),
        # and what a stop before it left is removed a moment later. Once it answers, the start is done.
        with self.command("GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") as asked:
            assert asked.recv(12) == b"HTTP/1.1 200", f"no answer on the control socket:\n{self.said()}"

    def said(self):
        """What it wrote; of a sanitizer's report the first frames and the summary."""
        text = (self.root / "server.log").read_text(errors="replace")
        at = max(text.find("ERROR: "), text.find("runtime error"))
        if at < 0 and (self.root / "error.log").exists():
            text = (self.root / "error.log").read_text(errors="replace")[-2000:] + text
        return text[-3000:] if at < 0 else text[at:at + 2500] + "\n".join(l for l in text.splitlines() if l.startswith("SUMMARY"))

    def configure(self, text):
        """Another configuration in the file's place, whole, and the signal to load it."""
        (self.root / "next.toml").write_text(text)
        (self.root / "next.toml").rename(self.root / "agensio.toml")
        self.process.send_signal(signal.SIGHUP)

    def command(self, request):
        """A request to the control socket, its answer not waited for."""
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(10)
        s.connect(str(self.root / "control.sock"))
        s.sendall(request.encode())
        return s

    def stop(self):
        """None, or what was wrong with the server's end."""
        self.process.send_signal(signal.SIGTERM)
        try:
            code = self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            return f"still there 10 s after SIGTERM:\n{self.said()}"
        said = self.said()
        if "Sanitizer" in said or "runtime error" in said:
            return f"a sanitizer report:\n{said}"
        if code != 0:
            return f"exit code {code}:\n{said}"
        if "agensio stopped" not in said:
            return f"no 'agensio stopped' line:\n{said}"
        return "its pid file is left" if (self.root / "agensio.pid").exists() else None


@contextmanager
def silent_application():
    """An application that takes connections and never answers."""
    held = []
    with socket.create_server(("127.0.0.1", 0), backlog=512) as listening:
        def take():
            try:
                while True:
                    held.append(listening.accept()[0])
            except OSError:
                pass
        threading.Thread(target=take, daemon=True).start()
        yield listening.getsockname()[1]
        listening.shutdown(socket.SHUT_RDWR)
    for s in held:
        s.close()


def base(root):
    return (f'[server]\nworkers = 2\npid_file = "{root}/agensio.pid"\n[log]\naccess = "{root}/access.log"\nerror = "{root}/error.log"\n'
            f'[control]\nsocket = "{root}/control.sock"\naudit = "{root}/audit.log"\n')


# ---- the work row ----

class Application(http.server.BaseHTTPRequestHandler):
    """What the sites' requests wait for. `under_way` counts what it is in the middle of, by its first path segment."""
    protocol_version = "HTTP/1.1"
    under_way = Counter()
    lock = threading.Lock()

    def count(self, by):
        with self.lock:
            self.under_way["/" + self.path.split("/")[1]] += by

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except OSError:
            self.close_connection = True

    def do_GET(self):
        self.count(1)
        try:
            if self.headers.get("upgrade"):
                self.connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
                while data := self.connection.recv(65536):
                    self.connection.sendall(data)
                self.close_connection = True
            elif self.path.startswith("/stream"):
                self.send_response(200)
                self.send_header("transfer-encoding", "chunked")
                self.end_headers()
                for _ in range(15):
                    self.wfile.write(b"800\r\n" + b"s" * 2048 + b"\r\n")
                    time.sleep(0.02)
                self.wfile.write(b"0\r\n\r\n")
            else:
                time.sleep(0.1)
                self.answer(b"slow\n")
        finally:
            self.count(-1)

    def do_POST(self):
        self.count(1)
        try:
            left = int(self.headers.get("content-length") or 0)
            while left > 0 and (piece := self.rfile.read(min(left, 65536))):
                left -= len(piece)
                time.sleep(0.005)
            self.answer(b"taken\n")
        finally:
            self.count(-1)

    def answer(self, body):
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Applications(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512

    def handle_error(self, request, client_address):
        pass  # the server left


PAGES = [f"/page{n}.css" for n in range(40)]
GETS = ["/", "/slow", "/stream", "/big.bin", "/cgi/work.cgi", "/again/index.html", "/shop/old", "/missing.html"]


def docroot(root):
    www = root / "www"
    (www / "cgi").mkdir(parents=True)
    (www / "index.html").write_text("hello\n")
    (www / "big.bin").write_bytes(bytes(range(256)) * 8192)  # 2 MB: sent from its file
    for n, page in enumerate(PAGES):
        (www / page[1:]).write_text(f".k{n} {{ margin: 0; color: #333 }}\n" * 700)
    script = www / "cgi" / "work.cgi"
    script.write_text("#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\nfirst\\n'\nsleep 0.1\necho second\n")
    script.chmod(0o755)
    for path in www.rglob("*"):  # older than the two seconds in which a file is served uncached
        os.utime(path, (time.time() - 60,) * 2)
    shutil.copytree(www, root / "other")
    (root / "body").write_bytes(b"u" * 300_000)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")], check=True, capture_output=True)


def busy(root, ports, application, variant=0):
    """The configuration; each variant is a reload that changes something requests are in the middle of."""
    tls, plain, more = ports
    up = f"http://127.0.0.1:{application}"
    site = (f'root = "{root}/{"other" if variant == 2 else "www"}"\nresponse_compression = true\n'
            f'[[site.location]]\npath = "/slow"\nupstream = "{up}"\n'
            f'[[site.location]]\npath = "/stream"\nupstream = "{up}"\nproxy = {{ buffering = false }}\n'
            f'[[site.location]]\npath = "/tunnel"\nupstream = "{up}"\n'
            f'[[site.location]]\npath = "/upload"\nupstream = "{up}"\nproxy = {{ request_buffering = false }}\n'
            f'[[site.location]]\npath = "/store"\nupstream = "{up}"\nproxy = {{ request_buffer_max = "64KB" }}\n'
            f'[[site.location]]\npath = "/again/"\nupstream = "https://127.0.0.1:{tls}/"\nproxy = {{ pool = "shared", tls = {{ verify = false }} }}\n'
            f'[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n'
            f'[[site.auth]]\npath = "/private"\nusers = "{root}/users"\nplain_http = "allow"\n'
            f'[[site.rewrite]]\nfrom = "^/shop/(.*)$"\nmatch = "regex"\nto = "/{"page1.css" if variant == 1 else "index.html"}"\n')
    protocols = '"h2c", "h2", "h1"' + ("" if variant == 3 else ', "h3"')
    text = base(root).replace("workers = 2\n", f'workers = 2\nprotocols = [{protocols}]\nmax_requests_per_connection = 500\n')
    text += f'[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{tls}"]\ntls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n{site}'
    text += f'[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{plain}"]\n{site}'
    if variant == 1:
        text += f'[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:{more}"]\n{site}'
    return text


def connected(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"])
    return context.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost")


class Clients:
    """Threads that ask again and again until the server has gone, and h2load beside them."""

    def __init__(self, server, ports, rng):
        self.server, self.ports, self.rng = server, ports, rng
        self.over, self.wrong, self.loads = threading.Event(), [], []
        self.threads = [threading.Thread(target=self.again, args=(what,), daemon=True)
                        for what in [self.tunnel] * 4 + [self.hardly_read] * 3 + [self.password] * 3 + [self.control] * 3]
        for t in self.threads:
            t.start()
        tls, plain, _ = ports
        for options in (["--h1", "-c8"], ["-c4", "-m12"], ["--h3", "-c4", "-m12"]):
            self.load(options, tls, GETS + PAGES)
            self.load([*options[:-1], "-m3" if "-m12" in options else "-c3", "-d", str(server.root / "body")], tls, ["/upload", "/store"])
        self.load(["-c4", "-m12"], plain, GETS + PAGES)

    def load(self, options, port, paths):
        """h2load over the paths in an order of its own."""
        paths = self.rng.sample(paths, len(paths))
        scheme = "http" if port == self.ports[1] else "https"
        self.loads.append(subprocess.Popen([H2LOAD, "-t1", "-D60", *options, *(f"{scheme}://127.0.0.1:{port}{p}" for p in paths)],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def again(self, what):
        while not self.over.is_set():
            try:
                what()
            except OSError:
                time.sleep(0.01)  # refused, reset or cut: the server is leaving, or a listener has gone

    def tunnel(self):
        with connected(self.ports[0]) as s:
            s.sendall(b"GET /tunnel HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                piece = s.recv(1)
                if not piece:
                    return
                head += piece
            if b" 101 " not in head:
                return
            for n in range(1, 500):
                sent = bytes([n % 251]) * 20_000
                s.sendall(sent)
                got = 0
                while got < len(sent):
                    piece = s.recv(65536)
                    if not piece or self.over.is_set():
                        return
                    if piece != sent[:len(piece)]:
                        self.wrong.append(f"a tunnel's bytes of message {n} are not the ones sent: {piece[:40]!r}")
                        return
                    got += len(piece)

    def hardly_read(self):
        with connected(self.ports[0]) as s:
            s.sendall(b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n")
            while s.recv(2000) and not self.over.wait(0.02):
                pass

    def password(self):
        """A password nobody has asked with: each is verified on a thread of the verifier's."""
        with connected(self.ports[0]) as s:
            guess = base64.b64encode(f"ada:{self.rng.random()}".encode()).decode()
            s.sendall(f"GET /private/ HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {guess}\r\nConnection: close\r\n\r\n".encode())
            while s.recv(4096):
                pass

    def control(self):
        body = '{"confirm": true, "reason": "test"}'
        ask = self.rng.choice(["GET /v1/health", "GET /v1/logs?limit=50", "GET /v1/status", "GET /v1/php", "GET /v1/sites", "POST /v1/reload", "POST /v1/logs/reopen"])
        with self.server.command(f"{ask} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\n"
                                 f"Content-Length: {len(body) if ask.startswith('POST') else 0}\r\n\r\n{body if ask.startswith('POST') else ''}") as s:
            while s.recv(65536):
                pass

    def end(self):
        self.over.set()
        for p in self.loads:
            p.kill()
            p.wait()
        for t in self.threads:
            t.join(10)


def answered(port, protocol):
    """One request on a new connection after the reloads: what is wrong with its answer, or None."""
    if protocol == "HTTP/1.1":
        with connected(port) as s:
            s.sendall(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            answer = b""
            while piece := s.recv(4096):
                answer += piece
        return None if answer.startswith(b"HTTP/1.1 200 ") and answer.endswith(b"hello\n") else f"HTTP/1.1 answered {answer[:200]!r}"
    said = subprocess.run([H2LOAD, "-n1", "-c1", *(["--h3"] if protocol == "HTTP/3" else []), f"https://127.0.0.1:{port}/index.html"],
                          capture_output=True, text=True, timeout=30).stdout
    return None if "1 succeeded" in said and "1 2xx" in said else f"{protocol} did not answer:\n{said[-900:]}"


def work_round(job):
    """A server under work, reloaded and stopped: what was wrong, what was answered, what was under way at the stop."""
    binary, seed, n, ports = job
    rng = random.Random(f"{seed}-{n}")
    applications = Applications(("127.0.0.1", 0), Application)
    threading.Thread(target=applications.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="agensio-stop-") as directory:
        root = Path(directory)
        docroot(root)
        line = subprocess.run([binary, "passwd", "ada"], input="secret\n", check=True, capture_output=True, text=True)
        (root / "users").write_text(line.stdout)
        (root / "users").chmod(0o600)
        config = [busy(root, ports, applications.server_address[1], variant) for variant in range(4)]
        server = Server(binary, root, config[0])
        clients = Clients(server, ports, rng)
        problem = None
        try:
            time.sleep(rng.uniform(0.3, 1.0))
            for _ in range(rng.randrange(4)):
                server.configure(config[rng.randrange(4)])
                time.sleep(rng.uniform(0, 0.4))
            if n % 3 == 0:  # the others are stopped with the last reload just behind them, or under way
                server.configure(config[0])
                time.sleep(0.5)
                for protocol in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
                    problem = problem or answered(ports[0], protocol)
        except (OSError, subprocess.TimeoutExpired) as e:
            problem = f"not answered after the reloads: {e!r}\n{server.said()}"
        at_stop = {path: count for path, count in Application.under_way.items() if count > 0}
        problem = server.stop() or problem or (clients.wrong[0] if clients.wrong else None)
        clients.end()
        applications.shutdown()
        lines = re.findall(r'"([A-Z]+) (/[a-z]*)[^" ]* (HTTP/[\d.]+)" (\d+)', (root / "access.log").read_text(errors="replace"))
        reloads = (root / "error.log").read_text(errors="replace").count(f"reloaded {root}")
    return problem, Counter((method, path, protocol) for method, path, protocol, status in lines if status in ("200", "404")), at_stop, reloads


def work(binary, count, seed):
    if not H2LOAD or "--h3" not in subprocess.run([H2LOAD, "--help"], capture_output=True, text=True).stdout:
        print("skip work (no h2load with HTTP/3)")
        return []
    with ProcessPoolExecutor(AT_ONCE) as pool:  # each round a process: its clients and applications are Python's threads
        results = list(pool.map(work_round, [(binary, seed, n, [free_port() for _ in range(3)]) for n in range(count)]))
    problems = [f"round {n} of --seed {seed}: {r[0]}" for n, r in enumerate(results) if r[0]]
    seen, at_stop = sum((r[1] for r in results), Counter()), sum((Counter(r[2]) for r in results), Counter())
    print(f"     --seed {seed}, {count} rounds, {sum(r[3] for r in results)} reloads, {sum(seen.values())} answers; under way at the stops: "
          + ", ".join(f"{path} {n}" for path, n in sorted(at_stop.items())))
    for protocol in ("HTTP/1.1", "HTTP/2.0", "HTTP/3.0"):
        paths = [("GET", "/" + p.split("/")[1].split(".")[0]) for p in GETS] + [("GET", "/page"), ("POST", "/upload"), ("POST", "/store")]
        problems += [f"no {method} {path} was answered over {protocol} in any round" for method, path in paths if not seen[method, path, protocol]]
    problems += [f"no {path} was under way at any stop" for path in ("/slow", "/stream", "/tunnel", "/upload", "/store") if not at_stop[path]]
    return problems


def rounds(count, one):
    """`one(n)` for each round, several at once; the problems they found."""
    with ThreadPoolExecutor(AT_ONCE) as pool:
        return [f"round {n}: {problem}" for n, problem in enumerate(pool.map(one, range(count))) if problem]


def command(binary, *_):
    with silent_application() as application:
        def one(n):
            with tempfile.TemporaryDirectory(prefix="agensio-stop-") as directory:
                root, port = Path(directory), free_port()
                sites = "".join(f'[[site]]\nserver_name = ["a{k}.example.com", "www.a{k}.example.com"]\ncanonical = "a{k}.example.com"\n'
                                f'listen = ["127.0.0.1:{port}"]\napp = "proxy"\nupstream = "http://127.0.0.1:{application}"\n' for k in range(4))
                server = Server(binary, root, base(root) + sites)
                asked = [server.command("GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n") for _ in range(1 + n % 3)]
                time.sleep(0.3)  # its threads wait for the application by now
                problem = server.stop()
                for s in asked:
                    s.close()
                return problem
        return rounds(12, one)


def upload(binary, *_):
    with tempfile.TemporaryDirectory(prefix="agensio-stop-") as directory:
        root, uploads, problems = Path(directory), Path(directory) / "state" / "uploads", []
        text = base(root).replace("[server]\n", f'[server]\nstate_dir = "{root}/state"\n') + (
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{free_port()}"]\nroot = "{root}"\n')
        server = Server(binary, root, text)
        (uploads / "whole.part").write_text("an upload of that name, stored")
        asked = server.command("PUT /v1/uploads/site.zip HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n" + "z" * 200_000)
        deadline = time.monotonic() + 10
        while len(list(uploads.iterdir())) < 2:
            assert time.monotonic() < deadline, f"the upload has not begun:\n{server.said()}"
            time.sleep(0.02)
        problems += [server.stop()]
        asked.close()
        server = Server(binary, root, text)
        if (left := sorted(f.name for f in uploads.iterdir())) != ["whole.part"]:
            problems.append(f"after the next start the uploads are {left}")
        return [p for p in [*problems, server.stop()] if p]


ROWS = {"command": command, "work": work, "upload": upload}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    ap.add_argument("--rounds", type=int, default=24, help="of the work row")
    ap.add_argument("--seed", type=int, default=random.randrange(1_000_000), help="of the work row: the same rounds again, as far as the machine lets them")
    args = ap.parse_args()
    binary, failed = str(Path(args.binary).resolve()), 0
    for name in args.rows.split(","):
        started = time.monotonic()
        problems = ROWS[name](binary, args.rounds, args.seed)
        failed += bool(problems)
        print(f"{'FAIL' if problems else 'ok  '} {name} ({time.monotonic() - started:.1f} s)", flush=True)
        for p in problems[:2]:
            print(f"     {p}")
        if len(problems) > 2:
            print(f"     and {len(problems) - 2} rounds more")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
