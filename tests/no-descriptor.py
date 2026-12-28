#!/usr/bin/env python3
"""Files asked for while the server may open none: it holds as many descriptors as its open-file limit allows.

RFC 9110 15.6.4: 503 is for a server "currently unable to handle the request due to a temporary overload", with a
Retry-After if it likes. Not 404 (15.5.5: the server "did not find a current representation", which a cache may keep),
nor a folder's 403, nor what the site does where nothing is there: the next step of `try_files`, a rewrite rule of
when = "no_file", the 405 of a folder whose index a script answers.

One server, a connection of each protocol opened first; then its limit is lowered below what it holds (prlimit), so
that every open fails with EMFILE, as with too many visitors. Rows, over HTTP/1.1, HTTP/2 and HTTP/3:
- every such request is answered 503 with Retry-After and no-store, on a connection that goes on;
- a file in the cache is still served;
- the error log says it once a second at most, naming the file and the limit;
- the limit raised again, each is answered as before, and nothing of the 503 was kept.

usage: python3 tests/no-descriptor.py BINARY
Requires python3-h2, aioquic and openssl; Linux. Exit 1 on any failure.
"""
import importlib.util
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

from ports import free_port

spec = importlib.util.spec_from_file_location("h2o_flaws", Path(__file__).resolve().parent / "h2o-flaws.py")
clients = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clients)

LONG = "Above the cache's size for a file.\n" * 4000  # streamed from a descriptor that stays open
ASKED = {  # what is asked for: its answer with descriptors to spare
    ("GET", "/cold.css"): 200, ("HEAD", "/cold.css"): 200, ("GET", "/long.txt"): 200, ("GET", "/"): 200, ("GET", "/folder"): 301,
    ("GET", "/folder/"): 200, ("GET", "/empty/"): 403, ("GET", "/none"): 404, ("GET", "/app/cold.css"): 200, ("GET", "/app/page"): 200,
    ("GET", "/rules/cold.css"): 200, ("GET", "/rules/page"): 200, ("POST", "/rules/page"): 200, ("POST", "/script/"): 200,
}


def start(binary, root):
    www, port = root / "www", free_port()
    for folder in ("folder", "empty", "app", "rules", "script"):
        (www / folder).mkdir(parents=True)
    for name in ("cold.css", "warm.css", "index.html", "folder/index.html", "app/cold.css", "app/index.html", "rules/cold.css"):
        (www / name).write_text(f"{name}\n")
    (www / "long.txt").write_text(LONG)
    (www / "script" / "run").write_text("#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\nran'\n")
    (www / "script" / "run").chmod(0o755)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, capture_output=True)
    (root / "agensio.toml").write_text(
        f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h3"]\npid_file = "{root}/pid"\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n[cache]\nmax_file_size = "64KB"\n'
        f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{www}"\ntls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
        f'[[site.location]]\npath = "/app/"\ntry_files = ["$uri", "$uri/", "/app/index.html"]\n'
        f'[[site.location]]\npath = "/script/"\nindex = ["run"]\n'
        f'[[site.location]]\npath = "/script/run"\nmatch = "exact"\nhandler = "cgi"\n'
        f'[[site.rewrite]]\nfrom = "/rules/"\nto = "/script/run"\nremainder = "drop"\nwhen = "no_file"\n')
    log = (root / "log").open("w")
    process = subprocess.Popen([binary, "-c", root / "agensio.toml"], stdout=log, stderr=subprocess.STDOUT)
    end = time.monotonic() + 15
    while not (root / "pid").exists():
        assert process.poll() is None and time.monotonic() < end, "the server did not start:\n" + (root / "log").read_text()
        time.sleep(0.02)
    return SimpleNamespace(process=process, port=port, plain=0, log=root / "log")


def of(protocol):  # aioquic takes the answer to a HEAD for one whose content is missing, and closes the connection
    return {(method, path): want for (method, path), want in ASKED.items() if (method, protocol) != ("HEAD", "HTTP/3")}


class H1:
    """One HTTP/1.1 connection for every request, as the other two clients keep theirs."""

    def __init__(self, srv):
        self.sock = clients.connect(srv)

    def __call__(self, method, path):
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".encode())
        head, _, body = clients.head_of(self.sock).partition(b"\r\n\r\n")
        text = head.decode("latin-1").lower()
        if "transfer-encoding: chunked" in text:
            while not body.endswith(b"0\r\n\r\n"):
                body += self.sock.recv(1 << 20)
        elif method != "HEAD":
            length = next((int(line[15:]) for line in text.split("\r\n") if line.startswith("content-length:")), 0)
            while len(body) < length:
                body += self.sock.recv(1 << 20)
        return int(head.split()[1]), text


def main():
    with tempfile.TemporaryDirectory(prefix="agensio-no-descriptor-") as directory:
        srv = start(sys.argv[1], Path(directory))
        failed = 0

        def said(what, wrong):
            nonlocal failed
            failed += bool(wrong)
            print(f"{'FAIL ' if wrong else 'ok   '} {what}{': ' + '; '.join(wrong) if wrong else ''}", flush=True)

        try:
            time.sleep(2.2)  # a file written this second is served once and not cached
            limit = resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE)
            h1 = H1(srv)
            ask = {"HTTP/1.1": h1, "HTTP/2": lambda m, p: clients.h2(srv, m, p, whole=True, keep=True), "HTTP/3": lambda m, p: clients.h3(srv, m, p, whole=True, keep=True)}
            for name, one in ask.items():
                assert one("GET", "/warm.css")[0] == 200, f"{name}: no answer at all"
            resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE, (3, limit[1]))
            began = time.monotonic()
            for name, one in ask.items():
                wrong = []
                for method, path in of(name):
                    status, head = one(method, path)
                    if status != 503 or "retry-after: 1" not in head.lower() or "cache-control: no-store" not in head.lower():
                        wrong.append(f"{method} {path} {status}{' without its fields' if status == 503 else ''}")
                said(f"{name}: no descriptor free: 503", wrong)
                status = one("GET", "/warm.css")[0]
                said(f"{name}: a file in the cache", [] if status == 200 else [str(status)])
            time.sleep(1.1)
            h1("GET", "/cold.css")
            lines = [line for line in srv.log.read_text().splitlines() if "no file descriptor" in line]
            most = int(time.monotonic() - began) + 2
            said("the error log", [] if 2 <= len(lines) <= most and "cold.css" in lines[0] and "open-file limit" in lines[0] else [f"{len(lines)} lines, not 2 to {most}", *lines[:2]])
            resource.prlimit(srv.process.pid, resource.RLIMIT_NOFILE, limit)
            for name, one in ask.items():
                wrong = [f"{method} {path} {status}, not {want}" for (method, path), want in of(name).items() if (status := one(method, path)[0]) != want]
                said(f"{name}: descriptors again: as before", wrong)
        except (OSError, AssertionError, TypeError) as e:
            said("the rows", [repr(e)])
        srv.process.terminate()
        code = srv.process.wait(10)
        text = srv.log.read_text()
        said("the server's end", [f"{code}", text[-3000:]] if code or "Sanitizer" in text or "runtime error:" in text else [])
        print("all rows passed" if not failed else f"{failed} failed")
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
