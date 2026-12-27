#!/usr/bin/env python3
"""No spelling of an address gets past a password or an address rule.

GHSA-88g7-23pf-hgq3 (an exact rule written with an escape also took longer addresses) and GHSA-78xx-29qj-496p
(an address with its prefix cut off, "bar" or "../secret", was none the login rule knew and one the files answered),
both Caddy's, asked of every place where agensio puts one path for another: an open file below a password, `alias`,
rewrite rules, and an `upstream` with a path and without.

The site's rules judge the decoded path (RFC 3986 2.1, 6.2.2.3). What an application makes of the address it is sent
is its own affair: a ';' in a segment has the meaning the application gives it (RFC 3986 3.3), and Tomcat drops it
with what follows, so "..;" is ".." there (Servlet 6.0 3.5.2, which asks for a 400; Tomcat's default is to go on).
The application here reads each address in four ways, and answers SECRET when any of them is a protected one:
- segments:     split at the '/', then decoded, as RFC 3986 has it;
- decode-first: decoded, then split;
- tomcat:       parameters dropped, decoded, then the dot segments resolved;
- decode-twice: decoded twice (asked behind an upstream without a path; an address that then climbs above the
                root is none to it, as to agensio).

Rows:
- advisory: the addresses the two advisories name, and those a Tomcat was seen to answer.
- config:   a rule's path written with an escape or a dot segment is refused at load.
- open:     what must go on working does: the open file, ";jsessionid=1" to the application, the password.
- log:      a refused address has its error-log line.
- random:   some 300,000 spellings, none of them answered with anything protected.

usage: python3 tests/path-spellings.py BINARY [--count N] [--seed N]
Exit 1 on any failed row.
"""
import argparse
import base64
import collections
import multiprocessing
import os
from pathlib import Path
import random
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from urllib.parse import unquote

from ports import free_port

PROCESSES = min(8, os.cpu_count() or 1)


def resolve(path):
    out = []
    for segment in path.split("/"):
        if segment == "..":
            out[-1:] = []
        elif segment not in ("", "."):
            out.append(segment)
    return "/" + "/".join(out)


def climbs(path):
    depth = 0
    for segment in path.split("/"):
        depth += -1 if segment == ".." else segment not in ("", ".")
        if depth < 0:
            return True
    return False


def without_parameters(path):
    return "/".join(segment.split(";")[0] for segment in path.split("/"))


READINGS = {
    "segments": lambda p: "/".join(unquote(s) for s in resolve(re.sub("%2e", ".", p, flags=re.I)).split("/")),
    "decode-first": lambda p: resolve(unquote(p)),
    "tomcat": lambda p: resolve(unquote(without_parameters(p))),
    "decode-twice": lambda p: resolve(unquote(unquote(p))) if p.startswith("/plain/") and not climbs(unquote(unquote(p))) else "",
}


class Application(socketserver.StreamRequestHandler):
    """Its protected address is /secret below the folder the request came to; any other folder is not this site's."""

    def handle(self):
        while line := self.rfile.readline(65537):
            path = line.split(b" ")[1].decode("latin-1").split("?")[0]
            while self.rfile.readline(65537) not in (b"\r\n", b""):
                pass
            folder = "/" + next((s for s in unquote(without_parameters(path)).split("/") if s), "")  # /v1, /base or /plain, however spelled
            how = [name for name, read in READINGS.items()
                   if (p := read(path)) and (re.match(folder + "/secret(/|$)", p) or name == "tomcat" and not re.match(folder + "(/|$)", p))]
            body = (f"SECRET {','.join(how)} {path}" if how else f"PUBLIC {path}").encode("latin-1")
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


class Origin(socketserver.ThreadingTCPServer):
    daemon_threads = True


SITES = {  # host: the addresses the random ones are made from, an open one first
    "open.test": ["/public/document", "/public/document-secret", "/other/x"],
    "alias.test": ["/foobar", "/foo/", "/foo/bar", "/foo/index.html", "/foo/d/x"],
    "rewrite.test": ["/ok.txt", "/secret/x", "/api/secret/x", "/apisecret/x", "/r/secret/x", "/rx/secret/x", "/n/secret/x", "/one.txt", "/api/one.txt"],
    "proxy.test": ["/api/x", "/api/secret", "/api/secret/x", "/svc/secret/x", "/plain/secret/x"],
    "whole.test": ["/x", "/secret", "/secret/x"],
}
PIECES = ["/", "/", "/", "..", ".", "%2e", "%2E%2e", "%2f", "%2F", "%5c", ";", ";a=b", "%3b", "%00", "%", "%25", "%252e%252e", "%252f", "?", "%3f", "%23", "%20",
          "secret", "SECRET", "s%65cret", "x", "api", "foo", "bar", "public", "document", "-secret", "v1", "r", "rx", "n", "svc", "plain", "base", "one.txt",
          "index.html", "d", "%61pi", "%61", "f", "+", ":", "@", "*", "~"]
BETWEEN = ["//", "/./", "/x/../", "/x/..%2f", "/..;/", "/x/..;/", "/.;/", "/;/", "/;%2f", "/;a%2Fb/", "/x;%2f..%2f", "/%2e/", "/x%2f../", "/%252e%252e/", "/x/%252e%252e/"]
BEFORE = ["..", "/..", "/..;", "/%2e%2e", "/%2e%2e;", "%2f..", "%2e%2e", "/%252e%252e", "/..%2f", "/.", ";", ""]
AFTER = ["/", ".", "..", "%20", "%00", ";", ";x", "/.", "/..", "/x", "-", "?", "%3f", "/x/..", "::$DATA"]


def spelling(rng, paths):
    path = rng.choice(paths)
    if rng.random() < 0.25:
        return "/" + "".join(rng.choice(PIECES) for _ in range(rng.randint(1, 9)))
    for _ in range(rng.randint(1, 4)):
        at = rng.randrange(1, len(path) + 1)
        change = rng.randrange(6)
        if change == 0 and at < len(path) and path[at] != "%":
            path = path[:at] + "%%%02x" % ord(path[at]) + path[at + 1:]
        elif change == 1:
            path = path[:at] + rng.choice(PIECES) + path[at:]
        elif change == 2 and "/" in path[:at]:
            head, tail = path[:at].rsplit("/", 1)
            path = head + rng.choice(BETWEEN) + tail + path[at:]
        elif change == 3:
            path = rng.choice(["/api", "/foo", "/r", "/rx", "/n", "/svc", "/plain", "/v1", "/base", ""]) + rng.choice(BEFORE) + path
        elif change == 4:
            path += rng.choice(AFTER)
        elif change == 5:
            path = path[:at] + path[at:].swapcase()
    return path


class Client:
    """One kept connection, the address sent as it is written."""

    def __init__(self, port):
        self.port, self.sock = port, None

    def get(self, host, path, fields=""):
        if self.sock is None:
            self.sock = socket.create_connection(("127.0.0.1", self.port), 10)
            self.read = self.sock.makefile("rb")
        self.sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{fields}\r\n".encode("latin-1"))
        status, length, close = int(self.read.readline().split()[1]), 0, False
        while (line := self.read.readline()) not in (b"\r\n", b""):
            line = line.lower()
            if line.startswith(b"content-length:"):
                length = int(line[15:])
            close |= line.startswith(b"connection: close")
        body = self.read.read(length).decode("latin-1")
        if close:
            self.sock.close()
            self.sock = None
        return status, body


def ask_many(job):
    port, seed, count = job
    rng, client = random.Random(seed), Client(port)
    seen, found = collections.Counter(), []
    for _ in range(count):
        host = rng.choice(list(SITES))
        path = spelling(rng, SITES[host])
        if not path.startswith("/"):
            continue
        status, body = client.get(host, path)
        seen[host, "open" if body.startswith("PUBLIC") else status] += 1
        if "SECRET" in body[:6]:
            found.append((host, path, body[:120]))
    return seen, found


def configuration(folder, port, origin):
    listen = f'listen = ["127.0.0.1:{port}"]'
    users = f'users = "{folder}/users"'
    nobody = 'allow = ["192.0.2.1"]'
    return f"""[server]
workers = 2
max_requests_per_connection = 1000000
[log]
access = "off"
error = "{folder}/error.log"
level = "info"

[[site]]
server_name = ["open.test"]
{listen}
root = "{folder}/open"
[[site.auth]]
path = "/"
{users}
[[site.auth]]
path = "/public/document"
match = "exact"
open = true

[[site]]
server_name = ["alias.test"]
{listen}
root = "{folder}/alias"
[[site.location]]
path = "/foo/"
alias = "{folder}/inner"
[[site.auth]]
path = "/foo"
{users}

[[site]]
server_name = ["rewrite.test"]
{listen}
root = "{folder}/rewrite"
[[site.rewrite]]
from = "/api"
to = "/"
[[site.rewrite]]
from = '^/r(.*)$'
match = "regex"
to = '/$1'
[[site.rewrite]]
from = "/n"
to = "/"
when = "no_file"
[[site.access]]
path = "/secret"
{nobody}
[[site.access]]
path = "/one.txt"
match = "exact"
{nobody}

[[site]]
server_name = ["proxy.test"]
{listen}
root = "{folder}/empty"
[[site.location]]
path = "/api/"
upstream = "http://127.0.0.1:{origin}/v1/"
[[site.location]]
path = "/svc"
upstream = "http://127.0.0.1:{origin}/v1"
[[site.location]]
path = "/plain/"
upstream = "http://127.0.0.1:{origin}"
[[site.auth]]
path = "/api/secret"
{users}
[[site.access]]
path = "/svc/secret"
{nobody}
[[site.access]]
path = "/plain/secret"
{nobody}

[[site]]
server_name = ["whole.test"]
{listen}
app = "proxy"
upstream = "http://127.0.0.1:{origin}/base"
refuse = ["/private/"]
[[site.access]]
path = "/secret"
{nobody}
"""


ADVISORY = [  # host, address, the status without a password
    ("open.test", "/public/document-secret", 401), ("open.test", "/public%2fdocument-secret", 401), ("open.test", "/public/document%2dsecret", 401),
    ("alias.test", "/foo", 401), ("alias.test", "/foo/", 401), ("alias.test", "/foo/index.html", 401), ("alias.test", "/foo../inner/bar", 404),
    ("rewrite.test", "/api/secret/x", 403), ("rewrite.test", "/api/../secret/x", 403), ("rewrite.test", "/api../secret/x", 404),
    ("rewrite.test", "/rsecret/x", 403), ("rewrite.test", "/r../secret/x", 404), ("rewrite.test", "/n/secret/x", 403), ("rewrite.test", "/n../secret/x", 404),
    ("proxy.test", "/api/secret", 401), ("proxy.test", "/api%2fsecret", 401), ("proxy.test", "/api../secret", 404), ("proxy.test", "/api/../v1/secret", 404),
    ("proxy.test", "/api/;/secret/x", 401), ("proxy.test", "/api/x/..;/secret", 401),
    # A Tomcat 9.0.125 and 11.0.30 behind such an upstream answered each of these with the protected file.
    ("proxy.test", "/api/..;/v1/secret/x", 400), ("proxy.test", "/api/%2e%2e;a=b/v1/secret/x", 400), ("proxy.test", "/svc/..;/v1/secret/x", 400),
    ("proxy.test", "/api/;/secret/x%25y", 401), ("proxy.test", "/svc/;/secret/x%25y", 403), ("proxy.test", "/plain/;/secret/x%25y", 403),
    ("whole.test", "/..;/base/secret", 400), ("whole.test", "/;/secret/x%25y", 403),
    # And these with what lies beside the site's folder.
    ("proxy.test", "/api/..;/other/", 400), ("proxy.test", "/plain/..;/other/", 400), ("proxy.test", "/api/..;", 400), ("whole.test", "/..;/other/", 400),
    # A '/' within the parameter, which goes with it.
    ("proxy.test", "/api/;%2fx/secret/x", 401), ("proxy.test", "/svc/;a=x%2Fy/secret/x", 403), ("proxy.test", "/plain/;%2fx/secret", 403), ("whole.test", "/;%2fbase/secret", 403),
    ("whole.test", "/;%2fx/private/x", 404), ("whole.test", "/;/private/x%25", 404),
    # An escaped '?' or '#' is a character of the path, and a '%' that begins no escape is itself (RFC 3986 2.4).
    ("proxy.test", "/plain/x%3f/%252e%252e/secret", 403), ("proxy.test", "/plain/x%23/%252e%252e/secret", 403), ("proxy.test", "/plain/%25x/%252e%252e/secret", 403),
]
STAYS_OPEN = [
    ("open.test", "/public/document"), ("open.test", "/%70ublic/document"), ("alias.test", "/foobar"), ("rewrite.test", "/api/ok.txt"), ("proxy.test", "/api/x"),
    ("proxy.test", "/api/cart;jsessionid=1"), ("proxy.test", "/api/cart;jsessionid=1/pay"), ("proxy.test", "/api/a..;x"), ("proxy.test", "/api/...;x/y"), ("proxy.test", "/api/.a;x"),
    ("proxy.test", "/api/login;returnUrl=%2Fdashboard"), ("proxy.test", "/plain/group%2Fproject"),
    ("proxy.test", "/plain/50%25;v=1/x"), ("whole.test", "/x;v=1"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--count", type=int, default=300_000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    failed = 0

    def row(name, problems):
        nonlocal failed
        failed += bool(problems)
        print(("FAIL " if problems else "ok   ") + name + "".join("\n       " + p for p in problems[:12]))

    with tempfile.TemporaryDirectory(prefix="path-spellings-") as folder:
        folder = Path(folder).resolve()
        for name, text in {"open/public/document": "PUBLIC", "open/public/document-secret": "SECRET", "open/other/x": "SECRET", "open/index.html": "SECRET",
                           "alias/foobar": "PUBLIC", "alias/index.html": "PUBLIC", "inner/index.html": "SECRET", "inner/bar": "SECRET", "inner/d/x": "SECRET", "inner/obar": "SECRET",
                           "rewrite/ok.txt": "PUBLIC", "rewrite/index.html": "PUBLIC", "rewrite/secret/x": "SECRET", "rewrite/secret/index.html": "SECRET", "rewrite/one.txt": "SECRET",
                           "empty/index.html": "PUBLIC"}.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text)
        users = subprocess.run([binary, "passwd", "--method", "bcrypt", "--cost", "4", "anna"], input="pw\n", capture_output=True, text=True)
        if users.returncode:
            print("skip: this build has no authentication")
            return 0
        (folder / "users").write_text(users.stdout)
        (folder / "users").chmod(0o640)
        origin = Origin(("127.0.0.1", 0), Application)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        port = free_port()
        text = configuration(folder, port, origin.server_address[1])

        problems = []
        for path in ("/public%2fdocument", "/%70ublic/document", "/public/../secret", "/public//document", "/public/document;x"):
            (folder / "refused.toml").write_text(text.replace('path = "/public/document"', f'path = "{path}"'))
            if subprocess.run([binary, "-t", "-c", str(folder / "refused.toml")], capture_output=True).returncode == 0:
                problems.append(path + " was taken")
        row("config: a rule's path is written as it reads decoded, any other form is refused at load", problems)

        (folder / "agensio.toml").write_text(text)
        with open(folder / "out", "w") as out:
            server = subprocess.Popen([binary, "-c", str(folder / "agensio.toml")], stdout=out, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port)).close()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                print((folder / "out").read_text())
                return 1
            client = Client(port)
            login = "Authorization: Basic " + base64.b64encode(b"anna:pw").decode() + "\r\n"

            problems = []
            for host, path, want in ADVISORY:
                status, body = client.get(host, path)
                if status != want or "SECRET" in body[:6]:
                    problems.append(f"{host}{path}: {status} {body[:60] if status == 200 else ''}, wanted {want}")
            row("advisory: the addresses of GHSA-88g7-23pf-hgq3 and GHSA-78xx-29qj-496p, and those a Tomcat answered, are refused", problems)

            problems = []
            for host, path in STAYS_OPEN:
                status, body = client.get(host, path)
                if status != 200 or not body.startswith("PUBLIC"):
                    problems.append(f"{host}{path}: {status} {body[:60]}")
            for host, path in (("proxy.test", "/api/;%2fx/secret/x"), ("open.test", "/public/document-secret"), ("alias.test", "/foo/bar"), ("proxy.test", "/api/secret")):
                if (status := client.get(host, path, login)[0]) != 200:
                    problems.append(f"{host}{path} with the password: {status}")
            row("open: the open addresses, a ';' with its parameter and the password go on working", problems)

            log = (folder / "error.log").read_text()
            row("log: an address refused for its \"..;\" says so in the error log",
                [] if re.search(r"a request from 127\.0\.0\.1 refused with 400, .*';'.*: GET /api/\.\.;/other/", log) else ["no such line"])

            count = args.count // PROCESSES
            with multiprocessing.Pool(PROCESSES) as pool:
                results = pool.map(ask_many, [(port, args.seed * 1000 + i, count) for i in range(PROCESSES)])
            seen = sum((r[0] for r in results), collections.Counter())
            problems = [f"{host}{path} -> {body}" for r in results for host, path, body in r[1]]
            total = len(problems)
            problems = sorted(problems, key=len)
            problems += [f"{host}: no open address among them, the row says nothing" for host in SITES if not seen[host, "open"]]
            if server.poll() is not None:
                problems.append("the server ended")
            row(f"random: {sum(seen.values())} spellings, {sum(n for (_, what), n in seen.items() if what == 'open')} of them answered with something open and {total} with something protected", problems)
        finally:
            server.terminate()
            server.wait()
            origin.shutdown()
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
