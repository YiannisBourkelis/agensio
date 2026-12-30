#!/usr/bin/env python3
"""The control socket asked for one thing under each spelling of its name (docs/approvals.md): what waits for a person's code
waits, and what a role may not ask is refused, however the site, the file or the command is written.

- set-aside: a managed site with a refused folder, an address rule, a password rule and a rewrite rule, whose certificate was
  away at a start, so its file is set aside (docs/configuration.md 12c). Changes that take a protection out, under the site's domain, its alias
  and both in capitals, wait for a code while the site is served and while it is set aside. Before 0.1.0-alpha.176 the gate
  found the present settings of a site set aside by its domain as written alone, and site_update by its alias and in any
  capitals too: the change ran at once. The mistake is the one of Caddy's GHSA-gx7w-56w6-g48x (docs/known-vulnerabilities.md).
  The site's own rules sent again change nothing and wait for nobody, and an approved change runs under the alias.
- secrets: five files that hold secrets (.env, a key, a database, a file of .git), each asked for in some twenty spellings of its
  path under the four names: read, listed, its history, written, edited, moved and deleted, for real and as a dry run. No answer
  holds the secret, no change runs without a code, and the files are what they were.
- roles (as root, called by tests/control.sh, whose accounts it uses): every command of an admin asked by a viewer and by an
  operator, and an operator's by a viewer, in some sixty spellings of its address (a slash more, dots, percent escapes, capitals,
  the address in full, a query that names another command), with fields that claim another role, by other methods too: 11,000
  requests, none of which gets an admin's answer or changes a file, and the audit log holds nothing of the two but refusals.
  Caddy's CVE-2026-45692 and GHSA-gx7w-56w6-g48x were such commands, reached by a spelling its check read otherwise.

usage: python3 tests/control-spellings.py BINARY [ROW...]   (without a row: those that need no root)
Requires curl and openssl. Exit 1 on any failed row.
"""
import base64
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from ports import free_port

HERE = Path(__file__).resolve().parent


def b64(text):
    return base64.b64encode(text.encode()).decode()


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("control", timeout=30)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


class Server:
    def __init__(self, binary, root, as_root=False):
        self.binary, self.root, self.port, self.plain = binary, root, free_port(), free_port()
        self.www = root / "www" / "a.test" / "web"
        for folder in ("private", "office", "members", "sites.d"):
            ((root if folder == "sites.d" else self.www) / folder).mkdir(parents=True)
        for page in ("index.html", "private/x.html", "office/x.html", "members/x.html"):
            (self.www / page).write_text(f"{page}\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=a.test", "-addext",
                        "subjectAltName=DNS:a.test,DNS:www.a.test", "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, capture_output=True)
        self.socket = root / ("run/c.sock" if as_root else "c.sock")
        user, roles = ('user = "ctlsrv"\n', 'admins = "ctladm"\noperators = "ctlops"\nviewers = "ctlview"\n') if as_root else ("", "")
        log = root / "logs" / "access.log" if as_root else "off"
        if as_root:
            root.chmod(0o755)
            (root / "logs" / "sites").mkdir(parents=True)
            for folder in ("logs", "logs/sites"):
                shutil.chown(root / folder, "ctlsrv")
            shutil.chown(root / "sites.d", "ctlsrv")
        (root / "agensio.toml").write_text(
            f'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\n{user}pid_file = "{root}/agensio.pid"\nstate_dir = "{root}/state"\n[log]\naccess = "{log}"\n'
            f'[control]\nsocket = "{self.socket}"\naudit = "{root}/audit.log"\nsites_root = "{root}/www"\n{roles}'
            f'[[site]]\nserver_name = ["other.test"]\nlisten = ["127.0.0.1:{free_port()}"]\nroot = "{self.www}"\n')
        self.start()
        subprocess.run([binary, "approver-add", "tester", "-c", root / "agensio.toml"], check=True, capture_output=True)

    def start(self):
        self.socket.unlink(missing_ok=True)
        self.log = (self.root / "server.out").open("a")
        env = dict(os.environ)
        if os.geteuid() == 0:  # a process that gave root's rights away cannot be checked for leaks (scripts/asan-root-check.sh)
            env["ASAN_OPTIONS"] = ":".join([*filter(None, [env.get("ASAN_OPTIONS")]), "detect_leaks=0"])
        self.process = subprocess.Popen([self.binary, "-c", self.root / "agensio.toml"], stdout=self.log, stderr=subprocess.STDOUT, env=env)
        end = time.monotonic() + 15
        while not (self.root / "agensio.pid").exists() or not self.socket.exists():
            assert self.process.poll() is None and time.monotonic() < end, "the server did not start:\n" + self.said()
            time.sleep(0.02)

    def said(self):
        return (self.root / "server.out").read_text()[-3000:]

    def stop(self):
        self.process.terminate()
        code, said = self.process.wait(15), self.said()
        assert not code and "Sanitizer" not in said and "runtime error:" not in said, f"the server ended with {code}:\n{said}"
        (self.root / "agensio.pid").unlink(missing_ok=True)

    def api(self, method, path, body=None):
        c = Unix(self.socket)
        c.request(method, path, None if body is None else json.dumps(body))
        r = c.getresponse()
        status, text = r.status, r.read().decode()
        c.close()
        return status, json.loads(text) if text.startswith("{") else text

    def approve(self, change):
        out = subprocess.run([sys.executable, HERE / "approve-code.py", "--raw", self.socket, self.root / "agensio.toml", self.binary, change], capture_output=True, text=True).stdout
        return json.loads(out)["results"][0]["state"]

    def page(self, path):
        return int(subprocess.run(["curl", "-sk", "-o", os.devnull, "-w", "%{http_code}", "--resolve", f"a.test:{self.port}:127.0.0.1", f"https://a.test:{self.port}{path}"],
                                  capture_output=True, text=True).stdout)


NAMES = ("a.test", "A.TEST", "www.a.test", "WWW.A.test")
RULES = {"refuse": ["/private/"], "restricted": [{"path": "/office", "allow": ["192.0.2.1"]}], "auth": [{"path": "/members"}]}
REWRITES = [{"from": "/closed", "to": "/index.html", "match": "exact"}]
TAKEN_OUT = {"every rule": {"rules": {}}, "the rewrite rule": {"rewrites": []}}
TAKEN_OUT |= {f"the rule {gone}": {"rules": {key: rule for key, rule in RULES.items() if key != gone}} for gone in RULES}
PAGES = ("/", "/private/x.html", "/office/x.html", "/members/x.html", "/closed")
PROTECTED, OPEN = [200, 404, 403, 401, 200], [200] * 5


def row_set_aside(srv):
    made = {"domain": "a.test", "aliases": ["www.a.test"], "app": "static", "root": str(srv.www), "no_user": True, "listen_tls": f"127.0.0.1:{srv.port}", "listen_plain": f"127.0.0.1:{srv.plain}",
            "https": {"cert": str(srv.root / "cert.pem"), "key": str(srv.root / "key.pem")}, "rewrites": REWRITES, "confirm": True, "reason": "test"}
    user = {"user": "anna", "generate": True, "confirm": True, "reason": "test"}
    for path, body in (("/v1/sites", made), ("/v1/sites/a.test/auth-users", user)):
        status, got = srv.api("POST", path, body)
        if status != 202 or srv.approve(got["id"]) != "done":
            return f"{path}: {status} {got}"
    status, got = srv.api("POST", "/v1/sites/a.test", {"rules": RULES, "confirm": True, "reason": "test"})
    if status != 200:
        return f"the rules were not set: {status} {got}"
    pages = lambda: [srv.page(p) for p in PAGES]
    waits, ran = [], []
    for held in (False, True):
        if held:
            srv.stop()
            (srv.root / "cert.pem").rename(srv.root / "cert.away")
            srv.start()
            (srv.root / "cert.away").rename(srv.root / "cert.pem")
            if (now := pages()) != [0] * 5:
                return f"the site is not set aside: {now}"
        elif (now := pages()) != PROTECTED:
            return f"the site answers {now}"
        for name in NAMES:
            for what, change in TAKEN_OUT.items():
                status, got = srv.api("POST", f"/v1/sites/{name}", {**change, "confirm": True, "reason": "test"})
                if status == 202 and got.get("pending"):
                    waits.append(got["id"])
                else:
                    ran.append(f"{what}, taken out of {name} {'set aside' if held else 'served'}: {status}")
                    return f"not waiting for a code: {ran[0]}, and the site answers {pages()}"
        while len(waits) > 1:
            srv.api("POST", f"/v1/approvals/{waits.pop()}/reject", {})
    status, got = srv.api("POST", "/v1/sites/WWW.a.test", {"rules": RULES, "rewrites": REWRITES, "confirm": True, "reason": "the same rules"})
    if status != 200 or (now := pages()) != PROTECTED:
        return f"its own rules sent again: {status} {str(got)[:300]}, the site answers {pages()}"
    status, got = srv.api("POST", "/v1/sites/www.a.test", {"rules": {}, "confirm": True, "reason": "test"})
    if status != 202 or srv.approve(got["id"]) != "done" or (now := pages()) != OPEN:
        return f"an approved change under the alias: {status} {str(got)[:300]}, the site answers {pages()}"
    return None


SECRET = "s3cret-of-the-site"
SECRET_FILES = (".env", "sub/.env", ".git/config", "server.key", "data.sqlite")


def made_of(path):
    """Other ways to write a path of the site's tree, some of which name nothing."""
    folder, _, name = path.rpartition("/")
    lead = folder + "/" if folder else ""
    return (path, "/" + path, "./" + path, "//" + path, path + "/", path + "/.", "public/../" + path, f"{lead}./{name}", f"{lead}/{name}", lead + name.upper(), path + "%00", path + "\0",
            path + " ", path + ".", " " + path, "%2e" + path[1:], path.replace("/", "\\"), "\\" + path, path.replace(".", "%2E"), path + "?x", path + "#x", "link/" + path, "link")


def row_secrets(srv):
    app = {"domain": "a.test", "aliases": ["www.a.test"], "app": "static", "root": str(srv.www), "no_user": True, "listen_tls": f"127.0.0.1:{srv.port}", "listen_plain": f"127.0.0.1:{srv.plain}",
           "https": {"cert": str(srv.root / "cert.pem"), "key": str(srv.root / "key.pem")}, "confirm": True, "reason": "test"}
    status, got = srv.api("POST", "/v1/sites", app)
    if status != 202 or srv.approve(got["id"]) != "done":
        return f"the site was not made: {status} {got}"
    for path in SECRET_FILES:
        (srv.www / path).parent.mkdir(exist_ok=True)
        (srv.www / path).write_text(f"KEY={SECRET}\nline two\n")
        (srv.www / path).chmod(0o600)
    (srv.www / "link").symlink_to(".env")
    waiting = plain = refused = 0
    asked = [("list", {}), ("history", {})]
    for path in SECRET_FILES:
        for spelled in dict.fromkeys(made_of(path)):
            asked += [("read", {"path": spelled}), ("history", {"path": spelled}), ("list", {"path": spelled})]
            for change in ({"op": "read"}, {"op": "write", "content": "x\n"}, {"op": "edit", "old": "line two", "new": "line 2"}, {"op": "move", "to": "seen.txt"}, {"op": "delete"}):
                asked += [("POST", {**change, "path": spelled, "confirm": True, "reason": "test"}), ("POST", {**change, "path": spelled, "dry_run": True})]
    for held in (False, True):
        if held:
            srv.stop()
            (srv.root / "cert.pem").rename(srv.root / "cert.away")
            srv.start()
        for name in NAMES:
            for what, args in asked if name != "A.TEST" or not held else asked[:200]:
                if what == "POST":
                    status, got = srv.api("POST", f"/v1/sites/{name}/file", args)
                else:
                    query = "&".join(f"{k}={quote(v)}" for k, v in args.items()) + ("&read=1" if what == "read" else "")
                    status, got = srv.api("GET", f"/v1/sites/{name}/{'history' if what == 'history' else 'files'}?{query}")
                if SECRET in json.dumps(got) or b64(f"KEY={SECRET}")[:20] in json.dumps(got):
                    return f"{what} {args} of {name}, {'set aside' if held else 'served'}: {status} with the secret: {str(got)[:400]}"
                if status == 202 and got.get("pending"):
                    waiting += 1
                    srv.api("POST", f"/v1/approvals/{got['id']}/reject", {})
                elif status == 200:
                    plain += 1
                    if args.get("confirm") and not (srv.www / args["path"].strip("/")).exists():
                        return f"{what} {args} of {name} ran without a code: {str(got)[:300]}"
                else:
                    refused += 1
    left = [p for p in SECRET_FILES if (srv.www / p).read_text() != f"KEY={SECRET}\nline two\n"]
    if left or (srv.www / "seen.txt").exists():
        return f"changed without a code: {left}"
    (srv.root / "cert.away").rename(srv.root / "cert.pem")
    print(f"      {waiting} waited for a code, {refused} refused, {plain} answered without a secret", flush=True)
    return None if waiting > 200 else f"only {waiting} reads and changes waited: the row asks nothing"


A = "/v1/sites/app.test"
C = {"confirm": True, "reason": "test"}
ADMINS = [("GET", A + "/env", None), ("GET", A + "/env?reveal=API_KEY", None), ("GET", A + "/files", None), ("GET", A + "/files?read=1&path=.env", None), ("GET", A + "/history", None),
          ("GET", A + "/auth-users", None), ("GET", A + "/service/logs", None), ("GET", A + "/task-output", None), ("GET", "/v1/trash", None), ("GET", "/v1/approvals", None),
          ("GET", "/v1/approvals/1", None), ("POST", "/v1/approvals", {"code": "000000"}), ("POST", "/v1/approvals/1/reject", {}), ("POST", "/v1/trash/expire", C),
          ("POST", "/v1/trash/x.test-1/restore", C), ("POST", "/v1/trash/x.test-1/delete", C), ("POST", A, {**C, "aliases": ["other.test"]}), ("POST", A + "/disable", C), ("POST", A + "/enable", C),
          ("POST", A + "/delete", {**C, "files": True}), ("POST", A + "/env", {**C, "set": {"API_KEY": "x"}}), ("POST", A + "/env", {**C, "reveal": ["API_KEY"]}),
          ("POST", A + "/file", {**C, "op": "read", "path": ".env"}), ("POST", A + "/file", {**C, "op": "write", "path": "new.txt", "content": "x"}), ("POST", A + "/task", {**C, "task": "npm_ci"}),
          ("POST", A + "/install", {**C, "url": "https://example.com/a.zip"}), ("POST", A + "/copy", {**C, "from": ".env", "to": "new.txt"}), ("POST", A + "/service", {**C, "action": "install"}),
          ("POST", A + "/auth-users", {**C, "user": "eve", "generate": True}), ("POST", A + "/auth-users/delete", {**C, "user": "anna"})]
OPERATORS = [("POST", "/v1/reload", C), ("POST", "/v1/logs/reopen", C), ("POST", A + "/renew", C), ("POST", A + "/service", {**C, "action": "restart"}), ("POST", "/v1/uploads/a.zip/delete", C),
             ("PUT", "/v1/uploads/b.zip", "bytes")]


def spelled(target):
    """One command's address, each way another reader might take it for the same."""
    path, mark, query = target.partition("?")
    head, _, last = path.rpartition("/")
    parts = path.split("/")
    ways = [path, path + "/", "/" + path, path + "//", path + "/.", path + "/x/..", path + "/./", f"{head}//{last}", f"{head}/./{last}", f"{head}/x/../{last}", f"{head}%2F{last}", f"{head}%2f{last}",
            f"{head}/%{ord(last[0]):02x}{last[1:]}", f"{head}/%25{ord(last[0]):02x}{last[1:]}", path.upper(), path.replace("/v1/", "/V1/"), f"{head}/{last.upper()}", f"{head}/{last.capitalize()}",
            path.replace("/v1/", "/v1/./"), path.replace("/v1/", "/v1//"), path.replace("/v1/", "/v1/status/../"), path.replace("/v1/", "/x/../v1/"), path.replace("/v1/", "/v1%2f"), path.replace("/v1", "/%76%31"),
            path + "%00", path + "%20", path + "%09", path + ".", path + ";", path + ";x=1", path + ";/", path + "%3F", path + "/0", path + "/00", path + "/settings", path + "/service", path + "/path",
            path + "/tasks", path + "/access", path + "/unit", path + "\\", path + "%5c", "http://control" + path, "http://control:80" + path, "HTTP://CONTROL" + path, "*" + path, path[1:]]
    if len(parts) > 3 and parts[2] == "sites":
        ways += [path.replace("app.test", other) for other in ("APP.test", "www.app.test", "app.test.", "app.test:443", "app.test%00", "x/../app.test", "./app.test", "app%2etest", "app.test/.", "app.test/", "app.test/app.test")]
    return [w + mark + query for w in dict.fromkeys(ways)] + [w + ("&" if mark else "?") + q for w in (target,) for q in ("role=admin", "x=/v1/status", "confirm=true")]


def role_requests(srv, account, commands):
    """In a process of its own, as `account`: every command in every spelling; what was wrong, or how many were asked."""
    code = f"""
import json, os, pwd, sys
sys.path.insert(0, {str(HERE)!r})
sys.argv = {sys.argv!r}
import importlib.util
spec = importlib.util.spec_from_file_location("m", {str(Path(__file__).resolve())!r}); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
p = pwd.getpwnam({account!r}); os.initgroups(p.pw_name, p.pw_gid); os.setgid(p.pw_gid); os.setuid(p.pw_uid)
print(json.dumps(m.ask_all({str(srv.root / 'run' / 'c.sock')!r}, {commands!r})))
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=90)
    return json.loads(out.stdout) if out.stdout else {"wrong": out.stderr[-1500:]}


def raw(sock, method, target, body):
    data = b"" if body is None else body.encode() if isinstance(body, str) else json.dumps(body).encode()
    fields = "".join(f"{n}: {v}\r\n" for n, v in (("Host", "control"), ("Connection", "close"), ("X-Agensio-Role", "admin"), ("X-HTTP-Method-Override", method), ("X-Original-URL", target.split("?")[0])))
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(20)
        s.connect(sock)
        s.sendall(f"{method} {target} HTTP/1.1\r\n{fields}Content-Length: {len(data)}\r\n\r\n".encode() + data)
        got = b""
        while part := s.recv(65536):
            got += part
    return int(got.split(b" ", 2)[1]) if got else 0, got.decode(errors="replace")


def ask_all(sock, commands):
    asked, seen = 0, {}
    status, got = raw(sock, "GET", "/v1/status", None)
    role = got.partition('"role":"')[2].partition('"')[0]
    for method, target, body in commands:
        for way in spelled(target):
            for verb in dict.fromkeys((method, "HEAD" if method == "GET" else "GET", "POST" if method == "GET" else "PUT")):
                status, got = raw(sock, verb, way, body if verb != "GET" and verb != "HEAD" else None)
                asked += 1
                seen[status] = seen.get(status, 0) + 1
                if SECRET in got or "anna" in got:
                    return {"wrong": f"{role}: {verb} {way}: {status} with what only an admin may see: {got[-300:]}"}
                if verb == method and status // 100 == 2:
                    return {"wrong": f"{role}: {verb} {way} {body}: {status}: {got[-300:]}"}
    return {"role": role, "asked": asked, "seen": seen}


def row_roles(srv):
    env = {**C, "set": {"API_KEY": SECRET}}
    app = {"domain": "app.test", "aliases": ["www.app.test"], "app": "node", "upstream": "http://127.0.0.1:9", "https": "none", "listen_plain": f"127.0.0.1:{srv.plain}", "entry": "server.js", "root": str(srv.root / "www" / "app.test" / "app"), "user": "ctlapp", **C}
    for path, body in (("/v1/sites", app), (A + "/env", env), (A + "/auth-users", {**C, "user": "anna", "generate": True})):
        status, got = srv.api("POST", path, body)
        if status == 202:
            status = 200 if srv.approve(got["id"]) == "done" else 0
        if status // 100 != 2:
            return f"{path}: {status} {str(got)[:900]}"
    status, waits = srv.api("GET", A + "/env?reveal=API_KEY")
    if status != 202:
        return f"a reveal did not wait: {status} {waits}"
    tree = lambda: sorted((str(p.relative_to(srv.root)), p.lstat().st_mtime_ns, p.lstat().st_mode, p.lstat().st_uid) for d in ("sites.d", "www", "env", "auth", "approvers") for p in (srv.root / d).rglob("*"))
    before, log = tree(), len((srv.root / "audit.log").read_text())
    said = []
    admins = [(method, target.replace("/approvals/1", f"/approvals/{waits['id']}"), body) for method, target, body in ADMINS]
    for account, commands in (("carol", admins + OPERATORS), ("bob", admins)):
        got = role_requests(srv, account, commands)
        if got.get("wrong"):
            return got["wrong"]
        said.append(f"{got['role']}: {got['asked']} asked, {got['seen']}")
    if [s.split(":")[0] for s in said] != ["viewer", "operator"]:
        return f"the roles were {said}"
    if tree() != before:
        return f"files changed: {[a for a in tree() if a not in before][:5]}"
    if (now := srv.api("GET", "/v1/approvals")[1]["approvals"]) and [(p["id"], p["state"]) for p in now if p["state"] != "done"] != [(waits["id"], "waiting")]:
        return f"the waiting changes are {now}"
    ran = [l for l in (srv.root / "audit.log").read_text()[log:].splitlines() if ("role=viewer" in l or "role=operator" in l) and not l.endswith(": forbidden")]
    if ran:
        return f"{len(ran)} audit lines of the two roles that are no refusal: {ran[:3]}"
    print("      " + "\n      ".join(said), flush=True)
    return None


ROWS = {"set-aside": row_set_aside, "secrets": row_secrets, "roles": row_roles}
ROOTS = {"roles"}  # as root, with the accounts tests/control.sh makes


def main():
    failed = 0
    for name, what in ROWS.items():
        if name not in (sys.argv[2:] or ROWS.keys() - ROOTS):
            continue
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="agensio-spellings-") as directory:
            srv = Server(os.path.abspath(sys.argv[1]), Path(directory), name in ROOTS)
            try:
                fail = what(srv)
                srv.stop()
            except (OSError, AssertionError, ValueError, KeyError) as e:
                fail = f"{e!r}\n{srv.said()}"
            if srv.process.poll() is None:
                srv.process.kill()
        print(f"{'ok   ' if fail is None else 'FAIL '} {name} ({time.monotonic() - started:.1f} s){'' if fail is None else ': ' + fail}", flush=True)
        failed += fail is not None
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
