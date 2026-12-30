#!/usr/bin/env python3
"""The control socket asked for one thing under each spelling of its name (docs/approvals.md): what waits for a person's code
waits however the site is named.

- set-aside: a managed site with a refused folder, an address rule, a password rule and a rewrite rule, whose certificate was
  away at a start, so its file is set aside (docs/configuration.md 12c). Changes that take a protection out, under the site's domain, its alias
  and both in capitals, wait for a code while the site is served and while it is set aside. Before 0.1.0-alpha.176 the gate
  found the present settings of a site set aside by its domain as written alone, and site_update by its alias and in any
  capitals too: the change ran at once. The mistake is the one of Caddy's GHSA-gx7w-56w6-g48x (docs/known-vulnerabilities.md).
  The site's own rules sent again change nothing and wait for nobody, and an approved change runs under the alias.

usage: python3 tests/control-spellings.py BINARY
Requires curl and openssl. Exit 1 on any failed row.
"""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from ports import free_port

HERE = Path(__file__).resolve().parent


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("control", timeout=30)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


class Server:
    def __init__(self, binary, root):
        self.binary, self.root, self.port, self.plain = binary, root, free_port(), free_port()
        self.www = root / "www" / "a.test" / "web"
        for folder in ("private", "office", "members", "sites.d"):
            ((root if folder == "sites.d" else self.www) / folder).mkdir(parents=True)
        for page in ("index.html", "private/x.html", "office/x.html", "members/x.html"):
            (self.www / page).write_text(f"{page}\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=a.test", "-addext",
                        "subjectAltName=DNS:a.test,DNS:www.a.test", "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, capture_output=True)
        (root / "agensio.toml").write_text(
            f'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\npid_file = "{root}/agensio.pid"\nstate_dir = "{root}/state"\n[log]\naccess = "off"\n'
            f'[control]\nsocket = "{root}/c.sock"\naudit = "{root}/audit.log"\nsites_root = "{root}/www"\n'
            f'[[site]]\nserver_name = ["other.test"]\nlisten = ["127.0.0.1:{free_port()}"]\nroot = "{self.www}"\n')
        self.start()
        subprocess.run([binary, "approver-add", "tester", "-c", root / "agensio.toml"], check=True, capture_output=True)

    def start(self):
        (self.root / "c.sock").unlink(missing_ok=True)
        self.log = (self.root / "server.out").open("a")
        self.process = subprocess.Popen([self.binary, "-c", self.root / "agensio.toml"], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.monotonic() + 15
        while not (self.root / "agensio.pid").exists() or not (self.root / "c.sock").exists():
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
        c = Unix(self.root / "c.sock")
        c.request(method, path, None if body is None else json.dumps(body))
        r = c.getresponse()
        status, text = r.status, r.read().decode()
        c.close()
        return status, json.loads(text) if text.startswith("{") else text

    def approve(self, change):
        out = subprocess.run([sys.executable, HERE / "approve-code.py", "--raw", self.root / "c.sock", self.root / "agensio.toml", self.binary, change], capture_output=True, text=True).stdout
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


ROWS = {"set-aside": row_set_aside}


def main():
    failed = 0
    for name, what in ROWS.items():
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="agensio-spellings-") as directory:
            srv = Server(os.path.abspath(sys.argv[1]), Path(directory))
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
