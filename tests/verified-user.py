#!/usr/bin/env python3
"""Who the application behind a proxy is told has logged in: the name agensio verified, and never one a visitor wrote.

An application such as Grafana takes its user from a request field, which `proxy = { request_headers = { "X-WEBAUTH-USER" =
"$remote_user" } }` writes (docs/configuration.md 12). `$remote_user` is the user of a `[[site.auth]]` rule who gave the
password, and nobody everywhere else: on a path a rule opens, on one no rule covers, and for a client skip_for lets in.
Before 0.1.0-alpha.176 the key forward_user of the password rule wrote the field, and took the visitor's own one out only
where that rule asked for the password: on every other path of the site a visitor named the user (the mistake of Caddy's
CVE-2026-30851).

Four sites before one application, each asked over HTTP/1.1, HTTP/2 and HTTP/3, without a password and with ada's, the
visitor's own field written in every way below: the application is given `ada` where the rule asked, and no such field else.
- all: a password for the site, /api open, /health open for that path alone, /own/ a location with a field of its own;
- part: a password for /admin alone;
- skip: a password for the site, skip_for this client;
- led: an open path whose rewrite rule leads to a protected one (asked, and named), and a protected one led to an open one.

usage: python3 tests/verified-user.py BINARY
Requires hyperframe, hpack (python3-h2), aioquic, and openssl. Exit 1 on any failure.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import itertools
from pathlib import Path
import sys
import tempfile

spec = importlib.util.spec_from_file_location("h2o", Path(__file__).resolve().parent / "h2o-flaws.py")
h2o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2o)  # its server, its applications and its clients

SITE = """[[site]]
server_name = ["%s.test"]
@COMMON@app = "proxy"
upstream = "http://@APP@"
proxy = { max_connections = 4, max_fails = 1000, request_headers = { "X-WEBAUTH-USER" = "$remote_user", "X-Said" = "<$remote_user>" } }
"""
RULE = '[[site.auth]]\npath = "%s"\nusers = "@ROOT@/users"\n'
OPEN = '[[site.auth]]\npath = "%s"\nopen = true\n'
SITES = (SITE % "all" + RULE % "/" + OPEN % "/api" + OPEN % "/health" + 'match = "exact"\n' + OPEN % "/own" +
         '[[site.location]]\npath = "/own/"\nupstream = "http://@APP@"\nproxy = { request_headers = { "X-Own" = "1" } }\n' +
         SITE % "part" + RULE % "/admin" +
         SITE % "skip" + RULE % "/" + 'skip_for = ["127.0.0.1"]\n' +
         SITE % "led" + RULE % "/in" +
         '[[site.rewrite]]\nfrom = "/open/"\nto = "/in/"\n[[site.rewrite]]\nfrom = "/in/out/"\nto = "/free/"\n')
LOGIN = ("Authorization", "Basic " + base64.b64encode(b"ada:secret").decode())
CLAIMS = {  # how a visitor writes the field
    "nothing": (),
    "the field": (("X-WEBAUTH-USER", "root"),),
    "the field twice, in small letters": (("x-webauth-user", "root"), ("X-Webauth-User", "admin")),
    "names an application may read as it": (("X_WEBAUTH_USER", "root"), ("X.WEBAUTH.USER", "root"), ("X-WEBAUTH_USER", "root")),
    "the field, empty": (("X-WEBAUTH-USER", ""),),
    "the variable": (("X-WEBAUTH-USER", "$remote_user"),),
}
PATHS = (  # site, path, the answer and the user told: without a password, and with ada's
    ("all", "/x", (401, None), (200, b"ada")),
    ("all", "/api/x", (200, None), (200, None)),
    ("all", "/health", (200, None), (200, None)),
    ("all", "/health/x", (401, None), (200, b"ada")),
    ("all", "/own/x", (200, None), (200, None)),
    ("part", "/admin/x", (401, None), (200, b"ada")),
    ("part", "/other", (200, None), (200, None)),
    ("skip", "/x", (200, None), (200, None)),
    ("led", "/open/x", (401, None), (200, b"ada")),
    ("led", "/in/out/x", (401, None), (200, b"ada")),
    ("led", "/free/x", (200, None), (200, None)),
)


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    wrong, number = [], itertools.count()
    with tempfile.TemporaryDirectory(prefix="agensio-verified-user-") as directory:
        srv = h2o.Server(sys.argv[1], directory, more=SITES)

        def asks(part):
            (site, path, without, with_login), ask = part
            for how, claim in CLAIMS.items():
                # Over HTTP/1.1 also as a field of the connection, which names what a proxy takes out (RFC 9110 7.6.1).
                for listed in ((), (("Connection", "X-WEBAUTH-USER"),)) if ask is h2o.h1 else ((),):
                    for login, want in (((), without), ((LOGIN,), with_login)):
                        mark = f"n={next(number)}."
                        status = ask(srv, "GET", f"{path}?{mark}", (*login, *claim, *listed), host=f"{site}.test", **({} if ask is h2o.h1 else {"keep": True}))
                        given = [fields for target, fields in list(srv.app.asked) if target.endswith(mark)]
                        told = {n: v for fields in given for n, v in fields.items() if n.replace(b"_", b"-").replace(b".", b"-") == b"x-webauth-user"}
                        said = [fields.get(b"x-said") for fields in given]
                        if (status, told) != (want[0], {b"x-webauth-user": want[1]} if want[1] else {}) or said != ([b"<%s>" % (want[1] or b"")] if want[0] == 200 else []):
                            wrong.append(f"{ask.__name__} {site}.test{path} {'as ada' if login else 'without a password'}, the visitor writes {how}"
                                         f"{', listed in Connection' if listed else ''}: {status}, the application is told {told}, {said}; wanted {want}")

        with ThreadPoolExecutor(12) as pool:
            list(pool.map(asks, itertools.product(PATHS, (h2o.h1, h2o.h2, h2o.h3))))
        if fail := srv.well():
            wrong.append(fail)
        if fail := srv.stop():
            wrong.append(fail)
    for line in wrong[:12]:
        print("FAIL ", line)
    asked = next(number)
    print(f"{asked} requests, {len(wrong)} wrong" if wrong else f"ok    {asked} requests: the application is told the verified user, and none else")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
