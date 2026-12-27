#!/usr/bin/env python3
"""HTTP Garden's comparison with one server in view: which requests does it take for something else than every
other server does? Requests of a few shapes, changed at random by HTTP Garden's own mutations (from a fixed
seed, so a run can be repeated), are sent to all of them; each answers with the request its application was
given (server.sh, index.php), or refuses.

usage (inside agensio-outside:http-garden, by run.sh): garden.py TARGET COUNT PART NAME=ADDRESS:PORT...
PART is a number added to the seed: run.sh runs four at once, each with requests of its own. Port 443 is TLS.
Prints the requests TARGET alone read differently from all the others, one line for each kind of difference.
"""
import collections
import contextlib
import io
from pathlib import Path
import random
import sys

target, count, part = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
services = [s.replace("=", ":").split(":") for s in sys.argv[4:]]
Path("/garden/external-services.yml").write_text("".join(
    f"{n}:\n  x-props:\n    role: origin\n    address: '{a}'\n    port: {p}\n    timeout: 0.2\n    requires-tls: {str(p == '443').lower()}\n" for n, a, p in services))
quirks = Path("/garden/quirks.yml")
if "agensio" in (n for n, _, _ in services):  # PHP is given CONTENT_LENGTH apart; repeated fields are joined (RFC 9110 5.3)
    quirks.write_text(quirks.read_text() + "agensio:\n  added-headers: ['content-length', 'content-type']\n"
                      "  joins-duplicate-headers: true\n  duplicate-header-joiner: ', '\n")
sys.path.insert(0, "/garden/tools")  # targets.py finds its files beside the first folder
with contextlib.redirect_stderr(io.StringIO()):
    from targets import ORIGIN_DICT
from diff import ErrorType, categorize_discrepancy
from fanout import fanout
from http1 import HTTPRequest
from mutations import mutate

SEEDS = [
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /x?y=1 HTTP/1.1\r\nHost: a.test:80\r\nTest: b, c\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello",
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n0\r\nTest: t\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\nGET /second HTTP/1.1\r\nHost: a\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    b"GET http://a/ HTTP/1.1\r\nHost: b\r\n\r\n",
]
OK = (ErrorType.OK, ErrorType.RESPONSE_DISCREPANCY)
servers = [ORIGIN_DICT[n] for n, _, _ in services]
me = [s.name for s in servers].index(target)


def shape(parsed):
    """What a server made of the bytes, in short: each request's method, address and body length, or the refusal."""
    return " + ".join(f"{r.method.decode('latin1')} {r.uri.decode('latin1')} body {len(r.body)}" if isinstance(r, HTTPRequest)
                      else r.code.decode("latin1") for r in parsed) or "nothing"


random.seed(20261227 + part)
alone, agree = collections.OrderedDict(), 0
for i in range(count):
    data = [SEEDS[i % len(SEEDS)]]
    for _ in range(random.randint(0, 3)):
        data = mutate(data)
    noise = io.StringIO()
    with contextlib.redirect_stderr(noise), contextlib.redirect_stdout(noise):
        parsed = fanout(data, servers)
        differs = [categorize_discrepancy(parsed[me], p, servers[me], s) not in OK for s, p in zip(servers, parsed) if s is not servers[me]]
    if not all(differs):
        agree += 1
        continue
    key = tuple(shape(p) for p in parsed)
    alone.setdefault(key, []).append(b"".join(data))
print(f"{count} requests to {', '.join(s.name for s in servers)}: {target} agrees with at least one other on {agree}, "
      f"stands alone on {count - agree} ({len(alone)} kinds)")
for key, payloads in list(alone.items())[:60]:
    print(f"\n{len(payloads)}x  {min(payloads, key=len)!r}")
    for s, k in zip(servers, key):
        print(f"    {s.name:13} {k}")
