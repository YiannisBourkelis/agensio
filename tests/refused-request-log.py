#!/usr/bin/env python3
"""The access-log line of a request refused before it was routed: the right client, the right site's log.

A request can be refused for its head alone: 400 a request line that does not parse, 431 too many
fields, 413 a body announced over the limit. Its line has the address of the connection's peer, and
where the head could be read and the peer is a trusted proxy, the client that proxy names.

Rows, each over HTTP/1.1, HTTP/2 (h2c) and HTTP/3 when aioquic is installed:
- first: the connection's first request is refused with 431. Until 0.1.0-alpha.172 HTTP/2 had not asked
  the socket for the peer yet and logged "-".
- too-large: behind a trusted proxy, a body announced over max_body_size. The head is whole, so the line has
  the client it names (nginx's does, its realip step runs before the size is judged); until 0.1.0-alpha.172 it
  had the peer, or the client of the request before.
- too-large-own-list: the same on a site whose own trusted_proxies leaves that proxy out: the peer's line.
- after-forwarded: behind a trusted proxy, a request of the client 203.0.113.77 is answered, then one is
  refused on the same connection. Until 0.1.0-alpha.172 the second line had the first one's client, a
  visitor who never sent it (HTTP/2 and HTTP/3: with its first byte overwritten).
- own-site: requests to a site with a log of its own have their line there, with the method, the path and the host as
  over HTTP/1.1, and none anywhere for a path that site keeps out of its log. A content-length that is no number and
  a field name with a space (400; HTTP/2 and HTTP/3 reset the stream), and too many fields (431). Until
  0.1.0-alpha.172 all of them went to the log of the listener's default site, and HTTP/2 wrote no line for a 400.
  Until 0.1.0-alpha.173 the last two still did over HTTP/2 and HTTP/3, as `-:443 ... "-" 400`.
- own-fields (HTTP/3): a head over max_header_size once decoded (431), whose answer is acknowledged only after another
  request: its line is in the named site's log with its own User-Agent. Until 0.1.0-alpha.173 it was in the default
  site's, and its User-Agent was read from the buffer the next request had been decoded into.
- error-log: behind a trusted proxy, the error log's line for a refused body and for an unknown method names the
  visitor the access log names, the proxy on a site that does not trust it, and no one for a path the site keeps out
  of its logs. Until 0.1.0-alpha.173 it named the proxy.
- reason: the error log says why a request got its 400, over HTTP/1.1 for a head that does not parse and over each
  protocol for one the routing refuses (no Host, an address that leaves the root), with the visitor as above. Before
  0.1.0-alpha.174 HTTP/1.1 said "request line did not parse" whatever was wrong, with the address also for a path the
  site keeps out of its logs, and the routing's had no line.

Run inside the Linux devbox: python3 tests/refused-request-log.py BINARY
"""
import os
import re
import socket
import ssl
import subprocess
import sys
import time

import h2.config
import h2.connection
import h2.events

try:
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic import events as qe
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    HAVE_H3 = True
except ImportError:
    HAVE_H3 = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.path.join(ROOT, "bench", "tmp", "refused-log")
PLAIN_PORT, TLS_PORT = 18493, 18494
OWN_LIST = 10  # added to a port: the site there trusts another proxy than this script
CLIENT = b"203.0.113.77"
OTHER = b"203.0.113.88"
FORWARDED = [(b"x-forwarded-for", CLIENT)]
TOO_LARGE = [(b"x-forwarded-for", OTHER), (b"content-length", b"50000000")]  # the body itself is never sent
MANY = [(b"x-f%d" % i, b"1") for i in range(130)]  # over the 100 fields a request may have: 431
HUGE = [(b"x-f%d" % i, b"1") for i in range(440)]  # over max_header_size decoded (32 bytes a field, RFC 9114 4.2.2), 4 KB on the wire
REFUSED = [("content-length", [(b"content-length", b"abc")], "400"), ("bad-name", [(b"x bad", b"1")], "400"), ("many", MANY, "431")]


class H1:
    def __init__(self, own):
        self.s = socket.create_connection(("127.0.0.1", PLAIN_PORT + own))
        self.s.settimeout(3)

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt", method=b"GET", body=b""):
        if body:
            fields = fields + [(b"transfer-encoding", b"chunked")]
        self.s.sendall(method + b" " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in fields) + b"\r\n" + (b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n" if body else b""))
        d = b""
        while b"\r\n\r\n" not in d:
            more = self.s.recv(65536)
            if not more:
                break
            d += more
        time.sleep(0.05)
        return d.split(b" ")[1].decode() if d else "closed"


class H2:
    def __init__(self, own):
        self.s = socket.create_connection(("127.0.0.1", PLAIN_PORT + own))
        self.s.settimeout(3)
        self.c = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=True, header_encoding=None, validate_outbound_headers=False, normalize_outbound_headers=False))
        self.c.initiate_connection()

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt", method=b"GET", body=b""):
        sid = self.c.get_next_available_stream_id()
        self.c.send_headers(sid, [(b":method", method), (b":scheme", b"http"), (b":path", path), (b":authority", host)] + fields, end_stream=ended)
        for i in range(0, len(body), 16384):
            self.c.send_data(sid, body[i:i + 16384], end_stream=i + 16384 >= len(body))
        self.s.sendall(self.c.data_to_send())
        status = "no answer"
        while True:
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                return status
            if not d:
                return "closed"
            whole = False
            for ev in self.c.receive_data(d):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = dict(ev.headers)[b":status"].decode()
                if isinstance(ev, h2.events.StreamReset):
                    return "reset" if status == "no answer" else status  # NO_ERROR behind a 413: the body is not wanted
                whole |= isinstance(ev, h2.events.StreamEnded)
            self.s.sendall(self.c.data_to_send())
            if whole:
                return status


class H3:
    def __init__(self, own):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="localhost")
        self.quic = QuicConnection(configuration=cfg)
        self.h3 = H3Connection(self.quic)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.quic.connect(("127.0.0.1", TLS_PORT + own), time.monotonic())

    def send(self, fields, ended=True, host=b"localhost", path=b"/f.txt", method=b"GET", body=b""):
        """The request alone: the answer is neither read nor acknowledged before the next get()."""
        sid = self.quic.get_next_available_stream_id()
        self.h3.send_headers(sid, [(b":method", method), (b":scheme", b"https"), (b":path", path), (b":authority", host)] + fields, end_stream=ended)
        if body:
            self.h3.send_data(sid, body, end_stream=True)
        for data, addr in self.quic.datagrams_to_send(time.monotonic()):
            self.sock.sendto(data, addr)
        return sid

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt", method=b"GET", body=b""):
        sid = self.send(fields, ended, host, path, method, body)
        status, end = "no answer", time.monotonic() + 5
        while time.monotonic() < end:
            for data, addr in self.quic.datagrams_to_send(time.monotonic()):
                self.sock.sendto(data, addr)
            try:
                data, addr = self.sock.recvfrom(65536)
                self.quic.receive_datagram(data, addr, time.monotonic())
            except socket.timeout:
                t = self.quic.get_timer()
                if t is not None and time.monotonic() >= t:
                    self.quic.handle_timer(time.monotonic())
            whole = False
            while (ev := self.quic.next_event()) is not None:
                if isinstance(ev, qe.ConnectionTerminated):
                    return "connection closed 0x%x" % ev.error_code
                if isinstance(ev, qe.StreamReset) and ev.stream_id == sid:
                    status, whole = "reset", True
                for h in self.h3.handle_event(ev):
                    if getattr(h, "stream_id", None) != sid:
                        continue
                    if isinstance(h, HeadersReceived):
                        status = dict(h.headers)[b":status"].decode()
                    whole |= h.stream_ended
            if whole:  # answered: a moment more, so the acknowledgements go out (the line is written once they are in)
                end = min(end, time.monotonic() + 0.2)
        return status


def lines(log="access.log"):
    with open(os.path.join(TMP, log), "rb") as f:
        return f.read().splitlines()


def logged(before, log="access.log"):
    """(address, status) of each line written since."""
    time.sleep(1.3)  # the log's buffer is written once a second
    out = []
    for line in lines(log)[before:]:
        m = re.match(rb"\S+:\d+ (.*?) - \S+ \[[^\]]*\] \".*?\" (\d+) ", line)
        out.append((m.group(1), m.group(2).decode()) if m else (line, "?"))
    return out


def row(name, proto, requests, want, own=0):
    before = len(lines())
    c = proto(own)
    got = [c.get(fields, fields is not TOO_LARGE) for fields in requests]
    seen = logged(before)
    problems = []
    if got != [status for _, status in want]:
        problems.append("answers %s, expected %s" % (got, [status for _, status in want]))
    if seen != want:
        problems.append("the access log has %s, expected %s" % (seen, want))
    print("%-4s %s %s" % ("ok" if not problems else "FAIL", proto.__name__.lower(), name + (": " + "; ".join(problems) if problems else "")))
    return not problems


def own_site(proto):
    """The third site's own log, one.log, and the paths below /private/ it leaves out."""
    everyone, own = len(lines()), len(lines("one.log"))
    got = [proto(0).get(fields, host=b"one.test", path=path) for _, fields, _ in REFUSED for path in (b"/open", b"/private/x")]
    logged(own, "one.log")
    problems = []
    want = [status if proto is H1 or status == "431" else "reset" for _, _, status in REFUSED for _ in range(2)]
    if got != want:
        problems.append("answers %s, expected %s" % (got, want))
    port, version = (TLS_PORT, "HTTP/3.0") if proto is H3 else (PLAIN_PORT, "HTTP/2.0" if proto is H2 else "HTTP/1.1")
    want = ['one.test:%d 127.0.0.1 "GET /open %s" %s' % (port, version, status) for _, _, status in REFUSED]
    seen = [re.sub(r' - \S+ \[[^\]]*\]|(" \d+) .*', r"\1", line.decode()) for line in lines("one.log")[own:]]
    if seen != want:
        problems.append("its own log has %s, expected %s" % (seen, want))
    if elsewhere := lines()[everyone:]:
        problems.append("the default site's has %s" % elsewhere)
    print("%-4s %s own-site%s" % ("ok" if not problems else "FAIL", proto.__name__.lower(), ": " + "; ".join(problems) if problems else ""))
    return not problems


def error_log(proto):
    """The visitor in the error log: a body refused by its length, one that passed the limit as it came, and a method nobody knows."""
    before = len(lines("error.log"))
    for own, host, path in ((0, b"localhost", b"/f.txt"), (OWN_LIST, b"localhost", b"/f.txt"), (0, b"one.test", b"/private/x")):
        proto(own).get(TOO_LARGE, False, host, path)
        proto(own).get([(b"x-forwarded-for", OTHER)], True, host, path, b"BREW")
    proto(0).get([(b"x-forwarded-for", OTHER)], False, b"localhost", b"/app/upload", b"POST", b"x" * 30000)
    time.sleep(1.3)  # its access-log lines are written before the next row counts them
    # Over HTTP/3 one.test is not the certificate's: 421 comes before the method is looked at, so that line is not written.
    want = ["203.0.113.88", "203.0.113.88", "127.0.0.1", "127.0.0.1", "-"] + ([] if proto is H3 else ["-"]) + ["203.0.113.88"]
    text = [line.decode() for line in lines("error.log")[before:]]
    seen = [m.group(1) for line in text if (m := re.search(r"(?:a request body of .* KB|a request body of 47\.7 MB|unrecognised method 'BREW' for \S+) from (\S+) (?:refused with 413|\(405\))", line))]
    print("%-4s %s error-log%s" % ("ok" if seen == want else "FAIL", proto.__name__.lower(), "" if seen == want else ": it names %s, expected %s" % (seen, want)))
    return seen == want


def reason(proto):
    before = len(lines("error.log"))
    want = []
    if proto is H1:
        for head, line in (
                (b"GET /x HTTP/1.1\r\nHost: one.test:@evil.test\r\n", "127.0.0.1 refused with 400, the Host is not a host and a port: GET /x HTTP/1.1"),
                (b"GET /open HTTP/1.1\r\nHost: one.test\r\nx bad: 1\r\n", "127.0.0.1 refused with 400, a character that a header field's name cannot have: GET /open HTTP/1.1"),
                (b"GET /private/x HTTP/1.1\r\nHost: one.test\r\nx bad: 1\r\n", "- refused with 400, a character that a header field's name cannot have: GET /private/x HTTP/1.1"),
                (b"GET /a\\b HTTP/1.1\r\nHost: one.test\r\n", "127.0.0.1 refused with 400, a control character, a '#' or a backslash in the address: GET /a\\x5cb HTTP/1.1"),
                (b"GET /x?q=1 HTTP/1.1\r\nX-Forwarded-For: 203.0.113.88\r\n", "203.0.113.88 refused with 400, no Host: GET /x")):
            with socket.create_connection(("127.0.0.1", PLAIN_PORT)) as s:
                s.sendall(head + b"\r\n")
                s.settimeout(3)
                want.append(line if s.recv(65536).startswith(b"HTTP/1.1 400 ") else "no 400 for %s" % head)
    got = proto(0).get([(b"x-forwarded-for", OTHER)], path=b"/../x?q=1")
    want.append("203.0.113.88 refused with 400, the address is no path, leaves the root or has a broken escape: GET /../x")
    logged(0)  # its access-log line is written before the next row counts them
    seen = [m.group(1) for line in lines("error.log")[before:] if (m := re.search(r"a request from (.* refused with 400, .*)", line.decode()))]
    ok = got == "400" and seen == want
    print("%-4s %s reason%s" % ("ok" if ok else "FAIL", proto.__name__.lower(), "" if ok else ": answer %s, the error log has %s, expected %s" % (got, seen, want)))
    return ok


def own_fields():
    everyone, own = len(lines()), len(lines("one.log"))
    c = H3(0)
    got = [c.get([])]
    c.send([(b"user-agent", b"the-refused-one")] + HUGE, host=b"one.test")
    time.sleep(0.05)  # answered, not acknowledged
    got.append(c.get([(b"user-agent", b"behind" * 20)]))
    logged(own, "one.log")
    seen = [line.decode() for line in lines("one.log")[own:] + lines()[everyone:] if b" 431 " in line]
    ok = got == ["200", "200"] and len(seen) == 1 and seen[0].startswith("one.test:") and '"GET /f.txt HTTP/3.0" 431' in seen[0] and seen[0].endswith('"the-refused-one"')
    print("%-4s h3 own-fields%s" % ("ok" if ok else "FAIL", "" if ok else ": answers %s; the 431's line: %s" % (got, seen)))
    return ok


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: refused-request-log.py BINARY")
    os.makedirs(os.path.join(TMP, "www"), exist_ok=True)
    with open(os.path.join(TMP, "www", "f.txt"), "w") as f:
        f.write("hello\n")
    conf = os.path.join(TMP, "agensio.toml")
    with open(conf, "w") as f:
        f.write('[server]\nworkers = 1\nprotocols = ["h2c", "h2", "h1"%s]\ntrusted_proxies = ["127.0.0.0/8"]\npid_file = "%s/agensio.pid"\n' % (', "h3"' if HAVE_H3 else "", TMP))
        f.write('[log]\naccess = "%s/access.log"\nerror = "%s/error.log"\nlevel = "info"\n' % (TMP, TMP))
        for own in (0, OWN_LIST):
            for port in (PLAIN_PORT, TLS_PORT):
                f.write('[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:%d"]\nroot = "%s/www"\n' % (port + own, TMP))
                f.write('trusted_proxies = ["127.0.0.9"]\n' if own else 'max_body_size = "20KB"\n')
                if port == TLS_PORT:
                    f.write('tls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' % (ROOT, ROOT))
                if not own:  # nothing listens there: a body is taken whole before the application is asked
                    f.write('[[site.location]]\npath = "/app/"\nupstream = "http://127.0.0.1:9"\n')
        f.write('[[site]]\nserver_name = ["one.test"]\nlisten = ["127.0.0.1:%d"]\nroot = "%s/www"\naccess_log = "%s/one.log"\naccess_log_exclude_paths = ["/private/"]\n' % (PLAIN_PORT, TMP, TMP))
        f.write('[[site]]\nserver_name = ["one.test"]\nlisten = ["127.0.0.1:%d"]\nhttp = "off"\nroot = "%s/www"\naccess_log = "%s/one.log"\naccess_log_exclude_paths = ["/private/"]\n' % (TLS_PORT, TMP, TMP))
        f.write('tls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' % (ROOT, ROOT))
    server = subprocess.Popen([sys.argv[1], "-c", conf], stdout=subprocess.DEVNULL, stderr=open(os.path.join(TMP, "stderr.log"), "w"))
    failed = 0
    try:
        for _ in range(50):
            time.sleep(0.1)
            try:
                socket.create_connection(("127.0.0.1", PLAIN_PORT), timeout=0.2).close()
                break
            except OSError:
                pass
        else:
            raise SystemExit("the server did not come up (%s/stderr.log)" % TMP)
        for proto in [H1, H2] + ([H3] if HAVE_H3 else []):
            failed += not row("first", proto, [MANY], [(b"127.0.0.1", "431")])
            failed += not row("after-forwarded", proto, [FORWARDED, MANY], [(CLIENT, "200"), (b"127.0.0.1", "431")])
            failed += not row("too-large", proto, [FORWARDED, TOO_LARGE], [(CLIENT, "200"), (OTHER, "413")])
            failed += not row("too-large-own-list", proto, [FORWARDED, TOO_LARGE], [(b"127.0.0.1", "200"), (b"127.0.0.1", "413")], OWN_LIST)
            failed += not own_site(proto)
            failed += not error_log(proto)
            failed += not reason(proto)
        if HAVE_H3:
            failed += not own_fields()
        else:
            print("skip h3 (aioquic not installed)")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
    print("all rows passed" if not failed else "%d row(s) failed" % failed)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
