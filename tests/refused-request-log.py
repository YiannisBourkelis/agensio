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
- own-site: a content-length that is no number (400; HTTP/2 and HTTP/3 reset the stream) to a site with a log of its own
  has its line there, and none anywhere for a path that site keeps out of its log. Until 0.1.0-alpha.172 both
  went to the log of the listener's default site, and HTTP/2 wrote no line at all.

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


class H1:
    def __init__(self, own):
        self.s = socket.create_connection(("127.0.0.1", PLAIN_PORT + own))
        self.s.settimeout(3)

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt"):
        self.s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in fields) + b"\r\n")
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
        self.c = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding=None))
        self.c.initiate_connection()

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt"):
        sid = self.c.get_next_available_stream_id()
        self.c.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"http"), (b":path", path), (b":authority", host)] + fields, end_stream=ended)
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

    def get(self, fields, ended=True, host=b"localhost", path=b"/f.txt"):
        sid = self.quic.get_next_available_stream_id()
        self.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":path", path), (b":authority", host)] + fields, end_stream=ended)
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
    got = [proto(0).get([(b"content-length", b"abc")], host=b"one.test", path=path) for path in (b"/open", b"/private/x")]
    seen, elsewhere = logged(own, "one.log"), lines()[everyone:]
    said = "400" if proto is H1 else "reset"
    ok = got == [said, said] and seen == [(b"127.0.0.1", "400")] and not elsewhere
    print("%-4s %s own-site%s" % ("ok" if ok else "FAIL", proto.__name__.lower(), "" if ok else ": answers %s; its own log %s; the default site's %s" % (got, seen, elsewhere)))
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
                if own:
                    f.write('trusted_proxies = ["127.0.0.9"]\n')
                if port == TLS_PORT:
                    f.write('tls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' % (ROOT, ROOT))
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
        if not HAVE_H3:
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
