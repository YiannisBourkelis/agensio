#!/usr/bin/env python3
"""HTTP/3: a request body that stops arriving, body_timeout.

RFC 9110 15.5.9: 408 "indicates that the server did not receive a complete request message within the
time that it was prepared to wait". RFC 9114 4.1.1: "When possible, it is RECOMMENDED that servers send
an HTTP response with an appropriate status code rather than cancelling a request it has already begun
processing", and 4.1: a server that needs no more of a request asks the client to stop with H3_NO_ERROR.

One single-worker server over QUIC with body_timeout = 3, /upload proxied with the body collected first,
/stream with it sent on as it arrives, to an origin of the test's own. The rows run at the same time, one
connection each, the client sending a PING a second so that the connection itself is never idle.
- stopped, headers-only, stopped-streamed: an upload of 1,000 bytes that stops after 10, after its header
  section, and after 10 on /stream: 408 once body_timeout has passed (never before; the server looks
  every two seconds), one request with STOP_SENDING H3_NO_ERROR, the connection's other requests answered
  before and after, the origin's connection ended.
- many: 100 uploads of 100 KB that stop one byte short on one connection: each 408, then a GET and a
  512 KB upload there.
- slow-client: a part every two seconds for ten: 200.
- late-packet: as slow-client, the second part arriving last, behind the hole it left: 200.
- slow-answer: the whole body, an origin that answers after eight seconds: 200.
- slow-origin: 8 MB on /stream to an origin that reads nothing for eight seconds: 200.
Then the logs: one access line for each stopped upload, 408 and in the site's own log, one info line, and
nothing that blames the origin.

usage: python3 tests/h3-body-timeout.py BINARY [--rows a,b]
Requires aioquic and openssl. Exit 1 on any failed row.
"""
import argparse
from contextlib import contextmanager
import http.server
import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from aioquic.quic import events as qe

from ports import free_port

spec = importlib.util.spec_from_file_location("credit", Path(__file__).resolve().parent / "h3-body-credit.py")
credit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credit)  # its Client: one QUIC connection driven by hand

BODY_TIMEOUT = 3
CHECK = 2  # the server looks at its open streams every two seconds (Http3Connection::kCheckEvery)
LATEST = BODY_TIMEOUT + 2 * CHECK + 1  # seen first at the next look, cut at the first one past the time
H3_NO_ERROR = 0x100


class Origin(http.server.BaseHTTPRequestHandler):
    """Reads a request's body and answers with its length; slow where the path says so."""
    protocol_version = "HTTP/1.1"
    cut = {}  # path -> when a request's connection ended before its body did

    def do_POST(self):
        if "slow-origin" in self.path:
            time.sleep(8)
        length = left = int(self.headers["content-length"])
        while left > 0:
            chunk = self.rfile.read1(min(left, 65536))
            if not chunk:
                Origin.cut[self.path] = time.monotonic()
                self.close_connection = True
                return
            left -= len(chunk)
        if "slow-answer" in self.path:
            time.sleep(8)
        body = str(length).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="agensio-h3-body-timeout-") as directory:
        root = Path(directory)
        (root / "www").mkdir()
        (root / "www" / "index.html").write_text("hello\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True, capture_output=True)
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        origin.daemon_threads = True
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        port = free_port()
        to = f'upstream = "http://127.0.0.1:{origin.server_address[1]}"\n'
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h3"]\nmax_body_size = "16MB"\n'
            f'body_timeout = {BODY_TIMEOUT}\npid_file = "{root}/agensio.pid"\n'
            f'[log]\naccess = "{root}/shared.log"\nerror = "{root}/error.log"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}/www"\n'
            f'access_log = "{root}/site.log"\nhttp = "off"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/upload"\n{to}'
            f'[[site.location]]\npath = "/stream"\n{to}proxy = {{ request_buffering = false }}\n')
        process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.monotonic() + 10
            while not credit.listening(port):
                assert process.poll() is None, f"server exited with {process.returncode} before listening"
                assert time.monotonic() < deadline, "server not listening within 10 s"
                time.sleep(0.05)
            yield port, root
        finally:
            process.terminate()
            try:
                output = process.communicate(timeout=5)[0]
            except subprocess.TimeoutExpired:
                process.kill()
                output = process.communicate()[0]
            origin.shutdown()
            assert "Sanitizer" not in output and "runtime error" not in output, f"sanitizer reports:\n{output[-4000:]}"


def wait(c, seconds, until=lambda: False):
    """Runs the connection, a PING a second, until `until()` or for `seconds`."""
    end = c.now() + seconds
    while c.now() < end and not until() and not c.terminated:
        c.quic.send_ping(int(c.now() * 1000))
        c.pump(min(1.0, end - c.now()), until)
    return until()


def post(c, path, length, first=b""):
    sid = c.open("POST", path, [(b"content-length", str(length).encode())])
    if first:
        c.h3.send_data(sid, first, end_stream=False)
    return sid


def alive(c):
    sid = c.open("GET", "/", end_stream=True)
    return c.answer(sid, 3.0)


def refused(c, sids, start):
    """Every upload of `sids` answered 408, whole, in time, and the client asked once to stop."""
    if not wait(c, LATEST - (c.now() - start), lambda: all(c.ended(s) for s in sids)):
        got = {c.status(s) for s in sids}
        return f"after {c.now() - start:.1f} s {sum(not c.ended(s) for s in sids)} of {len(sids)} uploads have no answer ({got})" + (
            f"; the connection closed: {c.terminated.reason_phrase}" if c.terminated else "")
    took = c.now() - start
    got = {c.status(s) for s in sids}
    if got != {408}:
        return f"answered {got}, not 408"
    if took < BODY_TIMEOUT:
        return f"answered 408 after {took:.1f} s, before body_timeout"
    c.pump(0.3)
    codes = [[e.error_code for e in c.events if isinstance(e, qe.StopSendingReceived) and e.stream_id == s] for s in sids]
    if any(set(k) != {H3_NO_ERROR} or len(k) > 2 for k in codes):
        return f"STOP_SENDING: {codes[:3]}, not one with H3_NO_ERROR (two when one was lost)"
    return ""


def row_stopped(c, path="/upload/stopped", first=b"x" * 10):
    start = c.now()
    sid = post(c, path, 1000, first)
    before = alive(c)
    bad = refused(c, [sid], start)
    if bad:
        return False, bad
    after = alive(c)
    if (before, after) != (200, 200):
        return False, f"GET / on the connection answered {before} before the 408 and {after} after"
    return True, "408; the connection's other requests answered"


def row_headers_only(c):
    return row_stopped(c, "/upload/headers-only", b"")


def row_stopped_streamed(c):
    ok, msg = row_stopped(c, "/stream/stopped")
    if ok and "/stream/stopped" not in Origin.cut:
        return False, "408, but the origin's connection is still open"
    return ok, msg


def row_many(c):
    start = c.now()
    sids = [post(c, "/upload/many", 100_000, b"x" * 99_999) for _ in range(100)]
    bad = refused(c, sids, start)
    if bad:
        return False, bad
    got = alive(c)
    if got != 200:
        return False, f"GET / after the 408s: {got}"
    sid = post(c, "/upload/after", 512 * 1024)
    c.h3.send_data(sid, bytes(512 * 1024), end_stream=True)
    got = c.answer(sid, 5.0)
    return got == 200, f"100 answered 408; a 512 KB upload after them: {got}"


def parts(c, path, held):
    """Six parts of 100 bytes, one every two seconds; the second sent last when `held`."""
    sid = post(c, path, 600, b"p" * 100)
    c.pump(0.2)
    sender = c.quic._streams[sid].sender
    hole = None
    for n in range(1, 6):
        begin = sender._buffer_stop
        c.h3.send_data(sid, b"p" * 100, end_stream=n == 5)
        if n == 1 and held:
            hole = (begin, sender._buffer_stop)
            sender._pending.subtract(*hole)
        if wait(c, 2.0, lambda: c.ended(sid)):
            break
    if hole and not c.ended(sid):
        sender._pending.add(*hole)
        sender.buffer_is_empty = False
    got = c.answer(sid, 3.0)
    return got == 200, f"answered {got}"


def row_slow_client(c):
    return parts(c, "/upload/slow-client", False)


def row_late_packet(c):
    return parts(c, "/upload/late-packet", True)


def row_slow_answer(c):
    sid = post(c, "/upload/slow-answer", 1000)
    c.h3.send_data(sid, bytes(1000), end_stream=True)
    wait(c, 12, lambda: c.ended(sid))
    return c.status(sid) == 200, f"answered {c.status(sid)}"


def row_slow_origin(c):
    size = 8 << 20
    sid = post(c, "/stream/slow-origin", size)
    c.h3.send_data(sid, bytes(size), end_stream=True)
    wait(c, 25, lambda: c.ended(sid))
    return c.status(sid) == 200, f"answered {c.status(sid)}"


ROWS = {"stopped": row_stopped, "headers-only": row_headers_only, "stopped-streamed": row_stopped_streamed,
        "many": row_many, "slow-client": row_slow_client, "late-packet": row_late_packet,
        "slow-answer": row_slow_answer, "slow-origin": row_slow_origin}


def run(port, name, results):
    c = credit.Client(port)
    try:
        results[name] = ROWS[name](c) if c.connect() else (False, "handshake did not complete")
    except Exception as e:  # a row that blew up is a failure with the reason
        results[name] = (False, f"exception: {e!r}")
    finally:
        c.close()


def check_logs(root, rows):
    """The stopped uploads' lines, once their connections are closed and the logs written."""
    time.sleep(1.5)
    site, errors = (root / "site.log").read_text(), (root / "error.log").read_text()
    shared = (root / "shared.log").read_text() if (root / "shared.log").exists() else ""
    for row, path, count in (("stopped", "/upload/stopped", 1), ("headers-only", "/upload/headers-only", 1),
                             ("stopped-streamed", "/stream/stopped", 1), ("many", "/upload/many", 100)):
        if row not in rows:
            continue
        logged = re.findall(rf'"POST {path} HTTP/3\.0" (\d+) ', site)
        if logged != ["408"] * count or path in shared:
            return False, f"{path}: {count} access lines with 408 in the site's log expected, got {logged[:3]} ({len(logged)}); in the shared log: {path in shared}"
        lines = [line for line in errors.splitlines() if path in line]
        good = [line for line in lines if "[info]" in line and "the request body did not come (body_timeout)" in line]
        if len(good) != count or len(lines) != count:
            return False, f"{path}: {count} info lines expected, got:\n" + "\n".join(lines[:3])
    return True, "each stopped upload once: 408 in the site's log, one info line naming body_timeout"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--rows", default=",".join(ROWS))
    args = ap.parse_args()
    rows, results = args.rows.split(","), {}
    with server(args.binary) as (port, root):
        threads = [threading.Thread(target=run, args=(port, name, results)) for name in rows]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        results["logs"] = check_logs(root, rows)
    for name, (ok, msg) in results.items():
        print(f"{'ok  ' if ok else 'FAIL'} {name:17} {msg}", flush=True)
    failed = sum(not ok for ok, _ in results.values())
    print(f"{failed} row(s) failed" if failed else "all rows passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
