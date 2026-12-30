#!/usr/bin/env python3
"""Pages of an application that wait for their visitors: what the server holds of them, where, and whose they are.

A visitor may ask for a page on each of 128 streams a connection and take none of them. Before 0.1.0-alpha.175 every page up to buffer_max
(1 MB) waited in memory: five connections that sent 8 KB held 617 MB. Now a worker holds 64 MB of pages larger than 64 KB in memory
(core/held_bytes.hpp); the others wait in temporary files without a name.

- memory-h2, memory-h3: 384 pages of 1 MB, asked for and not taken: what the server holds in memory, and the files:
  without a name, its own account's alone, in /var/tmp. Then they are taken: every byte of each is the visitor's own page.
- beside: while 128 pages wait, visitors over HTTP/1.1, plain and TLS, ask for pages of 1 byte to 3 MB: each their own, whole.
- compressed: the same pages from a site that compresses, in each coding: decoded, they are the visitor's own.
- mixed: visitors of 40 connections who take their pages, reset them, go away, or wait, at the same time: whoever gets a page gets their own.
- script: a CGI script run while pages wait in files is given none of their descriptors.
- clock-h2, clock-h3: who takes less than 1 KB of a page within idle_timeout is told off, whatever they send to look busy: a byte or a
  hundred at a time, and over HTTP/2 a stream's window opened again and again while the connection's stays shut. Before 0.1.0-alpha.175 each
  of these kept its page for as long as it went on. A slow visitor who takes 1 KB now and then, in pieces of any size, keeps it.

After each, no file and no page is left behind, and pages wait in memory again.

usage: python3 tests/held-answers.py BINARY [--rows a,b]
Requires hyperframe, hpack (python3-h2), aioquic, brotli and zstd (the programs), and openssl. Exit 1 on any failed row.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import random
import re
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zlib

from hyperframe.frame import DataFrame, RstStreamFrame, SettingsFrame, WindowUpdateFrame


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).resolve().parent / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


h2o = load("h2o-flaws")  # its server and its clients
attacks = load("h3-attacks")  # a frame as it is given
credit = h2o.sections.credit

PAGE = 1_000_000
STREAMS = 128
HOLD = 64 * 1024 * 1024  # what a worker holds in memory (HeldBytes::kMax)


def page(number, size):
    """The page of one visitor: its number in every line."""
    line = b"page %08d of its visitor alone\n" % number
    return (line * (size // len(line) + 1))[:size]


class Pages(socketserver.ThreadingTCPServer):
    """An application: /page/NUMBER/SIZE, its length declared, or chunked where the number is odd."""
    daemon_threads, request_queue_size = True, 1024

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            while line := self.rfile.readline():
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
                number, size = map(int, re.search(rb"/page/(\d+)/(\d+)", line).groups())
                body = page(number, size)
                head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                if number % 2:
                    pieces = [body[i:i + 60_000] for i in range(0, size, 60_000)]
                    self.wfile.write(head + b"Transfer-Encoding: chunked\r\n\r\n" + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in pieces) + b"0\r\n\r\n")
                else:
                    self.wfile.write(head + b"Content-Length: %d\r\n\r\n" % size + body)

    def __init__(self):
        super().__init__(("127.0.0.1", 0), self.Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass


def memory(srv):
    """MB of the server's own memory, files left out."""
    return int(re.search(r"RssAnon:\s+(\d+)", Path(f"/proc/{srv.process.pid}/status").read_text())[1]) // 1024


def files(srv):
    """The temporary files the server holds: (where, its stat), by descriptor."""
    out, folder = {}, f"/proc/{srv.process.pid}/fd"
    for fd in os.listdir(folder):
        try:
            where = os.readlink(f"{folder}/{fd}")
            if where.endswith("(deleted)"):
                out[fd] = where, os.stat(f"{folder}/{fd}")
        except OSError:
            pass
    return out


def wrong_file(srv):
    """What is wrong with one of the files, None for nothing."""
    for where, st in files(srv).values():
        if not where.startswith("/var/tmp/") or st.st_nlink or stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != os.getuid():
            return f"a page waits in {where}, {st.st_nlink} names, mode {stat.S_IMODE(st.st_mode):o}"
    return None


def left(srv):
    """What is left behind once every visitor has gone, None for nothing."""
    end = time.monotonic() + 8
    while files(srv) and time.monotonic() < end:
        time.sleep(0.1)
    if there := files(srv):
        return f"{len(there)} temporary files are still open after their visitors have gone"
    c, ids = ask(srv, range(1, 11))  # ten pages: they have room in memory again
    here = len(files(srv))
    c.sock.close()
    return f"{here} of 10 pages in files, with nobody else's waiting" if here else None


def ask(srv, numbers, host="pages.test", coding=None, **client):
    """An HTTP/2 connection that asks for these pages, a stream each, and takes nothing of them yet."""
    c = h2o.H2(srv.port, **client)
    c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 0}).serialize())
    ids, out = {}, b""
    for number in numbers:
        sid, frame = c.headers_frame([*h2o.pseudo("GET", f"/page/{number}/{PAGE}", host), *([("accept-encoding", coding)] if coding else [])], True)
        ids[sid], out = number, out + frame
    c.send(out)
    heads(c, len(ids))
    return c, ids


def heads(c, count):
    """Reads until `count` answers have begun: their pages are whole, and wait."""
    end = time.monotonic() + 30
    while sum(type(f).__name__ == "HeadersFrame" for f in c.frames) < count and time.monotonic() < end:
        c.read(0.1)


def window(c, size=2**31 - 1):
    c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: size}).serialize())


def decoded(coding, body):
    if coding == "gzip":
        return zlib.decompress(body, 31)
    run = {"br": ["brotli", "-dc"], "zstd": ["zstd", "-dc"]}.get(coding)
    return subprocess.run(run, input=body, capture_output=True).stdout if run else body


def not_theirs(number, got, size=PAGE):
    """None when `got` is the page of this number, else what it is."""
    if got == page(number, size):
        return None
    others = sorted({int(n) for n in re.findall(rb"page (\d{8}) of", got)} - {number})
    return f"page {number}: {len(got)} bytes of {size}{f', of the pages {others[:5]}' if others else ''}"


def held(srv, before, pages):
    """What is wrong with what `pages` waiting pages make the server hold."""
    time.sleep(0.5)
    grown, there = memory(srv) - before, len(files(srv))
    print(f"      {pages} pages of 1 MB wait: {grown} MB in memory, {there} files", flush=True)
    # The pages in memory, 64 KB of each of the others at most, and each stream's own bytes.
    if grown > HOLD / 1048576 + pages * (64 + 40) / 1024 + 10 and not h2o.SHADOWED:
        return f"{pages} pages of 1 MB that nobody takes: {grown} MB held in memory"
    if there < pages - HOLD // PAGE - 1:
        return f"{pages} pages of 1 MB that nobody takes: {there} in files"
    return wrong_file(srv)


def row_beside(srv):
    c, _ = ask(srv, range(STREAMS))  # they take the worker's memory for pages: the next ones wait in files
    if not files(srv):
        return "no page in a file"

    def visitor(part):
        rnd = random.Random(part)
        for turn in range(12):
            number, size = rnd.randrange(10_000_000), rnd.choice((1, 60_000, 65_536, 65_537, 66_000, 150_000, PAGE, 1_048_576, 1_048_577, 3_000_000))
            with socket.create_connection(("127.0.0.1", srv.plain), 20) if part % 2 else h2o.flaws.tls(srv.port, "http/1.1") as s:
                s.sendall(b"GET /page/%d/%d HTTP/1.1\r\nHost: pages.test\r\nConnection: close\r\n\r\n" % (number, size))
                got = bytearray()
                while data := s.recv(rnd.choice((4096, 1 << 20))):
                    got += data
            head, _, body = bytes(got).partition(b"\r\n\r\n")
            if not head.startswith(b"HTTP/1.1 200") or b"\r\nContent-Length: %d\r\n" % size not in head + b"\r\n":
                return f"{'plain' if part % 2 else 'TLS'}: page {number} of {size} bytes: {head[:300]}"
            if fail := not_theirs(number, body, size):
                return f"{'plain' if part % 2 else 'TLS'}: {fail}"
        return None

    fail = h2o.side_by_side(range(8), visitor)
    c.sock.close()
    return fail or left(srv)


def row_memory_h2(srv):
    before = memory(srv)
    made = [ask(srv, range(n * STREAMS, (n + 1) * STREAMS)) for n in range(3)]
    if fail := held(srv, before, 3 * STREAMS):
        return fail
    for c, ids in made:
        window(c)
        for sid, number in ids.items():
            status, body = c.answer(sid, 30)
            if status != "200":
                return f"page {number}: answered {status}; {c.resets.get(sid)} {c.goaway}"
            if fail := not_theirs(number, body):
                return fail
        c.sock.close()
    return left(srv)


def row_memory_h3(srv):
    before, made = memory(srv), []
    for n in range(3):
        c = credit.Client(srv.port)
        c.quic._local_max_stream_data_bidi_local = 0
        assert c.connect(), "no HTTP/3 handshake"
        ids = {}
        for number in range(n * STREAMS, (n + 1) * STREAMS):
            sid = c.quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(k.encode(), v.encode()) for k, v in h2o.pseudo("GET", f"/page/{number}/{PAGE}", "pages.test")], end_stream=True)
            ids[sid] = number, c.quic._streams[sid]
        made.append((c, ids))
        c.pump(0.2)
    end = time.monotonic() + 8
    while len(files(srv)) < 3 * STREAMS - HOLD // PAGE and time.monotonic() < end:  # nothing of an answer may come: the server's files say when they are there
        for c, _ in made:
            c.pump(0.1)
    if fail := held(srv, before, 3 * STREAMS):
        return fail
    for c, ids in made:
        some = random.Random(PAGE).sample(sorted(ids), 6)
        for sid in some:
            stream = c.quic._streams.setdefault(sid, ids[sid][1])
            stream.max_stream_data_local = 2 * PAGE
        whole = lambda: all(any(e.stream_ended for e in c.h3_events if getattr(e, "stream_id", None) == sid) for sid in some)
        if not c.pump(40, whole):
            return f"the pages do not come: {c.terminated}"
        for sid in some:
            body = b"".join(e.data for e in c.h3_events if type(e).__name__ == "DataReceived" and e.stream_id == sid)
            if fail := not_theirs(ids[sid][0], body):
                return fail
        c.close()
    return left(srv)


def row_compressed(srv):
    for coding in ("gzip", "br", "zstd"):
        c, ids = ask(srv, range(STREAMS), "packed.test", coding)
        if not files(srv):
            return f"{coding}: no page in a file"
        window(c)
        coded = 0
        for sid, number in ids.items():
            status, body = c.answer(sid, 30)
            said = next(f.fields for f in c.frames if type(f).__name__ == "HeadersFrame" and f.stream_id == sid)
            got = said.get("content-encoding")  # none past the worker's budget of encoders: the page as it came
            coded += got == coding
            if status != "200" or got not in (coding, None):
                return f"page {number}, {coding}: {status}, {said}"
            if fail := not_theirs(number, decoded(got, body)):
                return f"{coding}: {fail}"
        c.sock.close()
        print(f"      {coded} of {STREAMS} pages in {coding}", flush=True)
        if not coded:
            return f"{coding}: no page in it"
        if fail := left(srv):
            return f"{coding}: {fail}"
    return None


def row_mixed(srv):
    count = []

    def visitors(part):
        rnd = random.Random(part)
        for turn in range(5):
            numbers = [rnd.randrange(10_000_000) for _ in range(rnd.randrange(4, 60))]
            c, ids = ask(srv, numbers)
            asked = list(ids)
            dropped = set(rnd.sample(asked, len(asked) // 4))
            if rnd.random() < 0.5:
                window(c, rnd.choice((1000, 70_000, 400_000)))  # some of each page comes
                c.read(0.05)
            c.send(b"".join(RstStreamFrame(sid, error_code=8).serialize() for sid in dropped))
            if rnd.random() < 0.3:
                c.sock.close()  # gone, with the others waiting
                continue
            window(c)
            for sid in asked:
                if sid in dropped:
                    continue
                status, body = c.answer(sid, 30)
                if status != "200":
                    return f"page {ids[sid]}: answered {status}; {c.resets.get(sid)} {c.goaway}"
                if fail := not_theirs(ids[sid], body):
                    return fail
                count.append(sid)
            c.sock.close()
        return None

    if fail := h2o.side_by_side(range(8), visitors):
        return fail
    print(f"      {len(count)} pages compared", flush=True)
    return left(srv)


def row_script(srv):
    script = srv.root / "www" / "cgi" / "open"
    script.write_text("#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\nls -l /proc/$$/fd /proc/self/fd\n")
    script.chmod(0o755)
    c, _ = ask(srv, range(STREAMS))
    if not files(srv):
        return "no page in a file"
    with h2o.connect(srv) as s:
        s.sendall(b"GET /cgi/open HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        got = b""
        while data := s.recv(65536):
            got += data
    c.sock.close()
    if b" 200 " not in got[:20] or b" 0 ->" not in got:
        return f"the script: {got[:300]}"
    return f"the script holds a page: {got}" if b"deleted" in got or b"/var/tmp" in got else left(srv)


SLOW = {  # bytes taken at a time, seconds between, whether their page is kept
    "a byte twice a second": (1, 0.5, False), "a hundred bytes twice a second": (100, 0.5, False),
    "1500 bytes every two seconds": (1500, 2, True), "600 bytes a second": (600, 1, True),
}
KEPT = 12  # seconds, four times the idle_timeout of these rows


def row_clock_h2(srv):
    def visitor(name):
        size, pause, kept = SLOW[name]
        c, ids = ask(srv, range(2))
        sid, asked, end = min(ids), 0, time.monotonic() + KEPT
        while time.monotonic() < end and not c.resets and not c.goaway and not c.eof:
            c.send(WindowUpdateFrame(sid, window_increment=size).serialize())
            asked += size
            c.read(pause)
        got = sum(len(f.data) for f in c.frames if isinstance(f, DataFrame))
        over = sid in c.resets
        c.sock.close()
        if kept and (over or got != asked):
            return f"{name}: {got} bytes of {asked}, reset {c.resets}"
        return None if over != kept else f"{name}: their page is kept after {KEPT} s, {got} bytes taken; {c.goaway}"

    def shut(_):
        c, ids = ask(srv, range(20), credit=1)
        window(c, 70_000)  # one page takes the connection's window, 64 KB, and none of the others gets a byte
        c.read(0.3)
        end = time.monotonic() + KEPT
        while time.monotonic() < end and len(c.resets) < 20 and not c.eof:
            c.send(b"".join(WindowUpdateFrame(sid, window_increment=1024).serialize() for sid in ids if sid not in c.resets))
            c.read(0.5)
        c.sock.close()
        return None if len(c.resets) == 20 else f"the connection's window shut: {20 - len(c.resets)} of 20 pages kept after {KEPT} s"

    with ThreadPoolExecutor(5) as pool:
        fails = [f for f in [*pool.map(visitor, SLOW), *pool.map(shut, [0])] if f]
    return "; ".join(fails) or None


def row_clock_h3(srv):
    def visitor(name):
        size, pause, kept = SLOW[name]
        c = credit.Client(srv.port)
        c.quic._local_max_stream_data_bidi_local = 0
        assert c.connect(), "no HTTP/3 handshake"
        sid = c.quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(k.encode(), v.encode()) for k, v in h2o.pseudo("GET", f"/page/2/{PAGE}", "pages.test")], end_stream=True)
        stream = c.quic._streams[sid]
        c.quic._write_stream_limits = lambda *a, **k: None  # aioquic says nothing of its own
        c.send_all = lambda: h2o.sections.flush(c)
        reset = lambda: [e.error_code for e in c.events if type(e).__name__ == "StreamReset"]
        c.pump(0.3)
        asked, end = 0, time.monotonic() + KEPT
        while time.monotonic() < end and not reset() and c.terminated is None:
            asked += size
            stream.max_stream_data_local = asked
            attacks.Client.inject(c, [(0x11, attacks.varint(sid) + attacks.varint(asked))])  # MAX_STREAM_DATA
            c.pump(pause, lambda: bool(reset()))
        over, closed = bool(reset()), c.terminated
        got = stream.receiver.highest_offset
        c.close()
        if closed:
            return f"{name}: the connection ended: {closed}"
        if kept and (over or got < asked - size):
            return f"{name}: {got} bytes of {asked}, reset {reset()}"
        return None if over != kept else f"{name}: their page is kept after {KEPT} s, {got} bytes taken"

    with ThreadPoolExecutor(4) as pool:
        return "; ".join(f for f in pool.map(visitor, SLOW) if f) or None


SITES = "".join(f'[[site]]\nserver_name = ["{name}"]\n@COMMON@app = "proxy"\nupstream = "http://@PAGES@"\n{more}' for name, more in (("pages.test", ""), ("packed.test", "response_compression = true\n")))
ROWS = {"memory-h2": row_memory_h2, "memory-h3": row_memory_h3, "beside": row_beside, "compressed": row_compressed, "mixed": row_mixed, "script": row_script, "clock-h2": row_clock_h2, "clock-h3": row_clock_h3}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--rows", default=",".join(ROWS))
    args = parser.parse_args()
    failed, rows = 0, args.rows.split(",")
    os.environ.pop("TMPDIR", None)
    os.environ["ASAN_OPTIONS"] = ":".join(filter(None, (os.environ.get("ASAN_OPTIONS"), "quarantine_size_mb=4")))  # it keeps 256 MB of what is freed
    if len(rows) > 1:  # each in a process of its own, side by side
        alone = lambda name: subprocess.run([sys.executable, __file__, args.binary, "--rows", name], capture_output=True, text=True)
        with ThreadPoolExecutor(3) as pool:
            for done in pool.map(alone, rows):
                print("\n".join(l for l in (done.stdout + done.stderr).splitlines() if l not in ("all rows passed", "1 failed")), flush=True)
                failed += done.returncode != 0
    for name in rows if len(rows) == 1 else ():
        started, app = time.monotonic(), Pages()
        with tempfile.TemporaryDirectory(prefix="agensio-held-") as directory:
            srv = h2o.Server(args.binary, directory, f"idle_timeout = {3 if name.startswith('clock') else 60}\n", 0, SITES.replace("@PAGES@", f"127.0.0.1:{app.server_address[1]}"))
            try:
                fail = ROWS[name](srv) or srv.well()
            except (OSError, AssertionError, ValueError) as e:
                fail = f"{e!r}; the server: {srv.process.poll()}\n{srv.said()}"
            fail = srv.stop() if fail is None else (srv.stop() and fail) or fail
        print(f"{'ok   ' if fail is None else 'FAIL '} {name} ({time.monotonic() - started:.1f} s){'' if fail is None else ': ' + fail}", flush=True)
        failed += fail is not None
    print("all rows passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
