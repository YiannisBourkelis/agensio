#!/usr/bin/env python3
"""A request's trailers, the field lines behind its body: what they may hold, and that nothing follows them.

HTTP/3: "a HEADERS or DATA frame after the trailing HEADERS frame, is considered invalid" and "MUST be treated as
a connection error of type H3_FRAME_UNEXPECTED" (RFC 9114 4.1). HTTP/2: the trailers end the stream (RFC 9113
8.1), and a frame after that is a stream error STREAM_CLOSED (5.1). HTTP/1.1: what follows is the next request.
"Pseudo-header fields MUST NOT appear in trailer sections" (RFC 9114 4.3, RFC 9113 8.1), and a name or a value
with an invalid character, or a connection-specific field, makes any message malformed (RFC 9114 4.1.2 and 4.2,
RFC 9113 8.2): a stream error, H3_MESSAGE_ERROR or PROTOCOL_ERROR, and an intermediary "MUST NOT forward" it.
Over HTTP/1.1 a trailer is a field line (RFC 9112 7.1.2), and a request that "does not match the HTTP-message
grammar" SHOULD be answered 400 and its connection closed (2.2).

One single-worker server over TLS with the three protocols. Every case below is a POST of three bytes, once to an
application that gets the body when it is whole and once to one that gets it as it comes (request_buffering =
false), and once to a path refused with 403 before its body is read. Asserted: what the client gets, and that the
application never saw the end of a request that was refused.

usage: python3 tests/trailers.py BINARY [--protocols h1,h2,h3]
Requires hyperframe, hpack, aioquic and openssl. Exit 1 on any failed case.
"""
import argparse
from contextlib import contextmanager
import importlib.util
from pathlib import Path
import re
import socketserver
import ssl
import socket
import subprocess
import tempfile
import threading
import time

from aioquic.h3.connection import FrameType, encode_frame
from aioquic.quic.events import StreamReset
import hpack
from hyperframe.frame import DataFrame, Frame, GoAwayFrame, HeadersFrame, RstStreamFrame, SettingsFrame

from ports import free_port

spec = importlib.util.spec_from_file_location("sections", Path(__file__).resolve().parent / "h3-field-sections.py")
sections = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sections)  # an HTTP/3 client that sends its field sections as they are given
credit = sections.credit

GOOD = [(b"x-check", b"abc")]
MALFORMED, UNEXPECTED, CLOSED = "malformed", "unexpected frame", "stream closed"  # by protocol: REFUSAL below
REFUSAL = {"h1": {MALFORMED: "400, closed"},
           "h2": {MALFORMED: "stream error 1", CLOSED: "stream error 5"},
           "h3": {MALFORMED: "stream error 0x10e", UNEXPECTED: "connection error 0x105"}}

# What follows the body, a list of fields being a trailer section and bytes being more body; and the answer over
# each protocol, 200 when it is a whole and valid request. None: the protocol cannot send it.
CASES = {
    "valid": ([GOOD], 200, 200, 200),
    "empty": ([[]], 200, 200, 200),
    "body after them": ([GOOD, b"b=2"], None, CLOSED, UNEXPECTED),
    "two of them": ([GOOD, GOOD], None, CLOSED, UNEXPECTED),
    "a pseudo-header": ([[*GOOD, (b":path", b"/other")]], MALFORMED, MALFORMED, MALFORMED),
    "an upper-case name": ([[(b"X-Check", b"abc")]], 200, MALFORMED, MALFORMED),
    "a space in a name": ([[(b"x check", b"abc")]], MALFORMED, MALFORMED, MALFORMED),
    "no name": ([[(b"", b"abc")]], MALFORMED, MALFORMED, MALFORMED),
    "a NUL in a value": ([[(b"x-check", b"a\0c")]], MALFORMED, MALFORMED, MALFORMED),
    "a line break in a value": ([[(b"x-check", b"a\nc")]], MALFORMED, MALFORMED, MALFORMED),
    "a connection field": ([[(b"connection", b"close")]], 200, MALFORMED, MALFORMED),
}


class Application(socketserver.StreamRequestHandler):
    """Reads a request's body, with a length or chunked, and answers its size; `whole` has the paths of those it saw the end of."""
    whole = set()

    def handle(self):
        if not (first := self.rfile.readline(65537)):
            return  # the request was refused before a byte of it was sent on
        path, length = first.split(b" ")[1].decode(), None
        while (line := self.rfile.readline(65537)) not in (b"\r\n", b""):
            if m := re.match(rb"(?i)content-length: (\d+)", line):
                length = int(m[1])
        total = 0
        try:
            if length is not None:
                total = len(self.rfile.read(length))
            while length is None:
                size = int(self.rfile.readline(100), 16)
                if len(self.rfile.read(size + 2)) < size + 2:
                    return
                if not size:
                    break
                total += size
            if length is not None and total < length:
                return
            self.whole.add(path)
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%d" % (len(b"%d" % total), total))
        except (OSError, ValueError):
            pass


def tls(port, alpn):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols([alpn])
    return ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname="localhost")


def h1(port, path, after):
    """The answer's status and body, and whether the connection closed or served the request that follows."""
    request = f"POST {path} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n".encode()
    lines = b"".join(b"%s: %s\r\n" % field for field in after[0])
    with tls(port, "http/1.1") as s:
        s.sendall(request + lines + b"\r\nGET /next HTTP/1.1\r\nHost: localhost\r\n\r\n")
        got, closed = b"", False
        try:
            while got.count(b"HTTP/1.1 ") < 2 and not closed:
                data = s.recv(65536)
                got, closed = got + data, not data
        except TimeoutError:
            return f"nothing more after {got[:60]!r}"
        except OSError:
            closed = True
    statuses = re.findall(rb"HTTP/1\.1 (\d+)", got)
    body = re.match(rb"(?s).*?\r\n\r\n(.*?)(HTTP/1\.1 |$)", got)[1]
    return f"{int(statuses[0])}{', closed' if closed and len(statuses) == 1 else ''}", body


def h2(port, path, after):
    encoder = hpack.Encoder()
    head = HeadersFrame(1, data=encoder.encode([(":method", "POST"), (":scheme", "https"), (":authority", "localhost"), (":path", path)]))
    frames = [head, DataFrame(1, data=b"a=1")]
    head.flags.add("END_HEADERS")
    for part in after:
        frames.append(DataFrame(1, data=part) if isinstance(part, bytes) else HeadersFrame(1, data=encoder.encode(part)))
        if not isinstance(part, bytes):
            frames[-1].flags |= {"END_HEADERS", "END_STREAM"}
    with tls(port, "h2") as s:
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + SettingsFrame(0).serialize() + b"".join(f.serialize() for f in frames))
        decoder, buffer, status, body = hpack.Decoder(), b"", None, b""
        while True:
            try:
                data = s.recv(65536)
            except TimeoutError:
                return f"nothing more after {status}", body
            if not data:
                return f"closed after {status}", body
            buffer += data
            while len(buffer) >= 9 and len(buffer) >= 9 + int.from_bytes(buffer[:3], "big"):
                frame, length = Frame.parse_frame_header(memoryview(buffer[:9]))
                frame.parse_body(memoryview(buffer[9:9 + length]))
                buffer = buffer[9 + length:]
                if isinstance(frame, GoAwayFrame):
                    return f"connection error {frame.error_code}", body
                if isinstance(frame, RstStreamFrame):
                    return f"stream error {frame.error_code}", body
                if isinstance(frame, HeadersFrame):
                    status = int(dict(decoder.decode(frame.data))[":status"])
                if isinstance(frame, DataFrame):
                    body += frame.data
                if "END_STREAM" in frame.flags:
                    return str(status), body


def h3(port, path, after):
    c = sections.connected(port)
    try:
        sid = c.open("POST", path)
        c.h3.send_data(sid, b"a=1", end_stream=False)
        c.quic.send_stream_data(sid, b"".join(
            encode_frame(FrameType.DATA, part) if isinstance(part, bytes) else encode_frame(FrameType.HEADERS, c.encoder.encode(sid, part)[1])
            for part in after), True)

        def reset():
            return next((e for e in c.events if isinstance(e, StreamReset) and e.stream_id == sid), None)
        c.pump(5, lambda: c.ended(sid) or reset())
        c.pump(0.05)
        body = b"".join(getattr(e, "data", b"") for e in c.h3_events if e.stream_id == sid)
        if c.terminated:
            return f"connection error 0x{c.terminated.error_code:x}", body
        if e := reset():
            return f"stream error 0x{e.error_code:x}", body
        return str(c.status(sid)), body
    finally:
        c.close()


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="agensio-trailers-") as directory, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Application) as application:
        application.daemon_threads = True
        threading.Thread(target=application.serve_forever, daemon=True).start()
        root, port, upstream = Path(directory), free_port(), application.server_address[1]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", f"{root}/key.pem", "-out", f"{root}/cert.pem"], check=True, capture_output=True)
        (root / "agensio.toml").write_text(
            f'[server]\nworkers = 1\nprotocols = ["h1", "h2", "h3"]\npid_file = "{root}/agensio.pid"\n[log]\naccess = "off"\nlevel = "info"\n'
            f'[[site]]\nserver_name = ["localhost"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{root}"\nhttp = "off"\n'
            f'tls = {{ cert = "{root}/cert.pem", key = "{root}/key.pem" }}\n'
            f'[[site.location]]\npath = "/whole"\nupstream = "http://127.0.0.1:{upstream}"\n'
            f'[[site.location]]\npath = "/stream"\nupstream = "http://127.0.0.1:{upstream}"\nproxy = {{ request_buffering = false }}\n'
            f'[[site.access]]\npath = "/denied"\nallow = ["192.0.2.1"]\n')
        with (root / "server.log").open("w+") as log:
            process = subprocess.Popen([binary, "-c", str(root / "agensio.toml")], stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not credit.listening(port):
                    assert process.poll() is None and time.monotonic() < deadline, "the server does not listen"
                    time.sleep(0.05)
                yield port
                assert process.poll() is None, "the server ended"
            finally:
                process.terminate()
                process.wait(timeout=10)
                application.shutdown()
                log.seek(0)
                output = log.read()
                assert "Sanitizer" not in output and "runtime error" not in output, output[-4000:]


def judge(protocol, send, port, name, case):
    """The case over one protocol on the three paths: what is wrong, or nothing."""
    after, want = case[0], dict(zip(REFUSAL, case[1:]))[protocol]
    wrong = []
    for kind in ("whole", "stream", "denied"):
        path = f"/{kind}/{protocol}/{name.replace(' ', '-')}"
        got, body = send(port, path, after)
        time.sleep(0.05)
        if want == 200:
            good = got == ("403" if kind == "denied" else "200") and (kind == "denied" or body == b"3")
        else:  # over HTTP/2 and HTTP/3 the 403 may have come whole before the frame that is wrong
            good = got == REFUSAL[protocol][want] or (kind == "denied" and got.startswith("403"))
        if not good:
            wrong.append(f"/{kind} got {got}{f' {body[:20]!r}' if body and kind != 'denied' else ''}")
        if want == MALFORMED and path in Application.whole:
            wrong.append(f"/{kind} went whole to the application")
    return "; ".join(wrong)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--protocols", default="h1,h2,h3")
    args = ap.parse_args()
    failed = 0
    with server(args.binary) as port:
        for protocol in args.protocols.split(","):
            for name, case in CASES.items():
                if dict(zip(REFUSAL, case[1:]))[protocol] is None:
                    continue
                try:
                    fail = judge(protocol, globals()[protocol], port, name, case)
                except Exception as e:  # a case that blew up is a failure with the reason
                    fail = f"exception: {e!r}"
                print(f"{'FAIL' if fail else 'ok  '} {protocol} {name:24}{'  ' + fail if fail else ''}", flush=True)
                failed += bool(fail)
    print(f"{failed} case(s) failed" if failed else "all cases passed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
