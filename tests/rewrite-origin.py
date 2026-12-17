#!/usr/bin/env python3
"""The application behind tests/rewrite.sh, and the suite's clients that curl cannot be.

  rewrite-origin.py serve PORT
      An HTTP/1.1 application that answers what it was asked, as it was asked: the request
      line's target byte for byte (`target=`), its length (`len=`), the method and the body.
      A path ending in /loc answers 302 with a Location of its own.

  rewrite-origin.py between PORT POST_TARGET OTHER_TARGET BODY
      A POST's head on one connection, a whole other request on a second connection, then the
      POST's body: prints the POST's answer. With one worker the other request is routed
      between the head and the body, so whatever the first request left in the worker's
      strings is the second one's by the time its body is read.

  rewrite-origin.py loop PORT TARGET SECONDS
      The same request again and again on one connection: prints how many answers were 200,
      how many were anything else, and the bodies seen (sorted, joined by '|').
"""
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Application(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        target = self.path.encode("latin-1")  # http.server reads the line as latin-1: the bytes as sent
        if target.split(b"?")[0].endswith(b"/loc"):
            self.send_response(302)
            self.send_header("Location", "/app/next?z=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        out = b"method=" + self.command.encode() + b"\nlen=" + str(len(target)).encode() + b"\nbody=" + body + b"\ntarget=" + target + b"\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_HEAD = answer


def read_all(sock):
    data = b""
    while True:
        piece = sock.recv(65536)
        if not piece:
            return data
        data += piece


def between(port, post_target, other_target, body):
    first = socket.create_connection(("127.0.0.1", port), timeout=10)
    first.sendall(f"POST {post_target} HTTP/1.1\r\nHost: shop.test\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
    time.sleep(0.4)
    second = socket.create_connection(("127.0.0.1", port), timeout=10)
    second.sendall(f"GET {other_target} HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n".encode())
    read_all(second)
    second.close()
    first.sendall(body.encode())
    answer = read_all(first)
    sys.stdout.buffer.write(answer.split(b"\r\n\r\n", 1)[-1])


def one_answer(sock, buffered):
    """One answer with a Content-Length from a kept connection: (status, body, bytes left over)."""
    while b"\r\n\r\n" not in buffered:
        piece = sock.recv(65536)
        if not piece:
            return 0, b"", b""
        buffered += piece
    head, rest = buffered.split(b"\r\n\r\n", 1)
    status = int(head.split(b" ", 2)[1])
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    while len(rest) < length:
        piece = sock.recv(65536)
        if not piece:
            return 0, b"", b""
        rest += piece
    return status, rest[:length], rest[length:]


def loop(port, target, seconds):
    good = bad = 0
    bodies = set()
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    left = b""
    end = time.time() + seconds
    while time.time() < end:
        sock.sendall(f"GET {target} HTTP/1.1\r\nHost: shop.test\r\n\r\n".encode())
        status, body, left = one_answer(sock, left)
        if status == 200:
            good += 1
            bodies.add(body.decode("latin-1").strip())
        else:
            bad += 1
            if status == 0:  # the connection ended (the per-connection request cap): a new one
                sock.close()
                sock = socket.create_connection(("127.0.0.1", port), timeout=10)
                left = b""
                bad -= 1
    print(1 if good > 50 else 0, bad, "|".join(sorted(bodies)))


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "serve":
        ThreadingHTTPServer.request_queue_size = 256
        ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Application).serve_forever()
    elif mode == "between":
        between(int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
    elif mode == "loop":
        loop(int(sys.argv[2]), sys.argv[3], float(sys.argv[4]))
