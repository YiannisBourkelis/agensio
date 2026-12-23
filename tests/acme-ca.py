#!/usr/bin/env python3
"""A certificate authority that refuses, for tests/acme-retry.sh: the first requests of an ACME order (RFC 8555:
directory, newNonce, newAccount, newOrder) over TLS, and nothing it ever issues.

usage: acme-ca.py CERT KEY STATE_DIR   (prints the port it took)

STATE_DIR/bad_nonces: how many times each request is refused with badNonce before it is taken.
STATE_DIR/order_error: "STATUS TYPE [RETRY-AFTER]", what newOrder answers; "none" for an account that is refused.
STATE_DIR/hold: while it exists newOrder is not answered.
STATE_DIR/requests: a line a POST: its path, "ok", "badNonce" or "wrong-nonce" (a nonce never given, used already, or
after a badNonce any but the one that answer carried, which RFC 8555 6.5 asks for)."""
import base64, http.server, json, os, ssl, sys, threading, time

cert, key, state = sys.argv[1:4]
lock, given, refused, count = threading.Lock(), set(), {}, [0]


def setting(name, default):
    try:
        return open(os.path.join(state, name)).read().strip() or default
    except OSError:
        return default


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def nonce(self):
        with lock:
            count[0] += 1
            n = "nonce%06d" % count[0]
            given.add(n)
        return n

    def answer(self, status, body, **fields):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        n = self.nonce()
        for k, v in dict(fields, Replay_Nonce=n, Content_Length=str(len(data)), Connection="close").items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        return n

    def base(self):
        return "https://" + self.headers["Host"]

    def do_HEAD(self):
        self.answer(200, None)

    def do_GET(self):  # the directory: a new order begins
        refused.clear()
        b = self.base()
        self.answer(200, {"newNonce": b + "/nonce", "newAccount": b + "/account", "newOrder": b + "/order"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        head = json.loads(base64.urlsafe_b64decode(body["protected"] + "=="))
        with lock:
            times, last = refused.get(self.path, (0, None))
            right = head["nonce"] in given and last in (None, head["nonce"])
            given.discard(head["nonce"])
            bad = times < int(setting("bad_nonces", "0"))
        with open(os.path.join(state, "requests"), "a") as f:
            f.write("%s %s\n" % (self.path, "wrong-nonce" if not right else "badNonce" if bad else "ok"))
        if bad or not right:
            n = self.answer(400, {"type": "urn:ietf:params:acme:error:badNonce", "detail": "refused by the test"})
            refused[self.path] = (times + 1, n)
            return
        refused.pop(self.path, None)
        error = setting("order_error", "403 unauthorized").split()
        if self.path == "/account" and error[0] != "none":
            self.answer(201, {"status": "valid"}, Location=self.base() + "/account/1")
            return
        while self.path == "/order" and os.path.exists(os.path.join(state, "hold")):
            time.sleep(0.02)
        status, kind = (int(error[0]), error[1]) if error[0] != "none" else (403, "unauthorized")
        fields = {"Retry_After": " ".join(error[2:])} if len(error) > 2 else {}
        self.answer(status, {"type": "urn:ietf:params:acme:error:" + kind, "detail": "refused by the test"}, **fields)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)
server.socket = tls.wrap_socket(server.socket, server_side=True)
print(server.server_address[1], flush=True)
server.serve_forever()
