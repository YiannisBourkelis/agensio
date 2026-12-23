#!/usr/bin/env python3
"""A certificate authority that refuses (tests/acme-retry.sh) or takes its time (tests/acme-wait.sh): an ACME order
(RFC 8555) over TLS, from the directory to the certificate. It validates nothing: a name is valid when it says so.

usage: acme-ca.py CERT KEY STATE_DIR   (prints the port it took)

STATE_DIR/bad_nonces: how many times each request is refused with badNonce before it is taken.
STATE_DIR/order_error: "STATUS TYPE [RETRY-AFTER]", what newOrder answers; "none" for an account that is refused,
"taken" for an order that goes on.
STATE_DIR/validation, STATE_DIR/processing: "TIMES RETRY-AFTER", how many times a name's authorization is still
"pending" and the order still "processing" when it is asked about, each answer with that Retry-After.
STATE_DIR/hold: while it exists newOrder is not answered.
STATE_DIR/requests: a line a POST: its path, "ok", "badNonce" or "wrong-nonce" (a nonce never given, used already, or
after a badNonce any but the one that answer carried, which RFC 8555 6.5 asks for).
STATE_DIR/times: the same requests as "PATH SECONDS", from the one before it."""
import base64, http.server, json, os, ssl, subprocess, sys, threading, time

cert, key, state = sys.argv[1:4]
lock, given, refused, count = threading.Lock(), set(), {}, [0]
asked, last_at = {}, [time.monotonic()]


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
        data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else b""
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

    def waits(self, name):
        """The Retry-After of an answer that decides nothing yet, None once it was given as often as STATE_DIR says."""
        times, after = (setting(name, "0") + " 0").split()[:2]
        asked[name] = asked.get(name, 0) + 1
        return {"Retry_After": after} if asked[name] <= int(times) else None

    def order(self, body):
        """The rest of an order that newOrder took."""
        b = self.base()
        wait = self.waits("processing") if self.path in ("/finalize", "/order/1") else None
        order = {"status": "processing" if wait else "valid", "authorizations": [b + "/authz"], "finalize": b + "/finalize"}
        challenge = {"type": "http-01", "url": b + "/challenge", "token": "token"}
        if self.path == "/order":
            self.answer(201, dict(order, status="pending"), Location=b + "/order/1")
        elif self.path == "/authz":
            began = "challenged" in asked
            wait = self.waits("validation") if began else {}
            self.answer(200, {"status": "valid" if wait is None else "pending", "identifier": {"type": "dns", "value": "a.test"},
                              "challenges": [challenge]}, **(wait or {}))
        elif self.path == "/challenge":
            asked["challenged"] = True
            self.answer(200, dict(challenge, status="processing"))
        elif self.path == "/finalize":
            csr = json.loads(base64.urlsafe_b64decode(body["payload"] + "=="))["csr"]
            with open(os.path.join(state, "csr"), "wb") as f:
                f.write(base64.urlsafe_b64decode(csr + "=="))
            self.answer(200, order, **(wait or {}))
        elif self.path == "/order/1":
            self.answer(200, order if wait else dict(order, certificate=b + "/certificate"), **(wait or {}))
        elif self.path == "/certificate":
            self.answer(200, subprocess.run(["openssl", "x509", "-req", "-inform", "DER", "-in", os.path.join(state, "csr"), "-CA", cert,
                                             "-CAkey", key, "-days", "90", "-copy_extensions", "copy"], capture_output=True).stdout)

    def do_GET(self):  # the directory: a new order begins
        refused.clear()
        asked.clear()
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
        with open(os.path.join(state, "times"), "a") as f:
            f.write("%s %.1f\n" % (self.path, time.monotonic() - last_at[0]))
        last_at[0] = time.monotonic()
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
        if error[0] == "taken":
            self.order(body)
            return
        status, kind = (int(error[0]), error[1]) if error[0] != "none" else (403, "unauthorized")
        fields = {"Retry_After": " ".join(error[2:])} if len(error) > 2 else {}
        self.answer(status, {"type": "urn:ietf:params:acme:error:" + kind, "detail": "refused by the test"}, **fields)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)
server.socket = tls.wrap_socket(server.socket, server_side=True)
print(server.server_address[1], flush=True)
server.serve_forever()
