#!/usr/bin/env python3
"""held.py BINARY: memory held by 5 HTTP/2 connections of 128 streams, each asking an application for a page of SIZE bytes and taking nothing. agensio beside nginx."""
import sys; sys.path.insert(0, "tests")
import importlib.util, os, re, subprocess, sys, tempfile, time, http.server, threading, socketserver
from pathlib import Path
spec = importlib.util.spec_from_file_location("f", "tests/flaws-2026-07.py"); f = importlib.util.module_from_spec(spec); spec.loader.exec_module(f)
from hyperframe.frame import SettingsFrame, HeadersFrame
class App(socketserver.ThreadingTCPServer):
    daemon_threads = True; request_queue_size = 1024
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        n = int(self.path.rsplit("/", 1)[1]); self.send_response(200); self.send_header("Transfer-Encoding", "chunked"); self.end_headers(); [self.wfile.write(b"%x\r\n%s\r\n" % (min(9000, n - i), b"x" * min(9000, n - i))) for i in range(0, n, 9000)]; self.wfile.write(b"0\r\n\r\n")
    def log_message(self, *a): pass
app = App(("127.0.0.1", 0), H); threading.Thread(target=app.serve_forever, daemon=True).start()
def rss(pids): return sum(int(re.search(r"RssAnon:\s+(\d+)", Path(f"/proc/{p}/status").read_text())[1]) for p in pids) // 1024
def hold(port, size, conns, pids):
    before = rss(pids); made = []
    for _ in range(conns):
        c = f.h2o.H2(port); c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 0}).serialize()); out = b""
        for _ in range(128):
            sid, frame = c.headers_frame([(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", f"/page/{size}")], True); out += frame
        c.send(out); made.append((c, len(out)))
    for c, _ in made: c.barrier(20)
    time.sleep(2); held = rss(pids) - before
    n = sum(1 for c, _ in made for x in c.frames if isinstance(x, HeadersFrame))
    for c, _ in made: c.sock.close()
    time.sleep(1); return held, n, sum(x for _, x in made)
with tempfile.TemporaryDirectory() as d:
    more = f'[[site]]\nserver_name = ["pages.test"]\n@COMMON@'
    srv = f.h2o.Server(sys.argv[1], d, 'idle_timeout = 30\n', 0, "")
    conf = srv.root / "agensio.toml"
    srv.stop()
    text = re.sub(r'path = "/app/"\nupstream = "[^"]*"\nproxy = \{[^\n]*', f'path = "/page/"\nupstream = "http://127.0.0.1:{app.server_address[1]}"', conf.read_text())
    conf.write_text(text); (srv.root / "agensio.pid").unlink(missing_ok=True)
    p = subprocess.Popen([sys.argv[1], "-c", conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
    for size in (30_000, 80_000, 300_000, 1_000_000, 3_000_000): print("agensio", size, hold(srv.port, size, 5, [p.pid]), flush=True)
    p.terminate(); p.wait()
    (srv.root / "n.conf").write_text(f"daemon off; worker_processes 1; pid {d}/n.pid; error_log /dev/null; events {{ worker_connections 4096; }} http {{ access_log off; proxy_temp_path {d}/pt; client_body_temp_path {d}/cb; fastcgi_temp_path {d}/ft; uwsgi_temp_path {d}/ut; scgi_temp_path {d}/st; upstream a {{ server 127.0.0.1:{app.server_address[1]}; keepalive 64; }} server {{ listen 127.0.0.1:{srv.port} ssl; http2 on; ssl_certificate {d}/cert.pem; ssl_certificate_key {d}/key.pem; location /page/ {{ proxy_pass http://a; proxy_http_version 1.1; proxy_set_header Connection ''; }} }} }}")
    p = subprocess.Popen(["nginx", "-c", f"{d}/n.conf", "-e", "/dev/null"]); time.sleep(1)
    kids = [int(x) for x in subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()]
    for size in (30_000, 80_000, 300_000, 1_000_000, 3_000_000): print("nginx  ", size, hold(srv.port, size, 5, kids), flush=True)
    p.terminate(); p.wait()
