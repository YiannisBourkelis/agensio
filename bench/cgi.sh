#!/usr/bin/env bash
# What starting a CGI script costs, and what a page asked for meanwhile waits, with an empty file cache and a full one,
# for two binaries in alternating rounds (docs/design-cgi.md 6). Under a minute; needs docker and the devbox image.
#   bench/cgi.sh BASE_BINARY [NEW_BINARY] > bench/results/cgi-start-<stamp>.md
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" != --inside ]; then
  base=$(readlink -f "$1"); new=$(readlink -f "${2:-build/agensio}")
  echo "# CGI: the start of a script, $(date +%F)"; echo
  echo "$(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1), kernel $(uname -r), \`bench/cgi.sh\`, HEAD $(git rev-parse --short HEAD); one worker, one request at a time."
  echo "base: \`$($base --version | head -1)\`, sha256 $(sha256sum "$base" | cut -c1-12); new: \`$($new --version | head -1)\`, sha256 $(sha256sum "$new" | cut -c1-12)"; echo
  exec docker run --rm --init --network none --user root -v "$PWD:$PWD:ro" -v "$base:/base:ro" -v "$new:/new:ro" -w "$PWD" agensio-devbox:latest bash bench/cgi.sh --inside
fi
T=/srv/t; useradd -r -M agensio; useradd -r -M tools
mkdir -p $T/web $T/cgi $T/state; chmod 755 /srv $T; echo page > $T/web/index.html
printf '#include <stdio.h>\nint main(void) { puts("Content-Type: text/plain\\n\\nhello"); return 0; }\n' > /tmp/h.c; gcc -O2 -o $T/cgi/hello /tmp/h.c
for i in $(seq 700); do truncate -s 2000000 "$T/web/f$i.bin"; done
chown -R tools:agensio $T/web $T/cgi; chown agensio $T/state
cat > /tmp/a.toml <<E
[server]
workers = 1
max_requests_per_connection = 1000000
user = "agensio"
state_dir = "$T/state"
[cache]
max_size = "4GB"
max_file_size = "2MB"
sendfile_min_size = "1GB"
[log]
access = "off"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:9400"]
user = "tools"
root = "$T/web"
[[site.location]]
path = "/cgi-bin/"
alias = "$T/cgi"
cgi = {}
E
sleep 2.5
exec python3 - <<'PY'
import multiprocessing, socket, statistics, subprocess, time
class Client:
    def __init__(self): self.s = socket.create_connection(("127.0.0.1", 9400)); self.s.setsockopt(6, 1, 1)
    def get(self, path):
        t = time.perf_counter(); self.s.sendall(f"GET {path} HTTP/1.1\r\nHost: a\r\n\r\n".encode()); b = b""
        while b"\r\n\r\n" not in b: b += self.s.recv(65536)
        head, _, body = b.partition(b"\r\n\r\n")
        assert b" 200 " in head[:20], head[:80]
        left = int(head.lower().split(b"content-length:")[1].split(b"\r")[0]) - len(body)
        while left > 0: left -= len(self.s.recv(1 << 20))
        return (time.perf_counter() - t) * 1e6
def scripts(stop):
    c = Client()
    for _ in range(300): c.get("/cgi-bin/hello")
    stop.set()
def round_(binary, full):
    p = subprocess.Popen([binary, "-c", "/tmp/a.toml"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(200):
        try: c = Client(); break
        except OSError: time.sleep(0.02)
    if full:
        for i in range(1, 701): c.get(f"/f{i}.bin")
    for _ in range(50): c.get("/cgi-bin/hello")
    one = statistics.median(c.get("/cgi-bin/hello") for _ in range(400))
    stop = multiprocessing.Event(); w = multiprocessing.Process(target=scripts, args=(stop,)); waits = []; w.start()
    while not stop.is_set(): waits.append(c.get("/")); time.sleep(0.0001)
    w.join(); waits.sort()
    p.terminate(); p.wait(); return one, waits[int(len(waits) * 0.99)], waits[-1]
print("| cache | | a script, answered after | a page beside it, 99 of 100 within | the longest |\n|---|---|---|---|---|")
for full in (False, True):
    got = {"/base": [], "/new": []}
    for _ in range(3):
        for b in got: got[b].append(round_(b, full))
    for b, r in got.items():
        print(f"| {'1.4 GB' if full else 'empty'} | {b[1:]} | " + " | ".join(f"{statistics.median(x):,.0f} µs ({min(x):,.0f} to {max(x):,.0f})" for x in zip(*r)) + " |")
print("\nThree rounds of each, alternating: the median and the lowest and highest of them. A round is the median of 400 requests, then 300 scripts with pages asked for beside them.")
PY
