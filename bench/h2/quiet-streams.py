#!/usr/bin/env python3
"""Many streamed answers on one connection whose origins are quiet: how many are served, how many the
server resets, and what the server holds for them (docs/design-streamed-reads.md).

usage: bench/h2/quiet-streams.py LABEL=BINARY [LABEL=BINARY ...] > bench/results/quiet-streams-<stamp>.md

For each binary, on the server and origin of tests/h2-streamed-bodies.py (one worker, idle_timeout 3 s,
a proxy location with buffering = false), a fresh server for each row:
- HTTP/2, 100 answers whose origin sends a head and a piece and is quiet: the answers that delivered
  their piece within 4 s, the answers reset in the 6 s after, and the server's resident memory with the
  streams open less its memory before them;
- HTTP/2, 12 answers that send a piece every 0.3 s: the time between the first answer's first data and
  the last answer's first data;
- HTTP/3, 100 quiet answers: delivered within 5 s, reset in the 7 s after, memory as above.
Run it where python3 has h2 and aioquic: the devbox.
"""
import importlib.machinery
import importlib.util
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve()
loader = importlib.machinery.SourceFileLoader("streamed", str(HERE.parents[2] / "tests" / "h2-streamed-bodies.py"))
spec = importlib.util.spec_from_loader("streamed", loader)
t = importlib.util.module_from_spec(spec)
loader.exec_module(t)

STREAMS = 100


def with_server(binary, measure):
    with tempfile.TemporaryDirectory(prefix="agensio-quiet-") as d:
        srv = t.Server(binary, Path(d))
        try:
            return measure(srv)
        finally:
            srv.stop()


def h2_quiet(srv):
    before = t.rss_kb(srv.process.pid)
    c = t.H2(srv.ports["streamed"])
    try:
        w = t.Watched(c, "/quiet/15", STREAMS)
        w.take(4, lambda: len(w.pieces) == STREAMS)
        delivered = len(w.pieces)
        held = t.rss_kb(srv.process.pid) - before
        w.take(6)
        return delivered, len(w.reset), held
    finally:
        c.close()


def h2_senders(srv):
    c = t.H2(srv.ports["streamed"])
    try:
        t0, first = time.monotonic(), {}
        w = t.Watched(c, "/pause/14", 12)
        end = time.monotonic() + 8
        while time.monotonic() < end and len(first) < 12:
            w.take(0.05)
            for sid in w.pieces:
                first.setdefault(sid, time.monotonic() - t0)
        return (max(first.values()) - min(first.values())) if len(first) == 12 else None
    finally:
        c.close()


def h3_quiet(srv):
    before = t.rss_kb(srv.process.pid)
    c = t.H3(srv.ports["h3"])
    try:
        sts = [c.request("/quiet/15")[0] for _ in range(STREAMS)]
        c.pump(5, lambda: all(st["body"] or st["reset"] is not None for st in sts))
        delivered = sum(1 for st in sts if st["body"])
        held = t.rss_kb(srv.process.pid) - before
        c.pump(7)
        return delivered, sum(1 for st in sts if st["reset"] is not None), held
    finally:
        c.close()


def main():
    sides = [a.split("=", 1) for a in sys.argv[1:] if "=" in a]
    if not sides:
        raise SystemExit(__doc__)
    cpu = next((line.split(":", 1)[1].strip() for line in open("/proc/cpuinfo") if line.startswith("model name")), "?")
    print(f"# Quiet streamed answers on one connection, {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC\n")
    print(f"- machine: {platform.machine()}, {cpu}, {platform.system()} {platform.release()}")
    print(f"- command: bench/h2/quiet-streams.py {' '.join(sys.argv[1:])}")
    print("- one worker, idle_timeout 3 s, a proxied location with buffering = false; the origin sends a head and one piece")
    print(f"  and is quiet for 15 s; {STREAMS} answers on one connection, a fresh server for each row")
    for label, binary in sides:
        version = subprocess.run([binary, "--version"], capture_output=True, text=True).stdout.strip()
        print(f"- {label}: `{binary}` ({version})")
    print("\n| | " + " | ".join(label for label, _ in sides) + " |")
    print("|---|" + "---|" * len(sides))
    rows = {k: [] for k in ("h2d", "h2r", "h2m", "h2s", "h3d", "h3r", "h3m")}
    for _, binary in sides:
        d, r, m = with_server(binary, h2_quiet)
        rows["h2d"].append(f"{d} of {STREAMS}")
        rows["h2r"].append(str(r))
        rows["h2m"].append(f"{m / 1024:.1f} MB")
        s = with_server(binary, h2_senders)
        rows["h2s"].append("not all began" if s is None else f"{s:.2f} s")
        if t.QuicConnection is None:
            for k in ("h3d", "h3r", "h3m"):
                rows[k].append("aioquic missing")
            continue
        d, r, m = with_server(binary, h3_quiet)
        rows["h3d"].append(f"{d} of {STREAMS}")
        rows["h3r"].append(str(r))
        rows["h3m"].append(f"{m / 1024:.1f} MB")
    names = (("h2d", "HTTP/2: quiet answers that delivered their piece within 4 s"),
             ("h2r", "HTTP/2: answers the server reset in the next 6 s"),
             ("h2m", "HTTP/2: the server's memory for the open streams"),
             ("h2s", "HTTP/2: twelve answers sending every 0.3 s, first data of the last after the first"),
             ("h3d", "HTTP/3: quiet answers that delivered their piece within 5 s"),
             ("h3r", "HTTP/3: answers the server reset in the next 7 s"),
             ("h3m", "HTTP/3: the server's memory for the open streams"))
    for key, name in names:
        print(f"| {name} | " + " | ".join(rows[key]) + " |")


if __name__ == "__main__":
    main()
