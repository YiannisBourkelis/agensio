#!/usr/bin/env python3
"""full-hold.py PORT CONNECTIONS: HTTP/2 connections of 128 streams that ask for /big (100 KB) and take nothing; says "held", then waits until its input ends."""
import sys; sys.path.insert(0, "tests")
import importlib.util
spec = importlib.util.spec_from_file_location("h2o", "tests/h2o-flaws.py"); h2o = importlib.util.module_from_spec(spec); spec.loader.exec_module(h2o)
from hyperframe.frame import SettingsFrame
made = []
for _ in range(int(sys.argv[2])):
    c = h2o.H2(int(sys.argv[1])); c.send(SettingsFrame(0, settings={SettingsFrame.INITIAL_WINDOW_SIZE: 0}).serialize()); out = b""
    for _ in range(128): out += c.headers_frame([(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", "/big")], True)[1]
    c.send(out); c.barrier(20); made.append(c)
print("held", flush=True); sys.stdin.read()
