#!/usr/bin/env python3
"""The HTTP/3 attack suite (docs/design-http3.md 9.1): one function per row, each driving
aioquic's QUIC connection by hand over its own UDP socket so the suite can do what no load
tool does (update keys, change its port, retire ids, reset streams by the hundred, forge
packets, send garbage tokens) and assert the server's answer.

Usage: tests/h3-attacks.py BINARY [--retry always|auto] [--port N] [--rows a,b,c]
Each row starts a fresh binary on 127.0.0.1:PORT with the bench docroot and checks its
stderr for sanitizer reports after bounded shutdown; exit 1 when a row fails.
handshake-deadline and handshake-authenticated (audit 2.4: fail on alpha.115, pass from
alpha.116) check lifetimes via status connection-count deltas on isolated servers with
control sockets. connection-ceiling (audit 2.4: alpha.115 accepted QUIC handshakes past
server.max_connections, alpha.116 refuses them with CONNECTION_REFUSED) holds the TCP slots
and counts the refusals. handshake-budget (1024 half-open clients) requires explicit --rows
selection. What a client can make the server hold (the memory-safety review of 2026-11-19, each
failing on alpha.151 by the server's resident memory): oversized-headers (M6: a HEADERS frame over
max_header_size and 8 MB of it after the 431), crypto-after-handshake and crypto-old-level (M7:
4 MB of CRYPTO data after the handshake, and past the ClientHello in Initial packets),
never-acks (M8: PINGs until the server has sent 40,000 packets, none of them acknowledged),
receive-buffer-gap (M9: 4 MB on a stream whose receive buffer a byte ahead keeps from being read empty).
The handshake's rules (0.1.0-alpha.152): close-in-handshake and shutdown (RFC 9000 10.2.3: the close
of a connection still in its handshake in a packet of every level the client may hold keys for, an
application's close there as APPLICATION_ERROR without its reason), crypto-old-level and
crypto-level-change (RFC 9001 4.1.3: CRYPTO data that extends a level TLS has left, or is left
unread there when TLS moves on). flow-control-reset (RFC 9000 4.1, 4.5, 0.1.0-alpha.158): a RESET_STREAM
whose final size goes past the connection's window is FLOW_CONTROL_ERROR at that frame, as STREAM data
is; before, only at the next STREAM frame. flow-control-unsent (RFC 9000 19.9, 19.10, 0.1.0-alpha.170): what
arrives is held to the limits the server has sent, not to those it is about to send."""
import argparse
import collections
from contextlib import contextmanager, ExitStack
import json
import os
import random
import select
import selectors
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from aioquic.buffer import Buffer, encode_uint_var
from aioquic.h3 import connection as h3c
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic import events as qe
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import pull_quic_header, QuicPacketType
from aioquic.quic.packet import pull_ack_frame
from aioquic.quic.packet_builder import QuicPacketBuilder
from aioquic.tls import Epoch

from ports import free_port

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = ("127.0.0.1", 18443)  # the port and the directory of a run: main()
DIR = ""
LOG = None


def log(msg):
    print(msg, flush=True)


def readable(sock, timeout):
    # The 1024-client budget row puts the probe beyond select()'s FD_SETSIZE.
    with selectors.DefaultSelector() as poller:
        poller.register(sock, selectors.EVENT_READ)
        return bool(poller.select(timeout))


class Client:
    """One QUIC connection driven by hand: connect, request, pump."""

    def __init__(self, token=None, alpn="h3", max_stream_data=None, max_data=None, idle=10.0):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], verify_mode=ssl.CERT_NONE, server_name="localhost")
        cfg.idle_timeout = idle
        if token:
            cfg.token = token
        if max_stream_data:
            cfg.max_stream_data = max_stream_data
        if max_data:
            cfg.max_data = max_data
        self.quic = QuicConnection(configuration=cfg)
        self.h3 = h3c.H3Connection(self.quic)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.setblocking(False)
        self.events = []
        self.h3_events = []
        self.terminated = None
        self.ids_issued = 0
        self.received_on = {}  # socket -> datagrams
        self.kept = None  # a list: every datagram received, as it came
        self.drop_until = 0.0  # datagrams that arrive before this time are read and lost
        self.goaways = []  # the ids the server's GOAWAY frames named (aioquic passes over the frame)
        control_frame = self.h3._handle_control_frame

        def on_control_frame(frame_type, frame_data):
            if frame_type == 0x07:
                self.goaways.append(Buffer(data=frame_data).pull_uint_var())
            control_frame(frame_type, frame_data)

        self.h3._handle_control_frame = on_control_frame

    def now(self):
        return time.monotonic()

    def send_all(self):
        for data, addr in self.quic.datagrams_to_send(self.now()):
            self.sock.sendto(data, addr)

    def drain_events(self):
        while True:
            ev = self.quic.next_event()
            if ev is None:
                break
            self.events.append(ev)
            if isinstance(ev, qe.ConnectionTerminated):
                self.terminated = ev
            if isinstance(ev, qe.ConnectionIdIssued):
                self.ids_issued += 1
            for h in self.h3.handle_event(ev):
                self.h3_events.append(h)

    def pump(self, timeout, until=None):
        """Runs the connection for `timeout` seconds or until `until()` is true."""
        end = self.now() + timeout
        while True:
            self.send_all()
            self.drain_events()
            if until and until():
                return True
            if self.terminated:
                return False
            now = self.now()
            if now >= end:
                return False
            t = self.quic.get_timer()
            wait = end - now
            if t is not None:
                wait = max(0.0, min(wait, t - now))
            if readable(self.sock, wait):
                for _ in range(64):
                    try:
                        data, addr = self.sock.recvfrom(65536)
                    except BlockingIOError:
                        break
                    self.received_on[self.sock] = self.received_on.get(self.sock, 0) + 1
                    if self.kept is not None:
                        self.kept.append(data)
                    if self.now() < self.drop_until:
                        continue
                    self.quic.receive_datagram(data, addr, self.now())
            else:
                t = self.quic.get_timer()
                if t is not None and self.now() >= t:
                    self.quic.handle_timer(self.now())

    def connect(self, timeout=5.0):
        self.quic.connect(SERVER, self.now())
        ok = self.pump(timeout, lambda: any(isinstance(e, qe.HandshakeCompleted) for e in self.events))
        return ok

    def request(self, path="/", timeout=5.0, headers=None, end_stream=True):
        sid = self.quic.get_next_available_stream_id()
        fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path.encode())]
        if headers:
            fields += headers
        self.h3.send_headers(sid, fields, end_stream=end_stream)
        return sid

    def wait_response(self, sid, timeout=5.0):
        """Returns (status, body) once the stream ends, or (None, None)."""
        status = [None]
        body = [b""]
        done = [False]
        seen = set()

        def scan():
            for i, ev in enumerate(self.h3_events):
                if i in seen:
                    continue
                seen.add(i)
                if isinstance(ev, HeadersReceived) and ev.stream_id == sid:
                    for k, v in ev.headers:
                        if k == b":status":
                            status[0] = int(v)
                    if ev.stream_ended:
                        done[0] = True
                if isinstance(ev, DataReceived) and ev.stream_id == sid:
                    body[0] += ev.data
                    if ev.stream_ended:
                        done[0] = True
            return done[0]

        self.pump(timeout, scan)
        return status[0], body[0]

    def get(self, path="/", timeout=5.0):
        sid = self.request(path)
        return self.wait_response(sid, timeout)

    def close(self):
        try:
            self.quic.close()
            self.pump(0.3)
        finally:
            self.sock.close()

    def inject(self, frames):
        """Writes raw frames into the next packet (frames: (type, payload bytes) pairs), by
        riding on aioquic's PING writer, which runs inside an open packet."""
        quic = self.quic
        original = quic._write_ping_frame

        def patched(builder, uids=[], comment=""):
            original(builder, uids, comment)
            for ftype, payload in frames:
                buf = builder.start_frame(ftype, capacity=1 + len(payload))
                buf.push_bytes(payload)
            quic._write_ping_frame = original

        quic._write_ping_frame = patched
        quic.send_ping(7)
        self.send_all()

    def rebind(self):
        """A new socket, a new port: the NAT rebinding of RFC 9000 9.3."""
        old = self.sock
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.setblocking(False)
        old.close()


def packet_types(datagram):
    """The packets coalesced in a datagram, in order (RFC 9000 12.2): "initial", "handshake", "1rtt"."""
    out = []
    pos = 0
    while pos < len(datagram):
        if not datagram[pos] & 0x80:
            out.append("1rtt")  # a short header: the packet runs to the datagram's end
            break
        try:
            header = pull_quic_header(Buffer(data=datagram[pos:]), host_cid_length=8)
        except Exception:
            out.append("?")
            break
        out.append({QuicPacketType.INITIAL: "initial", QuicPacketType.HANDSHAKE: "handshake"}.get(header.packet_type, "?"))
        if header.packet_length <= 0:
            break
        pos += header.packet_length
    return out


def initial_close(quic, datagram):
    """The CONNECTION_CLOSE frame of the datagram's first packet when that is an Initial packet the
    client opens with its Initial keys and the frame is the packet's first: (frame type, error code,
    reason phrase), else None. For a client that never took the server's flight, so holds no other keys."""
    try:
        buf = Buffer(data=datagram)
        header = pull_quic_header(buf, host_cid_length=len(quic.host_cid))
        if header.packet_type != QuicPacketType.INITIAL:
            return None
        payload = quic._cryptos[Epoch.INITIAL].decrypt_packet(datagram[:header.packet_length], buf.tell(), 0)[1]
        frame = Buffer(data=payload)
        ftype = frame.pull_uint_var()
        if ftype not in (0x1C, 0x1D):
            return None
        code = frame.pull_uint_var()
        if ftype == 0x1C:
            frame.pull_uint_var()  # the type of the frame that failed
        return ftype, code, frame.pull_bytes(frame.pull_uint_var())
    except Exception:
        return None


# ---- rows ----

def row_handshake(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete: %s" % c.terminated
    status, body = c.get("/")
    ids = c.ids_issued
    c.close()
    want = os.path.getsize(os.path.join(ROOT, "bench", "www", "index.html"))
    if status != 200 or len(body) != want:
        return False, "GET / gave %s, %d bytes (the file has %d)" % (status, len(body or b""), want)
    # aioquic accepts 8 ids; the server issues its four (design 6.4): three NEW_CONNECTION_ID
    if ids < 3:
        return False, "expected 3 NEW_CONNECTION_ID frames, saw %d" % ids
    return True, "200, %d bytes, %d ids issued" % (want, ids)


def row_retry(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete: %s" % c.terminated
    retried = c.quic._retry_source_connection_id is not None
    status, body = c.get("/")
    c.close()
    if status != 200:
        return False, "GET / after the Retry gave %s" % status
    if args.retry == "always" and not retried:
        return False, "the server was to send a Retry and did not"
    if args.retry != "always" and retried:
        return False, "the server sent a Retry without load"
    return True, "retry seen: %s, then 200" % retried


def row_invalid_token(args):
    c = Client(token=b"not a token the server sealed")
    c.connect(timeout=3.0)
    t = c.terminated
    c.close()
    if t is None:
        return False, "no answer to a garbage token"
    if t.error_code != 0x0B:
        return False, "closed with 0x%x, expected INVALID_TOKEN" % t.error_code
    return True, "INVALID_TOKEN close"


def row_key_update(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    s1, _ = c.get("/")
    c.quic.request_key_update()
    s2, b2 = c.get("/style.css")
    s3, _ = c.get("/")
    c.close()
    if (s1, s2, s3) != (200, 200, 200) or len(b2) != 102430:
        return False, "requests around the key update: %s %s %s (%d bytes)" % (s1, s2, s3, len(b2 or b""))
    return True, "the server followed the key update; three answers"


def row_key_update_twice(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    # The server's delayed acknowledgement of the GET goes out first. Otherwise the first update's
    # packet can be the second ack-eliciting one, acknowledged at once under the new keys, which
    # makes the second update legal by RFC 9001 6.4: the row then failed on the slower sanitizer
    # build, five times in five, on every commit back to d579167b (2026-10-25).
    c.pump(0.2)
    c.quic.request_key_update()
    c.quic.send_ping(1)
    c.send_all()
    c.quic.request_key_update()  # a second flip before the first is acknowledged
    c.quic.send_ping(2)
    c.send_all()
    c.pump(1.0)
    t = c.terminated
    if t is None:
        # The server's KEY_UPDATE_ERROR close travels under the keys of the first update,
        # which a client two phases ahead cannot open: what it sees is a connection that
        # answers nothing more (the trace build logs "fail code=14").
        s, _ = c.get("/", timeout=2.0)
        c.close()
        return (s is None), "the connection answers nothing after the second update (%s)" % s
    c.close()
    if t.error_code != 0x0E:
        return False, "closed with 0x%x, expected KEY_UPDATE_ERROR" % t.error_code
    return True, "KEY_UPDATE_ERROR"


def row_rebind(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    s1, _ = c.get("/")
    c.rebind()
    before = c.received_on.get(c.sock, 0)
    s2, b2 = c.get("/style.css")
    after = c.received_on.get(c.sock, 0)
    s3, _ = c.get("/")
    c.close()
    if (s1, s2, s3) != (200, 200, 200) or len(b2) != 102430:
        return False, "requests around the port change: %s %s %s" % (s1, s2, s3)
    if after - before < 10:
        return False, "the 100 KB answer did not arrive on the new port"
    return True, "answers follow the client to its new port (%d datagrams there)" % (after - before)


def row_cid_retire(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    known = max(c.quic._peer_cid_sequence_numbers)
    c.quic.change_connection_id()
    s, _ = c.get("/")
    c.pump(0.3)
    more = max(c.quic._peer_cid_sequence_numbers) - known
    c.quic.change_connection_id()
    s2, _ = c.get("/")
    c.close()
    if s != 200 or s2 != 200:
        return False, "requests after retiring ids: %s %s" % (s, s2)
    if more < 1:
        return False, "no replacement id after a retirement"
    return True, "retired twice, %d replacement(s), answers continue" % more


def row_id_table(args):
    """The endpoint finds a connection by the first eight bytes of a packet's destination id. A
    client's first Initial carries an id of its own choosing, up to twenty bytes: one that shares
    its first eight bytes with an id of a live connection must make no connection and leave that
    connection where it is (0.1.0-alpha.151; before, the newcomer was registered over the entry,
    the connection behind it lost its packets and, with its last entry gone, was freed while the
    endpoint's timer heap still held it)."""
    if args.retry == "always":
        return True, "skipped: after a Retry the client's Initial carries the id the server chose"
    a = Client()
    if not a.connect():
        return False, "handshake did not complete"
    s0, _ = a.get("/")
    a.pump(0.3)  # the server's other ids arrive
    ids = [a.quic._peer_cid.cid] + [c.cid for c in a.quic._peer_cid_available]
    answered = 0
    for cid in ids:
        b = Client()
        chosen = cid + b"\x01"  # the same first eight bytes, one byte longer
        b.quic._peer_cid.cid = chosen
        b.quic._original_destination_connection_id = chosen
        b.quic.connect(SERVER, b.now())
        b.pump(0.4)
        answered += b.received_on.get(b.sock, 0)
        b.sock.close()
    s1, body = a.get("/")
    a.close()
    want = os.path.getsize(os.path.join(ROOT, "bench", "www", "index.html"))
    if s0 != 200 or s1 != 200 or len(body) != want:
        return False, "the first connection after %d Initials on its ids' first bytes: %s then %s" % (len(ids), s0, s1)
    if answered:
        return False, "%d datagram(s) answered an Initial whose id belongs to another connection's entry" % answered
    return True, "%d Initials on the ids' first eight bytes: none answered, the connection goes on" % len(ids)


def row_stateless_reset(args):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    dcid = bytes([0]) + os.urandom(7)  # worker 0's byte, an id nobody issued
    pkt = bytes([0x40 | random.randrange(0, 0x40)]) + dcid + os.urandom(31)  # 40 bytes
    s.sendto(pkt, SERVER)
    try:
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        s.close()
        return False, "no stateless reset for an unknown id"
    if len(data) != len(pkt) - 1 or (data[0] & 0xC0) != 0x40:
        s.close()
        return False, "reset of %d bytes for a %d-byte packet, first byte 0x%02x" % (len(data), len(pkt), data[0])
    tiny = bytes([0x40]) + dcid + os.urandom(12)  # 21 bytes: too small to answer
    s.sendto(tiny, SERVER)
    try:
        s.recvfrom(2048)
        s.close()
        return False, "a reset answered a 21-byte packet"
    except socket.timeout:
        pass
    s.close()
    return True, "39-byte reset for a 40-byte packet, none for 21 bytes"


def row_forged_flood(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    dcid = c.quic._peer_cid.cid
    forge = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    forge.bind(("127.0.0.1", 0))
    for _ in range(3000):
        forge.sendto(bytes([0x40]) + dcid + os.urandom(60), SERVER)
    forge.close()
    s, _ = c.get("/")
    c.close()
    if s != 200:
        return False, "the connection did not survive 3000 forged packets (%s)" % s
    return True, "3000 forged packets dropped, the connection answers"


def row_rapid_reset(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    for i in range(200):
        sid = c.request("/style.css", end_stream=True)
        c.quic.reset_stream(sid, 0x10C)
        if i % 20 == 19:
            c.send_all()
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None:
        return False, "200 resets in a second did not close the connection"
    if t.error_code != 0x107:
        return False, "closed with 0x%x, expected H3_EXCESSIVE_LOAD" % t.error_code
    return True, "H3_EXCESSIVE_LOAD after the reset budget"


def row_stream_flood(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.quic._remote_max_streams_bidi = 100000  # the client ignores what it was told
    for _ in range(300):
        c.request("/", end_stream=False)
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None:
        return False, "300 open streams did not close the connection"
    if t.error_code != 0x04:
        return False, "closed with 0x%x, expected STREAM_LIMIT_ERROR" % t.error_code
    return True, "STREAM_LIMIT_ERROR beyond MAX_STREAMS"


def row_control_stream(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    sid = c.h3._local_control_stream_id
    settings = h3c.encode_frame(h3c.FrameType.SETTINGS, h3c.encode_settings({}))
    c.quic.send_stream_data(sid, settings)
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None:
        return False, "a second SETTINGS did not close the connection"
    if t.error_code != 0x105:
        return False, "closed with 0x%x, expected H3_FRAME_UNEXPECTED" % t.error_code
    return True, "H3_FRAME_UNEXPECTED for a second SETTINGS"


def row_handshake_flood(args):
    """Initials that never continue: the half-open budget answers with Retry past 512 in
    "auto", and the server keeps answering real clients."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.setblocking(False)
    sent = 0
    retries = 0
    others = 0
    t0 = time.monotonic()
    for i in range(1500):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE)
        q = QuicConnection(configuration=cfg)
        q.connect(SERVER, time.monotonic())
        for data, addr in q.datagrams_to_send(time.monotonic()):
            s.sendto(data, addr)
            sent += 1
        if i % 50 == 49:
            while True:
                try:
                    data, _ = s.recvfrom(65536)
                except BlockingIOError:
                    break
                if data[0] & 0xF0 == 0xF0:
                    retries += 1
                else:
                    others += 1
    time.sleep(0.5)
    while True:
        try:
            data, _ = s.recvfrom(65536)
        except BlockingIOError:
            break
        if data[0] & 0xF0 == 0xF0:
            retries += 1
        else:
            others += 1
    s.close()
    took = time.monotonic() - t0
    c = Client()
    ok = c.connect()
    st, _ = c.get("/") if ok else (None, None)
    c.close()
    if not ok or st != 200:
        return False, "a real client failed after the flood (%s)" % st
    if args.retry == "auto" and retries == 0:
        return False, "no Retry seen after %d Initials (auto sends it past 512 half-open)" % sent
    return True, "%d Initials in %.1fs: %d Retry, %d other answers; a real client gets 200" % (sent, took, retries, others)


class HalfOpenClient:
    def __init__(self, sock, quic, server_cid, born, forged):
        self.sock, self.quic, self.server_cid = sock, quic, server_cid
        self.born, self.forged = born, forged
        self.packet_number = 1000

    def initial_ping(self):
        # RFC 9001 5.2 / RFC 9000 17.2.2: fresh packet numbers, the original
        # Initial keys, and PING only. Never replay a duplicate or send Finished.
        number = self.packet_number
        self.packet_number += 1
        crypto = self.quic._cryptos[Epoch.INITIAL]
        builder = QuicPacketBuilder(host_cid=self.quic.host_cid, peer_cid=self.server_cid,
                                   version=1, is_client=True, max_datagram_size=1200, packet_number=number)
        builder.start_packet(QuicPacketType.INITIAL, crypto)
        builder.start_frame(0x01, capacity=1)
        datagrams, _ = builder.flush()
        assert len(datagrams) == 1 and len(datagrams[0]) == 1200
        self.sock.sendto(datagrams[0], SERVER)
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            if not readable(self.sock, max(0, deadline - time.monotonic())):
                break
            data, addr = self.sock.recvfrom(65536)
            assert addr == SERVER
            pos = 0
            while pos < len(data) and data[pos] & 0xC0 == 0xC0:
                buf = Buffer(data=data[pos:])
                header = pull_quic_header(buf)
                if header.packet_type == QuicPacketType.INITIAL:
                    _, payload, _, _ = crypto.recv.decrypt_packet(
                        data[pos:pos + header.packet_length], buf.tell(), 0)
                    frames = Buffer(data=payload)
                    while not frames.eof():
                        kind = frames.pull_uint_var()
                        if kind in (0, 1):
                            continue
                        if kind == 2:
                            ranges, _ = pull_ack_frame(frames)
                            if number in ranges:
                                return number
                        elif kind == 6:
                            frames.pull_uint_var()  # CRYPTO offset
                            frames.pull_bytes(frames.pull_uint_var())
                        else:
                            raise AssertionError("unexpected Initial frame: 0x%x" % kind)
                pos += header.packet_length
        raise AssertionError("fresh Initial PING %d was not acknowledged (decryption not proven)" % number)


@contextmanager
def half_open_client():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE,
                            server_name="localhost", idle_timeout=60)
    q = QuicConnection(configuration=cfg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        q.connect(SERVER, time.monotonic())
        deadline = time.monotonic() + 3
        while True:
            pending = q.datagrams_to_send(time.monotonic())
            assert pending, "no client Initial to send"
            born = time.monotonic()
            for data, addr in pending:
                sock.sendto(data, addr)
            assert time.monotonic() < deadline, "half-open setup exceeded 3 s"
            data, addr = sock.recvfrom(65536)
            assert addr == SERVER, "unexpected QUIC peer"
            header = pull_quic_header(Buffer(data=data))
            if header.packet_type == QuicPacketType.RETRY:
                # Verify and answer Retry, but never feed the server's TLS flight to q:
                # that would let aioquic emit Finished and invalidate the half-open test.
                q.receive_datagram(data, addr, time.monotonic())
                continue
            assert header.packet_type == QuicPacketType.INITIAL, "server did not send an Initial"
            assert header.destination_cid == q.host_cid, "server Initial addressed another client"
            assert len(header.source_cid) == 8, "unexpected server connection id"
            # RFC 9000 17.2.4: a routed Handshake header with bogus ciphertext. An
            # unknown Handshake cannot allocate a fresh connection after the old one
            # expires, unlike a corrupted Initial (which would spoil the status delta).
            forged = (b"\xe0\x00\x00\x00\x01" + bytes([len(header.source_cid)]) + header.source_cid
                      + bytes([len(q.host_cid)]) + q.host_cid + encode_uint_var(64) + bytes(64))
            assert pull_quic_header(Buffer(data=forged)).packet_type == QuicPacketType.HANDSHAKE
            yield HalfOpenClient(sock, q, header.source_cid, born, forged)
            return


def server_status(args):
    result = subprocess.run([args.binary, "ctl", "status", "--socket",
                             os.path.join(DIR, "control.sock")],
                            check=True, capture_output=True, text=True, timeout=2)
    return json.loads(result.stdout)


def status_connections(args):
    value = server_status(args)["connections"]
    assert isinstance(value, (int, float)) and value >= 0 and int(value) == value, "invalid connection count"
    return int(value)


def wait_delta(args, baseline, want, deadline):
    while True:
        delta = status_connections(args) - baseline
        if delta == want or time.monotonic() >= deadline:
            return delta
        time.sleep(0.05)


def live_probe(timeout=2):
    c = Client()
    try:
        connected = c.connect(timeout=timeout)
        status, body = c.get("/", timeout=timeout) if connected else (None, None)
        return connected and status == 200 and len(body or b"") == os.path.getsize(
            os.path.join(ROOT, "bench", "www", "index.html"))
    finally:
        c.close()


def row_handshake_deadline(args):
    # This row runs first when selected: only its known clients and status requests
    # exist. Status has no half-open field; keep that distinction explicit.
    baseline = status_connections(args)

    failures = []
    for dribble in (False, True):
        name = "undecryptable-dribble" if dribble else "silent-control"
        assert wait_delta(args, baseline, 0, time.monotonic() + 2) == 0, "server not isolated before " + name
        with half_open_client() as pending:
            sock, forged, born = pending.sock, pending.forged, pending.born
            assert wait_delta(args, baseline, 1, born + 3) == 1, "server did not allocate exactly one half-open connection"
            c = Client()
            try:
                assert c.connect(timeout=2), "new handshake refused while a half-open client exists"
                status, body = c.get("/", timeout=2)
                assert status == 200 and len(body or b"") == os.path.getsize(
                    os.path.join(ROOT, "bench", "www", "index.html")), "new client's GET failed"
            finally:
                c.close()
            assert wait_delta(args, baseline, 1, born + 5) == 1, "probe did not retire, or half-open connection disappeared early"
            sent = 0
            closed = None
            # Closed at 15 s, gone after the closing state (three probe timeouts, RFC 9000 10.2: 3 s here).
            # The client is not told: the server has sent it three times what it sent (8.1).
            deadline = born + 19.5
            while time.monotonic() < deadline:
                if dribble and time.monotonic() >= born + 14 * (sent + 1):
                    sock.sendto(forged, SERVER)
                    sent += 1
                delta = status_connections(args) - baseline
                assert delta in (0, 1), "unexpected status connection delta: %d" % delta
                if delta == 0:
                    closed = time.monotonic() - born
                    break
                time.sleep(0.05)
            good = closed is not None and 14.5 <= closed <= 19.2 and sent == int(dribble)
            state = "still allocated at 19.5 s" if closed is None else "retired at %.3f s" % closed
            log("  %s %s: %s; %d undecryptable datagrams; new handshake and GET passed" %
                ("PASS" if good else "FAIL", name, state, sent))
            if not good:
                failures.append(name)
    return not failures, ("deadline failed: " + ", ".join(failures) if failures else
                          "both half-open status deltas retired after 15 s, new handshakes accepted")


def row_handshake_authenticated(args):
    baseline = status_connections(args)
    with half_open_client() as pending:
        assert wait_delta(args, baseline, 1, pending.born + 3) == 1, "half-open connection not allocated"
        first = pending.initial_ping()
        log("  authenticated Initial PING %d acknowledged" % first)
        time.sleep(max(0, pending.born + 14 - time.monotonic()))
        assert time.monotonic() < pending.born + 14.5, "fixture missed the pre-deadline send"
        second = pending.initial_ping()
        log("  authenticated Initial PING %d acknowledged at %.3f s" %
            (second, time.monotonic() - pending.born))
        # Closed at 15 s, gone after the closing state (three probe timeouts, RFC 9000 10.2: 3 s here). The
        # server announced a longer idle timeout by then, so it owes the client a close (10.1).
        told = close = None
        while told is None and readable(pending.sock, max(0, pending.born + 16.5 - time.monotonic())):
            close = initial_close(pending.quic, pending.sock.recvfrom(65536)[0])
            if close:
                told = time.monotonic() - pending.born
        remaining = wait_delta(args, baseline, 0, pending.born + 19.5)
        age = time.monotonic() - pending.born
        assert live_probe(), "fresh handshake/GET failed after deadline"
        if told is None or not 14.5 <= told <= 16 or close[:2] != (0x1C, 0):
            return False, "expected a close with NO_ERROR at 15 s, got %s at %s s" % (close, told)
        return remaining == 0 and 14.5 <= age <= 19.2, (
            "both fresh Initials ACKed, no Finished sent; closed with NO_ERROR at %.3f s, status delta %d at %.3f s; new GET works" %
            (told, remaining, age))


def row_handshake_budget(args):
    baseline = status_connections(args)
    with ExitStack() as stack:
        clients = []
        for _ in range(1024):
            clients.append(stack.enter_context(half_open_client()))
            assert time.monotonic() - clients[0].born < 10, "1024-client setup exceeded 10 s"
        first, last = clients[0].born, clients[-1].born
        assert wait_delta(args, baseline, 1024, first + 11) == 1024, "half-open budget was not filled exactly"
        blocked = Client()
        try:
            assert not blocked.connect(timeout=0.5), "a 1025th handshake fit in a full half-open budget"
        finally:
            blocked.sock.close()
        log("  1024 half-open connections in %.3f s; 1025th handshake blocked at capacity" % (last - first))
        sent = 0
        first_drop = None
        remaining = 1024
        while time.monotonic() < last + 19.5:
            while sent < len(clients) and time.monotonic() >= clients[sent].born + 14:
                pending = clients[sent]
                assert time.monotonic() < pending.born + 14.75, "fixture missed a pre-deadline dribble"
                pending.sock.sendto(pending.forged, SERVER)
                sent += 1
            remaining = status_connections(args) - baseline
            assert 0 <= remaining <= 1024, "unaccounted connections in budget sample"
            if remaining < 1024 and first_drop is None:
                first_drop = time.monotonic() - first
            if remaining == 0:
                break
            time.sleep(0.02)
        age = time.monotonic() - last
        accepted = live_probe(timeout=1)
        good = (remaining == 0 and sent == 1024 and first_drop is not None
                and 14.5 <= first_drop <= 19.2 and age <= 19.2 and accepted)
        return good, ("dribbles=%d remaining=%d first_drop=%s s, last cohort age=%.3f s; "
                      "new handshake/GET after deadline=%s" % (sent, remaining, first_drop, age, accepted))


def row_connection_ceiling(args):
    baseline = status_connections(args)
    with ExitStack() as stack:
        for _ in range(3):
            stack.enter_context(socket.create_connection((SERVER[0], SERVER[1] + 1), timeout=2))
        assert wait_delta(args, baseline, 3, time.monotonic() + 2) == 3, "three TCP slots not occupied"
        with socket.create_connection((SERVER[0], SERVER[1] + 1), timeout=2) as sock:
            reply = b""
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                reply += data
                assert len(reply) <= 4096
            assert reply.startswith(b"HTTP/1.1 503 ") and b"Retry-After:" in reply, repr(reply)
        with socket.create_connection(SERVER, timeout=2) as sock:
            assert sock.recv(1) == b"", "TLS TCP connection was not refused before handshake"
        accepted = 0
        refused = 0
        for _ in range(2):
            c = Client()
            stack.callback(c.close)
            if c.connect(timeout=1):
                status, body = c.get("/", timeout=1)
                assert status == 200 and body, "accepted over-limit QUIC connection could not serve"
                accepted += 1
            elif c.terminated is not None and c.terminated.error_code == 0x2:  # CONNECTION_REFUSED, RFC 9000 20.1
                refused += 1
        facts = server_status(args)
        assert facts["max_connections"] == 3 and facts["connections_refused"] >= 2, str(facts)
        delta = facts["connections"] - baseline
        assert delta == 3 + accepted, "status does not account for the held TCP and QUIC connections"
        return accepted == 0 and refused == 2, ("ceiling=3, three TCP slots held; extra TCP plain=503, TLS=EOF; "
                                                "extra QUIC handshakes with GET=%d/2, CONNECTION_REFUSED=%d/2, "
                                                "connection delta=%d, refusals=%d" %
                                                (accepted, refused, delta, facts["connections_refused"]))


def varint(v):
    return encode_uint_var(v)


def row_expect_close(name, frames, code, what):
    """A row that injects frames and expects the connection closed with `code`."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    c.inject(frames)
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None:
        return False, "%s did not close the connection" % what
    if t.error_code != code:
        return False, "closed with 0x%x, expected 0x%x" % (t.error_code, code)
    return True, "0x%x for %s" % (code, what)


def row_glitches(args):
    # 101 MAX_DATA frames that raise nothing: the glitch budget is 100 (design 9.1).
    return row_expect_close("glitches", [(0x10, varint(1))] * 101, 0x0A, "101 credit updates that raise nothing")


def row_optimistic_ack(args):
    # An ACK of packet 1,000,000, never sent (RFC 9000 13.1, 21.4).
    return row_expect_close("optimistic-ack", [(0x02, varint(1000000) + varint(0) + varint(0) + varint(0))], 0x0A,
                            "an acknowledgement of a packet never sent")


def row_cid_flood(args):
    # A fifth active id from the peer (the handshake's plus aioquic's three, then this one).
    frames = [(0x18, varint(seq) + varint(0) + bytes([8]) + os.urandom(8) + os.urandom(16)) for seq in (20, 21)]
    return row_expect_close("cid-flood", frames, 0x09, "a fifth active connection id")


def row_retire_unissued(args):
    return row_expect_close("retire-unissued", [(0x19, varint(99))], 0x0A, "retiring a sequence never issued")


def row_retire_in_use(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    seq = c.quic._peer_cid.sequence_number
    c.inject([(0x19, varint(seq))])
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None or t.error_code != 0x0A:
        return False, "retiring the id in use gave %s" % (t and hex(t.error_code))
    return True, "PROTOCOL_VIOLATION for retiring the id the packet came to"


def row_flow_control(args):
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    sid = c.quic.get_next_available_stream_id()
    # STREAM with offset and length (type 0x0e): one byte at offset 1 MB, beyond the window.
    c.inject([(0x0E, varint(sid) + varint(1 << 20) + varint(1) + b"x")])
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None or t.error_code != 0x03:
        return False, "data beyond the window gave %s" % (t and hex(t.error_code))
    return True, "FLOW_CONTROL_ERROR for data beyond the stream's window"


def row_flow_control_reset(args):
    """A RESET_STREAM's final size counts against the connection's window as STREAM data does (RFC 9000
    4.5: the final size is the credit the stream consumed; 4.1: a sender that goes past MAX_DATA is a
    FLOW_CONTROL_ERROR). Two uploads each reset with a final size of 600 KB, within each stream's window
    (1 MB, max_body_size) and together past the connection's (1 MB): the connection is closed with
    FLOW_CONTROL_ERROR. Until 0.1.0-alpha.158 only STREAM frames were held to it. The resets go once
    both answers have been acknowledged, when the server reads the uploads no more and gives a reset's
    credit back at once: until 0.1.0-alpha.170 that raised the limit the second reset of the same
    packet was held to, before any MAX_DATA said so (19.9: the value the receiver has sent)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    size = 600 * 1024
    sids = [c.request("/", headers=[(b"content-length", str(size).encode())], end_stream=False) for _ in range(2)]
    c.quic._remote_max_data = 1 << 30  # so that aioquic writes the header sections whatever its own count
    c.pump(5.0, lambda: all(c.quic._streams[s].max_stream_data_remote >= size for s in sids) or c.terminated is not None)
    c.pump(0.5)  # the answers and their acknowledgements
    if c.terminated:
        return False, "the connection closed before the resets: 0x%x" % c.terminated.error_code
    # RESET_STREAM (type 0x04): stream id, application error code, final size.
    c.inject([(0x04, varint(s) + varint(0x10C) + varint(size)) for s in sids])
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None or t.error_code != 0x03:
        return False, "final sizes past the connection's window gave %s" % (t and hex(t.error_code))
    # The close names the frame that broke the limit (RFC 9000 19.19): the RESET_STREAM itself, not a
    # STREAM frame that came after it on the count the reset had raised.
    if t.frame_type != 0x04:
        return False, "FLOW_CONTROL_ERROR only at a later frame (type 0x%x, %s), not at the RESET_STREAM" % (
            t.frame_type or 0, t.reason_phrase)
    return True, "FLOW_CONTROL_ERROR at the RESET_STREAM whose final size went past the connection's window"


def row_flow_control_unsent(args):
    """A stream's data is held to the largest MAX_STREAM_DATA the server has sent (RFC 9000 19.10), not to
    one it is about to send. On a stream the server reads as it comes (a reserved type's, RFC 9114
    6.2.3), one packet carries the bytes that complete a quarter of the window, which is when the
    credit goes back, and one byte past the limit the client knows: FLOW_CONTROL_ERROR. Until
    0.1.0-alpha.170 the byte was held to the new limit and taken."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
    c.quic.send_stream_data(sid, b"\x21")  # a reserved stream type (0x1f * 0 + 0x21)
    c.pump(0.2)
    stream = c.quic._streams[sid]
    limit = stream.max_stream_data_remote
    off, quarter = 1, limit // 4
    while off < quarter - 100:
        n = min(1000, quarter - 100 - off)
        inject_one(c, [(0x0E, varint(sid) + varint(off) + varint(n) + bytes(n))])
        off += n
    c.pump(0.2)
    if c.terminated or stream.max_stream_data_remote != limit:
        return False, "before the quarter of the window: limit %d, then %d, %s" % (limit, stream.max_stream_data_remote, c.terminated)
    c.inject([(0x0E, varint(sid) + varint(off) + varint(200) + bytes(200)), (0x0E, varint(sid) + varint(limit) + varint(1) + b"x")])
    c.pump(2.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    if t is None or t.error_code != 0x03:
        return False, "a byte past the %d the server had sent gave %s" % (limit, t and hex(t.error_code))
    return True, "FLOW_CONTROL_ERROR for a byte past the last MAX_STREAM_DATA sent, the next one due"


def body_bytes(c, sid, at_least, timeout=5.0):
    """Pumps until `at_least` body bytes of stream `sid` arrived; returns how many did."""
    got = [0]
    seen = [0]

    def scan():
        for ev in c.h3_events[seen[0]:]:
            if isinstance(ev, DataReceived) and ev.stream_id == sid:
                got[0] += len(ev.data)
        seen[0] = len(c.h3_events)
        return got[0] >= at_least

    c.pump(timeout, scan)
    return got[0]


def reset_arrived(c, sid):
    return any(isinstance(e, qe.StreamReset) and e.stream_id == sid for e in c.events)


def row_stop_sending_large(args):
    """STOP_SENDING on a 10 MB download after its first bytes (a browser leaving the page): the
    server's RESET_STREAM gives the bytes it sent as the final size (RFC 9000 4.5), within the
    client's window, and the connection answers the next request. Before 0.1.0-alpha.142 it gave
    the whole answer's length, beyond the window: the client closed with FLOW_CONTROL_ERROR."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    sid = c.request("/big.bin")
    if body_bytes(c, sid, 16384) < 16384:
        c.close()
        return False, "no bytes of /big.bin"
    c.quic.stop_stream(sid, 0x10C)
    c.pump(2.0, lambda: reset_arrived(c, sid) or c.terminated is not None)
    reset = reset_arrived(c, sid)
    status, _ = (None, None) if c.terminated else c.get("/")
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the client closed the connection with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if not reset:
        return False, "no RESET_STREAM after STOP_SENDING"
    if status != 200:
        return False, "the next request gave %s" % status
    return True, "RESET_STREAM within the window, the next request answered"


def row_reset_lost(args):
    """A RESET_STREAM that is lost is sent again until the client acknowledges it (RFC 9000 3.1,
    13.3). The client sends STOP_SENDING on a 10 MB download, then loses every datagram for a second,
    the server's RESET_STREAM among them, then reads again: the reset must come. Until
    0.1.0-alpha.143 the stream counted as done once its RESET_STREAM was in a packet and was closed,
    so a lost reset was never sent again: the request stayed open on the client, and a fetch or
    event stream the server had cut hung in the browser (the test VPS's report on alpha.142, F1)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    sid = c.request("/big.bin")
    if body_bytes(c, sid, 16384) < 16384:
        c.close()
        return False, "no bytes of /big.bin"
    c.quic.stop_stream(sid, 0x10C)
    c.send_all()
    c.drop_until = c.now() + 1.0
    c.pump(1.0, lambda: c.terminated is not None)
    lost = reset_arrived(c, sid)
    c.pump(4.0, lambda: reset_arrived(c, sid) or c.terminated is not None)
    reset = reset_arrived(c, sid)
    status, _ = (None, None) if c.terminated else c.get("/")
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the connection closed with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if lost:
        return False, "the RESET_STREAM arrived while every datagram was dropped (the row tests nothing)"
    if not reset:
        return False, "the RESET_STREAM lost with the dropped datagrams never came again (4 s)"
    if status != 200:
        return False, "the next request gave %s" % status
    return True, "the lost RESET_STREAM came again, the next request answered"


def row_reset_in_queue(args):
    """A stream reset while it still has bytes to send leaves the connection's send queue: a request
    sent together with the STOP_SENDING of an answer still sending is answered, and so is the next.
    Before 0.1.0-alpha.142 the reset stream stayed linked in the queue, and once it closed the
    streams queued behind it were never sent."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    a = c.request("/style.css")  # 100 KB: several round trips under the first congestion window
    if body_bytes(c, a, 1) < 1:
        c.close()
        return False, "no bytes of /style.css"
    b = c.request("/")
    c.quic.stop_stream(a, 0x10C)  # in the same datagram as b's request
    status_b, body_b = c.wait_response(b, 5.0)
    status_c, _ = (None, None) if c.terminated or status_b is None else c.get("/")
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the client closed the connection with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if status_b != 200:
        return False, "the request sent with the STOP_SENDING: %s after %d bytes" % (status_b, len(body_b or b""))
    if status_c != 200:
        return False, "the next request: %s" % status_c
    return True, "the requests queued behind a reset stream answered"


def row_reset_then_credit(args):
    """Credit for a stream the server reset: no byte of it goes out again (RFC 9000 4.5, no data at
    or beyond the final size). The request keeps its own side open (no FIN after the HEADERS), so the
    stream lives on after the reset. Before 0.1.0-alpha.142 a MAX_STREAM_DATA put it back in the send
    queue and its next bytes went out after the RESET_STREAM."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    sid = c.request("/big.bin", end_stream=False)
    if body_bytes(c, sid, 16384) < 16384:
        c.close()
        return False, "no bytes of /big.bin"
    c.quic.stop_stream(sid, 0x10C)
    c.pump(2.0, lambda: reset_arrived(c, sid) or c.terminated is not None)
    reset = reset_arrived(c, sid)
    if reset and c.terminated is None:
        c.inject([(0x10, varint(64 << 20)), (0x11, varint(sid) + varint(64 << 20))])  # MAX_DATA, MAX_STREAM_DATA
        c.pump(1.0, lambda: c.terminated is not None)
    status, _ = (None, None) if c.terminated else c.get("/")
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the client closed the connection with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if not reset:
        return False, "no RESET_STREAM after STOP_SENDING"
    if status != 200:
        return False, "the next request gave %s" % status
    return True, "nothing sent on the reset stream after the credit"


def stream_sets(c):
    """The streams that got their head, and those that got body bytes."""
    heads = {ev.stream_id for ev in c.h3_events if isinstance(ev, HeadersReceived)}
    bodies = {ev.stream_id for ev in c.h3_events if isinstance(ev, DataReceived) and ev.data}
    return heads, bodies


def row_file_windows(args):
    """Twenty downloads on one connection of a file above cache.max_file_size, which the server reads
    through a 64 KB window per stream: at most sixteen hold one at a time (design-http3 6.10), the
    others send their head and wait. The client grants each stream 64 KB and never more, so every
    holder stops, its window held, until the server cancels it for making no progress (idle_timeout
    3 s here); then the four that waited get their windows and their bytes. They are not cancelled
    with the holders: the connection's cap held them back, not the client. Until 0.1.0-alpha.143
    every stream read through a window of its own, at once, and kept it in the stream pool until the
    connection closed: 128 such streams held 8 MB."""
    c = Client(max_stream_data=65536, max_data=16 << 20)
    if not c.connect():
        return False, "handshake did not complete"
    c.quic._write_stream_limits = lambda *a, **k: None  # no MAX_STREAM_DATA: 64 KB a stream
    sids = [c.request("/big.bin") for _ in range(20)]
    c.pump(1.5, lambda: len(stream_sets(c)[1]) > 16)
    heads, bodies = stream_sets(c)
    if len(heads) != 20 or len(bodies) != 16:
        c.close()
        return False, "%d heads and %d bodies under way of 20 downloads, expected 20 and 16" % (len(heads), len(bodies))
    holders = set(bodies)
    waiting = set(sids) - holders
    end = c.now() + 10.0
    while not all(reset_arrived(c, s) for s in holders):
        if c.terminated or c.now() > end:
            t = c.terminated
            c.close()
            return False, "the sixteen stalled holders were not cancelled in 10 s%s" % (
                t and " (closed: %s)" % t.reason_phrase or "")
        c.pump(0.5, lambda: all(reset_arrived(c, s) for s in holders))
    early = [s for s in waiting if reset_arrived(c, s)]
    c.pump(2.0, lambda: waiting <= stream_sets(c)[1])
    late = waiting - stream_sets(c)[1]
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the connection closed with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if early:
        return False, "%d streams waiting for a window were cancelled with the holders" % len(early)
    if late:
        return False, "%d waiting streams got no bytes after the holders' windows came free" % len(late)
    return True, "16 windows, the 4 waiting streams served once the stalled holders were cancelled"


def row_slow_lossy_link(args):
    """A link that turned slow and lost a packet (a phone that left the wifi): the 64 KB the client's
    window lets go of a 120 KB answer come out a packet every 0.2 s, 9 s in all, without the first,
    whose bytes, sent again, wait behind the others. Packets arrive and are acknowledged all the
    while, so the answer must come whole, idle_timeout being 3 s here. Until 0.1.0-alpha.170 only
    bytes acknowledged without a gap before them counted: "the client took nothing of the answer"."""
    with open(os.path.join(ROOT, "bench", "www", "big.bin"), "rb") as f:
        data = f.read(120000)
    c = Client(max_stream_data=65536)
    if not c.connect():
        return False, "handshake did not complete"
    _, first = c.wait_response(c.request("/big.bin", headers=[(b"range", b"bytes=0-2999999")]), 10.0)
    if len(first) != 3000000:  # it opens the congestion window, so that the 64 KB leave at once
        c.close()
        return False, "%d bytes of the first download" % len(first)
    c.quic._write_stream_limits = lambda *a, **k: None  # more credit comes with bytes read in order: none yet
    sid = c.request("/big.bin", headers=[(b"range", b"bytes=0-%d" % (len(data) - 1))])
    c.send_all()
    link, lost, arrived = collections.deque(), False, 0
    out = began = c.now()
    body = lambda: b"".join(e.data for e in c.h3_events if isinstance(e, DataReceived) and e.stream_id == sid)
    while len(body()) < len(data) and not reset_arrived(c, sid) and not c.terminated and c.now() < began + 15:
        if readable(c.sock, max(0.0, out - c.now())):
            packet = c.sock.recvfrom(65536)[0]
            if not lost and len(packet) > 1000:
                lost = True
            else:
                link.append(packet)
        elif c.now() >= out:
            out = c.now() + (0.2 if arrived < 45 else 0.01)
            if link:
                c.quic.receive_datagram(link.popleft(), SERVER, c.now())
                arrived += 1
            c.drain_events()
            if body() and "_write_stream_limits" in vars(c.quic):
                del c.quic._write_stream_limits
            c.send_all()
    got, took, t = body(), c.now() - began, c.terminated
    c.close()
    if t is not None:
        return False, "the connection closed with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    if got != data:
        return False, "%d of %d bytes after %.1f s and %d packets" % (len(got), len(data), took, arrived)
    if took < 8:
        return False, "whole after %.1f s already: the row tests nothing" % took
    return True, "whole after %.1f s and %d packets" % (took, arrived)


def row_file_windows_queue(args):
    """Twenty range requests on one connection, 100 KB each at different places of a file above
    cache.max_file_size: sixteen take a window, four wait, and each starts as one finishes; all twenty
    arrive whole and right."""
    with open(os.path.join(ROOT, "bench", "www", "big.bin"), "rb") as f:
        data = f.read()
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    size = 100000
    want = {}
    for k in range(20):
        start = k * 400000 + 7
        sid = c.request("/big.bin", headers=[(b"range", b"bytes=%d-%d" % (start, start + size - 1))])
        want[sid] = data[start:start + size]
    got = {sid: c.wait_response(sid, 10.0) for sid in want}
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the connection closed with 0x%x (%s)" % (t.error_code, t.reason_phrase)
    bad = [(sid, st, len(b or b"")) for sid, (st, b) in got.items() if st != 206 or b != want[sid]]
    if bad:
        return False, "%d of 20 ranges wrong, the first: stream %d status %s, %d bytes" % (len(bad), *bad[0])
    return True, "20 ranges of 100 KB through 16 windows, all whole"


# ---- the idle timer (RFC 9000 10.1) ----

def ends_by_itself(c):
    """aioquic's own idle timer out of the way: the server's is what a row measures. aioquic does not
    restart its timer at a send, and ends the connection itself when it expires."""
    c.quic._configuration.idle_timeout = c.quic._remote_max_idle_timeout = 30.0

@contextmanager
def slow_origin(port, seconds):
    """An application on 127.0.0.1:PORT that answers each request after `seconds`."""
    listener = socket.create_server(("127.0.0.1", port), reuse_port=False)

    def answer(conn):
        with conn:
            conn.recv(65536)
            time.sleep(seconds)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=answer, args=(conn,), daemon=True).start()

    accepting = threading.Thread(target=serve, daemon=True)
    accepting.start()
    try:
        yield
    finally:
        listener.shutdown(socket.SHUT_RDWR)  # wakes accept(), which would keep the port after a close
        accepting.join()
        listener.close()


def row_idle_unused(args):
    """A connection with no request open is kept for the timeout the server announced, at least 30 s, and
    not only for idle_timeout (2 s here). The server cannot tell a client that has finished from one whose
    program still reads: QUIC has confirmed the whole answer by then, and a close makes the client drop what
    the program has not read yet (RFC 9000 10.2). So a client that sends nothing for 3 s after its answer is
    told nothing meanwhile, its next request is answered, and one that announced 3 s itself is let go
    silently after those (RFC 9000 10.1, RFC 9114 5.1). A page the application takes 4 s for reaches a client
    that sends nothing meanwhile, the server silent too. 0.1.0-alpha.170 ended the first connection at
    idle_timeout, with a GOAWAY and H3_NO_ERROR, and cut every download curl had not read to its end."""
    with slow_origin(args.port + 1, 4.0):
        done, brief, waiting = Client(), Client(idle=3.0), Client()
        clients = (done, brief, waiting)
        for c in clients:
            if not c.connect():
                return False, "handshake did not complete"
        announced = done.quic._remote_max_idle_timeout
        if announced != 30.0:
            return False, "the server announced an idle timeout of %.0f s, expected 30" % announced
        for c in clients:
            ends_by_itself(c)
        for c in (done, brief):
            if (got := c.get("/")[0]) != 200:
                return False, "the first request gave %s" % got
        page = waiting.request("/slow")
        end = done.now() + 0.7
        while done.now() < end:  # the packets the handshake and the first answers still owe
            for c in clients:
                c.pump(0.02)
        before = [sum(c.received_on.values()) for c in clients]
        end = done.now() + 3.0
        while done.now() < end:
            for c in clients:
                c.pump(0.02)
        quiet = [sum(c.received_on.values()) - n for c, n in zip(clients, before)]
        ended, goaways = done.terminated, done.goaways
        again = done.get("/")[0] if ended is None else None
        late = brief.get("/", 1.0)[0] if brief.terminated is None else "a close"
        status, body = waiting.wait_response(page, 2.5)
        for c in clients:
            c.close()
    if ended is not None or goaways:
        return False, "a connection with no request open was ended within 3.7 s: %s, GOAWAY for %s" % (
            "0x%x (%s)" % (ended.error_code, ended.reason_phrase) if ended else "no close", goaways)
    if again != 200:
        return False, "the next request 3.7 s after the last gave %s" % again
    if late is not None:
        return False, "a client that announced 3 s got %s after 3.7 s" % late
    if (status, body) != (200, b"slow"):
        return False, "a page of 4 s gave %s %r" % (status, body)
    if any(quiet):
        return False, "datagrams sent in 3 s in which no client sent anything: %s" % quiet
    return True, "30 s announced; no request open for 3.7 s: kept, nothing sent; a client's own 3 s: ended; a page of 4 s arrives"


def row_idle_restart(args):
    """The first ack-eliciting packet sent since a packet came restarts the idle timer, and only the
    first (RFC 9000 10.1). The timeout is the client's, 2 s; the application answers after 1.5 s and the
    client hears nothing of it. At 2.7 s, 1.2 s after the answer went, the connection must still be there: the lost
    answer comes again, and the next request is answered. A second connection asks at 4.6 s: the
    server's probes after the answer (RFC 9002 6.2.4) must not have kept it. Until 0.1.0-alpha.170 the
    connection ended 2 s after the request, half a second after the answer went."""
    with slow_origin(args.port + 1, 1.5):
        said = []
        for ask_at, want in ((2.7, True), (4.6, False)):
            c = Client(idle=2.0)
            if not c.connect():
                return False, "handshake did not complete"
            ends_by_itself(c)
            c.pump(0.2)
            began = c.now()
            slow = c.request("/slow")
            c.pump(1.0)
            c.drop_until = began + ask_at
            c.pump(began + ask_at - c.now())
            status, _ = c.wait_response(c.request("/"), 1.5)
            late, body = c.wait_response(slow, 1.0) if status else (None, b"")
            c.close()
            if (status == 200) != want:
                return False, "the request %.1f s after the last one gave %s, %s" % (
                    ask_at, status, "the connection had ended" if want else "the connection was kept past the timeout")
            if want and (late, body) != (200, b"slow"):
                return False, "the answer lost on its way came as %s %r" % (late, body)
            said.append("%.1f s: %s" % (ask_at, "answered, the lost answer too" if want else "ended"))
        return True, "; ".join(said)


def over_link(c, delay, timeout, until=lambda: False):
    """Client.pump over a link that holds every datagram for `delay` seconds, each way."""
    end = c.now() + timeout
    while True:
        now = c.now()
        c.link_out.extend((now + delay, data) for data, _ in c.quic.datagrams_to_send(now))
        while c.link_out and c.link_out[0][0] <= now:
            c.sock.sendto(c.link_out.popleft()[1], SERVER)
        while c.link_in and c.link_in[0][0] <= now:
            c.quic.receive_datagram(c.link_in.popleft()[1], SERVER, now)
        timer = c.quic.get_timer()
        if timer is not None and now >= timer:
            c.quic.handle_timer(now)
        c.drain_events()
        if until():
            return True
        if c.terminated or now >= end:
            return False
        due = [end] + [q[0][0] for q in (c.link_out, c.link_in) if q] + ([timer] if timer is not None else [])
        if readable(c.sock, max(0.0, min(min(due) - c.now(), 0.05))):
            c.link_in.append((c.now() + delay, c.sock.recvfrom(65536)[0]))


def row_idle_long_link(args):
    """The idle timeout is at least three times the probe timeout (RFC 9000 10.1, MUST): the client's is
    1 s, idle_timeout is 1 s too, and the link takes 0.6 s there and back, so the probe timeout is over 0.6 s. A request 1.7 s after
    the last packet is answered; on a link without delay the same pause ends the connection. Until
    0.1.0-alpha.170 it ended both."""
    said = []
    for delay, want in ((0.3, True), (0.0, False)):
        c = Client(idle=1.0)
        c.link_out, c.link_in = collections.deque(), collections.deque()
        c.quic.connect(SERVER, c.now())
        if not over_link(c, delay, 3.0, lambda: any(isinstance(e, qe.HandshakeCompleted) for e in c.events)):
            return False, "handshake did not complete over %.1f s" % delay
        ends_by_itself(c)
        answered = lambda sid: any(isinstance(e, DataReceived) and e.stream_id == sid and e.stream_ended for e in c.h3_events)
        sid = c.request("/")
        if not over_link(c, delay, 3.0, lambda: answered(sid)):
            return False, "no answer over %.1f s" % delay
        over_link(c, delay, 1.7 + delay)
        sid = c.request("/")
        ok = over_link(c, delay, 2.0, lambda: answered(sid))
        c.close()
        if ok != want:
            return False, "a pause of 1.7 s, %.1f s there and back: the connection %s" % (2 * delay, "was kept" if ok else "had ended")
        said.append("%.1f s there and back: %s" % (2 * delay, "kept" if ok else "ended"))
    return True, "; ".join(said)


# ---- what a client can make the server hold (the memory-safety review of 2026-11-19, M6 to M8) ----

def rss_kb(pid):
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def stop_sending_arrived(c, sid):
    return any(isinstance(e, qe.StopSendingReceived) and e.stream_id == sid for e in c.events)


def stream_sent(c, sid):
    """Every byte given to aioquic for the stream has gone into packets."""
    st = c.quic._streams.get(sid)
    return st is None or st.sender.buffer_is_empty


def row_oversized_headers(args):
    """A HEADERS frame longer than max_header_size gets a 431 (RFC 9114 4.2.2), and the server needs
    nothing more of that request: it asks the client to stop sending (4.1, H3_NO_ERROR) and keeps
    none of the frame. Until 0.1.0-alpha.152 the frame stayed in progress after the 431 and every
    later byte of it went into the stream's field section, its credit given back: the server held
    as much as the client sent (M6)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    before = rss_kb(args.server.pid)
    sid = c.quic.get_next_available_stream_id()
    sent = 8 << 20
    # A HEADERS frame (type 0x01) that says 1 GB, and 8 MB of it.
    c.quic.send_stream_data(sid, varint(0x01) + varint(1 << 30) + bytes(sent))
    c.pump(30.0, lambda: stop_sending_arrived(c, sid) or stream_sent(c, sid))
    c.pump(0.5)
    grew = rss_kb(args.server.pid) - before
    status = None
    for ev in c.h3_events:
        if isinstance(ev, HeadersReceived) and ev.stream_id == sid:
            status = dict(ev.headers).get(b":status")
    stopped = stop_sending_arrived(c, sid)
    c.close()
    if grew > 3 * 1024:
        return False, "the server's memory grew by %d MB for a header section it refused (%s)" % (
            grew // 1024, "status " + status.decode() if status else "no answer")
    if status != b"431":
        return False, "the answer to an oversized HEADERS frame: %s" % status
    if not stopped:
        return False, "a 431 without STOP_SENDING: the server goes on taking the frame"
    return True, "431 and STOP_SENDING; the server's memory grew by %d KB" % grew


def inject_one(c, frames):
    """inject(), then pumps until the packet carrying the frames has gone (at once, unless aioquic's
    congestion window waits for the server's acknowledgements)."""
    c.inject(frames)
    c.pump(2.0, lambda: getattr(c.quic._write_ping_frame, "__name__", "") != "patched")


def row_crypto_after_handshake(args):
    """CRYPTO frames in 1-RTT packets once the handshake is over: nothing reads them (the TLS state
    is freed when the handshake completes), so the server buffers only a level's budget and closes
    the connection with CRYPTO_BUFFER_EXCEEDED past it (RFC 9000 7.5). Until 0.1.0-alpha.152 it kept
    every byte for the connection's life (M7)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    before = rss_kb(args.server.pid)
    off, piece, total = 0, 900, 4 << 20
    while off < total and c.terminated is None:
        inject_one(c, [(0x06, varint(off) + varint(piece) + bytes(piece))])
        off += piece
    c.pump(1.0, lambda: c.terminated is not None)
    grew = rss_kb(args.server.pid) - before
    t = c.terminated
    c.close()
    if grew > 2048:
        return False, "the server's memory grew by %d MB for %d KB of CRYPTO data after the handshake" % (grew // 1024, off // 1024)
    if t is None or t.error_code != 0x0D:
        return False, "%d KB of CRYPTO data after the handshake: closed with %s, expected CRYPTO_BUFFER_EXCEEDED (0xd)" % (
            off // 1024, t and hex(t.error_code))
    return True, "CRYPTO_BUFFER_EXCEEDED after %d KB; the server's memory grew by %d KB" % (off // 1024, grew)


def row_crypto_old_level(args):
    """During the handshake, Initial packets whose CRYPTO data goes on past the ClientHello: the
    server has moved to the Handshake level, and a packet of a level TLS has left must not extend
    that flow past what was received (RFC 9001 4.1.3: PROTOCOL_VIOLATION). The first such packet
    closes the connection, and the close reaches this client, which holds Initial keys alone, in an
    Initial packet (RFC 9000 10.2.3). The rest of the 4 MB finds no connection. Until
    0.1.0-alpha.152 the server kept every byte until the handshake's deadline (M7); its first fix
    kept a level's budget of 24 KB and then closed with CRYPTO_BUFFER_EXCEEDED, in a packet this
    client could not open."""
    first = None
    with half_open_client() as h:
        crypto = h.quic._cryptos[Epoch.INITIAL]
        off = h.quic._crypto_streams[Epoch.INITIAL].sender._buffer_stop  # the ClientHello's end
        before = rss_kb(args.server.pid)
        piece, total, sent = 1000, 4 << 20, 0
        while sent < total:
            builder = QuicPacketBuilder(host_cid=h.quic.host_cid, peer_cid=h.server_cid, version=1, is_client=True,
                                        max_datagram_size=1200, packet_number=h.packet_number)
            h.packet_number += 1
            builder.start_packet(QuicPacketType.INITIAL, crypto)
            buf = builder.start_frame(0x06, capacity=1 + 8 + 8 + piece)
            buf.push_uint_var(off + sent)
            buf.push_uint_var(piece)
            buf.push_bytes(bytes(piece))
            datagrams, _ = builder.flush()
            for d in datagrams:
                h.sock.sendto(d, SERVER)
            sent += piece
            if sent == piece:  # the answer to the first packet: the close, behind what the server sent before
                deadline = time.monotonic() + 2
                while first is None and time.monotonic() < deadline:
                    if readable(h.sock, 0.2):
                        first = initial_close(h.quic, h.sock.recvfrom(65536)[0])
            if sent % (64 * piece) == 0:  # the server's answers, read and dropped
                while readable(h.sock, 0):
                    h.sock.recvfrom(65536)
        time.sleep(0.3)
        grew = rss_kb(args.server.pid) - before
    c = Client()
    ok = c.connect()
    status, _ = c.get("/") if ok else (None, None)
    c.close()
    if first is None:
        return False, "one Initial packet with CRYPTO data past the ClientHello: no close this client could open"
    if first[:2] != (0x1C, 0x0A):
        return False, "one Initial packet with CRYPTO data past the ClientHello: frame 0x%x, code 0x%x; expected PROTOCOL_VIOLATION (0xa)" % first[:2]
    if grew > 2048:
        return False, "the server's memory grew by %d MB for %d KB of Initial CRYPTO data past the ClientHello" % (
            grew // 1024, sent // 1024)
    if status != 200:
        return False, "a new client afterwards: %s" % (status if ok else "no handshake")
    return True, "PROTOCOL_VIOLATION at the first packet past the ClientHello; %d KB more: the server's memory grew by %d KB, a new client gets 200" % (
        sent // 1024, grew)


def row_crypto_level_change(args):
    """When TLS moves to the next level, the level it leaves must have been read whole (RFC 9001
    4.1.3). Three clients:
    - bytes ahead of the ClientHello's end, waiting for a gap nothing fills, when it completes: the
      server's own check, PROTOCOL_VIOLATION (until 0.1.0-alpha.152 they were buffered and forgotten,
      and the handshake went on);
    - bytes in order behind the ClientHello, in the same Initial flight, and
    - bytes in order behind the client's Finished at the Handshake level: TLS meets these itself and
      refuses them before it gives the next level's keys (OpenSSL: unexpected_message, the QUIC error
      0x10a, RFC 9001 4.8). Either error ends the connection; the row holds that one of them does,
      whatever a later OpenSSL makes of such bytes."""
    wrong = []

    # 1. in order behind the ClientHello
    c = Client()
    c.quic.connect(SERVER, c.now())
    c.quic._crypto_streams[Epoch.INITIAL].sender.write(bytes(32))
    c.pump(3.0, lambda: c.terminated is not None)
    t1 = c.terminated
    c.close()
    if t1 is None or t1.error_code not in (0x0A, 0x10A):
        wrong.append("bytes behind the ClientHello: %s, expected PROTOCOL_VIOLATION (0xa) or TLS's unexpected_message (0x10a)" % (
            "closed with 0x%x" % t1.error_code if t1 else "no close"))

    # 2. ahead of the ClientHello's end, in the packet before the ClientHello's own frame
    c = Client()
    q = c.quic
    q.connect(SERVER, c.now())
    sender = q._crypto_streams[Epoch.INITIAL].sender
    hello = bytes(sender._buffer[:sender._buffer_stop])
    builder = QuicPacketBuilder(host_cid=q.host_cid, peer_cid=q._peer_cid.cid, version=1, is_client=True,
                                max_datagram_size=1200, packet_number=0)
    builder.start_packet(QuicPacketType.INITIAL, q._cryptos[Epoch.INITIAL])
    for offset, data in ((len(hello) + 100, bytes(32)), (0, hello)):
        buf = builder.start_frame(0x06, capacity=1 + 8 + 8 + len(data))
        buf.push_uint_var(offset)
        buf.push_uint_var(len(data))
        buf.push_bytes(data)
    datagrams, _ = builder.flush()
    for d in datagrams:
        c.sock.sendto(d, SERVER)
    got2 = None
    deadline = time.monotonic() + 3
    while got2 is None and time.monotonic() < deadline:
        if readable(c.sock, 0.2):
            got2 = initial_close(q, c.sock.recvfrom(65536)[0])
    c.sock.close()
    if got2 is None or got2[:2] != (0x1C, 0x0A):
        wrong.append("bytes ahead of the ClientHello's end when it completes: %s, expected PROTOCOL_VIOLATION (0xa)" % (
            "frame 0x%x, code 0x%x" % got2[:2] if got2 else "no close in an Initial packet"))

    # 3. behind the client's Finished
    c = Client()
    q = c.quic
    push = q._push_crypto_data
    appended = [False]

    def push_and_append():
        finished = q._crypto_buffers[Epoch.HANDSHAKE].tell() > 0  # the client's Finished is about to be queued
        push()
        if finished and not appended[0]:
            appended[0] = True
            q._crypto_streams[Epoch.HANDSHAKE].sender.write(bytes(32))

    q._push_crypto_data = push_and_append
    c.connect(timeout=3.0)
    c.pump(2.0, lambda: c.terminated is not None)
    t3 = c.terminated
    status = None
    if t3 is None:
        status, _ = c.get("/")
    c.close()
    if not appended[0]:
        wrong.append("the client's Finished was not seen: nothing was appended")
    elif t3 is None or t3.error_code not in (0x0A, 0x10A):
        wrong.append("bytes behind the client's Finished: %s, expected PROTOCOL_VIOLATION (0xa) or TLS's unexpected_message (0x10a)" % (
            "closed with 0x%x" % t3.error_code if t3 else "no close, and GET / gave %s" % status))
    if wrong:
        return False, "; ".join(wrong)
    return True, "PROTOCOL_VIOLATION for bytes ahead of the ClientHello's end; 0x%x and 0x%x for bytes behind the ClientHello and behind the client's Finished" % (
        t1.error_code, t3.error_code)


def row_never_acks(args):
    """A client that sends PINGs and never acknowledges the server's packets. The server answers
    each pair with an ACK, a packet nothing waits for, and its record of sent packets, indexed by
    packet number, spans from the oldest packet awaiting acknowledgement to the newest: the client
    held that span open for as long as it went on (M8: until 0.1.0-alpha.152 the record grew by
    48 bytes a packet). A peer must acknowledge within its max_ack_delay (RFC 9000 13.2.1):
    past 32,768 packets with one unacknowledged the server closes with PROTOCOL_VIOLATION.
    Its packets are what is counted here: how many PINGs draw one differs, since aioquic puts several
    into a packet when its congestion window is full, and the server answers all it finds in one turn
    of its loop with one. 200,000 PINGs, the row's end before, were too few on a busy machine."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    c.pump(0.3)
    c.quic._write_ack_frame = lambda *a, **k: None  # from here aioquic acknowledges nothing
    before = rss_kb(args.server.pid)
    space = c.quic._spaces[Epoch.ONE_RTT]
    sent, end = 0, time.monotonic() + 40
    while space.largest_received_packet < 40000 and time.monotonic() < end and c.quic._close_event is None:  # set by the close itself
        c.quic.send_ping(sent)
        c.send_all()
        sent += 1
        if sent % 16 == 0:  # the server's ACKs free aioquic's congestion window
            while readable(c.sock, 0):
                try:
                    data, addr = c.sock.recvfrom(65536)
                except BlockingIOError:
                    break
                c.quic.receive_datagram(data, addr, c.now())
            c.drain_events()
    c.pump(0.5, lambda: c.terminated is not None)
    grew = rss_kb(args.server.pid) - before
    t = c.terminated
    c.close()
    if grew > 6 * 1024:  # the ring at its cap is 1.5 MB, 2.3 while it doubles to it; 4 to 5 under the sanitizers
        return False, "the server's memory grew by %d MB for %d PINGs it acknowledged and never saw acknowledged" % (grew // 1024, sent)
    if t is None or t.error_code != 0x0A:
        return False, "%d packets of the server, none acknowledged (for %d of the client): %s, expected PROTOCOL_VIOLATION (0xa)" % (
            space.largest_received_packet + 1, c.quic._packet_number, "closed with 0x%x" % t.error_code if t else "the connection goes on")
    return True, "PROTOCOL_VIOLATION after %d packets of the server (for %d of the client); its memory grew by %d KB" % (
        space.largest_received_packet + 1, c.quic._packet_number, grew)


def row_receive_buffer_gap(args):
    """A stream whose receive buffer is never read empty: one byte sent ahead of the rest, at the
    edge of the stream's credit, and the rest sent in order behind it, a byte short of it until the
    next credit lets a new byte go further ahead. The server reads every byte it can (a reserved
    stream type's bytes are read and dropped, RFC 9114 6.2.3) and gives the credit back. Its buffer
    let go of what was read only once it had read all it held, which the byte ahead never lets
    happen: until 0.1.0-alpha.152 it kept everything sent on the stream (M9)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    c.get("/")
    sid = c.quic.get_next_available_stream_id(is_unidirectional=True)
    c.quic.send_stream_data(sid, b"\x21")  # a reserved stream type (0x1f * 0 + 0x21)
    c.pump(0.2)
    stream = c.quic._streams[sid]
    before = rss_kb(args.server.pid)
    off, ahead, total, piece = 1, 0, 4 << 20, 1000
    waited = 0.0
    while off < total and c.terminated is None:
        credit = stream.max_stream_data_remote
        if credit - 1 > ahead:  # a new byte at the edge of the credit, before the old one is reached
            ahead = credit - 1
            inject_one(c, [(0x0E, varint(sid) + varint(ahead) + varint(1) + b"x")])
        limit = ahead - 1  # in order up to a byte short of the byte ahead
        if off >= limit:
            if waited > 5:
                return False, "no new credit after %d KB in order" % (off // 1024)
            c.pump(0.01)
            waited += 0.01
            continue
        waited = 0.0
        n = min(piece, limit - off)
        inject_one(c, [(0x0E, varint(sid) + varint(off) + varint(n) + bytes(n))])
        off += n
    c.pump(0.3)
    grew = rss_kb(args.server.pid) - before
    t = c.terminated
    c.close()
    if t is not None:
        return False, "the connection ended after %d KB: 0x%x %s" % (off // 1024, t.error_code, t.reason_phrase)
    if grew > 2048:
        return False, "the server's memory grew by %d MB for %d MB it read as it came, a byte held ahead" % (grew // 1024, off >> 20)
    return True, "%d MB read as it came, a byte held ahead: the server's memory grew by %d KB" % (off >> 20, grew)


def row_close_in_handshake(args):
    """A handshake that fails once the server has written its own flight: here the client's transport
    parameters are invalid (ack_delay_exponent above 20, RFC 9000 18.2), which the server learns from
    the ClientHello, in the step that also gives it its Handshake and 1-RTT send keys. The client
    holds Initial keys alone at that moment. The server cannot know which keys a client has, so the
    CONNECTION_CLOSE goes in an Initial, a Handshake and a 1-RTT packet of one datagram (RFC 9000
    10.2.3, 12.2). Until 0.1.0-alpha.152 it went in a 1-RTT packet alone: the client could open
    nothing and waited for its own timeout."""
    c = Client()
    c.quic._local_ack_delay_exponent = 21
    c.kept = []
    done = c.connect(timeout=3.0)
    t = c.terminated
    layouts = [packet_types(d) for d in c.kept]
    c.close()
    if done:
        return False, "the handshake completed with ack_delay_exponent 21"
    if t is None:
        return False, "no close the client could open: it would wait for its own timeout (the server's datagrams: %s)" % layouts
    if t.error_code != 0x08:
        return False, "closed with 0x%x, expected TRANSPORT_PARAMETER_ERROR (0x8)" % t.error_code
    if ["initial", "handshake", "1rtt"] not in layouts:
        return False, "the close did not come in an Initial, a Handshake and a 1-RTT packet of one datagram: %s" % layouts
    small = min(len(d) for d in c.kept)
    return True, "TRANSPORT_PARAMETER_ERROR in an Initial, a Handshake and a 1-RTT packet of one datagram (%d bytes)" % small


def row_reload(args):
    """A reload whose configuration drops h3 from the listener: an open connection gets
    GOAWAY and a close with H3_NO_ERROR at once, a new client finds no QUIC server on the
    port; a reload that brings h3 back answers again (design 6.9, Reload)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    s1, _ = c.get("/")
    write_config(args.port, args.retry, h3=False)
    args.server.send_signal(1)  # SIGHUP: agensio reloads
    c.pump(5.0, lambda: c.terminated is not None)
    t = c.terminated
    c.close()
    gone = Client()
    still = gone.connect(timeout=2.5)
    gone.close()
    write_config(args.port, args.retry, h3=True)
    args.server.send_signal(1)
    time.sleep(0.5)
    back = Client()
    ok = back.connect()
    s3, _ = back.get("/") if ok else (None, None)
    back.close()
    if s1 != 200:
        return False, "the request before the reload gave %s" % s1
    if t is None:
        return False, "no close arrived after the reload dropped h3"
    if t.error_code != 0x100:
        return False, "closed with 0x%x, expected H3_NO_ERROR" % t.error_code
    if still:
        return False, "a new connection was accepted although h3 left the configuration"
    if s3 != 200:
        return False, "after the reload that brought h3 back: %s" % s3
    return True, "H3_NO_ERROR on the reload that dropped h3, no server without it, answers again with it"


def row_shutdown(args):
    """The last row: a connection is open when the server gets SIGINT; it must see the
    GOAWAY and a close with H3_NO_ERROR at once, not an idle timeout. A second client is still in
    its handshake, with Initial keys alone: the application's close reaches it in an Initial packet
    as the transport form, APPLICATION_ERROR, with no reason phrase (RFC 9000 10.2.3: MUST; until
    0.1.0-alpha.152 the close went in a 1-RTT packet alone, which that client cannot open)."""
    c = Client()
    if not c.connect():
        return False, "handshake did not complete"
    s, _ = c.get("/")
    with half_open_client() as h:
        args.server.send_signal(2)
        c.pump(3.0, lambda: c.terminated is not None)
        t = c.terminated
        c.close()
        half = None
        deadline = time.monotonic() + 2
        while half is None and time.monotonic() < deadline:
            if readable(h.sock, 0.2):
                half = initial_close(h.quic, h.sock.recvfrom(65536)[0])
    try:
        args.server.wait(5)
    except subprocess.TimeoutExpired:
        return False, "the server did not exit after SIGINT"
    if s != 200:
        return False, "the request before the shutdown gave %s" % s
    if t is None:
        return False, "no close arrived after SIGINT (the client would wait for its idle timeout)"
    if t.error_code != 0x100:
        return False, "closed with 0x%x, expected H3_NO_ERROR" % t.error_code
    if half is None:
        return False, "the client still in its handshake got no close it could open"
    if half != (0x1C, 0x0C, b""):
        return False, "the client still in its handshake got frame 0x%x, code 0x%x, reason %r; expected 0x1c, APPLICATION_ERROR (0xc), none" % half
    return True, "H3_NO_ERROR close within %s; a client in its handshake gets APPLICATION_ERROR in an Initial packet, no reason" % (
        t.reason_phrase or "the shutdown")


ROWS = [
    ("handshake-deadline", row_handshake_deadline),  # first, so its status deltas see no other clients
    ("handshake-authenticated", row_handshake_authenticated),
    ("handshake-budget", row_handshake_budget),
    ("connection-ceiling", row_connection_ceiling),  # first, so its status deltas see no other clients
    ("handshake", row_handshake),
    ("retry", row_retry),
    ("invalid-token", row_invalid_token),
    ("key-update", row_key_update),
    ("key-update-twice", row_key_update_twice),
    ("rebind", row_rebind),
    ("cid-retire", row_cid_retire),
    ("id-table", row_id_table),
    ("stateless-reset", row_stateless_reset),
    ("forged-flood", row_forged_flood),
    ("rapid-reset", row_rapid_reset),
    ("stream-flood", row_stream_flood),
    ("control-stream", row_control_stream),
    ("handshake-flood", row_handshake_flood),
    ("glitches", row_glitches),
    ("optimistic-ack", row_optimistic_ack),
    ("cid-flood", row_cid_flood),
    ("retire-unissued", row_retire_unissued),
    ("retire-in-use", row_retire_in_use),
    ("flow-control", row_flow_control),
    ("flow-control-reset", row_flow_control_reset),
    ("flow-control-unsent", row_flow_control_unsent),
    ("stop-sending-large", row_stop_sending_large),
    ("reset-lost", row_reset_lost),
    ("reset-in-queue", row_reset_in_queue),
    ("reset-then-credit", row_reset_then_credit),
    ("file-windows", row_file_windows),
    ("file-windows-queue", row_file_windows_queue),
    ("slow-lossy-link", row_slow_lossy_link),
    ("idle-unused", row_idle_unused),
    ("idle-restart", row_idle_restart),
    ("idle-long-link", row_idle_long_link),
    ("oversized-headers", row_oversized_headers),
    ("crypto-after-handshake", row_crypto_after_handshake),
    ("crypto-old-level", row_crypto_old_level),
    ("crypto-level-change", row_crypto_level_change),
    ("never-acks", row_never_acks),
    ("receive-buffer-gap", row_receive_buffer_gap),
    ("close-in-handshake", row_close_in_handshake),
    ("reload", row_reload),
    ("shutdown", row_shutdown),  # last: it stops the server
]


def write_config(port, retry, h3=True, control=False, ceiling=False, idle=None, slow=False):
    conf = os.path.join(DIR, "agensio.toml")
    with open(conf, "w") as f:
        f.write('[server]\nworkers = 1\nprotocols = [%s]\nhttp3 = { retry = "%s" }\n' % ('"h2", "h1", "h3"' if h3 else '"h2", "h1"', retry))
        f.write('pid_file = "%s/agensio.pid"\n' % DIR)
        if control:
            f.write('idle_timeout = 15\n')
        elif idle:
            f.write('idle_timeout = %d\n' % idle)
        if ceiling:
            f.write('max_connections = 3\n')
        f.write('[log]\naccess = "off"\n')
        f.write('[[site]]\nlisten = ["127.0.0.1:%d"]\nroot = "%s/bench/www"\n' % (port, ROOT))
        f.write('tls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' % (ROOT, ROOT))
        if slow:
            f.write('[[site.location]]\npath = "/slow"\nupstream = "http://127.0.0.1:%d"\n' % (port + 1))
        if ceiling:
            f.write('[[site]]\nlisten = ["127.0.0.1:%d"]\nroot = "%s/bench/www"\n' % (port + 1, ROOT))
        if control:
            f.write('[control]\nsocket = "%s/control.sock"\naudit = "%s/audit.log"\n' % (DIR, DIR))
    return conf


# The rows that read the server's memory. AddressSanitizer moves stack frames to memory of its own to find a pointer
# kept past its function's return, and that memory fills up while a row's packets are handled: 4 MB, measured, which
# read as the server's. Off for these rows, so a sanitizer build is held to the same bound as any other.
MEMORY_ROWS = ("oversized-headers", "crypto-after-handshake", "crypto-old-level", "never-acks", "receive-buffer-gap")


def start_server(binary, port, retry, control=False, ceiling=False, idle=None, slow=False, memory=False):
    conf = write_config(port, retry, control=control, ceiling=ceiling, idle=idle, slow=slow)
    err = open(os.path.join(DIR, "server.err"), "w")
    env = dict(os.environ)
    if memory:
        env["ASAN_OPTIONS"] = env.get("ASAN_OPTIONS", "") + ":detect_stack_use_after_return=0"
    p = subprocess.Popen([binary, "-c", conf], stdout=subprocess.DEVNULL, stderr=err, env=env)
    for _ in range(50):
        time.sleep(0.1)
        try:
            t = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            t.close()
            return p
        except OSError:
            pass
    p.kill()
    p.wait(timeout=2)
    raise SystemExit("the server did not come up")


def run(args, want):
    """The rows wanted, one after the other; how many failed."""
    failed = 0
    for name, fn in ROWS:
        if want and name not in want:
            continue
        if not want and name == "handshake-budget":
            log("skip %s (opt-in)" % name)
            continue
        p = start_server(args.binary, args.port, args.retry,
                         control=name in ("handshake-deadline", "handshake-authenticated",
                                          "handshake-budget", "connection-ceiling"),
                         ceiling=name == "connection-ceiling",
                         idle={"file-windows": 3, "slow-lossy-link": 3, "idle-unused": 2, "idle-restart": 2, "idle-long-link": 1}.get(name),
                         slow=name in ("idle-unused", "idle-restart"), memory=name in MEMORY_ROWS)
        args.server = p
        try:
            try:
                ok, msg = fn(args)
            except Exception as e:  # a row that blew up is a failure with the reason
                ok, msg = False, "exception: %r" % e
            log("%s %-18s %s" % ("ok  " if ok else "FAIL", name, msg))
            if not ok:
                failed += 1
        finally:
            if p.poll() is None:
                p.send_signal(2)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
        err = open(os.path.join(DIR, "server.err")).read()
        reports = err.count("Sanitizer") + err.count("runtime error")
        if reports:
            log("FAIL %s sanitizer reports in the server's stderr: %d" % (name, reports))
            failed += 1
    return failed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--retry", default="auto", choices=["auto", "always", "never"])
    ap.add_argument("--port", type=int, help="this one and the next; free ones without it")
    ap.add_argument("--rows", default="", help="comma-separated rows; handshake-budget is opt-in")
    args = ap.parse_args()
    global SERVER, DIR
    args.port = args.port or free_port()
    SERVER = ("127.0.0.1", args.port)
    want = set(args.rows.split(",")) if args.rows else None
    if want and want - {name for name, _ in ROWS}:
        ap.error("unknown rows: " + ",".join(sorted(want - {name for name, _ in ROWS})))
    with tempfile.TemporaryDirectory(prefix="agensio-h3-attacks-") as DIR:
        failed = run(args, want)
    log("%d row(s) failed" % failed if failed else "all rows passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
