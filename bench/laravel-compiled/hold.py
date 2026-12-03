#!/usr/bin/env python3
"""Opens N plain HTTP/1.1 connections to HOST:PORT, makes one GET /up on each, reads its answer, and
holds them all open and idle: the memory table of bench/laravel-compiled/run.sh. Prints "holding K"
once every connection that was answered is counted (K is below N when the server refused or closed
some), then waits until it is killed.
usage: hold.py HOST PORT N
"""
import socket
import sys
import time


def main():
    host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    request = f"GET /up HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
    held = []
    for _ in range(n):
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            while len(body) < length:  # the whole answer, so the connection is left idle and not mid-answer
                chunk = s.recv(65536)
                if not chunk:
                    break
                body += chunk
            if head.startswith(b"HTTP/1.1 200") and len(body) >= length:
                s.settimeout(None)
                held.append(s)
            else:
                s.close()
        except OSError:
            break
    print(f"holding {len(held)}", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
