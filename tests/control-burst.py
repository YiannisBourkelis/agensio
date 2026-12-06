#!/usr/bin/env python3
"""N requests at once to the control socket from one process and one thread (the control suite's rows
on the control plane's threads: the memory-safety review of 2026-11-19, M19). Prints one line per
answer, in the order sent: the status, the Retry-After value or "-", and the answer's "error".
With --pipeline, the paths given go in one write on one connection, the last with Connection: close,
and each answer is printed the same way.

usage: control-burst.py SOCKET PATH N
       control-burst.py --pipeline SOCKET PATH...
"""
import asyncio
import json
import sys


async def one(sock, path):
    try:
        reader, writer = await asyncio.open_unix_connection(sock)
        writer.write(f"GET {path} HTTP/1.1\r\nHost: control\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 60)
        writer.close()
    except Exception as e:  # a server gone mid-burst answers nothing
        return "none", "-", type(e).__name__
    head, _, body = data.partition(b"\r\n\r\n")
    return answer(head, body)


def answer(head, body):
    lines = head.decode(errors="replace").split("\r\n")
    first = lines[0].split(" ") if lines else []
    status = first[1] if len(first) > 1 else "none"
    retry = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("retry-after:")), "-")
    try:
        error = json.loads(body).get("error", "")
    except Exception:
        error = ""
    return status, retry, error


async def pipeline(sock, paths):
    reader, writer = await asyncio.open_unix_connection(sock)
    heads = [f"GET {p} HTTP/1.1\r\nHost: control\r\n" for p in paths]
    heads[-1] += "Connection: close\r\n"
    writer.write("".join(h + "\r\n" for h in heads).encode())
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 60)
    writer.close()
    while data:
        head, sep, rest = data.partition(b"\r\n\r\n")
        if not sep:
            break
        length = next((int(l.split(b":", 1)[1]) for l in head.split(b"\r\n")[1:] if l.lower().startswith(b"content-length:")), 0)
        print(*answer(head, rest[:length]))
        data = rest[length:]


async def main():
    if sys.argv[1] == "--pipeline":
        await pipeline(sys.argv[2], sys.argv[3:])
        return
    sock, path, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
    for status, retry, error in await asyncio.gather(*(one(sock, path) for _ in range(n))):
        print(status, retry, error)


asyncio.run(main())
