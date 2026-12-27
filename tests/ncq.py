"""`nc -q 1 HOST PORT`, ended by the server's close: Debian's nc waits its second out after the input's end whatever the
server did. The input goes out as it comes; what the server sends is printed until it closes, or for a second after the
input's end."""
import os
import select
import socket
import sys
import time

sock = socket.create_connection((sys.argv[1], int(sys.argv[2])))
reads, end = [0, sock], None
while end is None or time.monotonic() < end:
    ready, _, _ = select.select(reads, [], [], None if end is None else end - time.monotonic())
    try:
        if 0 in ready:
            data = os.read(0, 65536)
            if data:
                sock.sendall(data)
            else:
                reads, end = [sock], time.monotonic() + 1
        if sock in ready:
            data = sock.recv(65536)
            if not data:
                break
            while data:
                data = data[os.write(1, data):]
    except OSError:  # the server reset the connection, or nothing reads what is printed
        break
