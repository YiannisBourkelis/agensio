"""free_port() for a test that starts a server. `python3 tests/ports.py` prints one, for the shell scripts."""
import os
from pathlib import Path
import random
import socket
import tempfile
import time

# Below the ports the kernel gives to a client's socket and to port 0 (from 32768 on Linux): one of those is taken again
# by any connection before the server listens on it. Each port is given once in a process.
_ports = iter(random.sample(range(20000, 32000), 2000))
# And to one of the tests that run side by side: agensio listens with SO_REUSEPORT, so two servers that were given the
# same number both start, and each gets half of the other's visitors. A file a port, good for ten minutes.
_given = Path(tempfile.gettempdir()) / f"agensio-test-ports-{os.getuid()}"


def _another_has(port):
    _given.mkdir(exist_ok=True)
    try:
        (_given / str(port)).touch(exist_ok=False)
    except FileExistsError:
        if time.time() - (_given / str(port)).stat().st_mtime < 600:
            return True
        (_given / str(port)).touch()
    return False


def free_port():
    """A port free for TCP and UDP on 127.0.0.1: an HTTP/3 listener takes both."""
    for port in _ports:
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            if not _another_has(port):
                return port
    raise OSError("no free port")


if __name__ == "__main__":
    print(free_port())
