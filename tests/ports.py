"""free_port() for a test that starts a server. `python3 tests/ports.py` prints one, for the shell scripts."""
import random
import socket

# Below the ports the kernel gives to a client's socket and to port 0 (from 32768 on Linux): one of those is taken again
# by any connection before the server listens on it. Each port is given once in a process; two tests that run side by
# side draw from the 12,000 at random.
_ports = iter(random.sample(range(20000, 32000), 2000))


def free_port():
    """A port free for TCP and UDP on 127.0.0.1: an HTTP/3 listener takes both."""
    for port in _ports:
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise OSError("no free port")


if __name__ == "__main__":
    print(free_port())
