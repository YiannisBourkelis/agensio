# Quiet streamed answers on one connection, 2026-11-30 22:11 UTC

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64
- command: bench/h2/quiet-streams.py bf34b4d7=bench/tmp/bf34b4d7/agensio new=build/agensio
- one worker, idle_timeout 3 s, a proxied location with buffering = false; the origin sends a head and one piece
  and is quiet for 15 s; 100 answers on one connection, a fresh server for each row
- bf34b4d7: `bench/tmp/bf34b4d7/agensio` (agensio 0.1.0-alpha.150)
- new: `build/agensio` (agensio 0.1.0-alpha.150)

| | bf34b4d7 | new |
|---|---|---|
| HTTP/2: quiet answers that delivered their piece within 4 s | 8 of 100 | 100 of 100 |
| HTTP/2: answers the server reset in the next 6 s | 92 | 0 |
| HTTP/2: the server's memory for the open streams | 7.5 MB | 12.6 MB |
| HTTP/2: twelve answers sending every 0.3 s, first data of the last after the first | 3.86 s | 0.00 s |
| HTTP/3: quiet answers that delivered their piece within 5 s | 64 of 100 | 100 of 100 |
| HTTP/3: answers the server reset in the next 7 s | 37 | 0 |
| HTTP/3: the server's memory for the open streams | 8.4 MB | 9.1 MB |
