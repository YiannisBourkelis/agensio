# Instructions a request, with rewrite rules and without, 2026-12-17

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.121+deb13-amd64
- Base: agensio 0.1.0-alpha.158 at `bench/tmp/ab/2376e59d/build/agensio`; new: `build/agensio`, commit 2376e59d with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/ab/2376e59d/build/agensio -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261217-055620/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4577 | 4572 | -5 | 2423 / 2296 | 79 / 62 | 14458 / 14452 |
| ten patterns, a cached file none takes (the base: no rules) | 5048 | 5365 | +317 | 2497 / 2597 | 82 / 66 | 14400 / 14405 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5443 | 7845 | +2402 | 2615 / 3457 | 88 / 95 | 14452 / 14465 |
| no rules, a proxied request (/json) | 17879 | 17879 | +0 | 8459 / 8258 | 297 / 248 | 28884 / 28854 |
