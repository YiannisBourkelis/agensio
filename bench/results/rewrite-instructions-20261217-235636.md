# Instructions a request, with rewrite rules and without, 2026-12-18

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.121+deb13-amd64
- Base: agensio 0.1.0-alpha.158 at `bench/tmp/ab/f2e7b3ab/build/agensio`; new: `build/agensio`, commit f2e7b3ab with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/ab/f2e7b3ab/build/agensio -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261217-235636/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4573 | 4588 | +15 | 2278 / 2284 | 76 / 88 | 14410 / 14415 |
| ten patterns, a cached file none takes (the base: no rules) | 5044 | 5414 | +370 | 2408 / 2615 | 80 / 99 | 14373 / 14375 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5439 | 7827 | +2388 | 2554 / 3550 | 88 / 117 | 14431 / 14449 |
| no rules, a proxied request (/json) | 17841 | 17802 | -39 | 8587 / 8452 | 327 / 256 | 28866 / 28871 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 6940 | 6921 | -19 | 3138 / 3160 | 102 / 115 | 14440 / 14446 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5175 | 5211 | +36 | 2442 / 2492 | 83 / 96 | 14380 / 14394 |
| no rules, a file that is not there | 5813 | 5856 | +43 | 2695 / 2648 | 114 / 97 | 21277 / 21245 |
| ten patterns, a file that is not there and no rule takes | 6005 | 6077 | +72 | 2768 / 2741 | 115 / 102 | 21239 / 21241 |
