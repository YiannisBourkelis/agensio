# Instructions a request, with rewrite rules and without, 2026-12-18

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.121+deb13-amd64
- Base: agensio 0.1.0-alpha.158 at `bench/tmp/ab/f2e7b3ab/build/agensio`; new: `build/agensio`, commit f2e7b3ab with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/ab/f2e7b3ab/build/agensio -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261218-004508/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4572 | 4564 | -8 | 2305 / 2282 | 76 / 76 | 14423 / 14412 |
| ten patterns, a cached file none takes (the base: no rules) | 5044 | 5388 | +344 | 2419 / 2619 | 79 / 85 | 14385 / 14384 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5439 | 7803 | +2364 | 2564 / 3577 | 85 / 101 | 14411 / 14427 |
| no rules, a proxied request (/json) | 17662 | 17703 | +41 | 8373 / 8304 | 324 / 295 | 28828 / 28831 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 6939 | 6898 | -41 | 3143 / 3194 | 102 / 101 | 14435 / 14441 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5174 | 5186 | +12 | 2431 / 2459 | 82 / 79 | 14383 / 14379 |
| no rules, a file that is not there | 5813 | 5832 | +19 | 2694 / 2664 | 114 / 91 | 21249 / 21220 |
| ten patterns, a file that is not there and no rule takes | 6005 | 6053 | +48 | 2883 / 2802 | 115 / 98 | 21241 / 21242 |
