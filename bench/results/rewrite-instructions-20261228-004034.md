# Instructions a request, with rewrite rules and without, 2026-12-28

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.122+deb13-amd64
- Base: agensio 0.1.0-alpha.173 at `bench/tmp/scratch-keep/r385/agensio-base`; new: `build/agensio`, commit bbed3381 with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/scratch-keep/r385/agensio-base -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261228-004034/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4591 | 4591 | +0 | 2275 / 2319 | 90 / 73 | 14311 / 14311 |
| ten patterns, a cached file none takes (the base: no rules) | 5190 | 5545 | +355 | 2472 / 2618 | 95 / 82 | 14270 / 14282 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5703 | 8053 | +2350 | 2590 / 3559 | 97 / 98 | 14327 / 14334 |
| no rules, a proxied request (/json) | 18231 | 18221 | -10 | 8393 / 8312 | 256 / 253 | 28631 / 28660 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 7333 | 7332 | -1 | 3207 / 3165 | 131 / 106 | 14321 / 14323 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5494 | 5512 | +18 | 2565 / 2578 | 102 / 82 | 14280 / 14276 |
| no rules, a file that is not there | 6113 | 6114 | +1 | 2727 / 2730 | 94 / 89 | 21133 / 21131 |
| ten patterns, a file that is not there and no rule takes | 6235 | 6236 | +1 | 2798 / 2790 | 97 / 96 | 21127 / 21122 |
