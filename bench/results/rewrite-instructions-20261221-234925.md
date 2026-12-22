# Instructions a request, with rewrite rules and without, 2026-12-21

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.122+deb13-amd64
- Base: agensio 0.1.0-alpha.162 at `bench/tmp/scratch-keep/c271/base-agensio`; new: `build/agensio`, commit 14f05f75 with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/scratch-keep/c271/base-agensio -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261221-234925/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4523 | 4523 | +0 | 2263 / 2334 | 76 / 86 | 14288 / 14297 |
| ten patterns, a cached file none takes (the base: no rules) | 4996 | 5346 | +350 | 2379 / 2661 | 79 / 96 | 14249 / 14234 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5389 | 7753 | +2364 | 2497 / 3588 | 82 / 116 | 14286 / 14304 |
| no rules, a proxied request (/json) | 17808 | 17812 | +4 | 8502 / 8226 | 332 / 260 | 28620 / 28597 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 6852 | 6852 | +0 | 3079 / 3114 | 107 / 117 | 14298 / 14300 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5125 | 5146 | +21 | 2396 / 2501 | 81 / 92 | 14238 / 14247 |
| no rules, a file that is not there | 5838 | 5837 | -1 | 2662 / 2637 | 92 / 80 | 21083 / 21080 |
| ten patterns, a file that is not there and no rule takes | 6058 | 6058 | +0 | 2734 / 2726 | 94 / 82 | 21088 / 21090 |
