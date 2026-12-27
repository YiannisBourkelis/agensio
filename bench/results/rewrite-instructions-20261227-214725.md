# Instructions a request, with rewrite rules and without, 2026-12-27

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.122+deb13-amd64
- Base: agensio 0.1.0-alpha.173 at `bench/tmp/scratch-keep/r173/agensio-f2`; new: `build/agensio`, commit ea041853 with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/scratch-keep/r173/agensio-f2 -r 3 -d 3` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 3 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261227-214725/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4583 | 4591 | +8 | 2266 / 2244 | 75 / 71 | 14307 / 14310 |
| ten patterns, a cached file none takes (the base: no rules) | 5183 | 5543 | +360 | 2415 / 2558 | 80 / 82 | 14261 / 14266 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5696 | 8053 | +2357 | 2591 / 3604 | 88 / 103 | 14314 / 14324 |
| no rules, a proxied request (/json) | 18238 | 18207 | -31 | 8513 / 8496 | 283 / 274 | 28649 / 28648 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 7324 | 7332 | +8 | 3159 / 3186 | 103 / 108 | 14323 / 14322 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5487 | 5512 | +25 | 2542 / 2545 | 88 / 82 | 14264 / 14267 |
| no rules, a file that is not there | 6106 | 6113 | +7 | 2781 / 2713 | 102 / 84 | 21122 / 21126 |
| ten patterns, a file that is not there and no rule takes | 6227 | 6236 | +9 | 2781 / 2755 | 97 / 86 | 21120 / 21123 |
