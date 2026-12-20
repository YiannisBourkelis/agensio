# Instructions a request, with rewrite rules and without, 2026-12-20

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.122+deb13-amd64
- Base: agensio 0.1.0-alpha.160 at `bench/tmp/ab/535fd8bf/build/agensio`; new: `build/agensio`, commit cf059f33 with the working tree's changes
- Command: `bench/rewrite/instructions.sh bench/tmp/ab/535fd8bf/build/agensio -r 3 -d 4` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, 4 s a round after a second of warm-up, base and new alternated, the median of 3 rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>` around wrk, divided by wrk's requests; raw in `bench/results/raw/rewrite-instructions-20261220-212910/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |
|---|---|---|---|---|---|---|
| no rules, the cached 1 KB page | 4561 | 4523 | -38 | 2277 / 2264 | 73 / 69 | 14294 / 14299 |
| ten patterns, a cached file none takes (the base: no rules) | 5032 | 5349 | +317 | 2393 / 2577 | 70 / 88 | 14252 / 14258 |
| ten patterns, an image the first rewrites (the base: the file's own path) | 5429 | 7753 | +2324 | 2528 / 3564 | 76 / 120 | 14297 / 14312 |
| no rules, a proxied request (/json) | 17828 | 17847 | +19 | 8321 / 8497 | 283 / 286 | 28591 / 28600 |
| Magento's two rules, the file the always rule leads to is there (the base: the always rule alone) | 6891 | 6852 | -39 | 3108 / 3112 | 98 / 115 | 14306 / 14301 |
| WordPress multisite's no_file rules alone, a cached file (the base: no rules) | 5166 | 5146 | -20 | 2453 / 2439 | 74 / 77 | 14252 / 14247 |
| no rules, a file that is not there | 5841 | 5837 | -4 | 2696 / 2713 | 102 / 87 | 21112 / 21133 |
| ten patterns, a file that is not there and no rule takes | 6062 | 6058 | -4 | 2767 / 2834 | 102 / 102 | 21102 / 21103 |

Run for the change that removed `add_headers` (0.1.0-alpha.161, step 2), beside its A/B
`ab-20261220-211128.md`, whose 20 ms proxy row read 1.093. The base is step 1's tree (535fd8bf,
the change before it). Only the rows whose two sides load the same configuration compare that
change: the cached page (-38 instructions), the proxied request (+19, 0.1 %, the kernel's equal),
the no_file rows and the files that are not there. The rows with rewrite rules compare the rules
against none, as the script was written for.
