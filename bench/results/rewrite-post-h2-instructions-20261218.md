# Instructions a request over HTTP/2, a POST through `no_file` rules beside the commit before, 2026-12-18

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container agensio-devbox-perf, as root), kernel 6.12.121+deb13-amd64
- Base: `bench/tmp/ab/9059f442/build/agensio` (commit 9059f442, step 4 of the rewrite rules); new: `build/agensio`, 9059f442 with the working tree's change (`Dispatcher::check_method` lets a POST through on a site with `no_file` rules; `StaticHandler::rules_alone` in `handlers/static_methods.cpp`)
- Command: `bench/results/raw/rewrite-post-h2-instructions-20261218/h2c.sh`: one worker on the A/B's configuration (`agensio.toml` beside it, the cached 1 KB page `/`, no rewrite rules), h2load with 64 connections and 4 threads, a second of warm-up, then 4 s counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u -p <server>` and divided by h2load's requests; base and new alternated, three rounds
- Why: the first A/B of the change (`ab-20261218-030632.md`) read the h2c rows at 1.041 and 1.048, where the baseline (`ab-20261218-024714.md`, HEAD against itself) read 0.980 and 0.986. The GET path runs no new instruction; CLAUDE.md asks for this count before a change on that path counts as free. Raw: `bench/results/raw/rewrite-post-h2-instructions-20261218/` (the last layout's runs)

The layouts tried, each three rounds against the base (per request; the base's three rounds beside each run):

| the code | h2c one stream: instructions, cycles, L1i misses (base) | h2c ten streams: instructions, cycles, L1i misses (base) |
|---|---|---|
| 1. the new branch inline in `serve_location`, the rule asking split out of `not_found` (`ask_rules`) | 6,280 / 2,948 to 2,994 / 96 to 99 (6,279 / 2,720 to 2,760 / 72 to 74) | 4,446 / 1,304 to 1,314 / 29 (4,445 / 1,153 to 1,188 / 17 to 18) |
| 2. the whole branch for a method the location does not serve in a cold function | 6,278 / 2,864 to 2,965 / 121 to 125 (6,279 / 2,739 to 2,803 / 70 to 74) | 4,444 / 1,156 to 1,166 / 19 to 20 (4,445 / 1,165 to 1,170 / 17 to 18) |
| 3. the old branch inline as before, the new case a cold function in `static.cpp` beside `ask_rules` | 6,280 / 2,701 to 2,751 / 99 to 102 (6,279 / 2,754 to 2,778 / 72 to 75) | 4,446 / 1,201 to 1,228 / 28 (4,445 / 1,160 to 1,165 / 17) |
| 4. as 3 with `not_found` as before and the new case's own switch | 6,282 / 3,035 to 3,079 / 114 to 118 (6,279 / 2,698 to 2,768 / 72 to 74) | 4,448 / 1,318 to 1,325 / 34 (4,445 / 1,158 to 1,163 / 17) |
| 5. as 4, the new case in a file of its own (`static_methods.cpp`), kept | 6,281 / 2,734 to 2,769 / 82 to 85 (6,279 / 2,721 to 2,788 / 72 to 73) | 4,448 / 1,118 to 1,132 / 11 to 12 (4,445 / 1,143 to 1,172 / 17) |

The instructions a request never moved by more than three. The cycles followed the instruction-cache misses, which
followed what the compiler inlined into `serve_location` (its size 0x1b04 in the base, 0x1bd4, 0x1b04, 0x1b8c and
0x1b8c in the five) and where the functions after it landed: layout, not work. In a file of its own the new function's
body is out of the compiler's sight when it builds `serve_location`, and the GET rows are level with the base or below it.
