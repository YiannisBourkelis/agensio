# Instructions a request over HTTP/2, step 3 of the rewrite rules beside the commit before, 2026-12-18

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian GNU/Linux 13 (trixie) (container agensio-devbox-perf, as root), kernel 6.12.121+deb13-amd64
- Base: agensio 0.1.0-alpha.158 at `bench/tmp/ab/f2e7b3ab/build/agensio` (commit f2e7b3ab, step 2's rules); new: `build/agensio`, f2e7b3ab with the working tree's changes (step 3, `Dispatcher::enter` inlined, the `rule_hop` branches `[[unlikely]]`)
- Command: `bench/results/raw/rewrite-h2-instructions-20261218-002524/h2c.sh` and `bench/results/raw/rewrite-h2-instructions-20261218-002524/h2-tls.sh`: one worker on the A/B's configuration (`bench/results/raw/rewrite-h2-instructions-20261218-002524/agensio.toml`, the cached 1 KB page `/`, no rewrite rules), h2load with 64 connections and 4 threads, a second of warm-up, then 4 s counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u -p <server>` and divided by h2load's requests; base and new alternated, three rounds, the median
- Why: the first A/B of this step (`ab-20261217-233852.md`) read the HTTP/2 rows at 1.10 to 1.14 with `enter` a call of its own; this run counts the final code. Raw: `bench/results/raw/rewrite-h2-instructions-20261218-002524/`

| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new |
|---|---|---|---|---|---|
| h2c, one stream a connection | 6291 | 6279 | -12 | 2794 / 2833 | 98.3 / 104.9 |
| h2c, ten streams a connection | 4457 | 4445 | -12 | 1200 / 1191 | 17.7 / 24.2 |
| h2 over TLS, one stream a connection | 17164 | 17154 | -10 | 7646 / 7707 | 301.7 / 296.8 |
| h2 over TLS, ten streams a connection | 6142 | 6129 | -13 | 1939 / 1904 | 47.4 / 45.4 |

Cycles move by up to 5 % between rounds of one binary on these rows (the base's TLS ten-stream row 1,914 to 2,003), the
instructions by one to five. The plain rows' instruction-cache misses are higher on the new binary (98 to 105, 17.7 to
24.2) with the cycles level: the layout moved, nothing it costs shows here.
