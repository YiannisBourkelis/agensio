# perf stat on the HTTP/2 rows: base fcc4f584 vs the GOAWAY and control-cap commits, before and after marking their rare paths

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64 (Debian 13), 2026-12-06
- why: the A/B of the two HTTP/2 commits put the h2 TLS row at ten streams at 1.048 on three rounds
  (`ab-20261206-184750.md`) and 1.058 on six (`ab-20261206-185313.md`), the other rows flat, h2c at ten streams
  0.997: a change that adds a few tests of a flag looked like layout (see `perfstat-m4-20261130.md`).
- sides: `base` fcc4f584 (built by ab.sh, bench/tmp/ab/fcc4f584); `unmarked` the two commits as first written;
  `marked` the same with the new tests on the request path `[[unlikely]]` (`open_stream`'s going-away branch,
  the ignored-stream tests of HEADERS, DATA, WINDOW_UPDATE and RST_STREAM, `Http2Writer::control`'s two tests)
  and the two functions only a leaving connection runs, `send_goaway` and `control_overflow`,
  `[[gnu::cold, gnu::noinline]]`. All three built with build/CMakeCache.txt's options.
- agensio workers = 1, bench/tmp/ab-agensio.toml (the A/B's static sites), in agensio-devbox-perf
  (`--network none --cap-add SYS_ADMIN --cap-add PERFMON --user root`)
- command, per side, the sides alternated three times: the server started, 2 s of warm-up per row, then
  `perf stat -x, -e instructions:u,instructions:k,cycles,L1-icache-load-misses -p <server> -- sleep 5.3` during
  `/opt/nghttp2/bin/h2load -D 5 -c64 -m<streams> -t4 <url>` (h2 rows https://127.0.0.1:8443/, h2c http://127.0.0.1:8080/)

```
h2_m10   base     reqs  8217300  instr:u/req   6145  instr:k/req   1537  cycles/req   3218  L1i-miss/req   65.8
h2_m1    base     reqs  1328995  instr:u/req  17152  instr:k/req  14035  cycles/req  20420  L1i-miss/req  504.8
h2c_m10  base     reqs 10273850  instr:u/req   4477  instr:k/req   1536  cycles/req   2476  L1i-miss/req   48.7
h2_m10   unmarked reqs  7751080  instr:u/req   6132  instr:k/req   1537  cycles/req   3426  L1i-miss/req   73.0
h2_m1    unmarked reqs  1281887  instr:u/req  17143  instr:k/req  14050  cycles/req  21133  L1i-miss/req  496.4
h2c_m10  unmarked reqs 10178920  instr:u/req   4465  instr:k/req   1545  cycles/req   2438  L1i-miss/req   34.7
h2_m10   marked   reqs  7950490  instr:u/req   6127  instr:k/req   1540  cycles/req   3310  L1i-miss/req   65.4
h2_m1    marked   reqs  1337606  instr:u/req  17132  instr:k/req  14020  cycles/req  20199  L1i-miss/req  492.3
h2c_m10  marked   reqs  9893940  instr:u/req   4458  instr:k/req   1534  cycles/req   2558  L1i-miss/req   39.1
h2_m10   base     reqs  7970290  instr:u/req   6145  instr:k/req   1538  cycles/req   3305  L1i-miss/req   65.8
h2_m1    base     reqs  1379225  instr:u/req  17148  instr:k/req  14011  cycles/req  19493  L1i-miss/req  503.2
h2c_m10  base     reqs  9904810  instr:u/req   4476  instr:k/req   1534  cycles/req   2549  L1i-miss/req   49.4
h2_m10   unmarked reqs  7966010  instr:u/req   6133  instr:k/req   1543  cycles/req   3275  L1i-miss/req   72.0
h2_m1    unmarked reqs  1395959  instr:u/req  17133  instr:k/req  14003  cycles/req  19243  L1i-miss/req  487.1
h2c_m10  unmarked reqs  9718850  instr:u/req   4463  instr:k/req   1549  cycles/req   2519  L1i-miss/req   35.4
h2_m10   marked   reqs  7690760  instr:u/req   6128  instr:k/req   1546  cycles/req   3390  L1i-miss/req   64.6
h2_m1    marked   reqs  1406620  instr:u/req  17127  instr:k/req  13967  cycles/req  19025  L1i-miss/req  484.0
h2c_m10  marked   reqs 10194460  instr:u/req   4459  instr:k/req   1535  cycles/req   2480  L1i-miss/req   39.2
h2_m10   base     reqs  8134370  instr:u/req   6145  instr:k/req   1540  cycles/req   3221  L1i-miss/req   65.9
h2_m1    base     reqs  1319182  instr:u/req  17150  instr:k/req  14037  cycles/req  20530  L1i-miss/req  508.1
h2c_m10  base     reqs 10171500  instr:u/req   4477  instr:k/req   1534  cycles/req   2506  L1i-miss/req   48.8
h2_m10   unmarked reqs  7847700  instr:u/req   6132  instr:k/req   1537  cycles/req   3368  L1i-miss/req   73.0
h2_m1    unmarked reqs  1343708  instr:u/req  17136  instr:k/req  14031  cycles/req  20121  L1i-miss/req  500.7
h2c_m10  unmarked reqs 10191340  instr:u/req   4464  instr:k/req   1535  cycles/req   2485  L1i-miss/req   35.2
h2_m10   marked   reqs  8291310  instr:u/req   6127  instr:k/req   1542  cycles/req   3148  L1i-miss/req   65.4
h2_m1    marked   reqs  1423183  instr:u/req  17126  instr:k/req  13998  cycles/req  18923  L1i-miss/req  495.5
h2c_m10  marked   reqs  9979970  instr:u/req   4458  instr:k/req   1536  cycles/req   2527  L1i-miss/req   39.6
```

| row | instr:u/req base | unmarked | marked | cycles/req base | unmarked | marked | L1i-miss/req base | unmarked | marked |
|---|---|---|---|---|---|---|---|---|---|
| h2 (TLS), 64 connections, 10 streams | 6145 | 6132 | 6127 | 3248 | 3356 | 3283 | 65.8 | 72.7 | 65.1 |
| h2 (TLS), 64 connections, 1 stream | 17150 | 17137 | 17128 | 20148 | 20166 | 19382 | 505.4 | 494.7 | 490.6 |
| h2c, 64 connections, 10 streams | 4477 | 4464 | 4458 | 2510 | 2481 | 2522 | 49.0 | 35.1 | 39.3 |

The commits do less work per request than the base (13 to 18 user instructions fewer: `open_stream` no longer
holds a reset's frame building, `goaway()` and `maybe_finish()` share one `send_goaway`). As first written
they moved the TLS row's hot code: a tenth more L1 instruction-cache misses on h2 at ten streams in every
round (72 to 73 against 65.8), the cycles and the A/B's 1.05 with them. Marked, the misses are the base's
(64.6 to 65.4) with the same instructions. h2c's misses fell in both builds (49 to 35 and 39): layout too, in
the other direction. The A/B of the marked build: `ab-20261206-190422.md` (six rounds: h2 at ten streams
1.030, medians 0.61 and 0.62 us with one new round at 0.67; the plain HTTP/1 row, code these commits do not
change, 1.048 in the same session from one round at 3.12).
