# linre: the walk's back rows at their exact width, 2026-12-17

The memory review's D (`bench/results/linre-memory-20261217.md`, step 3 there). The walk's second
table, read from a text's end, held each row as wide as the next power of two of the pattern's byte
classes; it now holds `stride - 1` cells a row, and the row an offset names is recovered as
`offset * ceil(65536 / width) >> 16` where `live` is read. Which patterns get a walk is unchanged: the
bound still counts a row at the power-of-two width.

- Machine: AMD Ryzen 9 9900X, 12 cores / 24 threads; Debian 13 (agensio-devbox, GCC 14.2), kernel
  6.12.121+deb13-amd64
- Base: 9f5fca7e (HEAD); new: 9f5fca7e with this change. Both Release, the same options
  (`bench/ab.sh`'s build of the base in `bench/tmp/ab/9f5fca7e/build`, and `build-bench` there with the
  tests on for the regex benchmark)

## What a pattern list holds

`agensio_bench_regex --rewrite`, both binaries one after the other, pinned to one core
(`taskset -c 7 BINARY --rewrite`; raw: `raw/linre-back-width-20261217/bench-regex-before.txt`,
`-after.txt`).

| rules | linre's count, before | after | allocated, before | after |
|---|---|---|---|---|
| PrestaShop's ten | 46.5 KB | 40.1 KB | 52.4 KB | 45.9 KB |
| Magento's two | 3.2 KB | 3.2 KB | 4.4 KB | 4.4 KB |
| DokuWiki's six | 5.7 KB | 5.7 KB | 8.2 KB | 8.2 KB |
| the most patterns 256 KB holds (40, in lists of ten) | 234.5 KB | 211.7 KB | 258.4 KB | 235.6 KB |
| every limit at once (64 patterns, 1,000 other rules) | 88.4 KB | 88.4 KB | 383.8 KB | 383.8 KB |

Magento's, DokuWiki's and the sixty-four small patterns have power-of-two widths already or no back
table. A fifth list of ten would hold about 265 KB, past the bound, so the row stays at forty; by
pattern, the bound holds about 48 of PrestaShop's kind (43 before).

A server with 1,000 sites (`bench/rewrite/run.sh -s agensio`, in agensio-devbox:rewrite, Pss over the
same sites without rules; `rewrite-servers-20261217-221958.md` new, `-222034.md` base with
`-b bench/tmp/ab/9f5fca7e/build/agensio`):

| | base | new |
|---|---|---|
| every site the same ten rules (one compiled list) | 8.5 KB a site | 8.4 KB a site |
| every site's list its own | 64.6 KB a site | 58.3 KB a site |

## What a request costs

Instructions, with `perf stat` on the server alone while wrk loads it, both binaries on the same
configuration (bench/ab.sh's sites with the ten rules on 8086), alternated, five rounds, medians
(`raw/linre-back-width-20261217/count.sh`, as root in agensio-devbox-perf:
`bench/tmp/linre-mem/d/count.sh bench/tmp/ab/9f5fca7e/build/agensio OUT 5`, and with
`ROWS="plain http://127.0.0.1:8080/"` for the last row):

| row | user instructions a request, base / new | user cycles, base / new | L1 instruction-cache misses, base / new |
|---|---|---|---|
| a path no rule takes (`/sub/index.html`) | 5,366 / 5,366 | 2,496 / 2,481 | 77.7 / 87.2 |
| an image the first rule rewrites | 7,845 / 7,843 | 3,480 / 3,553 | 103.8 / 132.2 |
| no rules, the cached 1 KB page (never reaches linre) | 4,572 / 4,573 | 2,296 / 2,287 | 70.2 / 84.6 |

The work is the same. The instruction-cache misses rose on every row, the page that never reaches
linre too: the walk compiled 56 bytes longer (0x441 to 0x479: the multiply where `live` is read and
a different register allocation), and every function linked after it moved by 48 to 64 bytes.

The A/B (`ab-20261217-220324.md`, `bench/ab.sh 9f5fca7e -A -r 3` in agensio-devbox): `rw-miss` 0.995,
`rw-hit` 1.021 (2.86 to 2.88 against 2.93, each round), the static rows 0.970 to 1.015, and the rows
that never reach linre 1.008 to 1.036 (`redir-miss` 1.036, `exact` 1.032, `auth` 1.026, `access`
1.023). The comparison runs one after the other read the other way: the hit row 2.83 us with the new
binary and 2.92 with the base.

## Checks

- `linre_tests` (Release, ASan with UBSan, valgrind memcheck, GCC 12.3 in agensio-jammy-gcc12) and
  `agensio_tests` pass; `tests/rewrite.sh build/agensio` 58 passed, 0 failed.
- `lib/linre/tests/diff.sh bench/tmp/linre-build 500000 6 4` (agensio-devbox:regex, 24 cores, 51 s):
  12,000,000 random and 49,659,540 enumerated patterns, 0 differences; the walk took 11,141,484 and
  1,434,578 of them; 89 answers differ among the patterns that repeat something empty, which have no
  walk.
- `scripts/fuzz-all.sh -t 300 linre`: 2,133,160 runs on 24 processes, clean.
- The test first: `test_memory` compiles `z^b^c^d^e^f^g`, one byte class more and no row a step;
  with the padded rows the step from four classes to five was 56 bytes beside 32, now every step is
  38.
