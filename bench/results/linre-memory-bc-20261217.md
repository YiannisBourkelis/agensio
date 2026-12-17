# linre keeps what it uses: the memory review's B and C, 2026-12-17

- Machine: AMD Ryzen 9 9900X 12-Core Processor, 24 threads; Debian GNU/Linux 13 (trixie) (container), kernel 6.12.121+deb13-amd64; GCC 14.2
- Base: 031fba7d, built in `bench/tmp/ab/031fba7d/build-bench` with build/'s options (Release, `AGENSIO_HTTPARENA=ON`)
- New: 031fba7d with B and C (two commits): a compiled pattern keeps its groups' names only when a group has one, and its
  match table only its rows; `Regex::memory()` counts the names and the suffix too
- Commands, one after the other on a quiet machine:
  - `build/agensio_bench_regex --rewrite` and `bench/tmp/ab/031fba7d/build-bench/agensio_bench_regex --rewrite`, in
    agensio-devbox:latest: `raw/linre-memory-bc-20261217/bench-regex-after.txt` and `bench-regex-before.txt`
  - `bench/rewrite/run.sh -s agensio -b build/agensio`, in agensio-devbox:rewrite: `rewrite-servers-20261217-171552.md`
  - the same with `-b bench/tmp/ab/031fba7d/build-bench/agensio`: `rewrite-servers-20261217-171633.md` (its header names
    the working tree's commit; the binary is the base's, as its command line says)

The owner's decision of 2026-12-17: the 256 KB a site's rewrite patterns may hold counts what they hold, so a list that
held less was not charged a figure kept from before.

| | base | B and C | |
|---|---|---|---|
| PrestaShop's ten, linre's count (what the 256 KB bound is held to) | 49.0 KB | 46.5 KB | -5.1 % |
| the same, every byte the allocator holds for the built set | 56.8 KB | 52.4 KB | -7.7 % |
| the ten patterns alone, `Regex::memory()` summed | 43,202 bytes | 40,712 bytes | B +150 (a suffix's string, now counted), C -2,640 |
| their group names kept | 55 | 0 | 1,760 bytes and ten allocations a list |
| Magento's two / DokuWiki's six, linre's count | 3.7 / 5.8 KB | 3.2 / 5.7 KB | |
| the most patterns 256 KB holds | 40 (four lists of the ten), 248.5 KB | 40, 234.5 KB | a fifth list, 50 patterns, would hold about 293 KB |
| every limit at once (64 small patterns, 1,000 exact and prefix rules), linre's count | 89.5 KB | 88.4 KB | |
| 1,000 sites, every site's list its own: Pss a site | 69.1 KB | 64.7 KB | -6.4 % |
| 1,000 sites writing the same rules: Pss a site | 8.2 KB | 8.4 KB | one compiled list; the rest is the rules as written |
| building PrestaShop's ten: time, allocations | 615.6 us, 8,616 | 609.7 us, 8,615 | ten names fewer, nine tables trimmed |

No code a match runs changed: the same instructions read the same tables, only where a pattern's own table lies in the
heap moved. The CPU rows of the two `run.sh` runs (5 s a row, two rounds; about 3 % is such rows' noise): base 2.62 /
2.64 / 2.89 us a request (no rules / a path no rule takes / an image a rule rewrites), B and C 2.61 / 2.65 / 2.84.

The unit test's heavy pattern `^/h0/[a-z]{1,500}$` holds 21,868 bytes in the base and 21,823 after; its table was
already nearly exact, so the bound's fixtures in `test_rewrite_config` hold as they were.

What the review measured beside these, with probes not in the tree (sharing a compiled pattern across lists by its
text, A; back tables of the exact width, D): `bench/results/linre-memory-20261217.md` and its raw directory, written by
the review and not part of this change.
