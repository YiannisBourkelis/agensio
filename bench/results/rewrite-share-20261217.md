# Rewrite rules: one compiled pattern for the lists that write it, 2026-12-17

The memory review's A (`bench/results/linre-memory-20261217.md`, step 1 there), built as decided: an
index of compiled patterns by their text for one configuration load (`Config::rewrite_patterns`),
filled from the running configuration's lists when the load begins and emptied when it ends. A
pattern several lists write is compiled once; each list's joint table stays its own; each site is
charged its patterns' whole size against its 256 KB.

- Machine: AMD Ryzen 9 9900X, 12 cores / 24 threads; Debian 13 (agensio-devbox, GCC 14.2), kernel
  6.12.121+deb13-amd64
- Base: e4df50ba (HEAD), built Release with `-DAGENSIO_HTTPARENA=ON` as `build/` is, in
  `bench/tmp/ab/e4df50ba/build`; new: e4df50ba with this change, `build/agensio`. The base runs' own
  files say "e4df50ba with the working tree's changes"; their command lines name the base binary.
- The machine was not quiet: a Rust build and the editor ran meanwhile, swap 13.8 of 16 GB in use,
  and during the first comparison pair a process of the owner's held three cores. Memory and the
  start's time are far beyond such noise; the comparison's CPU rows are not (below).

## 2,000 sites, two workers

`bench/rewrite/reload.sh` (in agensio-devbox): `rewrite-reload-20261217-223731.md` new,
`-223803.md` base (`-b bench/tmp/ab/e4df50ba/build/agensio`), with their raw directories. The
sites' lists of PrestaShop's ten differ by their last rule ("every site's its own"), so nine
patterns of each list are another list's too.

| | base | new |
|---|---|---|
| start to the first answer, every site's list its own | 1.58 s | 0.60 s |
| the same, every site the same list | 0.17 s | 0.17 s |
| resident before the first reload, every list its own | 156.5 MB | 91.1 MB |
| at the reloads' peaks | 198.3 to 200.4 MB | 133.4 to 136.2 MB |
| after the three reloads | 169.4 / 180.5 / 178.5 MB | 104.1 / 113.8 / 111.6 MB |
| a reload of the same configuration (SIGHUP to "reloaded") | 0.55 to 0.59 s | 0.58 to 0.60 s |
| requests failed | 0 | 0 |

A reload of an unchanged configuration compiled nothing before either: it keeps every list. The
start compiles every list, and is where the index counts; a reload that changes lists gets the
running configuration's patterns from it (the unit test holds that a changed list keeps the
compiled patterns it still writes).

## 1,000 sites, one worker

`bench/rewrite/run.sh -s agensio` (in agensio-devbox:rewrite), Pss a site over the same sites without
rules. Two pairs: `rewrite-servers-20261217-223849.md` new and `-223925.md` base, then
`-224123.md` new and `-224159.md` base, with their raw directories.

| | base | new |
|---|---|---|
| every site the same ten rules | 8.2 / 8.4 KB | 8.3 / 8.5 KB |
| every site's list its own by its last rule | 58.0 / 58.1 KB | 24.7 / 24.7 KB |

The CPU rows of these runs (us a request, no rules / a miss / a hit) swung with the machine: 3.50 /
3.33 / 3.24 and 3.25 / 3.36 / 3.10 for the base, 4.86 / 4.71 / 4.73 and 2.90 / 3.23 / 3.65 for the
new binary, where the same rows read 2.62 / 2.64 / 2.83 on a quiet machine an hour before. They are
no figure for this change, which runs only while a configuration loads: no code a request runs
changed, so no A/B was run.

## Checks

- Test first: `test_rewrite_config` loads two sites whose lists are a rule apart and holds that
  their image pattern is one compiled pattern (the address of its text), that a list a reload
  changes keeps the compiled pattern it still writes, and that a site's `pattern_bytes` is what its
  list holds built alone. The first two failed on e4df50ba and pass after; the third passes on both.
- `agensio_tests` and `linre_tests` pass; `tests/rewrite.sh build/agensio` 58 passed, 0 failed;
  `src/core/rewrite.cpp` and `src/config.cpp` compile with GCC 12.3 (agensio-jammy-gcc12).
