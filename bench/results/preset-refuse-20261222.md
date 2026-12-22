# Presets' refusals as `refuse` patterns: instructions a request, memory and load time of 2,000 sites

- 2026-12-22, AMD Ryzen 9 9900X, Debian 13, kernel 6.12.122, GCC 14.2 Release builds.
- base: 42addda2 (the presets' refusals in their locations). new: step 3 of `docs/design-refusals.md`
  on it (0.1.0-alpha.165, before its commit).

## Instructions a request

User instructions and cycles a request over one second of `wrk -t2 -c64`, `perf stat -p` on the
server, one worker pinned to CPU 2, the binaries alternated three times; the medians. As root in
`agensio-devbox-perf` with `--cap-add SYS_ADMIN --cap-add PERFMON`, on the configuration
`bench/ab.sh -A` leaves: `bash raw/preset-refuse-20261222/instr.sh`. The instructions are the figure
to read: the cycles are one short run a row (in the raw file), and the time a request takes is the
A/B's (`ab-20261222-080537.md`).

| request | base | new | new/base |
|---|---|---|---|
| `/sub/index.html`, a site without patterns | 5014 | 5017 | 1.001 |
| the same, a site with TYPO3's 48 patterns of its own | 5904 | 6007 | 1.017 |
| `app = "wordpress"`, a cached file, `/sub/index.html` | 6936 | 7216 | 1.040 |
| `app = "wordpress"`, a refused ending, `/sub/dump.sql` | 7138 | 6433 | 0.901 |
| `app = "grav"`, a cached file, `/user/themes/q/a.css` | 7828 | 7657 | 0.978 |
| `app = "grav"`, a refused ending below a directory, `/user/themes/q/a.yaml` | 8308 | 8608 | 1.036 |

Before `/user/**/*.yaml` and its like were indexed by the name's last byte, the Grav file row read
15148 and the refused one 9924 (three rounds each, within 10): the eleven patterns below `/user/`
each split the path again.

## 2,000 sites of one preset

One worker, 2,000 `[[site]]` tables on one address, the time until the port answers and the resident
memory half a second later, twice each: `bash raw/preset-refuse-20261222/mem.sh` in the devbox.

| preset | base, ms | new, ms | base, MB | new, MB | new/base |
|---|---|---|---|---|---|
| wordpress | 254-278 | 212-232 | 395 | 254 | 0.64 |
| grav | 317-339 | 296-298 | 546 | 307 | 0.56 |
| drupal | 295-320 | 275-276 | 492 | 254 | 0.52 |
| node | 149-171 | 127-128 | 177 | 98 | 0.56 |
| laravel | 150-151 | 169-171 | 143 | 165 | 1.15 |

A location holds far more than a pattern, and a preset had one for each file and directory it
refuses. Laravel had none of those: its 33 patterns are 11 KB a site more.

Raw output: `raw/preset-refuse-20261222/` (`instr.txt`, `mem.txt`, the two scripts).
