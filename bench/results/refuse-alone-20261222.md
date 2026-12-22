# Refusals only in `refuse`: instructions a request

- 2026-12-22, AMD Ryzen 9 9900X, Debian 13, kernel 6.12.122, GCC 14.2 Release builds.
- base: 634633b7 (c286). new: step 4 of `docs/design-refusals.md` on it (0.1.0-alpha.165, before its
  commit): the router without its `final` branch, the static handler and the dispatcher without a
  location's refused endings.

User instructions a request over one second of `wrk -t2 -c64`, `perf stat -p` on the server, one worker
pinned to CPU 2, the binaries alternated three times; the medians. As root in `agensio-devbox-perf`
with `--cap-add SYS_ADMIN --cap-add PERFMON`, on the configuration `bench/ab.sh -A` leaves:
`bash raw/refuse-alone-20261222/instr.sh` (its output beside it, `instr.txt`, with the cycles of those
short runs). The time a request takes is the A/B's (`ab-20261222-145451.md`), whose machine load every
five seconds, in thousandths of the CPU, is `ab-load.txt`: 116 on average and 189 at most, the run's own
server and load generator in it.

| request | base | new | new - base |
|---|---|---|---|
| `/sub/index.html`, a site without patterns | 5013 | 4990 | -23 |
| the same, a site with TYPO3's 48 patterns of its own | 6012 | 5985 | -27 |
| `app = "wordpress"`, a cached file, `/sub/index.html` | 7218 | 7198 | -20 |
| `app = "wordpress"`, a refused ending, `/sub/dump.sql` | 6423 | 6433 | +10 |
| `app = "grav"`, a cached file, `/user/themes/q/a.css` | 7783 | 7777 | -6 |
| `app = "grav"`, a refused ending below a directory, `/user/themes/q/a.yaml` | 8611 | 8610 | -1 |
