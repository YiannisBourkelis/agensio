# The hidden rule about never-served names removed: what a request pays (2026-12-20)

Step 4 of `docs/design-preset-keys.md` (section 6): the rule that refused every spelling of a preset's
never-served names (`backup_of_protected`, asked of every request a PHP preset's site answers from disk)
is gone, and the copies of the credential files are exact locations of the presets. Counted with
`perf stat` on the server alone, the base binary and the new one alternated, five rounds of 4 s after a
second of warm-up; the server pinned alone on a core with its SMT sibling idle and the load (wrk, or h2load
for the h2c row; 4 threads, 64 connections) on other cores, as `bench/layout.sh` does. Each column is
divided by the requests counted; the table gives the medians.

- machine: AMD Ryzen 9 9900X, Debian 13, Linux 6.12.122+deb13-amd64, GCC 14.2, in `agensio-devbox-perf`
  as root with `--cap-add SYS_ADMIN --cap-add PERFMON`; one worker
- base: 6952d45e (`bench/tmp/ab/6952d45e/build/agensio`, built by `bench/ab.sh 6952d45e` with the options
  of `build/CMakeCache.txt`); new: 6952d45e plus this change (`build/agensio`)
- command: `bash bench/results/raw/never-served-instructions-20261220-032723/run.sh
  bench/tmp/ab/6952d45e/build/agensio bench/results/raw/never-served-instructions-20261220-032723 5`
- configurations, the same for both sides: `names.toml` (a site without a preset and its cached 1 KB page;
  a WordPress site's cached 1 KB files at `/` and below `wp-content/uploads/`) and `gate.toml`, the one
  `bench/ab.sh -A -2` left, for the rows of `ab-20261220-031201.md` that read above 1.03

| row | instr/req base / new | difference | cycles base / new | new/base | L1i misses base / new | kernel instr base / new |
|---|---|---|---|---|---|---|
| no preset, the cached 1 KB page | 4560 / 4562 | +2 | 2241 / 2283 | 1.019 | 67 / 85 | 14316 / 14315 |
| WordPress, a cached file at / | 6697 / 6414 | -283 | 2832 / 2778 | 0.981 | 90 / 99 | 14384 / 14385 |
| WordPress, a cached file below wp-content/uploads/ | 8962 / 8182 | -780 | 3399 / 3246 | 0.955 | 103 / 114 | 14391 / 14390 |
| gate: h2c / c=64 m=1 | 6276 / 6279 | +3 | 2833 / 2785 | 0.983 | 104 / 111 | 13715 / 13702 |
| gate: access-all | 5491 / 5493 | +2 | 2542 / 2634 | 1.036 | 85 / 107 | 14310 / 14312 |
| gate: refuse | 5921 / 5924 | +3 | 2814 / 2812 | 0.999 | 87 / 99 | 14262 / 14264 |
| gate: hsts | 15977 / 15981 | +4 | 7034 / 7045 | 1.002 | 268 / 265 | 14156 / 14159 |
| gate: nf-found | 6893 / 6903 | +10 | 3092 / 3157 | 1.021 | 107 / 122 | 14315 / 14324 |
| gate: nf-alone | 5182 / 5185 | +3 | 2418 / 2445 | 1.011 | 71 / 94 | 14263 / 14263 |

What it says:

- **A site on a PHP preset does less work**: 283 instructions fewer for a file at `/` and 780 fewer below
  `wp-content/uploads/`, where the base asked the seven names (and their directories) of every request;
  0.98 and 0.96 of the cycles.
- **Any other site does the same work**, 2 to 10 instructions apart.
- **The cycles that differ there are the code's place, not its work.** The smaller check is now inlined
  where it was a function of its own, and the code around it moved: 0.98 to 1.04 of the base's cycles, with
  up to 23 more L1 instruction misses a request. `access-all` reads 1.036 (its rounds: base
  2528 to 2568 cycles, new 2602 to 2701), the one row above 1.03.

The check kept as a function of its own (`[[gnu::noinline]]`) was counted the same way (five rounds,
`raw/never-served-instructions-20261220-032723-noinline/`; not kept): `access-all` 1.014, `nf-found`
1.005, the page 1.019 as here, but h2c 1.008, WordPress at `/` 1.000 and below `uploads/` 0.975, and 14
instructions more on every request. The six rows' mean is 1.00 both ways, so the plain function stays.
