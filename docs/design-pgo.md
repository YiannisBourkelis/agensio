# Design: profile-guided release builds

Status: deferred by the owner on 2026-12-19, who prefers plain builds for now: the build and training
steps would slow the development of features. Nothing is built; this note keeps what was measured and
what adopting it would take, for when it is taken up again. The measurement is
`bench/results/pgo-20261219.md`.

## 1. Why it came up

An HTTP/3 request touches about 35 KB of code beside a 32 KB L1 instruction cache (CLAUDE.md, "The
HTTP/3 rows and the code's layout"). Where the linker puts that code moved the HTTP/3 rows by up to
7 % with the same instructions: alpha.159's 64-stream row was 1.064 of alpha.158's CPU for that
reason alone, and came back by luck with unrelated changes. GCC without a profile cannot hold the hot
code together: `[[unlikely]]` and calls to `[[gnu::cold]]` functions stay inside their function, and
`[[gnu::hot]]` on the HTTP/3 path raised the misses (`bench/results/h3-layout-20261219.md`). What
guards against the drift today is `bench/layout.sh`, run before every tag, which names a layout move
for the owner without fixing it.

## 2. What a profile gave (2026-12-19)

GCC 14, `-fprofile-generate -fprofile-update=atomic`, the instrumented binary run through
`bench/ab.sh`'s own rows (`-2 -A -C` and `-3`, one round of 2 s, 3.5 minutes; the proxy rows held
out), then `-fprofile-use -fprofile-partial-training -Wno-missing-profile`, against the plain build of
the same commit. Counted with the server alone on a core:

| row | user cycles, PGO / plain | L1i misses a request |
|---|---|---|
| HTTP/3, 64 streams | 0.813 | 28.0 to 4.9 |
| HTTP/3, 10 streams | 0.866 | 47.8 to 20.0 |
| h2c, 10 streams | 0.898 | 15.0 to 6.2 |
| HTTP/1, 1 KB | 0.781 | 82.4 to 46.6 |
| HTTPS, 1 KB | 0.905 | 275 to 221 |
| proxy rows, not trained | 0.835 to 0.912 | 25 to 29 % fewer |

5 to 18 % fewer instructions as well, since the profile also decides inlining and which branch is the
straight line; with the kernel's share counted, 0.92 to 0.96 of the cycles. The binary's code grew by
3 %. The proxy rows show that code the training did not run is not made slower: most of it is shared
with what was trained, and `-fprofile-partial-training` optimises the rest as without a profile.

## 3. What adopting it would take

1. **A profile per compiler.** A GCC profile (`.gcda`) belongs to one compiler version and one
   source; it cannot be made once and committed. The packages are built by three compilers: GCC 12 on
   Ubuntu 22.04 (the `.deb` for Debian 12 and Ubuntu 22.04 and later, and the `.rpm`; no HTTP/3, its
   OpenSSL 3.0 has no QUIC API), GCC 14 on Debian 13 (the `+deb13` `.deb`) and Arch's GCC in `makepkg`.
   Each job would build instrumented, train and build again.
2. **A training of the project's own.** `bench/ab.sh` is a measuring tool; training needs something
   smaller and fixed: a script that starts the instrumented server on a configuration of its own (the
   static, TLS, HTTP/2, HTTP/3, rules, compression and PHP sites) and sends a set number of requests
   of each kind, then stops it with SIGTERM, which writes the profile. Its tools must be in every
   release image: curl, wrk, h2load, an h2load built with QUIC for the HTTP/3 rows (the devbox builds
   nghttp3, ngtcp2 and nghttp2 from source for it), php-fpm for the FastCGI rows. What a job cannot
   train is left to partial training.
3. **The gate builds the same way.** `bench/ab.sh` measures plain builds. With profile-built packages,
   an A/B of plain builds measures a binary nobody ships, so both sides would build, train and build
   again (about five minutes a side on the Linux box), or the gate would keep plain builds and a
   pinned count of the profile-built binary would be added before a tag.
4. **Builds no longer follow from the source alone.** The counts depend on how the training's
   requests fell, so two builds of one tag differ. A training with fixed request counts and one worker
   narrows it; it does not remove it.
5. **The suites against the profile-built binary.** Profile-guided code generation is the compiler's
   less travelled path; the unit tests, the integration suite and the sanitizer runs would use the
   binary that ships.

## 4. The options the owner was given

1. Plain builds, with the layout check before every tag. **Chosen on 2026-12-19.**
2. Profile-guided builds for the two HTTP/3 packages only (Debian 13 and Arch), the gate as it is plus
   one pinned count of the profile-built binary before a tag.
3. Profile-guided builds for every package and for the gate, with the training script of section 3.

Cheaper ways seen and not measured: a function order taken from the profile and given to the linker
(`-ffunction-sections` with `--section-ordering-file`, GNU ld 2.43 and later, which Ubuntu 22.04's
2.38 lacks, or gold's or lld's ordering files) keeps the grouping of hot functions but not the hot
and cold split inside a function, where much of the gain above lies; and AutoFDO, a profile sampled
with `perf` from a running server, converted for GCC, which needs the conversion tool in every image
and has the same one-compiler-per-profile limit.

## 5. When to take it up again

When the CPU a request costs matters more than a release's simplicity: before version 1's
performance claims are published, or when the layout check names a row that moved and no change in
the code explains it. Start with section 3's training script, run by hand against the Debian 13
package, and the pinned counts of `bench/layout.sh` and `raw/pgo-20261219/proxyrows.sh` against
its plain build.
