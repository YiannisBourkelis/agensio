# hashed_names: what a request pays, in instructions (2026-12-19)

Step 3 of `docs/design-preset-keys.md` (section 5): the location keys `hashed_names` and
`add_headers_hashed` in place of the Django preset's built-in test (`content_hashed`). Counted the way
`bench/rewrite/instructions.sh` counts: the base binary and the working tree's, alternated, five rounds
each, `perf stat` on the server alone while wrk loads it (4 threads, 64 connections, 4 s), each column
divided by the requests wrk counted; the table gives the medians.

- machine: AMD Ryzen 9 9900X, Debian 13, Linux 6.12.121+deb13-amd64, GCC 14.2, in `agensio-devbox-perf`
  as root with `--cap-add SYS_ADMIN --cap-add PERFMON`; one worker
- base: 5885a1b8 (`bench/tmp/ab/5885a1b8/build/agensio`, built by `bench/ab.sh 5885a1b8 -A` with the
  options of `build/CMakeCache.txt`); new: 5885a1b8 plus this change (`build/agensio`)
- command: `bash bench/results/raw/hashed-instructions-<stamp>/run.sh bench/tmp/ab/5885a1b8/build/agensio
  bench/results/raw/hashed-instructions-<stamp> 5 4` (the script is in each raw directory as `run.sh`)
- rows: a Django site's `/static/` (the preset's location: the base tests the name with `content_hashed`,
  the new side matches Django's pattern `'^.+\.[0-9a-f]{12}\.[^.]+$'`), the cached 1 KB page of a location
  without the key, and a `/build/` location with Vite's pattern `'^.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$'` against
  the same location without it (the base cannot read the key). Each file 1 KB, written an hour before.

## The change as committed (`raw/hashed-instructions-20261219-211259/`)

| row | base instr/req | new instr/req | difference | cycles base / new | L1i misses base / new | kernel instr base / new |
|---|---|---|---|---|---|---|
| no key, the cached 1 KB page | 4578 | 4570 | -8 | 2238 / 2251 | 62 / 64 | 14442 / 14442 |
| Django /static/, a hashed name (base: the built-in test) | 7751 | 7702 | -49 | 3136 / 3166 | 84 / 102 | 14517 / 14521 |
| Django /static/, a plain name (base: the built-in test) | 7048 | 7014 | -34 | 2893 / 2944 | 83 / 94 | 14515 / 14514 |
| Vite /build/, a hashed name (base: the location without the key) | 6038 | 6309 | +271 | 2636 / 2824 | 76 / 92 | 14506 / 14514 |
| Vite /build/, manifest.json (base: the location without the key) | 5720 | 5958 | +238 | 2526 / 2643 | 76 / 92 | 14510 / 14512 |

The fields each side sent (`fields.txt`): the Django names as before (the hashed one a year and
`immutable`, the plain one five minutes); Vite's hashed name five minutes on the base, a year and
`immutable` on the new side; `manifest.json` five minutes on both.

What it says:

- **A location without the key pays nothing**: the page row is 8 instructions fewer, its misses within
  the base's spread (base rounds 59.8 to 63.6, new 60.7 to 67.8), its cycles +0.6 %.
- **A Django site's `/static/`** takes 34 to 49 instructions fewer than the built-in test did; its cycles
  are 1 to 2 % up and its L1i misses 11 to 18 up: the matcher's code (linre's table walk, in
  `lib/linre/linre.cpp`), which such a request now runs, where the built-in test was a few lines inline.
- **A location with the key** where the base had none pays the match: 238 to 271 instructions, 5 to 7 %
  more cycles on a 1 KB file served from the cache. A location without the key never runs it.

## The forms before it: the code's layout

The first form held the pattern, the fields as written and the merged list as three members of
`LocationConfig` and `location_fields` beside `add_headers` in `handlers/static.cpp`. Its page row, a
location without the key, read +15 instructions and **+30 L1i misses** (62 to 91, every round), 3.7 %
more cycles. `nm -S` against the base showed why, in code the change never touched: `Dispatcher::route`
480 bytes smaller and `Dispatcher::refuse_access` 432 smaller, because GCC no longer inlined
`Response::reset()` there (now a function of its own, 403 bytes), and `LocationConfig`'s destructor 506
bytes larger: a bigger `LocationConfig` spent the translation unit's inlining budget. Each later form
removed one cause:

| form | what changed | page instr | page cycles | page L1i misses | raw |
|---|---|---|---|---|---|
| 1 | three members in `LocationConfig`; `location_fields` in `static.cpp`, called for every answer | +15 | 2244 / 2327 | 62 / 91 | `raw/hashed-instructions-20261219-205342/` |
| 2 | one `std::shared_ptr<const HashedNames>` in place of the old 24-byte `hashed_headers` (`route` and `refuse_access` back at the base's sizes, `Response::reset` inlined again) | +9 | 2237 / 2277 | 62 / 70 | `raw/hashed-instructions-20261219-210130/` |
| 3 | the pointer test inline in `static.hpp`, the match (`hashed_fields`) a call only when set, as the base tested `hashed_headers.empty()` before calling `content_hashed`; still in `static.cpp`, where `index_lookup` came out 520 bytes smaller | -2 | 2229 / 2275 | 63 / 73 | `raw/hashed-instructions-20261219-210737/` |
| 4 | `hashed_fields` in `handlers/static_methods.cpp`, compiled apart from `serve_location` (as `rules_alone` was, 2026-12-18); `index_lookup` back at the base's size | -8 | 2238 / 2251 | 62 / 64 | `raw/hashed-instructions-20261219-211259/` |

The A/B of the first form (`ab-20261219-204451.md`, `-A`, two rounds) read 0.91 to 1.03 but for
HTTPS 100 KB, 1.096 on one round of 24.6 us; the A/B of the form committed is the one the commit names.
The base's own rows repeat within 2 misses across the four runs (62.2, 62.2, 63.3, 62.2), so the moves
above are the binaries'. `StaticHandler::redirect_slash` is 262 bytes larger in every form (the inlining
budget `content_hashed`'s 305 bytes left in `static.cpp`); only a directory asked for without its slash
runs it.

## The A/B's password row

The A/B of the change as committed (`ab-20261219-211740.md`, `-A -2`, three rounds) reads 0.957 to 1.041,
the HTTP/2 rows 0.989 to 1.007; its two rows above 1.03 are `nf-none-php` (1.038, one PHP round of 12.34
us) and `auth` (1.041, `[[site.auth]]` on the whole site, a remembered login with every request). The
`auth` row counted the same way, five rounds, `bench/tmp/ab-agensio.toml` on 127.0.0.1:8096 with the A/B's
`Authorization` header (`raw/auth-instructions-20261219-213252/run.sh`):

| build | instr/req base / new | cycles base / new | L1i misses base / new |
|---|---|---|---|
| as committed (`raw/auth-instructions-20261219-213252/`) | 6473 / 6466 | 2700 / 2770 | 80 / 93 |
| with an 8-byte member after `hashed`, so every later member of `LocationConfig` sits at the base's offset (an experiment, not committed; `raw/auth-instructions-20261219-213252-pad/`) | 6474 / 6467 | 2717 / 2736 | 79 / 72 |

The same work either way, 7 instructions fewer than the base. The 13 more misses and 2.6 % more cycles
of the committed build are the members' offsets: `LocationConfig` is 8 bytes smaller (a 16-byte pointer
where a 24-byte vector stood), and with the offsets put back the row has fewer misses than the base. A
member kept only to hold offsets is a layout's lottery ticket, which the next change to any of those
functions redraws; not kept (CLAUDE.md, "The HTTP/3 rows and the code's layout": only a profile-chosen
layout holds, and the owner kept plain builds, 2026-12-19).
