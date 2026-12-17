# lib/linre beside the engines other servers match rewrite rules with: Go's regexp, and what each holds for a pattern (2026-12-17)

`[[site.rewrite]]` is not built (`docs/design-rewrite.md`, step 0 done), so **no server was measured
against another here**: there is no agensio rewrite to put beside nginx's. What exists is the
engine, and each server's rewrite matches with a known one. This file adds the two things
`regex-20261213.md` and `regex-20261217.md` lack for that comparison: Go's `regexp` on the same
rows, and the bytes each engine holds for a compiled pattern.

- Machine: AMD Ryzen 9 9900X (12 cores, 24 threads), Debian 13 (trixie), kernel 6.12.121+deb13-amd64.
- Source: 422fdc58 (`lib/linre` with step 0).
- linre, RE2 20240702-3+b1, PCRE2 10.46: the image `agensio-devbox:regex`, GCC 14.2.0. Their call
  columns below are `raw/regex-20261217/linre_bench-new-r1.md`, measured the same day on the same
  library (the server's flags, core 3); nothing of them was run again.
- Go 1.27.4: the image `golang:1.27-trixie`, `GOMAXPROCS` 1 (the one core it was given).
- Every program pinned to one core in a container of its own, nothing else of ours running (the
  machine's standing containers idle, load average 1.3):

  ```
  docker run --rm -m 8g --cpuset-cpus 3 -v "$PWD":/work -w /work --user 1000:1000 -e HOME=/tmp \
      -e GOCACHE=/tmp/gocache -e GOTOOLCHAIN=local -e GOFLAGS=-buildvcs=false golang:1.27-trixie \
      sh -c 'go build -o /tmp/go_regexp bench/tmp/regex-others/go_regexp.go && /tmp/go_regexp'      # twice
  docker run --rm -m 8g --cpuset-cpus 3 -v "$PWD":/work -w /work --user 1000:1000 -e HOME=/tmp \
      agensio-devbox:regex sh -c 'g++ -O2 -std=c++20 -I lib/linre bench/tmp/regex-others/memory.cpp \
      lib/linre/linre.cpp -lre2 -lpcre2-8 -o /tmp/regex-memory && /tmp/regex-memory'
  ```

  The two programs are kept beside their output, `raw/regex-servers-20261217/go_regexp.go` and
  `memory.cpp`, each with the command that runs it from there; they are not part of the build.
- A call cell is nanoseconds, the fastest of nine samples of at least 20 ms each (the method of
  `lib/linre/bench/bench.cpp`, whose rows these are). `(N a)` is heap allocations a call.

## 1. Which engine each server matches with

Read in each project's source that day (`raw/regex-servers-20261217/sources-read.md` has the lines):

| server | engine | as it runs by default |
|---|---|---|
| nginx | PCRE2 | interpreted; its JIT only with `pcre_jit on;` |
| Apache httpd | PCRE2 | interpreted; it has no JIT switch |
| lighttpd | PCRE2 | with its JIT (`server.pcre_jit`, on by default) |
| HAProxy | PCRE2 | with its JIT where built with `USE_PCRE2_JIT` |
| Caddy | Go's `regexp` | a match is `FindStringSubmatch`, each group then set on the request's replacer |
| Traefik | Go's `regexp` | (from its documentation, not read) |
| Envoy | RE2 | (from its documentation, not read) |
| agensio, as designed | `lib/linre` | a site's patterns asked as one set |

Each of the others asks a list of rules one after the other until one matches.

## 2. A call

What a rewrite needs is the match with its groups, so that is each engine's column: linre
`match()` and, for the eleven rules, both each in turn and as one `linre::Set`; PCRE2 (it always
records groups); RE2 `Match` with groups; Go `FindStringSubmatch`.

| rule and text | matches | linre | linre, as one set | PCRE2 | PCRE2 JIT | RE2 | Go regexp |
|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 58.1 | - | 91.2 | 19.1 | 221.2 (3 a) | 243.6 (2 a) |
| image rule, a page | no | 4.0 | - | 12.2 | 8.5 | 33.0 (3 a) | 30.6 |
| image rule, another ending | no | 4.1 | - | 140.3 | 18.0 | 291.7 (3 a) | 345.6 |
| image rule, 2 KB image path | yes | 2925.7 | - | 1193.2 | 392.3 | 9862.5 (3 a) | 8405.5 (2 a) |
| image rule, 2 KB other path | no | 4.1 | - | 12.8 us | 390.8 | 12.5 us (3 a) | 15.9 us |
| blog rule, a post | yes | 52.5 | - | 62.3 | 15.4 | 46.8 | 172.0 (2 a) |
| blog rule, a page | no | 4.8 | - | 21.5 | 8.8 | 4.9 | 20.2 |
| endings, a script | yes | 60.9 | - | 65.7 | 12.6 | 48.4 | 104.4 (1 a) |
| endings, a page | no | 13.1 | - | 11.9 | 8.1 | 43.4 | 19.0 |
| anywhere in the path, absent | no | 36.6 | - | 21.6 | 9.1 | 79.4 | 629.3 |
| anywhere in the path, present | yes | 38.5 | - | 38.5 | 10.4 | 97.9 | 130.8 (1 a) |
| eleven shop rules, a page | no | 25.4 | 4.8 | 130.9 | 91.1 | 271.8 (24 a) | 163.5 |
| eleven shop rules, a product page | no | 31.0 | 4.4 | 310.7 | 102.9 | 281.0 (24 a) | 339.3 |
| eleven shop rules, a 1-digit image | yes | 83.1 | 91.1 | 105.3 | 21.7 | 296.7 (3 a) | 323.5 (2 a) |
| eleven shop rules, a 5-digit image | yes | 107.1 | 109.6 | 380.6 | 73.9 | 560.5 (15 a) | 665.9 (2 a) |
| eleven shop rules, the API | yes | 65.2 | 44.9 | 160.1 | 98.7 | 352.9 (27 a) | 420.1 (1 a) |
| (a\|aa)*b, 28 a's | no | 19.6 | - | 3537.0 | 340.0 | 55.9 | 741.6 |
| (\w\|-)*\.jpg, 2,000 a's | no | 2121.7 | - | 3737.0 | 381.0 | 1832.8 | 37.7 us |
| ^(a+)+$, 24 a's and a ! | no | 16.5 | - | 71.2 ms, gave up | 10.4 ms, gave up | 373.1 (3 a) | 518.2 |

Go's second round (`raw/regex-servers-20261217/go_regexp-r2.md`) is within 3 % of this column on
every row but three: "eleven shop rules, a page" 163.5 and 153.6, "image rule, a product image"
243.6 and 253.2, "endings, a script" 104.4 and 100.5. Its two other calls are in the raw files:
"whether" (`MatchString`) is 0 to 23 % below the column here, the cheapest call with groups
(`FindStringSubmatchIndex`, one allocation) 0 to 10 % below.

What the rows say, a rewrite's call with groups:

- **A path no rule takes, one rule**: linre 4.0 to 4.8 ns on four of the six rows, the 2 KB path
  among them (PCRE2 12.8 us there, its JIT 391 ns, Go 15.9 us). On the three short ones PCRE2 12 to
  140, its JIT 8.5 to 18, Go 20 to 346, RE2 4.9 to 292. linre is behind PCRE2 on the two others: a
  pattern that may match anywhere and whose literal is absent (36.6; PCRE2 21.6, its JIT 9.1), and
  the endings rule (13.1; PCRE2 11.9, its JIT 8.1). A rewrite rule must describe the whole path
  (the design's decision 1), so neither of the two patterns is a rewrite rule as written.
- **A path none of eleven rules takes**: linre as one set 4.4 to 4.8 ns. PCRE2 131 to 311 (27 to 70
  times), its JIT 91 to 103 (19 to 23 times), Go 164 to 339, RE2 272 to 281.
- **A path a rule takes, with its groups, one rule**: linre 38.5 to 60.9 ns. PCRE2's JIT 10.4 to
  19.1 (linre 3 to 5 times slower). PCRE2 interpreted 38.5 to 91.2 (linre level or up to 1.6 times
  faster). Go 104 to 244 (linre 1.7 to 4.2 times faster). RE2 47 to 221 (linre slower on two rows,
  faster on two).
- **A path one of eleven rules takes** (the first, the fifth, the last): linre's set 91, 110 and 45.
  PCRE2's JIT 22, 74 and 99. PCRE2 105, 381 and 160. Go 324, 666 and 420.
- **A 2 KB path that matches**: linre 2.9 us, PCRE2 1.2, its JIT 0.39, Go 8.4, RE2 9.9. linre is
  2.5 times slower than PCRE2 interpreted there and 7.5 times slower than its JIT.
- **The patterns that stall a backtracker**: linre 16.5 and 19.6 ns on the two short ones. PCRE2
  3.5 us on one and no answer after 71 ms on the other (10 ms with its JIT), where it stops at its
  match limit; nginx logs that at alert and fails the request. RE2 56 and 373 ns, Go 0.5 and 0.7 us:
  both linear too.
- **Allocations in a match**: linre none, PCRE2 none (its match data made once), RE2 3 a call on
  the image rule's rows, Go 1 or 2 on every match.

## 3. What a compiled pattern holds

Bytes. linre: `Regex::memory()`. PCRE2: `PCRE2_INFO_SIZE`, and with its JIT that plus
`PCRE2_INFO_JITSIZE`. RE2: what it has allocated and not freed, after it is compiled and after it
has been asked sixteen paths, whether and with groups (it builds its tables while it matches, within
a budget, 8 MB a pattern by default). Go: the heap in use after a collection, 2,000 copies compiled
and kept.

| pattern | linre | PCRE2 | PCRE2 with its JIT code | RE2, compiled | RE2, after sixteen paths | Go regexp |
|---|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 1874 | 229 | 1406 | 2016 | 4824 | 2192 |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 1501 | 213 | 1212 | 2184 | 4480 | 4704 |
| `\.(?:css\|js\|png\|jpg\|gif\|svg\|woff2)$` | 3097 | 230 | 1272 | 1824 | 5360 | 1984 |
| `(?:wp-login\|xmlrpc)\.php` | 2848 | 204 | 1080 | 2456 | 14744 | 1712 |
| `^/api/?(.*)$` | 1169 | 181 | 818 | 1336 | 2464 | 1072 |
| `(?i)^/(?:index\|home\|default)\.(?:php\|html?)$` | 2748 | 232 | 1192 | 3528 | 5064 | 5424 |
| `^/[a-z]{1,500}$` | 18783 | 201 | 666 | 15064 | 59184 | 41408 |
| `(?:a\|b)*a(?:a\|b){12}` | 67908 | 331 | 1310 | 1192 | 11752 | 1264 |
| `(?:a\|b)*a(?:a\|b){15}` | 1208 | 370 | 1349 | 1224 | 13560 | 1968 |
| the eleven shop rules, together | 23855, and 3244 for their joint table | 2719 | 18461 | 25632 | 47912 | 31136 |

Beside the patterns: linre keeps one `Scratch` a thread, 85,694 bytes for the eleven rules as a set
(one a worker, whatever the number of sites); PCRE2 one match data, 264 bytes for the rule with nine
groups (nginx and lighttpd keep one for the process). RE2's two columns differ by up to 3 % from run
to run: they are the allocator's sizes.

- linre holds **6 to 14 times what PCRE2 interpreted holds** for a rule of the kind a site writes
  (the six first rows: 1.2 to 3.1 KB against 0.2), and ten times for the eleven rules with their
  joint table (27.1 KB against 2.7).
- Against PCRE2 with its JIT code 1.2 to 2.6 times (27.1 against 18.5 KB for the eleven). The JIT's
  code lies in executable memory its own allocator maps; the figure is the code's size, not what
  that allocator has mapped.
- For the eleven: about what RE2 holds when compiled (25.6 KB), a little over half of what it holds
  after sixteen paths (47.9 KB), and a little less than Go (31.1 KB).
- A pattern whose table is large costs linre what no other pays: 67.9 KB for
  `(?:a|b)*a(?:a|b){12}` (PCRE2 0.3 KB, Go 1.3 KB), the bound of one table. The design's limit is
  256 KB of compiled patterns a site.
- By arithmetic, 2,000 sites of the eleven rules: linre 54 MB, PCRE2 interpreted 5.4 MB, with its
  JIT 37 MB, Go 62 MB.

Compiling, where measured: linre 5 to 25 us a rule of that kind (`regex-20261217.md` 3.1: the whole
table is built then), Go 1.0 to 4.3 us (`go_regexp-r1.md`). PCRE2's and RE2's were not timed.

## 4. What this is not

- Not a server beside a server. The figures are the engine's call, in a loop, on one core, with the
  pattern and the path in the processor's cache. What each server does around the call is not in
  them: nginx's script that builds the new address in the request's pool, Caddy's replacer (a map
  entry and a number formatted for each group), agensio's writer, which is not written.
- Not many sites. A server of thousands of sites meets each site's rules with a cold cache; nothing
  here measures that, for any engine.
- One set of rules (PrestaShop's, the older form) and a handful of single patterns.
- By arithmetic only, from these cells and the plain 1 KB request of this machine (agensio 2.0 us,
  nginx 3.0 us, one worker each): eleven rules that a path does not match would add 4.4 to 4.8 ns to
  agensio's request (0.2 %), 131 to 311 ns to nginx's as it runs by default (4 to 10 %), 91 to
  103 ns with `pcre_jit on` (3 %).

The comparison of servers belongs to the step that makes agensio rewrite (the design's steps 2 and
3): the same rules in agensio, nginx with and without `pcre_jit`, Apache, lighttpd and Caddy, a
request no rule takes and one a rule rewrites, CPU a request on one worker and the memory of a
thousand sites of them. It is not in the design's gate today.

## 5. Raw files

`bench/results/raw/regex-servers-20261217/`: `go_regexp-r1.md`, `go_regexp-r2.md` (section 2's Go
column and its two other calls; what a pattern holds and compiling), `memory.md` (section 3),
`go_regexp.go`, `memory.cpp` (the two programs), `sources-read.md` (section 1). The linre, PCRE2
and RE2 call columns: `bench/results/raw/regex-20261217/linre_bench-new-r1.md` and `-r2.md`.
