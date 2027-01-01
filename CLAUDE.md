# agensio

A very fast, cross-platform web server written in modern C++ on top of standalone
[Asio](https://think-async.com/Asio/) (Christopher Kohlhoff). Successor of
`open-web-server-asio` (2018, Qt + Boost.Asio); see `docs/legacy-analysis.md` for what the
old code did and which ideas carry over.

Phase 1 goal: serve static files fast enough to beat nginx, Apache httpd and Caddy on the
same machine, with the benchmark harness checked in so anyone can reproduce the numbers.

## Status

Pre-alpha `0.1.0-alpha.1` (2026-09-19): phases A-D, E1/E9, F0-F7, H1, H3 done, G (HTTP/2)
2026-09-23, the first slice of I (HTTP/3) 2026-09-24, F13 (site tasks, the first step of
`docs/design-site-operations.md`) 2026-09-26; see `CHANGELOG.md`. Everything under "Architecture" below is what the code does now, not a
proposal. Before every tag: the suites (unit, integration, reload, pools, control, acme),
`tests/auth.sh`, the sanitizer and fuzz runs listed in `docs/security-control-plane.md`, the
builds without OpenSSL and without libxcrypt (link and unit tests; see "Build and run"), the
release workflow's build jobs (`scripts/release-check.sh`, which `scripts/release.sh` runs itself
unless given `--no-check`: on the working tree, each job in its own image and all at once, about
four minutes, nothing on GitHub, the three builds sharing the jobs `scripts/build-jobs.sh` gives, one a core
or one a free gigabyte: with every core each they ran 72 compilers and the kernel ended the owner's editor
halfway through alpha.164's release; `packages` on Ubuntu 22.04 with GCC 12 and OpenSSL 3.0, the
oldest a release meets: alpha.147's did not build there, a library member assumed from GCC 12 that
only GCC 14 has, and its APT repository was not updated; `debian13`; `fedora` installing the `.rpm`;
and `arch`, `scripts/arch-check.sh`, the newest: the tag of alpha.144 met OpenSSL 4.1 there), and
`bench/ab.sh` against the previous tag, never beside the check's builds, and after its `-3` run
`bench/layout.sh` on the same base (the code-layout check, 2026-12-19: HTTP/3 and h2c counted with the
server pinned alone on a core, a fresh copy of each binary every round; a row above 1.03 of the base's cycles with the same instructions is the
code's layout, named in the release check for the owner, as alpha.159's 64-stream row was). Not in that list, and
never added to `release-check.sh` or `release.sh` (the owner's decisions of 2026-12-02 and 2026-12-03: the
alpha tags are frequent), two checks run by hand. `scripts/tsan-check.sh`: the unit tests and the
integration and reload suites against the ThreadSanitizer build, about ten minutes.
`scripts/asan-root-check.sh`: the eleven suites that need root (pools, provision, tasks, control, install,
trash, files, site-user, protection, start-links, cgi-user) against the sanitizer build, each as root in its own container on a
copy of the tree, every report in a file; under a minute on a built tree, about five with the build. The
list above runs the root suites on the release build only, and the helper's error output is `/dev/null`,
so a sanitizer's report in it shows nowhere but in a file: the first such run found a use-after-free in
`site-install` (security page row 63). Before each tag, ask the owner whether to run them first, and say
so when the changes since the last tag touched what two threads share (the first) or what runs as root
(the second: the helper, the pool writer, the installer, the site's files, tasks, the trash, the control
socket).

## Hard constraints

- **Asio is the foundation.** Standalone header-only Asio (`ASIO_STANDALONE`, `asio::` namespace),
  never Boost.Asio. Every I/O operation is asynchronous through Asio; no blocking socket calls.
- **No Qt. No Boost.** Standard library first. Language standard: C++23 (Apple clang 21,
  GCC 14+, Clang 18+ are the targets).
- **Dependencies must be justified.** Allowed today: Asio (header-only), OpenSSL (TLS phase
  only, optional at build time). Anything else needs a one-line justification in this file
  under "Dependencies". Prefer header-only, vendored under `third_party/` with its license.
- **Performance is the product.** A change on the request hot path is not done until the
  benchmark has been run before and after and the numbers are in the PR/commit message.
  The gate is `bench/ab.sh <base-ref>` on the Linux box (alternates the base and new
  binaries in one session; noise floor about 3 % on the 1 KB rows at 5 s, 2 rounds):
  every phase checkpoint and every performance-sensitive change gets its A/B there before
  it counts. Proxy code (`src/upstream/http*`, `src/handlers/proxy*`, phase D) is gated
  with `bench/ab.sh <base-ref> -P`, which adds the proxy rows through the benchmark
  upstream (`bench/upstream/`, D0); `bench/proxy/run.sh` is the comparison against nginx
  and Caddy. Access rules (`src/core/access.hpp`, the access step of
  `handlers/dispatch.cpp`) are gated with `bench/ab.sh <base-ref> -A`, which adds two rows for
  sites with rules. Rewrite rules (`src/core/rewrite.*`, the rewrite step of `handlers/dispatch.cpp`)
  are gated with the same `-A` (rows `rw-miss` and `rw-hit`), and `bench/rewrite/run.sh` is their
  comparison against nginx, Apache httpd, lighttpd and Caddy, five minutes at most. HTTP/2 code (`src/http2/`) is gated with `bench/ab.sh <base-ref> -2`, which
  adds four h2load rows, and `bench/h2/run.sh` is its comparison against nginx and Caddy;
  the static rows of that A/B must stay flat. Linux-only work (kTLS, io_uring, Landlock, FUSE behaviour) is developed there.
  Never trade throughput for convenience on the hot path (no allocations per request that
  the old design avoided, no locks on the cache-hit path, no per-request string formatting
  of constant headers).
- **Correctness bugs of the old code stay fixed**: see `docs/legacy-analysis.md` section 6.
  Do not reintroduce use-after-free on eviction, unbounded request buffers, missing
  timeouts, unnormalised paths, or `delete this` session lifetime.
- Cross-platform: macOS (kqueue) and Linux (epoll) are first-class; Windows should compile
  but is not benchmarked.

## Code rules

`docs/CODE_STYLE.md` is binding: RAII everywhere, raw pointers and references are never
owning, no exceptions on the request path, no per-request allocation on the hot path,
`static_cast` only, one worker's state is never touched by another. Enforced by
`.clang-format` / `.clang-tidy` (`scripts/format.sh`, `scripts/lint.sh`). The agent skills
`cpp-guidelines`, `perf-check` and `security-review-cpp` in `.claude/skills/` are the
checklists to apply when writing, measuring and reviewing.

## Protocol references

`docs/rfc/` holds the text of every RFC a protocol layer implements (HTTP semantics and
HTTP/1.1, HTTP/2 and HPACK, QUIC with its TLS and recovery documents, HTTP/3 and QPACK,
CUBIC, DPLPMTUD), with `docs/rfc/README.md` mapping each to the code that implements it.
Read the section there before writing or reviewing protocol code, cite it by number and
section in comments and design notes (`RFC 9000 8.1`), and add the RFC first when a new
protocol feature starts. The design documents (`docs/design-http2.md`,
`docs/design-http3.md`) say what was decided and why; the RFCs say what is required.
`docs/fail2ban-ref/` does the same for host protection: fail2ban's manuals, shipped
configuration, the journal backend's source, the wiki pages that matter and the WP fail2ban
plugin's filters, with a README mapping each to `src/control/protection.*` and
`docs/fail2ban.md`. Read it before changing a jail, a filter or the probe, and cite the file.

## Working agreement with the agent

- Discuss before building anything larger than a bug fix: the owner wants to review the
  design first. Small, reviewable steps; one concern per commit.
- Do not add features outside the current phase (see Roadmap) even if they look easy.
- Comments and identifiers in English.
- When a benchmark result is produced, store the raw tool output under `bench/results/`
  with machine, OS, date, commit hash and the exact command.
- Commit only when asked. Commit messages end with the attribution line the harness
  provides.
- **No new configuration key for what an existing key can already say** (the owner, 2026-12-20).
  Before proposing a key, look through `docs/keys.md` for one that covers the case, as it is or with
  a small extension, and use that. Where there is a real reason for a new key all the same, the
  proposal names the existing key that comes closest and the reason it does not do, with a few lines
  of TOML and the requests each would decide, and waits for the owner's answer before anything is
  built; the design note and the commit message keep both. A key means what its line shows: an exact
  path is that path alone, and anything wider has its wildcard in view. (`protected_names` was built
  and measured before anyone asked what `refuse` did not do: `docs/design-preset-keys.md` 6.)
- **Every configuration key is a row of the reference table** (`src/control/reference.cpp`):
  a key added, renamed or changed in `config.cpp` gets its row (type, default, meaning,
  reload or restart, who changes it, the section of `docs/configuration.md`) in the same
  change, and `docs/keys.md` is regenerated with `build/agensio keys --markdown >
  docs/keys.md`. A key of a site or of its `php`, `proxy` or `cgi` table is printed by `-t --explain`
  (`explain_config`), whose text loads and gives the same site: `test_explain_loads_back` fails for one
  that is not. The unit test holds the table to the parser and to the section headings; the integration
  suite holds `docs/keys.md` to the binary.
- **Every feature an administrator configures has a recipe in the cookbook**
  (`docs/examples.md`, one file per category in `docs/examples/`): a change that adds or
  changes a configuration key, a preset or a control-plane field adds or updates the recipe
  that shows it in use, in the same change, with the managed-site (`agensio ctl`, MCP) way
  beside the TOML. `tests/examples.sh` (run by the integration suite) loads every recipe with
  `agensio -t` and checks its `ctl` lines, MCP names and links, so a recipe that stops working
  fails the suite.
- **Every security finding of agensio's own is a row of `docs/security-findings.md`** (the owner, 2026-12-28), under the
  kind of mistake it was, added in the commit that fixes it: the version, what could happen in plain words, how it was
  found; no request that shows it, and nothing of a finding that is not fixed yet. Read its first table before building
  what touches a request's reading, an exchange's end, a thread, root's work or the control plane: each kind has its
  rule there, and what guards it. Ask of a fix "where else", over the three protocols first.
- **Third-party bugs are tracked in `docs/third-party-bugs.md`**: a change that works around a bug
  in code agensio does not own (php-fpm, OpenSSL, Asio, the kernel, a hosted application) adds its
  entry there in the same commit: the upstream links and status with the date checked, how it
  showed, what agensio does about it and where, and what to change once it is fixed. When asked to
  check the third-party bugs, follow the procedure at the top of that file.
- **The agent interface is part of every change.** Whenever behaviour, a configuration
  key, a control command, a preset or an error answer is added, fixed or changed, check
  whether the MCP tool descriptions, argument descriptions, server instructions and
  prompts in `src/control/mcp.cpp` still describe the truth, and update them in the same
  change; the JSON the tools relay is not enough, the agent acts on the text. The same
  applies to `agensio ctl` help text and `docs/mcp.md`. Lists that come from tables
  (`app_presets()`) need no edit; prose does.

## Dependencies

| Dependency | Why | How |
|---|---|---|
| asio (standalone, 1.38+) | The async I/O core | `brew install asio` on macOS; `libasio-dev` on Debian/Ubuntu; or vendored in `third_party/asio` |
| OpenSSL 3 | TLS (later phase) | optional, `-DAGENSIO_TLS=ON` |
| toml++ 3.5.3 | Config parsing | vendored single header in `third_party/tomlplusplus` (MIT), read as TOML 1.0 (`TOML_LANG_MINOR=0` in `CMakeLists.txt`); never below 3.5.0, which bounds how deep tables nest (`docs/third-party-bugs.md`) |
| zlib | gzip and deflate for the archive extractor behind `site-install` (`.tar.gz`, `.zip`); on every system already | optional at build time (`find_package(ZLIB)`); without it only plain `.tar` installs |
| libxcrypt (LGPL-2.1+) | password checks for `[[site.auth]]` (`crypt_rn`: yescrypt, bcrypt, sha-crypt); the system's libcrypt on Debian, Ubuntu, Fedora and RHEL, linked dynamically | optional at build time (`crypt_rn` in `crypt.h`, with OpenSSL); without it authentication is compiled out and a configuration that asks for it is refused |
| libzstd (BSD-3) | the zstd content coding of `response_compression`, what 83 % of browsers take at an eighth of gzip's CPU (`docs/design-compression.md`); Debian and Ubuntu's `libzstd-dev` | optional at build time (pkg-config `libzstd`); without it the coding is not offered and a configuration naming it is refused with the package |
| libbrotli (MIT) | the brotli content coding of `response_compression`, what 97 % of browsers take; the copies of cached files made once at quality 11; `libbrotli-dev` | optional at build time (pkg-config `libbrotlienc`); without it the coding is not offered and a configuration naming it is refused with the package |

## Planned layout

```
CMakeLists.txt
src/            server sources (one component per file pair .hpp/.cpp)
include/        public headers only if the core becomes a library
config/         example configuration files
bench/          benchmark harness: docker compose, server configs, run scripts, results/
docs/           design notes, legacy analysis, benchmark methodology
tests/          unit tests for the parser, path normalisation, cache
third_party/    vendored header-only libraries with licenses
```

## Build and run

Tooling on macOS: `brew install cmake ninja asio openssl@3` (zlib comes with the SDK). Debian: add
`zlib1g-dev`. Benchmark: `brew install wrk nginx caddy`.

```
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/agensio_tests                      # unit tests (parser, path, cache, mime, date)
./build/agensio -c bench/agensio.toml      # http://127.0.0.1:8080 and https://127.0.0.1:8443
./build/agensio -t -c config/agensio.toml  # config check only
cmake -S . -B build -DAGENSIO_HTTPARENA=ON  # adds the HttpArena benchmark handler (handler = "httparena"); never in a release
cmake -S . -B build-notls -G Ninja -DCMAKE_BUILD_TYPE=Release -DAGENSIO_TLS=OFF   # without OpenSSL: no TLS, no passwords
cmake -S . -B build-nobr -G Ninja -DCMAKE_BUILD_TYPE=Release -DAGENSIO_BROTLI=OFF  # without libbrotli (or -DAGENSIO_ZSTD=OFF): that coding not offered, a configuration naming it refused
cmake -S . -B build-noauth -G Ninja -DCMAKE_BUILD_TYPE=Release -DXCRYPT_LIBRARY=/nonexistent  # as without libxcrypt: no passwords
tests/integration.sh build/agensio         # the live checks, in the devbox, about three minutes: its own rows on one server, and beside them the tests that start their own
tests/own-server.sh build/agensio [NAME]   # those alone, side by side on half the cores (one row a test, its log in bench/tmp/own-server/); a new test with a server of its own is a line there, its ports from tests/ports.py
(cd build && cpack -G DEB)                 # the .deb (packaging/, tests/package.sh runs it in the root devbox)
scripts/release-check.sh                   # the release workflow's build jobs on the working tree, each in its image (docker, ~4 min)
scripts/build-jobs.sh [BUILDS]             # the build jobs the scripts above and below start: a core each, or a free gigabyte each when that is less
scripts/arch-check.sh                      # its arch row alone: the package from the working tree as the release job builds it
scripts/tsan-check.sh                      # by hand, not part of the release check: unit, integration and reload under ThreadSanitizer (docker, ~10 min)
scripts/asan-root-check.sh                 # by hand, not part of the release check: the eleven root suites against the sanitizer build, reports in files (docker, ~1 min once built)
cmake -S . -B build -DAGENSIO_DEB_SUFFIX=deb13  # the release's Debian 13 .deb (version +deb13; HTTP/3 needs OpenSSL >= 3.5.1)
bench/run.sh                               # 5 s per case; -d 15s for publishable numbers
scripts/lint.sh && scripts/format.sh       # clang-tidy / clang-format
bench/php/accounts.sh BASE_BINARY          # `-t`, a start and a reload of 2,000 PHP sites with an account each (root in the devbox, a minute and a half)
build/agensio_bench_regex                  # the redirect and refuse matchers beside the same rules as regular expressions (lib/linre); --rewrite: the rewrite rules' tables alone
lib/linre/tests/diff.sh BUILD_DIR          # lib/linre against RE2 on every core, in agensio-devbox:regex (bench/docker/Dockerfile.devbox-regex)
docker build -t agensio-devbox:apps -f bench/docker/Dockerfile.devbox-apps bench/docker   # for tests/wordpress-multisite.sh, prestashop-install.sh, magento-install.sh (MariaDB, Composer)
bench/rewrite/run.sh                       # rewrite rules beside nginx (with and without pcre_jit), Apache, lighttpd and Caddy, in agensio-devbox:rewrite (bench/rewrite/Dockerfile); under five minutes
bench/rewrite/reload.sh                    # a reload of 2,000 sites with rules and without: its time, the longest wait of a request meanwhile, memory
bench/rewrite/calls.sh -B BASE_BINARY      # system calls and allocations a request with rules and without, beside a binary of the commit before
bench/rewrite/instructions.sh BASE_BINARY  # instructions, cycles and L1i misses a request for both binaries (perf stat; root in agensio-devbox-perf, after bench/ab.sh <base> -A -P)
bench/cgi.sh BASE_BINARY [NEW]             # what starting a CGI script costs, the page's own answer beside it and with a full cache; under a minute
bench/layout.sh BASE_BINARY [-n NEW]       # the code-layout check before a tag: HTTP/3 and h2c, cycles, L1i misses and front-end stalls, server pinned (root in agensio-devbox-perf, after bench/ab.sh <base> -3)
scripts/known-vulnerabilities.py update    # other servers' published vulnerabilities and which agensio was checked against, in which version (docs/known-vulnerabilities.md, made from tests/known-vulnerabilities/); todo, check, verify
tests/oom.sh build/agensio                 # by hand, in agensio-devbox:systemd as tests/services.sh: a CGI script that uses up the unit's memory ends alone (OOMPolicy=continue in packaging/agensio.service), a few seconds
tests/outside/run.sh TOOL [BINARY]         # by hand, not part of the release check: http11probe, http-garden, testssl, h3spec, slowhttptest against a local agensio, a minute each, results in tests/outside/results/; stop at the first finding and review it with the owner
bench/mcp/ask.py N...                      # ten questions asked of an agent that has the MCP tools alone (bench/mcp/questions.md): before and after a change meant to help agents; Claude Code, the caller's account, about $0.40 a question
cmake -B build-fuzz -DAGENSIO_FUZZ=ON -DAGENSIO_TESTS=OFF -DAGENSIO_TLS=OFF \
  -DCMAKE_CXX_COMPILER=/opt/homebrew/opt/llvm/bin/clang++ && cmake --build build-fuzz
build-fuzz/fuzz_parser corpus -max_len=4096 -max_total_time=60   # and fuzz_path
```

Source map (`src/`, files move into subdirectories as they are touched, see the roadmap):
- `core/`: `result.hpp` (`Result<T>`, to become `std::expected`), `headers.hpp` (fixed-capacity
  name/value views), `request.hpp`, `response.hpp` (status, prebuilt header block, extra
  fields, `Body`), `body.hpp` (`MemoryBody`, `FileBody`, `StreamBody` for later phases),
  `stream.hpp` (one request/response exchange; `StreamSpares`, the worker's Streams for HTTP/1), `worker_state.hpp`,
  `worker_context.hpp` (what a worker's io_context is made from, and why Asio's `reset_edge_on_partial_read` stays off), `strings.hpp`, `spare_buffers.hpp` (a worker's buffers lent per answer, alpha.147), `inline_steps.hpp` (`bind_inline`: an operation that completes at once runs where it was started, at most 32 inside one another, alpha.169),
  `openssl_compat.hpp` (the OpenSSL calls whose spelling differs between 3.0 and 4.1, each
  behind one function held to the old call by the unit tests, and `asn1_utf8`, an ASN.1 string as
  text as OpenSSL's name checks read one; nothing of it runs per request),
  `router.hpp/.cpp` (`Router`: site by Host, then `Router::location`: exact, then the longest
  prefix when it runs something (proxy, FastCGI, CGI: its whole subtree, alpha.164, the
  alpha.163 report's F4), then suffix, then the longest prefix, implicit `/` last; a
  prefix is a folder by whole segments, `Router::covers`, as every other path of the configuration: `/svc` takes
  `/svc` and what is below it, never `/svcx`, and `/svc/` only what is below it, alpha.168, the letters alone
  before (the owner's decision of 2026-12-23: no `*`, no form of a path refused); no
  static prefix keeps a suffix out (`final` did until alpha.165 and sent the source): what is never
  answered is `refuse`; an exact `.php` location also takes its
  script's path-info form, `LocationConfig::script_exact`, alpha.109; `try_files` fallbacks
  re-enter it, at most 8 hops; a suffix takes its ending in any case and with trailing dots, the
  spelling as written searched inline and the others in `router_spellings.cpp`, linked after the
  request path's code because inline it moved the HTTP/3 rows' layout, alpha.164; `refuse.cpp`,
  which only a site with patterns asks, beside it for the same reason).
- `http1/`: `parser` (request head into `Request`), `connection.hpp` (`Http1Connection`,
  the I/O loop: reads, parses, drives one `Stream`, keep-alive/pipelining/timer),
  `writer.hpp` (`Http1Writer`: `Response` to bytes, owns the writev/TLS-coalescing/
  sendfile fast paths and the pull path for `StreamBody`), `chunked.hpp` (chunk framing).
  Both are templates over the plain/TLS socket type.
- `handlers/`: `dispatch` (`Dispatcher`: request prologue, site/location routing, method
  policy; the connection drives the hop loop because handlers may finish asynchronously;
  `dispatch_notes.cpp`, the error-log lines' note of the address asked for, whom they name and why a request got its 400, cold, kept out of the
  routing code's file), `static` (`StaticHandler`: cache, files, try_files, policies), `fastcgi` (`FcgiHandler`:
  params from a prebuilt per-location block plus a per-request tail; its exchange, like CGI's, is made
  before the request body is collected, as the proxy's always was, so the connection holds it and a
  reset stream or a client gone cancels it: alpha.151, the review's M2, before which a cancelled POST's
  script answered into a stream another request had taken; the script's file and path are the
  exchange's own copies, alpha.151, N1: `launch` runs after the body is collected, when the worker's
  scratch is another request's, and php-fpm was given that request's SCRIPT_FILENAME), `proxy`
  (`ProxyHandler`: the forwarded head), `upstream_common` (what both share: error page,
  request body collection in memory / temp file / streamed, upstream result to
  `Response`, failure reasons to both logs).
- `upstream/`: `options.hpp` (address, options, failure reasons), `client` (`UpstreamPool`:
  per-worker, bounded, explicit queue with priority reserve, idle keep-alive
  connections; `UpstreamRequest`: one exchange with connect/send/read timeouts, one
  retry for GET/HEAD on a dead reused connection, request body from memory / spill /
  stream, response buffered with temp-file spill or streamed with a high-water mark; a connection's
  16 KB read buffer is the pool's, lent for an exchange and back among the worker's spares when it ends,
  so a kept connection holds none, alpha.147; a waiting answer above 64 KB is counted in `core/held_bytes.hpp`, 64 MB a
  worker, and goes to its file early where there is no room, alpha.175: before, 128 streams of one connection could hold
  1 MB each, `tests/held-answers.py`; the files are nameless, in `/var/tmp` or `TMPDIR`, `File::temporary`),
  `shared_pool` (`SharedPool`, alpha.147, `docs/design-upstream-pool.md`: idle origin connections that
  belong to no worker, bare descriptors with their TLS session, one entry per pool key under its own
  mutex with a count readable without it; the server's one, `Server::shared_pool_`, not used with one
  worker),
  `fcgi.hpp` (FastCGI record and params codec, CGI head parser; fuzzed), `fcgi_client`
  (`FcgiRequest`, the FastCGI encoding/decoding), `http_head.hpp` (response head parser;
  fuzzed), `http_client` (`HttpRequest`: HTTP/1.1 framing both ways, keep-alive rules).
- top level, not yet moved: `config`, `path`, `mime`, `http_date`, `file`, `cache`,
  `response` (status lines, error pages), `tls_stream.hpp`, `server`, `main`.
- `lib/linre/` (a prototype of 2026-12-13, **compiled into the server since 2026-12-17**, the design's step 2:
  `linre.cpp` is one of `agensio_core`'s sources; its users are `[[site.rewrite]]`'s patterns and, since alpha.161,
  those of `[[site.response_headers]]`;
  `docs/design-rewrite.md` holds the design and its decisions): the
  regular-expression engine for pattern rules, a library of its own (`linre.hpp`, `linre.cpp`, the standard
  library only; its `README.md` is the reference): linear time whatever the pattern and the text, every size
  bounded when a pattern is compiled, no recursion, no allocation in a match; what cannot be matched that way
  (back-references, look-around) is refused with a reason. A match table per pattern, a match's groups in one
  pass (the walk), and a rule list asked as one (`linre::Set`, cut into parts where one table does not hold
  it). What a compiled pattern says of every text, for the checks of a rule at load (2026-12-17, the design's
  step 0): `Regex::anchored_start()` and `anchored_end()` (read off the program, proofs when true: `^/a|/b$` is
  tied to neither), `Regex::may_begin_with(prefix)` (some text beginning with these bytes matches: one lookup
  a byte in the match table and a bit a row kept at compile, exact; "may" without the table) and
  `Regex::takes_all(prefix, rest)` (every text matches that begins with these bytes and goes on with bytes of the
  class `rest`: a walk over the table's rows such texts reach, each asked for a text that ends there; exact, a
  proof when true, false without the table; it allocates, so for a rule's load only), and `Regex::takes_some(prefix,
  rest)` (some such text matches, the same walk: a pattern only a control character's path would meet is refused
  with it, alpha.160) and `Regex::lead(prefix, rest)` (the bytes every such match begins with, whether one is
  those alone and the bytes the others go on with, exact: what a pattern rule under a redirect is judged by,
  alpha.160). Built by the root
  `CMakeLists.txt` with the server's hardening for its unit tests (`linre_tests`, ctest
  `linre_unit`), its fuzzer and `build/agensio_bench_regex` (`tests/bench_regex.cpp`: `redirect::match` and
  `refuse::match` beside the same rules as expressions). Held to RE2 by `lib/linre/tests/diff.sh BUILD`, which
  with `linre_bench` (RE2, PCRE2, std::regex) needs the image `agensio-devbox:regex`
  (`bench/docker/Dockerfile.devbox-regex`: the devbox plus libre2-dev and libpcre2-dev, for the tests and the
  benchmark only; nothing of them is linked into the library). Measured: `bench/results/regex-20261213.md`,
  and `regex-20261217.md` for step 0.
- `core/rewrite.hpp/.cpp` (2026-12-17, the design's step 1; one of `agensio_core`'s sources since step 2, the
  library `agensio_rewrite` gone; what a request meets of it is under "Rewrite rules" below): the rules of
  `[[site.rewrite]]`. `rewrite::compile` reads one rule
  (`from` as a path through the redirect table's own code or as a pattern, which must be tied to both ends, have
  its match table and match some path that begins with `/` and holds no control character; `to` split at its first `?` as written, searched for
  `$1`, `${12}`, `${name}` as written, then its path's own bytes decoded; every refusal says what to write),
  `rewrite::build` a site's list (two kinds, `always` and `no_file`, each with its exact rules by hash, its
  patterns as one `linre::Set` in the order written and its prefix rules longest first; 1,000 exact and prefix
  rules, 64 patterns, 256 KB of compiled patterns with their joint tables, the rule that passes a bound named),
  `rewrite::apply` asks one kind once: an exact rule, else the first pattern, else the longest prefix; the result
  written in place into the caller's two strings, a group in the path as matched, a group in the query
  percent-encoded but for the unreserved characters and `/`, slashes merged at a join, a `.` or `..` segment 404,
  the bound checked before each piece and 414 past it, as for a path over 16,384 bytes under a rule that places a
  group (the engine's one-pass bound). Measured: `bench/results/rewrite-20261217.md`.
Tests in `tests/tests.cpp`, fuzzers in `tests/fuzz/` (twenty-seven, each seeded from
`tests/fuzz/regressions/<name>/`, and `fuzz_linre` from `lib/linre/tests/corpus/`; all run by
`scripts/fuzz-all.sh`).

## Architecture (as implemented)

- **Threading**: N worker threads, each owning its own `asio::io_context` (concurrency hint 1,
  `core/worker_context.hpp`, which says why Asio's `reset_edge_on_partial_read` stays off).
  Linux (`reuse_port = "auto"`): every worker has its own acceptor with `SO_REUSEPORT`.
  Otherwise: one acceptor on worker 0 accepts into the workers' contexts round-robin and
  posts `start()`. A connection never leaves its worker: no strands, no locks on the
  per-connection path. What a reload changes under the workers is handed to each worker's own loop,
  never read across threads (alpha.152, the memory-safety review's M11 and M15, found by
  ThreadSanitizer): the table of acceptors is worker 0's alone and an accept loop holds its acceptor
  itself (`Server::start_accept(Acceptor&)`; before, each worker indexed the table at every accept
  while a reload that added a listener grew it), `Acceptor::open` is an atomic, a removed acceptor is
  closed on its owner's loop and its slot reused only once that loop holds nothing of it (`closed`,
  set behind the cancelled accept and back-off wait); and an accept handler reads the generation and
  the prebuilt 503 of the acceptor's own worker (`acc.owner`), which with a shared acceptor is worker
  0 whoever the connection goes to (before, it copied the target worker's `shared_ptr` while that
  worker could be replacing it), the connection taking its worker's generation at its first request.
  A stop waits for nothing and frees nothing: after `run()` the process ends as it stands
  (`Server::end_process`, alpha.174), since a control command's thread and connections still use the
  server; `tests/stop-under-work.py` stops and reloads a busy one at random moments.
- **Session**: `std::shared_ptr<Connection>` with `enable_shared_from_this`, handlers as
  lambdas capturing `self`. Receive buffer reused across keep-alive requests; hard cap on
  header size (default 16 KB) and an idle timeout (default 15 s) via `asio::steady_timer`;
  a request whose handler is still working (an upstream exchange with its own timeouts, a
  control command running a task or a download) is not idle, nor a streamed answer waiting on
  its origin (alpha.141: an HTTP/1 event stream quiet for idle_timeout was cut), only a body
  the client does not send ends it (before 2026-09-26 any HTTP/1 request slower than the idle
  timeout was closed with an empty reply; HTTP/2 always did it this way). What a client takes of an
  answer is what it acknowledged, not what the server wrote (alpha.169, `net/acked_bytes.*`: `TCP_INFO`
  and `SIOCOUTQ` on Linux, asked by the two connections' timers at most every 2 s and only while an answer
  waits; packets that arrive behind a lost one count, `tcpi_delivered`, alpha.171; the first look after a write
  only notes): after a fast start the kernel holds up to 4 MB and takes no
  more for 13 s at 100 KB/s, so a phone that left the wifi was cut at 15 s with bytes still arriving. Over HTTP/2
  a stream counts what the socket had been given by the first check after its own last write, never another
  stream's progress (`H2Stream::given`, `Http2Connection::still_arriving`), and a connection with no stream
  open stays while the tail of its answers is acknowledged. What goes out anew counts by the kilobyte
  over HTTP/2 and HTTP/3 (`kProgress` of the two streams, alpha.175: before, one byte let out now and then held an answer).
  Idle memory (G2, 2026-09-23): a connection idle for 2 s sheds what it does not need
  (both protocols: body and writer buffers, pooled HTTP/2 streams, and the receive buffer,
  whose pending read is cancelled and replaced by `async_wait(wait_read)`; the buffer
  comes back with the next bytes), and each worker calls `malloc_trim(0)` at most once a
  second after sheds or closes, because glibc keeps freed 16 KB chunks mapped. Measured:
  an idle HTTP/1 connection 13 KB (25 before), HTTP/2 19 KB (40 before), nginx 7.5 KB. Since alpha.153 an
  HTTP/1 connection gives its `Stream` (7,200 bytes, two 100-field `Headers`) back to its worker at the shed
  and takes one in `start()` and when it wakes, on its own thread only, a shared acceptor building connections
  for other workers (`StreamSpares` in `core/stream.hpp`, `Worker::streams`, declared before the io_context;
  `docs/design-proxy-cost.md` step 4): 13.8 to 6.7 KB an idle connection on the Laravel bed.
  Over TLS the stream's own buffers go at the same shed (alpha.147, `BasicTlsStream::shed`: the 17 KB
  staging buffer and OpenSSL's read and write buffers through `SSL_free_buffers`, only on a library
  numbered at or above the fix of CVE-2024-4741, `tls::free_buffers_safe`, `docs/third-party-bugs.md`;
  never with bytes of a record waiting or a write in flight): 51 KB of heap, an idle HTTP/1 TLS
  connection 71 to 45 KB resident, HTTP/2 82 to 66 (`pingora-20261114-020730.md`); about 25 KB of the
  rest is OpenSSL's state for a connection.
  Busy memory (alpha.147, `docs/design-proxy-streaming.md` 11, found with massif under the request mix):
  an answer's buffers are the worker's, lent per answer (`core/spare_buffers.hpp`, per thread: the HTTP/1
  writer's TLS coalescing buffer for the first write, its 64 KB piece for files and streamed bodies until
  the answer is whole; never given back from `reset()`, a read may be in flight into the piece), and
  `Response::reset` frees a body buffer above 4 KB with its answer. A busy TLS connection held 173 KB
  and holds 128, a plain one 84 and 50; within noise on the static rows, about 115 instructions an
  answer under callgrind since alpha.148 (178 before, the spares a vector of vectors; now fixed slots,
  `perf-cert-lend-20261118.md`). `SSL_MODE_RELEASE_BUFFERS` gives 30 KB
  more and costs 2.3 % on the static HTTPS 1 KB row: built, measured and taken out the same day.
- **Request core (phase A1)**: the unit of work is a `Stream` (`Request` + `Response`);
  HTTP/1 embeds one per connection. Handlers fill a `Response`: status, an optional
  prebuilt header block (the cache entry's, already terminated), extra `Headers`, and a
  `Body` variant (memory, file, or a `StreamBody` pulled with backpressure in later
  phases). The HTTP/1 writer serialises status line + Server + Date, the block, and the
  extra fields into at most three head buffers plus the body: the same zero-concatenation
  write as before, now behind a protocol-independent interface. A/B against the pre-A1
  binary: identical CPU per request.
- **Parser**: hand-written incremental HTTP/1.1 request parser over `std::string_view`.
  All standard methods are recognised (`Method`); each location carries the `MethodSet`
  its handler implements (static: GET, HEAD, OPTIONS; `methods = [...]` narrows it) and
  the matching `Allow` value, so OPTIONS gets 204 + Allow (also `OPTIONS *`) and anything
  else, TRACE and CONNECT included, gets 405 + Allow. Headers of interest: Host, Connection,
  If-None-Match, If-Modified-Since, Range, Accept-Encoding. Pipelining supported by leaving
  unconsumed bytes in the buffer.
- **Request target**: percent-decode, reject control characters, normalise (`.`/`..`
  segments, duplicate slashes), then join with the document root and verify the result stays
  under it. Query string is stripped before the cache lookup. A separator spelled as a
  percent escape (`%2F`, `%5C`) is 404 for every handler that resolves paths on disk,
  Apache's `AllowEncodedSlashes Off`; a proxied application receives the raw target and
  decides itself, as nginx hands it on (2026-10-02, the alpha.45 report), but for a target with a `.` or
  `..` segment, sent cleaned (alpha.170).
  **Rule: `normalize_target` (`src/path.hpp`, `path.cpp`) is the one reader of an address a visitor sends**, and
  what new code takes a visitor's path from. The dispatcher calls it once per request; its result is
  `WorkerState::path`, decoded once and never above the root (400 when it would be), with three flags beside it,
  `encoded_separator` (`%2F`, `%5C`), `dot_segment` (a `.` or `..` segment in any spelling), and `dot_parameter` (a
  `..;` or `.;`, a folder up to Tomcat: 400 where it would go to an application, `Dispatcher::unusual_address`,
  alpha.174). Every rule of a site judges that path, so whatever opens, runs, compares or forwards an address uses
  it too, and never reads `req.target` a second way: two readings of one address are how a protected path is reached by another
  spelling (alpha.170: an application behind the proxy took `/a%2Fb/../x` for `/x` where the rules had
  judged `/a/x`). What a target may not hold at all (a space, a control character, since alpha.170 a `#`, RFC 9112
  3.2, and a backslash before the query, RFC 3986 3.3) never reaches it: `fields::valid_target`, asked by the
  HTTP/1 parser (400) and over HTTP/2 and HTTP/3 (a malformed request). A valid address goes on as the client
  sent it, `//x` included (the owner, 2026-12-25: rewrite only where an RFC asks for it). Written into a request line or a `Location` again it goes through
  `redirect::append_path`, which escapes it. Tests: `test_path`, `fuzz_path`.
- **Cache**: two layers. `FileCache` is the shared store (mutex taken only on miss, insert,
  evict) owning the bytes as `shared_ptr<CacheEntry>`. `LocalIndex` is a per-worker map of
  key to that same `shared_ptr`, so a hit is lock-free and memory is never duplicated.
  Eviction/invalidation flips an atomic `stale` flag; local indexes drop stale entries lazily;
  a connection mid-write keeps its entry alive through its own `shared_ptr`. Entry carries the
  prebuilt `Content-Type/Content-Length/Last-Modified/ETag` header block; ETag is
  `"hex(mtime)-hex(size)"` like nginx. Revalidation: `stat()` at most once per
  `revalidate_interval` seconds per entry; no filesystem watcher. Files above
  `max_file_size` get a *descriptor entry* (`descriptor_only`: open fd + prebuilt headers,
  no bytes, budget `cache.max_open_files`, default 1024, LRU like bytes but a separate
  budget), so streamed responses skip the per-request open/fstat/realpath (A1b).
  Pre-compressed twins (2026-09-24, for HttpArena's static rows): `name.br` and `name.gz`
  beside a file are loaded at fill as entries hanging off the file's entry (own bytes or
  fd, blocks, ETag; `Content-Encoding` and `Vary` prebuilt), counted in the byte budget
  with it, chosen per request by `choose_encoding` (`handlers/encoding.hpp`, RFC 9110 q
  rules) only when the entry has twins, so a file without them pays one byte's load; a
  twin older than the file is ignored, revalidation stats the twins with the file, and
  `cache.precompressed = false` switches the lookup off. Only memory entries have twins.
  A twin or a copy is published, never just stored (alpha.152, the memory-safety review's M13):
  its pointer is written once (`CacheEntry::set_variant`: at the fill before the entry is shared, or
  by the copy maker's thread under the cache's lock) and its bit then released, and every reader
  goes through `variants()`, `variant()` or `share_variant()`, which load the bits with an acquire
  before touching a pointer; before, the copy maker stored the `shared_ptr` with `std::atomic_store`
  and a hit read it plainly, a race on its two words that could leave an answer sending a copy's
  bytes without a reference to them.
  A file still being written (alpha.110, `file_settled` in `handlers/static.hpp`: modified in the
  current second or the one before, so one to two seconds after the last write, or changed during
  the read, one `fstat` of the open descriptor on a miss) is served once uncached with `no-store`
  (`Response::unsettled_file`, which the rules' cache fields give way to), and a
  twin still being written is passed over.
  Nothing compressed is sent under a site's `response_compression.exclude_paths` (alpha.170,
  `core/compress_exclude.*`, `docs/design-compression.md` decision 15): `Dispatcher::route` judges the path
  asked for, and what a rewrite rule makes of it, as `refuse` does (cleaned, any capitalisation,
  `access::other_readings`) into `Stream::compress_excluded`, which `serve_entry` (twins and copies unused)
  and `compress_answer::decide` read; no copy is made for a file whose own path is excluded. Before, files
  ignored the list and the target was compared as sent.
- **Response**: prebuilt header fragments; `Date:` refreshed once per second per worker;
  one `async_write` with a `std::array<const_buffer, N>` of header + body; a memory body beyond
  that write and one 64 KB piece goes on in 64 KB pieces, each refreshing the idle clock
  (alpha.57, audit 2.2: a 4 MB cached file over TLS had to reach the client within one idle
  timeout). Uncached large files stream in 64 KB chunks from an open fd (`sendfile` on Linux later).
  A site's own fields (alpha.75, `core/site_fields.hpp`, `SiteConfig::tls_fields`): its `hsts`
  value built at load; `Dispatcher::route` points `Stream::fields` at it for an answer over TLS (or
  a trusted proxy's https), so every answer of the site carries it, error pages included; the
  HTTP/1 writer copies the line beside `alt-svc`, HPACK inserts it once per connection by static
  name 56, QPACK sends the default value as static entry 56; the upstream loop drops the
  application's own. A `[[site.response_headers]]` rule refuses the field. HTTP/1 sets `conn.tls` at construction
  (the rest of its connection info is filled on need, after routing).
- **MIME**: static extension table compiled in (nginx `mime.types` equivalent), with an encoding
  column for files stored compressed (`mime_info`: `.svgz` is `gzip`, sent with `Content-Encoding`, no
  `Vary`, no twin; alpha.100, D6); overridable from config (alpha.100, `docs/configuration.md` 6c):
  root's `[mime_types]` and a site's `mime_types` (`MimeTypes`, by ending or exact path, a type and a
  coding; `mime_entry_problem`: a site gets no script type an ending lacks, no coding on an
  archive), merged per site into `LocationConfig::mime_types` at load and read at cache fill
  (`served_type`, `StaticHandler::type_of`), so a hit pays nothing; `path_check` names the layer.
- **Config**: TOML (vendored toml++). `[server]`, `[cache]`, `[[site]]` with `server_name`,
  `listen` (stored in one spelling, `normalise_listen`: the IP as the stack prints it, an IPv6 host
  in brackets, `[::]:443`; every reader goes through `split_listen`, 2026-11-03; a site without one
  takes `[server] listen_tls` / `listen_plain`, `[::]` by default, resolved against `ipv6_facts` at
  load, restart-only and bound at start as root so no reload binds a privileged port; named in the
  main file they are opened at start without a site, `build_listeners`, a TLS one without a
  certificate closing connections; `SiteConfig::listen_default`, `listen_family_split`, the dry
  run's `listen_unbound`; `docs/configuration.md` 1c), `root`, `index`, `try_files`, `tls`, `default`, and `[[site.location]]` blocks
  (`path`, `match = "prefix" | "exact"`, per-location `root` or `alias`/`index`/`try_files`/
  `hidden_files`/`symlinks`/`handler`); `include = ["sites.d/*.toml"]` for
  panel-generated per-site files. Loading never creates sockets; `Server` is built from the
  `Config` struct. `agensio -t` validates. Every table refuses a key the reference table
  (`control/reference.cpp`) does not give it, naming the nearest (`check_keys` in `config.cpp`,
  alpha.61): the reference is the parser's schema, so a new key needs its row before it loads.
  Site isolation (alpha.62, design section 26, `docs/configuration.md` 12c): the main file is all
  or nothing, each included site file loads on its own (`load_config(path, running)`): one that
  does not load, whose root additions or users file does not, or that loses a cross-file
  conflict (`first_site_conflict`: a name twice on one address, two catch-alls, protocols, TLS
  or plain, pools; the served file keeps its place) is set aside (`Config::held_back`), and on
  reload a served file keeps its last good version (`SiteConfig::source`, `carried`); `-t`
  warns, `-t --strict` fails, health `site_file_held_back`; a start and `-t` rank conflicts by the
  record of the files served (`<state_dir>/.server/served`, `write_served_record`, `file_rank`), so a
  restart decides as the last reload did (alpha.64); the control plane passes its own file
  to `reload_now` and undoes a change it would set aside; `tests/isolation.sh`. The hosting rules
  the same way (C2, `isolate_hosting` in `services/pools.*` over `set_aside_until_clean`): a site
  breaking one is set aside, kept in its running version only when that version passes them now
  (a root opened to others takes the site down at the next reload); health `hosting_rule`; a
  credential file readable by others sets nothing aside (alpha.110, `Config::exposed_credentials`): the
  helper's `credentials_tighten` makes it private as the account at a start and on reload (`Server::
  tighten_credentials`), health `credential_exposed` for what is left;
  `write_pools` removes no pool while a file is set aside, unless it is told which version of each site runs (a
  reload's `running`, alpha.176). The certificates the same way (C3,
  `Server::load_certificates`, `Generation::certificates`): each pair loaded once before the
  listeners, whose contexts copy the material; a pair that does not load sets the site aside, a
  carried site keeps the previous generation's material (a root-only key after the drop); `-t`
  loads each pair as the start does, and `validate` and health's view of the disk as the next reload
  does (`services/certificates.*`: `check_certificates` over the shared `isolate_certificates`,
  alpha.65 and .66; `HeldBack::certificate`), and `site_create` and `site_update` load the site's own pair in
  `preflight`, dry run or not (`certificate_problem`, the problem `certificate_not_loaded`, alpha.167); a site's own
  certificate that leaves out one of its names is a warning, never a refusal (`certificate_names_missing`, alpha.168:
  `certificate_gap`, judged by the 421 rule's own `CertNames::covers`; `certificate_notices` for `-t`, the start, a
  reload and a refresh, health's of the one served, `control::certificate_warnings` for the two commands), and so are its dates, not
  valid yet or expired (alpha.170, `certificate_dates`, the same four places; an error in health,
  `certificate_not_yet_valid`, `certificate_expired`; a site's own whose first day is still to come does not take the
  place of a served one that is valid: `certificate_waiting` is the rule, asked by the hourly check, a reload and the start
  through `Server::certificate_waits`, and by health; loaded on its day by a check set for it, `next_certificate_check`; the
  served one's copy for a restart in `<state_dir>/.server/`, `keep_certificate` and `kept_certificate`, written and removed by
  `Server::settle_waiting_certificates`, at the stop too; `cert-renew` loads as told); `-t`, the start and health (`tls_key_unreadable`, `server_read_problem` in `services/pools.*`, T1)
  say ahead of time which certificate or key the server's account cannot read after the drop;
  health judges the certificates as served (`Server::tls_facts`, `control::TlsFacts`, T2):
  `certificate_not_loaded`, `acme_renewal_overdue` and `acme_renewal_failed` with the manager's
  last failure (`AcmeManager::failures`). A certificate's names have one reader (alpha.146,
  `acme::certificate_names`: the subjectAltName's DNS names and addresses, the CNs only when it holds no
  DNS name, each CN read as text through `tls::asn1_utf8` as OpenSSL does (alpha.147: before, the first
  CN's raw bytes, so a BMPString CN or a second CN named nothing), RFC 6125 6.4.4 as OpenSSL 3's
  `X509_check_host` applies it, held by the unit test to OpenSSL's matcher under that rule, the flags
  pinned: OpenSSL 4 reads no CN by default, RFC 9525, and the test asking with flags 0 failed on Arch
  from alpha.146 on): what a connection answers for (`CertNames`, the
  421 rule, the Host compared in place eight bytes at a time since alpha.148, 133 instructions a call
  where the copy into a zeroed buffer cost 178; held from the handshake on over HTTP/1.1 too since alpha.147: before, only once something
  had filled the connection's info, at once with `trusted_proxies`, else after a proxied request; a
  certificate's name is taken whole, an IPv6 address was cut at its last colon before) and `tls.names`
  of `sites_list` and `site_show` are that list. The certificate refresh (T3,
  `Server::refresh_certificates` over `switch_to`, the half of a reload after the configuration is
  loaded): the running configuration's certificates read again, no configuration file read; ACME
  uses it after an order, an hourly watch (`arm_certificate_watch`, one stat per file,
  `AGENSIO_CERT_WATCH_SECONDS` for the tests) for changed files, `cert-renew` for a site's own
  files; the watch's runs in status (`certificate_watch`, `Server::cert_watch_`, counts from
  `RefreshTally`) and health `certificate_watch_stalled` two intervals late (`TlsFacts::watch`,
  alpha.93). `docs/tls.md` is the administrator's guide (T4); keep it current with any change here.
- **Request bodies** (A3): the HTTP/1 connection is the pull source behind
  `Request::body` (`StreamBody`: `async_read` with backpressure), decoding Content-Length
  or chunked (`http1/chunked.hpp`, fuzzed) from its receive buffer and socket.
  `server.max_body_size` (1 MB) gives 413 up front for a declared length and an error
  mid-stream for chunked; `server.body_timeout` (60 s) bounds the wait between reads;
  `Expect: 100-continue` is answered on the first read, or with `Connection: close` when
  the handler answers without reading. A body the handler did not read is drained after
  the response so keep-alive and pipelining survive; what lay behind it in its last read is the next
  request, whoever read the body (`Http1Connection::take_next`, alpha.175, RFC 9112 9.3.2;
  `tests/next-request.py`). A body refused on its way (over the limit without a
  length) ends the exchange with the application first and is answered after, over every protocol
  (alpha.174; `tests/upload-over-limit.py`): answered first, the exchange's failure became a 502 and the
  application's fault. After the last answer of a connection whose client may still be sending the close is in
  stages (alpha.174, RFC 9112 9.6, `Http1Connection::linger`: our side first, what comes dropped until the client
  closes, 5 s without a byte or 30 s in all; a client whose last request had no body is closed at once;
  `tests/last-answer.py`): closed at once, a reset took the 413 from one curl upload of four over TLS. Unknown
  transfer codings get 501,
  unknown expectations 417. HTTP/2 will feed the same interface from DATA frames.
- **FastCGI** (C1): `handler = "fastcgi"` locations talk to php-fpm over a unix or TCP
  socket. Buffering on by default (whole reply in memory, spilled to an unlinked temp
  file above `buffer_max` and then sent with sendfile, fpm child released at once);
  `buffering = false` streams through a `StreamBody`. Request bodies likewise: memory up
  to `request_buffer_max`, then a temp file, or `request_buffering = false` to stream.
  Per-worker pool per upstream: `max_connections`, `queue_depth`, `queue_wait` (503 +
  Retry-After beyond), `priority_reserve` for `priority = true` locations. `keep_conn`
  (FCGI_KEEP_CONN) is off by default: php-fpm binds a child to every open connection, so
  idle keep-alive connections of N workers pin N children and starve the rest (measured in
  the suite: 24 workers, 4 children, every further request a 504). TCP upstreams get
  TCP_NODELAY, and kept TCP connections TCP_QUICKACK before each read (C3a: php-fpm's
  Nagle plus our delayed ACK stalled every large response by 40 ms). Timeouts give
  504, connection and protocol failures 502, each with an `FcgiFailure` reason in the
  error log (with a fix hint: socket owner/mode vs our uid, SCRIPT_FILENAME, bytes seen
  before a close) and in the JSON access log's `upstream` field. `match = "suffix"`
  locations (`.php`) route scripts anywhere under the root, also with PATH_INFO
  (`/index.php/extra`). `server.trusted_proxies` (CIDRs, `net/cidr.hpp`): from those
  peers X-Forwarded-For (rightmost untrusted hop) and X-Forwarded-Proto set the client
  address for the access log and REMOTE_ADDR / HTTPS / REQUEST_SCHEME for FastCGI.
- **Reverse proxy** (D1, `src/upstream/http_client.*`, `src/handlers/proxy.*`):
  `upstream = "http://host:port"` on a location. The FastCGI and HTTP clients share
  `UpstreamRequest` (`src/upstream/client.*`: pool slot, connect, timeouts, one retry,
  request body from memory / spill / stream, response buffering with spill and the
  streaming pull source); each derived class only encodes its request and decodes its
  response (`FcgiRequest`, `HttpRequest`). The HTTP client frames the body it sends
  (Content-Length or chunked), decodes Content-Length, chunked and close-delimited
  bodies, skips 1xx, and keeps the connection when the origin allows. What lies in a kept connection before a request is written to it answers nobody (RFC 9112
  9.2; alpha.174, FastCGI's too, `tests/leftover-bytes.py`): one that ends its answer with more unread is not kept
  (`release_connection`), and the next exchange's first read is started before its write, not after it
  (`UpstreamRequest::send_on_kept`), the same system calls; one that finds something at once closes the connection for a fresh
  one (a peek before every write was 6 % of a small request). A read belongs to the connection it was started on (`use_`,
  `leave_connection`), and one that ends before the body is out waits for `body_sent`. `ProxyHandler`
  builds the forwarded head (hop-by-hop stripped, Host through, X-Forwarded-For/Proto/
  Host, `X-Real-IP` with the believed client; a client's own address fields dropped, a CDN's
  passed from trusted proxies only, and every field whose name is not letters, digits and `-` dropped
  (`fields::plain_name`, FastCGI and CGI too: Rack and Puma read `Client_IP` as `HTTP_CLIENT_IP`, alpha.74,
  PHP `Client.IP`, alpha.173): 2026-10-13, before which a client chose the address
  Vaultwarden, Grafana or Umami saw) and `handlers/upstream_common.*` holds what both handlers share (error page,
  body collection, result to Response). Response-head parser in
  `src/upstream/http_head.hpp` (fuzzed). Gate: `bench/ab.sh <ref> -P`. Header policy
  (D2, `proxy = { host, forwarded, request_headers, hide, redirects }`, site table as defaults):
  Host passed through, what belongs to one connection taken out both ways (`http::HopFields`, RFC 9110 7.6.1: the
  known fields and those any `Connection` line names; `Upgrade` stays in a 101 and a 426; alpha.175,
  `tests/connection-fields.py`), X-Forwarded-* replaced from untrusted peers and appended behind
  `trusted_proxies`, RFC 7239 on request, `$`-variables in configured fields, hidden
  response fields, origin-pointing Location rewritten (behind an upstream with a path only one that leads into
  it, never the origin's own root, alpha.171); see `docs/configuration.md` 12. An upstream's
  path stands for a folder of the site, `LocationConfig::proxied_folder`: the location's own path for an
  `upstream` of its own, the site's `/` for the site's (`UpstreamConfig::of_site`, alpha.170); the request, a
  rewrite rule's target, the Location and `--explain` all go by it; an address with a `.` or `..` segment
  (`WorkerState::dot_segment`, `normalize_target`'s) goes on as its cleaned path, never as sent, whether the
  upstream has a path (the application resolved it out of that folder) or not (it resolved it to a path the
  site's rules had not judged): `ProxyHandler::upstream_target`, the one writer, `path_check`'s too.
  Upgrades (D3; never one to a protocol that carries HTTP requests, `h2c`, `h2`, `HTTP/x`, `TLS/x`, whose tunnel would pass
  the site's rules: `fields::upgrade_carries_http`, alpha.174, Traefik's CVE-2026-88008, `tests/upgrade-protocols.py`): the origin's 101 hands its connection to `Http1Connection` (through the handle on the exchange, which a
  handler's `start` sets before the exchange begins, its `held`: an answer there at the first read runs `done` inside
  `start`; alpha.174, before which the handle was what `start` returned and such a 101 made no tunnel, its client's bytes
  read as requests; `tests/answer-at-once.py`), which tunnels bytes both ways (`start_tunnel`, two pumps, half-close, the
  connection's timer for `tunnel_timeout`, none by default, and for `proxy.send_timeout`, how long a side may take nothing
  of a write that waits for it, `tunnel_tick`; alpha.114, and since alpha.169 by what the side
  acknowledged, `TunnelWrite` over `net/acked_bytes.hpp`, looked at every 2 s only while a write waits). Groups (D4): `upstream = [...]`, round-robin and
  passive health per worker in `UpstreamPool` (`pick`, `mark_failure`, `mark_success`),
  next-member retry only when nothing binding was sent (`try_next_address`). TLS to the
  origin (D4b): `BasicTlsStream<Socket>` in client mode inside `UpstreamConnection` (**rule**: an origin
  connection is held by `UpstreamConnectionPtr` alone, whose `Drop` closes one that has TLS or a write out,
  `writing`, at once and frees it from the loop, behind the step the close queued: alpha.151 for TLS, the
  review's M20, and every write since alpha.173, before which a request ended between two steps of its
  body's write, an HTTP/2 upload reset or over its limit, had the next step use the freed socket and ended the
  server; `tests/upload-cut.py`),
  contexts cached per pool, `https://` and the location's TLS policy in the pool key
  (`UpstreamAddress::pool`, set in `finalize_site`), `proxy.tls = { verify,
  server_name, ca }`; without `server_name` the certificate must name the upstream's address
  (`X509_VERIFY_PARAM_set1_ip_asc`, alpha.61); `server_name` is one host name or one address, anything
  else refused at load (`check_peer_name` over `valid_host_name` in `core/host.hpp`, alpha.146: a final dot
  never verified, a `*.` pattern was sent as SNI), and an address is never sent as SNI
  (`tls::send_server_name`, RFC 6066 3). `pool = "shared"` (alpha.147, `docs/design-upstream-pool.md`, the setting `proxy_pool`
  on a managed site): `UpstreamPool` keeps an origin's idle connections in the worker while its requests
  there come less than `kDenseGap` (1 ms) apart on average (over about eight, one gap counting for at
  most sixteen thresholds), the path of `"worker"`; otherwise `release` hands the connection to
  `SharedPool` (`donate`: shed, out of the loop, the TLS session detached) and `grant` takes one from
  there (`adopt`: one load when the entry is empty, the check of a long-idle one, `assign`), and the tick
  hands on what sat in a worker for a tick and sweeps the store; `max_idle` and `idle_timeout` bound the
  store, limits and health stay per worker, locations of one origin must agree; status
  `upstream_pool.shared`; `tests/shared-pool.sh`. Rule learned: decide density by the average gap; by
  the last gap alone one random pair in twenty-three pinned a connection to a worker for a tick.
  An origin's answer on its way (alpha.147, `docs/design-proxy-streaming.md`): a streamed answer's head
  waits for the end of the read that brought it (`UpstreamRequest::on_data`), so an answer that arrived
  whole is delivered as a buffered one, one write to the client (`finish`, `whole_as_declared`): with
  the `Content-Length` its body has, or with none (a chunked answer, a script's output: the client gets
  the length counted, as from a buffering location; the owner's decision of 2026-11-14 after a stricter
  first step). A script's wrong length stays a streamed answer the writer holds to it, a break within
  that read is a cut body (integration rows pin both; a first version that took every whole answer
  failed them). A body whose
  bytes need no decoding (`raw_body_left`: a length, or to the connection's close) is read into the
  puller's buffer when a pull waits (`read_direct`; `abandon_waiter` cancels the read before the reader's
  buffer goes) and read ahead as before when none does; a buffered body of known length is read into
  `result_.body`, sized once (`body_into_place`, `grow_for_overwrite` in `core/strings.hpp`). Before,
  `buffering = false` cost 5 to 62 % more CPU than buffering (two writes for a small answer, a 100 KB
  body copied twice in 16 KB pieces). `tests/proxy-streaming.sh` (its own origin, `tests/stream-origin.py`:
  every size in every framing over each protocol), `test_upstream_answer_paths` (a scripted origin in
  the unit tests). Rule learned: a memory or path change is judged on the static HTTPS rows, pinned and
  alternated; the proxied rows swing 10 % and hid a 2.3 % cost.
  Through the control plane (alpha.147): a managed site that proxies has the settings `proxy_pool`,
  `proxy_buffering`, `proxy_read_timeout`, `proxy_tunnel_timeout`, `proxy_max_connections`
  (`control/settings.cpp`, fixed ranges, no ceiling of root's; `proxy_settings_keys` in `sites.cpp`
  renders them as one `proxy` table) and the field `stream_paths` (`SiteSpec::stream_paths`: a
  location per path with the site's upstream and `buffering = false`, which takes the site's other
  proxy keys; not under `rules`, which only ever narrow a site; `/` refused; `site_show` marks the
  locations `from: stream_paths`); `--stream-path`, `--set proxy_*`. PHP sites are refused: a
  front-controller route has no location to give, and a script's location stays in root additions.
  CGI (D5, `src/upstream/cgi_client.*`, `src/handlers/cgi.*`): the
  exchange's connect step asks the process that starts scripts for one as the site's `user`, with a socketpair
  as its stdin/stdout, so the shared exchange code does the rest; processes capped per worker pool. That process
  (alpha.176, `services/cgi_starter.*`, `docs/design-cgi.md`, item 11 of the hardening list) is `agensio cgi-starter`,
  started by the root helper's `pools_apply` (phase `up` adds the new accounts, `start` and `full` give the exact list),
  or by `Server::start_scripts` where there is no helper; a server not started as root has the same one without the
  change of account. `on_end` closes the line to it, which ends the script and all it started; the line's own end is the
  script's, and the answer's (`watch`). A reset after
  its output is its end, as EOF (`body_optional`: a script may exit with its body unread, RFC 3875
  4.2, and a unix socket closed with bytes unread resets its peer; a 502 until alpha.159), and a write
  of the body it refuses (a broken pipe, the body larger than the socket holds) ends the body and its
  output is read, as Apache's mod_cgi and lighttpd do (`body_refused`; a 502 until alpha.160). A script gets each
  variable once (alpha.177, RFC 3875 4.1, `test_cgi_env_names`): `cgi.env` is refused a name that tells a script about its
  request (`request_variable` in `config.cpp`, which a variable added to `FcgiHandler`'s joins), and the location's `PATH`
  is put there at load.
- **Presets** (C3): `app = "laravel" | "drupal" | "wordpress" | "grav" | "php" | "static"` (and the
  application-server presets `proxy`, `rails`, `redmine`, `django`, `wagtail`, `node`, and `laravel-rust` and
  `laravel-go`, `binary_app`: the application a binary of the site's own, `/build/` from `public/build/`,
  answers streamed and 16 MB bodies by default; units `agensio-app-USER.service` and with `queue_worker`
  `agensio-queue-USER.service`, `app_unit_names`; the environment refuses `SERVER_HOST`, `SERVER_PORT`,
  `APP_BASE_PATH`; tasks of the binary's own commands (rows `laravel-binary`, runtime `site`), the binary
  opened, checked and hashed by `services/sitebinary.*` and run with `fexecve` only by a checksum a person
  approved, the ledger `control/binaries.*`, health `site_binary_unapproved`; `scheduler = true` and
  `site_scheduler`; a release installed by `install::binary_release`, its binary refused for another machine and
  approved with the install; F14's helper `service` op, MCP `site_service`, ctl `site-service NAME install|start|stop|restart`,
  only agensio's own render written (`rendered_unit_site`), units removed by `site_delete`, `tests/services.sh` in
  `agensio-devbox:systemd`, and `tests/laravel-compiled.sh` there with the bed's two real applications (37 checks); `[control] app_ports` assigned by `assign_app_port` (never a port `ports_of_sites` knows, a disabled or set-aside site's included, and a restore onto one waits for a code: alpha.177) with an output chain in the rendered ruleset
  (`kAppPortsComment`) and health `firewall_app_ports_open`; design-site-operations.md 28, alpha.153) on a site expands
  at load into root, index, try_files and locations (Laravel: only `/index.php` is ever
  executed and any other `.php` is refused with 404, never served as source; Drupal: a
  `.php` runs only where Drupal's own `.htaccess` lets it (directly in the root or in
  `core/`, and the statistics script: `PhpPreset::php_dirs` and `entries`, one suffix
  location per directory with `LocationConfig::script_dir`, `Router::script_in`, alpha.53; the
  location key `scripts_only_directly_in` since 2026-12-19, `docs/design-preset-keys.md` 4),
  front controller for the rest, Drupal's `.htaccess` refusals built in;
  the PHP presets are rows of `kPhpPresets` in `config.cpp` (served subdirectory, index,
  front controller, any `.php` or only one, refused suffixes, shielded directories, directories
  (`never_dirs`: Grav's `logs/`, `backup/`, `user/config/`) and files (`never`) never answered, the
  credential files' common copies among them (`wp-config.txt`, `.old`, `.php.txt`, `.php.old`; the
  hidden rule that refused every spelling of a name, `backup_of_protected`, is gone since 2026-12-20:
  `refuse` is the key for a site's own files, `docs/design-preset-keys.md` 6)) expanded
  by one shared routine, so a new application is a row, a fixture and a docs section;
  what a preset refuses, any preset, is a list of `refuse` patterns (alpha.165, `preset_patterns`,
  `docs/design-refusals.md` 8: the PHP spellings but `.php`, `.inc`, editor backups, `.log` and `.sql`
  (`kSourceBackups`) as `*.EXT`, a shield's own endings as `/dir/**/*.EXT`, a directory or a file as its
  path), appended to the site's own in `apply_preset`, so no location of the site lifts one (before,
  they lay on the preset's locations and `/docs/dump.sql` below a location the site wrote was served);
  an exact or suffix location, a redirect or a rewrite rule one covers whole is refused at load
  (`check_covered_locations`); a directory's location one covers whole serves nothing, and an ending the site
  lists in `allow_suffixes` or `rules.only_endings` that one refuses there stays a 404, each with a warning
  naming the two lines in `-t`, the error log, health and the command's answer (`ending_notices`:
  `location_refused`, `ending_refused`, alpha.167; both refused at load before, which took a site down for two
  lines that contradict each other and kept a Grav site refusing `*.pdf` or `/user/data/` from its own copy of
  the preset; not of a preset's own locations);
  the `.php` itself is the suffix locations': it runs, or a denying one answers 404 (`deny_other_php`, which
  the loader also calls for a site without a PHP preset that runs PHP, `site_runs_php`, alpha.165: before, a
  `.php` no location ran was sent as its source; the location's origin is `agensio`; a script the site sends
  people to and PHP does not run is warned of, `script_notices`, `script_not_run`: a `.php` location for one
  directory on WordPress takes the place of the preset's, and `/index.php` is a 404);
  a shield keeps a location for where a missing file goes and for the endings it serves alone
  (`allow_suffixes`: Grav's `user/accounts/` avatars and `user/data/` media,
  its user-folder-exposure guidance of 2026-09-25); `health` reports a site whose files are another application's
  (`preset_mismatch`, from `detect_app`) and archives or dumps under a served tree
  (`archives_in_root`; both read the account's files through `read_regular_file`, hardening item 8)
  and copies of a credential file the preset names left beside it and served as they stand
  (`secret_copies_served`, `control::secret_copies`: one listing a file, each name judged by `path_check`; alpha.161),
  and the integration suite plants one spelling table under every
  preset; `/build/` gets an immutable Cache-Control by a rule of the preset's (`SiteConfig::preset_headers`,
  `docs/headers.md` 4.3; a location's `add_headers` until alpha.161, refused since with the rule to write);
  WordPress: any
  `.php` runs, but `/wp-content/uploads/**/*.php` and `/wp-includes/**/*.php` are refused); hand-written
  locations win over the preset's at their path, never over what it refuses; a static one below a
  shield that serves some endings alone keeps those when it names none; a
  directory's index is a file the site would answer by name (`refused_request` in
  `handlers/static.hpp`, shared with `path_check`): another location's index is routed there, a
  refused one is passed over as if missing so `try_files` goes on to the front controller
  (alpha.55; TYPO3 13's `/typo3/` reaches `/index.php`); before alpha.54 `/sub/` served
  `sub/index.php` as source on drupal, laravel and grav. `served_dir` (alpha.109, `app = "php"` only,
  `check_served_dir`): the project's directory served, `root` and `SiteConfig::project_root` stay the project
  (open_basedir, the install's target, the project's `.env`/`.git` in `secret_paths`); a missing one loads
  lexically (health `served_dir_missing`), an existing one must resolve inside the project; health
  `php_any_script_runs` (info) while every `.php` of a php site runs. `agensio -t --explain` prints the effective configuration;
  `docs/configuration.md` documents each preset's expansion and every option (keep it
  current when a key or preset changes);
  `-t` connects to every FastCGI upstream once and warns, with the reason, if it cannot.
- **Laravel test bed** (C4): `bench/laravel/` is a ddev project; `bench/laravel/.ddev/setup.sh`
  creates it, `tests/laravel.sh build/agensio` runs the live checks (skips when the project
  is down). php-fpm inside the web container is published on 127.0.0.1:9000 by the ddev
  override files; `php = { ..., remote_root = "/var/www/html/public" }` rewrites the
  script paths into the container's filesystem; a second pool listens on a unix socket
  in the bind-mounted `.ddev/run/` (Linux hosts, `bench.sh -p unix`). `setup.sh` switches the bed to cookie
  sessions and a file cache: Laravel's default sqlite database sessions serialise every
  request (170 req/s), file sessions leave a file per request and their garbage
  collection triples the PHP cost after tens of thousands. `bench/laravel/bench.sh` is
  the C5 benchmark (agensio vs nginx in front of the same pool). `bench/statamic/` is the same setup for
  Statamic (pool on 9001, agensio on 8071, control panel at http://127.0.0.1:8071/cp,
  login admin@admin.com / 4444; a 429 there is Statamic's login throttle, cleared with
  `ddev exec php please cache:clear` in bench/statamic). `bench/wordpress/` is the same
  for WordPress on `app = "php"` (pool on 9002, agensio on 8072, site
  http://wp.agensio.ddev.site:8072, wp-admin admin / 4444).
- **Per-site users** (C3b-1, `src/services/pools.*`, design in
  `docs/design-per-site-users.md`): `user = "web1"` on a site that runs PHP (a PHP
  preset or a `fastcgi` location; a proxy or static site with a user gets no pool,
  2026-09-26) derives a php-fpm pool of the site's own
  (socket `<pools_run>/agensio-web1-<8 hex of the domain>-<version>.sock`, state dir
  `<state_dir>/web1/php/<domain>`, whose directories below the account's the pool writer opens one
  under the other without following a link and changes by descriptor, refusing the site's pool for a
  link or a file there: alpha.152, the memory-safety review's N3, before which root followed what
  the account put in place of its `tmp/` or `php/`; `open_basedir`, sizing from
  `php = { children, pm, ... }`; `pm` is `ondemand` by default since 2026-09-21 with a
  60 s child idle timeout, because static pools kept 150-200 MB resident per idle site,
  and `static` is what a PHP benchmark must set), sets `max_connections = children / workers`
  and `keep_conn = true` for `static` and `dynamic` pools of at least one child per worker only
  (alpha.70: with fewer children every worker still held a connection, more than the children;
  health and `-t` warn `php_keep_conn_exceeds_children` for max_connections x workers above the
  children; `php-pool-20261011-161150.md`; alpha.67, the alpha.66 report: an
  ondemand pool forks a child per edge-triggered event on its socket, php bugs #69724 and #72935,
  and a child on a kept connection never accepts again, so a burst waited until `read_timeout`;
  `bench/php/pool.sh`, `php-pool-20261011-103217.md`: no 504 after, keep-alive off costs 11 us of
  CPU per request, agensio 4.4 and php-fpm 6.5, and cuts p99 from 1.75 to 0.26 ms; health and
  `-t` warn `php_keep_conn_ondemand` for one set by hand), closes kept upstream connections after
  `idle_timeout` (30 s, from the pool tick), and `agensio pools`
  writes each pool file into its PHP version's directory (exit 3 when php-fpm needs a reload).
  `health` `php_pool_resident` reads `/proc` for what a static or dynamic pool keeps. Each site
  has its own pool (alpha.107), so one account's sites differ in any pool key; different users
  never share a socket. `check_hosting` (C3b-2) runs
  the ownership rules (roots, secrets, sockets, logs, nothing shared between users) under
  `-t` and before every start, behind an injectable `HostFacts` so the unit tests describe
  a machine. `server.user` (C3b-3, H2 pulled forward): bind and open logs as root, site
  logs `agensio:<site group> 0640`, then drop privileges. `tests/pools.sh` runs the whole
  thing with two real users in a root devbox (`docker run --user root ... agensio-devbox
  tests/pools.sh build/agensio`).
- **PHP versions** (alpha.107, step 1 of `docs/design-php-versions.md`): `services/php_runtimes.*`
  finds every installed php-fpm (Debian and Ubuntu `/etc/php/X.Y/fpm`, Remi, Alpine, Homebrew, root's
  `[php.runtimes."X.Y"]`) and reads each one's facts from its own programs with fixed arguments (`-v`,
  `-m`, `-i`, as root `-tt`, `systemctl show`), plus `apt-cache policy` for what is installable and
  PHP's compiled release table for the support status; `control/php.*` builds `php_versions` (MCP,
  `ctl php`, `GET /v1/php`), gathered off the workers through the helper's `php_runtimes` as root, else
  as the server's account without the configuration test. Step 2: a pool per site
  (`PhpPool::version`, `version_from`: the site's `php.version`, `[server] php_version`, else
  `Config::php_newest`, discovered at load), `write_pools` over the runtimes (each site's file in its
  version's directory, every other generated file removed, each changed directory tested by its own
  `php-fpm -t` before a reload and put back when refused; `PoolsOutcome::changed` names the versions
  to reload), `server.pools` and `agensio pools --out` gone, health `php_version_missing`,
  `php_default_unpinned`, `pools_stale` across runtimes, `php_fpm_hard_reload` per runtime. Step 3,
  the switch without downtime (design 6.1): `Server::reload_async` (worker 0 loads with `prepare_reload`;
  on a thread the preflight `switch_preflight` over `pool_switches`, then the helper's `pools_apply` phase
  `up`: written without removing, tested, reloaded, sockets awaited, a version put back with
  `restore_pools` when one does not come up; `commit_reload` back on worker 0; then phase `full` through
  `pools_after`). SIGHUP and the control plane's site mutations use it (`ControlHandler::reload_then`,
  `pool_report` in `done`, `refused_reload` with `problems`, `run_as_root` and the `cut_requests` hint);
  the plain `reload()` runs `pools_after` behind it. `reloading_` allows one at a time; a SIGHUP
  meanwhile sets `reload_again_`. A version without a unit or systemd is reloaded with SIGUSR2 through
  its `php-fpm.conf`'s pid file (`php::pid_file`, exe checked in `/proc`); a stopped master is a note
  for a new pool, a refusal for a moving site (`php::master_running`, `php::unit_state`). At a start
  (design 6.2) `Server::run` asks phase `start` (full plus the wait) before accepting. Health
  `php_fpm_inactive` (`inactive_versions`). Step 4, what an application needs (design 7,
  `services/php_requirements.*`): `app_requirement_table` per preset from the application's own pages
  (required only what it enforces: composer.json's require, WordPress's version.php; never cache back
  ends or its run-time checks), what the installed release declares (`declared_from`: composer.json,
  Drupal's core/composer.json, WordPress's `$required_php_version`; `constraint_allows` reads Composer
  constraints, `fuzz_php_constraint`), judged by `check_requirements` against `php::loaded` (php-fpm
  -v, -m) in the switch's preflight (a moving site refused, `ignore_requirements` / `ReloadOptions`
  past it; recommended, untested and extensions lost are warnings; a new site only warnings), in the
  installer after extraction (taken out again unless `ignore_requirements`, `facts.php`; the runtime it
  asks is one of a list kept while it is asked, and `php::find` on a list that ends with the call is
  deleted: alpha.152, before which the helper, as root, and the server's install thread read the
  runtime's program path from the freed list, found by `tests/provision.sh` on the sanitizer build with
  `ASAN_OPTIONS=log_path`, the helper's own error output being `/dev/null`), in health
  (`php_extensions_missing` error or info, `php_version_unsupported_by_app`, `php_version_eol`), in
  `php_versions` (`presets`) and `presets_list` (`php_requirements`).
- **Proxy test beds** (D6): `bench/redmine/` (Rails, `docker compose`, admin / admin,
  agensio on 8075) and `bench/uptime-kuma/` (Node, Socket.IO over WebSockets, agensio on
  8076); `setup.sh` starts each, `tests/redmine.sh` and `tests/uptime-kuma.sh` run the
  live checks and skip when the bed is down. `app = "proxy"` with a site-level `upstream`
  is the preset both use; recipes for Node, Rails, Django, Rocket.Chat and ThingsBoard in
  `docs/examples/proxy.md` (the cookbook, `docs/examples.md`).
- **Laravel Rust and Laravel Go test bed** (2026-12-03, `bench/laravel-compiled/`, research and results in
  `reports/Laravel Rust and Laravel Go.md`): Laravel's two compiled frameworks (betas of 2026-12-01 and
  -02: one binary serving plain HTTP/1.1 on `127.0.0.1:8000`, whose deployment guides ask for "a load
  balancer that handles HTTPS" and name none). `setup.sh` creates one application of each with Laravel's
  own CLI in a toolchain image (`Dockerfile`: Rust, Go 1.27, Node, the CLI pinned by checksum; nothing
  vendored, `apps/` and `cache/` ignored) and gives it SQLite, cookie sessions, the proxy trusted at
  127.0.0.1 and the production environment; `run.sh` (in the devbox; `agensio-devbox:apache` from
  `Dockerfile.apache` adds Apache) measures each alone and behind agensio, nginx, Apache and Caddy on the
  `proxy` preset's site of the report's section 7: three alternating rounds, the CPU of the front and of
  the application apart, bytes, the connections the application accepted during a row
  (`/proc/net/snmp`), memory at rest, at its peak and with 2,000 idle connections; `agensio2` is a second
  agensio with other site lines. `setup.sh` also adds four routes of the bed's own (`/api/bed/ip`, `/slow`,
  `/events`, `POST /upload`), which only `tests/laravel-compiled.sh` asks: the presets built on this bed are held to
  the guides' promises there. `profile.sh` (perf devbox, privileged) counts one
  row per request for agensio, an earlier agensio binary (`AGENSIO_BASE`) and nginx: CPU, cycles,
  instructions, system calls by name, heap allocations (uprobes), memory per idle connection; the
  steps of `docs/design-proxy-cost.md` are measured with it. Measured (`laravel-compiled-20261203-020315.md`,
  front us/req, Rust / Go application): the compressed 345 KB script 11.7 / 17.5 against nginx 2,114 /
  2,163, Apache 5,679 / 5,791, Caddy 1,672 / 1,719 (they compress per request, agensio once); HTTP/2 at
  ten streams 6.9 / 6.9 against nginx 9.9 / 10.9 with no connection to the application opened (nginx
  28,000 to 40,000 a row); HTTP/3 9.5 / 9.3 against nginx 22.9 / 13.6; 22 MB at rest (nginx 49 to 53,
  Apache 131, Caddy 220); plain HTTP/1.1 and TLS with small answers level with nginx. Rules learned:
  `max_idle` (64) below a burst's size closes and reopens origin connections, 54,000 in a six-second
  HTTP/3 row and 300 with `max_idle = 256`, worth 17 % (`-024418.md`; the default is the owner's to
  decide); single rows on this machine differ by 10 % between runs of one binary, so alternate and take
  medians; Caddy's default of 32 kept connections costs it a fifth; a site of this kind needs
  `max_body_size = "16MB"`, `proxy = { buffering = false }` and `response_compression = true`.
- **Logging** (A5, `src/services/log.*`): access log in Apache's `vhost_combined` format by
  default (2026-11-02: `host:port ` in front of the combined line, the requested host lower case
  without its port and the listener's port, `format_vhost_combined`; the parser in
  `control/loglines.cpp` reads the prefix into `host`, so `logs --site` attributes shared-file
  lines; the five shipped fail2ban filters take the prefix as optional, `^(?:\S+:\d+ )?<HOST>`,
  so one filter set reads both forms, and a filter of an older build is `fail2ban_filter_stale`),
  the classic "combined" (same escaping as nginx, so stock filters work) or JSON, per site
  (`access_log`) with the `[log] access` default; `format` applies on reload
  (`WorkerLogs::set_format` from the worker's switch handler); one descriptor per path opened `O_APPEND`, per-worker buffers
  flushed at 32 KB or by a 1 s timer, `SIGUSR1` reopens every file (the replaced
  descriptor is kept until the next reopen so a racing worker never writes to a recycled
  fd). A sink id is looked up from any thread (`LogRegistry::sink`: a worker's flush, any thread's
  error-log line) in a table that never moves, blocks of 1,024 pointers published with a release
  before `add` returns the id (alpha.152, the review's M12: before, in the vector a reload grows on
  worker 0); the rest of the registry is worker 0's. A line goes to the request's own site: HTTP/1 keeps it per connection (until
  2026-09-27 it took the worker's last routed site, so an answer that waited on an origin
  was logged in another site's file), HTTP/2 and HTTP/3 per stream; a 413 too; a request no site
  took (a 421 on a listener without a catch-all) to `[log] access` (`Listener::access_sink`,
  alpha.70), which the jails read and whose `agensio-scan` filter counts 421 with 404. Error log (`[log] error`, `level`) to stderr or a file. **On by default**
  (`logs/access.log` next to the config file): measured on Linux, one worker, alternated
  off/on twice, plain 1 KB 2.0 -> 2.0-2.1 us, TLS 1 KB 2.8 -> 2.9-3.0 us, 100 KB rows
  within noise, i.e. 0.1-0.2 us per request, under the 1 us bar the roadmap set. Benchmark
  templates: off, like the nginx and Caddy bench configs.
- **Client abort** (E9): one client read in flight per connection, routed by state (enforced since
  alpha.151, the memory-safety review's M3: a body read that finds the watch's read still out waits for
  it, `read_body` parks and `on_read` resumes; only a connection waiting for a request head parses; a
  tunnel has one read and one write per direction; `settle_read` and the body read check their counts
  and close, where a release build had only a compiled-out assertion); an
  upstream exchange older than a pool tick registers a slow callback and the connection
  arms an EOF watch, so an abandoned request is cancelled (slot freed, CGI process
  killed) instead of executed; nothing is armed for fast exchanges. A streamed answer whose
  reader goes first (the body dropped, an HTTP/2 stream reset or closed) ends its exchange
  (`UpstreamRequest::reader_gone`, alpha.140): before, it read on to its read-ahead and was freed
  without giving back its pool slot, 503 for the location after `max_connections` such clients; an answer there at the
  first read had no handle to end it by, over any protocol, before alpha.174 (`held`, above).
  HTTP/1 keeps its handle on the exchange while a streamed answer is written, so the same
  callback watches the client during the stream (alpha.141; before, a head within the tick left
  it unwatched until idle_timeout), and `release_upstream` drops the callback with the handle
  (an exchange whose end is still on its way outlives its connection: before alpha.141 its tick
  called a freed connection). The watch is a read: a FIN or a reset ends the exchange at once
  (a half-close counts as gone, as nginx and Go have it); a client that vanishes without either
  is the kernel's to notice (keepalive or TCP_USER_TIMEOUT on long streams was proposed with it,
  2026-11-08, after reading nginx, httpd, Caddy/Go and lighttpd, and not built; the owner chose
  the watch alone). A client that holds a streamed answer back is timed on its own side (alpha.143,
  the alpha.142 report's F3): the exchange's read deadline is disarmed while backpressure stops its
  reads (`read_more`), and idle_timeout without progress ends the client (HTTP/1 closes, HTTP/2
  cancels the stream, HTTP/3 `Http3Connection::on_check` every 2 s through
  `QuicConnection::check_after`), each with a "no progress" info line. A request body that stops arriving while its
  handler waits for it is ended after `body_timeout`: HTTP/1 closes, HTTP/2 cancels the stream, HTTP/3 answers 408 (the
  same check, `answer_body_timeout`, alpha.173: RFC 9114 4.1.1; before, nothing did there; `tests/h3-body-timeout.py`).
- **Range requests** (E1, `src/http1/range.hpp`): one `bytes=` range with If-Range; 206
  as a slice of the cache entry or a `FileBody` with an offset (sendfile keeps the fast
  path), 416 past the end, `Accept-Ranges: bytes` prebuilt into the entry block.
- **Reload** (H1): `Generation` = config + routers + TLS contexts; per-worker current
  pointer, per-connection pointer refreshed at each request boundary (one compare; HTTP/2 and HTTP/3 take
  the worker's generation at each new stream and keep the one before, `old_configs_`, until the last
  stream routed in it is released: alpha.151, the memory-safety review's M4, before which a request
  older than a reload ended in a freed configuration);
  `Server::reload` on SIGHUP validates, binds new listeners, then switches; in-flight
  work keeps the old generation alive; the connection limits (`idle_timeout`, `body_timeout`,
  `max_header_size`) come from the connection's generation, not the boot configuration
  (2026-10-07; before, a reload left them at the boot values until a restart). Restart-only
  keys (the reference's `applies` column, among them the whole `[cache]` table,
  `sendfile_max_chunk` and `tcp_nodelay`, read from the boot configuration on the hot path) are
  named by `control::restart_needed` in the reload's warning, `validate` and health, held to the
  reference by a unit test; the control role groups apply on reload (`Server::apply_control_groups`).
  `agensio reload` validates and signals
  `server.pid_file`, which is written once the server catches SIGHUP and SIGUSR1 and after the helper's fork, which must not
  have their handlers (alpha.174, `tests/start-signals.py`: before, one that came between ended the server). `tests/reload.sh` proves no request fails across reloads. The file cache
  across a reload (2026-11-02, `carry_cache_scopes` in `config.cpp`, `docs/configuration.md` 12b):
  a static location serving the same files the same way as the running one (root or alias, index,
  try_files, symlinks, the merged MIME table, the site's compression facts: what `fill_entry` and
  `copies_wanted` bake in) takes the running location's id in `prepare_reload`, so its entries and
  copies are found again; anything else, a new or renamed site (matched by its names, listen
  deciding between two) gets fresh ids; what a request checks itself (`refuse`, `allow_suffixes`,
  hidden files, the rules) is not in an entry. After the switch the last worker to take
  the generation sweeps the store (`FileCache::retain_scopes`, dead scopes marked stale) and every
  worker drops its index's stale pointers (`LocalIndex::drop_stale`); before, a reload lost every
  entry and left the dead ones until the LRU reached them. Status `cache`; the log line at info.
- **Plain HTTP of a site** (alpha.76, `docs/redirects.md` 2, `docs/configuration.md` 14): the site
  key `http` (`redirect` | `serve` | `off` | `{ listen, mode }`); a TLS site on 443 gets
  `SiteConfig::http_listen` (port 80 at its addresses), plain listeners routing to the same site
  (`Server::build_listeners`, `site_addresses`), counted as plain in `first_site_conflict`;
  `Dispatcher::route` tests `http_redirect` once the site is known and answers `redirect_https`
  (308, a day, `no-store` for a name only a catch-all took, the TLS port when not 443), the
  certificate validation paths served from the site's files only (`SiteConfig::validation`, built
  by `finalize_site`: a file of the root or 404, nothing run; none for a proxied preset; alpha.77).
  An HTTPS request to such a site records it (`Stream::https_site`), and `apply_upstream_result`
  sends an application's `http://` Location naming the site as `https://` (`upgrade_location`,
  after the proxy's origin rewrite; alpha.79). `canonical` (alpha.81, design section 3): one of the
  site's exact names; `before_routing` (`http_redirect` or `canonical_redirect`) is the one flag
  the route tests; `redirect_https` names the canonical host for another listed name (its own with
  `hsts`, 4.3) and `redirect_host` sends one over HTTPS, scheme and port kept; managed field
  `canonical`, `ctl --canonical`. `[[site.redirect]]` (alpha.82, design section 5,
  `docs/configuration.md` 14b): `core/redirect.hpp` compiles `from`/`to`, indexes the rules
  (`RedirectSet`: exact by path, prefixes longest first behind a first-byte bitset), matches and
  writes the Location; `parse_redirects` and `check_redirects` in `config.cpp` (circles followed
  on the site's names and ports, duplicates, refuse-unreachable, notes through `access_notices`);
  `Dispatcher::route` after `refuse`, and `redirect_https`/`redirect_host` take a matching rule
  into the same hop; `fuzz_redirect`. The static handler's 301 for a directory without its slash
  goes through the same writer (`redirect::directory_location`: path encoded, query kept, a day;
  alpha.100, the review's D5). The string key `redirect` is gone; `redirects_all` (a rule
  from `/`) needs no root. Managed (alpha.83): `SiteSpec::redirects` judged by
  `load_redirect_rules` (the loader's parse and checks on JSON rules), rendered as tables; `ctl
  --redirect / --redirect-exact / --gone / --redirects-file`; `path_check` names the rule and takes
  proposed ones as a preview (the handler loads them on a copy of the site); the answer of `site_create` and `site_update` carries the reloaded site's `redirect_notes` (`control::redirect_notes_json`, the preview's and `site_show`'s form; alpha.85); security page row 42.
  Health (alpha.84, design 3.4 and 4.2): `hsts_suggested` (a week of a real certificate, no finding;
  `hsts = false` is a decided no, rendered for a managed site from `SiteSpec::hsts_decided`, `ctl
  --no-hsts`), `certificate_expiring` and `acme_renewal_failed` errors with `hsts`, and
  `app_redirects_elsewhere` from `control/probe.*`: one blocking `GET /` per site with `canonical`
  to its own listener, run on a thread by `Server::health_async` (the control handler's deferred
  reply), never on a worker, which may be the one that must answer it. What the request path sees
  (alpha.86, `core/site_notices.hpp`, one process-wide store under a mutex, written only behind a gate,
  read by health through `control::notice_findings`): `proxy_scheme_missing` from `redirect_https`
  (`Dispatcher::note_scheme_missing`: a trusted peer's request without `X-Forwarded-Proto`, the
  worker's `scheme_noted` gate once a minute per site) and `hsts_narrows_application` from
  `apply_upstream_result` (`hsts_stronger`, RFC 6797 6.1, once per generation through
  `SiteFields::hsts_noted`, a copy-safe `NoteOnce`); each also an error-log line at most once a minute.
  On a site with no `hsts` line (alpha.87) `Stream::watch_fields` points at its fields over HTTPS and
  the application's own HSTS is noted once per generation (`hsts_from_application`), carried to health
  in `TlsFacts::application_hsts`, which then says so in place of `hsts_suggested`; until an answer has
  carried it, `Server::health_async` sends `control::hsts_probes` (the sites where the suggestion could
  show, by their canonical name) a `GET /` first, the request path noting the field (alpha.91); the
  probes' requests go out in parallel (`fetch_heads`). `redirect = "https"` is refused; the
  `https://host` prefix form stays until `[[site.redirect]]`.
- **Response headers** (alpha.89, `docs/headers.md` 2, `docs/configuration.md` 14c): `[[site.response_headers]]`
  (`path`, `match`, `set`, `default`, `remove`, `when`) parsed and checked in `config.cpp`
  (`parse_response_headers`: the owned names of 2.5 with the setting to use, values printable without `$`,
  freshness only with `when = "success"`, the meaning checks, limits; notes `header_csp_set`,
  `header_xss_protection` through `access_notices`) and resolved by `build_response_headers` into one
  `HeaderNode` per rule path, each with a `success` and an `other` `HeaderSet` (per field the most specific
  rule naming it; `core/response_rules.hpp`, lookup behind a first-byte bitmap); `Dispatcher::route` sets
  `Stream::header_node` once the site is known; `apply_upstream_result` decides an application's answer in
  its loop (`response_fields::keep_upstream`, `append_upstream`, `Response::fields_decided`), the three
  writers agensio's own where they send the extra fields (`response_fields::apply`; HTTP/1 sends the set's
  prebuilt `h1` on an answer with nothing to look at); `Response::own_fields` (the dispatcher's 401, 403,
  503 blocks) keeps agensio's own fields standing, `s.auth.protected_path` leaves the cache fields to the
  guard. `endings` (alpha.90): a node's `by_ending` holds one pair of sets per ending its chain names
  (longest first; an ending inside another counts for it, `response_rules::ending_within`), chosen by
  `response_fields::served_file` where the static handler answers with a file (its name before a twin),
  `Stream::header_ending`; `check_header_endings` refuses an ending PHP runs or the root refuses.
  `match = "regex"` (alpha.161, `docs/headers.md` 2.1): a rule's `path` is a pattern of the whole path, compiled
  by rewrite's `rewrite::compile_path_pattern`; per field an exact rule decides, else the first pattern written that
  takes the path, else the longest prefix. `ResponseRules::node_for` finds the rule path's node and, where it has
  `patterns` (one empty-vector test elsewhere), `refine` (`core/response_rules.cpp`, out of the routing
  code's file) asks them in order, the first that matches leading to a node of `variants`, resolved at load
  for each set of patterns that decides something there (at most 1,024 a site; a pattern is left out of the
  nodes its lead bytes, `linre::Regex::lead`, or a deeper node rule out); note `header_pattern_plain_name`.
  `path_check` (alpha.92, `control::header_fields`) lists each field's decision for the answer it
  describes (the node of the path asked, the served file's ending), and the endpoint's
  `response_headers` query loads proposed rules on a copy of the site (`load_response_header_rules`).
  The security baseline (alpha.94, `docs/headers.md` 4, site key `response_headers_baseline`, on with `app`):
  `add_given_rules` in `config.cpp` appends the preset's own rules (`HeaderRule::preset`, from
  `SiteConfig::preset_headers`, alpha.161, headers.md 4.3: less the fields a written prefix rule at
  their path names) and rules at `/` marked `HeaderRule::baseline`, which
  `build_response_headers` resolves below every written rule at their path (endings included):
  `Referrer-Policy` and `nosniff` as defaults, `X-Powered-By` removed, a static site's `no-cache` on
  `.html`/`.htm`, `Content-Security-Policy: script-src 'none'` on `.svg`/`.svgz` (alpha.100, D6); `nosniff` is `own_only`, skipped by `keep_upstream`/`append_upstream` and by
  `path_check` for an application's answer; the managed renderer writes `app = "static"`.
  Managed (alpha.94, headers.md 6): `SiteSpec::response_headers` (rules as JSON, judged by
  `load_response_header_rules` in `apply_request`, rendered as tables) and `response_headers_baseline`;
  `ctl --response-header / --response-header-remove / --response-headers-file / --no-response-headers`;
  `site_show` lists them; `path_check` on a page answers `response_headers_offer` (headers.md 4.1's
  fields nothing decides there, each with what it breaks). The key was `security_headers` before release.
  Health's `response_headers_suggested` (`control/probe.*`: `header_probes`, `judge_header_answer`,
  `run_header_probes`, in `Server::health_async` beside the HSTS probes, which skip those sites):
  a live HTTPS site's home page read for 4.1's fields; `response_headers_offer_declined` silences them.
  Cache guards (alpha.99, the review's D4, headers.md 2.4): a set holding a cache decision
  (`HeaderSet::cache_watch`) has the upstream loop read the answer first (`response_fields::note_cache`,
  `settle`): the application's `no-store`, `private`, `no-cache` stand over a rule's cache field whose
  value does not hold them (`private_cache::restrictions`, `covers`; `Upstream::stands`), a restriction
  in any of its CDN fields (`Upstream::cdn`) holds for every CDN field and `Expires` a rule adds
  (alpha.100; a rule's `Expires` value is a date and restricts nothing, alpha.151: one that named
  directives, `Expires = "no-cache"`, covered the application's and went out, found by fuzz_response_headers), and an answer with `Set-Cookie`, a `Vary` naming `Cookie`, `Authorization` or `*`, or to a
  request with `Authorization` gets no rule's shared lifetime (`FieldDecision::lifetime`, `private_value`)
  and `Cache-Control: private` where the rules leave it none; `header_cache_set` notes a lifetime `set`
  over an app.
  Gate: `bench/ab.sh <ref> -A` (rows `headers` and `baseline`), `-P` with `-A` (rows `proxy-hdr` and
  `proxy-cache`, the latter with a `Cache-Control` set: the read before the loop).
- **Rewrite rules** (2026-12-17, `docs/design-rewrite.md` steps 2 and 3, `docs/configuration.md` 14d):
  `[[site.rewrite]]` (`from`, `to`, `match`, `when`, `remainder`, `query`), a path of the site answered as another
  path of it, the visitor keeping the address. On a managed site (step 4) the field `rewrites`
  (`SiteSpec::rewrites`, judged by `load_rewrite_rules`, rendered as tables; ctl `--rewrite`,
  `--rewrite-exact`, `--rewrite-regex`, `--rewrites-file`, `--no-rewrites`; `path_check`'s preview),
  every change waiting for approval.
  `parse_rewrites` and `check_rewrites` in `config.cpp`: a site's rules compiled once at load (`rewrite::build`,
  `SiteConfig::rewrites`, a shared pointer; `rewrite_always`, `rewrite_no_file` say which kinds it has), an exact
  or prefix rule that `refuse` covers whole refused, an `always` one a redirect rule covers whole refused (a pattern
  too, proved by `linre::Regex::lead`, alpha.160), the
  notes `rewrite_takes_every_path`, `rewrite_one_answer`, `rewrite_behind_pattern`, `rewrite_result_refused`,
  `rewrite_skips_validation`, `rewrite_empty_repeat`, `rewrite_long_path`, and of the `no_file` kind
  `rewrite_behind_redirect`, `rewrite_never_asked` and `rewrite_no_lookup`, through `access_notices` (`-t`, the
  error log, health). Sites
  whose rules are the same text share one compiled set, and a reload takes the running configuration's sets with
  it (`Config::rewrite_sets`, keyed by the rules as written, pruned to what the new sites use): built because the
  reload's figures asked for it, 2,000 sites of PrestaShop's ten patterns reloaded in 1.84 to 1.87 s and held 170 to 420 MB with every list compiled at every reload, 0.56 to 0.63 s and 57 to 68 MB now, 178 to 202 MB where every site's list is its own (`rewrite-reload-20261217-045420.md`, `-060720.md`). A pattern several lists write is compiled once (`Config::path_patterns`, `rewrite::Patterns`: the compiled patterns by their text, those of the header rules too since alpha.161, filled from the running configuration's lists when a load begins and emptied when it ends; each list's joint table its own, each site charged its patterns' whole size): 2,000 sites whose lists differ by their last rule start in 0.60 s and 91 MB where they took 1.58 s and 157 MB, 25 KB a site where 58 (`rewrite-share-20261217.md`). `Dispatcher::route` asks the rules once
  (`Dispatcher::rewrite`; one test of `SiteConfig::rewrites` for a site without them) after `refuse`, the
  redirect rules, the address rules and the password rules have judged the address asked for; never for
  `OPTIONS *`, a certificate validation path or a path with an encoded separator. A result is written into the
  worker's spare strings and swapped in whole (`WorkerState::path`, `query`, `asked_path`, `rewritten`: one
  routing of one request, one turn of the loop), judged again (`Dispatcher::judge`: `refuse`, the address rules,
  the password rules, the code a `try_files` fallback's hop runs too) and routed by its own location; it is never
  matched again and the redirect table is not asked about it. Past `max_header_size`, or past 16,384 bytes under
  a rule that places a group, the answer is 414 (a page of its own); a `.` or `..` segment in a result is 404.
  The handlers: the static handler serves the new path's file and redirects a directory to the address asked for
  with its slash (`redirect_slash`, `slash_form` in `handlers/static.cpp`), never to the inner path; FastCGI and
  CGI take the script and path info from the new path and `QUERY_STRING` from the exchange's own copy of the new
  query (the parameters are written after the body, when the worker's strings are another request's),
  `REQUEST_URI` as sent; the proxy sends `ProxyHandler::rewritten_target` (the path escaped again as a
  `Location`'s is, an upstream's path replacing its location's prefix, the query), which its exchange keeps. A
  worker's `linre::Scratch` is sized for every site's set when it takes a generation (`prepare_rewrites` in
  `server.cpp`: before its thread runs at a start, on its own loop at a reload), after which a match allocates
  nothing. The `when = "no_file"` rules (step 3, design 5.4) are asked once, where a lookup comes to its fallback
  or its 404 (`StaticHandler::not_found`: `try_files` before its last step or at the end of its list, a lookup
  without `try_files` at its 404; the FastCGI and CGI handlers where the script is not a file, given the whole
  path as routed), never at a found file, an index, a slash redirect, a directory's 403, a `deny` or a proxied
  location, with the path and the query as they are then (what an `always` rule built); a POST, PUT, PATCH or DELETE
  where a location of files lists no fallback is let through by `Dispatcher::check_method` on a site with such rules
  and asks them where nothing is at the path, a file or directory there and a path no rule takes 405 as before (the
  owner's decision of 2026-12-18, DokuWiki's editor; `StaticHandler::rules_alone`, in `handlers/static_methods.cpp`
  because beside `serve_location` its body changed what was inlined there: the same instructions, the h2 rows 9 to
  13 % more cycles): `WorkerState::no_file` is
  open from the routing until they are asked (`ask_no_file` over `take_rewrite` in `handlers/static.hpp`, which
  the `always` step shares), a directory's index routed to another location closes it; a match sets
  `WorkerState::rule_hop`, and `Dispatcher::rule_hop` judges the result and enters its location
  (`Dispatcher::enter`, the tail of `route`), counted with the `try_files` hops; the three connections route it
  when a script handler returns with it set. The access log shows the request as sent; an address refusal, a failed password and an upstream
  failure name both paths in the error log. `path_check` names the rule and gives `rewrite`, `query_string`,
  `upstream_target`, the decision `too_long`, behind a slash redirect `after_redirect`, and for a `no_file` rule
  `rewrite_no_file` with the `lookup` that came to it; `-t --explain` prints the rules. Tests:
  `test_rewrite_config`, `test_rewrite_no_file` (every exit of 5.4 against the handler and `path_check`),
  `tests/rewrite.sh` (83 rows, run by the integration suite: what each handler is told, the protections on both
  paths, the limits, every protocol, a reload, the twelve-row table of the no_file exits). Gate: `bench/ab.sh
  <ref> -A` (rows `rw-miss`, `rw-hit`), `bench/rewrite/run.sh`, `reload.sh`, `calls.sh` and `instructions.sh` (the
  count that tells work from a row's swing: use it when an A/B row moves by a few percent). Measured
  (`ab-20261217-054002.md`, `rewrite-instructions-`, `rewrite-servers-`, `rewrite-calls-20261217-*.md`): a site without rules 4,577 user instructions a cached 1 KB request before and 4,572 after, the static, access and password rows 0.97 to 1.03; with the ten patterns a path none takes +317 instructions, 0.04 us (the row 1.020), an image one rewrites +2,402, 0.16 us (1.064); the same system calls, no allocation for a file, one for a script whose built query is over 15 bytes; a proxied request 17,879 instructions before and after (its A/B rows read 1.011 to 1.043, their swing); beside nginx, lighttpd, Apache and Caddy, which try rules one by one, a miss adds 0.04 us against 0.29 to 0.38, 0.36, 3.4 and 3.3, a hit on the first rule is level with nginx and lighttpd; a site's own list of ten patterns holds 58 KB, 25 where all but one are another site's too (nginx 19, Apache 21, lighttpd 38; 69 before a compiled pattern dropped what it does not use and held its walk's back rows at their exact width, the 256 KB bound counting what is held, `linre-memory-bc-20261217.md`, `linre-back-width-20261217.md`). Two rules learned there: a docroot written just before
  a benchmark is served uncached for its first two seconds (`file_settled`), so a script lets it settle; and a
  reload is prepared on worker 0, whose connections wait while the configuration loads (half a second for 2,000
  sites, with rules or without: not the rules' cost, and not changed). Step 3 adds the A/B rows `nf-found`,
  `nf-alone`, `nf-none`, `rw-404`, and with php-fpm in the image `nf-made`, `nf-wp`, `nf-none-php` (all under
  `-A`). Measured (`ab-20261218-005617.md`, the h3 rows in `ab-20261218-011414.md`, `rewrite-instructions-20261218-004508.md`,
  `rewrite-h2-instructions-20261218-002524.md`, `rewrite-calls-20261218-004932.md`): a `no_file` rule not asked
  costs nothing (no_file rules alone and a cached file +12 instructions, 1.000; Magento's file found −41, 0.984),
  a file a script makes costs the lookup that found nothing (one `openat`, about 1 us, 1.084), a site without rules
  4,572 to 4,564 instructions and the HTTP/2 rows 10 to 13 fewer. Rule learned there: the tail of `route` made a
  call of its own (`Dispatcher::enter`) moved the hot code, the HTTP/2 rows 1.10 to 1.14 and 7 % more cycles on
  the one-stream h2c row with 13 instructions more; it is `[[gnu::always_inline]]` and the hop's branches
  `[[unlikely]]`. A new function on `route`'s path is counted under h2load before it counts as free.
  The applications (step 5, 2026-12-18): section 10's rules against the real application at a named
  release, through the control plane alone, each test starting its own server as root in a devbox:
  `tests/dokuwiki-install.sh` (`agensio-devbox:php`), `tests/wordpress-multisite.sh`,
  `tests/prestashop-install.sh` and `tests/magento-install.sh` (`agensio-devbox:apps`,
  `bench/docker/Dockerfile.devbox-apps`: the PHP image plus MariaDB, Composer and the shops'
  extensions; the tests start MariaDB themselves); not run by the integration suite (downloads of up to
  1 GB, Magento ten minutes). Their recipes are in `docs/examples/php.md`. PrestaShop's front
  controllers are `no_file` prefix rules (`rules.front_controller` must be an entry point), Magento's
  `/media/` reaches `get.php` by a third, and a network below `/network/` needs a root additions
  location for its front controller.
- **Automatic certificates** (H3, `src/services/acme.*`, `services/json.hpp`): `tls = "auto"`
  plus `[server] acme = { email }`; ACME v2 with HTTP-01 against any RFC 8555 CA, JWS ES256
  and CSRs through OpenSSL. Placeholder certificate at start, order at once, challenge
  answered by the dispatcher before routing, new certificate swapped in through
  `Server::reload`, hourly renewal check on worker 0 (renew at a third of the lifetime
  left; after a failed order an hour, doubled each time up to a day, or the CA's `Retry-After`,
  `acme::retry_delay`, alpha.167, Let's Encrypt's integration guide; `renew_now` and changed names wait for
  nothing; a `badNonce` tried five times at once, RFC 8555 6.5), the network work blocking on the manager's
  own thread, which `Server::stop()` joins on worker 0: every wait of an order looks at the manager's stop flag
  (`timed_io::run`'s `stop`, `Session::pause`, alpha.168: before, a stop took up to a minute a due site). `poll`
  follows `Retry-After` for an order (RFC 8555 7.4; five minutes in all, a twelfth of `retry_unit`, a minute until
  alpha.170; past them through `asked` to the next order) and at most ten seconds of it for a validation (7.5.1; a
  minute in all). `tests/acme-retry.sh` (its own refusing CA, `tests/acme-ca.py`, no docker; run by the integration suite, as is
  `tests/acme-wait.sh`, the same CA taking its time) and `AGENSIO_ACME_RETRY_SECONDS` for it. `tests/acme.sh` runs 17
  checks against Pebble (`bench/acme/docker-compose.yml`, `docker compose` needed).
- **Control socket** (F0/F1, `src/control/`): `[control]` enables a unix socket served by
  `Http1Connection<local socket>` on worker 0 through a synthetic site of kind `control`;
  peer credentials and groups decide the role at accept (`peer.hpp`, `roles.hpp`, root and
  `server.user` admin, agensio's own process refused, alpha.176; `admins`/`operators`/`viewers` groups), refusals and mutations go
  to the audit log, a command is chosen by its own request's path, kept before its body is read
  (alpha.151, the memory-safety review's N2: `ws.path` is the worker's scratch, another request's by
  the time a body that came after its head has been read), `agensio ctl status` and the future MCP bridge use `control/client.*`.
  `tests/control.sh` runs the role matrix as root in the devbox. Read commands (F2,
  `control/commands.*`): `sites`, `site NAME`, `validate`, `logs` (three log formats parsed
  by hand in `control/loglines.*`, fuzzed, files read backwards with caps), `health` (findings with a fix each); all GET,
  viewer role, pure functions over the Config so the unit tests cover them. Mutations
  (F3, `control/sites.*`): POST with `confirm`, audited; `site-create` answers a decision
  form (422) and root prerequisites as commands (409, `waiting`), writes managed
  `sites.d/<domain>.toml` files (spec JSON on line 1), validates through `reload` and
  undoes a refused change (an update's dry run loads the file as the reload would, root additions
  with it, `control::load_refusal` over `load_config`'s `FileText`, and answers `load_refused`; alpha.161); also update/disable/enable/delete, `reload`, `cert-renew`.
  Provisioning helper (F8, `services/provision.*`): a root child forked before the
  privilege drop, socketpair only, five re-validated operations (account, site layout
  with an `O_NOFOLLOW` walk, log ownership, pools + php-fpm reload, rate-limited restart),
  execve by absolute path without a shell; one request at a time over the socketpair, each with an
  id the helper echoes, an interrupted call made again and a reply out of step closing the channel
  (`provision::exchange`, alpha.152, the memory-safety review's N4: before, a signal during the wait
  left the reply in the socket and every later request read the one before's); `site-create` applies a problem's `fix`
  through it and reports `done`; `[control] provision = false` hands commands back
  instead. Its threat analysis is in `docs/security-control-plane.md`; every change to it
  updates that section. `tests/provision.sh` runs it as root in the devbox.
  `agensio mcp` (F5, `control/mcp.*`): stdio JSON-RPC MCP server, 51 tools with
  annotations gated by the caller's role, prompts, meant to be spawned over SSH by the
  agent host (`docs/mcp.md`). `agensio ctl` (F6) is the same client for shells. A tool's answer stays
  under 50,000 characters, above which Claude Code puts it into a file the agent then searches: hence
  `config_reference` gives the keys' names first and rows by `key` or `table`
  (`bench/results/mcp-questions-20261224.md`).
- **Approvals** (alpha.120, design `docs/design-site-operations.md` 27, `docs/approvals.md`): a
  change that can run code, move a secret or data off the host, grant access or destroy beyond undo
  waits for a person's code from an authenticator app (TOTP, `services/totp.*`). The gate at the top
  of `ControlHandler::mutate` (`control::approval_reasons`) stores such a request (`queue_for_approval`,
  a task dry-run first so a failing change is never stored; `control/approvals.*`: `ApprovalStore`, 32
  waiting, ten minutes, memory only) and answers 202 `pending`, comparing a `site_update` with the managed file `control::managed_file` finds, the update's own lookup (alpha.176,
  M11 of the findings page: a second lookup missed a site set aside); `POST /v1/approvals {code, ids?}` checks
  the code (the root helper's `approval_check` against `<config dir>/approvers/NAME.totp`, root `0600`
  in a root `0700` directory, `services/approvers.*`; without the helper the server's own files) and
  `run_approved` replays each stored request through `mutate` with `approving_` set around that call
  only. Approvers only through `agensio approver-add` (local, root's), never the control plane; `ctl
  approve` shows the server's escaped previews and asks the code on `/dev/tty`; a gated `ctl` command
  at a terminal asks at once; MCP `approvals_list`, `approvals_ask` (elicitation); no tool takes a
  code. Health `approvals_not_set_up`, `approver_file_unsafe`, `approvals_without_helper`,
  `approval_code_failures`, `approvals_forgeable`. Step 1 gates `pip_install` (security rows 32,
  50 to 52); step 2 the site's files; step 3 (2026-11-02, row 56) the rest of design 27.2: installs,
  copies, the environment (a reveal's values handed out once by id), password users (a generated
  password once by id), the trash's deletes, and a `site_update` judged against the managed spec
  (`ApprovalContext`: `app`/`root`/`served_dir`/entry points/front controller changed, `upstream`
  changed, a redirect or `canonical` to a host not the site's own (`own_host`: its domain, `www.` or not, names below
  it; an alias is not since alpha.167), an alias outside that domain on a site that redirects to a host, whichever
  comes last (alpha.167), a protection removed or widened, since alpha.165 a pattern
  taken out of `rules.refuse` that nothing left covers, `refusals_removed`, or more endings in
  `rules.only_endings`, `endings_widened`, since alpha.166 any change of rules `check_rules` does not read,
  another version's; a copy of the same application's preset is free) or a `site_create`
  whose root runs files, whose upstream is off the host or with a redirect or `canonical` elsewhere; the suites
  approve through `tests/approve-lib.sh` (`gated`, `cpost`) and `tests/approve-code.py`.
- **The site's files** (F12, alpha.120, `services/files.*`, `services/history.*`, design section 3
  and 27.6, `docs/configuration.md` 15): `site_files_list`, `site_file_read`, `site_file_write`,
  `site_file_edit`, `site_dir_create`, `site_path_move`, `site_path_delete`, `site_file_history`,
  `site_file_restore` (ctl `site-files`, `site-file-read`, ...): one operation per call, as the site's
  account (the helper's `file_op`, else the server's own account), below the site's tree through the
  install's `O_NOFOLLOW` walk, at most 180 KB a call; every change and a secret's read wait for
  approval, previewed from a dry run (diff, `path_check`'s verdict) and bound to the file's sha256;
  the history (`<sites_root>/.history`, `[control] file_history`) keeps what a change replaced by hard
  link and what it removed by rename, pruned only after the change succeeded. Security rows 53 to 55.
- **Site tasks** (F13, `src/services/tasks.*`, design `docs/design-site-operations.md`
  section 4): `agensio ctl site-task NAME TASK [--param k=v]` and MCP `site_task` run one
  named task of the site's preset as the site's account in its directory: a row with a
  fixed argv and typed parameters (`app = "rails"`: `gem_install_rails`, `rails_new`,
  `bundle_install`, `db_prepare`, `db_migrate`, `assets_precompile`), never a command
  line; the interpreter only from `[control] runtimes` (root-owned, checked before every
  run), the environment built (the account's gems isolated: `GEM_PATH = GEM_HOME`), a
  task's `needs` checked before it runs and its `produces` after, umask 027, `RLIMIT_NPROC`, a timeout that kills the
  process group, output head and tail, one task per site, the credential sweep and the
  validation afterwards, the exact argv in the audit log. Through the helper's `task_run`
  (the site, the runtimes and the limits from the configuration on disk, so the task keys
  apply on reload; the account's home created), else as the server's own account. The
  site's environment (2026-09-27, `src/services/appenv.*`): `<config dir>/env/<site>.env`
  for `rails` and `proxy` sites, root's 0600 in a root 0700 directory, systemd
  `EnvironmentFile` syntax, written and read by the helper (`env_write`, `env_read`),
  admin-only both ways and audited by name (`site-env`, `site-env-set`, MCP `site_env`,
  `site_env_set`), a read answering names, lengths and keyed fingerprints and a value only
  for the names in `reveal` (audited as REVEALED); a lax directory or file is tightened or
  refused with the root line, health `site_env_unsafe`; tasks get it after agensio's variables, names that choose a program
  refused; `site-install` of a Rails archive without credentials generates
  `SECRET_KEY_BASE` into it; `docs/examples/puma.service` loads it. Security page row 28.
  Template rows (2026-09-27, Redmine report): a row with `writes` and fixed `content` and no
  program (`database_config`: `config/database.yml` reading `DATABASE_URL`; `gemfile_local`),
  written as the site's account only when missing; `app = "redmine"` is built on `rails`
  (its rows but the new-application ones, plus `gemfile_local`, `load_default_data`,
  `plugins_migrate`; `site-install --version`); `agensio ctl site-unit NAME` / MCP
  `site_service_unit` renders the Puma unit from the site and `[control] runtimes` for root
  (`control::service_unit`, F14's renderer in read-only form). `tests/redmine-install.sh`
  installs Redmine 7.0.1 through the control plane. Security page row 29. The service in
  sight (alpha.34, design section 15): `site-service` / MCP `site_service_status` (viewer)
  and `site-service-logs` / `site_service_logs` (admin, audited) read the site's
  `agensio-app-USER.service` through the helper (`app_status`, `app_logs`: `systemctl show`
  and `journalctl -u` with fixed arguments, the unit derived from the account on disk),
  health's `app_check` gives `site_service_missing` / `_down` / `_failed`; starting and
  restarting stays root's, the answers carry the line. Task answers are a summary plus the
  last 4 KB (success) or first 4 KB and last 12 KB (failure) of up to 1 MB kept per site,
  the rest through `site-task-output` / `site_task_output` (admin). Security page row 30.
  Django and Wagtail (2026-09-28, design section 16, `docs/configuration.md` 4e): `app =
  "django"` and `"wagtail"` (built on it, as redmine on rails) with the site field
  `project` (the Python package, required, `check_project_name`); `/static/` and `/media/`
  served from the project directory (media with nosniff and a script-blocking CSP, Wagtail's
  `/media/documents/` refused; `/static/` a year and immutable only for a name with Django's
  content hash, a pattern rule of the preset's, `'^/static/.+\.[0-9a-f]{12}\.[^./]+$'` with `match =
  "regex"` (`kDjangoHashed`; the location keys `hashed_names` and `add_headers_hashed` from 2026-12-19
  to alpha.161), else five minutes), the rest
  to Gunicorn; a field the site adds is a rule, never a location, so nothing it writes for one
  replaces the preset's `/` (before alpha.36 a managed file's HSTS `/` location did); a virtualenv per site,
  `<state_dir>/<account>/venvs/<site>`, made by `venv_create` with root's python3; one
  `pip_install` for any packages (requirement specifiers only, after `--`) that the user
  confirms in person (`Row::user_confirm`: the MCP bridge's `ask_user` opens an elicitation
  dialog, else hands back the `agensio ctl` command; the control API refuses without
  `user_confirmed`; security row 32) and one `startproject` per preset; every
  other row running that same python3 under the virtualenv's name (`Row::argv0`,
  `Plan::exec`: Python finds the virtualenv from argv[0], the program executed stays root's);
  `django_settings` writes the fixed `agensio_settings.py` (the project's settings plus what
  agensio sets in `AGENSIO_*`: host names from `app_context`, the served paths; the secret
  from `DJANGO_SECRET_KEY`); `createsuperuser` takes the password from the site's
  environment and the Gunicorn unit (`ExecStart=@`) unsets it. `venv_support` refuses
  `venv_create` without ensurepip (Debian's python3-venv). Security page rows 27 to 29, 31, 32.
  Node (2026-09-28, design section 17, `docs/configuration.md` 4f): `app = "node"`, every
  request to the application, the project's manifests, `node_modules/` and databases refused
  at the edge (`kNodeRefused`, `kNodeRefusedEndings`); `npm_ci` and `npm_run` (a script of
  package.json by name) from `runtimes.node` with npm's cache and config in the account's
  home; the site field `entry` (`check_entry`, guessed by `install::guess_node_entry`), the
  unit running root's node on it with `HOST`/`HOSTNAME`/`PORT` from the upstream, which
  `appenv::check_change_for_app` keeps out of a Node site's environment (`set_by_unit`; one already in
  the file is health's `site_env_overrides_unit`, alpha.165);
  `install::node_range_matches` reads `engines.node`. Security page row 33.
  `tests/kuma-install.sh` (the `agensio-devbox:node` image, real Kuma 2.5.5).
  `app = "rails"` is the proxy preset plus its tasks and credential
  files; Puma is started by the unit `site-unit` renders until F14. `tests/tasks.sh`
  (root devbox, fake interpreters, a fake Python 3.13), `tests/rails.sh` (real Ruby and
  rubygems.org, the whole workflow), `tests/wagtail-install.sh` (the `agensio-devbox:python`
  image, real pip, Wagtail and Gunicorn behind agensio over TLS). Rule for every change here:
  the security page rows 26 to 33 and the MCP texts move with it.
- **The trash** (F12b, 2026-09-30, design section 18, `docs/configuration.md` 15): `site-delete
  NAME --files` / MCP `site_delete` with `files: true` moves the site's tree below
  `sites_root`, the account's state directory (the site's virtualenv alone when another
  site shares the account), its access log with rotations and its environment file into
  `<sites_root>/.trash/<domain>-<stamp>/` (root's, 0700) by rename, the site file's text into
  the manifest; the helper's `site_trash`, `site_restore`, `trash_list`, `trash_delete`,
  `trash_expire` (`provision.cpp`: `tree::remove` in `services/tree.*`, `openat`/`O_NOFOLLOW` at any depth with at most 64 directories open, `open_private_dir`,
  `valid_trash_entry`, `site_tree`); refused while the unit is active; restore only into an
  empty place with the account at the files' uid; the account is never removed;
  `[control] trash_keep` (60 days) with worker 0's hourly `arm_trash_expiry`;
  `LogRegistry::unmark_all` so a deleted site's log is not recreated on reload. Security
  page row 34, `tests/trash.sh` (root devbox).
- **Application rules** (2026-10-01, the Kanboard proposal, design section 19,
  `docs/configuration.md` 15): a managed PHP or static site carries `rules` (`entry_points`,
  `cache` directories with a `max_age`, `front_controller`, and `refuse`, below; `private` paths until
  alpha.165, `refuse`'s job now), one bounded object `control::check_rules` validates against the preset
  (entry points and the front controller on PHP presets only, the controller one of the entry points, a
  cache on PHP and static sites, no entry point a refused path covers, counts and
  path syntax bounded, `/` refused) and `render_site` turns into what the loader already reads, marked
  `# rules:`: an exact location per entry point, a `.php` suffix location with `handler = "deny"` for
  every other script, and for a cached directory a `[[site.response_headers]]` rule
  (`cache_header_rules`, alpha.161; a Cache-Control rule of the site's at the same directory refused) with a
  location of files whose missing ones are 404, never the front controller's page under that lifetime
  (`RuleLocation::Kind::cached`, not at or below a location of the preset's or of `only_endings`; alpha.165
  had dropped it, the test VPS's F2); a `.php` there runs where the site runs every one. Refusals are
  `refuse`'s alone since alpha.165 (`docs/design-refusals.md` step 4): `final` and `deny_suffixes` are
  unknown keys, `handler = "deny"` is a suffix location's, and an exact or prefix one, or a prefix but
  `/` whose only `try_files` step is `"=404"`, is refused at load with the pattern to write
  (`refuse_line`). A rule only ever
  narrows the site and the request path is unchanged; kept rules are re-checked on every
  later change, so an `app` they no longer fit is refused until `rules: {}`. The php preset
  refuses `.sqlite`, `.sqlite3`, `.db` (`kSourceBackups`, so every PHP preset) and
  `/web.config`. `install::htaccess_denies_all` reads an archive's `.htaccess` files once,
  at install, for whole-directory denials outside `<Files>` blocks (`<IfVersion>` and
  `<IfModule>` transparent); `facts.htaccess_denied` and a next step suggest the
  `refuse` patterns, never applied by the server, never read when serving. `agensio ctl site-update
  --refuse / --entry-point / --cache PATH=SECONDS / --front-controller / --no-rules`, MCP
  `site_update` `rules`, `site_show` shows them. `tests/kanboard-install.sh` (the
  `agensio-devbox:php` image: agensio-devbox plus php8.4-sqlite3, mbstring, gd, xml, zip,
  curl) installs Kanboard 1.2.54 through the control plane. Security page row 35.
  Since step 5 (alpha.165, `docs/design-refusals.md` 10 and 10.1) also `script_dirs` (a `.php` suffix
  location with `scripts_only_directly_in` each) and `only_endings` (a static location with
  `allow_suffixes`), `front_controller` any script the site runs, and **a site's own copy of a preset**:
  the request field `from_preset` (wordpress, laravel, drupal, grav; ctl `--from-preset`; never beside
  `app` or `rules`) has `control/preset_copy.*` write the preset (`preset_patterns`, `preset_rules`) into
  the site's rules on `app = "php"`, the site's own staying; `SiteSpec::copied_from` keeps the preset, the
  version and the copied patterns, so a second copy adds only what the preset refuses since, and health
  says `preset_copy_behind`; the preset is copied as it is and nothing is repaired: `site_update` with
  `from_preset` and no `confirm` (ctl: without `--yes`) is a dry run with a plain-words `summary` of whether
  the site keeps working and what to look at later (`copy_summary`, alpha.167, `docs/design-refusals.md`
  10.1 item 9). What agensio knows about the files (credentials, requirements, admin paths,
  jails, the source) asks `application(site)`, the copied preset or `app`; routing never does. ctl
  `--refuse-remove` takes one pattern out and keeps the others.
- **Root additions** (2026-10-02, design section 20, `docs/configuration.md` 15): a root-owned
  `sites.d/<domain>.root.toml` (top-level `site = "<domain>"`, then `[[location]]` tables with
  any location key) extends a managed site with what no field covers, the ISPConfig
  "directives" idea placed with root: the loader sorts include files by content, merges the
  additions into the site before its preset as hand-written locations (`origin = "root:<file>"`,
  `SiteConfig::root_additions`), refuses a symlink, a file not owned by the main
  configuration's owner or writable by group or others, and keeps an orphan (site disabled
  or deleted) as `Config::orphan_additions` with a warning at `-t`, in the error log and in
  health (`root_additions_orphan`); `site_show` names the file before it exists; the trash
  moves it with the site (piece `root`); the MCP texts send the agent there, never to the
  managed file. Security page row 36. Layers 2 and 3 of that discussion (root-curated
  snippets, typed `headers` and `redirects`) are not built.
- **Host protection** (2026-10-02, hardening item 6 below): `login_paths` on a site and
  `[control] host_protection`; `control/protection.*` renders the nftables table and the
  fail2ban jails for the host and reads the helper's `host_protection` probe; the shipped
  copies live in `packaging/firewall/`, `packaging/fail2ban/` and `packaging/agensio-firewall.service`.
- **Access by client address** (2026-10-07, `src/core/access.hpp`, `docs/configuration.md` 19,
  design section 22): `[[site.access]]` (`path`, `match`, `allow`, `mode`) and root's named sets
  `[addresses]` (`@office`); `Dispatcher::admit` runs after the site is found and before
  `Router::location`, and on `try_files` fallback targets, so no location (a `.php` suffix, a
  proxy) steps around a rule; prefix rules cover whole segments in any capitalisation, the
  longest rule decides, `"any"` reopens a subtree, the other readings of a path (a `;` segment
  parameter, a second decoding, the path after a script) are judged when the path holds those
  characters; an exact rule also covers the script a request runs with path info (`access::script_of`,
  the split shared with the handlers in `core/script_split.hpp`, gated by `SiteConfig::exact_rules`;
  alpha.59, the alpha.58 report), never a proxied path. Allow lists only; 403 with `Cache-Control: no-store` naming the address tested; one
  `warn` line a second per worker, held refusals counted and written by the flush tick
  (`WorkerState::access_log`, `Dispatcher::access_log_tick`); `mode = "report"` names each rule
  and client once a minute with a limiter of its own. The address:
  `ConnectionInfo::client_ip` behind `trusted_proxies` (both the server's list and a site's own, which narrows it: alpha.73, `apply_site_trust` in `Dispatcher::route` treats a peer the site does not name as the client itself; the lists take `[addresses]` sets), else the connection's `PeerSource`
  (HTTP/1 has it from `accept(2)` itself since alpha.58, `Acceptor::peer`, `set_peer_endpoint`: no `getpeername`, and an address even after the client reset; before, it asked the socket when first needed, and a client that reset mid-response was logged as `-`). WordPress keeps `/wp-admin/admin-ajax.php` and the login page's
  `/wp-admin/css`, `js`, `images` (shields: nothing runs there) and `load-styles.php`, `load-scripts.php` (the
  login page's concatenation, exact; `kWordPressOpenings` in `config.cpp`, shared with `[[site.auth]]`) open
  under a `/wp-admin` rule. `SiteConfig::access_first` (a bit per first byte after `/`) makes an
  uncovered path one bit test. Managed: `rules.restricted`, `ctl --restrict`, `access-check` /
  MCP `access_check`; `rules.admin` (WordPress, Drupal: `preset_admin_paths`, `login`,
  Drupal's `languages`; admins open unless the user asks, design section 23); `access_notices` feeds `-t`, the error log and health. Gate: `bench/ab.sh
  <ref> -A`. Security page row 38.
- **Refused paths** (2026-10-08, `src/core/refuse.hpp`, `docs/configuration.md` 6b, design section
  24): `refuse = [...]` on a site (`rules.refuse` on a managed one, any app), gitignore-style
  patterns (`/vendor/`, `*.yaml`, `/ext/*/Resources/Private/`, `/a/**/*.ts`) answered 404 with no
  order and no exception, checked in `Dispatcher::route` before the access rules, on every hop
  (`serve_static`) and on a directory's index (`index_lookup`); case and trailing dots ignored,
  the other readings of `access::other_readings` judged; `*` and one `**` only, 128 patterns of the
  site's own and with its preset's 255 in all (`kMaxPatterns`, `kMaxInAll`, alpha.165; 64 before);
  whose a pattern is stays with it (`RefusePattern::preset`: `--explain`'s comments, `site_show`'s
  `refuse_preset`, `path_check`'s `refused_from`); an ending (`*.sql`, `*~`) names files, so it is not
  asked of what follows a script that runs (`past_script` in `core/refuse.cpp` over
  `access::script_run`: `/pluginfile.php/5/dump.sql` reaches the script, RFC
  3875 4.1.5), every other pattern is;
  `check_refuse_conflicts` refuses patterns that would refuse every index name of the site (one refused name
  is passed over, as each request does; alpha.167), a `try_files` target or an exact location that runs
  something. Name patterns are bucketed by their last
  byte, anchored ones grouped by their first segment (`RefuseSet`): TYPO3's 48 cost 2 to 92 ns.
  `path_check` (`control::path_check`, `ctl path-check`, MCP `path_check`) describes what a site
  does with one GET for a path and why, in the worker's order. The agent's way for an
  application without a preset: its official server configuration translated into `rules`,
  checked with `path_check` before and after (MCP instructions). Gate: `bench/ab.sh <ref> -A`
  (row `refuse`). Security page row 39.
- **Passwords** (2026-10-08, `src/core/auth.*`, `docs/configuration.md` 19b, design section 25,
  `reports/Web server basic authentication.md`): `[[site.auth]]` (`path`, `match`, `users`, `realm`,
  `skip_for`, `open`, `plain_http`, `credentials`), matched like the access rules
  (`access::auth_rule_for`, `SiteConfig::auth_first`) and checked in `Dispatcher::route` after
  `refuse` and the access rules, on every hop and on a directory's index. User files
  (`AuthUserFile`, one load per file, a unique `id`): htpasswd lines plus `expires=` and `note=`,
  strong hashes only through libxcrypt (`crypt_rn`), root's and `640`. A login is verified on
  `auth::Verifier` (a small thread pool, results posted to the worker; the connection waits on
  a location of kind `auth` and routes again; its continuation goes over whole, alpha.175: a copy kept on the
  pool's thread could be the connection's last owner), remembered per worker in `auth::Cache` (HMAC of
  the user, the stored hash and the password; successes only; five minutes) and per connection
  in `AuthMemo` (the last verified header). No prompt over plain HTTP from another host (403)
  unless `plain_http = "allow"`; no protected answer a shared cache may keep (`core/private_cache.hpp`: `Cache-Control: private`, the application's `public`, `s-maxage`, `proxy-revalidate` and the CDN fields dropped, on static, PHP, CGI and proxied answers alike);
  `REMOTE_USER` to PHP, `$remote_user` in `proxy.request_headers` to a proxied application (the rule's own key
  `forward_user` is gone since alpha.176: it dropped a visitor's copy of the field only where the rule asked;
  `tests/verified-user.py`); `auth failed: client ...` lines. `agensio passwd`. Built only with
  libxcrypt and OpenSSL (`AGENSIO_HAS_AUTH`). Gate: `bench/ab.sh <ref> -A` (row `auth`);
  `tests/auth.sh`. fail2ban: `agensio-auth` counts the `auth failed` lines of the error log
  (`control/protection.cpp`, health `fail2ban_auth_challenges` while an older build's 401-counting
  filter is installed, `fail2ban_auth_unseen`). A managed site's users (`services/authusers.*`):
  `<config dir>/auth/<site>.users`, root's, the server's group, `0640`, written by the helper's
  `auth_users_write`; `agensio ctl site-auth-user-set` / `-delete` / `site-auth-users`, MCP
  `site_auth_user_set`, `site_auth_user_delete`, `site_auth_users` (admin, audited by name); a
  password never reaches the server (`--generate` answers one once, `--prompt` sends a hash, the
  bridge drops an agent's hash). `rules.auth` on managed sites (`check_rules`, `render_site`: `[[site.auth]]`
  with `users = "../auth/<site>.users"`), refused until the site has a user and on `site_create`;
  the trash moves the users file; `path_check` and `site_show` name the rules; health
  `auth_findings` (`auth_users_unloadable` through the loader's own checks, `auth_users_problem`,
  `auth_no_valid_user`, `auth_users_expired`, `auth_users_orphan`; `auth_plain_http` and
  `auth_users_mixed_methods` are access notices, so `-t` and the error log say them too, with
  listeners judged by `loopback_listen`). The whole
  feature: `docs/auth.md`. Security page row 40.
- **Application install** (F9, `src/services/archive.*`, `fetch.*`, `install.*`):
  `agensio ctl site-install NAME [--url | --file | --version]` fills a site's empty
  directory as the site's account from an https archive, an upload (`agensio ctl upload`)
  or the preset's official source; own extractor (tar, tar.gz, zip; every hostile entry
  refused, fuzzed; a pax record's length is digits only and ends inside its header, alpha.152, the
  memory-safety review's N7: read with `strtoul`, a signed one sent the reader back to a record it
  had read, for ever), private-address fence on downloads, sha256, modes from the target.
  `--path SUB --create-path` puts a plugin or theme into its own new directory; `agensio
  ctl site-copy NAME --from SUB --to SUB` (F9b) copies one of the site's files to another
  path of the same site (drop-ins such as WordPress's `db.php`), never across sites.
  Through the helper's `app_install` / `file_copy` when started as root, else on a server
  thread as its own account. `[control] install`, `install_private`, `install_ca`,
  `upload_max`; `tests/install.sh` (root devbox). Rule for every change here: the
  security page rows 19-23 and the MCP texts move with it.
- **HTTP/2** (G0, 2026-09-23, `src/http2/`, design `docs/design-http2.md`): our own protocol
  layer, no library at run time (nghttp2 only in the test bed: h2load, `nghttp`, the
  HPACK oracle). `frame.hpp` (framing, control-frame builders), `hpack.*` (decoder with
  the dynamic table and a Huffman automaton generated from the RFC text by
  `tools/gen-hpack-tables.py`; static-only encoder, so encodings are state-independent
  and prebuilt: `CacheEntry::h2_block`, `ErrorPage::h2_headers`, the worker's server+date
  pair per second; since 2026-09-24 the entry's block is the tail of literals and
  `hpack::Encoder`, one per connection, sends `server`, `date`, `content-type` and what
  a text block repeats through a 1 KB dynamic table that shares `DynamicTable` with the
  decoder, design 6.2.1), `stream.hpp` (pooled per-stream state, the body source; the pool holds as many as
  the client may have open, emptied by the idle shed; a release never deletes an object and the shed
  waits for a password verification in flight, alpha.151: a late continuation tells by the object's
  generation that its stream has gone, so the object must still be there; HTTP/3 keeps every object
  for the connection's life), `writer.hpp` (write cycles, one
  buffer each since 2026-09-24: control frames, every stream's head and frame headers
  and payloads up to 2 KB appended, larger payloads on plain sockets and pre-framed file
  blocks on TLS as scatter entries between the buffer's runs, a quantum per ready stream
  within its windows, so a read's answers are one send; StreamBody pulls one chunk
  at a time a stream, every answering stream's read out however many a connection has (alpha.151,
  `docs/design-streamed-reads.md`: before, eight reads a connection, `kPullBudget`, the ninth quiet answer, an
  event stream, served nothing and reset after idle_timeout as if its client had taken nothing; the list the
  others waited in held the review's M21 and two more defects, gone with it; the count never bounded the
  chunks, a read that found bytes gave its place back at once); the clock read once per socket event), `connection.hpp` (frames, streams, request assembly with the field rules
  of `core/fields.hpp` (the pseudo-headers' values and `host` by the HTTP/1 parser's own rules for a request
  line and a Host field, byte for byte, held equal by the unit test: alpha.146, before which they were stored
  unchecked and a line break in a query or in `:authority` reached a proxied origin; every other value by its
  rule for a value, no control character but a tab, alpha.147, before which only NUL, CR and LF were refused;
  `tests/pseudo-header-bytes.py`),
  receive windows sized to the body limit, timeouts (the idle close reads
  `last_progress_`, moved by a completed frame, the preface or a write, never by a byte that
  completes nothing, and the header-block deadline holds with no stream open; alpha.116, audit
  2.3; a write in flight with none completed for four idle timeouts closes the connection whatever
  the client sends, counted by the timer against `Writer::writes()`, alpha.116, audit section 5
  item 12), the glitch and reset budgets, GOAWAY). Selection is a hand-over from `Http1Connection`: after the
  handshake when ALPN chose h2, or on the parser's 505 branch when a plain listener with
  `h2c` in `[server] protocols` saw the preface; the accept path and the HTTP/1 request
  path are unchanged (A/B gate). `http2.max_concurrent_streams` is the one HTTP/2 key;
  everything else derives from the existing limits (docs/configuration.md 16). Every
  GOAWAY and RST_STREAM sent is an info log line. Tests: RFC 7541 vectors, `fuzz_hpack`,
  `fuzz_h2_conn` (the connection itself over a socket pair, the fuzz-build hook `fuzz_age`
  for time; its release code byte-identical),
  h2spec on both listeners and an h2-library client in `tests/integration.sh`,
  `bench/h2/run.sh` against nginx and Caddy. Rule for every change here: the threat table
  of the design document and the MCP texts move with it; the h1 rows of the A/B stay flat. A stop tells
  every connection with a GOAWAY (`Worker::goodbyes`, alpha.174, RFC 9113 6.8), as HTTP/3's does.
- **HTTP/3** (phase I, 2026-09-24, `src/quic/` and `src/http3/`, design `docs/design-http3.md`,
  the RFCs in `docs/rfc/`): our own QUIC transport (RFC 9000, 9001, 9002) with OpenSSL 3.5's
  QUIC TLS API for the handshake and its EVP ciphers for the packets, no QUIC library.
  `quic/udp.hpp` is the worker's UDP endpoint: one socket per h3 listener read with
  `recvmmsg` after `async_wait` with GRO on (Asio's own receive cannot see the GRO segment
  size, measured in `bench/udp/`), the datagrams handed to their connections by destination
  id (the table's key is an id's first eight bytes, ours are eight and a client's original one may be
  twenty: an entry is never replaced and a long-header packet whose id shares a key with another
  connection's is dropped, alpha.151, the review's M1), every connection's answers of a wake-up sent with one `sendmmsg`, consecutive
  datagrams to a peer folded into GSO messages (at most 65,507 bytes a message, the kernel's limit for
  the whole before it splits it, and the MTU probe in one of its own: until alpha.143 a message of
  65,508 to 65,535 bytes was refused and lost whole, which stalled 512 KB answers on loopback); the
  worker's one deadline heap and timer.
  `quic/connection.hpp` is the connection, templated over the application: packets in,
  the frames of each space, the handshake through `quic/tls.*` (a level's CRYPTO data waiting for
  TLS at most 24 KB, `TlsSession::kLevelBudget`, CRYPTO_BUFFER_EXCEEDED past it: alpha.152, the
  review's M7, before which data past a ClientHello or after the handshake, which TLS never reads,
  was kept whatever its size; data that extends a level TLS has left, or waits there out of order
  when TLS moves on, is PROTOCOL_VIOLATION, RFC 9001 4.1.3, alpha.152, `TlsSession::read_level`;
  bytes in order behind the message that changes the keys OpenSSL refuses itself, 0x10a),
  acknowledgements and
  losses (`quic/recovery.hpp`, RFC 9002 with NewReno; the sent-packet ring, indexed by packet number,
  reuses an ACK-only packet's slot and stops at 32,768 records, a peer that leaves a packet
  unacknowledged past them closed with PROTOCOL_VIOLATION at its next packet, RFC 9000 13.2.1:
  alpha.152, M8, before which it grew with every ACK sent to a peer that acknowledged nothing), streams and credit
  (`quic/stream.hpp`; what the application read leaves a stream's receive buffer once it is at least
  4 KB and no less than the unread part, `QuicStream::compact`: alpha.152, M9, before which only a
  buffer read empty gave anything back, and a client that kept a byte ahead of the rest had all it sent
  on the stream held), the packetiser that builds and seals packets into the batch, idle
  and close (`send_close`, RFC 9000 10.2.3: once the handshake is confirmed the CONNECTION_CLOSE
  goes in a 1-RTT packet; before, in one packet of every level the server has send keys for,
  Initial, Handshake and 1-RTT, coalesced, unpadded, within the three times of an unvalidated path,
  an application's close below 1-RTT as APPLICATION_ERROR without its reason: alpha.152, before
  which it went in one packet of the highest level, a 1-RTT packet as soon as the server had
  written its flight, so a client refused during its handshake could open nothing and waited for
  its own timeout). `http3/connection.hpp` is HTTP/3 over it: the control and QPACK streams,
  request streams through `http/request_assembly.hpp` (the one copy HTTP/2 uses too; a HEADERS frame
  over `max_header_size` is 431 with STOP_SENDING and nothing of it kept, alpha.152, M6, before which
  every later byte of the frame went into the field section) and
  `http/stream_pool.hpp`, the same dispatch as HTTP/2, answers as HEADERS and DATA frames
  with the body referenced (a cache entry, a file read through a 64 KB window, at most sixteen a
  connection and freed with the stream, alpha.143: `take_window`, `drop_window`; before, one per stream
  kept in the pool, 8 MB at 128 streams; a read that fails or a file that shrank resets the stream with
  H3_INTERNAL_ERROR and a warn line naming the byte, `on_stream_source_failed`, alpha.161, silent
  before) or, streamed (a `StreamBody`,
  alpha.142, design 7.3), read piece by piece into send blocks kept until acknowledged
  (`quic/send_blocks.hpp`; reads paced by the packets, 512 KB a stream and 1 MB a connection beyond each stream's
  first block, which is what a read waiting on a quiet source holds (alpha.151: before, the first blocks
  counted, sixty-four quiet answers held a connection's 64 and the next was not served), nothing sent
  while the source pauses (a PING until alpha.170), H3_REQUEST_CANCELLED and the error line when it
  fails, `reader_gone` on the client's cancel or close; before, reset with H3_INTERNAL_ERROR after the
  application ran), request bodies
  pulled from the QUIC stream's buffer so credit returns as the handler reads (a read outside a
  wake-up, after a write to the application had to wait, sends it at once, `read_body`: alpha.152,
  before which it waited for the client's next packet and an upload streamed to a slower application
  stopped until the connection ended idle); QPACK
  (`http3/qpack.*`; the static table generated from the RFC's text by `tools/gen-hpack-tables.py`
  and held byte for byte to RFC 9204's XML source by `test_static_tables_match_rfcs`, HPACK's to
  python-hpack's: until alpha.116 six QPACK values held a space from the text's line wrapping, so
  every form POST over HTTP/3 reached the application with a broken Content-Type): the decoder with its 4 KB dynamic table, the client's encoder stream
  and our decoder stream, sections waiting for inserts (16 at most), the rules-once marks
  shared with HPACK; since 2026-09-25 our answers go through the client's dynamic table
  too (`qpack::Encoder`, at most 1 KB: `server`, `date` and `content-type` one index byte
  each after the insert, the inserts enqueued ahead of the section, no entry a pending
  section references ever evicted, the peer's decoder stream read for its
  acknowledgements; curl announces no table and gets literals). Every HTTP/1 and HTTP/2
  answer of a TLS listener that speaks h3 carries `alt-svc: h3=":port"; ma=86400`
  (`http3.alt_svc = false` removes it; prebuilt per listener, a third head buffer inside
  the HTTP/1 writer's fast path and an HPACK memo, one index byte, over HTTP/2, never an
  extra field, which cost the ten-stream h2 row 9 %), and a reload that removes an h3 listener or its
  h3 sends GOAWAY and closes its connections with H3_NO_ERROR before closing its sockets (a stopped
  endpoint then drops its descriptor's number, `Endpoint::stop`, alpha.152, the memory-safety review's
  M14: the kernel gives that number to the next socket opened, and although nothing sends after a stop,
  a send through it would have left by another connection's socket; now the kernel refuses it),
  while a listener that gains h3 opens them before the switch (`Server::open_gained_h3`; one it cannot
  bind keeps that listener's h3 and alt-svc off, judged by `control::h3_bind_problem`: a privileged port
  after the privilege drop until a restart, `restart_needed` and health `h3_waits_for_restart`; any other
  cause, a port another process holds, until a reload binds it, the reload's `next_steps` and health
  `h3_not_bound`, never a restart, since a start that cannot bind serves no site, alpha.113; alpha.111:
  the bind thrown after the switch had ended the server; and never in the
  SO_REUSEPORT group of the sockets an earlier reload took away, which leave it before their workers close them,
  `Endpoint::leave_group`, alpha.174: the kernel fills the place of a socket that goes with the group's last one, the
  steering program goes by the place, and HTTP/3 stayed dead there when one was still open, in a busy worker or in a
  CGI child between its fork and its exec; `tests/h3-quick-reloads.py`, which holds the workers' threads; and
  SO_REUSEADDR only while the server opens sockets, `Endpoint::share_port`, alpha.174: on Linux it lets any account
  open the same UDP port). `"h3"` in `protocols` opens it on every TLS listener's port over UDP; with `reuse_port` every
  worker has its own socket and a classic BPF program on the group (no privilege) delivers
  each packet to the worker named by the first byte of its destination connection id, the
  worker that issued it, so a connection never changes worker; the kernel's hash is the
  fallback. The transport rows of the design's I1b (2026-09-24): `quic/stateless.hpp`
  answers without a connection (Retry with a token sealed under a per-hour key from the
  process secret, bound to the address, the original id and the time, `http3.retry` =
  auto past 512 handshakes in progress per worker, always, never; INVALID_TOKEN for a
  token that does not open; a stateless reset, smaller than the packet, at most 1,000 a
  second, its token HMAC of the id under the same secret, so any worker answers for any
  id); the connection issues four ids and replaces retired ones, follows and initiates
  key updates (the header-protection key never changes across them), validates a client's
  new address with PATH_CHALLENGE under the byte allowance of the amplification limit (rules, logs and applications
  go by it from there, never before: `Http3Connection::on_peer_moved`, alpha.176, `tests/h3-moved-client.py`) and
  falls back to the last validated address when no answer has come for three probe timeouts (RFC 9000 8.2.4, 9.3.2,
  alpha.176: before, never once the allowance was used up), or at once when a packet comes from there, which it asks
  for (`ask_left_path`, 9.3.3), probes the path once for 1,472-byte
  datagrams (1,452 over IPv6; again after an address change), and closes on the reset
  budget (`H3_EXCESSIVE_LOAD`) and the glitch budget; a handshake finishes within `idle_timeout`
  of the connection's creation or is closed, and only a packet that opens restarts the
  idle timer, or the first ack-eliciting one sent since (alpha.170), and the period is at least three probe
  timeouts, `QuicConnection::idle_timeout` (RFC 9000 10.1; while an application works on an answer the client keeps
  the connection open, never the server, which sends no PING for it: RFC 9114 5.1, the owner's decision of
  2026-12-25; we announce `idle_timeout` or 30 s, whichever is longer, `h3_limits`, because Chromium's first PING
  comes after 15 s, and keep a connection that long with a request open or none, alpha.171: alpha.170 closed one
  with none at `idle_timeout`, and a client drops what its program has not read yet, so `curl --limit-rate` lost
  the rest of its file; design 6.9; alpha.116, audit 2.4: one undecryptable packet every 14 s held a
  half-open handshake before). `tests/h3-attacks.py` (aioquic in
  the devbox image) drives thirteen rows of the design's threat table by hand; the
  integration suite runs it where aioquic is installed, and the sanitizer build runs
  it too. After that step (`ab-20260924-181813.md`, `h3-20260924-182224.md`): the h3
  rows of the A/B 3.8 us at one stream per connection, 0.90 at ten, 0.80 at sixty-four,
  21.7 to 22.0 for the 100 KB file at ten (4.4 / 1.05 / 0.88 / 24.7 in the first slice),
  h1 and h2 flat; one worker 1.08M req/s at 64 streams, 546k at 256 connections with
  ten (no stalled request), the 10 MB stream 2.40 ms (nginx 1.95), and the arena's
  `static-h3` 618 to 622k with twelve workers (541k before the datagram work), `baseline-h3`
  3.85 to 3.88M at 2.35 cores, load-bound. The one-stream row (54k req/s for agensio,
  57k for nginx at twice the CPU) is bound by h2load's own per-request work.
  Stability step (2026-09-25): the MTU search goes on upward by doubling to what the
  client announces (loopback carries 47 KB datagrams, a 1,500-byte path stops at 1,472;
  probes outside the congestion window); closed streams are a bitmap over the 64
  indices below the highest opened; GOAWAY then H3_NO_ERROR on every connection at
  shutdown; the lossy relay `tests/quic-lossy.py` in the integration suite; the attack
  suite at twenty-one rows (six of them raw frames through aioquic's packet builder, one
  a reload under an open connection); the
  fuzzers `fuzz_quic_packet`, `fuzz_transport_params`, `fuzz_qpack`; and the QUIC
  interop runner in `bench/quic-interop/` (`run.sh`, everything inside a
  Docker-in-Docker daemon with the bridge netfilter hook off; the `hq-interop` protocol
  and `SSLKEYLOGFILE` exist only in `-DAGENSIO_INTEROP=ON` builds): every supported case
  passes with quic-go and ngtcp2 (18 each; zerortt, ecn, v2 and connectionmigration
  exit 127 by choice), after it found three bugs in a day: no Version Negotiation for an
  unknown version, retransmitted requests refused as stale by the 64-index closed-stream
  window (1,024 now), and don't-fragment set for IPv4 sockets only (the MTU search went
  past a 1,500-byte link on fragments); probe packets carry the oldest unacknowledged
  data (RFC 9002 6.2.4) since the loss cases showed the PING probe costing two or three
  round trips per loss. A rule learned there:
  a background job of a test script has SIGINT ignored and a Python helper keeps it,
  so helpers are stopped with SIGTERM. Measured (`ab-20260925-013754.md`,
  `h3-20260925-014251.md`): h1 and h2 flat; on loopback the h3 rows at ten and
  sixty-four streams 0.83 and 0.76 of the commit before, the 100 KB file 0.53 (11.7 us,
  85k req/s; nginx 31.0 us), one worker 1.23M req/s at sixty-four streams and 1.09M at
  256 connections with ten, the 10 MB stream 1.44 ms per response against nginx's 1.95
  (the last row nginx held), 0.54 us per request under the arena load; the arena's rows
  on their 1,500-byte path unchanged. The encoder side of QPACK with `alt-svc`, GOAWAY
  on reload and `fuzz_quic_conn` (2026-09-25, `ab-20260925-085625.md` three rounds,
  `h3-20260925-085922.md`, `profile-altsvc.txt`): the h3 rows 1.00 / 0.99 / 0.99 / 0.98
  of alpha.22 with a third of the bytes on the wire (the first encoder searched the
  static table for the content-type row per answer, 3 % of the cycles, and sat at 1.02
  to 1.05), h1 and h2 flat, 0.55 us per request under the arena load, the 10 MB stream
  1.38 ms; the QUIC sockets' 4 MB buffers are capped by `net.core.rmem_max` (208 KB
  untuned, the startup line says so with the sysctl) and 256 connections opening at
  once on loopback lose Initials to it and connect one to three seconds later.
  Measured (`bench/httparena/profile-h3.sh`, the arena's h2load over QUIC, 64 connections
  with 64 streams): 1.22 to 1.25M req/s on one worker at 0.61 us of CPU per request,
  about 3,100 cycles at 3.19 instructions per cycle, twenty-one answers per datagram,
  the kernel 4.2 % and libcrypto 3.5 % of the cycles, against the devbox's nginx at
  2.32 us and 402 to 433k; in the arena's harness with twelve workers `baseline-h3` 3.86 to 3.89M req/s at 2.6 cores
  (the load generator is the limit; one worker 1.8M) and `static-h3` 541k at 8.3 cores (one
  worker 98 to 108k), 83 and 92 MiB; one worker each on this box
  (`bench/h3/run.sh`) the 1 KB file at 64 streams costs 0.90 us here, 3.27 on nginx,
  26.6 on Caddy, and the 10 MB stream is nginx's row (1.95 against 2.72 ms). The top
  item of the profile is the Huffman decoding of the request's literals (21 %), which
  QPACK's dynamic table (I1c) removes.
  Rules for every change here: read the RFC section in `docs/rfc/` first and cite it, keep
  the threat table of the design document and the MCP texts in step, the h1 and h2 rows
  of `bench/ab.sh <ref> -2` flat, and `bench/ab.sh <ref> -3` for the h3 rows, with
  `-r 3`: two rounds of the h3 rows swung 0.98 to 1.15 on one and the same code
  (2026-09-25), three rounds settle within 2 %. Loopback
  loses packets when a burst overflows the client's receive buffer (the 100 KB row at
  ten streams), so every transport change is also run there; the tracing build
  (`-DAGENSIO_QUIC_TRACE=ON`, every packet on stderr with a timestamp) loses datagrams on
  purpose with `AGENSIO_QUIC_DROP=N` (every Nth) or `AGENSIO_QUIC_DROP_TAIL=1` (one final
  packet of a response), the way the probe-size bug of 2026-09-24 was found.
- **Not yet**: directory listing, TLS-ALPN-01 / DNS-01 (wildcards), OCSP stapling, RFC 9218
  priorities, CONNECT over h2, HTTP/2 to origins; in HTTP/3 (design-http3 I1b to I4):
  0-RTT, ECN, NEW_TOKEN, active migration, QUIC version 2, the amplification row of the
  attack suite (a spoofed source).

## Performance notes (measured, keep current)

Measure **server CPU microseconds per request** (`ps -o cputime` delta divided by wrk's
request count), not only req/s: wrk shares the cores with the server, so req/s hides
CPU efficiency. Numbers below are M1 Pro, 64 connections, 10 s, 2026-09-15.

| case | agensio | nginx 1.31 |
|---|---|---|
| HTTPS 1 KB | 21.8 us | 21.0 us |
| HTTPS 100 KB | 88.5 us | 92.6 us |
| HTTP 1 KB | 18.5 us | 27.1 us (nginx uses sendfile even for small files; slow on macOS) |
| HTTP 10 MB stream | 1.18 ms | 1.21 ms |
| HTTPS 10 MB stream | 10.0 ms | 9.6 ms (AES dominates) |

Latency-bound check (wrk with 2 threads so it cannot starve the server): HTTPS 1 KB
agensio 140.5k req/s at p50 308 us, nginx 140.0k at 320 us. Any remaining gap in the
10-thread runs is CPU competition with wrk, i.e. CPU per request.

Single worker vs single nginx worker process (`bench/results/20260915-single-worker.md`,
one core saturated, so us/req is exact): HTTP 1 KB 7.8 vs 11.6 us, HTTPS 1 KB 9.3 vs 12.6,
HTTPS 100 KB 55.5 vs 67.8, HTTP 100 KB 19.8 vs 18.9 (nginx's sendfile from the page cache
beats our 100 KB memory copy; only row nginx wins). One agensio worker does 128k plain
1 KB req/s, the same as ten workers: multi-worker runs on this laptop are wrk-bound.

Full single-worker run with tuned nginx (`bench/results/20260915-110001.md`, wrk 4
threads): agensio vs nginx req/s: HTTP 1 KB 127k vs 82k, HTTPS 1 KB 107k vs 77k, HTTPS
100 KB 17.9k vs 13.7k, HTTPS 10 MB 182 vs 151, HTTP 10 MB 755 vs 723; HTTP 100 KB 48.0k vs
50.7k was the only loss before item 8 above (sendfile for cached entries >= 48 KB) closed it.

One agensio worker vs nginx `worker_processes auto` (10) and Caddy on all cores
(`bench/results/20260915-114007.md`, wrk 4 threads, CPU us/req = server CPU time over all its
processes / requests): agensio 1 core does 127-132k plain 1 KB req/s at 7.5 us and 7-11 MB
RSS; nginx on 10 cores 112-114k at 27-29 us and 27-103 MB; Caddy 34k at 229 us. Plain
100 KB: 51-54k vs 53-54k (nginx) at 18 vs 39 us. HTTPS 1 KB: 100-104k (1 core, 9.5-9.9 us)
vs nginx 138-143k (10 cores, 18-24 us). HTTPS 100 KB: 16k at 62 us vs 35-37k at 97-106 us.
Streams (10 MB): agensio's single core caps at 760 plain / 160 TLS req/s; nginx and Caddy
win those rows only by using more cores (their CPU per response is 1.4-1.8x higher).
Conclusion: per request agensio costs 2.5-3.5x less CPU than nginx and 20-30x less than
Caddy, and a single worker beats ten nginx workers on plain HTTP; nginx only pulls ahead on
TLS by spending 10 cores. `bench/run.sh` prints the CPU and RSS columns by default now.

Linux container run (`bench/docker/`, Colima VM 4 vCPUs, `bench/results/docker-*.md`):
agensio one worker 238-242k plain 1 KB req/s at 4.1 us, HTTPS 154k at 6.5 us, 100 KB 90k
at 11 us; nginx 130k / 91k / 70k; OpenLiteSpeed 93k / 79k / 9.5k; Caddy 3.4k (GOMAXPROCS=1
pinned to one CPU cripples the Go runtime; not a fair row). Two lessons from that run:
- **Inline completions need a yield budget** (see item 1): the first Linux run timed out
  all 256 HTTPS connections; `kInlineBudget` fixed it.
- **Opening the streamed file per request is expensive on FUSE/network filesystems**: on the
  virtiofs bind mount a 10 MB stream cost 2.8 ms and 218 req/s against nginx's 850, because
  every open invalidates the FUSE page cache; from a container-local ext4 docroot agensio does
  801 req/s at 438 us, nginx 784 at 428 (parity). `sendfile_max_chunk` (1 MB, kept) and
  TCP_CORK around sendfile (kept, nginx's tcp_nopush) were measured on that path: no change.
  The fix is the descriptor cache for streamed files, roadmap A1b, which also matters for
  NFS-backed docroots in hosting.
- Docker's CPU on macOS shows under `com.apple.Virtualization.VirtualMachine` in Activity
  Monitor (231 % of a core during a run), not under docker or colima.

Native Linux run, 2026-09-16 (AMD Ryzen 9 9900X, 12 cores/24 threads, Debian 13 trixie, kernel
6.12.107, GCC 14.2, nginx 1.26.3, Caddy 2.11.4, wrk 4.1 epoll; `bench/results/20260916-1951*`
to `1958*.md` and `docker-20260916-230123.md`). The doc steps ran inside a `debian:trixie`
container with the repo bind-mounted, because the host has other services on ports 8080-8082
and no sudo; Docker shares the kernel, so these are native numbers (loopback, no VM). Stamps
in the native file names are UTC. Single worker each, wrk 4 threads, 5 s, agensio vs nginx CPU
us/req: HTTP 1 KB 1.9-2.0 vs 3.0 (518k vs 329k req/s), HTTP 100 KB 5.5 vs 5.8-5.9 (183k vs
171k), HTTP 10 MB stream 323 vs 302 (3.1k vs 3.3k, nginx's only win), HTTPS 1 KB 2.7-2.8 vs
4.3-4.4 (354-367k vs 229-235k), HTTPS 100 KB 19.7 vs 25 (50.8k vs 39-40k), HTTPS 10 MB 1994
vs 2268 (501 vs 441). Caddy one worker: 17-20 us plain, 44-48 us HTTPS 100 KB, 55k req/s.
Multi-worker with `SO_REUSEPORT` (first time on Linux) works with no errors or timeouts:
plain 1 KB 946-967k req/s at 2.0-2.1 us with 2 workers and 1.43-1.47M at 2.6-2.7 us with 4
(nginx 612k at 3.2-3.3 and 1.0M at 3.9-4.0); HTTPS 1 KB 4 workers 0.98-1.03M vs 738-780k.
Per-request CPU rises with worker count for both servers (cross-core cache traffic on
loopback, not investigated). One agensio worker vs nginx `auto` (24) and Caddy on all cores:
agensio 495-515k plain 1 KB at 2.0 us and 12-15 MB RSS, nginx 1.25-1.27M at 4.9-5.0 us and
247 MB, Caddy 331-354k at 50 us; HTTPS 1 KB 352-356k (2.8 us) vs nginx 781-821k (5.1-5.2 us,
wrk-bound). Container run (`bench/docker/run.sh`, servers pinned to CPU 0, wrk 2 threads on
CPUs 1-3, adds OpenLiteSpeed): plain 1 KB agensio 337k at 2.9 us, nginx 232k at 4.3, OLS
200k at 4.9, Caddy 48k at 20; HTTPS 1 KB 240k/4.2 vs 170k/5.8 vs OLS 150k/6.6; HTTPS 100 KB
is the one row OLS wins (27.3k at 36.7 us vs agensio 20.8k at 47.6, nginx 19.7k at 49.7) and
HTTPS 10 MB too (OLS 324 req/s, nginx 248, agensio 204: the TLS copy path, kTLS is the fix).
Linux differences from macOS: (1) **agensio died with SIGPIPE** (exit 141) the moment wrk
closed its HTTPS connections, in every run: OpenSSL's socket BIO in `TlsStream` and our
`sendfile()` write to the descriptor without `MSG_NOSIGNAL`, and macOS hides this because
Asio sets `SO_NOSIGPIPE` there. `Server::run` now ignores SIGPIPE; peers that vanish surface
as EPIPE and close the connection. Sanitizer build (unit, integration, HTTPS load) and both
fuzzers (2 min each, 41.9M and 13.0M runs) reported nothing else. (2) Linux costs about 4x
less CPU per plain 1 KB request than macOS (1.9 vs 7.5 us) and nginx's sendfile is cheap
here (3.0 us vs 11.6 on macOS), so the agensio advantage is 1.5x on plain and 1.3-1.6x on
TLS instead of 2.5-3.5x. (3) The plain 10 MB stream is the only case where nginx is ahead
(302 vs 323 us; parity on macOS). (4) nginx's plain 100 KB p99 was 39-43 ms with one worker
(p50 235 us); not seen for agensio. (5) `bench/docker/run.sh` printed decimal commas under
the Greek host locale; it now pins `LC_NUMERIC=C` like `bench/run.sh`.

Laravel through FastCGI (C5, `bench/results/laravel-20260917-100530.md`, same Linux box,
one worker each, the bed's php-fpm pool with 8 static children through docker-proxy): both
servers are application-bound at 3.4k req/s on the 78 KB welcome page and 3.5k on a JSON
route (2.2 ms of PHP per request); the web server's own CPU per request is agensio 85-86 us
vs nginx 110-111 us on the page and 54-55 vs 58-59 us on JSON. Most of that is the TCP
connection opened to php-fpm per request: `keep_conn = true` with `max_connections` at the
child count halves it (26.6 us on JSON). The 78 KB page collapsing under keep-alive on
TCP (1.05k req/s, p50 59 ms even without docker-proxy) was Nagle on php-fpm's side
meeting our delayed ACK; `FcgiRequest::quick_ack` (TCP_QUICKACK before each read on a
kept TCP connection, plus TCP_NODELAY on the upstream socket) restores 3.75k req/s
(`bench/results/laravel-keepconn-20260917.md`). Transport matters more than keep-alive:
the bind-mounted unix socket alone is 51 / 26 us (nginx 74 / 31), keep-alive on top 45 /
25. Through docker-proxy keep-alive stays broken (the ACK delay is inside the container)
and fresh connections to the container IP cost 150-500 us in conntrack: benchmark PHP
over the unix socket. php-fpm CPU is read from the container's cgroup
because the children respawn. Two bed findings that would wreck any PHP benchmark: sqlite
database sessions (Laravel's default) serialise requests, file sessions grow a directory
the garbage collector then scans; cookie sessions are stable. And wrk ends a run by
dropping its connections with requests still queued for php-fpm, which agensio only
notices when it writes the response (roadmap E9): wait 2 s between runs.

Reverse proxy (D1, `bench/results/proxy-20260917-181006.md`, one worker each in front of
the D0 upstream which alone does 500k req/s at 2 us): JSON at 64 connections agensio 201k
req/s at 4.98 us per request vs nginx 176k at 5.70 (13 % less CPU), at 16 connections 5.01
vs 5.54; 100 KB body agensio 56k at 17.7 us vs nginx 31k at 32.6 (46 % less); a 20 ms
application at 256 connections 7.5 vs 8.3 us; both reuse upstream connections (1 per run).
Caddy: 40k at 25 us. How it got there, by syscall count (strace -c under wrk, in the
`agensio-devbox-perf` image which adds perf, valgrind and strace; run it with
`--cap-add SYS_ADMIN --cap-add PERFMON --user root` for perf): the static path makes 2
syscalls per request (recvfrom, sendmsg); the first proxy made 7. Two `timerfd_settime`
came from arming an Asio steady_timer per exchange phase: with 64 exchanges in flight the
completing one is always the earliest timer, so every cancel and re-arm reprogrammed the
reactor's timerfd. The pool now runs one 250 ms tick that checks each exchange's recorded
deadline, the same lazy pattern as the connection's idle timer, and no exchange owns a
timer. One `epoll_ctl` came from an `async_wait` for readiness, which asio implements by
re-arming the edge-triggered descriptor; a speculative recv that returns EAGAIN costs the
same, so the simpler read stays. Upstream completions are bound to the immediate executor
like the connection's own (posting them cost a loop trip per step). TCP_QUICKACK is set
only while a body is still arriving (the C3a stall needs a multi-segment response). Result:
4 syscalls per proxied request, the minimum, 6.98 -> 4.98 us (counted without two `recv` calls that
return EAGAIN, Asio's speculative reads: 6.1 a request against nginx's 5.1, as
`bench/laravel-compiled/profile.sh` counts them; see the speculative-read note below). The gate for proxy code is
`bench/ab.sh <ref> -P` (adds the proxy rows; a base that does not proxy gets none).

Behind a real origin (D7): a single Node.js hello-world process tops out at 156-160k
req/s, so with it both proxies sit at the origin's limit and the row measures what each
makes the origin parse. Sending the same fields (Host, X-Forwarded-For, X-Forwarded-Proto)
they tie, nginx 155-157k and agensio 153-158k, agensio at 5-6 % less CPU of its own
(`bench/proxy/run.sh -o node`, `proxy-20260917-210504.md`); forwarding nothing puts agensio
at 164-168k vs 159-164k. Rule learned: every field forwarded costs the origin about 2-3 %
on a hello-world, so agensio sends no `Connection: keep-alive` on kept connections
(HTTP/1.1 is persistent) and `X-Forwarded-Host` only when Host was rewritten or a proxy in
front set it (otherwise it repeats Host). `X-Real-IP` is the exception, sent since 2026-10-13:
applications key their login limits and logs on it. WebSocket-shaped echo through 64 tunnels
(`bench/proxy/ws.sh`, `proxy-ws-20260917-204524.md`): nginx 3.75 us and agensio 3.80 us
of CPU per 1 KB message crossing the proxy twice, parity; the Python load generator
bounds the rate at about 137k msg/s.

Against Pingora (2026-11-14, `bench/pingora/`, `bench/results/pingora-20261114-002148.md`, README there):
Cloudflare's Rust proxy framework, 0.9.1, as a proxy program written like its own examples
(`bench/pingora/proxy`, built by `bench/pingora/build.sh` in a Rust container), both in front of the
benchmark upstream, the same forwarded fields, the proxy pinned alone on its cores (so the absolute
values are above the unpinned harnesses': the same row is 5.0 us unpinned and 7.0 to 7.8 pinned, every
wake-up crossing cores). agensio spends 1.2 to 2.1 times less CPU per request on every row (small JSON
7.75 against 12.88 us, HTTPS 8.98 against 15.37, HTTP/2 at ten streams 8.17 against 11.83, a request
mix over HTTPS 16.5 against 24.4, the 100 KB body over TLS the closest at 48.5 against 56.1) and holds
less per idle client connection (14.0 against 35.9 KB plain, 71 against 116 KB over TLS). Pingora wins
two things. Memory under load with large bodies (the mix: 60 against 37.5 MB; agensio buffers an
origin's answer by default, the likely cause, not measured apart). And many origins with several
workers: 2,000 origins by Host, four workers, agensio opens 2.8 times the connections (a pool per
worker against Pingora's one shared pool) and holds 335 MB against 49, about 17 KB per kept origin
connection, which is the row Pingora was built for. Seen there: an idle TLS client connection costs
agensio 71 KB against 14 KB plain (its buffers, given back at the idle shed since alpha.147: 45 KB,
Pingora 115), and a kept origin connection 17 KB:
its 16 KB read buffer, since alpha.147 the worker's and lent per exchange (`UpstreamPool::lend_buffer`,
`take_buffer`, at most 64 spares a worker), which took that row from 335 to 79 MB
(`pingora-20261114-010744.md`; 54 MB of it the 2,002 sites) with CPU and the proxy A/B flat
(`ab-20261114-011109.md`, and `ab-20261114-011629.md`: twelve samples a side of the two proxy rows, 1.002
and 1.013, after three rounds had read the 100 KB row at 1.063; that row swings 18 to 20 us on one binary).
The connections opened are `proxy = { pool = "shared" }`'s (alpha.147, the upstream paragraph above):
6,145 against Pingora's 5,828 in the first ten seconds and 216 against 315 in the next, at 9.9 us
(`pingora-20261114-043030.md`, the whole comparison with it on). The answer's path and the buffers a
busy connection kept (alpha.147, `docs/design-proxy-streaming.md`, found by asking what Pingora's
engineers would ask: it streams, agensio was buffering): `pingora-20261114-134129.md` (default mode)
1.3 to 2.1 times less CPU on every row (100 KB 25.7 against 46.8 us, the mix 14.2 against 24.2),
`pingora-20261114-135729.md` (both streaming, `run.sh -X 'buffering = false'`) 1.2 to 1.8 times, where
agensio streaming had cost 5 to 62 % more than buffering and lost the ten-stream HTTP/2 row; memory
after the HTTP/2 100 KB row about 100 to 38 MB (Pingora 48), after the mix 60 to 46.5 (Pingora 37).
Profiled there (perf, `proxy-body-techniques-20261114.md`): a small proxied request is 38,100 cycles,
76 % kernel (four system calls), 16 % agensio; on 100 KB rows 28 % is `clear_page_erms` (Debian's
`init_on_alloc` zeroing the pages a send copies into). Left to Pingora: memory under the mix by 10 to
20 % (the 33 KB a waiting read holds and OpenSSL's 33 KB), memory with 2,000 sites (the configuration
is held twice, `Server::cfg_` and the generation, 6.5 KB a `SiteConfig` and 2.6 KB a `LocationConfig`
each; nothing reads the boot copy's sites; not changed), 5 % of the cold connections. Seen in the user
space of a small request and not taken: the origin's head parsed twice (`feed_head`, 2.5 %; parsed once
where it lies since alpha.153, `docs/design-proxy-cost.md` step 2: two 3,208-byte `Headers` made, zeroed
and copied per answer were the cost, more than the parse), three or four clock reads (1.6 %; eight, by
the code).

HTTP/2 (G0, 2026-09-23, `bench/results/ab-20260923-171228.md`, `h2-20260923-164706.md`
for nginx and Caddy, `h2-20260923-171144.md` for agensio's final rows; one worker, h2load
4 threads): the HTTP/1 rows of the A/B moved 0.98 to 1.04 (noise), so HTTP/1 pays nothing.
HTTP/2 1 KB at 64 connections: 2.3 us plain and 3.1 to 3.4 us TLS with one stream per
connection (HTTP/1: 2.0 and 2.9), 1.6 to 1.8 and 2.0 to 2.1 us with ten streams, below
HTTP/1, because one writev or one TLS record carries several responses; 606k req/s on h2c
and 498k over TLS at ten streams. nginx on the same rows: 3.98 us / 252k (h2c, ten
streams), 4.72 us / 212k and 3.54 us / 282k (TLS, one and ten streams), 3.63 us at 256
connections against our 2.06. 100 KB over TLS at ten streams: 20.5 vs 28.4 us. The 10 MB
TLS stream: 2017 vs 2771 us (496 against 361 req/s). That row was nginx's at first (2864
us): each 16,384-byte DATA frame plus its 9-byte header was written as one TLS record
and a 9-byte one, twice the sends per response, and one write cycle carried one frame.
Now a DATA payload on TLS is 16,375 bytes so a frame is exactly one record, a cycle
carries four frames per stream, and a file's frames are read with one preadv straight
into a pre-framed chunk (headers written in place, one contiguous piece, no copy) that
TLS writes directly; nginx fills its 16 KB SSL buffer per record and copies. What is left
on that row is the encrypt copy, which kTLS removes. Caddy costs 30 us per small request.
Memory (`bench/h2/memory.sh`, `h2-memory-20260923-204605.md`): 10,000 idle HTTP/2
connections cost agensio 19 KB each, nginx 7.5 KB, Caddy 35 KB; 1,000 busy connections at
ten streams 90 MB, nginx 93 MB, Caddy 209 MB. h2c streams (`h2-20260923-202135.md`): the
preadv block path beats nginx on the 10 MB stream (1116 vs 1204 us) and 100 KB at ten
streams (8.6 vs 14.7 us), so sendfile per frame was measured against and not pursued.
Four workers each (`h2-20260923-201044.md`, G2): agensio 1.59M req/s on h2c and 1.28M over
TLS at ten streams per connection (1.83 and 2.51 us), nginx 665k and 559k (4.59 and
3.75 us), Caddy 100k (40 us); 100 KB at ten streams 126k vs 68k req/s; the 10 MB TLS stream
1305 vs 786 req/s. Per-request CPU rises with the worker count for both servers, as it
did for HTTP/1 (cross-core traffic on loopback). Two lessons: the inline completion
pattern needs a yield budget on every loop that can chain (the write cycle and the read
loop each overflowed the stack under h2load before they got one, found by the sanitizer
build in the devbox, `AGENSIO_BIN=build-asan/agensio bench/h2/run.sh -s agensio`), and
h2spec passes only when a stream whose response is complete keeps reading its body.

Benchmark hygiene: `pkill -x nginx` does not kill nginx (it retitles its processes); a
stale instance keeps the ports and silently serves the next run. `bench/run.sh` now
refuses to start when a port is busy; kill with `pkill -f 'nginx: '`. A file written in the
last second or two is served uncached, opened and read for every request (`file_settled`,
alpha.110): a benchmark that writes its own docroot waits 2.5 s before its first row, or copies
with `cp -p` (2026-12-17: the rewrite comparison's first trial read 6.6 us for a 1 KB file).

What got us there, in order of impact:

1. **Inline completions (biggest win, ~30 %).** Every handler asio *posts* makes the
   scheduler run a non-blocking `kevent` poll before executing it, so a request cost three
   kevent calls instead of one. `Connection` and `TlsStream` bind an immediate executor
   (`asio::bind_immediate_executor(worker.ctx.get_executor(), h)`) so speculative
   completions run inline; `TlsStream::complete` calls the handler directly. Keep every
   new handler on the hot path wrapped in `immediate(...)`. **But bound it**: a connection
   whose client answers instantly can chain request after request inline and starve every
   other connection on the worker (seen on Linux loopback as 2 s timeouts on all 256
   connections). `Connection::finish_response` yields to the loop with `asio::post` every
   `kInlineBudget` (8) responses; measured cost on macOS: none. The stack is bounded for all of them in one
   place since alpha.169 (`core/inline_steps.hpp`, found while the tunnel's timeout was being fixed): every
   handler goes through `bind_inline` or `BasicTlsStream::complete`, at most 32 steps run inside one another
   and the next is posted. Before, each loop had to remember a count, and the tunnel's pumps, the reads after an
   HTTP/2 GOAWAY, an incomplete request head, a spilled body to a TLS origin and the TLS stream's own reads (a
   flood of key updates) had none: a segmentation fault from a remote client, or from a WebSocket carrying
   85 MB. A new operation takes its handler from `bind_inline`, never `asio::bind_immediate_executor`;
   a plain call that may lead to itself again, as a queued request whose start fails and hands its place to the next
   (`UpstreamRequest::use_place`, alpha.175, `tests/long-queue.py`), makes an `InlineStep` of its own. The branch
   that posts is a cold function of its own (`post_step`): inlined into every handler it cost the ten-stream
   HTTP/2 rows 4 to 7 % of their cycles with the same instructions (L1i misses, 15 to 29 a request). The counts
   stay for the turn of the worker's other connections: since alpha.151 also in a request body's reads
   (`Http1Connection::read_body`), an answer's written pieces (`Http1Writer::on_write`) and an origin's
   reads (`UpstreamRequest::read_more`), after a body in one-byte TLS records nested a level per record and ran the worker's stack out
   (the memory-safety review's M16; `tests/tls-small-records.py`).
2. **Own TLS stream (`src/tls_stream.hpp`) instead of `asio::ssl::stream`.** Writes go
   through a socket BIO: one `SSL_write` pushes all records with back-to-back `send()`
   until EAGAIN. `asio::ssl::stream` uses a 17 KB BIO pair, costing one async write and
   one event-loop trip per 16 KB record (100 KB HTTPS went from 24k to 32k req/s on this
   alone). Reads use the socket's speculative `async_read_some` into a staging buffer that
   a custom zero-copy BIO feeds to OpenSSL; `socket.async_wait()` was rejected because
   asio re-registers the kevent filter on every non-speculative op. A step that waited on its
   socket ends as a cancelled one when the socket was closed meanwhile (`unless_closed`, alpha.151:
   two operations of one descriptor ready together, the first one's handler closes, and the queued
   step went on into a buffer given back or to a descriptor number the next socket had taken). One read of
   the socket is out at a time (`pulling_`, alpha.174): a write wants to read when an origin on TLS 1.2 asks for a new
   handshake, and waits behind the read that is out (`tests/tls-renegotiation.py`).
3. `SSL_set_read_ahead(1)` (one read per record), no `ERR_clear_error()` before each call
   (only after an error), `SSL_MODE_RELEASE_BUFFERS` not set (2026-11-14: 30 KB less per busy
   connection, 2.3 % more CPU on HTTPS 1 KB).
4. Header + body prefix coalesced into one 16 KB record for TLS (`Connection::out_`).
5. **sendfile for streamed files on plain sockets** (`Connection::sendfile_step`,
   `send_file` in `file.cpp`; macOS, Linux, FreeBSD). The pread + send path copied every
   byte twice and cost 2.22 ms CPU per 10 MB; sendfile costs 1.18 ms. Chunk size on the
   copy path was measured to make no difference (64 KB vs 256 KB). `server.sendfile = false`
   switches it off. TLS still uses the copy path (kTLS would fix that on Linux).
6. One `steady_clock::now()` per response, not per read: clock reads were 7 % of user time.
8. **sendfile for cached entries on plain sockets** (`cache.sendfile_min_size`, default
   48 KB): the entry keeps its descriptor open and the kernel sends from the page cache,
   headers attached to the same `sendfile` call on macOS/FreeBSD (Linux: writev then
   sendfile). Measured single-worker CPU per request, memory copy vs sendfile: 8 KB 8.2 vs
   10.6-11.3 us, 32 KB 10.6 vs 13.2 us, 64 KB 16.2-17.0 vs 14.7 us, 100 KB 20.0-21.7 vs
   17.6-18.7 us. Crossover about 48 KB; below it the per-call cost of sendfile exceeds the
   copy (which is why nginx, sendfile for everything, does 82k req/s on 1 KB where we do
   128k). The open-file soft limit is raised to the hard limit at startup for this.
7. **Header assembly** (`tests/bench_header.cpp`, run `build/agensio_bench_header`): the old
   server's 11-append concatenation costs 67 ns per header, the prebuilt-entry-block
   version 33 ns, the current zero-concatenation path 4 ns (per-worker cached
   "status + Server + Date" prefix refreshed once per second, the entry's terminated
   header block borrowed, static tail, one writev of up to 4 buffers). End-to-end effect:
   none measurable (a header is <0.5 % of the 18 us a request costs). Kept because it is
   simpler on the hot path, but header building is not where time goes any more.

The extra system call per request against nginx: asio's reactor tries a speculative `recv` after
every read (EAGAIN when the peer has sent nothing more), where nginx reads only when epoll or
kqueue says a socket is readable; on a proxied request twice, once on each socket. Accepted.
Asio 1.37's `reactor.reset_edge_on_partial_read` removes it (a read that returns less than its
buffer is taken to have drained the socket, and the next read waits for epoll's edge): measured
2026-12-03, every row of the A/B 0.86 to 0.99 (`ab-20261203-114304.md`), and withdrawn the same
day: when a peer's FIN comes in the same edge as its last bytes, no edge follows and the read that
would return the end waits for ever (an origin's answer delimited by its close hung, 4 to 8 of 24;
a CGI script's output and a client's half-close go the same way). nginx does it safely with
EPOLLRDHUP and a pending-EOF flag; Asio registers no EPOLLRDHUP. Do not turn it on without that;
`test_worker_context` fails with it (`core/worker_context.hpp`). The change that would make it safe, with a
reproduction and the text to send Asio's maintainer (not sent; the owner's decision): `docs/design-asio-reset-edge.md`.

glibc's heap thresholds (2026-10-31, `tune_heap` in `server.cpp`, `bench/results/brotli-faults-20261031.md`):
a block allocated and freed per answer at or above the dynamic mmap threshold is mapped from the
kernel and unmapped every time, so every answer faults its pages in again (brotli's per-answer
encoder: 84 faults and 36 µs on a 33 KB page, and which side of an A/B pays depends on the
process's heap history). `M_MMAP_THRESHOLD` 2 MB and `M_TRIM_THRESHOLD` 8 MB at start; the idle
`malloc_trim(0)` keeps idle memory where it was. When an A/B row moves without a reason in the
code, read `/proc/<pid>/stat`'s minor faults per request (`bench/compression/brotli-row.sh` does).

An A/B's two sides must be built alike (2026-11-01, `bench/results/release-118-clean-20261101.md`):
`bench/ab.sh` takes `build/agensio` as the new side and built its base with its own options, so a
`build/` configured with `-DAGENSIO_HTTPARENA=ON` (kept that way for the arena's profiling scripts) was a
different binary. The arena handler adds no work to a request, but its code moves the layout: one source
measured 279 to 292 or 309 to 316 L1 instruction-cache misses per plain request depending on the build,
plain 1 KB 2.2 % apart, which the release check of alpha.118 first read as a cost of the compression
code. Since then `ab.sh` builds the base with every option of `build/CMakeCache.txt` that changes the
binary (not the tests, the fuzzers or the package suffix), names them in the results' header and says
when the base is too old to have one. A comparison by hand still needs the two sides' `CMakeCache.txt`
compared; `perf stat -e instructions,L1-icache-load-misses` tells work (instructions) from layout
(misses). Two builds of one source made otherwise (a profile-built binary against a plain one) go through
the gate's rows with `AB_BASE_BIN` and `AB_NEW_BIN`, which name the two binaries; nothing is built then.

Which function costs what, exactly (2026-11-18, `bench/results/perf-cert-lend-20261118.md`): a sampled
profile put `malloc` at 100 to 233 instructions a request on builds that allocate the same, which read as
an allocation the F2 fix never made. Callgrind counts every instruction: the server under it, a warm-up
run, `callgrind_control -z`, a fixed number of requests, `callgrind_control -d`, per function divided by
the requests (the script is in that file). Its CPU model is not the machine's (glibc's AVX2 `memcmp` and
vector stores are cheap on the machine), so check the outcome with `perf stat -e instructions:u` and,
for a small function, a loop calling it under the build's flags.

The HTTP/3 rows and the code's layout (2026-12-19, `bench/results/h3-layout-20261219.md`): an HTTP/3
request touches about 35 KB of code beside a 32 KB L1 instruction cache, so where the code lies moves
those rows by up to 7 % with the same instructions (alpha.159's 64-stream row, back at alpha.158's cycles
with the changes after it, none written for it). To tell a layout from a cost, count cycles, the misses and
`de_no_dispatch_per_slot.no_ops_from_frontend` with the server alone on a core, its SMT sibling idle and
the load on other cores (`bench/layout.sh`, before every tag), the binaries alternated in one session:
unpinned, one binary's rounds swing 9 %, and its misses moved from 27.6 to 34.7 between two sessions. GCC
without a profile keeps an `[[unlikely]]` block, or one calling a `[[gnu::cold]]` function, inside its
function, so neither shrinks the footprint, and `[[gnu::hot]]` grouping raised the misses: only a
profile-chosen layout holds. Measured 2026-12-19 (`bench/results/pgo-20261219.md`): GCC 14's
`-fprofile-use -fprofile-partial-training` from a profile of the gate's own rows, the proxy rows held out,
gave 0.81 to 0.90 of the cycles on the HTTP/3 and h2c rows pinned (the L1i misses at 64 streams 28.0 to
4.9) and 0.78 to 0.91 of the user cycles on HTTP/1 and the untrained proxy rows, with 5 to 18 % fewer
instructions; unpinned, the A/B's medians mostly 0.85 to 1.00, the rows above within their swing and
below 1 counted pinned. Not adopted: three compilers build the packages, a profile belongs to
one compiler and one source, so each release job would build, train and build again, and the gate would
have to build both sides that way to measure what ships. The owner kept plain builds (2026-12-19); what
adopting it would take is `docs/design-pgo.md`.

Byte-identical copies of one binary differ too (2026-12-22, `bench/results/h2c-row-20261222-063056.md`):
six copies counted three times each repeated within 2 % and stood 3 % apart on the ten-stream h2c row,
and of twenty-two the highest was 9 % above the lowest; neither iTLB misses nor L2 instruction fills,
the cause not found. One file a side therefore measured the copy as much as the code: a 1.079 read 0.993 when counted
again. `bench/layout.sh` starts a fresh copy for each of its eleven rounds and reads the medians over them
(a binary against itself: 0.993, 1.003 and 0.999, `layout-20261222-075520.md`), and `bench/ab.sh` one a
round. Before calling a few percent a cost or a gain, count the base against itself the same way.

Things measured with no effect (do not retry without new evidence): cache hit-path
refcount and `last_access` traffic (under 2 %), `SSL_MODE_RELEASE_BUFFERS` (a cost, item 3), streaming
chunk size, memory-BIO reads, `[[unlikely]]` on `Dispatcher::route`'s rare outcomes and `[[gnu::hot]]` on
the HTTP/3 path (more misses, 2026-12-19).

How to profile on macOS: `sample <pid> 5 -file out.txt` while wrk runs, then read the
"Sort by top of stack" section at the end for self time; `kevent` there is blocked time,
not CPU. CPU per request: `ps -o cputime= -p <pid>` before and after a wrk run (sum over
nginx's worker processes with `pgrep -f nginx`).

Open: HTTPS p99 is noisier than nginx at 256 connections (run-to-run 5-25 ms); likely
CPU contention with wrk on the same 10 cores. Check on a Linux box with a separate load
generator before touching code. kTLS (Linux, `SSL_OP_ENABLE_KTLS`) is the next lever
there: it would allow `sendfile` for streamed files over TLS.

## Security hardening (2026-09-16, measured: no cost)

Each item was benchmarked before and after on the reduced matrix (`bench/run.sh -s agensio
-w 1 -t 4 -u "/:256" -u "/style.css:256"`); CPU per request stayed at 7.5-7.6 / 17.6-18.0 /
9.3-9.6 / 56.6-57.7 us throughout (noise band about 3 %).

1. **Request smuggling / field syntax** (`http_parser.cpp`, 17 unit tests, 3 live checks):
   400 and close for Content-Length together with Transfer-Encoding, duplicate
   Content-Length with different values, Content-Length lists or more than 19 digits,
   Transfer-Encoding on HTTP/1.0, duplicate Host, Host with whitespace or delimiters,
   obs-fold continuation lines, bare CR inside a line, control characters in values,
   non-token characters in names; 431 and close above 100 header fields. Since A3 an
   announced body is consumed by the connection's own decoders (exact Content-Length
   count, chunked state machine), so the boundary to a pipelined request is the framing's
   and never a guess; a declared length above `max_body_size` gets 413 and close.
2. **Path policies** (`handler.cpp`, `path.cpp`): `hidden_files = false` per site (default)
   answers 404 for any dot-segment (`.env`, `.git/`) but a leading `/.well-known/` (RFC 8615,
   alpha.70; a dot segment below it stays hidden); `symlinks = "deny"` checks the
   realpath stays under the root on each cache miss (default `allow`, like nginx, because
   Laravel's `public/storage` link points outside `public/`); an encoded separator in the
   path (`%2F`, `%5C`, `WorkerState::encoded_separator` from `normalize_target`) is 404 on
   every filesystem-backed location, so `/x%2F..%2Fwp-login.php` never reaches a script
   (2026-10-02 alpha.45 report; a proxy location passes the raw target, cleaned when it holds a `..`; the site key
   `encoded_slashes = "allow"` restores the lookup for an application that encodes slashes
   inside path segments, Apache's `NoDecode`); Windows path rules
   (`windows_path_ok`: backslash, `:`/ADS, trailing dot or space, reserved device names)
   applied on Windows and unit-tested everywhere.
3. **Memory safety**: `AGENSIO_HARDEN=ON` (default) adds `-fstack-protector-strong`,
   `-ftrivial-auto-var-init=zero`, `_FORTIFY_SOURCE=2`, hardened libc++ fast mode /
   `_GLIBCXX_ASSERTIONS` (bounds-checked `[]`), RELRO + PIE on Linux, `/GS /guard:cf` on
   MSVC. `AGENSIO_SANITIZE=address,undefined` builds everything with sanitizers.
   `AGENSIO_FUZZ=ON` builds libFuzzer targets (`tests/fuzz/`, brew clang): parser and path
   normaliser ran 16M and 5.7M inputs under ASan+UBSan with no findings. Also fixed: a
   theoretical zero-length-read spin in `TlsStream` when the staging buffer is full, and
   the accept loop now pauses 100 ms on EMFILE/ENFILE instead of spinning at 100 % CPU.
4. **Keep-alive request cap**: `server.max_requests_per_connection` (default 1000, nginx's
   default; 1M in the benchmark template for parity) sends `Connection: close` on the last
   allowed response.

5. **Connection ceiling per worker** (2026-10-02): `server.max_connections`, by default
   `(open-file limit - 2048) / workers` (at least 128), checked in the accept handler with
   one relaxed load against the worker's existing connection counter; above it a plain
   client gets a prebuilt 503 with `Retry-After` in one send and a TLS client is closed
   before the handshake, no connection object, no allocation (`Server::refuse_connection`);
   a new QUIC Initial gets CONNECTION_REFUSED in one stateless Initial packet, before Retry
   (`quic::EndpointBase::at_ceiling`, `build_initial_close`; alpha.116, audit 2.4: before, the QUIC
   accept path never asked), counted with the TCP refusals (`Server::note_refusal`).
   Each worker keeps a sample of the refused addresses (eight slots, no allocation), the
   listeners and the times under a mutex taken only on the refusal path, and counts its
   connections idle 2 s or more at the shed hooks of HTTP/1 and HTTP/2 (`Worker::idle`,
   nothing on the request path). Status shows the ceiling, `connections_refused`,
   `connections_idle` and `workers_detail` (and, alpha.71, `tls_handshakes_refused`: TLS handshakes
   refused for their name, marked by the SNI callback in an SSL ex-data slot and noted by the
   connection's handshake-failure branch in a second `RefusalSample`); health's `connections_refused` fix follows from
   the shape (`control::refusal_finding`: one address behind most refusals, workers full of
   idle connections, or load or slow clients mid-request, which never count as idle and which
   the access log's request rate tells apart, audit 2026-10-07 section 5 item 9, alpha.117); the
   error log line carries the same context once per worker per ten seconds. Decided with it: per-address limits are the
   firewall's and fail2ban's, not the server's (`docs/configuration.md` 18); the server owns
   what only it can see (timeouts, protocol budgets, its own descriptor budget).
   With no descriptor free all the same (alpha.175, `tests/no-descriptor.py`), a file that could not be opened is 503 with
   `Retry-After`, never what is said of a missing one (`File::no_descriptor`, `StaticHandler::no_descriptor`; RFC 9110 15.6.4;
   before, a 404 a cache may keep, `try_files`' next step or a `no_file` rule). Rule: a failed `File::open` means "not there"
   only once `no_descriptor()` has said no.

6. **Host protection rendered, never applied** (2026-10-02, hardening step 2, `src/control/protection.*`,
   `docs/configuration.md` 18, design section 21): `agensio ctl protection` / MCP `protection_show` /
   `agensio protection -c FILE` render, for this host's public ports, logs and sites, an nftables
   ruleset in a table of its own (`inet agensio`: per-source new-connection rate, connections held,
   QUIC handshakes; no policy, nothing else touched) with root's commit-confirmed commands (a
   trial a `systemd-run` timer undoes in ten minutes, then `agensio-firewall.service`), and
   fail2ban jails over the access logs (`agensio-login` on the presets' login paths plus each
   site's `login_paths`, `-denied` for 403s, `-scan`, `-post`) and `agensio-auth` over the error
   log (failed passwords on `[[site.auth]]` paths, never a 401: the challenge every browser meets
   first; alpha.58, `docs/fail2ban.md` 2c) with static shipped filters; the packaged
   copies under `/usr/share/agensio/` are `--defaults` and the unit test holds them to the
   renderers. Health (and the tool) read what is in place through the helper's read-only
   `host_protection` (`nft -j list ruleset`, `systemctl show`, `fail2ban-client status`, and
   `journalctl` for one line of each failure jail that reads the journal, fixed arguments): a
   limit in any table counts, a jail reading our logs counts, and a journal-mode jail over a
   journal without the application's lines keeps `fail2ban_failures_unseen` (alpha.48 report);
   a journal-mode jail matches each site account's `_UID` with the php-fpm unit or Drupal's
   identity, never `SYSLOG_IDENTIFIER` alone, which any process may claim, and a site without
   an account of its own is listed as `unidentified`, not read (alpha.49 report);
   findings
   `firewall_limits_missing`/`_trial`/`_unsaved`, `firewall_quic_unlimited`, `fail2ban_missing`,
   `fail2ban_jail_stale`, `fail2ban_log_format`, `fail2ban_blind`, `protection_unchecked`;
   `[control] host_protection = "external"` for a panel host, `"off"` to skip. Security page
   row 37; `tests/protection.sh` (the `agensio-devbox:host` image with `--cap-add NET_ADMIN`).
   Every jail lists `[server] trusted_proxies` and loopback in `ignoreip` (alpha.73), so a proxy
   is never banned host-wide; a plain line, since interpolating `[DEFAULT]`'s stops fail2ban 1.1
   where none is defined (`docs/fail2ban.md` 4). The login jail matches every spelling of a path (`spelling_regex`, the filter's `<sep>`
   variable), one jail per access log; the failure tier (`FailureJail`, `kFailureTiers`:
   WordPress through the WP fail2ban plugin, Drupal through its Syslog module) is rendered
   enabled only when its filter and log exist, else with the user's steps; agensio installs
   no plugin and changes no application, it suggests (2026-10-03). `docs/fail2ban.md` is the
   administrator's guide: the jails, what each application type gets, what to add. Root's files (the jail, the ruleset, the firewall unit, the sites' units,
   the generated pools) are written by agensio itself (`--out`, `write_file_atomic` in `file.cpp`:
   whole, `0644` whatever the umask, untouched when a render fails; alpha.95, the alpha.94 report), a fix
   given as one line chains its steps with `&&` (the lists of steps say to run each after the one before
   it succeeded), and health `root_file_writable` names a loose one. Rule: never
   hand root a shell's `>` into a file root loads.

7. **Every accepted socket is non-blocking at accept** (2026-10-04, after a live freeze):
   Asio 1.38 passes `MSG_DONTWAIT` to each of its own receive and send calls and never sets
   `O_NONBLOCK` on a stream socket on Linux (`needs_non_blocking` false where the flag exists;
   `async_wait` asks for nothing), and Linux's `accept(2)` does not inherit the listener's
   flag as BSD does, so accepted sockets ran in blocking mode without anyone noticing;
   OpenSSL's socket BIO (`write(2)`, no flags) and
   `sendfile(2)` rely on the flag and slept when a client's send buffer was full. A phone that
   vanished mid-WebSocket over TLS blocked the worker's loop on the tunnel's next record for the
   kernel's fifteen minutes of retransmission, and with one worker every site stopped.
   `Server::start_accept` and the control acceptor call `native_non_blocking(true)` on every
   accepted socket; the integration suite holds a stalled TLS WebSocket client against a plain
   request answered meanwhile and checks every socket's flags. Rule: a descriptor handed to
   anything that is not one of our `MSG_DONTWAIT` syscalls (OpenSSL, sendfile, a library) must
   carry `O_NONBLOCK`, set explicitly, never assumed from Asio. Of the report's two follow-ups the
   tunnel's write limit is built (alpha.114: a write to either side not finished within
   `proxy.send_timeout` ends the tunnel). A loop watchdog was decided against (2026-10-24, the
   owner): no known path on the current code keeps a worker from turning (sockets non-blocking,
   tunnels bounded); what is left is storage that stops answering (a hung network filesystem
   under a docroot or the log directory: file and log calls run on the worker, as nginx's do) and
   bugs not yet written. A monitor or load balancer probing the sites detects a hung server
   whatever the cause; revisit if a stall is ever seen or docroots move to network storage.

8. **A file of a site's account is opened without waiting** (2026-12-03, alpha.152, the memory-safety
   review's N5, found by reading: a path item 7 did not know). `open(2)` of a FIFO waits for a writer.
   The static handler opened what a request names, a directory's index and a file's pre-compressed
   twin, and tested for a regular file once it held the descriptor, so a FIFO in a document root,
   which the site's account can make, stopped the worker and every connection on it. `File::open`
   now passes `O_NONBLOCK`, as nginx does for what it serves (`ngx_open_and_stat_file`): the FIFO
   opens at once and the test refuses it; a regular file is read and sent as before (checked on
   Linux 6.12 with the pages out of the cache: `pread` and `sendfile` return the bytes either way).
   Off the request path, `read_regular_file` (`file.hpp`: that open, a regular file or nothing, a
   byte cap) reads what health and `site-create` read of a site on worker 0: a Django project's
   `requirements.txt` (`detect_app`, 1 MB; before, an `ifstream` and `getline`, which a FIFO stopped
   and a file without a line end filled memory through) and a `.sql` file under a root
   (`sql_without_rows`). Rule: a path a site's account can write is opened with `O_NONBLOCK` and
   judged by `fstat` on the descriptor, never by a `stat` before the open, and read to a bound.
   `tests/integration.sh` holds the three static cases with one worker, the unit test
   `test_files_never_wait` the rest. A/B `ab-20261202-233332.md`: 0.990 to 1.011, the plain 10 MB
   stream, sent from such a descriptor, 0.995 (its baseline, HEAD against itself: `ab-20261202-230627.md`).

9. **Root follows no link that another account could have put there** (2026-12-28, alpha.174, found while
   finishing the stop's fix; `docs/security-findings.md` L6). `/var/lib/agensio` and `/run/agensio` are the
   server's own account's, and at every start root made, `chown`ed and wrote below them by path: a link planted
   there gave away what it named. Rule: what root opens, makes, changes or writes in a folder that an account can
   change goes through `services/root_paths.hpp` (`open_dir`, `prepare_dir`, `open_file`, and `write_file_atomic`
   with its `below`): the path walked by descriptor, a link followed only in a folder root alone can change, a file
   a regular one with one name, owner and mode set on the descriptor. Where only a path will do (the control
   socket), `lchown` and `fchmodat(AT_SYMLINK_NOFOLLOW)`. What can wait for the privilege drop is done after it, as
   the account. The control socket's folder may be one of the system's (`socket = "/run/agensio.sock"`), so
   `Server::open_control` gives it to the account only when it makes it; one that is there keeps its owner and mode
   (L7), and in one of root's the socket file stays after a stop. `tests/start-links.sh` (root devbox) plants a link
   at every such place of a start.

10. **agensio's own process is nobody at the control socket** (2026-12-30, alpha.176, found by asking agensio about
   Caddy's CVE-2026-27589; `docs/security-findings.md` N2, M12). Its account is an admin there, and the server connects where
   a site's `upstream` leads, a link an application put in place of its own socket included, so a visitor could be that
   admin. Rule: who may give commands is decided by the process (`is_own_process` in `control/peer.hpp`, the kernel's
   `SO_PEERCRED`), refused where it is not known; nothing in the server may ever connect to its own control socket. A
   `site_create` on a unix socket waits for a code. An application's socket is taken as its path leads, as nginx, Apache,
   lighttpd and Caddy do (the owner, 2026-12-31: a check of who opened it was built, measured, 4,000 cycles for each new
   PHP connection, and taken out: a site taken over gains another site's application only where that one relies on
   agensio's rules alone; `docs/configuration.md` 11 says so). `tests/control.sh`.

11. **What a site runs never has the server's account** (2026-12-31, alpha.176, the owner's rule; `docs/design-cgi.md`,
   `docs/security-findings.md` N3). RFC 3875 9.5: "The most common implementation of CGI invokes the script as a child
   process using the same user and group as the server process. It should therefore be ensured that the script cannot
   interfere with the server process, its configuration, documents or log files." agensio's account owns the
   configuration and is an admin at the control socket, so new code that runs something of a site's (a script, a task, a
   unit) runs it as the site's `user`; a CGI site without one is refused where the server starts as root. Rule for a root
   process that a visitor's request reaches, `agensio cgi-starter` and any later one: **as root it reads nothing that comes
   over its sockets**, from a visitor, a site or the server; a copy of it takes the account first, for good, and reads then. And
   it holds nothing of the server's: agensio's program started afresh, never a fork of the server. (No visitor's request
   reaches the root helper, which reads the server's requests and checks each again.) What broke in php-fpm
   (CVE-2021-21703) and suEXEC (CVE-2007-1741) was root trusting what a lesser account could write. Second rule, found by
   an independent reading of this very change: `sites.d` is the server's account's to write, so what root does by a site
   file asks whose file it is: one that root is not alone to change (`SiteConfig::server_file`) names only an account made
   for sites, with that account's groups. Third rule, found by a reading of the second one: a file of root's is root's word
   only where every folder on the way is root's alone too (`rootpath::safe_path`, sshd's StrictModes), because whoever can
   write a folder can rename a file of root's into it; so nothing in `sites.d` is, and hand-written sites that need more go
   in the main file or in a folder of root's that it includes (`docs/configuration.md` 11, L9). New code that trusts a file
   for its owner asks `safe_path` and opens the file below the path it gives. The main file is where it all begins: `main_file_notices`
   warns where somebody other than root can change it or a folder on its way (`-t`, the error log, health; `tests/start-links.sh`). The account rule is one function, `account_refusal`, for
   CGI scripts, PHP pools (`hosting_errors`) and units (the helper's `service_op`), and `account_problem` for a file about to be written (`control::preflight`); a static site
   runs nothing as its account and is left alone (L8 of the findings). It is judged at a load and costs none:
   `login` of `system_facts` answers from the record `user` has just read (`bench/php/accounts.sh`, 2,000 sites).
   A site's account in the server's own group, by an administrator's hand, reads every site's files and reaches their PHP: a
   warning, never a refusal (the owner; `Config::accounts_in_server_group`, `site_account_in_server_group`).
   `tests/cgi-user.sh`, `tests/provision.sh`, `tests/services.sh`.

12. **What a configuration file may decide depends on who can change it** (2027-01-01, alpha.176; the audit of the whole
   configuration in one go, which the owner asked for after one fix after another had left the next finding beside it).
   `docs/configuration-security.md` is the page: whose each file is, what it may decide, what root does with it, and in its
   section 9 the table of questions for a new key, field or file with the function that answers each. Use those functions,
   never a second copy of a check. Look for the whole class before fixing one of it. Three causes were behind them, and each is
   asked of every change here:
   - *Whose word is this?* agensio never looks for its configuration in the current folder. A name is a host name
     (`check_site_name`), a value one line (`check_one_line`, every key), and what is written into another program's file has
     that program's form (`ini_text`, `php_size`). What a file in `sites.d` names is read as the server's account at a start
     too (`accounts::Acting`, which is never used while a server runs; `server_lacks`, `use_chain`). A line printed for root
     goes through `services/root_commands.hpp` (`shell_word`, `change_command`, `layout_command`), and a file root loads is
     made from the configuration on disk (`write_root_file`), never from what the control socket answers.
   - *What does the change do to the site?* The approval gate compares the site before and after
     (`site_approval_reasons` in `control/site_approval.*`), by the functions that judge a request, never field by field. A
     new field is a row of `request_fields()` with its JSON kinds and its gate; `test_every_field_has_its_approval` fails
     without one. A site's file has one writer, `SiteFileChange` (`control/site_files.*`: whole or not at all, undone when the
     reload refuses it; `with_sum` and `changed_by_hand` notice an edit by hand), and one way to reload, `reload_async`.
   - *What if this one file is odd?* A link to nowhere, a pipe, a huge file, a value php-fpm refuses, an address the machine
     does not have (`net/free_bind.hpp`) stop that one site (`read_site_file`, `HeldBack`, `PoolsOutcome::refused`), never a
     start or a reload for the others. A port another program holds still does.
   A site's folder is never one of agensio's own (`provision::site_dir_problem`, `kept_folder`) nor one that holds more than
   the site (`holds_more`); the trash moves and removes by descriptor (`Spot`, `kept_spot`).

Still to do (roadmap phases E and H): request-body
limits and timeouts once bodies exist, security response headers option (HSTS,
nosniff), TLS ticket key rotation and OCSP, access log with fail2ban-friendly format,
privilege drop, fuzz targets for every new parser (chunked, FastCGI), h1 compliance suite.

## Benchmark protocol (phase 1)

- Same static docroot for every server: 1 KB `index.html`, 100 KB CSS/JS-like file,
  10 MB binary, and a 404 URL.
- `bench/run.sh` runs the servers one at a time on native macOS (brew nginx and caddy), plain
  HTTP and HTTPS with the same self-signed cert (`bench/certs/gen-cert.sh`), docroot from
  `bench/gen-www.sh`. Ports: agensio 8080/8443, nginx 8081/8444, caddy 8082/8445.
- **Single worker by default** (`-w 1`): agensio `workers`, nginx `worker_processes`, Caddy
  `GOMAXPROCS` all get the same count, and wrk runs with 4 threads (`-t`). Workers plus wrk
  threads must stay well under the core count, otherwise wrk steals CPU from the server
  and the run measures the load generator. Configs are generated per run from the
  templates `bench/agensio.toml` and `bench/nginx.conf` (`@WORKERS@`, `@BENCH@`) into
  `bench/tmp/`; `bench/Caddyfile` is used as is.
- nginx is tuned for static files, not crippled: sendfile, tcp_nopush, open_file_cache
  valid 60 s, keepalive_requests 1M, multi_accept, backlog 4096, session cache and tickets,
  access_log off. Caddy: default `file_server`, admin and auto-https off. Note that Caddy
  with GOMAXPROCS=1 still uses extra OS threads for blocking syscalls, so it is not strictly
  one core; it wins the plain 10 MB stream that way.
- Default matrix: `/` (1 KB) and `/style.css` (100 KB) at 64 and 256 connections, `/big.bin`
  (10 MB, above the cache limit, streamed) at 16. Body checksums are verified against disk
  before each measurement. Raw wrk output lands in `bench/results/raw/<stamp>/`.
- Later: Docker Compose on Linux (adds Apache httpd event MPM and `SO_REUSEPORT` numbers),
  30 s runs with three repetitions and medians.
- **HttpArena** (https://www.http-arena.com, the public board with an infrastructure tier where
  nginx, Caddy and h2o are ranked as web servers): `bench/httparena/agensio/` is agensio's
  entry (Dockerfile building the tag, two configs because `protocols` is server-wide and the
  arena wants h1-only TLS on 8081 next to h2 on 8443, `meta.json`, README), copied
  into `frameworks/agensio/` of a HttpArena pull request without `Dockerfile.local`
  (the local driver's variant that builds the working tree). `bench/httparena/local.sh` runs the
  arena's own `validate.sh` and `benchmark-lite.sh` here inside Docker-in-Docker (the host's
  8080-8082 are taken and the harness restarts the Docker daemon). First run,
  `bench/results/httparena-lite-20260924-0147.md`: validator 23/23; pipelined agensio 4.77M
  req/s, nginx 4.65M, h2o 5.65M; the static rows are bandwidth-bound and agensio moves 16-19
  GB/s against nginx's 10-13 at equal CPU, but every static request asks for `br` and nginx
  serves the `.br` twin (15 KB per response against our 58-60), so agensio sits at 0.36-0.42 of
  nginx's req/s there until pre-compressed siblings are served. With the twins served (same
  file, rerun section; A/B against alpha.20 flat, `ab-20260923-232326.md`): static-h2 955k
  req/s against nginx's 846k and static-tls 687k against 635k at the same 15 KB per
  response, pipelined 4.95M against 4.65M (h2o 5.65M). Workers: one per CPU thread of the
  container's cpuset (`nproc`), like nginx and h2o; measured with the server pinned to six
  cores plus SMT siblings and the load generators elsewhere, 12 workers beat 6 by 1.53 on
  pipelined, 1.34 on static-h2 and 1.05 on static-tls (same file, SMT section), so the
  siblings are worth using and the CPU column is thread time, not per-request cost. The
  lite mode shares all cores with the load generators; `SERVER_CPUS`/`LOAD_CPUS` of the
  driver pin them apart. The infrastructure tier scores
  nine profiles; the two HTTP/3 rows need phase I. The handler step (2026-09-24): `handler =
  "httparena"` (`src/handlers/httparena.*`, `-DAGENSIO_HTTPARENA=ON`, refused by a build
  without it) answers `/baseline11`, `/baseline2`, `/json/{count}` and `/pipeline`
  in-process from a dataset given as a location option, the arena's rule for an
  infrastructure entry; `protocols` per `[[site]]` (sites on one address agree) gives the
  8081 h1-only TLS port next to 8443 h2 in one process; `workers = 0` counts the affinity
  mask (`core/cpus.hpp`), so a cpuset gives its own count. The entry now subscribes to all
  nine non-h3 profiles; validator 70/70. Nine-row run (same file, handler section): ahead of
  nginx on eight rows, level on limited-conn (a three-way tie at 2.05M, bound by the
  loopback's connection churn); pipelined 5.78M with the handler alone (h2o 5.65M, nginx
  4.65M), json-tls 1.22M (nginx 1.07M, h2o 0.87M), baseline-h2 3.53M (nginx 3.00M), where h2o
  does 12.4M at 25 bytes per response on the wire against our 64 and 0.75 µs per request
  against our 3.3. Profiled (`bench/h2/profile.sh`, same file, cause section): one
  `sendmsg` per 2.4 answers because a cycle starts as soon as one stream is ready and the
  write completes inline, 61 % of cycles in the kernel; a 48-byte HEADERS block per answer
  (server and date literals) against h2o's 7 (dynamic table). Write batching done
  (`Writer::Hold` across a read's frame loop, small cycles coalesced into one buffer,
  design 6.6): one send per 57 answers, pinned baseline-h2 3.26M to 7.55M req/s at 927 %
  (h2o 11.06M at 754 %, load-bound), the ten-stream A/B rows at 0.35 of alpha.20's CPU
  per request, single-stream and HTTP/1 rows flat (`ab-20260924-011552.md`). Dynamic-table
  head done (`hpack::Encoder`, design 6.2.1): the handler's block 48 to 8 bytes, pinned
  baseline-h2 8.46M at 1042 % (h2o 11.06M at 754 %, load-bound; 0.29 of it at the start,
  0.76 now), one worker 1.54M h2c / 1.62M TLS; TLS cycles capped at 64 KB of body (256 KB
  cycles cost static-h2 9 % once every cycle was full); A/B `ab-20260924-075048.md`
  ten-stream rows 0.37-0.39, the rest flat. Per-request steps (same day, four, each
  profiled against h2o's entry on one thread under the same load,
  `bench/httparena/profile-h2o.sh`, h2o 2.60M req/s over TLS): the clock once per socket
  event, the stream pool at the concurrency limit, O(1) stream bookkeeping, no allocation
  for the handler's continuation (1.42M to 2.44M one worker over TLS); HPACK decode and
  encode fast paths, the router's and normaliser's shortcuts, the handler's HTTP/2 tail
  prebuilt (3.04M); the write cycle as one buffer, a read's answers in one send (3.30M,
  3.97M on h2c); requests decoded into a per-connection scratch with exact-size arenas
  per stream (3.48M, and the pool's memory 647 to 441 MiB on 512 connections with a
  hundred streams each); emit at respond (a complete small answer into the cycle's
  buffer inside the frame loop, its stream closed and pooled at once): twelve workers
  pinned 2030 cycles per request against h2o's 3100, IPC 3.20 against 2.74, 68 MiB
  resident, one worker 3.60M; the field rules once per table entry and the handler's
  head for the protocol in use: one worker 3.99M, 1315 cycles per request against h2o's
  2054, twelve workers 1905 against 3210. The pinned row on this box is 11.9-12.0M
  against h2o's 12.3-12.9M with two thirds of agensio's CPU idle: the twelve-thread load
  generator bounds it (h2load at 1200 % against either server). In the arena's own
  harness (all rows rerun, same file): level with h2o on baseline-h2 (12.39M against
  12.29M) and the HTTP/1 rows, ahead on json-tls and static-h2, 4.2-4.4 times nginx on
  the HTTP/2 baselines. A/B `ab-20260924-130317.md`: ten-stream rows 0.24-0.27,
  single-stream 0.87-0.91, HTTP/1 0.93-1.00. Two fixes found by the suites on the way:
  the control handler's body step captured itself (a leak per request with a body) and
  the TLS-off build did not compile.
- Verify correctness before speed: responses must be byte-identical in body and carry
  `Content-Length`, `Content-Type`, `Date`, `Last-Modified`, `ETag`.

## Decisions

| Topic | Options | Status |
|---|---|---|
| Config format | TOML via vendored toml++ | decided 2026-09-15 |
| Language standard | C++20 (Debian 12 GCC 12 compatibility; no `std::format`) | decided 2026-09-15 |
| Async style | Asio callbacks with lambdas; coroutines may be measured later | decided 2026-09-15 |
| Threading | one `io_context` per worker; `SO_REUSEPORT` on Linux, shared acceptor elsewhere | decided 2026-09-15 |
| Cache sharing | shared store + lock-free per-worker index of `shared_ptr` entries | decided 2026-09-15 |
| License | MIT | decided 2026-09-15 |
| Benchmark host | native macOS via brew (nginx, caddy, wrk), plain and TLS; Docker/httpd later | decided 2026-09-15 |

## Roadmap

`docs/design-v1.md` is the draft of version 1's scope (2026-11-13, nothing decided until the owner answers its
section 7): the RFC conformance and security rows first, one failing test and one commit each, then the features
every established server has, then what applications and administrators expect, the readiness work and the
stages; `reports/Web server v1 readiness 2026.md` is the research under it. `docs/ROADMAP.md`'s checkboxes were
held to the code the same day (lines starting "Audit 2026-11-13").

See `docs/ROADMAP.md`, lettered in execution order (renumbered 2026-09-17): A core refactor
(streams, bodies, router; A1-A3 done), B methods beyond GET/HEAD, C PHP/FastCGI (Laravel,
Statamic, WordPress), D reverse proxy (WebSocket, CGI; Rails, Node, Python, Java, Go apps),
E rest of HTTP/1.1 and hardening, F control API and agentic/MCP, G HTTP/2 via nghttp2,
H production hardening, I HTTP/3 via ngtcp2+nghttp3. Real applications come before Range,
compression and the control API so the body model, router and upstream design are validated
first; section 6 of the roadmap lists the application matrix. One step at a time, each gated
by an A/B on the Debian machine and the tests.
