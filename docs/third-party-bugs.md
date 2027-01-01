# Third-party bugs agensio works around

Bugs in code agensio does not own (php-fpm, OpenSSL, Asio, the kernel, the applications it
hosts) that changed what agensio does: a default, a check, a warning, a limit. Each entry says
what the bug is, how it showed here, what agensio does about it and where, and what to change
once upstream fixes it, so the workaround can be revisited instead of living on unexamined.

A change that works around a third-party bug adds its entry here in the same commit.

## How to check them

When asked to check the third-party bugs:

1. For every entry under **Open**: open each link; read the status, the latest comments and any
   linked pull request; then search the project's current tracker with the entry's search terms
   (php-src moved from bugs.php.net to GitHub issues in 2021, so a fix may live under a new
   number), and its changelog (for PHP: `NEWS` in php-src, the release announcements).
2. Fixed: note the first release that carries the fix and when the distributions agensio is
   installed on ship it (Debian stable, Ubuntu LTS, RHEL), then follow the entry's **When fixed**
   steps. Those are proposals to discuss with the owner, not changes to make on the spot.
3. Still open: say what moved since the last check (a comment, a patch, a maintainer's word).
4. Update **Last checked** and **Status** of every entry looked at, move a fixed one whose
   follow-up is done to **Checked: fixed upstream**, and report a short table: entry, status,
   what changed, what is proposed.

## Open

### php-fpm: `pm = ondemand` forks too few children for connections that arrive together

- **Upstream:** [bug #69724](https://bugs.php.net/bug.php?id=69724) "pm.ondemand forks fewer child
  workers than it should" (2015-05-28, PHP 5.5.25; patches attached, the last 2016-11-24;
  unassigned and Open since 2017-10-24); [bug #72935](https://bugs.php.net/bug.php?id=72935)
  "ONDEMAND: Race condition causes incoming connections hang" (2016-08-24, PHP 5.6.25, Open; its
  reporter calls it a possible duplicate of #69724); [PR #1308](https://github.com/php/php-src/pull/1308),
  the proposed fix (level-triggered polling, the parent taking the listening socket out of its poll
  set until a child reports its `accept()` through a per-pool pipe), closed unmerged on 2017-01-06
  because it targeted a security-only branch; in December 2024 the FPM maintainer (bukka) wrote on it
  that he had picked the issue up, "not too thrilled about introducing new pipes but can't currently
  think about better solution". No newer php-src issue or pull request found.
- **Last checked:** 2026-10-11. **Status:** open, unfixed in PHP 8.4.
- **The bug** (php-src PHP-8.4): php-fpm registers an ondemand pool's listening socket with an
  edge-triggered event (`FPM_EV_EDGE`, `EPOLLET`; `fpm_children_create_initial` in
  `sapi/fpm/fpm/fpm_children.c`) and on each event forks one child, none if a child is waiting in
  `accept()` (`fpm_pctl_on_socket_accept` in `fpm_process_ctl.c`). Connections arriving together
  can raise one event between them, so one child. Without keep-alive that costs a request's wait:
  the child that finishes calls `accept()` again and takes the missed connection. With FastCGI
  keep-alive (`FCGI_KEEP_CONN`) it does not: a child on a kept connection never calls `accept()`
  again while the connection stays open (`fcgi_accept_request` in `main/fastcgi.c`), so the missed
  connections wait in the socket's backlog until the next new connection, or until the web server
  gives up.
- **How it showed in agensio:** the alpha.66 report. Production (a Drupal site, generated pool,
  `ondemand`, 8 children): two bursts of about 120 requests within a second, each ending with
  exactly 4 x 504 at `read_timeout` (60 s); the same on alpha.56 and alpha.65. Every generated pool
  was `ondemand` with `keep_conn = true`. Reproduced with `bench/php/pool.sh`: 120 requests of a
  150 ms script over 30 connections, 3 to 5 x 504 per burst.
- **How agensio handles it** (0.1.0-alpha.67):
  - a generated pool with `pm = "ondemand"` (the default) gets `keep_conn = false` unless the site
    file sets it; `static` and `dynamic` keep it, their children waiting in `accept()`
    (`src/config.cpp`, the generated pool's FastCGI defaults);
  - `keep_conn = true` set by hand on a generated `ondemand` pool is a warning from `-t`, the error
    log and health, `php_keep_conn_ondemand` (`access_notices` in `src/config.cpp`, its fix in
    `src/control/commands.cpp`);
  - tests: `tests/pools.sh`, a burst on a cold `ondemand` pool and on a `dynamic` one; unit checks
    in `tests/tests.cpp` (the defaults, the warning once per pool);
  - documented in `docs/configuration.md` (the `php` keys table, `keep_conn`; the per-site users
    section), `docs/examples/php.md`, `docs/design-per-site-users.md`, the reference row of
    `keep_conn` (`docs/keys.md`), the MCP health text;
  - measured (`bench/results/php-pool-20261011-103217.md`, the two builds alternated): the burst
    from 3 to 5 x 504 to none (2.41 s); keep-alive off costs about 11 us of CPU per request
    (agensio 7.0 to 11.4, php-fpm 24.5 to 31.4 on a script that only echoes, 142k to 87k req/s
    there, under 0.5 % of a request that runs an application) and cuts p99 from 1.75 ms to 0.21 to
    0.31 ms (with keep-alive a child leaving after `pm.max_requests` breaks a kept connection).
  - What other servers do: nginx (`fastcgi_keep_conn off`), h2o (`fastcgi.timeout.keepalive: 0`),
    Apache `mod_proxy_fcgi` (no reuse unless `enablereuse=on`) and Caddy (a connection per request,
    no FastCGI keep-alive at all) open a connection per request by default, which is why the bug
    rarely shows behind them.
- **When fixed:**
  1. Note the first PHP release with the fix and when Debian stable and Ubuntu LTS ship it.
  2. On that PHP, run `bench/php/pool.sh BIN -m ondemand -o 'keep_conn = true'`: the burst must show
     no 504 with keep-alive.
  3. Then decide with the owner: keep-alive back for `ondemand` pools whose php-fpm carries the fix
     (the pool's `version`, `php-fpmX.Y -v`), the default staying off for older ones; or keep it
     off, since the 2026-10-11 measurement also showed a better p99 without it and a cost that only
     a near-empty script notices.
  4. Either way: the `php_keep_conn_ondemand` warning (only for a php-fpm without the fix, or
     removed), `tests/pools.sh`, the documents above, the CHANGELOG.
- **Search terms:** `ondemand`, `FPM_EV_EDGE`, `EPOLLET`, `fpm_pctl_on_socket_accept`, `69724`,
  `72935`; the history of `sapi/fpm/fpm/fpm_process_ctl.c` and `fpm_children.c`; `NEWS` lines under
  "FPM".

### php-fpm: a child holding a kept connection is killed after `request_terminate_timeout` with no request

- **Upstream:** [bug #78405](https://bugs.php.net/bug.php?id=78405) "FPM with keepalive: Kills worker
  when no request is seen for $terminate_timeout" (2019-08-12, PHP 7.3.8, moved to 8.1.3; Verified
  2022-02-25, "definitely caused by fastcgi_keep_conn being enabled"); its fix,
  [PR #8163](https://github.com/php/php-src/pull/8163) "only terminate workers that are actually
  running code", closed unmerged as stale on 2023-12-21.
- **Last checked:** 2026-10-11. **Status:** open.
- **The bug:** a child waiting on its kept connection between requests is still timed as if running
  the last request; when `request_terminate_timeout` passes before the next request on that
  connection, the master kills it ("execution timed out ... terminating" with no script). Bug
  #69860 (below) fixed the same timer for a request that does arrive; this is the case where none
  does.
- **How it affects agensio:** a generated pool never writes `request_terminate_timeout` (php-fpm's
  default is 0, off) and `extra` only sets `php_admin_value`, so generated `static` and `dynamic`
  pools, which keep their connections, are not exposed. A pool you run, with `keep_conn = true` set
  by hand and `request_terminate_timeout` in its file, is: the killed child closes the kept
  connection, agensio retries a GET or HEAD once on a dead reused connection, and another method
  answers 502. Not seen in a report yet.
- **How agensio handles it:** nothing in code; `keep_conn` is off by default for a pool agensio does
  not generate (`docs/examples/php.md` says when to turn it on). A possible step if it is ever seen:
  name `request_terminate_timeout` in that recipe's conditions for `keep_conn`.
- **When fixed:** nothing to change here; move the entry to the fixed list.
- **Search terms:** `78405`, `request_terminate_timeout keepalive`, `fpm_request_check_timeouts`.

### libbrotli: a metadata meta-block of one byte is written without its length

- **Upstream:** google/brotli commit
  [04f294b18a](https://github.com/google/brotli/commit/04f294b18a1695a6052db26becb85bde1b8ae4a4) "Fix
  emitting 1-byte long metadata block" (2023-01-29, no issue or pull request attached), first released
  in [v1.1.0](https://github.com/google/brotli/releases/tag/v1.1.0) (2023-08-31). Debian 12 ships
  1.0.9-2+deb12u1 and Ubuntu 22.04 1.0.9-2ubuntu0.1, both without it; Debian 13, Ubuntu 24.04, Fedora
  and Arch ship 1.1.0 or later.
- **Last checked:** 2026-11-07. **Status:** fixed in 1.1.0; unfixed in Debian 12 and Ubuntu 22.04.
- **The bug:** `WriteMetadataHeader` in `c/enc/encode.c` sizes the length field of a metadata
  meta-block (RFC 7932 9.2: `MSKIPBYTES`, then `MSKIPLEN - 1`) as `nbits = (block_size == 1) ? 0 : ...`,
  so a block of one byte gets `MSKIPBYTES = 0`, which means an empty block, followed by the byte the
  decoder then reads as the next meta-block's header. Every decoder, 1.0.9's and 1.1.0's alike, refuses
  the stream. 1.1.0 has `? 1 :`.
- **How it showed in agensio:** the release run of 0.1.0-alpha.140 (its `packages` job builds on
  Ubuntu 22.04) failed one check of the compressed-body tests; on 22.04 the unit tests failed one run
  in eight, at five different checks, always a brotli answer that did not decode from its first byte.
  Every padding length was then tried: only 1 failed, buffered and in pieces, and a standalone program
  showed the 1.0.9 encoder's output 72 bytes where 1.1.0's is 73. In production: since 0.1.0-alpha.118
  (`compress_signed_in`) and on every compressed answer since alpha.119, an application's answer
  (PHP, proxied, CGI) compressed with brotli carries a padding of 0 to 32 bytes drawn per answer as
  such a block, so on a host with libbrotli 1.0.9 (the .deb links the host's library) one brotli answer
  in 33 was a body the browser could not decode. Static files' cached copies carry no padding and were
  never affected.
- **How agensio handles it:** since 0.1.0-alpha.141 the padding's block is never one byte long, on any
  library: a padding of 1 is sent as 2 (`brotli_padding` in `src/compress.cpp`, used by
  `brotli_buffered` and the stream encoder's brotli branch). The length still differs from answer to
  answer; 2 is drawn twice as often as any other length. `test_stream_encoder` decodes every padding
  length in every coding, buffered and in pieces, and holds brotli's padding of 1 to the bytes of 2, so
  the workaround is checked on hosts with a fixed library too.
- **When fixed:** once no distribution the packages support ships libbrotli before 1.1.0 (Ubuntu 22.04's
  standard support ends in April 2027, Debian 12's LTS in June 2028), `brotli_padding` can go; it costs
  one comparison per answer, so keeping it is also fine. Before removing it, run the padding test on the
  oldest supported distribution.
- **Search terms:** `metadata block`, `WriteMetadataHeader`, `MSKIPBYTES`, `EMIT_METADATA`.

### OpenSSL: `SSL_free_buffers` frees a read buffer that is still in use

- **Upstream:** [CVE-2024-4741](https://openssl-library.org/news/secadv/20240528.txt), OpenSSL's
  advisory of 2024-05-28, severity low. Fixed in 3.0.14, 3.1.6, 3.2.2 and 3.3.1 (and 1.1.1y for
  premium support); every later branch carries the fix. Distributions patched older releases
  without renumbering them: Ubuntu 22.04 ships 3.0.2 and 24.04 ships 3.0.13, both with the fix
  backported.
- **Last checked:** 2026-11-14. **Status:** fixed upstream; libraries numbered below the fix are
  still installed.
- **The bug:** `SSL_free_buffers` is meant to succeed only when the buffer for incoming records is
  idle. It freed the buffer in two cases where it was in use: a record's header had been received
  and processed and its body had not arrived, and a whole record had been processed of which the
  application had read only part. A use after free on the next read.
- **How it showed in agensio:** it did not. It was read in the advisory while agensio's first call
  of the function was written (0.1.0-alpha.147: an idle TLS connection gives back OpenSSL's read
  and write buffers). The first case is reachable from the network: a client sends exactly the five
  bytes of a record header and waits past the idle shed. `SSL_has_pending()`, which agensio asks
  first, shows bytes that wait unprocessed and not a header already processed.
- **How agensio handles it:** `BasicTlsStream::shed` (`src/tls_stream.hpp`) calls
  `SSL_free_buffers` only when `tls::free_buffers_safe()` says the loaded library carries the fix by
  its release number (`free_buffers_fixed` in `src/core/openssl_compat.cpp`, held to the advisory's
  versions by the unit test). On a library numbered below it, patched or not, an idle TLS connection
  gives back agensio's own 17 KB staging buffer and keeps OpenSSL's two (about 33 KB). Nothing on
  the request path. `test_tls_stream_shed` sheds with half a record arrived and reads it whole after.
- **When fixed:** once no supported distribution ships an OpenSSL numbered below the fix (Ubuntu
  22.04's standard support ends in April 2027, 24.04's in 2029), the check can go. Sooner, a
  distribution's patched release could be recognised by name; that was not built, since it trades
  33 KB per idle TLS connection against trusting a version string.
- **Search terms:** `SSL_free_buffers`, `CVE-2024-4741`, `ssl3_release_read_buffer`.

### Asio: a short read hides the peer's end with `reset_edge_on_partial_read`

- **Upstream:** not reported. The proposal, its reproduction and a patch are in
  `docs/design-asio-reset-edge.md`; sending it (an issue on `github.com/chriskohlhoff/asio`) is the
  owner's decision. The setting exists since Asio 1.37.0; 1.38.2 is unchanged.
- **Last checked:** 2026-12-03. **Status:** open, not reported.
- **The bug:** with `reactor.reset_edge_on_partial_read=1` (epoll only), a read that returns less than
  its buffer stops the reactor's speculative reads until the next `EPOLLIN` edge
  (`reactive_socket_recv_op.hpp`, `done_and_exhausted`; `epoll_reactor.ipp`, `start_op` and
  `perform_io`). When the peer's last bytes and its FIN arrive in one edge, the end of the stream is
  never read: no edge follows, and Asio registers no `EPOLLRDHUP` to know it is pending.
- **How it showed in agensio:** step 1 of `docs/design-proxy-cost.md` turned the setting on for the
  workers on 2026-12-03: two `recv` calls fewer per proxied request and 1 to 14 % less CPU per request
  on every row of the A/B, then `tests/proxy-streaming.sh` hung on answers delimited by their origin's
  close (4 to 8 of 24 a run).
- **How agensio handles it:** the setting stays off (`src/core/worker_context.hpp`, alpha.153);
  `test_worker_context` fails with it on, in both cases the proposal's reproduction has. Nothing on the
  request path.
- **When fixed:** section 8 of `docs/design-asio-reset-edge.md`: the setting on for an Asio version that
  carries the fix, by `ASIO_VERSION`, after the unit test, the integration suite, the A/B and the profile.
- **Search terms:** `reset_edge_on_partial_read`, `EPOLLRDHUP`, `done_and_exhausted`,
  `try_speculative_`.

### Linux: another account can open a UDP port that is taken (CVE-2026-146253)

- **Upstream:** CVE-2026-146253, published 2026-12-22 ([Red Hat](https://access.redhat.com/security/cve/CVE-2026-146253),
  7.8, Important; [Debian](https://security-tracker.debian.org/tracker/CVE-2026-146253)): "udp: only quit inuse scan
  early on identical SO_REUSEPORT sockets", fixed in 7.4-rc5 (commit `d77700039d09`).
- **Last checked:** 2026-12-28. **Status:** fixed upstream; Debian 12 and Debian 13 listed as vulnerable without a fixed
  version, sid fixed. No page read says which stable versions have it.
- **The bug:** when a UDP socket with `SO_REUSEPORT` is bound, the kernel stops looking for a conflict at the first
  socket of the same account, also one on another address of the port. A socket of its own there lets an account past
  a port that belongs to somebody else.
- **How it showed in agensio:** found while closing the same door on agensio's side (0.1.0-alpha.174, N1 of
  [security-findings.md](security-findings.md)). On Debian 13's 6.12.122 another account still opened the HTTP/3 port of a
  server on one named IPv4 address and got its packets, 20 of 20. Refused with `[::]` and `0.0.0.0`, agensio's defaults,
  and with a named IPv6 address. A program that sets no option at all has it the same way.
- **How agensio handles it:** it does not, no option of ours changes it. The packets are encrypted, so HTTP/3 stops there
  and nothing is read. The changelog names it.
- **When fixed:** nothing to change in agensio; say in this entry which kernel Debian and Ubuntu ship it with.
- **Search terms:** `udp_lib_lport_inuse`, `SO_REUSEPORT`, CVE-2026-146253.

### python-h2: any frame after a GOAWAY is a protocol error, an answer the GOAWAY allows included

- **Upstream:** [issue #1181](https://github.com/python-hyper/h2/issues/1181) "Support graceful
  connection close" (2019-01-23, open); [issue #1199](https://github.com/python-hyper/h2/issues/1199)
  "ProtocolError on receive_data after connection is closed" (2019-09-03, open, reports from gRPC and
  Prefect users); [pull request #1346](https://github.com/python-hyper/h2/pull/1346) "Support graceful
  shutdown after receiving GOAWAY(NO_ERROR)" (opened 2026-11-08, open, under review on 2026-11-24).
  The latest release, 4.4.1 (2026-08-03), predates it; Debian 13 ships 4.2.0.
- **Last checked:** 2026-12-06. **Status:** open.
- **The bug:** `H2Connection` moves to `ConnectionState.CLOSED` when it receives a GOAWAY, and every
  frame after it raises `ProtocolError: Invalid input ConnectionInputs.RECV_HEADERS in state
  ConnectionState.CLOSED` (h2/connection.py, the transition table of `H2ConnectionStateMachine`).
  RFC 9113 6.8 lets the streams up to the GOAWAY's last id complete ("Activity on streams numbered
  lower than or equal to the last stream identifier might still complete successfully"), so the
  answer to a request the server named in its GOAWAY is lost. httpx's HTTP/2 rests on it (httpcore).
- **How it showed in agensio:** 0.1.0-alpha.20 (df996889) drove the request cap and a retired listener
  over HTTP/2 in `tests/reload.sh` with a python-h2 client (`tests/h2/reload_client.py`), and sent the
  GOAWAY after the stream in flight so the client could read its answer; the reason was not written
  down until 2026-12-06, when the memory-safety review's M22 asked why the GOAWAY waited. Reproduced
  then with 4.2.0: a GOAWAY naming stream 1, then stream 1's HEADERS, raises the error above.
- **How agensio handles it:** the GOAWAY of `max_requests_per_connection` and of a listener that left
  the configuration waits for the streams in flight (`leave_after_streams` in
  `src/http2/connection.hpp`), so a client that sends each request after the answer before it never
  receives a frame after a GOAWAY; a stream the client opens meanwhile sends the GOAWAY at once
  (`open_stream`, 0.1.0-alpha.158), so a browser moves to a new connection. A python-h2 client with
  requests in flight when the cap falls still loses their answers, as it does against nginx, which sends
  its GOAWAY when the cap's stream opens (`bench/results/h2-goaway-refusals-20261206-170115.md`).
  `tests/h2-goaway.py` row `sequential-at-cap` holds the deferral.
- **When fixed:** once a python-h2 release that reads the streams up to a GOAWAY's last id is in the
  distributions (Debian stable at least), the GOAWAY could go when the cap's stream opens, as nginx's
  does, and `leave_after_streams` and the row would change with it; check `tests/reload.sh` and the row
  against that release first. Nothing on the request path either way.
- **Search terms:** `GOAWAY`, `ConnectionTerminated`, `RECV_HEADERS in state ConnectionState.CLOSED`,
  `graceful shutdown`, `is_in_graceful_shutdown`.

### UBSan: with no descriptor free a sound object has an "invalid vptr"

- **Upstream:** LLVM review [D117793](https://reviews.llvm.org/D117793) "Fix for spurious UBSan reports when no file
  descriptors are available" (2022-01-20), left at "Needs Revision". GCC's libsanitizer is a copy of LLVM's.
- **Last checked:** 2026-12-28. **Status:** open; seen with Debian 13's GCC 14.2.
- **The bug:** before it reads an object's type, UBSan asks whether the memory can be read by writing it into a pipe it opens
  for that (`IsAccessibleMemoryRange`, `sanitizer_posix_libcdep.cpp`). With no descriptor free the pipe fails and the
  object is reported: "member call on address ... object has invalid vptr".
- **How it showed in agensio:** the last row of `tests/long-queue.py` on the sanitizer build only (0.1.0-alpha.175), a
  test that leaves the server without descriptors. A program of ten lines without agensio reports the same.
- **How agensio handles it:** that test passes over the lines "runtime error: member call on address"; every other report
  fails it. Nothing of it is in the server, and no release is built with UBSan.
- **When fixed:** take the exception out of the test. LLVM's current code ends the program when the pipe fails
  (`CHECK_EQ(0, pipe(fds))`): once GCC has that copy, the tests that take the descriptors away (`long-queue`,
  `no-descriptor`, `cgi-start-fails`) may end on the sanitizer build and would have to be left out there.
- **Search terms:** `IsAccessibleMemoryRange`, `EMFILE`, `invalid vptr`.

## Checked: fixed upstream

- **php-fpm [bug #69860](https://bugs.php.net/bug.php?id=69860)** "php-fpm process accounting is
  broken with keepalive" (2015-06-17, PHP 5.5.26): a request arriving on a kept connection did not
  reset the child's start time, so the slow log and `request_terminate_timeout` counted across
  requests and killed good children. Fixed by commit `9814be4` (PRs #1426, #1427), closed
  2017-02-11; PHP 7.2 and later carry it, so the keep-alive agensio uses with `static` and
  `dynamic` pools is safe from it. Checked 2026-10-11; #78405 above is what remains.
- **toml++ [#242](https://github.com/marzer/tomlplusplus/issues/242)**: the library's limit on nested values
  (`TOML_MAX_NESTED_VALUES`) counted arrays and inline tables, not a dotted key or a table's header with many parts, and
  it calls itself once a level, so one such file used up the stack. 3.5.0 counts them all, 128 levels at most.
  agensio had 3.4.0 and carries 3.5.3 since 0.1.0-alpha.176 (`docs/security-findings.md` H5); the row "tables inside
  tables without end" of `tests/isolation.sh` holds it. Since 3.5.0 the library reads TOML 1.1 unless told otherwise;
  `CMakeLists.txt` tells it 1.0. Checked 2027-01-01.

## A new entry

```
### <project>: <the bug in one line>

- **Upstream:** links (tracker issue, pull request), dates, versions, status in its own words.
- **Last checked:** date. **Status:** open | fixed in <release>.
- **The bug:** the mechanism, with the source files and functions when known.
- **How it showed in agensio:** the report, the symptom, the reproduction.
- **How agensio handles it:** what changed (version), with the files, the warnings or health codes,
  the tests, the documents and the measurements.
- **When fixed:** what to reconsider or undo, and how to verify it first.
- **Search terms:** for the next check.
```
