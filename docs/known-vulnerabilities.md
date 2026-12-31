# Other servers' vulnerabilities, and agensio

The published vulnerabilities of Apache httpd, Caddy, h2o, HAProxy, lighttpd and nginx, newest first, and for
each one whether agensio was checked for the same mistake, in which version and how. A scanner cannot do
this: it knows a product by its name and version. Each entry is read as a question, "can this happen in
agensio's code?", and answered with a request that was sent, a test that ran, or the code that was read.

This page is made by `scripts/known-vulnerabilities.py` from `tests/known-vulnerabilities/list.tsv` and
`tests/known-vulnerabilities/checks.tsv`; do not edit it by hand.

```
scripts/known-vulnerabilities.py update        # download the lists, add what is new
scripts/known-vulnerabilities.py todo 20       # the newest twenty not checked yet
scripts/known-vulnerabilities.py check CVE-2026-1 safe test "tests/x.py, row y"
tests/outside/run.sh http11probe               # an outside tool: http11probe, http-garden, testssl, h3spec, slowhttptest
```

- **not affected**: the same mistake was looked for and is not there.
- **was affected, fixed**: it was there, and is fixed since the version named.
- **under review**: something was found and is being decided; the details come with the fix.
- **no such feature**: agensio has nothing of the kind (a module, a platform). Look again when it gets one.

A check is good for the version it was made in. Checking an entry again in a later version adds a line, so the
versions it was checked in all stay on the page. The work stops at the first finding, which is reviewed with the
owner before anything else is checked.

What agensio itself had, by the kind of mistake, is in [security-findings.md](security-findings.md).

## Where it stands

| Server | Published | not affected | was affected, fixed | under review | no such feature | not checked yet |
|---|---|---|---|---|---|---|
| Apache | 305 | 38 | 3 | 0 | 37 | 227 |
| Caddy | 30 | 18 | 7 | 0 | 5 | 0 |
| h2o | 46 | 23 | 4 | 0 | 12 | 7 |
| HAProxy | 36 | 8 | 0 | 0 | 0 | 28 |
| lighttpd | 35 | 1 | 0 | 0 | 0 | 34 |
| nginx | 84 | 29 | 0 | 0 | 21 | 34 |
| **All** | 536 | 117 | 14 | 0 | 75 | 330 |

## The outside tools, every run

| Date | agensio | Tool | Result | What it said |
|---|---|---|---|---|
| 2026-12-27 | 0.1.0-alpha.173 | http11probe | was affected, fixed | 206 of 206 scored tests pass, a Host that is not a name and a port refused; 21 warnings, [the run](../tests/outside/results/0.1.0-alpha.173-20261227-http11probe.txt) |
| 2026-12-27 | 0.1.0-alpha.172 | http11probe | under review | 204 of 206 scored tests pass, two under review; 21 warnings, [the run](../tests/outside/results/0.1.0-alpha.172-20261227-http11probe.txt) |

## Checked, of other programs

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2026 | other | [CVE-2026-88008](https://www.cve.org/CVERecord?id=CVE-2026-88008)  |  | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | Traefik: `Upgrade: h2c` was passed on to an application, whose tunnel then passed the site's rules (docs/security-findings.md O1): `tests/upgrade-protocols.py` |
| 2024 | other | [CVE-2024-27983](https://www.cve.org/CVERecord?id=CVE-2024-27983)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: CONTINUATION frames counted, `http2/connection.hpp` |
| 2024 | other | [CVE-2024-22189](https://www.cve.org/CVERecord?id=CVE-2024-22189)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `quic/connection.hpp` |
| 2024 | other | [CVE-2024-1410](https://www.cve.org/CVERecord?id=CVE-2024-1410)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `quic/connection.hpp` |
| 2023 | other | [CVE-2023-49295](https://www.cve.org/CVERecord?id=CVE-2023-49295)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `quic/connection.hpp` |
| 2020 | other | [CVE-2020-11080](https://www.cve.org/CVERecord?id=CVE-2020-11080)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019 | other | [CVE-2019-18801](https://www.cve.org/CVERecord?id=CVE-2019-18801)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: an HTTP/2 request written for an HTTP/1.1 origin, `handlers/proxy.cpp` |
| 2019 | other | [CVE-2019-11043](https://www.cve.org/CVERecord?id=CVE-2019-11043)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: the script and its path info, `core/script_split.hpp` |
| 2019 | other | [CVE-2019-9518](https://www.cve.org/CVERecord?id=CVE-2019-9518)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019 | other | [CVE-2019-9515](https://www.cve.org/CVERecord?id=CVE-2019-9515)  |  | was affected, fixed | 0.1.0-alpha.158 (2026-12-07, tested) | replies queued for a client that reads nothing had no bound (memory-safety review of 2026-11-19, M22): `tests/h2-goaway.py` |
| 2019 | other | [CVE-2019-9514](https://www.cve.org/CVERecord?id=CVE-2019-9514)  |  | was affected, fixed | 0.1.0-alpha.158 (2026-12-07, tested) | replies queued for a client that reads nothing had no bound (memory-safety review of 2026-11-19, M22): `tests/h2-goaway.py` |
| 2019 | other | [CVE-2019-9512](https://www.cve.org/CVERecord?id=CVE-2019-9512)  |  | was affected, fixed | 0.1.0-alpha.158 (2026-12-07, tested) | replies queued for a client that reads nothing had no bound (memory-safety review of 2026-11-19, M22): `tests/h2-goaway.py` |
| 2018 | other | [CVE-2018-25103](https://www.cve.org/CVERecord?id=CVE-2018-25103)  |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `http1/parser.cpp`, `core/forwarded.hpp` |
| 2016 | other | [CVE-2016-1247](https://www.cve.org/CVERecord?id=CVE-2016-1247)  |  | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | a start gave the server account what a link in its own folders named (docs/security-findings.md L6): `tests/start-links.sh` |

## 2026

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2026-12-24 | Caddy | [GHSA-vcm3-56cf-hwwg](https://github.com/caddyserver/caddy/security/advisories/GHSA-vcm3-56cf-hwwg) servers.timeouts.read\_body is not applied to HTTP/3, leaving slow-body uploads unbounded | medium | was affected, fixed | 0.1.0-alpha.173 (2026-12-27, tested), 0.1.0-alpha.172 (2026-12-27, tested) | an upload that stops is answered 408 after `body_timeout` over HTTP/3: `tests/h3-body-timeout.py`, run by `tests/integration.sh` |
| 2026-12-24 | Caddy | [GHSA-q34h-28rj-5hjm](https://github.com/caddyserver/caddy/security/advisories/GHSA-q34h-28rj-5hjm) Client Request Headers Override Pinned FastCGI 'env' Values, Allowing Identity Injection | medium | no such feature | 0.1.0-alpha.172 (2026-12-27, code read) | no key sets a PHP variable, so there is none a client's field could replace |
| 2026-12-24 | Caddy | [GHSA-mwj6-mfrc-8vvq](https://github.com/caddyserver/caddy/security/advisories/GHSA-mwj6-mfrc-8vvq) Dot-form request headers bypass Caddy's underscore header filter, enabling CGI/FastCGI/PHP $\_SERVER key spoofing | high | was affected, fixed | 0.1.0-alpha.173 (2026-12-27, tested), 0.1.0-alpha.172 (2026-12-27, tested) | a field named `X.Real.IP` was `HTTP_X_REAL_IP` to PHP: `test_fcgi_http_params`, the proxy row of the unit tests, and three rows of `tests/integration.sh` |
| 2026-12-24 | Caddy | [GHSA-jq3r-fm75-36v3](https://github.com/caddyserver/caddy/security/advisories/GHSA-jq3r-fm75-36v3) Windows file\_server path authorization bypass via NTFS 8.3 short directory name | medium | no such feature | 0.1.0-alpha.172 (2026-12-27, code read) | Windows only; agensio is released for Linux |
| 2026-12-24 | Caddy | [GHSA-c293-7rw2-3gwv](https://github.com/caddyserver/caddy/security/advisories/GHSA-c293-7rw2-3gwv) Windows path-authz bypass via backslash in the path\_regexp matcher (MatchPathRE) | high | no such feature | 0.1.0-alpha.172 (2026-12-27, code read) | Windows only; agensio is released for Linux |
| 2026-12-24 | Caddy | [GHSA-88g7-23pf-hgq3](https://github.com/caddyserver/caddy/security/advisories/GHSA-88g7-23pf-hgq3) Caddy escaped exact path matcher overmatch allows authentication bypass | medium | not affected | 0.1.0-alpha.173 (2026-12-27, tested) | an exact rule compares the whole decoded path, and one written with an escape is refused at load: the advisory's addresses and 238,000 random spellings on a site with one open file under a password, nothing protected answered: `tests/path-spellings.py` |
| 2026-12-24 | Caddy | [GHSA-78xx-29qj-496p](https://github.com/caddyserver/caddy/security/advisories/GHSA-78xx-29qj-496p) handle\_path and uri strip\_prefix may produce non-canonical paths that bypass path-scoped authorization | high | was affected, fixed | 0.1.0-alpha.174 (2026-12-27, tested), 0.1.0-alpha.173 (2026-12-27, tested) | files, `alias` and rewrite rules never had it; behind an `upstream`, Tomcat reads `..;` as a folder up and came past a rule: such an address is answered 400, and the rules read a `;` as Tomcat does: `tests/path-spellings.py`, 297,000 spellings a run, none past a rule; Tomcat 9 and 11 asked by hand |
| 2026-12-09 | Apache | [CVE-2026-141404](https://www.cve.org/CVERecord?id=CVE-2026-141404) mod\_http2 assertion in stream setup | important | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | DATA on a stream the client or the server had reset, after the client's GOAWAY: the stream gets STREAM_CLOSED, the request beside it its answer: `tests/other-servers-flaws.py` |
| 2026-12-09 | nginx | [CVE-2026-141138](https://www.cve.org/CVERecord?id=CVE-2026-141138) Buffer overflow in the ngx\_http\_mp4\_module |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no mp4 module: a video is a file |
| 2026-12-09 | nginx | [CVE-2026-141135](https://www.cve.org/CVERecord?id=CVE-2026-141135) Use-after-free in HTTP/3 with OCSP |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no connection is closed to make room for another: a full worker refuses the new one; no OCSP query and no early data, which a handshake would wait for |
| 2026-12-09 | nginx | [CVE-2026-141133](https://www.cve.org/CVERecord?id=CVE-2026-141133) Memory disclosure via $document\_root |  | not affected | 0.1.0-alpha.174 (2026-12-28, code read) | an address with a NUL is refused before anything uses it (`test_path`, `fuzz_path`, `tests/pseudo-header-bytes.py`), and `root` takes no variables |
| 2026-12-09 | nginx | [CVE-2026-141132](https://www.cve.org/CVERecord?id=CVE-2026-141132) Buffer overflow when using underscores\_in\_headers |  | not affected | 0.1.0-alpha.174 (2026-12-28, code read) | repeated fields are joined in a string that grows, not measured first and copied after; a name with `_` is dropped: `test_fcgi_http_params`, `fuzz_fcgi` |
| 2026-12-09 | nginx | [CVE-2026-141128](https://www.cve.org/CVERecord?id=CVE-2026-141128) Segmentation fault in TLS 1.3 keepalive connections |  | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | no handler is saved and put back: each step of the TLS stream carries its own; key updates that ask for one in return under a 24 MB answer nobody reads, and the next request: both answers whole: `tests/other-servers-flaws.py` |
| 2026-12-09 | Apache | [CVE-2026-140065](https://www.cve.org/CVERecord?id=CVE-2026-140065) mod\_ssl per-directory SSLVerifyDepth bypass | low | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | a client is never asked for a certificate; agensio checks those of origins alone |
| 2026-12-09 | Apache | [CVE-2026-138785](https://www.cve.org/CVERecord?id=CVE-2026-138785) mod\_http2 race condition in allocator | low | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested), 0.1.0-alpha.174 (2026-12-28, code read) | a control command's thread went on after the server's own end; a stop now frees nothing under it: `tests/stop-under-work.py` on the sanitizer build, 12 of 12 rounds failed before, none after |
| 2026-12-09 | Apache | [CVE-2026-138782](https://www.cve.org/CVERecord?id=CVE-2026-138782) mod\_http2 method pseudo-header NULL pointer dereference | important | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | a :method of 8 to 60 KB as second, third or fourth field, in one frame and in five, over HTTP/2 and HTTP/3: 405, or past `max_header_size` 431 or the connection's end: `tests/other-servers-flaws.py` |
| 2026-12-09 | Apache | [CVE-2026-137884](https://www.cve.org/CVERecord?id=CVE-2026-137884) mod\_http2 mmap() use-after-free | moderate | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no file is mapped into memory; a cached file's bytes are held by every answer that sends them (`shared_ptr`) |
| 2026-12-09 | Apache | [CVE-2026-137827](https://www.cve.org/CVERecord?id=CVE-2026-137827) mod\_http2 RCE via host name lookups | critical | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no reverse DNS lookup of a client anywhere (the only lookups are of ACME's and an archive's host, on threads of their own), and all streams of a connection run on one thread |
| 2026-12-09 | nginx | [CVE-2026-137663](https://www.cve.org/CVERecord?id=CVE-2026-137663) Use-after-free when discarding request body |  | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | no subrequests; the nearest cases, a body that comes after a refusal, a redirect, a 401 or a fallback inside the site, and a client gone in the middle of it: `tests/other-servers-flaws.py`, release and sanitizer builds |
| 2026-12-09 | Apache | [CVE-2026-136280](https://www.cve.org/CVERecord?id=CVE-2026-136280) event MPM defer\_linger\_chain UAF | moderate | not affected | 0.1.0-alpha.174 (2026-12-28, code read) | a connection that waits for its client's last bytes holds itself and stays on its own thread, in no list; `tests/last-answer.py` passes on the sanitizer build |
| 2026-12-09 | Apache | [CVE-2026-135118](https://www.cve.org/CVERecord?id=CVE-2026-135118) mod\_authnz\_ldap incorrect authorization with "AuthLDAPCompareDNOnServer ON" and "Require ldap-dn" | low | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no LDAP |
| 2026-12-09 | Apache | [CVE-2026-130902](https://www.cve.org/CVERecord?id=CVE-2026-130902) htcacheclean escalation of privileges | low | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested), 0.1.0-alpha.174 (2026-12-28, code read) | a start gave the server account what a link in its own folders named (docs/security-findings.md L6): `tests/start-links.sh` |
| 2026-12-09 | Apache | [CVE-2026-130807](https://www.cve.org/CVERecord?id=CVE-2026-130807) mod\_ssl UAF in connection shutdown with HTTP/2 | important | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | bytes that are no TLS record, or one that does not open, under six requests at work over HTTP/2 and one over HTTP/1.1: the connection is closed, the server serves on: `tests/other-servers-flaws.py`, release and sanitizer builds |
| 2026-12-09 | Apache | [CVE-2026-128881](https://www.cve.org/CVERecord?id=CVE-2026-128881) mod\_authn\_socache race conditions | moderate | not affected | 0.1.0-alpha.174 (2026-12-28, code read) | each worker has its own cache of verified passwords, no lock and no sharing; the verifier's threads post their result to the worker's loop |
| 2026-12-09 | Apache | [CVE-2026-121991](https://www.cve.org/CVERecord?id=CVE-2026-121991) mod\_ssl: use after free affecting ssl\_callback\_SSLVerify with per-directory SSLVerifyClient | important | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | a client is never asked for a certificate; agensio checks those of origins alone |
| 2026-12-09 | Apache | [CVE-2026-106165](https://www.cve.org/CVERecord?id=CVE-2026-106165) mod\_ssl HTTP/2 per-location authentication bypass | moderate | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | a client is never asked for a certificate; agensio checks those of origins alone |
| 2026-12-09 | Apache | [CVE-2026-58577](https://www.cve.org/CVERecord?id=CVE-2026-58577) mod\_http2 Use-After-Free in nghttp2 user\_data | low | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | 2,400 requests with their RST_STREAM in the same write, for a file, two applications, an upload and a password: every live request answered, no sanitizer report: `tests/other-servers-flaws.py` |
| 2026-12-08 | h2o | [GHSA-78wf-9729-gw78](https://github.com/h2o/h2o/security/advisories/GHSA-78wf-9729-gw78) HTTP/3 CONNECT-UDP datagrams after FIN can abort a worker | high | no such feature | 0.1.0-alpha.174 (2026-12-28, tested) | no CONNECT-UDP; an HTTP/3 datagram ends its connection (RFC 9000 12.4): `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-x544-mhr3-x6pm](https://github.com/h2o/h2o/security/advisories/GHSA-x544-mhr3-x6pm) Fast CONNECT failures can trigger a Happy Eyeballs timer assertion | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); no CONNECT and no second connect raced against the first; one that fails at once (a unix socket that is not there), alone and in a list: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-wmr3-p9mw-g84h](https://github.com/h2o/h2o/security/advisories/GHSA-wmr3-p9mw-g84h) Header configuration inheritance can discard security-related headers | low | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); a location's settings are laid over its site's, field by field: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-vg62-m724-4hqw](https://github.com/h2o/h2o/security/advisories/GHSA-vg62-m724-4hqw) Use-after-free when an HTTP/1 tunnel fails to connect to upstream | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); WebSockets to an application that refuses, is missing or never answers, the visitor staying or gone: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-vfx2-6xv6-jrrq](https://github.com/h2o/h2o/security/advisories/GHSA-vfx2-6xv6-jrrq) Unbounded HTTP/2 upstream header blocks can exhaust worker memory | medium | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); no HTTP/2 to applications here, so asked of their HTTP, FastCGI and CGI: a head stops at `head_max` (64 KB), a chunk line at 4 KB, trailers at 8 KB: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-rf8h-2r8j-5vwm](https://github.com/h2o/h2o/security/advisories/GHSA-rf8h-2r8j-5vwm) Enabling io\_uring file I/O can unintentionally enable directory listing | medium | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no io_uring and no directory listing |
| 2026-12-08 | h2o | [GHSA-ppvx-vcfm-7cjc](https://github.com/h2o/h2o/security/advisories/GHSA-ppvx-vcfm-7cjc) Underscore headers can shadow trusted headers in mruby Rack environments | high | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); a name with `_` reached applications that read it as `-` (docs/security-findings.md B5, fixed in 0.1.0-alpha.74), one with a dot before 0.1.0-alpha.173 (B6): `test_fcgi_http_params` |
| 2026-12-08 | h2o | [GHSA-pjfg-qx2h-2vw2](https://github.com/h2o/h2o/security/advisories/GHSA-pjfg-qx2h-2vw2) Server-Timing can trigger an assertion on HTTP/1.1 requests with a body | high | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no `Server-Timing` of its own |
| 2026-12-08 | h2o | [GHSA-j9jq-p995-mh4h](https://github.com/h2o/h2o/security/advisories/GHSA-j9jq-p995-mh4h) TLS 1.2 SNI context switching can bypass client authentication | high | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no client certificates |
| 2026-12-08 | h2o | [GHSA-hv3m-rj3x-c3qw](https://github.com/h2o/h2o/security/advisories/GHSA-hv3m-rj3x-c3qw) Large HTTP/1 headers can exhaust small worker stacks | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); heads of 3 MB with stacks of 512 KB: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-hjxp-rw89-vq3p](https://github.com/h2o/h2o/security/advisories/GHSA-hjxp-rw89-vq3p) Long CONNECT authorities can overflow an upstream request buffer | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); no CONNECT; names of up to 15,000 bytes reach an application whole or not at all: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-cg3c-j8q5-285m](https://github.com/h2o/h2o/security/advisories/GHSA-cg3c-j8q5-285m) Conflicting HTTP/1 upstream response framing can desynchronize downstream responses | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title: two lengths that disagree, or one that is no number, are a 502; beside a `Transfer-Encoding` the length is dropped and the coding frames the answer: the framing rows of `tests/proxy-streaming.sh` |
| 2026-12-08 | h2o | [GHSA-c8f9-9f3v-qwmw](https://github.com/h2o/h2o/security/advisories/GHSA-c8f9-9f3v-qwmw) Use-after-free in the proxy piped-body error callback | high | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); an upload that ended early freed the connection it was written to (docs/security-findings.md D14, fixed in 0.1.0-alpha.173): `tests/upload-cut.py`; an application that closes or resets in the middle of one: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-9w77-6rfq-xh32](https://github.com/h2o/h2o/security/advisories/GHSA-9w77-6rfq-xh32) Use-after-free when an mruby response shortcut outlives its outer request | high | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no scripts inside the server |
| 2026-12-08 | h2o | [GHSA-9vhf-h73c-jff7](https://github.com/h2o/h2o/security/advisories/GHSA-9vhf-h73c-jff7) TLS 1.2 session resumption can bypass client authentication across listeners | high | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no client certificates |
| 2026-12-08 | h2o | [GHSA-94mq-frrj-r7x5](https://github.com/h2o/h2o/security/advisories/GHSA-94mq-frrj-r7x5) Reusing an HTTP/1 upstream connection after an error can mix responses | high | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable): an exchange that ended in an error never kept its connection; what an application sent beyond its answer was the next visitor's (docs/security-findings.md E8): `tests/leftover-bytes.py` |
| 2026-12-08 | h2o | [GHSA-7vg6-f5pg-mf8h](https://github.com/h2o/h2o/security/advisories/GHSA-7vg6-f5pg-mf8h) WebSocket upgrades can forward unframed data to an HTTP/1 upstream | critical | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | bytes behind an `Upgrade` go on unread only after the application's 101: row declined of `tests/upgrade-protocols.py` |
| 2026-12-08 | h2o | [GHSA-77r3-j8rf-h32g](https://github.com/h2o/h2o/security/advisories/GHSA-77r3-j8rf-h32g) Late CONNECT-UDP datagrams can dereference a closed socket | high | no such feature | 0.1.0-alpha.174 (2026-12-28, tested) | no CONNECT-UDP; an HTTP/3 datagram ends its connection (RFC 9000 12.4): `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-765r-cvpx-7rqm](https://github.com/h2o/h2o/security/advisories/GHSA-765r-cvpx-7rqm) Heap buffer overflow when constructing PROXY protocol v1 headers | high | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | the PROXY protocol is neither read nor written |
| 2026-12-08 | h2o | [GHSA-6mf6-h9vf-5cpp](https://github.com/h2o/h2o/security/advisories/GHSA-6mf6-h9vf-5cpp) Non-slash request targets can cause invalid memory access during internal redirects | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); 18 targets, 5 methods and 5 sites that redirect, rewrite, fall back and forward: `tests/h2o-flaws.py` |
| 2026-12-08 | h2o | [GHSA-5w9x-ppq4-vc54](https://github.com/h2o/h2o/security/advisories/GHSA-5w9x-ppq4-vc54) Proxy path rewriting can escape a configured upstream path prefix | high | was affected, fixed | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); `..` left the folder `upstream` names (docs/security-findings.md A8, fixed in 0.1.0-alpha.170): 300,000 spellings in `tests/path-spellings.py` |
| 2026-12-08 | h2o | [GHSA-5j6m-jxxx-9h6g](https://github.com/h2o/h2o/security/advisories/GHSA-5j6m-jxxx-9h6g) HTTP/2 requests with Expect and no body can crash the server when Expect is forwarded | high | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | by its title (the advisory was not readable); an application is never sent `Expect`; asked with and without a body over every protocol: `tests/h2o-flaws.py` |
| 2026-11-23 | nginx | [CVE-2026-132779](https://www.cve.org/CVERecord?id=CVE-2026-132779) Excessive CPU usage in TLS 1.3 with ssl\_early\_data |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | early data is never switched on (OpenSSL's default), and an HTTP/3 connection takes no 0-RTT |
| 2026-11-18 | nginx | [CVE-2026-125283](https://www.cve.org/CVERecord?id=CVE-2026-125283) Buffer overflow when using alias with try\_files |  | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | addresses of 0 to 15,000 bytes below `alias` folders with `try_files`, longer and shorter than the location's path, asked and made by rewrite rules: `tests/flaws-2026-11.py` |
| 2026-11-18 | nginx | [CVE-2026-123640](https://www.cve.org/CVERecord?id=CVE-2026-123640) Insufficient validation in stream ssl\_preread module |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | TLS is never passed through unopened: no stream module, no reading of a ClientHello of its own |
| 2026-11-18 | nginx | [CVE-2026-123634](https://www.cve.org/CVERecord?id=CVE-2026-123634) Use-after-free during response processing in resolver |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no request waits for a name: an application's address is an IP address, anything else is refused at load; the only lookups (the CA's host, an archive's, health's own request) run on threads of their own |
| 2026-11-18 | nginx | [CVE-2026-123633](https://www.cve.org/CVERecord?id=CVE-2026-123633) Use-after-free in HTTP/2 |  | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | connections by the hundred with requests at work, reset and dropped in random order, no connection or descriptor left, on the release and the sanitizer build: `tests/flaws-2026-11.py` |
| 2026-11-18 | nginx | [CVE-2026-123007](https://www.cve.org/CVERecord?id=CVE-2026-123007) Memory corruption in HTTP/2 flow control |  | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | windows at 2^31-1 and one more, on a stream, on the connection and by SETTINGS, below zero under an answer, up and down in random steps: `tests/flaws-2026-11.py` |
| 2026-11-18 | nginx | [CVE-2026-121810](https://www.cve.org/CVERecord?id=CVE-2026-121810) Use-after-free in HTTP/3 |  | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | the same over HTTP/3: `tests/flaws-2026-11.py` |
| 2026-11-18 | nginx | [CVE-2026-120993](https://www.cve.org/CVERecord?id=CVE-2026-120993) NULL pointer dereference when using PROXY protocol version 2 |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | the PROXY protocol is neither read nor written |
| 2026-11-18 | nginx | [CVE-2026-120967](https://www.cve.org/CVERecord?id=CVE-2026-120967) SNI bypass when using client certificate validation in stream |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no stream module, and a client is never asked for a certificate |
| 2026-11-18 | nginx | [CVE-2026-118899](https://www.cve.org/CVERecord?id=CVE-2026-118899) Infinite loop while reading client request body over TLS 1.3 |  | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | uploads over TLS 1.3 that stop at 18 places of a record, to files, applications and scripts: no processor used while waiting; another mistake was found here, the request behind a refused upload (docs/security-findings.md E9): `tests/flaws-2026-11.py` |
| 2026-11-18 | nginx | [CVE-2026-113425](https://www.cve.org/CVERecord?id=CVE-2026-113425) Use-after-free in mail proxy module |  | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no mail module |
| 2026-11-11 | Apache | [CVE-2026-119618](https://www.cve.org/CVERecord?id=CVE-2026-119618) mod\_http2: heap corruption and RCE in assign\_headers | critical | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no second thread writes a request's fields: a connection, its streams and its requests to applications belong to one worker's thread |
| 2026-11-11 | Apache | [CVE-2026-109163](https://www.cve.org/CVERecord?id=CVE-2026-109163) mod\_vhost\_alias 1 byte stack buffer overwrite (after CVE-2026-63292) | low | no such feature | 0.1.0-alpha.174 (2026-12-28, code read) | no folder is built from the Host field: a site's `root` takes no variables |
| 2026-11-11 | Apache | [CVE-2026-106023](https://www.cve.org/CVERecord?id=CVE-2026-106023) mod\_md NULL pointer dereference leads to child process crash | important | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | HTTP/1.0 without a Host, with an empty one and with none that is a name, to every kind of location and redirect: `tests/flaws-2026-11.py` |
| 2026-11-04 | Caddy | [GHSA-r766-rf9f-588h](https://github.com/caddyserver/caddy/security/advisories/GHSA-r766-rf9f-588h) Host and :authority values with dot segments or slashes escape a {host}-based root | high | not affected | 0.1.0-alpha.175 (2026-12-28, code read) | no folder is built from the Host field: a site's `root` takes no variables; a Host or `:authority` with a slash is refused (`tests/pseudo-header-bytes.py`) |
| 2026-11-04 | Caddy | [GHSA-jf74-f69g-hcj9](https://github.com/caddyserver/caddy/security/advisories/GHSA-jf74-f69g-hcj9) file\_server exposes private keys when the data directory falls back to ./caddy | medium | not affected | 0.1.0-alpha.175 (2026-12-28, code read) | keys lie below `state_dir`, an absolute path that never comes from the environment or the folder the server is started in |
| 2026-11-04 | Caddy | [GHSA-f278-mgc7-46j3](https://github.com/caddyserver/caddy/security/advisories/GHSA-f278-mgc7-46j3) php\_fastcgi authorization bypass via dot-segments in the request path | medium | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | PHP runs the script of the path the rules judged: `tests/flaws-2026-11.py` |
| 2026-11-04 | Caddy | [GHSA-69hv-5jfc-mvmv](https://github.com/caddyserver/caddy/security/advisories/GHSA-69hv-5jfc-mvmv) rewrite re-decodes {http.matchers.file.remainder}, bypassing path-based deny rules | medium | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | what a rewrite rule makes is judged again and never decoded again: `tests/flaws-2026-11.py` |
| 2026-11-04 | Caddy | [GHSA-25cw-38mq-q7m6](https://github.com/caddyserver/caddy/security/advisories/GHSA-25cw-38mq-q7m6) file matcher resolves /file/./ to a regular file, bypassing suffix path rules | medium | not affected | 0.1.0-alpha.175 (2026-12-28, tested) | a file `refuse` covers, with 16 endings such as `/.` and `//` behind it: `tests/flaws-2026-11.py` |
| 2026-10-23 | h2o | [GHSA-8628-6j2f-ppm9](https://github.com/h2o/h2o/security/advisories/GHSA-8628-6j2f-ppm9) Heap overflow in compressed static-file variant lookup | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | names of 200 to 255 bytes with and without twins, paths of up to 5,000 bytes, every coding: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [CVE-2026-149023](https://www.cve.org/CVERecord?id=CVE-2026-149023) HTTP/2 Cache-Digest decoding can exhaust H2O server memory | high | no such feature | 0.1.0-alpha.175 (2026-12-29, tested) | no Cache-Digest: 32 MB of its frames and fields of 15,000 bytes are passed over and nothing of them is kept: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [CVE-2026-149008](https://www.cve.org/CVERecord?id=CVE-2026-149008) TLS 1.3 upstream hostname verification bypass in H2O reverse proxy | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | a trusted certificate for another name or address, over TLS 1.2 and TLS 1.3: 502, the application asked nothing: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [CVE-2026-55368](https://www.cve.org/CVERecord?id=CVE-2026-55368) Out-of-bounds writes in H2O access-log formatting | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | fields and addresses of 1 to 15,000 bytes to be escaped, in each of the three formats: every line whole: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [CVE-2026-55367](https://www.cve.org/CVERecord?id=CVE-2026-55367) CONNECT-UDP capsule buffering can exhaust H2O server memory | high | no such feature | 0.1.0-alpha.175 (2026-12-29, tested) | no CONNECT-UDP: the request is refused over HTTP/2 and HTTP/3 and nothing behind it is kept: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [GHSA-w967-8rw8-5grc](https://github.com/h2o/h2o/security/advisories/GHSA-w967-8rw8-5grc) HTTP/3 upstream response can crash the H2O proxy client | medium | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no HTTP/3 to applications: HTTP/1.1, FastCGI and CGI alone |
| 2026-10-23 | h2o | [GHSA-w2jw-cxmw-937m](https://github.com/h2o/h2o/security/advisories/GHSA-w2jw-cxmw-937m) HTTP/3 connection teardown can leave a timer pointing to freed memory | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | HTTP/3 connections by the hundred closed, dropped and silent with requests at work, on the sanitizer build: `tests/flaws-2026-11.py`; a connection leaves the worker's timers when it ends and when it is freed |
| 2026-10-23 | h2o | [GHSA-vp77-fwxc-6qjj](https://github.com/h2o/h2o/security/advisories/GHSA-vp77-fwxc-6qjj) Forwarded CONNECT data can desynchronize an HTTP/1.1 upstream | medium | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | CONNECT is refused, the connection closed and nothing behind it read, as RFC 9931 8 has it; no application is asked: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [GHSA-vg7p-vv4q-4272](https://github.com/h2o/h2o/security/advisories/GHSA-vg7p-vv4q-4272) HTTP/2 reset can trigger use-after-free in a deferred error timer | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | requests to applications that are not there, reset at any moment around their 502 or 504, on the sanitizer build: `tests/flaws-2026-10.py` |
| 2026-10-23 | h2o | [GHSA-vfqv-hhqf-j7xr](https://github.com/h2o/h2o/security/advisories/GHSA-vfqv-hhqf-j7xr) Potential heap overflow in H2O's bundled Brotli encoder | medium | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no Brotli in agensio's source: the system's libbrotli is linked, which its distribution keeps up to date |
| 2026-10-14 | nginx | [CVE-2026-97629](https://www.cve.org/CVERecord?id=CVE-2026-97629) Session forgery when using TLS session tickets |  | not affected | 0.1.0-alpha.175 (2026-12-29, code read) | the keys of session tickets are the ones OpenSSL makes with each TLS context; agensio sets none and rotates none; a client is never asked for a certificate, so a session carries no right |
| 2026-10-14 | nginx | [CVE-2026-97205](https://www.cve.org/CVERecord?id=CVE-2026-97205) Use-after-free when using asynchronous file I/O (AIO) |  | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no asynchronous file input and output, no SSI |
| 2026-10-14 | nginx | [CVE-2026-95101](https://www.cve.org/CVERecord?id=CVE-2026-95101) Request body injection in HTTP/3 |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | unknown frames of 0 to 20,000 bytes before, among and behind the DATA frames, whole and byte by byte: none of their bytes reach the application or count against `max_body_size`; an empty one left the request without an answer, a fault of agensio's own, fixed: `tests/h3-unknown-frames.py` |
| 2026-10-14 | nginx | [CVE-2026-93479](https://www.cve.org/CVERecord?id=CVE-2026-93479) Buffer overflow in script evaluation |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | header fields made of $-variables and redirects behind addresses of 1 to 15,000 bytes, and the access log's lines: `tests/flaws-2026-10.py` |
| 2026-10-14 | nginx | [CVE-2026-15176](https://www.cve.org/CVERecord?id=CVE-2026-15176) Buffer overflow when using alias with rewrite |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | `alias` folders behind rewrite rules with addresses of 0 to 15,000 bytes: `tests/flaws-2026-11.py` |
| 2026-10-13 | Caddy | [CVE-2026-55458](https://www.cve.org/CVERecord?id=CVE-2026-55458) RFC 7230 §6.1 compliance issue / Hop-by-hop headers that leak through | low | was affected, fixed | 0.1.0-alpha.175 (2026-12-28, tested) | fields an application's answer names in `Connection`, and its `Upgrade` over HTTP/1.1, reached the visitor, not in a 101 alone: `tests/connection-fields.py` |
| 2026-10-01 | Apache | [CVE-2026-93546](https://www.cve.org/CVERecord?id=CVE-2026-93546) mod\_dav\_fs namespace overflow | moderate | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no WebDAV |
| 2026-10-01 | Apache | [CVE-2026-79768](https://www.cve.org/CVERecord?id=CVE-2026-79768) mod\_userdir information disclosure | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | `/./` and other spellings of a folder in an address, in an `alias` folder too: `tests/flaws-2026-11.py`; no folders of the system's users |
| 2026-10-01 | Apache | [CVE-2026-73637](https://www.cve.org/CVERecord?id=CVE-2026-73637) mod\_auth\_digest DoS attack | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no Digest authentication, Basic alone |
| 2026-10-01 | Apache | [CVE-2026-73636](https://www.cve.org/CVERecord?id=CVE-2026-73636) mod\_auth\_digest one-time-nonce replay attack | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no Digest authentication, Basic alone |
| 2026-10-01 | Apache | [CVE-2026-63718](https://www.cve.org/CVERecord?id=CVE-2026-63718) mod\_proxy\_uwsgi Transfer-Encoding response smuggling | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | FastCGI and CGI scripts that name a transfer coding or a wrong length, or send bytes that look like another answer: agensio alone frames the answer, and the next request gets its own; a script's `Status: 101` went out as the answer, a fault of agensio's own, fixed: `tests/flaws-2026-10.py` |
| 2026-10-01 | Apache | [CVE-2026-63686](https://www.cve.org/CVERecord?id=CVE-2026-63686) mod\_xml2enc crash on charset conversion failure | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | answers are not converted from one character set to another |
| 2026-10-01 | Apache | [CVE-2026-63292](https://www.cve.org/CVERecord?id=CVE-2026-63292) mod\_vhost\_alias stack overflow | moderate | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | no folder named by the Host; names of 255 to 60,000 bytes to a redirect, a script and an application: the whole name or a refusal: `tests/flaws-2026-10.py` |
| 2026-10-01 | Apache | [CVE-2026-63045](https://www.cve.org/CVERecord?id=CVE-2026-63045) mod\_proxy\_ftp PASV address handling | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no FTP |
| 2026-10-01 | Apache | [CVE-2026-59797](https://www.cve.org/CVERecord?id=CVE-2026-59797) mod\_ssl SSLRequire allows .htaccess ap\_expr file-function | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | `.htaccess` files are not read when serving, and the configuration has no expressions |
| 2026-10-01 | Apache | [CVE-2026-59685](https://www.cve.org/CVERecord?id=CVE-2026-59685) Out-of-Bounds Write in ap\_directory\_walk() Canonical-Name Rewrite on CASE\_BLIND\_FILESYSTEM | moderate | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | a path is never rewritten to the disk's own spelling of it; agensio is released for Linux |
| 2026-10-01 | Apache | [CVE-2026-58415](https://www.cve.org/CVERecord?id=CVE-2026-58415) mod\_dav\_fs property database read access | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no WebDAV |
| 2026-10-01 | Apache | [CVE-2026-57941](https://www.cve.org/CVERecord?id=CVE-2026-57941) Apache HTTP Server: mod\_http2 use-after-free / wild write via shared session->bbtmp re-entrancy | moderate | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | up to 60 HTTP/2 requests of eight kinds in one write, with resets, SETTINGS and small windows among them, on the sanitizer build too: some 60,000 answers, each the one its request asked for: `tests/flaws-2026-10.py` |
| 2026-10-01 | Apache | [CVE-2026-56449](https://www.cve.org/CVERecord?id=CVE-2026-56449) mod\_proxy\_html: crash in dump\_content | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | HTML is not rewritten |
| 2026-10-01 | Apache | [CVE-2026-56154](https://www.cve.org/CVERecord?id=CVE-2026-56154) mod\_rewrite use-after-free via %{LA-U:HTTP:...} | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | a rewrite rule sees the path alone: no conditions, no variables, no look-ahead |
| 2026-10-01 | Apache | [CVE-2026-56153](https://www.cve.org/CVERecord?id=CVE-2026-56153) mod\_charset\_lite: Heap overflow in finish\_partial\_char | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | answers are not converted from one character set to another |
| 2026-10-01 | Apache | [CVE-2026-48005](https://www.cve.org/CVERecord?id=CVE-2026-48005) mod\_auth\_digest reauthentication attack | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no Digest authentication, Basic alone |
| 2026-10-01 | Apache | [CVE-2026-47360](https://www.cve.org/CVERecord?id=CVE-2026-47360) mod\_session: Session cookie not removed during internal redirect | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | no sessions; the password that `credentials = "strip"` takes out, on twenty paths that rewrite rules and `try_files` lead into, out of and between: `tests/flaws-2026-10.py` |
| 2026-10-01 | Apache | [CVE-2026-46729](https://www.cve.org/CVERecord?id=CVE-2026-46729) mod\_heartmonitor denial of service | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no heartbeats between servers |
| 2026-10-01 | Apache | [CVE-2026-42528](https://www.cve.org/CVERecord?id=CVE-2026-42528) mod\_dav shared lock overflow | moderate | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no WebDAV |
| 2026-10-01 | Apache | [CVE-2026-42356](https://www.cve.org/CVERecord?id=CVE-2026-42356) limited RCE for some internal redirects to non-CGI files in CGI directories | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | from a folder of CGI scripts to an executable file outside it, by a rewrite rule, a missing script and a script's own Location: served as a file, never run: `tests/flaws-2026-10.py` |
| 2026-09-15 | nginx | [CVE-2026-90439](https://www.cve.org/CVERecord?id=CVE-2026-90439) Buffer overflow when using ngx\_http\_v3\_module |  | not affected | 0.1.0-alpha.175 (2026-12-29, code read) | a secret of the TLS handshake longer than the 64 bytes kept for it is refused before it is copied; HTTP/3 is built with OpenSSL 3.5.1 or later alone |
| 2026-07-20 | HAProxy | [CVE-2026-26081](https://www.cve.org/CVERecord?id=CVE-2026-26081) HAProxy Community Edition 3.0 through 3.3 before 3.3.3 lacks a length check for the NEW\_TOKEN format. HAProxy Enterprise and ALOHA are also affected. | medium | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | a Retry token cut at every length and changed at every byte, and Initial packets whose token's length is any number: INVALID_TOKEN, or dropped: `tests/flaws-2026-07.py` |
| 2026-07-20 | HAProxy | [CVE-2026-26080](https://www.cve.org/CVERecord?id=CVE-2026-26080) HAProxy Community Edition 3.2.x through 3.3.x before 3.3.3 can enter a loop or crash because varint is mishandled. HAProxy Enterprise and ALOHA are also affe... | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | every frame of QUIC cut at every place, 479 connections, each closed with FRAME_ENCODING_ERROR at once: `tests/flaws-2026-07.py`; `tests/fuzz/fuzz_quic_packet.cpp`, `fuzz_transport_params.cpp` |
| 2026-07-15 | nginx | [CVE-2026-60005](https://www.cve.org/CVERecord?id=CVE-2026-60005) Memory disclosure when using ngx\_http\_slice\_module |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | no slices and no updates of a cache behind an answer; a rewrite rule's group that caught nothing is empty: `tests/flaws-2026-07.py`, on the sanitizer build too |
| 2026-07-15 | nginx | [CVE-2026-56434](https://www.cve.org/CVERecord?id=CVE-2026-56434) Use-after-free when using ngx\_http\_ssi\_module |  | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no SSI |
| 2026-07-15 | nginx | [CVE-2026-42533](https://www.cve.org/CVERecord?id=CVE-2026-42533) Buffer overflow when using map and regex |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | rewrite groups of 0 to 12,000 bytes with other rules' patterns asked between: each as Python's `re` says: `tests/flaws-2026-07.py` |
| 2026-07-10 | Caddy | [GHSA-6365-7ppr-5r92](https://github.com/caddyserver/caddy/security/advisories/GHSA-6365-7ppr-5r92) Connection created for the wrong upstream for forward\_auth + reverse\_proxy | medium | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | seven applications behind nine locations, two of them one address under two TLS names, own and shared pools, four workers: 5,500 requests, each answered by its own application: `tests/flaws-2026-07.py` |
| 2026-07-10 | Caddy | [CVE-2026-77281](https://www.cve.org/CVERecord?id=CVE-2026-77281) Three vulnerabilities in Caddy v2.11.3: rewrite placeholder re-expansion, unbounded body buffer DoS, and fileHidden case-sensitivity bypass | medium | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | addresses that spell variables and groups are passed on as text by rewrite rules, redirects and fields; `.GIT` and a refused `SECRETS` are 404 in any spelling; a body is bounded by `max_body_size`: `tests/flaws-2026-07.py` |
| 2026-06-29 | h2o | [CVE-2026-55213](https://www.cve.org/CVERecord?id=CVE-2026-55213) musl libc stack overflow (QPACK) | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested), 0.1.0-alpha.175 (2026-12-29, tested) | fields and table instructions of 5 KB to 4 MB over HTTP/3 with a stack of 256 KB a thread: the fields refused, the instructions a connection error at the length that says so; no array on the stack has a size a client chooses: `tests/flaws-2026-07.py` |
| 2026-06-18 | HAProxy | [CVE-2026-55204](https://www.cve.org/CVERecord?id=CVE-2026-55204) HAProxy through 3.4.0, fixed in commit 9a6d1fe, contains a null pointer dereference vulnerability in hpack\_dht\_insert() within src/hpack-tbl.c that fails to... | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | random fields of up to 8,000 bytes, table sizes that change between requests, over HTTP/2 and HTTP/3: the application is given exactly those: `tests/flaws-2026-07.py`, on the sanitizer build too |
| 2026-06-18 | HAProxy | [CVE-2026-55203](https://www.cve.org/CVERecord?id=CVE-2026-55203) HAProxy through 3.4.0, fixed in commit 5985276, contains an integer overflow vulnerability in the fcgi\_conn structure's drl field that allows buffer misparse... | critical | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | 199 answers of a script in records of 0 to 65,535 bytes with 0 to 255 bytes of padding, both looking like records: every byte of the body and none of the padding: `tests/flaws-2026-07.py` |
| 2026-06-17 | nginx | [CVE-2026-48142](https://www.cve.org/CVERecord?id=CVE-2026-48142) Buffer overread in the ngx\_http\_charset\_module |  | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | answers are not converted from one character set to another |
| 2026-06-17 | nginx | [CVE-2026-42530](https://www.cve.org/CVERecord?id=CVE-2026-42530) Use-after-free in HTTP/3 |  | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | HTTP/3 connections closed, dropped and reset with requests at work, on the sanitizer build: `tests/h3-attacks.py`, `tests/flaws-2026-11.py` |
| 2026-06-17 | nginx | [CVE-2026-42055](https://www.cve.org/CVERecord?id=CVE-2026-42055) Buffer overflow in the ngx\_http\_proxy\_v2\_module and ngx\_http\_grpc\_module |  | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | applications are asked over HTTP/1.1, FastCGI and CGI alone |
| 2026-06-08 | Caddy | [CVE-2026-52846](https://www.cve.org/CVERecord?id=CVE-2026-52846) stripHTML template function bypass in github.com/caddyserver/caddy | medium | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no templates |
| 2026-06-08 | Caddy | [CVE-2026-52845](https://www.cve.org/CVERecord?id=CVE-2026-52845) FastCGI header normalization bypass in 'forward\_auth copy\_headers' | high | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | a field whose name has any character but letters, digits and `-` reaches no application, so `X_Remote_User` cannot stand for `X-Remote-User`: `tests/integration.sh`, PHP and proxied, over every protocol |
| 2026-06-08 | Caddy | [CVE-2026-52844](https://www.cve.org/CVERecord?id=CVE-2026-52844) Windows 'file\_server' path authorization bypass via encoded backslash | high | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | agensio is released for Linux; `%5C` in an address is 404 wherever files are served |
| 2026-06-08 | Apache | [CVE-2026-49975](https://www.cve.org/CVERecord?id=CVE-2026-49975) mod\_http2 denial of service | moderate | was affected, fixed | 0.1.0-alpha.175 (2026-12-29, tested) | the HTTP/2 bomb over HTTP/2 and HTTP/3: a cookie named again and again counts whole against `max_header_size`, a connection of 128 such requests holds 6.5 MB at most, and held streams end after `idle_timeout`. Not fully so before 0.1.0-alpha.175: an answer let out byte by byte stayed, and applications' answers that nobody took filled the memory: `tests/flaws-2026-07.py`, `tests/held-answers.py` |
| 2026-06-08 | Apache | [CVE-2026-48913](https://www.cve.org/CVERecord?id=CVE-2026-48913) mod\_http2 memory corruption when file handles exhausted | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | HTTP/2 and HTTP/3 with no descriptor free, streams reset and connections dropped meanwhile, on the sanitizer build: `tests/flaws-2026-11.py`, `tests/no-descriptor.py` |
| 2026-06-08 | Apache | [CVE-2026-44631](https://www.cve.org/CVERecord?id=CVE-2026-44631) Heap Underflow in 'ap\_regname' via Signed Char Overflow | low | not affected | 0.1.0-alpha.175 (2026-12-29, tested) | 346 names of groups with bytes above 127, too long or empty, in rewrite patterns: refused with a reason, or taken; a name is letters, digits and `_` alone: `tests/flaws-2026-07.py`, on the sanitizer build too |
| 2026-06-08 | Apache | [CVE-2026-44186](https://www.cve.org/CVERecord?id=CVE-2026-44186) Loop in 'proxy\_ftp\_handler' in mod\_proxy\_ftp | moderate | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | no FTP |
| 2026-06-08 | Apache | [CVE-2026-44185](https://www.cve.org/CVERecord?id=CVE-2026-44185) Stack Buffer Over-Read in mod\_ssl OCSP 'send\_request' | low | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | agensio sends no OCSP request and staples nothing |
| 2026-06-08 | Apache | [CVE-2026-44119](https://www.cve.org/CVERecord?id=CVE-2026-44119) escalation of privilege through expressions in .htaccess in multiple modules | moderate | no such feature | 0.1.0-alpha.175 (2026-12-29, code read) | `.htaccess` files are not read when serving, and the configuration has no expressions |
| 2026-06-08 | Apache | [CVE-2026-43951](https://www.cve.org/CVERecord?id=CVE-2026-43951) OOB Read in 'merge\_response\_headers' can cause crash | moderate | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | answers of 0 to 160 fields named in any capitals, joined with rules that set, default and remove the same ones: each with the value the rules say: row merged-fields of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-06-08 | Apache | [CVE-2026-42536](https://www.cve.org/CVERecord?id=CVE-2026-42536) mod\_xml2enc heap overflow | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | answers are not converted from one character set to another |
| 2026-06-08 | Apache | [CVE-2026-42535](https://www.cve.org/CVERecord?id=CVE-2026-42535) mod\_dav\_fs protected directory access | moderate | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no WebDAV |
| 2026-06-08 | Apache | [CVE-2026-34356](https://www.cve.org/CVERecord?id=CVE-2026-34356) ProxyPassReverseCookieMap buffer overflow | low | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 136 values of `Location` of up to 70,000 bytes, cut at each byte, at four locations: the place the manual says; cookies are passed on as they are, nothing maps them: row origin-fields of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-06-08 | Apache | [CVE-2026-34355](https://www.cve.org/CVERecord?id=CVE-2026-34355) mod\_proxy\_html buffer overflow | moderate | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | links in a page are not rewritten |
| 2026-06-08 | Apache | [CVE-2026-29170](https://www.cve.org/CVERecord?id=CVE-2026-29170) mod\_proxy\_ftp XSS | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no FTP |
| 2026-06-08 | Apache | [CVE-2026-29167](https://www.cve.org/CVERecord?id=CVE-2026-29167) mod\_ldap per-dir use-after-free | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no LDAP |
| 2026-06-04 | h2o | [CVE-2026-54340](https://www.cve.org/CVERecord?id=CVE-2026-54340) HTTP/2 state amplification | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | the same as CVE-2026-49975: 128 streams of one HTTP/2 connection whose requests grow from a few bytes hold 6.5 MB at most and end after `idle_timeout`: row bomb of `tests/flaws-2026-07.py`, on the sanitizer build too |
| 2026-05-29 | h2o | [CVE-2026-44453](https://www.cve.org/CVERecord?id=CVE-2026-44453) musl libc stack overflow | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | paths on the disk around 4,096 bytes and addresses of up to 100,000 at every kind of location, with a stack of 256 KB a thread; no array on the stack has a size a client chooses: row long-paths of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-29 | h2o | [CVE-2026-44452](https://www.cve.org/CVERecord?id=CVE-2026-44452) heap overrun | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | the server_name extension cut at each byte, with wrong lengths, empty, long and sent twice, over TLS 1.2, 1.3 and QUIC: a handshake or an alert: row server-names of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-22 | nginx | [CVE-2026-9256](https://www.cve.org/CVERecord?id=CVE-2026-9256) Buffer overflow in the ngx\_http\_rewrite\_module |  | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | patterns whose groups lie in one another, placed several times in the path and the query, over paths of up to 13,000 bytes to escape: the application is given what the rules say to the byte, or it is 414: row nested of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-13 | Caddy | [CVE-2026-45692](https://www.cve.org/CVERecord?id=CVE-2026-45692) Remote Admin Authorization Bypass in '/config' API via Array Index Normalization | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | every admin command of the control socket asked by a viewer and an operator in some sixty spellings of its address, 11,000 requests: none answered, no file changed: row roles of `tests/control-spellings.py` |
| 2026-05-13 | Caddy | [CVE-2026-45135](https://www.cve.org/CVERecord?id=CVE-2026-45135) Unsafe Unicode Handling in FastCGI splitPos Allows Execution of Non-PHP Files | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | files whose names end in 24 spellings that look like `.php` or become it in capitals, at five PHP presets and a plain site: PHP is given its real scripts alone: row lookalikes of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-13 | nginx | [CVE-2026-42946](https://www.cve.org/CVERecord?id=CVE-2026-42946) Buffer overread in the ngx\_http\_scgi\_module and ngx\_http\_uwsgi\_module |  | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 19 first lines of an answer, whole, odd or none, over FastCGI, CGI and HTTP/1.1, cut after each byte: answered as uncut, never with a byte the application had not sent (SCGI and uwsgi are not spoken): row status-lines of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-13 | nginx | [CVE-2026-42945](https://www.cve.org/CVERecord?id=CVE-2026-42945) Buffer overflow in the ngx\_http\_rewrite\_module |  | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a rewritten address of escaped bytes at the bound, one below and one beyond, in the path and in the query: written whole or 414: row nested of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-13 | nginx | [CVE-2026-42934](https://www.cve.org/CVERecord?id=CVE-2026-42934) Buffer overread in the ngx\_http\_charset\_module |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | answers are not converted from one character set to another |
| 2026-05-13 | nginx | [CVE-2026-42926](https://www.cve.org/CVERecord?id=CVE-2026-42926) HTTP/2 request injection in the ngx\_http\_proxy\_module |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | applications are asked over HTTP/1.1, FastCGI and CGI alone, and no setting writes a request's body |
| 2026-05-13 | nginx | [CVE-2026-40701](https://www.cve.org/CVERecord?id=CVE-2026-40701) resolver use-after-free in OCSP |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | client certificates are not asked for, so nothing asks an OCSP responder |
| 2026-05-13 | nginx | [CVE-2026-40460](https://www.cve.org/CVERecord?id=CVE-2026-40460) HTTP/3 address spoofing |  | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a client's new address counts in the rules, the logs and for applications once the client has answered a PATH_CHALLENGE there, never before: `tests/h3-moved-client.py`. Before 0.1.0-alpha.176 agensio had the opposite mistake, the first address for the connection's life: `docs/security-findings.md` B7 |
| 2026-05-13 | Caddy | [GHSA-wwhq-w58m-w29c](https://github.com/caddyserver/caddy/security/advisories/GHSA-wwhq-w58m-w29c) Caddy CVE-2026-30852 Fix Bypass | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 21 texts that spell a variable, in a path, a query, a field, a cookie and a site's name: passed on as text, and the site's own fields made of the right values: row text of `tests/flaws-2026-05.py`, on the sanitizer build too |
| 2026-05-13 | Caddy | [GHSA-gx7w-56w6-g48x](https://github.com/caddyserver/caddy/security/advisories/GHSA-gx7w-56w6-g48x) Remote Admin Authorization Bypass on PKI Endpoints via Prefix-Based Path Matching | medium | was affected, fixed | 0.1.0-alpha.176 (2026-12-30, tested) | no command is reached by another spelling of its address (row roles of `tests/control-spellings.py`). A relative was agensio's own: a change that takes a protection out of a site set aside did not wait for its approval when the site was named by its alias or in capitals, before 0.1.0-alpha.176: `docs/security-findings.md` M11, row set-aside |
| 2026-05-04 | Apache | [CVE-2026-34059](https://www.cve.org/CVERecord?id=CVE-2026-34059) Apache HTTP Server: mod\_proxy\_ajp: Heap Over-Read and memory disclosure in ajp\_parse\_data() | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no AJP |
| 2026-05-04 | Apache | [CVE-2026-34032](https://www.cve.org/CVERecord?id=CVE-2026-34032) mod\_proxy\_ajp: Heap Buffer Over-Read Due to Missing Null-Termination Check (ajp\_msg\_get\_string) | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no AJP |
| 2026-05-04 | Apache | [CVE-2026-33857](https://www.cve.org/CVERecord?id=CVE-2026-33857) Apache HTTP Server: Off-by-one OOB reads in AJP getter functions | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no AJP |
| 2026-05-04 | Apache | [CVE-2026-33523](https://www.cve.org/CVERecord?id=CVE-2026-33523) multiple modules: HTTP response splitting forwarding malicious status line | low | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | eleven odd bytes and line ends in the reason of an application's, a FastCGI and a CGI script's status line: the visitor gets agensio's own words for the status, or a 502: row reasons of `tests/flaws-2026-04.py` |
| 2026-05-04 | Apache | [CVE-2026-33007](https://www.cve.org/CVERecord?id=CVE-2026-33007) mod\_authn\_socache crash | low | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 26 odd `Authorization` fields, each twice, before and after the right one: 401 or 400, and the server lives: row passwords of `tests/flaws-2026-04.py` |
| 2026-05-04 | Apache | [CVE-2026-33006](https://www.cve.org/CVERecord?id=CVE-2026-33006) mod\_auth\_digest timing attack | moderate | not affected | 0.1.0-alpha.176 (2026-12-30, code read) | no Digest authentication; the hash of a password is compared in constant time (`auth::equal`), and an unknown user is checked against a real entry, so a name takes the same time to refuse |
| 2026-05-04 | Apache | [CVE-2026-29169](https://www.cve.org/CVERecord?id=CVE-2026-29169) mod\_dav\_lock indirect lock crash | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no WebDAV |
| 2026-05-04 | Apache | [CVE-2026-29168](https://www.cve.org/CVERecord?id=CVE-2026-29168) Apache HTTP Server: mod\_md unrestricted OCSP response | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no OCSP stapling; the ACME client reads at most 1 MB of an answer |
| 2026-05-04 | Apache | [CVE-2026-28780](https://www.cve.org/CVERecord?id=CVE-2026-28780) Apache HTTP Server: buffer overflow in mod\_proxy\_ajp via ajp\_msg\_check\_header() | low | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no AJP |
| 2026-05-04 | Apache | [CVE-2026-24072](https://www.cve.org/CVERecord?id=CVE-2026-24072) Apache HTTP Server: mod\_rewrite elevation of privileges via ap\_expr | moderate | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | a `.htaccess` file is never read to answer a request, and a rule has no expressions that read files |
| 2026-05-04 | Apache | [CVE-2026-23918](https://www.cve.org/CVERecord?id=CVE-2026-23918) Apache HTTP Server: http2: double free and possible RCE on early reset | important | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a stream reset before the server had taken it up: requests of 13 kinds, each reset in ten shapes and at five moments over HTTP/2 and in eight over HTTP/3; no report of a sanitizer, and every application takes its full number of requests afterwards: row early-reset of `tests/flaws-2026-04.py` |
| 2026-04-13 | HAProxy | [CVE-2026-33555](https://www.cve.org/CVERecord?id=CVE-2026-33555) An issue was discovered in HAProxy before 3.3.6. The HTTP/3 parser does not check that the received body length matches a previously announced content-length... | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | bodies shorter and longer than their content-length, ended in four ways, over HTTP/2 and HTTP/3 to eight places: never answered as good, and nothing of one is the next request to the application: row lengths of `tests/flaws-2026-04.py` |
| 2026-03-24 | nginx | [CVE-2026-32647](https://www.cve.org/CVERecord?id=CVE-2026-32647) Buffer overflow in the ngx\_http\_mp4\_module |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no mp4 streaming |
| 2026-03-24 | nginx | [CVE-2026-28755](https://www.cve.org/CVERecord?id=CVE-2026-28755) OCSP result bypass in stream |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | client certificates are not asked for, and no TCP proxy |
| 2026-03-24 | nginx | [CVE-2026-28753](https://www.cve.org/CVERecord?id=CVE-2026-28753) Injection in auth\_http and XCLIENT |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no mail proxy |
| 2026-03-24 | nginx | [CVE-2026-27784](https://www.cve.org/CVERecord?id=CVE-2026-27784) Buffer overflow in the ngx\_http\_mp4\_module |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no mp4 streaming |
| 2026-03-24 | nginx | [CVE-2026-27654](https://www.cve.org/CVERecord?id=CVE-2026-27654) Buffer overflow in ngx\_http\_dav\_module |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no WebDAV |
| 2026-03-24 | nginx | [CVE-2026-27651](https://www.cve.org/CVERecord?id=CVE-2026-27651) NULL pointer dereference while using CRAM-MD5 or APOP |  | no such feature | 0.1.0-alpha.176 (2026-12-30, code read) | no mail proxy |
| 2026-03-06 | Caddy | [CVE-2026-30852](https://www.cve.org/CVERecord?id=CVE-2026-30852) vars\_regexp double-expands user input, leaking env vars and files | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a visitor's text that spells a variable, `$host` or `{env.HOME}`, reaches the application and the logs as it was sent: row text of `tests/flaws-2026-05.py` |
| 2026-03-06 | Caddy | [CVE-2026-30851](https://www.cve.org/CVERecord?id=CVE-2026-30851) Caddy forward\_auth copy\_headers Does Not Strip Client-Supplied Headers, Allowing Identity Injection and Privilege Escalation | high | was affected, fixed | 0.1.0-alpha.176 (2026-12-30, tested) | a visitor named the user on paths without a password, through the field the rule's key `forward_user` wrote elsewhere (B9 of `security-findings.md`); `request_headers` with `$remote_user` replaces it; `tests/verified-user.py` |
| 2026-02-23 | Caddy | [CVE-2026-27590](https://www.cve.org/CVERecord?id=CVE-2026-27590) Unicode case-folding length expansion causes incorrect split\_path index (SCRIPT\_NAME/PATH\_INFO confusion) in FastCGI transport | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 594 names of letters that grow in small letters, before `.php`, with a path behind and without: PHP is given the file asked for, or nothing: row split-path of `tests/flaws-2026-04.py` |
| 2026-02-23 | Caddy | [CVE-2026-27589](https://www.cve.org/CVERecord?id=CVE-2026-27589) cross-origin config application via local admin API /load (caddy) | medium | was affected, fixed | 0.1.0-alpha.176 (2026-12-30, tested) | a site whose application was the control socket gave its visitors an administrator's commands (N2 of `security-findings.md`): the socket refuses agensio's own process, which connects there only for a visitor; `tests/control.sh`. A web page cannot reach the socket: it is no port |
| 2026-02-23 | Caddy | [CVE-2026-27588](https://www.cve.org/CVERecord?id=CVE-2026-27588) Caddy: MatchHost becomes case-sensitive for large host lists (>100), enabling host-based route/auth bypass | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a site of 150 names behind a password, each name asked for in four spellings over every protocol: always that site's 401: row host-list of `tests/flaws-2026-04.py` |
| 2026-02-23 | Caddy | [CVE-2026-27587](https://www.cve.org/CVERecord?id=CVE-2026-27587) Caddy: MatchPath %xx (escaped-path) branch skips case normalization, enabling path-based route/auth bypass | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a rule whose path has a percent escape is refused at load, in all eight kinds of rule: row escapes of `tests/flaws-2026-04.py` |
| 2026-02-23 | Caddy | [CVE-2026-27586](https://www.cve.org/CVERecord?id=CVE-2026-27586) mTLS client authentication silently fails open when CA certificate file is missing or malformed | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | client certificates are not asked for; the relatives are: an application's authority file and a site's users file broken in seven ways each, at a start, before the first request and at a reload: nothing is trusted and nobody let in: row fails-closed of `tests/flaws-2026-04.py` |
| 2026-02-23 | Caddy | [CVE-2026-27585](https://www.cve.org/CVERecord?id=CVE-2026-27585) Improper sanitization of glob characters in file matcher may lead to bypassing security protections | medium | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 22 patterns with `*`, `?`, `[`, `{` and `\` in the address of a refused file: never its text; files with these in their names are sent: row globs of `tests/flaws-2026-04.py` |
| 2026-02-04 | nginx | [CVE-2026-1642](https://www.cve.org/CVERecord?id=CVE-2026-1642) SSL upstream injection |  | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | a whole answer in plain text sent by somebody on the way at eight moments of the connection to an https application: none of it reaches a visitor: row before-tls of `tests/flaws-2026-04.py` |
| 2026-01-19 | h2o | [CVE-2025-61684](https://www.cve.org/CVERecord?id=CVE-2025-61684) QUIC assertion failures | high | not affected | 0.1.0-alpha.176 (2026-12-30, tested) | 684 QUIC frames of every type, with fields drawn at random, too large, cut and missing: each ends its own connection or is taken, and another visitor is answered all the time: row frames of `tests/flaws-2026-04.py` |

## 2025

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2025-12-04 | Apache | [CVE-2025-66200](https://www.cve.org/CVERecord?id=CVE-2025-66200) Apache HTTP Server: mod\_userdir+suexec bypass via AllowOverride FileInfo | moderate | not checked |  |  |
| 2025-12-04 | Apache | [CVE-2025-65082](https://www.cve.org/CVERecord?id=CVE-2025-65082) Apache HTTP Server: CGI environment variable override | low | not checked |  |  |
| 2025-12-04 | Apache | [CVE-2025-59775](https://www.cve.org/CVERecord?id=CVE-2025-59775) Apache HTTP Server: NTLM Leakage on Windows through UNC SSRF | moderate | not checked |  |  |
| 2025-12-04 | Apache | [CVE-2025-58098](https://www.cve.org/CVERecord?id=CVE-2025-58098) Apache HTTP Server: Server Side Includes adds query string to #exec cmd=... | moderate | not checked |  |  |
| 2025-12-04 | Apache | [CVE-2025-55753](https://www.cve.org/CVERecord?id=CVE-2025-55753) Apache HTTP Server: mod\_md (ACME), unintended retry intervals | low | not checked |  |  |
| 2025-11-19 | HAProxy | [CVE-2025-11230](https://www.cve.org/CVERecord?id=CVE-2025-11230) Inefficient algorithm complexity in mjson in HAProxy allows remote attackers to cause a denial of service via specially crafted JSON requests. | high | not checked |  |  |
| 2025-11-03 | lighttpd | [CVE-2025-12642](https://www.cve.org/CVERecord?id=CVE-2025-12642) lighttpd1.4.80 incorrectly merged trailer fields into headers after http request parsing. This behavior can be exploited to conduct HTTP Header Smuggling att... | medium | not checked |  |  |
| 2025-08-13 | nginx | [CVE-2025-53859](https://www.cve.org/CVERecord?id=CVE-2025-53859) Buffer overread in the ngx\_mail\_smtp\_module |  | not checked |  |  |
| 2025-08-13 | h2o | [CVE-2025-8671](https://www.cve.org/CVERecord?id=CVE-2025-8671) HTTP/2 MadeYouReset DDoS vulnerability | high | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: resets counted, the client's and the server's, `http2/connection.hpp` |
| 2025-07-23 | Apache | [CVE-2025-54090](https://www.cve.org/CVERecord?id=CVE-2025-54090) Apache HTTP Server: 'RewriteCond expr' always evaluates to true in 2.4.64 | moderate | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2025-53020](https://www.cve.org/CVERecord?id=CVE-2025-53020) Apache HTTP Server: HTTP/2 DoS by Memory Increase | moderate | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2025-49812](https://www.cve.org/CVERecord?id=CVE-2025-49812) Apache HTTP Server: mod\_ssl TLS upgrade attack | moderate | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2025-49630](https://www.cve.org/CVERecord?id=CVE-2025-49630) Apache HTTP Server: mod\_proxy\_http2 denial of service | low | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2025-23048](https://www.cve.org/CVERecord?id=CVE-2025-23048) Apache HTTP Server: mod\_ssl access control bypass with session resumption | moderate | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2024-47252](https://www.cve.org/CVERecord?id=CVE-2024-47252) Apache HTTP Server: mod\_ssl error log variable escaping | low | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2024-43394](https://www.cve.org/CVERecord?id=CVE-2024-43394) Apache HTTP Server: SSRF on Windows due to UNC paths | moderate | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2024-43204](https://www.cve.org/CVERecord?id=CVE-2024-43204) Apache HTTP Server: SSRF with mod\_headers setting Content-Type header | low | not checked |  |  |
| 2025-07-10 | Apache | [CVE-2024-42516](https://www.cve.org/CVERecord?id=CVE-2024-42516) Apache HTTP Server: HTTP response splitting | moderate | not checked |  |  |
| 2025-02-05 | nginx | [CVE-2025-23419](https://www.cve.org/CVERecord?id=CVE-2025-23419) SSL session reuse vulnerability |  | not checked |  |  |

## 2024

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2024-10-11 | h2o | [CVE-2024-45403](https://www.cve.org/CVERecord?id=CVE-2024-45403) assertion failure when HTTP/3 requests are cancelled | low | not checked |  |  |
| 2024-10-11 | h2o | [CVE-2024-45397](https://www.cve.org/CVERecord?id=CVE-2024-45397) bypassing address-based access control with 0-RTT | medium | not checked |  |  |
| 2024-10-11 | h2o | [CVE-2024-25622](https://www.cve.org/CVERecord?id=CVE-2024-25622) headers configuration directive ignored | low | not checked |  |  |
| 2024-09-04 | HAProxy | [CVE-2024-45506](https://www.cve.org/CVERecord?id=CVE-2024-45506) HAProxy 2.9.x before 2.9.10, 3.0.x before 3.0.4, and 3.1.x through 3.1-dev6 allows a remote denial of service for HTTP/2 zero-copy forwarding (h2\_send loop)... | high | not checked |  |  |
| 2024-08-14 | nginx | [CVE-2024-7347](https://www.cve.org/CVERecord?id=CVE-2024-7347) Buffer overread in the ngx\_http\_mp4\_module |  | not checked |  |  |
| 2024-07-17 | Apache | [CVE-2024-40898](https://www.cve.org/CVERecord?id=CVE-2024-40898) Apache HTTP Server: SSRF with mod\_rewrite in server/vhost context on Windows | important | not checked |  |  |
| 2024-07-17 | Apache | [CVE-2024-40725](https://www.cve.org/CVERecord?id=CVE-2024-40725) Apache HTTP Server: source code disclosure with handlers configured via AddType | important | not checked |  |  |
| 2024-07-03 | Apache | [CVE-2024-39884](https://www.cve.org/CVERecord?id=CVE-2024-39884) Apache HTTP Server: source code disclosure with handlers configured via AddType | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-39573](https://www.cve.org/CVERecord?id=CVE-2024-39573) Apache HTTP Server: mod\_rewrite proxy handler substitution | moderate | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38477](https://www.cve.org/CVERecord?id=CVE-2024-38477) Apache HTTP Server: Crash resulting in Denial of Service in mod\_proxy via a malicious request | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38476](https://www.cve.org/CVERecord?id=CVE-2024-38476) Apache HTTP Server may use exploitable/malicious backend application output to run local handlers via internal redirect | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38475](https://www.cve.org/CVERecord?id=CVE-2024-38475) Apache HTTP Server weakness in mod\_rewrite when first segment of substitution matches filesystem path. | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38474](https://www.cve.org/CVERecord?id=CVE-2024-38474) Apache HTTP Server weakness with encoded question marks in backreferences | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38473](https://www.cve.org/CVERecord?id=CVE-2024-38473) Apache HTTP Server proxy encoding problem | moderate | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-38472](https://www.cve.org/CVERecord?id=CVE-2024-38472) Apache HTTP Server on WIndows UNC SSRF | important | not checked |  |  |
| 2024-07-01 | Apache | [CVE-2024-36387](https://www.cve.org/CVERecord?id=CVE-2024-36387) Apache HTTP Server: DoS by Null pointer in websocket over HTTP/2 | low | not checked |  |  |
| 2024-05-29 | nginx | [CVE-2024-35200](https://www.cve.org/CVERecord?id=CVE-2024-35200) NULL pointer dereference in HTTP/3 |  | not checked |  |  |
| 2024-05-29 | nginx | [CVE-2024-34161](https://www.cve.org/CVERecord?id=CVE-2024-34161) Memory disclosure in HTTP/3 |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: uninitialised bytes, `quic/connection.hpp` |
| 2024-05-29 | nginx | [CVE-2024-32760](https://www.cve.org/CVERecord?id=CVE-2024-32760) Buffer overwrite in HTTP/3 |  | not checked |  |  |
| 2024-05-29 | nginx | [CVE-2024-31079](https://www.cve.org/CVERecord?id=CVE-2024-31079) Stack overflow and use-after-free in HTTP/3 |  | not checked |  |  |
| 2024-04-04 | Apache | [CVE-2024-27316](https://www.cve.org/CVERecord?id=CVE-2024-27316) Apache HTTP Server: HTTP/2 DoS by memory exhaustion on endless continuation frames | moderate | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: CONTINUATION frames counted, `http2/connection.hpp` |
| 2024-04-04 | Apache | [CVE-2024-24795](https://www.cve.org/CVERecord?id=CVE-2024-24795) Apache HTTP Server: HTTP Response Splitting in multiple modules | low | not checked |  |  |
| 2024-04-04 | Apache | [CVE-2023-38709](https://www.cve.org/CVERecord?id=CVE-2023-38709) Apache HTTP Server: HTTP response splitting | moderate | not checked |  |  |
| 2024-02-14 | nginx | [CVE-2024-24990](https://www.cve.org/CVERecord?id=CVE-2024-24990) Use-after-free in HTTP/3 |  | not checked |  |  |
| 2024-02-14 | nginx | [CVE-2024-24989](https://www.cve.org/CVERecord?id=CVE-2024-24989) NULL pointer dereference in HTTP/3 |  | not checked |  |  |

## 2023

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2023-12-12 | h2o | [CVE-2023-50247](https://www.cve.org/CVERecord?id=CVE-2023-50247) QUIC state exhaustion DoS | low | not checked |  |  |
| 2023-12-12 | h2o | [CVE-2023-41337](https://www.cve.org/CVERecord?id=CVE-2023-41337) TLS session resumption misdirection | medium | not checked |  |  |
| 2023-11-28 | HAProxy | [CVE-2023-45539](https://www.cve.org/CVERecord?id=CVE-2023-45539) HAProxy before 2.8.2 accepts # as part of the URI component, which might allow remote attackers to obtain sensitive information or have unspecified other imp... | high | not checked |  |  |
| 2023-10-19 | Apache | [CVE-2023-45802](https://www.cve.org/CVERecord?id=CVE-2023-45802) Apache HTTP Server: HTTP/2 stream memory not reclaimed right away on RST | moderate | not checked |  |  |
| 2023-10-19 | Apache | [CVE-2023-43622](https://www.cve.org/CVERecord?id=CVE-2023-43622) Apache HTTP Server: DoS in HTTP/2 with initial windows size 0 | low | not checked |  |  |
| 2023-10-19 | Apache | [CVE-2023-31122](https://www.cve.org/CVERecord?id=CVE-2023-31122) mod\_macro buffer over-read | low | not checked |  |  |
| 2023-10-10 | h2o | [CVE-2023-44487](https://www.cve.org/CVERecord?id=CVE-2023-44487) HTTP/2 Rapid Reset | high | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: resets counted, the client's and the server's, `http2/connection.hpp` |
| 2023-08-10 | HAProxy | [CVE-2023-40225](https://www.cve.org/CVERecord?id=CVE-2023-40225) HAProxy through 2.0.32, 2.1.x and 2.2.x through 2.2.30, 2.3.x and 2.4.x through 2.4.23, 2.5.x and 2.6.x before 2.6.15, 2.7.x before 2.7.10, and 2.8.x before... | high | not checked |  |  |
| 2023-04-27 | h2o | [CVE-2023-30847](https://www.cve.org/CVERecord?id=CVE-2023-30847) invalid memory read in proxy handler | high | not checked |  |  |
| 2023-04-11 | HAProxy | [CVE-2023-25950](https://www.cve.org/CVERecord?id=CVE-2023-25950) HTTP request/response smuggling vulnerability in HAProxy version 2.7.0, and 2.6.1 to 2.6.7 allows a remote attacker to alter a legitimate user's request. As... | high | not checked |  |  |
| 2023-03-29 | HAProxy | [CVE-2023-0836](https://www.cve.org/CVERecord?id=CVE-2023-0836) An information leak vulnerability was discovered in HAProxy 2.1, 2.2 before 2.2.27, 2.3, 2.4 before 2.4.21, 2.5 before 2.5.11, 2.6 before 2.6.8, 2.7 before 2... | high | not checked |  |  |
| 2023-03-23 | HAProxy | [CVE-2023-0056](https://www.cve.org/CVERecord?id=CVE-2023-0056) An uncontrolled resource consumption vulnerability was discovered in HAProxy which could crash the service. This issue could allow an authenticated remote at... | medium | not checked |  |  |
| 2023-03-07 | Apache | [CVE-2023-27522](https://www.cve.org/CVERecord?id=CVE-2023-27522) Apache HTTP Server: mod\_proxy\_uwsgi HTTP response splitting | moderate | not checked |  |  |
| 2023-03-07 | Apache | [CVE-2023-25690](https://www.cve.org/CVERecord?id=CVE-2023-25690) HTTP request splitting with mod\_rewrite and mod\_proxy | important | not checked |  |  |
| 2023-02-14 | HAProxy | [CVE-2023-25725](https://www.cve.org/CVERecord?id=CVE-2023-25725) HAProxy before 2.7.3 may allow a bypass of access control because HTTP/1 headers are inadvertently lost in some situations, aka "request smuggling." The HTTP... | critical | not checked |  |  |
| 2023-01-17 | Apache | [CVE-2022-37436](https://www.cve.org/CVERecord?id=CVE-2022-37436) Apache HTTP Server: mod\_proxy prior to 2.4.55 allows a backend to trigger HTTP response splitting | moderate | not checked |  |  |
| 2023-01-17 | Apache | [CVE-2022-36760](https://www.cve.org/CVERecord?id=CVE-2022-36760) Apache HTTP Server: mod\_proxy\_ajp Possible request smuggling | moderate | not checked |  |  |
| 2023-01-17 | Apache | [CVE-2006-20001](https://www.cve.org/CVERecord?id=CVE-2006-20001) mod\_dav out of bounds read, or write of zero byte | moderate | not checked |  |  |

## 2022

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2022-10-19 | nginx | [CVE-2022-41742](https://www.cve.org/CVERecord?id=CVE-2022-41742) Memory disclosure in the ngx\_http\_mp4\_module |  | not checked |  |  |
| 2022-10-19 | nginx | [CVE-2022-41741](https://www.cve.org/CVERecord?id=CVE-2022-41741) Memory corruption in the ngx\_http\_mp4\_module |  | not checked |  |  |
| 2022-10-06 | lighttpd | [CVE-2022-41556](https://www.cve.org/CVERecord?id=CVE-2022-41556) A resource leak in gw\_backend.c in lighttpd 1.4.56 through 1.4.66 could lead to a denial of service (connection-slot exhaustion) after a large amount of anom... | high | not checked |  |  |
| 2022-09-12 | lighttpd | [CVE-2022-37797](https://www.cve.org/CVERecord?id=CVE-2022-37797) In lighttpd 1.4.65, mod\_wstunnel does not initialize a handler function pointer if an invalid HTTP request (websocket handshake) is received. It leads to nul... | high | not checked |  |  |
| 2022-06-11 | lighttpd | [CVE-2022-30780](https://www.cve.org/CVERecord?id=CVE-2022-30780) Lighttpd 1.4.56 through 1.4.58 allows a remote attacker to cause a denial of service (CPU consumption from stuck connections) because connection\_read\_header\_... | high | not checked |  |  |
| 2022-03-02 | HAProxy | [CVE-2022-0711](https://www.cve.org/CVERecord?id=CVE-2022-0711) A flaw was found in the way HAProxy processed HTTP responses containing the "Set-Cookie2" header. This flaw could allow an attacker to send crafted HTTP resp... | high | not checked |  |  |
| 2022-01-31 | h2o | [CVE-2021-43848](https://www.cve.org/CVERecord?id=CVE-2021-43848) Unititialized memory access in HTTP/3 server-side implementation | medium | not checked |  |  |
| 2022-01-06 | lighttpd | [CVE-2022-22707](https://www.cve.org/CVERecord?id=CVE-2022-22707) In lighttpd 1.4.46 through 1.4.63, the mod\_extforward\_Forwarded function of the mod\_extforward plugin has a stack-based buffer overflow (4 bytes representing... | medium | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `http1/parser.cpp`, `core/forwarded.hpp` |

## 2021

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2021-09-08 | HAProxy | [CVE-2021-40346](https://www.cve.org/CVERecord?id=CVE-2021-40346) An integer overflow exists in HAProxy 2.0 through 2.5 in htx\_add\_header that can be exploited to perform an HTTP request smuggling attack, allowing an attack... | high | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: field lengths, `core/headers.hpp`, `http1/parser.cpp` |
| 2021-08-17 | HAProxy | [CVE-2021-39242](https://www.cve.org/CVERecord?id=CVE-2021-39242) An issue was discovered in HAProxy 2.2 before 2.2.16, 2.3 before 2.3.13, and 2.4 before 2.4.3. It can lead to a situation with an attacker-controlled HTTP Ho... | high | not checked |  |  |
| 2021-08-17 | HAProxy | [CVE-2021-39241](https://www.cve.org/CVERecord?id=CVE-2021-39241) An issue was discovered in HAProxy 2.0 before 2.0.24, 2.2 before 2.2.16, 2.3 before 2.3.13, and 2.4 before 2.4.3. An HTTP method name may contain a space fol... | medium | not checked |  |  |
| 2021-08-17 | HAProxy | [CVE-2021-39240](https://www.cve.org/CVERecord?id=CVE-2021-39240) An issue was discovered in HAProxy 2.2 before 2.2.16, 2.3 before 2.3.13, and 2.4 before 2.4.3. It does not ensure that the scheme and path portions of a URI... | high | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2021-31618](https://www.cve.org/CVERecord?id=CVE-2021-31618) NULL pointer dereference on specially crafted HTTP/2 request | important | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2021-30641](https://www.cve.org/CVERecord?id=CVE-2021-30641) Unexpected URL matching with 'MergeSlashes OFF' | moderate | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2021-26691](https://www.cve.org/CVERecord?id=CVE-2021-26691) mod\_session response handling heap overflow | low | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2021-26690](https://www.cve.org/CVERecord?id=CVE-2021-26690) mod\_session NULL pointer dereference | low | not checked |  |  |
| 2021-06-01 | nginx | [CVE-2021-23017](https://www.cve.org/CVERecord?id=CVE-2021-23017) 1-byte memory overwrite in resolver |  | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2020-35452](https://www.cve.org/CVERecord?id=CVE-2020-35452) mod\_auth\_digest possible stack overflow by one nul byte | low | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2020-13950](https://www.cve.org/CVERecord?id=CVE-2020-13950) mod\_proxy\_http NULL pointer dereference | low | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2020-13938](https://www.cve.org/CVERecord?id=CVE-2020-13938) Improper Handling of Insufficient Privileges | moderate | not checked |  |  |
| 2021-06-01 | Apache | [CVE-2019-17567](https://www.cve.org/CVERecord?id=CVE-2019-17567) mod\_proxy\_wstunnel tunneling of non Upgraded connections | moderate | not affected | 0.1.0-alpha.174 (2026-12-28, tested) | a tunnel is made only by the application's 101 to a request that asked for it: row refused of `tests/answer-at-once.py`; the opposite mistake, a 101 without its tunnel, was there (docs/security-findings.md E7) |

## 2020

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2020-08-07 | Apache | [CVE-2020-11993](https://www.cve.org/CVERecord?id=CVE-2020-11993) Push Diary Crash on Specifically Crafted HTTP/2 Header | moderate | not checked |  |  |
| 2020-08-07 | Apache | [CVE-2020-11985](https://www.cve.org/CVERecord?id=CVE-2020-11985) IP address spoofing when proxying using mod\_remoteip and mod\_rewrite | low | not checked |  |  |
| 2020-08-07 | Apache | [CVE-2020-11984](https://www.cve.org/CVERecord?id=CVE-2020-11984) mod\_proxy\_uwsgi buffer overflow | moderate | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: lengths of the request built for an origin, `upstream/fcgi.hpp` |
| 2020-08-07 | Apache | [CVE-2020-9490](https://www.cve.org/CVERecord?id=CVE-2020-9490) Push Diary Crash on Specifically Crafted HTTP/2 Header | important | not checked |  |  |
| 2020-04-02 | HAProxy | [CVE-2020-11100](https://www.cve.org/CVERecord?id=CVE-2020-11100) In hpack\_dht\_insert in hpack-tbl.c in the HPACK decoder in HAProxy 1.8 through 2.x before 2.1.4, a remote attacker can write arbitrary bytes around a certain... | high | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: HPACK table size, `http2/hpack.cpp` |
| 2020-04-01 | Apache | [CVE-2020-1934](https://www.cve.org/CVERecord?id=CVE-2020-1934) mod\_proxy\_ftp use of uninitialized value | low | not checked |  |  |
| 2020-04-01 | Apache | [CVE-2020-1927](https://www.cve.org/CVERecord?id=CVE-2020-1927) mod\_rewrite CWE-601 open redirect | low | not checked |  |  |

## 2019

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2019-11-27 | HAProxy | [CVE-2019-19330](https://www.cve.org/CVERecord?id=CVE-2019-19330) The HTTP/2 implementation in HAProxy before 2.0.10 mishandles headers, as demonstrated by carriage return (CR, ASCII 0xd), line feed (LF, ASCII 0xa), and the... | critical | not checked |  |  |
| 2019-10-23 | HAProxy | [CVE-2019-18277](https://www.cve.org/CVERecord?id=CVE-2019-18277) A flaw was found in HAProxy before 2.0.6. In legacy mode, messages featuring a transfer-encoding header missing the "chunked" value were not being correctly... | high | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-10098](https://www.cve.org/CVERecord?id=CVE-2019-10098) mod\_rewrite potential open redirect | low | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-10097](https://www.cve.org/CVERecord?id=CVE-2019-10097) CVE-2019-10097 mod\_remoteip: Stack buffer overflow and NULL pointer dereference | moderate | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-10092](https://www.cve.org/CVERecord?id=CVE-2019-10092) Limited cross-site scripting in mod\_proxy error page | low | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-10082](https://www.cve.org/CVERecord?id=CVE-2019-10082) mod\_http2, read-after-free in h2 connection shutdown | moderate | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-10081](https://www.cve.org/CVERecord?id=CVE-2019-10081) mod\_http2, memory corruption on early pushes | moderate | not checked |  |  |
| 2019-08-14 | Apache | [CVE-2019-9517](https://www.cve.org/CVERecord?id=CVE-2019-9517) mod\_http2, DoS attack by exhausting h2 workers. | moderate | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019-08-13 | nginx | [CVE-2019-9516](https://www.cve.org/CVERecord?id=CVE-2019-9516) Excessive memory usage in HTTP/2 with zero length headers |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019-08-13 | nginx | [CVE-2019-9513](https://www.cve.org/CVERecord?id=CVE-2019-9513) Excessive CPU usage in HTTP/2 with priority changes |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019-08-13 | nginx | [CVE-2019-9511](https://www.cve.org/CVERecord?id=CVE-2019-9511) Excessive CPU usage in HTTP/2 with small window updates |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: frame floods, `http2/connection.hpp` |
| 2019-07-23 | HAProxy | [CVE-2019-14241](https://www.cve.org/CVERecord?id=CVE-2019-14241) HAProxy through 2.0.2 allows attackers to cause a denial of service (ha\_panic) via vectors related to htx\_manage\_client\_side\_cookies in proto\_htx.c. | high | not checked |  |  |
| 2019-05-09 | HAProxy | [CVE-2019-11323](https://www.cve.org/CVERecord?id=CVE-2019-11323) HAProxy before 1.9.7 mishandles a reload with rotated keys, which triggers use of uninitialized, and very predictable, HMAC keys. This is related to an inclu... | medium | not checked |  |  |
| 2019-04-10 | lighttpd | [CVE-2019-11072](https://www.cve.org/CVERecord?id=CVE-2019-11072) lighttpd before 1.4.54 has a signed integer overflow, which might allow remote attackers to cause a denial of service (application crash) or possibly have un... | critical | not checked |  |  |
| 2019-04-01 | Apache | [CVE-2019-0220](https://www.cve.org/CVERecord?id=CVE-2019-0220) Apache httpd URL normalization inconsistincy | low | not checked |  |  |
| 2019-04-01 | Apache | [CVE-2019-0217](https://www.cve.org/CVERecord?id=CVE-2019-0217) mod\_auth\_digest access control bypass | important | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: state of a login, `core/auth.cpp`, `core/stream.hpp` |
| 2019-04-01 | Apache | [CVE-2019-0215](https://www.cve.org/CVERecord?id=CVE-2019-0215) mod\_ssl access control bypass | important | not checked |  |  |
| 2019-04-01 | Apache | [CVE-2019-0211](https://www.cve.org/CVERecord?id=CVE-2019-0211) Apache HTTP Server privilege escalation from modules' scripts | important | not checked |  |  |
| 2019-04-01 | Apache | [CVE-2019-0197](https://www.cve.org/CVERecord?id=CVE-2019-0197) mod\_http2, possible crash on late upgrade | low | not checked |  |  |
| 2019-04-01 | Apache | [CVE-2019-0196](https://www.cve.org/CVERecord?id=CVE-2019-0196) mod\_http2, read-after-free on a string compare | low | not checked |  |  |
| 2019-03-21 | HAProxy | [CVE-2018-20615](https://www.cve.org/CVERecord?id=CVE-2018-20615) An out-of-bounds read issue was discovered in the HTTP/2 protocol decoder in HAProxy 1.8.x and 1.9.x through 1.9.0 which can result in a crash. The processin... | high | not checked |  |  |
| 2019-01-22 | Apache | [CVE-2019-0190](https://www.cve.org/CVERecord?id=CVE-2019-0190) mod\_ssl 2.4.37 remote DoS when used with OpenSSL 1.1.1 | important | not checked |  |  |
| 2019-01-22 | Apache | [CVE-2018-17199](https://www.cve.org/CVERecord?id=CVE-2018-17199) mod\_session\_cookie does not respect expiry time | low | not checked |  |  |
| 2019-01-22 | Apache | [CVE-2018-17189](https://www.cve.org/CVERecord?id=CVE-2018-17189) DoS for HTTP/2 connections via slow request bodies | low | not checked |  |  |

## 2018

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2018-12-12 | HAProxy | [CVE-2018-20103](https://www.cve.org/CVERecord?id=CVE-2018-20103) An issue was discovered in dns.c in HAProxy through 1.8.14. In the case of a compressed pointer, a crafted packet can trigger infinite recursion by making th... | high | not checked |  |  |
| 2018-12-12 | HAProxy | [CVE-2018-20102](https://www.cve.org/CVERecord?id=CVE-2018-20102) An out-of-bounds read in dns\_validate\_dns\_response in dns.c was discovered in HAProxy through 1.8.14. Due to a missing check when validating DNS responses, r... | high | not checked |  |  |
| 2018-11-07 | lighttpd | [CVE-2018-19052](https://www.cve.org/CVERecord?id=CVE-2018-19052) An issue was discovered in mod\_alias\_physical\_handler in mod\_alias.c in lighttpd before 1.4.50. There is potential ../ path traversal of a single directory a... | high | not checked |  |  |
| 2018-11-07 | nginx | [CVE-2018-16845](https://www.cve.org/CVERecord?id=CVE-2018-16845) Memory disclosure in the ngx\_http\_mp4\_module |  | not checked |  |  |
| 2018-11-07 | nginx | [CVE-2018-16844](https://www.cve.org/CVERecord?id=CVE-2018-16844) Excessive CPU usage in HTTP/2 |  | not checked |  |  |
| 2018-11-07 | nginx | [CVE-2018-16843](https://www.cve.org/CVERecord?id=CVE-2018-16843) Excessive memory usage in HTTP/2 |  | not checked |  |  |
| 2018-09-25 | Apache | [CVE-2018-11763](https://www.cve.org/CVERecord?id=CVE-2018-11763) DoS for HTTP/2 connections by continuous SETTINGS | low | not checked |  |  |
| 2018-09-21 | HAProxy | [CVE-2018-14645](https://www.cve.org/CVERecord?id=CVE-2018-14645) A flaw was discovered in the HPACK decoder of HAProxy, before 1.8.14, that is used for HTTP/2. An out-of-bounds read access in hpack\_valid\_idx() resulted in... | high | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: HPACK indexes, `http2/hpack.cpp` |
| 2018-08-14 | Apache | [CVE-2016-4975](https://www.cve.org/CVERecord?id=CVE-2016-4975) mod\_userdir CRLF injection | moderate | not checked |  |  |
| 2018-07-18 | Apache | [CVE-2018-8011](https://www.cve.org/CVERecord?id=CVE-2018-8011) mod\_md, DoS via Coredumps on specially crafted requests | moderate | not checked |  |  |
| 2018-07-18 | Apache | [CVE-2018-1333](https://www.cve.org/CVERecord?id=CVE-2018-1333) DoS for HTTP/2 connections by crafted requests | low | not checked |  |  |
| 2018-05-25 | HAProxy | [CVE-2018-11469](https://www.cve.org/CVERecord?id=CVE-2018-11469) Incorrect caching of responses to requests including an Authorization header in HAProxy 1.8.0 through 1.8.9 (if cache enabled) allows attackers to achieve in... | medium | not checked |  |  |
| 2018-05-09 | HAProxy | [CVE-2018-10184](https://www.cve.org/CVERecord?id=CVE-2018-10184) An issue was discovered in HAProxy before 1.8.8. The incoming H2 frame length was checked against the max\_frame\_size setting instead of being checked against... | high | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2018-1312](https://www.cve.org/CVERecord?id=CVE-2018-1312) Weak Digest auth nonce generation in mod\_auth\_digest | low | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2018-1303](https://www.cve.org/CVERecord?id=CVE-2018-1303) Possible out of bound read in mod\_cache\_socache | low | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2018-1302](https://www.cve.org/CVERecord?id=CVE-2018-1302) Possible write of after free on HTTP/2 stream shutdown | low | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2018-1301](https://www.cve.org/CVERecord?id=CVE-2018-1301) Possible out of bound access after failure in reading the HTTP request | low | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2018-1283](https://www.cve.org/CVERecord?id=CVE-2018-1283) Tampering of mod\_session data for CGI applications | moderate | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2017-15715](https://www.cve.org/CVERecord?id=CVE-2017-15715) &lt;FilesMatch> bypass with a trailing newline in the file name | low | not checked |  |  |
| 2018-03-21 | Apache | [CVE-2017-15710](https://www.cve.org/CVERecord?id=CVE-2017-15710) Out of bound write in mod\_authnz\_ldap when using too small Accept-Language values | low | not checked |  |  |

## 2017

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2017-09-18 | Apache | [CVE-2017-9798](https://www.cve.org/CVERecord?id=CVE-2017-9798) Use-after-free when using &lt;Limit > with an unrecognized method in .htaccess ("OptionsBleed") | low | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: `Allow` is made at load and held by the generation |
| 2017-08-22 | HAProxy | [CVE-2016-2102](https://www.cve.org/CVERecord?id=CVE-2016-2102) HAProxy statistics in openstack-tripleo-image-elements are non-authenticated over the network. | medium | not checked |  |  |
| 2017-07-13 | nginx | [CVE-2017-7529](https://www.cve.org/CVERecord?id=CVE-2017-7529) Integer overflow in the range filter |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: ranges, `http1/range.hpp` |
| 2017-07-11 | Apache | [CVE-2017-9789](https://www.cve.org/CVERecord?id=CVE-2017-9789) Read after free in mod\_http2 | important | not checked |  |  |
| 2017-07-11 | Apache | [CVE-2017-9788](https://www.cve.org/CVERecord?id=CVE-2017-9788) Uninitialized memory reflection in mod\_auth\_digest | important | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: state of a login, `core/auth.cpp`, `core/stream.hpp` |
| 2017-06-19 | Apache | [CVE-2017-7679](https://www.cve.org/CVERecord?id=CVE-2017-7679) mod\_mime Buffer Overread | important | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: bounds of the scanners, `http1/parser.cpp`, `core/refuse.hpp`, `core/access.hpp`, `mime.cpp` |
| 2017-06-19 | Apache | [CVE-2017-7668](https://www.cve.org/CVERecord?id=CVE-2017-7668) ap\_find\_token() Buffer Overread | important | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: bounds of the scanners, `http1/parser.cpp`, `core/refuse.hpp`, `core/access.hpp`, `mime.cpp` |
| 2017-06-19 | Apache | [CVE-2017-7659](https://www.cve.org/CVERecord?id=CVE-2017-7659) mod\_http2 Null Pointer Dereference | important | not checked |  |  |
| 2017-06-19 | Apache | [CVE-2017-3169](https://www.cve.org/CVERecord?id=CVE-2017-3169) mod\_ssl Null Pointer Dereference | important | not checked |  |  |
| 2017-06-19 | Apache | [CVE-2017-3167](https://www.cve.org/CVERecord?id=CVE-2017-3167) ap\_get\_basic\_auth\_pw() Authentication Bypass | important | not checked |  |  |

## 2016

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2016-12-20 | Apache | [CVE-2016-8743](https://www.cve.org/CVERecord?id=CVE-2016-8743) Apache HTTP Request Parsing Whitespace Defects | important | not checked |  |  |
| 2016-12-20 | Apache | [CVE-2016-2161](https://www.cve.org/CVERecord?id=CVE-2016-2161) DoS vulnerability in mod\_auth\_digest | low | not checked |  |  |
| 2016-12-20 | Apache | [CVE-2016-0736](https://www.cve.org/CVERecord?id=CVE-2016-0736) Padding Oracle in Apache mod\_session\_crypto | low | not checked |  |  |
| 2016-12-04 | Apache | [CVE-2016-8740](https://www.cve.org/CVERecord?id=CVE-2016-8740) HTTP/2 CONTINUATION denial of service | low | not checked |  |  |
| 2016-07-18 | Apache | [CVE-2016-5387](https://www.cve.org/CVERecord?id=CVE-2016-5387) HTTP\_PROXY environment variable "httpoxy" mitigation | n/a | not checked |  |  |
| 2016-07-05 | Apache | [CVE-2016-4979](https://www.cve.org/CVERecord?id=CVE-2016-4979) TLS/SSL X.509 client certificate auth bypass with HTTP/2 | important | not checked |  |  |
| 2016-06-30 | HAProxy | [CVE-2016-5360](https://www.cve.org/CVERecord?id=CVE-2016-5360) HAproxy 1.6.x before 1.6.6, when a deny comes from a reqdeny rule, allows remote attackers to cause a denial of service (uninitialized memory access and cras... | high | not checked |  |  |
| 2016-06-07 | nginx | [CVE-2016-4450](https://www.cve.org/CVERecord?id=CVE-2016-4450) NULL pointer dereference while writing client request body |  | not checked |  |  |
| 2016-04-11 | Apache | [CVE-2016-1546](https://www.cve.org/CVERecord?id=CVE-2016-1546) mod\_http2: denial of service by thread starvation | low | not checked |  |  |
| 2016-02-15 | nginx | [CVE-2016-0747](https://www.cve.org/CVERecord?id=CVE-2016-0747) Insufficient limits of CNAME resolution in resolver |  | not checked |  |  |
| 2016-02-15 | nginx | [CVE-2016-0746](https://www.cve.org/CVERecord?id=CVE-2016-0746) Use-after-free during CNAME response processing in resolver |  | not checked |  |  |
| 2016-02-15 | nginx | [CVE-2016-0742](https://www.cve.org/CVERecord?id=CVE-2016-0742) Invalid pointer dereference in resolver |  | not checked |  |  |

## 2015

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2015-07-06 | HAProxy | [CVE-2015-3281](https://www.cve.org/CVERecord?id=CVE-2015-3281) The buffer\_slow\_realign function in HAProxy 1.5.x before 1.5.14 and 1.6-dev does not properly realign a buffer that is used for pending outgoing data, which... | medium | not checked |  |  |
| 2015-06-09 | lighttpd | [CVE-2015-3200](https://www.cve.org/CVERecord?id=CVE-2015-3200) mod\_auth in lighttpd before 1.4.36 allows remote attackers to inject arbitrary log entries via a basic HTTP authentication string without a colon character,... | high | not checked |  |  |
| 2015-06-09 | Apache | [CVE-2015-3185](https://www.cve.org/CVERecord?id=CVE-2015-3185) ap\_some\_auth\_required API unusable | low | not checked |  |  |
| 2015-06-09 | Apache | [CVE-2015-3183](https://www.cve.org/CVERecord?id=CVE-2015-3183) HTTP request smuggling attack against chunked request parser | low | not checked |  |  |
| 2015-03-05 | Apache | [CVE-2015-0253](https://www.cve.org/CVERecord?id=CVE-2015-0253) Crash in ErrorDocument 400 handling | low | not checked |  |  |
| 2015-02-04 | Apache | [CVE-2015-0228](https://www.cve.org/CVERecord?id=CVE-2015-0228) mod\_lua: Crash in websockets PING handling | low | not checked |  |  |

## 2014

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2014-12-29 | nginx | [CVE-2014-3556](https://www.cve.org/CVERecord?id=CVE-2014-3556) STARTTLS command injection |  | not checked |  |  |
| 2014-12-08 | nginx | [CVE-2014-3616](https://www.cve.org/CVERecord?id=CVE-2014-3616) SSL session reuse vulnerability |  | not checked |  |  |
| 2014-11-12 | Apache | [CVE-2014-3583](https://www.cve.org/CVERecord?id=CVE-2014-3583) mod\_proxy\_fcgi out-of-bounds memory read | low | not checked |  |  |
| 2014-11-09 | Apache | [CVE-2014-8109](https://www.cve.org/CVERecord?id=CVE-2014-8109) mod\_lua multiple "Require" directive handling is broken | low | not checked |  |  |
| 2014-09-30 | HAProxy | [CVE-2014-6269](https://www.cve.org/CVERecord?id=CVE-2014-6269) Multiple integer overflows in the http\_request\_forward\_body function in proto\_http.c in HAProxy 1.5-dev23 before 1.5.4 allow remote attackers to cause a deni... | medium | not checked |  |  |
| 2014-09-08 | Apache | [CVE-2014-3581](https://www.cve.org/CVERecord?id=CVE-2014-3581) mod\_cache crash with empty Content-Type header | low | not checked |  |  |
| 2014-07-15 | Apache | [CVE-2014-3523](https://www.cve.org/CVERecord?id=CVE-2014-3523) WinNT MPM denial of service | important | not checked |  |  |
| 2014-07-15 | Apache | [CVE-2014-0117](https://www.cve.org/CVERecord?id=CVE-2014-0117) mod\_proxy denial of service | moderate | not checked |  |  |
| 2014-07-14 | Apache | [CVE-2014-0231](https://www.cve.org/CVERecord?id=CVE-2014-0231) mod\_cgid denial of service | important | not checked |  |  |
| 2014-07-14 | Apache | [CVE-2014-0226](https://www.cve.org/CVERecord?id=CVE-2014-0226) mod\_status buffer overflow | moderate | not checked |  |  |
| 2014-07-14 | Apache | [CVE-2014-0118](https://www.cve.org/CVERecord?id=CVE-2014-0118) mod\_deflate denial of service | moderate | not checked |  |  |
| 2014-07-14 | Apache | [CVE-2013-4352](https://www.cve.org/CVERecord?id=CVE-2013-4352) mod\_cache crash | low | not checked |  |  |
| 2014-04-29 | nginx | [CVE-2014-0088](https://www.cve.org/CVERecord?id=CVE-2014-0088) SPDY memory corruption |  | not checked |  |  |
| 2014-03-28 | nginx | [CVE-2014-0133](https://www.cve.org/CVERecord?id=CVE-2014-0133) SPDY heap buffer overflow |  | not checked |  |  |
| 2014-03-17 | Apache | [CVE-2014-0098](https://www.cve.org/CVERecord?id=CVE-2014-0098) mod\_log\_config crash | low | not checked |  |  |
| 2014-03-17 | Apache | [CVE-2013-6438](https://www.cve.org/CVERecord?id=CVE-2013-6438) mod\_dav crash | moderate | not checked |  |  |
| 2014-03-14 | lighttpd | [CVE-2014-2324](https://www.cve.org/CVERecord?id=CVE-2014-2324) Multiple directory traversal vulnerabilities in (1) mod\_evhost and (2) mod\_simple\_vhost in lighttpd before 1.4.35 allow remote attackers to read arbitrary fi... | medium | not checked |  |  |
| 2014-03-14 | lighttpd | [CVE-2014-2323](https://www.cve.org/CVERecord?id=CVE-2014-2323) SQL injection vulnerability in mod\_mysql\_vhost.c in lighttpd before 1.4.35 allows remote attackers to execute arbitrary SQL commands via the host name, relat... | critical | not checked |  |  |

## 2013

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2013-11-23 | nginx | [CVE-2013-4547](https://www.cve.org/CVERecord?id=CVE-2013-4547) Request line parsing vulnerability |  | not checked |  |  |
| 2013-11-20 | lighttpd | [CVE-2013-4560](https://www.cve.org/CVERecord?id=CVE-2013-4560) Use-after-free vulnerability in lighttpd before 1.4.33 allows remote attackers to cause a denial of service (segmentation fault and crash) via unspecified ve... | medium | not checked |  |  |
| 2013-11-20 | lighttpd | [CVE-2013-4559](https://www.cve.org/CVERecord?id=CVE-2013-4559) lighttpd before 1.4.33 does not check the return value of the (1) setuid, (2) setgid, or (3) setgroups functions, which might cause lighttpd to run as root i... | high | not checked |  |  |
| 2013-11-08 | lighttpd | [CVE-2013-4508](https://www.cve.org/CVERecord?id=CVE-2013-4508) lighttpd before 1.4.34, when SNI is enabled, configures weak SSL ciphers, which makes it easier for remote attackers to hijack sessions by inserting packets... | high | not checked |  |  |
| 2013-10-19 | Apache | [CVE-2013-5704](https://www.cve.org/CVERecord?id=CVE-2013-5704) HTTP Trailers processing bypass | low | not checked |  |  |
| 2013-08-19 | HAProxy | [CVE-2013-2175](https://www.cve.org/CVERecord?id=CVE-2013-2175) HAProxy 1.4 before 1.4.24 and 1.5 before 1.5-dev19, when configured to use hdr\_ip or other "hdr\_\*" functions with a negative occurrence count, allows remote... | medium | not checked |  |  |
| 2013-07-22 | Apache | [CVE-2013-2249](https://www.cve.org/CVERecord?id=CVE-2013-2249) mod\_session\_dbd session fixation flaw | moderate | not checked |  |  |
| 2013-07-18 | nginx | [CVE-2013-2070](https://www.cve.org/CVERecord?id=CVE-2013-2070) Memory disclosure with specially crafted HTTP backend responses |  | not checked |  |  |
| 2013-07-18 | nginx | [CVE-2013-2028](https://www.cve.org/CVERecord?id=CVE-2013-2028) Stack-based buffer overflow with specially crafted request |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: chunk sizes, `http1/chunked.hpp`, `http1/connection.hpp` |
| 2013-05-23 | Apache | [CVE-2013-1896](https://www.cve.org/CVERecord?id=CVE-2013-1896) mod\_dav crash | moderate | not checked |  |  |
| 2013-04-19 | Apache | [CVE-2013-1862](https://www.cve.org/CVERecord?id=CVE-2013-1862) mod\_rewrite log escape filtering | low | not checked |  |  |
| 2013-04-10 | HAProxy | [CVE-2013-1912](https://www.cve.org/CVERecord?id=CVE-2013-1912) Buffer overflow in HAProxy 1.4 through 1.4.22 and 1.5-dev through 1.5-dev17, when HTTP keep-alive is enabled, using HTTP keywords in TCP inspection rules, an... | medium | not checked |  |  |
| 2013-03-21 | lighttpd | [CVE-2013-1427](https://www.cve.org/CVERecord?id=CVE-2013-1427) The configuration file for the FastCGI PHP support for lighttpd before 1.4.28 on Debian GNU/Linux creates a socket file with a predictable name in /tmp, whic... | low | not checked |  |  |
| 2013-02-18 | Apache | [CVE-2012-4558](https://www.cve.org/CVERecord?id=CVE-2012-4558) XSS in mod\_proxy\_balancer | moderate | not checked |  |  |
| 2013-02-18 | Apache | [CVE-2012-3499](https://www.cve.org/CVERecord?id=CVE-2012-3499) XSS due to unescaped hostnames | low | not checked |  |  |

## 2012

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2012-11-24 | lighttpd | [CVE-2012-5533](https://www.cve.org/CVERecord?id=CVE-2012-5533) The http\_request\_split\_value function in request.c in lighttpd before 1.4.32 allows remote attackers to cause a denial of service (infinite loop) via a reque... | medium | not checked |  |  |
| 2012-08-16 | Apache | [CVE-2012-3502](https://www.cve.org/CVERecord?id=CVE-2012-3502) Response mixup when using mod\_proxy\_ajp or mod\_proxy\_http | important | not checked |  |  |
| 2012-07-26 | nginx | [CVE-2011-4963](https://www.cve.org/CVERecord?id=CVE-2011-4963) Vulnerabilities with Windows directory aliases |  | not checked |  |  |
| 2012-06-13 | Apache | [CVE-2012-2687](https://www.cve.org/CVERecord?id=CVE-2012-2687) XSS in mod\_negotiation when untrusted uploads are supported | low | not checked |  |  |
| 2012-05-27 | HAProxy | [CVE-2012-2942](https://www.cve.org/CVERecord?id=CVE-2012-2942) Buffer overflow in the trash buffer in the header capture functionality in HAProxy before 1.4.21, when global.tune.bufsize is set to a value greater than the... | medium | not checked |  |  |
| 2012-04-17 | nginx | [CVE-2012-2089](https://www.cve.org/CVERecord?id=CVE-2012-2089) Buffer overflow in the ngx\_http\_mp4\_module |  | not checked |  |  |
| 2012-04-17 | nginx | [CVE-2012-1180](https://www.cve.org/CVERecord?id=CVE-2012-1180) Memory disclosure with specially crafted backend responses |  | not checked |  |  |
| 2012-03-02 | Apache | [CVE-2012-0883](https://www.cve.org/CVERecord?id=CVE-2012-0883) insecure LD\_LIBRARY\_PATH handling | low | not checked |  |  |
| 2012-01-23 | Apache | [CVE-2012-0053](https://www.cve.org/CVERecord?id=CVE-2012-0053) error responses can expose cookies | moderate | not checked |  |  |
| 2012-01-22 | Apache | [CVE-2011-4317](https://www.cve.org/CVERecord?id=CVE-2011-4317) mod\_proxy reverse proxy exposure | moderate | not checked |  |  |
| 2012-01-11 | Apache | [CVE-2012-0031](https://www.cve.org/CVERecord?id=CVE-2012-0031) scoreboard parent DoS | low | not checked |  |  |
| 2012-01-04 | Apache | [CVE-2012-4557](https://www.cve.org/CVERecord?id=CVE-2012-4557) mod\_proxy\_ajp remote DoS | low | not checked |  |  |

## 2011

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2011-12-24 | lighttpd | [CVE-2011-4362](https://www.cve.org/CVERecord?id=CVE-2011-4362) Integer signedness error in the base64\_decode function in the HTTP authentication functionality (http\_auth.c) in lighttpd 1.4 before 1.4.30 and 1.5 before SV... | medium | not checked |  |  |
| 2011-12-08 | nginx | [CVE-2011-4315](https://www.cve.org/CVERecord?id=CVE-2011-4315) Buffer overflow in resolver |  | not checked |  |  |
| 2011-11-28 | Apache | [CVE-2012-0021](https://www.cve.org/CVERecord?id=CVE-2012-0021) mod\_log\_config crash | low | not checked |  |  |
| 2011-11-02 | Apache | [CVE-2011-3607](https://www.cve.org/CVERecord?id=CVE-2011-3607) mod\_setenvif .htaccess privilege escalation | low | not checked |  |  |
| 2011-10-05 | Apache | [CVE-2011-3368](https://www.cve.org/CVERecord?id=CVE-2011-3368) mod\_proxy reverse proxy exposure | moderate | not checked |  |  |
| 2011-09-14 | Apache | [CVE-2011-3348](https://www.cve.org/CVERecord?id=CVE-2011-3348) mod\_proxy\_ajp remote DoS | moderate | not checked |  |  |
| 2011-08-20 | Apache | [CVE-2011-3192](https://www.cve.org/CVERecord?id=CVE-2011-3192) Range header remote DoS | important | not checked |  |  |
| 2011-05-10 | Apache | [CVE-2011-0419](https://www.cve.org/CVERecord?id=CVE-2011-0419) apr\_fnmatch flaw leads to mod\_autoindex remote DoS | moderate | not checked |  |  |

## 2010

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2010-10-01 | Apache | [CVE-2010-1623](https://www.cve.org/CVERecord?id=CVE-2010-1623) apr\_bridage\_split\_line DoS | low | not checked |  |  |
| 2010-07-25 | Apache | [CVE-2010-1452](https://www.cve.org/CVERecord?id=CVE-2010-1452) mod\_cache and mod\_dav DoS | low | not checked |  |  |
| 2010-07-23 | Apache | [CVE-2010-2791](https://www.cve.org/CVERecord?id=CVE-2010-2791) Timeout detection flaw (mod\_proxy\_http) | important | not checked |  |  |
| 2010-06-14 | nginx | [CVE-2010-2266](https://www.cve.org/CVERecord?id=CVE-2010-2266) Vulnerabilities with invalid UTF-8 sequence on Windows |  | not checked |  |  |
| 2010-06-14 | nginx | [CVE-2010-2263](https://www.cve.org/CVERecord?id=CVE-2010-2263) Vulnerabilities with Windows file default stream |  | not checked |  |  |
| 2010-06-09 | Apache | [CVE-2010-2068](https://www.cve.org/CVERecord?id=CVE-2010-2068) Timeout detection flaw (mod\_proxy\_http) | important | not checked |  |  |
| 2010-03-02 | Apache | [CVE-2010-0425](https://www.cve.org/CVERecord?id=CVE-2010-0425) mod\_isapi module unload flaw | important | not checked |  |  |
| 2010-03-02 | Apache | [CVE-2010-0408](https://www.cve.org/CVERecord?id=CVE-2010-0408) mod\_proxy\_ajp DoS | moderate | not checked |  |  |
| 2010-02-03 | lighttpd | [CVE-2010-0295](https://www.cve.org/CVERecord?id=CVE-2010-0295) lighttpd before 1.4.26, and 1.5.x, allocates a buffer for each read operation that occurs for a request, which allows remote attackers to cause a denial of s... | medium | not checked |  |  |
| 2010-01-27 | Apache | [CVE-2010-0010](https://www.cve.org/CVERecord?id=CVE-2010-0010) mod\_proxy overflow on 64-bit systems | moderate | not checked |  |  |
| 2010-01-13 | nginx | [CVE-2009-4487](https://www.cve.org/CVERecord?id=CVE-2009-4487) An error log data are not sanitized |  | not checked |  |  |

## 2009

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2009-12-09 | Apache | [CVE-2010-0434](https://www.cve.org/CVERecord?id=CVE-2010-0434) Subrequest handling of request headers (mod\_headers) | low | not checked |  |  |
| 2009-12-02 | Apache | [CVE-2009-3560](https://www.cve.org/CVERecord?id=CVE-2009-3560) expat DoS | low | not checked |  |  |
| 2009-11-24 | nginx | [CVE-2009-3898](https://www.cve.org/CVERecord?id=CVE-2009-3898) Directory traversal vulnerability |  | not checked |  |  |
| 2009-11-24 | nginx | [CVE-2009-3896](https://www.cve.org/CVERecord?id=CVE-2009-3896) Null pointer dereference vulnerability |  | not checked |  |  |
| 2009-11-09 | nginx | [CVE-2009-3555](https://www.cve.org/CVERecord?id=CVE-2009-3555) The renegotiation vulnerability in SSL protocol |  | not checked |  |  |
| 2009-09-23 | Apache | [CVE-2009-2699](https://www.cve.org/CVERecord?id=CVE-2009-2699) Solaris pollset DoS | moderate | not checked |  |  |
| 2009-09-15 | nginx | [CVE-2009-2629](https://www.cve.org/CVERecord?id=CVE-2009-2629) Buffer underflow vulnerability |  | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: the path, `path.cpp` |
| 2009-09-03 | Apache | [CVE-2009-3095](https://www.cve.org/CVERecord?id=CVE-2009-3095) mod\_proxy\_ftp FTP command injection | low | not checked |  |  |
| 2009-09-02 | Apache | [CVE-2009-3094](https://www.cve.org/CVERecord?id=CVE-2009-3094) mod\_proxy\_ftp DoS | low | not checked |  |  |
| 2009-08-04 | Apache | [CVE-2009-2412](https://www.cve.org/CVERecord?id=CVE-2009-2412) APR apr\_palloc heap overflow | low | not checked |  |  |
| 2009-07-02 | Apache | [CVE-2009-1890](https://www.cve.org/CVERecord?id=CVE-2009-1890) mod\_proxy reverse proxy DoS | important | not checked |  |  |
| 2009-06-26 | Apache | [CVE-2009-1891](https://www.cve.org/CVERecord?id=CVE-2009-1891) mod\_deflate DoS | low | not checked |  |  |
| 2009-06-01 | Apache | [CVE-2009-1955](https://www.cve.org/CVERecord?id=CVE-2009-1955) APR-util XML DoS | moderate | not checked |  |  |
| 2009-06-01 | Apache | [CVE-2009-0023](https://www.cve.org/CVERecord?id=CVE-2009-0023) APR-util heap underwrite | moderate | not checked |  |  |
| 2009-04-24 | Apache | [CVE-2009-1956](https://www.cve.org/CVERecord?id=CVE-2009-1956) APR-util off-by-one overflow | moderate | not checked |  |  |
| 2009-04-22 | Apache | [CVE-2009-1195](https://www.cve.org/CVERecord?id=CVE-2009-1195) AllowOverride Options handling bypass | low | not checked |  |  |
| 2009-04-21 | Apache | [CVE-2009-1191](https://www.cve.org/CVERecord?id=CVE-2009-1191) mod\_proxy\_ajp information disclosure | important | not checked |  |  |
| 2009-01-17 | Apache | [CVE-2009-3720](https://www.cve.org/CVERecord?id=CVE-2009-3720) expat DoS | low | not checked |  |  |

## 2008

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2008-10-03 | lighttpd | [CVE-2008-4360](https://www.cve.org/CVERecord?id=CVE-2008-4360) mod\_userdir in lighttpd before 1.4.20, when a case-insensitive operating system or filesystem is used, performs case-sensitive comparisons on filename compon... | high | not checked |  |  |
| 2008-10-03 | lighttpd | [CVE-2008-4359](https://www.cve.org/CVERecord?id=CVE-2008-4359) lighttpd before 1.4.20 compares URIs to patterns in the (1) url.redirect and (2) url.rewrite configuration settings before performing URL decoding, which mig... | high | not checked |  |  |
| 2008-09-27 | lighttpd | [CVE-2008-4298](https://www.cve.org/CVERecord?id=CVE-2008-4298) Memory leak in the http\_request\_parse function in request.c in lighttpd before 1.4.20 allows remote attackers to cause a denial of service (memory consumptio... | medium | not checked |  |  |
| 2008-08-05 | Apache | [CVE-2008-2939](https://www.cve.org/CVERecord?id=CVE-2008-2939) mod\_proxy\_ftp globbing XSS | low | not checked |  |  |
| 2008-06-10 | Apache | [CVE-2008-2364](https://www.cve.org/CVERecord?id=CVE-2008-2364) mod\_proxy\_http DoS | moderate | not checked |  |  |
| 2008-03-27 | lighttpd | [CVE-2008-1531](https://www.cve.org/CVERecord?id=CVE-2008-1531) The connection\_state\_machine function (connections.c) in lighttpd 1.4.19 and earlier, and 1.5.x before 1.5.0, allows remote attackers to cause a denial of se... | medium | not checked |  |  |
| 2008-03-10 | lighttpd | [CVE-2008-1270](https://www.cve.org/CVERecord?id=CVE-2008-1270) mod\_userdir in lighttpd 1.4.18 and earlier, when userdir.path is not set, uses a default of $HOME, which might allow remote attackers to read arbitrary files... | medium | not checked |  |  |
| 2008-03-04 | lighttpd | [CVE-2008-1111](https://www.cve.org/CVERecord?id=CVE-2008-1111) mod\_cgi in lighttpd 1.4.18 sends the source code of CGI scripts instead of a 500 error when a fork failure occurs, which might allow remote attackers to obta... | medium | not checked |  |  |
| 2008-02-26 | lighttpd | [CVE-2008-0983](https://www.cve.org/CVERecord?id=CVE-2008-0983) lighttpd 1.4.18, and possibly other versions before 1.5.0, does not properly calculate the size of a file descriptor array, which allows remote attackers to... | medium | not checked |  |  |
| 2008-01-21 | Apache | [CVE-2008-0456](https://www.cve.org/CVERecord?id=CVE-2008-0456) CRLF injection in mod\_negotiation when untrusted uploads are supported | low | not checked |  |  |
| 2008-01-09 | Apache | [CVE-2007-6420](https://www.cve.org/CVERecord?id=CVE-2007-6420) mod\_proxy\_balancer CSRF | low | not checked |  |  |
| 2008-01-08 | Apache | [CVE-2008-0005](https://www.cve.org/CVERecord?id=CVE-2008-0005) mod\_proxy\_ftp UTF-7 XSS | low | not checked |  |  |
| 2008-01-02 | Apache | [CVE-2007-6422](https://www.cve.org/CVERecord?id=CVE-2007-6422) mod\_proxy\_balancer DoS | low | not checked |  |  |
| 2008-01-02 | Apache | [CVE-2007-6421](https://www.cve.org/CVERecord?id=CVE-2007-6421) mod\_proxy\_balancer XSS | low | not checked |  |  |
| 2008-01-02 | Apache | [CVE-2007-6388](https://www.cve.org/CVERecord?id=CVE-2007-6388) mod\_status XSS | moderate | not checked |  |  |

## 2007

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2007-12-11 | Apache | [CVE-2007-5000](https://www.cve.org/CVERecord?id=CVE-2007-5000) mod\_imagemap XSS | moderate | not checked |  |  |
| 2007-09-12 | lighttpd | [CVE-2007-4727](https://www.cve.org/CVERecord?id=CVE-2007-4727) Buffer overflow in the fcgi\_env\_add function in mod\_proxy\_backend\_fastcgi.c in the mod\_fastcgi extension in lighttpd before 1.4.18 allows remote attackers to... | medium | not checked |  |  |
| 2007-07-24 | lighttpd | [CVE-2007-3950](https://www.cve.org/CVERecord?id=CVE-2007-3950) lighttpd 1.4.15, when run on 32 bit platforms, allows remote attackers to cause a denial of service (daemon crash) via unspecified vectors involving the use... | medium | not checked |  |  |
| 2007-07-24 | lighttpd | [CVE-2007-3949](https://www.cve.org/CVERecord?id=CVE-2007-3949) mod\_access.c in lighttpd 1.4.15 ignores trailing / (slash) characters in the URL, which allows remote attackers to bypass url.access-deny settings. | high | not checked |  |  |
| 2007-07-24 | lighttpd | [CVE-2007-3948](https://www.cve.org/CVERecord?id=CVE-2007-3948) connections.c in lighttpd before 1.4.16 might accept more connections than the configured maximum, which allows remote attackers to cause a denial of service... | medium | not checked |  |  |
| 2007-07-24 | lighttpd | [CVE-2007-3947](https://www.cve.org/CVERecord?id=CVE-2007-3947) request.c in lighttpd 1.4.15 allows remote attackers to cause a denial of service (daemon crash) by sending an HTTP request with duplicate headers, as demons... | medium | not checked |  |  |
| 2007-07-24 | lighttpd | [CVE-2007-3946](https://www.cve.org/CVERecord?id=CVE-2007-3946) mod\_auth (http\_auth.c) in lighttpd before 1.4.16 allows remote attackers to cause a denial of service (daemon crash) via unspecified vectors involving (1) a... | medium | not checked |  |  |
| 2007-06-20 | Apache | [CVE-2006-5752](https://www.cve.org/CVERecord?id=CVE-2006-5752) mod\_status cross-site scripting | moderate | not checked |  |  |
| 2007-06-19 | Apache | [CVE-2007-3304](https://www.cve.org/CVERecord?id=CVE-2007-3304) Signals to arbitrary processes | moderate | not checked |  |  |
| 2007-06-18 | Apache | [CVE-2007-1863](https://www.cve.org/CVERecord?id=CVE-2007-1863) mod\_cache proxy DoS | moderate | not checked |  |  |
| 2007-06-01 | Apache | [CVE-2007-1862](https://www.cve.org/CVERecord?id=CVE-2007-1862) mod\_cache information leak | moderate | not checked |  |  |
| 2007-04-18 | lighttpd | [CVE-2007-1870](https://www.cve.org/CVERecord?id=CVE-2007-1870) lighttpd before 1.4.14 allows attackers to cause a denial of service (crash) via a request to a file whose mtime is 0, which results in a NULL pointer derefe... | high | not checked |  |  |
| 2007-04-18 | lighttpd | [CVE-2007-1869](https://www.cve.org/CVERecord?id=CVE-2007-1869) lighttpd 1.4.12 and 1.4.13 allows remote attackers to cause a denial of service (cpu and resource consumption) by disconnecting while lighttpd is parsing CRL... | medium | not checked |  |  |

## 2006

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2006-12-10 | Apache | [CVE-2007-3847](https://www.cve.org/CVERecord?id=CVE-2007-3847) mod\_proxy crash | moderate | not checked |  |  |
| 2006-07-27 | Apache | [CVE-2006-3747](https://www.cve.org/CVERecord?id=CVE-2006-3747) mod\_rewrite off-by-one error | important | not checked |  |  |
| 2006-05-08 | Apache | [CVE-2006-3918](https://www.cve.org/CVERecord?id=CVE-2006-3918) Expect header Cross-Site Scripting | moderate | not checked |  |  |
| 2006-03-06 | lighttpd | [CVE-2006-0814](https://www.cve.org/CVERecord?id=CVE-2006-0814) response.c in Lighttpd 1.4.10 and possibly previous versions, when run on Windows, allows remote attackers to read arbitrary source code via requests that co... | medium | not checked |  |  |
| 2006-02-18 | lighttpd | [CVE-2006-0760](https://www.cve.org/CVERecord?id=CVE-2006-0760) LightTPD 1.4.8 and earlier, when the web root is on a case-insensitive filesystem, allows remote attackers to bypass URL checks and obtain sensitive informat... | low | not checked |  |  |

## 2005

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2005-12-12 | Apache | [CVE-2005-3357](https://www.cve.org/CVERecord?id=CVE-2005-3357) mod\_ssl access control DoS | low | not checked |  |  |
| 2005-12-12 | Apache | [CVE-2005-3352](https://www.cve.org/CVERecord?id=CVE-2005-3352) mod\_imap Referer Cross-Site Scripting | moderate | not checked |  |  |
| 2005-08-30 | Apache | [CVE-2005-2700](https://www.cve.org/CVERecord?id=CVE-2005-2700) SSLVerifyClient bypass | important | not checked |  |  |
| 2005-08-01 | Apache | [CVE-2005-2491](https://www.cve.org/CVERecord?id=CVE-2005-2491) PCRE overflow | low | not checked |  |  |
| 2005-07-07 | Apache | [CVE-2005-2728](https://www.cve.org/CVERecord?id=CVE-2005-2728) Byterange filter DoS | moderate | not checked |  |  |
| 2005-06-11 | Apache | [CVE-2005-2088](https://www.cve.org/CVERecord?id=CVE-2005-2088) HTTP Request Spoofing | moderate | not checked |  |  |
| 2005-06-08 | Apache | [CVE-2005-1268](https://www.cve.org/CVERecord?id=CVE-2005-1268) Malicious CRL off-by-one | low | not checked |  |  |
| 2005-02-16 | lighttpd | [CVE-2005-0453](https://www.cve.org/CVERecord?id=CVE-2005-0453) The buffer\_urldecode function in Lighttpd 1.3.7 and earlier does not properly handle control characters, which allows remote attackers to obtain the source c... | medium | not checked |  |  |

## 2004

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2004-11-01 | Apache | [CVE-2004-0942](https://www.cve.org/CVERecord?id=CVE-2004-0942) Memory consumption DoS | important | not checked |  |  |
| 2004-10-21 | Apache | [CVE-2004-0940](https://www.cve.org/CVERecord?id=CVE-2004-0940) mod\_include overflow | moderate | not checked |  |  |
| 2004-10-01 | Apache | [CVE-2004-0885](https://www.cve.org/CVERecord?id=CVE-2004-0885) SSLCipherSuite bypass | moderate | not checked |  |  |
| 2004-09-18 | Apache | [CVE-2004-0811](https://www.cve.org/CVERecord?id=CVE-2004-0811) Basic authentication bypass | important | not checked |  |  |
| 2004-09-15 | Apache | [CVE-2004-0786](https://www.cve.org/CVERecord?id=CVE-2004-0786) IPv6 URI parsing heap overflow | critical | not checked |  |  |
| 2004-09-15 | Apache | [CVE-2004-0747](https://www.cve.org/CVERecord?id=CVE-2004-0747) Environment variable expansion flaw | low | not checked |  |  |
| 2004-09-12 | Apache | [CVE-2004-0809](https://www.cve.org/CVERecord?id=CVE-2004-0809) WebDAV remote crash | low | not checked |  |  |
| 2004-07-07 | Apache | [CVE-2004-0751](https://www.cve.org/CVERecord?id=CVE-2004-0751) Malicious SSL proxy can cause crash | low | not checked |  |  |
| 2004-07-07 | Apache | [CVE-2004-0748](https://www.cve.org/CVERecord?id=CVE-2004-0748) SSL connection infinite loop | important | not checked |  |  |
| 2004-07-01 | Apache | [CVE-2004-0493](https://www.cve.org/CVERecord?id=CVE-2004-0493) Header parsing memory leak | important | not checked |  |  |
| 2004-05-17 | Apache | [CVE-2004-0488](https://www.cve.org/CVERecord?id=CVE-2004-0488) FakeBasicAuth overflow | low | not checked |  |  |
| 2004-04-02 | Apache | [CVE-2003-0132](https://www.cve.org/CVERecord?id=CVE-2003-0132) Line feed memory leak DoS | important | not checked |  |  |
| 2004-03-20 | Apache | [CVE-2004-1834](https://www.cve.org/CVERecord?id=CVE-2004-1834) mod\_disk\_cache stores sensitive headers | low | not checked |  |  |
| 2004-03-18 | Apache | [CVE-2004-0174](https://www.cve.org/CVERecord?id=CVE-2004-0174) listening socket starvation | important | not checked |  |  |
| 2004-02-20 | Apache | [CVE-2004-0113](https://www.cve.org/CVERecord?id=CVE-2004-0113) mod\_ssl memory leak | important | not checked |  |  |

## 2003

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2003-12-18 | Apache | [CVE-2003-0987](https://www.cve.org/CVERecord?id=CVE-2003-0987) mod\_digest nonce checking | low | not checked |  |  |
| 2003-10-27 | Apache | [CVE-2003-0789](https://www.cve.org/CVERecord?id=CVE-2003-0789) CGI output information leak | moderate | not checked |  |  |
| 2003-10-27 | Apache | [CVE-2003-0542](https://www.cve.org/CVERecord?id=CVE-2003-0542) Local configuration regular expression overflow | low | not checked |  |  |
| 2003-10-15 | Apache | [CVE-2003-0993](https://www.cve.org/CVERecord?id=CVE-2003-0993) Allow/Deny parsing on big-endian 64-bit platforms | important | not checked |  |  |
| 2003-07-18 | Apache | [CVE-2003-0460](https://www.cve.org/CVERecord?id=CVE-2003-0460) RotateLogs DoS | important | not checked |  |  |
| 2003-07-09 | Apache | [CVE-2003-0254](https://www.cve.org/CVERecord?id=CVE-2003-0254) Remote DoS via IPv6 ftp proxy | moderate | not checked |  |  |
| 2003-07-09 | Apache | [CVE-2003-0253](https://www.cve.org/CVERecord?id=CVE-2003-0253) Remote DoS with multiple Listen directives | important | not checked |  |  |
| 2003-07-09 | Apache | [CVE-2003-0192](https://www.cve.org/CVERecord?id=CVE-2003-0192) mod\_ssl renegotiation issue | low | not checked |  |  |
| 2003-06-10 | Apache | [CVE-2004-0492](https://www.cve.org/CVERecord?id=CVE-2004-0492) mod\_proxy buffer overflow | moderate | not checked |  |  |
| 2003-05-28 | Apache | [CVE-2003-0245](https://www.cve.org/CVERecord?id=CVE-2003-0245) APR remote crash | critical | not checked |  |  |
| 2003-05-28 | Apache | [CVE-2003-0189](https://www.cve.org/CVERecord?id=CVE-2003-0189) Basic Authentication DoS | important | not checked |  |  |
| 2003-03-31 | Apache | [CVE-2003-0134](https://www.cve.org/CVERecord?id=CVE-2003-0134) OS2 device name DoS | important | not checked |  |  |
| 2003-02-24 | Apache | [CVE-2003-0083](https://www.cve.org/CVERecord?id=CVE-2003-0083) Filtered escape sequences | low | not checked |  |  |
| 2003-02-24 | Apache | [CVE-2003-0020](https://www.cve.org/CVERecord?id=CVE-2003-0020) Error log escape filtering | low | not checked |  |  |
| 2003-01-20 | Apache | [CVE-2003-0017](https://www.cve.org/CVERecord?id=CVE-2003-0017) Apache can serve unexpected files | important | not checked |  |  |
| 2003-01-20 | Apache | [CVE-2003-0016](https://www.cve.org/CVERecord?id=CVE-2003-0016) MS-DOS device name filtering | critical | not checked |  |  |

## 2002

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2002-10-03 | Apache | [CVE-2002-0843](https://www.cve.org/CVERecord?id=CVE-2002-0843) Buffer overflows in ab utility | important | not checked |  |  |
| 2002-10-03 | Apache | [CVE-2002-0839](https://www.cve.org/CVERecord?id=CVE-2002-0839) Shared memory permissions lead to local privilege escalation | important | not checked |  |  |
| 2002-10-02 | Apache | [CVE-2002-0840](https://www.cve.org/CVERecord?id=CVE-2002-0840) Error page XSS using wildcard DNS | low | not checked |  |  |
| 2002-09-19 | Apache | [CVE-2002-1593](https://www.cve.org/CVERecord?id=CVE-2002-1593) mod\_dav crash | moderate | not checked |  |  |
| 2002-08-09 | Apache | [CVE-2002-0661](https://www.cve.org/CVERecord?id=CVE-2002-0661) Path vulnerability | important | not checked |  |  |
| 2002-08-09 | Apache | [CVE-2002-0654](https://www.cve.org/CVERecord?id=CVE-2002-0654) Path revealing exposures | low | not checked |  |  |
| 2002-06-17 | Apache | [CVE-2002-0392](https://www.cve.org/CVERecord?id=CVE-2002-0392) Apache Chunked encoding vulnerability | critical | not checked |  |  |
| 2002-04-22 | Apache | [CVE-2002-1592](https://www.cve.org/CVERecord?id=CVE-2002-1592) Warning messages could be displayed to users | low | not checked |  |  |

## 2001

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2001-09-28 | Apache | [CVE-2001-0730](https://www.cve.org/CVERecord?id=CVE-2001-0730) split-logfile can cause arbitrary log files to be written to | moderate | not checked |  |  |
| 2001-09-28 | Apache | [CVE-2001-0729](https://www.cve.org/CVERecord?id=CVE-2001-0729) Requests can cause directory listing to be displayed | important | not checked |  |  |
| 2001-07-09 | Apache | [CVE-2001-0731](https://www.cve.org/CVERecord?id=CVE-2001-0731) Multiviews can cause a directory listing to be displayed | important | not checked |  |  |

## 2000

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
| 2000-09-29 | Apache | [CVE-2000-0913](https://www.cve.org/CVERecord?id=CVE-2000-0913) Rewrite rules that include references allow access to any file | important | not checked |  |  |

## Without a date

| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |
|---|---|---|---|---|---|---|
|  | Apache | [CVE-2022-31813](https://www.cve.org/CVERecord?id=CVE-2022-31813) mod\_proxy X-Forwarded-For dropped by hop-by-hop mechanism | low | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: fields named by Connection, `handlers/proxy.cpp` |
|  | Apache | [CVE-2022-30556](https://www.cve.org/CVERecord?id=CVE-2022-30556) Information Disclosure in mod\_lua with websockets | low | not checked |  |  |
|  | Apache | [CVE-2022-30522](https://www.cve.org/CVERecord?id=CVE-2022-30522) mod\_sed denial of service | low | not checked |  |  |
|  | Apache | [CVE-2022-29404](https://www.cve.org/CVERecord?id=CVE-2022-29404) Denial of service in mod\_lua r:parsebody | low | not checked |  |  |
|  | Apache | [CVE-2022-28615](https://www.cve.org/CVERecord?id=CVE-2022-28615) Read beyond bounds in ap\_strcmp\_match() | low | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: bounds of the scanners, `http1/parser.cpp`, `core/refuse.hpp`, `core/access.hpp`, `mime.cpp` |
|  | Apache | [CVE-2022-28614](https://www.cve.org/CVERecord?id=CVE-2022-28614) read beyond bounds via ap\_rwrite() | low | not checked |  |  |
|  | Apache | [CVE-2022-28330](https://www.cve.org/CVERecord?id=CVE-2022-28330) read beyond bounds in mod\_isapi | low | not checked |  |  |
|  | Apache | [CVE-2022-26377](https://www.cve.org/CVERecord?id=CVE-2022-26377) mod\_proxy\_ajp: Possible request smuggling | moderate | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: lengths of the request built for an origin, `upstream/fcgi.hpp` |
|  | Apache | [CVE-2022-23943](https://www.cve.org/CVERecord?id=CVE-2022-23943) mod\_sed: Read/write beyond bounds | important | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: escaping appends to a `std::string`, `services/compress.cpp` |
|  | Apache | [CVE-2022-22721](https://www.cve.org/CVERecord?id=CVE-2022-22721) core: Possible buffer overflow with very large or unlimited LimitXMLRequestBody | low | not checked |  |  |
|  | Apache | [CVE-2022-22720](https://www.cve.org/CVERecord?id=CVE-2022-22720) HTTP request smuggling vulnerability in Apache HTTP Server 2.4.52 and earlier | important | not checked |  |  |
|  | Apache | [CVE-2022-22719](https://www.cve.org/CVERecord?id=CVE-2022-22719) mod\_lua Use of uninitialized value of in r:parsebody | moderate | not checked |  |  |
|  | Apache | [CVE-2021-44790](https://www.cve.org/CVERecord?id=CVE-2021-44790) Possible buffer overflow when parsing multipart content in mod\_lua of Apache HTTP Server 2.4.51 and earlier | important | not checked |  |  |
|  | Apache | [CVE-2021-44224](https://www.cve.org/CVERecord?id=CVE-2021-44224) Possible NULL dereference or SSRF in forward proxy configurations in Apache HTTP Server 2.4.51 and earlier | moderate | not checked |  |  |
|  | Apache | [CVE-2021-42013](https://www.cve.org/CVERecord?id=CVE-2021-42013) Path Traversal and Remote Code Execution in Apache HTTP Server 2.4.49 and 2.4.50 (incomplete fix of CVE-2021-41773) | critical | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: the path, `path.cpp` |
|  | Apache | [CVE-2021-41773](https://www.cve.org/CVERecord?id=CVE-2021-41773) Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49 | critical | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: the path, `path.cpp` |
|  | Apache | [CVE-2021-41524](https://www.cve.org/CVERecord?id=CVE-2021-41524) null pointer dereference in h2 fuzzing | moderate | not checked |  |  |
|  | Apache | [CVE-2021-40438](https://www.cve.org/CVERecord?id=CVE-2021-40438) mod\_proxy SSRF | important | not checked |  |  |
|  | Apache | [CVE-2021-39275](https://www.cve.org/CVERecord?id=CVE-2021-39275) ap\_escape\_quotes buffer overflow | low | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: escaping appends to a `std::string`, `services/compress.cpp` |
|  | Apache | [CVE-2021-36160](https://www.cve.org/CVERecord?id=CVE-2021-36160) mod\_proxy\_uwsgi out of bound read | moderate | not affected | 0.1.0-alpha.150 (2026-11-19, code read) | memory-safety review of 2026-11-19: the script and its path info, `core/script_split.hpp` |
|  | Apache | [CVE-2021-34798](https://www.cve.org/CVERecord?id=CVE-2021-34798) NULL pointer dereference in httpd core | moderate | not checked |  |  |
|  | Apache | [CVE-2021-33193](https://www.cve.org/CVERecord?id=CVE-2021-33193) Request splitting via HTTP/2 method injection and mod\_proxy | moderate | not checked |  |  |
|  | Apache | [CVE-2005-2970](https://www.cve.org/CVERecord?id=CVE-2005-2970) Worker MPM memory leak | low | not checked |  |  |
|  | Apache | [CVE-2002-1156](https://www.cve.org/CVERecord?id=CVE-2002-1156) CGI scripts source revealed using WebDAV | moderate | not checked |  |  |
|  | Apache | [CVE-2002-0061](https://www.cve.org/CVERecord?id=CVE-2002-0061) Win32 Apache Remote command execution | critical | not checked |  |  |
|  | Apache | [CVE-2001-1342](https://www.cve.org/CVERecord?id=CVE-2001-1342) Denial of service attack on Win32 and OS2 | important | not checked |  |  |
|  | Apache | [CVE-2001-0925](https://www.cve.org/CVERecord?id=CVE-2001-0925) Requests can cause directory listing to be displayed | important | not checked |  |  |
|  | Apache | [CVE-2000-1206](https://www.cve.org/CVERecord?id=CVE-2000-1206) Mass virtual hosting security issue | moderate | not checked |  |  |
|  | Apache | [CVE-2000-1205](https://www.cve.org/CVERecord?id=CVE-2000-1205) Cross-site scripting can reveal private session information | important | not checked |  |  |
|  | Apache | [CVE-2000-1204](https://www.cve.org/CVERecord?id=CVE-2000-1204) Mass virtual hosting can display CGI source | important | not checked |  |  |
|  | Apache | [CVE-2000-0505](https://www.cve.org/CVERecord?id=CVE-2000-0505) Requests can cause directory listing to be displayed on NT | moderate | not checked |  |  |
|  | Apache | [CVE-1999-1199](https://www.cve.org/CVERecord?id=CVE-1999-1199) Multiple header Denial of Service vulnerability | important | not checked |  |  |
