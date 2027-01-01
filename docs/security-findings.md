# Security findings in agensio, and what they have in common

Every security mistake found in agensio and fixed, by the kind of mistake it was. One mistake is a bug; the same
kind for the fifth time is a pattern, and a pattern can be guarded against before the sixth. So this page is read
before something new is built (which kinds does it touch, what is their rule), and written after something is
fixed (one row).

Its two neighbours: [known-vulnerabilities.md](known-vulnerabilities.md) is the mistakes other web servers
published and whether agensio has them, and [security-control-plane.md](security-control-plane.md) is the
protections of the control plane, row by row. Details of each entry here are in `CHANGELOG.md`, under its version.

## The kinds

| | Kind of mistake | Found so far | The rule |
|---|---|---|---|
| A | One address, read in two ways | 14 | Whatever opens, runs, compares or forwards an address takes it from `normalize_target`; an address two programs could read differently is refused or sent cleaned |
| B | A client believed about itself | 10 | Who a client is comes from its connection as it is now, or from a proxy the site trusts, never from a field or a log line it can write; a field that names it to an application is written or taken out on every path, not where a rule happens to look; a new address counts once the client has answered there |
| C | A file sent or run that the site keeps closed | 11 | What is never answered is said in one place, `refuse`; a script is run or it is 404, never sent as text |
| D | Memory used after it was given back | 16 | A step that finishes later holds what it uses; what a client can end at any moment is freed from the event loop, behind the last step |
| E | One request's data in another request | 9 | A worker's shared strings are good for one turn of the loop; what is needed after a wait is the request's own copy. What a step may need when it finishes is in place before the step begins. What lies in a kept connection before a request is written to it answers nobody; what comes behind a request's body is the next request, whoever read the body |
| F | Two threads, one piece of data | 6 | One worker's state is never touched by another; what is handed over is posted to its loop or published with an atomic, and handed over whole: a copy kept behind may be the last one, and what it holds then ends on the wrong thread |
| G | No limit on what one client can hold | 24 | Each buffer, list, wait and place has a bound, and the client's own acts never push it back for nothing |
| H | Steps inside steps, without a bound | 5 | A step that can finish at once goes through `bind_inline`; a plain call that may lead to itself again counts as one (`InlineStep`); a walk keeps its own list instead of calling itself |
| I | A call that waits, on a worker | 2 | A worker never waits: sockets are non-blocking, files a site can write are opened so too |
| J | An error nobody catches, and the server ends | 5 | Odd input is an answer, not an exception; every thread and every control command has its own catch |
| K | Text that steps out of its field | 12 | A value is checked where it is written into another format: a request, a log line, a configuration file; and no key of the configuration takes a line break, whatever it is for; a command printed for root is written by `services/root_commands.hpp`, where a name is one word |
| L | Root led by what an account can change | 13 | Below a directory an account owns, root walks without following links and changes by descriptor (`services/root_paths.hpp`); a directory that may be the system's is not given to an account; what root does by a site's file is judged by whose file it is, and a file is root's when its folders are too; a command of root's takes no configuration from the folder it is started in, and what root loads is made from the configuration on disk, never from the server's answer |
| M | The control plane does more than was agreed | 17 | What waits for a person's code is decided by what the change can do, not by what the request says of itself: the site as it would be is compared with the site as it is, asking the functions that judge a visitor's request; the check and the change find what they are about by the same lookup, and what was approved is asked again when it runs |
| N | What is the server's alone, open to others | 3 | An option that lets a socket share its port is off while the socket serves; who may give the server commands is decided by the process that connects, as the kernel names it, not by its account alone: agensio's own process works for visitors; and what a site runs never has the server's account (RFC 3875 9.5) |
| O | Requests the site's rules never see | 2 | A connection is handed over unread only to a protocol that carries no HTTP requests; `101` is said only when a tunnel begins |
| P | One site's mistake stops the others | 1 | A site file is judged alone: whatever is odd in it, or in what it names (a link, a pipe, an address, a value another program refuses), sets its own site aside, never the start, another site's reload or their PHP |

150 in all.

## What they have in common

**Most of the dangerous ones happen when something ends.** A client leaves, a stream is reset, an upload passes its
limit, a configuration is replaced, the server stops. Thirteen of the sixteen in D are such a moment, and so are E3 and
the places in G that were never given back. Every test and every benchmark walks the normal way through a request; an
end in the middle of something is walked only by a test written for it.

**A limit is built for one protocol and missing in the next.** HTTP/1.1 had the rule and HTTP/2 or HTTP/3 did not:
G5, G6, G12, G19, K3, K4, K6 and K10. The protocols share what comes after a request is read, not how it is
read, so whatever is checked while reading has to be asked three times.

**A kind comes back in a new spelling.** A has come back in release after release, each time for one more way to write an address,
because the next program to read it (PHP, Tomcat, a file system, fail2ban) has rules of its own. The fixes that
ended a whole family are the ones that removed the second reading: one function, one split, a refusal.

**No length or number in a request has been found so far to lead the server past a buffer**, by the reviews, the
sanitizers or the fuzzers (the one read past a buffer, D1, came from a buffer changed under the loop that read it). The
parsers are where the fuzzers work; what was found lies between the parsers, in who owns what and for how long.

**Other servers have the same shape.** Of the twenty vulnerabilities Apache httpd and nginx published on 2026-12-09,
ten are memory used after it was given back or two threads on one piece of data (D and F), three are a client
certificate asked for that another way in steps around (A, C), and three are a wrong length or end of a text. Of Caddy's
seven advisories of 2026-12-24, agensio had three (one each of A, B and G).

## How they were found

| Way | What it finds best |
|---|---|
| **reading** the code on purpose, a review or an audit | D, F, G: the memory-safety review of 2026-11-19 alone gave more than thirty rows here |
| **test server**: an installed release, tried by somebody who did not write it | A, C, L, M: what a site's administrator meets |
| **while working** on something beside it | the second case of a mistake just fixed; so a fix ends with the question "where else" |
| **tool**: a sanitizer, a fuzzer, an outside tester | D when a test walks the right end; F under ThreadSanitizer |
| **another server's** published vulnerability, asked of agensio | A, B, E, G, M, O: mistakes nobody here had thought of |
| **incident** on a live host | I: once |

A dash in the lists below means the changelog does not say.

## What guards each kind today, and what does not

| | Guard | Not guarded |
|---|---|---|
| A | `tests/path-spellings.py` (300,000 spellings, read as four kinds of application read them), `test_path`, `fuzz_path`, `tests/pseudo-header-bytes.py` | an application whose reading nobody has written down yet |
| B | `test_fcgi_http_params`, `test_cgi_env_names`, `fuzz_fields`, the proxy rows of `tests/integration.sh`, `tests/h3-moved-client.py`, `tests/verified-user.py` | |
| C | the spelling table the integration suite plants under every preset, the notices of `agensio -t` | |
| D | the integration suite on the sanitizer build, `tests/upload-cut.py`, `tests/abandoned-requests.py`, `tests/timeout-regressions.py`, `tests/other-servers-flaws.py`, `tests/stop-under-work.py` (a busy server reloaded and stopped at random moments), `fuzz_h2_conn`, `fuzz_quic_conn`, `scripts/asan-root-check.sh` | the HTTP/1.1 and HTTP/3 connections have no fuzzer of their own |
| E | `tests/leftover-bytes.py`, `tests/next-request.py`, `tests/answer-at-once.py`, rows in `tests/h2-streamed-bodies.py`, `tests/integration.sh`, `tests/provision.sh`, the tunnels of `tests/stop-under-work.py` | nothing looks for it in general: each row holds one case |
| F | `scripts/tsan-check.sh`, by hand before a tag that touched what threads share; `test_auth_handover` | |
| G | `tests/held-answers.py`, `tests/h3-attacks.py`, `tests/timeout-regressions.py`, `tests/h3-body-timeout.py`, `tests/h3-body-credit.py`, `tests/answer-at-once.py`, `tests/cgi-start-fails.py` | no list of every limit against every protocol |
| H | `tests/tls-small-records.py`, `tests/long-queue.py`, one bound in `core/inline_steps.hpp`, the deep file of `tests/isolation.sh` | |
| I | the socket-flag row of `tests/integration.sh`, `test_files_never_wait` | storage that stops answering (decided 2026-10-24: a monitor's job) |
| J | `test_odd_input_never_throws`, `tests/control-burst.py` | |
| K | `test_no_key_takes_a_line_break` (every text key of the reference table), `test_site_names`, `test_root_commands` (each printed command is run, with odd names), `tests/pseudo-header-bytes.py`, `tests/trailers.py`, `tests/h3-content-length.py`, `fuzz_parser`, `fuzz_http_head`, `fuzz_h2_bodies` | |
| L | `tests/start-links.sh` (a link at every place root prepares at a start, a socket in a folder of the system, a configuration in the current folder), `tests/pools.sh`, `tests/provision.sh`, `tests/install.sh`, `tests/site-user.sh`, `tests/trash.sh`, `tests/cgi-user.sh` and `tests/services.sh` (whose account a site file may name; in `provision.sh` and `test_whose_file` whose file it is; in `provision.sh` what `--out` writes beside a server that answers something else) | |
| M | `tests/control.sh`, `tests/files.sh`, `tests/control-spellings.py` | |
| N | `tests/h3-quick-reloads.py`, `tests/control.sh` | |
| O | `tests/upgrade-protocols.py`, row refused of `tests/answer-at-once.py`, the `Status:` rows of `tests/integration.sh` | an application's own protocol inside a tunnel: agensio does not read it |
| P | `tests/isolation.sh` (its odd files, each beside a good site), rows of `tests/provision.sh` and `tests/cgi-user.sh` | a port another program holds stops the start, as with nginx and Apache |

What would close the most, in this order. These are proposals; nothing of them is built or decided. (The first one of
2026-12-28, a busy server stopped and reloaded at random moments, is built: `tests/stop-under-work.py` found D15 and
half of D16 in its first rounds.)

1. **One table of every limit and check against the three protocols**, and one test that sends the same request over
   each and expects the same answer. It would have shown the eight rows named above at once.
2. **A fuzzer for the HTTP/1.1 and one for the HTTP/3 connection**, as HTTP/2 and QUIC have: the client's bytes, its
   leaving and the clock in any order.

## Adding a row

A security fix adds its row in the same commit: the next number of its kind, the first version that has the fix,
what could happen in plain words, how it was found. No request that shows it: the test is in `tests/`. The kind's
number in the first table goes up with it. A finding that is not fixed yet is not written here. When no kind fits,
that is worth a new one.

## The findings

### A. One address, read in two ways

A rule judged one reading of an address; the file system, a script or an application answered another.

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| A1 | alpha.16 | `x.PHP` and `x.php.` below a closed directory were sent as text | test server |
| A2 | alpha.45 | The login jail counted one spelling of a login page of at least twelve | test server |
| A3 | alpha.46 | A slash written `%2F` reached a script past the login jail | test server |
| A4 | alpha.55 | An address rule on an index file did not hold at its directory | while working |
| A5 | alpha.59 | A rule on `/wp-login.php` alone did not hold for `/wp-login.php/x`, the same script (Caddy's CVE-2026-27590 and CVE-2026-45135 are its relatives) | test server |
| A6 | alpha.130 | A login could be left out of the access log, and so of the jail, by its `/index.php` form | test server |
| A7 | alpha.131 | The login jail missed `/index.php/` with something behind it | test server |
| A8 | alpha.170 | An address with `..` left the folder of the application that `upstream` names | while working |
| A9 | alpha.170 | An address with `..` went to an application as sent, where the rules had judged the cleaned one | while working |
| A10 | alpha.170 | An address with a `#` was one path for the rules and another for the application | while working |
| A11 | alpha.170 | A backslash in a path, a slash to some applications | while working |
| A12 | alpha.173 | A `Host` with something behind the port chose the site by its first part and gave the application all of it | tool (Http11Probe) |
| A13 | alpha.174 | `Host` brackets around something that is no IPv6 address were accepted | test server |
| A14 | alpha.174 | `..;` is a folder up for Tomcat and was a name for the rules (Caddy's GHSA-78xx-29qj-496p asked of agensio) | another server's |

### B. A client believed about itself

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| B1 | alpha.50 | Any account on the host could write log lines that had an address banned | test server |
| B2 | alpha.52 | With several `X-Forwarded-For` lines, the client's own was believed | - |
| B3 | alpha.73 | A client chose the address an application saw, through `X-Real-IP` and the fields of CDNs | reading |
| B4 | alpha.73 | A trusted proxy could be banned for the whole host by the logins that came through it | - |
| B5 | alpha.74 | The same as B3 by a name with `_`, which Ruby's servers read as `-` | - |
| B6 | alpha.173 | The same by a name with a dot, which PHP reads as `_` (Caddy's GHSA-mwj6-mfrc-8vvq asked of agensio) | another server's |
| B7 | alpha.176 | Over HTTP/3 a client that had moved to another address kept the first one in address rules, both logs, the jails behind them and what an application is told (beside nginx's CVE-2026-40460, which believed the new one too early) | another server's |
| B8 | alpha.176 | Over HTTP/3 one packet copied on its way and sent from another address drew the server's answers there for good, though nobody answered there; a client that sent nothing itself waited in vain (RFC 9000 9.3.2) | while working |
| B9 | alpha.176 | On a site whose password rule told the application who had logged in (`forward_user`), a visitor could name any user on a path without a password (Caddy's CVE-2026-30851 asked of agensio) | another server's |
| B10 | alpha.177 | A CGI script whose location gives it a variable by the name of a field (`HTTP_...`) got the visitor's value beside it, and in some languages took that one; no default has such a name (Apache's CVE-2025-65082 asked of agensio; RFC 3875 4.1) | another server's |

### C. A file sent or run that the site keeps closed

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| C1 | alpha.18 | `.inc` files and editor backups of scripts were sent as text on WordPress | test server |
| C2 | alpha.53 | Any `.php` of a Drupal site ran, not only those Drupal opens | - |
| C3 | alpha.54 | A directory answered its `index.php` as text where the preset refuses it by name | while working |
| C4 | alpha.161 | A directory closed with `handler = "deny"` still ran the scripts in it | while working |
| C5 | alpha.163 | A location that says only its path took away what the preset refuses there | test server |
| C6 | alpha.163 | Below a location the site wrote, a `.php` the preset does not run was sent as text | - |
| C7 | alpha.163 | Drupal's `vendor/` was open where it lies below the served folder, and lists every package | - |
| C8 | alpha.164 | Next.js on a Node site listened on every address, past the site's rules | - |
| C9 | alpha.165 | A `.php` location without its `handler` line sent every script as text | reading |
| C10 | alpha.165 | On a hand-written site, a `.php` that no location runs was sent as text | reading |
| C11 | alpha.165 | What a preset refuses (logs, database dumps) was open below a location the site wrote | test server |

### D. Memory used after it was given back

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| D1 | alpha.20 | HTTP/2: reading went on past the buffer after the connection had failed | tool (sanitizer) |
| D2 | alpha.21 | A streamed answer that ended short freed the exchange that was writing it | tool (sanitizer) |
| D3 | alpha.58 | Two timers outlived what they belong to, at every stop with the root helper | tool (sanitizer) |
| D4 | alpha.93 | The same for the certificate check's timer, at every stop with TLS | tool (sanitizer) |
| D5 | alpha.142 | A client that left a script's answer while the script worked on could end the server | while working |
| D6 | alpha.151 | HTTP/1.1: two reads at once from one client, the second into what the first had given up | reading |
| D7 | alpha.151 | A reload freed the configuration under HTTP/2 and HTTP/3 requests still at work | reading |
| D8 | alpha.151 | A directory's index was looked up under a name in memory that had moved | reading |
| D9 | alpha.151 | HTTP/2: a stream reset while it waited for its turn stayed in the writer's list | reading |
| D10 | alpha.151 | A TLS connection to an application was freed under a step still on its way | reading |
| D11 | alpha.151 | A TLS step went on after its socket was closed, whose number another socket may have by then | while working |
| D12 | alpha.152 | Root read the name of a program to run from a list that was gone | tool (sanitizer) |
| D13 | alpha.158 | HTTP/2: the end of a request's trailers brought a closed stream back | reading |
| D14 | alpha.173 | An upload that ended early freed the connection to the application while it was written to | while working |
| D15 | alpha.174 | A script asked over a connection older than a reload was told the server's address from memory the reload had freed | tool (sanitizer) |
| D16 | alpha.174 | A stop freed the server under a control command still at work (Apache's CVE-2026-138785 asked of agensio) and under HTTP/3 connections | another server's |

### E. One request's data in another request

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| E1 | alpha.28 | A request was logged in the access log of another site | - |
| E2 | alpha.151 | HTTP/3: a new connection could take another's place in the table of connections | reading |
| E3 | alpha.151 | HTTP/2, HTTP/3: the answer to a cancelled form could reach another request | reading |
| E4 | alpha.151 | A script could be started with the file name of another request | reading |
| E5 | alpha.151 | A control command could be run as the command another request had named | reading |
| E6 | alpha.152 | A signal at the wrong moment gave each question to the root helper the answer of the one before | reading |
| E7 | alpha.174 | A WebSocket the application agreed to at once was not joined to it, and its bytes were read as new requests (Apache's CVE-2019-17567 is the opposite: a connection joined that nobody had agreed to) | while working |
| E8 | alpha.174 | What an application sent beyond its answer's length was the answer to the next visitor's request on that connection, mostly when it came within a quarter of a second (CWE-444, RFC 9112 9.2; h2o's GHSA-94mq-frrj-r7x5 is a relative) | another server's |
| E9 | alpha.175 | HTTP/1.1: a request that came with the last bytes of an upload the site had answered unread got no answer, or was read after the one behind it (RFC 9112 9.3.2); behind a proxy that keeps its connections the next request may be another visitor's | another server's |

### F. Two threads, one piece of data

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| F1 | alpha.152 | A reload that adds an address grew the list of listeners while every worker read it | tool (ThreadSanitizer) |
| F2 | alpha.152 | A reload that adds a log file did the same to the table of logs | reading |
| F3 | alpha.152 | A file's compressed copy was put in place while workers read the place | reading |
| F4 | alpha.152 | With one shared listener, a worker's configuration was read by another while it changed | tool (ThreadSanitizer) |
| F5 | alpha.158 | Accounts were looked up in a record that all threads share, so a role could be another account's | reading |
| F6 | alpha.175 | A visitor who left while their password was checked: the checking thread could be the one to remove their HTTP/2 connection from its worker's list, and end the server | tool (ThreadSanitizer) |

### G. No limit on what one client can hold

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| G1 | alpha.46 | One long address cost fail2ban seconds of work | test server |
| G2 | alpha.56 | HTTP/2: the check for stalled streams could go round for ever and stop a worker | reading |
| G3 | alpha.114 | A WebSocket whose client had stopped reading was held for ever | incident |
| G4 | alpha.116 | HTTP/2: a byte now and then held a connection for ever | reading |
| G5 | alpha.116 | HTTP/3: the same for a handshake that never ends | reading |
| G6 | alpha.116 | HTTP/3 connections were not counted against the ceiling | reading |
| G7 | alpha.116 | HTTP/2: a client that reads nothing but goes on sending was never closed | reading |
| G8 | alpha.140 | Leaving a streamed answer kept its place at the application taken | tool (fuzzer) |
| G9 | alpha.143 | HTTP/3: large files held 8 MB a connection, past their end | test server |
| G10 | alpha.150 | A script that sends more than it announced kept its place at the application | while working |
| G11 | alpha.151 | HTTP/2: the list of streams waiting for their turn grew with every read | while working |
| G12 | alpha.152 | HTTP/3: header lines refused as too large were kept as they went on coming | reading |
| G13 | alpha.152 | HTTP/3: handshake data that nobody reads was kept without a bound | reading |
| G14 | alpha.152 | HTTP/3: a client that acknowledges nothing made the list of sent packets grow | reading |
| G15 | alpha.152 | HTTP/3: a stream kept all it had received while one byte of it was unread | reading |
| G16 | alpha.152 | An archive could keep the installer reading one record for ever | reading |
| G17 | alpha.158 | HTTP/2: answers to a client's control frames piled up behind a write it does not take | reading |
| G18 | alpha.158 | A download or a certificate order waited for ever for a server that says nothing | reading |
| G19 | alpha.173 | HTTP/3: an upload that stops was waited for without a limit (Caddy's GHSA-vcm3-56cf-hwwg asked of agensio) | another server's |
| G20 | alpha.174 | The same as G8 for an answer that was there at once: a client that left it while it was quiet kept its place taken until `read_timeout` | while working |
| G21 | alpha.175 | A CGI script the system refused to start kept its place; after eight of them the scripts of that worker answered nothing until a restart, though the system was fine again (found with nginx's CVE-2026-123633 and CVE-2026-121810 asked of agensio) | another server's |
| G22 | alpha.175 | Large answers and uploads, put on disk to spare the memory, lay in memory where `/tmp` is memory (Debian 13, Fedora, Arch) | while working |
| G23 | alpha.175 | HTTP/2 and HTTP/3: an application's pages that a visitor asked for and did not take stayed in memory, up to 1 MB each and 128 a connection (found with CVE-2026-49975 asked of agensio) | another server's |
| G24 | alpha.175 | HTTP/2 and HTTP/3: a client that let one byte of its answer go out now and then, or over HTTP/2 opened a stream's window while it kept the connection's shut, held the answer for as long as it liked (found with CVE-2026-49975 asked of agensio) | another server's |

### H. Steps inside steps, without a bound

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| H1 | alpha.151 | A body in very small TLS records ended the server | reading |
| H2 | alpha.158 | A very deep folder of a deleted site ended the root helper | reading |
| H3 | alpha.169 | The same as H1 in four more places: a busy WebSocket or a very large upload could end the server too | while working |
| H4 | alpha.175 | Thousands of requests waiting for one application could end the server when none of them could be started, for want of a file descriptor; only with a `queue_depth` raised far above its default | while working |
| H5 | alpha.176 | A site file with a great many tables inside one another ended the server at its start and every `agensio -t`, so no site came up; by whoever already had the server's own account, never by a visitor, and not by a slip of the pen. The fault was in the TOML library and its newer version has the bound | the sanitizer run of P1's tests |

### I. A call that waits, on a worker

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| I1 | alpha.48 | One phone that lost its network stopped every site for fifteen minutes | incident |
| I2 | alpha.152 | A special file a site's account can make in its own folder stopped a worker when it was asked for | reading |

### J. An error nobody catches, and the server ends

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| J1 | alpha.140 | A socket path that is too long loaded, and the first request to it ended the server | - |
| J2 | alpha.158 | Any request to a certain kind of PHP location (`alias` with `.php/` in its path) ended the server | reading |
| J3 | alpha.158 | Four read commands of the control plane ended it on odd values | reading |
| J4 | alpha.158 | A control command whose thread fails, or cannot be made, ended it | reading |
| J5 | alpha.158 | So did a certificate order | reading |

### K. Text that steps out of its field

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| K1 | alpha.108 | A message with a line break was several entries of the error log | test server |
| K2 | alpha.133 | A file's name could write lines of its own into the text a person approves | test server |
| K3 | alpha.146 | HTTP/2, HTTP/3: a line break in an address became a line of its own for the application | reading |
| K4 | alpha.147 | HTTP/2, HTTP/3: control characters HTTP/1.1 refuses reached the application | test server |
| K5 | alpha.150 | An answer with two ways to say its length, or an empty one, was passed on cut or as whole | test server |
| K6 | alpha.158 | HTTP/3: a body longer or shorter than it says was passed on | reading |
| K7 | alpha.158 | A site's PHP limits could add lines to a file that root loads | reading |
| K8 | alpha.158 | A reason with a line break added entries to the audit log | reading |
| K9 | alpha.158 | A name given to a tool could add fields to the tool's own request | reading |
| K10 | alpha.174 | HTTP/2: an upload cut at the limit looked whole to the application | while working |
| K11 | alpha.176 | Somebody who already had the server's own account could have root write lines of their own into fail2ban's configuration, or be given a folder of root's: a site's name was taken as any text, a line break or a path too (CWE-93, CWE-22) | reading: the audit of the configuration files of 2026-12-31 |
| K12 | alpha.176 | Who can make a folder in a site could put a command into a line that agensio prints for root to paste: `health` wrote the folder's name into it as it was (CWE-78) | reading: the audit of the configuration files of 2026-12-31 |

### L. Root led by what an account can change

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| L1 | alpha.95 | Files that root loads were written with whatever permissions the shell gave them | test server |
| L2 | alpha.129 | At a start, root opened logs through links | while working |
| L3 | alpha.152 | At a reload, root changed the owner of a folder behind a link that a site's account had put there | reading |
| L4 | alpha.156 | A site could be given the server's own account | test server |
| L5 | alpha.156 | A site without an account ran its tasks as the server's | test server |
| L6 | alpha.174 | Somebody who already had the server's own account could become root: at a start, root changed the owner of what a link in that account's folders named, or wrote through it | while working |
| L7 | alpha.174 | A start gave the folder of the control socket to the server's account, the system's `/run` too when the socket was put directly in it | while working |
| L8 | alpha.176 | Somebody who already had the server's own account could become as good as root: root wrote a site's PHP pool, and installed its application's unit, with the account and group that the site's file named, a person's or the group of the disks too (CWE-269) | reading: N3's fix, by a second reader |
| L9 | alpha.176 | Somebody who already had the server's own account could have root make a log anywhere and give it to that account, and L8's rule could be stepped around: a site file counted as root's by its owner alone, in a folder that the account can change (CWE-269) | reading: L8's fix, by a second reader |
| L10 | alpha.176 | A site's account could have root run a program: `agensio` without `-c` took an `agensio.toml` of the current folder first, and root may have been standing in the site's folder (CWE-427) | reading: the audit of the configuration files of 2026-12-31 |
| L11 | alpha.176 | Somebody who already had the server's own account could have root move folders of root's, put files into one, or show a file only root reads, by a link in the way when a site was deleted with its files or brought back (CWE-59) | reading: the audit of the configuration files of 2026-12-31 |
| L12 | alpha.176 | Somebody who already had the server's own account could have root read a TLS key that only root may read, and serve with it: a site file named it, and a start loaded it as root (CWE-552) | reading: the audit of the configuration files of 2026-12-31 |
| L13 | alpha.176 | Somebody who already had the server's own account could choose the text of a unit, a firewall or a fail2ban file that root was writing with `agensio ctl ... --out`: it was the server's answer (CWE-345) | reading: the audit of the configuration files of 2026-12-31 |

### M. The control plane does more than was agreed

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| M1 | alpha.64 | After a restart, another file could have a site's name | test server |
| M2 | alpha.120 | An agent's word that a person had confirmed was believed | reading |
| M3 | alpha.125 | The preview of a change showed the fingerprint of a file of passwords | test server |
| M4 | alpha.126 | A trial run of some commands did the change, without approval | - |
| M5 | alpha.128 | An approved secret went to whichever administrator asked first | test server |
| M6 | alpha.133 | An approval's text said that no PHP file was there where nobody had looked | test server |
| M7 | alpha.133 | A static site over PHP files, which sends them as text, needed no approval | test server |
| M8 | alpha.136 | The same where the check for such files stopped early | test server |
| M9 | alpha.167 | A redirect to another domain went through as the site's own, by an alias | while working |
| M10 | alpha.167 | The same the other way round, by a new site with the old name as its alias | while working |
| M11 | alpha.176 | A site whose file was set aside could lose its password and address rules, its refused paths and its rewrite rules without a person's code, when it was named by its alias or in capitals (Caddy's GHSA-gx7w-56w6-g48x asked of agensio) | another server's |
| M12 | alpha.176 | A new site in front of any socket of the host, which agensio may open where the one who asked may not, needed no approval | another server's |
| M13 | alpha.176 | Whoever may change sites could take away what root had added to a site, an address rule's location too, without a person's code: root's additions file could be disabled as if it were a site (CWE-639) | reading: the audit of the configuration files of 2026-12-31 |
| M14 | alpha.176 | Whoever may create sites could have the files of deleted sites served, without a person's code: a new site could have its folder in the trash (CWE-552) | reading: the audit of the configuration files of 2026-12-31 |
| M15 | alpha.176 | Whoever may change sites could open what an address or password rule covered, send a site's PHP requests to another machine, run a site as another site's account or put a new site before a program of the host that nobody outside may reach, without a person's code: the request's fields were judged one by one, and these were not among them (CWE-863) | reading: the audit of the configuration files of 2026-12-31 |
| M16 | alpha.176 | A change a person had approved ran on the site as it had become meanwhile, and could take away a protection added after they read it (CWE-367) | reading: the audit of the configuration files of 2026-12-31 |
| M17 | alpha.177 | Whoever may create and delete sites could have an application answer without the address and password rules of its site, without a person's code: the site deleted and made again over the same files, or a new site on the port of a disabled one or of one in the trash (CWE-863) | test server (the first); while working (the other two) |

### N. What is the server's alone, open to others

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| N1 | alpha.174 | A program of another account could open the UDP port of HTTP/3 too and take its packets (CWE-605); encrypted, so HTTP/3 stopped there and nothing was read | while working |
| N2 | alpha.176 | A site whose application was the control socket gave its visitors the commands of an administrator, all but those that wait for a person's code: by a wrong `upstream`, or by an application behind a unix socket that somebody had taken over (CWE-441; Caddy's CVE-2026-27589 asked of agensio) | another server's |
| N3 | alpha.176 | A CGI script ran as the server's own account, whatever the site's `user` said, as the manual warned: whoever took such a script over could give the server commands and had its configuration and the other sites (CWE-250); only on a server with a CGI location | another server's: what was left open after N2 |

### O. Requests the site's rules never see

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| O1 | alpha.174 | A visitor could ask a proxied application to switch to HTTP/2 and then ask it for any page, past `refuse`, the address and password rules and the access log (CWE-444, the same as Traefik's CVE-2026-88008); only with an application that agrees to the switch | another server's |
| O2 | alpha.175 | A PHP or CGI script could answer `101` where nothing was switched: a proxy in front of agensio then joined the visitor to it, past the rules of the one in front; only with such a script on the site | another server's |

### P. One site's mistake stops the others

| | Fixed in | What could happen | Found by |
|---|---|---|---|
| P1 | alpha.176 | One odd file of one site kept every site down at the next start, or refused every later reload: a link to itself, a pipe as a password file, an address the machine does not have, a value php-fpm refuses, a key with a password (CWE-703); by a mistake of root's, or by whoever already had the server's own account, never by a visitor | reading: the audit of the configuration files of 2026-12-31 |
