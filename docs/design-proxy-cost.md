# What a proxied request costs, and what an idle connection holds

Status: design of 2026-12-03, steps built one at a time (section 5): step 1 measured and withdrawn, steps 2
and 4 built (0.1.0-alpha.153), steps 3 and 5 not started. Section 7 lists what is left, for a later look.
Owner's request: improve agensio where the Laravel Rust and Laravel Go test bed (`bench/laravel-compiled/`,
`reports/Laravel Rust and Laravel Go.md`) shows it behind another server, one step at a time, each measured.

## 1. Where agensio is behind

The bed's reference run (`bench/results/laravel-compiled-20261203-020315.md`) puts agensio ahead of
nginx, Apache and Caddy on compressed files, HTTP/2, HTTP/3 and memory at rest. It is behind nginx in
two places, and nowhere else:

| | agensio | nginx |
|---|---|---|
| server CPU per small answer, plain HTTP/1.1, four rows (`/up`, `/api/version`, two applications) | 6.6 to 8.0 us | 6.2 to 7.1 us |
| memory an idle HTTP/1 connection holds | 12.8 KB | none beyond its start (nginx sets its connection slots aside at start: part of its 50 MB at rest) |

The first is small (4 to 13 %, the rounds overlapping) but on all four rows. Over TLS agensio is level
or ahead. In production a browser speaks HTTP/2 or HTTP/3; plain HTTP/1.1 is the hop from a CDN or a load
balancer in front, and the protocol of API clients and bots.

## 2. What was measured

`bench/laravel-compiled/profile.sh` (this design's tool; perf in the privileged perf devbox) on the row
`h1 /api/version`, 64 connections, Laravel Rust, pinned as the bed pins: per request, on the front's
worker (`bench/results/profile-laravel-20261203-113143.md`):

| per request | agensio | nginx |
|---|---|---|
| CPU | 7.75 us | 6.70 us |
| cycles | 41,600 | 35,400 |
| instructions | 54,700 | 48,900 |
| system calls | 6.33 | 5.05 |
| heap allocations | 8.9 | 4.9 |
| an idle connection | 13.8 KB | 0.2 KB |

The cycles divide (perf record, same row): kernel 70.6 % of agensio's and 72.9 % of nginx's. agensio
spends about 4,100 more cycles a request in the kernel and about 2,800 more in its own code.

**The kernel's share is two reads that find nothing.** A trace of one kept connection (three requests)
shows, per request: the request read (`recvfrom` 89 bytes), the request sent to the origin (`sendto`),
a `recvfrom` on the origin's socket that returns EAGAIN, `epoll_wait`, the answer read, the answer sent
to the client (`sendmsg`), a `recvfrom` on the client's socket that returns EAGAIN, `epoll_wait`. nginx
reads a socket only when epoll said it is readable: two `recvfrom`, both with data. The two failed reads
are Asio's: after a read, the next read on that socket is tried at once (a "speculative" read) unless
the reactor knows the socket is drained, and with Asio's default a read is taken to drain a socket only
when it returns nothing. Asio 1.37 added the switch `reactor.reset_edge_on_partial_read` (off by
default; Linux epoll only): a read that returns less than its buffer has drained the socket, and the
next read waits for epoll's edge. Every agensio build since the proxy (D1) has made these two reads;
alpha.128, before the Pingora series, made them too (and wrote a streamed answer's head and body in two
sends, which alpha.147 made one). Step 1 turned the switch on and was withdrawn: section 6.

**agensio's own share** (perf, user space, same row):
- the origin's head, 4.0 % of the cycles in `parse_response_head` and 1.1 % in `HttpRequest::parse_head`.
  `Headers` is a fixed array of 100 fields, 3,208 bytes, zeroed whenever one is made. For each answer
  `feed_head` makes a `Headers` on the stack, `HttpRequest::parse_head` makes a `ResponseHead` (another)
  and copies it whole into the caller's, and the head is parsed a second time over the owned copy, which
  makes and copies another: about 16 KB zeroed or copied for a 338-byte head. `feed_head` also copies
  the whole read into `head_buf_` (an answer's body bytes too), copies the head again into
  `result_.head`, and frees `head_buf_` (`shrink_to_fit`) so the next answer allocates it again.
  FastCGI and CGI answers go the same way (`FcgiRequest::parse_head`, `CgiRequest::parse_head`);
- the clock: `__vdso_clock_gettime` 1.9 % of the cycles (nginx 0.2 %: it reads the time once a
  wake-up). About eight reads a proxied request: the connection's activity stamp, the exchange's start,
  a deadline for each phase (`arm`: queue, send, read), the pool's grant and release;
- the forwarded head built by `std::string` appends (`build_head`, `append` 1.3 %);
- allocations, 8.9 a request against nginx's 4.9 (uprobes, DWARF stacks): the exchange object and its
  callbacks in `ProxyHandler::start` (about three), the request to the origin (`encode_head`), the head
  buffer and its copy (`feed_head`, two), the answer's body (`store_body`), and one in `dispatch`.

**The idle connection.** `sizeof(Http1Connection<tcp::socket>)` is 8,456 bytes; 7,200 of them are the
`Stream` built into it (a `Request` and a `Response`, each with a 3,208-byte `Headers`). A connection idle
for two seconds already gives back its receive buffer, its body buffers and its writer's buffers
(`shed()`, G2); the `Stream` stays, though nothing reads it until the next request. An HTTP/2 connection
is 1,496 bytes: its streams are pooled and the pool empties at the shed.

## 3. What the RFCs say

- RFC 9112 9.3 and 9.5: a server SHOULD sustain persistent connections; nothing requires it to hold any
  state for an idle one beyond the connection itself, and it MAY close one at any time. Giving back the
  request's state while a connection is idle changes nothing the client can see.
- RFC 9112 2.2, 4, 5 and 6.3: how a response head is parsed and how its body is delimited. Step 2 changes
  where the head's fields are stored and how often they are copied, never what is accepted or refused;
  `fuzz_http_head` and the unit tests hold the parsers to their rules, and the CGI head (RFC 3875 6.2)
  keeps its own.
- RFC 9112 6.3 item 8 (a response delimited by the close of its connection) and 9.6 (a half-close), RFC
  3875 6 (a CGI script's output ends when it closes it): the end of a connection is part of a message, and
  a server must see it when it comes, whatever arrived with it. Step 1 broke exactly that.
- TCP (RFC 9293 3.8.5, RFC 6093): urgent data is the other case where a read stops short with bytes still
  queued; HTTP never uses it.

## 4. What does not change

Every request is answered as before, byte for byte: the same heads, fields, framing and errors. The
limits and timeouts keep their values; a deadline may be read up to one event later than before (step
3), against a pool tick of 250 ms. Nothing is configured: no key, no default, no control-plane field.

## 5. The steps

Each step is its own commit, with the A/B (`bench/ab.sh <base> -P -2`: the static, proxy and HTTP/2 rows)
and `profile.sh` against the build before it (`AGENSIO_BASE`), both in the commit's results.

**Step 1: a socket is read when epoll says so. Withdrawn.** Each worker's `io_context` was made from
Asio's configuration with `scheduler.concurrency_hint=1` (what `io_context{1}` sets) and
`reactor.reset_edge_on_partial_read=1`. It did what was expected (section 6) and broke the end of a
connection: when a peer's FIN comes in the same epoll edge as its last bytes, the read that takes the
bytes consumes the edge, no other edge follows, and the read that would return the end waits for ever.
The streaming suite's origin answers delimited by their close hung over HTTP/1.1 and HTTP/2, 4 to 8 of
24 a run, none without the switch; a CGI script's output and a client's half-close go the same way.
nginx makes the same choice safely: it registers EPOLLRDHUP and keeps a pending end (`pending_eof` in
`ngx_unix_recv`), which Asio does not. What stays: `core/worker_context.hpp`, the one place a worker's
loop is made, saying why the switch is off, and `test_worker_context`, which fails with it on (a FIN that
comes with the last bytes to a read already waiting). Turning it on again needs Asio to see EPOLLRDHUP.

**Step 2: the origin's head parsed once, in place.** The parsers write into the exchange's own
`Headers` (`http::parse_response_head` and `fcgi::parse_cgi_head` gain a form that takes the caller's
`Headers&`; the struct forms stay for the fuzzers and tests); `feed_head` keeps only the head's bytes,
parses into `result_.headers` over `result_.head` once, and uses `head_buf_` only when a head spans reads,
without giving its capacity back. Expected: one allocation and about 16 KB of zeroing and copying fewer
per answer, for HTTP, FastCGI and CGI alike.

**Step 3: the clock read once per event.** The worker keeps the time of the event it is handling; the
exchange's deadlines, its start, the pool's grant and release and the connection's activity stamp read
that instead of the clock, refreshed where an event enters agensio's code (a read's or a write's
completion, a timer). Measured first on a branch: if the profile does not move by more than its noise, it
is not built.

**Step 4: an idle HTTP/1 connection without its request.** `Http1Connection` holds its `Stream` by
pointer; the worker lends one (a few kept spare, as `core/spare_buffers.hpp` keeps buffers) when a
connection starts (`start()`, which runs on the owner's thread: without `SO_REUSEPORT` a shared acceptor
builds a connection on its own thread for another worker and posts `start()` to it) and when a shed
connection wakes (`wait_readable`), and takes it back where the shed
read completes aborted (`on_read`, beside the receive buffer), never in `shed()` itself: bytes may arrive
before the cancel lands, and that read is then served as usual with the stream still held. The stream's
`conn` (the connection's own facts: addresses, TLS, the certificate's names, the control socket's
credentials, the login memo) is not reset between requests; the connection keeps a copy, written back at
the take and into the stream at the lend. `close()` and the idle timer run on a shed connection and must
not reach for a stream it does not hold. A request never waits for one and no request does more work: the
lend is per wake-up, not per request. The destructor gives a Stream back only on the owner's thread (the
last reference may be the acceptor's, or the main thread's at shutdown); anywhere else it is freed.
Expected: 13.8 KB to about 6.6 KB per idle plain connection
(`profile.sh`'s idle column), the same 7.2 KB off an idle TLS one; how much of a freed stream the kernel
gets back depends on the heap (the worker's `malloc_trim` returns whole free pages only), so the column is
what decides, and a stream may be allocated page-aligned if it is not.

**Step 5: allocations per proxied request.** After steps 2 to 4, and only with their numbers: which of the
remaining allocations a worker can keep from one exchange to the next (the exchange object, the request to
the origin, the body), as nginx keeps a pool per request. A design note of its own if it is more than
keeping a buffer's capacity.

**Not built here: the default of `max_idle`.** 64 idle connections to an origin cost the HTTP/3 rows
17 % (54,000 connections opened in a six-second row against 300 with 256:
`bench/results/laravel-compiled-20261203-024418.md`). Making the default follow `max_connections` changes
a default, which is the owner's to decide.

## 6. Measured

Single profiles differ between sessions on this machine (the same alpha.152 binary measured 6.70 and
7.67 us a request on the row in two sessions an hour apart): instructions and system calls per request
are what a profile settles; CPU time is the A/B's to settle, three alternating rounds.

**Step 1, measured and withdrawn** (`profile-laravel-20261203-113905.md`: alpha.152's build, step 1, nginx): system calls per
request 6.12 to 4.13 (`recvfrom` 3.87 to 1.99; nginx 5.11), instructions 55,400 to 52,400, CPU 6.70 to
5.80 us (nginx 6.88), 142,000 to 171,000 requests a second (nginx 141,000). The A/B against alpha.152
(`ab-20261203-114304.md`, three rounds) improved every row: the 1 KB file 0.895 plain and 0.898 over TLS,
the 100 KB file 0.932 and 0.987, the 10 MB stream 0.997 and 0.986, proxied JSON 0.886, the proxied 100 KB
body 0.974, a 20 ms origin at 256 connections 0.857, HTTP/2 0.924 and 0.957 (h2c, one and ten streams),
0.932 and 0.972 (TLS). The static rows gained too: after an answer the next request's read waited for
epoll instead of trying first. Then the integration suite stopped in `tests/proxy-streaming.sh`, every
answer delimited by its origin's close waiting out curl's 20 s; a run of those answers alone, 24 a binary
three times over: alpha.152 hung none, step 1 eight, four and eight, steps 1 and 2 five, five and six.
The switch was taken out and the gain with it.

**Step 2.** On top of step 1, before it was withdrawn (`profile-laravel-20261203-115120.md`, against step
1's build): instructions per request 52,700 to 47,500, heap allocations 8.75 to 7.80, system calls
unchanged; the A/B against step 1's tree (`ab-20261203-115509.md`, the base the commit object `67845665`,
on no branch): proxied JSON 0.972, the proxied 100 KB body 0.985, a 20 ms origin 0.980, the static rows
0.988 to 1.001. HTTP/2 with ten streams read 1.038 (h2c) and 1.029 (TLS), and 1.057 and 1.017 again in six
rounds of those rows alone (`ab-20261203-120204.md`), though step 2 changes no HTTP/2 code. Callgrind
counts the h2c row's work the same, 4,621 and 4,622 instructions a request; perf counts L1
instruction-cache misses 35.6 and 39.2 a request: where the hot code lies after the upstream files changed
size, not what it does (CLAUDE.md's "cold helpers" rule, the same effect). Checked again after the last
step, whose changes move the code once more. The fuzzers of the two parsers ran five minutes each on every
core after the change, 1.50 billion inputs for `fuzz_http_head` and 1.15 billion for `fuzz_fcgi`, clean.
Without step 1, against alpha.152 (`profile-laravel-20261203-130034.md`, `ab-20261203-130348.md`):
instructions per request 55,400 to 50,100 (nginx 48,900), heap allocations 8.80 to 7.84, system calls
unchanged at 6.0. That profile's CPU reading went the other way (6.75 to 7.67 us, one run 6.16) with L1
instruction-cache misses 724 to 810; the A/B, three alternated rounds, settles it: proxied JSON 0.975,
the 100 KB body 0.990, a 20 ms origin 0.985, every other row 0.977 to 1.019, the h2c ten-stream row
0.979.

**Step 4** (`profile-laravel-20261203-125719.md`: step 2's build, step 4, nginx): an idle connection 13.8
KB to 6.7 (nginx 0.2), 2,000 kept connections that each made one request, read 3 s after the last;
instructions per request 50,200 and 50,300, allocations 7.84 and 7.77, system calls 6.0 both. The freed
streams came back to the kernel whole enough that no page-aligned allocation was needed. The A/B against
step 2's tree (`ab-20261203-124605.md`, the base the commit object `0c7a0e09`): every row 0.967 to 1.019
but the 20 ms origin at 256 connections, 1.050; six rounds of the proxied rows alone
(`ab-20261203-125303.md`) read it 1.009, and JSON 0.990, the 100 KB body 1.008: that row moves 5 % between
rounds of one binary. `tests/integration.sh` holds a TLS connection idle past the shed to answering 421 for
a name its certificate does not cover, the fact most worth losing least. The reload suite's
shared-acceptor rows found the first version wrong: it took the Stream in the constructor, which a shared
acceptor runs on its own thread, from the target worker's list, while that worker's thread used the list
too; the server aborted at SIGTERM and a run of one connection per request had 8,815 write errors. The
Stream is now taken in `start()` and given back in the destructor only on the owner's thread; the reload
suite passes, and ThreadSanitizer (`scripts/tsan-check.sh`: the unit tests, the integration and reload
suites) reports nothing. The final version's A/B against step 2's tree (`ab-20261203-133857.md`): every
row 0.976 to 1.012.

## 7. What is left, for a later look

Where agensio stands after steps 2 and 4, on the profile's row (`profile-laravel-20261203-125719.md`,
per proxied request): 50,300 instructions against nginx's 48,900, 6.0 system calls against 5.1, 7.8 heap
allocations against 4.9, and 6.7 KB an idle connection against 0.2. Over TLS, HTTP/2 and HTTP/3 agensio
is level or ahead. What could close the rest, the largest first; none is started, and each is built only
with its own design and measurement as above.

1. **The two reads that find nothing (the owner's decision).** Step 1's gain, about 10 % of the CPU on
   most rows of the A/B, is there to take once a worker's loop sees a peer's end that comes with its last
   bytes. Three ways, none of them agensio's code alone:
   - report it to Asio (a public issue on `chriskohlhoff/asio`): `reset_edge_on_partial_read` loses a
     FIN that arrives in the same edge as the last bytes, since the reactor registers no `EPOLLRDHUP`.
     `docs/design-asio-reset-edge.md` holds the text to send, a standalone reproduction and a patch
     tested against agensio's suites. Publishing is the owner's step;
   - patch the vendored or packaged Asio to register `EPOLLRDHUP` and treat it as a pending end, as nginx
     does (`ngx_unix_recv`, `pending_eof`). Against the rule that Asio is used as it is published, and a
     patch every package build would carry;
   - turn the switch on only for sockets whose end agensio never waits for. There are none worth it:
     every proxied answer can be delimited by its close, every client may half-close.
2. **Step 5, allocations: 7.8 a proxied request against 4.9.** Seen in the stacks (section 2): the
   exchange object and its callbacks in `ProxyHandler::start` (about three), the request to the origin
   (`encode_head`), the answer's body (`store_body`), one in `dispatch`. A worker can keep the exchange's
   object and the request's buffer from one exchange to the next, as nginx keeps a pool per request. A
   design note first, if it is more than keeping a buffer's capacity. Expected: a few hundred instructions
   a request and less heap churn under load; how much CPU, only the A/B can say.
3. **Step 3, the clock: about eight reads a proxied request** (`__vdso_clock_gettime`, 1.9 % of the
   cycles; nginx 0.2 %). The worker keeps the time of the event it handles and the exchange's deadlines,
   the pool's grant and release and the connection's stamp read it. At most about 1 %; built only if a
   profile on a branch moves by more than its noise.
4. **The forwarded head built by `std::string` appends** (`build_head`, `append` 1.3 % of the cycles).
   The fixed part of a location's forwarded head (its fields, its `X-Forwarded-*` names) could be prebuilt
   per location, as the FastCGI handler prebuilds its parameters. Below step 3 in what it is worth.
5. **What an idle connection still holds: 6.7 KB against nginx's 0.2.** Not counted yet: the connection
   object (about 1.3 KB with its `Stream` gone), Asio's state for the socket, the `shared_ptr`'s block,
   the idle timer, and the heap's own overhead. A count (massif on 2,000 idle connections, as section 2
   counted the Stream) says which of them a connection could give back at the shed.
6. **The default of `max_idle` (the owner's decision): 64 kept connections to an origin.** An HTTP/3
   burst larger than 64 closes and reopens origin connections: 54,000 opened in a six-second row against
   300 with 256, 17 % of the row's requests a second
   (`bench/results/laravel-compiled-20261203-024418.md`). Either a larger default, or a default that
   follows the location's `max_connections`. A default changes for every site, so it is the owner's to
   decide.
