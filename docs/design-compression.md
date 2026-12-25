# Design: response compression (phase E2, the on-the-fly part)

Status: proposed 2026-10-30; its seven decisions taken by the owner the same day (section 12). Built so far (section 11): step 1, the keys and the chooser (2026-10-30); step 2, the copies of cached files made once, with libzstd and libbrotli as optional dependencies (2026-10-30: a site without the key flat on every row, the 100 KB CSS served from its brotli copy at 0.42 of the identity row's CPU, `ab-20261030-011627.md`); step 3, buffered PHP, proxied and CGI answers up to 64 KB
compressed whole with gzip (2026-10-30, `ab-20261030-032443.md`: every row that compresses nothing
within noise, the upstream's 32 KB page 8.75 to 368 µs per request: gzip 5 on 33 KB of 3:1 prose costs
0.36 ms of the worker, which is why zstd 3 is the default once step 4 brings it); step 4, zstd and brotli
per request with the fixed windows and the padding of `signed_in = "on"` (2026-10-30,
`ab-20261030-084359.md`: the same page for a browser 365 to 62 µs with zstd 3, 245 µs for a client
taking brotli alone, gzip unchanged, every other row flat); the per-request defaults re-measured on
real pages the same day (`compression-levels-20261030.md`, decision 8: the whole-answer limit 256 KB,
brotli 3; `ab-20261030-150021.md`: the page for brotli alone 299 to 115 µs, the rest flat); step 5, the
guard on agensio's own credentials and every answer padded (2026-10-31, decision 9); the key in both
files (2026-10-31, decision 10: the main file's table as every site's defaults, a site's own over it,
the names `enabled`, `exclude_paths`, `compress_signed_in`, `compress_event_streams`, `offload` and
`extra_types`, every field at a reload, the copies of cached files following a site's codings; the
names of the steps below are those of their day). Built on the research of
2026-10-26, `reports/Web server response compression.md`, and its notes under
`research_notes/Web server response compression/` (nine servers, the CDNs, the RFCs, BREACH, the
cost of each encoder measured on this box, what applications do, what administrators ask).
Decided with the owner on 2026-10-30, ahead of the note: compression is **off by default** (no CPU
spent unless a site asks); signed-in visitors' pages are not compressed unless the user decides so;
libzstd and libbrotli join zlib as optional dependencies; agensio makes compressed copies of static
files itself, in memory only, counted in the cache's budget.

## 1. Goals

- Compress what a site serves, whatever produced it: cached static files, FastCGI (PHP), proxied
  and CGI answers (agensio's own error pages, a few hundred bytes built once at start, are not:
  section 6). One switch per site, `response_compression = true`,
  or one for the host in the main file's `[response_compression]` (section 3),
  with defaults that are right for a WordPress, Laravel, Drupal, Rails or Node site without a
  second key.
- The three codings browsers accept in 2026, gzip, brotli and zstd, built into the binary; no
  module to rebuild (the most-reacted complaint about nginx).
- Correct where the other servers are not, by the RFCs: `Vary` on every answer that could have
  been compressed, a validator per representation that still gives 304s, nothing compressed
  twice, `no-transform` honoured for applications, a 206 never compressed, HEAD with the GET's
  fields, streams never held back.
- Against BREACH, what a server can do (section 7): every answer compressed per request padded
  with a random length, as Thruster and Django do by default, and no compression of an answer
  behind agensio's own password, its address rules or a browser-replayed `Authorization` unless
  the user decided it. An application's own login is its own to protect, by masking its tokens,
  as every server leaves it.
- No cost when off: a site without the key pays nothing on the request path (the A/B gate). On,
  the cost is the encoder's and nothing else: no allocation per request beyond the encoder's
  context, no lock, no thread hop for buffered answers.
- The agent sees every decision: `path_check` says which coding a path gets and why not
  otherwise; health names an application that compresses itself; status counts bytes saved.

## 2. What the other servers do, and what administrators ask

The notes hold the detail. What decides this design:

- Every server skips a body that already has a `Content-Encoding`, HEAD, 204 and 304, binary
  types and tiny bodies. They split on the four things the RFCs settle: the ETag of a compressed
  answer (Apache's `-gzip` suffix blocked 304s from 2.4.0 to 2.4.58; nginx weakens; Caddy suffixes
  and translates `If-None-Match` back), `Vary` on the uncompressed answer (nginx sends none by
  default), `no-transform` (nginx, Apache, h2o and Traefik ignore it), and streaming (Traefik fixed
  server-sent events twice; Caddy once).
- The complaints, ranked by votes and views: "compression is on but this type is not
  compressed" (nginx's `text/html`-only default, the `application/json;charset=utf-8` trap,
  fonts and SVG), "how do I check it works" (201 votes), decoding errors from double compression
  (PHP's `zlib.output_compression` plus a plugin plus the server; 211k views), `Vary` (171k
  views), brotli needing a rebuild on nginx, the ETag and 304 trap, SSE broken by buffering, and
  BREACH scanners against Lighthouse's "enable text compression".
- Caddy's `encode` is what administrators point to: one line, zstd and gzip, a broad type list
  matched with parameters ignored, a 512-byte minimum, SSE streamed at once.
- The cost, measured on this box (one core, 14 real HTML/JSON/CSS/JS files of 2 to 605 KB):

  | encoder | size against gzip 6 | speed | memory per stream at its default window |
  |---|---|---|---|
  | zlib gzip 6 | baseline | 90 MB/s | 268 KB |
  | zlib gzip 5 | +1.4 % | 123 MB/s | 268 KB |
  | zstd 3 | +2.3 % | 728 MB/s | 3.7 MB streamed (2.1 MB at window 2^19) |
  | brotli 4 | −1.3 % | 173 MB/s | 9.3 MB (1.4 MB at window 2^18) |
  | brotli 11 | −19 % | 1.5 MB/s | 44 MB |

  So zstd 3 costs an eighth of gzip 6 for 2 % more bytes, brotli 4 matches gzip 6 at twice its
  speed, and brotli 11 belongs only to files compressed once. Memory, not CPU, is what bites with
  many concurrent streams: brotli's default window would cost 10 GB for a thousand streams, so
  the windows are capped (under 1 % of output lost).
- Browsers: brotli 97 %, zstd 83 % (Chrome 123+, Firefox 126+, Safari 26.3+ only; Samsung
  Internet none); both only over HTTPS in Chrome and Firefox. Cloudflare asks origins for `br,
  gzip` and passes the origin's brotli to visitors; CloudFront compresses only bodies with a
  `Content-Length`.
- BREACH needs three things together: a secret in the body, attacker-reflected input beside it,
  and requests the victim's browser sends with its own credentials. Static files and anonymous
  pages are safe. Laravel's `@csrf` token is not masked (Django's and Rails' are), so a
  compressed, signed-in Laravel page that reflects input meets all three conditions.
- Applications: PHP's `zlib.output_compression` (off by default) compresses every type and
  status, 304s and images included, ignores `q=0`, compresses twice and holds back SSE; Next.js,
  Ghost, Grafana 13 and W3 Total Cache compress their own output; WP Super Cache and W3TC send
  `Content-Encoding: gzip` from PHP on cached pages behind a server that ignores `.htaccess`.

## 3. Configuration

One name in two places (decision 10, 2026-10-31). The main file's `[response_compression]` holds
every site's defaults and the encoders' tuning; a site's own `response_compression` overrides the
fields it names, and what it leaves out comes from the main file. Merged when the site loads, so
the request path reads one struct per site, and every field applies at a reload. Off unless
`enabled` says otherwise, in the main file or on the site.

```toml
# agensio.toml: the main file. Every value below is the default.
[response_compression]
enabled = false                          # every site's switch until a site says otherwise
compress_signed_in = false               # the BREACH guard (section 7)
compress_event_streams = false           # text/event-stream, flushed per event (step 6)
offload = false                          # Accept-Encoding kept from the application (step 6)
codings = ["zstd", "br", "gzip"]         # offered; the order decides when the browser accepts several equally
levels = { zstd = 3, br = 3, gzip = 5 }  # for answers compressed per request (zstd 1-9, br 1-6, gzip 1-9)
min_size = "1KB"                         # smaller answers go uncompressed
extra_types = []                         # media types beyond the built-in list
```

```toml
# sites.d/shop.example.toml: only what differs for this site
[[site]]
server_name = ["shop.example"]
app = "wordpress"

[site.response_compression]
enabled = true
exclude_paths = ["/my-account/", "/checkout/"]
```

| field | where | meaning |
|---|---|---|
| `enabled` | both | the switch; `true` covers static files and PHP, proxied and CGI answers; a site's `response_compression = true` or `false` sets it alone |
| `exclude_paths` | site | where the site never compresses, whoever asks: account and checkout pages, an odd client's API; up to 32 prefixes, judged as `refuse` judges a path (decision 15) |
| `compress_signed_in` | both | whether an answer behind agensio's own `[[site.auth]]` password, an `[[site.access]]` admission or a browser-replayed `Authorization` is compressed (section 7); an application's own login is invisible, its pages are compressed and padded |
| `compress_event_streams` | both | `text/event-stream` answers compressed, flushed per event; accepted, acting from step 6 |
| `offload` | both | stops the browser's `Accept-Encoding` reaching the application, so agensio compresses and the guard applies; accepted, acting from step 6 (before it, an application's large answers would lose the compression it gave them) |
| `codings` | both | the codings offered and their order; a site's list replaces the main file's (a site behind a CDN puts `br` first); the copies of cached files follow it, and a written list decides the `.br` and `.gz` files beside them (the default list is trimmed to the build, which says nothing about a file on disk) |
| `levels` | both | the levels of answers compressed per request; a site names the ones it changes |
| `min_size` | both | smaller answers, files and applications' alike, are not compressed |
| `extra_types` | both | media types beyond the built-in list, files and applications' alike; a site's are added to the main file's |

The names say what they hold: `enabled` is a state, the way every other on/off key of agensio is a
boolean (`sendfile`, `precompressed`, `hidden_files`); `mode` stays the word for a choice of how
(`http.mode`, an access rule's `mode`); each boolean's `true` means one thing (`compress_signed_in
= true` compresses those answers, where `signed_in = true` could have read as the guard on);
`offload` is HAProxy's word for the same switch, and a site file already uses `upstream` for the
application's address. In a site file the table is `[site.response_compression]` below its
`[[site]]` or `response_compression = { ... }` inside it; a bare `[response_compression]` there is
refused with that hint, since it would be the main file's. `agensio -t --explain` prints the main
file's table and each site's values with the fields that are its own.

Why every field applies at a reload: a site keeps its merged copy, built at load and read at
routing, and the cache keys its entries by the site's locations, whose ids a reload replaces
unless the location serves the same files the same way (`carry_cache_scopes`, 2026-11-02:
`enabled`, `min_size`, `extra_types` and the codings are among the facts compared, so a site whose
compression changed starts its cache over and its copies are made again on the copy maker's
thread, while one whose compression did not change keeps its copies across the reload). So an
entry and its copies never outlive the values they were made under. A site held back at a reload
keeps its last good version whole, compression included, matching its entries. The copy maker
runs from the start whatever the sites say, so a site that turns compression on at a reload gets
its copies.

What is deliberately not a setting:

- **Windows.** zstd 2^19, brotli 2^18, gzip 2^15, fixed: the measured memory per stream against
  under 1 % of output. A setting here is a way to run out of memory.
- **Static levels.** brotli 11 and gzip 9 for the copies made once (section 5): paid once, the
  smallest output is right; no administrator asked for less.
- **The streaming budget.** 64 compressed streams in flight per worker; beyond it, uncompressed
  with `Vary` kept. Status reports when it was reached.
- **A coding the build lacks** is refused by `agensio -t`, naming the package
  (`libzstd1`, `libbrotli1`); `server_status` lists the codings the binary has.
- **Levels and windows are set explicitly in the code,** never left to a library's default, so a
  library upgrade never changes what agensio sends (Traefik's 2026 regression).

Every key gets its reference row, its cookbook recipe (`docs/examples/`, with the `curl` check of
section 10) and its MCP text, per the working agreement.

## 4. What is compressed

| decision | rule | why |
|---|---|---|
| types | a `compressible` column in the built-in MIME table, matched on the media type without parameters (so `application/json;charset=utf-8` matches `application/json`); `extra_types` extends it, for cached files and applications' answers alike; no `Content-Type` is never compressed | the top complaint; the nginx `;charset` trap; HAProxy and ASP.NET skip untyped answers |
| built-in list | `text/*` but `text/event-stream`; JavaScript (every spelling); JSON and `+json`; XML and `+xml`; XHTML; SVG; ICO; wasm; TTF, OTF, EOT; web manifests | Caddy's and Cloudflare's lists |
| never | images but SVG and ICO, audio, video, archives, WOFF and WOFF2 (already compressed), `application/octet-stream` | compressing them costs CPU for nothing or more bytes |
| minimum size | 1,024 bytes of uncompressed body; exact for a buffered answer, judged after the first read for a streamed one, so a streamed 100-byte JSON is not compressed (nginx's `gzip_min_length` reads only `Content-Length`) | Traefik, Express, Fastify; Lighthouse ignores answers under about 1.4 KB |
| statuses | every status that carries content, but 206 (a slice of the identity bytes); 1xx, 204 and 304 carry no coding; HEAD gets the GET's fields without a body | RFC 9110 12.1; Caddy |
| HTTP/1.0 | only when the coded length is known before the head (a buffered answer), since HTTP/1.0 has no chunked framing; else identity | nginx and IIS skip HTTP/1.0 |
| no `Accept-Encoding` | identity | every server; RFC 9110 allows more, curl users expect this |
| never | 101 tunnels, CONNECT, WebSocket handshakes, `Content-Range` answers, anything already encoded, the control socket | all servers |

Negotiation reuses `choose_encoding` (`handlers/encoding.hpp`), extended with zstd: q-values,
`identity;q=0`, `*`, the highest q wins, and at equal q the order of `codings`. `identity;q=0`
with nothing else acceptable sends identity (no server answers 406; RFC 9110 12.5.3 allows it).

## 5. Static files: copies made once, in memory

Today a cached file is served compressed only when its build left `name.br` or `name.gz` beside it
(Drupal, Rails and Vite do; WordPress and plain sites do not). With compression enabled, a file that
has no twin on disk gets its copies made by agensio:

- **Where:** in memory only, hanging off the file's `CacheEntry` exactly as a disk twin does
  (`br` and `gzip` pointers, own prebuilt block, own ETag), served by the same code. Nothing is
  written to the site's directory, so Nextcloud's integrity check and WordPress's checksums never
  see them, and a site's `.htaccess` or build is never touched.
- **When:** at cache fill, on a background thread of the server (one, low priority, a bounded
  queue of entries), never on a worker: brotli 11 takes 60 ms per 100 KB. Until the copy is made
  the file is served as today; the worker finds the copy on its next hit through the entry's
  published bits (`CacheEntry::variants`): the maker's thread writes the copy's pointer once, under
  the cache's lock, and then publishes its bit with a release store, and a hit loads the bits with
  an acquire, one byte, and reads a pointer only when its bit is set. (Until 0.1.0-alpha.152 the
  maker stored the pointer itself with `std::atomic_store` and the hit path read the `shared_ptr`
  plainly, which is a data race on its two words: an answer could take the pointer without its
  reference and send the copy's bytes holding nothing. The memory-safety review of 2026-11-19,
  M13; the unit test `test_copies_under_hits` under ThreadSanitizer.) So the
  first answers for a file after a start, or after a reload that changed how its location serves
  (its root, index, try_files, symlinks, content types or compression: `carry_cache_scopes`,
  `docs/configuration.md` 12b), go out uncompressed: the alpha.119 report measured Lighthouse
  right after a `site_update` on another site of the host and saw every CSS and JS raw once, and
  asked for per-request compression meanwhile. Declined 2026-11-02: it would put an encoder on a
  worker for every request of a burst until the copy lands, the cost the design keeps off the
  request path; the administrator's page says what happens. Built instead the same day: the cache
  survives a reload for a location whose serving facts did not change (every location got a new id
  before, so every entry was lost), which keeps the whole cache warm, copies included, and is
  worth more than the copies alone; the report's case, a `site_update` on another site, now keeps
  every other site's copies.
- **Which files:** memory entries only (files up to `cache.max_file_size`), of a compressible
  type, at least `min_size`, at most 8 MB; descriptor entries and larger files are served as
  today.
- **Levels:** brotli 11 and gzip 9, the smallest output, since the CPU is paid once. A zstd copy
  is not made: every browser that takes zstd also takes brotli over HTTPS, and brotli 11 is 12 %
  smaller than zstd 19.
- **Budget:** the copies count against `cache.max_size` with their file, as the disk twins do
  (`bytes_of` in `cache.hpp`), so the administrator's ceiling stays the ceiling; a file with both
  copies takes about 1.3 to 1.6 times its own space. Eviction evicts file and copies together; a
  copy never outlives its file. Revalidation drops the copies with the entry when the file
  changed. `server_status` reports the bytes the copies hold.
- **Validators:** each copy gets its own strong ETag, `"hex(mtime)-hex(size)-br"` from the file's
  tag and the coding, as a disk twin has one of its own; the bytes are fixed for the entry's
  lifetime, so a strong tag is honest, and ranges, HEAD and 304 work through the twin code
  unchanged. A level or library change shows up as a new entry at the next start.
- **A disk twin wins:** a file with a twin on disk keeps it and gets no copy (the build's bytes
  are the site's choice).
- **A file still being written** (`file_settled`) gets no copy until it settles.

## 6. Dynamic answers: compressed on the worker, in pieces

FastCGI, proxied and CGI answers are compressed where the answer is built, in
`apply_upstream_result`, by a `Compressor` the worker owns. agensio's own error pages are not (the
first draft of this note planned it, and configuration.md 20 said it until the test VPS's check of
alpha.118): each is a canned body of 150 to 230 bytes (`error_page` in `response.hpp`, no key
replaces it), under any useful `min_size`, and a coding would add work to the error path for a few
bytes. An application's error page is one of its answers and is compressed like the others.

- **The decision** runs once per answer, after the field loop has decided the head (it already
  reads every field): eligible type, size, status, no `Content-Encoding` in the answer, no
  `no-transform` in the request's or the answer's `Cache-Control`, the path not under `exclude_paths`, the
  visitor not signed in (section 7), the budget not exhausted. The coding is the request's
  `choose_encoding` result, computed once at routing when the site has compression enabled and kept on
  the `Stream` (a site without the key never computes it: the one test on the request path).
- **A buffered answer up to 256 KB** (HTML and JSON; a CMS home page is 70 to 82 KB) is
  compressed whole into the worker's reused output buffer, by a context the worker reuses (zlib
  and zstd reset; brotli allocates its encoder per answer, six blocks of 7 KB to 540 KB, inside
  the measured times), and goes out with an exact `Content-Length`. Those blocks are why the
  server sets glibc's heap thresholds at start (`tune_heap`, server.cpp: blocks under 2 MB from
  the heap, the heap's top kept below 8 MB of free space): with the defaults, a block at the
  dynamic mmap threshold is mapped from the kernel and unmapped on every answer, 84 page faults
  and 36 µs per brotli answer, depending on the process's heap history (the A/B of 2026-10-31 saw
  one side pay and the other not; `bench/results/brotli-faults-20261031.md`). The idle trim of
  the worker (`malloc_trim(0)` after sheds and closes) still returns everything. The limit bounds the time one answer holds the worker: at
  256 KB about 0.35 ms with zstd 3, 1.4 ms with brotli 4, 2.1 ms with gzip 5
  (`bench/results/compression-levels-20261030.md`; 64 KB until that measurement, which left
  the CMS pages out). Cost on the WordPress home page (70 KB): 54 µs with zstd 3, 191 µs with
  brotli 3, 399 µs with gzip 5.
- **A larger buffered answer, a spilled body or a stream** (step 6, 0.1.0-alpha.137) is compressed
  as the writer pulls it: `CompressedBody` (`handlers/compressed_body.*`) wraps the source as a
  `StreamBody`, so HTTP/1.1 frames it chunked and HTTP/2 in DATA frames with their backpressure,
  and a slow client holds one piece and one encoder, never a whole compressed body. The encoder
  writes straight into the writer's buffer; a source not already in memory is read into the
  encoder's pooled input buffer (64 KB, 16 KB for an event stream), and one read takes about one
  piece of input whatever the ratio: no thread hop and no pool of threads. The writers chain a
  body's reads inline while the socket takes them, and a socket buffer holds a whole compressed
  answer, so once 256 KB of input was compressed since the last time a read answers through the
  worker's loop (`asio::post`): one answer holds the worker at most as long as one compressed whole
  may (0.35 to 0.7 ms with zstd 3, about 2 ms with gzip 5), where a 5 MB export with gzip would have
  held it 50 ms. Measured on the benchmark upstream's 512 KB page (2026-11-07, one worker): 1.40 ms
  of CPU per answer alone, 1.67 ms when eight interleave (their encoders push each other's tables
  out of the cache; 1.41 ms without the yield), and at 64 such answers at once most pass the budget
  and go as they came (53 ms average latency, against 90 to 97 ms compressing them one after
  another). Yielding after every piece cost the same 14 to 18 %: the cost is interleaving itself.
  HTTP/1.0 (no chunked framing) gets these answers as they came, with `Vary`
  (`Reason::no_streaming`); a buffered answer up to 256 KB is compressed whole for it as for
  anyone. HTTP/3 did too until it carried streamed bodies (0.1.0-alpha.142, `docs/design-http3.md`
  7.3), and takes them in pieces since.
- **Flushes: one rule** (decision 12). While the upstream has bytes ready, pieces are compressed
  without a flush; when it has none (`StreamBody::ready`, what the upstream source would answer at
  once: held bytes, spilled bytes or its end), what was compressed is flushed (`ZSTD_e_flush`,
  `BROTLI_OPERATION_FLUSH`, `Z_SYNC_FLUSH`) before the read waits. An application's `flush()`, the
  end of an event, a slow query: each is a pause, so what the application sent reaches the client.
  The first draft also flushed at every FastCGI record and every upstream chunk; PHP fills 8 KB
  records whether it flushed or not, so that cost ratio for nothing. brotli 1 loses 7 to 42 % when
  flushed per 16 KB (its one-pass mode); from quality 2 up a flush costs 0 to 4 %, as it does gzip
  5 and zstd 3 (`bench/results/compression-levels-20261030.md`), so the dynamic default is 3.
- **Streams:** `text/event-stream` is not compressed unless `compress_event_streams = true`
  (decision 13), and then like any answer: `no-transform`, `exclude_paths` and the guard hold for it
  (before step 6 the decision returned for an event stream before those rules). Each event is
  flushed by the rule above. Its encoder is sized for a stream held open (`StreamEncoder::Kind::events`:
  zstd 2^15 with 2^14 tables, brotli 2^16, gzip 2^13 with memLevel 6). A stream is measured against
  `min_size` by the length it declares, else compressed (decision 14, nginx's `gzip_min_length`):
  waiting for the first piece to measure it would hold the head back. Separately and regardless of
  compression, agensio should start honouring `X-Accel-Buffering: no`, `Incremental: ?1` and
  `text/event-stream` by switching a buffered FastCGI or proxy exchange to streaming when the head
  arrives: Laravel's `eventStream`, Symfony's `EventStreamResponse` and Next.js send them, and the
  cookbook asks for `buffering = false` per location today. That is its own step (section 11).
- **Already compressed:** an answer with a `Content-Encoding` other than `identity` passes through
  untouched, with `Vary: Accept-Encoding` merged in (PHP's zlib layer leaves it off the identity
  variant). `Content-Encoding: identity` is the application's opt-out (nginx's convention): the
  field is dropped and the body left alone.
- **`offload = true`** removes `Accept-Encoding` from the forwarded request, so an
  application that compresses (Next.js, Ghost, Grafana 13, PHP's zlib layer) sends identity and
  agensio compresses with its guard. HAProxy warns that offload moves CPU to the proxy; here it is
  the one way the signed-in guard can protect a PHP site with `zlib.output_compression` on, and
  the way a gzip-only application's visitors get zstd or brotli. Health recommends it by name
  (section 9).
- **Budget** (decision 11): 32 MB of encoder memory per worker. An answer is admitted on its
  encoder's estimate (`stream_charge`: a table per coding, kind and level, the peaks Debian 13's
  libraries reported over a stream plus about 6 %), and once the library allocated the budget counts
  what it holds (`StreamEncoder::run`: `ZSTD_sizeof_CCtx`, brotli's blocks through its allocator,
  zlib's formula): the .deb links the host's library, and Ubuntu 22.04's libzstd 1.4.8 holds 5.6 MB at
  level 6 where 1.5.7 holds 3.9 (the release run of 0.1.0-alpha.137 failed on a test that held the
  table to one library's numbers; `test_stream_encoder` now holds the count to what the library
  reports, at every level the keys allow); past it the answer goes out as it came, `Vary` kept, never refused, and status counts it
  (`compression.streams_over_budget`, beside `streams_active` and `streams_started`). The level
  decides the charge more than the coding: zstd 3 holds 2.1 MB for an answer, zstd 9 11.6 MB (its
  search tables grow whatever the window), brotli 3 1.3 MB, brotli 6 3.8 MB, gzip 326 KB at any
  level; an event stream 386 KB with zstd 3, 872 KB with brotli 3, 86 KB with gzip. At the
  defaults a worker carries about fifteen large answers at once, or eighty event streams. The first
  draft counted streams (64) and put a worker at 130 MB; a byte budget follows the levels the
  administrator chose. Encoders are pooled per worker (four kept, matched by coding, kind and level,
  since zstd keeps the workspace its level grew) and freed after an idle second with the worker's
  heap trim; brotli has no reset and is made per answer, its blocks under glibc's mmap threshold.
- **Request bodies:** unchanged, nothing decoded; `Content-Encoding` on a request passes to the
  application, `max_body_size` applies to the bytes as sent. If decoding is ever wanted, Apache's
  limits (decoded size, a 200:1 ratio checked per slice, one layer) and a fuzz target come with
  it; the 2026 Envoy CVE on zstd slices is the reason.

## 7. The signed-in guard (BREACH), and the padding of every answer

The attack needs the victim's own credentials on the request: something the browser attaches on
its own to a request another site's page made it send. A server sees three such credentials with
certainty, and agensio counts a visitor **signed in** when the request carries any of:

- a path under agensio's own `[[site.auth]]` password: verified, or let in by `skip_for` (the
  answer is one a password protects either way; `AuthState::protected_path`);
- admission by an address rule of `[[site.access]]` that refuses others (`Stream::access_admitted`,
  set by `Dispatcher::admit` on any hop; not `any`, not `mode = "report"`, which refuse nobody): the
  answer is one the client's network position unlocks, and an attacker outside the office can make a
  browser inside it fetch the page;
- `Authorization` with a scheme browsers replay on their own (Basic, Digest, Negotiate, NTLM;
  `compress_answer::browser_credential`); a Bearer token is not counted, since no browser attaches
  a script's token to a forged request, so a JSON API authenticated that way is compressed.

With `compress_signed_in = false`, the default, such an answer is not compressed (`path_check` reason
`signed_in`). The test costs one scan of the request's `Authorization` field and two flags the
dispatcher already set, run only when the answer is otherwise eligible. `Vary` is not added to such
an answer: no `Accept-Encoding` would compress it, and the password guard already marks it
`Cache-Control: private`. `compress_signed_in = true` compresses those answers too, for a site whose
protected pages reflect no input. No confirmation dialog: the whole site is compressed for every
visitor, as every server does, and the key narrows one corner of it.

**What the guard does not count, and why** (decided 2026-10-31, decision 9). An application's own
login. The first design counted the presets' session cookies (`wordpress_logged_in_*`,
`laravel_session`, `SESS*`, ...) plus a `session_cookies` list. Checking the table against the beds
broke it: Laravel gives every anonymous visitor `laravel-session` and `XSRF-TOKEN` on the first
page, Rails and Symfony start guest sessions too, so a cookie-name guard switched compression off
for every returning visitor of those sites, silently, while PageSpeed complained about it; a table
too narrow was a promise agensio could not keep, and every application version could rename a
cookie. No other server has such a guard: nginx, Apache, lighttpd, Caddy, h2o, LiteSpeed, IIS,
HAProxy, Envoy, Traefik and the CDNs compress for everyone (nginx and Apache put one sentence of
warning in their documentation), and the one precedent, Thruster's `GZIP_COMPRESSION_DISABLE_ON_AUTH`,
counts any cookie and is off by default. The frameworks took the problem on their own side: Django
and Rails mask their CSRF tokens per response, so a compressed page leaks nothing useful; Laravel
does not (section 2), and WordPress's nonces were not examined. `SameSite=Lax` cookies, the
browsers' default since 2020 and set by Laravel, Django and Rails, keep the session off most of the
cross-site requests the attack forges. So agensio compresses an application's pages for every
visitor and does two things no mainstream server does by default:

- **Every answer compressed per request is padded** with a length drawn per answer, 0 to 32 bytes
  (a draw of 0 leaves the field out), where the coding's decoders skip it (gzip's FEXTRA field,
  RFC 1952 2.3.1.1; a zstd skippable frame, RFC 8878 3.1.2; a brotli metadata meta-block, RFC 7932
  9.2, never one byte long, since libbrotli before 1.1.0 writes that block without its length: brotli
  sends a draw of 1 as 2, `docs/third-party-bugs.md`): the Heal the Breach mitigation, as Rails' Thruster (32 bytes) and Django's GZipMiddleware
  (100) apply it by default. What protects is the spread of the random part, not the bytes on the
  wire: an attacker averaging the length pays with the square of it, so 32 costs him 1.7 times the
  samples of 24 and hundreds of times those of no padding, for four more bytes on average per
  answer (the coding's framing, 6 bytes for gzip, 8 for zstd, up to 4 for brotli, is constant and
  buys nothing). Not Django's 100: on every answer, fifty bytes on average would be up to 15 % of
  the smallest ones. Honestly a raise of the attack's cost, not its removal; the literature
  disagrees on how much (the BREACH authors: it only multiplies the requests; Heal the Breach:
  about 500 times for 1 to 10 bytes). The copies of cached files made at fill are not padded: a
  file holds no secret and reflects no input, and a constant padding would hide nothing.
- The guard above, on the three credentials only agensio can see.

The `exclude_paths` cover what is left (`/my-account/`, `/checkout/`: the pages of an unmasked
framework where a form token sits beside what the visitor typed), and the application can always
opt out with the standard `Cache-Control: no-transform`, which Cloudflare honours too, so no new
header is invented. The guide names which presets mask their tokens (Django, Rails) and which do
not (Laravel; WordPress's nonces unexamined), so a user with such a site knows what the `exclude_paths`
are for.

## 8. Validators, Vary, Range, HEAD, 304, no-transform

- **Copies made at fill** (section 5): a strong ETag of their own; ranges, HEAD and 304 as a disk
  twin.
- **Dynamic answers compressed on the fly** get a weak ETag: a strong upstream tag becomes
  `W/"…"`, as nginx, h2o, HAProxy, Django and CloudFront do. Streamed output depends on flush
  timing and cannot honestly carry a strong tag. Weakness costs nothing here: agensio never
  serves ranges of upstream answers. RFC 9110 13.1.2 requires weak comparison for
  `If-None-Match`, so a correct application still answers 304 to the `W/"x"` the browser sends
  back, and the header is forwarded as it came, nginx's way (decided 2026-10-30). An application
  that compares the strings exactly answers 200 instead of 304: a cache miss, nothing broken. A
  translation that forwards the strong form beside the weak one would buy those 304s for a header
  rewrite on every conditional request and a tag list no RFC describes; it is not built unless a
  preset's application shows the miss in the suite's exact-comparing test (section 10).
- **Vary.** `Accept-Encoding` is added to every answer that passed the type, status and size
  tests, compressed or not, 304s of such answers included (RFC 9110 15.4.5), merged into the
  application's single `Vary` field, never duplicated; `Vary: *` left alone; never added to an
  answer that could never be compressed (an image), which would split caches for nothing.
- **Range.** A 206 is never compressed; `Accept-Ranges` is dropped from a compressed 200; a Range
  request the application answered with a 200 is compressed like any 200.
- **HEAD.** The GET's negotiation; `Content-Encoding`, `Vary` and the weakened ETag sent; no
  `Content-Length`, never the length of an empty encoded stream (Caddy's 2026 bug). For a static
  copy, its exact length.
- **no-transform.** Honoured in the answer for application output (RFC 9111 5.2.2.6 binds an
  intermediary, and a gateway is one), and in the request too, as Caddy does, at no cost. For
  agensio's own files it is the origin and not bound, but the same rule applies for consistency.
- **Digests.** `Content-MD5` and any field describing the identity bytes is dropped on a
  compressed answer; `Content-Length` of the identity block is never copied into an HTTP/2 or
  HTTP/3 head (RFC 9113 8.1.1: a wrong length is a malformed message).

## 9. The agent interface

- **`site_create`, `site_update`:** the site's `response_compression` of section 3, the fields
  the user sets and no others, so a later change of the main file still reaches the site (`ctl
  --compression on|off`, `--compression-exclude PATH`, `--compression-signed-in`,
  `--compression-offload`, `--compression-events`, `--compression-codings LIST`). The main file's
  table is a file edit (the reference's `via = file`), never `site_update`. Built in alpha.119 for
  `enabled`, `exclude_paths`, `compress_signed_in` and `codings` (`--compression on|off|main`, `main`
  handing a field back, and `--compression-reset`); `offload` and `compress_event_streams` come with
  step 6, where they act, and `levels`, `min_size` and `extra_types` stay the host's.
- **`site_show`:** the effective settings, each field marked as the site's or the main file's, as
  `-t --explain` prints them.
- **`path_check`:** two new arguments, `accept_encoding` (default: a current browser's `gzip,
  deflate, br, zstd`) and `visitor` (`anonymous` | `signed_in`: as if the request carried a
  browser-replayed credential; a path under the site's own password or address rules is seen from
  the path itself); the answer names the coding
  agensio would apply, or the one reason it would not: `type`, `size`, `status`, `signed_in`,
  `already_encoded`, `no_transform`, `path_off` (an `exclude_paths` prefix), `mode_off` (not
  enabled, naming whether the site or the main file says so), `budget`, `no_accept_encoding`,
  `build_lacks_coding`. This answers the second most-viewed question, "why isn't this URL
  compressed".
- **`health_check`:**
  - `compression_app_compresses` (info): the application sends `Content-Encoding` on the probed
    home page, so agensio's choice and guard do not apply; names the application's own switch
    (`compress: false` in Next.js, `"compress": false` in Ghost, `enable_gzip = false` in
    Grafana) or `offload = true`.
  - `compression_php_zlib` (warn): `zlib.output_compression` is on in the site's pool or
    `.user.ini`: it compresses 304s and images, can compress twice, and pads nothing; the fix
    names the ini line, or `offload`.
  - `compression_budget_exhausted` (info): streams went out uncompressed because a worker's
    limit was reached, with the count.
  - `compression_unavailable` (info): the build lacks a coding a site asks for, with the package.
  - No `compression_suggested`: health is silent on a site with compression off (decided
    2026-10-30; off is the owner's default). The user brings a PageSpeed or Lighthouse report
    instead, and the MCP text tells the agent that its "enable text compression" item is this
    key on that site.
- **`server_status`:** a `compression` block: the codings the build has, answers and bytes
  saved per coding, counts per skip reason, the copies' bytes in the cache, the budget's refusals.
- **The access log:** the JSON format gets `encoding` and `bytes_identity`; the combined format
  is unchanged, since fail2ban's filters read it.
- **The MCP texts** say that compression is on for every visitor as on every server and every
  per-request answer padded, that `compress_signed_in` concerns only the site's own password and
  address rules, that on a Laravel or plain-PHP site the pages where a form token sits beside typed
  input are what `exclude_paths` is for, that
  turning compression off inside an application is the application's switch, that `path_check`
  is how to see why a URL is not compressed, and that a PageSpeed or Lighthouse "enable text
  compression" finding means `response_compression = true` on that site (or `enabled = true` in
  the main file, for every site). Before turning it on,
  the agent asks whether the site is served directly or behind a proxy such as Cloudflare, and
  explains the fit (decided 2026-10-30): a site served directly keeps the default `zstd, br,
  gzip` (the cheapest coding for 83 % of browsers, brotli for the rest); a site behind Cloudflare
  gains from `codings = ["br", "zstd", "gzip"]` of its own, because Cloudflare asks the origin for
  brotli and passes it to visitors and ignores an origin's zstd; a site behind CloudFront or
  Fastly the same, since neither takes zstd from an origin. `site_show` names the order in effect.

## 10. Verification

The integration suite decodes every coding with the reference tools (`zstd -d`, `brotli -d`,
`gzip -d`) and compares byte for byte with the identity body, then covers each rule: HEAD's fields
against the GET's; `Vary` on identity and on 304; a weak ETag answered 304 by a weak-comparing and
an exact-comparing application; Range on a compressible page answered with an identity 206 or a
full 200, never a compressed 206; `no-transform` both ways; an upstream gzip passed through
untouched with `Vary` merged; PHP's zlib layer on, detected by health and passed through; the
guard's password, `Authorization` and address cases and the padding on every answer; HTTP/1.0
identity when the length is unknown;
the first SSE event at once and events spaced as sent; a static copy's ranges and tags as a disk
twin's; a disk twin kept over a copy; the copies' bytes in `cache.max_size`; the budget. h2spec
and the HTTP/3 attack suite unchanged. The `Accept-Encoding` parser (now with zstd) and the type
matcher get fuzz targets; a sanitizer run under compressed HTTP/2 load, since every inline loop
needs its yield budget.

The cookbook recipe shows the check administrators ask for:

```sh
curl -sS -o /dev/null -D - -H 'Accept-Encoding: zstd, br, gzip' https://shop.example/ | grep -i '^content-encoding\|^vary'
agensio ctl path-check shop.example / --accept-encoding 'gzip, br' --visitor signed_in
```

Measured before and after, every run under `bench/results/`:

| measurement | how | pass |
|---|---|---|
| the request path with compression built in, no site using it | `bench/ab.sh <base>` (wrk sends no `Accept-Encoding`), `-2`, `-3 -r 3` | within noise |
| static rows as a browser asks | new rows with `Accept-Encoding: gzip, deflate, br, zstd`: 1 KB (under `min_size`, flat) and 100 KB CSS (the copy, equal to the disk-twin row) | 1 KB flat; 100 KB equals the twin row |
| PHP pages | `bench/laravel/bench.sh` and the WordPress bed: off, zstd 3, br 4, gzip 5 | agensio µs per request, php-fpm µs, bytes per response, p50 and p99 recorded |
| proxy rows | `bench/ab.sh <base> -P` with the header; JSON and 100 KB bodies | the extra µs matches the encoder table; syscalls per request unchanged |
| memory | 1,000 slow clients reading compressed streams (`bench/h2/memory.sh` style) | RSS per stream about the window; the budget holds |
| streams | time to first SSE event and spacing with compression on | no added delay |
| cache fill | CPU and queue depth while a real site's assets get their copies at start | worker latency unchanged |
| the decision's cost | ineligible answers (images, small bodies) with the header | invisible in µs per request |

Then the test VPS's access logs: the share of zstd, brotli and gzip, and the bytes saved, for
real visitors.

## 11. Staged plan

Each step: unit and integration suites green, the A/B flat on the rows it touches, the docs
(configuration.md, the cookbook, keys.md, the MCP texts, CHANGELOG) in the same commit.

1. **The keys and the chooser.** The reference rows, the parser, `choose_encoding` with zstd and
   the `codings` order, the `compressible` MIME column and `types_add`, the `Stream` field set at
   routing. No encoder yet: the A/B proves a site without the key pays nothing and one with it
   pays one test.
2. **Static copies in memory** (section 5): the fill thread, the entry's copies, the budget, the
   strong tags, status's bytes. Measured on the static rows with a browser's header.
3. **Buffered dynamic answers** (section 6, the up-to-64 KB case) with gzip through zlib: the
   decision, the weak ETag, `Vary`, HEAD, 304, `no-transform`, already-encoded passthrough. The
   Laravel and WordPress beds measured.
4. **zstd and brotli** as optional dependencies (CMake, the packages, `-t`'s refusal, status's
   list), the capped windows, the padding for `signed_in = "on"`.
5. **The signed-in guard** (section 7): the three credentials agensio itself sees (its password,
   its address rules, a browser-replayed `Authorization`), the padding on every answer; the
   preset cookie table, `session_cookies`, the confirmation dialog and the health finding of the
   first design dropped (decision 9).
   Then **the key in both files** (decision 10): section 3's merge, the new names, the restart rows
   gone, `-t --explain`, a site's `codings` deciding its copies and twins, the copy maker started
   whatever the sites say (before it, a site that turned compression on at a reload, or any site of
   a build without libxcrypt, got no copy of a cached file).
6. **Streamed answers** (section 6), built 2026-11-07 for 0.1.0-alpha.137 with decisions 11 to 14:
   `StreamEncoder` and its budget, `CompressedBody`, the flush rule over `StreamBody::ready`, SSE and
   `compress_event_streams`, `offload` (the proxied field, FastCGI's and CGI's
   `HTTP_ACCEPT_ENCODING`), those two fields on a managed site (`site_update`, `ctl
   --compression-offload`, `--compression-events`), status's stream counters, `fuzz_compressed_body`.
   HTTP/3 took no streamed body then, so its large answers stayed as they came until
   0.1.0-alpha.142, which streams them and compresses them in pieces as over HTTP/2.
7. **The agent interface** (section 9). Its first part was built before step 6, in 0.1.0-alpha.119,
   when the test VPS could not turn compression on for one managed site: `site_create` and
   `site_update` take the site's `enabled`, `exclude_paths`, `compress_signed_in` and `codings`,
   merged field by field (`load_site_compression` judges them with the loader's parse), the managed
   file carries only those, `ctl --compression on|off|main`, `--compression-codings`,
   `--compression-exclude`, `--compression-signed-in`, `--compression-reset`, and `site_show`'s
   values in force with `own`. Still to come: `path_check`'s arguments and reasons, health's
   findings with the probes, status's block, the log fields, the cookbook's check.
8. **Honouring `X-Accel-Buffering: no`, `Incremental: ?1` and `text/event-stream`** for buffered
   exchanges, its own step and commit, independent of compression.

## 12. Decisions

All taken by the owner on 2026-10-30:

1. Off by default: no CPU spent unless a site asks.
2. `signed_in = "off"` once a site is on; `on` is the user's decision in person. Narrowed by 9;
   the key is `compress_signed_in` since 10.
3. libzstd and libbrotli as optional dependencies beside zlib.
4. Static copies made by agensio in memory only, within `cache.max_size`, never on disk (an
   application's integrity check, Nextcloud's or WordPress's, must never see them).
5. `If-None-Match` forwarded as it came, with plain weakening of the tag (nginx's way); no
   translation unless a preset's application shows the miss.
6. No health finding nudging an `off` site; the user's PageSpeed or Lighthouse report is the
   trigger, and the MCP text maps its finding to the key.
7. The default order `zstd, br, gzip`; the agent asks whether the site is behind a proxy and
   advises brotli first behind Cloudflare, CloudFront or Fastly.
8. After step 4, on the measurement of real pages (`bench/results/compression-levels-20261030.md`,
   2026-10-30): the whole-answer limit 256 KB, so a CMS home page (70 to 82 KB) is compressed
   whole at once rather than from step 6 on, the worker held at most 2 ms by a gzip answer at the
   limit and 0.35 ms by a zstd one; brotli 3 by default, since quality 4's reason (the flushed
   loss below it) was quality 1's alone and 4 buys 5 to 7 % fewer bytes for 1.5 to 1.8 times the
   CPU; gzip stays 5 (gzip 6's bytes at 0.6 of its cost, for the few clients that take gzip alone).
9. 2026-10-31, on the owner's question how nginx, lighttpd and the other servers handle cookies
   with compression on: no cookie-name guard (no server has one; the frameworks start sessions
   for guests, so the table switched compression off for returning visitors of Laravel, Rails and
   Symfony sites, and a table is per-application maintenance that fails silently both ways). The
   guard counts only what agensio itself knows (its password, its address rules, a browser-replayed
   `Authorization`), every answer compressed per request is padded (up to 32 bytes: the spread is
   what protects, Thruster's number, not Django's 100 on every answer), no confirmation dialog for
   `signed_in = "on"`, no health finding about unmasked frameworks, `session_cookies` gone.

10. 2026-10-31, on the owner's questions about the names: one name, `response_compression`, in the
   main file (every site's defaults and the tuning, so a reader of the main file sees whether
   compression is on, `enabled = false` written in the shipped file) and on a site (overriding what
   it names, `codings` replacing, `extra_types` adding, `exclude_paths` its alone); `enabled` and
   booleans for the switches, each `true` with one meaning (`compress_signed_in`,
   `compress_event_streams`, `offload`, which also frees `upstream` for the application's address),
   `exclude_paths` and `extra_types` for the lists; every field at a reload, which the per-site copy
   already allowed; a site may override the tuning too (a site behind a CDN puts brotli first); the
   copies of cached files follow the site's codings with no test on the hit path, since a reload
   replaces the cache entries anyway; brotli over gzip between two copies whatever the order.

11. 2026-11-07, step 6 (the owner, on the recommendation): the encoders of answers compressed in
   pieces get a budget of 32 MB per worker in bytes, no key; past it an answer goes as it came with
   `Vary`, counted in status. Measured the same day, the charge is per level (zstd 9 holds 11.6 MB,
   five times zstd 3).
12. Same day: one flush rule, the upstream's pause (`StreamBody::ready`), not the first draft's flush
   at every FastCGI record and upstream chunk.
13. Same day: event streams stay opt-in (`compress_event_streams`), the key's text, the MCP text and
   the cookbook saying to turn it on only for streams that never carry a secret beside what a
   visitor sent; no per-event padding, which costs ratio and works cleanly for brotli alone.
14. Same day: a streamed answer is measured against `min_size` by its declared length alone, nginx's
   rule; waiting for its first piece would hold the head back.
15. 2026-12-25 (the owner, on the recommendation), two defects of `exclude_paths` found while reading the
   code for a report: it was asked for an application's answers alone, so a cached file under it went out
   as its copy, and it compared the target as sent, case and all, so `/%63heckout/`, `//checkout/` and
   `/CHECKOUT/` were compressed, spellings many applications read as the page. BREACH's attacker chooses
   the address, so the list is a protection and is judged as the others are (`refuse`, `[[site.access]]`,
   `[[site.auth]]`): the cleaned path, in any capitalisation, in the other readings of
   `access::other_readings`, and what a rewrite rule makes of it. A match too many costs a few bytes.
   Judged once at routing (`core/compress_exclude.*`, `Stream::compress_excluded`), read by the file's
   answer and by the application's. The administrator's own `.br` and `.gz` twins stay unused there too:
   the line says "never compressed" (nginx has a second switch for them, `gzip_static`). A file whose own
   path is excluded gets no copy, so the list joins what starts a location's cache over at a reload.
   Unchanged: an answer the application compressed itself passes, as on nginx and Caddy, and
   `offload = true` is the key that stops it; `"/checkout/"` leaves `/checkout` out, as a location does.
   Measured beside nginx 1.26 and Caddy with the same path excluded: nginx's `gzip off` in a prefix
   location holds for the cleaned path in the case written, Caddy's `not path` for any case.

## 13. Sources

`reports/Web server response compression.md` and the six notes under `research_notes/Web server
response compression/`, each with its URLs: `nginx_apache_litespeed.md`,
`caddy_h2o_iis_haproxy_traefik_envoy.md`, `standards_security.md` (RFC 9110, 9111, 9112, 9113,
9114, 1952, 7932, 8878, 9659, 9842; CRIME, TIME, BREACH, HEIST, Rupture), `cdn_browsers_cost.md`
(with the benchmark under `cdn_browsers_cost_bench/`), `application_side.md`,
`administrator_needs.md`.
