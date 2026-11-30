# Design: every streamed answer is read, however many a connection has

Status: built 2026-12-01, both steps of section 8; the measurements are in section 5. Proposed on
2026-11-30, asked for by the owner ("B, write the design note first") after the fixes to the HTTP/2
writer's waiting list (4e4cde56, 9d358bf9, 3328be89) showed what the list is for. Section 9 holds
the owner's answers; section 10 is the step that follows, not designed yet.

## 1. Why

A connection that carries more than eight streamed answers over HTTP/2, or more than sixty-four
over HTTP/3, serves only that many while their sources are quiet. The others get their head and
nothing more, and after `idle_timeout` the server resets them. An event stream is exactly such an
answer: a page with nine of them on one HTTP/2 connection (nine tabs of one application share a
connection) has one that never delivers.

Measured on 680bfab1, with the server of `tests/h2-streamed-bodies.py` (`idle_timeout = 3`, a proxy
location with `buffering = false`, an origin that sends a head and one piece and is then quiet):

| case | result |
|---|---|
| HTTP/2, twelve quiet answers on one connection | eight deliver their piece at once; four deliver nothing and are reset with CANCEL at 4.0 s |
| HTTP/2, twelve answers that each send a piece every 0.3 s | the last four receive their first data 1.8 s after the others |
| HTTP/3, ninety quiet answers on one connection | sixty-four deliver their piece; the other twenty-six deliver nothing and are reset with H3_REQUEST_CANCELLED from 6.0 s on |

The reset is logged as the client's doing: "no progress for ... s, the client took nothing of the
answer (idle_timeout); cancelled". The client was offered nothing. With the default `idle_timeout`
of 15 s the same happens every fifteen seconds or so (derived from the timer, not measured), and a
browser's `EventSource` reconnects into the same wait.

## 2. What the limits are, and what they bound

Read from the code; section 7 measures it.

**HTTP/2: a count of reads** (`Http2Writer::kPullBudget`, 8). `emit()` starts a read of a stream's
source only while fewer than eight reads are out; a stream past that waits in `waiting_` until a
read's place is free. Two things make the count different from what its comment says.

- A read that finds bytes at its source is answered inside the call (`UpstreamRequest::pull` runs
  `satisfy_waiter`), so its place is free again before the next stream is looked at. With sources
  that have bytes, every stream reads in the same cycle. The count holds back only streams whose
  source has nothing yet, once eight such reads are out.
- A stream that has just delivered reads again in the same cycle, before the waiting streams are
  queued. Places change hands only when two reads end close together, which is the 1.8 s above,
  or when a reading stream ends.

The comment in `writer.hpp` and `docs/design-http2.md` 6.6 give the reason as "an origin is never
read faster than the client takes" (CVE-2019-9517), and 7.3 counts "output in flight: at most 8
chunks (512 KB)". Neither comes from the count:

- An origin is not read faster than its client takes because a stream reads one chunk at a time,
  and only once the chunk before is framed, which needs the client's window. Behind it the exchange
  stops reading its origin at 256 KB pending (`UpstreamRequest::kHighWater`).
- A stream keeps its chunk (64 KB, `cache.stream_chunk_size`; a file's block of four frames is the
  same size) from its first read until the idle shed empties the pool. With sources that have
  bytes, or with large files, every stream of the connection has one: 128 streams, 8.2 MB, today.

What the count does bound is the number of empty chunks waiting on quiet sources: eight.

**HTTP/3: the connection's send blocks** (`Http3Connection::kConnBlocks`, 64 blocks of 16 KB, and
`kStreamBlocks`, 32 a stream). The blocks hold a streamed answer's bytes until the client
acknowledges them, which is a bound that means something. But a read's buffer is the room left in
its stream's last block, so a stream holds a block from its first read on, and a block is freed
only when all of it is acknowledged. A quiet stream's block is never full. Sixty-four quiet
streams hold the connection's sixty-four blocks and the sixty-fifth cannot take one (`pull`:
`blocks_held_ >= kConnBlocks`).

**The timers that follow.** HTTP/2 cuts a stream that has responded, has not finished and has no
read out for `idle_timeout` (`check_timeouts`); HTTP/3's `on_check` does the same. Both were
written for a client that does not take an answer. A stream waiting for its turn looks the same.

## 3. What nginx does

nginx has no count of this kind. Each stream's upstream is its own.

- `proxy_buffering off` (the documentation, verbatim): "the response is passed to a client
  synchronously, immediately as it is received", and "the maximum size of the data that nginx can
  receive from the server at a time is set by the `proxy_buffer_size` directive" (4k or 8k).
- Per connection its HTTP/2 code limits the concurrent streams (`http2_max_concurrent_streams`,
  128), the new streams of one read, and the DATA frames allocated (10,000, "http2 flood
  detected"). Nothing limits how many streams read from their upstreams or wait on them.
- When a stream's send window is used up, the HTTP/2 filter marks the stream exhausted, hands the
  unsent chain back and marks the stream's write event not ready (`ngx_http_v2_send_chain`,
  `ngx_http_v2_flow_control`).
- The non-buffered loop (`ngx_http_upstream_process_non_buffered_request`) reads into the free
  space of that one buffer and starts at its top again once what it read has gone downstream.
  This last point is from knowing the function; the copy fetched for this note was cut before it.
- nginx does not list itself for CVE-2019-9517. It lists CVE-2019-9511, 9513 and 9516.

So nginx's bound is per stream (one small buffer, the stream's window) times the streams a
connection may have. Nine event streams on one connection each have their upstream read.

## 3a. What the RFCs say

Nothing in them asks for either limit, and both sit badly with what the server announces.

- RFC 9113 5.1.2: the number of streams a client may have open is the one the server sends in
  `SETTINGS_MAX_CONCURRENT_STREAMS`, and a stream beyond it is refused at its HEADERS with
  `REFUSED_STREAM`, which lets the client retry (8.7). agensio announces 128, takes the ninth
  streamed request, sends its head and then leaves it. RFC 9000 4.6 is the same for HTTP/3:
  the limit is `MAX_STREAMS`, 128 here.
- RFC 9113 5.3 and RFC 9000 2.3: how a server allocates its resources to the streams it has
  accepted decides the protocol's performance ("a poor prioritization scheme can result in HTTP/2
  providing poor performance"). Neither gives a rule; serving none of a stream is the poorest.
- RFC 9113 5.2.2 names flow control as the tool that bounds what a peer can make an endpoint hold.
  The per-stream rules of section 2 are that tool; the count is beside it.
- RFC 9114 4.1.1: a server that gives up on a request it has begun SHOULD reset with
  `H3_REQUEST_CANCELLED`, and "it is RECOMMENDED that servers send an HTTP response with an
  appropriate status code rather than cancelling a request it has already begun processing".
  HTTP/2's `CANCEL` says "the stream is no longer needed" (RFC 9113 7). Both codes are right for
  an answer the client does not take, and wrong for one the server did not read.

So the conforming behaviour is the one below: every stream within the announced limit is served,
and what a client can make the server hold is bounded per stream.

## 4. Proposal

One rule for both protocols: **a read that waits on a quiet source takes nothing that another
stream needs.** The per-stream bounds stay as they are and become the only ones.

### 4.1 HTTP/2: no count

`emit()` starts the read of every answering stream whose chunk is empty and which has no read out:

```cpp
if (s.pulling) return Emit::pulling;
if (chunk_referenced) return Emit::more;
pull(s, *source);
return Emit::pulling;
```

Removed with it: `kPullBudget`, `pulls_` and `pulls()` (nothing else reads it), `waiting_`,
`H2Stream::waiting`, `forget_waiting()`, `requeue_waiting()` and its two calls, and the scan in
`dequeue()`: about sixty lines, the ones the three fixes of this month were in.

`check_timeouts` needs no change. A stream waiting for its source has a read out, which that check
already leaves to the application's `read_timeout` ("a pull in flight is the application's to
bound"). What is left for "the client took nothing" is a stream holding bytes the client's window
does not take, which is what the line says.

### 4.2 HTTP/3: a stream's first block is its own

The connection's cap counts the blocks beyond each stream's first. A stream with no block always
gets one; a stream that has one takes another only under the stream's cap and the connection's, as
today. A quiet stream then holds one block and nothing of the cap; a stream whose block has filled
gets its next when the client's acknowledgements free the first, or from the cap.

The worst case grows from 64 blocks to 64 plus one a stream: 192 blocks, 3 MB, at 128 streams,
against 1 MB. Built in `quic::SendBlocks`: `room()` counts a block that is not its stream's first
and `clear()` gives back all but one; `release_below()` never frees a stream's last block, so each
block it frees was a counted one already.

### 4.3 What stays

- One chunk (HTTP/2) or one read (HTTP/3) at a time per stream, the next only when the one before
  is framed or queued for packets.
- The exchange's own bounds: 256 KB pending, its 16 KB read buffer, its timeouts.
- The location's pool: `max_connections` exchanges per worker (256 for a proxied location, a PHP
  pool's children divided by the workers, 8 for CGI), then the queue, then 503 with `Retry-After`.
  This is what bounds a client that opens streamed requests and leaves them; it does so whatever
  the connection's streams are doing.
- Round robin among streams with bytes, the quantum, the cycle's size.
- No configuration key, no change for HTTP/1.

## 5. Memory per connection

At the defaults (128 streams a connection). "Today" is the code's behaviour, which for HTTP/2 is
not what `docs/design-http2.md` 7.3 states.

| | today | proposed |
|---|---|---|
| HTTP/2, streams whose sources have bytes, or large files | one chunk a stream, up to 8.2 MB | the same |
| HTTP/2, streams whose sources are quiet | eight chunks (512 KB); the ninth stream on is not served | one chunk a stream, up to 8.2 MB |
| HTTP/3, streamed answers | 64 blocks (1 MB); past 64 quiet streams the next is not served | 64 blocks and one a stream, up to 3 MB |
| origin side, per streamed exchange | up to 256 KB pending and a 16 KB read buffer, exchanges bounded by the pool | the same |

What one quiet event stream holds while it waits, today and after: 64 KB on HTTP/1 (the writer's
piece, lent from the worker's spares), 64 KB on HTTP/2 (its chunk), 16 KB on HTTP/3 (its block).
The proposal does not change these; it stops refusing the streams past the eighth and the
sixty-fourth. Section 10 says what would lower them.

`docs/design-http2.md` 7.3 and the last row of its threat table said "about 3.8 MB worst case",
counting eight chunks; they now say 11.5 MB, one chunk a stream, which was already the case for
files and for sources with bytes. `docs/design-http3.md` 7.3 says 7.3 MB.

Measured (`bench/h2/quiet-streams.py`, `bench/results/quiet-streams-20261201.md`), a hundred quiet
answers on one connection, before (bf34b4d7) and after:

| | before | after |
|---|---|---|
| HTTP/2: answers that delivered their piece | 8 | 100 |
| HTTP/2: answers the server reset | 92 | 0 |
| HTTP/2: the server's memory for the open streams | 7.5 MB | 12.6 MB |
| HTTP/2: twelve answers sending every 0.3 s, the last one's first data after the first one's | 3.86 s | 0.00 s |
| HTTP/3: answers that delivered their piece | 64 | 100 |
| HTTP/3: answers the server reset | 37 | 0 |
| HTTP/3: the server's memory for the open streams | 8.4 MB | 9.1 MB |

## 6. Risks

- **Memory on connections with many quiet streams.** A client can hold 8 MB of chunks on one HTTP/2
  connection by opening 128 streamed requests whose origins are quiet. It can hold the same today
  with origins that send, or with 128 large files. The exchanges are bounded by the pool in every
  case.
- **The HTTP/2 writer's body path and HTTP/3's pull are on the request path.** Fewer branches on
  HTTP/2, one comparison changed on HTTP/3; both are measured (section 7).
- **Many reads ending in one turn of the loop.** A hundred sources that deliver together complete a
  hundred reads; each queues its stream and one cycle carries them. Sources with bytes do this
  today.

## 7. Tests and measurements

Tests first, each failing on 680bfab1.

- `tests/h2-streamed-bodies.py`, HTTP/2, row `h2-quiet-streams-all-read`: a hundred quiet answers
  on one connection each deliver their first piece within four seconds, and none is reset in the
  5.5 s after, with `idle_timeout` at 3 s (before: eight delivered, the rest were reset at 4.0 s).
- HTTP/2, twelve answers that send every 0.3 s: measured before and after, not a row. When places
  change hands today depends on which reads happen to end together, so a row on that time would
  fail by chance.
- HTTP/3, row `h3-quiet-streams-all-read`: ninety quiet answers each deliver, and none is reset in
  the seven seconds after (before: sixty-four delivered, twenty-six were reset). The unit test of
  `quic::SendBlocks` holds the count: a stream's first block is not in it.
- The rows of this month stay: `h2-parked-then-reset`, `h2-parked-then-shed` and
  `h2-parked-window-updates` hold without the list (reading streams reset, the shed, memory flat
  under WINDOW_UPDATE frames). `h2-parked-after-resets` keeps its name and loses its premise, the
  eight: twelve quiet answers all deliver, eight are reset, and the other four end whole when
  their origin ends.

Measured, with the files under `bench/results/`:

- The server's memory with a hundred quiet answers on one HTTP/2 connection and on one HTTP/3
  connection, before and after: the numbers of section 5.
- `bench/ab.sh <ref> -2 -P` for step 1 and `bench/ab.sh <ref> -3 -r 3` for step 2.
- `bench/pingora/run.sh -X 'buffering = false'`, its `h2` rows, before and after: the only rows
  where an HTTP/2 client meets a streamed origin.
- `scripts/fuzz-all.sh` for `h2_bodies`, `h2_conn` and `quic_conn`.

## 8. Steps

1. HTTP/2 (4.1): the rows, the change, `docs/design-http2.md` 6.6, 7.3 and its threat table,
   `CLAUDE.md`, `CHANGELOG.md`. One commit.
2. HTTP/3 (4.2): the row, the change, `docs/design-http3.md` 7.3 and its threat table, `CLAUDE.md`,
   `CHANGELOG.md`. One commit.

## 9. Decisions (the owner, 2026-12-01)

1. HTTP/3 in this round, as step 2.
2. HTTP/3's rule as proposed: a stream's first block outside the connection's cap, 3 MB worst case
   instead of 1 MB.
3. Section 10 afterwards, as a step of its own with its own design.
4. The RFCs are followed wherever they speak (section 3a).

## 10. Not in this change, next

- **What a waiting read holds.** A quiet event stream keeps 64 KB (HTTP/1, HTTP/2) for a read that
  may bring forty bytes an hour. Ten thousand event streams are 640 MB, today as after this change.
  Two ways to lower it, neither designed: a first read into a small buffer that grows when a read
  fills it, or a source that says when it has bytes so that the buffer is taken only then
  (`StreamBody::ready()` is that question already, asked from one place, the compressed body).
  Either touches the read that goes straight into the reader's buffer (`read_direct`, alpha.147)
  and needs its own measurements.
- Priorities among streams (RFC 9218), listed under "Not yet".
