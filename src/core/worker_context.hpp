// What a worker's event loop is made from (docs/design-proxy-cost.md, step 1): one thread runs it
// (concurrency hint 1), Asio's defaults otherwise.
#pragma once

namespace agensio {

// One setting stays off: Asio 1.37's reactor.reset_edge_on_partial_read, which takes a read that returned
// less than its buffer to have drained the socket, so the next read waits for epoll's next edge instead of
// trying recv at once. It spares the two recv calls that find nothing on every proxied request (one on the
// origin's socket after the request went out, one on the client's after the answer): 6.1 system calls a
// request to 4.1 and 10 % less CPU on most rows of the A/B (bench/results/ab-20261203-114304.md). And it
// loses the end of a connection: when the peer's FIN comes in the same edge as its last bytes, the read
// that takes the bytes leaves the FIN pending, no edge follows, and the read that would return it waits
// for ever. An origin that ends its answer by closing, a CGI script ending its output, a client that
// half-closes after its request: 4 to 8 of 24 such answers hung in a test of 2026-12-03, none without the
// setting. nginx does the same thing safely because it also asks epoll for EPOLLRDHUP and keeps the
// pending end (`pending_eof`); Asio registers no EPOLLRDHUP. test_worker_context holds a worker's loop to
// seeing the end. docs/design-asio-reset-edge.md is the change proposed to Asio (not sent) and what agensio
// does once a release carries it.
inline int worker_context_config() { return 1; }

}  // namespace agensio
