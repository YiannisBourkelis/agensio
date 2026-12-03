# Asio: a short read hides the peer's end with `reset_edge_on_partial_read`

Status: a proposal for Asio's maintainer, written 2026-12-03 and **not sent**. Sending it is the owner's
decision: it is a public issue (and perhaps a pull request) on `github.com/chriskohlhoff/asio`. Section 7
is the text to send; section 8 is what agensio does once an Asio release carries a fix. The entry in
`docs/third-party-bugs.md` tracks it with the other bugs agensio works around.

## 1. Why agensio cares

After every read Asio tries the next read on that socket at once (a "speculative" read) unless it knows
the socket is drained, and by default it knows that only when a read returns nothing. On a proxied request
that is two `recv` calls that find nothing: one on the origin's socket after the request went out, one on
the client's after the answer. nginx makes neither: it reads when epoll says a socket is readable.

Asio 1.37.0 added the setting that removes them, `reactor.reset_edge_on_partial_read`: a read that
returns less than its buffer is taken to have drained the socket, and the next read waits for epoll.
agensio turned it on for every worker on 2026-12-03 (`docs/design-proxy-cost.md`, step 1) and measured:

- system calls per proxied request 6.1 to 4.1 (nginx 5.1), on the Laravel test bed's row
  (`bench/results/profile-laravel-20261203-113905.md`);
- the A/B against the build before (`bench/results/ab-20261203-114304.md`, three rounds): every row 0.86
  to 0.99 of the CPU per request: the 1 KB file 0.895 plain and 0.898 over TLS, proxied JSON 0.886, a
  20 ms origin at 256 connections 0.857, HTTP/2 0.92 to 0.97.

It was withdrawn the same day. An origin's answer delimited by the close of its connection (RFC 9112 6.3
item 8) hung, 4 to 8 of 24 in a run, until the client gave up; a CGI script's output, which ends when the
script closes it (RFC 3875 6), and a client that half-closes after its request (RFC 9112 9.6) go the same
way. `src/core/worker_context.hpp` keeps the setting off and says why, and `test_worker_context` fails
with it on.

## 2. The cause, in Asio 1.38.2

- `asio/detail/reactive_socket_recv_op.hpp`: with the setting, a read on a stream socket that returns
  fewer bytes than its buffer holds reports `done_and_exhausted` (without it, only a read of 0 bytes).
- `asio/detail/impl/epoll_reactor.ipp`: on `done_and_exhausted`, `start_op` (a read tried at once) and
  `descriptor_state::perform_io` (a read run when epoll reported the socket) set
  `try_speculative_[read_op] = false`, so the next read is queued until the next `EPOLLIN` edge.
  `perform_io` sets it back to `true` on any edge.
- `register_descriptor` asks epoll for `EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLPRI | EPOLLET`: no
  `EPOLLRDHUP`.
- Linux wakes a socket's waiters for a FIN as for data, and with `EPOLLET` the wake-ups that happen before
  `epoll_wait` collects the socket make one event. When the peer's last bytes and its FIN arrive in one
  such event, the short read takes the bytes and the end of the stream stays to be read (`recv` would
  return 0). Nothing new arrives on the socket, so no edge follows, and the next read waits for ever.
  `EPOLLHUP` comes only when both directions are shut, so a peer that half-closed and waits for an answer
  never sends one. A FIN that comes after the short read makes an edge of its own and is seen.

Asio's documentation of the setting ("a partial read on a stream-oriented socket is considered to have
consumed the edge-triggered readiness notification") describes what it does; it does not say that a
reader of a TCP stream can then miss the stream's end.

## 3. The reproduction

One file, standalone Asio, Linux. The two cases are the two paths of section 2: the read waits when the
edge comes (`perform_io`), and the loop takes the edge while no read waits, then a read starts
(`start_op`).

```cpp
// A short read hides the peer's end of stream when "reactor" / "reset_edge_on_partial_read" is true
// (Linux, epoll). Two cases: the read already waits when the last bytes and the FIN arrive together,
// and the read starts after they arrived.
// Build: g++ -std=c++20 -DASIO_STANDALONE -I<asio>/include repro.cpp -o repro -pthread
// Run:   ./repro 0   (the default)   and   ./repro 1   (the option on)
#include <asio.hpp>
#include <chrono>
#include <cstdio>
#include <functional>
#include <string>

static bool run_case(bool reset_edge, bool read_first) {
  asio::io_context ctx{asio::config_from_string(
      reset_edge ? "reactor.reset_edge_on_partial_read=1" : "reactor.reset_edge_on_partial_read=0")};
  asio::ip::tcp::acceptor acceptor(ctx, {asio::ip::make_address("127.0.0.1"), 0});
  asio::ip::tcp::socket client(ctx), server(ctx);
  client.connect(acceptor.local_endpoint());
  acceptor.accept(server);

  char buf[1024];
  std::string received;
  bool eof = false;
  std::function<void()> read = [&] {
    server.async_read_some(asio::buffer(buf), [&](asio::error_code ec, std::size_t n) {
      if (ec == asio::error::eof) { eof = true; return; }
      if (ec) { std::printf("error: %s\n", ec.message().c_str()); return; }
      received.append(buf, n);
      read();  // the next read, as any protocol reading to the end of the stream does
    });
  };
  if (read_first) {
    read();  // nothing to read yet: the read waits for epoll
    ctx.run_for(std::chrono::milliseconds(50));
  }
  asio::write(client, asio::buffer(std::string("the last bytes")));  // the peer's last bytes
  client.shutdown(asio::ip::tcp::socket::shutdown_send);             // and its FIN, in one edge
  if (!read_first) {
    asio::steady_timer pause(ctx, std::chrono::milliseconds(50));  // keeps the loop in epoll_wait,
    pause.async_wait([](asio::error_code) {});                     // which takes the edge while
    ctx.restart();                                                  // no read waits
    ctx.run();
    read();
  }
  ctx.restart();
  ctx.run_for(std::chrono::seconds(2));
  std::printf("reset_edge_on_partial_read=%d, read %s: received \"%s\", end of stream %s\n", reset_edge ? 1 : 0,
              read_first ? "waiting first " : "started after", received.c_str(), eof ? "seen" : "NOT seen after 2 s");
  return eof;
}

int main(int argc, char** argv) {
  const bool reset_edge = argc > 1 && argv[1][0] == '1';
  const bool a = run_case(reset_edge, true);
  const bool b = run_case(reset_edge, false);
  return a && b ? 0 : 1;
}
```

On Linux 6.12 (Debian 13, GCC 14.2), against Asio 1.38.2 and against the same with section 5's change:

```
== Asio 1.38.2
reset_edge_on_partial_read=0, read waiting first : received "the last bytes", end of stream seen
reset_edge_on_partial_read=0, read started after: received "the last bytes", end of stream seen
reset_edge_on_partial_read=1, read waiting first : received "the last bytes", end of stream NOT seen after 2 s
reset_edge_on_partial_read=1, read started after: received "the last bytes", end of stream NOT seen after 2 s
exit 1
== Asio 1.38.2 with the patch
reset_edge_on_partial_read=0, read waiting first : received "the last bytes", end of stream seen
reset_edge_on_partial_read=0, read started after: received "the last bytes", end of stream seen
reset_edge_on_partial_read=1, read waiting first : received "the last bytes", end of stream seen
reset_edge_on_partial_read=1, read started after: received "the last bytes", end of stream seen
exit 0
```

Each case gives the same result 8 times in 8.

## 4. How nginx does the same thing safely

nginx makes the same choice: after a short read it waits for epoll. It asks epoll for `EPOLLRDHUP` and
remembers it (read in its current source, 2026-12-03):

- `src/event/modules/ngx_epoll_module.c`: read events registered with `EPOLLIN|EPOLLRDHUP`; in
  `ngx_epoll_process_events`, `if (revents & EPOLLRDHUP) rev->pending_eof = 1;`; at start,
  `ngx_epoll_test_rdhup` checks that the kernel reports the flag (an old kernel's `epoll_ctl` ignores
  unknown flags silently) and uses it only then (`ngx_use_epoll_rdhup`).
- `src/os/unix/ngx_recv.c`, `ngx_unix_recv`: after a read of `n < size` bytes, `if (!rev->pending_eof)
  rev->ready = 0;`: a short read ends the socket's readiness unless the peer's end is pending, in which
  case the next read is made at once and returns 0.

## 5. The proposed change

Ask epoll for `EPOLLRDHUP`, remember it per descriptor, and let a short read after it keep the read
speculative, so the next read is tried at once and returns the end. No system call is added: the flag
comes in the event epoll already returns. Against Asio 1.38.2:

```diff
--- a/asio/include/asio/detail/epoll_reactor.hpp
+++ b/asio/include/asio/detail/epoll_reactor.hpp
@@ -68,6 +68,7 @@
     uint32_t registered_events_;
     op_queue<reactor_op> op_queue_[max_ops];
     bool try_speculative_[max_ops];
+    bool read_hangup_;
     bool shutdown_;
 
     ASIO_DECL descriptor_state(bool locking, int spin_count);
--- a/asio/include/asio/detail/impl/epoll_reactor.ipp
+++ b/asio/include/asio/detail/impl/epoll_reactor.ipp
@@ -178,12 +178,13 @@
     descriptor_data->reactor_ = this;
     descriptor_data->descriptor_ = descriptor;
     descriptor_data->shutdown_ = false;
+    descriptor_data->read_hangup_ = false;
     for (int i = 0; i < max_ops; ++i)
       descriptor_data->try_speculative_[i] = true;
   }
 
   epoll_event ev = { 0, { 0 } };
-  ev.events = EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLPRI | EPOLLET;
+  ev.events = EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLPRI | EPOLLET | EPOLLRDHUP;
   descriptor_data->registered_events_ = ev.events;
   ev.data.ptr = descriptor_data;
   int result = epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, descriptor, &ev);
@@ -288,7 +289,8 @@
         {
           if (status == reactor_op::done_and_exhausted)
             if (descriptor_data->registered_events_ != 0)
-              descriptor_data->try_speculative_[op_type] = false;
+              if (op_type != read_op || !descriptor_data->read_hangup_)
+                descriptor_data->try_speculative_[op_type] = false;
           descriptor_lock.unlock();
           on_immediate(op, is_continuation, immediate_arg);
           return;
@@ -786,6 +788,11 @@
   perform_io_cleanup_on_block_exit io_cleanup(reactor_);
   mutex::scoped_lock descriptor_lock(mutex_, mutex::scoped_lock::adopt_lock);
 
+  // The peer has shut down its sending side: a short read no longer means
+  // the socket is drained, since the end of the stream is still to be read.
+  if (events & EPOLLRDHUP)
+    read_hangup_ = true;
+
   // Exception operations must be processed first to ensure that any
   // out-of-band data is read before normal data.
   static const int flag[max_ops] = { EPOLLIN, EPOLLOUT, EPOLLPRI };
@@ -800,7 +807,8 @@
         {
           op_queue_[j].pop();
           io_cleanup.ops_.push(op);
-          if (status == reactor_op::done_and_exhausted)
+          if (status == reactor_op::done_and_exhausted
+              && (j != read_op || !read_hangup_))
           {
             try_speculative_[j] = false;
             break;
```

Notes for the maintainer:

- `EPOLLRDHUP` exists since Linux 2.6.17. Where a kernel does not report it, nothing changes from today;
  a check at start as nginx makes could keep `reset_edge_on_partial_read` off on such a kernel.
- The flag could be asked for only when the setting is on; asked always, it changes nothing for the
  default, since the default never stops speculating after a short read.
- `read_hangup_` is per registration: `descriptor_state` objects are pooled, so `register_descriptor`
  clears it. `register_internal_descriptor` (the reactor's own descriptors) needs nothing.
- The other backends have no such setting. kqueue reports the end itself (`EV_EOF` on `EVFILT_READ`)
  and a later setting there could use it the same way.

## 6. What was tested here

- The reproduction above: both cases lost the end with the setting on Asio 1.38.2, both saw it with the
  change, and the default saw it with and without.
- agensio at 77a8bb72 with the setting on, built against Asio 1.38.2 with the change (a scratch tree;
  nothing committed): the unit tests all passed, `test_worker_context` among them, which fails with the
  setting on unchanged Asio (both of its cases of a FIN that comes with the last bytes fail there, and
  pass with the change); `tests/proxy-streaming.sh`, whose answers delimited by their origin's close
  hung that morning, passed 20 of 20 in 12 s; the integration suite (`tests/integration.sh` in the devbox, which runs the streaming suite among
  its others) passed whole, no check failed, in 602 s.
- Not measured with the change: the A/B. The change adds no system call, so step 1's numbers (section 1)
  are what it is expected to give; measured again before anything is turned on (section 8).

## 7. The text to send

Title: `reset_edge_on_partial_read: the end of a TCP stream is lost when the FIN arrives with the last bytes (epoll)`

> With `reactor.reset_edge_on_partial_read=1` (Asio 1.37.0 and later, epoll), a read that returns fewer
> bytes than its buffer clears `try_speculative_[read_op]`, and the next read waits for the next
> `EPOLLIN` edge. When the peer's last bytes and its FIN arrive before `epoll_wait` collects the socket,
> they make one edge: the short read takes the bytes, the end of the stream (`recv` returning 0) is still
> to be read, no further edge comes, and the next read never completes. `EPOLLHUP` is not raised for a
> half-close. Any protocol that reads to the end of a stream hangs: an HTTP/1.1 response delimited by the
> close of its connection, a CGI script's output, a client that half-closes after its request.
>
> A self-contained reproduction is attached (two cases: a read waiting when the edge comes, and a read
> started after the loop took it). On Linux 6.12 with Asio 1.38.2 both lose the end with the setting and
> see it without.
>
> nginx avoids this with `EPOLLRDHUP`: it registers it, sets `pending_eof` when epoll reports it, and a
> short read keeps the socket ready while `pending_eof` is set (`ngx_epoll_module.c`, `ngx_unix_recv` in
> `ngx_recv.c`). The attached patch does the same in `epoll_reactor`: it registers `EPOLLRDHUP`, records
> it per descriptor, and keeps reads speculative after a short read once it was seen. It adds no system
> call. With it both cases see the end, and a web server built on standalone Asio passes its test
> suite with the setting on, where its close-delimited responses hung before.
>
> The setting saved two `recv` calls per proxied request in our measurements (6.1 to 4.1 system calls,
> 10 % of the CPU per request on most rows), so we would like to use it. Happy to turn the patch into a
> pull request with a unit test if the approach suits you.

Attach `repro.cpp` (section 3) and the patch (section 5). Whether to name agensio is the owner's choice.

## 8. Once an Asio release carries a fix

1. Turn the setting on in `src/core/worker_context.hpp` only for an Asio that has the fix, by
   `ASIO_VERSION` at compile time (the build takes the system's Asio first, Debian's and Ubuntu's
   `libasio-dev`, else fetches 1.38.2, so the version decides per build).
2. `test_worker_context` must pass with it on: it holds both cases of section 3.
3. The integration suite (`tests/proxy-streaming.sh` within it), the A/B (`bench/ab.sh <base> -P -2`)
   and `bench/laravel-compiled/profile.sh` for the system calls; the numbers into
   `docs/design-proxy-cost.md` section 6.
4. Should the maintainer decline: carrying the patch goes against the rule that Asio is used as
   published (`CLAUDE.md`, "Hard constraints"), so it would be the owner's call.
