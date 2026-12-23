// One network step under a time limit, for the clients that block a thread or a child of their own,
// never a worker: the installer's download (services/fetch.cpp) and the ACME orders
// (services/acme.cpp). Asio's synchronous socket calls wait in poll() with no limit once a read or a
// write would block (socket_ops::sync_recv and sync_send, Asio 1.38.2), so SO_RCVTIMEO and SO_SNDTIMEO
// end one system call and nothing more. Until 0.1.0-alpha.158 both clients relied on them: a server
// that accepted the connection and then sent nothing held a download until the root helper's
// twenty minutes for the install ran out (the server's own install thread, without the helper, for
// good), and the ACME thread for good, so no certificate was renewed again until a restart (the
// memory-safety review of 2026-11-19, N8). Each step is now the asynchronous operation, run on the
// caller's own io_context until it completes or its time is up; then the socket is closed, which ends
// the operation, and the step answers asio::error::timed_out. A step given a `stop` ends the same way
// soon after it is set, with asio::error::operation_aborted (the ACME orders, whose thread a stop of the
// server waits for).
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>

#include <asio/error.hpp>
#include <asio/io_context.hpp>

namespace agensio::timed_io {

inline constexpr std::chrono::milliseconds kStopCheck{100};  // how often a wait looks at its `stop`

// Begins the operation with `start(done)`, where the operation's handler calls `done(ec)`, and runs
// `io` for at most `limit`, or until `stop`. Then `close()` closes the socket under the operation, and
// `io` runs until its handler has run (with operation_aborted), before this frame's locals go.
template <class Start, class Close>
asio::error_code run(asio::io_context& io, std::chrono::steady_clock::duration limit, Start&& start, Close&& close,
                     const std::atomic<bool>* stop = nullptr) {
    using std::chrono::steady_clock;
    bool finished = false;
    asio::error_code result;
    start([&finished, &result](const asio::error_code& ec) {
        finished = true;
        result = ec;
    });
    io.restart();
    const auto until = steady_clock::now() + limit;
    while (!finished && !io.stopped() && !(stop && *stop)) {
        const steady_clock::duration left = until - steady_clock::now();
        if (left <= steady_clock::duration::zero()) break;
        io.run_for(stop ? std::min<steady_clock::duration>(left, kStopCheck) : left);
    }
    if (finished) return result;
    close();
    io.restart();
    io.run();
    if (stop && *stop) return asio::error::operation_aborted;
    return asio::error::timed_out;
}

}  // namespace agensio::timed_io
