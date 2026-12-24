// A socket operation whose bytes are there already, or whose socket has room, completes at once, inside the
// call that started it: a trip through the event loop is saved, a good part of what a small request costs
// (CLAUDE.md, "Inline completions"). Its handler may start the next operation, which completes at once too,
// and so on: while neither side makes the server wait, every step runs inside the one before it.
//
// Nothing but a count in each loop bounded that, and loops were written without one. Until 0.1.0-alpha.169 a
// tunnel (a WebSocket) between two sides that kept up ran the worker's stack out after some 85 MB and ended
// the server; over TLS, where a record of one byte is a step of its own, a few megabytes did it, in a tunnel, in
// what a client sends after an HTTP/2 GOAWAY, or in a request head of 45 KB. A client that sent nothing but
// TLS key updates held its worker for as long as it went on.
//
// The bound is here now, once for every operation: at most kMaxInlineSteps run inside one another, and the
// next goes through the loop, where the worker's other connections have their turn. The counts of the loops
// themselves stay: they are about that turn.
#pragma once

#include <concepts>
#include <utility>

#include <asio/bind_immediate_executor.hpp>
#include <asio/post.hpp>

namespace agensio {

inline constexpr unsigned kMaxInlineSteps = 32;  // more than eight requests answered in a row take (kInlineBudget)

// One step while it runs, counted for its thread.
class InlineStep {
public:
    InlineStep() noexcept { ++depth_; }
    ~InlineStep() { --depth_; }
    InlineStep(const InlineStep&) = delete;
    InlineStep& operator=(const InlineStep&) = delete;

    static bool room() noexcept { return depth_ < kMaxInlineSteps; }

private:
    static inline thread_local constinit unsigned depth_ = 0;
};

// The step that found no room. A function of its own: it is met once in thousands of steps, and in the middle of
// every handler it pushed the code of the common ones apart (HTTP/2 at ten streams a connection: the same
// instructions, 6 % more cycles).
template <class Ex, class F>
[[gnu::noinline, gnu::cold]] void post_step(const Ex& ex, F&& f) {
    asio::post(ex, std::forward<F>(f));
}

// The executor an operation that completed at once is given to: `Ex`, the worker's own, which runs it where it
// stands, while there is room.
template <class Ex>
class InlineExecutor {
public:
    // From an `Ex` itself, nothing that converts to one: any_io_executor takes any executor, this one too.
    template <std::same_as<Ex> E>
    explicit InlineExecutor(const E& ex) noexcept : ex_(ex) {}

    template <class F>
    void execute(F&& f) const {
        if (!InlineStep::room()) [[unlikely]] {
            post_step(ex_, std::forward<F>(f));
            return;
        }
        const InlineStep step;
        ex_.execute(std::forward<F>(f));
    }

    friend bool operator==(const InlineExecutor& a, const InlineExecutor& b) noexcept { return a.ex_ == b.ex_; }
    friend bool operator!=(const InlineExecutor& a, const InlineExecutor& b) noexcept { return !(a == b); }

private:
    Ex ex_;
};

// The handler of an operation that may complete inside the call that starts it.
template <class Ex, class F>
auto bind_inline(const Ex& ex, F&& f) {
    return asio::bind_immediate_executor(InlineExecutor<Ex>(ex), std::forward<F>(f));
}

}  // namespace agensio
