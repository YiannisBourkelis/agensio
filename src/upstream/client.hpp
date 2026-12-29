// What every upstream exchange shares (FastCGI to php-fpm, HTTP to an origin server):
//
//  * UpstreamPool: per worker, never shared. For each upstream address it bounds the number
//    of exchanges in flight (max_connections) with an explicit queue (queue_depth,
//    queue_wait) instead of the kernel backlog, so an overloaded upstream yields an
//    immediate 503 with Retry-After rather than a hang; a share of the slots
//    (priority_reserve) is kept for requests from `priority` locations so admin paths keep
//    working under a front-page flood. Idle connections are kept for reuse.
//  * UpstreamRequest: one exchange. Takes a pool slot, connects (or reuses), sends the head
//    the derived class encoded plus the request body from memory, from a spilled temp file
//    or streamed from the client, then reads the response through the derived class's
//    decoder. The response head is collected up to head_max and parsed by the derived
//    class. With buffering on (default) the body is collected in memory and, above
//    buffer_max, spilled to an unlinked temporary file, so the upstream is released as soon
//    as it finishes and a slow client cannot hold it; with buffering off the body is pulled
//    through a StreamBody with a high-water mark. One retry on a fresh connection when a
//    reused connection dies before any byte of the head arrived, for GET/HEAD only.
//    Every failure carries an UpstreamFailure reason; timeouts map to 504, pool limits to
//    503, the rest to 502. Cancelling (the client went away) drops the connection and
//    suppresses every callback.
//  The wire protocol lives in the derived classes: FcgiRequest (fcgi_client.hpp) and
//  HttpRequest (http_client.hpp).
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

#include <asio.hpp>

#include "core/body.hpp"
#include "core/headers.hpp"
#include "core/held_bytes.hpp"
#include "file.hpp"
#include "tls_stream.hpp"
#include "upstream/options.hpp"
#include "upstream/shared_pool.hpp"

namespace agensio {

// One connection to an upstream: a plain socket, or the same socket under a TLS stream
// once start_tls() ran. I/O goes through async_read_some / async_write so the callers
// never know which; socket-level calls (options, close, shutdown) use sock().
struct UpstreamConnection {
    using Socket = asio::generic::stream_protocol::socket;
    explicit UpstreamConnection(asio::io_context& ctx) : socket(ctx) {}
    UpstreamConnection(const UpstreamConnection&) = delete;
    UpstreamConnection& operator=(const UpstreamConnection&) = delete;
    Socket socket;
#ifdef AGENSIO_HAS_TLS
    std::unique_ptr<BasicTlsStream<Socket>> tls;
    Socket& sock() noexcept { return tls ? tls->lowest_layer() : socket; }
    bool holds_bytes() const noexcept { return in_len != 0 || (tls && tls->holds_bytes()); }  // more than what was read off it
    std::uint64_t received() const noexcept { return tls ? tls->received() : 0; }             // the TLS stream's: a read hides a record's part
    template <class Buffers, class Handler>
    void async_read_some(const Buffers& b, Handler&& h) {
        if (tls) tls->async_read_some(b, std::forward<Handler>(h));
        else socket.async_read_some(b, std::forward<Handler>(h));
    }
    template <class Buffers, class Handler>
    void async_write(const Buffers& b, Handler&& h) {
        writing = true;
        if (tls) asio::async_write(*tls, b, std::forward<Handler>(h));
        else asio::async_write(socket, b, std::forward<Handler>(h));
    }
#else
    Socket& sock() noexcept { return socket; }
    bool holds_bytes() const noexcept { return in_len != 0; }
    std::uint64_t received() const noexcept { return 0; }
    template <class Buffers, class Handler>
    void async_read_some(const Buffers& b, Handler&& h) { socket.async_read_some(b, std::forward<Handler>(h)); }
    template <class Buffers, class Handler>
    void async_write(const Buffers& b, Handler&& h) {
        writing = true;
        asio::async_write(socket, b, std::forward<Handler>(h));
    }
#endif
    int family = 0;        // AF_INET, AF_INET6 or AF_UNIX of a connected socket: what another event loop needs to adopt it
    std::vector<char> in;  // bytes read from the upstream, not yet consumed
    std::size_t in_len = 0;
    bool reused = false;   // came from the idle list (retry candidate on reset)
    bool writing = false;  // a write is out, or was: its owner clears it when the last one has ended (see Drop)
    std::chrono::steady_clock::time_point released_at{};  // when it went idle

    // How a connection goes, whoever lets go of it. An operation still out holds the connection's address:
    // a write goes on step by step (Asio sends at most 64 KB in one), a TLS stream's handshake or read
    // comes back to the stream. Closing the socket only queues what such an operation does next, so a
    // connection that may have one is closed here and freed from the loop, behind it: the step then finds
    // the socket closed and ends. Until 0.1.0-alpha.173 this was the TLS stream's alone (0.1.0-alpha.151),
    // and a plain connection was freed under a write between two of its steps (tests/upload-cut.py). One
    // that has none out, as every request that was answered, is freed at once.
    struct Drop {
        void operator()(UpstreamConnection* c) const;
    };
};
using UpstreamConnectionPtr = std::unique_ptr<UpstreamConnection, UpstreamConnection::Drop>;

class UpstreamRequest;
struct Config;

// `agensio -t`: tries to connect to every upstream (1 s each) and returns one warning line
// per unreachable one, naming the reason (missing socket, permission, refused). Warnings,
// not errors: the upstream may legitimately start after us.
std::vector<std::string> check_upstreams(const Config& cfg);

class UpstreamPool {
public:
    explicit UpstreamPool(asio::io_context& ctx) : ctx_(ctx), tick_(ctx) { spares_.reserve(kSpareBuffers); }
    asio::io_context& context() noexcept { return ctx_; }

    // The store of idle connections that belong to no worker (docs/design-upstream-pool.md), the
    // server's one; nullptr: none, every upstream is this worker's own whatever its options say.
    // An upstream with options.shared_pool uses it by the rule of kDenseGap: while this worker's
    // requests to it come less than that apart on average, the origin is dense here and its idle
    // connections stay in this worker (no lock, no system call, the path of pool = "worker");
    // otherwise it is sparse and a connection goes to the store when its exchange ends and is
    // taken from there for the next. A worker's own idle connection of such an upstream that sat
    // for a tick goes there too (the origin was dense and went quiet).
    void set_shared(SharedPool* store) noexcept { shared_ = store; }
    static constexpr std::chrono::microseconds kDenseGap{1000};

    // Deadlines: an exchange records the time its current phase may take; one timer per
    // pool (this worker) ticks every kTick and fails whoever is overdue. No timer per
    // exchange: arming one per phase cost two timerfd_settime syscalls per proxied
    // request (measured: 7 syscalls per request against the static path's 2).
    static constexpr std::chrono::milliseconds kTick{250};
    void watch(UpstreamRequest* req);
    void unwatch(UpstreamRequest* req) noexcept;

    // Asks for a slot to `key`. Granted at once (the request's on_slot runs inline with an
    // idle or fresh connection), queued, or refused (pool_saturated) when the queue is full.
    void acquire(const std::string& key, const UpstreamOptions& opts, bool priority,
                 std::shared_ptr<UpstreamRequest> req);
    // A fresh connection for a retry; the slot stays held.
    UpstreamConnectionPtr fresh();
    // Gives the slot back; `conn` (if any and reusable) joins the idle list. Grants the
    // next queued request, priority ones first.
    void release(const std::string& key, const UpstreamOptions& opts, UpstreamConnectionPtr conn);
    // Removes a queued request (its wait expired or it was cancelled).
    void dequeue(const std::string& key, const UpstreamRequest* req) noexcept;

    // The read buffer of a connection, kReadBuffer bytes: a connection holds one only while an
    // exchange reads on it. `lend_buffer` gives `c` one, a spare of this worker when one waits;
    // `take_buffer` takes it back when the exchange is over, into the spares (at most
    // kSpareBuffers, 1 MB a worker) or freed. Until 0.1.0-alpha.147 a kept connection held its
    // buffer while idle: 17 KB each, 280 MB for the 16,500 connections four workers kept to
    // 2,000 origins (bench/pingora, 2026-11-14), and a connection not kept (php-fpm's default)
    // allocated and zeroed a new one per request.
    static constexpr std::size_t kReadBuffer = 16 * 1024;
    static constexpr std::size_t kSpareBuffers = 64;
    void lend_buffer(UpstreamConnection& c);
    void take_buffer(UpstreamConnection& c) noexcept;
    std::size_t spare_buffers() const noexcept { return spares_.size(); }
    // Idle connections this worker keeps, over all its upstreams (the unit tests).
    std::size_t idle_connections() const noexcept {
        std::size_t n = 0;
        for (const auto& [key, u] : upstreams_) n += u.idle.size();
        return n;
    }

    // Passive health per address, per worker (no sharing, no locks; nginx's is per worker
    // too). `pick` chooses the next member of `group` round-robin, skipping the ones marked
    // down, starting at the member after `after` (SIZE_MAX: the group's own rotation);
    // returns SIZE_MAX when every member has been tried in this exchange.
    std::size_t pick(const std::vector<UpstreamAddress>& group, const UpstreamOptions& opts,
                     std::size_t after, unsigned tried_mask);
    void mark_failure(const UpstreamAddress& a, const UpstreamOptions& opts, std::string& note);
    void mark_success(const UpstreamAddress& a, std::string& note);
    // A CGI child that had not exited when its exchange ended: reaped by the tick, killed
    // after ten seconds of not exiting.
    void reap_later(long pid);
#ifdef AGENSIO_HAS_TLS
    // One client context per distinct verify/CA setup, built on first use (system store or
    // the configured bundle). Returns nullptr with `error` set when the CA cannot be loaded.
    asio::ssl::context* tls_context(const TlsClientConfig& tc, std::string& error);
#endif

private:
    struct Waiter {
        std::shared_ptr<UpstreamRequest> req;
        bool priority = false;
    };
    struct Upstream {
        std::vector<UpstreamConnectionPtr> idle;
        std::deque<Waiter> queue;
        std::size_t active = 0;
        std::chrono::milliseconds idle_timeout{0};  // of the options that released the last connection; 0 = keep
        // pool = "shared": the store's entry of this origin (found once), when this worker last
        // asked for a connection to it, and whether that made it dense here.
        SharedPool::Entry* store = nullptr;
        std::chrono::steady_clock::time_point last_grant{};
        std::chrono::nanoseconds gap{kDenseGap * 16};  // between its requests here, averaged; starts sparse
        bool dense = false;
        std::size_t max_idle = 0;  // of the options that released the last connection
    };
    // Closes kept connections idle for longer than their upstream's idle_timeout; true when any remain.
    bool sweep_idle(std::chrono::steady_clock::time_point now);
    void arm_tick();
    static std::size_t limit_for(const UpstreamOptions& opts, bool priority) noexcept;
    void grant(const std::string& key, const UpstreamOptions& opts, Upstream& u, Waiter w);
    // A connection taken from the store into this worker's loop, nullptr when it holds none alive.
    UpstreamConnectionPtr adopt(Upstream& u, std::chrono::steady_clock::time_point now);
    // `conn` out of this worker's loop and into the store; false (and `conn` closed) when it cannot go.
    bool donate(Upstream& u, UpstreamConnectionPtr conn, std::size_t max_idle, std::chrono::milliseconds idle_timeout);

    void tick();

    struct Health {
        unsigned failures = 0;
        std::chrono::steady_clock::time_point down_until{};
        std::chrono::steady_clock::time_point marked{};
    };
    Health& health(const UpstreamAddress& a) { return health_[a.key]; }

    asio::io_context& ctx_;
    std::unordered_map<std::string, Upstream> upstreams_;
    SharedPool* shared_ = nullptr;
    bool gave_ = false;  // this worker handed a connection to the store: its tick helps sweep it
    std::vector<std::vector<char>> spares_;  // read buffers no connection holds, each kReadBuffer bytes
    std::unordered_map<std::string, Health> health_;
    std::unordered_map<const void*, unsigned> rotation_;  // round-robin position per group
    std::vector<std::pair<long, std::chrono::steady_clock::time_point>> children_;  // pids to reap, since when
#ifdef AGENSIO_HAS_TLS
    std::unordered_map<std::string, std::unique_ptr<asio::ssl::context>> tls_contexts_;
#endif
    std::vector<UpstreamRequest*> watched_;  // exchanges with a deadline; swap-removed by index
    asio::steady_timer tick_;
    bool ticking_ = false;
};

// The request body as the client sends it.
struct UpstreamBodyInput {
    std::string memory;        // whole body, or the first request_buffer_max bytes before a spill
    File spill;                // the rest of the body when it did not fit in memory
    std::uint64_t size = 0;    // total bytes (memory + spill), or the declared length when streaming
    bool size_known = true;    // streaming: false when the client sent it chunked
    StreamBody* stream = nullptr;  // request_buffering off: pulled chunk by chunk from the client
};

// What the handler gets back.
struct UpstreamResult {
    UpstreamFailure failure = UpstreamFailure::none;  // none: `status`, `headers` and the body are valid
    std::error_code error;                            // the OS/asio error behind the failure, if any
    std::uint64_t head_bytes = 0;                     // response bytes seen before a failure (diagnostics)
    int status = 200;
    std::string head;         // the response head bytes; `headers` are views into it
    Headers headers;          // every field but the status
    std::string body;         // buffered body (buffering on, at most buffer_max bytes)
    HeldBytes held;           // body's share of the worker's memory for waiting answers
    File spill;               // the body when it did not fit: a temp file without a name
    std::uint64_t body_size = 0;
    bool streamed = false;    // the body comes through body_source() (buffering off, or the spill cap was hit)
    bool upgraded = false;    // HTTP 101: no body, the connection is now a tunnel (take_connection())
    std::string stderr_text;  // FastCGI: FCGI_STDERR output (capped), for the error log
    // A script's Content-Length its body did not have (UpstreamRequest::hold_script_length): what it
    // declared and what it sent, both 0 when they agreed. Shorter is the failure short_body; longer,
    // the answer was cut to the declared length and these say so for the handler's warning.
    std::uint64_t script_declared = 0, script_sent = 0;
};

class UpstreamRequest : public std::enable_shared_from_this<UpstreamRequest> {
public:
    using Completion = std::function<void(UpstreamResult&)>;

    // `group`: the addresses to try (a proxy group, or the one FastCGI socket); the first
    // pick is the pool's round-robin, failures before any response byte move to the next.
    UpstreamRequest(UpstreamPool& pool, const std::vector<UpstreamAddress>& group, const UpstreamOptions& options,
                    const TlsClientConfig* tls = nullptr);
    virtual ~UpstreamRequest();

    // The address this exchange talked to (for logs).
    const UpstreamAddress& address() const noexcept { return address_; }
    // Called once from the pool's tick when the exchange has been in flight for a tick
    // (250 ms) and is still running: the connection then starts watching its client for
    // EOF (E9). Fast exchanges never pay for it. `gen` is handed back to the callback.
    using SlowFn = void (*)(void* ctx, unsigned gen);
    void on_slow(SlowFn fn, void* ctx, unsigned gen) noexcept {
        slow_fn_ = fn;
        slow_ctx_ = ctx;
        slow_gen_ = gen;
    }
    void notify_slow(std::chrono::steady_clock::time_point now) {
        if (!slow_fn_ || now - started_ < UpstreamPool::kTick) return;
        SlowFn fn = slow_fn_;
        slow_fn_ = nullptr;
        fn(slow_ctx_, slow_gen_);
    }
    // Health notes produced along the way ("marked down ..."), for the error log.
    const std::string& health_note() const noexcept { return note_; }

    // Client gone: drop everything, no callbacks. A pull in flight is answered with
    // operation_aborted from the loop, never inside the call: the reader may be closing. An
    // exchange that has ended (finished, failed) is left as it is.
    void cancel() noexcept;
    // The reader of the streamed body is gone before its end (its client left, its stream was
    // reset, its connection closed): cancelled, unless the exchange has ended, or the answer has no
    // body (HEAD, 204, 304) or the reader took the whole body the origin declared: the end of such
    // an exchange is on its way (a FastCGI END_REQUEST, a CGI child's exit; what a script sends past
    // its length is dropped as it comes, store_body), and it finishes on its own, keeping its
    // connection and letting the script run to its end. Before
    // 0.1.0-alpha.140 nothing ended such an exchange: it read on to its read-ahead, stopped, and
    // was freed without giving its slot back to the pool (fuzz_h2_bodies, 2026-11-07).
    void reader_gone() noexcept;

    // Streaming mode: the response body as a pull source (valid after `done` ran). `head`: the
    // request was a HEAD, so the answer has no body to read (nor has a 204 or 304).
    std::unique_ptr<StreamBody> body_source(bool head);

    // A script's answer (FastCGI, CGI; called before start): the Content-Length a script writes is a
    // field of its own, not the framing, and the answer is held to it as nginx holds it (since 1.19.1,
    // its ticket 1695). Whole before its head goes on (buffered, or streamed within the read that
    // brought the head), one short of it is a 502 (short_body) and one longer is cut to it; streamed,
    // the writer holds it, and one that ends short fails its pull with short_body, the cut body's
    // error-log line naming both lengths. Until 0.1.0-alpha.149 a buffered answer went out with the
    // length counted, a download that died mid-way as a complete file (the alpha.148 report, F4).
    // `head`: a HEAD's answer declares the GET's length and has no body.
    void hold_script_length(bool head) noexcept {
        script_length_ = true;
        head_request_ = head;
    }
    // A streamed script answer: called once the script has ended, when it sent more than it declared
    // (the surplus was dropped, never sent), so the error log says so as it does for a whole answer.
    // Until 0.1.0-alpha.150 only a whole one was told (the alpha.149 report's note).
    using SurplusFn = std::function<void(std::uint64_t declared, std::uint64_t sent)>;
    void on_surplus(SurplusFn fn) { surplus_fn_ = std::move(fn); }
    // What ended a streamed answer early, for the error log of the connection that was sending it:
    // "proxy 127.0.0.1:3000 read_timeout after 2008 bytes of the answer (Connection timed out): no
    // bytes for 8 s (proxy.read_timeout)". Empty unless the exchange failed.
    std::string failure_text() const;
    asio::io_context& context() noexcept { return pool_.context(); }  // the worker's loop, the exchange's own
    // After a 101: the origin connection, with any bytes that followed the head still in
    // its `in` buffer. The exchange is over; the pool slot was already given back.
    UpstreamConnectionPtr take_connection() noexcept { return std::move(conn_); }

    // Called by the pool.
    void on_slot(UpstreamConnectionPtr conn);
    void on_queue_refused(UpstreamFailure why);
    void on_tick(std::chrono::steady_clock::time_point now);  // fails the exchange when its phase is overdue
    std::size_t watch_index = SIZE_MAX;                       // position in the pool's watch list

protected:
    // The derived class calls this once its head is ready: encodes the head (and, when the
    // whole body is in memory, the body right behind it) and takes a pool slot. `done` runs
    // once, on the worker thread: with buffering when the whole response is in (or on
    // error), without buffering as soon as the head is parsed (the body then comes through
    // body_source()). `retry_ok`: GET/HEAD, may be resent once.
    void begin(UpstreamBodyInput body, bool priority, bool retry_ok, Completion done);

    // ---- the wire protocol, supplied by the derived class ----
    // The request head into `out` (the body follows through encode_body_chunk).
    virtual void encode_head(std::string& out) = 0;
    // `bytes` of the request body (possibly empty) and, when `last`, whatever ends it.
    virtual void encode_body_chunk(std::string& out, std::string_view bytes, bool last) = 0;
    // Consumes what it can of conn_->in (call consume(n) for used bytes; feed_head() for
    // head bytes, store_body() for body bytes, finish() / fail() to end). Returns false when
    // the exchange ended inside the call.
    virtual bool decode() = 0;
    // The response head from the bytes collected so far.
    enum class HeadStatus { complete, incomplete, error };
    virtual HeadStatus parse_head(std::string_view in, int& status, Headers& headers, std::size_t& length) = 0;
    // EOF from the upstream while receiving: true when that legitimately ended the
    // response (HTTP close-delimited bodies); false means closed_early.
    virtual bool on_eof() { return false; }
    // The peer may end with its request body unread: a CGI script (RFC 3875 4.2). Its input and output
    // are one unix socket, which, closed with bytes unread, resets its peer: a reset is then the end of
    // its output, as EOF is, and a write it refuses the end of the body, its output read as usual.
    virtual bool body_optional() const noexcept { return false; }
    bool output_ended(const std::error_code& ec) const noexcept {
        return ec == asio::error::eof || (ec == asio::error::connection_reset && body_optional());
    }
    // A write of the request body the peer refused, where it may leave the body unread: the body ends
    // there and the answer is read. False when that is not the case: the exchange has failed.
    bool body_refused(const std::error_code& ec);
    // Whether the connection may serve another exchange after this one.
    virtual bool keep_alive_ok() const noexcept { return true; }
    // The answer's body length as its head declares it: its Content-Length, when that is a number
    // (a script's field is not checked before, so one that is not a number declares nothing). The
    // HTTP client declares none for an answer a transfer coding frames.
    virtual bool declared_length(std::uint64_t& out) const noexcept;
    // Opens the connection for a fresh slot: connects the socket (default) or, for CGI,
    // spawns the process; ends with connected() or fail().
    virtual void connect();
    void connected();  // the connection is open: send the head
    // The whole request body went out (CGI shuts the child's stdin here).
    virtual void on_body_sent() {}
    // The exchange is over, successfully or not (CGI reaps its child here).
    virtual void on_end(bool ok) { (void)ok; }
    // For the error log: the table of the location's keys ("proxy", "fastcgi", "cgi") and what the
    // exchange talked to (the origin, the FastCGI socket, the script).
    virtual const char* kind() const noexcept { return "upstream"; }
    virtual std::string peer() const { return address_.key; }

    // ---- helpers for decode() ----
    // Head bytes: collects up to head_max and parses; `used` is how much of `bytes` the
    // head took (the rest is body). complete runs deliver_head() when not buffering.
    HeadStatus feed_head(std::string_view bytes, std::size_t& used);
    // Forget a parsed head (HTTP 1xx interim responses) and collect the next one.
    void reset_head();
    bool store_body(std::string_view bytes);
    void consume(std::size_t n) noexcept;  // drops n bytes from the front of conn_->in
    void finish();
    void finish_upgraded();  // 101: the slot goes back, the connection stays for take_connection()
    void fail(UpstreamFailure why, std::error_code ec);
    // The head parsed, but the answer it describes cannot be relayed (a Content-Length that is not a
    // number, a 101 nobody asked for): the exchange fails as a whole, a 502 whatever the location's
    // buffering, and the head never goes on (RFC 9112 6.3: a proxy discards such a response).
    void refuse_head(UpstreamFailure why);
    bool head_done() const noexcept { return head_done_; }
    // Body bytes that need no decoding, for a read straight into the reader's buffer
    // (docs/design-proxy-streaming.md 4.2): how many the origin still owes of such a body (0: the
    // body is framed, a chunked one or FastCGI records, and goes through decode()), and the count
    // of a read taken that way; true when it was the body's last byte.
    virtual std::size_t raw_body_left() const noexcept { return 0; }
    virtual bool raw_body_took(std::size_t n) {
        (void)n;
        return false;
    }
    // 4.3, buffering: a body of `remaining` more bytes (its Content-Length less what came with the
    // head) gets its place in result_.body at once and is read straight into it, when it fits
    // buffer_max. The derived class calls it with its connection's buffer consumed; the reads are
    // counted through raw_body_took().
    void body_into_place(std::uint64_t remaining);

    UpstreamOptions options_;
    UpstreamConnectionPtr conn_;
    UpstreamResult result_;
    UpstreamBodyInput body_;
    UpstreamPool& pool_;

private:
    class Source;
    enum class Phase { queued, connecting, sending, sending_body, receiving, finished, failed, cancelled };

    void handshake();  // TLS to the origin, after connect; then send_head
    void quick_ack() noexcept;
    void use_place();     // on_slot: send_on_kept or connect
    void send_on_kept();  // what lies in a kept connection is no answer; then send_head
    void send_head();
    void send_body_next();
    void body_sent();
    void read_more();
    void read_into_buffer();
    void on_read(const asio::error_code& ec, std::size_t n);
    void leave_connection() noexcept;
    bool whole_as_declared() const noexcept;  // the collected body is what the head's Content-Length says (4.1)
    bool held_to_script_length();  // finish(), a script's whole answer: false when it failed short_body
    void read_direct(std::size_t left);       // into the waiting pull's buffer (4.2)
    void read_into_place();                   // into result_.body (4.3)
    void on_data(std::size_t n);
    bool try_retry(std::error_code ec);
    void arm(std::chrono::milliseconds d);
    void deliver_head();
    void pull(char* buf, std::size_t len, StreamBody::ReadHandler handler);
    bool ready() const noexcept;  // a pull now would be answered at once (Source::ready)
    void abandon_waiter() noexcept;  // the pull's reader is gone (Source::abandon_read)
    void drop_waiter() noexcept;     // the same when the source itself goes: the handler released from the loop
    void satisfy_waiter();
    void release_connection(bool reusable);

    bool try_next_address(UpstreamFailure why);  // another member of the group, when allowed

    const TlsClientConfig* tls_ = nullptr;
    const std::vector<UpstreamAddress>* group_ = nullptr;
    std::size_t member_ = SIZE_MAX;   // index of address_ in the group
    unsigned tried_ = 0;              // bit per member tried in this exchange
    UpstreamAddress address_;
    std::string note_;
    bool sent_any_ = false;           // bytes went to this address: a retry is only for idempotent requests
    std::chrono::steady_clock::time_point deadline_{};  // when the current phase becomes a timeout
    std::chrono::steady_clock::time_point started_{};   // begin(): for the slow notification
    SlowFn slow_fn_ = nullptr;
    void* slow_ctx_ = nullptr;
    unsigned slow_gen_ = 0;
    std::string out_;           // the encoded head (+ body when in memory); kept for a retry
    std::string body_chunk_;    // one body chunk, framed, from the spill file / client stream
    std::string stream_chunk_;  // one client-body chunk in flight (request_buffering off)
    std::uint64_t body_pos_ = 0;  // bytes of the spill file already sent
    bool priority_ = false;
    bool retry_ok_ = false;
    unsigned attempts_ = 0;
    Completion done_;
    Phase phase_ = Phase::queued;
    bool head_done_ = false;
    bool head_refused_ = false;  // refuse_head(): no head goes on, streamed or not
    bool script_length_ = false;  // hold_script_length()
    SurplusFn surplus_fn_;        // on_surplus()
    bool head_request_ = false;   // hold_script_length(head)
    bool head_delivered_ = false;
    // Streaming mode (from the start, or after the temp-file cap switched to it).
    std::uint64_t spilled_ = 0;      // bytes in result_.spill
    std::uint64_t spill_read_ = 0;   // bytes of result_.spill already handed to a pull
    std::string pending_;    // body bytes not yet pulled
    std::size_t pending_pos_ = 0;
    std::uint64_t delivered_ = 0;  // body bytes handed to pulls (reader_gone)
    std::uint64_t declared_ = 0;   // the body's Content-Length, when body_source() found one
    bool sized_ = false;
    bool bodiless_ = false;        // a HEAD's answer, a 204 or 304: nothing for a reader to take
    bool reading_ = false;
    bool looking_ = false;    // inside send_on_kept(): what the read finds was there before the request
    unsigned use_ = 0;        // which connection of this exchange's a read belongs to (leave_connection)
    bool early_ = false;      // a read ended before the request body had gone out: its result, for body_sent()
    std::error_code early_error_;
    std::size_t early_bytes_ = 0;
    static constexpr unsigned kInlineReads = 8;  // reads armed in a row before the next goes through the loop (read_more)
    unsigned inline_reads_ = 0;
    bool in_data_ = false;  // inside on_data(): defers read_more() from re-entrant pulls
    bool direct_ = false;   // the read in flight goes into the waiter's buffer (4.2)
    std::size_t place_left_ = 0;  // bytes of a buffered body still to read into result_.body (4.3)
    struct Waiter {
        char* buf = nullptr;
        std::size_t len = 0;
        StreamBody::ReadHandler handler;
    } waiter_;
    static constexpr std::size_t kHighWater = 256 * 1024;  // stop reading the upstream when this much is pending
    static constexpr std::size_t kBodyChunk = 64 * 1024;
};

}  // namespace agensio
