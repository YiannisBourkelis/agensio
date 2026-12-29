// One HTTP/2 client connection (RFC 9113): the I/O loop, the frame dispatch, the stream
// table, the request assembly from HPACK, flow control on the receiving side, the
// timeouts, and the two misbehaviour budgets (docs/design-http2.md section 6). Created by
// Http1Connection when the handshake selected "h2" through ALPN, or when a plain listener
// with "h2c" in [server] protocols received the connection preface. Every stream drives
// the same Dispatcher and handlers as HTTP/1; the Http2Writer turns their Responses into
// frames. Nothing here is shared with HTTP/1 at run time: HTTP/1 pays for none of it.
#pragma once

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <asio.hpp>

#include "config.hpp"
#include "core/body.hpp"
#include "core/fields.hpp"
#include "core/forwarded.hpp"
#include "core/inline_steps.hpp"
#include "core/log_exclude.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "handlers/dispatch.hpp"
#include "http2/frame.hpp"
#include "http/request_assembly.hpp"
#include "http/stream_pool.hpp"
#include "http2/hpack.hpp"
#include "http2/settings.hpp"
#include "http2/stream.hpp"
#include "http2/writer.hpp"
#include "net/acked_bytes.hpp"
#include "server.hpp"
#include "services/log.hpp"

namespace agensio::h2 {

template <class Socket>
class Http2Connection : public std::enable_shared_from_this<Http2Connection<Socket>>, private BodyOwner, public PeerSource, private Goodbye {
public:
    using Writer = Http2Writer<Socket, Http2Connection>;
    static constexpr std::uint32_t kMaxFramePayload = 16384;         // what we advertise and accept
    static constexpr std::uint32_t kHeaderTableSize = 4096;          // SETTINGS_HEADER_TABLE_SIZE
    static constexpr std::uint32_t kConnectionWindow = 1u << 20;     // what we let the peer send in total
    static constexpr std::uint32_t kStreamWindowMax = 1u << 20;      // the most one stream is granted for a body
    static constexpr unsigned kMaxContinuations = 8;                 // CONTINUATION frames per header block
    static constexpr unsigned kGlitchBudget = 100;                   // misbehaviour points before the close
    static constexpr unsigned kGlitchSoft = 75;                      // GOAWAY first: a broken client may reconnect
    static constexpr unsigned kControlRate = 10;                     // PING / SETTINGS per second before they count
    static constexpr unsigned kRecentClosed = 8;                     // ids of streams we reset, tolerated for a while
    static constexpr unsigned kResetSent = 32;                       // ids of streams we sent RST_STREAM on: their frames in flight are discarded
    static constexpr std::uint64_t kDrainAfterResponse = 65536;      // body bytes still taken after a response; more is cut short
    static constexpr std::uint64_t kLingerMax = 2 * kConnectionWindow;  // read and dropped after the last frame: all a client may have on its way, twice
    static constexpr unsigned kInlineBudget = 8;                     // reads completed inline before yielding to the loop
    static constexpr std::chrono::seconds kShedAfter{2};             // idle this long: buffers go, readiness brings them back

    // `initial` holds bytes the HTTP/1 connection had already read (the preface and
    // whatever followed, h2c); on ALPN it is empty.
    Http2Connection(Socket&& socket, Worker& worker, std::shared_ptr<const Generation> gen, const Listener* listener,
                    const Config& cfg, Dispatcher& dispatcher, std::shared_ptr<const CertNames> cert_names,
                    std::string_view initial)
        : socket_(std::move(socket)),
          worker_(worker),
          gen_(std::move(gen)),
          listener_(listener),
          cert_names_(std::move(cert_names)),
          live_(&gen_->cfg),
          cfg_(cfg),
          dispatcher_(dispatcher),
          timer_(worker.ctx),
          idle_timeout_(std::chrono::seconds(live_->idle_timeout_s)),  // the generation's: reloads apply
          body_timeout_(std::chrono::seconds(live_->body_timeout_s)),
          in_(kMaxFramePayload + kFrameHeaderSize),
          decoder_(kHeaderTableSize),
          writer_(socket_, *this, worker.ctx, cfg) {
        worker_.connections.fetch_add(1, std::memory_order_relaxed);
        worker_.goodbyes.insert(this);
        // After ALPN nothing was read yet, and an empty view may hold a null pointer, which
        // memcpy may not be given even for no bytes (UBSan, fuzz_h2_conn 2026-10-12).
        if (!initial.empty() && initial.size() <= in_.size()) {
            std::memcpy(in_.data(), initial.data(), initial.size());
            in_len_ = initial.size();
        }
    }
    Http2Connection(const Http2Connection&) = delete;
    Http2Connection& operator=(const Http2Connection&) = delete;
    ~Http2Connection() override {
        worker_.connections.fetch_sub(1, std::memory_order_relaxed);
        worker_.goodbyes.erase(this);
        if (idle_counted_) worker_.idle.fetch_sub(1, std::memory_order_relaxed);
        ++worker_.sheds;  // freed buffers: the worker's next trim gives the pages back
    }

    void start() {
        last_activity_ = last_progress_ = std::chrono::steady_clock::now();
        arm_timer();
        // Our SETTINGS and the connection window go first (RFC 9113 3.4).
        std::string frames;
        const SettingPair pairs[] = {
            {setting_header_table_size, kHeaderTableSize},
            {setting_max_concurrent_streams, live_->http2.max_concurrent_streams},
            {setting_initial_window_size, kDefaultWindow},
            {setting_max_frame_size, kMaxFramePayload},
            {setting_max_header_list_size, static_cast<std::uint32_t>(live_->max_header_size)},
            {setting_no_rfc7540_priorities, 1},
        };
        append_settings(frames, pairs);
        append_window_update(frames, 0, kConnectionWindow - kDefaultWindow);
        conn_recv_grant_ = kConnectionWindow;
        writer_.control(frames);
        if (in_len_ > 0) {  // the bytes read before the hand-over: a read's worth of frames
            worker_.state.now = std::time(nullptr);
            in_read_ = true;
            process_frames();
            in_read_ = false;
        }
        else do_read();
    }

    // ---- what the writer calls ----

    WorkerState& worker_state() noexcept { return worker_.state; }
    void touch() noexcept { last_activity_ = last_progress_ = std::chrono::steady_clock::now(); }
    std::chrono::steady_clock::time_point last_activity() const noexcept { return last_activity_; }
    // The clock as of the socket event being handled: a read's frame loop runs in
    // microseconds, so every stream it opens or answers takes the timestamp read once at
    // the read (it was four clock reads per request). A completion from elsewhere (an
    // upstream's answer) reads the clock itself.
    std::chrono::steady_clock::time_point clock_now() const noexcept {
        return in_read_ ? last_activity_ : std::chrono::steady_clock::now();
    }

    // A stream's END_STREAM reached the kernel: log it, tell a client still sending its
    // body to stop (RFC 9113 8.1.1: RST_STREAM(NO_ERROR) after a complete response), free it.
    void on_stream_written(H2Stream& s) {
        log_request(s);
        if (s.has_body && s.state == StreamState::open && (!s.body_done || s.body_refused)) {
            // The request body is still coming. A small remainder is taken and dropped so the
            // client's view of the stream stays clean; a large or unbounded one is cut short
            // with RST_STREAM(NO_ERROR), which RFC 9113 8.1.1 provides for this case. A body
            // refused for its size (body_refused) is always the latter.
            const bool large = s.body_received > s.body_limit ||
                               (s.length_known && s.content_length - s.body_received > kDrainAfterResponse);
            if (!large) {
                s.state = StreamState::half_closed_local;
                s.since = last_activity_;  // the write's completion, just taken
                maybe_finish();
                return;
            }
            send_rst(s.id, ErrorCode::no_error, "response complete before the request body", &s);
        }
        close_stream(s);
        maybe_finish();
    }

    // The writer finished a cycle with nothing more to send.
    void after_write() {
        if (closing_after_write_ && writer_.idle()) begin_linger();
    }

    // The writer's control frames passed their bound behind a write the client does not take
    // (Http2Writer::kControlMax, RFC 9113 10.5): no last frame, which would wait behind that write
    // too. The frame loop ends at once and the close follows on the next turn: whoever queued the
    // frame goes on with its own work (begin_request dispatches its stream after the WINDOW_UPDATE).
    [[gnu::cold, gnu::noinline]] void control_overflow(std::size_t queued) {
        if (closed_) return;
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info("http2 " + remote_text() + ": closing, " + std::to_string(queued) +
                      " bytes of control frames queued behind a write the client does not take");
        closing_after_write_ = true;
        auto self = this->shared_from_this();
        asio::post(worker_.ctx, [self] { self->close(); });
    }

    // A body source failed or ended short: the client sees the stream cut, not a false end. An
    // exchange's failure is named with its key at error, as a buffered answer's 502 or 504 is
    // (0.1.0-alpha.142, the alpha.141 report's F3: before, an answer cut by read_timeout was this
    // info line alone).
    void on_stream_failed(H2Stream& s, std::error_code ec = {}) {
        if (ErrorLog* log = dispatcher_.error_log()) {
            const auto* body = std::get_if<std::unique_ptr<StreamBody>>(&s.stream.response.body);
            const std::string why = ec && body && *body ? (*body)->failure() : std::string();
            if (!why.empty() && log->enabled(LogLevel::error))
                log->error("http2 " + remote_for(&s) + " " + stream_text(s) + ": the answer was cut mid-stream: " + why);
            else if (why.empty() && log->enabled(LogLevel::info))
                log->info("http2 " + remote_for(&s) + " " + stream_text(s) + ": response body failed mid-stream" +
                          (ec ? " (" + ec.message() + ")" : std::string()));
        }
        reset_failed(s);
    }

    // A file's answer cut at body byte `at` of `size`: the read failed (`error`, its errno) or the file
    // ended there (0). At warn, as HTTP/3 says it: the cause is on the server's side, and the client
    // sees no more than the reset (the alpha.162 report's F7: an info line without the byte or the cause).
    [[gnu::cold, gnu::noinline]] void on_file_cut(H2Stream& s, std::uint64_t at, std::uint64_t size, int error) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn))
            log->warn("http2 " + remote_for(&s) + " " + stream_text(s) + ": the answer was cut at byte " + std::to_string(at) + " of " +
                      std::to_string(size) + ": " + file_cut_cause(error) + "; the stream was reset (INTERNAL_ERROR)");
        reset_failed(s);
    }

    void reset_failed(H2Stream& s) {
        send_rst(s.id, ErrorCode::internal_error, "");
        log_request(s);
        close_stream(s);
        maybe_finish();
    }

    // A stream closed while its bytes or its pull were still in flight: back to the pool now.
    void release_deferred(H2Stream& s) {
        if (writer_.in_flight(s) || s.pulling) return;
        s.defer_release = false;
        release(s);
        maybe_finish();
    }

#ifdef AGENSIO_FUZZ_HOOKS
    // Fuzz builds only (tests/fuzz/fuzz_h2_conn.cpp): the connection made `d` older, every time
    // it keeps moved back as if the clock had moved forward, then what the timer does when it
    // fires, at once. The clock itself is untouched, so the release build is the same code.
    // A time point added to the connection or its streams belongs here too.
    void fuzz_age(std::chrono::steady_clock::duration d) {
        if (closed_) return;
        last_activity_ -= d;
        last_progress_ -= d;
        noted_ -= d;
        stall_since_ -= d;
        block_since_ -= d;
        reset_window_ -= d;
        ping_rate_.first -= d;
        settings_rate_.first -= d;
        for (auto& s : streams_.all()) {
            s->since -= d;
            s->noted -= d;
        }
        check_timeouts();
    }
#endif

    void close() {
        if (closed_) return;
        closed_ = true;
        asio::error_code ec;
        timer_.cancel();
        writer_.reset();
        for (auto& s : streams_.all()) {
            ++s->gen;
            if (s->upstream) {
                s->upstream->reader_gone();
                s->upstream.reset();
            }
            if (s->dispatched && !s->logged) log_request(*s);  // the client went away, answered or not
            if (s->pending_handler) {
                auto h = std::move(s->pending_handler);
                s->pending_handler = nullptr;
                h(asio::error::operation_aborted, 0);
            }
        }
        if (lowest().is_open()) {
            if constexpr (IsTlsStream<Socket>::value) socket_.shutdown_notify();
            lowest().shutdown(asio::ip::tcp::socket::shutdown_both, ec);
            lowest().close(ec);
        }
    }

private:
    // ---- reading ----

    auto& lowest() { return socket_.lowest_layer(); }
    template <class F>
    auto immediate(F&& f) {
        return bind_inline(worker_.ctx.get_executor(), std::forward<F>(f));
    }

    void do_read() {
        if (closed_ || read_pending_) return;
        if (in_len_ >= in_.size()) {  // cannot happen: a frame over the limit is refused before it is buffered
            connection_error(ErrorCode::internal_error, "receive buffer full");
            return;
        }
        read_pending_ = true;
        auto self = this->shared_from_this();
        socket_.async_read_some(asio::buffer(in_.data() + in_len_, in_.size() - in_len_),
                                immediate([self](const asio::error_code& ec, std::size_t n) { self->on_read(ec, n); }));
    }

    void on_read(const asio::error_code& ec, std::size_t n) {
        read_pending_ = false;
        if (closed_) return;
        if (idle_counted_ && !ec) {  // bytes after an idle spell: no longer idle
            idle_counted_ = false;
            worker_.idle.fetch_sub(1, std::memory_order_relaxed);
        }
        if (shedding_) {  // the idle tick cancelled this read to drop the buffer
            shedding_ = false;
            if (ec == asio::error::operation_aborted) {
                std::vector<char>().swap(in_);
                // TLS: the stream's own buffers, as HTTP/1 gives them back; not under a write in flight,
                // whose record OpenSSL's write buffer holds (the next shed finds it done).
                if constexpr (requires { socket_.shed(); }) {
                    if (!writer_.writing()) socket_.shed();
                }
                wait_readable();
                return;
            }
            // Bytes arrived first: served as usual, the buffer stays.
        }
        if (ec) {
            close();  // the client is gone: every exchange in flight is cancelled with it
            return;
        }
        if (linger_) {  // waiting for the peer to take the GOAWAY and hang up
            in_len_ = 0;
            if ((lingered_ += n) <= kLingerMax) do_read();  // past it the socket's own buffer fills, and the timer closes
            return;
        }
        in_len_ += n;
        last_activity_ = std::chrono::steady_clock::now();
        worker_.state.now = std::time(nullptr);  // the Date of every answer of this read
        in_read_ = true;
        process_frames();
        in_read_ = false;
    }

    // An idle connection holds no receive buffer: the socket's readiness is awaited instead,
    // and the buffer comes back (16 KB, once) when bytes are there to read.
    void wait_readable() {
        read_pending_ = true;
        auto self = this->shared_from_this();
        lowest().async_wait(asio::ip::tcp::socket::wait_read, [self](const asio::error_code& ec) {
            self->read_pending_ = false;
            if (self->closed_) return;
            if (ec) {
                self->close();
                return;
            }
            self->in_.resize(kMaxFramePayload + kFrameHeaderSize);
            self->last_activity_ = std::chrono::steady_clock::now();
            self->do_read();
        });
    }

    // Idle for kShedAfter: what an idle connection does not need goes (the pooled streams
    // with their chunk and arena buffers, the writer's coalescing buffer, the receive
    // buffer once its pending read is cancelled), so ten thousand idle connections cost
    // what ten thousand sockets cost, not ten thousand times 40 KB.
    void shed() {
        ++worker_.sheds;
        if (!idle_counted_) {  // counted idle for status and the ceiling's diagnosis until bytes arrive
            idle_counted_ = true;
            worker_.idle.fetch_add(1, std::memory_order_relaxed);
        }
        // Not while a password is being verified for a stream of this connection: its continuation
        // finds the stream by its object, pooled or not (0.1.0-alpha.151; a stream reset with its
        // verification out, two idle seconds, and the continuation read a freed object).
        if (auth_waiting_ == 0) streams_.shed();
        std::string().swap(decode_scratch_);
        writer_.shed();
        if (read_pending_ && !shedding_ && in_len_ == 0 && !in_.empty() && !linger_ && !closing_after_write_) {
            shedding_ = true;
            asio::error_code ec;
            lowest().cancel(ec);
        }
    }

    // Handles every complete frame in the buffer, keeps the partial one, reads on.
    void process_frames() {
        std::size_t pos = 0;
        if (!preface_seen_) {
            if (in_len_ < kPreface.size()) {
                if (std::memcmp(in_.data(), kPreface.data(), in_len_) != 0) {
                    connection_error(ErrorCode::protocol_error, "not the HTTP/2 connection preface");
                    return;
                }
                do_read();
                return;
            }
            if (std::memcmp(in_.data(), kPreface.data(), kPreface.size()) != 0) {
                connection_error(ErrorCode::protocol_error, "not the HTTP/2 connection preface");
                return;
            }
            preface_seen_ = true;
            last_progress_ = last_activity_;
            pos = kPreface.size();
        }
        // A connection error or a graceful close decided inside a handler ends the loop: the
        // lingering close owns the buffer and the reads from then on (the sanitizer caught the
        // old loop reading a header past the buffer after in_len_ had been reset under it).
        // The writer is held for the loop: every answer, window update and control frame the
        // frames of this read produce goes out in one cycle when the hold ends.
        {
            const typename Writer::Hold hold(writer_);  // released at the closing brace, before the next read
            while (!closed_ && !closing_after_write_ && !linger_ && in_len_ - pos >= kFrameHeaderSize) {
                const auto* p = reinterpret_cast<const unsigned char*>(in_.data() + pos);  // NOLINT: bytes
                const FrameHeader h = read_frame_header(p);
                if (h.length > kMaxFramePayload) {
                    connection_error(ErrorCode::frame_size_error, "frame larger than SETTINGS_MAX_FRAME_SIZE");
                    return;
                }
                if (in_len_ - pos < kFrameHeaderSize + h.length) break;  // wait for the rest
                last_progress_ = last_activity_;  // a complete frame; a byte of one is no progress (audit 2.3)
                handle_frame(h, p + kFrameHeaderSize);
                pos += kFrameHeaderSize + h.length;
            }
        }
        if (closed_ || closing_after_write_ || linger_) return;
        if (pos > 0) {
            if (pos < in_len_) std::memmove(in_.data(), in_.data() + pos, in_len_ - pos);
            in_len_ -= pos;
        }
        // A socket that is always readable completes every read inline, and each completion
        // lands here again: every kInlineBudget reads the next one is posted, which bounds
        // the stack and lets the worker's other connections run (HTTP/1 does the same per
        // response; the sanitizer found the unbounded form under h2load as a stack overflow).
        if (++inline_reads_ >= kInlineBudget) {
            inline_reads_ = 0;
            auto self = this->shared_from_this();
            asio::post(worker_.ctx, [self] { self->do_read(); });
            return;
        }
        do_read();
    }

    // ---- frames ----

    void handle_frame(const FrameHeader& h, const unsigned char* payload) {
        // The first frame must be SETTINGS; a header block in progress admits only its CONTINUATION.
        if (!settings_seen_ && h.type != static_cast<std::uint8_t>(FrameType::settings)) {
            connection_error(ErrorCode::protocol_error, "the first frame was not SETTINGS");
            return;
        }
        if (block_stream_ != 0 && (h.type != static_cast<std::uint8_t>(FrameType::continuation) || h.stream_id != block_stream_)) {
            connection_error(ErrorCode::protocol_error, "a frame interrupted a header block");
            return;
        }
        switch (static_cast<FrameType>(h.type)) {
            case FrameType::data: on_data(h, payload); break;
            case FrameType::headers: on_headers(h, payload); break;
            case FrameType::priority:
                if (h.stream_id == 0) return connection_error(ErrorCode::protocol_error, "PRIORITY on stream 0");
                if (h.length != 5) return connection_error(ErrorCode::frame_size_error, "PRIORITY of the wrong length");
                // A stream error by RFC 7540 5.3.1, which h2spec 5.3.1 holds us to; RFC 9113 dropped the
                // rule. A stream reset while idle is closed for us from here (RFC 9113 5.1): its id
                // is remembered, so a HEADERS the client still sends on it is decoded and dropped,
                // not served (fuzz_h2_conn 2026-10-12: it was answered after its RST_STREAM).
                if ((read_u32(payload) & kMaxStreamId) == h.stream_id) {
                    if (H2Stream* s = find(h.stream_id)) {
                        stream_error(*s, ErrorCode::protocol_error, "stream depends on itself");
                    } else {
                        send_rst(h.stream_id, ErrorCode::protocol_error, "stream depends on itself");
                        if (h.stream_id > last_stream_id_) note_reset(h.stream_id);
                        glitch({});
                    }
                    break;
                }
                glitch("PRIORITY frame (deprecated, ignored)");  // RFC 9113 5.3.2: no tree here
                break;
            case FrameType::rst_stream: on_rst_stream(h, payload); break;
            case FrameType::settings: on_settings(h, payload); break;
            case FrameType::push_promise: connection_error(ErrorCode::protocol_error, "PUSH_PROMISE from a client"); break;
            case FrameType::ping: on_ping(h, payload); break;
            case FrameType::goaway: on_goaway(h, payload); break;
            case FrameType::window_update: on_window_update(h, payload); break;
            case FrameType::continuation: on_continuation(h, payload); break;
            default: break;  // unknown types are ignored (RFC 9113 4.1)
        }
    }

    void on_settings(const FrameHeader& h, const unsigned char* p) {
        if (h.stream_id != 0) return connection_error(ErrorCode::protocol_error, "SETTINGS on a stream");
        if (h.flags & flag::ack) {
            if (h.length != 0) return connection_error(ErrorCode::frame_size_error, "SETTINGS ACK with a payload");
            settings_acked_ = true;
            return;
        }
        if (h.length % 6 != 0) return connection_error(ErrorCode::frame_size_error, "SETTINGS of the wrong length");
        settings_seen_ = true;
        if (rate(settings_rate_, "SETTINGS beyond the rate")) return;
        for (std::uint32_t i = 0; i < h.length; i += 6) {
            const std::uint16_t id = static_cast<std::uint16_t>((p[i] << 8) | p[i + 1]);
            const std::uint32_t value = read_u32(p + i + 2);
            const std::uint32_t old_window = peer_.initial_window_size;
            const ErrorCode ec = peer_.apply(id, value);
            if (ec == ErrorCode::no_error && id == setting_header_table_size) writer_.set_peer_table_size(value);
            if (ec != ErrorCode::no_error) return connection_error(ec, "SETTINGS value out of range");
            if (id == setting_initial_window_size && value != old_window) {
                // Every stream's window moves by the difference (RFC 9113 6.9.2).
                const std::int64_t delta = static_cast<std::int64_t>(value) - static_cast<std::int64_t>(old_window);
                for (auto& s : streams_.all()) {
                    const std::int64_t w = static_cast<std::int64_t>(s->send_window) + delta;
                    if (w > kMaxWindow) return connection_error(ErrorCode::flow_control_error, "window overflow");
                    s->send_window = static_cast<std::int32_t>(w);
                    if (w > 0 && s->responded && !s->finished) writer_.enqueue(*s);
                }
            }
            if (id == setting_max_frame_size) writer_.set_max_frame(value);
        }
        std::string ack;
        append_settings_ack(ack);
        writer_.control(ack);
    }

    void on_ping(const FrameHeader& h, const unsigned char* p) {
        if (h.stream_id != 0) return connection_error(ErrorCode::protocol_error, "PING on a stream");
        if (h.length != 8) return connection_error(ErrorCode::frame_size_error, "PING of the wrong length");
        if (h.flags & flag::ack) return;  // we never send PINGs
        if (rate(ping_rate_, "PING beyond the rate")) return;
        std::string ack;
        append_ping_ack(ack, p);
        writer_.control(ack);
    }

    void on_goaway(const FrameHeader& h, const unsigned char*) {
        if (h.stream_id != 0) return connection_error(ErrorCode::protocol_error, "GOAWAY on a stream");
        if (h.length < 8) return connection_error(ErrorCode::frame_size_error, "GOAWAY too short");
        // The client is leaving: no new streams; what is open finishes, then we close. A stream it
        // opens after this is told with our GOAWAY, naming the last stream before it (open_stream).
        if (!going_away_) {
            going_away_ = true;
            goaway_last();
        }
        maybe_finish();
    }

    void on_window_update(const FrameHeader& h, const unsigned char* p) {
        if (h.length != 4) return connection_error(ErrorCode::frame_size_error, "WINDOW_UPDATE of the wrong length");
        const std::uint32_t inc = read_u32(p) & kMaxStreamId;
        if (h.stream_id == 0) {
            if (inc == 0) return connection_error(ErrorCode::protocol_error, "WINDOW_UPDATE of zero on the connection");
            const std::int64_t w = static_cast<std::int64_t>(writer_.conn_window()) + inc;
            if (w > kMaxWindow) return connection_error(ErrorCode::flow_control_error, "connection window overflow");
            writer_.set_conn_window(static_cast<std::int32_t>(w));
            if (inc < 1024) glitch("WINDOW_UPDATE below 1 KB");
            for (auto& s : streams_.all())
                if (s->responded && !s->finished && s->send_window > 0) writer_.enqueue(*s);
            return;
        }
        H2Stream* s = find(h.stream_id);
        if (!s) {
            if (h.stream_id > last_stream_id_) return connection_error(ErrorCode::protocol_error, "WINDOW_UPDATE on an idle stream");
            if (ignored(h.stream_id)) [[unlikely]] return;  // a stream above our GOAWAY's last id (RFC 9113 6.8)
            if (inc == 0) {
                send_rst(h.stream_id, ErrorCode::protocol_error, "WINDOW_UPDATE of zero");
                glitch({});
                count_reset();
            } else if (!recently_closed(h.stream_id)) {
                glitch("WINDOW_UPDATE on a closed stream");
            }
            return;
        }
        if (inc == 0) {  // a stream error the client provoked: it counts as a reset (MadeYouReset)
            stream_error(*s, ErrorCode::protocol_error, "WINDOW_UPDATE of zero");
            return;
        }
        const std::int64_t w = static_cast<std::int64_t>(s->send_window) + inc;
        if (w > kMaxWindow) {
            stream_error(*s, ErrorCode::flow_control_error, "stream window overflow");
            return;
        }
        s->send_window = static_cast<std::int32_t>(w);
        // Room for the answer is progress, a dribble is not, nor is room the connection's own window keeps shut: before
        // 0.1.0-alpha.175 that held answers of which nothing was ever taken.
        if (inc < H2Stream::kProgress) glitch("WINDOW_UPDATE below 1 KB");
        else if (writer_.conn_window() > 0) s->since = clock_now();
        if (s->responded && !s->finished) writer_.enqueue(*s);
    }

    void on_rst_stream(const FrameHeader& h, const unsigned char* p) {
        if (h.stream_id == 0) return connection_error(ErrorCode::protocol_error, "RST_STREAM on stream 0");
        if (h.length != 4) return connection_error(ErrorCode::frame_size_error, "RST_STREAM of the wrong length");
        H2Stream* s = find(h.stream_id);
        if (!s) {
            if (h.stream_id > last_stream_id_) return connection_error(ErrorCode::protocol_error, "RST_STREAM on an idle stream");
            if (ignored(h.stream_id)) [[unlikely]] return;  // a stream above our GOAWAY's last id (RFC 9113 6.8)
            if (!recently_closed(h.stream_id)) glitch("RST_STREAM on a closed stream");
            return;
        }
        const ErrorCode code = static_cast<ErrorCode>(read_u32(p));
        if (!s->responded) count_reset();  // cancelled before we answered: the Rapid Reset shape
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info("http2 " + remote_for(s) + " " + stream_text(*s) + ": reset by the client (" + std::string(error_name(code)) + ")");
        close_stream(*s);
        maybe_finish();
    }

    void on_headers(const FrameHeader& h, const unsigned char* p) {
        if (h.stream_id == 0) return connection_error(ErrorCode::protocol_error, "HEADERS on stream 0");
        std::size_t off = 0, len = h.length;
        if (h.flags & flag::padded) {
            if (len < 1) return connection_error(ErrorCode::frame_size_error, "HEADERS padding");
            const std::size_t pad = p[0];
            off = 1;
            if (pad + 1 > len) return connection_error(ErrorCode::protocol_error, "HEADERS padding longer than the frame");
            len -= pad + 1;
        }
        bool self_dependent = false;
        if (h.flags & flag::priority) {  // deprecated: skipped, except that a stream may not depend on itself
            if (len < 5) return connection_error(ErrorCode::frame_size_error, "HEADERS priority fields");
            self_dependent = (read_u32(p + off) & kMaxStreamId) == h.stream_id;
            off += 5;
            len -= 5;
        }
        H2Stream* existing = h.stream_id <= last_stream_id_ ? find(h.stream_id) : nullptr;  // a new id is never in the table
        if (h.stream_id <= last_stream_id_ && (!existing || existing->state == StreamState::closed) && reset_sent(h.stream_id)) {
            // A header block on a stream we reset, sent before the client read our RST_STREAM: a
            // request's trailers, behind the DATA in flight when its upload was refused. RFC 9113 5.1,
            // "closed": "MUST minimally process and then discard any frames it receives in this state.
            // This means updating header compression state for HEADERS". Decoded and discarded; the
            // trailers end the client's side, so the id leaves the record and a block after them is the
            // lower-id error below. One without END_STREAM is no trailers: a glitch. Until
            // 0.1.0-alpha.158 a stream already released took the block for a new request on a lower id,
            // a connection error (GOAWAY PROTOCOL_ERROR), and one still held was a STREAM_CLOSED stream
            // error (tests/h2-after-reset.py trailers-after-reset).
            block_kind_ = BlockKind::discard;
            if (h.flags & flag::end_stream) forget_reset_sent(h.stream_id);
            else glitch("HEADERS without END_STREAM on a stream we reset");
        } else if (!existing && h.stream_id <= last_stream_id_ && ignored(h.stream_id)) [[unlikely]] {
            // A stream above our GOAWAY's last id (its trailers): ignored (RFC 9113 6.8), the block
            // still decoded, since its fields may enter the HPACK table later blocks refer to.
            block_kind_ = BlockKind::discard;
        } else if (existing) {
            // A second HEADERS on an open stream is the trailers: only with END_STREAM, only
            // after a body was announced. On a stream the client already ended it is a
            // STREAM_CLOSED stream error (RFC 9113 5.1), not PROTOCOL_ERROR: with the answers
            // of a read written after its frames, the stream is still there when the second
            // frame arrives in the same read (h2spec 5.1/6, seen once the writer batched).
            if (existing->state == StreamState::half_closed_remote || existing->state == StreamState::closed) {
                stream_error(*existing, ErrorCode::stream_closed, "HEADERS on a stream the client has ended");
                block_kind_ = BlockKind::discard;  // the block still has to be decoded to keep HPACK in step
            } else if (!(h.flags & flag::end_stream)) {
                stream_error(*existing, ErrorCode::protocol_error, "HEADERS on a stream that is not expecting trailers");
                block_kind_ = BlockKind::discard;
            } else {
                block_kind_ = BlockKind::trailers;
            }
        } else {
            if ((h.stream_id & 1) == 0) return connection_error(ErrorCode::protocol_error, "even stream id from a client");
            if (h.stream_id <= last_stream_id_)
                return connection_error(ErrorCode::protocol_error, "stream id lower than one already used");
            last_stream_id_ = h.stream_id;
            block_kind_ = BlockKind::request;
            if (ignored(h.stream_id)) [[unlikely]] {  // our GOAWAY is out: ignored (RFC 9113 6.8), the block only decoded
                block_kind_ = BlockKind::discard;
            } else if (recently_closed(h.stream_id)) {  // reset while idle (PRIORITY above): closed, the block only decoded
                block_kind_ = BlockKind::discard;
            } else if (self_dependent) {  // RFC 7540 5.3.1, as for PRIORITY: a stream error; the block is still decoded
                send_rst(h.stream_id, ErrorCode::protocol_error, "stream depends on itself");
                glitch({});
                count_reset();
                block_kind_ = BlockKind::discard;
            }
        }
        block_stream_ = h.stream_id;
        block_end_stream_ = (h.flags & flag::end_stream) != 0;
        block_frames_ = 0;
        block_.clear();
        if (!append_block(p + off, len)) return;
        if (h.flags & flag::end_headers) finish_block();
        else block_since_ = clock_now();
    }

    void on_continuation(const FrameHeader& h, const unsigned char* p) {
        if (block_stream_ == 0 || h.stream_id != block_stream_)
            return connection_error(ErrorCode::protocol_error, "CONTINUATION without a HEADERS");
        if (++block_frames_ > kMaxContinuations)
            return connection_error(ErrorCode::enhance_your_calm, "too many CONTINUATION frames for one header block");
        if (h.length == 0) glitch("empty CONTINUATION");
        if (!append_block(p, h.length)) return;
        if (h.flags & flag::end_headers) finish_block();
    }

    bool append_block(const unsigned char* p, std::size_t len) {
        if (block_.size() + len > live_->max_header_size) {
            connection_error(ErrorCode::enhance_your_calm, "compressed header block over max_header_size");
            return false;
        }
        block_.append(reinterpret_cast<const char*>(p), len);  // NOLINT: bytes to chars
        return true;
    }

    // The block is complete: decode it (always, to keep the HPACK state in step), then act.
    void finish_block() {
        const std::uint32_t id = block_stream_;
        block_stream_ = 0;
        switch (block_kind_) {
            case BlockKind::request: {
                H2Stream* s = open_stream(id);
                if (!s) {  // refused or GOAWAY: decoded all the same so the tables stay in step
                    decode_scratch_.clear();
                    decoder_.decode(block_, decode_scratch_, live_->max_header_size, [](std::string_view, std::string_view) { return true; });
                    return;
                }
                begin_request(*s);
                return;
            }
            case BlockKind::trailers:
            case BlockKind::discard: {
                decode_scratch_.clear();
                const char* wrong = nullptr;
                const auto r = decoder_.decode(block_, decode_scratch_, live_->max_header_size, [&](std::string_view n, std::string_view v) {
                    if (!wrong) wrong = http::trailer_problem(n, v);
                    return true;
                });
                if (r == hpack::Decoder::Result::malformed) return connection_error(ErrorCode::compression_error, "HPACK error in trailers");
                if (r == hpack::Decoder::Result::too_large) return connection_error(ErrorCode::enhance_your_calm, "trailers over max_header_size");
                if (block_kind_ == BlockKind::trailers) {
                    // The stream may have closed while the block's CONTINUATION frames were on their way:
                    // the idle check cut it, its release deferred while its bytes were in flight. A
                    // closed stream takes nothing more; the block was decoded above, to keep HPACK in
                    // step, and is discarded (RFC 9113 5.1, "closed": "MUST minimally process and then
                    // discard"). Before 0.1.0-alpha.158 the trailers set it back to half-closed, which
                    // let a WINDOW_UPDATE queue it again, and its object went back to the pool still in
                    // the writer's list, which sent a blank head from it after the RST_STREAM (the
                    // memory-safety review of 2026-11-19, M23; tests/timeout-regressions.py).
                    if (H2Stream* s = find(id); s && s->state != StreamState::closed) {
                        if (wrong) return stream_error(*s, ErrorCode::protocol_error, wrong);
                        if (s->state == StreamState::half_closed_local) {
                            close_stream(*s);
                            maybe_finish();
                        } else {
                            s->state = StreamState::half_closed_remote;
                            end_of_body(*s);
                        }
                    }
                }
                return;
            }
        }
    }

    // ---- streams ----

    H2Stream* find(std::uint32_t id) noexcept {
        for (auto& s : streams_.all())
            if (s->id == id) return s.get();
        return nullptr;
    }

    void note_reset(std::uint32_t id) noexcept { recent_closed_[recent_pos_++ % kRecentClosed] = id; }

    bool recently_closed(std::uint32_t id) const noexcept {
        for (const std::uint32_t r : recent_closed_)
            if (r == id) return true;
        return false;
    }

    // Streams this end reset, the last kResetSent of them: what the client sent on one before it read
    // our RST_STREAM is minimally processed and discarded (RFC 9113 5.1, "closed"). A stream closed
    // otherwise, by both END_STREAM flags or by the client's own RST_STREAM, is not here: DATA on it is
    // STREAM_CLOSED (6.1). One that left the ring falls back to that answer.
    void note_reset_sent(std::uint32_t id) noexcept { reset_sent_[reset_sent_pos_++ % kResetSent] = id; }

    bool reset_sent(std::uint32_t id) const noexcept {
        for (const std::uint32_t r : reset_sent_)
            if (r == id) return true;
        return false;
    }

    // The client ended its side of a stream we reset (its trailers): nothing more may come on it.
    void forget_reset_sent(std::uint32_t id) noexcept {
        for (std::uint32_t& r : reset_sent_)
            if (r == id) r = 0;
    }

    // A new stream for a request block, or nullptr when the connection is going away (the stream
    // ignored) or the client is over its concurrency (refused: RST_STREAM sent).
    H2Stream* open_stream(std::uint32_t id) {
        if (going_away_) [[unlikely]] {
            // The connection takes no more streams: its request cap was reached, its listener left the
            // configuration, the client sent GOAWAY, or ours is out. The stream is ignored, nothing
            // sent on it; when our GOAWAY was waiting for the streams in flight, it goes now, naming
            // the last stream before this one, and the client retries this one and what follows on a
            // new connection (RFC 9113 6.8). Until 0.1.0-alpha.158 each such stream was refused with
            // RST_STREAM(REFUSED_STREAM) and the GOAWAY kept waiting: a browser retries a refused
            // stream on the same connection, twice in Chromium, then fails the request, so a page's
            // requests behind a slow answer at the cap failed; and a client reading nothing made the
            // server queue a reset for every stream it opened, counted nowhere (the memory-safety
            // review of 2026-11-19, M22; tests/h2-goaway.py, bench/results/h2-goaway-refusals-20261206-170115.md).
            if (!goaway_sent_) {
                goaway_pending_ = false;
                send_goaway(ErrorCode::no_error, goaway_reason_.empty() ? std::string_view("the client sent GOAWAY") : goaway_reason_,
                            " (a stream after it arrived)");
            }
            return nullptr;
        }
        if (streams_.active() >= live_->http2.max_concurrent_streams) {
            for (auto& s : streams_.all()) {  // a stream kept only to drain its body gives its slot up
                if (s->state != StreamState::half_closed_local) continue;
                send_rst(s->id, ErrorCode::no_error, "response complete, slot needed", &*s);
                close_stream(*s);
                break;
            }
        }
        if (streams_.active() >= live_->http2.max_concurrent_streams) {
            send_rst(id, ErrorCode::refused_stream, "over SETTINGS_MAX_CONCURRENT_STREAMS");
            glitch("stream over the concurrency limit");
            count_reset();
            return nullptr;
        }
        refresh_generation();
        H2Stream& s = streams_.take([this](H2Stream& fresh) {
            fresh.body_source.owner = this;
            fresh.body_source.stream = &fresh;
        });
        s.id = id;
        s.config_seq = config_seq_;
        s.state = StreamState::open;
        s.send_window = static_cast<std::int32_t>(peer_.initial_window_size);
        s.recv_grant = static_cast<std::int32_t>(kDefaultWindow);
        s.since = clock_now();
        H2Stream* raw = &s;
        ++streams_opened_;
        // The last stream this connection takes: served, then a GOAWAY naming it and the
        // close (the frame goes out after the answer, so a client never has to read a
        // response behind a GOAWAY).
        if (live_->max_requests_per_connection != 0 && streams_opened_ >= live_->max_requests_per_connection)
            leave_after_streams("max_requests_per_connection reached");
        if (retire_) leave_after_streams("listener left the configuration");
        return raw;
    }

    // Removes the stream from the table; its object goes back to the pool once nothing of
    // it is in flight.
    void close_stream(H2Stream& s) {
        if (s.state == StreamState::closed) return;
        s.state = StreamState::closed;
        // One line for every request that reached routing, however its stream ended: before
        // 0.1.0-alpha.119 one reset or cut before its HEADERS went out had none (the test VPS's report:
        // a POST to a login path reset before its answer was invisible to the jails).
        if (s.dispatched && !s.logged) log_request(s);
        if (s.upstream) {  // still in flight, or the source of an answer streaming: a pull in flight is answered from the loop
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (s.pending_handler) {
            auto h = std::move(s.pending_handler);
            s.pending_handler = nullptr;
            h(asio::error::operation_aborted, 0);
        }
        // Body bytes the handler never read give their share of the connection's window back, whether
        // or not the body had ended: the connection's credit is every stream's (RFC 9113 6.9.1). Until
        // 0.1.0-alpha.158 only a body still coming did, so a body that had arrived whole and was answered
        // unread (a 403 to a small form POST, whose END_STREAM came in the same read as its HEADERS)
        // kept its bytes of the window, and once that came to 1 MB the connection took no request body
        // again (tests/h2-after-reset.py credit-after-refusals).
        if (s.recv_pending > 0) {
            return_window(s, static_cast<std::uint32_t>(s.recv_pending), false);  // closed: the connection's share only
            s.recv_pending = 0;
        }
        writer_.dequeue(s);
        note_reset(s.id);
        if (writer_.in_flight(s) || s.pulling) {
            s.defer_release = true;  // the writer or the pull completion releases it
            return;
        }
        release(s);
    }

    // Out of the table and, reset, into the pool for the next request (http/stream_pool.hpp). Every
    // object is kept: a continuation that outlives its stream (a password's verification) tells by
    // the object's generation that the stream has gone, so the object must still be there; the pool
    // holds no more than the client had open at once, and only the idle shed frees it. Until
    // 0.1.0-alpha.151 a release deleted the object once the pool held max_concurrent_streams, which
    // a reload that lowers the key makes less than the objects in use.
    void release(H2Stream& s) {
        streams_.release(s, static_cast<std::size_t>(-1));
        if (!old_configs_.empty()) [[unlikely]] drop_configs();  // only after a reload under an open stream
    }

    // The configurations older streams were routed in, kept until the last such stream is released:
    // those older than the oldest stream still open go (refresh_generation says why they are kept).
    void drop_configs() noexcept {
        unsigned oldest = config_seq_;
        for (const auto& s : streams_.all()) oldest = std::min(oldest, s->config_seq);
        std::erase_if(old_configs_, [oldest](const auto& kept) { return kept.first < oldest; });
    }

    // ---- the request ----

    void begin_request(H2Stream& s) {
        Request& req = s.stream.request;
        http::RequestSeen seen;
        // Decoded into the connection's scratch, which is reserved once and stays hot, then
        // moved into the stream's arena at its exact size: a stream reserved the whole
        // header limit (16 KB) for itself before, and a client with a hundred streams in
        // flight walked a hundred cold arenas per burst (2026-09-24: 647 MiB resident on
        // the arena's baseline-h2 against h2o's 65, and the twelve-worker row 0.87 of h2o
        // while one core did 1.27 of it). The rules are http/request_assembly.hpp's, the
        // one copy HTTP/3 uses too.
        std::string& scratch = decode_scratch_;
        scratch.clear();
        const auto r = decoder_.decode(block_, scratch, live_->max_header_size,
                                       [&](std::string_view n, std::string_view v, hpack::Decoder::Origin o) {
                                           return http::sink_field(seen, req, s.cookie, n, v, o);
                                       });
        switch (r) {
            case hpack::Decoder::Result::ok: break;
            case hpack::Decoder::Result::malformed: return connection_error(ErrorCode::compression_error, "HPACK error in the request");
            case hpack::Decoder::Result::too_large: return connection_error(ErrorCode::enhance_your_calm, "decoded header list over max_header_size");
            case hpack::Decoder::Result::too_many: break;  // never returned: the sink keeps decoding
        }
        s.arena.assign(scratch);  // the capacity a pooled stream keeps is what its requests need
        req.headers.rebase(scratch.data(), scratch.size(), s.arena.data());
        seen.rebase(scratch.data(), scratch.size(), s.arena.data());
        switch (http::finish_request(seen, req, s.cookie, "HTTP/2.0", s.length_known, s.content_length)) {
            case http::Assembled::ok: break;
            case http::Assembled::malformed: return stream_error(s, ErrorCode::protocol_error, seen.reason);
            case http::Assembled::bad_content_length: return stream_error(s, ErrorCode::protocol_error, "content-length not a number");
            case http::Assembled::overflow:
                s.site = listener_->router.site(req.host);  // its log, and whether a line may name the client (remote_for)
                return fail_stream(s, 431);
        }
        if (block_end_stream_) {
            s.state = StreamState::half_closed_remote;
            s.body_done = true;
            if (s.length_known && s.content_length != 0) return stream_error(s, ErrorCode::protocol_error, "content-length without a body");
        } else {
            s.has_body = true;
            req.has_body = true;
            req.content_length = s.content_length;
            req.chunked = !s.length_known;  // "length unknown" for the handlers
            req.body = &s.body_source;
            s.body_limit = body_limit(req.host);
            if (s.length_known && s.content_length > s.body_limit) {
                s.site = listener_->router.site(req.host);  // the 413 goes to the site's access log
                fill_connection_info(s);  // the lines' client, as a routed request's
                if (s.site && s.site->own_trusted_proxies) apply_site_trust(s.stream.conn, s.site->trusted_proxies);
                if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn))
                    log->warn(body_refused_text(s.site, visitor(s.stream.conn, remote_for(&s)), s.content_length, s.body_limit));
                return fail_stream(s, 413);
            }
            // The receive window follows the body limit, so an upload runs at the consumer's pace.
            const std::uint64_t want = std::min<std::uint64_t>(std::max<std::uint64_t>(s.body_limit, 1), kStreamWindowMax);
            if (want > kDefaultWindow) {
                std::string wu;
                append_window_update(wu, s.id, static_cast<std::uint32_t>(want - kDefaultWindow));
                s.recv_grant = static_cast<std::int32_t>(want);
                writer_.control(wu);
            }
        }
        dispatch(s);
    }

    std::size_t body_limit(std::string_view host) const noexcept {
        const SiteConfig* site = listener_->router.site(host);
        return site ? body_limit_of(*site, *live_) : live_->max_body_size;
    }

    void dispatch(H2Stream& s) {
        s.dispatched = true;
        WorkerState& ws = worker_.state;
        ws.site = nullptr;
        fill_connection_info(s);
        const LocationConfig* loc = dispatcher_.route(s.stream, listener_->router, ws);
        s.site = static_cast<const SiteConfig*>(ws.site);
        int hops = 0;
        while (loc) {
            if (loc->kind == HandlerKind::auth) {  // [[site.auth]]: a password is verified on the pool; the stream waits, then routes again
                const unsigned gen = s.gen;
                H2Stream* sp = &s;
                auto self = this->shared_from_this();
                ++auth_waiting_;  // the continuation reads sp: the pool keeps its objects until it has run (shed)
                dispatcher_.start_auth(ws, worker_.ctx, [self, sp, gen](AuthState::Result result) {
                    --self->auth_waiting_;
                    if (sp->gen != gen || sp->state == StreamState::closed || self->closed_) return;  // reset or closed meanwhile
                    if (sp->body_refused) return;  // over its limit meanwhile: its 413 is on the way, nobody else is asked
                    sp->stream.auth.result = result;
                    self->dispatch(*sp);
                });
                return;
            }
            if (loc->kind == HandlerKind::control) {  // the control API lives on the unix socket, HTTP/1 only
                dispatcher_.static_handler().error(s.stream, 404, true);
                break;
            }
            if (loc->kind != HandlerKind::static_) {  // FastCGI, proxy, CGI: completes later
                const unsigned gen = s.gen;
                H2Stream* sp = &s;
                if (loc->kind == HandlerKind::httparena) {
                    // The benchmark handler answers before it returns, or from a body read
                    // that this connection itself completes (or cancels at close, while it
                    // is alive): the continuation needs no owning reference and, two words
                    // and trivially copyable, sits in the std::function's own storage. No
                    // allocation per request.
                    dispatcher_.httparena().start(s.stream, *loc, ws, [sp, gen] {
                        if (sp->gen != gen) return;  // reset or closed meanwhile
                        static_cast<Http2Connection*>(sp->body_source.owner)->respond(*sp);
                    });
                    return;
                }
                auto self = this->shared_from_this();
                auto done = [self, sp, gen] {
                    if (sp->gen != gen) return;  // reset or closed meanwhile
                    // An answer streaming from the exchange keeps it: a reset or a close ends it at
                    // once (reader_gone), even while the origin sends nothing and a pull waits on it.
                    if (!std::holds_alternative<std::unique_ptr<StreamBody>>(sp->stream.response.body)) sp->upstream.reset();
                    self->respond(*sp);
                };
                const auto* site = static_cast<const SiteConfig*>(ws.site);
                if (loc->kind == HandlerKind::fastcgi) dispatcher_.fcgi().start(s.stream, *site, *loc, ws, worker_.upstream_pool, s.upstream, std::move(done));
                else if (loc->kind == HandlerKind::cgi) dispatcher_.cgi().start(s.stream, *site, *loc, ws, worker_.upstream_pool, s.upstream, std::move(done));
                else dispatcher_.proxy().start(s.stream, *loc, ws, worker_.upstream_pool, s.upstream, std::move(done));
                if (ws.rule_hop) [[unlikely]] {  // no script, and a no_file rule took the path: its result is routed like a fallback
                    loc = dispatcher_.rule_hop(s.stream, ws, hops);
                    continue;
                }
                return;
            }
            loc = dispatcher_.serve_static(s.stream, *loc, ws, hops);
            s.site = static_cast<const SiteConfig*>(ws.site);
        }
        respond(s);
    }

    // The response is filled: over to the writer.
    void respond(H2Stream& s) {
        if (s.state == StreamState::closed) return;
        s.stream.response.upgrade = false;  // a 101 has no meaning here; the body is what came with it
        s.stream.response.alt_svc = listener_->alt_svc;  // the way to HTTP/3 (design-http3 7.4), the encoder's memo
        // Emit at respond (design 6.6): inside a read's frame loop, a complete small answer
        // to a request that has fully arrived goes into the cycle's buffer now and its
        // stream is closed and pooled at once, so the next HEADERS frame of the read takes
        // the same object. Everything else waits in the ready list for the cycle.
        if ((!s.has_body || s.body_done) && !s.pulling && writer_.emit_now(s)) {
            log_request(s);
            close_stream(s);
            maybe_finish();
            return;
        }
        s.ready = true;
        s.since = clock_now();
        writer_.enqueue(s);
    }

    // A protocol-level answer (413, 431) with the canned page; the body, if any, is left
    // to the client's RST after the response.
    void fail_stream(H2Stream& s, int status) {
        s.dispatched = true;  // answered by the server: its line is owed even if a reset comes first
        worker_.state.now = std::time(nullptr);
        worker_.state.site = nullptr;
        dispatcher_.static_handler().error(s.stream, status, true);
        respond(s);
    }

    void fill_connection_info(H2Stream& s) {
        ConnectionInfo& c = s.stream.conn;
        c.auth_memo = &auth_memo_;  // [[site.auth]]: the connection's last verified login, for all its streams
        if (remote_.empty()) {
            asio::error_code ec;
            const auto ep = lowest().remote_endpoint(ec);
            // An IPv4 client of a dual-stack listener is its IPv4 address (net/cidr.hpp unmapped).
            if (!ec) remote_addr_ = unmapped(ep.address());
            remote_ = ec ? std::string("-") : remote_addr_.to_string();
            remote_port_ = ec ? 0 : ep.port();
        }
        c.remote_address = remote_;
        c.remote_port = remote_port_;
        c.local_address = listener_->address_text;
        c.local_port = listener_->port;
        c.tls = IsTlsStream<Socket>::value;
        c.cert = cert_names_.get();
        c.client_address = {};
        c.forwarded_https = false;
        c.trusted_peer = false;
        c.peer = this;
        if (!live_->trusted_proxies.empty()) apply_forwarded(s);
    }

    void apply_forwarded(H2Stream& s) {
        if (!trusted_checked_) {
            trusted_peer_ = in_any(live_->trusted_proxies, remote_addr_);
            trusted_checked_ = true;
        }
        s.stream.conn.trusted_peer = trusted_peer_;
        if (trusted_peer_) resolve_forwarded(s.stream.request, live_->trusted_proxies, s.stream.conn, s.client_addr);
    }

    // A reload switched the worker to a new generation: taken at each new stream. The streams
    // already open were routed in the one before and point into it (their site and its fields,
    // their location, their exchange's origin group and its TLS settings), so that one is kept
    // until the last of them is released (drop_configs). Until 0.1.0-alpha.151 the connection let
    // go of it here, its only reference, and once no other connection held it the configuration
    // was freed under those streams: a request older than a reload ended in freed memory (the
    // memory-safety review's M4; a certificate refresh switches generations as a reload does).
    void refresh_generation() {
        if (gen_.get() == worker_.gen.get()) [[likely]] return;
        const Listener* l = worker_.gen->find(listener_->address);
        if (!l) {
            retire_ = true;
            return;
        }
        if (streams_.active() != 0) old_configs_.emplace_back(config_seq_, std::move(gen_));
        ++config_seq_;
        gen_ = worker_.gen;
        listener_ = l;
        live_ = &gen_->cfg;
        trusted_checked_ = false;  // trusted_proxies may have changed: ask again (2026-10-07)
        idle_timeout_ = std::chrono::seconds(live_->idle_timeout_s);
        body_timeout_ = std::chrono::seconds(live_->body_timeout_s);
    }

    // ---- request bodies (DATA frames) ----

    void on_data(const FrameHeader& h, const unsigned char* p) {
        if (h.stream_id == 0) return connection_error(ErrorCode::protocol_error, "DATA on stream 0");
        std::size_t off = 0, len = h.length;
        if (h.flags & flag::padded) {
            if (len < 1) return connection_error(ErrorCode::frame_size_error, "DATA padding");
            const std::size_t pad = p[0];
            off = 1;
            if (pad + 1 > len) return connection_error(ErrorCode::protocol_error, "DATA padding longer than the frame");
            len -= pad + 1;
        }
        // Flow control on the connection counts the whole frame, padding included (RFC 9113 6.9.1).
        if (h.length > conn_recv_grant_) return connection_error(ErrorCode::flow_control_error, "DATA beyond the connection window");
        conn_recv_grant_ -= h.length;
        H2Stream* s = find(h.stream_id);
        if (!s || (s->state != StreamState::open && s->state != StreamState::half_closed_local)) {
            return_conn_window(h.length);
            if (!s && h.stream_id > last_stream_id_) return connection_error(ErrorCode::protocol_error, "DATA on an idle stream");
            if (!s && ignored(h.stream_id)) [[unlikely]] {
                // A stream above our GOAWAY's last id: ignored (RFC 9113 6.8). Its bytes count toward
                // the connection's window and their credit is given back above (6.9), so the streams
                // still served keep their uploads going; an empty frame stays a glitch.
                if (len == 0 && !(h.flags & flag::end_stream)) glitch("empty DATA frame");
                return;
            }
            if ((!s || s->state == StreamState::closed) && reset_sent(h.stream_id)) {
                // A stream we reset: RFC 9113 5.1, "closed", the client "might have sent or enqueued for
                // sending these frames before processing the RST_STREAM frame. An endpoint MUST
                // minimally process and then discard any frames it receives in this state": an upload's
                // window of DATA is on its way when our answer and reset arrive. The bytes count toward
                // the connection's window and their credit is returned, nothing else; a frame that
                // carries nothing stays a glitch, as on an open stream (CVE-2019-9518). Until
                // 0.1.0-alpha.158 each drew a RST_STREAM(STREAM_CLOSED) and a glitch, so an upload
                // refused with 413 or 403 in 1 KB frames reached the glitch budget (a GOAWAY) within one
                // or two retries; nginx and Apache discard them
                // (bench/results/h2-data-after-reset-20261206-001834.md; tests/h2-after-reset.py).
                if (len == 0 && !(h.flags & flag::end_stream)) glitch("empty DATA frame");
                return;
            }
            if (!s) {  // closed by both END_STREAM flags or by the client's RST_STREAM: RFC 9113 6.1
                send_rst(h.stream_id, ErrorCode::stream_closed, "DATA on a closed stream");
                glitch({});
                return;
            }
            stream_error(*s, ErrorCode::stream_closed, "DATA after END_STREAM");
            return;
        }
        if (s->state == StreamState::half_closed_local) {  // the response is out: dropped, still checked
            if (h.length > static_cast<std::uint32_t>(std::max(s->recv_grant, 0)))
                return stream_error(*s, ErrorCode::flow_control_error, "DATA beyond the stream window");
            s->recv_grant -= static_cast<std::int32_t>(h.length);
            return_window(*s, h.length, true);
            s->body_received += len;
            s->discarded += len;
            if (s->length_known && s->body_received > s->content_length)
                return stream_error(*s, ErrorCode::protocol_error, "more DATA than content-length");
            if (h.flags & flag::end_stream) {
                if (s->length_known && s->body_received != s->content_length)
                    return stream_error(*s, ErrorCode::protocol_error, "END_STREAM before content-length bytes");
                close_stream(*s);
                maybe_finish();
                return;
            }
            if (s->discarded > kDrainAfterResponse) {
                send_rst(s->id, ErrorCode::no_error, "response complete, request body cut short", s);
                close_stream(*s);
                maybe_finish();
            }
            return;
        }
        if (h.length > static_cast<std::uint32_t>(std::max(s->recv_grant, 0)))
            return stream_error(*s, ErrorCode::flow_control_error, "DATA beyond the stream window");
        s->recv_grant -= static_cast<std::int32_t>(h.length);
        if (len == 0 && !(h.flags & flag::end_stream)) glitch("empty DATA frame");
        if (s->body_refused) {  // over its limit, its 413 on the way: dropped (see below)
            return_window(*s, h.length, true);  // the connection's credit; not the stream's (body_done), so the client stops at its window
            if (h.flags & flag::end_stream) s->state = StreamState::half_closed_remote;
            return;
        }
        if (h.length > len) {  // padding bytes never wait for the handler: returned at once
            return_window(*s, h.length - static_cast<std::uint32_t>(len), true);
        }
        s->body_received += len;
        if (s->length_known && s->body_received > s->content_length)
            return stream_error(*s, ErrorCode::protocol_error, "more DATA than content-length");
        if (s->body_received > s->body_limit) {
            // The exchange with the application ends first, then the 413 is written, as over HTTP/1.1
            // (refuse_body there): the refusal is the server's (RFC 9110 15.5.14), not an invalid answer
            // of the application's (15.6.3, 502). Until 0.1.0-alpha.174 the 413 came first. The exchange
            // then failed on its read of the body, put its 502 in the place of a 413 not yet sent, and
            // counted as a failure of the application; or, with no read out, it went on to the end of
            // what had been buffered and ended the body there, so that a body cut short looked whole to
            // the application (RFC 9112 8 has it see the difference). tests/upload-over-limit.py
            const bool answered = s->responded || s->ready;
            if (!answered && s->upstream) {
                s->upstream->reader_gone();
                s->upstream.reset();
            }
            deliver_error(*s, make_error_code(BodyError::too_large));
            if (!answered) {
                if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn))
                    log->warn(body_refused_text(s->site, visitor(s->stream.conn, remote_for(s)), s->body_received, s->body_limit, true));
                fail_stream(*s, 413);
            }
            // Nothing more is taken from this request, but the client's side of the stream stays open:
            // what it sent before it read the 413 is dropped, the connection's credit returned, and
            // the answer's end is followed by RST_STREAM(NO_ERROR) (on_stream_written; RFC 9113 8.1.1),
            // as for a body refused at its HEADERS. Until 0.1.0-alpha.158 the stream turned half-closed
            // (remote) here, as if the client had ended it, so each later frame was a stream error
            // (RST_STREAM(STREAM_CLOSED), a glitch): one arriving before the 413 was written closed the
            // stream and dropped the 413, and an upload in 1 KB frames reached the glitch budget
            // (tests/h2-after-reset.py streamed-16k, streamed-1k).
            s->body_done = true;
            s->body_refused = true;
            return_window(*s, static_cast<std::uint32_t>(len), true);
            if (h.flags & flag::end_stream) s->state = StreamState::half_closed_remote;
            return;
        }
        if (len > 0) {
            if (s->body_buf.empty()) s->body_buf.resize(std::max<std::size_t>(kDefaultWindow, static_cast<std::size_t>(s->recv_grant + s->recv_pending + static_cast<std::int32_t>(len))));
            if (s->body_pos == s->body_len) s->body_pos = s->body_len = 0;
            if (s->body_len + len > s->body_buf.size()) {
                if (s->body_pos > 0) {
                    std::memmove(s->body_buf.data(), s->body_buf.data() + s->body_pos, s->body_len - s->body_pos);
                    s->body_len -= s->body_pos;
                    s->body_pos = 0;
                }
                if (s->body_len + len > s->body_buf.size()) s->body_buf.resize(s->body_len + len);
            }
            std::memcpy(s->body_buf.data() + s->body_len, p + off, len);
            s->body_len += len;
            s->recv_pending += static_cast<std::int32_t>(len);
            s->since = clock_now();
        }
        if (h.flags & flag::end_stream) {
            s->state = StreamState::half_closed_remote;
            end_of_body(*s);
        } else if (s->pending_handler) {
            deliver(*s);
        }
    }

    void end_of_body(H2Stream& s) {
        s.body_done = true;
        if (s.length_known && s.body_received != s.content_length) {
            stream_error(s, ErrorCode::protocol_error, "END_STREAM before content-length bytes");
            return;
        }
        if (s.pending_handler) deliver(s);
    }

    // The pull source behind Request::body (BodyOwner).
    void read_body(H2Stream& s, char* buf, std::size_t len, StreamBody::ReadHandler handler) override {
        if (!s.has_body || len == 0 || s.state == StreamState::closed) {
            handler(std::error_code{}, 0);
            return;
        }
        if (s.body_pos < s.body_len || s.body_done) {
            s.pending_buf = buf;
            s.pending_len = len;
            s.pending_handler = std::move(handler);
            deliver(s);
            return;
        }
        s.pending_buf = buf;  // nothing buffered: the next DATA frame completes it
        s.pending_len = len;
        s.pending_handler = std::move(handler);
        s.since = clock_now();
    }

    void deliver(H2Stream& s) {
        auto handler = std::move(s.pending_handler);
        s.pending_handler = nullptr;
        if (!handler) return;
        const std::size_t avail = s.body_len - s.body_pos;
        const std::size_t n = std::min(avail, s.pending_len);
        if (n > 0) {
            std::memcpy(s.pending_buf, s.body_buf.data() + s.body_pos, n);
            s.body_pos += n;
            s.recv_pending -= static_cast<std::int32_t>(n);
            return_window(s, static_cast<std::uint32_t>(n), false);
        }
        handler(std::error_code{}, n);  // 0 only at the end of the body
    }

    void deliver_error(H2Stream& s, std::error_code ec) {
        auto handler = std::move(s.pending_handler);
        s.pending_handler = nullptr;
        if (handler) handler(ec, 0);
    }

    // Bytes the handler consumed (or padding, or bytes discarded) are given back to the
    // peer: the stream's window when half of its grant is owed, the connection's likewise.
    // A frame of no bytes returns nothing: a WINDOW_UPDATE of zero is the peer's PROTOCOL_ERROR
    // (RFC 9113 6.9), a connection error on stream 0 (fuzz_h2_conn 2026-10-12: an empty DATA frame
    // on a stream whose grant was low drew one).
    void return_window(H2Stream& s, std::uint32_t n, bool discarded) {
        if (n == 0) return;
        return_conn_window(n);
        if (s.state == StreamState::closed || s.state == StreamState::half_closed_remote || s.body_done) return;
        s.recv_unreturned += n;
        (void)discarded;
        if (s.recv_unreturned >= static_cast<std::uint32_t>(std::max(s.recv_grant + s.recv_pending, 1)) / 2 ||
            s.recv_grant <= static_cast<std::int32_t>(kDefaultWindow / 4)) {
            std::string wu;
            append_window_update(wu, s.id, s.recv_unreturned);
            s.recv_grant += static_cast<std::int32_t>(s.recv_unreturned);
            s.recv_unreturned = 0;
            writer_.control(wu);
        }
    }
    void return_conn_window(std::uint32_t n) {
        if (n == 0) return;
        conn_unreturned_ += n;
        if (conn_unreturned_ >= kConnectionWindow / 2 || conn_recv_grant_ < kConnectionWindow / 4) {
            std::string wu;
            append_window_update(wu, 0, conn_unreturned_);
            conn_recv_grant_ += conn_unreturned_;
            conn_unreturned_ = 0;
            writer_.control(wu);
        }
    }

    // ---- errors, budgets, GOAWAY ----

    // `s`, when the connection holds the stream, makes the line name its request (stream_text), as
    // the reset and no-progress lines do (0.1.0-alpha.120: the test VPS's report).
    void send_rst(std::uint32_t id, ErrorCode code, std::string_view reason, const H2Stream* s = nullptr) {
        std::string f;
        append_rst_stream(f, id, code);
        writer_.control(f);
        note_reset_sent(id);
        if (!reason.empty())
            if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
                log->info("http2 " + remote_for(s) + " " + (s ? stream_text(*s) : "stream " + std::to_string(id)) + ": RST_STREAM " +
                          std::string(error_name(code)) + ": " + std::string(reason));
    }

    // A stream error: RST_STREAM, the stream closed, a glitch counted; one the client
    // provoked before any response counts as a reset too (MadeYouReset).
    void stream_error(H2Stream& s, ErrorCode code, std::string_view reason) {
        send_rst(s.id, code, reason, &s);
        if (!s.responded) count_reset();
        s.unsent_status = 400;  // the client broke the protocol on this stream
        log_request(s);         // one refused in its head too, which close_stream leaves out as never routed
        close_stream(s);
        glitch({});
    }

    void connection_error(ErrorCode code, std::string_view reason) {
        if (closed_ || closing_after_write_) return;
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info("http2 " + remote_text() + ": closing, " + std::string(error_name(code)) + ": " + std::string(reason));
        std::string f;
        append_goaway(f, goaway_last(), code, reason.substr(0, 64));
        goaway_sent_ = true;
        failed_ = closing_after_write_ = true;
        for (auto& s : streams_.all()) {  // nothing more is served; the GOAWAY is the last write
            if (s->upstream) {
                s->upstream->reader_gone();
                s->upstream.reset();
            }
            writer_.dequeue(*s);
        }
        writer_.control(f);
        if (writer_.idle()) begin_linger();
    }

    // After the last frame: half-close our side and read (discarding) until the peer closes
    // or a second passes, so the GOAWAY reaches it before the connection drops (a close with
    // unread bytes would turn into a reset on the wire).
    void begin_linger() {
        if (closed_ || linger_) return;
        linger_ = true;
        asio::error_code ec;
        lowest().shutdown(asio::ip::tcp::socket::shutdown_send, ec);
        timer_.cancel();
        last_progress_ = std::chrono::steady_clock::now();
        linger_wait();
        in_len_ = 0;
        do_read();
    }

    // The GOAWAY goes behind the last answers, and those may still be on their way from the kernel: a client on
    // a slow network does not know of it yet and goes on sending. A graceful close therefore waits while the
    // client acknowledges them, idle_timeout at most without a byte; one for the client's own misbehaviour
    // does not. Until 0.1.0-alpha.169 every one closed after the second, and what the kernel still held was
    // lost with the client's next frame.
    void linger_wait() {
        auto self = this->shared_from_this();
        timer_.expires_after(std::chrono::seconds(1));
        timer_.async_wait([self](const asio::error_code& e) {
            if (e || self->closed_) return;
            const auto now = std::chrono::steady_clock::now();
            self->looked_ = false;
            if (self->client_took()) self->last_progress_ = now;
            if (!self->failed_ && self->acked_.waiting() && now - self->last_progress_ < self->idle_timeout_) return self->linger_wait();
            self->close();
        });
    }

    // Graceful, the frame deferred: the open streams finish, then the GOAWAY and the close; a
    // stream the client opens meanwhile sends the GOAWAY at once (open_stream). The GOAWAY names
    // the stream just opened, the last this connection takes. Deferred because python-h2, the
    // HTTP/2 layer of httpx, fails on any frame after a GOAWAY, an answer included
    // (docs/third-party-bugs.md): a client that waits for each answer before the next request
    // never sees one before its last answer.
    void leave_after_streams(std::string_view reason) {
        if (going_away_ || closed_) return;
        going_away_ = true;
        goaway_pending_ = true;
        goaway_reason_ = reason;
        goaway_last();
    }

    // Our GOAWAY, naming goaway_last(). From here on a stream the client opens above that id is
    // ignored, and so is every frame on one (RFC 9113 6.8: "Once the GOAWAY is sent, the sender will
    // ignore frames sent on streams initiated by the receiver if the stream has an identifier
    // higher than the included last stream identifier"; the client retries them on a new
    // connection). `why` is for the log line alone.
    [[gnu::cold, gnu::noinline]] void send_goaway(ErrorCode code, std::string_view reason, std::string_view why = {}) {
        const std::uint32_t last = goaway_last();
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info("http2 " + remote_text() + ": GOAWAY after stream " + std::to_string(last) + ", " +
                      std::string(error_name(code)) + ": " + std::string(reason) + std::string(why));
        std::string f;
        append_goaway(f, last, code, reason.substr(0, 64));
        goaway_sent_ = true;
        writer_.control(f);
    }

    // The server stops: the GOAWAY alone, at once, so the client knows which requests it can send again (RFC 9113
    // 6.8: "Endpoints SHOULD always send a GOAWAY frame before closing a connection"). Behind a write the client
    // has not taken it stays unsent: a stop waits for nothing.
    [[gnu::cold]] void goodbye() override {
        if (!closed_ && !goaway_sent_) send_goaway(ErrorCode::no_error, "the server stops");
    }

    // A stream above the id our GOAWAY named: never opened, nothing sent on it, its frames ignored.
    bool ignored(std::uint32_t id) const noexcept { return goaway_sent_ && id > goaway_last_; }

    // The last stream id a GOAWAY names: the highest the client opened, never above what an
    // earlier GOAWAY named (RFC 9113 6.8: the client may already have retried the rest on
    // another connection; fuzz_h2_conn 2026-10-12: a stream opened behind the glitch budget's
    // GOAWAY raised the id in the GOAWAY that closed the connection).
    std::uint32_t goaway_last() noexcept {
        goaway_last_ = std::min(goaway_last_, last_stream_id_);
        return goaway_last_;
    }

    // Graceful: no new streams after this id, the open ones finish, then the connection closes.
    void goaway(ErrorCode code, std::string_view reason) {
        if (going_away_ || closed_) return;
        going_away_ = true;
        send_goaway(code, reason);
        maybe_finish();
    }

    void maybe_finish() {
        if (going_away_ && streams_.active() == 0 && !closed_) {
            if (goaway_pending_) {
                goaway_pending_ = false;
                send_goaway(ErrorCode::no_error, goaway_reason_);
            }
            closing_after_write_ = true;
            if (writer_.idle()) begin_linger();
        }
    }

    // Misbehaviour points: at the soft threshold a GOAWAY, at the budget the close.
    void glitch(std::string_view what) {
        ++glitches_;
        if (!what.empty() && glitches_ <= 3)
            if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
                log->info("http2 " + remote_text() + ": " + std::string(what));
        if (glitches_ == kGlitchSoft) goaway(ErrorCode::enhance_your_calm, "misbehaving client (glitch budget)");
        else if (glitches_ >= kGlitchBudget) connection_error(ErrorCode::enhance_your_calm, "glitch budget exhausted");
    }

    // Streams cancelled before a response, by either side, within one second.
    void count_reset() {
        const auto now = std::chrono::steady_clock::now();
        if (now - reset_window_ >= std::chrono::seconds(1)) {
            reset_window_ = now;
            resets_ = 0;
        }
        if (++resets_ > live_->http2.max_concurrent_streams)
            connection_error(ErrorCode::enhance_your_calm, "streams reset before a response beyond the rate");
    }

    // PING and SETTINGS beyond kControlRate per second are glitches. True when the connection closed.
    bool rate(std::pair<std::chrono::steady_clock::time_point, unsigned>& counter, std::string_view what) {
        const auto now = std::chrono::steady_clock::now();
        if (now - counter.first >= std::chrono::seconds(1)) {
            counter.first = now;
            counter.second = 0;
        }
        if (++counter.second > kControlRate) glitch(what);
        return closed_;
    }

    // ---- timers ----

    void arm_timer(std::chrono::steady_clock::duration d) {
        auto self = this->shared_from_this();
        timer_.expires_after(d);
        timer_.async_wait([self](const asio::error_code& ec) {
            if (ec || self->closed_) return;
            self->check_timeouts();
        });
    }
    void arm_timer() { arm_timer(std::min<std::chrono::steady_clock::duration>(idle_timeout_, kShedAfter)); }

    void check_timeouts() {
        const auto now = std::chrono::steady_clock::now();
        looked_ = false;
        // A header block opens its stream only once complete (finish_block), so its deadline holds
        // whether or not another stream is open; before, it was checked only while one was (audit 2.3).
        if (block_stream_ != 0 && now - block_since_ >= idle_timeout_) {
            connection_error(ErrorCode::enhance_your_calm, "header block not completed in time");
            return;
        }
        // A write the socket does not take: one in flight with no write completed and no byte
        // acknowledged for four idle timeouts closes the connection, whatever the client sends
        // meanwhile (nginx's send_timeout, which counts the writes alone).
        // The check read last_activity_ before, which every read moves, so a client that stopped
        // reading and sent a PING now and then held the connection, its streams and the bytes in its
        // socket indefinitely (security audit 2026-10-07, section 5 item 12). Counted by the ticks:
        // the first one that sees a write in flight starts the count, no clock read per write.
        if (writer_.writing()) {
            if (const bool took = client_took(); took || writer_.writes() != stall_writes_) {
                stall_writes_ = writer_.writes();
                stall_since_ = now;
            } else if (now - stall_since_ >= idle_timeout_ * 4) {
                if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
                    log->info("http2 " + remote_text() + ": closing, a write not taken by the client for " +
                              std::to_string(std::chrono::duration_cast<std::chrono::seconds>(now - stall_since_).count()) + " s");
                close();
                return;
            }
        }
        if (streams_.active() == 0) {
            // Idle is measured from the last completed frame or write (last_progress_): a client
            // sending one byte of a frame every few seconds no longer holds the connection past the
            // idle timeout, as any read refreshing the clock let it (audit 2.3). The shed still
            // follows the bytes: a connection receiving some is not shedding its buffer.
            // The last answers may still be on their way from the kernel to the client, which is progress
            // too (the first check only notes how far they are): the socket of a connection closed
            // meanwhile answers the next thing the client sends, a request or a WINDOW_UPDATE, with a TCP
            // reset, and what the kernel still held was lost (until 0.1.0-alpha.169).
            if (client_took() && noted_ == last_progress_) last_progress_ = now;
            noted_ = last_progress_;
            const auto idle = now - last_progress_;
            if (idle >= idle_timeout_) {
                close();
                return;
            }
            if (now - last_activity_ >= kShedAfter) {
                shed();
                // Nothing more to do until the idle timeout, unless a write is in flight to watch.
                arm_timer(writer_.writing() ? std::min<std::chrono::steady_clock::duration>(idle_timeout_ - idle, kShedAfter)
                                            : idle_timeout_ - idle);
                return;
            }
            arm_timer(std::min<std::chrono::steady_clock::duration>(idle_timeout_ - idle, kShedAfter));
            return;
        } else {
            for (std::size_t i = 0; i < streams_.active();) {
                H2Stream& s = *streams_.all()[i];
                // Closed already, its release deferred until the writer or the pull completion lets
                // go of it (close_stream): nothing more to decide here. Without this the loop met
                // the same stream again and again, cutting it each time, and never returned to the
                // event loop (security audit 2026-10-07, 2.1).
                if (s.state == StreamState::closed) {
                    ++i;
                    continue;
                }
                if (s.responded && !s.finished && !s.pulling && still_arriving(s)) s.since = s.noted = now;
                const auto age = now - s.since;
                bool cut = false;
                const char* why = "";  // for the info line: what made no progress
                if (s.state == StreamState::half_closed_local && age >= idle_timeout_) {  // the body never finished
                    send_rst(s.id, ErrorCode::no_error, "response complete, request body never finished", &s);
                    close_stream(s);
                    if (closed_) return;
                    continue;
                }
                if (s.pending_handler && age >= body_timeout_) {  // a body that does not arrive
                    cut = true;
                    s.unsent_status = 408;
                    why = "the request body did not come (body_timeout)";
                }
                // A response the client does not take. One waiting for its application's next bytes
                // (a pull in flight) is the application's to bound, by its read_timeout, as HTTP/1
                // does: the client's idle clock does not cut it.
                else if (s.responded && !s.finished && !s.pulling && age >= idle_timeout_) {
                    cut = true;
                    why = "the client took nothing of the answer (idle_timeout)";
                } else if (!s.responded && !s.ready && !s.upstream && !s.has_body && age >= idle_timeout_ * 4) {  // stuck
                    cut = true;
                    s.unsent_status = 503;  // the server gave up on its own work, not the client
                    why = "the server did not answer (four times idle_timeout)";
                }
                if (cut) {
                    // How long and why, in the words HTTP/1.1's and HTTP/3's lines use: until
                    // 0.1.0-alpha.144 "no progress, cancelled" for all three (the alpha.143 report, N1).
                    if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
                        log->info("http2 " + remote_for(&s) + " " + stream_text(s) + ": no progress for " +
                                  std::to_string(std::chrono::duration_cast<std::chrono::seconds>(age).count()) + " s, " + why + "; cancelled");
                    send_rst(s.id, ErrorCode::cancel, "");
                    count_reset();
                    close_stream(s);
                    if (closed_) return;
                    continue;  // the slot was swapped
                }
                ++i;
            }
        }
        arm_timer();
    }

    // Whether the client has acknowledged bytes since the last check that had something waiting, asked of
    // the kernel once a check at most (net/acked_bytes.hpp).
    bool client_took() noexcept {
        if (!looked_) {
            looked_ = true;
            took_ = acked_.look(static_cast<int>(lowest().native_handle()));
        }
        return took_;
    }

    // An answer that waits, for room in the socket or for the client's window, while the client is still
    // receiving bytes that were sent before: it does not count as standing still. Until 0.1.0-alpha.169 only
    // a completed write counted, and a download that started fast and went on slowly was cut after
    // idle_timeout with its bytes still arriving. The first check after this stream's last write only notes
    // how far the client is and what the socket had been given by then, this stream's bytes among it: once
    // the client has those, what it takes of another stream says nothing of this one, whose window it holds
    // closed.
    bool still_arriving(H2Stream& s) noexcept {
        const bool took = client_took();
        if (s.noted != s.since) {
            s.noted = s.since;
            s.given = acked_.given();
            return false;
        }
        return took && acked_.before() < s.given;
    }

    // ---- access log ----

    // "stream N", and once the request reached routing its site, method and path, so an info line
    // can be matched to its access-log line; the query is left out, it may carry a token.
    std::string stream_text(const H2Stream& s) const {
        std::string t = "stream " + std::to_string(s.id);
        if (!s.dispatched) return t;
        const Request& req = s.stream.request;
        const std::string_view path = req.target.substr(0, req.target.find('?'));
        t += " (";
        t += s.site && !s.site->server_names.empty() ? std::string_view(s.site->server_names.front()) : std::string_view("-");
        t.append(" ").append(log_text(req.method_name)).append(" ").append(log_text(path)).append(")");
        return t;
    }

    void log_request(H2Stream& s) {
        if (s.logged) return;
        s.logged = true;
        const SiteConfig* site = s.site ? s.site : listener_->router.site(s.stream.request.host);  // refused before routing: its Host's site
        const int sink = site ? site->access_log_sink : listener_->access_sink;  // no site took it: [log] access (alpha.70)
        if (sink < 0) return;
        const Request& req = s.stream.request;
        // A path the site keeps out of its log (access_log_exclude_paths, core/log_exclude.hpp).
        if (log_exclude::excluded(site, req.target, worker_.state.log_path)) return;
        if (remote_.empty()) (void)remote_text();  // the connection's first request, refused before it was routed
        AccessRecord rec;
        rec.remote = s.stream.conn.client_address.empty() ? std::string_view(remote_) : s.stream.conn.client_address;
        rec.host = req.host;
        rec.port = listener_->port;
        rec.method = req.method_name;
        rec.target = req.target;
        rec.version_minor = 1;
        rec.protocol = "HTTP/2.0";
        // The answer's status once its HEADERS were framed; before that, why the stream ended
        // without them (unsent_status: 499 the client left, 408 its body stopped arriving, 400 it
        // broke the protocol, 503 the server gave up), as HTTP/1 logs it.
        rec.status = s.head_sent ? s.stream.response.status : s.unsent_status;
        rec.bytes = s.body_sent;
        rec.referer = req.headers.get("referer");
        rec.user_agent = req.headers.get("user-agent");
        rec.user = s.stream.auth.user;  // verified by [[site.auth]], never the name a refused request claimed
        if (s.stream.response.upstream) rec.upstream = s.stream.response.upstream;
        worker_.state.logs.log(sink, worker_.state.now ? worker_.state.now : std::time(nullptr), rec);
    }

    // An access rule asks for the peer's address (core/stream.hpp PeerSource).
    const asio::ip::address& peer_ip() override {
        if (remote_.empty()) (void)remote_text();
        return remote_addr_;
    }

    // The client's address for an error-log line about stream `s`: "-" for a path its site keeps out
    // of its logs (access_log_exclude_paths, core/log_exclude.hpp), known once the stream is routed.
    std::string remote_for(const H2Stream* s) {
        if (s && log_exclude::excluded(s->site, s->stream.request.target, worker_.state.log_path)) return "-";
        return remote_text();
    }

    std::string remote_text() {
        if (remote_.empty()) {
            asio::error_code ec;
            const auto ep = lowest().remote_endpoint(ec);
            // An IPv4 client of a dual-stack listener is its IPv4 address (net/cidr.hpp unmapped).
            if (!ec) remote_addr_ = unmapped(ep.address());
            remote_ = ec ? std::string("-") : remote_addr_.to_string();
            remote_port_ = ec ? 0 : ep.port();
        }
        return remote_;
    }

    enum class BlockKind { request, trailers, discard };

    Socket socket_;
    Worker& worker_;
    std::shared_ptr<const Generation> gen_;
    const Listener* listener_;
    std::shared_ptr<const CertNames> cert_names_;
    const Config* live_;
    bool retire_ = false;
    const Config& cfg_;
    Dispatcher& dispatcher_;
    asio::steady_timer timer_;
    std::chrono::steady_clock::duration idle_timeout_;
    std::chrono::steady_clock::duration body_timeout_;
    std::chrono::steady_clock::time_point last_activity_;
    // The last completed frame, write, or the start: the idle close's clock. Bytes that complete no
    // frame move only last_activity_ (the shed's and the read's timestamp), not this (audit 2.3).
    std::chrono::steady_clock::time_point last_progress_;
    // The write in flight the timer last saw: the completed-write count then and that tick's time.
    std::uint64_t stall_writes_ = ~std::uint64_t{0};
    std::chrono::steady_clock::time_point stall_since_;
    AckedBytes acked_;     // what the client has acknowledged, asked by the timer (client_took)
    std::chrono::steady_clock::time_point noted_{};  // last_progress_ at the last check with no stream open
    bool looked_ = false;  // in this check
    bool took_ = false;    // and what it said
    std::vector<char> in_;
    std::size_t in_len_ = 0;
    bool read_pending_ = false;
    bool shedding_ = false;  // the pending read was cancelled to drop the receive buffer
    bool idle_counted_ = false;  // in the worker's idle count since the last shed
    unsigned inline_reads_ = 0;
    bool preface_seen_ = false;
    bool settings_seen_ = false;
    bool settings_acked_ = false;
    bool going_away_ = false;
    bool goaway_pending_ = false;   // the GOAWAY is sent once the streams in flight are done
    bool goaway_sent_ = false;      // our GOAWAY is out: streams above goaway_last_ are ignored
    std::string goaway_reason_;
    bool closing_after_write_ = false;
    bool linger_ = false;
    bool failed_ = false;  // connection_error: the client is not waited for (linger_wait)
    std::uint64_t lingered_ = 0;  // bytes read and dropped since
    bool closed_ = false;
    unsigned config_seq_ = 0;  // counts the configurations this connection has taken
    std::vector<std::pair<unsigned, std::shared_ptr<const Generation>>> old_configs_;  // those open streams were routed in
    unsigned auth_waiting_ = 0;  // password verifications out for streams of this connection (their continuations hold a stream's object)
    // The header block being assembled.
    std::string block_;
    std::string decode_scratch_;  // where a request's fields are decoded (reserved once, hot); each stream keeps an exact copy
    std::uint32_t block_stream_ = 0;
    bool block_end_stream_ = false;
    unsigned block_frames_ = 0;
    BlockKind block_kind_ = BlockKind::request;
    std::chrono::steady_clock::time_point block_since_{};
    bool in_read_ = false;  // inside a read's frame loop: clock_now() is the read's timestamp
    hpack::Decoder decoder_;
    PeerSettings peer_;
    std::uint32_t conn_recv_grant_ = kDefaultWindow;  // what the peer may still send us in total
    std::uint32_t conn_unreturned_ = 0;
    std::uint32_t last_stream_id_ = 0;
    std::uint32_t goaway_last_ = kMaxStreamId;  // the id the last GOAWAY sent named (goaway_last)
    std::uint32_t streams_opened_ = 0;
    http::StreamPool<H2Stream> streams_;  // the active table and the pool (http/stream_pool.hpp)
    std::uint32_t recent_closed_[kRecentClosed] = {};
    unsigned recent_pos_ = 0;
    std::uint32_t reset_sent_[kResetSent] = {};
    unsigned reset_sent_pos_ = 0;
    unsigned glitches_ = 0;
    unsigned resets_ = 0;
    std::chrono::steady_clock::time_point reset_window_{};
    std::pair<std::chrono::steady_clock::time_point, unsigned> ping_rate_{}, settings_rate_{};
    std::string remote_;
    AuthMemo auth_memo_;  // [[site.auth]] (core/stream.hpp)
    std::uint16_t remote_port_ = 0;
    asio::ip::address remote_addr_;
    bool trusted_checked_ = false;
    bool trusted_peer_ = false;
    Http2Writer<Socket, Http2Connection> writer_;  // last: it references socket_ and *this
};

}  // namespace agensio::h2
