// HTTP/2 response writer: turns the Responses of ready streams into HEADERS and DATA
// frames and writes them, together with the pending control frames, in write cycles.
// One cycle is one buffer: control frames first, then each ready stream's head and up to
// a quantum of body bytes within its send window, the connection window and the peer's
// frame size, a stream with more to send going back to the end of the list (round
// robin). Frame headers, heads and small payloads are appended to the buffer; a payload
// above kCopyMax on a plain socket (a cache entry, a chunk) and a pre-framed file block
// on TLS are written from where they are, as scatter entries between the buffer's runs.
// So the answers of one read leave in one send, and on TLS as a run of records. The head is
// HPACK: the status index, the worker's server+date pair refreshed once per second, the
// response's prebuilt block (a cache entry's, built at insert) or its text block encoded
// now, and the extra fields. StreamBody sources (FastCGI, proxy, CGI) are pulled one
// chunk at a time per stream, at most kPullBudget streams at once per connection, so an
// origin is never read faster than the client takes.
//
// The connection (Owner) provides the socket, its lifetime (shared_from_this), close(),
// touch() and last_activity() (the clock as of a write's completion: the streams whose
// bytes it carried made progress then), on_stream_written(H2Stream&) when a stream's
// END_STREAM has been handed to the kernel, on_stream_failed(H2Stream&) when a source
// fails mid-body, and release_deferred(H2Stream&) for a stream closed while its bytes
// were in flight.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <asio.hpp>

#include "config.hpp"
#include "core/fields.hpp"
#include "core/response_fields.hpp"
#include "core/strings.hpp"
#include "core/worker_state.hpp"
#include "http1/writer.hpp"  // IsTlsStream
#include "http2/frame.hpp"
#include "http2/hpack.hpp"
#include "http2/stream.hpp"

namespace agensio::h2 {

template <class Socket, class Owner>
class Http2Writer {
public:
    static constexpr std::size_t kTlsRecord = 16384;       // TLS plaintext bytes per record
    // DATA payload per frame: on TLS a frame with its 9-byte header is exactly one record,
    // so a run of frames never leaves a short record behind (measured on the 10 MB TLS
    // stream: 16,393-byte writes made one full record plus a 9-byte one each, twice the
    // sends nginx makes; that was the one row it won).
    static constexpr std::size_t kPayload = IsTlsStream<Socket>::value ? kTlsRecord - kFrameHeaderSize : 16384;
    static constexpr std::size_t kFramesPerChunk = 4;      // file frames read with one preadv
    static constexpr std::size_t kSlot = kFrameHeaderSize + kPayload;
    static constexpr std::size_t kQuantum = kFramesPerChunk * kPayload;  // body bytes per stream per cycle
    // Body bytes per cycle. On TLS the whole cycle is encrypted from the one buffer; 64 KB
    // keeps the copy and the encrypt in cache (measured 2026-09-24 on the arena's
    // static-h2: 256 KB cycles cost 9 % after the write batching made every cycle full).
    static constexpr std::size_t kMaxCycleBytes = IsTlsStream<Socket>::value ? 64 * 1024 : 256 * 1024;
    // A payload up to this size is copied into the cycle's buffer, cheaper than the scatter
    // entry it would otherwise be (on TLS every payload is, so a header never becomes a
    // record of its own); above it, on a plain socket, the payload is written from where
    // it is. The scatter entries per cycle are bounded: asio hands the kernel 64 per call.
    static constexpr std::size_t kCopyMax = 2048;
    static constexpr std::size_t kMaxExternal = 128;
    static constexpr unsigned kPullBudget = 8;             // StreamBody reads in flight per connection
    static constexpr unsigned kInlineBudget = 8;           // cycles completed inline before yielding to the loop

    Http2Writer(Socket& socket, Owner& owner, asio::io_context& ctx, const Config& cfg)
        : socket_(socket), owner_(owner), ctx_(ctx), cfg_(cfg) {
        ctl_.reserve(256);
    }
    Http2Writer(const Http2Writer&) = delete;
    Http2Writer& operator=(const Http2Writer&) = delete;

    // ---- what the connection feeds ----

    // A control frame (SETTINGS, PING ACK, WINDOW_UPDATE, RST_STREAM, GOAWAY) goes out with
    // the next cycle, ahead of stream data.
    void control(std::string_view frame) {
        ctl_.append(frame);
        schedule();
    }
    // The stream's response is filled (or its window or source data became available). A
    // closed stream is never queued: nothing more goes out on it, and its object may go back
    // to the pool while the list still pointed at it (2026-10-12, fuzz_h2_conn: a WINDOW_UPDATE
    // re-queued a stream cut by the idle check, its pooled object then sent a blank 200 head).
    void enqueue(H2Stream& s) {
        if (s.state == StreamState::closed) return;
        if (!s.in_ready) {
            s.in_ready = true;
            s.next_ready = nullptr;
            if (ready_tail_) ready_tail_->next_ready = &s;
            else ready_head_ = &s;
            ready_tail_ = &s;
        }
        schedule();
    }
    // The stream was reset or closed: forget it (bytes already in flight finish on their own).
    // The waiting list first: a stream held back by the pull budget is in no ready list. Until
    // 0.1.0-alpha.151 the list was cleared only for a stream found queued, so one reset while it
    // waited stayed in the list as its object went back to the pool: the next completed write
    // queued the pooled object, which sent a blank head on the old stream's id and gave the next
    // request that took it an answer without a head; after the idle shed the entry was a freed
    // object's address.
    void dequeue(H2Stream& s) noexcept {
        if (s.waiting) [[unlikely]] {
            for (auto& w : waiting_)
                if (w == &s) w = nullptr;
            s.waiting = false;
        }
        if (!s.in_ready) return;
        H2Stream* prev = nullptr;
        for (H2Stream* p = ready_head_; p; prev = p, p = p->next_ready) {
            if (p != &s) continue;
            if (prev) prev->next_ready = p->next_ready;
            else ready_head_ = p->next_ready;
            if (ready_tail_ == p) ready_tail_ = prev;
            break;
        }
        s.in_ready = false;
        s.next_ready = nullptr;
    }
    // True while bytes of this stream are in the write in flight (its buffers must live on).
    bool in_flight(const H2Stream& s) const noexcept { return writing_ && s.in_cycle; }
    // Runs a cycle now, unless one is being built, one is in flight, or a completion is
    // running its callbacks: then the tail of that work runs the next cycle, so a callback
    // that enqueues a frame can never start a cycle inside the cycle that is calling it
    // (the recursion the sanitizer found under h2load as a stack overflow).
    void schedule() {
        if (holding_ || writing_ || building_ || in_completion_) {
            again_ = true;
            return;
        }
        cycle();
    }
    // While held, enqueued streams and control frames wait; release starts the one cycle
    // that carries them all. The connection holds the writer across the frames of one
    // read, so a hundred answers to a hundred HEADERS frames leave in one write instead
    // of one every few streams (the write completes inline on a fast socket, and the
    // next cycle used to start with whatever was ready by then).
    void hold() noexcept { holding_ = true; }
    void release() {
        holding_ = false;
        if (again_) schedule();
    }
    // Emit at respond (design 6.6): while the connection holds the writer inside a read's
    // frame loop and no write is in flight, an answer that is complete and small (no body,
    // or a memory body up to kCopyMax within the windows) goes straight into the cycle's
    // buffer, and the caller closes its stream at once, since nothing in the cycle refers
    // to it: a read of a hundred requests reuses one or two hot stream objects instead of
    // holding a hundred cold ones until the write completes (the twelve-worker profile of
    // 2026-09-24: 1.54 instructions per cycle against 4.16 on one worker). False when the
    // answer has to go through the ready list.
    bool emit_now(H2Stream& s) {
        if (!holding_ || writing_ || building_ || in_completion_ || closed_) return false;
        if (out_.size() >= kMaxCycleBytes) return false;
        Response& r = s.stream.response;
        std::string_view body;
        if (!r.head && has_body(r.body)) {
            const auto* m = std::get_if<MemoryBody>(&r.body);
            if (!m || m->data.size() > kCopyMax) return false;
            body = m->data;
            const auto n = static_cast<std::int32_t>(body.size());
            if (n > 0 && (s.send_window < n || conn_window_ < n)) return false;
        }
        if (!ctl_.empty()) {  // control frames produced before this answer stay ahead of it
            out_.append(ctl_);
            ctl_.clear();
        }
        const std::size_t at = out_.size();
        build_head(s, out_);
        const bool end = body.empty();
        close_headers(at, end, s.id);
        if (!end) {
            data_frame(s.id, body, true);
            s.send_window -= static_cast<std::int32_t>(body.size());
            conn_window_ -= static_cast<std::int32_t>(body.size());
            s.body_sent = body.size();
        }
        s.head_sent = s.responded = s.finished = true;
        again_ = true;  // the release of the hold sends the cycle
        return true;
    }
    struct Hold {
        Http2Writer& w;
        explicit Hold(Http2Writer& writer) noexcept : w(writer) { w.hold(); }
        ~Hold() { w.release(); }
        Hold(const Hold&) = delete;
        Hold& operator=(const Hold&) = delete;
    };
    // The peer's SETTINGS_HEADER_TABLE_SIZE: the most our encoder's table may be.
    void set_peer_table_size(std::uint32_t v) { encoder_.set_peer_max(v); }
    const hpack::Encoder& encoder() const noexcept { return encoder_; }
    // The peer's connection-level window and frame size (SETTINGS, WINDOW_UPDATE).
    std::int32_t conn_window() const noexcept { return conn_window_; }
    void set_conn_window(std::int32_t w) noexcept { conn_window_ = w; }
    void set_max_frame(std::uint32_t n) noexcept { max_frame_ = n; }
    bool idle() const noexcept { return !writing_ && ctl_.empty() && ready_head_ == nullptr && out_.empty(); }
    // A write in flight, and the writes completed so far: the connection's timer tells a write the
    // socket does not take from one that completes, without a clock read per write.
    bool writing() const noexcept { return writing_; }
    std::uint64_t writes() const noexcept { return writes_; }
    unsigned pulls() const noexcept { return pulls_; }

    // Idle: the coalescing buffer (up to a cycle's worth) and the scatter list go.
    void shed() noexcept {
        if (writing_ || !out_.empty()) return;
        std::string().swap(out_);
        std::vector<External>().swap(external_);
        std::vector<asio::const_buffer>().swap(bufs_);
    }

    // The connection is closing: nothing more is written, in-flight completions are ignored.
    void reset() noexcept {
        closed_ = true;
        // Each ready stream unlinked and unmarked: one released after the close (a pull answered
        // late) is not still marked queued (stream.hpp's reset asserts it; fuzz_h2_bodies 2026-11-07).
        while (pop_ready()) {}
        ctl_.clear();
        forget_waiting();
    }

private:
    enum class Emit { more, blocked, pulling, finished };

    std::shared_ptr<Owner> self() { return owner_.shared_from_this(); }
    template <class F>
    auto immediate(F&& f) {
        return asio::bind_immediate_executor(ctx_.get_executor(), std::forward<F>(f));
    }

    H2Stream* pop_ready() noexcept {
        H2Stream* s = ready_head_;
        if (!s) return nullptr;
        ready_head_ = s->next_ready;
        if (!ready_head_) ready_tail_ = nullptr;
        s->in_ready = false;
        s->next_ready = nullptr;
        return s;
    }

    // ---- the write cycle ----

    void cycle() {
        if (closed_ || writing_ || building_) return;
        building_ = true;
        again_ = false;
        finished_.clear();
        inflight_.clear();
        std::size_t bytes = out_.size();  // what emit_now() put there already counts
        if (!ctl_.empty()) {  // control frames first; ctl_ takes new ones while this cycle is in flight
            out_.append(ctl_);
            bytes += ctl_.size();
            ctl_.clear();
        }
        // Each ready stream once per cycle: the head of the list at cycle start marks the round.
        std::size_t rounds = 0;
        for (H2Stream* p = ready_head_; p; p = p->next_ready) ++rounds;
        while (rounds-- > 0 && external_.size() < kMaxExternal && bytes < kMaxCycleBytes) {
            H2Stream* s = pop_ready();
            if (!s) break;
            const std::size_t before = bytes;
            switch (emit(*s, bytes)) {
                case Emit::more:
                    enqueue_silent(*s);  // back to the end: round robin
                    break;
                case Emit::blocked:   // window: WINDOW_UPDATE re-enqueues it
                case Emit::pulling:   // source: the pull completion re-enqueues it
                case Emit::finished:
                    break;
            }
            if (bytes > before || !inflight_.empty()) note_inflight(*s);
        }
        building_ = false;
        if (out_.empty() && external_.empty()) {
            // Nothing to write, but work came while the cycle was built: a pull answered inline
            // re-queued its stream after its turn (the source's last read, 0 bytes: the stream
            // waited for its END_STREAM until the client sent something), or a control frame.
            if (again_) schedule();
            return;
        }
        writing_ = true;
        auto done = immediate([self = self(), this](const asio::error_code& ec, std::size_t) { on_written(ec); });
        if (external_.empty()) {  // the whole cycle in the one buffer: one send, on TLS a run of records
            asio::async_write(socket_, asio::buffer(out_), done);
            return;
        }
        // Payloads written from where they are, each between the buffer's bytes before and
        // after it; on TLS those are whole frames (pre-framed file blocks), so every entry
        // is an integral number of records but its last.
        bufs_.clear();
        std::size_t pos = 0;
        for (const External& e : external_) {
            if (e.at > pos) bufs_.push_back(asio::buffer(out_.data() + pos, e.at - pos));
            bufs_.push_back(asio::buffer(e.data, e.len));
            pos = e.at;
        }
        if (pos < out_.size()) bufs_.push_back(asio::buffer(out_.data() + pos, out_.size() - pos));
        asio::async_write(socket_, bufs_, done);
    }

    void forget_waiting() noexcept {
        for (H2Stream* w : waiting_)
            if (w) w->waiting = false;
        waiting_.clear();
    }

    // The streams held back by the pull budget, queued again once it has room. True when it queued any.
    bool requeue_waiting() noexcept {
        if (pulls_ >= kPullBudget || waiting_.empty()) return false;
        for (H2Stream* w : waiting_) {
            if (!w) continue;
            w->waiting = false;
            enqueue_silent(*w);
        }
        waiting_.clear();
        return ready_head_ != nullptr;
    }

    void enqueue_silent(H2Stream& s) noexcept {
        if (s.in_ready || s.state == StreamState::closed) return;
        s.in_ready = true;
        s.next_ready = nullptr;
        if (ready_tail_) ready_tail_->next_ready = &s;
        else ready_head_ = &s;
        ready_tail_ = &s;
    }

    void note_inflight(H2Stream& s) {
        if (s.in_cycle) return;
        s.in_cycle = true;
        inflight_.emplace_back(&s, s.gen);
    }

    void on_written(const asio::error_code& ec) {
        writing_ = false;
        ++writes_;
        out_.clear();  // the cycle's bytes are with the kernel; the next cycle builds from empty
        external_.clear();
        if (closed_ || ec) {  // nothing of the cycle's streams is in flight any more, nor will be
            for (const auto& [p, gen] : inflight_) p->in_cycle = false;
            inflight_.clear();
            if (!closed_) owner_.close();
            return;
        }
        owner_.touch();
        // The cycle's lists are taken over before any callback runs: a callback may enqueue
        // work (that sets again_) but never starts a cycle here (in_completion_).
        in_completion_ = true;
        done_.swap(finished_);
        finished_.clear();
        flown_.swap(inflight_);
        inflight_.clear();
        // The bytes are with the kernel: every stream that had some in this cycle made
        // progress now (the timeouts count from here), and its cycle mark comes off.
        const auto written_at = owner_.last_activity();
        for (const auto& [p, gen] : flown_) {
            p->in_cycle = false;
            if (p->gen == gen) p->since = written_at;
        }
        // Streams closed while their bytes were in flight can be released now.
        for (const auto& [p, gen] : flown_)
            if (p->gen == gen && p->defer_release) owner_.release_deferred(*p);
        for (const auto& [p, gen] : done_)
            if (p->gen == gen && !p->defer_release) owner_.on_stream_written(*p);
        in_completion_ = false;
        if (closed_) return;
        requeue_waiting();  // pulls that waited for the budget
        if (again_ || ready_head_ || !ctl_.empty()) {
            // A write that completes inline brings the next cycle here on the same stack:
            // after kInlineBudget of them the continuation is posted, which bounds the depth
            // and gives the other connections of the worker their turn.
            if (++inline_runs_ >= kInlineBudget) {
                inline_runs_ = 0;
                asio::post(ctx_, [self = self(), this] { schedule(); });
                return;
            }
            cycle();
            return;
        }
        inline_runs_ = 0;
        owner_.after_write();
    }

    // ---- frames of one stream ----

    void frame_header(std::uint32_t length, FrameType type, std::uint8_t flags, std::uint32_t stream_id) {
        const std::size_t at = out_.size();
        out_.resize(at + kFrameHeaderSize);
        write_frame_header(reinterpret_cast<unsigned char*>(out_.data() + at), length, type, flags, stream_id);  // NOLINT: bytes
    }
    // A DATA frame: the header into the buffer; the payload copied behind it when small
    // (on TLS always), else written from where it is. True when the cycle refers to the
    // payload's bytes, which must then stay as they are until the write completes.
    bool data_frame(std::uint32_t stream_id, std::string_view payload, bool end) {
        frame_header(static_cast<std::uint32_t>(payload.size()), FrameType::data, end ? flag::end_stream : 0, stream_id);
        if (payload.empty()) return false;
        if (IsTlsStream<Socket>::value || payload.size() <= kCopyMax) {
            out_.append(payload);
            return false;
        }
        external_.push_back({out_.size(), payload.data(), payload.size()});
        return true;
    }

    static StreamBody* source_of(Response& r) noexcept {
        auto* p = std::get_if<std::unique_ptr<StreamBody>>(&r.body);
        return p ? p->get() : nullptr;
    }

    // Appends the stream's next frames to the cycle. `bytes` counts the cycle's payload.
    Emit emit(H2Stream& s, std::size_t& bytes) {
        Response& r = s.stream.response;
        if (!s.head_sent) {
            const std::size_t at = out_.size();
            build_head(s, out_);
            bool end = r.head || !has_body(r.body);
            if (!end) {
                if (const auto* m = std::get_if<MemoryBody>(&r.body)) end = m->data.empty();
                else if (const auto* f = std::get_if<FileBody>(&r.body)) end = f->size == 0;
            }
            close_headers(at, end, s.id);
            bytes += out_.size() - at;
            s.head_sent = s.responded = true;
            if (end) {
                s.finished = true;
                finished_.emplace_back(&s, s.gen);
                return Emit::finished;
            }
        }
        std::size_t quantum = kQuantum;
        bool chunk_referenced = false;  // this cycle writes bytes of the stream's chunk from where they are
        while (external_.size() < kMaxExternal) {
            std::string_view data;
            bool last = false;
            if (const auto* m = std::get_if<MemoryBody>(&r.body)) {
                data = m->data.substr(static_cast<std::size_t>(s.body_offset));
                last = true;  // everything is at hand
            } else if (auto* f = std::get_if<FileBody>(&r.body)) {
                // A pre-framed block: up to kFramesPerChunk frames read with one preadv into
                // the payload slots of the chunk, the headers written in place, one
                // contiguous piece and no copy; every frame but the last fills its slot, so
                // on TLS each is one record.
                const std::uint64_t remaining = f->size - s.body_offset;
                if (remaining == 0) {
                    data = {};
                } else {
                    if (s.send_window <= 0 || conn_window_ <= 0) return Emit::blocked;
                    std::size_t allowed = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, quantum));
                    allowed = std::min<std::size_t>(allowed, static_cast<std::size_t>(s.send_window));
                    allowed = std::min<std::size_t>(allowed, static_cast<std::size_t>(conn_window_));
                    if (allowed == 0) return quantum == 0 ? Emit::more : Emit::blocked;
                    if (s.chunk.size() < kFramesPerChunk * kSlot) s.chunk.resize(kFramesPerChunk * kSlot);
                    File::MutSlice slices[kFramesPerChunk];
                    int frames = 0;
                    for (std::size_t left = allowed; left > 0 && frames < static_cast<int>(kFramesPerChunk); ++frames) {
                        const std::size_t n = std::min(left, kPayload);
                        slices[frames] = File::MutSlice{s.chunk.data() + static_cast<std::size_t>(frames) * kSlot + kFrameHeaderSize, n};
                        left -= n;
                    }
                    const std::int64_t got = f->file->read_at(slices, frames, f->offset + s.body_offset);
                    if (got <= 0) {  // the file shrank or failed: the client sees a truncated stream
                        owner_.on_stream_failed(s);
                        return Emit::finished;
                    }
                    const std::size_t total = static_cast<std::size_t>(got);
                    const bool ends = s.body_offset + total == f->size;
                    std::size_t left = total, block = 0;
                    for (int i = 0; i < frames && left > 0; ++i) {
                        const std::size_t n = std::min(left, slices[i].len);
                        left -= n;
                        write_frame_header(reinterpret_cast<unsigned char*>(s.chunk.data() + static_cast<std::size_t>(i) * kSlot),  // NOLINT
                                           static_cast<std::uint32_t>(n), FrameType::data,
                                           (ends && left == 0) ? flag::end_stream : 0, s.id);
                        block = static_cast<std::size_t>(i) * kSlot + kFrameHeaderSize + n;
                    }
                    external_.push_back({out_.size(), s.chunk.data(), block});  // pre-framed: whole records on TLS
                    s.body_offset += total;
                    s.body_sent += total;
                    s.send_window -= static_cast<std::int32_t>(total);
                    conn_window_ -= static_cast<std::int32_t>(total);
                    quantum -= std::min(quantum, total);
                    bytes += total;
                    if (ends) {
                        s.finished = true;
                        finished_.emplace_back(&s, s.gen);
                        return Emit::finished;
                    }
                    if (quantum == 0 || external_.size() >= kMaxExternal) return Emit::more;
                    continue;
                }
            } else if (StreamBody* source = source_of(r)) {
                // A source of known length whose every byte was read is at its end: its last chunk's
                // last frame carries END_STREAM, as a file's does. Until 0.1.0-alpha.149 the end was a
                // pull of its own in the next cycle, re-queued silently; on h2c, where that cycle waits
                // for the write of the chunk it refers to, the cycle had nothing else to send, started
                // no other, and the stream waited for its END_STREAM until the client sent something
                // or the idle timeout cancelled it (the alpha.148 report, F1).
                if (s.source_sized && s.source_remaining == 0) s.source_done = true;
                if (s.chunk_pos == s.chunk_len) {
                    if (!s.source_done) {
                        // A read in flight: a WINDOW_UPDATE or a SETTINGS change re-queues every
                        // answering stream, this one too, and its completion re-queues it. A second
                        // read on the source, into the same chunk, lost the first one's answer (the
                        // upstream keeps one waiter: pulls_ never came back down, and the connection's
                        // next answer got a second HEADERS frame) or mixed two reads' bytes (a source
                        // answering through the loop: the compressed body's yield).
                        if (s.pulling) return Emit::pulling;
                        // The chunk's bytes go out from where they are in this cycle (h2c, above
                        // kCopyMax): the next read waits for the write, which takes them first.
                        if (chunk_referenced) return Emit::more;
                        if (pulls_ >= kPullBudget) {
                            // Listed once. A WINDOW_UPDATE for the connection brings every answering
                            // stream here again, and until 0.1.0-alpha.151 each visit appended the
                            // stream once more: with the eight reads out on quiet sources nothing
                            // emptied the list, which grew with every read of the client's socket
                            // (a hundred streams and 300,000 small writes: 170 MB).
                            if (!s.waiting) {
                                s.waiting = true;
                                waiting_.push_back(&s);
                            }
                            return Emit::pulling;
                        }
                        pull(s, *source);
                        return Emit::pulling;
                    }
                    data = {};
                } else {
                    data = std::string_view(s.chunk.data() + s.chunk_pos, s.chunk_len - s.chunk_pos);
                    last = s.source_done;  // the source already said so, this chunk is its last
                }
            }
            if (data.empty()) {  // the end: an empty DATA frame carries END_STREAM
                if (!s.finished) {
                    frame_header(0, FrameType::data, flag::end_stream, s.id);
                    s.finished = true;
                    finished_.emplace_back(&s, s.gen);
                }
                return Emit::finished;
            }
            std::size_t n = std::min(data.size(), quantum);
            n = std::min<std::size_t>(n, std::min<std::size_t>(max_frame_, kPayload));
            if (s.send_window <= 0 || conn_window_ <= 0) return Emit::blocked;
            n = std::min<std::size_t>(n, static_cast<std::size_t>(s.send_window));
            n = std::min<std::size_t>(n, static_cast<std::size_t>(conn_window_));
            if (n == 0) return quantum == 0 ? Emit::more : Emit::blocked;
            const bool end = last && n == data.size();
            const bool referenced = data_frame(s.id, data.substr(0, n), end);
            s.body_offset += n;
            s.body_sent += n;
            if (source_of(r)) {
                s.chunk_pos += n;
                chunk_referenced = chunk_referenced || referenced;
            }
            s.send_window -= static_cast<std::int32_t>(n);
            conn_window_ -= static_cast<std::int32_t>(n);
            quantum -= n;
            bytes += n;
            if (end) {
                s.finished = true;
                finished_.emplace_back(&s, s.gen);
                return Emit::finished;
            }
            if (quantum == 0) return Emit::more;
        }
        return Emit::more;
    }

    void pull(H2Stream& s, StreamBody& source) {
        if (s.chunk.empty()) s.chunk.resize(cfg_.stream_chunk_size);
        std::size_t want = s.chunk.size();
        if (s.source_sized) want = static_cast<std::size_t>(std::min<std::uint64_t>(s.source_remaining, want));
        s.pulling = true;
        ++pulls_;
        source.async_read(s.chunk.data(), want,
                          [self = self(), this, sp = &s, gen = s.gen](std::error_code ec, std::size_t n) {
                              --pulls_;
                              H2Stream& st = *sp;
                              st.pulling = false;
                              // Reset or closed meanwhile: the stream is only now free. Its place in the
                              // budget is free too, and no write follows a reset to hand it on: the
                              // streams that waited are queued here. Until 0.1.0-alpha.151 they waited for
                              // the connection's next completed write, which with every reading stream
                              // reset and the client quiet did not come before their timeout.
                              if (st.gen != gen || st.state == StreamState::closed) {
                                  owner_.release_deferred(st);
                                  if (!closed_ && requeue_waiting()) schedule();
                                  return;
                              }
                              if (closed_) return;
                              if (ec || (n == 0 && st.source_sized && st.source_remaining > 0)) {
                                  owner_.on_stream_failed(st, ec);  // the source failed or ended short
                                  return;
                              }
                              if (n == 0) {
                                  st.source_done = true;
                              } else {
                                  if (st.source_sized) st.source_remaining -= n;
                                  st.chunk_len = n;
                                  st.chunk_pos = 0;
                              }
                              enqueue(st);
                          });
    }

    // ---- the head ----

    // The head build_head put at out_[at] (a frame header slot, then the block): one HEADERS frame
    // when the block fits the peer's SETTINGS_MAX_FRAME_SIZE, else HEADERS and CONTINUATION frames,
    // contiguous, the last with END_HEADERS (RFC 9113 4.2, 6.2, 6.10). Before, one HEADERS frame
    // carried any block, and one over the peer's frame size (an application's large cookies, a
    // site's response fields: up to 16 KB of values) was a FRAME_SIZE_ERROR that closed the client's
    // connection. A block that large is rare, so the split copies its tail once.
    void close_headers(std::size_t at, bool end_stream, std::uint32_t id) {
        const std::size_t len = out_.size() - at - kFrameHeaderSize;
        const std::size_t max = max_frame_;
        const auto es = static_cast<std::uint8_t>(end_stream ? flag::end_stream : 0);
        auto header_at = [this](std::size_t pos) { return reinterpret_cast<unsigned char*>(out_.data() + pos); };  // NOLINT: bytes
        if (len <= max) {
            write_frame_header(header_at(at), static_cast<std::uint32_t>(len), FrameType::headers, static_cast<std::uint8_t>(flag::end_headers | es), id);
            return;
        }
        const std::string rest(out_, at + kFrameHeaderSize + max);  // the block past the first frame
        out_.resize(at + kFrameHeaderSize + max);
        write_frame_header(header_at(at), static_cast<std::uint32_t>(max), FrameType::headers, es, id);
        for (std::size_t off = 0; off < rest.size(); off += max) {
            const std::size_t n = std::min(max, rest.size() - off);
            const std::size_t h = out_.size();
            out_.resize(h + kFrameHeaderSize);
            write_frame_header(header_at(h), static_cast<std::uint32_t>(n), FrameType::continuation,
                               off + n == rest.size() ? flag::end_headers : std::uint8_t{0}, id);
            out_.append(rest, off, n);
        }
    }

    // "Name: value\r\n" lines (an upstream's or a handler's text block) to HPACK literals;
    // connection-specific fields are dropped (RFC 9113 8.2.2).
    void encode_text_block(std::string& out, std::string_view text, std::string& scratch) {
        while (!text.empty()) {
            const std::size_t eol = text.find("\r\n");
            const std::string_view line = text.substr(0, eol);
            text = eol == std::string_view::npos ? std::string_view() : text.substr(eol + 2);
            if (line.empty()) continue;
            const std::size_t colon = line.find(':');
            if (colon == std::string_view::npos || colon == 0) continue;
            std::string_view value = line.substr(colon + 1);
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
            while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
            append_lower(out, line.substr(0, colon), value, scratch);
        }
    }
    void append_lower(std::string& out, std::string_view name, std::string_view value, std::string& scratch) {
        scratch.assign(name);
        for (char& c : scratch) c = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
        if (fields::connection_specific(scratch)) return;
        encoder_.field(out, scratch, value);
    }

    // The head through the connection's dynamic table (design 6.2.1): status, server and
    // date by remembered index, the representation's type and coding through the table,
    // then the entry's prebuilt tail of literals, or a text block field by field.
    // Appends the HEADERS frame to `h`: a frame header slot, filled in by emit(), then the block.
    void build_head(H2Stream& s, std::string& h) {
        Response& r = s.stream.response;
        WorkerState& ws = owner_.worker_state();
        h.append(kFrameHeaderSize, '\0');
        encoder_.begin(h);
        hpack::append_status(h, r.status);
        if (!ws.server_line.empty()) {
            if (ws.h2_server_insert.empty()) hpack::append_insert(ws.h2_server_insert, "server", ws.server_value);
            encoder_.server(h, ws.server_value, ws.h2_server_insert);
        }
        if (ws.h2_date_time != ws.now) {  // the date's inserting literal, once per second per worker
            ws.h2_date_insert.clear();
            hpack::append_insert(ws.h2_date_insert, "date", ws.date.at(ws.now));
            ws.h2_date_time = ws.now;
        }
        encoder_.date(h, ws.now, ws.date.at(ws.now), ws.h2_date_insert);
        if (!r.alt_svc.empty()) encoder_.alt_svc(h, r.alt_svc);
        if (s.stream.fields && !s.stream.fields->hsts.empty()) encoder_.hsts(h, s.stream.fields->hsts);  // the site's hsts
        if (!r.prebuilt_h2.empty()) {
            if (!r.content_type.empty()) encoder_.content_type(h, r.content_type);
            if (!r.content_encoding.empty()) encoder_.field(h, "content-encoding", r.content_encoding);
            if (r.vary) encoder_.field(h, "vary", "Accept-Encoding");
            h.append(r.prebuilt_h2);
        } else if (!r.prebuilt_headers.empty()) {
            encode_text_block(h, r.prebuilt_headers, s.scratch);
        }
        if (const HeaderSet* rules = response_fields::pending(s.stream))  // the site's response_headers
            response_fields::apply(s.stream, *rules, [&](std::string_view name, std::string_view value) { append_lower(h, name, value, s.scratch); });
        else
            for (const HeaderField& f : r.headers) append_lower(h, f.name, f.value, s.scratch);
        if (const StreamBody* source = source_of(r)) {
            std::uint64_t len = 0;
            s.source_sized = source->length(len);
            s.source_remaining = len;
            if (s.source_sized) {
                s.scratch.clear();
                append_number(s.scratch, len);
                encoder_.field(h, "content-length", s.scratch);
            }
        }
    }

    Socket& socket_;
    Owner& owner_;
    asio::io_context& ctx_;
    const Config& cfg_;
    hpack::Encoder encoder_;  // the connection's dynamic table for response heads (design 6.2.1)
    std::string ctl_;  // control frames waiting for the next cycle
    std::string out_;  // the cycle in flight: control frames, heads, frame headers, copied payloads
    struct External {  // a payload written from where it is, before out_[at]
        std::size_t at;
        const char* data;
        std::size_t len;
    };
    std::vector<External> external_;
    std::vector<asio::const_buffer> bufs_;  // the scatter list of a cycle with external payloads
    std::vector<std::pair<H2Stream*, unsigned>> finished_;  // END_STREAM queued in this cycle
    std::vector<std::pair<H2Stream*, unsigned>> inflight_;  // streams with bytes in this cycle
    std::vector<std::pair<H2Stream*, unsigned>> done_, flown_;  // the same two, taken over by the completion
    std::vector<H2Stream*> waiting_;                        // pulls held back by the budget
    H2Stream* ready_head_ = nullptr;
    H2Stream* ready_tail_ = nullptr;
    std::int32_t conn_window_ = static_cast<std::int32_t>(65535);
    std::uint32_t max_frame_ = 16384;
    unsigned pulls_ = 0;
    unsigned inline_runs_ = 0;
    std::uint64_t writes_ = 0;  // completed writes
    bool writing_ = false;
    bool holding_ = false;        // the connection is inside a read's frame loop: cycles wait for release()
    bool building_ = false;       // a cycle is being assembled
    bool in_completion_ = false;  // on_written is running the owner's callbacks
    bool again_ = false;
    bool closed_ = false;
};

}  // namespace agensio::h2
