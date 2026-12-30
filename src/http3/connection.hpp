// The HTTP/3 connection (RFC 9114) over a QuicConnection (design-http3 section 7): the
// control and QPACK streams both ways, request streams turned into Streams for the
// dispatcher exactly as HTTP/2 does (the same request assembler, the same pool, the same
// dispatch), answers as a HEADERS frame and DATA frames on the stream's send side, the
// request body as the pull source behind Request::body with the bytes waiting in the
// QUIC stream's receive buffer until the handler takes them (credit returns as it
// does), the access log. It fulfils the contract of design-http2 5.1 for HTTP/3.
#pragma once

#include <asio.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "config.hpp"
#include "core/fields.hpp"
#include "core/response_fields.hpp"
#include "core/forwarded.hpp"
#include "core/log_exclude.hpp"
#include "handlers/dispatch.hpp"
#include "http/request_assembly.hpp"
#include "http/stream_pool.hpp"
#include "http3/frame.hpp"
#include "http3/qpack.hpp"
#include "http3/stream.hpp"
#include "net/cidr.hpp"
#include "quic/connection.hpp"
#include "quic/udp.hpp"
#include "server.hpp"
#include "services/log.hpp"
#include "upstream/client.hpp"

namespace agensio::h3 {

class Http3Connection final : public std::enable_shared_from_this<Http3Connection>, private BodyOwner, public PeerSource {
public:
    using Quic = quic::QuicConnection<Http3Connection>;
    using Endpoint = quic::Endpoint<Http3Connection>;
    using TimePoint = quic::TimePoint;

    static constexpr std::uint64_t kExcessiveLoad = 0x107;       // H3_EXCESSIVE_LOAD: the transport's reset budget closes with it
    static constexpr std::uint64_t kStreamWindowMax = 1u << 20;  // a body's window, as HTTP/2's
    static constexpr std::uint64_t kDiscardMax = 64 * 1024;      // an unread body is drained this far, then STOP_SENDING
    // A streamed answer's bounds (design-http3 7.3): a read while fewer than kReadAhead bytes wait for
    // packets, a stream's blocks at most kStreamBlocks, the connection's blocks beyond each stream's
    // first at most kConnBlocks (1 MB, what it lets a client send, initial_max_data; twice a stream's
    // cap, so one answer never holds them all), a read's room at least kMinPiece bytes (a compressed
    // body's flush needs some), each piece behind kDataHeader bytes. A stream's first block is outside
    // the connection's cap: it is what a read waiting on a quiet source holds, and every stream the
    // connection allows is served (RFC 9000 4.6; docs/design-streamed-reads.md 4.2).
    static constexpr std::uint64_t kReadAhead = 64 * 1024;
    static constexpr std::size_t kStreamBlocks = 32;
    static constexpr std::size_t kConnBlocks = 64;
    static constexpr std::size_t kMinPiece = 512;
    static constexpr std::size_t kDataHeader = 5;
    static constexpr std::chrono::seconds kCheckEvery{2};  // on_check's period while answers are open  // the type (0x00) and the length as a 4-byte varint (RFC 9000 16)

    Http3Connection(Endpoint& ep, Worker& worker, std::shared_ptr<const Generation> gen, const Listener* listener,
                    const Config& cfg, Dispatcher& dispatcher, SSL_CTX* ctx, const quic::PacketHeader& initial,
                    const quic::AcceptInfo& info, const sockaddr_storage& peer, socklen_t peer_len, const quic::Limits& limits,
                    TimePoint now)
        : ep_(ep),
          worker_(worker),
          gen_(std::move(gen)),
          listener_(listener),
          live_(&gen_->cfg),
          cfg_(cfg),
          dispatcher_(dispatcher),
          quic_(*this, ep, ctx, initial, info, peer, peer_len, limits, now),
          now_(now) {
        worker_.connections.fetch_add(1, std::memory_order_relaxed);
        remote_from(peer);
        for (H3Stream* c : {&ctl_, &qenc_, &qdec_}) {
            c->kind = H3Stream::Kind::our_uni;
            c->q.owner = c;
        }
    }
    Http3Connection(const Http3Connection&) = delete;
    Http3Connection& operator=(const Http3Connection&) = delete;
    ~Http3Connection() override {
        worker_.connections.fetch_sub(1, std::memory_order_relaxed);
        ++worker_.sheds;
    }

    Quic& quic() noexcept { return quic_; }

    // ---- the transport's callbacks ----

    quic::QuicStream* on_new_stream(std::uint64_t id) {
        if (closed_) return nullptr;
        refresh_generation();
        H3Stream& s = streams_.take([this](H3Stream& fresh) {
            fresh.body_source.owner = this;
            fresh.body_source.stream = &fresh;
            fresh.q.owner = &fresh;
            fresh.q.blocks.budget(&blocks_held_);
        });
        s.kind = quic::stream_is_bidi(id) ? H3Stream::Kind::request : H3Stream::Kind::peer_uni;
        s.config_seq = config_seq_;
        ++streams_opened_;
        return &s.q;
    }

    quic::QuicStream* find_stream(std::uint64_t id) noexcept {
        for (auto& s : streams_.all())
            if (s->q.open && s->q.id == id) return &s->q;
        for (H3Stream* c : {&ctl_, &qenc_, &qdec_})
            if (c->q.open && c->q.id == id) return &c->q;
        return nullptr;
    }

    template <class F>
    void for_each_stream(F f) {
        for (auto& s : streams_.all()) f(s->q);
        for (H3Stream* c : {&ctl_, &qenc_, &qdec_}) f(c->q);
    }

    void on_stream_readable(quic::QuicStream& q) {
        H3Stream& s = of(q);
        if (q.read_stopped) {  // a request we read no more (stop_reading): its final size has come, its side is over
            q.fin_delivered = true;
            return maybe_close(s);
        }
        worker_.state.now = std::time(nullptr);
#ifdef AGENSIO_INTEROP
        if (hq_) {
            if (s.kind == H3Stream::Kind::request) pump_hq(s);
            return;
        }
#endif
        if (s.kind == H3Stream::Kind::request) pump(s);
        else if (s.kind == H3Stream::Kind::peer_uni) on_uni_data(s);
    }

#ifdef AGENSIO_INTEROP
    // hq-interop (the interop runner's transport tests, docs/design-http3.md 9.2): the
    // client writes "GET /path\r\n" on a bidirectional stream, the file's bytes come back
    // raw and the stream ends; no fields, no framing. The request goes through the same
    // dispatcher and static handler as HTTP/3, as an HTTP/1.0-style request (no Host).
    void pump_hq(H3Stream& s) {
        quic::QuicStream& q = s.q;
        const std::size_t avail = q.available();
        if (s.headers_done) {  // the line is in; anything more on the stream is ignored
            if (avail) quic_.stream_consumed(q, avail);
        } else {
            const std::string_view in(q.data(), avail);
            const std::size_t nl = in.find('\n');
            if (nl == std::string_view::npos && !q.at_end()) {
                if (avail > 4096) return connection_error(err::general_protocol, "hq request line too long");
                return;  // more bytes needed
            }
            std::string_view line = nl == std::string_view::npos ? in : in.substr(0, nl);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
            if (line.size() < 5 || line.compare(0, 4, "GET ") != 0) {
                quic_.stream_consumed(q, avail);
                s.headers_done = true;
                quic_.stream_reset(q, err::request_rejected);
                return maybe_close(s);
            }
            s.arena.assign(line.substr(4));
            quic_.stream_consumed(q, avail);
            Request& req = s.stream.request;
            req.method = Method::get;
            req.method_name = "GET";
            req.target = s.arena;
            req.version_minor = 0;  // no Host, as HTTP/1.0
            req.protocol = "hq-interop";
            s.headers_done = true;
            dispatch(s);
        }
        if (q.at_end() && !q.fin_delivered) {
            q.fin_delivered = true;
            s.body_done = true;
            maybe_close(s);
        }
    }
#endif

    void on_stream_reset(quic::QuicStream& q, std::uint64_t code) {
        H3Stream& s = of(q);
        (void)code;
        if (s.kind == H3Stream::Kind::peer_uni) {
            if (s.type_known && (s.uni_type == stream_type::control || s.uni_type == stream_type::qpack_encoder || s.uni_type == stream_type::qpack_decoder))
                return connection_error(err::closed_critical_stream, "critical stream reset");
            return close_stream(s);
        }
        // A request we read no more (stop_reading): the client's answer to our STOP_SENDING (RFC 9000
        // 3.5), which ends its side and not ours: the answer goes on to its end (RFC 9114 4.1.1: "Clients
        // MUST NOT discard complete responses as a result of having their request terminated abruptly").
        if (q.read_stopped) {
            q.fin_delivered = true;
            return maybe_close(s);
        }
        // A cancelled request (RFC 9114 4.1.1): whatever we were doing stops, our side is reset.
        stop_streaming(s);
        if (s.upstream) {  // still in flight, or the source of an answer streaming
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (s.pending_handler) deliver_error(s, asio::error::operation_aborted);
        s.body_done = true;
        if (!q.fin_delivered) abandon_sections(s);
        q.fin_delivered = true;
        if (!q.send_done && !q.reset_sent) quic_.stream_reset(q, err::request_cancelled);
        maybe_close(s);
    }

    void on_stop_sending(quic::QuicStream& q, std::uint64_t code) {
        H3Stream& s = of(q);
        if (s.kind == H3Stream::Kind::our_uni) return connection_error(err::closed_critical_stream, "STOP_SENDING on a critical stream");
        stop_streaming(s);
        if (s.upstream) {  // still in flight, or the source of an answer streaming: the client wants none of it
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (!q.send_done && !q.reset_sent) quic_.stream_reset(q, code);  // RFC 9000 3.5: the code is copied
        maybe_close(s);
    }

    // Every byte and the FIN acknowledged, or our RESET_STREAM acknowledged. What has arrived of the
    // request and nobody read is not wanted now: a request that is all there, or whose answer was reset, is
    // read no further, so that its stream closes and the client may open another (RFC 9000 3.4, 4.6; RFC
    // 9114 4.1.1). One still coming under a whole answer is drained as before (pump). Until
    // 0.1.0-alpha.174 such a stream waited for a read that never came, and after
    // http2.max_concurrent_streams of them the connection took no more requests (tests/h3-body-credit.py).
    void on_stream_sent(quic::QuicStream& q) {
        H3Stream& s = of(q);
        s.finished = true;
        if (s.kind != H3Stream::Kind::request) return;
        log_request(s);
        if (!q.fin_delivered && (q.fin_seen || q.reset_sent)) stop_reading(s, err::request_cancelled);
        maybe_close(s);
    }

    // The transport could not have the answer's bytes at stream offset `at` and resets the stream
    // with H3_INTERNAL_ERROR: `error` is the file read's errno, 0 for a file that ended before its
    // length (it shrank on disk), -1 for bytes the stream no longer held. At warn: the cause is on
    // the server's side, and the client sees no more than "reset by server". The byte named is the
    // access log's count; the read's own where it differs (file_cut_text).
    void on_stream_source_failed(quic::QuicStream& q, std::uint64_t at, int error) {
        ErrorLog* log = dispatcher_.error_log();
        if (!log || !log->enabled(LogLevel::warn)) return;
        const H3Stream& s = of(q);
        log->warn(request_text(s) + ": " + file_cut_text(body_sent(s), q.body_len(), at > q.head_end() ? at - q.head_end() : 0, error) +
                  "; the stream was reset (H3_INTERNAL_ERROR)");
    }

    void on_handshake_done() {
#ifdef AGENSIO_HAS_TLS
        if (SSL* ssl = quic_.tls().ssl()) cert_names_ = listener_->names_for(SSL_get_SSL_CTX(ssl));
#endif
#ifdef AGENSIO_INTEROP
        if (quic_.alpn() == "hq-interop") {  // the interop runner's transport tests: no control streams, a GET line per stream
            hq_ = true;
            return;
        }
#endif
        if (quic_.alpn() != "h3") return connection_error(err::no_error, "ALPN is not h3");
        // Our control stream (SETTINGS first, RFC 9114 6.2.1) and the two QPACK streams,
        // which carry nothing beyond their type while the table capacity is 0.
        std::string& c = ctl_.q.head;
        c.assign("\x00", 1);
        std::string settings;
        quic::append_varint(settings, setting::max_field_section_size);
        quic::append_varint(settings, live_->max_header_size);
        quic::append_varint(settings, setting::qpack_max_table_capacity);
        quic::append_varint(settings, qpack::Decoder::kMaxCapacity);
        quic::append_varint(settings, setting::qpack_blocked_streams);
        quic::append_varint(settings, qpack::Decoder::kMaxBlocked);
        append_frame_header(c, frame::settings, settings.size());
        c.append(settings);
        qenc_.q.head.assign("\x02", 1);
        // Its inserts accumulate for the connection's life, as the decoder stream's acknowledgements do.
        qenc_.q.trim_head = true;
        qdec_.q.head.assign("\x03", 1);
        qdec_.q.trim_head = true;  // its acknowledgements accumulate for the connection's life
        for (H3Stream* u : {&ctl_, &qenc_, &qdec_}) {
            if (!quic_.open_uni_stream(u->q)) return connection_error(err::general_protocol, "the client allows no unidirectional streams");
            u->q.total = u->q.head.size();
            u->q.fin = false;
            quic_.stream_ready(u->q);
        }
    }

    // The server is going, or its listener is (RFC 9114 5.2): GOAWAY names the first request id it will not
    // process, so the client knows it may ask those again; the close follows once it is sent.
    void shutdown_notice(TimePoint now) {
        now_ = now;
        if (closed_ || goaway_sent_ || !quic_.established() || !ctl_.q.open) return;
        goaway_sent_ = true;
        std::string id;
        quic::append_varint(id, quic_.next_client_bidi_id());
        append_frame_header(ctl_.q.head, frame::goaway, id.size());
        ctl_.q.head.append(id);
        ctl_.q.total = ctl_.q.head_end();
        quic_.stream_ready(ctl_.q);
    }
    void shutdown_close(TimePoint now) {
        now_ = now;
        if (closed_) return;
        std::uint64_t code = err::no_error;
#ifdef AGENSIO_INTEROP
        if (hq_) code = 0;  // hq-interop has no error codes of its own: zero is the clean close
#endif
        quic_.close(true, code, "server shutdown", now);
    }

    void on_closed(bool by_peer, std::uint64_t code) {
        (void)by_peer;
        (void)code;
        if (closed_) return;
        closed_ = true;
        // A connection that ended idle with an answer unfinished: no packet came for the idle timeout
        // while bytes of the answer waited on the client (its credit, its acknowledgements), and the
        // no-progress check did not get to see it first (a client that announced less than idle_timeout,
        // say). QUIC closes silently (RFC 9000 10.1) and keeping the connection is the client's to do
        // (RFC 9114 5.1), so this line is all that tells a download cut short from one that was whole;
        // HTTP/1.1 and a cancelled stream have theirs. Only an answer with bytes never sent: one sent
        // whole whose last acknowledgement did not come may well have arrived. Until 0.1.0-alpha.144
        // the error log said nothing (the alpha.143 report, O3).
        ErrorLog* idle_log = quic_.ended_idle() ? dispatcher_.error_log() : nullptr;
        if (idle_log && !idle_log->enabled(LogLevel::info)) idle_log = nullptr;
        for (auto& sp : streams_.all()) {
            H3Stream& s = *sp;
            if (idle_log && s.kind == H3Stream::Kind::request && !s.closed && s.responded && !s.finished && !s.q.reset_sent &&
                !s.q.reset_due && s.q.next < s.q.total) {
                const auto period = std::chrono::duration_cast<std::chrono::seconds>(quic_.idle_period()).count();
                const auto silent = std::chrono::round<std::chrono::seconds>(quic_.silent_for());
                idle_log->info(request_text(s) + ": no packet from the client for " + std::to_string(silent.count()) +
                               " s with the answer unfinished (" +
                               (period < static_cast<long long>(live_->idle_timeout_s) ? "the client's idle timeout" : "the idle timeout") +
                               "); the connection ended idle");
            }
            stop_streaming(s);
            if (s.upstream) {  // a read out on it is answered from the loop, and finds the connection closed
                s.upstream->reader_gone();
                s.upstream.reset();
            }
            if (s.pending_handler) deliver_error(s, asio::error::operation_aborted);
            if (s.kind == H3Stream::Kind::request && s.headers_done) log_request(s);
        }
    }

private:
    static H3Stream& of(quic::QuicStream& q) noexcept { return *static_cast<H3Stream*>(q.owner); }

    // ---- request streams ----

    // Frames off the stream: HEADERS assembled and decoded, DATA left for the handler to
    // pull (or discarded after the answer), the rest skipped (RFC 9114 7.2). The trailers end the
    // request: a HEADERS or DATA frame after them MUST be a connection error (4.1). Until
    // 0.1.0-alpha.174 the one was read as more trailers and the other as more of the body.
    void pump(H3Stream& s) {
        quic::QuicStream& q = s.q;
        if (q.read_stopped) return;  // nothing more is read (stop_reading); the transport discards what comes
        for (int guard = 0; guard < 1024 && !s.closed && !closed_ && !s.blocked; ++guard) {
            const std::size_t avail = q.available();
            if (!s.in_frame) {
                if (avail == 0) break;
                const auto* p = reinterpret_cast<const unsigned char*>(q.data());
                const unsigned char* const start = p;
                const unsigned char* const end = p + avail;
                std::uint64_t type = 0, len = 0;
                if (!quic::read_varint(p, end, type) || !quic::read_varint(p, end, len)) {
                    if (q.at_end()) return connection_error(err::frame_error, "truncated frame header");
                    break;  // more bytes needed
                }
                quic_.stream_consumed(q, static_cast<std::size_t>(p - start));
                s.in_frame = true;
                s.frame_type = type;
                s.frame_remaining = len;
                if (type == frame::headers) {
                    if (s.trailers) return connection_error(err::frame_unexpected, "HEADERS after the trailers");
                    s.trailers = s.headers_done;  // decoded and discarded, so the QPACK state and the acknowledgements stay in step
                    if (len > live_->max_header_size) {
                        if (!s.trailers) return refuse_header_section(s);
                        s.frame_type = ~std::uint64_t{0};  // oversized trailers: skipped, not decoded
                        abandon_sections(s);
                    }
                } else if (type == frame::data) {
                    if (!s.headers_done) return connection_error(err::frame_unexpected, "DATA before HEADERS");
                    if (s.trailers) return connection_error(err::frame_unexpected, "DATA after the trailers");
                    // RFC 9114 4.1.2: a request is malformed when its content-length differs from the sum of
                    // its DATA frames' lengths, and an intermediary MUST NOT forward it. Judged at the frame's
                    // header, before a byte of it reaches the handler; the stream's end is judged below.
                    if (s.length_known) {
                        if (len > s.content_length - s.data_total) return malformed(s, "more DATA than content-length");
                        s.data_total += len;
                    }
                } else if (type <= frame::last_of_http2 || type == frame::max_push_id) {
                    return connection_error(err::frame_unexpected, "control frame on a request stream");
                } else {
                    s.frame_type = ~std::uint64_t{0};  // reserved or unknown: skipped (7.2.8)
                }
                continue;
            }
            if (s.frame_type == frame::headers) {
                const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(s.frame_remaining));
                if (take == 0 && s.frame_remaining) break;
                s.section.append(q.data(), take);
                quic_.stream_consumed(q, take);
                s.frame_remaining -= take;
                if (s.frame_remaining == 0) {
                    s.in_frame = false;
                    if (s.trailers) decode_trailers(s);
                    else begin_request(s);
                }
                continue;
            }
            if (s.frame_type == frame::data) {
                if (s.frame_remaining == 0) {
                    s.in_frame = false;
                    continue;
                }
                if (s.pending_handler) {
                    const std::size_t take = std::min<std::size_t>(std::min<std::size_t>(avail, s.pending_len), static_cast<std::size_t>(s.frame_remaining));
                    if (take == 0) break;
                    std::memcpy(s.pending_buf, q.data(), take);
                    quic_.stream_consumed(q, take);
                    s.frame_remaining -= take;
                    s.body_received += take;
                    if (s.body_received > s.body_limit) {
                        // As HTTP/2 does: the exchange ends first, then the handler's read, then 413 is
                        // answered (RFC 9110 15.5.14). Until 0.1.0-alpha.174 the 413 came first and the
                        // exchange then failed on the read: the client had its 413, the access log a 502
                        // and the application the blame (tests/upload-over-limit.py).
                        const bool answered = s.responded;
                        if (!answered && s.upstream) {
                            s.upstream->reader_gone();
                            s.upstream.reset();
                        }
                        deliver_error(s, make_error_code(BodyError::too_large));
                        if (answered) return;
                        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn))
                            log->warn(body_refused_text(s.site, visitor(s.stream.conn, remote_for(s)), s.body_received, s.body_limit, true));
                        return fail_stream(s, 413);
                    }
                    deliver(s, take);
                    continue;
                }
                if (s.responded && !s.streaming) {  // an unread body after the answer: drained up to a point
                    const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(s.frame_remaining));
                    if (take == 0) break;
                    quic_.stream_consumed(q, take);
                    s.frame_remaining -= take;
                    s.discarded += take;
                    if (s.discarded > kDiscardMax && !q.stop_sending_received) {
                        stop_reading(s, err::no_error);
                        s.body_done = true;
                        maybe_close(s);
                        return;
                    }
                    continue;
                }
                break;  // the bytes wait for the handler's read
            }
            // A skipped frame's payload, which may be empty (7.2.8). Before 0.1.0-alpha.175 nothing behind an empty one
            // was read: quiche sends one in front of its first request (tests/h3-unknown-frames.py).
            const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(s.frame_remaining));
            if (take == 0 && s.frame_remaining) break;
            quic_.stream_consumed(q, take);
            s.frame_remaining -= take;
            if (s.frame_remaining == 0) s.in_frame = false;
        }
        if (s.closed || closed_ || s.blocked) return;
        if (q.at_end() && !q.fin_delivered) {
            q.fin_delivered = true;
            if (s.in_frame && s.frame_remaining) return connection_error(err::frame_error, "stream ended inside a frame");
            s.body_done = true;
            if (!s.headers_done) {
                quic_.stream_reset(q, err::request_incomplete);
                return maybe_close(s);
            }
            // Every byte read: the handler is told the body ended only when it was as long as declared.
            if (s.length_known && s.data_total != s.content_length) return malformed(s, "stream ended before content-length bytes");
            if (s.pending_handler) deliver(s, 0);
            maybe_close(s);
        }
    }

    void begin_request(H3Stream& s) {
        Request& req = s.stream.request;
        http::RequestSeen seen;
        std::string& scratch = decode_scratch_;
        scratch.clear();
        std::uint64_t required = 0;
        const auto r = decoder_.decode(s.section, scratch, live_->max_header_size,
                                       [&](std::string_view n, std::string_view v, qpack::Origin o) { return http::sink_field(seen, req, s.cookie, n, v, o); },
                                       required);
        QUIC_TRACE("h3: section stream=%llu bytes=%zu result=%d required=%llu inserts=%llu\n", static_cast<unsigned long long>(s.q.id),
                   s.section.size(), static_cast<int>(r), static_cast<unsigned long long>(required), static_cast<unsigned long long>(decoder_.insert_count()));
        switch (r) {
            case qpack::Decoder::Result::ok: break;
            case qpack::Decoder::Result::malformed: return connection_error(err::qpack_decompression_failed, "QPACK error in the request");
            // Refused below like one of too many fields, what was read of it moved to the stream's arena first:
            // its log line is written once the 431 is acknowledged, and until 0.1.0-alpha.173 its fields were
            // read from the scratch then, where the next request had been decoded.
            case qpack::Decoder::Result::too_large: seen.overflow = true; break;
            case qpack::Decoder::Result::blocked: return block(s, required);
        }
        s.section.clear();
        if (required) acknowledge_section(s.q.id, required);
        s.arena.assign(scratch);
        req.headers.rebase(scratch.data(), scratch.size(), s.arena.data());
        seen.rebase(scratch.data(), scratch.size(), s.arena.data());
        switch (http::finish_request(seen, req, s.cookie, "HTTP/3.0", s.length_known, s.content_length)) {
            case http::Assembled::ok: break;
            case http::Assembled::malformed: return malformed(s, seen.reason);
            case http::Assembled::bad_content_length: return malformed(s, "content-length not a number");
            case http::Assembled::overflow:
                s.site = listener_->router.site(req.host);  // its log, and whether a line may name the client (remote_for)
                return fail_stream(s, 431);
        }
        s.headers_done = true;
        quic::QuicStream& q = s.q;
        if (q.at_end()) {
            s.body_done = true;
            q.fin_delivered = true;
            if (s.length_known && s.content_length != 0) return malformed(s, "content-length without a body");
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
                    log->warn(body_refused_text(s.site, visitor(s.stream.conn, remote_for(s)), s.content_length, s.body_limit));
                return fail_stream(s, 413);
            }
            quic_.stream_window(q, std::min<std::uint64_t>(std::max<std::uint64_t>(s.body_limit, 1), kStreamWindowMax));
        }
        dispatch(s);
    }

    // The section references inserts the encoder stream has not delivered: the stream
    // waits, at most kMaxBlocked of them (RFC 9204 2.1.2; a seventeenth is a connection error).
    void block(H3Stream& s, std::uint64_t required) {
        if (blocked_.size() >= qpack::Decoder::kMaxBlocked) return connection_error(err::qpack_decompression_failed, "too many blocked streams");
        s.blocked = true;
        s.required = required;
        blocked_.push_back(&s);
    }

    // After encoder-stream inserts: every blocked stream the table now satisfies goes on.
    void unblock_streams() {
        for (std::size_t i = 0; i < blocked_.size() && !closed_;) {
            H3Stream* s = blocked_[i];
            if (s->required > decoder_.insert_count()) { ++i; continue; }
            blocked_.erase(blocked_.begin() + static_cast<std::ptrdiff_t>(i));
            s->blocked = false;
            QUIC_TRACE("h3: unblock stream=%llu\n", static_cast<unsigned long long>(s->q.id));
            if (s->trailers) decode_trailers(*s);
            else begin_request(*s);
            if (!s->closed && !s->blocked) pump(*s);
        }
    }

    // Trailers are decoded to keep the decoder's state and its acknowledgements in step, held to
    // the rules for them (http::trailer_problem) and discarded (the handlers see none).
    void decode_trailers(H3Stream& s) {
        std::string& scratch = decode_scratch_;
        scratch.clear();
        std::uint64_t required = 0;
        const char* wrong = nullptr;
        const auto r = decoder_.decode(s.section, scratch, live_->max_header_size,
                                       [&](std::string_view n, std::string_view v, qpack::Origin) {
                                           if (!wrong) wrong = http::trailer_problem(n, v);
                                           return true;
                                       }, required);
        if (r == qpack::Decoder::Result::blocked) return block(s, required);
        s.section.clear();
        if (r == qpack::Decoder::Result::malformed) return connection_error(err::qpack_decompression_failed, "QPACK error in the trailers");
        if (required) acknowledge_section(s.q.id, required);
        if (wrong) malformed(s, wrong);
    }

    // The rest of the request is not read: a section of it still to come, or waiting for the encoder stream,
    // is never decoded, and the client's encoder is told, which until then may not drop the table entries
    // the section refers to (RFC 9204 2.2.2.2, 4.4.2). Until 0.1.0-alpha.174 only a waiting one's was.
    [[gnu::cold]] void abandon_sections(H3Stream& s) {
        if (s.blocked) std::erase(blocked_, &s);
        s.blocked = false;
        decoder_.stream_cancelled(s.q.id, qdec_.q.head);
        decoder_dirty_ = true;
    }

    void acknowledge_section(std::uint64_t stream_id, std::uint64_t required) {
        decoder_.section_acknowledged(stream_id, required, qdec_.q.head);
        decoder_dirty_ = true;
    }

public:
    // The transport is about to build packets: streamed answers read their next pieces, and the
    // decoder stream's pending instructions (an insert count increment for inserts no section
    // acknowledged) go on it now.
    void before_produce() {
        if (streaming_)  // streamed answers: their next pieces, where the last turn and the acknowledgements left room
            for (auto& sp : streams_.all())
                if (sp->streaming && !sp->pulling) pull(*sp);
        if (ici_due_) {
            decoder_.insert_count_increment(qdec_.q.head);
            ici_due_ = false;
            decoder_dirty_ = true;
        }
        if (decoder_dirty_ && qdec_.q.open) {
            decoder_dirty_ = false;
            qdec_.q.total = qdec_.q.head_end();
            quic_.stream_ready(qdec_.q);
        }
    }

    // The client answered at another address, which is its own from here (RFC 9000 8.2): the rules, the logs and the
    // applications go by it for every request that begins now; one that has begun keeps the address it began with. Before
    // 0.1.0-alpha.176 the connection's first address stood for its life (tests/h3-moved-client.py).
    [[gnu::cold]] void on_peer_moved(const sockaddr_storage& peer) {
        for (auto& s : streams_.all()) {
            if (!(s->headers_done || s->responded) || !s->moved_from.empty()) continue;
            s->moved_from = remote_;
            s->stream.conn.remote_address = s->moved_from;
        }
        remote_from(peer);
        trusted_checked_ = false;
    }

    // Every kCheckEvery while answers are open or a handler waits for a request's body (armed as an answer
    // starts and as the body is read, QuicConnection::check_after). A body: nothing of the stream arriving
    // for body_timeout is a 408 (answer_body_timeout), measured from the last bytes that came, those behind
    // a lost packet too, and only while the handler waits for them: time an application takes is its own.
    // Until 0.1.0-alpha.173 nothing bounded it over HTTP/3 but the connection's end, which a client puts
    // off with PINGs, holding each upload's memory (docs/known-vulnerabilities.md, GHSA-vcm3-56cf-hwwg).
    // An answer: one the client takes less than 1 KB of within idle_timeout (H3Stream::kProgress) is
    // cancelled, as over HTTP/2; one waiting on its application's next bytes (a read out) is the application's to bound, by its read_timeout, and one waiting for a file
    // window (the connection's sixteen are held, design 6.10) waits on the answers ahead of it, which
    // this check bounds, not on the client; its time counts from when it gets one. Progress is sampled here,
    // never per packet: the bytes put into packets plus the bytes acknowledged, those behind a lost packet
    // too. Until 0.1.0-alpha.170 only the ones before it counted: on a slow link its bytes, sent again, wait
    // behind all that is on its way, and an answer whose packets arrived all the while was cancelled. Until
    // 0.1.0-alpha.143 nothing bounded such an answer over HTTP/3 but its application's read_timeout, which
    // then cut it while the application had bytes waiting (the alpha.142 report, F3).
    void on_check(TimePoint now) {
        if (closed_) return;
        const std::chrono::seconds idle_timeout(live_->idle_timeout_s);
        const std::chrono::seconds body_timeout(live_->body_timeout_s);
        bool watching = false;
        for (std::size_t i = 0; i < streams_.active();) {
            H3Stream& s = *streams_.all()[i];
            quic::QuicStream& q = s.q;
            const bool body = !s.responded && s.pending_handler;  // its handler waits for the request's body
            if (s.kind != H3Stream::Kind::request || s.closed || !(s.responded || body) || s.finished || q.reset_sent || q.reset_due) {
                ++i;
                continue;
            }
            watching = true;
            const std::uint64_t mark = body ? q.highest + s.body_received : q.next + q.acked.covered();
            if (s.pulling || q.window_wait || s.since == TimePoint{} || mark - s.progress >= (body ? std::uint64_t{1} : H3Stream::kProgress)) {
                s.progress = mark;
                s.since = now;
                ++i;
                continue;
            }
            if (now - s.since < (body ? body_timeout : idle_timeout)) {
                ++i;
                continue;
            }
            const std::size_t open = streams_.active();
            if (body) answer_body_timeout(s, now - s.since);
            else cancel_stalled(s, now - s.since);
            if (closed_) return;
            if (streams_.active() == open) ++i;  // still open (its reset waits for the acknowledgement): the next one
        }
        if (watching) quic_.check_after(kCheckEvery);
    }

private:
    std::size_t body_limit(std::string_view host) const noexcept {
        const SiteConfig* site = listener_->router.site(host);
        return site ? body_limit_of(*site, *live_) : live_->max_body_size;
    }

    void dispatch(H3Stream& s) {
        WorkerState& ws = worker_.state;
        ws.site = nullptr;
        fill_connection_info(s);
        const LocationConfig* loc = dispatcher_.route(s.stream, listener_->router, ws);
        s.site = static_cast<const SiteConfig*>(ws.site);
        int hops = 0;
        while (loc) {
            if (loc->kind == HandlerKind::auth) {  // [[site.auth]]: a password is verified on the pool; the stream waits, then routes again
                const unsigned gen = s.gen;
                H3Stream* sp = &s;
                auto self = this->shared_from_this();
                dispatcher_.start_auth(ws, worker_.ctx, [self, sp, gen](AuthState::Result result) {
                    if (sp->gen != gen || self->closed_) return;  // reset or closed meanwhile
                    // Reset meanwhile, the client's acknowledgement still to come: malformed, which an
                    // intermediary MUST NOT forward (RFC 9114 4.1.2), or cancelled by the client (4.1.1),
                    // whose body would look whole to the application (tests/h3-content-length.py).
                    if (sp->q.reset_due || sp->q.reset_sent) return;
                    sp->stream.auth.result = result;
                    self->dispatch(*sp);
                    self->flush_if_outside();
                });
                return;
            }
            if (loc->kind == HandlerKind::control) {
                dispatcher_.static_handler().error(s.stream, 404, true);
                break;
            }
            if (loc->kind != HandlerKind::static_) {
                const unsigned gen = s.gen;
                H3Stream* sp = &s;
                if (loc->kind == HandlerKind::httparena) {
                    dispatcher_.httparena().start(s.stream, *loc, ws, [sp, gen] {
                        if (sp->gen != gen) return;
                        static_cast<Http3Connection*>(sp->body_source.owner)->respond(*sp);
                    });
                    return;
                }
                auto self = this->shared_from_this();
                auto done = [self, sp, gen] {
                    if (sp->gen != gen || self->closed_) return;
                    // An answer streaming from the exchange keeps it, as HTTP/2 does: a reset, a STOP_SENDING
                    // or the close ends it at once (reader_gone), even while a read waits on its origin.
                    if (!std::holds_alternative<std::unique_ptr<StreamBody>>(sp->stream.response.body)) sp->upstream.reset();
                    self->respond(*sp);
                    self->flush_if_outside();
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

    // The response is filled: a HEADERS frame, the DATA frame's header, the body by
    // reference, the FIN; the transport frames it from there. A streamed body follows its
    // HEADERS frame piece by piece (stream_body).
    void respond(H3Stream& s) {
        if (s.closed || s.responded || closed_) return;
        Response& r = s.stream.response;
        r.upgrade = false;
        s.since = {};  // on_check counts the answer's own progress from here, not the request body's
        quic::QuicStream& q = s.q;
#ifdef AGENSIO_INTEROP
        if (hq_) q.head.clear();  // the body alone, no HEADERS or DATA frame
        else
#endif
        build_head(s, q.head);
        std::uint64_t body_len = 0;
        if (!r.head) {
            if (const auto* m = std::get_if<MemoryBody>(&r.body)) {
                q.mem = m->data;
                body_len = m->data.size();
            } else if (const auto* f = std::get_if<FileBody>(&r.body)) {
                q.file = f->file;
                q.file_offset = f->offset;
                q.file_len = f->size;
                body_len = f->size;
            } else if (std::holds_alternative<std::unique_ptr<StreamBody>>(r.body)) {
#ifdef AGENSIO_INTEROP
                if (hq_) {  // hq-interop serves files only
                    s.responded = true;
                    s.unsent_status = 500;
                    quic_.stream_reset(q, err::internal);
                    return;
                }
#endif
                return stream_body(s);
            }
        }
#ifdef AGENSIO_INTEROP
        if (body_len && !hq_) append_frame_header(q.head, frame::data, body_len);
#else
        if (body_len) append_frame_header(q.head, frame::data, body_len);
#endif
        q.total = q.head.size() + body_len;
        q.fin = true;
        s.responded = true;
        quic_.stream_ready(q);
        quic_.check_after(kCheckEvery);  // one comparison when armed already
    }

    // The response head as a HEADERS frame: server, date and content-type through the
    // peer's dynamic table (design 7.2), the cache entry's tail prebuilt over the static
    // table, the rest static or literal. The inserts the section needs go on the encoder
    // stream first, so the packet carries them ahead of the section.
    void build_head(H3Stream& s, std::string& out) {
        Response& r = s.stream.response;
        WorkerState& ws = worker_.state;
        std::string& sec = s.scratch;
        sec.clear();
        encoder_.begin(s.qpack);
        qpack::append_status(sec, r.status);
        if (!ws.server_line.empty()) encoder_.server(sec, ws.server_value);
        encoder_.date(sec, ws.now, ws.date.at(ws.now));
        if (s.stream.fields && !s.stream.fields->hsts.empty()) encoder_.hsts(sec, s.stream.fields->hsts);  // the site's hsts
        if (!r.prebuilt_h3.empty()) {
            if (!r.content_type.empty()) encoder_.content_type(sec, r.content_type);
            if (!r.content_encoding.empty()) qpack::append_field(sec, "content-encoding", r.content_encoding);
            if (r.vary) qpack::append_indexed(sec, 59);  // vary: accept-encoding
            sec.append(r.prebuilt_h3);
        } else if (!r.prebuilt_headers.empty()) {
            encode_text_block(sec, r.prebuilt_headers, head_scratch_);
        }
        if (const HeaderSet* rules = response_fields::pending(s.stream))  // the site's response_headers
            response_fields::apply(s.stream, *rules, [&](std::string_view name, std::string_view value) { append_lower(sec, name, value, head_scratch_); });
        else
            for (const HeaderField& f : r.headers) append_lower(sec, f.name, f.value, head_scratch_);
        if (const StreamBody* source = source_of(r)) {  // a streamed body's length, when its source declared one (as HTTP/2)
            s.source_sized = source->length(s.source_remaining);
            if (s.source_sized) {
                char digits[24];
                const auto end = std::to_chars(digits, digits + sizeof digits, s.source_remaining).ptr;
                qpack::append_field(sec, "content-length", std::string_view(digits, static_cast<std::size_t>(end - digits)));
            }
        }
        std::string& px = head_scratch_;
        px.clear();
        encoder_.prefix(px);
        out.clear();
        append_frame_header(out, frame::headers, px.size() + sec.size());
        out.append(px);
        out.append(sec);
        encoder_.end();
        std::string& ins = encoder_.instructions();
        if (!ins.empty() && qenc_.q.open) {
            QUIC_TRACE("h3: encoder stream +%zu bytes (inserts %llu, table %zu, blocking %zu)\n", ins.size(),
                       static_cast<unsigned long long>(encoder_.insert_count()), encoder_.table_entries(),
                       encoder_.blocking_sections());
            qenc_.q.head.append(ins);
            ins.clear();
            qenc_.q.total = qenc_.q.head_end();
            quic_.stream_ready(qenc_.q);  // ahead of the response stream, which respond() enqueues after this
        }
    }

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
        qpack::append_field(out, scratch, value);
    }

    // A protocol-level answer (413, 431) with the canned page.
    void fail_stream(H3Stream& s, int status) {
        worker_.state.now = std::time(nullptr);
        worker_.state.site = nullptr;
        dispatcher_.static_handler().error(s.stream, status, true);
        s.headers_done = true;
        respond(s);
    }

    // Nothing more of the request is read: the client is asked to stop with `code` while the rest may
    // still come (RFC 9000 3.5: STOP_SENDING, never on a stream the client reset), the transport discards
    // what arrives, its credit given back, and the request's side ends at its final size
    // (QuicConnection::stream_stop_reading; RFC 9000 4.5): at once when that size is known already, else
    // at the client's FIN or its RESET_STREAM (on_stream_readable, on_stream_reset). Until
    // 0.1.0-alpha.158 the side was marked ended here and the stream closed once the answer was
    // acknowledged, a STOP_SENDING not yet sent dropped with it: what the client sent after that went to
    // a closed stream, counted against the connection by the client and never by the server. And the 431
    // and 400 answers asked nothing of a client that had sent its own STOP_SENDING; the side's end now
    // waits for the client, so it is always asked.
    void stop_reading(H3Stream& s, std::uint64_t code) {
        quic::QuicStream& q = s.q;
        if (!q.read_stopped && !q.fin_delivered) abandon_sections(s);
        if (!q.at_end() && !q.reset_received) quic_.stream_stop_sending(q, code);
        quic_.stream_stop_reading(q);
        if (q.at_end() || q.reset_received) q.fin_delivered = true;
    }

    // A HEADERS frame longer than max_header_size: 431 (RFC 9114 4.2.2), and nothing more of the
    // request is needed, so the frame is skipped, not kept, and the client is asked to stop sending
    // (4.1: H3_NO_ERROR). Until 0.1.0-alpha.152 the frame stayed in progress after the 431, and every
    // later byte of it went into the field section with its credit given back: the server held as
    // much as the client sent (the memory-safety review of 2026-11-19, M6).
    void refuse_header_section(H3Stream& s) {
        s.frame_type = ~std::uint64_t{0};
        refuse_rest(s, 431);
    }

    // An answer to a request that is not whole, whose rest is not needed: the client is asked to stop
    // sending it with H3_NO_ERROR (RFC 9114 4.1).
    void refuse_rest(H3Stream& s, int status) {
        fail_stream(s, status);
        if (s.closed || closed_) return;
        stop_reading(s, err::no_error);
        s.body_done = true;
        maybe_close(s);
    }

    // The info line of such a reset, as HTTP/2 writes one for its RST_STREAM (the test VPS's report on
    // 0.1.0-alpha.170, F2: until then the access log's 400 was all there was, without the reason). A
    // request refused in its header section has no site yet, so it is named by its stream.
    [[gnu::cold]] void note_malformed(const H3Stream& s, const char* reason) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info((s.site ? request_text(s) : "http3 " + std::string(remote_for(s)) + " stream " + std::to_string(s.q.id)) +
                      ": stream reset, H3_MESSAGE_ERROR: " + reason);
    }

    // A malformed request (RFC 9114 4.1.2): the stream is reset with H3_MESSAGE_ERROR. Found in the
    // header section nothing runs yet; found in the body (its DATA against its content-length, pump) the
    // handler may be at work, and it stops as for a request the client cancelled (on_stream_reset): an
    // exchange in flight is ended, so nothing more of the request reaches an application, and a read
    // out is answered with an error, never the body's end. Nothing is answered on the stream after this
    // (respond finds it answered). Until 0.1.0-alpha.158 the body was never held to its length: an
    // HTTP/1.1 origin behind `request_buffering = false` read the bytes past it as a request of its own,
    // and a buffered body went on with the length it had (the memory-safety review of 2026-11-19, N6).
    void malformed(H3Stream& s, const char* reason) {
        note_malformed(s, reason);
        quic::QuicStream& q = s.q;
        s.headers_done = true;
        s.responded = true;
        s.unsent_status = 400;
        s.body_done = true;
        stop_streaming(s);
        if (s.upstream) {
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (s.pending_handler) deliver_error(s, make_error_code(BodyError::malformed));
        if (s.closed || closed_) return;
        stop_reading(s, err::message_error);
        if (!q.send_done && !q.reset_sent) quic_.stream_reset(q, err::message_error);
        maybe_close(s);
    }

    // ---- a streamed answer (design-http3 7.3) ----

    static StreamBody* source_of(Response& r) noexcept {
        auto* p = std::get_if<std::unique_ptr<StreamBody>>(&r.body);
        return p ? p->get() : nullptr;
    }

    // The HEADERS frame goes at once; the body follows piece by piece as its source gives it and the
    // stream has room, each piece a DATA frame, the FIN after the source's end.
    void stream_body(H3Stream& s) {
        quic::QuicStream& q = s.q;
        q.total = q.head.size();
        q.fin = false;
        s.responded = true;
        s.streaming = true;
        ++streaming_;
        quic_.stream_ready(q);
        quic_.check_after(kCheckEvery);
        pull(s);
    }

    // The next pieces, while the stream has room: fewer than kReadAhead bytes waiting for packets (the
    // client's window, the congestion window or the client's acknowledgements hold the rest back), the
    // stream's blocks and the connection's under their caps. The acknowledgements free blocks, and each
    // turn of the packetiser asks again (before_produce). A read the source answers at once is the
    // loop's next turn; one answered later goes on from on_piece. One read at a time.
    void pull(H3Stream& s) {
        quic::QuicStream& q = s.q;
        for (unsigned turn = 0; turn < 16 && s.streaming && !s.pulling && !closed_; ++turn) {
            StreamBody* source = source_of(s.stream.response);
            if (!source) return;
            if (s.source_sized && s.source_remaining == 0) return end_of_source(s);
            if (q.total - q.next >= kReadAhead) return;
            if (q.blocks.needs_block(kDataHeader + kMinPiece) && !q.blocks.empty() &&
                (q.blocks.count() >= kStreamBlocks || blocks_held_ >= kConnBlocks))
                return;  // a further block waits for the client's acknowledgements; a first one never
            std::size_t room = 0;
            s.piece = q.blocks.room(q.total, kDataHeader + kMinPiece, room);
            std::size_t want = room - kDataHeader;
            if (s.source_sized) want = static_cast<std::size_t>(std::min<std::uint64_t>(want, s.source_remaining));
            s.pulling = true;
            s.read_inline = true;
            source->async_read(s.piece + kDataHeader, want,
                               [self = this->shared_from_this(), sp = &s](std::error_code ec, std::size_t n) { self->on_piece(*sp, ec, n); });
            s.read_inline = false;
        }
    }

    // A read answered: the piece's DATA frame header written in front of its bytes, the bytes made
    // the stream's. A stream closed meanwhile is released only now (its block was the read's buffer).
    // A read answered later (outside the connection's turn) sends what it queued at once, the stream's
    // end too: until 0.1.0-alpha.143 a FIN or RESET_STREAM queued there waited for the next packet in
    // either direction, the keep-alive PING at half the idle timeout (the alpha.142 report, F2).
    void on_piece(H3Stream& s, std::error_code ec, std::size_t n) {
        s.pulling = false;
        if (s.closed) {
            if (s.defer_release) release(s);
            return;
        }
        if (!s.streaming || closed_) return;  // reset, or the connection gone: nothing more is wanted
        if (ec || (n == 0 && s.source_sized && s.source_remaining > 0)) {
            body_failed(s, ec);
        } else if (n == 0) {
            end_of_source(s);
        } else {
            quic::QuicStream& q = s.q;
            if (s.source_sized) {  // never more than declared: the surplus is not this answer's
                n = static_cast<std::size_t>(std::min<std::uint64_t>(n, s.source_remaining));
                s.source_remaining -= n;
            }
            auto* h = reinterpret_cast<unsigned char*>(s.piece);
            h[0] = static_cast<unsigned char>(frame::data);
            quic::write_varint_fixed(h + 1, n, 4);
            q.blocks.appended(kDataHeader + n);
            q.total += kDataHeader + n;
            s.body_bytes += n;
            ++s.pieces;
            quic_.stream_ready(q);
            if (s.source_sized && s.source_remaining == 0) end_of_source(s);  // the FIN with the last piece
        }
        if (s.read_inline) return;  // the pull loop goes on, and its caller sends
        pull(s);
        flush_if_outside();
    }

    void end_of_source(H3Stream& s) {
        stop_streaming(s);
        s.q.fin = true;
        quic_.stream_ready(s.q);
    }

    // The source failed, or ended short of the length it declared: the client sees the answer
    // cancelled, never a false end (RFC 9114 4.1.1: a response abandoned after processing ends with
    // H3_REQUEST_CANCELLED, in both directions), and the error log says why, as HTTP/1 and HTTP/2 do.
    void body_failed(H3Stream& s, std::error_code ec) {
        if (ErrorLog* log = dispatcher_.error_log()) {
            const StreamBody* source = source_of(s.stream.response);
            const std::string why = ec && source ? source->failure() : std::string();
            if (log->enabled(why.empty() ? LogLevel::info : LogLevel::error)) {
                const std::string line =
                    request_text(s) + ": the answer was cut mid-stream: " +
                    (!why.empty() ? why : ec ? ec.message() : std::string("the source ended short of the length it declared"));
                if (why.empty()) log->info(line);
                else log->error(line);
            }
        }
        stop_streaming(s);
        quic::QuicStream& q = s.q;
        stop_reading(s, err::request_cancelled);
        quic_.stream_reset(q, err::request_cancelled);
        s.body_done = true;
    }

    // "http3 CLIENT (site METHOD path)" for an error-log line about one request; the query left out.
    std::string request_text(const H3Stream& s) {
        const Request& req = s.stream.request;
        return "http3 " + std::string(remote_for(s)) + " (" +
               (s.site && !s.site->server_names.empty() ? s.site->server_names.front() : std::string("-")) + " " +
               log_text(req.method_name) + " " + log_text(req.target.substr(0, req.target.find('?'))) + ")";
    }

    // The client took nothing of the answer for idle_timeout: the stream reset with
    // H3_REQUEST_CANCELLED (and STOP_SENDING while its request still comes), the application's exchange
    // ended at once so its slot comes back, and an info line naming the client, as HTTP/2's.
    void cancel_stalled(H3Stream& s, quic::Duration stalled) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info(request_text(s) + ": no progress for " +
                      std::to_string(std::chrono::duration_cast<std::chrono::seconds>(stalled).count()) +
                      " s, the client took nothing of the answer (idle_timeout); cancelled");
        stop_streaming(s);
        if (s.upstream) {
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (s.pending_handler) deliver_error(s, asio::error::operation_aborted);
        quic::QuicStream& q = s.q;
        stop_reading(s, err::request_cancelled);
        quic_.stream_reset(q, err::request_cancelled);
        s.body_done = true;
        maybe_close(s);
    }

    // Nothing of the request's body came for body_timeout: 408 (RFC 9110 15.5.9), an answer rather than a
    // reset, since the request was begun (RFC 9114 4.1.1). The exchange ends first, with the memory or the
    // file the body was collected in, so that nothing it says of its end goes into this answer or the logs.
    void answer_body_timeout(H3Stream& s, quic::Duration waited) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::info))
            log->info(request_text(s) + ": no progress for " +
                      std::to_string(std::chrono::duration_cast<std::chrono::seconds>(waited).count()) +
                      " s, the request body did not come (body_timeout); answered 408");
        if (s.upstream) {
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        deliver_error(s, asio::error::timed_out);
        if (!s.closed && !closed_) refuse_rest(s, 408);
    }

    void stop_streaming(H3Stream& s) noexcept {
        if (!s.streaming) return;
        s.streaming = false;
        --streaming_;
    }

    // The body bytes of a streamed answer put into packets, for the access log: all of them once its
    // last byte went, else what went less the frame headers (short by a few bytes per piece not sent).
    static std::uint64_t streamed_bytes(const H3Stream& s) noexcept {
        const quic::QuicStream& q = s.q;
        if (q.next >= q.total) return s.body_bytes;
        const std::uint64_t sent = q.next > q.head_end() ? q.next - q.head_end() : 0;
        const std::uint64_t frames = std::uint64_t{kDataHeader} * s.pieces;
        return sent > frames ? sent - frames : 0;
    }

    // The body bytes put into packets (past the HEADERS frame and the DATA frame's header), as HTTP/1
    // and HTTP/2 count what the socket took: the access log's bytes, and a cut answer's error line.
    static std::uint64_t body_sent(const H3Stream& s) noexcept {
        const quic::QuicStream& q = s.q;
        return s.pieces ? streamed_bytes(s) : q.next > q.head_end() ? std::min(q.next - q.head_end(), q.body_len()) : 0;
    }

    // ---- the request body (BodyOwner) ----

    void read_body(H3Stream& s, char* buf, std::size_t len, StreamBody::ReadHandler handler) override {
        s.pending_buf = buf;
        s.pending_len = len;
        s.pending_handler = std::move(handler);
        if (s.body_done && s.q.available() == 0) return deliver(s, 0);
        quic_.check_after(kCheckEvery);  // body_timeout (on_check); one comparison when armed already
        // Data waiting is delivered at once; an empty buffer waits for the next STREAM frame.
        // Inline completions are bounded (the yield budget): beyond it the pump is posted.
        if (++inline_reads_ >= 16) {
            inline_reads_ = 0;
            auto self = this->shared_from_this();
            H3Stream* sp = &s;
            const unsigned gen = s.gen;
            asio::post(worker_.ctx, [self, sp, gen] {
                if (sp->gen != gen || self->closed_) return;
                self->pump(*sp);
                self->flush_if_outside();
            });
            return;
        }
        // A read the handler asks for outside a wake-up (its write to the application had to wait)
        // takes bytes and so gives credit back (RFC 9000 4.1): it goes out now, as an answer made
        // there does (on_piece). Until 0.1.0-alpha.152 it waited for the client's next packet, which
        // a client out of credit never sends: an upload streamed to an application that reads it
        // slower than the client sends stopped there, and the connection ended idle. Sent once, by the
        // outermost read: a read the handler asks for inside the delivery of another nests here.
        ++body_reads_;
        pump(s);
        if (--body_reads_ == 0) flush_if_outside();
    }

    void deliver(H3Stream& s, std::size_t n) {
        auto h = std::move(s.pending_handler);
        s.pending_handler = nullptr;
        s.pending_buf = nullptr;
        s.pending_len = 0;
        if (h) h(std::error_code(), n);
    }
    void deliver_error(H3Stream& s, std::error_code ec) {
        auto h = std::move(s.pending_handler);
        s.pending_handler = nullptr;
        s.pending_buf = nullptr;
        s.pending_len = 0;
        if (h) h(ec, 0);
    }

    // ---- the peer's unidirectional streams (RFC 9114 6.2) ----

    void on_uni_data(H3Stream& s) {
        quic::QuicStream& q = s.q;
        QUIC_TRACE("h3: uni stream=%llu known=%d type=%llu avail=%zu\n", static_cast<unsigned long long>(q.id), s.type_known ? 1 : 0,
                   static_cast<unsigned long long>(s.uni_type), q.available());
        if (!s.type_known) {
            const auto* p = reinterpret_cast<const unsigned char*>(q.data());
            const unsigned char* const start = p;
            std::uint64_t type = 0;
            if (!quic::read_varint(p, p + q.available(), type)) {
                if (q.at_end()) close_stream(s);
                return;
            }
            quic_.stream_consumed(q, static_cast<std::size_t>(p - start));
            s.type_known = true;
            s.uni_type = type;
            switch (type) {
                case stream_type::control:
                    if (peer_control_) return connection_error(err::stream_creation, "a second control stream");
                    peer_control_ = &s;
                    break;
                case stream_type::qpack_encoder:
                    if (peer_qenc_) return connection_error(err::stream_creation, "a second QPACK encoder stream");
                    peer_qenc_ = &s;
                    break;
                case stream_type::qpack_decoder:
                    if (peer_qdec_) return connection_error(err::stream_creation, "a second QPACK decoder stream");
                    peer_qdec_ = &s;
                    break;
                case stream_type::push:
                    return connection_error(err::stream_creation, "a push stream from a client");
                default:
                    break;  // reserved or unknown: its bytes are discarded
            }
        }
        for (int guard = 0; guard < 256 && !s.closed && !closed_; ++guard) {
            const std::size_t avail = q.available();
            if (avail == 0) break;
            if (s.uni_type == stream_type::control) {
                if (!s.in_frame) {
                    const auto* p = reinterpret_cast<const unsigned char*>(q.data());
                    const unsigned char* const start = p;
                    std::uint64_t type = 0, len = 0;
                    if (!quic::read_varint(p, p + avail, type) || !quic::read_varint(p, p + avail, len)) break;
                    quic_.stream_consumed(q, static_cast<std::size_t>(p - start));
                    s.in_frame = true;
                    s.frame_type = type;
                    s.frame_remaining = len;
                    if (!s.control_settings_seen) {
                        if (type != frame::settings) return connection_error(err::missing_settings, "the control stream did not start with SETTINGS");
                        if (len > 4096) return connection_error(err::frame_error, "SETTINGS too large");
                    } else if (type == frame::settings) {
                        return connection_error(err::frame_unexpected, "a second SETTINGS");
                    } else if (type <= frame::last_of_http2 && type != frame::cancel_push && type != frame::goaway) {
                        return connection_error(err::frame_unexpected, "request frame on the control stream");
                    }
                    s.section.clear();
                    continue;
                }
                const std::size_t take = std::min<std::size_t>(avail, static_cast<std::size_t>(s.frame_remaining));
                if (s.frame_type == frame::settings) s.section.append(q.data(), take);
                quic_.stream_consumed(q, take);
                s.frame_remaining -= take;
                if (s.frame_remaining == 0) {
                    s.in_frame = false;
                    if (s.frame_type == frame::settings) {
                        if (!apply_settings(s.section)) return connection_error(err::settings_error, "invalid SETTINGS");
                        s.control_settings_seen = true;
                    }
                }
                continue;
            }
            if (s.uni_type == stream_type::qpack_encoder) {
                const std::uint64_t before = decoder_.insert_count();
                std::size_t consumed = 0;
                if (!decoder_.encoder_stream(std::string_view(q.data(), avail), consumed))
                    return connection_error(err::qpack_encoder_stream, "invalid encoder stream instruction");
                QUIC_TRACE("h3: encoder stream avail=%zu consumed=%zu inserts=%llu capacity=%zu\n", avail, consumed,
                           static_cast<unsigned long long>(decoder_.insert_count()), decoder_.capacity());
                if (consumed) quic_.stream_consumed(q, consumed);
                if (decoder_.insert_count() != before) {
                    ici_due_ = true;
                    unblock_streams();
                }
                break;  // an incomplete instruction waits for more bytes
            }
            // The peer's acknowledgements of our sections and inserts (RFC 9204 4.4).
            if (s.uni_type == stream_type::qpack_decoder) {
                std::size_t consumed = 0;
                const bool ok = encoder_.decoder_stream(
                    std::string_view(q.data(), avail), consumed, [this](std::uint64_t id, bool cancelled) {
                    quic::QuicStream* t = find_stream(id);
                    // A stream already closed: its references were released then.
                    if (!t || !quic::stream_is_bidi(id)) return;
                    H3Stream& h = of(*t);
                    if (cancelled) encoder_.cancelled(h.qpack);
                    else encoder_.acknowledged(h.qpack);
                });
                if (!ok) return connection_error(err::qpack_decoder_stream, "invalid decoder stream instruction");
                if (consumed) quic_.stream_consumed(q, consumed);
                break;  // an incomplete instruction waits for more bytes
            }
            // Unknown types: their bytes are consumed and discarded.
            quic_.stream_consumed(q, avail);
        }
        if (q.at_end() && !q.fin_delivered) {
            q.fin_delivered = true;
            if (s.uni_type == stream_type::control || s.uni_type == stream_type::qpack_encoder || s.uni_type == stream_type::qpack_decoder)
                return connection_error(err::closed_critical_stream, "critical stream closed");
            close_stream(s);
        }
    }

    bool apply_settings(const std::string& payload) {
        const auto* p = reinterpret_cast<const unsigned char*>(payload.data());
        const unsigned char* const end = p + payload.size();
        std::uint64_t seen = 0;
        while (p < end) {
            std::uint64_t id = 0, value = 0;
            if (!quic::read_varint(p, end, id) || !quic::read_varint(p, end, value)) return false;
            if (id < 64) {
                if (seen & (std::uint64_t{1} << id)) return false;
                seen |= std::uint64_t{1} << id;
            }
            switch (id) {
                case setting::qpack_max_table_capacity:
                    peer_qpack_capacity_ = value;
                    QUIC_TRACE("h3: peer settings: qpack capacity=%llu\n", static_cast<unsigned long long>(value));
                    break;
                case setting::max_field_section_size: peer_max_field_section_ = value; break;
                case setting::qpack_blocked_streams: peer_qpack_blocked_ = value; break;
                case 0x0: case 0x2: case 0x3: case 0x4: case 0x5: return false;  // HTTP/2 identifiers (7.2.4.1)
                default: break;
            }
        }
        encoder_.set_peer(peer_qpack_capacity_, peer_qpack_blocked_);
        return true;
    }

    // ---- stream lifecycle ----

    void maybe_close(H3Stream& s) {
        if (s.closed) return;
        const quic::QuicStream& q = s.q;
        const bool send_over = s.finished || q.send_done;  // every byte and the FIN, or our RESET_STREAM, acknowledged
        const bool recv_over = q.fin_delivered || q.reset_received;
        if (send_over && recv_over) close_stream(s);
    }

    void close_stream(H3Stream& s) {
        if (s.closed) return;
        s.closed = true;
        stop_streaming(s);
        if (s.upstream) {  // still in flight, or the source of an answer streaming: a read out is answered from the loop
            s.upstream->reader_gone();
            s.upstream.reset();
        }
        if (s.pending_handler) deliver_error(s, asio::error::operation_aborted);
        if (s.kind == H3Stream::Kind::request && s.headers_done) log_request(s);
        if (&s == peer_control_) peer_control_ = nullptr;
        if (&s == peer_qenc_) peer_qenc_ = nullptr;
        if (&s == peer_qdec_) peer_qdec_ = nullptr;
        if (s.kind == H3Stream::Kind::request) encoder_.cancelled(s.qpack);  // its section's table references are free
        quic_.stream_closed(s.q);
        if (s.pulling) {  // a read is out into the stream's block: its answer releases the stream (on_piece)
            s.defer_release = true;
            return;
        }
        release(s);
    }

    // Out of the table and, reset, into the pool for the next request (http/stream_pool.hpp). Every
    // object is kept for the connection's life: a password's verification, a posted pump and pump()
    // itself after a nested read hold a stream by its object and tell by its generation, or its
    // closed flag, that the stream has gone, so the object must still be there. The transport
    // bounds how many exist (the client's bidirectional and unidirectional streams and our three).
    // Until 0.1.0-alpha.151 a release deleted the object once the pool held
    // http2.max_concurrent_streams, eight fewer than a client may have open.
    void release(H3Stream& s) {
        streams_.release(s, static_cast<std::size_t>(-1));
        if (!old_configs_.empty()) [[unlikely]] drop_configs();  // only after a reload under an open stream
    }

    bool request_open() const noexcept {
        for (const auto& s : streams_.all())
            if (s->kind == H3Stream::Kind::request) return true;
        return false;
    }

    // The configurations older request streams were routed in, kept until the last such stream is
    // released (refresh_generation); the control and QPACK streams, open for the connection's life,
    // route nothing and hold none.
    void drop_configs() noexcept {
        unsigned oldest = config_seq_;
        for (const auto& s : streams_.all())
            if (s->kind == H3Stream::Kind::request) oldest = std::min(oldest, s->config_seq);
        std::erase_if(old_configs_, [oldest](const auto& kept) { return kept.first < oldest; });
    }

    void connection_error(std::uint64_t code, std::string_view reason) {
        if (closed_) return;
        quic_.close(true, code, reason, now_);
    }

    // An answer produced outside a wake-up (an upstream's completion): its datagrams go
    // out now rather than with the next batch.
    void flush_if_outside() {
        if (quic_.touched || closed_) return;
        ep_.flush_connection(*this);
    }

    // ---- bookkeeping shared with HTTP/2 ----

    void remote_from(const sockaddr_storage& peer) {
        char text[INET6_ADDRSTRLEN] = {};
        if (peer.ss_family == AF_INET) {
            const auto* in = reinterpret_cast<const sockaddr_in*>(&peer);
            ::inet_ntop(AF_INET, &in->sin_addr, text, sizeof text);
            remote_port_ = ntohs(in->sin_port);
            asio::ip::address_v4::bytes_type b;
            std::memcpy(b.data(), &in->sin_addr, 4);
            remote_addr_ = asio::ip::address_v4(b);
        } else if (peer.ss_family == AF_INET6) {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&peer);
            ::inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof text);
            remote_port_ = ntohs(in6->sin6_port);
            asio::ip::address_v6::bytes_type b;
            std::memcpy(b.data(), &in6->sin6_addr, 16);
            remote_addr_ = asio::ip::address_v6(b);
            if (remote_addr_.to_v6().is_v4_mapped()) {  // an IPv4 client of the dual-stack socket
                remote_addr_ = unmapped(remote_addr_);
                remote_ = remote_addr_.to_string();
                return;
            }
        }
        remote_ = text[0] ? text : "-";
    }

    void fill_connection_info(H3Stream& s) {
        ConnectionInfo& c = s.stream.conn;
        c.auth_memo = &auth_memo_;  // [[site.auth]]: the connection's last verified login, for all its streams
        c.remote_address = remote_;
        c.remote_port = remote_port_;
        c.local_address = listener_->address_text;
        c.local_port = listener_->port;
        c.tls = true;
        c.cert = cert_names_.get();
        c.client_address = {};
        c.forwarded_https = false;
        c.trusted_peer = false;
        c.peer = this;
        if (!live_->trusted_proxies.empty()) apply_forwarded(s);
    }

    // An access rule asks for the peer's address (core/stream.hpp PeerSource): set at creation and by on_peer_moved.
    const asio::ip::address& peer_ip() override { return remote_addr_; }

    void apply_forwarded(H3Stream& s) {
        if (!trusted_checked_) {
            trusted_peer_ = in_any(live_->trusted_proxies, remote_addr_);
            trusted_checked_ = true;
        }
        s.stream.conn.trusted_peer = trusted_peer_;
        if (trusted_peer_) resolve_forwarded(s.stream.request, live_->trusted_proxies, s.stream.conn, s.client_addr);
    }

    void refresh_generation() {
        if (gen_.get() == worker_.gen.get()) [[likely]] return;
        const Listener* l = worker_.gen->find(listener_->address);
        if (!l) return;  // the listener left the configuration: this connection keeps serving on the old one until it ends
        // The request streams already open were routed in the configuration before and point into
        // it: kept until the last of them is released (drop_configs; Http2Connection says what
        // happened without it, until 0.1.0-alpha.151).
        if (request_open()) old_configs_.emplace_back(config_seq_, std::move(gen_));
        ++config_seq_;
        gen_ = worker_.gen;
        listener_ = l;
        live_ = &gen_->cfg;
        trusted_checked_ = false;  // trusted_proxies may have changed: ask again (2026-10-07)
    }

    // The client's address for an error-log line about stream `s`: "-" for a path its site keeps out
    // of its logs (access_log_exclude_paths, core/log_exclude.hpp), or when the address is not known.
    std::string_view remote_for(const H3Stream& s) {
        if (remote_.empty() || log_exclude::excluded(s.site, s.stream.request.target, worker_.state.log_path)) return "-";
        return peer_of(s);
    }

    std::string_view peer_of(const H3Stream& s) const noexcept { return s.moved_from.empty() ? remote_ : s.moved_from; }

    void log_request(H3Stream& s) {
        if (s.logged) return;
        s.logged = true;
        const SiteConfig* site = s.site ? s.site : listener_->router.site(s.stream.request.host);  // refused before routing: its Host's site
        const int sink = site ? site->access_log_sink : listener_->access_sink;  // no site took it: [log] access (alpha.70)
        if (sink < 0) return;
        const Request& req = s.stream.request;
        // A path the site keeps out of its log (access_log_exclude_paths, core/log_exclude.hpp).
        if (log_exclude::excluded(site, req.target, worker_.state.log_path)) return;
        AccessRecord rec;
        rec.remote = s.stream.conn.client_address.empty() ? peer_of(s) : s.stream.conn.client_address;
        rec.host = req.host;
        rec.port = listener_->port;
        rec.method = req.method_name;
        rec.target = req.target;
        rec.version_minor = 1;
        rec.protocol = "HTTP/3.0";
        // The answer's status once a byte of its stream went into a packet; before that, why the
        // request ended without one (unsent_status: 499 the client left, by STOP_SENDING, RESET_STREAM
        // or the connection's close, 400 malformed, 500 a streamed body), as HTTP/1 and HTTP/2 log it.
        // The bytes are the body's put into packets (next, past the HEADERS frame and the DATA frame's
        // header), as HTTP/1 and HTTP/2 count what the socket took. Before 0.1.0-alpha.119 the status
        // was the default 200 and the bytes the body's whole length, set when the answer was queued
        // (the test VPS's report: a download cut after 209 KB logged as 20,000,000).
        const quic::QuicStream& q = s.q;
        rec.status = q.next > 0 ? s.stream.response.status : s.unsent_status;
        rec.bytes = body_sent(s);
        rec.referer = req.headers.get("referer");
        rec.user_agent = req.headers.get("user-agent");
        rec.user = s.stream.auth.user;  // verified by [[site.auth]], never the name a refused request claimed
        if (s.stream.response.upstream) rec.upstream = s.stream.response.upstream;
        worker_.state.logs.log(sink, worker_.state.now ? worker_.state.now : std::time(nullptr), rec);
    }

    Endpoint& ep_;
    Worker& worker_;
    std::shared_ptr<const Generation> gen_;
    unsigned config_seq_ = 0;  // counts the configurations this connection has taken
    std::vector<std::pair<unsigned, std::shared_ptr<const Generation>>> old_configs_;  // those open request streams were routed in
    const Listener* listener_;
    const Config* live_;
    const Config& cfg_;
    Dispatcher& dispatcher_;
    Quic quic_;
    TimePoint now_;
    std::shared_ptr<const CertNames> cert_names_;
    http::StreamPool<H3Stream> streams_;
    H3Stream ctl_, qenc_, qdec_;  // our unidirectional streams
    H3Stream* peer_control_ = nullptr;
    H3Stream* peer_qenc_ = nullptr;
    H3Stream* peer_qdec_ = nullptr;
    std::uint64_t peer_qpack_capacity_ = 0, peer_qpack_blocked_ = 0, peer_max_field_section_ = ~std::uint64_t{0};
    qpack::Decoder decoder_;
    qpack::Encoder encoder_;  // our answers through the peer's dynamic table (design 7.2)
    std::vector<H3Stream*> blocked_;  // sections waiting for the encoder stream
    bool ici_due_ = false;            // inserts arrived that no section acknowledged yet
    bool decoder_dirty_ = false;      // the decoder stream has new bytes to send
    std::string decode_scratch_;
    // build_head's. Never the stream's section, which it was until 0.1.0-alpha.174: an answer may be made before
    // the request's trailers have come, or while they wait for the encoder stream (RFC 9114 4.1, RFC 9204 2.2.1),
    // and they were then decoded together with what the answer had left there (tests/h3-field-sections.py).
    std::string head_scratch_;
    std::string remote_;
    AuthMemo auth_memo_;  // [[site.auth]] (core/stream.hpp)
    std::uint16_t remote_port_ = 0;
    asio::ip::address remote_addr_;
    bool trusted_checked_ = false, trusted_peer_ = false;
    bool closed_ = false;
    bool goaway_sent_ = false;
#ifdef AGENSIO_INTEROP
    bool hq_ = false;  // ALPN hq-interop: GET lines and raw bodies (pump_hq, respond)
#endif
    unsigned inline_reads_ = 0;
    unsigned body_reads_ = 0;        // read_body calls under way, nested (the outermost sends what they freed)
    unsigned streaming_ = 0;        // streams reading a streamed answer's source
    std::size_t blocks_held_ = 0;    // the send blocks its streams hold beyond each one's first (quic/send_blocks.hpp), against kConnBlocks
    std::uint64_t streams_opened_ = 0;
};

}  // namespace agensio::h3
