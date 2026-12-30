// One QUIC connection (RFC 9000, 9001, 9002), server side: packets in (header protection,
// the AEAD, the frames of each space), the handshake through the TLS glue, address
// validation, acknowledgements and loss recovery, streams with their credit, the
// packetiser that fills the worker's send batch (design-http3 6.7), the idle and close
// lifecycle. Templated over the application (HTTP/3), which owns the stream objects and
// hears about new streams, readable data, resets, sent data, the handshake and the close;
// no virtual call on the packet path.
//
// Address validation with Retry tokens, stateless resets and the half-open budget live in
// the endpoint (udp.hpp); connection ids are issued and retired here (6.4), keys update
// (RFC 9001 6), a peer whose address changed is validated on its new path (RFC 9000 9),
// the path is probed for a larger datagram once (6.7). Not here: 0-RTT, ECN, active
// migration, NEW_TOKEN (I4).
#pragma once

#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/ssl.h>

#include "quic/crypto.hpp"
#include "quic/frames.hpp"
#include "quic/packet.hpp"
#include "quic/recovery.hpp"
#include "quic/stream.hpp"
#include "quic/timer_heap.hpp"
#include "quic/tls.hpp"
#include "quic/transport_params.hpp"
#include "quic/udp.hpp"

#ifdef AGENSIO_QUIC_TRACE
#include <cstdio>
#define QUIC_TRACE(...) (std::fprintf(stderr, "%lld ", static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count() % 100000000)), std::fprintf(stderr, __VA_ARGS__))
#else
#define QUIC_TRACE(...) ((void)0)
#endif

namespace agensio::quic {

// What the configuration gives the transport (design-http3 section 10: everything
// derives from the existing keys).
struct Limits {
    std::uint64_t idle_timeout_ms = 30000;     // announced as max_idle_timeout: how long the peer may be silent
    std::uint64_t handshake_timeout_ms = 15000;  // idle_timeout: the longest a handshake may take
    std::uint64_t max_data = 1 << 20;          // initial_max_data
    std::uint64_t stream_window = 16384;       // a request stream's first window (max_header_size)
    std::uint64_t uni_stream_window = 65536;   // the peer's control and QPACK streams
    std::uint64_t max_streams_bidi = 128;
    std::uint64_t max_streams_uni = 8;
    std::size_t max_datagram = 1200;   // until the path is probed
    std::size_t mtu_target_v4 = 1472;  // the probe sizes: a 1,500-byte link less the IPv4 or IPv6 and UDP headers
    std::size_t mtu_target_v6 = 1452;
    std::uint64_t max_ack_delay_ms = 25;
    std::uint64_t crypto_buffer = 16384;       // out-of-order CRYPTO data held per level
};

template <class App>
class QuicConnection : public Timed {
public:
    enum class State : std::uint8_t { handshaking, established, closing, draining, closed };

    QuicConnection(App& app, EndpointBase& ep, SSL_CTX* ctx, const PacketHeader& initial, const AcceptInfo& info,
                   const sockaddr_storage& peer, socklen_t peer_len, const Limits& limits, TimePoint now)
        : app_(app), ep_(ep), limits_(limits), peer_(peer), peer_len_(peer_len), created_(now), last_receive_(now), idle_from_(now) {
        odcid_ = info.odcid;
        address_validated_ = info.validated;
        peer_cid_ = initial.scid;
        peer_cids_.push_back({0, initial.scid, false, {}});
        Cid ours;
        ours.len = kOurCidLen;
        ours.bytes[0] = ep.worker;
        random_bytes(ours.bytes + 1, kOurCidLen - 1);
        initial_scid_ = ours;
        our_cids_.push_back({0, ours});
        registered_.push_back(ours);
        registered_.push_back(initial.dcid);  // the id the client addresses until the handshake completes (after a Retry: the one our Retry chose)
        unsigned char client_secret[32], server_secret[32];
        ok_ = initial_secrets(initial.dcid, client_secret, server_secret) && rx_[0].install(Suite::aes128gcm, client_secret, 32, false) &&
              tx_[0].install(Suite::aes128gcm, server_secret, 32, true);
        ++ep_.half_open;
        half_open_counted_ = true;
        rec_.max_datagram = limits.max_datagram;
        rec_.reset_cwnd();
        idle_ = std::chrono::milliseconds(limits.idle_timeout_ms);
        handshake_bound_ = std::chrono::milliseconds(limits.handshake_timeout_ms);
        our_max_data_ = limits.max_data;
        our_max_streams_bidi_ = limits.max_streams_bidi;
        our_max_streams_uni_ = limits.max_streams_uni;
        TransportParams ours_tp;
        ours_tp.original_dcid = odcid_;
        ours_tp.has_original_dcid = true;
        ours_tp.max_idle_timeout = limits.idle_timeout_ms;
        reset_token(ours, ours_tp.stateless_reset_token);  // any worker can compute it after we are gone (10.3)
        ours_tp.has_reset_token = true;
        ours_tp.max_udp_payload_size = 65527;
        ours_tp.initial_max_data = limits.max_data;
        ours_tp.initial_max_stream_data_bidi_local = limits.stream_window;
        ours_tp.initial_max_stream_data_bidi_remote = limits.stream_window;
        ours_tp.initial_max_stream_data_uni = limits.uni_stream_window;
        ours_tp.initial_max_streams_bidi = limits.max_streams_bidi;
        ours_tp.initial_max_streams_uni = limits.max_streams_uni;
        ours_tp.max_ack_delay = limits.max_ack_delay_ms;
        ours_tp.disable_active_migration = true;
        ours_tp.active_connection_id_limit = 4;
        ours_tp.initial_scid = ours;
        ours_tp.has_initial_scid = true;
        initial_dcid_ = initial.dcid;
        if (info.retried) {
            ours_tp.retry_scid = initial.dcid;
            ours_tp.has_retry_scid = true;
        }
        if (ok_) ok_ = tls_.init(ctx, encode_transport_params(ours_tp));
        advertised_data_ = limits.max_data;
        advertised_bidi_ = limits.max_streams_bidi;
        advertised_uni_ = limits.max_streams_uni;
        our_max_ack_delay_ = std::chrono::milliseconds(limits.max_ack_delay_ms);
    }
    QuicConnection(const QuicConnection&) = delete;
    QuicConnection& operator=(const QuicConnection&) = delete;
    // Out of the endpoint's timer heap, which holds this object's address: a connection always
    // leaves through Endpoint::retire, which unschedules it first, so this is the net under that
    // rule (0.1.0-alpha.151). One that the heap does not hold asks the endpoint nothing: kept alive by
    // its application or a password being verified, it may outlive it (a reload took HTTP/3 away).
    ~QuicConnection() {
        leave_handshake();
        if (heap_index != TimerHeap::npos) ep_.unschedule(this);
    }

    App* owner() noexcept { return &app_; }
    bool ok() const noexcept { return ok_; }
    bool closed() const noexcept { return state_ == State::closed; }
    bool established() const noexcept { return state_ == State::established; }
    State state() const noexcept { return state_; }
    bool touched = false;  // in the endpoint's list for this wake-up

    // The ids the endpoint's table maps to this connection (ours, and the client's
    // original destination id until the handshake completes).
    const std::vector<Cid>& our_cids() const noexcept { return registered_; }
    bool owns(const Cid& cid) const noexcept {
        for (const Cid& c : registered_)
            if (c == cid) return true;
        return false;
    }
    // The lowest client-initiated bidirectional stream id not opened yet: what a GOAWAY names.
    std::uint64_t next_client_bidi_id() const noexcept { return opened_bidi_ * 4; }
    const sockaddr_storage& peer() const noexcept { return peer_; }
    socklen_t peer_len() const noexcept { return peer_len_; }
    TlsSession& tls() noexcept { return tls_; }
    std::string_view alpn() const noexcept {
#ifdef AGENSIO_FUZZ_HOOKS
        if (!fuzz_alpn_.empty()) return fuzz_alpn_;  // set by fuzz_establish: no handshake chose one
#endif
        return tls_.alpn();
    }
    void unschedule() { ep_.unschedule(this); }

    // ---- application interface ----

    // A server-initiated unidirectional stream (the control and QPACK streams).
    bool open_uni_stream(QuicStream& s) noexcept {
        const std::uint64_t index = next_uni_index_;
        if (index >= peer_max_streams_uni_) return false;
        ++next_uni_index_;
        s.id = index * 4 + 3;
        s.open = true;
        s.max_send = peer_tp_.initial_max_stream_data_uni;
        return true;
    }
    // Data to send (head, body, fin filled in).
    void stream_ready(QuicStream& s) noexcept { enqueue(s); }
    // The application consumed n received bytes: credit goes back.
    void stream_consumed(QuicStream& s, std::size_t n) noexcept {
        s.consume(n);
        connection_consumed(n);
        if (!s.fin_seen && s.consumed() + s.window - s.max_recv >= s.window / 4) grant(s, s.consumed() + s.window);
    }
    // A bigger window for a stream (a request body): granted at once.
    void stream_window(QuicStream& s, std::uint64_t window) noexcept {
        s.window = window;
        if (s.consumed() + window > s.max_recv) grant(s, s.consumed() + window);
    }
    // The send side ends with RESET_STREAM: the stream leaves the ready list for good (enqueue refuses
    // it), and the frame gives the bytes sent as the final size (RFC 9000 4.5). Until 0.1.0-alpha.142
    // it was only marked unready, so it stayed linked in the list and the streams behind it were never
    // sent once it closed, and the final size was the whole answer's, past the client's window: a
    // download cut by the client closed the connection with FLOW_CONTROL_ERROR. The send side is done
    // when the peer acknowledges the frame ("Reset Recvd", RFC 9000 3.1), and a lost one is sent again
    // until then (13.3); until 0.1.0-alpha.143 it was done once the frame was in a packet, the
    // application closed the stream, and a lost reset never went again (the alpha.142 report, F1).
    void stream_reset(QuicStream& s, std::uint64_t code) noexcept {
        if (s.reset_sent || s.reset_due) return;
        dequeue(s);
        drop_window(s);  // nothing of the stream goes again but the frame
        s.reset_due = true;
        s.reset_send_code = code;
        control_.push_back(&s);
    }
    // STOP_SENDING, once a stream: a lost frame goes again (RFC 9000 13.3), a second request does
    // nothing. Until 0.1.0-alpha.158 a request after the frame had gone sent another, and HTTP/3
    // asked again with every read of a body it no longer took.
    void stream_stop_sending(QuicStream& s, std::uint64_t code) noexcept {
        if (s.stop_requested) return;
        s.stop_requested = true;
        s.stop_due = true;
        s.stop_send_code = code;
        control_.push_back(&s);
    }
    // The application reads no more of the stream (RFC 9000 3.5; its STOP_SENDING, if any, is its own
    // call). What arrived and was not read, and all that arrives until the final size, is discarded and
    // its credit given back at once: "STREAM frames received after sending a STOP_SENDING frame are
    // still counted toward connection and stream flow control" (3.5), and the peer counts every byte to
    // the final size against the connection (4.5). The stream stays open until that size is known, by a
    // FIN (on_stream_readable, at_end()) or a RESET_STREAM (on_stream_reset): the receiving part's
    // "Size Known" and "Reset Recvd" (3.2). Until 0.1.0-alpha.158 the application marked its side done
    // and closed the stream once its answer was acknowledged; what the client sent after that went to
    // a closed stream, counted by the client and never by the server, and an unread upload took its
    // share of the connection's room for later request bodies for good.
    void stream_stop_reading(QuicStream& s) noexcept {
        if (s.read_stopped) return;
        s.read_stopped = true;
        discard_received(s);
    }
    // The connection ended by its idle timeout (RFC 9000 10.1: silently, nothing on the wire), read in
    // the application's on_closed(); that timeout, the smaller of ours and the peer's; and how long no
    // packet had come by then, which is longer when the server sent something late in the period.
    bool ended_idle() const noexcept { return ended_idle_; }
    Duration idle_period() const noexcept { return idle_; }
    Duration silent_for() const noexcept { return silent_for_; }
    // The application's own check (HTTP/3: answers the client takes nothing of), `wait` after the next
    // wake-up's time; nothing when one is armed already, so asking per answer costs one comparison.
    // It fires through app_.on_check(now), which asks again while it has something to watch.
    void check_after(Duration wait) noexcept {
        if (app_check_ == TimePoint::max() && app_check_wait_ == Duration{}) app_check_wait_ = wait;
    }
    // The application is done with the stream (both directions finished or reset): the
    // peer may open another in its place. What arrived and was never read gives its credit back:
    // the peer counts every byte up to the final size against the connection (RFC 9000 4.5: "The
    // receiver MUST use the final size of the stream to account for all bytes sent on the stream in
    // its connection-level flow controller"), and nothing will read them now. Until 0.1.0-alpha.158
    // only what the application read came back, so a request the client reset with bytes the server
    // never read (still buffered, or lost on the way, which its RESET_STREAM's final size covers)
    // shrank the room for every later request body on the connection, for good.
    void stream_closed(QuicStream& s) noexcept {
        if (s.highest > s.consumed()) connection_consumed(s.highest - s.consumed());
        dequeue(s);
        drop_window(s);
        for (std::size_t i = 0; i < control_.size();)
            if (control_[i] == &s) control_.erase(control_.begin() + static_cast<std::ptrdiff_t>(i)); else ++i;
        for (std::size_t i = 0; i < credit_.size();)
            if (credit_[i] == &s) credit_.erase(credit_.begin() + static_cast<std::ptrdiff_t>(i)); else ++i;
        if (stream_is_client(s.id)) {
            // Its index joins the closed bitmap (bit k: k below the highest opened).
            const std::uint64_t index = s.id >> 2;
            const std::uint64_t opened = stream_is_bidi(s.id) ? opened_bidi_ : opened_uni_;
            if (index < opened && opened - 1 - index < kClosedWindow)
                (stream_is_bidi(s.id) ? closed_map_bidi_ : closed_map_uni_).set(static_cast<std::size_t>(opened - 1 - index));
            // The credit goes back with the next packet sent anyway (a client with one
            // request at a time otherwise gets a MAX_STREAMS datagram per request, and
            // acknowledges it); it is sent on its own only when the peer's room is under a
            // quarter of the limit.
            if (stream_is_bidi(s.id)) {
                ++closed_bidi_;
                our_max_streams_bidi_ = closed_bidi_ + limits_.max_streams_bidi;
                if (advertised_bidi_ - std::min(advertised_bidi_, opened_bidi_) < limits_.max_streams_bidi / 4) max_streams_due_ = true;
            } else {
                ++closed_uni_;
                our_max_streams_uni_ = closed_uni_ + limits_.max_streams_uni;
                if (advertised_uni_ - std::min(advertised_uni_, opened_uni_) < limits_.max_streams_uni / 4) max_streams_due_ = true;
            }
            max_streams_pending_ = true;
        }
        s.open = false;
    }
    // An application close: CONNECTION_CLOSE with the application's code.
    void close(bool app_error, std::uint64_t code, std::string_view reason, TimePoint now) noexcept {
        if (state_ == State::closing || state_ == State::draining || state_ == State::closed) return;
        QUIC_TRACE("quic: close app=%d code=%llu %.*s\n", app_error ? 1 : 0, static_cast<unsigned long long>(code),
                   static_cast<int>(reason.size()), reason.data());
        state_ = State::closing;
        leave_handshake();
        close_app_ = app_error;
        close_code_ = code;
        close_frame_type_ = 0;
        close_reason_.assign(reason.data(), std::min<std::size_t>(reason.size(), 64));
        close_due_ = true;
        closing_end_ = now + closing_time();
        app_.on_closed(false, code);
    }

    // ---- the endpoint's interface ----

    void receive(unsigned char* data, std::size_t len, const sockaddr_storage& from, socklen_t fromlen, TimePoint now) {
        if (state_ == State::closed || state_ == State::draining || !ok_) return;
        bool on_peer_path = fromlen == peer_len_ && std::memcmp(&from, &peer_, fromlen) == 0;
        if (!on_peer_path && state_ != State::established) return;  // the handshake stays on the path it began on
        // Every datagram on the path counts for the amplification limit, its packets opened or not
        // (RFC 9000 8.1); only a packet that opens restarts the idle timer (10.1), below. Before, any
        // datagram routed here did, so one undecryptable packet every few seconds kept a half-open
        // handshake past its deadline (audit 2.4).
        if (on_peer_path) bytes_received_ += len;
        if (state_ == State::closing) {
            if (++close_packets_ % 3 == 1) close_due_ = true;  // the close again, at a limited rate (RFC 9000 10.2.1)
            return;
        }
        // A packet went unsent because the peer leaves one unacknowledged while PnSpace::kMaxRecords
        // more went out (RFC 9000 13.2.1; RFC 9002 6.2.1 bounds such a stretch by the idle timeout,
        // which a peer that keeps sending never reaches): the connection ends here, where errors are
        // raised, never inside a send.
        for (const PnSpace& s : rec_.spaces)
            if (s.overrun) return fail(err::protocol_violation, 0, "the peer acknowledges none of our packets", now);
        std::size_t pos = 0;
        while (pos < len && state_ != State::closing) {
            PacketHeader h;
            if (!parse_header(data + pos, len - pos, kOurCidLen, h)) break;
            if (h.long_form) {
                if (h.version != kVersion1 || h.type == LongType::retry) break;
                if (h.type == LongType::zero_rtt) {  // not accepted: skipped (RFC 9001 4.6.1)
                    pos += h.total;
                    continue;
                }
                if (!h.fixed_bit) break;
            } else if (!h.fixed_bit) {
                break;
            }
            const Space space = h.long_form ? (h.type == LongType::initial ? Space::initial : Space::handshake) : Space::application;
            const unsigned si = static_cast<unsigned>(space);
            if (!rx_[si].valid()) {  // keys not yet there (or gone): the packet is dropped
                if (!h.long_form) break;
                pos += h.total;
                continue;
            }
            unsigned char* pkt = data + pos;
            const std::size_t total = h.long_form ? h.total : len - pos;
            if (h.pn_offset + 4 + kHpSampleLen > total) break;
            unsigned char mask[5];
            if (!rx_[si].mask(pkt + h.pn_offset + 4, mask)) break;  // header protection keys never change (RFC 9001 6.1)
            pkt[0] ^= static_cast<unsigned char>(mask[0] & (h.long_form ? 0x0f : 0x1f));
            const unsigned pn_len = (pkt[0] & 0x03) + 1;
            std::uint64_t truncated = 0;
            for (unsigned i = 0; i < pn_len; ++i) {
                pkt[h.pn_offset + i] ^= mask[1 + i];
                truncated = (truncated << 8) | pkt[h.pn_offset + i];
            }
            const AckState& acks = rec_.space(space).acks;
            const std::uint64_t pn = decode_pn(acks.largest, acks.any, truncated, pn_len * 8);
            const std::size_t hdr_len = h.pn_offset + pn_len;
            std::size_t plain = 0;
            // The keys of the packet's phase (RFC 9001 6.5): the current ones; the previous
            // for a packet reordered from before an update; the next for a peer's update.
            Keys* keys = &rx_[si];
            bool updating = false;
            if (!h.long_form && ((pkt[0] & 0x04) != 0) != rx_phase_) {
                if (rx_prev_.valid() && pn < phase_first_pn_) {
                    keys = &rx_prev_;
                } else {
                    if (!rx_next_.valid() && !derive_next_rx()) break;
                    keys = &rx_next_;
                    updating = true;
                }
            }
            if (!keys->open(pn, pkt, hdr_len, pkt + hdr_len, total - hdr_len, plain)) {
                QUIC_TRACE("quic: open failed space=%u pn=%llu\n", si, static_cast<unsigned long long>(pn));
                if (keys->failures > integrity_limit(keys->suite())) return fail(err::aead_limit_reached, 0, "AEAD integrity limit reached", now);
                if (h.long_form) { pos += h.total; continue; }
                break;
            }
            if (updating) {
                // The peer's update (or the peer following ours): a second one before we
                // acknowledged the first under the new keys is the error of RFC 9001 6.2.
                if (update_ack_pending_) return fail(err::key_update, 0, "key update before the previous one was acknowledged", now);
                rx_prev_ = std::move(rx_[2]);
                rx_[2] = std::move(rx_next_);
                rx_phase_ = !rx_phase_;
                phase_first_pn_ = pn;
                prev_keys_end_ = now + rec_.pto_duration(Space::application) * 3;
                if (key_phase_ != rx_phase_) {  // our send keys follow before any acknowledgement (6.2)
                    if (!next_tx(now)) return fail(err::internal, 0, "key derivation failed", now);
                    update_ack_pending_ = true;
                }
                QUIC_TRACE("quic: key update: phase %d\n", rx_phase_ ? 1 : 0);
            }
            if (pkt[0] & (h.long_form ? 0x0c : 0x18)) return fail(err::protocol_violation, 0, "reserved header bits", now);
            if (acks.received.contains_point(pn)) {  // a duplicate
                if (h.long_form) { pos += h.total; continue; }
                break;
            }
            QUIC_TRACE("quic: <- space=%u pn=%llu len=%zu\n", si, static_cast<unsigned long long>(pn), plain);
            // Opened, not a duplicate: the peer, wherever it is now. It restarts the idle timer (RFC 9000 10.1).
            last_receive_ = idle_from_ = now;
            sent_since_receive_ = false;
            current_dcid_ = h.dcid;
            from_peer_path_ = on_peer_path;
            non_probing_ = false;
            const std::uint64_t prev_largest = acks.largest;
            const bool prev_any = acks.any;
            const bool eliciting = process_frames(space, pkt + hdr_len, plain, now);
            if (state_ == State::closing || state_ == State::draining) return;
            rec_.on_packet_received(space, pn, eliciting, now, our_max_ack_delay_);
            if (!on_peer_path) {
                // A non-probing packet, the highest so far, from a new address: the peer
                // moved (a NAT rebinding, RFC 9000 9.3); its new path is validated.
                if (!h.long_form && non_probing_ && (!prev_any || pn > prev_largest)) {
                    migrate(from, fromlen, len, now);
                    on_peer_path = true;
                }
            }
            if (space == Space::handshake) {
                address_validated_ = true;
                if (rx_[0].valid()) discard_initial();
            }
            if (h.long_form) pos += h.total;
            else break;
        }
    }

    // The datagrams this connection has to send now, into the batch.
    void produce(SendBatch& batch, TimePoint now) {
        if (!ok_ || state_ == State::closed || state_ == State::draining) return;
        if (state_ == State::established) app_.before_produce();  // the application's own bookkeeping (QPACK's decoder stream)
        if (state_ == State::closing) {
            if (close_due_) {
                close_due_ = false;
                send_close(batch, now);
            }
            return;
        }
        if (mtu_probe_due_ && !mtu_probe_sent_ && tx_[2].valid() && address_validated_) {
            if (unsigned char* buf = batch.reserve(mtu_target_)) {
                want_ping_ = true;
                mtu_probe_sent_ = true;  // one packet of the target size, carrying a PING and the padding
                const std::size_t n = build_packet(Space::application, buf, mtu_target_, now, mtu_target_);
                want_ping_ = false;
                if (n) {
                    batch.commit_alone(n, peer_, peer_len_);
                    bytes_sent_ += n;
                } else {
                    mtu_probe_sent_ = false;
                }
            }
        }
        for (unsigned d = 0; d < 128; ++d) {
            // An unvalidated path (the handshake, a client whose address changed) may be
            // sent three times what arrived on it (RFC 9000 8.1): the datagram shrinks to
            // what is left, so a PATH_CHALLENGE still goes out after a small packet.
            std::size_t cap = max_datagram_;
            if (!address_validated_) {
                const std::uint64_t left = 3 * bytes_received_ > bytes_sent_ ? 3 * bytes_received_ - bytes_sent_ : 0;
                if (left < 64) break;
                cap = static_cast<std::size_t>(std::min<std::uint64_t>(cap, left));
            }
            // A datagram larger than the congestion window's room shrinks to it (a probed
            // path may carry tens of KB per datagram, more than an early window).
            if (const std::uint64_t room = rec_.cwnd_room(); room < cap) cap = static_cast<std::size_t>(std::max<std::uint64_t>(room, kMinInitialDatagram));
            unsigned char* buf = batch.reserve(cap);
            if (!buf) {  // the wake-up's batch is full: it goes out now and this connection continues
                ep_.flush();
                buf = batch.reserve(cap);
                if (!buf) break;
            }
            bool wants[kSpaces];
            unsigned last = kSpaces;
            for (unsigned i = 0; i < kSpaces; ++i) {
                wants[i] = tx_[i].valid() && !rec_.spaces[i].discarded && wants_to_send(static_cast<Space>(i), now);
                if (wants[i]) last = i;
            }
            if (last == kSpaces) break;
            if (wants[0] && cap < kMinInitialDatagram) break;  // an Initial's datagram is 1,200 bytes or nothing (RFC 9000 14.1)
            std::size_t used = 0;
            bool initial = false;
            // A datagram with a PATH_CHALLENGE or PATH_RESPONSE is expanded to 1,200 bytes
            // (RFC 9000 8.2.1), unless the amplification limit of an unvalidated path forbids.
            const bool path_frames = (path_challenge_due_ || path_responses_ > 0) &&
                                     (address_validated_ || bytes_sent_ + kMinInitialDatagram <= 3 * bytes_received_);
            for (unsigned i = 0; i < kSpaces; ++i) {
                if (!wants[i]) continue;
                std::size_t pad_to = (initial || i == 0) && i == last ? kMinInitialDatagram : 0;
                if (i == 2 && path_frames && pad_to < kMinInitialDatagram) pad_to = std::min(kMinInitialDatagram, cap);
                const std::size_t n = build_packet(static_cast<Space>(i), buf + used, cap - used, now, pad_to > used ? pad_to - used : 0);
                if (n == 0) continue;
                if (i == 0) initial = true;
                used += n;
            }
            if (used == 0) break;
            batch.commit(used, peer_, peer_len_);
            bytes_sent_ += used;
        }
        if (left_path_due_) [[unlikely]] ask_left_path(batch);
    }

    // The deadline heap fired.
    void on_timer(TimePoint now) {
        if (state_ == State::closing || state_ == State::draining) {
            if (now + std::chrono::microseconds(500) >= closing_end_) finish();
            return;
        }
        if (state_ == State::closed) return;
        if (now + std::chrono::microseconds(500) >= idle_from_ + idle_timeout()) {
            QUIC_TRACE("quic: idle timeout\n");
            state_ = State::closed;
            ended_idle_ = true;
            silent_for_ = now - last_receive_;
            leave_handshake();
            app_.on_closed(false, 0);
            return;
        }
        // A handshake finishes within idle_timeout of the connection's creation whatever arrives
        // (design-http3.md 6.3, audit 2.4): Initial packets anyone can open would otherwise keep
        // it half-open. A longer timeout is announced by then, so the end is a close (RFC 9000 10.1).
        if (state_ == State::handshaking && now + std::chrono::microseconds(500) >= created_ + handshake_bound_)
            return fail(err::no_error, 0, "the handshake took too long", now);
        if (rx_prev_.valid() && now + std::chrono::microseconds(500) >= prev_keys_end_) rx_prev_.clear();  // RFC 9001 6.5
        if (path_validating_ && now + std::chrono::microseconds(500) >= path_end_) [[unlikely]] revert_path();
        if (state_ == State::established && now + std::chrono::microseconds(500) >= app_check_) {
            app_check_ = TimePoint::max();
            app_.on_check(now);
            if (state_ != State::established) return;
        }
        const TimePoint lt = rec_.loss_timer(at_amplification_limit());
        if (lt != TimePoint::max() && now + std::chrono::microseconds(500) >= lt) {
            rec_.on_timeout(now);
            QUIC_TRACE("quic: loss timer: probes=%u,%u,%u pto_count=%u in_flight=%llu cwnd=%llu\n", rec_.probes[0], rec_.probes[1], rec_.probes[2],
                       rec_.pto_count, static_cast<unsigned long long>(rec_.bytes_in_flight), static_cast<unsigned long long>(rec_.cwnd));
            probe_with_data();
            apply_lost();
        }
    }

    // A probe timeout (RFC 9002 6.2.4): the probe packets carry the oldest unacknowledged
    // data of the space again instead of a PING alone, so a lost Handshake flight or a lost
    // response is repaired in one round trip. The original packet stays in the ring: its
    // late acknowledgement is still counted, and the duplicate is harmless.
    void probe_with_data() {
        for (unsigned i = 0; i < kSpaces; ++i) {
            if (rec_.probes[i] == 0) continue;
            PnSpace& ps = rec_.spaces[i];
            for (std::uint64_t pn = ps.oldest(); pn < ps.next_pn; ++pn) {
                const SentPacket* p = ps.find(pn);
                if (!p || !p->in_flight || !p->ack_eliciting) continue;
                bool any = false;
                for (const SentItem& it : p->items) {
                    if (it.kind != ItemKind::crypto && it.kind != ItemKind::stream && it.kind != ItemKind::handshake_done) continue;
                    rec_.lost.push_back(it);
                    any = true;
                }
                if (any) break;
            }
        }
    }

    // The next deadline, to the endpoint's heap.
    void reschedule(TimePoint now) {
        TimePoint d = TimePoint::max();
        if (state_ == State::closed) {
            ep_.unschedule(this);
            return;
        }
        if (state_ == State::closing || state_ == State::draining) {
            d = closing_end_;
        } else {
            d = idle_from_ + idle_timeout();
            if (state_ == State::handshaking && created_ + handshake_bound_ < d) d = created_ + handshake_bound_;
            const TimePoint lt = rec_.loss_timer(at_amplification_limit());
            if (lt < d) d = lt;
            if (rx_prev_.valid() && prev_keys_end_ < d) d = prev_keys_end_;
            if (path_validating_ && path_end_ < d) [[unlikely]] d = path_end_;
            if (app_check_wait_ != Duration{}) {
                app_check_ = now + app_check_wait_;
                app_check_wait_ = Duration{};
            }
            if (app_check_ < d) d = app_check_;
            const AckState& a = rec_.space(Space::application).acks;
            if (a.eliciting_unacked > 0 && !a.ack_now && a.delay_deadline != TimePoint{} && a.delay_deadline < d) d = a.delay_deadline;
            if (d < now) d = now;
        }
        ep_.schedule(this, d);
    }

    // Counters for the status page.
    std::uint64_t packets_in = 0, packets_out = 0;

#ifdef AGENSIO_FUZZ_HOOKS
    // Fuzz builds only (tests/fuzz/fuzz_quic_conn.cpp): the connection as established after
    // a handshake that never ran, with application keys from one secret both ways (the
    // fuzzer seals its packets with the same) and the peer's transport parameters at
    // generous values, so arbitrary 1-RTT packets meet streams, credit, acknowledgements,
    // losses and timers with real packet protection.
    // The application space's next packet number: the harness acknowledges what was sent.
    std::uint64_t fuzz_next_pn() const noexcept { return rec_.spaces[2].next_pn; }
    bool fuzz_establish(const unsigned char* secret, std::size_t len, TimePoint now, std::string_view alpn = {}) {
        fuzz_alpn_ = alpn;  // what alpn() reports, as if the handshake had chosen it (fuzz_h3_conn: "h3")
        if (!rx_[2].install(Suite::aes128gcm, secret, len, false)) return false;
        if (!tx_[2].install(Suite::aes128gcm, secret, len, true)) return false;
        peer_tp_ = TransportParams{};
        peer_tp_.initial_max_data = 1 << 20;
        peer_tp_.initial_max_stream_data_bidi_local = 65536;
        peer_tp_.initial_max_stream_data_bidi_remote = 65536;
        peer_tp_.initial_max_stream_data_uni = 65536;
        peer_tp_.initial_max_streams_bidi = 100;
        peer_tp_.initial_max_streams_uni = 8;
        peer_tp_.active_connection_id_limit = 4;
        peer_tp_.max_udp_payload_size = 1472;
        peer_tp_.max_ack_delay = 25;
        peer_params_ok_ = true;
        peer_max_data_ = peer_tp_.initial_max_data;
        peer_max_streams_bidi_ = peer_tp_.initial_max_streams_bidi;
        peer_max_streams_uni_ = peer_tp_.initial_max_streams_uni;
        rec_.max_ack_delay = std::chrono::milliseconds(25);
        address_validated_ = true;
        discard_initial();
        state_ = State::established;
        leave_handshake();
        rec_.handshake_confirmed = true;
        mtu_cap_ = 1472;
        start_mtu_search();
        last_receive_ = idle_from_ = now;
        return true;
    }
    std::string fuzz_alpn_;
#endif

private:
    using Level = TlsSession::Level;

    // ---- frames in ----

    bool process_frames(Space space, const unsigned char* p, std::size_t n, TimePoint now) {
        const unsigned char* end = p + n;
        bool eliciting = false;
        Frame f;
        while (p < end) {
            if (!read_frame(p, end, f)) {
                fail(err::frame_encoding, f.type, "malformed frame", now);
                return eliciting;
            }
            if (!frame_allowed(f.type, space)) {
                fail(err::protocol_violation, f.type, "frame not allowed in this space", now);
                return eliciting;
            }
            eliciting = eliciting || ack_eliciting(f.type);
            if (!probing_frame(f.type)) non_probing_ = true;
            handle_frame(space, f, now);
            if (state_ == State::closing || state_ == State::draining) return eliciting;
        }
        return eliciting;
    }

    void handle_frame(Space space, const Frame& f, TimePoint now) {
        switch (f.type) {
            case frame::padding:
            case frame::ping:
                return;
            case frame::ack:
            case frame::ack_ecn:
                if (!rec_.on_ack_received(space, f, now)) return fail(err::protocol_violation, f.type, "ACK of a packet never sent", now);
                apply_acked();
                apply_lost();
                return;
            case frame::crypto:
                on_crypto(space, f.offset, f.data, static_cast<std::size_t>(f.length), now);
                return;
            case frame::new_token:
            case frame::handshake_done:
                return fail(err::protocol_violation, f.type, "client sent a server-only frame", now);
            case frame::reset_stream: {
                if (!count_reset(now)) return;
                QuicStream* s = incoming_stream(f.stream_id, now);
                if (!s) return;
                if (s->fin_seen && s->final_size != f.value2) return fail(err::final_size, f.type, "final size changed", now);
                if (f.value2 < s->highest) return fail(err::final_size, f.type, "final size below data received", now);
                if (!s->fin_seen) {
                    if (f.value2 > s->advertised) return fail(err::flow_control, f.type, "final size beyond the window", now);
                    data_received_ += f.value2 - s->highest;
                    // The final size is the credit the stream consumed (RFC 9000 4.5), held to the
                    // connection's window as STREAM data is (4.1). Until 0.1.0-alpha.158 only the stream's
                    // was checked here, and the connection's at the next STREAM frame.
                    if (data_received_ > advertised_data_) return fail(err::flow_control, f.type, "final size beyond the connection's window", now);
                    s->highest = f.value2;
                    s->fin_seen = true;
                    s->final_size = f.value2;
                }
                if (s->reset_received) return;
                s->reset_received = true;
                s->reset_code = f.value;
                if (s->read_stopped) discard_received(*s);  // to the final size, at once
                app_.on_stream_reset(*s, f.value);
                return;
            }
            case frame::stop_sending: {
                if (stream_is_client(f.stream_id) && !stream_is_bidi(f.stream_id))
                    return fail(err::stream_state, f.type, "STOP_SENDING on a receive-only stream", now);
                if (!count_reset(now)) return;
                QuicStream* s = stream_is_client(f.stream_id) ? incoming_stream(f.stream_id, now) : app_.find_stream(f.stream_id);
                if (!s) return;
                if (s->stop_sending_received) return;
                s->stop_sending_received = true;
                s->stop_code = f.value;
                app_.on_stop_sending(*s, f.value);
                return;
            }
            case frame::max_data:
                if (f.value > peer_max_data_) {
                    peer_max_data_ = f.value;
                    wake_blocked();
                } else {
                    glitch(now);
                }
                return;
            case frame::max_stream_data: {
                if (stream_is_client(f.stream_id) && !stream_is_bidi(f.stream_id))
                    return fail(err::stream_state, f.type, "MAX_STREAM_DATA on a receive-only stream", now);
                QuicStream* s = stream_is_client(f.stream_id) ? incoming_stream(f.stream_id, now) : app_.find_stream(f.stream_id);
                if (!s) return;
                if (f.value > s->max_send) {
                    s->max_send = f.value;
                    s->blocked_reported = false;
                    if (s->has_unsent()) enqueue(*s);
                } else {
                    glitch(now);
                }
                return;
            }
            case frame::max_streams_bidi:
                if (f.value > (std::uint64_t{1} << 60)) return fail(err::frame_encoding, f.type, "MAX_STREAMS too large", now);
                if (f.value > peer_max_streams_bidi_) peer_max_streams_bidi_ = f.value; else glitch(now);
                return;
            case frame::max_streams_uni:
                if (f.value > (std::uint64_t{1} << 60)) return fail(err::frame_encoding, f.type, "MAX_STREAMS too large", now);
                if (f.value > peer_max_streams_uni_) peer_max_streams_uni_ = f.value; else glitch(now);
                return;
            case frame::data_blocked:
            case frame::stream_data_blocked:
            case frame::streams_blocked_bidi:
            case frame::streams_blocked_uni:
                return;
            case frame::path_response:
                if (path_validating_ && from_peer_path_ && std::memcmp(f.token, path_challenge_, 8) == 0) {
                    QUIC_TRACE("quic: path validated\n");
                    path_validating_ = false;
                    address_validated_ = true;
                    app_.on_peer_moved(peer_);  // not before: until here its address may be anybody's (RFC 9000 9.3.1)
                }
                return;
            case frame::new_connection_id: {
                // The peer's ids (RFC 9000 5.1.1, 19.15): at most four active, the
                // handshake's counted; the retirements a Retire Prior To demands are queued
                // as frames of ours; a sequence that changes content is an error.
                if (peer_cid_.len == 0) return fail(err::protocol_violation, f.type, "NEW_CONNECTION_ID from a zero-length id", now);
                for (const PeerCid& c : peer_cids_) {
                    if (c.seq == f.value) {
                        if (c.cid == f.cid && (!c.has_token || std::memcmp(c.token, f.token, 16) == 0)) return;  // a retransmission
                        return fail(err::protocol_violation, f.type, "NEW_CONNECTION_ID changes a sequence number", now);
                    }
                    if (c.cid == f.cid) return fail(err::protocol_violation, f.type, "NEW_CONNECTION_ID repeats an id", now);
                }
                if (f.value < peer_retired_below_) {  // demanded retired already: retired at once, never active
                    queue_retire(f.value);
                    return;
                }
                if (f.value2 > peer_retired_below_) {
                    peer_retired_below_ = f.value2;
                    for (std::size_t i = 0; i < peer_cids_.size();) {
                        if (peer_cids_[i].seq < peer_retired_below_) {
                            queue_retire(peer_cids_[i].seq);
                            peer_cids_.erase(peer_cids_.begin() + static_cast<std::ptrdiff_t>(i));
                        } else {
                            ++i;
                        }
                    }
                }
                if (peer_cids_.size() >= kMaxActiveCids) return fail(err::connection_id_limit, f.type, "too many connection ids", now);
                PeerCid c;
                c.seq = f.value;
                c.cid = f.cid;
                c.has_token = true;
                std::memcpy(c.token, f.token, 16);
                peer_cids_.push_back(c);
                if (peer_cid_seq_ < peer_retired_below_) {  // the one we address was retired: the lowest remaining
                    const PeerCid* best = nullptr;
                    for (const PeerCid& pc : peer_cids_)
                        if (!best || pc.seq < best->seq) best = &pc;
                    peer_cid_ = best->cid;
                    peer_cid_seq_ = best->seq;
                }
                return;
            }
            case frame::retire_connection_id: {
                // Our ids (19.16): a sequence never issued or the id this packet came to is
                // an error; a retired id leaves the table and a replacement is issued.
                if (f.value >= our_cid_seq_next_) return fail(err::protocol_violation, f.type, "retiring an id never issued", now);
                for (std::size_t i = 0; i < our_cids_.size(); ++i) {
                    if (our_cids_[i].seq != f.value) continue;
                    if (our_cids_[i].cid == current_dcid_) return fail(err::protocol_violation, f.type, "retiring the id the packet was sent to", now);
                    const Cid gone = our_cids_[i].cid;
                    our_cids_.erase(our_cids_.begin() + static_cast<std::ptrdiff_t>(i));
                    unregister(gone);
                    QUIC_TRACE("quic: id retired seq=%llu, %zu active\n", static_cast<unsigned long long>(f.value), our_cids_.size());
                    issue_cids();
                    return;
                }
                return;  // retired already: a retransmission
            }
            case frame::path_challenge:
                if (path_responses_ < 4) {
                    std::memcpy(path_response_[path_responses_++], f.token, 8);
                }
                return;
            case frame::connection_close:
            case frame::connection_close_app:
                QUIC_TRACE("quic: peer close code=%llu %.*s\n", static_cast<unsigned long long>(f.value), static_cast<int>(f.reason.size()), f.reason.data());
                state_ = State::draining;
                closing_end_ = now + closing_time();
                app_.on_closed(true, f.value);
                return;
            default:
                if (f.type >= frame::stream && f.type <= frame::stream_max) return on_stream_frame(f, now);
                return fail(err::frame_encoding, f.type, "unknown frame", now);
        }
    }

    // A client-initiated stream by id: existing, new (opened through the application, its
    // limits set), or nullptr when it is closed already or the frame is an error.
    QuicStream* incoming_stream(std::uint64_t id, TimePoint now) {
        if (!stream_is_client(id)) {
            fail(err::stream_state, 0, "frame for a server-initiated stream", now);
            return nullptr;
        }
        const bool bidi = stream_is_bidi(id);
        const std::uint64_t index = id >> 2;
        if (index >= (bidi ? advertised_bidi_ : advertised_uni_)) {
            fail(err::stream_limit, 0, "stream beyond MAX_STREAMS", now);
            return nullptr;
        }
        if (QuicStream* s = app_.find_stream(id)) return s;
        // Streams open in id order on the client's side but not in arrival order here: a
        // lower id after a higher one is a new stream unless the bitmap of the indices
        // below the highest opened says it was closed. The window is 1,024 indices: a
        // request lost on the path and retransmitted arrives after the client, which keeps
        // going on its other streams, opened a few hundred more (the interop runner's
        // multiplexing case, where a 64-index window refused 24 of 2,000 requests). Below
        // the window a late frame is refused.
        std::uint64_t& opened = bidi ? opened_bidi_ : opened_uni_;
        std::bitset<kClosedWindow>& closed = bidi ? closed_map_bidi_ : closed_map_uni_;
        if (index < opened) {
            const std::uint64_t k = opened - 1 - index;
            if (k >= kClosedWindow || closed.test(static_cast<std::size_t>(k))) return nullptr;
        }
        QuicStream* s = app_.on_new_stream(id);
        if (!s) {
            fail(err::internal, 0, "no stream", now);
            return nullptr;
        }
        if (index + 1 > opened) {
            const std::uint64_t shift = index + 1 - opened;
            if (shift >= kClosedWindow) closed.reset();
            else closed <<= static_cast<std::size_t>(shift);
            opened = index + 1;
        }
        s->id = id;
        s->open = true;
        s->window = bidi ? limits_.stream_window : limits_.uni_stream_window;
        s->max_recv = s->advertised = s->window;
        s->max_send = bidi ? peer_tp_.initial_max_stream_data_bidi_local : 0;
        return s;
    }

    void on_stream_frame(const Frame& f, TimePoint now) {
        QuicStream* s = incoming_stream(f.stream_id, now);
        if (!s) return;
        const std::uint64_t end = f.offset + f.length;
        if (end > s->advertised) return fail(err::flow_control, f.type, "stream data beyond the window", now);
        if (s->fin_seen) {
            if (end > s->final_size || (f.fin && end != s->final_size)) return fail(err::final_size, f.type, "data beyond the final size", now);
        } else if (f.fin) {
            if (end < s->highest) return fail(err::final_size, f.type, "final size below data received", now);
            s->fin_seen = true;
            s->final_size = end;
        }
        if (end > s->highest) {
            data_received_ += end - s->highest;
            if (data_received_ > advertised_data_) return fail(err::flow_control, f.type, "connection data beyond the window", now);
            s->highest = end;
        }
        if (s->reset_received) return;
        if (s->read_stopped) {  // discarded, its credit given back (stream_stop_reading); the final size ends the wait
            discard_received(*s);
            if (s->fin_seen && !s->fin_delivered) app_.on_stream_readable(*s);
            return;
        }
        if (f.length) {
            std::uint64_t from = f.offset;
            const unsigned char* src = f.data;
            std::size_t len = static_cast<std::size_t>(f.length);
            const std::uint64_t consumed = s->consumed();
            if (end > consumed) {
                if (from < consumed) {  // partly consumed already: the rest
                    src += consumed - from;
                    len -= static_cast<std::size_t>(consumed - from);
                    from = consumed;
                }
                s->compact();
                const std::size_t rel = static_cast<std::size_t>(from - s->roff);
                if (s->rbuf.size() < rel + len) s->rbuf.resize(rel + len);
                std::memcpy(s->rbuf.data() + rel, src, len);
                s->rranges.add(from, from + len);
            }
        }
        if (s->available() > 0 || (s->at_end() && !s->fin_delivered)) app_.on_stream_readable(*s);
    }

    void on_crypto(Space space, std::uint64_t offset, const unsigned char* data, std::size_t len, TimePoint now) {
        CryptoIn& ci = crypto_in_[static_cast<unsigned>(space)];
        const std::uint64_t end = offset + len;
        if (end <= ci.delivered) return;  // a retransmission of what we have
        const Level level = space == Space::initial ? TlsSession::initial : space == Space::handshake ? TlsSession::handshake : TlsSession::application;
        // A packet of a level TLS has left may repeat that flow's data (a retransmission that crossed
        // our flight), never extend it past what was received (RFC 9001 4.1.3: MUST, PROTOCOL_VIOLATION).
        // Until 0.1.0-alpha.152 such data was buffered up to the level's budget and never read.
        if (level < tls_.read_level() && end > (ci.ranges.empty() ? ci.delivered : std::max(ci.delivered, ci.ranges.max() + 1)))
            return fail(err::protocol_violation, frame::crypto, "CRYPTO data past the end of a level TLS has left", now);
        if (end > ci.delivered + limits_.crypto_buffer) return fail(err::crypto_buffer_exceeded, frame::crypto, "CRYPTO data too far ahead", now);
        if (offset < ci.delivered) {
            data += ci.delivered - offset;
            len -= static_cast<std::size_t>(ci.delivered - offset);
            offset = ci.delivered;
        }
        // In order or not, a level's bytes wait in TLS's buffer until TLS reads them, and TLS reads a
        // level only while it receives at that level: after the handshake (the TLS state is freed
        // then) nothing is read any more. The level's budget bounds what waits (RFC 9000 7.5:
        // CRYPTO_BUFFER_EXCEEDED). Until 0.1.0-alpha.152 only data out of order was bounded, and in
        // order the client set the server's memory (the memory-safety review of 2026-11-19, M7);
        // data past a ClientHello once the server had moved on waited here too, and is refused
        // above now.
        auto over_budget = [&](std::size_t n) {
            if (tls_.room(level, n)) return false;
            fail(err::crypto_buffer_exceeded, frame::crypto, "CRYPTO data beyond the level's budget", now);
            return true;
        };
        if (offset == ci.delivered && ci.ranges.empty()) {
            if (over_budget(len)) return;
            tls_.received(level, data, len);
            ci.delivered = end;
        } else {
            const std::size_t rel = static_cast<std::size_t>(offset - ci.delivered);
            if (ci.buf.size() < rel + len) ci.buf.resize(rel + len);
            std::memcpy(ci.buf.data() + rel, data, len);
            ci.ranges.add(offset, end);
            const std::uint64_t avail = ci.ranges.contiguous_from(ci.delivered);
            if (avail > ci.delivered) {
                const std::size_t n = static_cast<std::size_t>(avail - ci.delivered);
                if (over_budget(n)) return;
                tls_.received(level, reinterpret_cast<const unsigned char*>(ci.buf.data()), n);
                ci.buf.erase(0, n);
                ci.ranges.remove_below(avail);
                ci.delivered = avail;
            }
        }
        advance_tls(now);
    }

    void advance_tls(TimePoint now) {
        const int r = tls_.advance();
        bool left_unread = false;
        for (const TlsSession::Secret& s : tls_.secrets()) {
            const unsigned si = s.level == TlsSession::handshake ? 1 : s.level == TlsSession::application ? 2 : kSpaces;
            if (si == kSpaces) continue;  // early data: not accepted
            Keys& k = s.write ? tx_[si] : rx_[si];
            if (!k.install(s.suite, s.bytes, s.len, s.write)) return fail(err::internal, 0, "key derivation failed", now);
            QUIC_TRACE("quic: keys level=%u write=%d\n", si, s.write ? 1 : 0);
            // TLS now receives at this level: nothing of the one before may be left that TLS did not
            // consume (RFC 9001 4.1.3: MUST, PROTOCOL_VIOLATION). Here that is data waiting out of
            // order for a gap nothing filled. Bytes in order behind the message that changed the keys
            // never get this far: OpenSSL refuses them itself, unexpected_message, before it gives
            // the keys (a TLS alert, 4.8; tests/h3-attacks.py row crypto-level-change holds both).
            if (!s.write && !crypto_in_[si - 1].ranges.empty()) left_unread = true;
        }
        tls_.secrets().clear();
        // After the keys, so that the close can go at every level the client may read (send_close).
        if (left_unread) return fail(err::protocol_violation, frame::crypto, "CRYPTO data left unread at the level TLS has left", now);
        if (tls_.have_peer_params() && !peer_params_ok_) {
            if (!decode_transport_params(reinterpret_cast<const unsigned char*>(tls_.peer_params().data()), tls_.peer_params().size(), peer_tp_))
                return fail(err::transport_parameter, 0, "invalid transport parameters", now);
            if (!peer_tp_.has_initial_scid || peer_tp_.initial_scid != peer_cid_)
                return fail(err::transport_parameter, 0, "initial_source_connection_id does not match", now);
            peer_params_ok_ = true;
            peer_max_data_ = peer_tp_.initial_max_data;
            peer_max_streams_bidi_ = peer_tp_.initial_max_streams_bidi;
            peer_max_streams_uni_ = peer_tp_.initial_max_streams_uni;
            rec_.max_ack_delay = std::chrono::milliseconds(peer_tp_.max_ack_delay);
            rec_.ack_delay_exponent = static_cast<unsigned>(peer_tp_.ack_delay_exponent);
            if (peer_tp_.max_idle_timeout) idle_ = std::min(idle_, Duration(std::chrono::milliseconds(peer_tp_.max_idle_timeout)));
            max_datagram_ = static_cast<std::size_t>(std::min<std::uint64_t>(limits_.max_datagram, peer_tp_.max_udp_payload_size));
            rec_.max_datagram = max_datagram_;
        }
        if (r < 0 || tls_.has_alert()) return fail(err::crypto_base + tls_.alert(), 0, "TLS alert", now);
        if (r == 1 && state_ == State::handshaking) on_handshake_complete(now);
    }

    void on_handshake_complete(TimePoint now) {
        (void)now;
        QUIC_TRACE("quic: handshake complete alpn=%.*s\n", static_cast<int>(tls_.alpn().size()), tls_.alpn().data());
        state_ = State::established;
        leave_handshake();
        rec_.handshake_confirmed = true;
        handshake_done_due_ = true;
        mtu_cap_ = static_cast<std::size_t>(std::min<std::uint64_t>(peer_tp_.max_udp_payload_size, 65527));
        start_mtu_search();
        if (rx_[1].valid()) {  // RFC 9001 4.9.2: Handshake keys go once the handshake is confirmed
            rec_.discard_space(Space::handshake);
            rx_[1].clear();
            tx_[1].clear();
        }
        // The id the client addressed during the handshake is done with: only our ids
        // route here now, and the peer gets as many as it holds (6.4).
        unregister(initial_dcid_);
        issue_cids();
        app_.on_handshake_done();
    }

    // ---- connection ids (design 6.4) ----

    static constexpr std::size_t kMaxActiveCids = 4;   // ours to the peer and the peer's to us
    static constexpr std::uint64_t kMaxCidsIssued = 64;  // per connection, replacements included

    void issue_cids() {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(peer_tp_.active_connection_id_limit, kMaxActiveCids));
        while (our_cids_.size() < want && our_cid_seq_next_ < kMaxCidsIssued) {
            OurCid c;
            c.seq = our_cid_seq_next_;
            c.cid.len = kOurCidLen;
            c.cid.bytes[0] = ep_.worker;
            random_bytes(c.cid.bytes + 1, kOurCidLen - 1);
            if (registered_.empty() || !ep_.map(registered_.front(), c.cid)) return;
            ++our_cid_seq_next_;
            our_cids_.push_back(c);
            registered_.push_back(c.cid);
            new_cid_due_.push_back(c.seq);
            QUIC_TRACE("quic: id issued seq=%llu\n", static_cast<unsigned long long>(c.seq));
        }
    }
    void unregister(const Cid& cid) {
        for (std::size_t i = 0; i < registered_.size(); ++i) {
            if (!(registered_[i] == cid)) continue;
            registered_.erase(registered_.begin() + static_cast<std::ptrdiff_t>(i));
            ep_.unmap(cid, &app_);
            return;
        }
    }
    void queue_retire(std::uint64_t seq) {
        for (std::uint64_t q : retire_due_)
            if (q == seq) return;
        retire_due_.push_back(seq);
    }

    // ---- key update (RFC 9001 6) ----

    bool derive_next_rx() { return rx_next_.install_next(rx_[2], false); }
    bool next_tx(TimePoint now) {
        Keys fresh;
        if (!fresh.install_next(tx_[2], true)) return false;
        tx_[2] = std::move(fresh);
        key_phase_ = !key_phase_;
        tx_phase_first_pn_ = rec_.spaces[2].next_pn;
        last_key_update_ = now;
        return true;
    }
    // Our own update, at the key's confidentiality limit: once the peer acknowledged a
    // packet of the current phase and three PTOs passed since the last one (6.5).
    void maybe_update_keys(TimePoint now) {
        const PnSpace& ps = rec_.spaces[2];
        if (tx_[2].sealed + 4096 < confidentiality_limit(tx_[2].suite()) || update_ack_pending_) return;
        if (!ps.any_acked || ps.largest_acked < tx_phase_first_pn_) {
            if (tx_[2].sealed >= confidentiality_limit(tx_[2].suite())) fail(err::aead_limit_reached, 0, "AEAD confidentiality limit reached", now);
            return;
        }
        if (now < last_key_update_ + rec_.pto_duration(Space::application) * 3) return;
        if (!next_tx(now)) return;
        derive_next_rx();
        QUIC_TRACE("quic: key update initiated: phase %d\n", key_phase_ ? 1 : 0);
    }

    // ---- the peer's address (RFC 9000 9) ----

    // The new address is asked for three probe timeouts, the current one or a new path's, whichever is longer
    // (8.2.4). Without an answer the connection goes back to the last validated address (9.3.2), which one still
    // being asked is not. Before 0.1.0-alpha.176 only the question's loss, three times, ended it: at the limit for
    // an unvalidated address nothing more is sent, so nothing is lost, and a packet forged from an address where
    // nobody answers kept a silent client's answers away for good (tests/h3-moved-client.py).
    //
    // A packet from the last validated address itself ends the question: the move was not the client's, and that
    // address is not asked again (9.3).
    void migrate(const sockaddr_storage& from, socklen_t fromlen, std::size_t received, TimePoint now) {
        if (path_validating_ && fromlen == validated_peer_len_ && std::memcmp(&from, &validated_peer_, fromlen) == 0) return revert_path();
        QUIC_TRACE("quic: peer address changed: validating the new path\n");
        const bool port_only = same_address(peer_, from);
        if (!path_validating_) {
            validated_peer_ = peer_;
            validated_peer_len_ = peer_len_;
        }
        path_end_ = now + 3 * std::max(rec_.pto(Space::application), 3 * kInitialRtt);
        peer_ = from;
        peer_len_ = fromlen;
        address_validated_ = false;  // three times the bytes received on the new path until it answers
        bytes_received_ = received;
        bytes_sent_ = 0;
        max_datagram_ = kMinInitialDatagram;  // the new path's size is unknown: probed again
        rec_.max_datagram = max_datagram_;
        start_mtu_search();
        ++path_gen_;
        if (!port_only) {  // a port change alone is a NAT rebinding: the estimates stay (9.4)
            rec_.reset_rtt();
            rec_.reset_cwnd();
        }
        random_bytes(path_challenge_, 8);
        path_challenge_due_ = true;
        path_validating_ = true;
        left_path_due_ = true;
    }
    void revert_path() {
        QUIC_TRACE("quic: back to the last validated address\n");
        peer_ = validated_peer_;
        peer_len_ = validated_peer_len_;
        address_validated_ = true;
        path_validating_ = false;
        path_challenge_due_ = false;
        left_path_due_ = false;
        rec_.pto_count = 0;  // what went to the other address is sent again now, not after its backoff
    }
    // The last validated address is asked too (9.3.3): a client that is still there answers, and its packet brings the
    // connection back at once, where a copied packet had led it away. One that has moved answers from its new address,
    // or with nothing that counts as a move. Nothing waits for the answer, so its data is not kept, and the packet is
    // none of loss recovery's, which is the new path's (9.4): an acknowledgement of it finds no record.
    [[gnu::cold]] void ask_left_path(SendBatch& batch) {
        left_path_due_ = false;
        unsigned char* buf = batch.reserve(kMinInitialDatagram);
        if (!buf) {  // the wake-up's batch is full: it goes out now, as in produce()
            ep_.flush();
            buf = batch.reserve(kMinInitialDatagram);
            if (!buf) return;
        }
        const std::size_t n = lone_packet(2, buf, kMinInitialDatagram, [](unsigned char* p, std::size_t room) {
            unsigned char data[8];
            random_bytes(data, 8);
            std::memset(p, 0, room);  // PADDING to 1,200 bytes (8.2.1)
            return put_path_challenge(p, room, data) ? room : 0;
        });
        batch.commit(n, validated_peer_, validated_peer_len_);
    }

    // ---- budgets (design 9.1) ----

    static constexpr unsigned kGlitchBudget = 100;
    void glitch(TimePoint now) {
        if (++glitches_ >= kGlitchBudget) fail(err::protocol_violation, 0, "too many protocol glitches", now);
    }
    // RESET_STREAM and STOP_SENDING per second, the stream limit's worth: beyond is the
    // application's excessive-load close (Rapid Reset over QUIC).
    bool count_reset(TimePoint now) {
        const auto sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
        if (sec != reset_second_) {
            reset_second_ = sec;
            resets_in_second_ = 0;
        }
        if (++resets_in_second_ > limits_.max_streams_bidi) {
            close(true, App::kExcessiveLoad, "too many stream resets", now);
            return false;
        }
        return true;
    }
    void leave_handshake() {
        if (!half_open_counted_) return;
        half_open_counted_ = false;
        if (ep_.half_open) --ep_.half_open;
    }

    // Path MTU discovery (RFC 8899 in its simplest form, design 6.7): a PING padded to the
    // target, alone in its datagram and outside the congestion window (its loss is the
    // path's answer, not congestion); acknowledged, the target is the datagram size and
    // the next probe doubles it, up to what the client announced (65,527 at most), so a
    // 1,500-byte path stops at 1,472 and loopback or a jumbo-frame network goes on.
    void start_mtu_search() {
        const std::size_t first = peer_.ss_family == AF_INET6 ? limits_.mtu_target_v6 : limits_.mtu_target_v4;
        mtu_target_ = std::min(first, mtu_cap_);
        mtu_probe_due_ = mtu_target_ > max_datagram_;
        mtu_probe_sent_ = false;
    }

    void discard_initial() {
        rec_.discard_space(Space::initial);
        rx_[0].clear();
        tx_[0].clear();
    }

    // ---- acknowledgements and losses ----

    void apply_acked() {
        for (const SentItem& it : rec_.acked) {
            switch (it.kind) {
                case ItemKind::stream: {
                    QuicStream* s = app_.find_stream(it.id);
                    if (!s || !s->open) break;
                    s->on_acked(it.offset, it.len);
                    if (it.fin) s->fin_acked = true;
                    if (s->trim_head) {  // a control stream: what is acknowledged in order is dropped
                        const std::uint64_t upto = s->acked.contiguous_from(s->head_base);
                        if (upto > s->head_base + 16384 && upto <= s->head_end()) {
                            s->head.erase(0, static_cast<std::size_t>(upto - s->head_base));
                            s->head_base = upto;
                            s->acked.remove_below(upto);
                        }
                        break;
                    }
                    if (!s->send_done && s->fin_acked && (s->total == 0 || s->acked.contains(0, s->total))) {
                        s->send_done = true;
                        drop_window(*s);
                        app_.on_stream_sent(*s);
                    }
                    break;
                }
                case ItemKind::reset_stream: {
                    QuicStream* s = app_.find_stream(it.id);
                    if (s && s->open && s->reset_sent && !s->send_done) {
                        s->send_done = true;
                        drop_window(*s);
                        app_.on_stream_sent(*s);
                    }
                    break;
                }
                case ItemKind::crypto: {
                    CryptoOut& co = crypto_out_[it.id];
                    co.acked.add(it.offset, it.offset + it.len);
                    break;
                }
                case ItemKind::handshake_done:
                    handshake_done_acked_ = true;
                    break;
                case ItemKind::mtu_probe:
                    if (it.id != path_gen_) break;  // a probe of the path before the address changed
                    if (mtu_target_ > max_datagram_) {
                        QUIC_TRACE("quic: path MTU probe acknowledged: datagrams of %zu bytes\n", mtu_target_);
                        max_datagram_ = mtu_target_;
                        rec_.max_datagram = mtu_target_;
                    }
                    if (mtu_target_ < mtu_cap_) {  // the next step of the search
                        mtu_target_ = std::min(mtu_cap_, mtu_target_ * 2);
                        mtu_probe_due_ = true;
                        mtu_probe_sent_ = false;
                    } else {
                        mtu_probe_due_ = false;
                    }
                    break;
                default: break;
            }
        }
        rec_.acked.clear();
        maybe_free_tls();
    }

    void apply_lost() {
        for (const SentItem& it : rec_.lost) {
            switch (it.kind) {
                case ItemKind::stream: {
                    QuicStream* s = app_.find_stream(it.id);
                    QUIC_TRACE("quic: lost stream=%llu off=%llu len=%u fin=%d found=%d\n", static_cast<unsigned long long>(it.id),
                               static_cast<unsigned long long>(it.offset), it.len, it.fin ? 1 : 0, s && s->open ? 1 : 0);
                    if (!s || !s->open || s->send_done || s->reset_sent) break;
                    if (it.len) s->resend(it.offset, it.len);
                    if (it.fin) s->fin_sent = false;
                    if (s->has_unsent()) enqueue(*s);
                    break;
                }
                case ItemKind::crypto:
                    if (tx_[it.id].valid()) crypto_out_[it.id].lost.add(it.offset, it.offset + it.len);
                    break;
                case ItemKind::handshake_done: handshake_done_due_ = true; break;
                case ItemKind::mtu_probe:
                    if (it.id == path_gen_) mtu_probe_due_ = false;  // the path does not carry the target: 1,200 stays
                    break;
                case ItemKind::max_data: max_data_due_ = true; break;
                case ItemKind::max_streams_bidi:
                case ItemKind::max_streams_uni: max_streams_due_ = max_streams_pending_ = true; break;
                case ItemKind::max_stream_data: {
                    QuicStream* s = app_.find_stream(it.id);
                    if (s && s->open && !s->fin_seen) grant(*s, s->max_recv);
                    break;
                }
                case ItemKind::reset_stream: {
                    QuicStream* s = app_.find_stream(it.id);
                    if (s && s->open && !s->send_done && !s->reset_due) { s->reset_due = true; control_.push_back(s); }
                    break;
                }
                case ItemKind::stop_sending: {
                    QuicStream* s = app_.find_stream(it.id);
                    if (s && s->open && !s->stop_due) { s->stop_due = true; control_.push_back(s); }
                    break;
                }
                case ItemKind::retire_cid: queue_retire(it.id); break;
                case ItemKind::new_cid: new_cid_due_.push_back(it.id); break;
                case ItemKind::path_challenge:
                    path_challenge_due_ = path_validating_;
                    break;
                default: break;
            }
        }
        rec_.lost.clear();
    }

    void maybe_free_tls() {
        if (!tls_.ssl() || !handshake_done_acked_) return;
        const CryptoOut& co = crypto_out_[2];
        const std::size_t out = tls_.out(TlsSession::application).size();
        if (out && !co.acked.contains(0, out)) return;
        tls_.free_ssl();
    }

    // ---- what to send ----

    bool at_amplification_limit() const noexcept { return !address_validated_ && bytes_sent_ >= 3 * bytes_received_; }

    // The idle timeout: the smaller of the two announced, but at least three probe timeouts (RFC 9000
    // 10.1, MUST), so that on a slow link more than one probe can be sent and lost before the end. The
    // probe timeout is taken without its backoff: with it, a peer that has gone would move the end on at
    // every probe. The handshake's own bound (on_timer) stays handshake_bound_ from the connection's creation:
    // the round trip is measured on acknowledgements the peer may delay as it likes.
    // It is the same with a request open or none, and nothing else ends an established connection for being
    // quiet: that every byte of an answer was acknowledged says nothing of whether the client's program has
    // read it, and a close makes the client drop what is left (RFC 9000 10.2). Keeping the connection for as
    // long as it is needed is the client's to do, within the time we announced, and never ours: no PING goes
    // out for its sake (RFC 9114 5.1). 0.1.0-alpha.170 closed one with no request open at idle_timeout, 15 s,
    // and curl, whose PING is due at half the 30 s announced, lost the rest of every slow download.
    Duration idle_timeout() const noexcept { return std::max(idle_, 3 * rec_.pto(Space::application)); }

    // How long a closed connection answers late packets with its close, or drains (RFC 9000 10.2: three
    // probe timeouts), without the backoff too, which keeps one whose peer has gone for much longer.
    Duration closing_time() const noexcept { return 3 * rec_.pto(Space::application); }

    bool ack_due(Space space, TimePoint now) const noexcept {
        const AckState& a = rec_.spaces[static_cast<unsigned>(space)].acks;
        if (a.eliciting_unacked == 0) return false;
        if (a.ack_now) return true;
        return a.delay_deadline != TimePoint{} && a.delay_deadline <= now;
    }

    // The TLS session's level for a space (its own numbering has EARLY in between).
    static Level tls_level(unsigned space) noexcept { return space == 0 ? TlsSession::initial : space == 1 ? TlsSession::handshake : TlsSession::application; }

    bool wants_to_send(Space space, TimePoint now) const noexcept {
        const unsigned si = static_cast<unsigned>(space);
        if (ack_due(space, now) || rec_.probes[si] > 0) return true;
        if (!crypto_out_[si].lost.empty() || crypto_out_[si].sent < tls_.out(tls_level(si)).size()) return true;
        if (space != Space::application) return false;
        if (handshake_done_due_ || max_data_due_ || max_streams_due_ || path_responses_ > 0 || path_challenge_due_ || !control_.empty() ||
            !credit_.empty() || !retire_due_.empty() || !new_cid_due_.empty())
            return true;
        return ready_head_ != nullptr && rec_.cwnd_room() >= kMinInitialDatagram;
    }

    // ---- the packetiser ----

    // One packet of the space into buf: the header, the frames due, sealed and protected.
    // `pad_to` asks for PADDING so that the packet ends at that many bytes (an Initial
    // datagram's 1,200). Returns the bytes written, 0 when nothing was due.
    std::size_t build_packet(Space space, unsigned char* buf, std::size_t cap, TimePoint now, std::size_t pad_to) {
        const unsigned si = static_cast<unsigned>(space);
        PnSpace& ps = rec_.spaces[si];
        const std::uint64_t pn = ps.next_pn;
        const unsigned pn_len = pn_length(pn, ps.largest_acked, ps.any_acked);
        std::size_t pos = 0;
        std::size_t len_pos = 0;
        if (space == Space::application) {
            if (cap < 1 + peer_cid_.len + pn_len + kAeadTagLen + 1) return 0;
            buf[pos++] = static_cast<unsigned char>(0x40 | (key_phase_ ? 0x04 : 0) | (pn_len - 1));
            std::memcpy(buf + pos, peer_cid_.bytes, peer_cid_.len);
            pos += peer_cid_.len;
        } else {
            const Cid& scid = initial_scid_;
            const std::size_t need = 1 + 4 + 1 + peer_cid_.len + 1 + scid.len + (space == Space::initial ? 1 : 0) + 2 + pn_len + kAeadTagLen + 1;
            if (cap < need) return 0;
            buf[pos++] = static_cast<unsigned char>(0xc0 | ((space == Space::initial ? 0 : 2) << 4) | (pn_len - 1));
            buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 1;
            buf[pos++] = peer_cid_.len;
            std::memcpy(buf + pos, peer_cid_.bytes, peer_cid_.len);
            pos += peer_cid_.len;
            buf[pos++] = scid.len;
            std::memcpy(buf + pos, scid.bytes, scid.len);
            pos += scid.len;
            if (space == Space::initial) buf[pos++] = 0;  // token length
            len_pos = pos;
            pos += 2;  // the Length, written last
        }
        const std::size_t pn_offset = pos;
        write_pn(buf + pos, pn, pn_len);
        pos += pn_len;
        unsigned char* payload = buf + pos;
        if (cap < pos + kAeadTagLen) return 0;
        const std::size_t room = cap - pos - kAeadTagLen;
        if (!ps.can_record(pn)) return 0;  // the peer acknowledges nothing: closed at its next packet (receive)
        SentPacket& rec = ps.record(pn);
        std::size_t w = 0;
        bool eliciting = false, in_flight = false, ack_written = false;

        // ACK: due, or pending and riding on a packet sent for other reasons (RFC 9000
        // 13.2.1 lets a receiver acknowledge sooner than the delay; the response to a
        // single request then carries the acknowledgement of the request, so the client
        // closes its stream at once and no ACK-only packet follows 25 ms later).
        if (ps.acks.eliciting_unacked > 0) {
            const AckState& a = ps.acks;
            const auto delay = std::chrono::duration_cast<std::chrono::microseconds>(now - a.largest_time).count();
            const std::size_t n = put_ack(payload + w, room - w, a.received, delay > 0 ? static_cast<std::uint64_t>(delay) >> 3 : 0);
            if (n) { w += n; ack_written = true; }
        }
        // CRYPTO
        if (!want_ping_) {
            CryptoOut& co = crypto_out_[si];
            const std::string& data = tls_.out(tls_level(si));
            for (int guard = 0; guard < 8; ++guard) {
                std::uint64_t b = 0, e = 0;
                if (!co.lost.empty()) {
                    b = co.lost.ranges().front().first;
                    e = co.lost.ranges().front().second;
                } else if (co.sent < data.size()) {
                    b = co.sent;
                    e = data.size();
                } else {
                    break;
                }
                const std::size_t hdr = 1 + varint_size(b) + varint_size(e - b);
                if (room - w <= hdr + 1) break;
                const std::size_t take = std::min<std::size_t>(static_cast<std::size_t>(e - b), room - w - hdr);
                const std::size_t h = put_crypto_header(payload + w, room - w, b, take);
                std::memcpy(payload + w + h, data.data() + b, take);
                w += h + take;
                rec.items.push_back({ItemKind::crypto, false, si, b, static_cast<std::uint32_t>(take)});
                eliciting = in_flight = true;
                if (!co.lost.empty()) co.lost.remove(b, b + take);
                else co.sent = b + take;
            }
        }
        if (space == Space::application && !want_ping_) {
            if (handshake_done_due_) {
                const std::size_t n = put_handshake_done(payload + w, room - w);
                if (n) { w += n; handshake_done_due_ = false; eliciting = in_flight = true; rec.items.push_back({ItemKind::handshake_done, false, 0, 0, 0}); }
            }
            if (max_data_due_) {
                const std::size_t n = put_max_data(payload + w, room - w, our_max_data_);
                if (n) { w += n; max_data_due_ = false; advertised_data_ = our_max_data_; eliciting = in_flight = true; rec.items.push_back({ItemKind::max_data, false, 0, 0, 0}); }
            }
            while (path_responses_ > 0) {
                const std::size_t n = put_path_response(payload + w, room - w, path_response_[path_responses_ - 1]);
                if (!n) break;
                w += n;
                --path_responses_;
                eliciting = in_flight = true;
                rec.items.push_back({ItemKind::path_response, false, 0, 0, 0});
            }
            while (!retire_due_.empty()) {
                const std::size_t n = put_retire_connection_id(payload + w, room - w, retire_due_.back());
                if (!n) break;
                w += n;
                rec.items.push_back({ItemKind::retire_cid, false, retire_due_.back(), 0, 0});
                retire_due_.pop_back();
                eliciting = in_flight = true;
            }
            while (!new_cid_due_.empty()) {
                const std::uint64_t seq = new_cid_due_.back();
                const OurCid* c = nullptr;
                for (const OurCid& oc : our_cids_)
                    if (oc.seq == seq) c = &oc;
                if (!c) {  // retired before it was ever sent
                    new_cid_due_.pop_back();
                    continue;
                }
                unsigned char token[16];
                reset_token(c->cid, token);
                const std::size_t n = put_new_connection_id(payload + w, room - w, seq, 0, c->cid, token);
                if (!n) break;
                w += n;
                new_cid_due_.pop_back();
                eliciting = in_flight = true;
                rec.items.push_back({ItemKind::new_cid, false, seq, 0, 0});
            }
            if (path_challenge_due_) {
                const std::size_t n = put_path_challenge(payload + w, room - w, path_challenge_);
                if (n) {
                    w += n;
                    path_challenge_due_ = false;
                    eliciting = in_flight = true;
                    rec.items.push_back({ItemKind::path_challenge, false, 0, 0, 0});
                }
            }
            while (!credit_.empty()) {
                QuicStream* s = credit_.back();
                if (!s->credit_due) { credit_.pop_back(); continue; }
                const std::size_t n = put_max_stream_data(payload + w, room - w, s->id, s->max_recv);
                if (!n) break;
                w += n;
                s->credit_due = false;
                s->advertised = s->max_recv;
                credit_.pop_back();
                eliciting = in_flight = true;
                rec.items.push_back({ItemKind::max_stream_data, false, s->id, 0, 0});
            }
            while (!control_.empty()) {
                QuicStream* s = control_.back();
                bool fits = true;
                bool reset_now = false;
                if (s->reset_due) {
                    const std::size_t n = put_reset_stream(payload + w, room - w, s->id, s->reset_send_code, s->next);
                    if (!n) { fits = false; } else {
                        w += n;
                        s->reset_due = false;
                        s->reset_sent = true;
                        reset_now = true;
                        eliciting = in_flight = true;
                        rec.items.push_back({ItemKind::reset_stream, false, s->id, 0, 0});
                    }
                }
                if (fits && s->stop_due) {
                    const std::size_t n = put_stop_sending(payload + w, room - w, s->id, s->stop_send_code);
                    if (!n) { fits = false; } else {
                        w += n;
                        s->stop_due = false;
                        eliciting = in_flight = true;
                        rec.items.push_back({ItemKind::stop_sending, false, s->id, 0, 0});
                    }
                }
                if (!fits) break;
                control_.pop_back();
                if (reset_now) dequeue(*s);  // nothing of the stream is sent again but the frame, if it is lost
            }
            // STREAM data: lost ranges first, then new bytes, one frame per stream in turn.
            if (rec_.cwnd_room() >= kMinInitialDatagram || rec_.probes[si] > 0) {
                unsigned turns = 0;
                while (ready_head_ && turns++ < 64) {
                    QuicStream& s = *ready_head_;
                    std::uint64_t b = 0;
                    std::size_t take = 0;
                    bool fin = false, resend = false;
                    const std::size_t hdr_max = stream_header_size(s.id, s.total, 65535, true);
                    if (room - w <= hdr_max + 1) break;
                    const std::size_t avail = room - w - hdr_max;
                    if (!s.lost.empty()) {
                        b = s.lost.ranges().front().first;
                        take = static_cast<std::size_t>(std::min<std::uint64_t>(s.lost.ranges().front().second - b, avail));
                        resend = true;
                    } else if (s.next < s.total) {
                        const std::uint64_t conn_room = peer_max_data_ > data_sent_ ? peer_max_data_ - data_sent_ : 0;
                        const std::uint64_t stream_room = s.max_send > s.next ? s.max_send - s.next : 0;
                        const std::uint64_t allowed = std::min(std::min(conn_room, stream_room), s.total - s.next);
                        if (allowed == 0) {  // blocked by credit: out of the ready list until MAX_* arrives
                            if (!s.blocked_reported) {
                                s.blocked_reported = true;
                                if (stream_room == 0) w += put_stream_data_blocked(payload + w, room - w, s.id, s.max_send);
                                else w += put_data_blocked(payload + w, room - w, peer_max_data_);
                                eliciting = in_flight = true;
                            }
                            dequeue(s);
                            continue;
                        }
                        b = s.next;
                        take = static_cast<std::size_t>(std::min<std::uint64_t>(allowed, avail));
                    } else if (s.fin && !s.fin_sent) {
                        b = s.total;
                        take = 0;
                    } else {
                        dequeue(s);
                        continue;
                    }
                    // A file body's bytes go through a window: with none to take, the head goes alone
                    // and the stream waits for one.
                    if (take && s.file && s.chunk.empty() && b + take > s.head_end() && !take_window(s)) {
                        if (b >= s.head_end()) {
                            if (!s.window_wait) s.window_wait = ++window_seq_;
                            dequeue(s);
                            continue;
                        }
                        take = static_cast<std::size_t>(s.head_end() - b);
                    }
                    fin = s.fin && b + take == s.total;
                    const std::size_t h = put_stream_header(payload + w, room - w, s.id, b, take, fin, true);
                    if (!h) break;
                    if (take && !copy_stream_bytes(s, b, take, payload + w + h)) {
                        // The bytes cannot be had (a file read failed, or the file shrank): the stream is
                        // reset, and the application, told why, logs it. Until 0.1.0-alpha.161 nothing
                        // did, and the client's "reset by server" was all there was (2026-12-21).
                        app_.on_stream_source_failed(s, copy_failed_at_, copy_error_);
                        stream_reset(s, 0x102);  // H3_INTERNAL_ERROR
                        dequeue(s);
                        continue;
                    }
                    w += h + take;
                    rec.items.push_back({ItemKind::stream, fin, s.id, b, static_cast<std::uint32_t>(take)});
                    eliciting = in_flight = true;
                    if (resend) s.lost.remove(b, b + take);
                    else if (take) { s.next = b + take; data_sent_ += take; }
                    if (fin) s.fin_sent = true;
                    if (s.has_unsent()) rotate();
                    else dequeue(s);
                }
            }
        }
        if (space == Space::application && max_streams_pending_ && (max_streams_due_ || eliciting)) {
            const std::size_t n1 = put_max_streams(payload + w, room - w, true, our_max_streams_bidi_);
            const std::size_t n2 = n1 ? put_max_streams(payload + w + n1, room - w - n1, false, our_max_streams_uni_) : 0;
            if (n1 && n2) {
                w += n1 + n2;
                max_streams_pending_ = max_streams_due_ = false;
                advertised_bidi_ = our_max_streams_bidi_;
                advertised_uni_ = our_max_streams_uni_;
                eliciting = in_flight = true;
                rec.items.push_back({ItemKind::max_streams_bidi, false, 0, 0, 0});
            }
        }
        if (want_ping_ && space == Space::application) {  // the MTU probe: its acknowledgement raises the datagram size
            const std::size_t n = put_ping(payload + w, room - w);
            if (n) { w += n; eliciting = in_flight = true; rec.items.push_back({ItemKind::mtu_probe, false, path_gen_, 0, 0}); }
        }
        // A probe needs an ack-eliciting packet: PING when nothing else is.
        if (rec_.probes[si] > 0) {
            if (!eliciting) {
                const std::size_t n = put_ping(payload + w, room - w);
                if (n) { w += n; eliciting = in_flight = true; rec.items.push_back({ItemKind::ping, false, 0, 0, 0}); }
            }
            if (eliciting) --rec_.probes[si];
        }
        if (w == 0) {
            ps.forget(rec);
            return 0;
        }
        // Header protection samples 16 bytes starting 4 bytes into the packet number, so
        // the packet number and the protected payload together must be at least 4 bytes
        // longer than the sample (RFC 9001 5.4.2): a lone PING behind a 1-byte number is
        // padded, or the peer cannot unprotect it and never acknowledges the probe.
        if (pn_len + w + kAeadTagLen < 4 + kHpSampleLen) {
            const std::size_t need = 4 + kHpSampleLen - kAeadTagLen - pn_len - w;
            if (pos + w + need + kAeadTagLen <= cap) {
                std::memset(payload + w, 0, need);
                w += need;
                in_flight = true;
            }
        }
        // Padding to the datagram's minimum (RFC 9000 14.1): PADDING is all zeros.
        if (pad_to && pos + w + kAeadTagLen < pad_to && pad_to <= cap) {
            const std::size_t fill = pad_to - (pos + w + kAeadTagLen);
            std::memset(payload + w, 0, fill);
            w += fill;
            in_flight = true;
        }
        if (len_pos) write_varint_fixed(buf + len_pos, pn_len + w + kAeadTagLen, 2);
        if (!tx_[si].seal(pn, buf, pn_offset + pn_len, w)) {
            ps.forget(rec);
            return 0;
        }
        unsigned char mask[5];
        if (!tx_[si].mask(buf + pn_offset + 4, mask)) {
            ps.forget(rec);
            return 0;
        }
        protect_header(buf, pn_offset, pn_len, space != Space::application, mask);
        const std::size_t total = pn_offset + pn_len + w + kAeadTagLen;
        rec.bytes = static_cast<std::uint32_t>(total);
        rec.ack_eliciting = eliciting;
        rec.in_flight = in_flight && !want_ping_;  // an MTU probe is outside the congestion window (RFC 8899 4.6.4)
        ++ps.next_pn;
        rec_.on_packet_sent(space, rec, now);
        // The first ack-eliciting packet since one came restarts the idle timer too, so that an answer
        // sent late in the period has the whole of it to be acknowledged, or lost and sent again. Only
        // the first: a peer that has gone is let go however long its probes go on (RFC 9000 10.1).
        if (eliciting && !sent_since_receive_) {
            sent_since_receive_ = true;
            idle_from_ = now;
        }
        if (ack_written) {
            rec_.on_ack_sent(space);
            if (space == Space::application) update_ack_pending_ = false;  // acknowledged under the new keys: the update is complete
        }
        if (space == Space::application) maybe_update_keys(now);
        ++packets_out;
        QUIC_TRACE("quic: -> space=%u pn=%llu len=%zu eliciting=%d\n", si, static_cast<unsigned long long>(pn), total, eliciting ? 1 : 0);
        return total;
    }

    // The bytes [offset, offset + len) of a stream's send data into dst: the head, then the
    // memory body, the file (through its window) or a streamed body's blocks. False when they
    // cannot be had: copy_failed_at_ is then the stream offset that failed and copy_error_ why,
    // the file read's errno, 0 for a file that ended before its length (it shrank on disk), or -1
    // for bytes the stream no longer holds.
    bool copy_stream_bytes(QuicStream& s, std::uint64_t offset, std::size_t len, unsigned char* dst) noexcept {
        std::size_t done = 0;
        while (done < len) {
            const std::uint64_t at = offset + done;
            const std::size_t want = len - done;
            const auto fail = [&](int error) {
                copy_failed_at_ = at;
                copy_error_ = error;
                return false;
            };
            if (at < s.head_end()) {
                if (at < s.head_base) return fail(-1);  // trimmed away: acknowledged long ago
                const std::size_t rel = static_cast<std::size_t>(at - s.head_base);
                const std::size_t n = std::min<std::size_t>(want, s.head.size() - rel);
                std::memcpy(dst + done, s.head.data() + rel, n);
                done += n;
                continue;
            }
            if (!s.blocks.empty()) return s.blocks.copy(at, want, dst + done) || fail(-1);  // a streamed body, by stream offset
            const std::uint64_t body_at = at - s.head_end();
            if (!s.mem.empty()) {
                if (body_at >= s.mem.size()) return fail(-1);
                const std::size_t n = std::min<std::size_t>(want, s.mem.size() - static_cast<std::size_t>(body_at));
                std::memcpy(dst + done, s.mem.data() + body_at, n);
                done += n;
                continue;
            }
            if (!s.file || body_at >= s.file_len) return fail(-1);
            if (!(body_at >= s.chunk_off && body_at < s.chunk_off + s.chunk_len)) {  // read the next window
                if (s.chunk.empty()) return fail(-1);  // taken before the frame (take_window)
                const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(s.chunk.size(), s.file_len - body_at));
                const auto r = s.file->read_at(s.chunk.data(), n, s.file_offset + body_at);
                if (r <= 0) return fail(r < 0 ? errno : 0);
                s.chunk_off = body_at;
                s.chunk_len = static_cast<std::size_t>(r);
            }
            const std::size_t rel = static_cast<std::size_t>(body_at - s.chunk_off);
            const std::size_t n = std::min<std::size_t>(want, s.chunk_len - rel);
            std::memcpy(dst + done, s.chunk.data() + rel, n);
            done += n;
        }
        return true;
    }

    // ---- close ----

    void fail(std::uint64_t code, std::uint64_t frame_type, std::string_view reason, TimePoint now) {
        if (state_ == State::closing || state_ == State::draining || state_ == State::closed) return;
        QUIC_TRACE("quic: fail code=%llu %.*s\n", static_cast<unsigned long long>(code), static_cast<int>(reason.size()), reason.data());
        state_ = State::closing;
        leave_handshake();
        close_app_ = false;
        close_code_ = code;
        close_frame_type_ = frame_type;
        close_reason_.assign(reason.data(), reason.size());
        close_due_ = true;
        closing_end_ = now + closing_time();
        app_.on_closed(false, code);
    }

    // One datagram with the CONNECTION_CLOSE frame, in the packets the peer can open (RFC 9000 10.2.3).
    // Once the handshake is confirmed that is a 1-RTT packet and nothing else. Before, a server cannot
    // know which keys the client has: the frame goes in a packet of every level we hold send keys for,
    // Initial, Handshake and 1-RTT, coalesced in that order (12.2), so that at least one is the
    // client's to read. The Initial keys go when the client's first Handshake packet is processed
    // (RFC 9001 4.9.1), which is also when the client is known to hold Handshake keys. Until
    // 0.1.0-alpha.152 the frame went in one packet of the highest level, a 1-RTT packet as soon as the
    // server had written its own flight: a client whose handshake failed after that (a transport
    // parameter refused, say) was sent nothing it could open and waited for its own timeout.
    //
    // An application's close below 1-RTT travels as the transport form with APPLICATION_ERROR and no
    // reason phrase (10.2.3: MUST, the reason and the code are the application's state; before, the
    // reason went with it). No padding: a CONNECTION_CLOSE asks for no acknowledgement, and a server
    // expands only its ack-eliciting Initial datagrams (14.1). On a path not yet validated the
    // datagram counts toward the three times of 8.1 and holds only the packets that fit, the lowest
    // level first, the one any client reads.
    void send_close(SendBatch& batch, TimePoint now) {
        (void)now;
        std::size_t cap = max_datagram_;
        if (!address_validated_) {
            const std::uint64_t left = 3 * bytes_received_ > bytes_sent_ ? 3 * bytes_received_ - bytes_sent_ : 0;
            cap = static_cast<std::size_t>(std::min<std::uint64_t>(cap, left));
        }
        unsigned char* buf = batch.reserve(max_datagram_);
        if (!buf) {  // the wake-up's batch is full: it goes out now, as in produce()
            ep_.flush();
            buf = batch.reserve(max_datagram_);
            if (!buf) return;
        }
        std::size_t used = 0;
        for (unsigned si = rec_.handshake_confirmed ? 2 : 0; si < kSpaces; ++si) {
            if (!tx_[si].valid()) continue;
            used += close_packet(si, buf + used, cap - used);
        }
        if (used == 0) return;
        batch.commit(used, peer_, peer_len_);
        bytes_sent_ += used;
    }

    // One packet of space `si` holding the CONNECTION_CLOSE frame alone, written at `buf`: its
    // length, or 0 when `room` does not hold it.
    std::size_t close_packet(unsigned si, unsigned char* buf, std::size_t room) {
        const bool app = close_app_ && si == 2;
        const bool converted = close_app_ && si != 2;
        const std::uint64_t code = converted ? err::application_error : close_code_;
        const std::string_view reason = converted ? std::string_view{} : std::string_view(close_reason_);
        return lone_packet(si, buf, room, [&](unsigned char* p, std::size_t n) { return put_connection_close(p, n, app, code, close_frame_type_, reason); });
    }

    // One packet of space `si` with what `put(p, room)` writes, outside loss recovery (no record of it is kept): its
    // length, or 0 when `room` does not hold it.
    template <class Put>
    std::size_t lone_packet(unsigned si, unsigned char* buf, std::size_t room, Put put) {
        const unsigned pn_len = 4;
        // The header (a long one: flags, version, both ids with their lengths, the token's length in
        // an Initial, the two bytes of Length), the packet number, the tag.
        const std::size_t header = si == 2 ? 1 + std::size_t{peer_cid_.len}
                                           : 7 + std::size_t{peer_cid_.len} + std::size_t{initial_scid_.len} + (si == 0 ? 1 : 0) + 2;
        if (room < header + pn_len + kAeadTagLen) return 0;
        PnSpace& ps = rec_.spaces[si];
        std::size_t pos = 0, len_pos = 0;
        if (si == 2) {
            buf[pos++] = static_cast<unsigned char>(0x40 | (key_phase_ ? 0x04 : 0) | (pn_len - 1));
            std::memcpy(buf + pos, peer_cid_.bytes, peer_cid_.len);
            pos += peer_cid_.len;
        } else {
            const Cid& scid = initial_scid_;
            buf[pos++] = static_cast<unsigned char>(0xc0 | ((si == 0 ? 0 : 2) << 4) | (pn_len - 1));
            buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 1;
            buf[pos++] = peer_cid_.len;
            std::memcpy(buf + pos, peer_cid_.bytes, peer_cid_.len);
            pos += peer_cid_.len;
            buf[pos++] = scid.len;
            std::memcpy(buf + pos, scid.bytes, scid.len);
            pos += scid.len;
            if (si == 0) buf[pos++] = 0;
            len_pos = pos;
            pos += 2;
        }
        const std::size_t pn_offset = pos;
        const std::uint64_t pn = ps.next_pn;
        write_pn(buf + pos, pn, pn_len);
        pos += pn_len;
        const std::size_t w = put(buf + pos, room - pos - kAeadTagLen);
        if (!w) return 0;
        if (len_pos) write_varint_fixed(buf + len_pos, pn_len + w + kAeadTagLen, 2);
        if (!tx_[si].seal(pn, buf, pn_offset + pn_len, w)) return 0;
        unsigned char mask[5];
        if (!tx_[si].mask(buf + pn_offset + 4, mask)) return 0;
        protect_header(buf, pn_offset, pn_len, si != 2, mask);
        ++ps.next_pn;
        return pn_offset + pn_len + w + kAeadTagLen;
    }

    void finish() {
        state_ = State::closed;
    }

    // ---- the ready list (round robin) ----

    // A reset stream never comes back (RFC 9000 4.5: no data at or beyond the final size): before
    // 0.1.0-alpha.142 a MAX_STREAM_DATA after the reset sent its next bytes, FINAL_SIZE_ERROR at the client.
    void enqueue(QuicStream& s) noexcept {
        if (s.ready || !s.open || s.reset_due || s.reset_sent) return;
        s.ready = true;
        s.next_ready = nullptr;
        if (ready_tail_) ready_tail_->next_ready = &s;
        else ready_head_ = &s;
        ready_tail_ = &s;
    }
    void dequeue(QuicStream& s) noexcept {
        if (!s.ready) return;
        QuicStream* prev = nullptr;
        for (QuicStream* p = ready_head_; p; prev = p, p = p->next_ready) {
            if (p != &s) continue;
            if (prev) prev->next_ready = p->next_ready;
            else ready_head_ = p->next_ready;
            if (ready_tail_ == p) ready_tail_ = prev;
            break;
        }
        s.ready = false;
        s.next_ready = nullptr;
    }
    // A window for a file body while the connection holds fewer than kFileWindows. The streams are
    // counted when one is taken, once per file, never per packet.
    bool take_window(QuicStream& s) {
        std::size_t held = 0;
        app_.for_each_stream([&held](QuicStream& o) { held += !o.chunk.empty(); });
        if (held >= kFileWindows) return false;
        s.chunk.resize(static_cast<std::size_t>(std::min<std::uint64_t>(kFileWindow, s.file_len)));
        s.chunk_off = s.chunk_len = 0;
        s.window_wait = 0;
        return true;
    }
    // The stream is done with its window (every byte acknowledged, reset, or closed): it goes to the
    // first stream waiting for one, which joins the ready list, or is freed.
    void drop_window(QuicStream& s) noexcept {
        s.window_wait = 0;
        if (s.chunk.empty()) return;
        s.chunk_off = s.chunk_len = 0;
        QuicStream* first = nullptr;
        app_.for_each_stream([&first](QuicStream& o) {
            if (o.window_wait && o.open && (!first || o.window_wait < first->window_wait)) first = &o;
        });
        if (first) {
            first->chunk.swap(s.chunk);
            first->chunk.resize(static_cast<std::size_t>(std::min<std::uint64_t>(kFileWindow, first->file_len)));
            first->window_wait = 0;
            enqueue(*first);
        }
        std::vector<char>().swap(s.chunk);
    }
    void rotate() noexcept {  // the head to the tail
        QuicStream* h = ready_head_;
        if (!h || h == ready_tail_) return;
        ready_head_ = h->next_ready;
        h->next_ready = nullptr;
        ready_tail_->next_ready = h;
        ready_tail_ = h;
    }
    void wake_blocked() noexcept {
        // Streams left the list when credit ran out: the application's streams are asked
        // again through their blocked flag at the next MAX_STREAM_DATA; connection credit
        // wakes every stream with unsent data.
        app_.for_each_stream([this](QuicStream& s) {
            if (s.open && s.has_unsent() && !s.ready && !s.reset_sent) {
                s.blocked_reported = false;
                enqueue(s);
            }
        });
    }
    void grant(QuicStream& s, std::uint64_t max_recv) noexcept {
        s.max_recv = max_recv;
        if (!s.credit_due) {
            s.credit_due = true;
            credit_.push_back(&s);
        }
    }
    // A stream the application reads no more: everything received so far leaves its buffer as read,
    // gaps included (the connection counted them, RFC 9000 4.1), and its credit comes back.
    void discard_received(QuicStream& s) noexcept {
        const std::uint64_t n = s.highest - s.consumed();
        s.rbuf.clear();
        s.rpos = 0;
        s.roff = s.highest;
        s.rranges.clear();
        if (n) connection_consumed(n);
    }
    // n more bytes of the connection's are done with: MAX_DATA moves once a quarter of the window
    // has come back (RFC 9000 4.2).
    void connection_consumed(std::uint64_t n) noexcept {
        data_consumed_ += n;
        if (data_consumed_ + limits_.max_data - our_max_data_ >= limits_.max_data / 4) {
            our_max_data_ = data_consumed_ + limits_.max_data;
            max_data_due_ = true;
        }
    }

    struct CryptoIn {
        std::string buf;
        RangeSet ranges;
        std::uint64_t delivered = 0;
    };
    struct CryptoOut {
        std::uint64_t sent = 0;
        RangeSet lost;
        RangeSet acked;
    };
    struct PeerCid {
        std::uint64_t seq = 0;
        Cid cid;
        bool has_token = false;  // the handshake's id has none
        unsigned char token[16] = {};
    };
    struct OurCid {
        std::uint64_t seq = 0;
        Cid cid;
    };

    App& app_;
    EndpointBase& ep_;
    Limits limits_;
    sockaddr_storage peer_;
    socklen_t peer_len_;
    bool ok_ = false;
    State state_ = State::handshaking;
    TimePoint created_, last_receive_;
    TimePoint idle_from_;                            // the idle timer's start: the last packet that came, or
    bool sent_since_receive_ = false;                // the first ack-eliciting one sent since
    bool ended_idle_ = false;                        // closed by the idle timeout
    Duration silent_for_{};                          // then: since the last packet that came
    TimePoint app_check_ = TimePoint::max();         // check_after(): when app_.on_check runs
    Duration app_check_wait_{};                      // asked for, its time set at the next reschedule
    Duration idle_{}, handshake_bound_{};            // the idle timeout in force; the longest a handshake may take
    Duration our_max_ack_delay_{};
    Cid odcid_, peer_cid_;
    Cid initial_scid_;  // ours during the handshake (sequence 0), the source id of our long headers
    Cid initial_dcid_;  // the id the client addressed in its Initials (after a Retry: our Retry's)
    Cid current_dcid_;  // the id the packet being processed came to
    bool half_open_counted_ = false;
    std::uint64_t peer_cid_seq_ = 0;
    std::vector<OurCid> our_cids_;  // active, sequence 0 first
    std::vector<Cid> registered_;   // what the endpoint's table maps here
    std::uint64_t our_cid_seq_next_ = 1;
    std::vector<std::uint64_t> new_cid_due_;  // NEW_CONNECTION_ID frames to send, by sequence
    std::vector<PeerCid> peer_cids_;          // the peer's active ids, the handshake's included
    std::uint64_t peer_retired_below_ = 0;    // the peer's Retire Prior To
    std::vector<std::uint64_t> retire_due_;
    TlsSession tls_;
    Keys rx_[kSpaces], tx_[kSpaces];
    bool key_phase_ = false;  // of the packets we send
    // Key update (RFC 9001 6): the phase of the packets we read, the keys of the previous
    // phase for reordered packets until prev_keys_end_, the next phase derived on demand.
    Keys rx_prev_, rx_next_;
    bool rx_phase_ = false;
    bool update_ack_pending_ = false;  // the peer's update is not acknowledged under the new keys yet
    std::uint64_t phase_first_pn_ = 0, tx_phase_first_pn_ = 0;
    TimePoint prev_keys_end_{}, last_key_update_{};
    // The peer's address while a new one is asked: the last validated one, the question, and when it is given up.
    sockaddr_storage validated_peer_{};
    socklen_t validated_peer_len_ = 0;
    TimePoint path_end_{};
    unsigned char path_challenge_[8] = {};
    bool path_challenge_due_ = false, path_validating_ = false, left_path_due_ = false;
    bool from_peer_path_ = true;  // the packet being processed came from the peer's address
    bool non_probing_ = false;    // it carried a frame other than the probing ones
    // Budgets.
    unsigned glitches_ = 0;
    long long reset_second_ = -1;
    std::uint64_t resets_in_second_ = 0;
    Recovery rec_;
    CryptoIn crypto_in_[kSpaces];
    CryptoOut crypto_out_[kSpaces];
    TransportParams peer_tp_;
    bool peer_params_ok_ = false;
    bool address_validated_ = false;
    std::uint64_t bytes_received_ = 0, bytes_sent_ = 0;
    std::size_t max_datagram_ = 1200;
    // Path MTU discovery (RFC 8899 in its simplest form, design 6.7): one probe after the
    // handshake, a PING padded to the target; acknowledged, the target is the datagram size.
    std::size_t mtu_target_ = 0;  // the size being probed
    std::size_t mtu_cap_ = 0;     // what the client announced (max_udp_payload_size), at most 65,527
    bool mtu_probe_due_ = false, mtu_probe_sent_ = false, want_ping_ = false;
    std::uint64_t path_gen_ = 0;  // counts the peer's address changes: a probe belongs to one path
    // Flow control (RFC 9000 4).
    std::uint64_t our_max_data_ = 0, data_received_ = 0, data_consumed_ = 0;
    std::uint64_t advertised_data_ = 0;  // the largest MAX_DATA sent: what arrives is held to it, not to one still due (RFC 9000 19.9)
    std::uint64_t peer_max_data_ = 0, data_sent_ = 0;
    std::uint64_t our_max_streams_bidi_ = 0, our_max_streams_uni_ = 0;
    std::uint64_t opened_bidi_ = 0, opened_uni_ = 0, closed_bidi_ = 0, closed_uni_ = 0;
    static constexpr std::size_t kClosedWindow = 1024;
    std::bitset<kClosedWindow> closed_map_bidi_, closed_map_uni_;  // closed indices below the highest opened, bit k = k below
    std::uint64_t peer_max_streams_bidi_ = 0, peer_max_streams_uni_ = 0;
    std::uint64_t next_uni_index_ = 0;
    // Frames due.
    bool handshake_done_due_ = false, handshake_done_acked_ = false;
    bool max_data_due_ = false, max_streams_due_ = false, max_streams_pending_ = false;
    std::uint64_t advertised_bidi_ = 0, advertised_uni_ = 0;  // the MAX_STREAMS the peer knows
    unsigned char path_response_[4][8] = {};
    unsigned path_responses_ = 0;
    std::vector<QuicStream*> control_;  // RESET_STREAM / STOP_SENDING due
    std::vector<QuicStream*> credit_;   // MAX_STREAM_DATA due
    QuicStream* ready_head_ = nullptr;
    QuicStream* ready_tail_ = nullptr;
    // File windows (design-http3 6.10): a file body (above cache.max_file_size) is read through a
    // window of its own, at most 64 KB, and the connection holds at most 16 (1 MB). A stream past them
    // sends its head and waits out of the ready list, in the order it came (window_seq_); a window
    // that comes free goes to the first waiting. Until 0.1.0-alpha.143 every such stream read through
    // one at once and kept it in the stream pool until the connection closed: 128 streams, 8 MB.
    static constexpr std::size_t kFileWindow = 65536;
    static constexpr std::size_t kFileWindows = 16;
    std::uint64_t window_seq_ = 0;
    std::uint64_t copy_failed_at_ = 0;  // where copy_stream_bytes() last failed, and why
    int copy_error_ = 0;
    // Close.
    bool close_app_ = false, close_due_ = false;
    std::uint64_t close_code_ = 0, close_frame_type_ = 0;
    std::string close_reason_;
    TimePoint closing_end_{};
    unsigned close_packets_ = 0;
};

}  // namespace agensio::quic
