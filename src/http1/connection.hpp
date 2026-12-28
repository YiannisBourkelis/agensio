// One HTTP/1.x client connection: the I/O loop. Reads request heads into the receive
// buffer, parses them, drives exactly one Stream through the handler, and hands the
// Response to the Http1Writer. Keep-alive, pipelining (unconsumed bytes stay in the
// buffer), the idle and body timeouts, the per-connection request cap and the
// inline-completion fairness budget live here; nothing here knows how a Response
// becomes bytes.
//
// Request bodies (A3): the connection is the body's pull source (Request::body). It
// decodes Content-Length or chunked framing from the receive buffer and the socket,
// enforces server.max_body_size (413 up front when the length is declared, an error
// mid-stream otherwise) and server.body_timeout, sends "100 Continue" on the first read
// when the client asked for it, and drains whatever the handler did not read after the
// response so keep-alive and pipelining survive. Instantiated for a plain TCP socket and
// for a TLS stream.
#pragma once

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <chrono>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

#include <asio.hpp>

#include "config.hpp"
#include "core/body.hpp"
#include "core/inline_steps.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "handlers/dispatch.hpp"
#include "net/acked_bytes.hpp"
#include "net/cidr.hpp"
#include "http1/chunked.hpp"
#include "http1/parser.hpp"
#include "http1/writer.hpp"
#include "http2/connection.hpp"
#include "core/forwarded.hpp"
#include "core/log_exclude.hpp"
#include "server.hpp"
#include "services/log.hpp"

namespace agensio {

#ifdef ASIO_HAS_LOCAL_SOCKETS
template <class S>
struct IsLocalSocket : std::is_same<S, asio::local::stream_protocol::socket> {};
#else
template <class S>
struct IsLocalSocket : std::false_type {};
#endif

template <class Socket>
class Http1Connection : public std::enable_shared_from_this<Http1Connection<Socket>>, public PeerSource {
public:
    Http1Connection(Socket&& socket, Worker& worker, std::shared_ptr<const Generation> gen, const Listener* listener,
                    const Config& cfg, Dispatcher& dispatcher)
        : socket_(std::move(socket)),
          worker_(worker),
          gen_(std::move(gen)),
          listener_(listener),
          live_(&gen_->cfg),
          cfg_(cfg),
          dispatcher_(dispatcher),
          timer_(worker.ctx),
          // The connection limits come from the generation the connection starts in, so a
          // reload applies them to every connection accepted after it (audit 2026-10-07).
          idle_timeout_(std::chrono::seconds(live_->idle_timeout_s)),
          body_timeout_(std::chrono::seconds(live_->body_timeout_s)),
          in_(live_->max_header_size),
          body_source_(*this),
          writer_(socket_, *this, worker.ctx, cfg) {
        if constexpr (kCounted) worker_.connections.fetch_add(1, std::memory_order_relaxed);
        // The connection's own facts, copied into its Stream when it takes one (start(), and on waking
        // from the shed). A shared acceptor builds a connection on its own thread for another worker, so
        // the Stream is taken in start(), which runs on the owner's.
        conn_info_.peer = this;
        conn_info_.auth_memo = &auth_memo_;  // [[site.auth]]: this connection's last verified login
        // Known from the socket's type: set before the first request, since routing reads it (a
        // site's hsts on TLS answers) and the rest of the connection's info is filled only on need.
        conn_info_.tls = IsTlsStream<Socket>::value;
    }

    // An access rule asks for the peer's address (core/stream.hpp PeerSource): the socket is
    // asked once per connection, then.
    const asio::ip::address& peer_ip() override {
        ensure_remote();
        return remote_addr_;
    }

    // The client's endpoint as accept(2) wrote it (Server::start_accept): the address the logs and
    // the rules use, known even after the client reset. Until alpha.58 it was asked of the socket
    // when first needed, which for a request no rule looked at was the access log line, after a
    // client that went away mid-response had reset: the line said "-" and fail2ban could not
    // attribute it (alpha.57 report, finding 2). It also spares that getpeername.
    void set_peer_endpoint(const asio::ip::tcp::endpoint& ep) noexcept {
        peer_ep_ = ep;
        have_peer_ep_ = true;
    }

    // A handshake the SNI callback refused for its name: counted on this worker with the client's
    // address and the listener, for status (the alpha.70 report: probes of 443 by address were in
    // no log and no counter). The refusal path only.
    void note_refused_name() {
        worker_.tls_refused.fetch_add(1, std::memory_order_relaxed);
        if (!have_peer_ep_) return;
        std::lock_guard<std::mutex> lock(worker_.refusal_mutex);
        worker_.tls_refusals.note(peer_ep_.address(), listener_->address, std::chrono::steady_clock::now());
    }

    // Control socket: the peer's credentials and role, decided at accept (F0).
    void set_peer(long uid, long gid, std::uint8_t role) noexcept {
        conn_info_.peer_uid = uid;  // before start(): its Stream takes them there
        conn_info_.peer_gid = gid;
        conn_info_.role = role;
    }

    Http1Connection(const Http1Connection&) = delete;
    Http1Connection& operator=(const Http1Connection&) = delete;
    ~Http1Connection() {
        if constexpr (kCounted) {
            worker_.connections.fetch_sub(1, std::memory_order_relaxed);
            if (shed_) worker_.idle.fetch_sub(1, std::memory_order_relaxed);
        }
        // An empty stream (close() reset it, the usual end) goes back for the next connection to take without
        // an allocation, on the worker's own thread only: the last owner may be a shared acceptor's thread,
        // or the main thread at shutdown. Otherwise, or with an answer still in it, it is destroyed in member
        // order, after the writer, as the stream built into the connection was before 0.1.0-alpha.153 (a
        // body's source may reach for the exchange as it goes).
        if (stream_ && worker_.ctx.get_executor().running_in_this_thread() &&
            std::holds_alternative<NoBody>(stream_->response.body) && stream_->request.length == 0)
            worker_.streams.give(std::move(stream_));
        ++worker_.sheds;  // freed buffers: the worker's next trim gives the pages back
    }

    static constexpr std::chrono::seconds kShedAfter{2};  // idle this long: buffers go, readiness brings them back
    // The control socket's connections are the administrator's, not clients': never refused at the
    // ceiling, and not counted in the worker's connections and idle ones, which the ceiling, status
    // and health read. Until alpha.117 a ctl request counted itself (health said "4 of 3").
    static constexpr bool kCounted = !IsLocalSocket<Socket>::value;

    void start() {
        lend_stream();  // on the owner's thread (a shared acceptor posts start() there)
        last_activity_ = std::chrono::steady_clock::now();
        arm_timer(next_tick(std::chrono::steady_clock::duration::zero()));
        if constexpr (IsTlsStream<Socket>::value) {
            auto self = this->shared_from_this();
            socket_.async_handshake([self](const asio::error_code& ec) {
                if (ec) {
#ifdef AGENSIO_HAS_TLS
                    if (SSL_get_ex_data(self->socket_.native_handle(), sni_refused_index())) self->note_refused_name();
#endif
                    self->close();
                    return;
                }
                // What this connection is authoritative for: the certificate the handshake
                // ended with (the SNI callback chose it from this listener's contexts).
#ifdef AGENSIO_HAS_TLS
                self->cert_names_ = self->listener_->names_for(SSL_get_SSL_CTX(self->socket_.native_handle()));
                // Held from the first request on (the connection info is not reset between requests).
                // Until 0.1.0-alpha.147 only fill_connection_info() set it, after routing unless trusted
                // proxies are configured, so without them a connection's requests were held to the
                // certificate only after something else had filled the info (a proxied request, a log
                // line): the test VPS's report on alpha.146, F2.
                self->stream_->conn.cert = self->cert_names_.get();
                // ALPN chose HTTP/2: the connection is an Http2Connection from here (phase G).
                const unsigned char* alpn = nullptr;
                unsigned alpn_len = 0;
                SSL_get0_alpn_selected(self->socket_.native_handle(), &alpn, &alpn_len);
                if (alpn_len == 2 && alpn[0] == 'h' && alpn[1] == '2') {
                    self->switch_to_http2();
                    return;
                }
#endif
                self->last_activity_ = std::chrono::steady_clock::now();
                self->do_read();
            });
        } else {
            do_read();
        }
    }

    // ---- callbacks for the writer ----

    // Progress on the socket: feeds the idle timer. Refreshed once per response, not per
    // read; a second clock read was visible in profiles and buys nothing for the timer.
    void touch() noexcept { last_activity_ = std::chrono::steady_clock::now(); }

    // A streamed answer's source failed mid-body; the writer closes the connection next. The error
    // log says why, as a buffered answer's 502 or 504 does: an exchange's failure and its key at
    // error, anything else at info (0.1.0-alpha.142, the alpha.141 report's F3: an answer cut by
    // read_timeout left no line). A read cancelled because the client left says nothing.
    void on_body_failed(std::error_code ec) {
        if (ec == asio::error::operation_aborted) return;
        ErrorLog* log = dispatcher_.error_log();
        if (!log) return;
        const auto* body = std::get_if<std::unique_ptr<StreamBody>>(&stream_->response.body);
        const std::string why = body && *body ? (*body)->failure() : std::string();
        if (!log->enabled(why.empty() ? LogLevel::info : LogLevel::error)) return;
        const std::string line = request_text() + ": the answer was cut mid-stream: " + (why.empty() ? ec.message() : why);
        if (why.empty()) log->info(line);
        else log->error(line);
    }

    // A file's answer cut at body byte `at` of `size`: the read failed (`error`, its errno) or the file
    // ended there (0). At warn, as HTTP/2 and HTTP/3 say it: the cause is on the server's side, and the
    // client sees no more than a closed connection (the alpha.162 report's F7: no line before).
    [[gnu::cold, gnu::noinline]] void on_file_cut(std::uint64_t at, std::uint64_t size, int error) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn))
            log->warn(request_text() + ": the answer was cut at byte " + std::to_string(at) + " of " + std::to_string(size) + ": " +
                      file_cut_cause(error) + "; the connection was closed");
        close();
    }

    // "http1 CLIENT (site METHOD path)" for an error-log line about the request; the query left out,
    // the client's address too on a path the site keeps out of its logs.
    std::string request_text() {
        fill_connection_info();
        const Request& req = stream_->request;
        const bool unlogged = log_exclude::excluded(site_, req.target, worker_.state.log_path);
        return "http1 " + (unlogged ? std::string("-") : remote_) + " (" +
               (site_ && !site_->server_names.empty() ? site_->server_names.front() : std::string("-")) + " " +
               log_text(req.method_name) + " " + log_text(req.target.substr(0, req.target.find('?'))) + ")";
    }

    // The whole response has been handed to the kernel: drain an unread body, then the
    // next request, or close.
    void on_response_written() {
        responding_ = false;
        release_upstream();
        const bool keep_alive = stream_->response.keep_alive;
        const bool client_done = !stream_->request.keep_alive && !stream_->request.has_body;  // its last request, and it is here whole
        log_request();
        if (peer_) {
            // Judged while the upgrade's request is still there: the tunnel's error-log line names
            // no client for a path the site keeps out of its logs.
            tunnel_unlogged_ = log_exclude::excluded(site_, stream_->request.target, worker_.state.log_path);
            const std::uint32_t idle_s = stream_->response.tunnel_timeout_s;
            const std::uint32_t send_ms = stream_->response.tunnel_send_ms;
            stream_->reset();
            compact();
            start_tunnel(idle_s, send_ms);
            return;
        }
        stream_->reset();
        compact();
        if (!keep_alive) {
            if (client_done) close();
            else linger();
            return;
        }
        if (body_pending_) {
            drain();
            return;
        }
        take_next();
        after_response();
    }

    // Once a body has been read to its end, by its handler or by drain(): bytes that came with it belong to the
    // next request and go to the head buffer, which has room (the body was only read after in_ was drained).
    // Before 0.1.0-alpha.175 not after drain(): the request behind an unread body stayed in body_buf_, got no
    // answer until more came, and what came was read before it (RFC 9112 9.3.2: answers in the requests' order).
    void take_next() noexcept {
        if (bpos_ >= blen_) return;
        // Never into the part of in_ a read that is out was given (from read_at_ on).
        const std::size_t end = read_pending_ ? std::min(read_at_, in_.size()) : in_.size();
        const std::size_t n = end > in_len_ ? std::min(blen_ - bpos_, end - in_len_) : 0;
        std::memcpy(in_.data() + in_len_, body_buf_.data() + bpos_, n);
        in_len_ += n;
        bpos_ += n;
        if (bpos_ == blen_) bpos_ = blen_ = 0;
    }

    void close() {
        asio::error_code ec;
        timer_.cancel();
        if (handed_over_) return;
        ++request_gen_;  // a late upstream completion must not touch this connection
        if (upstream_) {
            if (!responding_) upstream_->cancel();  // a streamed answer's source ends it below (reader_gone)
            release_upstream();
        }
        if (stream_ && !request_logged_ && stream_->request.length > 0) log_request();  // client went away mid-response
        tunnel_ = false;
        responding_ = false;
        if (peer_) {
            if (peer_->sock().is_open()) peer_->sock().close(ec);
            peer_.reset();
        }
        writer_.reset();
        body_pending_ = false;
        bpos_ = blen_ = 0;
        if (lowest().is_open()) {
            if constexpr (IsTlsStream<Socket>::value) socket_.shutdown_notify();
            lowest().shutdown(asio::ip::tcp::socket::shutdown_both, ec);
            lowest().close(ec);
        }
        if (stream_) stream_->reset();  // none on a connection closed while idle and shed
    }

    // Closes in stages after the last answer to a client that may still be sending, a body that nobody reads or a
    // next request (RFC 9112 9.6): closed at once, the kernel answers what comes with a reset, which can take the
    // answer from the client before it has read it. Our side goes first, and what comes is dropped until the client
    // closes its own, sends nothing for kLingerQuiet (idle_timeout when that is less) or has had kLingerMost. Until
    // 0.1.0-alpha.174 every connection was closed at once: one of four curl uploads over TLS lost its 413.
    [[gnu::cold]] void linger() {
        linger_ = body_pending_ = true;  // so that nothing that comes is parsed (on_read)
        consumed_ = in_len_ = bpos_ = blen_ = 0;
        asio::error_code ec;
        if constexpr (IsTlsStream<Socket>::value) socket_.shutdown_notify();
        lowest().shutdown(asio::socket_base::shutdown_send, ec);
        rearm(std::min<std::chrono::steady_clock::duration>(kLingerQuiet, idle_timeout_));
        linger_end_ = last_activity_ + kLingerMost - timeout_;
        linger_read();
    }

    // ---- request body: the pull source behind Request::body ----

    // Delivers up to len decoded body bytes into buf, 0 at the end of the body. Bytes
    // already in the receive buffer complete inline; otherwise one socket read runs under
    // the body timeout. Errors: BodyError::too_large, BodyError::malformed, or a transport
    // error, after which the connection is closed.
    void read_body(char* buf, std::size_t len, StreamBody::ReadHandler handler) {
        if (!body_pending_ || len == 0) {
            handler(std::error_code{}, 0);
            return;
        }
        if (expect_continue_ && !continue_sent_) {
            continue_sent_ = true;
            if (consumed_ >= in_len_) {  // the client is really waiting for our go-ahead
                auto self = this->shared_from_this();
                asio::async_write(socket_, asio::buffer(kContinue),
                                  [self, buf, len, h = std::move(handler)](const asio::error_code& ec,
                                                                           std::size_t) mutable {
                                      if (ec) {
                                          self->close();
                                          h(ec, 0);
                                          return;
                                      }
                                      self->read_body(buf, len, std::move(h));
                                  });
                return;
            }
        }
        // Body bytes come first from what arrived with the head (still in in_, after the
        // head) and then from body_buf_. The head buffer is never compacted while the
        // request is alive: the Request's views (target, Host, every header) point into it
        // and handlers read them after the body, so moving it would corrupt the params.
        const bool from_head_buf = consumed_ < in_len_;
        std::string_view avail;
        if (from_head_buf) avail = std::string_view(in_.data() + consumed_, in_len_ - consumed_);
        else if (bpos_ < blen_) avail = std::string_view(body_buf_.data() + bpos_, blen_ - bpos_);
        if (!avail.empty()) {
            std::size_t used = 0, produced = 0;
            std::error_code ec;
            const bool done = decode_body(avail, buf, len, used, produced, ec);
            if (from_head_buf) consumed_ += used;
            else bpos_ += used;
            if (ec) {
                body_pending_ = false;
                refuse_body(ec == make_error_code(BodyError::too_large) ? 413 : 400);
                handler(ec, 0);
                return;
            }
            if (done) body_pending_ = false;
            if (produced > 0 || done) {
                handler(std::error_code{}, produced);
                return;
            }
            // Chunked framing consumed without data yet: fall through and read more.
        }
        if (read_pending_) {
            // The connection's one read is out already: the client watch of a slow exchange (arm_read),
            // which stays out after its answer when the client has sent nothing since. It brings the
            // next bytes, to in_, and on_read() comes back here with them; this read waits for it
            // under the body timeout. Until 0.1.0-alpha.151 a second read was armed on the socket:
            // the watch took the body's bytes and on_read() parsed them as a request, and two body
            // reads into body_buf_ at one offset added their counts past its end.
            parked_buf_ = buf;
            parked_len_ = len;
            parked_handler_ = std::move(handler);
            rearm(body_timeout_);
            body_reading_ = true;
            return;
        }
        if (body_buf_.empty()) body_buf_.resize(in_.size());
        if (bpos_ == blen_) bpos_ = blen_ = 0;
        if (blen_ >= body_buf_.size()) {  // cannot happen: the decoders always consume or produce
            body_pending_ = false;
            close();
            handler(make_error_code(BodyError::malformed), 0);
            return;
        }
        rearm(body_timeout_);
        body_reading_ = true;
        auto self = this->shared_from_this();
        socket_.async_read_some(
            asio::buffer(body_buf_.data() + blen_, body_buf_.size() - blen_),
            immediate([self, buf, len, h = std::move(handler)](const asio::error_code& ec, std::size_t n) mutable {
                self->body_reading_ = false;
                self->rearm(self->idle_timeout_);
                if (ec) {
                    self->close();
                    h(ec, 0);
                    return;
                }
                if (n > self->body_buf_.size() - self->blen_) {  // more than the read was given room for: never, and never trusted
                    self->body_pending_ = false;
                    self->close();
                    h(make_error_code(BodyError::malformed), 0);
                    return;
                }
                self->blen_ += n;
                // A body whose bytes are there already completes read after read at once, each completion
                // inside the handler of the one before (read_body, the handler, its next read): over TLS
                // one level for every record, however small, so a body sent in one-byte records ran the
                // worker's stack out and ended the server (until 0.1.0-alpha.151; the memory-safety
                // review's M16). Every kInlineBudget reads the next step goes through the loop, which
                // bounds the depth and gives the worker's other connections their turn.
                if (++self->inline_body_reads_ >= kInlineBudget) {
                    self->inline_body_reads_ = 0;
                    asio::post(self->worker_.ctx, [self, buf, len, h = std::move(h)]() mutable {
                        if (!self->lowest().is_open()) return h(asio::error::operation_aborted, 0);  // closed meanwhile
                        self->read_body(buf, len, std::move(h));
                    });
                    return;
                }
                self->read_body(buf, len, std::move(h));
            }));
    }

private:
    class BodySource final : public StreamBody {
    public:
        explicit BodySource(Http1Connection& c) noexcept : c_(c) {}
        bool length(std::uint64_t& out) const noexcept override {
            if (c_.body_chunked_) return false;
            out = c_.body_total_;
            return true;
        }
        void async_read(char* buf, std::size_t len, ReadHandler handler) override {
            c_.read_body(buf, len, std::move(handler));
        }

    private:
        Http1Connection& c_;  // the connection owns this object
    };

    static constexpr std::string_view kContinue = "HTTP/1.1 100 Continue\r\n\r\n";

    // One access log line per request, when the site logs. Costs nothing when it does not:
    // one pointer test. The client address is resolved once per connection, lazily.
    void log_request() {
        request_logged_ = true;
        // The request's own site, kept by this connection: the worker's `site` belongs to
        // whichever request the worker routed last, and an answer that waited on an origin
        // or PHP was logged in another site's file (2026-09-27: a proxied a.test request in
        // b.test's log, a tenant's traffic in another tenant's hands).
        const SiteConfig* site = site_;
        if (!site) site = listener_->router.site(stream_->request.host);  // refused before routing: its Host's site
        // A request no site took (a 421 on a listener without a catch-all) goes to [log] access, so
        // an address probing by IP is in the log the jails read (alpha.70; before, in no log).
        const int sink = site ? site->access_log_sink : listener_->access_sink;
        if (sink < 0) return;
        // A path the site keeps out of its log (access_log_exclude_paths): a site without one pays the
        // test of an empty list, a site that logs nothing never gets here.
        if (log_exclude::excluded(site, stream_->request.target, worker_.state.log_path)) return;
        ensure_remote();
        const Request& req = stream_->request;
        AccessRecord rec;
        rec.remote = stream_->conn.client_address.empty() ? std::string_view(remote_) : stream_->conn.client_address;
        rec.host = req.host;
        rec.port = listener_->port;
        rec.method = req.method_name;
        rec.target = req.target;
        rec.version_minor = req.version_minor;
        // The answer's status once its head went to the writer; before that, why the request ended
        // without one (unsent_status_: 499 the client left, as nginx logs it, 408 its body stopped
        // arriving, 400 its body's framing was broken). Before 0.1.0-alpha.119 such a request was
        // logged with the default 200 (the test VPS's report: an abandoned long-poll as "200 0").
        rec.status = head_out_ ? stream_->response.status : unsent_status_;
        rec.bytes = writer_.body_bytes_sent();
        rec.referer = req.headers.get("referer");
        rec.user_agent = req.headers.get("user-agent");
        rec.user = stream_->auth.user;  // verified by [[site.auth]], never the name a refused request claimed
        if (stream_->response.upstream) rec.upstream = stream_->response.upstream;
        worker_.state.logs.log(sink, worker_.state.now, rec);
    }
    static constexpr std::size_t kDrainChunk = 8192;

    // nginx's lingering_timeout and lingering_time.
    static constexpr std::chrono::seconds kLingerQuiet{5}, kLingerMost{30};

    [[gnu::cold]] void linger_read() {
        in_len_ = 0;
        last_activity_ = std::min(std::chrono::steady_clock::now(), linger_end_);
        arm_read();  // completes in on_read(), as a client watch's read does that is out already
    }

    auto& lowest() { return socket_.lowest_layer(); }

    // Speculative completions (data already readable) run inline instead of being posted.
    template <class F>
    auto immediate(F&& f) {
        return bind_inline(worker_.ctx.get_executor(), std::forward<F>(f));
    }

    // ---- timers ----

    // The next tick: the shed point while the connection still holds its buffers, else the
    // idle timeout itself; while the client is taking an answer, every kShedAfter (client_took).
    std::chrono::steady_clock::duration next_tick(std::chrono::steady_clock::duration idle) const noexcept {
        if (!shed_ && timeout_ == idle_timeout_ && idle < kShedAfter) return kShedAfter - idle;
        if (client_turn()) return std::min<std::chrono::steady_clock::duration>(timeout_ - idle, kShedAfter);
        return timeout_ - idle;
    }

    // An answer's next bytes are with the socket, which has no room for them yet.
    bool client_turn() const noexcept { return responding_ && !writer_.pulling(); }

    // Whether the client has acknowledged bytes since the last tick with no write completed in between, which
    // alone says nothing of a client on a slow network: asked of the kernel (net/acked_bytes.hpp). The first look
    // after a write only notes how far the client is. Until 0.1.0-alpha.169 completed writes were all that
    // counted, and a download that started fast and went on slowly was cut after idle_timeout with its bytes
    // still arriving.
    bool client_took() noexcept {
        const bool took = acked_.look(static_cast<int>(lowest().native_handle()));
        if (noted_ == last_activity_) return took;
        noted_ = last_activity_;
        return false;
    }

    void arm_timer(std::chrono::steady_clock::duration d) {
        auto self = this->shared_from_this();
        timer_.expires_after(d);
        timer_.async_wait([self](const asio::error_code& ec) {
            if (ec) return;  // cancelled
            if (!self->lowest().is_open() || self->handed_over_) return;
            if (self->tunnel_) return self->tunnel_tick();  // a wait that fired as the tunnel started
            const auto now = std::chrono::steady_clock::now();
            auto idle = now - self->last_activity_;
            if (self->client_turn() && self->client_took()) {
                self->last_activity_ = self->noted_ = now;
                idle = {};
            }
            if (idle >= self->timeout_) {
                // A handler still working on the request (an upstream exchange, bounded by its
                // own connect/send/read timeouts; a control command running a task or a
                // download) is not idleness: the idle limit is for a connection with nothing
                // in flight, as HTTP/2 applies it. Only a body the client does not send ends
                // it here. Before 2026-09-26 any request slower than idle_timeout (15 s) got
                // its connection closed with an empty reply. A streamed answer waiting on its origin
                // is the same (its read_timeout bounds it); before 0.1.0-alpha.141 an event stream
                // quiet for idle_timeout was cut, over HTTP/1 only.
                if ((self->handler_busy_ || (self->upstream_ && self->writer_.pulling())) && !self->body_reading_) {
                    self->arm_timer(self->timeout_);
                    return;
                }
                if (self->body_reading_) {
                    self->unsent_status_ = 408;  // body_timeout: nginx's 408 too
                } else if (self->responding_) {  // the client took nothing of the answer: as HTTP/2 and HTTP/3 say it
                    if (ErrorLog* log = self->dispatcher_.error_log(); log && log->enabled(LogLevel::info))
                        log->info(self->request_text() + ": no progress for " +
                                  std::to_string(std::chrono::duration_cast<std::chrono::seconds>(idle).count()) +
                                  " s, the client took nothing of the answer (idle_timeout); closed");
                }
                self->close();
                return;
            }
            if (idle >= kShedAfter && !self->shed_) self->shed();
            self->arm_timer(self->next_tick(idle));
        });
    }

    // Idle for kShedAfter with nothing in flight: the receive buffer (its pending read
    // cancelled), the body buffers and the writer's buffers go; the socket's readiness is
    // awaited instead and the receive buffer comes back with the next bytes. An idle
    // keep-alive connection then costs what its socket costs.
    void shed() {
        if (responding_ || handler_busy_ || body_pending_ || tunnel_ || upstream_ || in_len_ > 0 || !read_pending_ || shedding_) return;
        shed_ = true;
        if constexpr (kCounted) worker_.idle.fetch_add(1, std::memory_order_relaxed);  // counted idle for status and the ceiling's diagnosis
        ++worker_.sheds;
        std::vector<char>().swap(body_buf_);
        std::vector<char>().swap(drain_);
        bpos_ = blen_ = 0;
        writer_.shed();
        shedding_ = true;
        asio::error_code ec;
        lowest().cancel(ec);  // the read completes aborted: on_read drops in_ and waits for readiness
    }

    void wait_readable() {
        read_pending_ = true;
        auto self = this->shared_from_this();
        lowest().async_wait(asio::ip::tcp::socket::wait_read, [self](const asio::error_code& ec) {
            self->read_pending_ = false;
            if (ec || self->handed_over_) {
                if (!ec) return;
                self->close();
                return;
            }
            self->in_.resize(self->live_->max_header_size);
            if (!self->stream_) self->lend_stream();
            if (self->shed_) {
                self->shed_ = false;
                if constexpr (kCounted) self->worker_.idle.fetch_sub(1, std::memory_order_relaxed);
            }
            self->last_activity_ = std::chrono::steady_clock::now();
            self->arm_read();
        });
    }

    // The Stream goes back to the worker while the connection is idle and shed, and comes back when the
    // client sends again (docs/design-proxy-cost.md, step 4). Given back only where the shed read
    // completed aborted: a read that brought bytes before the cancel landed is served with the stream
    // still here. Its conn (this connection's own facts, not reset between requests) stays with the
    // connection meanwhile.
    void give_stream() {
        if (!stream_) return;
        conn_info_ = stream_->conn;
        stream_->reset();
        worker_.streams.give(std::move(stream_));
    }
    void lend_stream() {
        stream_ = worker_.streams.take();
        stream_->conn = conn_info_;
    }

    // Switches between the idle and the body timeout (only around body reads).
    void rearm(std::chrono::steady_clock::duration d) {
        timeout_ = d;
        last_activity_ = std::chrono::steady_clock::now();
        timer_.cancel();
        arm_timer(d);
    }

    // ---- reading ----

    void do_read() {
        if (read_pending_) return;  // an abort watch's read is out: its completion continues here
        if (in_len_ >= in_.size()) {  // buffer full without a complete request head
            fail_request(431);
            return;
        }
        arm_read();
    }

    // The one read this connection may have in flight, whatever state it is in: the next
    // request head, a client-abort watch during an upstream exchange, or the tunnel's
    // client side. on_read() routes the completion by state.
    void arm_read() {
        if (read_pending_) return;  // never a second one: its completion would land at the same offset
        read_pending_ = true;
        read_at_ = in_len_;
        auto self = this->shared_from_this();
        socket_.async_read_some(asio::buffer(in_.data() + in_len_, in_.size() - in_len_),
                                immediate([self](const asio::error_code& ec, std::size_t n) { self->on_read(ec, n); }));
    }

    // The bytes a read delivered sit where the read was armed (read_at_). The buffer may
    // have been compacted meanwhile: the abort watch of a slow exchange (E9) is armed at
    // the end of the request being served, and the response's compact() then moves the
    // buffer's start below it. Before 2026-09-20 the count was added to the new in_len_
    // while the bytes stayed at the old offset, so the parser read the previous request's
    // stale bytes first (a replayed request) and the tail of the new one after: a live
    // WordPress session logged "GETGET /wp-admin/js/plugin-install.min.js". The bytes are
    // moved down to where the buffer now ends; the invariant is asserted in debug builds.
    // False when the count does not fit where the read was armed (the buffer must hold
    // [read_at_, read_at_ + n) and read_at_ never lies below in_len_): the caller closes. One read in
    // flight makes that impossible; the test costs a compare and keeps a broken invariant from
    // becoming a read or a write past the buffer (0.1.0-alpha.151: until then an assertion, which a
    // release build does not have).
    [[nodiscard]] bool settle_read(std::size_t n) noexcept {
        if (read_at_ < in_len_ || read_at_ > in_.size() || n > in_.size() - read_at_) return false;
        if (n && read_at_ != in_len_) std::memmove(in_.data() + in_len_, in_.data() + read_at_, n);
        in_len_ += n;
        read_at_ = in_len_;
        return true;
    }

    void on_read(const asio::error_code& ec, std::size_t n) {
        read_pending_ = false;
        if (shedding_) {  // the idle tick cancelled this read to drop the buffer
            shedding_ = false;
            if (ec == asio::error::operation_aborted) {
                std::vector<char>().swap(in_);
                give_stream();
                // Over TLS the stream's own buffers too (the staging buffer, OpenSSL's read and write
                // buffers): 51 KB of the 71 an idle TLS connection held (0.1.0-alpha.147).
                if constexpr (requires { socket_.shed(); }) socket_.shed();
                wait_readable();
                return;
            }
            if (shed_) {  // bytes arrived first: served as usual, the buffer stays
                shed_ = false;
                if constexpr (kCounted) worker_.idle.fetch_sub(1, std::memory_order_relaxed);
            }
        }
        if (tunnel_) {
            if (ec) return tunnel_client_eof();
            last_activity_ = std::chrono::steady_clock::now();
            if (!settle_read(n)) return close();
            // A write to the origin still out (the bytes that came with the request head, sent as the
            // tunnel started, while the client watch's read was pending): its completion sends these.
            if (!peer_->writing) tunnel_write_peer(in_len_);
            return;
        }
        if (ec) {
            StreamBody::ReadHandler parked = std::move(parked_handler_);
            parked_handler_ = nullptr;
            close();  // also cancels an exchange in flight: the client is gone (E9)
            if (parked) parked(ec, 0);  // the body read that waited for this one ends as its own read would
            return;
        }
        if (!settle_read(n)) return close();
        if (parked_handler_) {  // a body read waited for this read (read_body): the bytes are in in_, where it looks first
            body_reading_ = false;
            rearm(idle_timeout_);
            StreamBody::ReadHandler parked = std::move(parked_handler_);
            parked_handler_ = nullptr;
            read_body(parked_buf_, parked_len_, std::move(parked));
            return;
        }
        // Bytes that arrive during an exchange, while a handler works, while the response goes out
        // or while a body is still owed belong to this request's body or to a pipelined next
        // request: kept, and read from in_ by whoever is next. Only a connection waiting for a
        // request head parses them (until 0.1.0-alpha.151 a handler without an exchange and a
        // body being drained did not hold this back, and the body's bytes were parsed as a request).
        if (upstream_ || responding_ || handler_busy_ || body_pending_) {
            if (linger_) linger_read();
            return;
        }
        process();
    }

    // E9: an exchange that has run for a tick is watched for its client leaving, so the
    // pool slot and the application's work are given back instead of held until the
    // answer arrives, or while it streams (the read stays out until the client sends or
    // goes). Fast exchanges never arm this (no syscall on the common path); a body still
    // being read keeps the body reader as the watch. Before 0.1.0-alpha.141 a head that came
    // within the tick left a streamed answer unwatched: a client gone from a quiet event
    // stream held its slot until idle_timeout.
    static void on_slow_exchange(void* ctx, unsigned gen) {
        auto* self = static_cast<Http1Connection*>(ctx);
        if (self->request_gen_ != gen || !self->upstream_ || self->body_pending_ || self->read_pending_) return;
        if (self->in_len_ >= self->in_.size()) return;  // no room to notice anything
        // Bytes of a next request already read with this one's body (they wait in body_buf_ and go to
        // in_ after the answer): the client is there, and a read out then would be given the room
        // those bytes need.
        if (self->bpos_ < self->blen_) return;
        self->arm_read();
    }

    // Lets go of the exchange, and of the slow callback with it: the callback holds this
    // connection's raw pointer, and an exchange whose end is still on its way (a CGI child's
    // exit, php-fpm's END_REQUEST after the whole answer) outlives the connection. Before
    // 0.1.0-alpha.141 the callback stayed, and such an exchange younger than a tick called a
    // freed connection (left-h1-cgi in tests/h2-streamed-bodies.py).
    void release_upstream() noexcept {
        if (!upstream_) return;
        upstream_->on_slow(nullptr, nullptr, 0);
        upstream_.reset();
    }

    // A reload switched the worker to a new generation: take it at this request boundary.
    // One pointer compare per request when nothing changed.
    void refresh_generation() {
        if (gen_.get() == worker_.gen.get()) return;
        const Listener* l = worker_.gen->find(listener_->address);
        if (!l) {  // this address is gone: serve this request from the old generation, then close
            retire_ = true;
            return;
        }
        gen_ = worker_.gen;
        listener_ = l;
        live_ = &gen_->cfg;
        // A view into the listener, which goes with its generation: before 0.1.0-alpha.174 a script was told
        // the address (SERVER_ADDR) from the one the reload had freed.
        stream_->conn.local_address = l->address_text;
        // trusted_proxies may have changed (2026-10-07): the peer is judged again, and the
        // last request's forwarded address does not outlive a list that is now empty (the
        // forwarded step, which clears it, runs only while the list has entries).
        trusted_checked_ = false;
        stream_->conn.client_address = {};
        stream_->conn.forwarded_https = false;
        stream_->conn.trusted_peer = false;
        // The timeouts follow the reload from the next request on; the receive buffer's size
        // follows at the next idle shed, when the buffer is empty.
        const bool idle_in_effect = timeout_ == idle_timeout_;
        const auto previous_idle = idle_timeout_;
        idle_timeout_ = std::chrono::seconds(live_->idle_timeout_s);
        body_timeout_ = std::chrono::seconds(live_->body_timeout_s);
        if (idle_in_effect) {
            timeout_ = idle_timeout_;
            // A shorter limit: the timer armed under the old one would fire at the old deadline
            // (alpha.51 VPS report: 15 s to 2 s, the connection closed 10.5 s after this
            // request), so it is armed again from now. Only at a reload boundary; a longer limit
            // needs nothing, the early tick re-arms from timeout_.
            if (idle_timeout_ < previous_idle) {
                timer_.cancel();
                arm_timer(next_tick(std::chrono::steady_clock::now() - last_activity_));
            }
        }
    }

    void process() {
        refresh_generation();
        Request& req = stream_->request;
        switch (parse_request(std::string_view(in_.data(), in_len_), req)) {
            case ParseStatus::complete:
                break;
            case ParseStatus::incomplete:
                do_read();
                return;
            case ParseStatus::bad_request:
                log_bad_request();
                fail_request(400);
                return;
            case ParseStatus::version_not_supported:
                if (try_h2c()) return;  // the HTTP/2 connection preface on a plain listener (h2c)
                fail_request(505);
                return;
            case ParseStatus::too_many_headers:
                fail_request(431);
                return;
            case ParseStatus::unsupported_transfer_encoding:
                fail_request(501);
                return;
            case ParseStatus::expectation_failed:
                fail_request(417);
                return;
        }
        consumed_ = req.length;
        request_logged_ = false;
        head_out_ = false;
        unsent_status_ = 499;
        worker_.state.site = nullptr;
        site_ = nullptr;
        if (!live_->trusted_proxies.empty()) apply_forwarded();  // before the body's limit: a 413's line names the client too
        if (req.has_body) {
            body_limit_ = body_limit(req.host);  // the site's own limit, looked up only for requests with a body
            if (!req.chunked && req.content_length > body_limit_) {
                const SiteConfig* site = nullptr;
                if constexpr (!IsLocalSocket<Socket>::value) {
                    site = listener_->router.site(req.host);
                    if (site && site->own_trusted_proxies) apply_site_trust(stream_->conn, site->trusted_proxies);
                    log_body_refused(site, req.content_length, false);
                }
                fail_request(413, site);  // refused before the handler runs; the client gets it while it may still be sending
                return;
            }
            body_pending_ = true;
            body_chunked_ = req.chunked;
            body_total_ = req.content_length;
            body_read_ = 0;
            expect_continue_ = req.expect_continue;
            continue_sent_ = false;
            if (body_chunked_) chunked_.reset();
            req.body = &body_source_;
        }
        worker_.state.now = std::time(nullptr);
        dispatch();
    }

    // Behind a trusted proxy: the client is the rightmost X-Forwarded-For entry that is not
    // itself a trusted proxy, and X-Forwarded-Proto says whether it used TLS.
    void apply_forwarded() {
        stream_->conn.client_address = {};
        stream_->conn.forwarded_https = false;
        fill_connection_info();
        if (!trusted_checked_) {
            trusted_peer_ = in_any(live_->trusted_proxies, remote_addr_);
            trusted_checked_ = true;
        }
        stream_->conn.trusted_peer = trusted_peer_;
        if (!trusted_peer_) return;
        resolve_forwarded(stream_->request, live_->trusted_proxies, stream_->conn, client_addr_);  // core/forwarded.hpp
    }

    // ---- tunnel (D3): after a 101 the connection is two byte pumps ----
    // Client bytes go to the origin, origin bytes to the client, each direction with its
    // own buffer and read in flight. Whatever either side had already sent past the head
    // goes first. A side's EOF half-closes the other; the second EOF or any error ends
    // both. Two limits on the connection's own timer: the idle one (tunnel_timeout, 0 =
    // none) and the send limit (proxy.send_timeout): a side that takes nothing of what waits
    // for it for that long ends the tunnel. Before, a client that stopped reading held both
    // connections until the kernel gave up, fifteen minutes (the follow-up of the 2026-10-04
    // incident). The timer runs only for the idle limit or while a write waits, so a tunnel whose
    // sides keep up, or a quiet one, has none.

    // The write to one side, while it is out.
    struct TunnelWrite {
        std::chrono::steady_clock::time_point since{};  // when it began, or when its side was last seen to take bytes; none out: zero
        std::chrono::steady_clock::time_point noted{};  // `since` at the timer's last look
        std::size_t bytes = 0;
        AckedBytes acked;

        bool out() const noexcept { return since != std::chrono::steady_clock::time_point{}; }
        void begin(std::chrono::steady_clock::time_point now, std::size_t n) noexcept {
            since = now;
            bytes = n;
        }
        void end() noexcept { since = {}; }

        // A look of the timer: whether the side has acknowledged bytes since the look before, which is taking
        // them, though the socket has no room for more yet (client_took says why the write alone tells
        // nothing). The first look at a write only notes how far the side is.
        bool took(int fd, std::chrono::steady_clock::time_point now) noexcept {
            const bool moved = acked.look(fd) && noted == since;
            if (moved) since = now;
            noted = since;
            return moved;
        }
    };

    void start_tunnel(std::uint32_t idle_s, std::uint32_t send_ms) {
        tunnel_ = true;
        body_pending_ = false;
        tunnel_idle_ = std::chrono::seconds(idle_s);
        tunnel_send_limit_ = std::chrono::milliseconds(send_ms);
        last_activity_ = std::chrono::steady_clock::now();
        timer_.cancel();
        tunnel_timer_ = false;
        if (idle_s != 0) arm_tunnel_timer(last_activity_ + tunnel_idle_);
        peer_->sock().set_option(asio::ip::tcp::no_delay(true), tunnel_ec_);
        if (peer_->in.size() < 16 * 1024) peer_->in.resize(16 * 1024);
        // Client bytes after the request head (in_[0, in_len_)) and origin bytes after
        // the 101 head (peer_->in[0, in_len)) are forwarded before the pumps start reading.
        if (in_len_ > 0) tunnel_write_peer(in_len_);
        else if (!read_pending_) tunnel_read_client();  // a pending abort watch delivers into the tunnel
        if (peer_->in_len > 0) tunnel_write_client(peer_->in_len);
        else tunnel_read_peer();
    }

    void tunnel_read_client() {
        if (read_pending_) return;  // the read that is out delivers into the tunnel (on_read)
        in_len_ = 0;
        arm_read();  // completes in on_read(), which routes to tunnel_write_peer while tunnel_ is set
    }

    // in_[0, n) to the origin. One write at a time, and one read from the client at a time: a read
    // that completes while the write is out (the client watch's, pending when the tunnel started
    // with bytes to send) leaves its bytes behind these, and this write's completion sends them.
    // Until 0.1.0-alpha.151 the completion armed a second read beside the pending one, two reads
    // shared read_at_, in_len_ could pass in_.size(), and a write then sent what lay beyond the
    // buffer to the origin.
    void tunnel_write_peer(std::size_t n) {
        if (n > in_len_ || n > in_.size()) return close();
        tunnel_peer_sent_ = n;
        tunnel_to_peer_.begin(last_activity_, n);  // the read of these bytes, or the tunnel's start
        auto self = this->shared_from_this();
        peer_->async_write(asio::buffer(in_.data(), n),
                          immediate([self](const asio::error_code& ec, std::size_t) {
                              if (!self->tunnel_) return;
                              if (ec) return self->close();
                              self->peer_->writing = false;
                              self->tunnel_to_peer_.end();
                              const std::size_t sent = self->tunnel_peer_sent_;
                              const std::size_t rest = self->in_len_ > sent ? self->in_len_ - sent : 0;
                              if (rest) {  // what a read brought meanwhile: down to the buffer's start, and out
                                  std::memmove(self->in_.data(), self->in_.data() + sent, rest);
                                  self->in_len_ = rest;
                                  self->tunnel_write_peer(rest);
                                  return;
                              }
                              self->in_len_ = 0;
                              self->tunnel_read_client();
                          }));
        watch_tunnel_write(tunnel_to_peer_);
    }

    void tunnel_read_peer() {
        auto self = this->shared_from_this();
        peer_->async_read_some(asio::buffer(peer_->in.data(), peer_->in.size()),
                                      immediate([self](const asio::error_code& ec, std::size_t n) {
                                          if (!self->tunnel_) return;
                                          if (ec) return self->tunnel_peer_eof();
                                          self->last_activity_ = std::chrono::steady_clock::now();
                                          self->tunnel_write_client(n);
                                      }));
    }

    void tunnel_write_client(std::size_t n) {
        tunnel_to_client_.begin(last_activity_, n);
        auto self = this->shared_from_this();
        asio::async_write(socket_, asio::buffer(peer_->in.data(), n),
                          immediate([self](const asio::error_code& ec, std::size_t) {
                              if (!self->tunnel_) return;
                              if (ec) return self->close();
                              self->tunnel_to_client_.end();
                              self->peer_->in_len = 0;
                              self->tunnel_read_peer();
                          }));
        watch_tunnel_write(tunnel_to_client_);
    }

    // The timer looks at a write that waits every kShedAfter, and at least twice within the send limit.
    std::chrono::steady_clock::duration tunnel_look() const noexcept {
        return std::min<std::chrono::steady_clock::duration>(kShedAfter, tunnel_send_limit_ / 2);
    }

    // After a write was started: one that did not complete at once is timed. A timer that waits for the
    // idle limit is brought forward (until 0.1.0-alpha.169 it was not, and a tunnel with a tunnel_timeout
    // let go of a side that took nothing only then).
    void watch_tunnel_write(const TunnelWrite& w) {
        if (!tunnel_ || !w.out() || tunnel_send_limit_.count() == 0) return;
        const auto at = last_activity_ + tunnel_look();
        if (!tunnel_timer_ || timer_.expiry() > at) arm_tunnel_timer(at);
    }

    void arm_tunnel_timer(std::chrono::steady_clock::time_point at) {
        tunnel_timer_ = true;
        auto self = this->shared_from_this();
        timer_.expires_at(at);
        timer_.async_wait([self](const asio::error_code& ec) {
            if (ec) return;  // cancelled
            if (!self->lowest().is_open() || self->handed_over_) return;
            self->tunnel_tick();
        });
    }

    // A side that took nothing of a waiting write for the send limit ends the tunnel, said at info with its
    // direction; so does the idle limit. Otherwise the timer waits for its next look, or stops.
    void tunnel_tick() {
        using clock = std::chrono::steady_clock;
        tunnel_timer_ = false;
        if (!tunnel_) return;
        const clock::time_point now = clock::now();
        clock::time_point next = clock::time_point::max();
        for (TunnelWrite* w : {&tunnel_to_client_, &tunnel_to_peer_}) {
            if (!w->out() || tunnel_send_limit_.count() == 0) continue;
            const bool client = w == &tunnel_to_client_;
            if (w->took(static_cast<int>(client ? lowest().native_handle() : peer_->sock().native_handle()), now)) {
                last_activity_ = now;  // bytes move: not idle either
            } else if (now - w->since >= tunnel_send_limit_) {
                log_tunnel_stalled(client ? "client" : "origin", w->bytes);
                close();
                return;
            }
            next = std::min({next, w->since + tunnel_send_limit_, now + tunnel_look()});
        }
        if (tunnel_idle_.count() > 0) {
            if (now - last_activity_ >= tunnel_idle_) {
                close();
                return;
            }
            next = std::min(next, last_activity_ + tunnel_idle_);
        }
        if (next != clock::time_point::max()) arm_tunnel_timer(next);
    }

    void log_tunnel_stalled(const char* side, std::size_t bytes) {
        ErrorLog* log = dispatcher_.error_log();
        if (!log || !log->enabled(LogLevel::info)) return;
        fill_connection_info();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(tunnel_send_limit_).count();
        log->info("tunnel of " + (site_ && !site_->server_names.empty() ? site_->server_names.front() : std::string("-")) + " for " + (tunnel_unlogged_ ? std::string("-") : remote_) +
                  " closed: the " + side + " took nothing for " + (ms % 1000 == 0 ? std::to_string(ms / 1000) + " s" : std::to_string(ms) + " ms") +
                  ", a write of " + std::to_string(bytes) + " bytes waiting (proxy.send_timeout)");
    }

    void tunnel_client_eof() {
        client_eof_ = true;
        if (peer_eof_) return close();
        peer_->sock().shutdown(asio::socket_base::shutdown_send, tunnel_ec_);
    }

    void tunnel_peer_eof() {
        peer_eof_ = true;
        if (client_eof_) return close();
        if constexpr (IsTlsStream<Socket>::value) {
            close();  // TLS has no half-close worth the name: close_notify ends the session
        } else {
            lowest().shutdown(asio::ip::tcp::socket::shutdown_send, tunnel_ec_);
        }
    }

    // Routes the request and runs its handler; static completes inline, FastCGI later.
    void dispatch() {
        WorkerState& ws = worker_.state;
        const LocationConfig* loc = dispatcher_.route(*stream_, listener_->router, ws);
        site_ = static_cast<const SiteConfig*>(ws.site);
        int hops = 0;
        while (loc) {
            if (loc->kind == HandlerKind::auth) {  // [[site.auth]]: a password is verified on the pool; then route again
                handler_busy_ = true;
                const unsigned gen = ++request_gen_;
                auto self = this->shared_from_this();
                dispatcher_.start_auth(ws, worker_.ctx, [self, gen](AuthState::Result result) {
                    if (self->request_gen_ != gen) return;  // connection closed meanwhile
                    self->stream_->auth.result = result;
                    self->handler_busy_ = false;
                    self->dispatch();
                });
                return;
            }
            if (loc->kind == HandlerKind::control) {  // the control socket's API (worker 0 only)
                fill_connection_info();
                handler_busy_ = true;
                const unsigned gen = ++request_gen_;
                auto self = this->shared_from_this();
                dispatcher_.control().start(*stream_, ws, [self, gen] {
                    if (self->request_gen_ == gen) self->respond();
                });
                return;
            }
            if (loc->kind != HandlerKind::static_) {  // FastCGI or proxy: completes asynchronously
                fill_connection_info();
                handler_busy_ = true;
                const unsigned gen = ++request_gen_;
                auto self = this->shared_from_this();
                auto done = [self, gen] {
                    if (self->request_gen_ != gen) return;  // connection closed meanwhile
                    // A 101: the origin connection becomes the other end of a tunnel once
                    // the head is out (on_response_written).
                    if (self->stream_->response.upgrade && self->upstream_) self->peer_ = self->upstream_->take_connection();
                    // A streamed answer keeps its exchange until it is written: the slow tick then
                    // watches the client while it streams, and the idle timer sees it wait on the origin.
                    if (!std::holds_alternative<std::unique_ptr<StreamBody>>(self->stream_->response.body)) self->release_upstream();
                    self->respond();
                };
                if (loc->kind == HandlerKind::httparena) {
                    // The benchmark handler answers before it returns, or from a body read
                    // that this connection itself completes (or cancels at close, while it
                    // is alive): the continuation needs no owning reference and, trivially
                    // copyable, sits in the std::function's own storage. No allocation.
                    dispatcher_.httparena().start(*stream_, *loc, ws, [this, gen] {
                        if (request_gen_ == gen) respond();
                    });
                    return;
                }
                const auto* site = static_cast<const SiteConfig*>(ws.site);
                if (loc->kind == HandlerKind::fastcgi) dispatcher_.fcgi().start(*stream_, *site, *loc, ws, worker_.upstream_pool, upstream_, std::move(done));
                else if (loc->kind == HandlerKind::cgi) dispatcher_.cgi().start(*stream_, *site, *loc, ws, worker_.upstream_pool, upstream_, std::move(done));
                else dispatcher_.proxy().start(*stream_, *loc, ws, worker_.upstream_pool, upstream_, std::move(done));
                if (ws.rule_hop) [[unlikely]] {  // no script, and a no_file rule took the path: its result is routed like a fallback
                    handler_busy_ = false;
                    loc = dispatcher_.rule_hop(*stream_, ws, hops);
                    continue;
                }
                // Still this request's (answered at once, the next one may have begun): its client is watched.
                if (upstream_ && request_gen_ == gen) upstream_->on_slow(&Http1Connection::on_slow_exchange, this, gen);
                return;
            }
            loc = dispatcher_.serve_static(*stream_, *loc, ws, hops);
        }
        respond();
    }

    // The response is filled in: apply connection policy and hand it to the writer.
    void respond() {
        if (handler_busy_) {
            // The application is done and it is the client's turn, so its clock starts, as HTTP/2 does it: it
            // held the request's arrival, and a page of up to about 80 KB, one write, was cut by an idle check that
            // came while a slow client was taking it (0.1.0-alpha.167 and before). An answer made at once, a
            // file, has read the clock already.
            handler_busy_ = false;
            touch();
        }
        Response& r = stream_->response;
        if (live_->max_requests_per_connection != 0 && ++requests_served_ >= live_->max_requests_per_connection)
            r.keep_alive = false;  // cap reached: this is the last response
        if (retire_) r.keep_alive = false;  // the listener left the configuration
        // A client waiting for "100 Continue" that gets a final answer instead will not send
        // the body, so there is nothing to drain: close after the response (RFC 9110 10.1.1).
        if (body_pending_ && expect_continue_ && !continue_sent_ && consumed_ >= in_len_) r.keep_alive = false;
        r.alt_svc_line = listener_->alt_svc_line;  // the way to HTTP/3 (design-http3 7.4), prebuilt for the writer
        responding_ = true;
        head_out_ = true;
        writer_.write(*stream_, worker_.state);
    }

    // "PRI * HTTP/2.0" is the only request line that parses as an unsupported version: with
    // "h2c" in [server] protocols and the full 24-byte preface present (or still arriving)
    // the connection becomes an Http2Connection with the bytes read so far. Nothing on the
    // HTTP/1 request path changes: this sits behind the 505 branch.
    bool try_h2c() {
        if constexpr (IsLocalSocket<Socket>::value || IsTlsStream<Socket>::value) {
            return false;
        } else {
            // Never with a read out (a client watch still pending): the socket would move to the
            // HTTP/2 connection with this connection's read queued on it.
            if (!listener_->h2c || upstream_ || responding_ || read_pending_) return false;
            const std::string_view have(in_.data(), std::min(in_len_, h2::kPreface.size()));
            if (h2::kPreface.substr(0, have.size()) != have) return false;
            if (in_len_ < h2::kPreface.size()) {
                do_read();
                return true;
            }
            switch_to_http2();
            return true;
        }
    }

    // Hands the socket and whatever was read to a new HTTP/2 connection; this object is
    // then only waiting for its last handlers to run out.
    void switch_to_http2() {
        if constexpr (IsLocalSocket<Socket>::value) {
            return;
        } else {
            timer_.cancel();
            auto c = std::make_shared<h2::Http2Connection<Socket>>(std::move(socket_), worker_, gen_, listener_, cfg_, dispatcher_,
                                                                   cert_names_, std::string_view(in_.data(), in_len_));
            in_len_ = 0;
            handed_over_ = true;
            c->start();
        }
    }

    // Client address and listener for handlers that need them (FastCGI params), once.
    void fill_connection_info() {
        if (!stream_->conn.local_port) {
            stream_->conn.local_address = listener_->address_text;
            stream_->conn.local_port = listener_->port;
            stream_->conn.tls = IsTlsStream<Socket>::value;
            stream_->conn.cert = cert_names_.get();
        }
        ensure_remote();
        stream_->conn.remote_address = remote_;
        stream_->conn.remote_port = remote_port_;
    }

    // The peer, once per connection: its text for the logs, its port and its parsed address
    // together, whichever asks first (the access log asks for a request that needed nothing
    // else; before 2026-10-07 it filled the text alone, and a later forwarded step found the
    // text set and judged the peer from an unset address).
    void ensure_remote() {
        if (!remote_.empty()) return;
        if constexpr (IsLocalSocket<Socket>::value) {
            remote_ = "local";
        } else {
            asio::error_code ec;
            const auto ep = have_peer_ep_ ? peer_ep_ : lowest().remote_endpoint(ec);
            // An IPv4 client of a dual-stack listener is its IPv4 address (net/cidr.hpp unmapped).
            if (!ec) remote_addr_ = unmapped(ep.address());
            remote_ = ec ? std::string("-") : remote_addr_.to_string();
            remote_port_ = ec ? 0 : ep.port();
        }
    }

    // Protocol-level error: answer, drop whatever is buffered, close.
    // A request that did not parse: why, and its first line hex-escaped and capped, so a corrupted line is told
    // apart from a client's odd choice (and a bug like the one settle_read fixes is diagnosed from the log rather
    // than suspected). The site is the one whose access log has the request's line.
    void log_bad_request() {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn)) {
            fill_connection_info();
            const Request& req = stream_->request;
            log->warn(refused_text(*stream_, listener_->router.site(req.host), worker_.state, req.refused,
                                   escape_line(std::string_view(in_.data(), in_len_))));
        }
    }
    // A body above the site's limit, in the error log with the fix (config.hpp).
    void log_body_refused(const SiteConfig* site, std::uint64_t bytes, bool at_least) {
        if (ErrorLog* log = dispatcher_.error_log(); log && log->enabled(LogLevel::warn)) {
            fill_connection_info();
            // No client address for a path the site keeps out of its logs (access_log_exclude_paths).
            const bool unlogged = log_exclude::excluded(site, stream_->request.target, worker_.state.log_path);
            log->warn(body_refused_text(site, visitor(stream_->conn, unlogged ? std::string_view("-") : std::string_view(remote_)), bytes, body_limit_, at_least));
        }
    }
    // A chunked body that passed the limit while the handler read it (a declared one is
    // refused before the handler runs): 413 and close, logged as such, and whatever the
    // handler answers after the read error is dropped (request_gen_). Before 2026-09-27 the
    // connection closed with no answer and the access log said 200. A chunked body whose
    // framing is broken gets 400 the same way, as nginx answers it (0.1.0-alpha.120; alpha.119
    // logged the 400 and closed without it). When an answer is already on its way, closing is all
    // there is, and when the body is being drained after one, the end of the connection behind it.
    void refuse_body(int status) {
        if (responding_) {
            unsent_status_ = status;
            close();
            return;
        }
        if (!handler_busy_) return linger();
        if constexpr (!IsLocalSocket<Socket>::value)
            if (status == 413) log_body_refused(site_, body_read_, true);
        ++request_gen_;
        if (upstream_) {
            upstream_->cancel();
            release_upstream();
        }
        handler_busy_ = false;
        worker_.state.now = std::time(nullptr);
        dispatcher_.static_handler().error(*stream_, status, false);
        responding_ = true;
        head_out_ = true;
        writer_.write(*stream_, worker_.state);
    }
    static std::string escape_line(std::string_view bytes) {
        std::string out;
        std::size_t shown = 0;
        for (unsigned char c : bytes) {
            if (c == '\r' || c == '\n') break;
            if (++shown > 200) { out += "..."; break; }
            if (c >= 0x20 && c < 0x7f && c != '\\') out.push_back(static_cast<char>(c));
            else { char h[5]; std::snprintf(h, sizeof h, "\\x%02x", c); out += h; }
        }
        return out;
    }

    // `site` when the request's site is known (a 413 for its body limit), so the line goes to
    // that site's access log; a request that did not parse has none.
    void fail_request(int status, const SiteConfig* site = nullptr) {
        worker_.state.now = std::time(nullptr);
        request_logged_ = false;
        worker_.state.site = site;
        site_ = site;
        dispatcher_.static_handler().error(*stream_, status, false);
        consumed_ = in_len_;
        body_pending_ = false;
        head_out_ = true;
        responding_ = true;  // bytes that arrive while it goes out are not parsed over it (on_read)
        writer_.write(*stream_, worker_.state);
    }

    // Decodes body bytes from `avail` into buf. Sets used/produced; returns true at the end
    // of the body. Errors (framing, size limit) are reported in ec.
    bool decode_body(std::string_view avail, char* buf, std::size_t len, std::size_t& used, std::size_t& produced,
                     std::error_code& ec) noexcept {
        if (body_chunked_) {
            const ChunkedDecoder::Status st = chunked_.decode(avail, used, buf, len, produced);
            body_read_ += produced;
            if (st == ChunkedDecoder::Status::error || !chunked_.trailers_valid()) {  // RFC 9112 2.2; any line was a trailer until 0.1.0-alpha.174
                ec = make_error_code(BodyError::malformed);
                return false;
            }
            if (body_read_ > body_limit_) {
                ec = make_error_code(BodyError::too_large);
                return false;
            }
            return st == ChunkedDecoder::Status::done;
        }
        const std::uint64_t remaining = body_total_ - body_read_;
        used = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, std::min(avail.size(), len)));
        std::memcpy(buf, avail.data(), used);
        produced = used;
        body_read_ += used;
        return body_read_ == body_total_;
    }

    // Discards the rest of a body the handler did not read, then continues with the next
    // request. Runs after the response so the client is not kept waiting for its answer.
    void drain() {
        if (drain_.empty()) drain_.resize(kDrainChunk);
        auto self = this->shared_from_this();
        read_body(drain_.data(), drain_.size(), [self](std::error_code ec, std::size_t n) {
            if (ec) return;  // read_body ended the connection
            if (n == 0 && !self->body_pending_) {
                self->compact();
                self->take_next();
                self->after_response();
                return;
            }
            self->drain();
        });
    }

    // Drops the consumed prefix of the receive buffer (head and body bytes already used).
    void compact() noexcept {
        assert(consumed_ <= in_len_);
        if (consumed_ == 0) return;
        if (consumed_ < in_len_) std::memmove(in_.data(), in_.data() + consumed_, in_len_ - consumed_);
        in_len_ -= consumed_;
        consumed_ = 0;
        assert(!read_pending_ || read_at_ >= in_len_);  // a pending read lands at or past the end; settle_read moves it
    }

    void after_response() {
        // Fairness: inline completions let a connection whose client answers instantly serve
        // request after request without returning to the event loop, starving the other
        // connections on this worker (seen as 2 s timeouts on Linux loopback). Every
        // kInlineBudget responses, hand the continuation back to the loop.
        if (++inline_runs_ >= kInlineBudget) {
            inline_runs_ = 0;
            auto self = this->shared_from_this();
            asio::post(worker_.ctx, [self] { self->next_request(); });
            return;
        }
        next_request();
    }

    void next_request() {
        if (in_len_ > 0) process();  // pipelined request already buffered
        else do_read();
    }

    Socket socket_;
    Worker& worker_;
    std::shared_ptr<const Generation> gen_;  // the configuration this connection serves from (kept alive by it)
    const Listener* listener_;               // in gen_
    std::shared_ptr<const CertNames> cert_names_;  // TLS: the certificate presented at the handshake, for the connection's life
    // The control socket carries uploads ([control] upload_max); a site has its own
    // max_body_size or the server's. One router lookup by Host, only when a body is announced.
    std::size_t body_limit(std::string_view host) const noexcept {
        if constexpr (IsLocalSocket<Socket>::value) {
            return live_->control.upload_max;
        } else {
            const SiteConfig* site = listener_->router.site(host);
            return site ? body_limit_of(*site, *live_) : live_->max_body_size;
        }
    }
    std::size_t body_limit_ = 0;

    const Config* live_;                     // gen_->cfg: sites, limits, trusted proxies (reloadable)
    bool retire_ = false;                    // the listener left the configuration: close after this response
    bool handed_over_ = false;               // the socket now belongs to an Http2Connection
    bool shed_ = false;                      // idle: buffers dropped, waiting for readiness
    bool shedding_ = false;                  // the pending read was cancelled for that
    const Config& cfg_;                      // the boot configuration (writer settings)
    Dispatcher& dispatcher_;
    asio::steady_timer timer_;
    std::chrono::steady_clock::duration idle_timeout_;
    std::chrono::steady_clock::duration body_timeout_;
    std::chrono::steady_clock::duration timeout_ = idle_timeout_;  // the one in effect
    std::chrono::steady_clock::time_point last_activity_;
    std::vector<char> in_;
    std::size_t in_len_ = 0;
    std::size_t consumed_ = 0;  // bytes of the current request (head, then body) already used
    std::uint32_t requests_served_ = 0;
    static constexpr unsigned kInlineBudget = 8;  // responses served inline before yielding to the loop
    unsigned inline_runs_ = 0;
    unsigned inline_body_reads_ = 0;  // body reads completed since the last one that went through the loop (read_body)
    // Request body state.
    BodySource body_source_;
    bool body_pending_ = false;  // a body exists and has not been fully read
    bool handler_busy_ = false;  // an asynchronous handler (upstream, control) has the request and has not answered yet
    bool body_reading_ = false;  // a read of the request body is out: the body timeout applies, handler or not
    // A body read that found the connection's one read out already (read_body): where it wants its
    // bytes and who waits for them, until on_read() brings them.
    char* parked_buf_ = nullptr;
    std::size_t parked_len_ = 0;
    StreamBody::ReadHandler parked_handler_;
    std::size_t tunnel_peer_sent_ = 0;  // the bytes of in_ the write to a tunnel's origin carries (tunnel_write_peer)
    bool read_pending_ = false;  // one client read in flight (head, abort watch or tunnel)
    std::size_t read_at_ = 0;    // where that read delivers (in_len_ when it was armed; settle_read reconciles)
    bool responding_ = false;    // the writer is sending the response
    AckedBytes acked_;           // what the client has acknowledged of it, asked by the timer (client_took)
    std::chrono::steady_clock::time_point noted_{};  // last_activity_ at the timer's last look
    bool body_chunked_ = false;
    bool expect_continue_ = false;
    bool continue_sent_ = false;
    std::uint64_t body_total_ = 0;  // declared Content-Length
    std::uint64_t body_read_ = 0;   // decoded bytes delivered so far
    ChunkedDecoder chunked_;
    std::vector<char> drain_;  // scratch for discarding an unread body (allocated on first use)
    std::vector<char> body_buf_;  // body bytes read after the head (allocated on first use)
    std::size_t bpos_ = 0, blen_ = 0;
    std::string remote_;       // client address for the access log / handlers, resolved on first use
    AuthMemo auth_memo_;  // [[site.auth]] (core/stream.hpp)
    std::uint16_t remote_port_ = 0;
    asio::ip::address remote_addr_;
    asio::ip::tcp::endpoint peer_ep_;  // from accept(2), when the server knows it (set_peer_endpoint)
    bool have_peer_ep_ = false;
    std::string client_addr_;      // from X-Forwarded-For when the peer is a trusted proxy
    bool trusted_checked_ = false;
    bool trusted_peer_ = false;
    bool request_logged_ = false;
    bool head_out_ = false;                  // the current request's answer went to the writer
    int unsent_status_ = 499;                // the access log's status for a request ended before that
    const SiteConfig* site_ = nullptr;       // the current request's site (routing), for its access log line
    unsigned request_gen_ = 0;               // bumps per request and on close; guards late upstream callbacks
    std::shared_ptr<UpstreamRequest> upstream_;  // FastCGI/proxy exchange in flight, cancelled on close
    UpstreamConnectionPtr peer_;   // the origin side of a tunnel after a 101
    bool tunnel_ = false;
    bool client_eof_ = false;
    bool peer_eof_ = false;
    asio::error_code tunnel_ec_;
    // The tunnel's limits and its pending writes (start_tunnel).
    std::chrono::steady_clock::duration tunnel_idle_{};
    std::chrono::steady_clock::duration tunnel_send_limit_{};
    TunnelWrite tunnel_to_client_, tunnel_to_peer_;
    bool tunnel_timer_ = false;  // the timer waits for a look at a write, or for the idle limit
    bool tunnel_unlogged_ = false;  // the upgrade's path is one the site keeps out of its logs
    bool linger_ = false;        // the last answer is out and our side closed; what comes is dropped (linger)
    std::chrono::steady_clock::time_point linger_end_{};  // from here on what comes no longer counts as activity
    std::unique_ptr<Stream> stream_;  // lent by the worker; none while idle and shed (docs/design-proxy-cost.md, step 4)
    ConnectionInfo conn_info_;        // the stream's conn while it is given back
    Http1Writer<Socket, Http1Connection> writer_;  // last: it references socket_ and *this
};

}  // namespace agensio
