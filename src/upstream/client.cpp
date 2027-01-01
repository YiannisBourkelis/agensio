#include "upstream/client.hpp"

#include "core/inline_steps.hpp"
#include "core/strings.hpp"

#include "config.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <set>
#include <span>
#include <utility>

#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif

namespace agensio {

// ---- reasons ----

const char* to_string(UpstreamFailure f) noexcept {
    switch (f) {
        case UpstreamFailure::none: return "ok";
        case UpstreamFailure::connect_refused: return "connect_refused";
        case UpstreamFailure::socket_missing: return "socket_missing";
        case UpstreamFailure::socket_permission: return "socket_permission";
        case UpstreamFailure::connect_error: return "connect_error";
        case UpstreamFailure::connect_timeout: return "connect_timeout";
        case UpstreamFailure::pool_saturated: return "pool_saturated";
        case UpstreamFailure::queue_timeout: return "queue_timeout";
        case UpstreamFailure::send_timeout: return "send_timeout";
        case UpstreamFailure::read_timeout: return "read_timeout";
        case UpstreamFailure::closed_early: return "closed_early";
        case UpstreamFailure::primary_script_unknown: return "primary_script_unknown";
        case UpstreamFailure::bad_response_head: return "bad_response_head";
        case UpstreamFailure::head_too_large: return "head_too_large";
        case UpstreamFailure::protocol_error: return "protocol_error";
        case UpstreamFailure::spill_error: return "spill_error";
        case UpstreamFailure::tls_error: return "tls_error";
        case UpstreamFailure::short_body: return "short_body";
    }
    return "unknown";
}

namespace {
std::string duration_text(std::chrono::milliseconds d) {
    const auto ms = d.count();
    return ms % 1000 == 0 ? std::to_string(ms / 1000) + " s" : std::to_string(ms) + " ms";
}
}  // namespace

// Until 0.1.0-alpha.143 a CGI refusal named cgi.max_connections when the queue had refused it, and
// the queue's timeout and the head limit named no key (the alpha.142 report, F4); a proxy's none.
std::string limit_text(UpstreamFailure f, const UpstreamOptions& o, std::string_view table, std::string_view busy) {
    const std::string t(table);
    const std::string running = " behind the " + std::string(busy) + " busy on this worker (" + t + ".max_connections = " +
                                std::to_string(o.max_connections) + ")";
    switch (f) {
        case UpstreamFailure::pool_saturated:
            return ": the queue was full (" + t + ".queue_depth = " + std::to_string(o.queue_depth) + ")" + running;
        case UpstreamFailure::queue_timeout: return ": waited " + t + ".queue_wait (" + duration_text(o.queue_wait) + ")" + running;
        case UpstreamFailure::head_too_large:
            return ": the head is larger than " + t + ".head_max (" + std::to_string(o.head_max) + " bytes)";
        default: return {};
    }
}

std::string bad_status_text(int status) {
    if (status >= 200 && status <= 599) return {};
    return ": the script answered Status: " + std::to_string(status) + ", and an answer's status is 200 to 599 (RFC 9110 15)";
}

// Passive health counts a member that cannot be reached or does not answer as HTTP. Never agensio's
// own verdict on one exchange: its queue, its temp file, and its head_max. An answer whose head is
// over the limit came at once and in HTTP, from a member that is up, and every other member would
// answer that path the same: until 0.1.0-alpha.144 it counted, so three such answers a member took
// healthy members out of rotation for fail_timeout (the alpha.143 report, N4; nginx counts it too,
// as an invalid header).
bool counts_against_origin(UpstreamFailure f) noexcept {
    return f != UpstreamFailure::pool_saturated && f != UpstreamFailure::queue_timeout && f != UpstreamFailure::spill_error &&
           f != UpstreamFailure::head_too_large && f != UpstreamFailure::short_body;
}

int status_for(UpstreamFailure f) noexcept {
    switch (f) {
        case UpstreamFailure::pool_saturated:
        case UpstreamFailure::queue_timeout: return 503;
        case UpstreamFailure::connect_timeout:
        case UpstreamFailure::send_timeout:
        case UpstreamFailure::read_timeout: return 504;
        default: return 502;
    }
}

// ---- address ----

bool parse_upstream_address(std::string_view text, UpstreamAddress& out, std::string& error) {
    out = UpstreamAddress{};
    if (text.empty()) {
        error = "empty upstream address";
        return false;
    }
    if (text.starts_with("unix:") || text.front() == '/') {
        out.unix = true;
        out.path = std::string(text.starts_with("unix:") ? text.substr(5) : text);
        if (out.path.empty() || out.path.front() != '/') {
            error = "unix socket path must be absolute: '" + std::string(text) + "'";
            return false;
        }
#ifndef _WIN32
        // What a socket address holds (sun_path less its NUL): asio's endpoint throws on a longer one,
        // which on a worker ended the server at the first request (2026-11-07). Refused at load instead.
        if (constexpr std::size_t max = sizeof(sockaddr_un{}.sun_path) - 1; out.path.size() > max) {
            error = "unix socket path " + out.path + " is " + std::to_string(out.path.size()) + " bytes, more than the " +
                    std::to_string(max) + " a unix socket's path holds";
            return false;
        }
#endif
        out.key = "unix:" + out.path;
        return true;
    }
    std::string_view host, port;
    if (text.front() == '[') {
        const std::size_t close = text.find(']');
        if (close == std::string_view::npos || close + 1 >= text.size() || text[close + 1] != ':') {
            error = "expected [ipv6]:port in '" + std::string(text) + "'";
            return false;
        }
        host = text.substr(1, close - 1);
        port = text.substr(close + 2);
    } else {
        const std::size_t colon = text.rfind(':');
        if (colon == std::string_view::npos || colon == 0) {
            error = "expected host:port or unix:/path in '" + std::string(text) + "'";
            return false;
        }
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
    }
    asio::error_code ec;
    const auto addr = asio::ip::make_address(std::string(host), ec);
    if (ec) {
        error = "upstream host must be an IP literal (names are resolved in a later phase): '" + std::string(host) +
                "'";
        return false;
    }
    unsigned p = 0;
    for (char c : port) {
        if (c < '0' || c > '9' || (p = p * 10 + static_cast<unsigned>(c - '0')) > 65535) {
            error = "bad port in '" + std::string(text) + "'";
            return false;
        }
    }
    if (p == 0 || port.empty()) {
        error = "bad port in '" + std::string(text) + "'";
        return false;
    }
    out.host = addr.to_string();
    out.port = static_cast<std::uint16_t>(p);
    out.key = (addr.is_v6() ? "[" + out.host + "]" : out.host) + ":" + std::to_string(p);
    return true;
}

// ---- config-time check ----

std::vector<std::string> check_upstreams(const Config& cfg) {
    // All at once, 256 connections at a time with a second for each lot and five in all: one after another, each silent one
    // took a second, and about ninety passed the time systemd gives a start.
    constexpr std::size_t kLot = 256;
    constexpr int kLots = 5;
    struct Ask {
        const UpstreamAddress* address;
        std::string who;  // "fastcgi upstream KEY (site location '/x')"
        bool fcgi;
        std::optional<asio::generic::stream_protocol::socket> socket;
        asio::error_code ec = asio::error::timed_out;
    };
    std::vector<Ask> asks;
    std::set<std::string_view> seen;
    for (const auto& site : cfg.sites)
        for (const auto& loc : site.locations) {
            if (loc.kind == HandlerKind::static_ || loc.kind == HandlerKind::cgi) continue;
            const bool fcgi = loc.kind == HandlerKind::fastcgi;
            for (const UpstreamAddress& a : fcgi ? loc.fastcgi.addresses : loc.proxy.addresses)
                if (seen.insert(a.key).second)
                    asks.push_back({&a, std::string(fcgi ? "fastcgi" : "proxy") + " upstream " + a.key + " (" + site.server_names.front() + " location '" + loc.path + "')", fcgi, {}});
        }
    std::vector<std::string> warnings;
    for (std::size_t from = 0; from < asks.size(); from += kLot) {
        if (from == kLot * kLots) {
            warnings.push_back(std::to_string(asks.size() - from) + " more upstreams were not asked: the first " + std::to_string(from) + " took this check's time");
            break;
        }
        asio::io_context ctx;
        const std::span<Ask> lot = std::span(asks).subspan(from, std::min(kLot, asks.size() - from));
        for (Ask& ask : lot) {
            const UpstreamAddress& a = *ask.address;
            auto& s = ask.socket.emplace(ctx);
            const auto connect = [&](const auto& ep) {
                asio::error_code ec;
                s.open(asio::generic::stream_protocol(ep.protocol()), ec);
                if (ec) ask.ec = ec;
                else s.async_connect(ep, [&ask](const asio::error_code& e) { ask.ec = e; });
            };
            if (!a.unix) connect(asio::ip::tcp::endpoint(asio::ip::make_address(a.host), a.port));
#ifdef ASIO_HAS_LOCAL_SOCKETS
            else connect(asio::local::stream_protocol::endpoint(a.path));
#else
            else ask.ec = asio::error::operation_not_supported;
#endif
        }
        ctx.run_for(std::chrono::seconds(1));
        for (Ask& ask : lot) {
            ask.socket.reset();
            const asio::error_code ec = ask.ec;
            if (!ec) continue;
            std::string hint = ec.message();
            const bool os = ec.category() == asio::system_category() || ec.category() == std::system_category();
            const int v = os ? ec.value() : 0;
            if (v == ENOENT) hint += ask.fcgi ? "; is php-fpm running and is its `listen` this path?" : "; is the upstream running?";
            else if (v == EACCES || v == EPERM) hint += "; check the socket's owner, group and mode";
            else if (v == ECONNREFUSED) hint += "; nothing is listening there";
            warnings.push_back(ask.who + ": " + hint);
        }
    }
    return warnings;
}

// ---- pool ----

std::size_t UpstreamPool::limit_for(const UpstreamOptions& opts, bool priority) noexcept {
    if (priority) return opts.max_connections;
    const auto reserved = static_cast<std::size_t>(static_cast<double>(opts.max_connections) * opts.priority_reserve);
    return opts.max_connections > reserved ? opts.max_connections - reserved : 0;
}

void UpstreamConnection::Drop::operator()(UpstreamConnection* c) const {
    std::unique_ptr<UpstreamConnection> gone(c);
    bool out = gone->writing;
#ifdef AGENSIO_HAS_TLS
    out = out || gone->tls;
#endif
    if (!out) return;
    asio::error_code ec;
    gone->sock().close(ec);
    const auto loop = gone->sock().get_executor();  // before the connection moves: arguments have no order
    asio::post(loop, [gone = std::move(gone)] {});
}

UpstreamConnectionPtr UpstreamPool::fresh() { return UpstreamConnectionPtr(std::make_unique<UpstreamConnection>(ctx_).release()); }

void UpstreamPool::lend_buffer(UpstreamConnection& c) {
    if (c.in.size() >= kReadBuffer) return;
    if (c.in.empty() && !spares_.empty()) {  // a spare keeps its size: no allocation, nothing zeroed
        c.in = std::move(spares_.back());
        spares_.pop_back();
        return;
    }
    c.in.resize(kReadBuffer);
}

void UpstreamPool::take_buffer(UpstreamConnection& c) noexcept {
    c.in_len = 0;
    // Only a buffer of the one size is kept (one that grew for a huge record is freed), and never
    // more than the spares hold room for, reserved at construction: no allocation here.
    if (c.in.size() == kReadBuffer && spares_.size() < kSpareBuffers) spares_.push_back(std::move(c.in));
    c.in = std::vector<char>();
}

void UpstreamPool::acquire(const std::string& key, const UpstreamOptions& opts, bool priority,
                           std::shared_ptr<UpstreamRequest> req) {
    Upstream& u = upstreams_[key];
    if (u.active < limit_for(opts, priority)) {
        grant(key, opts, u, Waiter{std::move(req), priority});
        return;
    }
    if (u.queue.size() >= opts.queue_depth) {
        req->on_queue_refused(UpstreamFailure::pool_saturated);
        return;
    }
    u.queue.push_back(Waiter{std::move(req), priority});
}

// A connection of the shared store whose peer went away (an origin closed its idle side) is found here, where
// another can take its place, with one non-blocking peek: a closed peer reads as 0, an alive one as EAGAIN, and
// pending bytes on an idle connection are a protocol violation either way. Every kept connection is read by its
// exchange before a request is written to it (send_on_kept); a peek for each would be one more system call, 6 %
// of a small proxied request (bench/results/proxy-count-20261228-134452.md).
static bool fd_alive(int fd) noexcept {
#ifdef _WIN32
    (void)fd;
    return true;
#else
    char byte;
    const ssize_t n = ::recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
#endif
}

void UpstreamPool::grant(const std::string& key, const UpstreamOptions& opts, Upstream& u, Waiter w) {
    ++u.active;
    UpstreamConnectionPtr c;
    const bool shared = opts.shared_pool && shared_ != nullptr;
    const auto now = shared ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
    if (shared) {
        if (!u.store) u.store = &shared_->entry(key);
        // Dense: this worker's requests to the origin come less than kDenseGap apart on average.
        // An average over the last eight or so, not the last gap alone: of requests arriving at
        // random 23 ms apart one in twenty-three follows its predecessor within a millisecond,
        // and each such pair kept a connection in this worker for a tick, out of the others'
        // reach (measured: 9,585 connections to 2,000 origins where one pool needs 5,300).
        // One gap counts for at most sixteen thresholds: a pause makes the origin sparse at once,
        // and about twenty requests in a row make it dense again.
        const auto gap = std::min<std::chrono::nanoseconds>(now - u.last_grant, kDenseGap * 16);
        u.gap += (gap - u.gap) / 8;
        u.dense = u.gap < kDenseGap;
        u.last_grant = now;
    }
    if (!u.idle.empty()) {
        c = std::move(u.idle.back());
        u.idle.pop_back();
        c->reused = true;
    }
    if (!c && shared && u.store->idle() != 0) c = adopt(u, now);  // an empty entry costs this one load
    if (!c) c = fresh();
    w.req->on_slot(std::move(c));
}

UpstreamConnectionPtr UpstreamPool::adopt(Upstream& u, std::chrono::steady_clock::time_point now) {
    SharedPool::Idle got;
    while (shared_->take(*u.store, got, now)) {
        // One that sat for more than a tick is checked before a request is written to it, as a
        // worker's own is: the origin may have closed it.
        if (now - got.released_at > kTick && !fd_alive(got.fd)) {
            u.store->note_dead();
            SharedPool::close(got);
            continue;
        }
        auto c = fresh();
        asio::error_code ec;
        c->socket.assign(asio::generic::stream_protocol(got.family, got.family == AF_UNIX ? 0 : IPPROTO_TCP), got.fd, ec);
        if (ec) {
            SharedPool::close(got);
            continue;
        }
        c->family = got.family;
#ifdef AGENSIO_HAS_TLS
        if (got.tls) c->tls = std::make_unique<BasicTlsStream<UpstreamConnection::Socket>>(std::move(c->socket), static_cast<SSL*>(got.tls));
#endif
        c->reused = true;  // a retry candidate if the origin closed it meanwhile, as any kept connection
        c->released_at = got.released_at;
        return c;
    }
    return nullptr;
}

bool UpstreamPool::donate(Upstream& u, UpstreamConnectionPtr conn, std::size_t max_idle, std::chrono::milliseconds idle_timeout) {
    SharedPool::Idle out;
    out.family = conn->family;
    out.released_at = conn->released_at;
    asio::error_code ec;
#ifdef AGENSIO_HAS_TLS
    if (conn->tls) {
        if (!conn->tls->shed()) return false;  // bytes of a record wait: not a connection to keep
        out.fd = conn->tls->lowest_layer().release(ec);
        if (ec) return false;
        out.tls = conn->tls->detach();
    } else
#endif
    {
        out.fd = conn->socket.release(ec);
        if (ec) return false;
    }
    shared_->give(*u.store, out, max_idle, idle_timeout);
    gave_ = true;
    return true;
}

void UpstreamPool::release(const std::string& key, const UpstreamOptions& opts, UpstreamConnectionPtr conn) {
    Upstream& u = upstreams_[key];
    if (u.active > 0) --u.active;
    if (conn) take_buffer(*conn);  // kept or not, its read buffer goes back to the worker
    const bool shared = opts.shared_pool && shared_ != nullptr && conn && conn->family != 0;
    if (shared && !u.store) u.store = &shared_->entry(key);
    if (conn && conn->sock().is_open() && shared && !u.dense) {
        // An origin this worker asks seldom: its connection belongs to no worker while idle.
        conn->released_at = std::chrono::steady_clock::now();
        if (donate(u, std::move(conn), opts.max_idle, opts.idle_timeout)) arm_tick();  // the ticks sweep the store
    } else if (conn && conn->sock().is_open() && u.idle.size() < opts.max_idle) {
        conn->reused = false;
        conn->in_len = 0;
        conn->released_at = std::chrono::steady_clock::now();
        u.idle.push_back(std::move(conn));
        u.idle_timeout = opts.idle_timeout;
        u.max_idle = shared ? opts.max_idle : 0;  // non-zero marks an upstream whose idle ones the tick hands on
        if (opts.idle_timeout.count() > 0 || shared) arm_tick();  // the tick closes it, or hands it to the store
    }
    // Next in line: a priority waiter first, else the oldest one the limit allows.
    for (auto it = u.queue.begin(); it != u.queue.end(); ++it) {
        if (!it->priority) continue;
        if (u.active >= limit_for(opts, true)) return;
        Waiter w = std::move(*it);
        u.queue.erase(it);
        grant(key, opts, u, std::move(w));
        return;
    }
    if (!u.queue.empty() && u.active < limit_for(opts, false)) {
        Waiter w = std::move(u.queue.front());
        u.queue.pop_front();
        grant(key, opts, u, std::move(w));
    }
}

void UpstreamPool::dequeue(const std::string& key, const UpstreamRequest* req) noexcept {
    auto it = upstreams_.find(key);
    if (it == upstreams_.end()) return;
    auto& q = it->second.queue;
    for (auto w = q.begin(); w != q.end(); ++w)
        if (w->req.get() == req) {
            q.erase(w);
            return;
        }
}

void UpstreamPool::arm_tick() {
    if (ticking_) return;
    ticking_ = true;
    tick_.expires_after(kTick);
    tick_.async_wait([this](const asio::error_code& ec) {
        if (!ec) tick();
    });
}

void UpstreamPool::watch(UpstreamRequest* req) {
    req->watch_index = watched_.size();
    watched_.push_back(req);
    arm_tick();
}

void UpstreamPool::unwatch(UpstreamRequest* req) noexcept {
    const std::size_t i = req->watch_index;
    if (i == SIZE_MAX) return;
    UpstreamRequest* last = watched_.back();
    watched_.pop_back();
    if (last != req) {  // the last entry takes the freed slot
        watched_[i] = last;
        last->watch_index = i;
    }
    req->watch_index = SIZE_MAX;
}

// Kept connections idle past their upstream's idle_timeout are closed here, from the same
// tick that watches deadlines: the oldest sit at the front of the list (release appends,
// grant takes from the back), so the scan stops at the first one still young enough.
bool UpstreamPool::sweep_idle(std::chrono::steady_clock::time_point now) {
    bool any = false;
    for (auto& [key, u] : upstreams_) {
        if (u.idle.empty()) continue;
        if (u.idle_timeout.count() > 0) {
            std::size_t n = 0;
            while (n < u.idle.size() && now - u.idle[n]->released_at > u.idle_timeout) ++n;
            if (n) u.idle.erase(u.idle.begin(), u.idle.begin() + static_cast<std::ptrdiff_t>(n));  // closed with the objects
        }
        // pool = "shared": what sat here for a tick goes to the store (the origin was dense on this
        // worker and went quiet), oldest first so the store keeps their order.
        if (u.max_idle != 0 && u.store && shared_) {
            std::size_t n = 0;
            while (n < u.idle.size() && now - u.idle[n]->released_at > kTick) ++n;
            for (std::size_t i = 0; i < n; ++i) donate(u, std::move(u.idle[i]), u.max_idle, u.idle_timeout);
            if (n) u.idle.erase(u.idle.begin(), u.idle.begin() + static_cast<std::ptrdiff_t>(n));
        }
        any = any || (!u.idle.empty() && (u.idle_timeout.count() > 0 || u.max_idle != 0));
    }
    // The store's expired connections are closed by whichever worker's tick comes first each second;
    // a worker that gave to it keeps ticking until it is empty, so a quiet store empties.
    if (shared_ && gave_) {
        if (shared_->sweep_due(now)) shared_->sweep(now);
        if (shared_->idle_total() != 0) any = true;
        else gave_ = false;
    }
    return any;
}

void UpstreamPool::tick() {
    const auto now = std::chrono::steady_clock::now();
    // An overdue exchange unwatches itself (swap-remove), so the slot is re-examined.
    for (std::size_t i = 0; i < watched_.size();) {
        UpstreamRequest* r = watched_[i];
        r->on_tick(now);
        if (i < watched_.size() && watched_[i] == r) {
            r->notify_slow(now);  // still in flight after a tick: the client gets watched
            ++i;
        }
    }
    const bool idle_left = sweep_idle(now);
    if (watched_.empty() && !idle_left) {
        ticking_ = false;
        return;
    }
    tick_.expires_after(kTick);
    tick_.async_wait([this](const asio::error_code& ec) {
        if (!ec) tick();
    });
}

std::size_t UpstreamPool::pick(const std::vector<UpstreamAddress>& group, const UpstreamOptions& opts,
                               std::size_t after, unsigned tried_mask) {
    const std::size_t n = group.size();
    if (n == 0) return SIZE_MAX;
    const auto now = std::chrono::steady_clock::now();
    std::size_t start;
    if (after == SIZE_MAX) {
        unsigned& pos = rotation_[&group];
        start = pos % n;
        pos = static_cast<unsigned>((start + 1) % n);
    } else {
        start = (after + 1) % n;
    }
    std::size_t fallback = SIZE_MAX;  // when every member is down: the one marked longest ago
    for (std::size_t k = 0; k < n; ++k) {
        const std::size_t i = (start + k) % n;
        if (i < 32 && (tried_mask & (1u << i))) continue;
        const Health& h = health(group[i]);
        if (h.down_until <= now) return i;
        if (fallback == SIZE_MAX || h.marked < health(group[fallback]).marked) fallback = i;
    }
    (void)opts;
    return fallback;
}

void UpstreamPool::mark_failure(const UpstreamAddress& a, const UpstreamOptions& opts, std::string& note) {
    Health& h = health(a);
    const auto now = std::chrono::steady_clock::now();
    if (++h.failures >= opts.max_fails && h.down_until <= now) {
        h.down_until = now + opts.fail_timeout;
        h.marked = now;
        note = a.key + " marked down for " + std::to_string(opts.fail_timeout.count() / 1000) + " s after " +
               std::to_string(h.failures) + " failure(s)";
    }
}

#ifdef AGENSIO_HAS_TLS
asio::ssl::context* UpstreamPool::tls_context(const TlsClientConfig& tc, std::string& error) {
    auto it = tls_contexts_.find(tc.key());
    if (it != tls_contexts_.end()) return it->second.get();
    auto ctx = std::make_unique<asio::ssl::context>(asio::ssl::context::tls_client);
    asio::error_code ec;
    ctx->set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                     asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 | asio::ssl::context::no_tlsv1_1);
    if (tc.verify) {
        if (tc.ca_file.empty()) ctx->set_default_verify_paths(ec);
        else ctx->load_verify_file(tc.ca_file, ec);
        if (ec) {
            error = "cannot load the CA bundle " + (tc.ca_file.empty() ? std::string("(system store)") : tc.ca_file) +
                    ": " + ec.message();
            return nullptr;
        }
        ctx->set_verify_mode(asio::ssl::verify_peer);
    } else {
        ctx->set_verify_mode(asio::ssl::verify_none);
    }
    return (tls_contexts_[tc.key()] = std::move(ctx)).get();
}
#endif

void UpstreamPool::mark_success(const UpstreamAddress& a, std::string& note) {
    auto it = health_.find(a.key);
    if (it == health_.end() || it->second.failures == 0) return;
    if (it->second.down_until != std::chrono::steady_clock::time_point{}) note = a.key + " is back";
    it->second = Health{};
}

// ---- streaming source ----

class UpstreamRequest::Source final : public StreamBody {
public:
    Source(std::shared_ptr<UpstreamRequest> req, bool sized, std::uint64_t length)
        : req_(std::move(req)), sized_(sized), length_(length) {}
    bool length(std::uint64_t& out) const noexcept override {
        out = length_;
        return sized_;
    }
    void async_read(char* buf, std::size_t len, ReadHandler handler) override {
        req_->pull(buf, len, std::move(handler));
    }
    bool ready() const noexcept override { return req_->ready(); }
    void abandon_read() noexcept override { req_->abandon_waiter(); }
    std::string failure() const override { return req_->failure_text(); }
    // The reader dropped the body. A read of its still in flight is never answered (its handler
    // belongs to a reader that has moved on), and an exchange short of its end is ended.
    ~Source() override {
        req_->drop_waiter();
        req_->reader_gone();
    }

private:
    std::shared_ptr<UpstreamRequest> req_;
    bool sized_;
    std::uint64_t length_;
};

// ---- request ----

// Speculative completions (data already readable / writable) run inline instead of being
// posted: the same rule as the connection's own I/O, one event-loop trip fewer per step.
template <class F>
static auto immediate(asio::io_context& ctx, F&& f) {
    return bind_inline(ctx.get_executor(), std::forward<F>(f));
}

UpstreamRequest::UpstreamRequest(UpstreamPool& pool, const std::vector<UpstreamAddress>& group,
                                 const UpstreamOptions& options, const TlsClientConfig* tls)
    : options_(options), pool_(pool), tls_(tls), group_(&group) {
    member_ = pool_.pick(group, options_, SIZE_MAX, 0);
    if (member_ != SIZE_MAX) {
        address_ = group[member_];
        if (member_ < 32) tried_ |= 1u << member_;
    }
}

UpstreamRequest::~UpstreamRequest() { pool_.unwatch(this); }

void UpstreamRequest::begin(UpstreamBodyInput body, bool priority, bool retry_ok, Completion done) {
    // Cancelled before it began (its stream was reset or its client left while the request body was
    // collected): it never begins, takes no slot and runs nothing, and `done`, with what it holds,
    // goes unused.
    if (phase_ == Phase::cancelled) return;
    done_ = std::move(done);
    body_ = std::move(body);
    priority_ = priority;
    retry_ok_ = retry_ok && !body_.stream && body_.size == 0;
    out_.clear();
    encode_head(out_);
    // Body entirely in memory: it rides in the same write. Spilled: the in-memory prefix
    // rides along and the temp file follows. Streamed: it follows chunk by chunk.
    if (!body_.stream && !body_.spill.is_open()) {
        encode_body_chunk(out_, body_.memory, true);
        body_.memory.clear();
        body_.memory.shrink_to_fit();
    } else if (!body_.memory.empty()) {
        encode_body_chunk(out_, body_.memory, false);
        body_.memory.clear();
        body_.memory.shrink_to_fit();
    }
    phase_ = Phase::queued;
    started_ = std::chrono::steady_clock::now();
    pool_.watch(this);
    arm(options_.queue_wait);
    pool_.acquire(address_.pool_key(), options_, priority_, shared_from_this());
}

void UpstreamRequest::on_queue_refused(UpstreamFailure why) {
    if (phase_ != Phase::queued) return;
    phase_ = Phase::failed;
    pool_.unwatch(this);
    result_.failure = why;
    deliver_head();
}

void UpstreamRequest::on_slot(UpstreamConnectionPtr conn) {
    if (phase_ != Phase::queued) {  // cancelled or timed out while queued: give the slot back
        pool_.release(address_.pool_key(), options_, std::move(conn));
        return;
    }
    ++attempts_;
    conn_ = std::move(conn);
    // Said here, not left to connect(), which CGI has of its own: the place is taken, and a start that fails
    // gives it back (fail()). Before 0.1.0-alpha.175 a script the system refused a process kept it for good.
    phase_ = conn_->sock().is_open() ? Phase::sending : Phase::connecting;
    if (InlineStep::room()) {
        use_place();
        return;
    }
    // Not from inside too many steps: a kept connection's first read must say at once what it finds.
    asio::post(pool_.context(), [self = shared_from_this(), use = use_] {
        if (self->use_ == use && self->conn_) self->use_place();  // not one that ended meanwhile
    });
}

// A start that fails at once hands its place to the next in line, whose start may fail as well, one inside the
// other: a step for each. Before 0.1.0-alpha.175 thousands of them ran the worker's stack out.
void UpstreamRequest::use_place() {
    if (phase_ == Phase::sending) {
        send_on_kept();
        return;
    }
    const InlineStep step;
    connect();
}

// A kept connection is read before the request is written to it, not after. What lies there answers no
// request: what an application sent beyond its last answer's length, or the end of a connection it closed.
// RFC 9112 9.2: such data MUST NOT be taken as a valid response, and the connection SHOULD be closed; nothing
// has been written, so any request goes on over a fresh one. A read that finds nothing, as nearly every one,
// stays out and takes the answer: the same system calls as with the read behind the write.
//
// Before 0.1.0-alpha.174 a connection idle for less than a pool tick was written to unseen, and what it held
// was the next visitor's answer.
void UpstreamRequest::send_on_kept() {
    const std::uint64_t before = conn_->received();
    looking_ = true;
    read_into_buffer();
    looking_ = false;
    if (reading_ && conn_->received() == before) {
        send_head();
        return;
    }
    leave_connection();
    conn_ = pool_.fresh();
    connect();
}

void UpstreamRequest::cancel() noexcept {
    if (phase_ == Phase::cancelled || phase_ == Phase::finished || phase_ == Phase::failed) return;
    const Phase was = phase_;
    phase_ = Phase::cancelled;
    slow_fn_ = nullptr;
    asio::error_code ec;
    pool_.unwatch(this);
    if (was == Phase::queued) pool_.dequeue(address_.pool_key(), this);
    else if (was != Phase::finished && was != Phase::failed) release_connection(false);
    if (conn_ && conn_->sock().is_open()) conn_->sock().close(ec);
    conn_.reset();
    on_end(false);
    if (waiter_.handler) {  // a pull in flight must not hang; its reader may be the caller, in its close
        asio::post(pool_.context(), [h = std::move(waiter_.handler)] { h(std::error_code(asio::error::operation_aborted), 0); });
        waiter_.handler = nullptr;
    }
    done_ = nullptr;
}

void UpstreamRequest::reader_gone() noexcept {
    if (head_delivered_ && (bodiless_ || (sized_ && delivered_ >= declared_))) return;  // its end is on its way
    cancel();
}

bool UpstreamRequest::declared_length(std::uint64_t& out) const noexcept {
    // Digits only (from_chars takes no sign for an unsigned type) and within 64 bits: an origin's
    // length was checked before this (refuse_head), a script's was not, and its 20-digit value
    // wrapped here (until 0.1.0-alpha.149). One that does not parse, or is empty, declares nothing.
    const std::string_view cl = result_.headers.get("content-length");
    std::uint64_t n = 0;
    const auto r = std::from_chars(cl.data(), cl.data() + cl.size(), n);
    if (cl.empty() || r.ec != std::errc() || r.ptr != cl.data() + cl.size()) return false;
    out = n;
    return true;
}

std::unique_ptr<StreamBody> UpstreamRequest::body_source(bool head) {
    std::uint64_t length = 0;
    const bool sized = declared_length(length);
    sized_ = sized;
    declared_ = length;
    bodiless_ = head || result_.status == 204 || result_.status == 304;
    return std::make_unique<Source>(shared_from_this(), sized, length);
}

std::string UpstreamRequest::failure_text() const {
    if (result_.failure == UpstreamFailure::none) return {};
    const std::string table = kind();
    std::string t = table + " " + peer() + " " + to_string(result_.failure) + " after " + std::to_string(delivered_) + " bytes of the answer";
    if (result_.error) t += " (" + result_.error.message() + ")";
    switch (result_.failure) {
        case UpstreamFailure::read_timeout: t += ": no bytes for " + duration_text(options_.read_timeout) + " (" + table + ".read_timeout)"; break;
        case UpstreamFailure::closed_early: t += ": the connection closed before the answer's end"; break;
        case UpstreamFailure::short_body:
            t += ": the script declared Content-Length " + std::to_string(result_.script_declared) + " and sent " +
                 std::to_string(result_.script_sent) + " bytes";
            break;
        default: break;
    }
    return t;
}

void UpstreamRequest::arm(std::chrono::milliseconds d) { deadline_ = std::chrono::steady_clock::now() + d; }

void UpstreamRequest::on_tick(std::chrono::steady_clock::time_point now) {
    if (now < deadline_) return;
    auto self = shared_from_this();  // the failure callbacks may drop the last other owner
    switch (phase_) {
        case Phase::queued:
            pool_.unwatch(this);
            pool_.dequeue(address_.pool_key(), this);
            phase_ = Phase::failed;
            result_.failure = UpstreamFailure::queue_timeout;
            deliver_head();
            break;
        case Phase::connecting: fail(UpstreamFailure::connect_timeout, asio::error::timed_out); break;
        case Phase::sending:
        case Phase::sending_body: fail(UpstreamFailure::send_timeout, asio::error::timed_out); break;
        case Phase::receiving: fail(UpstreamFailure::read_timeout, asio::error::timed_out); break;
        default: pool_.unwatch(this); break;
    }
}

void UpstreamRequest::connect() {
    phase_ = Phase::connecting;
    arm(options_.connect_timeout);
    auto self = shared_from_this();
    auto on_connect = [self](const asio::error_code& ec) {
        if (self->phase_ != Phase::connecting) return;
        if (ec) {
            // Classify by errno: asio reports OS errors in the system category.
            const bool os_error = ec.category() == asio::system_category() ||
                                  ec.category() == std::system_category() || ec.category() == std::generic_category();
            const int v = os_error ? ec.value() : 0;
            UpstreamFailure why = UpstreamFailure::connect_error;
            if (v == ECONNREFUSED) why = UpstreamFailure::connect_refused;
            else if (v == ENOENT) why = UpstreamFailure::socket_missing;
            else if (v == EACCES || v == EPERM) why = UpstreamFailure::socket_permission;
            self->fail(why, ec);
            return;
        }
        if (self->address_.tls) {
            self->handshake();
            return;
        }
        self->connected();
    };
    asio::error_code ec;
    if (address_.unix) {
#ifdef ASIO_HAS_LOCAL_SOCKETS
        asio::local::stream_protocol::endpoint ep(address_.path);
        conn_->sock().open(asio::generic::stream_protocol(ep.protocol()), ec);
        conn_->family = AF_UNIX;
        if (!ec) conn_->sock().async_connect(ep, immediate(pool_.context(), on_connect));
#else
        ec = asio::error::operation_not_supported;
#endif
    } else {
        asio::ip::tcp::endpoint ep(asio::ip::make_address(address_.host), address_.port);
        conn_->sock().open(asio::generic::stream_protocol(ep.protocol()), ec);
        conn_->family = ep.protocol().family();
        if (!ec) {
            // Our writes must not wait for the upstream's ACK (a streamed request body is
            // many small writes); nginx sets this on upstream connections too.
            asio::error_code ignored;
            conn_->sock().set_option(asio::ip::tcp::no_delay(true), ignored);
            conn_->sock().async_connect(ep, immediate(pool_.context(), on_connect));
        }
    }
    if (ec) fail(UpstreamFailure::connect_error, ec);
}

// TLS to the origin: the stream wraps the connected socket, SNI and verification from the
// location's tls table, the handshake runs before the request head goes out.
void UpstreamRequest::handshake() {
#ifdef AGENSIO_HAS_TLS
    std::string error;
    asio::ssl::context* ctx = pool_.tls_context(tls_ ? *tls_ : TlsClientConfig{}, error);
    if (!ctx) {
        fail(UpstreamFailure::tls_error, std::error_code(asio::error::invalid_argument));
        return;
    }
    const TlsClientConfig tc = tls_ ? *tls_ : TlsClientConfig{};
    conn_->tls = std::make_unique<BasicTlsStream<UpstreamConnection::Socket>>(std::move(conn_->socket), *ctx);
    if (!conn_->tls->set_client(tc.server_name, tc.verify, address_.host)) {
        fail(UpstreamFailure::tls_error, std::error_code(asio::error::invalid_argument));
        return;
    }
    phase_ = Phase::sending;  // the send timeout covers the handshake
    arm(options_.send_timeout);
    auto self = shared_from_this();
    conn_->tls->async_handshake([self](std::error_code ec) {
        if (self->phase_ != Phase::sending) return;
        if (ec) {
            self->fail(UpstreamFailure::tls_error, ec);
            return;
        }
        self->send_head();
    });
#else
    fail(UpstreamFailure::tls_error, std::error_code(asio::error::operation_not_supported));
#endif
}

// On a kept TCP connection the peer's last partial segment of a response sits in Nagle
// until we ACK the segment before it, and our kernel delays that ACK by up to 40 ms
// (php-fpm does not set TCP_NODELAY; a fresh connection never shows this because close()
// flushes). Measured on the Laravel bed: the 78 KB page fell from 3.4k to 1.1k req/s.
// TCP_QUICKACK (Linux) acknowledges immediately; the kernel clears it, so it is set
// before every read of a kept connection. Unix sockets and fresh connections need nothing.
void UpstreamRequest::quick_ack() noexcept {
#ifdef TCP_QUICKACK
    // Only while a response body is still arriving: a small answer that fits one read
    // never stalls, and this saves a setsockopt per exchange on the common case.
    if (address_.unix || !options_.keep_conn || !head_done_) return;
    const int one = 1;
    ::setsockopt(conn_->sock().native_handle(), IPPROTO_TCP, TCP_QUICKACK, &one, sizeof one);
#endif
}

void UpstreamRequest::send_head() {
    arm(options_.send_timeout);
    sent_any_ = true;
    auto self = shared_from_this();
    conn_->async_write(asio::buffer(out_), immediate(pool_.context(), [self](const asio::error_code& ec, std::size_t) {
        if (self->phase_ != Phase::sending) return;
        if (ec) {
            if (self->try_retry(ec) || self->body_refused(ec)) return;
            self->fail(UpstreamFailure::closed_early, ec);
            return;
        }
        if (self->body_.stream || self->body_.spill.is_open()) {
            self->phase_ = Phase::sending_body;
            self->send_body_next();
        } else {
            self->body_sent();
        }
    }));
}

// The body from the spill file or the client stream, one framed chunk per write.
void UpstreamRequest::send_body_next() {
    auto self = shared_from_this();
    body_chunk_.clear();
    if (body_.spill.is_open()) {
        if (stream_chunk_.size() < kBodyChunk) stream_chunk_.resize(kBodyChunk);
        const std::int64_t got = body_.spill.read_at(stream_chunk_.data(), stream_chunk_.size(), body_pos_);
        if (got < 0) {
            fail(UpstreamFailure::spill_error, std::error_code(errno, std::generic_category()));
            return;
        }
        body_pos_ += static_cast<std::uint64_t>(got);
        const bool last = got == 0;
        encode_body_chunk(body_chunk_, std::string_view(stream_chunk_.data(), static_cast<std::size_t>(got)), last);
        arm(options_.send_timeout);
        conn_->async_write(asio::buffer(body_chunk_),
                          [self, last](const asio::error_code& ec, std::size_t) {
                              if (self->phase_ != Phase::sending_body) return;
                              if (ec) {
                                  if (!self->body_refused(ec)) self->fail(UpstreamFailure::closed_early, ec);
                                  return;
                              }
                              if (last) self->body_sent();
                              else self->send_body_next();
                          });
        return;
    }
    // Streaming from the client: pull a chunk, forward it, repeat until the end. One pull
    // is outstanding at a time, so one member buffer serves every chunk.
    if (stream_chunk_.size() < kBodyChunk) stream_chunk_.resize(kBodyChunk);
    body_.stream->async_read(stream_chunk_.data(), stream_chunk_.size(), [self](std::error_code ec, std::size_t n) {
        if (self->phase_ != Phase::sending_body) return;
        if (ec) {
            self->fail(UpstreamFailure::closed_early, ec);
            return;
        }
        self->body_chunk_.clear();
        const bool last = n == 0;
        self->encode_body_chunk(self->body_chunk_, std::string_view(self->stream_chunk_.data(), n), last);
        self->arm(self->options_.send_timeout);
        self->conn_->async_write(asio::buffer(self->body_chunk_),
                          [self, last](const asio::error_code& wec, std::size_t) {
                              if (self->phase_ != Phase::sending_body) return;
                              if (wec) {
                                  if (!self->body_refused(wec)) self->fail(UpstreamFailure::closed_early, wec);
                                  return;
                              }
                              if (last) self->body_sent();
                              else self->send_body_next();
                          });
    });
}

void UpstreamRequest::connected() {
    phase_ = Phase::sending;
    send_head();
}

// A CGI script that exits with its body unread (RFC 3875 4.2) refuses the write still out: a broken
// pipe, or the reset a unix socket closed with bytes unread gives. Its output waits in the socket, so
// the body ends there and the answer is read; the client's unread rest is drained by its connection,
// as for any handler that answers without reading. Apache's mod_cgi ("silly script stopped reading")
// and lighttpd do the same. In 0.1.0-alpha.159 and before, a body larger than the socket holds was a
// 502 there, logged as a script that printed no header block.
bool UpstreamRequest::body_refused(const std::error_code& ec) {
    if (!body_optional() || (ec != asio::error::broken_pipe && ec != asio::error::connection_reset)) return false;
    body_sent();
    return true;
}

void UpstreamRequest::body_sent() {
    conn_->writing = false;
    on_body_sent();
    phase_ = Phase::receiving;
    if (!retry_ok_) {  // no resend possible any more: the head buffer is not needed
        out_.clear();
        out_.shrink_to_fit();
    }
    if (early_) {
        early_ = false;
        on_read(early_error_, early_bytes_);
    } else if (reading_) {
        arm(options_.read_timeout);
    } else {
        read_more();
    }
}

void UpstreamRequest::read_more() {
    // Not while the decoder runs: delivering the head can run the writer, whose inline
    // completion pulls and lands here; on_data() reads again itself when it is done.
    if (reading_ || in_data_ || phase_ != Phase::receiving) return;
    if (!options_.buffering && head_delivered_ && pending_.size() - pending_pos_ >= kHighWater) {
        // Held back by the reader: the client takes the answer slower than the origin gives it, so no
        // read is out and the origin is not timed; reading goes on, timed again, once the reader has
        // taken what waits (pull). The client's side bounds a client that takes nothing more (HTTP/1's
        // and HTTP/2's idle timeout, HTTP/3's on_check). Until 0.1.0-alpha.143 the last read's deadline
        // stayed armed and cut the answer as the origin's read_timeout (the alpha.142 report, F3).
        deadline_ = std::chrono::steady_clock::time_point::max();
        return;
    }
    // A read that completes at once lands here again from inside its own completion (on_data, the
    // direct and the in-place reads): over TLS to an origin one level for every record, however small.
    // Every kInlineReads the next read goes through the loop, which bounds the depth (the memory-safety
    // review's M16, the origin's side); a short answer, read in one or two, never gets that far.
    if (++inline_reads_ >= kInlineReads) {
        inline_reads_ = 0;
        asio::post(pool_.context(), [self = shared_from_this()] { self->read_more(); });
        return;
    }
    if (place_left_ != 0) {
        read_into_place();
        return;
    }
    if (waiter_.handler && head_delivered_ && !options_.buffering && pending_pos_ == pending_.size() && conn_->in_len == 0 &&
        spill_read_ >= spilled_) {
        // A pull waits and nothing is held for it: a body whose bytes need no decoding is read straight
        // into the puller's buffer, as much as it asked for (4.2). With no pull waiting (the client is
        // the slower side) the read below goes on reading ahead into the connection's buffer.
        if (const std::size_t left = raw_body_left(); left != 0) {
            read_direct(left);
            return;
        }
    }
    arm(options_.read_timeout);
    quick_ack();
    read_into_buffer();
}

// A read into the connection's buffer: the head, and what no read below takes.
void UpstreamRequest::read_into_buffer() {
    if (conn_->in.size() < UpstreamPool::kReadBuffer) pool_.lend_buffer(*conn_);
    if (conn_->in_len == conn_->in.size()) conn_->in.resize(conn_->in.size() * 2);  // one huge record
    reading_ = true;
    // The first read finds nothing while the upstream still works, a speculative recv that returns EAGAIN;
    // waiting for readiness instead costs an epoll_ctl (asio re-arms the descriptor for non-speculative
    // ops), the same price. Measured: no difference.
    conn_->async_read_some(asio::buffer(conn_->in.data() + conn_->in_len, conn_->in.size() - conn_->in_len),
                           immediate(pool_.context(), [self = shared_from_this(), use = use_](const asio::error_code& ec, std::size_t n) {
                               if (use != self->use_) return;  // of a connection this exchange has left
                               self->reading_ = false;
                               if (!self->looking_) self->on_read(ec, n);
                           }));
}

void UpstreamRequest::on_read(const asio::error_code& ec, std::size_t n) {
    if (phase_ == Phase::sending || phase_ == Phase::sending_body) {
        // The answer, or the connection's end, before the body has gone out: taken when it has (body_sent).
        early_ = true;
        early_error_ = ec;
        early_bytes_ = n;
        return;
    }
    if (phase_ != Phase::receiving) return;
    if (ec) {
        if (try_retry(ec)) return;
        if (output_ended(ec) && on_eof()) return;
        fail(UpstreamFailure::closed_early, ec);
        return;
    }
    on_data(n);
}

// The origin read into the buffer the client side sends from: no pass through the connection's
// buffer and the pending queue, and a read as large as the puller's piece. The buffer is the
// waiter's, valid while its handler is held; abandon_waiter() cancels this read before it lets the
// handler go, and a cancelled read performs no receive, so nothing is written there afterwards.
void UpstreamRequest::read_direct(std::size_t left) {
    reading_ = true;
    direct_ = true;
    arm(options_.read_timeout);
    quick_ack();
    auto self = shared_from_this();
    auto on_read = [self](const asio::error_code& ec, std::size_t n) {
        self->reading_ = false;
        self->direct_ = false;
        if (self->phase_ != Phase::receiving) return;
        if (ec == asio::error::operation_aborted || (!ec && !self->waiter_.handler)) {
            self->cancel();  // the reader went with this read in flight: its bytes have nowhere to go
            return;
        }
        if (ec) {
            if (self->output_ended(ec) && self->on_eof()) return;
            self->fail(UpstreamFailure::closed_early, ec);
            return;
        }
        // As store_body() and satisfy_waiter() do it for a decoded piece: counted, handed on, and only
        // then the end or the next read. Inside in_data_, so the puller's next pull, made inline by its
        // write, waits for this frame to read on.
        self->in_data_ = true;
        self->result_.body_size += n;
        self->delivered_ += n;
        const bool last = self->raw_body_took(n);
        auto h = std::move(self->waiter_.handler);
        self->waiter_.handler = nullptr;
        h(std::error_code{}, n);
        self->in_data_ = false;
        if (self->phase_ != Phase::receiving) return;
        if (last) self->finish();
        else self->read_more();
    };
    conn_->async_read_some(asio::buffer(waiter_.buf, std::min(waiter_.len, left)), immediate(pool_.context(), on_read));
}

// A buffered body of known length (4.3): its string sized once from Content-Length, the origin read
// straight into it. Until 0.1.0-alpha.147 every read went through the connection's buffer and was
// appended to a string that grew by doubling: each byte copied once more, some twice.
void UpstreamRequest::body_into_place(std::uint64_t remaining) {
    if (!options_.buffering || remaining == 0 || result_.spill.is_open() || conn_->in_len != 0 ||
        remaining > options_.buffer_max || result_.body.size() > options_.buffer_max - remaining)
        return;
    const std::size_t whole = result_.body.size() + static_cast<std::size_t>(remaining);
    if (!result_.held.hold(whole)) return;  // no room among the worker's answers: read as it comes, into a file (store_body)
    place_left_ = static_cast<std::size_t>(remaining);
    grow_for_overwrite(result_.body, whole);
}

void UpstreamRequest::read_into_place() {
    reading_ = true;
    arm(options_.read_timeout);
    quick_ack();
    auto self = shared_from_this();
    auto on_read = [self](const asio::error_code& ec, std::size_t n) {
        self->reading_ = false;
        if (self->phase_ != Phase::receiving) return;
        if (ec) {
            self->fail(UpstreamFailure::closed_early, ec);
            return;
        }
        self->place_left_ -= n;
        self->result_.body_size += n;
        const bool last = self->raw_body_took(n);
        if (last || self->place_left_ == 0) self->finish();
        else self->read_more();
    };
    conn_->async_read_some(asio::buffer(result_.body.data() + (result_.body.size() - place_left_), place_left_),
                           immediate(pool_.context(), on_read));
}

// A reused connection that the upstream had closed (php-fpm reload, an origin's idle
// timeout): resend once on a fresh one, only while nothing of the response has been seen
// and for GET/HEAD.
bool UpstreamRequest::try_retry(std::error_code ec) {
    if (!retry_ok_ || attempts_ != 1 || !conn_ || !conn_->reused || result_.head_bytes > 0) return false;
    if (ec != asio::error::eof && ec != asio::error::connection_reset && ec != asio::error::broken_pipe) return false;
    leave_connection();
    conn_ = pool_.fresh();
    ++attempts_;
    connect();
    return true;
}

// The exchange goes on over another connection. A read still out on this one ends as nobody's.
void UpstreamRequest::leave_connection() noexcept {
    ++use_;
    reading_ = false;
    early_ = false;
    asio::error_code ignored;
    if (conn_ && conn_->sock().is_open()) conn_->sock().close(ignored);
    conn_.reset();
}

void UpstreamRequest::on_data(std::size_t n) {
    conn_->in_len += n;
    in_data_ = true;
    const bool more = decode();
    if (head_done_ && !head_delivered_ && !options_.buffering && phase_ == Phase::receiving) {
        // Streaming, and this read did not bring the answer's end: the head goes on now, and the body
        // bytes that came with it are the first a pull gets. (An answer that ended within this read
        // was delivered whole by finish().) Inside in_data_, as the decoder is: the writer's pull,
        // run inline by the delivery, must not start a read of its own.
        pending_ = std::move(result_.body);
        result_.body.clear();
        pending_pos_ = 0;
        deliver_head();
    }
    in_data_ = false;
    if (more && phase_ == Phase::receiving) read_more();
}

void UpstreamRequest::consume(std::size_t n) noexcept {
    if (n == 0) return;
    if (n < conn_->in_len) std::memmove(conn_->in.data(), conn_->in.data() + n, conn_->in_len - n);
    conn_->in_len -= n;
}

// The head is parsed once, into the result (docs/design-proxy-cost.md, step 2). One that came whole in
// these bytes is parsed where it lies, and only its own bytes are copied into result_.head, the fields'
// views moved onto the copy; one that spans reads is gathered in result_.head and parsed there each time
// more comes, so a malformed head is refused as soon as it shows, as before. Until 0.1.0-alpha.153 every
// read was copied whole (an answer's body bytes with it) into a buffer freed again per answer, and the head
// was parsed twice through two Headers of 3,208 bytes made, zeroed and copied: about 16 KB per answer.
UpstreamRequest::HeadStatus UpstreamRequest::feed_head(std::string_view bytes, std::size_t& used) {
    used = bytes.size();
    result_.head_bytes += bytes.size();
    std::string& head = result_.head;
    const std::size_t before = head.size();
    int status = 200;
    std::size_t length = 0;
    HeadStatus hs;
    if (before == 0) {
        hs = parse_head(bytes, status, result_.headers, length);
        if (hs == HeadStatus::complete && length <= options_.head_max) {
            head.assign(bytes.data(), length);
            result_.headers.rebase(bytes.data(), length, head.data());
        } else if (hs == HeadStatus::incomplete) {
            head.assign(bytes);  // grows as more comes, bounded by head_max below
        }
    } else {
        head.append(bytes);
        hs = parse_head(head, status, result_.headers, length);
        if (hs == HeadStatus::complete && length <= head.size()) head.resize(length);  // the views stay: shrinking keeps the bytes in place
    }
    if (hs == HeadStatus::incomplete) {
        result_.headers.clear();  // views into bytes the caller consumes
        if (head.size() > options_.head_max) {
            head.clear();
            fail(UpstreamFailure::head_too_large, std::error_code());
            return HeadStatus::error;
        }
        return hs;
    }
    if (hs == HeadStatus::error || length > options_.head_max) {
        head.clear();
        result_.headers.clear();
        result_.status = status;
        fail(hs == HeadStatus::error ? UpstreamFailure::bad_response_head : UpstreamFailure::head_too_large,
             std::error_code());
        return HeadStatus::error;
    }
    used = length - before;  // the rest of `bytes` is body
    head_done_ = true;
    result_.status = status;
    out_.clear();  // no retry once the head arrived
    out_.shrink_to_fit();
    // A streamed answer's head is not delivered here: the read that brought it is decoded to its end
    // first (on_data), so an answer that arrived whole is delivered whole (docs/design-proxy-streaming.md
    // 4.1). Until 0.1.0-alpha.147 the head went on at once and the body bytes of the same read were
    // pulled after it: two writes to the client for every small answer.
    return HeadStatus::complete;
}

void UpstreamRequest::reset_head() {
    head_done_ = false;
    result_.head.clear();
    result_.headers.clear();
}

bool UpstreamRequest::store_body(std::string_view bytes) {
    if (bytes.empty()) return true;
    result_.body_size += bytes.size();
    if (!options_.buffering && !head_delivered_) {
        // Streaming, within the read that brought the head: collected, at most that one read's bytes,
        // until on_data() or finish() decides how the answer goes on (4.1).
        result_.body.append(bytes);
        return true;
    }
    if (!options_.buffering) {
        if (phase_ == Phase::cancelled) return false;
        // Bytes no reader takes: a script's past the length it declared (every writer holds a sized
        // body to its length) and all of an answer without a body (a HEAD's, a 204, a 304). Dropped as
        // they come, counted, so the exchange reads on to the script's end and gives its slot back.
        // Until 0.1.0-alpha.150 they filled the read-ahead (kHighWater), the exchange stopped reading,
        // its reader took nothing more, and it was freed with its slot still taken: after
        // max_connections such answers the location was a 503 (reader_gone's case of alpha.140, left
        // open where the reader had taken the whole declared body).
        if (bodiless_) return true;
        if (sized_) {
            const std::uint64_t before = result_.body_size - bytes.size();
            if (before >= declared_) return true;
            if (bytes.size() > declared_ - before) bytes = bytes.substr(0, static_cast<std::size_t>(declared_ - before));
        }
        pending_.append(bytes);
        satisfy_waiter();
        // The pull answered inline may have ended the exchange (its reader closed: reader_gone), and
        // with it the connection whose buffer the caller is decoding.
        return phase_ != Phase::cancelled;
    }
    if (result_.spill.is_open()) {
        if (spilled_ + bytes.size() > options_.buffer_file_max) {
            // Temp file cap: stream the rest. The head goes out now; pulls serve the spill
            // file first, then what keeps arriving, under the high-water mark.
            options_.buffering = false;
            deliver_head();
            if (phase_ == Phase::cancelled) return false;
            pending_.append(bytes);
            satisfy_waiter();
            return phase_ != Phase::cancelled;
        }
        if (!result_.spill.append(bytes.data(), bytes.size())) {
            fail(UpstreamFailure::spill_error, std::error_code(errno, std::generic_category()));
            return false;
        }
        spilled_ += bytes.size();
        return true;
    }
    const std::size_t size = result_.body.size() + bytes.size();
    if (size > options_.buffer_max || !result_.held.hold(size)) {  // too much for one answer, or for the worker's together
        result_.spill = File::temporary();
        if (!result_.spill.is_open() || !result_.spill.append(result_.body.data(), result_.body.size()) ||
            !result_.spill.append(bytes.data(), bytes.size())) {
            fail(UpstreamFailure::spill_error, std::error_code(errno, std::generic_category()));
            return false;
        }
        spilled_ = result_.body_size;
        result_.body.clear();
        result_.body.shrink_to_fit();
        result_.held.drop();
        return true;
    }
    result_.body.append(bytes);
    return true;
}

void UpstreamRequest::finish() {
    // A script's whole answer, its head not gone yet, is held to the length it declared first.
    if (script_length_ && !head_delivered_ && !held_to_script_length()) return;
    phase_ = Phase::finished;
    pool_.unwatch(this);
    pool_.mark_success(address_, note_);
    on_end(true);
    release_connection(true);
    if (!options_.buffering && head_delivered_) {
        if (surplus_fn_ && sized_ && !bodiless_ && result_.body_size > declared_) {
            const SurplusFn fn = std::move(surplus_fn_);
            surplus_fn_ = nullptr;
            fn(declared_, result_.body_size);  // the script's surplus was dropped (store_body): logged
        }
        satisfy_waiter();  // a waiting pull gets the end of body
        return;
    }
    if (!options_.buffering && !whole_as_declared()) {
        // Streaming, the answer ended within the read that brought its head, but it declares a length
        // its body does not have (a script's own Content-Length, a HEAD's answer). It goes on as a
        // streamed answer does, so the client side holds it to what was declared, as before (surplus
        // cut, a short body ending the connection).
        pending_ = std::move(result_.body);
        result_.body.clear();
        pending_pos_ = 0;
        deliver_head();
        return;
    }
    // Buffered; or streaming and the answer ended within the read that brought its head (4.1): its
    // body is in result_.body and it is delivered as a buffered one, head and body in one result.
    options_.buffering = true;
    deliver_head();
}

// Whether the answer collected in result_.body may be delivered whole (4.1): it declares no length (a
// chunked answer, a script's output: the client gets it with the length agensio counted, as from a
// buffering location, where it got it chunked until 0.1.0-alpha.147), or the one its body has.
bool UpstreamRequest::whole_as_declared() const noexcept {
    if (!result_.headers.contains("content-length")) return true;
    std::uint64_t declared = 0;
    // A length that declares nothing (not a number from a script, beside a transfer coding from an
    // origin) leaves the answer to the length counted, as a buffering location sends it.
    if (!declared_length(declared)) return true;
    return declared == result_.body.size();
}

// A script's whole answer (hold_script_length), its head not gone yet: the Content-Length it wrote
// against the body it sent. A value that is not a number is no length, and the body's own is counted
// as before; a HEAD, a 1xx, 204 or 304 has no body to hold.
bool UpstreamRequest::held_to_script_length() {
    if (head_request_ || result_.status < 200 || result_.status == 204 || result_.status == 304) return true;
    std::uint64_t declared = 0;
    if (!declared_length(declared) || declared == result_.body_size) return true;
    result_.script_declared = declared;
    result_.script_sent = result_.body_size;
    if (result_.body_size < declared) {
        refuse_head(UpstreamFailure::short_body);  // nothing went to the client: a 502, streamed or not
        return false;
    }
    // Longer: the answer is its first `declared` bytes, in memory or in the temp file.
    if (!result_.spill.is_open()) result_.body.resize(static_cast<std::size_t>(declared));
    result_.body_size = declared;
    return true;
}

void UpstreamRequest::finish_upgraded() {
    phase_ = Phase::finished;
    pool_.unwatch(this);
    pool_.release(address_.pool_key(), options_, nullptr);
    result_.upgraded = true;
    deliver_head();
}

void UpstreamRequest::release_connection(bool reusable) {
    UpstreamConnectionPtr c = std::move(conn_);
    if (c && (!reusable || !options_.keep_conn || c->holds_bytes() || !keep_alive_ok())) {
        asio::error_code ignored;
        if (c->sock().is_open()) c->sock().close(ignored);
        c.reset();
    }
    pool_.release(address_.pool_key(), options_, std::move(c));
}

void UpstreamRequest::deliver_head() {
    if (head_delivered_ || phase_ == Phase::cancelled) return;
    head_delivered_ = true;
    result_.streamed = !options_.buffering;
    if (done_) {
        Completion done = std::move(done_);
        done_ = nullptr;
        done(result_);
    }
}

// A connect failure sent nothing, so any request may move on; after bytes went out only
// an idempotent one (retry_ok_) that has seen no response byte may. Pool refusals are the
// pool's verdict for this worker and are not retried elsewhere.
bool UpstreamRequest::try_next_address(UpstreamFailure why) {
    if (!group_ || group_->size() < 2 || phase_ == Phase::cancelled) return false;
    if (why == UpstreamFailure::pool_saturated || why == UpstreamFailure::queue_timeout || why == UpstreamFailure::short_body) return false;
    if (sent_any_ && (!retry_ok_ || result_.head_bytes > 0)) return false;
    const std::size_t next = pool_.pick(*group_, options_, member_, tried_);
    if (next == SIZE_MAX) return false;
    // Give this address's slot and connection back, start again on the next one.
    leave_connection();
    if (phase_ != Phase::queued) pool_.release(address_.pool_key(), options_, nullptr);
    member_ = next;
    address_ = (*group_)[next];
    if (next < 32) tried_ |= 1u << next;
    attempts_ = 0;
    sent_any_ = false;
    body_pos_ = 0;
    phase_ = Phase::queued;
    arm(options_.queue_wait);
    pool_.acquire(address_.pool_key(), options_, priority_, shared_from_this());
    return true;
}

void UpstreamRequest::fail(UpstreamFailure why, std::error_code ec) {
    if (phase_ == Phase::cancelled || phase_ == Phase::finished || phase_ == Phase::failed) return;
    // Only a member of a list is marked: a lone origin has no other to go to and every request tries
    // it, so its "marked down" line was false, and its failures counted for a list naming the same
    // address under that list's own max_fails (until 0.1.0-alpha.144).
    if (!options_.buffering && head_done_ && !head_refused_ && !head_delivered_ && phase_ == Phase::receiving) {
        // Streaming, and the answer broke within the read that brought its head (a chunk that does not
        // parse): the head goes on first with the bytes before the break, as it did when it was
        // delivered the moment it was parsed, and the failure then ends the streamed body. Inside
        // in_data_, so the writer's pulls made inline wait for the failure below. Not for a head that
        // is itself refused (refuse_head): until 0.1.0-alpha.149 an origin's invalid Content-Length
        // went on to the client as a 200, wrapped past 2^64 or as a chunked answer that ended at
        // once, where a buffered location answered 502 (the alpha.148 report, F2).
        const bool was_in = in_data_;
        in_data_ = true;
        pending_ = std::move(result_.body);
        result_.body.clear();
        pending_pos_ = 0;
        deliver_head();
        in_data_ = was_in;
        if (phase_ != Phase::receiving) return;  // the reader went inside
    }
    if (counts_against_origin(why) && group_ && group_->size() > 1) pool_.mark_failure(address_, options_, note_);
    if (try_next_address(why)) return;
    const Phase was = phase_;
    phase_ = Phase::failed;
    pool_.unwatch(this);
    on_end(false);
    if (was == Phase::queued) pool_.dequeue(address_.pool_key(), this);
    else release_connection(false);
    result_.error = ec;
    if (place_left_ != 0) {  // a body half read into its place: the bytes never read are not part of it
        result_.body.resize(result_.body.size() - place_left_);
        place_left_ = 0;
    }
    if (!head_delivered_) {
        result_.failure = why;
        deliver_head();  // the handler sees result_.failure
    } else {
        result_.failure = why;
        satisfy_waiter();  // streaming: the pull completes with the error
    }
}

void UpstreamRequest::refuse_head(UpstreamFailure why) {
    head_refused_ = true;
    fail(why, std::error_code());
}

void UpstreamRequest::pull(char* buf, std::size_t len, StreamBody::ReadHandler handler) {
    // The handler may run inline and end the exchange: a body that ends short makes the
    // writer close the connection, which drops the source and with it the last other
    // reference, while this frame (or an outer pull, through the writer's inline
    // completions) still has members to read. Held until the call is over (heap
    // use-after-free found by the sanitizer suite, 2026-09-24).
    auto self = shared_from_this();
    waiter_ = Waiter{buf, len, std::move(handler)};
    satisfy_waiter();
    if (waiter_.handler) read_more();  // nothing pending yet: keep the upstream flowing
}

void UpstreamRequest::abandon_waiter() noexcept {
    if (direct_ && conn_ && conn_->sock().is_open()) {
        // A read is in flight into this reader's buffer (read_direct): stopped before the buffer's
        // owner goes. Its completion finds the read aborted, or its reader gone, and ends the exchange.
        asio::error_code ignored;
        conn_->sock().cancel(ignored);
    }
    waiter_.handler = nullptr;  // never answered, and nothing written to its buffer
    waiter_.buf = nullptr;
    waiter_.len = 0;
}

void UpstreamRequest::drop_waiter() noexcept {
    // The handler may hold its reader's last reference, and the reader is inside its own close.
    if (waiter_.handler) asio::post(pool_.context(), [h = std::move(waiter_.handler)] { (void)h; });
    abandon_waiter();
}

bool UpstreamRequest::ready() const noexcept {
    // What satisfy_waiter answers at once: spilled bytes, pending bytes, or the exchange's end.
    return (spill_read_ < spilled_ && result_.spill.is_open()) || pending_pos_ < pending_.size() || phase_ == Phase::finished ||
           phase_ == Phase::failed;
}

void UpstreamRequest::satisfy_waiter() {
    if (!waiter_.handler) return;
    // After a mid-response switch to streaming: the bytes already spilled go first.
    if (spill_read_ < spilled_ && result_.spill.is_open()) {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(spilled_ - spill_read_, waiter_.len));
        const std::int64_t got = result_.spill.read_at(waiter_.buf, want, spill_read_);
        auto h = std::move(waiter_.handler);
        waiter_.handler = nullptr;
        if (got <= 0) {
            h(std::error_code(asio::error::connection_reset), 0);
            return;
        }
        spill_read_ += static_cast<std::uint64_t>(got);
        delivered_ += static_cast<std::uint64_t>(got);
        h(std::error_code{}, static_cast<std::size_t>(got));
        return;
    }
    const std::size_t avail = pending_.size() - pending_pos_;
    if (avail > 0) {
        const std::size_t n = std::min(avail, waiter_.len);
        std::memcpy(waiter_.buf, pending_.data() + pending_pos_, n);
        pending_pos_ += n;
        if (pending_pos_ == pending_.size()) {
            pending_.clear();
            pending_pos_ = 0;
        }
        auto h = std::move(waiter_.handler);
        waiter_.handler = nullptr;
        delivered_ += n;
        h(std::error_code{}, n);
        return;
    }
    if (phase_ == Phase::finished) {
        auto h = std::move(waiter_.handler);
        waiter_.handler = nullptr;
        if (script_length_ && sized_ && !bodiless_ && result_.body_size < declared_) {
            // A script's streamed answer ended short of the length it declared: the pull fails, so the
            // writer cuts the body as it did on a short end and its error-log line names both lengths.
            result_.failure = UpstreamFailure::short_body;
            result_.script_declared = declared_;
            result_.script_sent = result_.body_size;
            h(std::error_code(asio::error::connection_reset), 0);
            return;
        }
        h(std::error_code{}, 0);
    } else if (phase_ == Phase::failed) {
        auto h = std::move(waiter_.handler);
        waiter_.handler = nullptr;
        h(result_.error ? result_.error : std::error_code(asio::error::connection_reset), 0);
    }
    // receiving: the next on_data() satisfies it
}

}  // namespace agensio
