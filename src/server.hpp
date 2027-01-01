// Workers, listeners and the accept loop.
#pragma once

#include "control/commands.hpp"

#include <array>
#include <atomic>
#include <functional>
#include <mutex>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <asio.hpp>
#ifdef AGENSIO_HAS_TLS
#include <asio/ssl.hpp>
#endif

#include "cache.hpp"
#include "config.hpp"
#include "core/router.hpp"
#include "core/worker_context.hpp"
#include "core/worker_state.hpp"
#include "handlers/dispatch.hpp"
#include "handlers/fastcgi.hpp"
#include "handlers/cgi.hpp"
#include "handlers/proxy.hpp"
#include "handlers/static.hpp"
#include "services/copy_maker.hpp"
#include "control/handler.hpp"
#include "control/roles.hpp"
#include "services/acme.hpp"
#include "services/certificates.hpp"
#include "core/host.hpp"
#include "services/provision.hpp"
#include "services/log.hpp"
#include "services/log_retention.hpp"
#include "upstream/fcgi_client.hpp"

namespace agensio {

struct Generation;

// What the refusals at a worker's ceiling looked like (hardening item 5; the 2026-10-02
// question: an agent must tell an attack from a low ceiling from stuck clients without a
// shell): the addresses refused most, the listeners, when. Written on refusals by the
// worker's own thread and read by status and health from worker 0, under a mutex: the
// refusal path is the overload path, not the request path. Addresses are kept as values,
// so a refusal allocates nothing.
struct RefusalSample {
    struct Address {
        asio::ip::address addr;
        std::uint64_t count = 0;
        std::chrono::steady_clock::time_point last{};
    };
    std::array<Address, 8> addresses{};  // when every slot is taken the least recently refused address gives way
    std::uint64_t unsampled = 0;         // refusals an evicted address had: the sample is partial then
    std::vector<std::pair<std::string, std::uint64_t>> listeners;  // refusals per listener address
    std::chrono::steady_clock::time_point first{}, last{};
    std::uint64_t window = 0;  // refusals since the last log line
    std::chrono::steady_clock::time_point window_start{};
    // One refusal of `addr` on `listener`, under the worker's refusal_mutex: the address's slot (when
    // every slot is taken the least recently refused address gives way), the listener's count, the times.
    void note(const asio::ip::address& addr, std::string_view listener, std::chrono::steady_clock::time_point now) {
        if (first == std::chrono::steady_clock::time_point{}) first = now;
        last = now;
        ++window;
        Address* slot = nullptr;
        for (auto& a : addresses)
            if (a.count && a.addr == addr) {
                slot = &a;
                break;
            }
        if (!slot)
            for (auto& a : addresses)
                if (!a.count) {
                    slot = &a;
                    break;
                }
        if (!slot) {
            slot = &addresses[0];
            for (auto& a : addresses)
                if (a.last < slot->last) slot = &a;
            unsampled += slot->count;
            slot->count = 0;
        }
        if (!slot->count) slot->addr = addr;
        ++slot->count;
        slot->last = now;
        for (auto& [name, count] : listeners)
            if (name == listener) {
                ++count;
                return;
            }
        listeners.emplace_back(std::string(listener), 1);
    }
};

#ifdef AGENSIO_HAS_TLS
// The SNI callback marks a handshake it refuses (a name no site on the listener has, or none and no
// catch-all) in this slot of the SSL object, so the connection counts it with the client's address.
inline int sni_refused_index() {
    static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return index;
}
#endif

// A connection that tells its client that the server stops (HTTP/2's GOAWAY; HTTP/3's go out with its endpoint).
struct Goodbye {
    virtual void goodbye() = 0;

protected:
    ~Goodbye() = default;
};

struct Worker {
    explicit Worker(unsigned id_) : id(id_) {}
    unsigned id;
    // The Streams this worker's HTTP/1 connections hold while not idle (core/stream.hpp). Before ctx:
    // destroyed after it, so a connection the io_context destroys at shutdown gives its Stream to a
    // list that is still there.
    StreamSpares streams;
    std::unordered_set<Goodbye*> goodbyes;  // its connections that say goodbye, each in and out by itself; before ctx too
    asio::io_context ctx{worker_context_config()};  // one thread, Asio's defaults (core/worker_context.hpp says why)
    WorkerState state;
    asio::steady_timer flush_timer{ctx};  // access log buffers, once per second
    UpstreamPool upstream_pool{ctx};      // this worker's FastCGI and origin connections
    std::atomic<std::uint64_t> connections{0};
    std::atomic<std::uint64_t> refused{0};  // connections refused at the ceiling since start (status, health)
    std::atomic<std::uint32_t> idle{0};     // HTTP/1 and HTTP/2 connections idle 2 s or more (buffers shed); this thread writes
    mutable std::mutex refusal_mutex;
    RefusalSample refusals;
    // TLS handshakes refused for their name (none on a listener without a catch-all, or one no site
    // there has): scanners probing port 443 by address (the alpha.70 report). Same mutex.
    std::atomic<std::uint64_t> tls_refused{0};
    RefusalSample tls_refusals;
    // HTTP/3 datagrams this worker's sockets did not take since start (status h3_datagrams_dropped):
    // added by the endpoints' flush only when one was dropped.
    std::atomic<std::uint64_t> h3_dropped{0};
    unsigned sheds = 0;  // connections that dropped their idle buffers or closed since the last trim (this thread only)
    // The configuration this worker hands to new connections and to connections at their
    // next request. Written only by a handler posted to this worker's loop (reload).
    std::shared_ptr<const Generation> gen;
};

struct Listener {
    std::string address;  // "host:port" as configured
    asio::ip::tcp::endpoint endpoint;
    std::string address_text;  // the bound IP as text (SERVER_ADDR)
    std::uint16_t port = 0;
    // An IPv4 listener uses the same port: a [::] listener leaves IPv4 to it (open_acceptor_socket).
    bool ipv4_on_port = false;
    Router router;  // site by Host, location by path
    bool tls = false;
    bool h2 = true;   // TLS: h2 offered through ALPN (the sites' `protocols`)
    bool h2c = false; // plain: the HTTP/2 preface accepted
    bool h3 = false;  // TLS: HTTP/3 over QUIC on the same port number (UDP), phase I
    bool hq = false;  // TLS: the interop runner's hq-interop over QUIC too (AGENSIO_INTEROP builds)
    std::string alt_svc;       // TLS with h3: the alt-svc value (h3=":port"; ma=86400) every h1 and h2 answer carries
    std::string alt_svc_line;  // the same as the HTTP/1 head line, prebuilt
    int access_sink = -1;  // [log] access: the log of a request no site took (no catch-all here), -1 when off
#ifdef AGENSIO_HAS_TLS
    std::shared_ptr<asio::ssl::context> ssl;  // the handshake starts here; SNI switches to the site's context
    std::map<std::string, std::shared_ptr<asio::ssl::context>> tls_contexts;  // by certificate path
    // The names each certificate covers, by the context that presents it: a connection takes
    // the entry of the context its handshake ended with and keeps it (shared) for its life,
    // so a renewal or reload never changes what an established connection is authoritative for.
    std::map<const SSL_CTX*, std::shared_ptr<const CertNames>> cert_names;
    std::string alpn;  // the protocols offered, OpenSSL wire form ("\x02h2\x08http/1.1"), from [server] protocols
    std::shared_ptr<const CertNames> names_for(const SSL_CTX* ctx) const {
        const auto it = cert_names.find(ctx);
        return it == cert_names.end() ? nullptr : it->second;
    }
#endif
    std::vector<std::string> site_names;  // for the startup log
};

// One loaded configuration with everything derived from it: the routers (which point into
// its sites), the TLS contexts, the log sink indexes. A reload builds a new one and
// switches the workers to it; a connection keeps the generation it is serving a request
// from alive through its shared_ptr, so nothing in flight ever sees a dangling pointer.
struct Generation {
    Config cfg;
    std::vector<Listener> listeners;
#ifdef AGENSIO_HAS_TLS
    // Each certificate and key pair the configuration names, loaded once (load_certificates): the
    // listeners' contexts take their material from here, and a carried site whose files no longer
    // load takes it from the previous generation's (design section 26, C3). Never used for a
    // handshake, so sharing one between generations is safe.
    CertificateSet certificates;
    // By pair, its files as they were just before they were read. The watch compares with these once the
    // generation serves, not before: a reload that is refused has loaded nothing.
    std::map<std::string, std::string> cert_stamps;
#endif
    std::vector<std::string> kept_certificates;  // which site keeps the certificate it had, and why, for the reload's log
    SiteConfig control_site;             // the control listener's synthetic site (stable address for its router)
    std::unique_ptr<Listener> control;   // present when [control] is enabled
    // A reload's generation: what the file cache kept from the one before (carry_cache_scopes), for
    // the reload's log line and its answer; empty at a start and for a certificate refresh.
    CacheCarry cache_carry;
    const Listener* find(std::string_view address) const noexcept {
        for (const auto& l : listeners)
            if (l.address == address) return &l;
        return nullptr;
    }
};

class Server : public ControlBackend {
public:
    explicit Server(Config cfg);
    ~Server();

    // Binds all listeners and runs until stop() or SIGINT/SIGTERM. Throws on bind errors.
    void run();
    void stop();
    // After run(), the process's end: nothing is given back piece by piece, since a stop comes in the middle of
    // everything and what is freed may still be used, by a control command on its thread (a download, a task:
    // minutes) or by a connection whose last step never ran.
    [[noreturn]] void end_process() noexcept;
    // SIGHUP / `agensio reload`: loads the configuration file again and, when it is valid
    // and its new listeners bind, switches every worker to it between requests. Requests,
    // upstream exchanges and tunnels in flight finish on the configuration they started
    // with; keep-alive connections pick the new one up at their next request. A bad file
    // or a port that cannot be bound is logged and the current configuration keeps serving.
    // `must_load`: a site file that must load (the control plane's own change): its being set
    // aside refuses the reload; any other file set aside keeps its last good version.
    // The PHP pools go around it (docs/design-php-versions.md 6.1): loaded and checked here
    // on worker 0; with the helper, the preflight and the new pools' up phase off the workers, the switch
    // back on worker 0, then the full phase off them again. One at a time: another is refused while it
    // runs. `done` runs on worker 0.
    void reload_async(std::string must_load, ReloadOptions opts, std::function<void(ReloadOutcome)> done) override;

    const std::vector<Listener>& listeners() const noexcept { return gen_->listeners; }
    unsigned worker_count() const noexcept { return static_cast<unsigned>(workers_.size()); }
    bool reuse_port_enabled() const noexcept { return reuse_port_; }

private:
    struct Acceptor {
        asio::ip::tcp::acceptor socket;
        asio::steady_timer backoff;  // pauses accepting when descriptors run out
        std::string address;         // the listener it serves, looked up in the worker's generation at accept
        Worker* owner;               // the worker whose io_context runs this acceptor
        // The client of the connection accept(2) returned, written by that call itself (its
        // sockaddr argument): no getpeername later, and an address even after the client reset.
        asio::ip::tcp::endpoint peer;
        // Accepting. Written on worker 0 (a reload that removes the listener), read by the owner at
        // each accept: an atomic since 0.1.0-alpha.152 (a plain bool across two threads before).
        std::atomic<bool> open{true};
        bool v6only = false;         // [::] opened IPv6-only: next to an IPv4 listener on its port, without SO_REUSEPORT
        // The owner's loop holds nothing of this acceptor any more (its accept and its back-off wait
        // have ended): the object may be destroyed and its place in the table taken.
        std::atomic<bool> closed{false};
        Acceptor(asio::io_context& ctx, std::string a, Worker* w)
            : socket(ctx), backoff(ctx), address(std::move(a)), owner(w) {}
    };

    void build_listeners(Generation& gen);
    // Loads every certificate of `gen` before the listeners are built; a site whose pair does not
    // load is set aside with its file, a carried one keeps `previous`'s material. Throws for the
    // main file's sites. Returns the lines to log for material kept.
    std::vector<std::string> load_certificates(Generation& gen, const Generation* previous);
    void log_notices(const std::vector<AccessNotice>& notices);
    control::TlsFacts tls_facts();  // the certificates as served and the ACME failures, for health (T2)
    bool switch_to(const std::shared_ptr<Generation>& gen, std::string& error, std::size_t& bound, std::size_t& closed, bool logs);
    // A reload's halves: the configuration loaded and its certificates (null with `error` when refused),
    // and the switch to it with what a reload logs.
    // `no_php`: site files whose PHP did not come up and why; they are set aside too.
    std::shared_ptr<Generation> prepare_reload(std::string& error, std::string_view must_load, const std::map<std::string, std::string>& no_php = {}, Config* loaded = nullptr);
    bool commit_reload(const std::shared_ptr<Generation>& gen, std::string& error);
    // The helper's full phase on a thread (every version's pool directory as the configuration on disk
    // assigns it, but for what the running one uses and the files it set aside), `done` on worker 0; nothing without the
    // helper or generated pools.
    void pools_after(bool had_pools, std::function<void(json::Value)> done);
    // The control plane's slow work and the hourly expiries, off the workers (the memory-safety review
    // of 2026-11-19, M19: an exception on such a thread ended the server through std::terminate, with no
    // line in the error log, and a thread that could not be made threw on worker 0, where run_worker
    // ends the server). spawn: `body` on a thread of its own, detached; an exception that leaves it is
    // logged, and false, logged too, when no thread could be made. off_workers: `work`'s result handed to
    // `deliver` on worker 0; for the control request it serves, `done` gets an answer made 500 when `work`
    // throws (logged) and 503 with Retry-After when no thread takes it. `read`: one of the reads any
    // viewer may ask (logs, health's probes, php, the helper's reads), of which kControlReads run at once;
    // past them the same 503.
    // Nobody waits for such a thread, a stop neither: it uses this server until the process ends (end_process).
    bool spawn(const char* what, std::function<void()> body);
    template <class Work, class Deliver>
    void off_workers(const char* what, bool read, Work work, Deliver deliver, std::function<void(json::Value)> done);
    static constexpr int kControlReads = 8;
    std::atomic<int> control_reads_{0};
    // The end of reload_async's switch, on worker 0: reloading_ cleared, the answer, then the reload a
    // SIGHUP asked for meanwhile.
    void end_reload(std::function<void(ReloadOutcome)>& done, ReloadOutcome o);
    // The credential files the hosting rules found readable (Config::exposed_credentials, 2026-10-22):
    // the helper makes each site's private as its account, one request per site; blocking, so at a
    // start before the listeners accept and on a reload's thread, never on a worker. Nothing without
    // the helper. log_tightened says what it did in the error and audit logs.
    json::Value tighten_credentials(const Config& cfg);
    void log_tightened(const Config& cfg, const json::Value& results, std::string_view when);
    bool reloading() override { return reloading_; }
    bool reloading_ = false;     // a reload between its load and its last phase (worker 0 only)
    bool reload_again_ = false;  // a SIGHUP came meanwhile: it runs once that reload is done
    void prepare_served_record();  // <state_dir>/server, the server's account's (alpha.63 report, finding 1)
    void record_served();          // after a start and a reload
    bool record_warned_ = false;
    // The certificate refresh and its hourly watch (step T3).
    // What one refresh did with the pairs it read: loaded (a new certificate served), unchanged (the
    // files hold the one served), waiting (not valid yet, the one served keeps serving), failed (could
    // not be loaded, or the switch was refused).
    struct RefreshTally {
        std::size_t loaded = 0, unchanged = 0, waiting = 0, failed = 0;
    };
    // `told`: a person asked for this pair (cert-renew), so one that is not valid yet is loaded too.
    bool refresh_certificates(std::string& error, const std::vector<std::string>& only, std::vector<std::string>& report,
                              RefreshTally* tally = nullptr, bool told = false);
    void arm_certificate_watch();
    // Certificates put in place before their first day (docs/tls.md 3.1; certificate_waiting has the rule).
#ifdef AGENSIO_HAS_TLS
    // Whether the pair's files wait while `served` serves; noted in cert_waiting_. `fresh`: what they hold, null: read here.
    bool certificate_waits(const TlsConfig& t, asio::ssl::context* fresh, asio::ssl::context* served);
#endif
    // After a start, a reload, a refresh and at the stop: what is served kept on disk for each pair that waits, so a
    // restart finds it, the copies of those that wait no more removed, and the next check set for the first day.
    void settle_waiting_certificates();
    std::chrono::seconds next_certificate_check() const;  // an hour, or the first day of one that waits when that is sooner
    struct WaitingCertificate {
        std::time_t first = 0;
        std::string words;
        bool said = false;  // in the error log, once per certificate
    };
    std::map<std::string, WaitingCertificate> cert_waiting_;  // by pair; worker 0's
#ifdef AGENSIO_HAS_TLS
    static std::string pair_stamp(const TlsConfig& t);
#endif
    std::map<std::string, std::string> cert_stamps_;       // by pair: the files as last loaded (or tried)
    std::map<std::string, std::string> cert_load_errors_;  // by pair: why its files did not load, last time
    std::chrono::seconds cert_watch_interval_{3600};       // the watch's timer is declared after workers_
    // access_log_keep_days's hourly run (AGENSIO_LOG_EXPIRE_SECONDS for the tests) and its last failures
    // ({site, log, days, error}) for health, written by the run's thread.
    std::chrono::seconds log_expiry_interval_{3600};
    mutable std::mutex log_expiry_mutex_;
    json::Value log_expiry_failed_;
    // The last reopen's files that did not open again (SIGUSR1, logs_reopen; the alpha.129 report, P3), each
    // {path, writers, error}: their lines go on into the file opened before. Health's log_reopen_failed.
    mutable std::mutex reopen_mutex_;
    json::Value reopen_failed_ = json::Value::array();
    // Every log reopened; each one that did not, said in the error log; the failures kept for health and answered.
    json::Value reopen_and_report(std::string_view how);
    // What the watch has done, for status and health's certificate_watch_stalled; worker 0's, as the
    // timer is. `armed` is the start (the first run is due an interval later), `last` {} before it.
    struct CertWatchRecord {
        std::chrono::steady_clock::time_point armed{}, last{};
        unsigned long runs = 0, loaded = 0, failed = 0;  // since the start
        std::size_t last_changed = 0;                    // the last run's pairs whose files changed
        RefreshTally last_tally;                         // and what loading them did
    } cert_watch_;
    void build_workers();
    std::size_t open_acceptor(const Listener& listener, Worker& worker, bool reuse_port);
    void open_acceptor_socket(Acceptor& acc, const Listener& listener, bool reuse_port);
    // The accept loop of one acceptor, on its owner's loop. By the acceptor itself, never by its
    // place in `acceptors_`: that table is worker 0's alone (a reload grows it there), and the
    // object stays where it is until `closed`.
    void start_accept(Acceptor& acc);
    // A connection accepted while its worker is at the ceiling: counted, a plain client told
    // 503 with Retry-After, a TLS one closed before any handshake work, one log line per
    // worker per ten seconds. Runs on the worker's own loop.
    void refuse_connection(asio::ip::tcp::socket& sock, const asio::ip::tcp::endpoint& peer, const Listener& l, Worker& w, const Worker& here);
    // A refusal at the ceiling, TCP or QUIC: counted, sampled with the client and the listener, and
    // one error-log line per worker per ten seconds. Runs on the worker's own loop.
    void note_refusal(Worker& w, const asio::ip::address& peer, const std::string& listener);
    // The error log line for a worker at its ceiling, from its sample (under refusal_mutex).
    std::string ceiling_line(const Worker& w, const RefusalSample& s, std::chrono::steady_clock::time_point now) const;
    // Every worker's refusals merged, for status and health.
    control::RefusalReport refusal_report() const;
    void open_logs();
    void assign_log_sinks(Config& cfg);  // site access logs into the registry (opened by isolate_logs)
    // Every log the configuration names opened, the sinks of the sites that stay assigned (docs/
    // configuration.md 8c): a site whose access log cannot be opened (a link below the log directory, a
    // file this account cannot create in root's directory on a reload) is set aside with its file, as a
    // file that does not load is (design section 26); one of the server's own, or a main-file site's,
    // refuses the start or the reload: false with `error`.
    bool isolate_logs(Config& cfg, const Config* running, std::string& error);
    // Every open log handed over on its descriptor, never by path: the server's own files agensio:agensio
    // 0640, a site's agensio:<site group> when every site writing it is that account's, else the server's.
    // Needs root (the start); after the drop a site's group is the helper's to give (site_create's log_own).
    void own_logs(const Config& cfg);
    void drop_privileges();   // server.user: after binding and opening logs
    void arm_flush(Worker& w);
    void write_pid_file();
    void remove_pid_file() noexcept;
    void prepare_acme(const Config& cfg);  // storage tree and placeholder certificates for tls = "auto" sites
    void open_control();                   // the control socket (F0/F1), before the privilege drop
    RoleGroups resolve_control_groups(const Config& cfg);  // the role groups' ids by name
    void apply_control_groups(const Config& cfg);          // a reload's new role groups, on worker 0
    void start_accept_control();
    // HTTP/3 (phase I, docs/design-http3.md): a UDP endpoint per TLS listener that lists
    // h3, on worker 0 in this slice; bound before the privilege drop like the acceptors.
    void open_h3();
    void start_h3();
    void reload_h3(const Config& cfg);
    // False, with `error` (and the bind's errno in `code`), when a socket cannot be bound; nothing of
    // the listener is kept then.
    bool open_h3_listener(const Listener& l, const Config& cfg, bool start, std::string& error, int* code = nullptr);
    // A reload, before the switch: the sockets of every listener that gains h3. One that cannot be
    // bound (a privileged port once the server dropped root, the alpha.110 report, whose throw from
    // after the switch ended the server; a port another process holds, alpha.112) keeps h3 off in
    // `gen`, no alt-svc; the next reload tries again.
    void open_gained_h3(Generation& gen);
    void sync_h3(const std::shared_ptr<const Generation>& gen);  // after the switch: closes what lost h3
    // The h3 listeners a reload could not open, with the bind's error, its cause and fix: status's
    // h3_waiting, the reload's warning, its answer (restart_pending for those a restart binds,
    // h3_unbound for the rest) and health name them (worker 0).
    std::vector<control::H3BindProblem> h3_waiting_;
    void stop_h3();
    struct H3Endpoints;
    json::Value status() override;
    json::Value sites() override;
    json::Value site(std::string_view name, bool& found) override;
    json::Value validate() override;
    json::Value logs(std::string_view target) override;
    json::Value health() override;
    void health_async(std::function<void(json::Value)> done) override;
    void probe_async(std::vector<control::CanonicalProbe> probes, std::function<void()> done) override;
    void logs_async(std::string target, std::function<void(json::Value)> done) override;
    void php_versions_async(std::function<void(json::Value)> done) override;
    json::Value health_with(const std::vector<control::Finding>& more);
    std::vector<std::string> restart_pending() override {
        std::vector<std::string> keys = control::restart_needed(gen_->cfg, cfg_);
        for (const auto& w : h3_waiting_)
            if (w.restart) keys.push_back("h3 on udp " + w.address);
        return keys;
    }
    std::vector<control::H3BindProblem> h3_unbound() override {
        std::vector<control::H3BindProblem> out;
        for (const auto& w : h3_waiting_)
            if (!w.restart) out.push_back(w);
        return out;
    }
    bool renew_certificate(std::string_view site, std::string& error, std::string& message) override;
    json::Value reopen_logs() override { return reopen_and_report("logs_reopen"); }
    const Config& running() override { return gen_->cfg; }
    bool provision_available() override { return provisioner_.available(); }
    json::Value provision(const json::Value& req) override { return provisioner_.request(req); }
    void install_async(const json::Value& req, std::function<void(json::Value)> done) override;
    void task_async(const json::Value& req, std::function<void(json::Value)> done) override;
    void env_async(const json::Value& req, std::function<void(json::Value)> done) override;
    void auth_users_async(const json::Value& req, std::function<void(json::Value)> done) override;
    int env_file_state(std::string_view site, std::vector<std::string>& exposed) override;
    void helper_async(const json::Value& req, std::function<void(json::Value)> done) override;
    void provision_async(const json::Value& req, std::function<void(json::Value)> done) override;
    std::string uploads_dir() override { return uploads_dir_; }
    void prepare_uploads();  // <state_dir>/uploads, the server's own, before the privilege drop
    bool privileged() override {
#ifdef _WIN32
        return true;
#else
        return ::geteuid() == 0;
#endif
    }


    Config cfg_;                            // the boot configuration: workers, cache, sendfile, user; restart-only
    std::shared_ptr<const Generation> gen_;  // the live one; the workers hold their own pointer
    LogRegistry logs_;
    ErrorLog error_log_;
    bool access_logging_ = false;
    FileCache cache_;
    // The copies of cached files made once (docs/design-compression.md 5): one thread, started with
    // the server when the build has brotli or zlib, stopped with it.
    std::unique_ptr<CopyMaker> copy_maker_;
    StaticHandler handler_;
    FcgiHandler fcgi_handler_;
    ProxyHandler proxy_handler_;
    CgiHandler cgi_handler_;
    ControlHandler control_handler_;
    HttparenaHandler httparena_handler_;
    Dispatcher dispatcher_;
    AcmeManager acme_{error_log_};
    Provisioner provisioner_;
    cgi::Starter scripts_;
    // The process that starts CGI scripts where there is no root helper to look after it (services/cgi_starter.hpp).
    void start_scripts(const Config& cfg, bool exactly);
    bool accounts_settled() const;  // no account can be given or taken any more
    std::string scripts_waiting(const Config& cfg) const;  // the sites whose scripts have no account before a restart, or ""
    std::string uploads_dir_;
    void arm_trash_expiry();
    void arm_log_expiry();
    void expire_trash(const json::Value& hs, const std::string& hist);  // their threads' work
    void expire_logs(const std::vector<log_retention::Keep>& keeps);
    // Idle connections to origins that belong to no worker (proxy.pool = "shared",
    // docs/design-upstream-pool.md). Declared before the workers, whose pools point at it.
    SharedPool shared_pool_;
    std::vector<std::unique_ptr<Worker>> workers_;
    // Timers on worker 0's context. Declared after workers_, so they are destroyed first: a timer
    // destroyed after its context's timer service reads freed memory (2026-10-09, the sanitizer
    // build at every exit with the helper running, which arms the trash timer; 2026-10-14, the
    // certificate watch's, declared above until then, at every exit of a server with TLS).
    std::unique_ptr<asio::steady_timer> trash_timer_;       // hourly: expired trash entries removed through the helper
    std::unique_ptr<asio::steady_timer> cert_watch_timer_;  // hourly: certificate files changed on disk (step T3)
    std::unique_ptr<asio::steady_timer> log_expiry_timer_;  // hourly: access_log_keep_days's rotated files deleted
    // [[site.auth]]'s verification pool. Declared after workers_, so it is destroyed first: its
    // threads post results into the workers' contexts and must stop before those go. Only in a
    // build with authentication (core/auth.cpp is compiled only then).
#ifdef AGENSIO_HAS_AUTH
    std::unique_ptr<auth::Verifier> auth_verifier_;
#endif
    // Worker 0's alone, at the start and at every reload. The acceptors' own loops reach an
    // acceptor through the pointer handed to them (start_accept), which holds until `closed`.
    std::vector<std::unique_ptr<Acceptor>> acceptors_;
    std::unique_ptr<H3Endpoints> h3_;
    std::vector<std::unique_ptr<asio::executor_work_guard<asio::io_context::executor_type>>> guards_;
    std::vector<std::thread> threads_;  // joined in run(); not jthread: libc++ has it only as experimental
    std::atomic<unsigned> next_worker_{0};
    std::uint64_t fd_limit_ = 0;                        // the open-file limit after run() raised it
    std::atomic<std::uint64_t> max_connections_{0};     // the per-worker ceiling in force (connection_ceiling)
    bool reuse_port_ = false;
    std::atomic<bool> stopping_{false};
#ifdef ASIO_HAS_LOCAL_SOCKETS
    std::unique_ptr<asio::local::stream_protocol::acceptor> control_acceptor_;
#endif
    RoleGroups control_groups_;
    long server_uid_ = -1;
    int audit_sink_ = -1;
    int error_sink_ = -1;
    std::chrono::system_clock::time_point started_ = std::chrono::system_clock::now();
};

// What the h3 startup line says about its sockets' buffers when the kernel granted less than was
// asked (`asked` bytes each way; `rcvbuf` and `sndbuf` as Linux reports them, twice the usable size;
// 0: not known). Empty when neither was capped.
std::string quic_buffers_note(int rcvbuf, int sndbuf, int asked);

}  // namespace agensio
