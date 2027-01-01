#include "server.hpp"
#include "compress.hpp"

#ifdef AGENSIO_HAS_QUIC
#include "http3/connection.hpp"
#include "quic/tls.hpp"
#endif

#include "core/cpus.hpp"
#include "core/openssl_compat.hpp"
#include "control/binaries.hpp"
#include "control/commands.hpp"
#include "control/php.hpp"
#include "control/peer.hpp"
#include "control/probe.hpp"
#include "control/protection.hpp"
#include "services/accounts.hpp"
#include "services/install.hpp"
#include "services/pools.hpp"
#include "services/root_commands.hpp"
#include "services/root_paths.hpp"
#include "services/provision.hpp"
#include "services/appenv.hpp"
#include "services/dotenv.hpp"
#include "services/approvers.hpp"
#include "services/files.hpp"
#include "services/history.hpp"
#include "services/accounts.hpp"
#include "services/log_retention.hpp"
#ifdef AGENSIO_HAS_AUTH
#include "services/authusers.hpp"
#endif
#include "services/tasks.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <grp.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <chrono>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <functional>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <utility>

#include "file.hpp"
#include "http1/connection.hpp"
#include "net/free_bind.hpp"
#include "response.hpp"

#ifdef AGENSIO_HAS_TLS
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
#define AGENSIO_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define AGENSIO_ASAN 1
#endif
#endif
#ifdef AGENSIO_ASAN
#include <sanitizer/lsan_interface.h>
#endif

namespace agensio {

namespace {

// A notice as an error-log line: the log path and certificate ones with their fix, which they carry apart for health
// (the alpha.130 report, F3a: the refusal's fix was inside its text before, so the line keeps it).
std::string notice_line(const AccessNotice& n) {
    return (n.code.starts_with("log_path_") || n.code.starts_with("certificate_")) && !n.fix.empty() ? n.text + "; fix: " + n.fix : n.text;
}

// The key of a certificate and key pair in the server's tables.
std::string pair_of(const TlsConfig& t) { return t.cert.string() + '\n' + t.key.string(); }

// Runs f off the workers; an exception it throws is logged, `what` stopped and `after` what happens
// now, instead of ending the server (the memory-safety review of 2026-11-19, M19). False when it threw.
template <class F>
bool logging_exceptions(ErrorLog& log, std::string_view what, std::string_view after, F&& f) {
    try {
        f();
        return true;
    } catch (const std::exception& e) {
        log.error(std::string(what) + ": stopped by an exception: " + e.what() + "; " + std::string(after));
    } catch (...) {
        log.error(std::string(what) + ": stopped by an exception of no known type; " + std::string(after));
    }
    return false;
}

}  // namespace

namespace {

#if defined(SO_REUSEPORT)
using reuse_port_option = asio::detail::socket_option::boolean<SOL_SOCKET, SO_REUSEPORT>;
constexpr bool kHasReusePort = true;
#else
using reuse_port_option = asio::socket_base::reuse_address;  // placeholder, never used
constexpr bool kHasReusePort = false;
#endif

asio::ip::tcp::endpoint parse_endpoint(const std::string& address) {
    std::string host, port_text;
    if (!split_listen(address, host, port_text)) throw std::runtime_error("invalid listen address '" + address + "'");
    const unsigned short port = static_cast<unsigned short>(std::stoi(port_text));
    asio::error_code ec;
    auto ip = asio::ip::make_address(host, ec);
    if (ec) throw std::runtime_error("invalid listen address '" + address + "'");
    return asio::ip::tcp::endpoint(ip, port);
}

}  // namespace

Server::Server(Config cfg)
    : cfg_(cfg),
      cache_(cfg_.cache_max_file_size, cfg_.cache_max_size, cfg_.cache_evict_fraction, cfg_.cache_max_open_files),
      handler_(cfg_, cache_),
      fcgi_handler_(cfg_, error_log_),
      proxy_handler_(cfg_, error_log_),
      cgi_handler_(cfg_, error_log_),
      control_handler_(error_log_),
      dispatcher_(handler_, fcgi_handler_, proxy_handler_, cgi_handler_, control_handler_, httparena_handler_) {
    auto gen = std::make_shared<Generation>();
    gen->cfg = std::move(cfg);
    // The certificate watch's period (step T3): an hour; shorter only for the tests.
    if (const char* w = std::getenv("AGENSIO_CERT_WATCH_SECONDS"))
        if (const long v = std::strtol(w, nullptr, 10); v >= 1) cert_watch_interval_ = std::chrono::seconds(v);
    if (const char* w = std::getenv("AGENSIO_LOG_EXPIRE_SECONDS"))
        if (const long v = std::strtol(w, nullptr, 10); v >= 1) log_expiry_interval_ = std::chrono::seconds(v);
#ifdef AGENSIO_HAS_AUTH
    // A few threads for [[site.auth]]'s slow hashes, whatever the workers do: at most four,
    // a quarter of the machine's threads, never none.
    auth_verifier_ = std::make_unique<auth::Verifier>(std::clamp(std::thread::hardware_concurrency() / 4, 1u, 4u));
    dispatcher_.set_verifier(auth_verifier_.get());
#endif
    // The copies of cached files (docs/design-compression.md 5): one thread, idle on its queue until a
    // site asks, started whatever the boot configuration says, since response_compression applies at a
    // reload and the handler's pointer to it is never changed while workers run (before 2026-10-31 it
    // was started only for a boot site with compression on, and only in builds with authentication).
    if (coding_built(Encoding::br) || coding_built(Encoding::gzip)) {
        copy_maker_ = std::make_unique<CopyMaker>(cache_);
        handler_.set_copy_maker(copy_maker_.get());
    }
    open_logs();
    if (cfg_.control.enabled) audit_sink_ = logs_.add(cfg_.control.audit);
    control_handler_.attach(this, &logs_, audit_sink_);
    {
        // Where the logs are opened (docs/configuration.md 8c): below the log directory through the
        // no-link walk, with sites/ the server account's; a site whose log cannot be opened is set aside.
        std::string err;
        if (!isolate_logs(gen->cfg, nullptr, err)) throw std::runtime_error(err);
    }
    own_logs(gen->cfg);
    for (const auto& o : gen->cfg.orphan_additions)
        error_log_.warn(o.file + " holds root additions for site " + o.site + ", which is not in the configuration (disabled or deleted): ignored");
    prepare_acme(gen->cfg);
    load_certificates(*gen, nullptr);  // a site whose pair does not load is set aside here (C3)
    // Read as root now; every reload reads them as server.user (step T1).
    for (const auto& p : tls_read_problems(gen->cfg, system_facts())) error_log_.warn(p.message + "; fix: " + p.fix);
    for (const auto& h : gen->cfg.held_back)
        error_log_.error(h.site.empty() ? h.file + " set aside, its sites are not served: " + h.error
                                        : "site " + h.site + " of " + h.file + " set aside, not served (the file's other sites are): " + h.error);
    // Without the record load order decides a conflict between site files, as before the record
    // existed: a warning for each it decided, since the name may have gone to another file than
    // the one served before (the alpha.64 report, finding 2); with none, a note.
    if (!gen->cfg.served_record_read) {
        if (gen->cfg.order_decided.empty())
            error_log_.info(served_record_absence(gen->cfg) + ": no conflict between site files at this start, so it was not needed");
        for (const auto& d : gen->cfg.order_decided) error_log_.warn(served_record_absence(gen->cfg) + ": load order decided: " + d);
    }
    log_notices(main_file_notices(gen->cfg, system_facts()));
    log_notices(access_notices(gen->cfg));
    if (const std::string own = cgi_account_notice(gen->cfg, system_facts()); !own.empty()) error_log_.warn(own);
#ifdef AGENSIO_HAS_TLS
    log_notices(certificate_notices(gen->cfg, gen->certificates));
    cert_stamps_ = std::move(gen->cert_stamps);
#endif
    warm_response_tables();
    build_listeners(*gen);
    gen_ = std::move(gen);
    build_workers();
    dispatcher_.set_acme(&acme_.challenges());
    dispatcher_.set_error_log(&error_log_);
}

#ifndef _WIN32
// The account the server is about to become, and what root prepares for it is given to; none when it does not start as root.
static rootpath::Account account_after_drop(const Config& cfg) {
    unsigned uid = 0, gid = 0;
    const HostFacts facts = system_facts();
    if (cfg.user.empty() || ::geteuid() != 0 || !facts.user(cfg.user, uid, gid)) return {};
    if (!cfg.group.empty()) facts.group(cfg.group, gid);
    return {static_cast<int>(uid), static_cast<int>(gid)};
}
#endif

// The ACME storage tree, owned by server.user when we start as root so the manager can
// still write renewals after the privilege drop, and a self-signed placeholder for every
// certificate that does not exist yet so the listener can come up before the first order.
void Server::prepare_acme(const Config& cfg) {
#ifdef AGENSIO_HAS_TLS
    const auto sites = acme::sites_of(cfg);
    if (sites.empty()) return;
    const rootpath::Account to = account_after_drop(cfg_);
    acme::prepare_storage(cfg, sites, to.uid, to.gid);
#else
    (void)cfg;
#endif
}

Server::~Server() {
    stop();
    remove_pid_file();
}

void Server::end_process() noexcept {
    remove_pid_file();
#ifdef AGENSIO_ASAN
    __lsan_do_leak_check();  // what a normal exit does, here with the server standing: what it still holds is no leak
#endif
    std::_Exit(0);
}

// What an upload under way when the server last ended has left (ControlHandler::upload_receive).
static void remove_cut_uploads(const std::string& dir) {
    std::error_code ec, ignored;
    for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (name.starts_with('.') && name.ends_with(".part")) std::filesystem::remove(it->path(), ignored);
    }
}

// The error log first so startup messages have somewhere to go.
void Server::open_logs() {
    error_sink_ = logs_.add(cfg_.log.error);
    LogLevel level = LogLevel::warn;
    parse_log_level(cfg_.log.level, level);
    error_log_.configure(&logs_, error_sink_, level);
}

// One sink per distinct path, shared across generations (the registry keeps a path's
// descriptor as long as the process runs).
void Server::assign_log_sinks(Config& cfg) {
    // Only the files this configuration names are opened and reopened from now on: the
    // server's own two, and every site's. A deleted site's sink keeps its descriptor and is
    // left alone (before 2026-09-30 every reload recreated its file, empty).
    logs_.unmark_all();
    for (int own : {error_sink_, audit_sink_})
        if (own >= 0) logs_.sink(own).set_wanted(true);
    for (auto& site : cfg.sites) {
        site.access_log_sink = logs_.add(site.access_log);
        if (site.access_log_sink >= 0) access_logging_ = true;
    }
    cfg.log.access_sink = logs_.add(cfg.log.access);  // what no site took (alpha.70)
    if (cfg.log.access_sink >= 0) access_logging_ = true;
}

bool Server::isolate_logs(Config& cfg, const Config* running, std::string& error) {
    {
        // The walk's start is this configuration's log directory ([log] access applies on reload, and
        // the loader held the sites' logs to the same directory); whom sites/ belongs to is the server's
        // account, restart-only, resolved once.
        LogPlacement where = logs_.placement();
        where.directory = log_directory(cfg);
#ifndef _WIN32
        unsigned uid = 0, gid = 0;
        if (where.uid < 0 && !cfg_.user.empty() && system_facts().user(cfg_.user, uid, gid)) {
            if (!cfg_.group.empty()) system_facts().group(cfg_.group, gid);
            where.uid = static_cast<long>(uid);
            where.gid = static_cast<long>(gid);
        }
#endif
        logs_.set_placement(std::move(where));
    }
    assign_log_sinks(cfg);
    std::vector<LogRegistry::Failure> failed;
    logs_.open_wanted(failed);
    if (failed.empty()) return true;
    // What to do about it, by the errno: the walk's refusals carry their fix (a link, a FIFO, a directory
    // agensio does not make); a file this account cannot create (a reload, after the privilege drop, in
    // root's directory) root creates, or a restart does.
    auto fix = [&](const LogRegistry::Failure& f, const SiteConfig* site) -> std::string {
        if (f.err == EACCES && ::geteuid() != 0) {
            const std::string user = cfg_.user.empty() ? std::string("agensio") : cfg_.user;
            const std::string group = site && !site->user.empty() ? (site->group.empty() ? site->user : site->group) : (cfg_.group.empty() ? user : cfg_.group);
            return "; as root: install -o " + shell_word(user) + " -g " + shell_word(group) + " -m 0640 /dev/null " + shell_word(f.path) + ", then reload; or restart agensio, which creates it as root";
        }
        return "";  // the walk's refusals carry their fix (a missing directory's too)
    };
    for (const std::string& own : {cfg.log.error, cfg.log.access, cfg.control.audit})
        for (const auto& f : failed)
            if (!own.empty() && f.path == own) {
                error = "cannot open log file " + f.why + fix(f, nullptr);
                return false;
            }
    // A site file's with its file, a main-file site's alone (the owner's decision, 2026-11-05): what stands in
    // the log directory never stops the start of the other sites.
    set_aside_for_logs(cfg, running, [&](const SiteConfig& site) -> std::string {
        for (const auto& f : failed)
            if (site.access_log == f.path && !site.server_names.empty())
                return "cannot open the access log of " + site.server_names.front() + ": " + f.why + fix(f, &site);
        return {};
    });
    assign_log_sinks(cfg);  // the sinks of the sites that stay; a set-aside site's sink is not wanted
    return true;
}

json::Value Server::reopen_and_report(std::string_view how) {
    const std::vector<LogRegistry::Failure> failed = logs_.reopen_all();
    json::Value out = json::Value::array();
    const Config& cfg = gen_->cfg;
    for (const auto& f : failed) {
        // Who writes the file: the server's own logs by their keys, then the sites.
        std::string writers, site_name;  // site_name: the one site writing it alone, the finding's site (the alpha.130 report, F3b)
        std::size_t count = 0;
        bool server_file = false;
        auto add = [&](const std::string& w, bool own) {
            writers += (writers.empty() ? "" : ", ") + w;
            ++count;
            server_file = server_file || own;
        };
        if (f.path == cfg.log.error) add("[log] error", true);
        if (f.path == cfg.log.access) add("[log] access", true);
        if (f.path == cfg.control.audit) add("[control] audit", true);
        for (const auto& site : cfg.sites)
            if (site.access_log == f.path && f.path != cfg.log.access && !site.server_names.empty()) {
                add(site.server_names.front(), false);
                site_name = site.server_names.front();
            }
        if (server_file || count != 1) site_name.clear();
        error_log_.error("cannot reopen log file (" + std::string(how) + ") for " + (writers.empty() ? std::string("?") : writers) + ": " + f.why +
                         "; its lines go on into the file opened before, which logrotate's next run compresses and removes, until a reopen opens it");
        out.push(json::Value::object().set("path", f.path).set("writers", writers).set("site", site_name.empty() ? json::Value() : json::Value(site_name)).set("error", f.why));
    }
    std::lock_guard<std::mutex> lock(reopen_mutex_);
    reopen_failed_ = out;
    return out;
}

void Server::own_logs(const Config& cfg) {
#ifndef _WIN32
    const HostFacts facts = system_facts();
    unsigned agensio_uid = ::geteuid();
    unsigned agensio_gid = ::getegid();
    if (!cfg_.user.empty()) {
        unsigned primary = 0;
        if (facts.user(cfg_.user, agensio_uid, primary)) agensio_gid = primary;
    }
    if (!cfg_.group.empty()) facts.group(cfg_.group, agensio_gid);
    // The group that reads each sink: a site's own when every site writing the file is that
    // account's, the server's for its own files, a file sites of two accounts share, or a site
    // without an account (whose file the start made as root before 0.1.0-alpha.129 and never handed
    // over, so every reload after it was refused: "cannot open log file ...: Permission denied").
    struct Reader {
        unsigned gid = 0;
        bool mixed = false;
        const SiteConfig* site = nullptr;  // the one site with a user writing it, for the warning
    };
    std::map<int, Reader> readers;
    for (int own : {error_sink_, cfg.log.access_sink, audit_sink_})
        if (own >= 0) readers[own] = {agensio_gid, true, nullptr};
    for (const auto& site : cfg.sites) {
        if (site.access_log_sink < 0) continue;
        unsigned uid = 0, gid = agensio_gid;
        if (!site.user.empty()) {
            if (!facts.user(site.user, uid, gid)) continue;  // check_hosting already refused this
            if (!site.group.empty()) facts.group(site.group, gid);
        }
        auto [it, fresh] = readers.try_emplace(site.access_log_sink, Reader{gid, false, site.user.empty() ? nullptr : &site});
        if (!fresh && it->second.gid != gid) it->second.mixed = true;
    }
    for (const auto& [id, r] : readers) {
        LogFile& f = logs_.sink(id);
        if (!f.is_open() || !f.wanted()) continue;
        const unsigned gid = r.mixed ? agensio_gid : r.gid;
        if (f.own(agensio_uid, gid)) continue;
        // Not root: a site's group is the helper's to give (site_create's log_own); without one, say so once.
        if (::geteuid() == 0 || provisioner_.available() || !r.site) continue;
        error_log_.warn("cannot chown " + f.path() + " to " + std::to_string(agensio_uid) + ":" + (r.site->group.empty() ? r.site->user : r.site->group) +
                        " (not root); " + r.site->user + " cannot read its log");
    }
#else
    (void)cfg;
#endif
}

// Root only for what needs it: binding privileged ports and opening files other users
// must not write. Everything after this runs as server.user. Sockets and log descriptors
// stay open across the switch. Refuses to keep running as root when no user is given.
void Server::drop_privileges() {
#ifndef _WIN32
    if (cfg_.user.empty()) {
        if (::geteuid() == 0) error_log_.warn("running as root; set server.user to drop privileges after binding");
        return;
    }
    unsigned uid = 0, gid = 0;
    const HostFacts facts = system_facts();
    if (!facts.user(cfg_.user, uid, gid)) throw std::runtime_error("server.user: user '" + cfg_.user + "' does not exist");
    if (!cfg_.group.empty() && !facts.group(cfg_.group, gid))
        throw std::runtime_error("server.group: group '" + cfg_.group + "' does not exist");
    if (::geteuid() == uid && ::getegid() == gid) return;  // already that user (started by systemd as it)
    if (::geteuid() != 0)
        throw std::runtime_error("server.user is set to '" + cfg_.user + "' but agensio is not root and cannot switch");
    if (::initgroups(cfg_.user.c_str(), static_cast<gid_t>(gid)) != 0 || ::setgid(static_cast<gid_t>(gid)) != 0 ||
        ::setuid(static_cast<uid_t>(uid)) != 0)
        throw std::runtime_error("cannot switch to user " + cfg_.user + ": " + std::strerror(errno));
    if (::setuid(0) == 0) throw std::runtime_error("privilege drop did not stick");
    error_log_.info("running as " + cfg_.user + " (uid " + std::to_string(uid) + ", gid " + std::to_string(gid) + ")");
#endif
}

#if defined(__GLIBC__)
#include <malloc.h>
#include <map>
#endif
// Not in an AddressSanitizer build: the allocator is the sanitizer's, so glibc's heap has nothing
// to give back, and malloc_trim walking it crashed the sanitizer server now and then (a SEGV in
// malloc_trim during tests/reload.sh, 2026-10-08).
static void trim_heap() noexcept {
#if defined(__GLIBC__) && !defined(AGENSIO_ASAN)
    malloc_trim(0);
#endif
}
// The heap's thresholds, once at start. glibc maps a block above M_MMAP_THRESHOLD from the kernel
// and unmaps it at free, so the next allocation of that size faults every page in again, zeroed;
// it raises the threshold to the size of each mapped block it frees, and a block that recurs at
// exactly that size is mapped every time (the test is >=), so which blocks of a process pay depends
// on its history. The brotli encoder made per answer (compress.cpp) allocates six blocks of 7 KB
// to 540 KB (the hasher's 256 KB among them) and paid 84 page faults and 36 us on every 33 KB page
// (150 against 114 us per request); the A/B of 2026-10-31 saw the base at 114 and the new side at
// 151 on the same encoder code, the padding having shifted the heap's layout
// (bench/results/brotli-faults-20261031.md). Blocks under 2 MB come from the heap now and its top
// is given back only above 8 MB of free space (the automatic trim at free); trim_heap() still
// returns everything when a worker's connections go idle or close, so idle memory is what it was.
static void tune_heap() noexcept {
#if defined(__GLIBC__) && !defined(AGENSIO_ASAN)
    mallopt(M_MMAP_THRESHOLD, 2 * 1024 * 1024);
    mallopt(M_TRIM_THRESHOLD, 8 * 1024 * 1024);
#endif
}

void Server::arm_flush(Worker& w) {
    w.flush_timer.expires_after(std::chrono::seconds(1));
    w.flush_timer.async_wait([this, &w](const asio::error_code& ec) {
        if (ec) return;
        dispatcher_.access_log_tick(w.state, std::time(nullptr));  // held-back access lines, counted
        w.state.logs.flush();
        // Buffers shed by idle connections and those of closed connections are freed, but
        // glibc keeps freed chunks of that size mapped: a trim once a second, only when
        // something was freed, gives the pages back (measured: 3,000 idle connections held
        // 75 MB of RSS until this ran, and a burst of closes left the peak mapped for good).
        // The encoders of answers compressed in pieces, kept for the next answer, are freed once the
        // worker took none for a tick (design 6): an idle worker holds none.
        const bool released = release_idle_encoders();
        if (w.sheds || released) {
            w.sheds = 0;
            trim_heap();
        }
        arm_flush(w);
    });
}

#ifdef AGENSIO_HAS_TLS
// The names a context's certificate covers, read once at load: what a connection is authoritative
// for. acme::certificate_names is the reader, the one the listing uses too (the alpha.145 report's
// O3): the subjectAltName's DNS names and addresses, the CN only when it holds no DNS name.
static CertNames certificate_names(SSL_CTX* ctx) {
    CertNames names;
    for (const auto& n : acme::certificate_names(SSL_CTX_get0_certificate(ctx))) names.add(n);
    return names;
}

// SNI: the certificate of the site that lists the requested name, or the listener's
// catch-all's when the client sent no name; a name no site lists ends the handshake with
// unrecognized_name, so no other site's certificate is ever shown (which would disclose
// what else is hosted here) and no site serves a host it did not claim.
static int select_certificate(SSL* ssl, int* alert, void* arg) {
    const auto* listener = static_cast<const Listener*>(arg);
    const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    const SiteConfig* site = listener->router.site(name ? std::string_view(name) : std::string_view());
    if (!site || !site->tls) {
        SSL_set_ex_data(ssl, sni_refused_index(), reinterpret_cast<void*>(1));  // counted by the connection
        *alert = SSL_AD_UNRECOGNIZED_NAME;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    auto it = listener->tls_contexts.find(site->tls->cert.string());
    if (it == listener->tls_contexts.end()) {
        *alert = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (SSL_get_SSL_CTX(ssl) != it->second->native_handle()) SSL_set_SSL_CTX(ssl, it->second->native_handle());
    return SSL_TLSEXT_ERR_OK;
}
#endif

#ifdef AGENSIO_HAS_TLS
// ALPN (HTTP/2, phase G): the first protocol of our list the client offers wins, in our
// order; a client without ALPN, or without any of ours, gets no selection and speaks
// HTTP/1.1 as before. Set on every context, since the SNI callback switches contexts.
#ifdef AGENSIO_INTEROP
static void keylog_line(const SSL*, const char* line) {
    const char* path = std::getenv("SSLKEYLOGFILE");
    if (!path) return;
    if (FILE* f = std::fopen(path, "a")) {
        std::fputs(line, f);
        std::fputc('\n', f);
        std::fclose(f);
    }
}
#endif

static int select_protocol(SSL* ssl, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
                           unsigned inlen, void* arg) {
    const auto* l = static_cast<const Listener*>(arg);
#ifdef AGENSIO_HAS_QUIC
    // A QUIC handshake (the session marks its SSL): h3 alone, and a client without it
    // gets no_application_protocol (RFC 9001 8.1 requires ALPN).
    if (SSL_get_ex_data(ssl, quic::TlsSession::ex_index())) {
        static const unsigned char h3[] = {2, 'h', '3'};
        static const unsigned char h3_hq[] = {2, 'h', '3', 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p'};
        unsigned char* selected = nullptr;
        unsigned char selected_len = 0;
        const unsigned char* offer = l->hq ? h3_hq : h3;
        const unsigned offer_len = l->hq ? sizeof h3_hq : sizeof h3;
        if (SSL_select_next_proto(&selected, &selected_len, offer, offer_len, in, inlen) != OPENSSL_NPN_NEGOTIATED)
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        *out = selected;
        *outlen = selected_len;
        return SSL_TLSEXT_ERR_OK;
    }
#else
    (void)ssl;
#endif
    if (l->alpn.empty()) return SSL_TLSEXT_ERR_NOACK;
    unsigned char* selected = nullptr;
    unsigned char selected_len = 0;
    const int r = SSL_select_next_proto(&selected, &selected_len, reinterpret_cast<const unsigned char*>(l->alpn.data()),
                                        static_cast<unsigned>(l->alpn.size()), in, inlen);
    if (r != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_NOACK;
    *out = selected;
    *outlen = selected_len;
    return SSL_TLSEXT_ERR_OK;
}
#endif

// The certificates as served (the certificate work, step T2): each pair's certificate in memory,
// and the ACME manager's last failures, for health. On worker 0, where both live.
control::TlsFacts Server::tls_facts() {
    control::TlsFacts facts;
#ifdef AGENSIO_HAS_TLS
    const std::time_t now = std::time(nullptr);
    for (const auto& [pair, ctx] : gen_->certificates) {
        acme::CertInfo info;
        control::CertificateState st;
        if (!acme::certificate_info_of(SSL_CTX_get0_certificate(ctx->native_handle()), info, st.error)) {
            facts.served.emplace(pair, st);
            continue;
        }
        st.present = true;
        st.placeholder = info.placeholder;
        st.issuer = info.issuer;
        st.names = info.names;
        st.not_before = std::chrono::system_clock::to_time_t(info.not_before);
        st.not_after = std::chrono::system_clock::to_time_t(info.not_after);
        st.days_left = control::days_until(st.not_after, now);
        st.fingerprint = info.fingerprint;
        facts.served.emplace(pair, std::move(st));
    }
    for (const auto& [path, f] : acme_.failures()) {
        const auto left = std::chrono::duration_cast<std::chrono::seconds>(f.next - std::chrono::steady_clock::now());
        facts.acme_failures.emplace(path, control::TlsFacts::AcmeFailure{std::chrono::system_clock::to_time_t(f.at), f.error, now + left.count()});
    }
    facts.load_errors = cert_load_errors_;
    if (cert_watch_.armed != std::chrono::steady_clock::time_point{}) {  // armed at the start (certificate_watch_stalled)
        const auto since = std::chrono::steady_clock::now() - (cert_watch_.runs ? cert_watch_.last : cert_watch_.armed);
        facts.watch.interval_s = static_cast<long>(cert_watch_interval_.count());
        facts.watch.runs = cert_watch_.runs;
        facts.watch.since_s = static_cast<long>(std::chrono::duration_cast<std::chrono::seconds>(since).count());
    }
    for (const auto& n : site_notices().snapshot())  // the latest an application of each site sent
        if (n.code == "hsts_from_application") {
            auto& seen = facts.application_hsts[n.site];
            if (n.last >= seen.second) seen = {n.subject, n.last};
        }
#endif
    return facts;
}

#ifdef AGENSIO_HAS_TLS
// What the watch compares (step T3): each file's inode, size and change time, or that it could
// not be looked at; certbot replaces the target of its live/ link, so the stat follows links.
std::string Server::pair_stamp(const TlsConfig& t) {
    std::string out;
    for (const auto& f : {t.cert, t.key}) {
        struct stat st {};
        if (::stat(f.c_str(), &st) != 0) {
            out += "!" + std::to_string(errno) + "|";
            continue;
        }
#ifdef __APPLE__
        const auto& m = st.st_mtimespec;
        const auto& c = st.st_ctimespec;
#else
        const auto& m = st.st_mtim;
        const auto& c = st.st_ctim;
#endif
        out += std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" + std::to_string(m.tv_sec) + "." + std::to_string(m.tv_nsec) + ":" +
               std::to_string(c.tv_sec) + "." + std::to_string(c.tv_nsec) + "|";
    }
    return out;
}
#endif

std::vector<std::string> Server::load_certificates(Generation& gen, const Generation* previous) {
    std::vector<std::string> kept;
#ifdef AGENSIO_HAS_TLS
    isolate_certificates(gen.cfg, previous ? &previous->cfg : nullptr, gen.certificates, previous ? &previous->certificates : nullptr,
                         [this, previous, &gen](const TlsConfig& t, std::string& error) {
                             const std::string pair = t.cert.string() + '\n' + t.key.string();
                             gen.cert_stamps[pair] = pair_stamp(t);
                             auto ctx = load_certificate_pair(t, error);
                             if (ctx) cert_load_errors_.erase(pair);
                             else cert_load_errors_[pair] = error + server_lacks(cfg_, t);
                             if (t.automatic) return ctx;
                             // One not valid yet waits behind the one served: before a restart, the copy kept of it.
                             std::shared_ptr<asio::ssl::context> served;
                             if (!previous) served = kept_certificate(cfg_, t);
                             else if (const auto at = previous->certificates.find(pair); at != previous->certificates.end()) served = at->second;
                             return certificate_waits(t, ctx.get(), served.get()) && ctx ? served : ctx;
                         },
                         kept);
#else
    (void)gen;
    (void)previous;
#endif
    return kept;
}

void Server::build_listeners(Generation& gen) {
    auto& listeners = gen.listeners;
    for (const auto& site : gen.cfg.sites) {
        // The site's own addresses, then its plain ones (http, docs/redirects.md 2): a TLS site's
        // port 80 is a plain listener routing to the same site, which answers there by its http.
        const std::size_t own = site.listen.size();
        for (std::size_t ai = 0; ai < own + site.http_listen.size(); ++ai) {
            const std::string& address = ai < own ? site.listen[ai] : site.http_listen[ai - own];
            const bool tls = ai < own && site.tls.has_value();
            Listener* l = nullptr;
            for (auto& existing : listeners)
                if (existing.address == address) {
                    l = &existing;
                    break;
                }
            if (!l) {
                listeners.emplace_back();
                l = &listeners.back();
                l->address = address;
                l->endpoint = parse_endpoint(address);
                l->address_text = l->endpoint.address().to_string();
                l->port = l->endpoint.port();
                l->tls = tls;
                l->h2 = site.h2;
                l->h2c = site.h2c;
                l->h3 = site.h3 && tls;
                l->access_sink = gen.cfg.log.access_sink;
                l->hq = site.hq_interop && tls;
                if (l->h3 && gen.cfg.http3.alt_svc) {  // design 7.4
                    l->alt_svc = "h3=\":" + std::to_string(l->port) + "\"; ma=86400";
                    l->alt_svc_line = "alt-svc: " + l->alt_svc + "\r\n";
                }
#ifdef AGENSIO_HAS_TLS
                l->alpn = site.alpn_wire;
#else
                if (l->tls)
                    throw std::runtime_error("site on " + address +
                                             " requires TLS but agensio was built without OpenSSL");
#endif
            }
#ifdef AGENSIO_HAS_TLS
            // One context per certificate on the listener; the first one starts every
            // handshake and the SNI callback switches to the site's own.
            if (tls && !l->tls_contexts.contains(site.tls->cert.string())) {
                auto ctx = std::make_shared<asio::ssl::context>(asio::ssl::context::tls_server);
                ctx->set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                                 asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                                 asio::ssl::context::no_tlsv1_1 | asio::ssl::context::single_dh_use);
                // The pair load_certificates loaded (this generation's, or the previous one's for a
                // carried site): certificate, chain and key shared by reference, never read again.
                const auto source = gen.certificates.find(site.tls->cert.string() + '\n' + site.tls->key.string());
                if (source == gen.certificates.end()) throw std::runtime_error("site " + site.server_names.front() + ": certificate " + site.tls->cert.string() + " was not loaded");
                SSL_CTX* from = source->second->native_handle();
                STACK_OF(X509)* chain = nullptr;
                SSL_CTX_get0_chain_certs(from, &chain);
                if (SSL_CTX_use_certificate(ctx->native_handle(), SSL_CTX_get0_certificate(from)) != 1 ||
                    SSL_CTX_set1_chain(ctx->native_handle(), chain) != 1 ||
                    SSL_CTX_use_PrivateKey(ctx->native_handle(), SSL_CTX_get0_privatekey(from)) != 1) {
                    ERR_clear_error();
                    throw std::runtime_error("site " + site.server_names.front() + ": certificate " + site.tls->cert.string() + " could not be set up");
                }
                SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_2_VERSION);
                // SSL_MODE_RELEASE_BUFFERS deliberately not set: it costs a malloc/free per record.
                SSL_CTX_set_options(ctx->native_handle(), SSL_OP_NO_COMPRESSION);
                if (!l->ssl) l->ssl = ctx;
                l->cert_names.emplace(ctx->native_handle(), std::make_shared<const CertNames>(certificate_names(ctx->native_handle())));
                l->tls_contexts.emplace(site.tls->cert.string(), std::move(ctx));
            }
#endif
            l->router.add_site(site);
            l->site_names.push_back(site.server_names.front());
        }
    }
    // The server's own addresses (docs/configuration.md 1c): each key named in the main file opens its
    // addresses from the start whether or not a site uses them yet, so a site created later attaches by
    // a reload and no reload binds a privileged port; the other key's defaults are opened when a site
    // takes them (until 2026-11-03 one flag stood for both, and a host naming listen_plain alone opened
    // [::]:443 too: the alpha.120 report). Restart-only keys: the running values, which a reload keeps.
    {
        auto add = [&](const std::string& address, bool tls) {
            for (const auto& existing : listeners)
                if (existing.address == address) return;
#ifndef AGENSIO_HAS_TLS
            if (tls) throw std::runtime_error("server.listen_tls " + address + " requires TLS but agensio was built without OpenSSL");
#endif
            listeners.emplace_back();
            Listener& l = listeners.back();
            l.address = address;
            l.endpoint = parse_endpoint(address);
            l.address_text = l.endpoint.address().to_string();
            l.port = l.endpoint.port();
            l.tls = tls;
            l.h2 = gen.cfg.h2;
            l.h2c = gen.cfg.h2c;
            l.h3 = gen.cfg.h3 && tls;
            l.access_sink = gen.cfg.log.access_sink;
            l.hq = gen.cfg.hq_interop && tls;
            if (l.h3 && gen.cfg.http3.alt_svc) {
                l.alt_svc = "h3=\":" + std::to_string(l.port) + "\"; ma=86400";
                l.alt_svc_line = "alt-svc: " + l.alt_svc + "\r\n";
            }
#ifdef AGENSIO_HAS_TLS
            l.alpn = gen.cfg.alpn_wire;
#endif
        };
        if (gen.cfg.listen_tls_explicit)
            for (const auto& a : gen.cfg.listen_tls) add(a, true);
        if (gen.cfg.listen_plain_explicit)
            for (const auto& a : gen.cfg.listen_plain) add(a, false);
    }
    for (auto& l : listeners) {  // [::] next to an IPv4 listener on its port (open_acceptor_socket)
        const asio::ip::address a = l.endpoint.address();
        if (!a.is_v6() || !a.to_v6().is_unspecified()) continue;
        for (const auto& m : listeners) l.ipv4_on_port = l.ipv4_on_port || (m.endpoint.address().is_v4() && m.port == l.port);
    }
#ifdef AGENSIO_HAS_TLS
    // The vector is complete: each listener's address is stable for the callback argument.
    for (auto& l : listeners) {
        for (auto& [path, ctx] : l.tls_contexts) {
            SSL_CTX_set_tlsext_servername_callback(ctx->native_handle(), select_certificate);
            SSL_CTX_set_tlsext_servername_arg(ctx->native_handle(), &l);
            SSL_CTX_set_alpn_select_cb(ctx->native_handle(), select_protocol, &l);
#ifdef AGENSIO_INTEROP
            // The interop runner decrypts its traces with the TLS secrets (SSLKEYLOGFILE);
            // test builds only, the file is the environment's.
            if (std::getenv("SSLKEYLOGFILE")) SSL_CTX_set_keylog_callback(ctx->native_handle(), keylog_line);
#endif
        }
    }
#endif
    if (gen.cfg.control.enabled) {
        gen.control_site = control_site();
        gen.control = std::make_unique<Listener>();
        gen.control->address = "unix:" + gen.cfg.control.socket;
        gen.control->address_text = "unix";
        gen.control->router.add_site(gen.control_site);
    }
}

// ---- control socket (F0/F1) ----

// The role groups' ids, from the configuration's names; a name that is no group gives nobody
// that role and says so.
RoleGroups Server::resolve_control_groups(const Config& cfg) {
    const HostFacts facts = system_facts();
    auto group_id = [&](const std::string& name, const char* key) -> long {
        if (name.empty()) return -1;
        unsigned g = 0;
        if (facts.group(name, g)) return static_cast<long>(g);
        error_log_.warn(std::string("control.") + key + ": group '" + name + "' does not exist; nobody gets that role");
        return -1;
    };
    RoleGroups g;
    g.admins = group_id(cfg.control.admins, "admins");
    g.operators = group_id(cfg.control.operators, "operators");
    g.viewers = group_id(cfg.control.viewers, "viewers");
    return g;
}

// A reload that changes the role groups applies them (2026-10-09, the cookbook's finding: they
// were looked up once at start, so a group added to [control] gave its members nothing until a
// restart). Runs on worker 0, where the control socket accepts, so the next connection is
// judged by the new groups. The socket's mode follows the start's rule: 0660 when the admin
// group is the only one and the socket belongs to it, otherwise 0666, the peer credentials
// deciding either way. After the privilege drop the server owns the socket and may chmod it,
// but may give it to another group only while it is root.
void Server::apply_control_groups(const Config& cfg) {
#ifdef ASIO_HAS_LOCAL_SOCKETS
    control_groups_ = resolve_control_groups(cfg);
    const std::string& path = cfg_.control.socket;  // the socket itself is restart-only
    const bool one_group = control_groups_.admins >= 0 && control_groups_.operators < 0 && control_groups_.viewers < 0;
    bool owned = false;
    if (one_group) {
        struct stat st{};
        owned = ::stat(path.c_str(), &st) == 0 && st.st_gid == static_cast<gid_t>(control_groups_.admins);
        if (!owned && ::geteuid() == 0) owned = ::chown(path.c_str(), static_cast<uid_t>(-1), static_cast<gid_t>(control_groups_.admins)) == 0;
    }
    const bool restricted = one_group && owned;
    ::chmod(path.c_str(), restricted ? 0660 : 0666);
    error_log_.info("control: role groups from the reloaded configuration; socket " + path +
                    (restricted ? " 0660, group " + cfg.control.admins : std::string(" 0666, roles by peer credentials")));
#else
    (void)cfg;
#endif
}

void Server::open_control() {
    if (!cfg_.control.enabled) return;
#ifdef ASIO_HAS_LOCAL_SOCKETS
    const HostFacts facts = system_facts();
    unsigned uid = 0, gid = 0;
    const bool have_user = !cfg_.user.empty() && facts.user(cfg_.user, uid, gid);
    if (!cfg_.group.empty()) facts.group(cfg_.group, gid);
    server_uid_ = have_user ? static_cast<long>(uid) : static_cast<long>(::geteuid());
    control_groups_ = resolve_control_groups(cfg_);

    // The directory is part of the boundary: made here it is the server's and never world-writable, so
    // no site user can replace the socket path. One that is there stays whose it is, since it may be
    // the system's: before 0.1.0-alpha.174 `socket = "/run/agensio.sock"` gave the account all of /run.
    // The socket itself is 0660 for the admin group when that is the only group, otherwise 0666: every
    // connection is gated by its peer credentials regardless, the file mode is the second line.
    const std::filesystem::path path = cfg_.control.socket, folder = path.parent_path();
    std::string why;
    std::error_code ignored;
    const rootpath::Fd dir = std::filesystem::is_directory(folder, ignored) ? rootpath::open_dir(folder, false, why)
                                                                            : rootpath::prepare_dir(folder, account_after_drop(cfg_), 0755, why);
    if (!dir) throw std::runtime_error("control: " + why);
    if (!why.empty()) error_log_.warn("control: " + why);
    struct stat st {};
    if (::fstat(dir.get(), &st) == 0 && ((st.st_mode & S_IWOTH) != 0 || (st.st_uid != 0 && static_cast<long>(st.st_uid) != server_uid_)))
        error_log_.warn("control: an account other than root and the server's can change " + folder.string() +
                        ", and could put a socket of its own there while the server is stopped: give the socket a folder of its own, as "
                        "/run/agensio/control.sock has (docs/configuration.md 15)");
    ::unlink(path.c_str());
    control_acceptor_ = std::make_unique<asio::local::stream_protocol::acceptor>(workers_[0]->ctx);
    control_acceptor_->open();
    control_acceptor_->bind(asio::local::stream_protocol::endpoint(path.string()));
    control_acceptor_->listen(64);
    const bool one_group = control_groups_.admins >= 0 && control_groups_.operators < 0 && control_groups_.viewers < 0;
    // The folder is the account's, which could have put a link in the socket's place by now: neither call follows one.
    if (::geteuid() == 0) {
        if (::lchown(path.c_str(), have_user ? uid : 0, one_group ? static_cast<gid_t>(control_groups_.admins) : gid) != 0)
            error_log_.warn("control: cannot chown " + path.string());
    }
    if (::fchmodat(AT_FDCWD, path.c_str(), one_group ? 0660 : 0666, AT_SYMLINK_NOFOLLOW) != 0)
        error_log_.warn("control: cannot set the mode of " + path.string() + ": " + std::strerror(errno));
    error_log_.info("control socket " + path.string() + (one_group ? " (0660, group " + cfg_.control.admins + ")" : " (0666, roles by peer credentials)"));
    std::cout << "  control socket " << path.string() << "\n";
#else
    error_log_.warn("control socket: unix domain sockets are not available on this platform; [control] ignored");
#endif
}

// ---- HTTP/3 (phase I) ----

// What the h3 startup line says of its sockets' buffers (server.hpp). Outside the QUIC block: it is
// plain text, and the unit tests of a build without OpenSSL call it too.
// Linux reports twice the granted size; a cap below what was asked means the sysctl.
std::string quic_buffers_note(int rcvbuf, int sndbuf, int asked) {
    std::string note;
    if (rcvbuf > 0 && rcvbuf < asked)
        note += ", receive buffer " + std::to_string(rcvbuf / 2048) + " KB (raise net.core.rmem_max for bursts of handshakes; " +
                std::to_string(asked >> 20) + " MB asked)";
    // The send buffer too (0.1.0-alpha.144; the alpha.143 report, N6): a datagram it has no room for is
    // dropped and sent again, which status counts (h3_datagrams_dropped) and this line did not name.
    if (sndbuf > 0 && sndbuf < asked)
        note += ", send buffer " + std::to_string(sndbuf / 2048) + " KB (raise net.core.wmem_max for bursts of answers, status "
                "h3_datagrams_dropped; " + std::to_string(asked >> 20) + " MB asked)";
    return note;
}

#ifdef AGENSIO_HAS_QUIC
struct Server::H3Endpoints {
    std::vector<std::unique_ptr<quic::Endpoint<h3::Http3Connection>>> list;
    std::vector<Worker*> owners;         // the worker each endpoint runs on, for settings a reload changes
    std::vector<std::string> addresses;  // the listener each endpoint serves, for the reload's diff

    void share_ports(bool on) {
        for (auto& e : list) e->share_port(on);
    }
};

static quic::RetryMode retry_mode(const Config& cfg) {
    return cfg.http3.retry == "always" ? quic::RetryMode::always : cfg.http3.retry == "never" ? quic::RetryMode::never : quic::RetryMode::auto_;
}

// The transport's limits derive from the existing keys (docs/design-http3.md section 10).
static quic::Limits h3_limits(const Config& cfg) {
    quic::Limits l;
    l.handshake_timeout_ms = static_cast<std::uint64_t>(cfg.idle_timeout_s) * 1000;
    // Keeping the connection open while an answer is worked on is the client's to do (RFC 9114 5.1),
    // and Chromium's first PING comes after 15 s of silence: with 15 s announced it lost every page
    // slower than 14 s (measured 2026-12-25). A longer time would gain little: after 30 s without a
    // packet most middleboxes may have forgotten the UDP flow (RFC 9000 10.1.2).
    l.idle_timeout_ms = std::max<std::uint64_t>(l.handshake_timeout_ms, 30000);
    l.stream_window = cfg.max_header_size;
    l.max_data = std::max<std::uint64_t>(1u << 20, cfg.max_header_size);
    l.max_streams_bidi = cfg.http2.max_concurrent_streams;
    l.max_streams_uni = 8;
    return l;
}

// One UDP endpoint per worker on each h3 listener when the workers own their acceptors
// (SO_REUSEPORT, Linux): the sockets form the port's group in worker order and the
// steering program routes each packet to the worker that issued its connection id
// (design-http3 6.1). Otherwise one endpoint on worker 0 serves the listener.
void Server::open_h3() {
    h3_ = std::make_unique<H3Endpoints>();
    std::string error;
    for (const Listener& l : gen_->listeners)
        if (l.tls && l.h3 && !open_h3_listener(l, gen_->cfg, false, error)) throw std::runtime_error(error);  // a start fails whole
}

// A datagram's sender as an address, an IPv4 client of the dual-stack socket unmapped (as
// Http3Connection::remote_from reads it), for the refusal sample. The casts are the sockets
// API's contract: recvmmsg filled the storage with the struct its family names.
static asio::ip::address quic_peer_address(const sockaddr_storage& from) {
    if (from.ss_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(&from);
        asio::ip::address_v4::bytes_type b;
        std::memcpy(b.data(), &in->sin_addr, 4);
        return asio::ip::address_v4(b);
    }
    if (from.ss_family == AF_INET6) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&from);
        asio::ip::address_v6::bytes_type b;
        std::memcpy(b.data(), &in6->sin6_addr, 16);
        return unmapped(asio::ip::address_v6(b));
    }
    return {};
}

// The endpoints of one h3 listener: one per worker with reuse_port (the group's members in
// worker order, steered by connection id), else one on worker 0. `start` posts their
// reads at once (a listener a reload added); at startup start_h3 does it for all.
bool Server::open_h3_listener(const Listener& l, const Config& cfg, bool start, std::string& error, int* code) {
    const std::size_t count = reuse_port_ ? workers_.size() : 1;
    bool steering = true, gro = true;
    [[maybe_unused]] int rcvbuf = 0, sndbuf = 0;  // the smallest buffers the kernel granted (the note is Linux-only)
    // The server's own sockets share their port (Endpoint::share_port) for as long as this takes, where the
    // kernel asks for it: [::]:P beside 0.0.0.0:P without SO_REUSEPORT, and a reload's sockets, which are the
    // account's, beside root's of the start.
    const bool shared = start || !reuse_port_;
    h3_->share_ports(shared);
    using Endpoint = quic::Endpoint<h3::Http3Connection>;
    std::vector<std::unique_ptr<Endpoint>> opened;  // kept only once every worker's socket is bound
    for (std::size_t i = 0; i < count; ++i) {
        Worker& w = *workers_[i];
        auto ep = std::make_unique<Endpoint>(
            w.ctx, static_cast<std::uint8_t>(w.id),
            [this, &w, address = l.address](Endpoint& e, const quic::PacketHeader& h, const quic::AcceptInfo& info,
                                            const sockaddr_storage& from, socklen_t fromlen,
                                            quic::TimePoint now) -> std::shared_ptr<h3::Http3Connection> {
            std::shared_ptr<const Generation> gen = w.gen;  // the worker's current one, on its own thread
            const Listener* lst = gen->find(address);
            if (!lst || !lst->tls || !lst->h3 || !lst->ssl) return nullptr;
            auto c = std::make_shared<h3::Http3Connection>(e, w, gen, lst, cfg_, dispatcher_, lst->ssl->native_handle(),
                                                           h, info, from, fromlen, h3_limits(gen->cfg), now);
            if (!c->quic().ok()) return nullptr;
            // Its ids into the endpoint's table, each only where no other connection's entry is:
            // one that is taken (dispatch refused the client's own id already; this is the id of
            // ours meeting an entry, once in 2^56) means no connection, and the client's next
            // Initial starts one with other random bytes.
            for (const quic::Cid& cid : c->quic().our_cids())
                if (!e.add_cid(cid, c)) {
                    for (const quic::Cid& mine : c->quic().our_cids()) e.unmap(mine, c.get());
                    return nullptr;
                }
            return c;
        });
        std::string why;
        asio::error_code ec;
        if (!ep->open(asio::ip::udp::endpoint(l.endpoint.address(), l.port), why, reuse_port_, shared, &ec)) {
            error = "cannot bind udp " + l.address + " for h3: " + why;
            if (code) *code = ec.value();
            h3_->share_ports(false);
            return false;  // the sockets opened so far close with `opened`; none was started
        }
        steering = steering && (!reuse_port_ || ep->steering());
        gro = gro && ep->gro();
        if (rcvbuf == 0 || ep->receive_buffer() < rcvbuf) rcvbuf = ep->receive_buffer();
        if (sndbuf == 0 || ep->send_buffer() < sndbuf) sndbuf = ep->send_buffer();
        ep->retry = retry_mode(cfg);
        ep->dropped_total = &w.h3_dropped;
        // The ceiling counts TCP and QUIC together (hardening item 5): a new QUIC connection over it
        // is refused as a TLS one is, before any handshake work (audit 2.4; before alpha.116 the QUIC
        // accept path never asked, and over-limit handshakes completed).
        ep->at_ceiling = [this, &w, address = l.address](const sockaddr_storage& from, bool count) {
            if (w.connections.load(std::memory_order_relaxed) < max_connections_.load(std::memory_order_relaxed)) return false;
            if (count) note_refusal(w, quic_peer_address(from), address);  // once per attempt, not per Initial
            return true;
        };
        opened.push_back(std::move(ep));
    }
    for (std::size_t i = 0; i < opened.size(); ++i) {
        Worker& w = *workers_[i];
        if (start) asio::post(w.ctx, [e = opened[i].get()] { e->start(); });
        h3_->list.push_back(std::move(opened[i]));
        h3_->owners.push_back(&w);
        h3_->addresses.push_back(l.address);
    }
    h3_->share_ports(false);
    std::string note;
    if (count > 1) {
        note += ", " + std::to_string(count) + " workers";
        note += steering ? ", steered by connection id"
                         : ", steered by the kernel's hash only (the reuseport program was refused)";
    }
    if (!gro) note += ", without GRO";
#ifdef __linux__
    note += quic_buffers_note(rcvbuf, sndbuf, quic::Endpoint<h3::Http3Connection>::kSocketBufferAsked);
#endif
    error_log_.info("h3 (QUIC) on udp " + l.address + note);
    if (!start) std::cout << "  h3 on udp " << l.address << note << "\n";
    return true;
}

// net.ipv4.ip_unprivileged_port_start: the ports below it need root (or CAP_NET_BIND_SERVICE) to bind;
// 1024, the kernel's default, where it cannot be read.
static unsigned unprivileged_port_start() {
    std::ifstream f("/proc/sys/net/ipv4/ip_unprivileged_port_start");
    unsigned v = 0;
    return f >> v ? v : 1024;
}

void Server::open_gained_h3(Generation& gen) {
    if (!h3_) h3_ = std::make_unique<H3Endpoints>();
    std::vector<control::H3BindProblem> waiting;
    std::size_t opened = 0;
    for (Listener& l : gen.listeners) {
        if (!l.tls || !l.h3) continue;
        bool served = false;
        for (const std::string& a : h3_->addresses) served = served || a == l.address;
        if (served) continue;
        std::string error;
        int code = 0;
        if (open_h3_listener(l, gen.cfg, true, error, &code)) {
            ++opened;
            continue;
        }
        // Served without h3 until a reload binds it, or a restart as root for a privileged port: no
        // socket, so no alt-svc either, which would send browsers to a port nothing answers.
        l.h3 = false;
        l.alt_svc.clear();
        l.alt_svc_line.clear();
        waiting.push_back(control::h3_bind_problem(l.address, l.port, error, code, unprivileged_port_start(), ::geteuid() == 0));
    }
    h3_waiting_ = std::move(waiting);
    if (opened) error_log_.info("h3 endpoints opened by the reload: " + std::to_string(opened));
}

// A reload (design 6.9): an h3 listener that left the configuration, or lost h3, tells
// its connections (GOAWAY, then the close with H3_NO_ERROR) and closes its sockets on
// its workers' loops; a listener that gained h3 opens its sockets; the rest keep their
// sockets and their connections, which take the new generation at their next request.
void Server::sync_h3(const std::shared_ptr<const Generation>& gen) {
    if (!h3_) h3_ = std::make_unique<H3Endpoints>();
    std::size_t closed = 0;
    for (std::size_t i = 0; i < h3_->list.size();) {
        const Listener* l = gen->find(h3_->addresses[i]);
        if (l && l->tls && l->h3) {
            ++i;
            continue;
        }
        Worker* w = h3_->owners[i];
        h3_->list[i]->leave_group();
        asio::post(w->ctx, [w, e = std::move(h3_->list[i])]() mutable {
            e->shutdown();
            e->stop();
            asio::post(w->ctx, [e = std::move(e)] {});  // freed a loop trip later, once the cancelled reads completed
        });
        h3_->list.erase(h3_->list.begin() + static_cast<std::ptrdiff_t>(i));
        h3_->owners.erase(h3_->owners.begin() + static_cast<std::ptrdiff_t>(i));
        h3_->addresses.erase(h3_->addresses.begin() + static_cast<std::ptrdiff_t>(i));
        ++closed;
    }
    if (closed) error_log_.info("h3 endpoints closed by the reload: " + std::to_string(closed));
}

void Server::start_h3() {
    if (!h3_) return;
    for (auto& e : h3_->list) e->start();
}

// The endpoints' own settings follow a reload on their workers' loops.
void Server::reload_h3(const Config& cfg) {
    if (!h3_) return;
    const quic::RetryMode mode = retry_mode(cfg);
    for (std::size_t i = 0; i < h3_->list.size(); ++i)
        asio::post(h3_->owners[i]->ctx, [e = h3_->list[i].get(), mode] { e->retry = mode; });
}

// Each endpoint closes its connections on its own worker's loop (GOAWAY, then the
// close, in the datagrams that go out at once), then its socket; the worker's loop is
// stopped by a handler posted after this one, so the order holds.
void Server::stop_h3() {
    if (!h3_) return;
    for (std::size_t i = 0; i < h3_->list.size(); ++i)
        asio::post(h3_->owners[i]->ctx, [e = h3_->list[i].get()] {
            e->shutdown();
            e->stop();
        });
}
#else
struct Server::H3Endpoints {};
void Server::open_h3() {}
bool Server::open_h3_listener(const Listener&, const Config&, bool, std::string&, int*) { return true; }
void Server::open_gained_h3(Generation&) {}
void Server::sync_h3(const std::shared_ptr<const Generation>&) {}
void Server::start_h3() {}
void Server::reload_h3(const Config&) {}
void Server::stop_h3() {}
#endif

void Server::start_accept_control() {
#ifdef ASIO_HAS_LOCAL_SOCKETS
    if (!control_acceptor_) return;
    Worker& w = *workers_[0];
    control_acceptor_->async_accept(w.ctx, [this, &w](const asio::error_code& ec, asio::local::stream_protocol::socket sock) {
        if (ec == asio::error::operation_aborted || stopping_) return;
        if (!ec) {
            asio::error_code nb;
            sock.native_non_blocking(true, nb);  // every accepted socket, as in start_accept (2026-10-04)
            const Peer peer = socket_peer(sock.native_handle());
            const bool own = is_own_process(peer);
            Role role = Role::none;
            if (peer.uid >= 0 && !own) role = role_of(peer.uid, peer.gid, groups_of(peer.uid), server_uid_, control_groups_);
            std::shared_ptr<const Generation> gen = w.gen;
            if (role == Role::none || !gen || !gen->control) {
                control_handler_.audit(peer.uid, peer.gid, role, "connect", own ? "refused: agensio itself, for a site whose application leads to this socket" : "refused");
                asio::error_code ignored;
                sock.close(ignored);
            } else {
                auto c = std::make_shared<Http1Connection<asio::local::stream_protocol::socket>>(
                    std::move(sock), w, gen, gen->control.get(), cfg_, dispatcher_);
                c->set_peer(peer.uid, peer.gid, static_cast<std::uint8_t>(role));
                c->start();
            }
        }
        start_accept_control();
    });
#endif
}

json::Value Server::sites() {
    const control::TlsFacts tls = tls_facts();  // each site's tls.served (T2)
    return control::sites(gen_->cfg, std::time(nullptr), &tls);
}

json::Value Server::site(std::string_view name, bool& found) {
    const SiteConfig* s = control::find_site(gen_->cfg, name);
    found = s != nullptr;
    if (!s) return json::Value();
    const control::TlsFacts tls = tls_facts();
    return control::site(gen_->cfg, *s, std::time(nullptr), &tls);
}

json::Value Server::validate() {
    // The logs as the reload judges them (the alpha.130 report, F2): one open is kept, any other walked.
    return control::validate(cfg_.config_path, cfg_, &gen_->cfg, [this](const std::string& path) { return logs_.is_open(path); });
}

// The query of a logs request (the request target with its query string).
static control::LogQuery log_query(std::string_view target) {
    control::LogQuery q;
    const std::time_t now = std::time(nullptr);
    q.site = control::query_value(target, "site");
    const std::string since = control::query_value(target, "since");
    if (since.empty() || !control::parse_since(since, now, q.since)) q.since = now - 3600;
    const std::string level = control::query_value(target, "level");
    if (level == "error" || level == "warn" || level == "info") q.level = level;
    control::status_filter(control::query_value(target, "status"), q.status_min);
    const std::string limit = control::query_value(target, "limit");
    if (!limit.empty()) q.limit = static_cast<std::size_t>(std::clamp(std::atol(limit.c_str()), 1L, 5000L));
    return q;
}

json::Value Server::logs(std::string_view target) { return control::logs(gen_->cfg, log_query(target)); }

bool Server::spawn(const char* what, std::function<void()> body) {
    try {
        std::thread([this, what, body = std::move(body)]() mutable {
            logging_exceptions(error_log_, what, "agensio serves on", [&] {
                body();
                asio::post(workers_[0]->ctx, [body = std::move(body)] {});  // what it holds, its caller's connection too, goes there
            });
        }).detach();
        return true;
    } catch (const std::exception& e) {
        error_log_.error(std::string(what) + ": no thread could be started: " + e.what());
        return false;
    }
}

template <class Work, class Deliver>
void Server::off_workers(const char* what, bool read, Work work, Deliver deliver, std::function<void(json::Value)> done) {
    auto refuse = [this, done](std::string why) {
        asio::post(workers_[0]->ctx, [this, done, why = std::move(why)] {
            ControlHandler::AnswerAs as(control_handler_, 503);
            done(json::Value::object().set("ok", false).set("error", why).set("retry_after", 1.0));
        });
    };
    if (read && control_reads_.fetch_add(1, std::memory_order_relaxed) >= kControlReads) {
        control_reads_.fetch_sub(1, std::memory_order_relaxed);
        refuse(std::string(what) + ": the server is answering " + std::to_string(kControlReads) +
               " reads already (logs, health, php, the helper's reads), the most it runs at once; ask again in a moment");
        return;
    }
    const bool started = spawn(what, [this, what, read, work = std::move(work), deliver = std::move(deliver), done]() mutable {
        std::optional<decltype(work())> r;
        std::string failed;
        try {
            r.emplace(work());
        } catch (const std::exception& e) {
            failed = e.what();
        } catch (...) {
            failed = "an exception of no known type";
        }
        if (read) control_reads_.fetch_sub(1, std::memory_order_relaxed);
        if (r) {
            asio::post(workers_[0]->ctx, [deliver = std::move(deliver), r = std::move(*r)]() mutable { deliver(std::move(r)); });
            return;
        }
        error_log_.error(std::string(what) + ": stopped by an exception: " + failed + "; answered 500, agensio serves on");
        asio::post(workers_[0]->ctx, [this, done, what, failed] {
            ControlHandler::AnswerAs as(control_handler_, 500);
            done(json::Value::object().set("ok", false).set("internal", true)
                     .set("error", std::string("internal error in ") + what + ": " + failed + "; agensio logged it and serves on"));
        });
    });
    if (!started) {
        if (read) control_reads_.fetch_sub(1, std::memory_order_relaxed);
        refuse(std::string(what) + ": no thread could be started for it; ask again in a moment");
    }
}

// The PHP versions (docs/configuration.md 7b): the helper's answer as root (its configuration test
// needs root; the reader's, which no task holds), else this process's own, without that test.
void Server::php_versions_async(std::function<void(json::Value)> done) {
    off_workers("the php command", true, [this, gen = gen_] {
        json::Value v;
        if (provisioner_.available()) v = provisioner_.read(json::Value::object().set("op", "php_runtimes"));
        if (!v["ok"].boolean()) {
            const std::string why = provisioner_.available() ? std::string(v.get("error")) : std::string();
            v = control::php_versions_json(gen->cfg, control::php_inventory(gen->cfg, php::system_exec(), false), std::time(nullptr));
            if (!why.empty()) v.set("helper", "the provisioning helper did not answer (" + why + "): gathered without root");
        }
        v.set("ok", true);
        return v;
    }, done, done);
}

// Off the workers (the alpha.101 report): the generation is held for the thread, so a reload
// meanwhile changes nothing it reads; the answer is posted back to worker 0.
void Server::logs_async(std::string target, std::function<void(json::Value)> done) {
    off_workers("the logs command", true, [gen = gen_, q = log_query(target)] { return control::logs(gen->cfg, q); }, done, done);
}

json::Value Server::health() { return health_with({}); }

// What only a request to a site shows (control/probe.hpp, docs/redirects.md 3.4): the canonical
// sites asked over loopback on a thread of their own, from a copy of what the probes need, since
// this worker may be the one that has to answer them; health is then made here as always.
void Server::health_async(std::function<void(json::Value)> done) {
    std::vector<control::CanonicalProbe> probes = control::canonical_probes(gen_->cfg);
    // A site whose application's own HSTS no answer has carried yet is asked for / first, so
    // health says the application sends it instead of suggesting the site's (docs/redirects.md 4.2).
    const control::TlsFacts facts = tls_facts();
    std::vector<control::CanonicalProbe> hsts = control::hsts_probes(gen_->cfg, facts, std::time(nullptr));
    // A live HTTPS site's home page read for the offered fields it goes without (docs/headers.md 7);
    // that request goes through the request path too, so such a site needs no HSTS probe of its own.
    std::vector<control::CanonicalProbe> headers = control::header_probes(gen_->cfg, facts, std::time(nullptr));
    std::erase_if(hsts, [&](const control::CanonicalProbe& h) {
        return std::any_of(headers.begin(), headers.end(), [&](const control::CanonicalProbe& p) { return p.site == h.site; });
    });
    if (probes.empty() && hsts.empty() && headers.empty()) {
        done(health_with({}));
        return;
    }
    off_workers("the health command's probes", true, [probes = std::move(probes), hsts = std::move(hsts), headers = std::move(headers)] {
        control::run_hsts_probes(hsts);
        std::vector<control::Finding> found = control::run_canonical_probes(probes);
        const std::vector<control::Finding> suggested = control::run_header_probes(headers);
        found.insert(found.end(), suggested.begin(), suggested.end());
        return found;
    }, [this, done](std::vector<control::Finding> found) { done(health_with(found)); }, done);
}

// A managed site's false asks its application first (docs/redirects.md 4.5): the same requests,
// off the workers, the continuation posted back to worker 0, where the control socket lives. The
// question is advice: a probe that throws, or that no thread takes, counts as one the application did
// not answer, and the change goes on (logged).
void Server::probe_async(std::vector<control::CanonicalProbe> probes, std::function<void()> done) {
    const bool started = spawn("an application's HSTS probe", [this, probes = std::move(probes), done] {
        logging_exceptions(error_log_, "an application's HSTS probe", "the change goes on as if it got no answer",
                           [&] { control::run_hsts_probes(probes); });
        asio::post(workers_[0]->ctx, done);
    });
    if (!started) asio::post(workers_[0]->ctx, done);
}

json::Value Server::health_with(const std::vector<control::Finding>& more) {
#ifdef _WIN32
    const bool as_root = false;
#else
    const bool as_root = ::geteuid() == 0;
#endif
    // The sites' environment files sit in root's 0700 directory, which this process cannot
    // look into: the helper checks them (read-only, milliseconds), never waited for while a
    // task holds it (2026-09-27 report: a 0666 file stopped a site's tasks and health was
    // silent). Without the helper the files are this process's own.
    std::vector<control::Finding> extra;
    const Config& cfg = gen_->cfg;
    if (std::any_of(cfg.sites.begin(), cfg.sites.end(), [](const SiteConfig& s) { return proxy_app(s.app); })) {
        if (provisioner_.available()) {
            extra = control::env_findings(provisioner_.try_request(json::Value::object().set("op", "env_check")));
            // Every Rails site's application service (2026-09-27 report: a Puma that did not come
            // up showed only as 502s): one systemctl show for all their units, through the
            // helper, never waited for.
            if (std::any_of(cfg.sites.begin(), cfg.sites.end(), [](const SiteConfig& s) { return service_app(s.app) && !s.user.empty(); })) {
                const auto more = control::service_findings(provisioner_.try_request(json::Value::object().set("op", "app_check")),
                                                            control::BinaryLedger(control::binary_ledger_path(cfg)).all());
                extra.insert(extra.end(), more.begin(), more.end());
            }
        } else {
#ifndef _WIN32
            std::vector<std::string> sites;
            std::map<std::string, std::string> apps;
            for (const auto& s : cfg.sites)
                if (proxy_app(s.app) && !s.server_names.empty() && apps.emplace(s.server_names.front(), s.app).second) sites.push_back(s.server_names.front());
            extra = control::env_findings(appenv::inspect(appenv::dir_of(cfg.config_path), ::geteuid(), sites, apps));
#endif
        }
    }
    // Connections refused at a worker's ceiling since start (hardening item 5), with the
    // shape of the refusals, so the fix follows from it: one address (the firewall's), idle
    // connections filling the workers (slow or stuck clients), or load (a higher limit).
    if (const control::RefusalReport rr = refusal_report(); rr.refused) extra.push_back(control::refusal_finding(rr));
    // access_log_keep_days's last run (docs/configuration.md 8b): a rotated file it could not delete
    // keeps lines past the site's days.
    {
        std::lock_guard<std::mutex> lock(log_expiry_mutex_);
        for (const auto& f : log_expiry_failed_.items()) extra.push_back(control::log_keep_finding(f));
    }
    // The last reopen's files that did not open again (the alpha.129 report, P3): their lines go into
    // the rotated file, then nowhere once logrotate compresses it.
    {
        std::lock_guard<std::mutex> lock(reopen_mutex_);
        for (const auto& f : reopen_failed_.items())
            extra.push_back(control::Finding{"error", "log_reopen_failed", f["site"].is_string() ? f["site"].str() : std::string(),
                                             "the last reopen could not open " + std::string(f.get("path")) + " again (" + std::string(f.get("error")) + "): the lines of " +
                                                 std::string(f.get("writers")) + " go on into the file opened before, which logrotate's next run compresses and removes, "
                                                 "after which they are lost",
                                             "the error names what stands at the path and what to do; then logs_reopen (agensio ctl logs-reopen), and this goes once "
                                             "a reopen opens the file"});
    }
    // Host protection (docs/configuration.md 18): whether the kernel's firewall limits the web
    // ports per address and a fail2ban jail reads the access logs, through the helper (nft and
    // fail2ban's socket are root's), never waited for; nothing for loopback-only listeners.
    if (const control::ProtectionInput in = control::protection_input(cfg); in.exposed && in.host_protection != "off") {
        const json::Value probe = provisioner_.available() ? provisioner_.try_request(json::Value::object().set("op", "host_protection")) : json::Value(nullptr);
        control::ProtectionFiles files;
        auto read_text = [](const std::string& path) -> std::optional<std::string> {
            std::ifstream f(path, std::ios::binary);
            if (!f) return std::nullopt;
            std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            return text.size() > (1u << 20) ? text.substr(0, 1u << 20) : text;
        };
        files.firewall_file = read_text(in.firewall_file);
        files.installed_jail = read_text(std::string(control::kJailFile));
        for (const auto& f : control::installed_filter_paths()) files.installed_filters.push_back(read_text(f));
        const auto more = control::protection_findings(in, control::read_probe(probe, in), files);
        extra.insert(extra.end(), more.begin(), more.end());
    }
    extra.insert(extra.end(), more.begin(), more.end());
    const auto noticed = control::notice_findings(cfg, site_notices().snapshot(), std::time(nullptr));  // what requests saw
    extra.insert(extra.end(), noticed.begin(), noticed.end());
    if (auto f = control::http3_finding(control::build_facts(), cfg)) extra.push_back(std::move(*f));  // HTTP/3 the system could serve
    if (cfg.control.enabled) {  // approvals (docs/approvals.md): who can approve, how codes are checked, what was refused
        control::ApprovalHealth ah;
        ah.helper = provisioner_.available();
        if (ah.helper) {
            ah.approvers = provisioner_.try_request(json::Value::object().set("op", "approvers_list"));
        } else {
#ifndef _WIN32
            std::string problem;
            json::Value list = json::Value::array();
            for (const auto& a : approvers::list(approvers::dir_of(cfg), ::geteuid(), problem))
                list.push(json::Value::object().set("name", a.name).set("problem", a.problem));
            ah.approvers = json::Value::object().set("approvers", std::move(list)).set("dir", approvers::dir_of(cfg).string()).set("dir_problem", problem);
#endif
        }
        if (!ah.approvers["busy"].boolean()) {  // the helper running a task: say nothing rather than something wrong
            const auto facts = control_handler_.approval_facts(std::time(nullptr));
            ah.refused_last_hour = facts.refused_last_hour;
            ah.bridge_as_root = facts.bridge_as_root;
            const auto found = control::approval_findings(ah);
            extra.insert(extra.end(), found.begin(), found.end());
        }
    }
    for (const auto& w : h3_waiting_) extra.push_back(control::h3_bind_finding(w));  // h3 a reload could not open (the alpha.110 and .112 reports)
    // The Laravel schedulers' last runs (2026-11-04): the control handler's record, here on worker 0.
    for (const auto& [site, rec] : control_handler_.schedule_records()) {
        if (rec.runs && !rec.last_ok)
            extra.push_back(control::Finding{"warn", "site_schedule_failing", site,
                                             "the last scheduled schedule_run of " + site + " failed at " + rec.last_at + " (" + std::to_string(rec.failures) + " of " +
                                                 std::to_string(rec.runs) + " runs since the start failed): " + rec.last_error,
                                             "site_service_status " + site + " shows the end of its output; site_task " + site +
                                                 " schedule_run runs it by hand with the whole output (site_task_output)"});
        if (auto f = control::schedule_background_finding(site, rec.background_command, rec.background_at, rec.background, rec.background_time, std::time(nullptr)))
            extra.push_back(std::move(*f));
    }
    const control::TlsFacts tls = tls_facts();
    return control::health(cfg, cfg_, as_root, std::time(nullptr), extra, &tls);
}

json::Value Server::status() {
    json::Value v = json::Value::object();
    v.set("version", AGENSIO_VERSION);
    v.set("pid", static_cast<double>(::getpid()));
    v.set("uptime_s", static_cast<double>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now() - started_).count()));
    v.set("config", gen_->cfg.config_path.string());
    v.set("workers", static_cast<double>(workers_.size()));
    // The connection ceiling and what happened at it (hardening item 5), per worker too, so
    // an agent can see who was refused, where and when, and whether the held connections are idle.
    const control::RefusalReport rr = refusal_report();
    v.set("connections", static_cast<double>(rr.connections));
    v.set("connections_idle", static_cast<double>(rr.idle));  // HTTP/1 and HTTP/2 connections idle 2 s or more
    v.set("max_connections", static_cast<double>(rr.ceiling));  // per worker
    v.set("connections_refused", static_cast<double>(rr.refused));
    // HTTP/3 datagrams the sockets did not take (a send buffer full under a burst, a datagram the kernel
    // refused): their connections' loss recovery sends the data again, at a halved rate. Before
    // 0.1.0-alpha.143 nothing showed them, and a refusal that repeated stalled answers unseen.
    {
        std::uint64_t dropped = 0;
        for (const auto& w : workers_) dropped += w->h3_dropped.load(std::memory_order_relaxed);
        v.set("h3_datagrams_dropped", static_cast<double>(dropped));
    }
    // TLS handshakes refused for their name (none on a listener without a catch-all, or one no site
    // there has; the alpha.70 report): the count, and the addresses and listeners over the workers.
    {
        using tp = std::chrono::steady_clock::time_point;
        const tp now = std::chrono::steady_clock::now();
        std::uint64_t total = 0;
        bool partial = false;
        tp first{}, last{};
        std::map<std::string, std::uint64_t> addresses, listeners;
        for (const auto& w : workers_) {
            total += w->tls_refused.load(std::memory_order_relaxed);
            std::lock_guard<std::mutex> lock(w->refusal_mutex);
            const RefusalSample& t = w->tls_refusals;
            if (t.first != tp{} && (first == tp{} || t.first < first)) first = t.first;
            if (t.last > last) last = t.last;
            for (const auto& a : t.addresses)
                if (a.count) addresses[a.addr.to_string()] += a.count;
            partial = partial || t.unsampled > 0;
            for (const auto& [name, count] : t.listeners) listeners[name] += count;
        }
        std::vector<std::pair<std::string, std::uint64_t>> top(addresses.begin(), addresses.end());
        std::sort(top.begin(), top.end(), [](const auto& x, const auto& y) { return x.second > y.second; });
        json::Value addrs = json::Value::array(), ls = json::Value::array();
        for (const auto& [a, c] : top) addrs.push(json::Value::object().set("address", a).set("count", static_cast<double>(c)));
        for (const auto& [n, c] : listeners) ls.push(json::Value::object().set("address", n).set("count", static_cast<double>(c)));
        json::Value d = json::Value::object().set("addresses", std::move(addrs)).set("addresses_partial", partial).set("listeners", std::move(ls));
        if (first != tp{})
            d.set("first_s_ago", std::chrono::duration<double>(now - first).count()).set("last_s_ago", std::chrono::duration<double>(now - last).count());
        v.set("tls_handshakes_refused", static_cast<double>(total)).set("tls_handshakes_refused_detail", std::move(d));
    }
    // response_compression (docs/design-compression.md 9): the copies of cached files made once, what
    // the build offers, and the answers compressed in pieces (now, since the start, and sent as they
    // came because a worker's encoders were at their budget, design 6).
    {
        json::Value c = json::Value::object();
        json::Value codings = json::Value::array();
        for (const Encoding e : {Encoding::zstd, Encoding::br, Encoding::gzip})
            if (coding_built(e)) codings.push(std::string(encoding_name(e)));
        c.set("codings_built", std::move(codings));
        const CopyMaker::Counts k = copy_maker_ ? copy_maker_->counts() : CopyMaker::Counts{};
        c.set("copies_made", static_cast<double>(k.made)).set("copies_bytes", static_cast<double>(k.bytes))
            .set("copies_queue_full", static_cast<double>(k.queue_full)).set("copies_budget_refused", static_cast<double>(k.budget_refused))
            .set("copies_failed", static_cast<double>(k.failed));
        const StreamCounts sc = stream_counts();
        c.set("streams_active", static_cast<double>(sc.active)).set("streams_started", static_cast<double>(sc.started))
            .set("streams_over_budget", static_cast<double>(sc.over_budget));
        v.set("compression", std::move(c));
    }
    // The store of idle origin connections the workers share (proxy.pool = "shared"): per origin
    // what it holds and what it did since the start. Empty while no site uses it.
    {
        // An https origin's pool key carries its TLS policy after a '|': the origin is what is before it,
        // and two policies for one origin are shown as one.
        std::map<std::string, SharedPool::Stats> by_origin;
        for (const auto& [key, st] : shared_pool_.stats()) {
            SharedPool::Stats& o = by_origin[key.substr(0, key.find('|'))];
            o.idle += st.idle;
            o.given += st.given;
            o.taken += st.taken;
            o.expired += st.expired;
            o.dead += st.dead;
        }
        json::Value origins = json::Value::array();
        for (const auto& [origin, st] : by_origin)
            origins.push(json::Value::object().set("origin", origin).set("idle", static_cast<double>(st.idle))
                             .set("given", static_cast<double>(st.given)).set("taken", static_cast<double>(st.taken))
                             .set("expired", static_cast<double>(st.expired)).set("dead", static_cast<double>(st.dead)));
        v.set("upstream_pool", json::Value::object().set("shared", std::move(origins)));
    }
    // The file cache as it stands: what a reload kept or started over shows here (12b).
    v.set("cache", json::Value::object()
                       .set("entries", static_cast<double>(cache_.entry_count()))
                       .set("bytes", static_cast<double>(cache_.total_bytes()))
                       .set("max_bytes", static_cast<double>(cfg_.cache_max_size))
                       .set("open_files", static_cast<double>(cache_.open_files()))
                       .set("max_open_files", static_cast<double>(cfg_.cache_max_open_files)));
    // [[site.auth]]: the slow hashes the pool has run (one per login, none per request after it).
#ifdef AGENSIO_HAS_AUTH
    v.set("auth_verifications", static_cast<double>(auth_verifier_ ? auth_verifier_->verifications() : 0));
#else
    v.set("auth_verifications", 0.0);  // built without authentication: the same field, nothing run
#endif
    // The watch of the certificate files (step T3, docs/tls.md 3.3): how often it runs, over how many
    // pairs, when it ran and runs next, and what it loaded; health's certificate_watch_stalled judges it.
#ifdef AGENSIO_HAS_TLS
    {
        using clock = std::chrono::steady_clock;
        const clock::time_point now = clock::now();
        const CertWatchRecord& r = cert_watch_;
        json::Value w = json::Value::object();
        w.set("interval_s", static_cast<double>(cert_watch_interval_.count()))
            .set("pairs", static_cast<double>(gen_->certificates.size()))
            .set("runs", static_cast<double>(r.runs))
            .set("last_run_s_ago", r.runs ? json::Value(std::chrono::duration<double>(now - r.last).count()) : json::Value(nullptr))
            .set("next_run_in_s", cert_watch_timer_ ? std::max(0.0, std::chrono::duration<double>(cert_watch_timer_->expiry() - now).count()) : 0.0)
            .set("waiting", static_cast<double>(cert_waiting_.size()))
            .set("loaded", static_cast<double>(r.loaded))
            .set("failed", static_cast<double>(r.failed));
        if (r.runs)
            w.set("last_run", json::Value::object()
                                  .set("changed", static_cast<double>(r.last_changed))
                                  .set("loaded", static_cast<double>(r.last_tally.loaded))
                                  .set("unchanged", static_cast<double>(r.last_tally.unchanged))
                                  .set("waiting", static_cast<double>(r.last_tally.waiting))
                                  .set("failed", static_cast<double>(r.last_tally.failed)));
        v.set("certificate_watch", std::move(w));
    }
#else
    v.set("certificate_watch", json::Value(nullptr));  // built without TLS: no certificates to watch
#endif
    {
        using tp = std::chrono::steady_clock::time_point;
        const tp now = std::chrono::steady_clock::now();
        json::Value details = json::Value::array();
        for (const auto& w : workers_) {
            json::Value d = json::Value::object()
                                .set("id", static_cast<double>(w->id))
                                .set("connections", static_cast<double>(w->connections.load(std::memory_order_relaxed)))
                                .set("idle", static_cast<double>(w->idle.load(std::memory_order_relaxed)))
                                .set("refused", static_cast<double>(w->refused.load(std::memory_order_relaxed)));
            std::lock_guard<std::mutex> lock(w->refusal_mutex);
            const RefusalSample& s = w->refusals;
            if (s.last != tp{}) {
                d.set("first_refusal_s_ago", std::chrono::duration<double>(now - s.first).count()).set("last_refusal_s_ago", std::chrono::duration<double>(now - s.last).count());
                std::vector<const RefusalSample::Address*> top;
                for (const auto& a : s.addresses)
                    if (a.count) top.push_back(&a);
                std::sort(top.begin(), top.end(), [](const RefusalSample::Address* x, const RefusalSample::Address* y) { return x->count > y->count; });
                json::Value addrs = json::Value::array();
                for (const auto* a : top) addrs.push(json::Value::object().set("address", a->addr.to_string()).set("count", static_cast<double>(a->count)));
                d.set("refused_addresses", std::move(addrs)).set("refused_addresses_partial", s.unsampled > 0);
                json::Value ls = json::Value::array();
                for (const auto& [name, count] : s.listeners) ls.push(json::Value::object().set("address", name).set("count", static_cast<double>(count)));
                d.set("refused_listeners", std::move(ls));
            }
            details.push(std::move(d));
        }
        v.set("workers_detail", std::move(details));
    }
    v.set("user", cfg_.user);
    // What this binary serves at all (h3 only with OpenSSL 3.5.1 or later on Linux), and the OpenSSL
    // loaded; each listener's own protocols follow.
    v.set("protocols", control::protocols_json(control::build_facts()));
    json::Value listeners = json::Value::array();
    for (const auto& l : gen_->listeners) {
        json::Value entry = json::Value::object().set("address", l.address).set("tls", l.tls).set("sites", static_cast<double>(l.site_names.size()));
        json::Value protocols = json::Value::array();
        if (l.tls) {
            if (l.h2) protocols.push("h2");
            protocols.push("h1");
            if (l.h3) protocols.push("h3");
        } else {
            if (l.h2c) protocols.push("h2c");
            protocols.push("h1");
        }
        entry.set("protocols", std::move(protocols));
        // HTTP/3 a reload could not open on this listener (alpha.111): why, until a reload or a restart binds it.
        for (const auto& w : h3_waiting_)
            if (w.address == l.address) entry.set("h3_waiting", w.error);
        const SiteConfig* all = l.router.default_site();
        entry.set("catch_all", all ? json::Value(all->server_names.front()) : json::Value(nullptr));
        listeners.push(std::move(entry));
    }
    v.set("listeners", std::move(listeners));
    // What waits for a restart: the reload's own list (restart-only keys changed on disk, h3 a reload
    // could not open), so status says it too (the alpha.111 report's note).
    {
        json::Value pending = json::Value::array();
        for (const auto& k : restart_pending()) pending.push(k);
        v.set("restart_needed", std::move(pending));
    }
    json::Value sites = json::Value::array();
    for (const auto& s : gen_->cfg.sites) {
        json::Value names = json::Value::array();
        for (const auto& n : s.server_names) names.push(n);
        json::Value listen = json::Value::array();
        for (const auto& a : s.listen) listen.push(a);
        json::Value site = json::Value::object().set("server_name", std::move(names)).set("listen", std::move(listen));
        site.set("root", s.root).set("app", s.app).set("user", s.user);
        site.set("tls", !s.tls ? "none" : s.tls->automatic ? "auto" : "manual");
        site.set("http", http_mode(s));
        if (!s.http_listen.empty()) {
            json::Value plain = json::Value::array();
            for (const auto& a : s.http_listen) plain.push(a);
            site.set("http_listen", std::move(plain));
        }
        if (!s.redirects.empty()) site.set("redirects", static_cast<double>(s.redirects.rules.size()));
        sites.push(std::move(site));
    }
    v.set("sites", std::move(sites));
    // Site files set aside (design section 26); health says why and what to do.
    json::Value held = json::Value::array();
    for (const auto& h : gen_->cfg.held_back) held.push(h.site.empty() ? h.file : h.file + " (site " + h.site + ")");
    v.set("site_files_held_back", std::move(held));
    v.set("acme", gen_->cfg.acme.enabled);
    return v;
}

namespace {
// What a plain client gets at the ceiling: one send, no connection object, no allocation (the text
// is the worker's, built by apply_server_header with its Server field).
constexpr std::string_view kConnectionLimitBody = "503 Service Unavailable: the server is at its connection limit, try again shortly\n";

// The Server field a worker sends ([server] server_header, "" none), set at a start and on every
// reload on the worker's own loop (the alpha.109 report: a reload left every answer, HTTP/1, HTTP/2
// and HTTP/3, on the value the server started with, though the reference says reload). The HTTP/1
// 200 prefix is rebuilt at its next answer and the HTTP/2 insert built again from the new value; a
// connection's encoder keeps indexing what it already sent, so each connection stays consistent.
void apply_server_header(WorkerState& ws, const std::string& value) {
    if (value == ws.server_value && !ws.limit_answer.empty()) return;
    ws.server_value = value;
    ws.server_line = value.empty() ? std::string() : "Server: " + value + "\r\n";
    ws.prefix200_time = 0;
    ws.h2_server_insert.clear();
    ws.limit_answer.assign("HTTP/1.1 503 Service Unavailable\r\n").append(ws.server_line);
    ws.limit_answer.append("Content-Type: text/plain\r\nContent-Length: ").append(std::to_string(kConnectionLimitBody.size()));
    ws.limit_answer.append("\r\nConnection: close\r\nRetry-After: 2\r\n\r\n").append(kConnectionLimitBody);
}

// The memory a worker's matcher needs for the patterns of every site of a generation (the rewrite
// rules, [[site.rewrite]], and the response-header rules, a preset's among them), taken when the worker takes the
// generation: before its thread runs at a start, on its own loop at a reload. After it a match
// allocates nothing. The scratch only grows, so a request still answered by the generation before
// finds what it needs, and a pattern this missed would grow it at its first match: this is for the
// cost of a request, never for its safety. Nothing for a configuration without patterns.
void prepare_matching(WorkerState& ws, const Config& cfg) {
    for (const SiteConfig& site : cfg.sites) {
        if (site.rewrites) rewrite::prepare(*site.rewrites, ws.match_scratch);
        for (const HeaderRule& r : site.response_headers.rules)
            if (r.regex) r.pattern.prepare(ws.match_scratch);
    }
}

}  // namespace

void Server::build_workers() {
    unsigned n = cfg_.workers ? cfg_.workers : available_cpus();  // the affinity mask: a container's cpuset counts
    if (n == 0) n = 1;
    for (unsigned i = 0; i < n; ++i)
        workers_.push_back(std::make_unique<Worker>(i));
    // The store of idle origin connections is for workers to share: with one worker a connection
    // handed to it could only come back to the same worker, at the price of the move (measured:
    // 11.6 against 10.1 us on the many-origins row), so pool = "shared" then means "worker".
    if (workers_.size() > 1)
        for (auto& w : workers_) w->upstream_pool.set_shared(&shared_pool_);
    for (auto& w : workers_) apply_server_header(w->state, cfg_.server_header);

    reuse_port_ = false;
    if (cfg_.reuse_port == "on") reuse_port_ = kHasReusePort;
#ifdef __linux__
    if (cfg_.reuse_port == "auto") reuse_port_ = kHasReusePort;
#endif
    if (cfg_.reuse_port == "on" && !kHasReusePort)
        error_log_.warn("SO_REUSEPORT is not available on this platform; using a shared acceptor");
}

std::size_t Server::open_acceptor(const Listener& listener, Worker& worker, bool reuse_port) {
    // A closed slot of the same worker is reused, so the table does not grow with every reload
    // that adds a listener after one that removed some. On worker 0: no other thread reads the
    // table (start_accept takes the acceptor itself). Until 0.1.0-alpha.152 every worker looked its
    // acceptor up here by index at each accept, while this function grew the table under it (the
    // memory-safety review of 2026-11-19, M11).
    auto acc = std::make_unique<Acceptor>(worker.ctx, listener.address, &worker);
    open_acceptor_socket(*acc, listener, reuse_port);  // throws before the table changes
    for (std::size_t i = 0; i < acceptors_.size(); ++i)
        if (!acceptors_[i]->open.load(std::memory_order_relaxed) && acceptors_[i]->closed.load(std::memory_order_acquire) &&
            acceptors_[i]->owner == &worker) {
            acceptors_[i] = std::move(acc);
            return i;
        }
    acceptors_.push_back(std::move(acc));
    return acceptors_.size() - 1;
}

void Server::open_acceptor_socket(Acceptor& acc, const Listener& listener, bool reuse_port) {
    auto& s = acc.socket;
    s.open(listener.endpoint.protocol());
    s.set_option(asio::socket_base::reuse_address(true));
    if (reuse_port) s.set_option(reuse_port_option(true));
    free_bind(static_cast<int>(s.native_handle()), listener.endpoint.address().is_v6());
    if (listener.endpoint.address().is_v6()) {
        // [::] takes IPv4 too, except next to an IPv4 listener on its port without SO_REUSEPORT,
        // where the two could not both bind (macOS, reuse_port = "off"; the cookbook report of
        // 2026-10-09): there it is IPv6-only, nginx's ipv6only=on. With SO_REUSEPORT the kernel
        // gives an IPv4 connection to the IPv4 socket anyway, so each family reaches its own
        // listener either way.
        acc.v6only = listener.ipv4_on_port && !reuse_port;
        asio::error_code ec;
        s.set_option(asio::ip::v6_only(acc.v6only), ec);
    }
    asio::error_code ec;
    s.bind(listener.endpoint, ec);
    if (ec) throw std::runtime_error("cannot bind " + listener.address + ": " + ec.message());
    s.listen(4096, ec);
    if (ec) throw std::runtime_error("cannot listen on " + listener.address + ": " + ec.message());
}

// `w`: the worker the connection was for, whose ceiling it met and whose counters take it (atomics and
// a mutex). `here`: the worker whose loop this runs on, the acceptor's, whose prebuilt answer is sent:
// with a shared acceptor that is worker 0 whoever `w` is, and `w` rewrites its own on its own loop
// at a reload (M15, see start_accept).
void Server::refuse_connection(asio::ip::tcp::socket& sock, const asio::ip::tcp::endpoint& peer, const Listener& l, Worker& w, const Worker& here) {
    asio::error_code ignored;
    if (!l.tls) {  // a TLS client is closed before the handshake: a flood must not buy CPU with it
        sock.non_blocking(true, ignored);
        sock.send(asio::buffer(here.state.limit_answer), 0, ignored);
    }
    sock.close(ignored);
    note_refusal(w, peer.address(), l.address);  // the client, as accept(2) gave it
}

void Server::note_refusal(Worker& w, const asio::ip::address& peer, const std::string& listener) {
    w.refused.fetch_add(1, std::memory_order_relaxed);
    const auto now = std::chrono::steady_clock::now();
    std::string line;
    {
        std::lock_guard<std::mutex> lock(w.refusal_mutex);
        RefusalSample& s = w.refusals;
        s.note(peer, listener, now);
        if (s.window_start == std::chrono::steady_clock::time_point{} || now - s.window_start >= std::chrono::seconds(10)) {
            line = ceiling_line(w, s, now);
            s.window = 0;
            s.window_start = now;
        }
    }
    if (!line.empty()) error_log_.warn(line);
}

std::string Server::ceiling_line(const Worker& w, const RefusalSample& s, std::chrono::steady_clock::time_point now) const {
    std::vector<const RefusalSample::Address*> top;
    for (const auto& a : s.addresses)
        if (a.count) top.push_back(&a);
    std::sort(top.begin(), top.end(), [](const RefusalSample::Address* x, const RefusalSample::Address* y) { return x->count > y->count; });
    std::string from;
    for (std::size_t i = 0; i < top.size() && i < 3; ++i) from += (i ? ", " : "") + top[i]->addr.to_string() + " x" + std::to_string(top[i]->count);
    if (top.size() > 3 || s.unsampled) from += " and more";
    if (from.empty()) from = "an address the socket no longer told";
    std::string on;
    for (const auto& [name, count] : s.listeners) on += (on.empty() ? "" : ", ") + name + (s.listeners.size() > 1 ? " x" + std::to_string(count) : "");
    const bool first = s.window_start == std::chrono::steady_clock::time_point{};
    const long secs = first ? 0 : std::max<long>(1, std::chrono::duration_cast<std::chrono::seconds>(now - s.window_start).count());
    return "worker " + std::to_string(w.id) + " at its connection ceiling: " + std::to_string(w.connections.load(std::memory_order_relaxed)) + " of " +
           std::to_string(max_connections_.load(std::memory_order_relaxed)) + " connections open, " + std::to_string(w.idle.load(std::memory_order_relaxed)) +
           " idle 2 s or more; " + (first ? std::string("the first refusal") : std::to_string(s.window) + " refused in the last " + std::to_string(secs) + " s") + ", " +
           std::to_string(w.refused.load(std::memory_order_relaxed)) + " since start, from " + from + ", on " + on +
           " (server.max_connections and the open-file limit set the ceiling; per-address limits are the firewall's, docs/configuration.md 18)";
}

control::RefusalReport Server::refusal_report() const {
    using tp = std::chrono::steady_clock::time_point;
    control::RefusalReport r;
    r.ceiling = max_connections_.load(std::memory_order_relaxed);
    r.workers = static_cast<unsigned>(workers_.size());
    const tp now = std::chrono::steady_clock::now();
    std::map<std::string, std::uint64_t> addresses, listeners;
    tp first{}, last{};
    for (const auto& w : workers_) {
        r.refused += w->refused.load(std::memory_order_relaxed);
        r.connections += w->connections.load(std::memory_order_relaxed);
        r.idle += w->idle.load(std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(w->refusal_mutex);
        const RefusalSample& s = w->refusals;
        if (s.first != tp{} && (first == tp{} || s.first < first)) first = s.first;
        if (s.last > last) last = s.last;
        for (const auto& a : s.addresses)
            if (a.count) addresses[a.addr.to_string()] += a.count;
        if (s.unsampled) r.more_addresses = true;
        for (const auto& [name, count] : s.listeners) listeners[name] += count;
    }
    if (first != tp{}) {
        r.first_s_ago = std::chrono::duration<double>(now - first).count();
        r.last_s_ago = std::chrono::duration<double>(now - last).count();
    }
    for (const auto& [a, c] : addresses) r.addresses.emplace_back(a, c);
    std::sort(r.addresses.begin(), r.addresses.end(), [](const auto& x, const auto& y) { return x.second > y.second; });
    for (const auto& [n, c] : listeners) r.listeners.emplace_back(n, c);
    return r;
}

void Server::start_accept(Acceptor& acc) {
    if (!acc.open.load(std::memory_order_relaxed)) return;
    Worker& target =
        reuse_port_ ? *acc.owner : *workers_[next_worker_.fetch_add(1, std::memory_order_relaxed) % workers_.size()];
    acc.socket.async_accept(
        target.ctx, acc.peer, [this, &acc, &target](const asio::error_code& ec, asio::ip::tcp::socket sock) {
            if (ec == asio::error::operation_aborted || stopping_.load(std::memory_order_relaxed) || !acc.open.load(std::memory_order_relaxed)) return;
            if (ec == asio::error::no_descriptors || ec == asio::error::no_buffer_space ||
                ec == std::errc::too_many_files_open_in_system) {
                // Out of descriptors: retrying immediately would spin at 100 % CPU while the
                // clients holding them idle. Pause, let timeouts free some, then resume.
                error_log_.error("accept: " + ec.message() + "; pausing accepts for 100 ms");
                acc.backoff.expires_after(std::chrono::milliseconds(100));
                acc.backoff.async_wait([this, &acc](const asio::error_code& tec) {
                    if (!tec) start_accept(acc);
                });
                return;
            }
            if (!ec) {
                // The accepted socket is made non-blocking here, explicitly. Asio 1.38 never sets
                // O_NONBLOCK on a stream socket on Linux: its receive and send operations pass
                // MSG_DONTWAIT per call (reactive_socket_service_base.hpp: needs_non_blocking is
                // false where MSG_DONTWAIT exists), async_wait asks for nothing, and Linux's
                // accept(2) does not inherit the listener's flag as BSD does. So every accepted
                // socket ran in blocking mode. Asio's own operations never noticed; OpenSSL's
                // socket BIO (write(2), no flags) and sendfile(2) do notice when the send buffer
                // is full, and slept there. 2026-10-04 live incident:
                // a phone vanished mid-WebSocket over TLS, the tunnel's next record blocked the
                // worker's loop for the kernel's 15 minutes of retransmission (tcp_retries2), and
                // with one worker every site stopped.
                asio::error_code ignored;
                sock.native_non_blocking(true, ignored);
                if (cfg_.tcp_nodelay) sock.set_option(asio::ip::tcp::no_delay(true), ignored);
                // The generation of the acceptor's own worker: this handler runs on the acceptor's
                // loop, and a worker's generation pointer is its loop's alone (the switch replaces it
                // there at a reload). With SO_REUSEPORT the acceptor's worker is `target`. With a
                // shared acceptor it is worker 0 whoever the connection goes to, and until
                // 0.1.0-alpha.152 `target.gen` was copied here, on worker 0's loop, while `target`
                // could be replacing it on its own (the memory-safety review of 2026-11-19, M15: a
                // shared_ptr copied during its assignment can come out as one generation's pointer
                // with another's count). A connection handed to another worker takes that worker's
                // generation at its first request, as it does after any reload.
                std::shared_ptr<const Generation> gen = acc.owner->gen;
                const Listener* l = gen ? gen->find(acc.address) : nullptr;
                if (!l) {  // the address left the configuration a moment ago: nothing to serve
                    asio::error_code ignored;
                    sock.close(ignored);
                } else if (target.connections.load(std::memory_order_relaxed) >= max_connections_.load(std::memory_order_relaxed)) {
                    refuse_connection(sock, acc.peer, *l, target, *acc.owner);  // the ceiling: the descriptor budget's guard (hardening item 5)
                } else if (l->tls) {
#ifdef AGENSIO_HAS_TLS
                    if (!l->ssl) {
                        // The server's own TLS address with no site on it yet (1c): no certificate to offer, so the
                        // connection is closed before any handshake, counted with the handshakes refused for their name.
                        asio::error_code ignored;
                        sock.close(ignored);
                        target.tls_refused.fetch_add(1, std::memory_order_relaxed);
                        std::lock_guard<std::mutex> lock(target.refusal_mutex);
                        target.tls_refusals.note(acc.peer.address(), l->address, std::chrono::steady_clock::now());
                    } else {
                        auto c = std::make_shared<Http1Connection<TlsStream>>(TlsStream(std::move(sock), *l->ssl), target,
                                                                         std::move(gen), l, cfg_, dispatcher_);
                        c->set_peer_endpoint(acc.peer);  // read before the next accept writes it again
                        if (&target == acc.owner) c->start();
                        else asio::post(target.ctx, [c = std::move(c)] { c->start(); });
                    }
#endif
                } else {
                    auto c = std::make_shared<Http1Connection<asio::ip::tcp::socket>>(std::move(sock), target,
                                                                                       std::move(gen), l, cfg_, dispatcher_);
                    c->set_peer_endpoint(acc.peer);  // read before the next accept writes it again
                    if (&target == acc.owner) c->start();
                    else asio::post(target.ctx, [c = std::move(c)] { c->start(); });
                }
            }
            start_accept(acc);
        });
}

namespace {
// What the helper's pools_apply looks after: a php-fpm pool of a site's own, CGI scripts.
bool code_runs_as_accounts(const Config& cfg) {
    return std::any_of(cfg.sites.begin(), cfg.sites.end(), [](const SiteConfig& s) { return s.pool.generated || s.cgi_locations; });
}
}  // namespace

// Without the root helper the server starts the CGI scripts' process itself: at the start, while it may still be root, and
// at every reload where it changes no account.
void Server::start_scripts(const Config& cfg, bool exactly) {
    if (provisioner_.available() || accounts_settled()) return;
    std::string said, why;
    const std::set<std::string> no_other;
    if (!scripts_.apply(cfg, cgi_handler_.folder(), exactly ? &no_other : nullptr, said, why)) error_log_.error(why);
    if (!said.empty()) error_log_.info(said);
}

bool Server::accounts_settled() const {
#ifdef _WIN32
    return true;
#else
    return ::geteuid() != 0 && system_facts().started_as == 0;  // was root, and is no more
#endif
}

std::string Server::scripts_waiting(const Config& cfg) const {
    std::string sites;
    if (!provisioner_.available() && accounts_settled())
        for (const auto& s : cfg.sites)
            if (s.cgi_locations && !scripts_.serves(s)) sites += (sites.empty() ? "" : ", ") + s.server_names.front() + " (" + s.user + ")";
    return sites.empty() ? sites
                         : "the CGI scripts of " + sites + " wait for a restart (systemctl restart agensio): without the root helper "
                           "([control] provision) only the start can give them their account";
}

void Server::run() {
    fd_limit_ = raise_open_file_limit();
    max_connections_.store(connection_ceiling(gen_->cfg, fd_limit_, static_cast<unsigned>(workers_.size())), std::memory_order_relaxed);
    error_log_.info("connection ceiling " + std::to_string(max_connections_.load(std::memory_order_relaxed)) + " per worker (" + std::to_string(workers_.size()) +
                    " worker(s), open-file limit " + std::to_string(fd_limit_) + (gen_->cfg.max_connections ? ", server.max_connections)" : ")"));
#ifndef _WIN32
    // A peer that closes mid-response must surface as EPIPE from send()/sendfile(), not kill
    // the process. Asio passes MSG_NOSIGNAL (Linux) or sets SO_NOSIGPIPE (BSD/macOS) on its
    // own sockets, but OpenSSL's socket BIO (TlsStream) and our sendfile() calls write to the
    // descriptor directly; on Linux those raised SIGPIPE under load.
    std::signal(SIGPIPE, SIG_IGN);
#endif
    tune_heap();
    if (reuse_port_) {
        for (const auto& l : gen_->listeners)
            for (auto& w : workers_)
                open_acceptor(l, *w, true);
    } else {
        for (const auto& l : gen_->listeners)
            open_acceptor(l, *workers_[0], false);
    }
    open_control();
    open_h3();
    prepare_uploads();
    prepare_served_record();
    // The provisioning helper keeps root for the five operations site creation needs;
    // forked before the drop so that nothing else in this process is ever root again.
    if (cfg_.control.enabled && cfg_.control.provision) provisioner_.start(gen_->cfg, error_log_);
#ifndef _WIN32
    // Before the pid file, where `agensio reload` and logrotate learn whom to send these to: one that came between
    // the two ended the process, and systemd, for which SIGHUP is a clean end, did not start it again (before
    // 0.1.0-alpha.174). One that comes during the start waits here for the loop. After the helper's fork, which
    // would otherwise have the handlers too and send the server what is sent to it.
    asio::signal_set hup(workers_[0]->ctx, SIGHUP);
    asio::signal_set reopen(workers_[0]->ctx, SIGUSR1);
#endif
    start_scripts(gen_->cfg, true);
    write_pid_file();
    drop_privileges();  // ports are bound and logs open: nothing else needs root
    record_served();    // as the server's account, which every reload writes it as
    remove_cut_uploads(uploads_dir_);
    settle_waiting_certificates();
    // At a start (docs/design-php-versions.md 6.2): every version's pool directory made what the
    // configuration assigns, and the written pools' sockets awaited, before the listeners accept (a
    // client connecting meanwhile waits in the backlog); a start whose files match changes nothing.
    // Covers what no reload sees: an upgrade that changed the pool files, an edit before a restart.
    if (provisioner_.available() && code_runs_as_accounts(gen_->cfg)) {
        const json::Value r = provisioner_.request(json::Value::object().set("op", "pools_apply").set("phase", "start"));
        const std::string out(r.get("output"));
        if (!r["ok"].boolean()) error_log_.error("php-fpm pools at start: " + std::string(r.get("error")) + (out.empty() ? "" : " (" + out + ")"));
        else if (out.find("pools up to date") != std::string::npos) error_log_.info("php-fpm pools at start: up to date");
        else if (!out.empty()) error_log_.warn("php-fpm pools at start: " + out);
        if (const std::string cgi(r.get("cgi")); !cgi.empty()) error_log_.info(cgi);
    }
    // A credential left readable while the server was down (2026-10-22): made private before accepting.
    if (provisioner_.available() && !gen_->cfg.exposed_credentials.empty()) log_tightened(gen_->cfg, tighten_credentials(gen_->cfg), "start");
    for (auto& w : workers_) {
        w->gen = gen_;
        prepare_matching(w->state, gen_->cfg);
    }
    arm_trash_expiry();
    arm_log_expiry();
    arm_certificate_watch();
#ifdef AGENSIO_HAS_TLS
    // Automatic certificates: orders run on the manager's thread, the result comes back
    // through reload() so the new certificate is picked up without touching a request.
    acme_.start(workers_[0]->ctx, gen_->cfg.acme, acme::sites_of(gen_->cfg), [this] {
        // The refresh, not a reload: no configuration file read, so a broken one never keeps the
        // new certificate waiting (step T3).
        error_log_.info("acme: new certificate(s) on disk, loading them");
        std::string error;
        std::vector<std::string> report;
        refresh_certificates(error, {}, report);
    });
#endif
    for (auto& w : workers_) {
        guards_.push_back(
            std::make_unique<asio::executor_work_guard<asio::io_context::executor_type>>(w->ctx.get_executor()));
        w->state.logs.attach(&logs_, cfg_.log.format);
        arm_flush(*w);  // always: a reload may add the first access log later
    }
    for (auto& a : acceptors_) start_accept(*a);  // before the workers' threads run
    start_accept_control();
    start_h3();

    asio::signal_set signals(workers_[0]->ctx, SIGINT, SIGTERM);
    signals.async_wait([this](const asio::error_code& ec, int) {
        if (!ec) stop();
    });
#ifndef _WIN32
    // Reload: SIGHUP (also what `agensio reload` sends) loads the file again and switches.
    // The handlers re-arm themselves and, like the signal sets, live in this frame for
    // as long as the loop runs (a self-owning std::function was a reference cycle the
    // sanitizer reported at exit).
    std::function<void(const asio::error_code&, int)> on_hup;
    on_hup = [this, &hup, &on_hup](const asio::error_code& ec, int) {
        if (ec) return;
        // The ordered switch (docs/design-php-versions.md 6.1); nobody is there to agree to cut requests
        // or to an application's unmet requirements, so both are warnings in the error log.
        if (reloading_) reload_again_ = true;
        else reload_async({}, {true, true}, [](ReloadOutcome) {});
        hup.async_wait(on_hup);
    };
    hup.async_wait(on_hup);
    // Log rotation: SIGUSR1 reopens every log file (logrotate's postrotate hook).
    std::function<void(const asio::error_code&, int)> on_reopen;
    on_reopen = [this, &reopen, &on_reopen](const asio::error_code& ec, int) {
        if (ec) return;
        if (reopen_and_report("SIGUSR1").items().empty()) error_log_.info("log files reopened (SIGUSR1)");
        reopen.async_wait(on_reopen);
    };
    reopen.async_wait(on_reopen);
#endif

    // A worker whose loop an exception leaves ends the server, as before, but says so in the error log
    // first (the alpha.110 report: the reload's throw aborted it with nothing there, only the journal's
    // "terminate called"). The request path throws nothing; this is the net for a bug.
    auto run_worker = [this](Worker* w) {
        try {
            w->ctx.run();
        } catch (const std::exception& e) {
            error_log_.error("fatal: worker " + std::to_string(w->id) + " stopped by an exception: " + e.what() + "; agensio exits");
            std::abort();
        } catch (...) {
            error_log_.error("fatal: worker " + std::to_string(w->id) + " stopped by an unknown exception; agensio exits");
            std::abort();
        }
    };
    for (std::size_t i = 1; i < workers_.size(); ++i) {
        Worker* w = workers_[i].get();
        threads_.emplace_back([run_worker, w] { run_worker(w); });
    }
    run_worker(workers_[0].get());
#ifdef AGENSIO_HAS_TLS
    // The last look at the files, for a restart: one put in place since the last check may not be valid yet.
    for (const auto& s : gen_->cfg.sites)
        if (s.tls && !s.tls->automatic && cert_stamps_[pair_of(*s.tls)] != pair_stamp(*s.tls))
            if (const auto at = gen_->certificates.find(pair_of(*s.tls)); at != gen_->certificates.end()) certificate_waits(*s.tls, nullptr, at->second.get());
    settle_waiting_certificates();
#endif
    for (auto& t : threads_)
        t.join();
    threads_.clear();
    for (auto& w : workers_)
        w->state.logs.flush();
}

// The uploads directory: created by the server for itself (0700), so an archive put there
// by `agensio ctl upload` is readable by nobody else until the install reads it.
// The record of the site files served (the alpha.63 report, finding 1): its directory under
// state_dir, created while root and given to the server's account, so every reload after the
// privilege drop rewrites it.
void Server::prepare_served_record() {
#ifndef _WIN32
    std::string why;
    (void)rootpath::prepare_dir(served_record(cfg_).parent_path(), account_after_drop(cfg_), 0700, why);
    if (!why.empty() && ::geteuid() == 0) error_log_.error(why);  // started as anyone else, record_served says it once
#endif
}

// After a start or a reload: which site files the server serves, so the next start ranks a
// conflict between files as this one did, not by load order alone.
void Server::record_served() {
    std::string error;
    if (write_served_record(gen_->cfg, error)) return;
    if (record_warned_) return;
    record_warned_ = true;
    error_log_.warn("the record of the site files served could not be written (" + error +
                    "): at the next start a conflict between site files is decided by load order, not by what is served now");
}

void Server::prepare_uploads() {
    if (!cfg_.control.enabled) return;
#ifndef _WIN32
    const std::string dir = provision::uploads_dir(cfg_);
    std::string why;
    const rootpath::Fd made = rootpath::prepare_dir(dir, account_after_drop(cfg_), 0700, why);
    if (!why.empty()) {
        why = "control: " + why + (made ? "" : "; uploads and installs from uploads are off");
        // An ordinary account cannot make the packaged folder, which is no fault; for root something is wrong there.
        if (::geteuid() == 0) error_log_.error(why);
        else error_log_.warn(why);
    }
    if (!made) return;
    if (::access(dir.c_str(), W_OK) != 0 && ::geteuid() != 0) {
        error_log_.warn("control: " + dir + " is not writable; uploads are off");
        return;
    }
    uploads_dir_ = dir;
#endif
}

void Server::install_async(const json::Value& req, std::function<void(json::Value)> done) {
    // Off the worker: the helper's request blocks for the download's duration, and so does
    // the in-process install. The result is posted back to worker 0, where the control
    // connection lives. The runtimes key comes from the configuration running now.
    const std::string ruby_dir = runtime_dir(running().control, "ruby"), node_dir = runtime_dir(running().control, "node");
    const char* what = req.get("op") == "file_op" ? "a site file operation" : req.get("op") == "file_copy" ? "a site file copy" : "an install";
    off_workers(what, false, [this, req, ruby_dir, node_dir] {
        json::Value r;
        const bool copy = req.get("op") == "file_copy";
        if (req.get("op") == "file_op") {  // F12: the helper's, else the server's own account, its history its own
            if (provisioner_.available()) {
                r = provisioner_.request(req);
            } else {
#ifndef _WIN32
                files::Op op;
                if (std::string bad = files::parse(req, op); !bad.empty()) {
                    r = json::Value::object().set("ok", false).set("error", bad);
                } else {
                    files::Context ctx;
                    ctx.place.hist_dir = history::dir_of(provision::sites_root(cfg_));
                    ctx.place.hist_owner = ::geteuid();
                    ctx.place.domain = std::string(req.get("site"));
                    ctx.place.site_root = op.site_root;
                    ctx.place.site_uid = ::geteuid();
                    if (req["history"].is_object())
                        ctx.place.settings = history::Settings{static_cast<int>(req["history"]["versions"].num()), static_cast<int>(req["history"]["days"].num())};
                    r = files::run(op, ctx, [](const std::function<json::Value()>& work) { return work(); });
                }
#else
                r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
            }
            return r;
        }
        if (provisioner_.available()) {
            json::Value h = req;
            if (!copy) h.set("op", "app_install");
            r = provisioner_.request(h);
        } else if (copy) {
#ifndef _WIN32
            install::CopyRequest cr;
            cr.site_root = std::string(req.get("site_root"));
            cr.from = std::string(req.get("from"));
            cr.to = std::string(req.get("to"));
            cr.overwrite = req["overwrite"].boolean();
            cr.dry_run = req["dry_run"].boolean();
            cr.max_bytes = cfg_.control.upload_max;
            for (const auto& sec : req["secrets"].items()) cr.secrets.push_back(sec.str());
            r = install::copy_file(cr);
#else
            r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
        } else {
#ifndef _WIN32
            install::Request ir;
            ir.site_root = std::string(req.get("site_root"));
            ir.target = std::string(req.get("target"));
            ir.create_path = req["create_path"].boolean();
            ir.dry_run = req["dry_run"].boolean();
            ir.url = std::string(req.get("url"));
            ir.upload_name = std::string(req.get("upload"));
            ir.sha256 = std::string(req.get("sha256"));
            ir.strip = req["strip"].is_null() ? -1 : static_cast<int>(req["strip"].num());
            ir.allow_private = cfg_.control.install_private;
            ir.ca_file = cfg_.control.install_ca;
            if (req["ruby_check"].boolean()) {
                std::string canonical;
                bool missing = false;
                if (tasks::trusted_program(ruby_dir + "/ruby", provision::sites_root(cfg_), canonical, missing).empty()) ir.ruby = canonical;
            }
            if (req["node_check"].boolean()) {
                std::string canonical;
                bool missing = false;
                if (tasks::trusted_program(node_dir + "/node", provision::sites_root(cfg_), canonical, missing).empty()) ir.node = canonical;
            }
            for (const auto& sec : req["secrets"].items()) ir.secrets.push_back(sec.str());
            ir.binary_app = std::string(req.get("binary_app"));  // a Laravel Rust or Go release (docs/design-site-operations.md 28.6)
            ir.entry = std::string(req.get("entry"));
            // The site's PHP as its own php-fpm runs it (docs/design-php-versions.md 7).
            if (const std::string v(req.get("php_version")); !v.empty()) {
                php::Loaded l;
                const std::vector<php::Runtime> runtimes = php::discover(cfg_, php::system_fs());  // kept: `rt` points into it
                if (const php::Runtime* rt = php::find(runtimes, v)) l = php::loaded(*rt, php::system_exec());
                ir.php_app = std::string(req.get("php_app"));
                ir.php_version = l.exact.empty() ? v : l.exact;
                ir.php_modules = l.modules;
                ir.php_modules_known = l.known;
                ir.ignore_requirements = req["ignore_requirements"].boolean();
            }
            if (!ir.url.empty() && !cfg_.control.install) {
                r = json::Value::object().set("ok", false).set("error", "downloads are off ([control] install = false); upload the archive instead");
            } else {
                if (!ir.upload_name.empty()) {
                    const std::string path = uploads_dir_ + "/" + ir.upload_name;
                    ir.upload_fd = uploads_dir_.empty() ? -1 : ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                    if (ir.upload_fd < 0) r = json::Value::object().set("ok", false).set("error", "upload " + ir.upload_name + ": " + std::strerror(errno));
                }
                if (r.is_null()) r = install::execute(ir);
                if (ir.upload_fd >= 0) ::close(ir.upload_fd);
            }
#else
            r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
        }
        return r;
    }, done, done);
}

void Server::task_async(const json::Value& req, std::function<void(json::Value)> done) {
    // Off the worker: a task runs for minutes (bundle install). With the helper the task runs
    // as the site's account, and the helper is told names only; without it, as this
    // process's own account, only when that is the site's `user` (and not server.user), and
    // tasks::execute requires it to own the site's directory. The task keys come from the
    // configuration running now (reloadable), read here on worker 0.
    const ControlConfig ctl = running().control;
    off_workers("a site task", false, [this, req, ctl] {
        json::Value r;
        if (provisioner_.available()) {
            json::Value named = json::Value::object().set("op", "task_run").set("site", req["site"]).set("task", req["task"])
                                    .set("params", req["params"]).set("dry_run", req["dry_run"].boolean());
            if (!req.get("approved_sha256").empty()) named.set("approved_sha256", req["approved_sha256"]);  // the ledger's (docs/design-site-operations.md 28.10)
            r = provisioner_.request(named);
        } else {
#ifndef _WIN32
            const tasks::Row* row = tasks::find(req.get("app"), req.get("task"));
            const std::optional<accounts::User> pw = accounts::user_with_uid(::geteuid());
            std::vector<appenv::Var> vars;
            appenv::Status est;
            if (!row) {
                r = json::Value::object().set("ok", false).set("error", "no such task");
            } else if (!pw) {
                r = json::Value::object().set("ok", false).set("error", "this process's account has no name");
            } else if (!cfg_.user.empty() && cfg_.user == pw->name) {
                // Without the helper a task runs as this process's account: only when that is the site's own, a server run
                // by one account for its own sites, never server.user's (0.1.0-alpha.156; security page row 26).
                r = json::Value::object().set("ok", false).set("error", "without the provisioning helper a task runs as the account the server runs as (" +
                                                                            pw->name + ", server.user), which runs no site's task: start the "
                                                                            "server as root, whose helper runs each task as its site's account");
            } else if (req.get("user") != pw->name) {
                r = json::Value::object().set("ok", false).set("error", "without the provisioning helper a task runs as the account the server runs as (" +
                                                                            pw->name + "), and this site's account is " +
                                                                            std::string(req.get("user")) + ": start the server as root, whose helper runs each "
                                                                            "task as its site's account");
            } else if (appenv::valid_site(req.get("site")) && !appenv::read(appenv::dir_of(cfg_.config_path), req.get("site"), ::geteuid(), vars, est)) {
                r = json::Value::object().set("ok", false).set("error", "the site's environment: " + est.error);
                if (!est.fix.empty()) r.set("run_as_root", json::Value::array().push(est.fix));
            } else {
                tasks::Request tr;
                tr.row = row;
                tr.params = req["params"];
                tr.ctx.runtime_dir = runtime_dir(ctl, row->runtime);
                tr.ctx.program = std::string(req.get("program"));  // the site's PHP binary for Laravel's rows (control::task_setup)
                tr.ctx.root = std::string(req.get("root"));
                tr.ctx.home = cfg_.state_dir + "/" + pw->name;
                tr.ctx.app = std::string(req.get("app"));
                tr.ctx.site = std::string(req.get("site"));
                tr.ctx.project = std::string(req.get("project"));
                tr.ctx.entry = std::string(req.get("entry"));
                tr.ctx.hosts = std::string(req.get("hosts"));
                tr.ctx.origins = std::string(req.get("origins"));
                tr.ctx.base_url = std::string(req.get("base_url"));
                tr.ctx.https_redirect = req["https_redirect"].boolean();
                tr.ctx.hsts = req["hsts"].boolean();
                tr.ctx.timeout = std::min(row->timeout, ctl.task_timeout);
                tr.ctx.processes = ctl.task_processes;
                for (auto& v : vars) tr.ctx.app_env.emplace_back(std::move(v.name), std::move(v.value));
                tr.sites_root = provision::sites_root(cfg_);
                for (const auto& sec : req["secrets"].items()) tr.secrets.push_back(sec.str());
                tr.downloads_allowed = ctl.task_downloads;
                tr.dry_run = req["dry_run"].boolean();
                tr.approved_sha256 = std::string(req.get("approved_sha256"));
                r = tasks::execute(tr);
                if (!est.notes.empty()) {
                    json::Value notes = json::Value::array();
                    for (const auto& n : est.notes) notes.push(n);
                    r.set("tightened", notes);
                }
            }
#else
            r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
        }
        return r;
    }, done, done);
}

void Server::env_async(const json::Value& req, std::function<void(json::Value)> done) {
    off_workers("the site's environment", false, [this, req] {
        json::Value r;
        if (provisioner_.available()) {
            // The helper is told names only: a Laravel site's project and file, and any site's preset, are its to find on disk.
            json::Value named = json::Value::object();
            for (const auto& [k, v] : req.members())
                if (k != "dotenv" && k != "project" && k != "env_file" && k != "app") named.set(k, v);
            r = provisioner_.request(named);
        } else {
#ifndef _WIN32
            // Without the helper the files are this account's own, in the same directory: a
            // server that runs every site as itself (a developer's machine, the suites).
            const std::string dir = appenv::dir_of(cfg_.config_path);
            const std::string site(req.get("site"));
            // A Laravel site's own .env (2026-11-04), as this account: the project and the file the handler
            // read from the running configuration on worker 0 (the helper derives both from disk instead).
            if (req["dotenv"].boolean()) {
                const std::string project(req.get("project")), file(req.get("env_file"));
                const std::string fkey = appenv::fingerprint_key_of(dir, ::geteuid());
                if (req.get("op") == "env_read") {
                    std::vector<std::string> reveal;
                    for (const auto& n : req["reveal"].items()) reveal.emplace_back(n.str());
                    r = dotenv::read_file(project, file, fkey, reveal, ::geteuid()).set("site", site).set("dotenv", true);
                } else {
                    appenv::Change change;
                    const std::string bad = appenv::parse_change(req, change);
                    r = bad.empty() ? dotenv::write_file(project, file, ::geteuid(), ::getegid(), change, ::geteuid(), req["dry_run"].boolean()).set("site", site).set("dotenv", true)
                                    : json::Value::object().set("ok", false).set("error", bad);
                }
                return r;
            }
            if (req.get("op") == "env_read") {
                std::vector<std::string> reveal;
                for (const auto& n : req["reveal"].items()) reveal.emplace_back(n.str());
                r = appenv::describe(dir, site, ::geteuid(), reveal);
            } else {
                appenv::Change change;
                const std::string bad = appenv::parse_change(req, change);
                r = bad.empty() ? appenv::apply(dir, site, ::geteuid(), change, req["dry_run"].boolean(), req.get("app")).set("site", site)
                                : json::Value::object().set("ok", false).set("error", bad);
            }
#else
            r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
        }
        return r;
    }, done, done);
}

void Server::auth_users_async(const json::Value& req, std::function<void(json::Value)> done) {
#ifdef AGENSIO_HAS_AUTH
    // Whether a rule reads the file is the running configuration's to say, here on worker 0; the
    // helper works it out again from the configuration on disk.
    const bool keep_one = authusers::used_by(running(), authusers::file_of(authusers::dir_of(cfg_.config_path), req.get("site")));
    off_workers("the site's password users", false, [this, req, keep_one] {
        json::Value r;
        if (provisioner_.available()) {
            r = provisioner_.request(req);
        } else {
#ifndef _WIN32
            // Without the helper the file is this account's own, in the same directory: a server
            // that runs every site as itself (a developer's machine, the suites).
            const std::string dir = authusers::dir_of(cfg_.config_path), site(req.get("site"));
            if (req.get("op") == "auth_users_read") {
                r = authusers::describe(dir, site, ::geteuid(), std::time(nullptr));
            } else {
                authusers::Change change;
                const std::string bad = authusers::parse_change(req, change);
                r = bad.empty() ? authusers::apply(dir, site, ::geteuid(), ::getegid(), change, keep_one) : json::Value::object().set("ok", false).set("error", bad);
            }
#else
            r = json::Value::object().set("ok", false).set("error", "not available on this platform");
#endif
        }
        return r;
    }, done, done);
#else
    (void)req;
    done(json::Value::object().set("ok", false).set("error", "this build has no password support (it needs libxcrypt and OpenSSL)"));
#endif
}

void Server::provision_async(const json::Value& req, std::function<void(json::Value)> done) {
    off_workers("a provisioning helper request", false, [this, req] {
        return provisioner_.available()
                   ? provisioner_.request(req)
                   : json::Value::object().set("ok", false).set("error", "this needs the provisioning helper (agensio started as root with [control] provision)");
    }, done, done);
}

// Expired trash entries (F12b): once an hour on worker 0, through the helper, never waited
// for (a task holding the helper only delays it to the next hour).
void Server::arm_trash_expiry() {
    if (!trash_timer_) trash_timer_ = std::make_unique<asio::steady_timer>(workers_[0]->ctx);
    trash_timer_->expires_after(std::chrono::hours(1));
    trash_timer_->async_wait([this](const asio::error_code& ec) {
        if (ec || stopping_) return;
        // The file history's versions past [control] file_history's days (F12): the helper's, root's
        // directory; without the helper the server's own.
        const json::Value hs = json::Value::object().set("versions", static_cast<double>(running().control.file_history_versions))
                                   .set("days", static_cast<double>(running().control.file_history_days));
        const std::string hist = history::dir_of(provision::sites_root(running()));
        const bool started = spawn("the hourly trash expiry", [this, hs, hist] {
            logging_exceptions(error_log_, "the hourly trash expiry", "it runs again in an hour", [&] { expire_trash(hs, hist); });
            asio::post(workers_[0]->ctx, [this] { arm_trash_expiry(); });
        });
        if (!started) arm_trash_expiry();
    });
}

// The file history's expired versions, then the trash's expired entries (arm_trash_expiry's thread).
void Server::expire_trash(const json::Value& hs, const std::string& hist) {
            json::Value h;
            if (provisioner_.available()) {
                h = provisioner_.try_request(json::Value::object().set("op", "history_expire").set("history", hs));
            } else {
#ifndef _WIN32
                h = history::expire(hist, ::geteuid(), history::Settings{static_cast<int>(hs["versions"].num()), static_cast<int>(hs["days"].num())}, std::time(nullptr));
#endif
            }
            if (h["ok"].boolean() && !h["removed"].items().empty())
                error_log_.info("file history: " + std::to_string(h["removed"].items().size()) + " expired versions removed");
            if (!provisioner_.available()) return;
            const json::Value r = provisioner_.try_request(json::Value::object().set("op", "trash_expire"));
            if (r["ok"].boolean() && !r["removed"].items().empty()) {
                std::string names;
                for (const auto& n : r["removed"].items()) names += (names.empty() ? "" : ", ") + std::string(n.str());
                error_log_.info("trash: expired entries removed: " + names);
            } else if (!r["ok"].boolean() && !r["busy"].boolean()) {
                error_log_.warn("trash: expiry failed: " + std::string(r.get("error")));
            }
}

// access_log_keep_days (docs/configuration.md 8b): every hour (AGENSIO_LOG_EXPIRE_SECONDS for the
// tests), the rotated files of each such site's log that hold a line older than its days, deleted
// through the root helper (root's directory; the sites and days from the configuration on disk), else
// by this process where its account may; on a thread, since the files are read and inflated.
void Server::arm_log_expiry() {
    if (!log_expiry_timer_) log_expiry_timer_ = std::make_unique<asio::steady_timer>(workers_[0]->ctx);
    log_expiry_timer_->expires_after(log_expiry_interval_);
    log_expiry_timer_->async_wait([this](const asio::error_code& ec) {
        if (ec || stopping_) return;
        std::vector<log_retention::Keep> keeps = log_retention::keeps_of(running());
        if (keeps.empty()) {
            {
                std::lock_guard<std::mutex> lock(log_expiry_mutex_);
                log_expiry_failed_ = json::Value();
            }
            arm_log_expiry();
            return;
        }
        const bool started = spawn("the access_log_keep_days check", [this, keeps = std::move(keeps)] {
            logging_exceptions(error_log_, "the access_log_keep_days check", "it runs again at the next check", [&] { expire_logs(keeps); });
            asio::post(workers_[0]->ctx, [this] { arm_log_expiry(); });
        });
        if (!started) arm_log_expiry();
    });
}

// The rotated access logs past their site's days (arm_log_expiry's thread).
void Server::expire_logs(const std::vector<log_retention::Keep>& keeps) {
            const json::Value r = provisioner_.available() ? provisioner_.try_request(json::Value::object().set("op", "log_expire"))
                                                           : log_retention::expire(keeps, std::time(nullptr));
            if (r["ok"].boolean()) {
                std::string names;
                for (const auto& n : r["removed"].items()) names += (names.empty() ? "" : ", ") + std::string(n.str());
                if (!names.empty())
                    error_log_.info("access_log_keep_days: " + std::to_string(r["removed"].items().size()) + " rotated access log file(s) past their site's days removed: " + names);
                for (const auto& f : r["failed"].items()) error_log_.warn("access_log_keep_days: " + std::string(f.get("error")));
                std::lock_guard<std::mutex> lock(log_expiry_mutex_);
                log_expiry_failed_ = r["failed"];
            } else if (!r["busy"].boolean()) {  // busy: a task holds the helper, the next run tries again
                error_log_.warn("access_log_keep_days: the rotated access logs were not checked: " + std::string(r.get("error")));
                std::lock_guard<std::mutex> lock(log_expiry_mutex_);
                log_expiry_failed_ = json::Value::array().push(json::Value::object().set("site", "").set("log", "").set("error", std::string(r.get("error"))));
            }
}

void Server::helper_async(const json::Value& req, std::function<void(json::Value)> done) {
    off_workers("a provisioning helper read", true, [this, req] {
        return provisioner_.available()
                   ? provisioner_.read(req)  // the reader's, waiting for other reads only
                   : json::Value::object().set("ok", false).set("error", "the application service's state and journal are root's: this needs the provisioning helper (agensio started as root)");
    }, done, done);
}

int Server::env_file_state(std::string_view site, std::vector<std::string>& exposed) {
    json::Value r;
    if (provisioner_.available()) {
        r = provisioner_.try_request(json::Value::object().set("op", "env_check"));
    } else {
#ifndef _WIN32
        r = appenv::inspect(appenv::dir_of(cfg_.config_path), ::geteuid(), {std::string(site)});
#else
        return -1;
#endif
    }
    if (!r["ok"].boolean()) return -1;
    for (const auto& n : r["exposed"][site].items()) exposed.emplace_back(n.str());
    for (const auto& p : r["present"].items())
        if (p.str() == site) return 1;
    return 0;
}

void Server::stop() {
    if (stopping_.exchange(true)) return;
    // The helper goes with the process: closed here, its socket went away under a command's thread, and its
    // number to the next connection a worker accepted.
    acme_.stop();
    stop_h3();
#ifdef ASIO_HAS_LOCAL_SOCKETS
    if (control_acceptor_) {
        asio::error_code ignored;
        control_acceptor_->close(ignored);
        ::unlink(cfg_.control.socket.c_str());
    }
#endif
    // Posted, not called: what stop_h3 posted to a worker runs first, then its loop ends.
    for (auto& w : workers_)
        asio::post(w->ctx, [w = w.get()] {
            for (auto it = w->goodbyes.begin(); it != w->goodbyes.end();) (*it++)->goodbye();
            w->ctx.stop();
        });
}

// ---- reload ----

// From the listeners to the switch, shared by a reload and the certificate refresh (step T3):
// the generation's listeners built from its certificates, new addresses bound before anything
// switches (a port that cannot be bound changes nothing), every worker moved to it between
// requests, addresses that left closed. `logs`: a new configuration's log files and ACME sites,
// which a refresh of the running one does not touch.
bool Server::switch_to(const std::shared_ptr<Generation>& gen, std::string& error, std::size_t& bound, std::size_t& closed, bool logs) {
    try {
        build_listeners(*gen);
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
    if (logs) {  // opened by isolate_logs in prepare_reload; here the sinks and the hand-over
        assign_log_sinks(gen->cfg);
        own_logs(gen->cfg);
    }

    // New addresses are bound before anything switches, so a port that cannot be bound
    // refuses the whole reload and nothing changed.
    std::vector<std::size_t> opened;
    try {
        for (const auto& l : gen->listeners) {
            bool listening = false;
            for (const auto& a : acceptors_) listening = listening || (a->open.load(std::memory_order_relaxed) && a->address == l.address);
            if (listening) continue;
            // Without SO_REUSEPORT a [::] socket opened alone takes IPv4 too and cannot be made
            // IPv6-only while it runs: the IPv4 listener on its port waits for a restart.
            if (!reuse_port_ && l.endpoint.address().is_v4())
                for (const auto& a : acceptors_) {
                    if (!a->open.load(std::memory_order_relaxed) || a->v6only) continue;
                    const auto ep = parse_endpoint(a->address);
                    if (ep.port() == l.port && ep.address().is_v6() && ep.address().to_v6().is_unspecified())
                        throw std::runtime_error("cannot add " + l.address + " by a reload: [::]:" + std::to_string(l.port) +
                                                 ", opened with no IPv4 listener on its port, takes IPv4 clients too; restart agensio to give them to " + l.address);
                }
            if (reuse_port_)
                for (auto& w : workers_) opened.push_back(open_acceptor(l, *w, true));
            else
                opened.push_back(open_acceptor(l, *workers_[0], false));
        }
    } catch (const std::exception& e) {
        for (std::size_t i : opened) {  // never accepted: nothing runs on them yet
            asio::error_code ignored;
            acceptors_[i]->socket.close(ignored);
            acceptors_[i]->open.store(false, std::memory_order_relaxed);
            acceptors_[i]->closed.store(true, std::memory_order_release);
        }
        error = e.what();
        return false;
    }
    // A [::] socket opened IPv6-only stays so: with the IPv4 listener of its port gone, IPv4
    // clients of that port are refused until a restart opens it for both families again.
    for (const auto& l : gen->listeners) {
        if (l.ipv4_on_port) continue;
        for (const auto& a : acceptors_)
            if (a->open.load(std::memory_order_relaxed) && a->v6only && a->address == l.address) {
                const std::string port = std::to_string(l.port);
                error_log_.warn("[::]:" + port + " stays IPv6-only until a restart: it was opened next to an IPv4 listener on port " + port +
                                ", which the configuration no longer has, so IPv4 clients of that port are refused until agensio restarts");
                break;
            }
    }
    // The h3 sockets a listener gains, bound before the switch like the TCP ones; one that cannot be
    // bound keeps that listener's h3 off in this generation instead of refusing or ending anything.
    open_gained_h3(*gen);
    // Switch: every worker takes the generation on its own loop; connections pick it up at
    // their next request, exchanges in flight keep the old one alive until they finish.
    const auto previous = gen_;
    gen_ = gen;
    if (cfg_.control.enabled && gen->cfg.control.enabled &&
        (gen->cfg.control.admins != previous->cfg.control.admins || gen->cfg.control.operators != previous->cfg.control.operators ||
         gen->cfg.control.viewers != previous->cfg.control.viewers))
        apply_control_groups(gen->cfg);
    max_connections_.store(connection_ceiling(gen->cfg, fd_limit_, static_cast<unsigned>(workers_.size())), std::memory_order_relaxed);
    // The file cache's dead scopes (the locations the generation that ends had and no live location
    // carries on, carry_cache_scopes): swept by the last worker to switch, so nothing inserts under a
    // dead id after the sweep, and then every worker drops the stale pointers its own index holds,
    // which is where the bytes were still held. A request that began on the old generation and
    // finishes after the sweep can leave one entry behind, which the LRU evicts: the sweep is
    // bookkeeping, correctness is the id's. Until 2026-11-02 a reload left every entry behind.
    auto live = std::make_shared<const std::vector<std::uint64_t>>(cache_scopes(gen->cfg));
    auto pending = std::make_shared<std::atomic<std::size_t>>(workers_.size());
    for (auto& w : workers_)
        asio::post(w->ctx, [this, w = w.get(), gen, live, pending] {
            w->gen = gen;
            apply_server_header(w->state, gen->cfg.server_header);  // the one key of every answer's head (alpha.110)
            w->state.logs.set_format(gen->cfg.log.format);          // [log] format applies on reload (2026-11-02)
            prepare_matching(w->state, gen->cfg);                   // the matcher's memory for the new rules, on this worker's loop
            if (pending->fetch_sub(1, std::memory_order_acq_rel) != 1) return;
            const std::size_t dropped = cache_.retain_scopes(*live);
            for (auto& x : workers_) asio::post(x->ctx, [x = x.get()] { x->state.local.drop_stale(); });
            if (dropped) error_log_.info("cache: " + std::to_string(dropped) + " entr" + (dropped == 1 ? "y" : "ies") + " of locations the reload replaced dropped");
        });
    reload_h3(gen->cfg);
    sync_h3(gen);
    for (std::size_t i : opened) {
        Acceptor* acc = acceptors_[i].get();  // the acceptor, not its place: the table is this thread's alone
        asio::post(acc->owner->ctx, [this, acc] { start_accept(*acc); });
    }
    // Addresses that left the configuration stop accepting; their open connections finish
    // their current request and are told to close (Connection: close) on the next one.
    std::size_t removed = 0;
    for (auto& a : acceptors_) {
        if (!a->open.load(std::memory_order_relaxed) || gen->find(a->address)) continue;
        a->open.store(false, std::memory_order_relaxed);
        ++removed;
        // Closed on its owner's loop, where its handlers run. The close and the cancel put what was
        // pending on the acceptor (its accept, its back-off wait) on that loop's queue as cancelled;
        // `closed` is set by a handler posted behind them, so when open_acceptor may take the slot,
        // and destroy this object, nothing on that loop refers to it any more. (Until
        // 0.1.0-alpha.152 `closed` was set at once, with the cancelled accept still queued, and the
        // back-off's handler found its acceptor by index, the slot's next one after a reuse.)
        Acceptor* acc = a.get();
        asio::post(acc->owner->ctx, [acc] {
            asio::error_code ignored;
            acc->socket.close(ignored);
            acc->backoff.cancel();
            asio::post(acc->owner->ctx, [acc] { acc->closed.store(true, std::memory_order_release); });
        });
    }
#ifdef AGENSIO_HAS_TLS
    if (logs) acme_.update(gen->cfg.acme, acme::sites_of(gen->cfg));  // a new configuration's sites
#endif
    bound = opened.size();
    closed = removed;
    return true;
}

// The notes at level info (the alpha.61 report, finding 2).
void Server::log_notices(const std::vector<AccessNotice>& notices) {
    for (const auto& n : notices) n.severity == "warning" ? error_log_.warn(notice_line(n)) : error_log_.info(notice_line(n));
}

// The certificate refresh (the certificate work, step T3): the running configuration's
// certificates loaded again from their files, no configuration file read, so a broken main or
// site file never keeps a renewed certificate waiting. `only`: those pairs, else every one. A
// pair that loads and differs is switched in; one that does not load keeps the certificate
// served, its error kept for health; nothing changed, nothing switches. `report`: one line per
// pair looked at. False when a pair could not be loaded or the switch was refused.
bool Server::refresh_certificates(std::string& error, const std::vector<std::string>& only, std::vector<std::string>& report, RefreshTally* tally, bool told) {
#ifdef AGENSIO_HAS_TLS
    RefreshTally count;
    auto gen = std::make_shared<Generation>();
    gen->cfg = gen_->cfg;
    bool failed = false;
    CertificateSet renewed;
    std::vector<std::string> loaded;
    auto site_of = [&](const std::string& pair) -> const SiteConfig* {
        for (const auto& s : gen->cfg.sites)
            if (s.tls && pair_of(*s.tls) == pair) return &s;
        return nullptr;
    };
    auto until = [](const std::shared_ptr<asio::ssl::context>& ctx) {
        acme::CertInfo info;
        std::string e;
        if (!acme::certificate_info_of(SSL_CTX_get0_certificate(ctx->native_handle()), info, e)) return std::string("?");
        const std::time_t t = std::chrono::system_clock::to_time_t(info.not_after);
        std::tm tm{};
        gmtime_r(&t, &tm);
        char buf[16] = {};
        std::strftime(buf, sizeof buf, "%Y-%m-%d", &tm);
        return std::string(buf);
    };
    for (const auto& [pair, ctx] : gen_->certificates) {
        if (!only.empty() && std::find(only.begin(), only.end(), pair) == only.end()) {
            gen->certificates.emplace(pair, ctx);
            continue;
        }
        TlsConfig t;
        t.cert = pair.substr(0, pair.find('\n'));
        t.key = pair.substr(pair.find('\n') + 1);
        const SiteConfig* site = site_of(pair);
        const std::string name = site ? site->server_names.front() : "?";
        cert_stamps_[pair] = pair_stamp(t);
        std::string why;
        auto fresh = load_certificate_pair(t, why);
        if (!fresh) why += server_lacks(cfg_, t);
        if (told) cert_waiting_.erase(pair);
        const bool waits = !told && site && !site->tls->automatic && certificate_waits(t, fresh.get(), ctx.get());
        if (!fresh) {
            cert_load_errors_[pair] = why;
            gen->certificates.emplace(pair, ctx);
            report.push_back("site " + name + ": the certificate could not be loaded: " + why + "; the certificate loaded before keeps serving (valid until " +
                             until(ctx) + ")");
            failed = true;
            ++count.failed;
            continue;
        }
        cert_load_errors_.erase(pair);
        if (X509_cmp(SSL_CTX_get0_certificate(fresh->native_handle()), SSL_CTX_get0_certificate(ctx->native_handle())) == 0) {
            gen->certificates.emplace(pair, ctx);
            report.push_back("site " + name + ": unchanged, the certificate served is the file's (valid until " + until(ctx) + ")");
            ++count.unchanged;
            continue;
        }
        if (waits) {
            gen->certificates.emplace(pair, ctx);
            report.push_back("site " + name + ": the certificate " + cert_waiting_[pair].words);
            ++count.waiting;
            continue;
        }
        report.push_back("site " + name + ": loaded the certificate valid until " + until(fresh));
        acme::CertInfo info;
        if (std::string e; site && !site->tls->automatic && acme::certificate_info_of(SSL_CTX_get0_certificate(fresh->native_handle()), info, e) && info.not_before > std::chrono::system_clock::now())
            report.back() += "; it is not valid before " + control::utc_minute(std::chrono::system_clock::to_time_t(info.not_before));
        loaded.push_back(report.back());
        gen->certificates.emplace(pair, fresh);
        renewed.emplace(pair, std::move(fresh));
        ++count.loaded;
    }
    if (tally) *tally = count;
    for (const auto& line : report)
        if (line.find("could not be loaded") != std::string::npos) error_log_.warn("certificate refresh: " + line);
    if (!renewed.empty()) {
        std::size_t bound = 0, closed = 0;
        if (!switch_to(gen, error, bound, closed, false)) {
            error_log_.error("certificate refresh refused: " + error);
            if (tally) *tally = RefreshTally{0, count.unchanged, count.waiting, count.failed + count.loaded};  // none of them is served
            return false;
        }
        std::string all;
        for (const auto& l : loaded) all += (all.empty() ? "" : "; ") + l;
        error_log_.warn("certificates refreshed: " + all);
        log_notices(certificate_notices(gen->cfg, renewed));  // a renewal may leave a name out, or come before its day
    }
    settle_waiting_certificates();
    if (failed && error.empty()) error = "a certificate could not be loaded";
    return !failed;
#else
    (void)only;
    (void)report;
    (void)tally;
    (void)told;
    error = "built without TLS";
    return false;
#endif
}

#ifdef AGENSIO_HAS_TLS
bool Server::certificate_waits(const TlsConfig& t, asio::ssl::context* fresh, asio::ssl::context* served) {
    using std::chrono::system_clock;
    const std::string pair = pair_of(t);
    acme::CertInfo next, now;
    std::string error;
    CertificateDates w;
    if (served && acme::certificate_info_of(SSL_CTX_get0_certificate(served->native_handle()), now, error) &&
        (fresh ? acme::certificate_info_of(SSL_CTX_get0_certificate(fresh->native_handle()), next, error) : acme::certificate_info(t.cert, next, error)))
        w = certificate_waiting(system_clock::to_time_t(next.not_before), system_clock::to_time_t(now.not_before), system_clock::to_time_t(now.not_after), std::time(nullptr));
    if (!*w.code) {
        cert_waiting_.erase(pair);
        return false;
    }
    WaitingCertificate& at = cert_waiting_[pair];
    if (at.words != w.text) at = {system_clock::to_time_t(next.not_before), std::move(w.text), false};
    return true;
}
#endif

std::chrono::seconds Server::next_certificate_check() const {
    std::chrono::seconds in = cert_watch_interval_;
    for (const auto& [pair, w] : cert_waiting_) in = std::min(in, std::max(std::chrono::seconds(1), std::chrono::seconds(w.first - std::time(nullptr))));
    return in;
}

void Server::settle_waiting_certificates() {
#ifdef AGENSIO_HAS_TLS
    std::erase_if(cert_waiting_, [this](const auto& w) { return !gen_->certificates.contains(w.first); });
    std::vector<std::filesystem::path> kept;
    for (const auto& s : gen_->cfg.sites) {
        if (!s.tls || s.tls->automatic) continue;
        const auto at = cert_waiting_.find(pair_of(*s.tls));
        if (at == cert_waiting_.end()) continue;
        const std::string problem = keep_certificate(cfg_, *s.tls, *gen_->certificates.at(at->first));
        kept.push_back(kept_certificate_path(cfg_, *s.tls));
        if (std::exchange(at->second.said, true)) continue;
        error_log_.warn("site " + s.server_names.front() + ": the certificate " + at->second.words + (problem.empty() ? "" : "; a restart before then loads the new one: " + problem));
    }
    remove_kept_certificates(cfg_, kept);
    if (cert_watch_timer_ && std::chrono::steady_clock::now() + next_certificate_check() < cert_watch_timer_->expiry()) arm_certificate_watch();
#endif
}

// Every hour (AGENSIO_CERT_WATCH_SECONDS for the tests), on worker 0: one stat per certificate and
// key file; the pairs whose files changed since they were last loaded are refreshed, so a
// certificate another tool renews (certbot) is served within the hour, without a reload.
void Server::arm_certificate_watch() {
#ifdef AGENSIO_HAS_TLS
    if (!cert_watch_timer_) {
        cert_watch_timer_ = std::make_unique<asio::steady_timer>(workers_[0]->ctx);
        cert_watch_.armed = std::chrono::steady_clock::now();
    }
    cert_watch_timer_->expires_after(next_certificate_check());
    cert_watch_timer_->async_wait([this](const asio::error_code& ec) {
        if (ec || stopping_) return;
        std::vector<std::string> changed;
        for (const auto& [pair, ctx] : gen_->certificates) {
            TlsConfig t;
            t.cert = pair.substr(0, pair.find('\n'));
            t.key = pair.substr(pair.find('\n') + 1);
            const std::string now = pair_stamp(t);
            auto it = cert_stamps_.find(pair);
            if (it == cert_stamps_.end()) cert_stamps_[pair] = now;
            else if (it->second != now || (cert_waiting_.contains(pair) && !certificate_waits(t, nullptr, ctx.get()))) changed.push_back(pair);
        }
        RefreshTally tally;
        if (!changed.empty()) {
            std::string error;
            std::vector<std::string> report;
            refresh_certificates(error, changed, report, &tally);
        }
        cert_watch_.last = std::chrono::steady_clock::now();
        ++cert_watch_.runs;
        cert_watch_.loaded += tally.loaded;
        cert_watch_.failed += tally.failed;
        cert_watch_.last_changed = changed.size();
        cert_watch_.last_tally = tally;
        arm_certificate_watch();
    });
#endif
}

std::shared_ptr<Generation> Server::prepare_reload(std::string& error, std::string_view must_load, const std::map<std::string, std::string>& no_php, Config* loaded) {
    auto refuse = [&](const std::string& why) -> std::shared_ptr<Generation> {
        error = why;
        error_log_.error("reload refused: " + why);
        return nullptr;
    };
    Config fresh;
    try {
        fresh = loaded ? std::move(*loaded) : load_config(cfg_.config_path, &gen_->cfg);  // a file set aside keeps its running version
        set_aside_until_clean(fresh, &gen_->cfg, [&](const Config& c) -> std::optional<SiteConflict> {
            for (std::size_t i = 0; i < c.sites.size(); ++i)
                if (const auto it = no_php.find(c.sites[i].source); it != no_php.end() && !c.sites[i].carried) return SiteConflict{i, SiteConflict::npos, it->second};
            return first_site_conflict(c);  // the version that ran may have a name that another file took in the same edit
        });
        for (auto& h : fresh.held_back) h.php = no_php.count(h.file) != 0;
        // The hosting rules the same way (design section 26, C2): a site that breaks one is set
        // aside, kept in its running version only when that version passes them now.
        const auto hosting = isolate_hosting(fresh, system_facts(), &gen_->cfg);
        if (!hosting.empty()) {
            std::string all;
            for (const auto& e : hosting) all += (all.empty() ? "" : "; ") + e;
            return refuse(all);
        }
        // And the logs (docs/configuration.md 8c): a site whose log cannot be opened is set aside,
        // kept in its running version, whose log is open already.
        std::string logs;
        if (!isolate_logs(fresh, &gen_->cfg, logs)) return refuse(logs);
    } catch (const std::exception& e) {
        return refuse(e.what());
    }
    auto gen = std::make_shared<Generation>();
    gen->cfg = std::move(fresh);
    // The file cache (docs/configuration.md 12b): a location serving the same files the same way as
    // the running one takes its id, so its entries and their copies are found again after the switch.
    gen->cache_carry = carry_cache_scopes(gen->cfg, gen_->cfg);
    // The certificates the same way (C3): a site whose pair does not load is set aside, a carried
    // one keeps the material the running generation loaded (a key the server can no longer read).
    try {
        prepare_acme(gen->cfg);
        gen->kept_certificates = load_certificates(*gen, gen_.get());
    } catch (const std::exception& e) {
        return refuse(e.what());
    }
    if (!must_load.empty()) {
        const std::string want = std::filesystem::path(must_load).lexically_normal().string();
        for (const auto& h : gen->cfg.held_back)
            if (std::filesystem::path(h.file).lexically_normal().string() == want) return refuse(h.error);
    }
    return gen;
}

bool Server::commit_reload(const std::shared_ptr<Generation>& gen, std::string& error) {
    // Restart-only settings stay what they were; say which, when the file changed them
    // (control::restart_needed, the same list validate and health report).
    if (const auto kept = control::restart_needed(gen->cfg, cfg_); !kept.empty()) {
        std::string keys;
        for (const auto& k : kept) keys += (keys.empty() ? "" : ", ") + k;
        error_log_.warn("reload: " + keys + " changed on disk and take effect at a restart (systemctl restart agensio); the running values are kept");
    }
    std::size_t bound = 0, closed = 0;
    std::string err;
    start_scripts(gen->cfg, false);
    const bool switched = switch_to(gen, err, bound, closed, true);
    start_scripts(gen_->cfg, true);
    if (!switched) {
        error = err;
        error_log_.error("reload refused: " + err);
        return false;
    }
    if (const std::string w = scripts_waiting(gen->cfg); !w.empty()) error_log_.warn("reload: " + w);
    record_served();
    for (const auto& h : gen->cfg.held_back)
        error_log_.error((h.site.empty() ? h.file : "site " + h.site + " of " + h.file) + " set aside: " + h.error +
                         (h.site.empty() ? (h.carried ? " (the version loaded before keeps serving its sites)" : " (its sites are not served)")
                                         : (h.carried ? " (the version loaded before keeps serving it)" : " (it is not served; the file's other sites are)")));
    for (const auto& k : gen->kept_certificates) error_log_.warn(k);
#ifdef AGENSIO_HAS_TLS
    cert_stamps_ = std::move(gen->cert_stamps);
#endif
    settle_waiting_certificates();
    for (const auto& w : h3_waiting_)
        error_log_.warn("h3 on udp " + w.address + " is not served after this reload: " + control::h3_bind_words(w) + ". Fix: " + w.fix);
    error_log_.warn("reloaded " + cfg_.config_path.string() + ": " + std::to_string(gen->cfg.sites.size()) +
                    " site(s), " + std::to_string(gen->listeners.size()) + " listener(s), " +
                    std::to_string(bound) + " bound, " + std::to_string(closed) + " closed");
    if (const std::string c = gen->cache_carry.words(); !c.empty()) error_log_.info(c);
    for (const auto& o : gen->cfg.orphan_additions)
        error_log_.warn(o.file + " holds root additions for site " + o.site + ", which is not in the configuration (disabled or deleted): ignored");
    log_notices(main_file_notices(gen->cfg, system_facts()));
    log_notices(access_notices(gen->cfg));
#ifdef AGENSIO_HAS_TLS
    log_notices(certificate_notices(gen->cfg, gen->certificates));
#endif
    return true;
}

json::Value Server::tighten_credentials(const Config& cfg) {
    json::Value results = json::Value::array();
    if (!provisioner_.available()) return results;
    std::vector<std::string> sites;
    for (const auto& x : cfg.exposed_credentials)
        if (!x.site.empty() && std::find(sites.begin(), sites.end(), x.site) == sites.end()) sites.push_back(x.site);
    for (const auto& name : sites) results.push(provisioner_.request(json::Value::object().set("op", "credentials_tighten").set("site", name)));
    return results;
}

void Server::log_tightened(const Config& cfg, const json::Value& results, std::string_view when) {
    const std::string tag = "credentials (" + std::string(when) + ")";
    for (const auto& r : results.items()) {
        if (!r["ok"].boolean()) {
            error_log_.error(tag + ": " + std::string(r.get("site")) + ": " + std::string(r.get("error")) + "; health names what is left");
            continue;
        }
        for (const auto& p : r["secured"].items()) {
            std::string from;
            for (const auto& x : cfg.exposed_credentials)
                if (x.path == p.str()) {
                    char m[8];
                    std::snprintf(m, sizeof m, "%04o", x.mode);
                    from = std::string(" from ") + m;
                }
            const std::string line = "tightened " + std::string(p.str()) + from + " as " + std::string(r.get("account")) + " (site " +
                                     std::string(r.get("site")) + "): it was readable by the server's group or by other users";
            error_log_.warn(tag + ": " + line);
            control_handler_.audit(static_cast<long>(::geteuid()), static_cast<long>(::getegid()), Role::admin, tag, line);
        }
        for (const auto& e : r["exposed"].items())
            error_log_.error(tag + ": could not make " + std::string(e.str()) + " private; the site keeps serving, health names the fix");
    }
}

// The site files a configuration set aside, for the root helper, which reads the files itself.
static json::Value files_aside(const Config& cfg) {
    json::Value out = json::Value::array();
    for (const auto& h : cfg.held_back) out.push(h.file);
    return out;
}

void Server::pools_after(bool had_pools, std::function<void(json::Value)> done) {
    if (!provisioner_.available() || (!had_pools && !code_runs_as_accounts(gen_->cfg))) {
        if (done) done(json::Value());
        return;
    }
    // A phase that throws or that no thread takes is a phase that failed, as the helper's own failures
    // are: logged and handed on, the reload done before it standing.
    auto finish = [this, done](const json::Value& r) {
        const std::string out(r.get("output"));
        if (!r["ok"].boolean()) error_log_.error("php-fpm pools: " + std::string(r.get("error")));
        else if (!out.empty() && out.find("pools up to date") == std::string::npos) error_log_.info("php-fpm pools: " + out);
        if (const std::string cgi(r.get("cgi")); !cgi.empty()) error_log_.info(cgi);
        if (done) done(r);
    };
    json::Value running = json::Value::array();
    for (const auto& s : gen_->cfg.sites) {
        if (s.pool.generated) running.push(s.pool.version + "/" + s.pool.name);
        if (s.cgi_locations) running.push(cgi::socket_name(s));
    }
    const json::Value ask = json::Value::object().set("op", "pools_apply").set("phase", "full").set("without", files_aside(gen_->cfg)).set("running", std::move(running));
    const bool started = spawn("the php-fpm pools' full phase", [this, finish, ask] {
        json::Value r;
        if (!logging_exceptions(error_log_, "the php-fpm pools' full phase", "the reload stands, the pools as they were left",
                                [&] { r = provisioner_.request(ask); }))
            r = json::Value::object().set("ok", false).set("error", "internal error in the full phase, logged; health names the pools left behind");
        asio::post(workers_[0]->ctx, [finish, r] { finish(r); });
    });
    if (!started) finish(json::Value::object().set("ok", false).set("error", "no thread could be started for the full phase; the next reload applies it"));
}

void Server::reload_async(std::string must_load, ReloadOptions opts, std::function<void(ReloadOutcome)> done) {
    ReloadOutcome first;
    if (reloading_) {
        first.error = "another reload is switching PHP pools; try again in a moment";
        done(first);
        return;
    }
    const bool had_pools = code_runs_as_accounts(gen_->cfg);
    std::shared_ptr<Generation> gen = prepare_reload(first.error, must_load);
    if (!gen) {
        done(first);
        return;
    }
    const bool tighten = provisioner_.available() && !gen->cfg.exposed_credentials.empty();
    if (!provisioner_.available() || (!had_pools && !code_runs_as_accounts(gen->cfg) && !tighten)) {
        first.ok = commit_reload(gen, first.error);
        if (const std::string w = scripts_waiting(gen_->cfg); first.ok && !w.empty()) first.warnings.push_back(w);
        done(first);
        return;
    }
    reloading_ = true;
    const std::vector<PoolSwitch> switches = pool_switches(gen_->cfg, gen->cfg);
    std::set<std::string> concerned = changed_pools(gen_->cfg, gen->cfg);  // whose PHP this reload adds, moves or changes: only theirs can stop it
    const bool others = cgi::adds_account(gen_->cfg, gen->cfg) || !concerned.empty();
    for (const auto& s : switches) concerned.insert(s.source);
    const std::shared_ptr<const Generation> base = gen_;
    // A switch that throws (logged) answers 500 and one no thread takes 503, the running configuration
    // standing either way; the pools then go as the configuration on disk says, which the caller has put
    // back (the memory-safety review of 2026-11-19, M19).
    const bool started = spawn("the reload's PHP switch", [this, gen, base, switches, concerned, others, opts, tighten, must_load = std::move(must_load), done]() mutable {
        const bool ran = logging_exceptions(error_log_, "the reload's PHP switch", "answered 500, the running configuration stands", [&] {
            // A credential an update left readable (2026-10-22): made private before the switch, whatever
            // the reload's outcome, since the file is on disk either way.
            const json::Value tightened = tighten ? tighten_credentials(gen->cfg) : json::Value::array();
            // The preflight (docs/design-php-versions.md 6.1), off the workers: it reads each version's
            // php-fpm.conf and asks systemd for its service's state. Then the new pools up.
            json::Value refusal, up;
            std::vector<std::string> warnings;
            // A site whose PHP cannot come up is set aside like one whose file does not load (docs/configuration.md 12c), and
            // the others go on; only the site this reload is for, and one of the main file, refuse it.
            std::map<std::string, std::string> aside;
            const std::string must = std::filesystem::path(must_load).lexically_normal().string(), main_file = gen->cfg.config_path.string();
            const auto refuses = [&](const std::string& file) { return file == main_file || std::filesystem::path(file).lexically_normal().string() == must; };
            if (!switches.empty()) {
                const auto runtimes = php::discover(gen->cfg, php::system_fs());
                const php::Exec exec = php::system_exec();
                const std::string systemctl = php::systemctl();
                PreflightFacts facts;
                facts.unit_state = [&](const php::Runtime& r) { return php::unit_state(r, exec, systemctl); };
                facts.hard_reload = [](const php::Runtime& r) { return control::php_fpm_hard_reload(r); };
                facts.running = [](const php::Runtime& r) { return php::master_running(r); };
                // What the application needs (design 7): each version's php-fpm asked once, the site's files read.
                std::map<std::string, php::Loaded> loaded;
                facts.loaded = [&](const php::Runtime& r) {
                    auto it = loaded.find(r.version);
                    if (it == loaded.end()) it = loaded.emplace(r.version, php::loaded(r, exec)).first;
                    return it->second;
                };
                facts.declared = [](const PoolSwitch& w) { return php::declared_on_disk(w.dirs); };
                json::Value problems = json::Value::array(), lines = json::Value::array();
                bool blocking = false, cuts = false, needs = false;
                for (const auto& p : switch_preflight(switches, runtimes, facts)) {
                    // Said, not refused: a warning, and what the caller agreed to go past.
                    if (p.warning || (p.cut_requests && opts.cut_requests) || (p.requirements && opts.ignore_requirements)) {
                        warnings.push_back(p.message);
                        continue;
                    }
                    if (!refuses(p.source)) {
                        aside.emplace(p.source, p.message + (p.run_as_root.empty() ? "" : "; as root: " + p.run_as_root));
                        continue;
                    }
                    blocking = true;
                    cuts = cuts || p.cut_requests;
                    needs = needs || p.requirements;
                    problems.push(json::Value::object().set("site", p.site).set("message", p.message).set("cut_requests", p.cut_requests)
                                      .set("requirements", p.requirements).set("run_as_root", p.run_as_root.empty() ? json::Value() : json::Value(p.run_as_root)));
                    if (!p.run_as_root.empty()) lines.push(p.run_as_root);
                }
                if (blocking)
                    refusal = json::Value::object().set("problems", std::move(problems)).set("run_as_root", std::move(lines)).set("cut_requests", cuts)
                                  .set("ignore_requirements", needs);
            }
            std::string failed;  // why the whole reload is
            if (refusal.is_null() && (!switches.empty() || others)) {
                json::Value without = files_aside(gen->cfg);
                for (const auto& [file, why] : aside) without.push(file);
                up = provisioner_.request(json::Value::object().set("op", "pools_apply").set("phase", "up").set("without", std::move(without)));
                if (!up["ok"].boolean() && (up["other"].boolean() || up["refused"].items().empty()))
                    failed = up.get("error").empty() ? "the helper gave no reason" : std::string(up.get("error"));
                for (const auto& r : up["refused"].items()) {
                    const std::string file(r.get("file")), why(r.get("error"));
                    if (!concerned.contains(file)) warnings.push_back(file + ": " + why);  // broken before this reload, and as it was
                    else if (refuses(file)) failed = why;
                    else aside.emplace(file, why);
                }
            }
            asio::post(workers_[0]->ctx, [this, gen, base, refusal, up, failed, aside, warnings, tightened, must_load, done]() mutable {
                log_tightened(gen->cfg, tightened, "reload");
                ReloadOutcome out;
                out.warnings = warnings;
                for (const auto& w : warnings) error_log_.warn("php switch: " + w);
                if (!refusal.is_null()) {
                    std::string why;
                    for (const auto& p : refusal["problems"].items()) why += (why.empty() ? "" : "; ") + std::string(p.get("message"));
                    out.error = why;
                    out.refusal = refusal;
                    error_log_.error("reload refused: " + why);
                    end_reload(done, std::move(out));
                    return;
                }
                json::Value pools = json::Value::object();
                if (!up.is_null()) pools.set("up", up);
                if (!failed.empty()) {  // the helper put the files back
                    out.error = "what the new sites' code runs in did not come up: " + failed;
                    out.pools = pools;
                    error_log_.error("reload refused: " + out.error);
                    end_reload(done, std::move(out));
                    pools_after(true, nullptr);  // whatever the up phase left, as the configuration on disk says
                    return;
                }
                std::shared_ptr<Generation> g = gen;
                if (gen_ != base || !aside.empty()) g = prepare_reload(out.error, must_load, aside, &gen->cfg);  // or a certificate refresh switched meanwhile
                if (!g || !commit_reload(g, out.error)) {
                    out.pools = pools;
                    end_reload(done, std::move(out));  // the caller puts its file back first
                    pools_after(true, nullptr);  // then the new pools go again
                    return;
                }
                for (const auto& [file, why] : aside) out.warnings.push_back(file + " is set aside: " + why);
                pools_after(true, [this, out, pools, done](json::Value full) mutable {
                    if (!full.is_null()) pools.set("full", full);
                    out.ok = true;
                    out.pools = pools;
                    end_reload(done, std::move(out));
                });
            });
        });
        if (!ran)
            asio::post(workers_[0]->ctx, [this, done]() mutable {
                ControlHandler::AnswerAs as(control_handler_, 500);
                ReloadOutcome out;
                out.error = "internal error in the reload's PHP switch, logged; the running configuration stands, and the PHP pools go as the configuration on disk says";
                end_reload(done, std::move(out));
                pools_after(true, nullptr);
            });
    });
    if (!started) {
        ControlHandler::AnswerAs as(control_handler_, 503);
        ReloadOutcome out;
        out.error = "no thread could be started for the reload's PHP switch; the running configuration stands: ask again in a moment";
        end_reload(done, std::move(out));
    }
}

void Server::end_reload(std::function<void(ReloadOutcome)>& done, ReloadOutcome o) {
    reloading_ = false;
    done(std::move(o));
    if (reload_again_) {  // a SIGHUP came while this one switched
        reload_again_ = false;
        reload_async({}, {true, true}, [](ReloadOutcome) {});
    }
}

bool Server::renew_certificate(std::string_view site, std::string& error, std::string& message) {
#ifdef AGENSIO_HAS_TLS
    const SiteConfig* s = control::find_site(gen_->cfg, site);
    if (!s) {
        error = "no such site";
        return false;
    }
    if (!s->tls) {
        error = "the site has no certificate (no tls)";
        return false;
    }
    // A site with its own files (step T3): they are loaded now, as the hourly watch would.
    if (!s->tls->automatic) {
        std::vector<std::string> report;
        const bool ok = refresh_certificates(error, {pair_of(*s->tls)}, report, nullptr, true);
        std::string all;
        for (const auto& l : report) all += (all.empty() ? "" : "; ") + l;
        if (!ok) error = all.empty() ? error : all;
        message = all;
        return ok;
    }
    if (!acme_.renew_now(s->tls->cert)) {
        error = "certificate not managed";
        return false;
    }
    message = "order started; watch `site " + std::string(site) + "` and the error log";
    return true;
#else
    (void)site;
    (void)message;
    error = "built without TLS";
    return false;
#endif
}

void Server::write_pid_file() {
    if (cfg_.pid_file.empty()) return;
    const std::filesystem::path path = cfg_.pid_file;
    const std::string text = std::to_string(::getpid()) + "\n";
    std::string why;
#ifdef _WIN32
    std::ofstream f(path, std::ios::trunc);
    const bool written = static_cast<bool>(f << text << std::flush);
#else
    const rootpath::Fd dir = rootpath::open_dir(path.parent_path(), false, why);
    const rootpath::Fd file = dir ? rootpath::open_file(dir, path.filename().string(), O_WRONLY | O_CREAT | O_TRUNC, why) : rootpath::Fd();
    const bool written = file && ::write(file.get(), text.data(), text.size()) == static_cast<ssize_t>(text.size());
#endif
    if (!written)  // a development run as a user cannot write /run: `agensio reload` will say so
        error_log_.warn("cannot write pid file " + cfg_.pid_file + (why.empty() ? "" : ": " + why) + " (set server.pid_file to a writable path for `agensio reload`)");
}

void Server::remove_pid_file() noexcept {
    if (cfg_.pid_file.empty()) return;
    std::error_code ec;
    std::filesystem::remove(cfg_.pid_file, ec);
}

}  // namespace agensio
