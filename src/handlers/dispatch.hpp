// Request dispatch: the prologue every request goes through (validation, routing to a
// site and a location, the method policy) and the static hop. The connection drives the
// loop because a location's handler may finish asynchronously (FastCGI) while try_files
// fallbacks re-enter the router: static -> fallback -> static or fastcgi.
#pragma once

#include <functional>

#include "config.hpp"
#include "core/router.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "handlers/cgi.hpp"
#include "handlers/fastcgi.hpp"
#include "handlers/httparena.hpp"
#include "handlers/proxy.hpp"
#include "handlers/static.hpp"
#include "services/log.hpp"
#include "control/handler.hpp"
#include "services/acme.hpp"

namespace agensio {

// A client's text (a user name, a method, a path) as an error-log line writes it: quotes, backslashes and
// bytes outside printable ASCII as \xHH, at most 128 bytes, so it cannot forge another field.
std::string log_text(std::string_view v);
// The note an error-log line about `path` ends with when the client asked for another address, the
// normalised path of its request: " (a rewrite rule's answer for X)" behind a rewrite rule, " (the answer
// for X)" behind a try_files fallback or a directory's index routed as a request for it; "" when `path` is
// what was asked for. X at most 200 bytes, through log_text when `escaped`. Cold (dispatch_notes.cpp).
std::string asked_note(const Stream& s, const WorkerState& ws, std::string_view path, bool escaped);
// Whom an error-log line about a request names: its visitor, or "-" for a path that `site` keeps out of its
// logs (access_log_exclude_paths). Cold, as the next one.
std::string client_text(const Stream& s, const SiteConfig* site, WorkerState& ws);
// The line of a request answered 400 before a site took it: whose it was, why, and `line`, its request line
// made safe to log.
std::string refused_text(const Stream& s, const SiteConfig* site, WorkerState& ws, std::string_view why, std::string_view line);

class Dispatcher {
public:
    Dispatcher(StaticHandler& static_handler, FcgiHandler& fcgi, ProxyHandler& proxy, CgiHandler& cgi,
               ControlHandler& control, HttparenaHandler& httparena)
        : static_(static_handler), fcgi_(fcgi), proxy_(proxy), cgi_(cgi), control_(control), httparena_(httparena) {}
    CgiHandler& cgi() noexcept { return cgi_; }
    HttparenaHandler& httparena() noexcept { return httparena_; }
    ControlHandler& control() noexcept { return control_; }
    // HTTP-01: /.well-known/acme-challenge/<token> is answered from here before routing.
    void set_acme(AcmeChallenges* challenges) noexcept { acme_ = challenges; }
    void set_error_log(ErrorLog* log) noexcept {
        log_ = log;
        static_.set_error_log(log);
    }
    ErrorLog* error_log() const noexcept { return log_; }

    StaticHandler& static_handler() noexcept { return static_; }
    FcgiHandler& fcgi() noexcept { return fcgi_; }
    ProxyHandler& proxy() noexcept { return proxy_; }

    // Validates the request, resolves site (ws.site) and location, applies the location's
    // method policy and answers OPTIONS for static locations. Returns nullptr when
    // s.response is already the answer, else the location to serve (ws.path normalised).
    const LocationConfig* route(Stream& s, const Router& router, WorkerState& ws);

    // One static hop. Returns nullptr when s.response is ready, or the location a
    // try_files fallback routed to (ws.path is the new target). `hops` bounds the chain.
    const LocationConfig* serve_static(Stream& s, const LocationConfig& loc, WorkerState& ws, int& hops);

    // A when = "no_file" rule's result (ws.rule_hop, set by a lookup: the static handler's, or a
    // script's that found no script): judged as a request for it and routed to its own location, which
    // is returned as route() returns one. nullptr when s.response is the answer. A hop of the chain.
    const LocationConfig* rule_hop(Stream& s, WorkerState& ws, int& hops);

    // Once a second from the worker's flush timer: the counts of access lines held back in a
    // second that is over (refusals, report-mode clients past the per-second cap) are written.
    void access_log_tick(WorkerState& ws, std::time_t now);
    // [[site.auth]]: route() returns a location of kind `auth` when a password must be verified;
    // the connection hands the job to the pool with its continuation, which runs on the worker
    // (`ctx`) with the result; the connection records it on the stream and routes again.
    void set_verifier(auth::Verifier* v) noexcept { verifier_ = v; }
    void start_auth(WorkerState& ws, asio::io_context& ctx, std::function<void(AuthState::Result)> done);

private:
    // Applies loc's method policy. False when a 405 was produced. A method the static
    // handler cannot serve is let through when the location's try_files has a fallback,
    // so a POST to a Laravel route reaches /index.php as nginx would route it; the static
    // handler then answers 405 only if the request resolves to an actual file.
    bool check_method(Stream& s, const LocationConfig& loc, WorkerState& ws);
    // 400 for a request that parsed and that no site can take, the reason in the error log.
    void bad_request(Stream& s, const SiteConfig* site, WorkerState& ws, std::string_view why);
    void redirect_https(Stream& s, const SiteConfig& site, WorkerState& ws);
    void note_scheme_missing(const Stream& s, const SiteConfig& site, WorkerState& ws);
    bool redirect_host(Stream& s, const SiteConfig& site, WorkerState& ws);
    const RedirectRule* path_rule(const SiteConfig& site, Stream& s, WorkerState& ws, bool check_refuse);
    void answer_rule(Stream& s, const RedirectRule& r, std::string_view path, std::string_view origin);
    void misdirected(Stream& s);
    // [[site.access]] (core/access.hpp): every reading of `path` judged by its deciding rule.
    // False when s.response is the 403; a rule in report mode is logged and lets it through.
    bool admit(Stream& s, const SiteConfig& site, std::string_view path, WorkerState& ws);
    void refuse_access(Stream& s, std::string_view address);
    enum class AuthOutcome { allowed, answered, pending };
    AuthOutcome check_auth(Stream& s, const SiteConfig& site, const AuthRule& rule, WorkerState& ws);
    void auth_challenge(Stream& s, const AuthRule& rule);
    void auth_plain_http(Stream& s);
    void auth_failed_line(std::string_view client, std::string_view site, std::string_view realm, std::string_view user, std::string_view reason,
                          std::string_view method, std::string_view path, std::string_view asked);
    // refuse, the address rules and the password rules on a path the request was led to (ws.path).
    AuthOutcome judge(Stream& s, const SiteConfig& site, WorkerState& ws, bool preflight);
    // An address with an escaped separator or a "..;" in it, at the location it leads to (dispatch_notes.cpp: hardly a
    // request comes here).
    AuthOutcome unusual_address(Stream& s, const SiteConfig& site, const LocationConfig& loc, WorkerState& ws);
    // [[site.rewrite]], when = "always": the rules asked once; a result is swapped in and judged.
    AuthOutcome rewrite(Stream& s, const SiteConfig& site, WorkerState& ws);
    // The location chosen for ws.path, entered: what route() and a rule's hop check before its
    // handler runs. nullptr when s.response is the answer. Inlined: it is route()'s tail on every
    // request, and as a call of its own it cost the one-stream HTTP/2 row 7 % of its user cycles
    // (instruction-cache misses; +13 instructions). Defined in dispatch.cpp, its only caller.
    [[gnu::always_inline]] inline const LocationConfig* enter(Stream& s, const SiteConfig& site, const LocationConfig& loc, WorkerState& ws);

    StaticHandler& static_;
    FcgiHandler& fcgi_;
    ProxyHandler& proxy_;
    CgiHandler& cgi_;
    ControlHandler& control_;
    HttparenaHandler& httparena_;
    AcmeChallenges* acme_ = nullptr;
    ErrorLog* log_ = nullptr;
    auth::Verifier* verifier_ = nullptr;
};

}  // namespace agensio
