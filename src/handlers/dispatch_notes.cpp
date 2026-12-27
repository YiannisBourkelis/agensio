// What an error-log line about a request adds when the request asked for another address than the
// path the line names, whom such a line names, and the 400s of the routing, in a file of their own: run
// only beside a refusal or a failed password, they
// stay out of dispatch.cpp, whose routing code is on every request's path and moves with what is
// compiled beside it (2026-12-18: route()'s tail as a call of its own, the same instructions, the h2
// rows 10 to 14 % more cycles).
#include "core/access.hpp"
#include "core/forwarded.hpp"
#include "core/log_exclude.hpp"
#include "handlers/dispatch.hpp"
#include "path.hpp"

namespace agensio {

std::string asked_note(const Stream& s, const WorkerState& ws, std::string_view path, bool escaped) {
    std::string asked;
    if (ws.rewritten) asked = ws.asked_path;
    else if (!normalize_target(s.request.target, asked) || asked == path) return {};
    const std::string_view shown = std::string_view(asked).substr(0, 200);
    std::string note(ws.rewritten ? " (a rewrite rule's answer for " : " (the answer for ");
    if (escaped) note.append(log_text(shown));
    else note.append(shown);
    note.push_back(')');
    return note;
}

// The peer as the connection knows it: HTTP/1 fills remote_address on need, and on a server without
// trusted_proxies nothing may have asked yet.
std::string client_text(const Stream& s, const SiteConfig* site, WorkerState& ws) {
    if (log_exclude::excluded(site, s.request.target, ws.log_path)) return "-";
    const std::string peer = !s.conn.remote_address.empty() ? std::string(s.conn.remote_address)
                             : s.conn.peer                  ? s.conn.peer->peer_ip().to_string()
                                                            : std::string("-");
    return std::string(visitor(s.conn, peer));
}

std::string refused_text(const Stream& s, const SiteConfig* site, WorkerState& ws, std::string_view why, std::string_view line) {
    std::string t("a request from ");
    t.append(client_text(s, site, ws)).append(" refused with 400, ").append(why).append(": ").append(line);
    return t;
}

void Dispatcher::bad_request(Stream& s, const SiteConfig* site, WorkerState& ws, std::string_view why) {
    if (log_ && log_->enabled(LogLevel::info)) {
        const Request& req = s.request;
        log_->info(refused_text(s, site, ws, why, log_text(req.method_name) + " " + log_text(req.target.substr(0, req.target.find('?')))));
    }
    static_.error(s, 400, false);
}

Dispatcher::AuthOutcome Dispatcher::unusual_address(Stream& s, const SiteConfig& site, const LocationConfig& loc, WorkerState& ws) {
    if (loc.kind != HandlerKind::proxy) {
        // A separator spelled as a percent escape (%2F, %5C) never names a file: 404 before any handler that resolves
        // paths on disk runs, Apache's AllowEncodedSlashes Off (2026-10-02 alpha.45 report: /x%2F..%2Fwp-login.php
        // reached the script). encoded_slashes = "allow" (Apache's NoDecode) is for a front controller that reads
        // REQUEST_URI. A "..;" is a name like any other here.
        if (!ws.encoded_separator || site.encoded_slashes_allow) return AuthOutcome::allowed;
        static_.error(s, 404, s.request.keep_alive);
        return AuthOutcome::answered;
    }
    // "/shop/..;/app/secret": the rules judged that folder "..;", and an application that drops a segment's parameter
    // (Tomcat; Servlet 6.0 3.5.2 asks for a 400 and its default is to go on) leaves the folder the location gives it
    // and comes back past them. No RFC gives "..;" a meaning (RFC 3986 3.3 leaves it to who resolves the address), so
    // it goes to no application (Caddy's GHSA-78xx-29qj-496p asked of agensio; sent before 0.1.0-alpha.174).
    if (ws.dot_parameter) {
        bad_request(s, &site, ws, "a '.' or '..' with a ';' is a folder up to some applications");
        return AuthOutcome::answered;
    }
    // An application gets an escaped separator as sent, as nginx hands it on (GitLab's API writes group%2Fproject).
    // "/shop/;a=x%2Fy/secret": the rules judged "/shop/;a=x/y/secret", decoded first, and one that drops the parameters
    // first (Servlet 6.0 3.5.2) reads "/shop/secret", so they judge that too. Not refused for its form: Angular writes
    // "/login;returnUrl=%2Fdashboard".
    const std::string_view path = s.request.target.substr(0, s.request.target.find('?'));
    std::string read;
    if (path.find(';') == std::string_view::npos || !access::read_again(path, true, true, read)) return AuthOutcome::allowed;
    read.swap(ws.path);
    const AuthOutcome outcome = judge(s, site, ws, false);
    read.swap(ws.path);
    return outcome;
}

}  // namespace agensio
