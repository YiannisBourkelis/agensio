// What an error-log line about a request adds when the request asked for another address than the
// path the line names, whom such a line names, and the 400s of the routing, in a file of their own: run
// only beside a refusal or a failed password, they
// stay out of dispatch.cpp, whose routing code is on every request's path and moves with what is
// compiled beside it (2026-12-18: route()'s tail as a call of its own, the same instructions, the h2
// rows 10 to 14 % more cycles).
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

}  // namespace agensio
