// What the static handler keeps out of static.cpp, compiled apart: there, a body changed what the compiler
// inlined into serve_location and moved the GET path's code. The answer to a method its location does not
// serve, on a site with no_file rules (docs/design-rewrite.md 5.4; 2026-12-18: the same instructions a
// request, up to 13 % more cycles and twice the L1 instruction misses on the HTTP/2 rows), and the 503.
#include "core/script_split.hpp"
#include "handlers/dispatch.hpp"
#include "handlers/static.hpp"
#include "services/log.hpp"

namespace agensio {

// A method the location does not serve on a site with no_file rules, which Dispatcher::check_method
// lets through for them where no fallback is listed: a file or a directory there is 405, nothing there
// asks the rules, and a path no rule takes is 405, as such a request was answered before. Nothing for a
// directory's address or a location with a fallback, which go on as they do without such rules.
std::optional<StaticHandler::Outcome> StaticHandler::rules_alone(Stream& s, const LocationConfig& loc, WorkerState& ws) {
    if (ws.path.back() == '/' || (!loc.try_files.empty() && loc.try_files.back().kind == TryStep::Kind::fallback))
        return std::nullopt;
    const bool keep_alive = s.request.keep_alive;
    script_split::file_of(loc, ws.path, ws.fs_path);
    File f = File::open(ws.fs_path.c_str());
    if (f.no_descriptor()) return no_descriptor(s, ws);
    FileInfo fi;
    if (!(f.is_open() && f.info(fi) && (fi.is_regular || fi.is_directory)) && loc.handler != "deny") switch (ask_no_file(s, ws)) {
            case rewrite::Outcome::rewritten: return Outcome::redirect;
            case rewrite::Outcome::too_long: error(s, 414, keep_alive); return Outcome::done;
            case rewrite::Outcome::not_a_path: error(s, 404, keep_alive); return Outcome::done;
            case rewrite::Outcome::none:
            case rewrite::Outcome::unchanged: break;
        }
    error(s, 405, keep_alive, loc.allow);
    return Outcome::done;
}

// RFC 9110 15.6.4: "unable to handle the request due to a temporary overload". The worker's password
// verifications are all in flight (or the pool's queue is full), or no descriptor is free: try again shortly.
void StaticHandler::busy(Stream& s) {
    Response& r = s.response;
    r.reset();
    r.status = 503;
    r.keep_alive = s.request.keep_alive;
    r.head = s.request.method == Method::head;
    r.buffer.assign("<!doctype html><html><head><title>503 Service Unavailable</title></head><body><center><h1>503 Service Unavailable</h1>"
                    "</center><hr><center>agensio</center></body></html>\n");
    r.scratch.assign("Content-Type: text/html; charset=utf-8\r\nRetry-After: 1\r\nCache-Control: no-store\r\nContent-Length: ");
    r.scratch.append(std::to_string(r.buffer.size())).append("\r\n");
    r.prebuilt_headers = r.scratch;
    r.own_fields = true;  // its no-store (and Retry-After) stand over the site's rules (core/response_fields.hpp)
    r.content_type = "text/html; charset=utf-8";
    r.body = MemoryBody{std::string_view(r.buffer)};
}

// Whether the file exists is not known then, so nothing that follows from its absence is the answer: not a 404
// (RFC 9110 15.5.5, which a cache may keep), not a folder's 403, not try_files' next step nor a no_file rule.
// Before 0.1.0-alpha.175 each of them was.
StaticHandler::Outcome StaticHandler::no_descriptor(Stream& s, WorkerState& ws) {
    busy(s);
    if (log_ && ws.no_descriptor_at != ws.now)  // once a second a worker: it comes with many visitors
        log_->error("no file descriptor was free to open " + log_text(ws.fs_path) +
                    ": answered 503. The server holds as many as its open-file limit allows (LimitNOFILE in its unit, ulimit -n elsewhere), "
                    "or the system as many as fs.file-max: raise it, or lower server.max_connections (docs/configuration.md 18)");
    ws.no_descriptor_at = ws.now;
    return Outcome::done;
}

}  // namespace agensio
