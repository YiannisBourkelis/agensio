#include "handlers/cgi.hpp"

#include "core/script_split.hpp"
#include "file.hpp"
#include "handlers/fastcgi.hpp"
#include "handlers/static.hpp"
#include "handlers/upstream_common.hpp"
#include "upstream/fcgi.hpp"

namespace agensio {

struct CgiHandler::Exchange : std::enable_shared_from_this<Exchange> {
    Stream* stream = nullptr;
    const SiteConfig* site = nullptr;
    const LocationConfig* loc = nullptr;
    UpstreamPool* pool = nullptr;
    WorkerState* ws = nullptr;
    std::function<void()> done;
    UpstreamBodyInput body;
    std::vector<char> chunk;
    std::shared_ptr<CgiRequest> req;
    std::string script;
    std::string path;       // the request's path as routed: the worker's scratch is another request's by launch
    std::string path_info;
    std::string query;      // the query a rewrite rule built, when one did (FcgiHandler's Exchange says why it is a copy)
    bool rewritten = false;
};

namespace {

// The script is the longest leading part of the path that names a regular file under the
// location (Apache's rule, core/script_split.hpp, which the rules judge the script by too); the
// rest is PATH_INFO. A directory URI takes the index.
bool resolve_script(const LocationConfig& loc, WorkerState& ws, std::string& path_info) {
    if (ws.path.back() == '/') ws.path.append(loc.index.empty() ? std::string("index.cgi") : loc.index.front());
    const std::size_t cut = script_split::cgi_end(loc, ws.path, ws.fs_path, [](const std::string& f) {
        FileInfo fi;
        return stat_path(f.c_str(), fi) && fi.is_regular;
    });
    if (cut == 0) return false;
    path_info.assign(ws.path, cut, std::string::npos);
    ws.path.resize(cut);
    fs_path_of(loc, ws);
    return true;
}

}  // namespace

void CgiHandler::start(Stream& s, const SiteConfig& site, const LocationConfig& loc, WorkerState& ws, UpstreamPool& pool,
                       std::shared_ptr<UpstreamRequest>& held, std::function<void()> done) {
    std::string path_info;
    const std::size_t routed = ws.path.size();
    if (!resolve_script(loc, ws, path_info)) {
        int status = 404;
        if (ws.no_file) {  // [[site.rewrite]] when = "no_file" (docs/design-rewrite.md 5.4): given the whole path as routed
            ws.path.resize(routed);  // without the index a directory's path was given
            switch (ask_no_file(s, ws)) {
                case rewrite::Outcome::rewritten: return;  // ws.rule_hop: the connection routes the result; `done` is not called
                case rewrite::Outcome::too_long: status = 414; break;
                default: break;
            }
        }
        upstream_error(s, status);
        s.response.upstream = "cgi:no_script";
        done();
        return;
    }
    // A suffix location runs only a script whose name ends with its ending as written: the router takes
    // the ending in any case and with trailing dots (FcgiHandler::start says why).
    if (loc.suffix && !ws.path.ends_with(loc.path)) [[unlikely]] {
        upstream_error(s, 404);
        s.response.upstream = "cgi:other_spelling";
        done();
        return;
    }
    auto x = std::make_shared<Exchange>();
    x->stream = &s;
    x->site = &site;
    x->loc = &loc;
    x->pool = &pool;
    x->ws = &ws;
    x->done = std::move(done);
    x->script = ws.fs_path;
    x->path = ws.path;
    x->path_info = std::move(path_info);
    if (ws.rewritten) {
        x->query = ws.query;
        x->rewritten = true;
    }
    const UpstreamOptions& opts = loc.cgi.options;
    const Request& req = s.request;
    // Made before the body is collected, so that the caller holds it and can cancel it from the start
    // (FcgiHandler::start says what went wrong without it, until 0.1.0-alpha.151).
    held = x->req = std::make_shared<CgiRequest>(pool, loc.cgi.addresses, opts, folder_ + "/" + cgi::socket_name(site));

    auto launch = [this, x](bool ok) {
        if (!ok) {  // the body could not be spooled: upstream_error already answered 502
            x->done();
            return;
        }
        // The environment: the FastCGI builders produce the same variables, decoded here
        // into NAME=value strings, plus the location's own `env` entries, which hold the PATH and none of
        // those names (both seen to when the configuration was loaded).
        std::vector<std::string> env;
        std::string params = FcgiHandler::prebuild_params(*x->site, *x->loc);
        std::string tail;
        FcgiHandler::append_request_params(tail, *x->stream, *x->site, *x->loc, *x->ws, x->script, x->path, x->path_info,
                                           x->body.size, true, x->rewritten ? &x->query : nullptr);
        params.append(tail);
        fcgi::for_each_param(params, [&](std::string_view name, std::string_view value) {
            env.emplace_back(std::string(name).append("=").append(value));
        });
        for (const auto& e : x->loc->cgi.env) env.emplace_back(e.first + "=" + e.second);
        std::vector<std::string> argv;
        if (!x->loc->cgi.interpreter.empty()) argv.push_back(x->loc->cgi.interpreter);
        argv.push_back(x->script);
        const std::string cwd = x->script.substr(0, x->script.rfind('/'));
        x->req->hold_script_length(x->stream->request.method == Method::head);
        x->req->start(std::move(env), std::move(argv), cwd, std::move(x->body), x->loc->priority,
                      [this, x](UpstreamResult& r) { finish(*x, r); });
    };
    if (!req.has_body || !req.body) {
        launch(true);
        return;
    }
    if (!opts.request_buffering) {
        x->body.stream = req.body;
        std::uint64_t declared = 0;
        x->body.size_known = req.body->length(declared);
        x->body.size = declared;
        launch(true);
        return;
    }
    collect_request_body(s, x->body, opts.request_buffer_max, x->chunk, x, launch);
}

void CgiHandler::finish(Exchange& x, UpstreamResult& res) {
    Stream& s = *x.stream;
    if (!res.stderr_text.empty()) {
        std::string_view text = res.stderr_text;
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.remove_suffix(1);
        log_.warn("cgi " + x.script + " stderr: " + std::string(text.substr(0, 1024)));
    }
    if (res.failure != UpstreamFailure::none) {
        std::string msg = "cgi " + x.script + " " + to_string(res.failure);
        if (x.rewritten) msg += " (a rewrite rule's answer for " + std::string(s.request.target.substr(0, 200)) + ")";
        if (res.error) msg += " (" + res.error.message() + ")";
        switch (res.failure) {
            case UpstreamFailure::closed_early:
                msg += res.head_bytes == 0 ? ": the script exited without printing a header block"
                                           : ": the script exited in the middle of its output";
                break;
            case UpstreamFailure::read_timeout:
                msg += ": no output for " + std::to_string(x.loc->cgi.options.read_timeout.count() / 1000) +
                       " s (cgi.read_timeout); the script was ended with what it had started";
                break;
            case UpstreamFailure::short_body:
                msg += ": the script declared Content-Length " + std::to_string(res.script_declared) + " and sent " +
                       std::to_string(res.script_sent) + " bytes (it ended early, or the length it set is wrong); answered 502";
                break;
            case UpstreamFailure::bad_response_head: msg += bad_status_text(res.status); break;
            case UpstreamFailure::connect_error:
                if (!x.req->asked() && (res.error == std::errc::no_such_file_or_directory || res.error == std::errc::connection_refused))
                    msg += ": nobody starts the scripts of this account at " + x.req->socket() +
                           "; reload agensio, or restart it where [control] provision = false";
                break;
            default: msg += limit_text(res.failure, x.loc->cgi.options, "cgi", "processes of this location"); break;
        }
        log_.error(msg);
        const int status = status_for(res.failure);
        upstream_error(s, status, status == 503 ? std::string_view(x.loc->cgi.retry_after) : std::string_view());
        s.response.upstream = to_string(res.failure);
        x.done();
        return;
    }
    // A longer body, cut to its declared length (hold_script_length): said now for a whole answer, when
    // the script has ended for a streamed one.
    if (res.script_sent > res.script_declared)
        log_.warn(surplus_line("cgi " + x.script, res.script_declared, res.script_sent));
    else if (res.streamed)
        x.req->on_surplus([log = &log_, what = "cgi " + x.script](std::uint64_t declared, std::uint64_t sent) {
            log->warn(surplus_line(what, declared, sent));
        });
    apply_upstream_result(s, res, res.streamed ? x.req->body_source(s.request.method == Method::head) : nullptr, "ok", *x.loc, &log_, &x.req->context());
    x.done();
}

}  // namespace agensio
