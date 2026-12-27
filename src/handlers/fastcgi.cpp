#include "handlers/fastcgi.hpp"

#include "core/script_split.hpp"

#include "handlers/upstream_common.hpp"

#include <cstring>
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "core/fields.hpp"
#include "core/strings.hpp"
#include "handlers/static.hpp"
#include "response.hpp"

namespace agensio {

// One in-flight exchange: owns the request body while it is collected, then the upstream request.
struct FcgiHandler::Exchange : std::enable_shared_from_this<Exchange> {
    Stream* stream = nullptr;
    const SiteConfig* site = nullptr;
    const LocationConfig* loc = nullptr;
    WorkerState* ws = nullptr;
    FcgiPool* pool = nullptr;
    std::function<void()> done;
    FcgiBodyInput body;
    std::vector<char> chunk;  // body read scratch
    std::shared_ptr<FcgiRequest> req;
    std::string script;       // SCRIPT_FILENAME
    std::string path;         // SCRIPT_NAME and DOCUMENT_URI: the request's path as routed, the script's
    std::string path_info;    // the part of the path after the script ("/index.php/extra" -> "/extra")
    // A rewrite rule built this request's query ([[site.rewrite]], docs/design-rewrite.md 6.3 and 6.4):
    // QUERY_STRING is that query, the exchange's own copy as the script and the path are, since the
    // parameters are written once the body has arrived, when the worker's strings are another
    // request's. REQUEST_URI stays the target as the client sent it.
    std::string query;
    bool rewritten = false;
    bool completed = false;
};

void FcgiHandler::error(Stream& s, int status, std::string_view retry_after) {
    upstream_error(s, status, retry_after);
}

namespace {

void append_upper_env(std::string& out, std::string_view name) {
    for (char c : name) {
        if (c == '-') out.push_back('_');
        else if (c >= 'a' && c <= 'z') out.push_back(static_cast<char>(c - 32));
        else out.push_back(c);
    }
}

}  // namespace

std::string FcgiHandler::prebuild_params(const SiteConfig& site, const LocationConfig& loc) {
    std::string out;
    fcgi::append_param(out, "GATEWAY_INTERFACE", "CGI/1.1");
    fcgi::append_param(out, "SERVER_SOFTWARE", "agensio/" AGENSIO_VERSION);
    fcgi::append_param(out, "REDIRECT_STATUS", "200");  // PHP's cgi.force_redirect wants it
    const std::string& local_root = loc.alias.empty() ? loc.root : loc.alias;
    fcgi::append_param(out, "DOCUMENT_ROOT", loc.fastcgi.remote_root.empty() ? local_root : loc.fastcgi.remote_root);
    if (const std::string& first = site.server_names.front(); first != "*")
        fcgi::append_param(out, "SERVER_NAME", first);
    return out;
}

void FcgiHandler::append_http_params(std::string& out, const Headers& headers, std::string& scratch, bool offload) {
    for (std::size_t i = 0; i < headers.size(); ++i) {
        const HeaderField& h = headers[i];
        if (!fields::plain_name(h.name) || Headers::iequals(h.name, "proxy")) continue;
        // offload (docs/design-compression.md 6): PHP's zlib.output_compression and an application's
        // own compressor read HTTP_ACCEPT_ENCODING; without it they answer plain and agensio compresses.
        if (offload && Headers::iequals(h.name, "accept-encoding")) continue;
        bool seen = false;
        for (std::size_t j = 0; j < i && !seen; ++j)
            seen = Headers::iequals(headers[j].name, h.name);
        if (seen) continue;  // merged into the first occurrence below
        scratch.assign("HTTP_");
        append_upper_env(scratch, h.name);
        std::string_view value = h.value;
        std::string joined;
        for (std::size_t j = i + 1; j < headers.size(); ++j) {
            if (!Headers::iequals(headers[j].name, h.name)) continue;
            if (joined.empty()) joined.assign(value);
            joined.append(Headers::iequals(h.name, "cookie") ? "; " : ", ").append(headers[j].value);
        }
        fcgi::append_param(out, scratch, joined.empty() ? value : std::string_view(joined));
    }
}

void FcgiHandler::append_request_params(std::string& out, Stream& s, const SiteConfig& site, const LocationConfig& loc,
                                        WorkerState& ws, std::string_view fs_path, std::string_view path,
                                        std::string_view path_info, std::uint64_t content_length, bool length_known,
                                        const std::string* query) {
    const Request& req = s.request;
    std::string& tmp = ws.scratch;  // per-worker scratch, capacity retained
    auto add = [&](std::string_view name, std::string_view value) { fcgi::append_param(out, name, value); };
    add("SERVER_PROTOCOL", !req.protocol.empty() ? req.protocol : req.version_minor == 0 ? "HTTP/1.0" : "HTTP/1.1");
    add("REQUEST_METHOD", req.method_name);
    // The script as the FastCGI server sees it: the local root swapped for remote_root.
    const std::string& local_root = loc.alias.empty() ? loc.root : loc.alias;
    const std::string& doc_root = loc.fastcgi.remote_root.empty() ? local_root : loc.fastcgi.remote_root;
    if (loc.fastcgi.remote_root.empty()) {
        add("SCRIPT_FILENAME", fs_path);
    } else {
        tmp.assign(doc_root).append(fs_path.substr(std::min(fs_path.size(), local_root.size())));
        add("SCRIPT_FILENAME", tmp);
    }
    add("SCRIPT_NAME", path);
    add("REQUEST_URI", req.target);
    add("DOCUMENT_URI", path);
    if (!path_info.empty()) {
        add("PATH_INFO", path_info);
        tmp.assign(doc_root).append(path_info);
        add("PATH_TRANSLATED", tmp);
    }
    // The query a rewrite rule built for this request (the caller's own copy), else the one sent.
    const std::size_t q = req.target.find('?');
    add("QUERY_STRING", query ? std::string_view(*query) : q == std::string_view::npos ? std::string_view() : req.target.substr(q + 1));
    if (const std::string_view ct = req.headers.get("content-type"); !ct.empty()) add("CONTENT_TYPE", ct);
    if (req.has_body && length_known) {
        tmp.clear();
        append_number(tmp, content_length);
        add("CONTENT_LENGTH", tmp);
    }
    add("REMOTE_ADDR", s.conn.client_address.empty() ? s.conn.remote_address : s.conn.client_address);
    if (!s.auth.user.empty()) {  // a password verified by [[site.auth]]: the CGI variables Apache sets
        add("REMOTE_USER", s.auth.user);
        add("AUTH_TYPE", "Basic");
    }
    tmp.clear();
    append_number(tmp, s.conn.remote_port);
    add("REMOTE_PORT", tmp);
    add("SERVER_ADDR", s.conn.local_address);
    tmp.clear();
    append_number(tmp, s.conn.local_port);
    add("SERVER_PORT", tmp);
    if (site.server_names.front() == "*") add("SERVER_NAME", req.host);
    const bool https = s.conn.tls || s.conn.forwarded_https;
    add("REQUEST_SCHEME", https ? "https" : "http");
    if (https) add("HTTPS", "on");
    append_http_params(out, req.headers, tmp,
                       s.site_compression && static_cast<const CompressionConfig*>(s.site_compression)->offload);
}

std::shared_ptr<FcgiRequest> FcgiHandler::start(Stream& s, const SiteConfig& site, const LocationConfig& loc,
                                                WorkerState& ws, FcgiPool& pool, std::function<void()> done) {
    // The script: the request path, plus the index for a directory URI, under root/alias.
    // "/index.php/extra/path" is split into the script and PATH_INFO (core/script_split.hpp, the
    // same split the access and password rules judge the script by).
    std::string path_info;
    if (loc.fastcgi.options.path_info) {
        if (const std::size_t end = script_split::php_end(ws.path); end != std::string_view::npos) {
            path_info = ws.path.substr(end);
            ws.path.resize(end);
        }
    }
    const std::size_t script_end = ws.path.size();
    if (ws.path.back() == '/') ws.path.append(loc.index.empty() ? std::string("index.php") : loc.index.front());
    fs_path_of(loc, ws);
    FileInfo fi;
    if (!stat_path(ws.fs_path.c_str(), fi) || !fi.is_regular) {
        int status = 404;
        if (ws.no_file) {  // [[site.rewrite]] when = "no_file" (docs/design-rewrite.md 5.4): given the whole path as routed
            ws.path.resize(script_end);
            ws.path.append(path_info);
            switch (ask_no_file(s, ws)) {
                case rewrite::Outcome::rewritten: return nullptr;  // ws.rule_hop: the connection routes the result; `done` is not called
                case rewrite::Outcome::too_long: status = 414; break;
                default: break;
            }
        }
        error(s, status);
        s.response.upstream = "fastcgi:no_script";
        done();
        return nullptr;
    }
    // A suffix location runs only a script whose name ends with its ending as written. The router takes
    // the ending in any case and with trailing dots, as refuse does (docs/design-refusals.md 7.2), so
    // "/x.PHP" and "/x.php." come here and are refused, never handed to php-fpm as a script's name.
    if (loc.suffix && !ws.path.ends_with(loc.path)) [[unlikely]] {
        error(s, 404);
        s.response.upstream = "fastcgi:other_spelling";
        done();
        return nullptr;
    }
    auto x = std::make_shared<Exchange>();
    x->stream = &s;
    x->site = &site;
    x->loc = &loc;
    x->ws = &ws;
    x->pool = &pool;
    x->done = std::move(done);
    // The script's file and path are the request's own from here: launch runs once the body has
    // been collected, and the worker's scratch belongs to whichever request it routed last by then.
    // Until 0.1.0-alpha.151 the parameters were written from the scratch at that time, so a request
    // routed between a POST's head and its body gave the POST that request's SCRIPT_FILENAME,
    // SCRIPT_NAME and DOCUMENT_URI: php-fpm ran another file, or answered "Primary script unknown"
    // (the memory-safety review's N1).
    x->script = ws.fs_path;
    x->path = ws.path;
    x->path_info = std::move(path_info);
    if (ws.rewritten) {
        x->query = ws.query;
        x->rewritten = true;
    }
    const FcgiOptions& opts = loc.fastcgi.options;
    const Request& req = s.request;
    const bool retry_ok = req.method == Method::get || req.method == Method::head;

    // The request exists before its body is collected, as the proxy's does: the caller holds it from
    // this function's return, so a stream that is reset, or a client that leaves, while the body
    // arrives or the script works cancels it, and its answer is never written into a stream that has
    // gone. Until 0.1.0-alpha.151 it was made in launch, so start returned nothing for a request whose
    // body was still to come, nothing could cancel the exchange, and over HTTP/2 and HTTP/3 finish()
    // wrote the script's answer into the stream's object after another request had taken it (that
    // request's response replaced under its writer) or the idle shed had freed it.
    x->req = std::make_shared<FcgiRequest>(pool, loc.fastcgi.addresses, opts);

    // Everything after the body is settled: the per-request params, then the exchange.
    auto launch = [this, x, retry_ok](bool length_known) {
        WorkerState& w = *x->ws;
        w.params_tail.clear();
        append_request_params(w.params_tail, *x->stream, *x->site, *x->loc, w, x->script, x->path, x->path_info,
                              x->body.size, length_known, x->rewritten ? &x->query : nullptr);
        x->req->hold_script_length(x->stream->request.method == Method::head);
        x->req->start(x->loc->fastcgi.params_prefix, w.params_tail, std::move(x->body), x->loc->priority, retry_ok,
                      [this, x](FcgiResult& r) { finish(*x, r); });
    };

    if (!req.has_body || !req.body) {
        launch(true);
        return x->completed ? nullptr : x->req;
    }
    if (!opts.request_buffering) {  // stream the body to fpm as it arrives
        x->body.stream = req.body;
        std::uint64_t declared = 0;
        const bool known = req.body->length(declared);
        x->body.size = declared;
        launch(known);
        return x->completed ? nullptr : x->req;
    }
    // Collect the body first: memory up to request_buffer_max, then a temp file. Bounded by
    // server.max_body_size in the connection. `launch` may run inline when the body was
    // already buffered; a spill failure was answered (502) by the collector.
    collect_request_body(s, x->body, opts.request_buffer_max, x->chunk, x, [x, launch](bool ok) {
        if (ok) launch(true);
        else {
            x->req.reset();
            x->completed = true;
            x->done();
        }
    });
    return x->completed ? nullptr : x->req;
}

std::string FcgiHandler::limit_line(UpstreamFailure f, const UpstreamConfig& fastcgi) {
    // Until 0.1.0-alpha.144: "1 in flight and 1 queued per worker; raise max_connections/queue_depth
    // or pm.max_children", "waited queue_wait in the pool queue", "response head exceeds head_max":
    // bare keys, where CGI's and a proxy's lines named theirs since alpha.143 (the alpha.143 report, N2).
    std::string text = limit_text(f, fastcgi.options, fastcgi.own_table ? "fastcgi" : "php", "connections to php-fpm");
    if (f == UpstreamFailure::pool_saturated)
        text += "; more connections than php-fpm has children only move the wait there (the site's php.children, or pm.max_children in a "
                "pool of your own)";
    else if (f == UpstreamFailure::queue_timeout) text += "; php-fpm answers too slowly for the load";
    return text;
}

void FcgiHandler::log_failure(const Exchange& x, const FcgiResult& res) {
    const FcgiAddress& a = x.loc->fastcgi.address;
    std::string msg = "fastcgi " + a.key + " " + to_string(res.failure) + " for " + x.script;
    // The script is the one a rewrite rule led to: the line names the address asked for too.
    if (x.rewritten) msg += " (a rewrite rule's answer for " + std::string(x.stream->request.target.substr(0, 200)) + ")";
    if (res.error) msg += " (" + res.error.message() + ")";
    switch (res.failure) {
        case FcgiFailure::socket_permission: {
#ifndef _WIN32
            struct stat st{};
            if (::stat(a.path.c_str(), &st) == 0) {
                char mode[8];
                std::snprintf(mode, sizeof(mode), "%04o", static_cast<unsigned>(st.st_mode & 07777));
                msg += ": socket " + a.path + " is owner " + std::to_string(st.st_uid) + ":" +
                       std::to_string(st.st_gid) + " mode " + mode + ", agensio runs as " +
                       std::to_string(::getuid()) + ":" + std::to_string(::getgid()) +
                       "; fix listen.owner/listen.group/listen.mode in the fpm pool or add agensio to that group";
            } else {
                msg += ": socket " + a.path + " cannot be stat'ed";
            }
#endif
            break;
        }
        case FcgiFailure::socket_missing:
            msg += ": nothing created " + a.path + "; is php-fpm running and is `listen` in its pool this path?";
            break;
        case FcgiFailure::connect_refused:
            msg += ": nothing is listening on " + a.key + "; is php-fpm running?";
            break;
        case FcgiFailure::primary_script_unknown:
            msg += ": php-fpm could not open SCRIPT_FILENAME " + x.script +
                   "; check the fpm pool's user can read it and that chroot/open_basedir allow it";
            break;
        case FcgiFailure::closed_early:
            if (res.head_bytes == 0)
                msg += ": the connection closed before any byte of the response arrived "
                       "(child crashed or fpm reloaded)";
            else
                msg += ": the connection closed after " + std::to_string(res.head_bytes) +
                       " bytes (child died mid-response)";
            break;
        case FcgiFailure::pool_saturated:
        case FcgiFailure::queue_timeout:
        case FcgiFailure::head_too_large:
            msg += limit_line(res.failure, x.loc->fastcgi);
            break;
        case FcgiFailure::read_timeout:
            msg += ": no data for read_timeout; raise fastcgi.read_timeout or fix the slow script";
            break;
        case FcgiFailure::short_body:
            msg += ": the script declared Content-Length " + std::to_string(res.script_declared) + " and sent " +
                   std::to_string(res.script_sent) + " bytes (it ended early, or the length it set is wrong); answered 502";
            break;
        default:
            break;
    }
    if (res.failure == FcgiFailure::primary_script_unknown) log_.warn(msg);
    else log_.error(msg);
}

void FcgiHandler::finish(Exchange& x, FcgiResult& res) {
    Stream& s = *x.stream;
    Response& r = s.response;
    const LocationConfig& loc = *x.loc;
    if (!res.stderr_text.empty() && res.failure != FcgiFailure::primary_script_unknown) {
        std::string msg = "fastcgi " + loc.fastcgi.address.key + " stderr for " + x.script + ": ";
        std::string_view text = res.stderr_text;
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.remove_suffix(1);
        msg.append(text.substr(0, 1024));
        log_.warn(msg);
    }
    if (res.failure != FcgiFailure::none && res.failure != FcgiFailure::primary_script_unknown) {
        log_failure(x, res);
        const int status = status_for(res.failure);
        error(s, status, status == 503 ? std::string_view(loc.fastcgi.retry_after) : std::string_view());
        r.upstream = to_string(res.failure);
        x.completed = true;
        x.done();
        return;
    }
    if (res.failure == FcgiFailure::primary_script_unknown) log_failure(x, res);
    // A longer body, cut to its declared length (hold_script_length): said now for a whole answer, when
    // the script has ended for a streamed one.
    if (res.script_sent > res.script_declared)
        log_.warn(surplus_line("fastcgi " + loc.fastcgi.address.key + " for " + x.script, res.script_declared, res.script_sent));
    else if (res.streamed)
        x.req->on_surplus([log = &log_, what = "fastcgi " + loc.fastcgi.address.key + " for " + x.script](std::uint64_t declared, std::uint64_t sent) {
            log->warn(surplus_line(what, declared, sent));
        });
    apply_upstream_result(s, res, res.streamed ? x.req->body_source(s.request.method == Method::head) : nullptr,
                          to_string(res.failure), loc, &log_, &x.req->context());  // "ok" or "primary_script_unknown"
    x.completed = true;
    x.done();
}

}  // namespace agensio
