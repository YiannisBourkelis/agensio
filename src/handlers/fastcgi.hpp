// FastCGI handler: runs a request through php-fpm (or any FastCGI responder) and turns the
// CGI answer into a Response. Asynchronous: the request body is collected (memory, then a
// temp file) or streamed, the exchange runs on the worker's FcgiPool, and `done` is called
// once the Response is filled. Every failure is logged with its FcgiFailure reason and a
// fix hint, and the reason reaches the access log's upstream field.
// The static handler stays synchronous; nothing here is on the static hot path.
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "config.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "services/log.hpp"
#include "upstream/fcgi_client.hpp"

namespace agensio {

class FcgiHandler {
public:
    FcgiHandler(const Config& cfg, ErrorLog& log) : cfg_(cfg), log_(log) {}

    // Starts the exchange for `loc` (kind fastcgi); ws.site, ws.path and s.conn are set.
    // `done` runs exactly once, when s.response is ready, possibly before start() returns
    // (404 for a missing script). Returns the in-flight request so the connection can
    // cancel it, or nullptr when the response was produced synchronously.
    std::shared_ptr<FcgiRequest> start(Stream& s, const SiteConfig& site, const LocationConfig& loc, WorkerState& ws,
                                       FcgiPool& pool, std::function<void()> done);

    // Fills s.response with a canned error page (502, 503 with Retry-After, 504, 404).
    static void error(Stream& s, int status, std::string_view retry_after = {});

    // What the error log says after "REASON for SCRIPT" when the pool's queue or the head limit
    // refused a request: the keys that decided it, with their values, named as the administrator
    // sets them (php.* on the site, fastcgi.* where the location has a table of its own).
    static std::string limit_line(UpstreamFailure f, const UpstreamConfig& fastcgi);

    // The constant FCGI_PARAMS pairs of a location, encoded once at configuration load.
    static std::string prebuild_params(const SiteConfig& site, const LocationConfig& loc);

    // Request headers as HTTP_* pairs, the way nginx does it: names with '_' are dropped
    // (a client could otherwise spoof X-Forwarded-For with X_Forwarded_For), `Proxy` is never
    // forwarded (httpoxy, CVE-2016-5385), repeated fields are joined with ", " (Cookie: "; ").
    // offload: Accept-Encoding left out (response_compression's offload, on a site that compresses).
    static void append_http_params(std::string& out, const Headers& headers, std::string& scratch, bool offload = false);

    // The per-request pairs (protocol, method, script, path info, query, body length, peer
    // and server addresses, scheme, HTTP_* fields); used by the CGI handler too. `fs_path` and
    // `path` are the request's own script file and path, kept by its exchange since it started:
    // this runs once the request body has been collected, by when the worker's scratch (ws.path,
    // ws.fs_path) holds whichever request the worker routed last. `ws` lends its scratch buffer only.
    static void append_request_params(std::string& out, Stream& s, const SiteConfig& site, const LocationConfig& loc,
                                      WorkerState& ws, std::string_view fs_path, std::string_view path,
                                      std::string_view path_info, std::uint64_t content_length, bool length_known,
                                      const std::string* query = nullptr);

private:
    struct Exchange;
    void finish(Exchange& x, FcgiResult& r);
    void log_failure(const Exchange& x, const FcgiResult& r);

    const Config& cfg_;
    ErrorLog& log_;
};

}  // namespace agensio
