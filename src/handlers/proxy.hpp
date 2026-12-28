// Reverse proxy handler (phase D): forwards a request to an HTTP/1.1 origin through the
// worker's UpstreamPool and turns the answer into a Response. Asynchronous like the
// FastCGI handler: the request body is collected (memory, then a temp file) or streamed,
// the exchange runs on HttpRequest, and `done` is called once the Response is filled.
// Every failure is logged with its UpstreamFailure reason and reaches the access log's
// upstream field. Nothing here is on the static hot path.
//
// Head handling (D1, the basics; D2 adds the policy knobs): the request line keeps the
// client's target; hop-by-hop fields and those the client's Connection field lists are
// dropped; Host is passed through; X-Forwarded-For gets the client address appended,
// X-Forwarded-Proto and X-Forwarded-Host are set. Response fields come back untouched
// except framing and connection ones.
#pragma once

#include <functional>
#include <memory>
#include <string>

#include "config.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "services/log.hpp"
#include "upstream/http_client.hpp"

namespace agensio {

class ProxyHandler {
public:
    ProxyHandler(const Config& cfg, ErrorLog& log) : cfg_(cfg), log_(log) {}

    // Starts the exchange for `loc` (kind proxy); ws.site and s.conn are set. `done` runs exactly once,
    // when s.response is ready, possibly inside start(): the application's answer may be there at the
    // first read. So `held`, the connection's handle on the exchange, is set before the exchange begins:
    // `done` takes a 101's connection through it, and a client that leaves cancels through it. Not set
    // for an answer made without an exchange. Before 0.1.0-alpha.174 the handle was what start()
    // returned, and an answer that quick was handled without one (tests/answer-at-once.py).
    void start(Stream& s, const LocationConfig& loc, WorkerState& ws, UpstreamPool& pool, std::shared_ptr<UpstreamRequest>& held,
               std::function<void()> done);

    // The request head to send: request line and the forwarded fields per `policy`
    // (public for tests).
    // Returns true for an Upgrade request that was forwarded as one (WebSocket).
    static bool build_head(std::string& out, const Stream& s, std::string_view target, const UpstreamConfig& policy);

    // The target a rewrite rule's result is sent to an application as ([[site.rewrite]],
    // docs/design-rewrite.md 6.4): the path escaped as a Location's path is, an upstream with a path
    // replacing its location's prefix, then '?' and the query when there is one. Appended to `out`.
    // One writer for the request and for path_check's description of it.
    static void rewritten_target(std::string& out, const LocationConfig& loc, std::string_view path, std::string_view query);
    // What the origin is asked for: `target`, the request's as sent, or what is built in `out`: the upstream's path in
    // place of the location's prefix (`path` is the normalised path in use), or the cleaned address of a target that
    // held a "." or ".." segment (`dot_segment`, normalize_target's). One writer for path_check too.
    static std::string_view upstream_target(std::string& out, const LocationConfig& loc, std::string_view target, std::string_view path, bool dot_segment);

private:
    struct Exchange;
    void finish(Exchange& x, UpstreamResult& r);

    const Config& cfg_;
    ErrorLog& log_;
};

}  // namespace agensio
