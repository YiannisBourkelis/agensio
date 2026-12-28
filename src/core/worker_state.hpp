// Per-worker scratch state. One instance per worker thread, never shared.
#pragma once

#include <array>
#include <ctime>
#include <string>

#include "cache.hpp"
#include "core/auth.hpp"
#include "core/rewrite.hpp"
#include "http_date.hpp"
#include "net/cidr.hpp"
#include "services/log.hpp"

namespace agensio {

struct WorkerState {
    // [[site.auth]] (design section 25): this worker's remembered logins, the verifications it
    // has on the pool (bounded), and the one a request just asked for, which the connection hands
    // to the pool with its continuation (Dispatcher::start_auth).
    auth::Cache auth_cache;
    unsigned auth_inflight = 0;
    std::string auth_scratch;
    struct AuthJob {
        bool pending = false;
        std::string password, hash, user, site, realm, client, method, path;
        std::string asked;  // asked_note's: the address asked for, when a rule, a fallback or an index led the request to `path`
        auth::Key key{};
        bool known = false, locked = false;
        std::int64_t expires = 0;
    } auth_job;
    DateCache date;
    LocalIndex local;
    std::time_t now = 0;      // wall clock read once per request by the connection
    // [server] server_header as this worker sends it (Server's apply_server_header, at a start and on
    // every reload, on this worker's loop): the value for HTTP/2 and HTTP/3, the line for HTTP/1, and
    // the connection ceiling's 503 (Server::refuse_connection) carrying the same field.
    std::string server_value;
    std::string server_line;  // "Server: agensio\r\n" or empty
    std::string limit_answer;
    std::string prefix200;    // "HTTP/1.1 200 OK\r\nServer: ..\r\nDate: ..\r\n", refreshed per second
    std::time_t prefix200_time = 0;
    std::string h2_server_insert;  // HTTP/2: the server field as an inserting literal, built once (the encoder indexes it after)
    std::string h2_date_insert;    // HTTP/2: the date field as an inserting literal, refreshed per second
    std::time_t h2_date_time = 0;
    std::string path;     // normalised request path
    std::string log_path; // the cleaned path a log line is judged by (core/log_exclude.hpp): `path` is the request routed last
    bool encoded_separator = false;  // the target spelled a '/' or '\\' as a percent escape (%2F, %5C): filesystem handlers answer 404
    bool dot_segment = false;  // the target held a "." or ".." segment: an application is sent the cleaned address
    bool dot_parameter = false;  // it held a "..;" or ".;": never sent to an application (Dispatcher::enter)
    // [[site.rewrite]] (docs/design-rewrite.md 6.3): what a rule made of the request routed now. Once a
    // rule has rewritten it, `path` is the path it is answered by and `query` its query (without the '?',
    // empty for none), `asked_path` the normalised path the client asked for, which the redirect to a
    // directory's slash form is written from; the target as sent stays in the request. A result is
    // written into the spares, which nothing reads, and takes its place by a swap once it is whole. All
    // of it belongs to one routing of one request, in one turn of the loop: what must outlive that (a
    // script's query, an application's target) is copied into its exchange. Capacity retained.
    bool rewritten = false;
    // when = "no_file" (5.4): `no_file` is open from the routing of a request on a site with such rules
    // until they are asked, once, where a lookup comes to its fallback or its 404 (ask_no_file in
    // handlers/static.hpp); a directory's index routed to another location closes it unasked. `rule_hop`:
    // a rule's result waits to be routed (Dispatcher::rule_hop).
    bool no_file = false;
    bool rule_hop = false;
    std::string asked_path;
    std::string query;
    std::string path_spare, query_spare;
    linre::Scratch match_scratch;  // the matcher's memory, sized for each site's patterns (rewrite rules, response-header rules) when the worker takes a generation
    std::string fs_path;  // filesystem path being served
    const void* site = nullptr;  // the SiteConfig chosen for the current request (for the access log)
    bool method_allowed = true;  // the current location accepts the request method (else only a try_files fallback may)
    WorkerLogs logs;             // per-worker access log buffers
    std::string scratch;         // handler scratch (capacity retained)
    std::string params_tail;     // FastCGI per-request params (capacity retained)
    // Access by client address (core/access.hpp): the other readings of a path a site's rules
    // test, and the error log's limits for its lines (Dispatcher::admit, access_log_tick).
    std::string access_scratch;
    // A redirect's scheme and host when they change with a path rule's target in one hop
    // (docs/redirects.md 1; Dispatcher::redirect_https, redirect_host). Capacity retained.
    std::string redirect_origin;
    // proxy_scheme_missing (docs/redirects.md 2.4, Dispatcher::note_scheme_missing): the sites this
    // worker noted a trusted proxy without X-Forwarded-Proto for, each at most once a minute.
    struct NoticeGate {
        const void* site = nullptr;
        std::time_t at = 0;
    };
    std::array<NoticeGate, 8> scheme_noted{};
    std::time_t no_descriptor_at = 0;  // the second the error log last said that no descriptor was free
    struct AccessLog {
        // Refusals: one line a second; the access log has every 403 with its client, so the
        // ones held back are only counted, and the count is written when the second is over.
        std::time_t refused_at = 0;
        unsigned refused_held = 0;
        // Report mode exists to name who a rule would lock out: each rule and client written at
        // least once a minute (32 remembered), at most 16 lines a second; past that, counted.
        struct Seen {
            const void* rule = nullptr;
            Cidr::Key client;
            std::time_t at = 0;
            unsigned repeats = 0;  // requests from it since its line
        };
        std::array<Seen, 32> seen{};
        std::time_t report_second = 0;
        unsigned report_in_second = 0;
        unsigned report_unnamed = 0;
    } access_log;
};

}  // namespace agensio
