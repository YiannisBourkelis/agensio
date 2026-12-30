// One request/response exchange. An HTTP/1 connection holds one Stream while it is not idle (lent by
// its worker's StreamSpares, below); HTTP/2 and HTTP/3 own one per stream id. Handlers see only this.
#pragma once

#include <string>

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include <asio/ip/address.hpp>

#include "core/host.hpp"
#include "core/request.hpp"
#include "core/response.hpp"
#include "core/response_rules.hpp"
#include "core/site_fields.hpp"

namespace agensio {

struct SiteConfig;  // config.hpp

// The connection's peer, parsed, asked for on first need: an access rule of the site
// (core/access.hpp, 2026-10-07). HTTP/1 reads it from the socket then, once per connection,
// and never for a connection whose requests need nothing else; HTTP/2 and HTTP/3 hold it.
class PeerSource {
public:
    virtual const asio::ip::address& peer_ip() = 0;

protected:
    ~PeerSource() = default;
};

// What the transport knows and application handlers need (FastCGI params, proxy
// headers). Set once per connection (over HTTP/3 for each request: a client can move, RFC 9000 9); the views point at
// connection-owned strings, but for
// local_address, the listener's, taken again when a request is the first of a new generation.
// A connection's last verified login ([[site.auth]]): the exact Authorization value, the user
// file load it was checked against (an id, never an address a later load could reuse), the user
// and until when. A browser on a kept-alive connection then costs one comparison per request.
struct AuthMemo {
    std::string value;
    std::uint64_t users_id = 0;
    std::string user;
    std::int64_t until = 0;
};

struct ConnectionInfo {
    std::string_view remote_address;
    std::uint16_t remote_port = 0;
    std::string_view local_address;
    std::uint16_t local_port = 0;
    bool tls = false;
    // Per request, from a trusted proxy's X-Forwarded-For / X-Forwarded-Proto (else empty/false).
    std::string_view client_address;
    asio::ip::address client_ip;  // client_address parsed (set with it)
    bool forwarded_https = false;
    bool trusted_peer = false;  // the peer is one of server.trusted_proxies
    PeerSource* peer = nullptr;  // the connection, for the peer's parsed address (never owning)
    // TLS: the names of the certificate this connection presented at its handshake (null on
    // plain listeners). A request whose Host it does not cover is 421: the connection is
    // not authoritative for that name, whatever sites the listener holds.
    const CertNames* cert = nullptr;
    // Control socket only: the peer's credentials and role (control/roles.hpp), set at accept.
    long peer_uid = -1;
    long peer_gid = -1;
    std::uint8_t role = 0;
    AuthMemo* auth_memo = nullptr;  // the connection's own (never owning); null: none kept
};

// What a password check ([[site.auth]], design section 25) decided for this request: the
// verified user (the access log's user field, REMOTE_USER), whether the answer is one a password
// protects (Cache-Control: private), and the result of a verification the pool ran for it.
struct AuthState {
    enum class Result : std::uint8_t { none, verified, failed, busy };  // busy: the pool was full (503)
    Result result = Result::none;
    // The user file (AuthUserFile::id) `result` was verified against, set when the verification is
    // asked for. A request can meet a second rule with another file (a try_files fallback's target,
    // a directory's index, a rewritten path): the result says nothing about that one, which is
    // verified for itself. Until 0.1.0-alpha.159 one result counted for every rule the request met.
    std::uint64_t result_users = 0;
    std::uint8_t verifications = 0;  // asked of the pool for this request: bounded (Dispatcher::check_auth)
    // The Authorization value as the client sent it, read by the first rule the request meets. A rule
    // may take the field out of the request so that the application never receives it (credentials =
    // "strip", a client skip_for let in); the rules the request meets after that one, and the same rule
    // met again, still judge what the client sent. A view of the request's own bytes. Until
    // 0.1.0-alpha.159 they read the request, found no login and answered 401: on a site that strips (the
    // default where no PHP runs) a try_files fallback or a directory's index under a password never
    // answered, whatever the login.
    std::string_view sent;
    bool sent_read = false;
    bool protected_path = false;  // a rule asked for a password (or skip_for let the client in)
    std::string user;             // the verified name; empty otherwise
    std::string forward_field;    // forward_user of the rule, for a proxy location
    void reset() {
        result = Result::none;
        result_users = 0;
        verifications = 0;
        sent = {};
        sent_read = false;
        protected_path = false;
        user.clear();
        forward_field.clear();
    }
};

struct Stream {
    Request request;
    Response response;
    ConnectionInfo conn;  // not reset between requests
    AuthState auth;
    // The fields the request's site sets on this answer (core/site_fields.hpp), once the site is
    // known: on the request rather than the response, so an error page made later keeps them.
    const SiteFields* fields = nullptr;
    // An HTTPS request to a site whose plain HTTP redirects (docs/redirects.md 2.5): its
    // application's own http:// Location for the site's names goes out as https://
    // (handlers/upstream_common.cpp). Set only for such a site.
    const SiteConfig* https_site = nullptr;
    // The site's [[site.response_headers]] for the path asked for (core/response_rules.hpp), found
    // once the site is known; null for a site without rules or a path none covers.
    const HeaderNode* header_node = nullptr;
    // The node's sets for the file agensio serves, when a rule names its ending (endings, 2.1): set
    // when the static handler answers with a file, never for an application's answer.
    const EndingSets* header_ending = nullptr;
    // response_compression (docs/design-compression.md 6): the coding the client takes among those the
    // site offers, chosen once at routing for a site with the key on, 0 (identity) otherwise and for a
    // site without it, which pays the one flag test. The value is Encoding of handlers/encoding.hpp,
    // kept as a byte so this header stays free of the handlers'.
    std::uint8_t coding = 0;
    // With coding set: the site's compression settings, the main file's with the site's own over them
    // (exclude_paths, compress_signed_in, min_size, levels...), for the decision an upstream answer
    // takes (handlers/compress_answer.hpp).
    const void* site_compression = nullptr;  // const CompressionConfig*, untyped as conn.site is
    // An address rule of [[site.access]] that refuses others admitted this request (Dispatcher::admit;
    // not `any`, not report mode):
    // the answer is one the client's network position unlocks, so the compression guard counts the
    // visitor as signed in (docs/design-compression.md 7). Set on any hop, never cleared within a request.
    bool access_admitted = false;
    // The path asked for, or the one a rewrite rule made of it, is one of the site's
    // response_compression.exclude_paths (core/compress_exclude.hpp): nothing compressed is sent, a
    // file's twin or copy no more than an application's answer. Set at routing, never cleared within a request.
    bool compress_excluded = false;

    void reset() {
        request.reset();
        response.reset();
        auth.reset();
        // The one per-request fact of `conn` a log line reads: a request refused before it is routed (400,
        // 431) names the connection's peer, never the client a trusted proxy named for the request
        // before it (every protocol did until 0.1.0-alpha.172).
        conn.client_address = {};
        fields = nullptr;
        https_site = nullptr;
        header_node = nullptr;
        header_ending = nullptr;
        coding = 0;
        site_compression = nullptr;
        access_admitted = false;
        compress_excluded = false;
    }
};

// A worker's Streams for its HTTP/1 connections (docs/design-proxy-cost.md, step 4). A connection idle
// for two seconds gives its Stream back with its other buffers and takes one when the client sends again,
// so an idle connection holds none of the Stream's 7,200 bytes (two Headers of 3,208); before
// 0.1.0-alpha.153 each connection held its own for its whole life, 13.8 KB an idle connection where nginx
// holds 0.2. A few are kept for the next wake or the next connection, the rest freed. One worker's, used
// on its thread only, and declared in Worker before its io_context, so the connections the io_context
// destroys at shutdown still have it to give their Streams to.
class StreamSpares {
public:
    static constexpr std::size_t kKept = 16;
    StreamSpares() { kept_.reserve(kKept); }
    StreamSpares(const StreamSpares&) = delete;
    StreamSpares& operator=(const StreamSpares&) = delete;

    std::unique_ptr<Stream> take() {
        if (kept_.empty()) return std::make_unique<Stream>();
        std::unique_ptr<Stream> s = std::move(kept_.back());
        kept_.pop_back();
        return s;
    }
    // Takes a Stream with no request in it (reset after its last one); kept, or freed.
    void give(std::unique_ptr<Stream> s) noexcept {
        if (!s || kept_.size() >= kKept) return;
        s->conn = ConnectionInfo{};  // its next connection's facts are copied in at the lend
        kept_.push_back(std::move(s));  // within the reserved capacity: no allocation
    }
    std::size_t kept() const noexcept { return kept_.size(); }

private:
    std::vector<std::unique_ptr<Stream>> kept_;
};

}  // namespace agensio
