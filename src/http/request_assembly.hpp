// Request assembly from a decoded field section, shared by HTTP/2 (RFC 9113 8.3) and
// HTTP/3 (RFC 9114 4.3): the pseudo-header rules, the field rules of core/fields.hpp run
// once per dynamic-table entry (the entry's mark), the host and cookie bookkeeping, and,
// once the section is complete, the checks that need the whole section, the cookie join,
// the Request's method, target, host and protocol, and the fields of interest by length.
// The connections own the decoding (HPACK or QPACK), the arenas and the error codes;
// this is the one copy of the rules in between (design-http3 section 4).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "core/fields.hpp"
#include "core/headers.hpp"
#include "core/request.hpp"
#include "http/field_codec.hpp"

namespace agensio::http {

struct RequestSeen {
    std::string_view method, scheme, path, authority, host;
    unsigned pseudo = 0;
    bool regular = false, bad = false, overflow = false, host_field = false;
    unsigned cookies = 0;
    std::string_view first_cookie;  // valid during the decode only: copied at the second crumb
    const char* reason = "";

    void reset() noexcept { *this = RequestSeen{}; }
    // The section's bytes moved (decoded into a scratch, kept in the stream's arena).
    void rebase(const char* from, std::size_t len, const char* to) noexcept {
        for (std::string_view* v : {&method, &scheme, &path, &authority, &host}) Headers::rebase_view(*v, from, len, to);
    }
};

// The decode sink for a request's fields. Always returns true: a bad field is recorded
// with its reason and the decode goes on, so the codec's table stays in step with the
// peer's whatever the request was. `cookie` is the stream's join buffer (below).
inline bool sink_field(RequestSeen& seen, Request& req, std::string& cookie, std::string_view n, std::string_view v, codec::Origin o) noexcept {
    if (!n.empty() && n.front() == ':') {
        if (seen.regular) { seen.bad = true; seen.reason = "pseudo-header after a regular field"; return true; }
        std::string_view* slot = n == ":method" ? &seen.method : n == ":scheme" ? &seen.scheme
                               : n == ":path" ? &seen.path : n == ":authority" ? &seen.authority : nullptr;
        if (!slot) { seen.bad = true; seen.reason = "unknown or response pseudo-header"; return true; }
        if (!slot->empty() || (slot == &seen.authority && seen.pseudo & 8)) { seen.bad = true; seen.reason = "duplicate pseudo-header"; return true; }
        // The value's bytes (core/fields.hpp: HTTP/1's rules for a request line and a Host), once
        // per dynamic-table entry like any field's; a static pair is clean by construction.
        if (!o.static_table && !(o.checked && *o.checked)) {
            if (slot == &seen.path) {
                if (!fields::valid_target(v)) { seen.bad = true; seen.reason = ":path with whitespace, a control character, a '#' or a backslash before its query"; return true; }
            } else if (slot == &seen.authority) {
                if (!fields::valid_host(v)) { seen.bad = true; seen.reason = ":authority is not a host and a port"; return true; }
            } else if (slot == &seen.method) {
                if (!fields::valid_method(v)) { seen.bad = true; seen.reason = ":method not a token"; return true; }
            } else if (!fields::valid_scheme(v)) {
                seen.bad = true; seen.reason = ":scheme not a scheme"; return true;
            }
            if (o.checked) *o.checked = 1;
        }
        *slot = v;
        seen.pseudo |= slot == &seen.method ? 1 : slot == &seen.scheme ? 2 : slot == &seen.path ? 4 : 8;
        return true;
    }
    seen.regular = true;
    // The field rules run once per dynamic-table entry (its mark) and not for the syntax
    // of a static pair; the connection-specific rule still runs for those
    // (transfer-encoding is in the static tables).
    if (!(o.checked && *o.checked)) {
        if (!o.static_table) {
            if (!fields::valid_name(n)) { seen.bad = true; seen.reason = "field name not a lower-case token"; return true; }
            if (!fields::valid_value(v)) { seen.bad = true; seen.reason = "field value with a control character or edge whitespace"; return true; }
            if (n.size() == 4 && n == "host" && !fields::valid_host(v)) { seen.bad = true; seen.reason = "host field is not a host and a port"; return true; }
        }
        if (fields::connection_specific(n)) { seen.bad = true; seen.reason = "connection-specific field"; return true; }
        if (n == "te" && v != "trailers") { seen.bad = true; seen.reason = "te other than trailers"; return true; }
        if (o.checked) *o.checked = 1;
    }
    if (n == "host") {
        if (seen.host_field) { seen.bad = true; seen.reason = "duplicate host"; return true; }
        seen.host_field = true;
        seen.host = v;
    }
    if (n == "cookie") {
        // RFC 9113 8.2.3, RFC 9114 4.2.1: a client may send one cookie field per
        // cookie-pair, and browsers do; they are joined with "; " into one field before any
        // handler sees them (the proxy's HTTP/1.1 head, FastCGI's HTTP_COOKIE). The first
        // crumb takes the field's slot; the others go straight into the stream's join
        // buffer, while their bytes are still the decoder's, and count against no field
        // limit. Before 2026-09-27 they were counted here and never stored, so every
        // handler saw the first cookie only and no browser stayed signed in to a proxied
        // application over HTTP/2.
        if (++seen.cookies > 1) {
            try {
                if (seen.cookies == 2) cookie.assign(seen.first_cookie);
                cookie.append("; ").append(v);
            } catch (...) {
                seen.overflow = true;  // no memory for the join: answered as too large a head
            }
            return true;
        }
        seen.first_cookie = v;
    }
    if (!req.headers.add(n, v)) seen.overflow = true;
    return true;
}

// What is wrong with a field of the trailer section, or nullptr: a pseudo-header (RFC 9113 8.1, RFC 9114 4.3), or
// what no field may be (RFC 9113 8.2, RFC 9114 4.2). Trailers are decoded and dropped, but a request with such a
// field is malformed, and an intermediary MUST NOT forward it. Until 0.1.0-alpha.174 nothing looked at them.
[[gnu::cold]] inline const char* trailer_problem(std::string_view n, std::string_view v) noexcept {
    if (!n.empty() && n.front() == ':') return "pseudo-header in the trailers";
    if (!fields::valid_name(n)) return "trailer name not a lower-case token";
    if (!fields::valid_value(v)) return "trailer value with a control character or edge whitespace";
    if (fields::connection_specific(n) || (n == "te" && v != "trailers")) return "connection-specific field in the trailers";
    return nullptr;
}

enum class Assembled {
    ok,
    malformed,           // seen.reason says what; the stream is malformed (RFC 9113 8.1.1, RFC 9114 4.1.2)
    bad_content_length,  // not a number, or over 19 digits
    overflow,            // more fields than a request may have, or more bytes of them: 431
};

// After the decode (and the rebase, when the bytes moved): the rules that need the whole
// section, then the Request filled for the handlers. `cookie` receives the joined cookie
// crumbs when there were several (RFC 9113 8.2.3, RFC 9114 4.2.1). `length_known` and
// `content_length` report a content-length field.
inline Assembled finish_request(RequestSeen& seen, Request& req, std::string& cookie, std::string_view protocol,
                                bool& length_known, std::uint64_t& content_length) {
    // What was read of the request line comes first: the log line of a request refused below names it and
    // goes to its site's log, as over HTTP/1.1. Until 0.1.0-alpha.173 it was filled for a good request
    // only, so a refused one was logged as `"-"` for the listener's default site (the test VPS's report on
    // alpha.172, F1). A part that was missing or not valid is empty (sink_field), and the line says both the
    // method and the path or `"-"`.
    req.method_name = seen.path.empty() ? std::string_view{} : seen.method;
    if (!parse_method(seen.method, req.method)) req.method = Method::other;
    req.target = seen.path;
    req.host = seen.authority.empty() ? seen.host : seen.authority;
    if (seen.overflow) return Assembled::overflow;
    if (!seen.bad) {
        if (seen.method.empty() || seen.scheme.empty() || seen.path.empty()) seen.bad = true, seen.reason = "missing :method, :scheme or :path";
        else if (seen.path == "*" ? seen.method != "OPTIONS" : seen.path.front() != '/') seen.bad = true, seen.reason = ":path not absolute";
        else if (seen.authority.empty() && seen.host.empty()) seen.bad = true, seen.reason = "no :authority and no host";
        else if (!seen.authority.empty() && !seen.host.empty() && seen.authority != seen.host) seen.bad = true, seen.reason = ":authority and host differ";
    }
    if (seen.bad) return Assembled::malformed;
    if (seen.cookies > 1)  // the joined crumbs in the first one's slot, the received order kept
        for (std::size_t i = 0; i < req.headers.size(); ++i)
            if (req.headers[i].name == "cookie") {
                req.headers.set_value(i, cookie);
                break;
            }
    if (!seen.host_field) req.headers.add("host", req.host);  // handlers see HTTP/1's shape (HTTP_HOST)
    req.version_minor = 1;
    req.protocol = protocol;
    req.keep_alive = true;
    req.length = 1;  // "a request exists" for the log on close
    length_known = false;
    content_length = 0;
    for (const HeaderField& f : req.headers) {
        switch (f.name.size()) {  // the fields of interest, by length first
            case 5: if (f.name == "range") req.range = f.value; break;
            case 8: if (f.name == "if-range") req.if_range = f.value; break;
            case 13: if (f.name == "if-none-match") req.if_none_match = f.value; break;
            case 15: if (f.name == "accept-encoding") req.accept_encoding = f.value; break;
            case 17: if (f.name == "if-modified-since") req.if_modified_since = f.value; break;
            case 14:
                if (f.name == "content-length") {
                    std::uint64_t n = 0;
                    if (f.value.empty() || f.value.size() > 19) return Assembled::bad_content_length;
                    for (const char c : f.value) {
                        if (c < '0' || c > '9') return Assembled::bad_content_length;
                        n = n * 10 + static_cast<std::uint64_t>(c - '0');
                    }
                    length_known = true;
                    content_length = n;
                }
                break;
            default: break;
        }
    }
    return Assembled::ok;
}

}  // namespace agensio::http
