// Field rules shared by HTTP/2 (RFC 9113 section 8.2) and HTTP/3 (RFC 9114 section 4.2):
// what a name may look like, what a value may contain, and which fields belong to the
// connection and must not appear at all. HTTP/1 has its own rules in its parser (the
// syntax differs: case-insensitive names, obs-fold); these are applied while an HPACK or
// QPACK block is decoded, so nothing invalid ever reaches a handler, php-fpm or an origin
// (the 2021 HTTP/2-to-HTTP/1.1 smuggling class is exactly a line break in a value).
#pragma once

#include <asio/error_code.hpp>
#include <asio/ip/address_v6.hpp>
#include <string_view>

#include "core/headers.hpp"

namespace agensio::fields {

// A token's character, either case (RFC 9110 5.6.2): a method's, a field name's.
inline bool is_tchar(unsigned char c) noexcept {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+': case '-': case '.':
        case '^': case '_': case '`': case '|': case '~':
            return true;
        default: return false;
    }
}

// RFC 9110 token characters, lower-case letters only (RFC 9113 8.2.1: an upper-case
// letter makes the field malformed). A pseudo-header's ':' is handled by the caller.
inline bool valid_name(std::string_view name) noexcept {
    if (name.empty()) return false;
    for (const unsigned char c : name) {
        if (c >= 'a' && c <= 'z') continue;
        if (c >= '0' && c <= '9') continue;
        switch (c) {
            case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+': case '-': case '.':
            case '^': case '_': case '`': case '|': case '~':
                continue;
            default: return false;
        }
    }
    return true;
}

// A name an application is given: letters, digits and '-'. A token may hold more (RFC 9110 5.6.2), but CGI's variables
// (RFC 3875 4.1.18), and Rack, WSGI and PHP after them, make a '_' of a '-', and PHP one of a '.' too: "Client_IP" and
// "Client.IP" were HTTP_CLIENT_IP, around the "Client-IP" that agensio, or a proxy in front of it, drops or writes
// itself. RFC 9110 17.10 asks for a mapping that is unambiguous and names the removal of such a field; nginx removes the
// same ones (ignore_invalid_headers on, underscores_in_headers off). FastCGI, CGI and the proxy ask this before they
// pass a field on: the '_' since 0.1.0-alpha.74, every other character since alpha.173.
inline bool plain_name(std::string_view name) noexcept {
    for (const unsigned char c : name)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
    return true;
}

// A value by HTTP/1's rule for one (`http1/parser.cpp`, RFC 9110 5.5): no control character but
// a tab, no DEL, anywhere; and no leading or trailing space or tab (RFC 9113 8.2.1). RFC 9113
// 8.2.1 requires refusing NUL, CR and LF and asks for 5.5's whole rule (SHOULD); RFC 9114 4.1.2
// makes any invalid character malformed. 5.5 lets a recipient keep the other control characters
// only where no downstream HTTP parser reads the value, and agensio hands values on to php-fpm,
// to an origin's HTTP/1.1 parser and to CGI scripts. Until 0.1.0-alpha.147 only NUL, CR and LF
// were refused, so a value HTTP/1 answers 400 reached the application over HTTP/2 and HTTP/3.
inline bool valid_value(std::string_view value) noexcept {
    for (const unsigned char c : value)
        if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
    if (!value.empty() && (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' || value.back() == '\t'))
        return false;
    return true;
}

// The pseudo-headers and `host`. Their values are field values like any other (RFC 9113 8.2.1,
// RFC 9114 4.2) and more: they are what HTTP/1 carries in its request line and its Host field,
// and what agensio writes there for an origin (RFC 9113 10.3, RFC 9114 10.3, the intermediary
// encapsulation attacks). An HPACK or QPACK string holds any byte; a request line holds no
// space and no control character, so the rule here is the HTTP/1 parser's own
// (`http1/parser.cpp`), byte for byte, held equal by the unit test: nothing reaches a handler
// over HTTP/2 or HTTP/3 that HTTP/1 could not have carried. Until 0.1.0-alpha.146 these four
// were stored as they came and the target was looked at only up to its "?".

// A request target, over HTTP/1 too (`parse_request` asks this one): no space, no control character, no DEL. No '#',
// which no form of a target has (RFC 9112 3.2, RFC 9113 8.3.1; a client keeps the fragment to itself, RFC 9110 7.1).
// No '\\' before the query (RFC 3986 3.3): a program that reads an address as a browser does takes it for a '/', and a
// browser never sends one there; in a query it does. RFC 9112 3 asks a recipient to refuse such a line rather than
// correct it, since it may be made to pass a filter on the way: until 0.1.0-alpha.169 the site's rules judged one path
// and an application could read another. The other bytes a URI has no place for ('"', '<', '|', beyond ASCII) lead a
// path nowhere else and pass; a browser sends a '|' as it is. A path that begins with "//" is a valid one (RFC 9110 4.1).
inline bool valid_target(std::string_view value) noexcept {
    bool query = false;
    for (const unsigned char c : value) {
        if (c <= 0x20 || c == 0x7f || c == '#' || (c == '\\' && !query)) return false;
        if (c == '?') query = true;
    }
    return true;
}

// What a Host's brackets may hold: an IPv6 address (RFC 3986 3.2.2; of its IPvFuture no version is defined). The
// characters are looked at first because the parser behind make_address_v6 takes a scope too ("%eth0"), which a URI has
// not, and stops at a NUL. Out of line: a browser sends a name.
[[gnu::cold, gnu::noinline]] inline bool valid_ipv6(std::string_view text) noexcept {
    char buf[46];  // the longest text of one and its end (INET6_ADDRSTRLEN)
    if (text.size() >= sizeof buf || text.find_first_not_of("0123456789abcdefABCDEF:.") != std::string_view::npos) return false;
    buf[text.copy(buf, text.size())] = '\0';
    asio::error_code ec;
    (void)asio::ip::make_address_v6(buf, ec);
    return !ec;
}

// Host and :authority: a name or an address, then a port of digits, which may be empty: uri-host [ ":" port ] (RFC 9110
// 7.2, RFC 3986 3.2.2 and 3.2.3). No userinfo (RFC 9113 8.3.1, RFC 9114 4.3.1), and brackets hold an IPv6 address alone
// (before 0.1.0-alpha.174 its characters were enough: "[cafe.de]" was served as cafe.de).
// The router takes the name up to the port and an application the whole value, so what stands behind a name must be a
// port: before 0.1.0-alpha.173 "shop.test:@evil.test" was served as shop.test and a link built from it led to evil.test.
// A name is held to the bytes that end a host, a quote or a line; what a name may hold beyond those is the DNS's matter.
inline bool valid_host(std::string_view value) noexcept {
    std::size_t i = 0;
    if (!value.empty() && value.front() == '[') {
        i = value.find(']');
        if (i == std::string_view::npos || !valid_ipv6(value.substr(1, i - 1))) return false;
        if (++i < value.size() && value[i] != ':') return false;
    } else {
        for (; i < value.size() && value[i] != ':'; ++i) {
            const unsigned char c = static_cast<unsigned char>(value[i]);
            if (c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '"' || c == '<' || c == '>' || c == '@') return false;
        }
    }
    while (++i < value.size())
        if (value[i] < '0' || value[i] > '9') return false;
    return true;
}

// :method: a token (RFC 9110 9.1), either case.
inline bool valid_method(std::string_view value) noexcept {
    for (const unsigned char c : value)
        if (!is_tchar(c)) return false;
    return true;
}

// :scheme: a letter, then letters, digits, "+", "-", "." (RFC 3986 3.1).
inline bool valid_scheme(std::string_view value) noexcept {
    for (std::size_t i = 0; i < value.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) continue;
        if (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) continue;
        return false;
    }
    return true;
}

// Connection-specific fields are malformed in HTTP/2 and HTTP/3 (RFC 9113 8.2.2). `te` is
// allowed only with the value "trailers" (checked by the caller).
inline bool connection_specific(std::string_view name) noexcept {
    switch (name.size()) {
        case 7: return name == "upgrade";
        case 10: return name == "connection" || name == "keep-alive";
        case 16: return name == "proxy-connection";
        case 17: return name == "transfer-encoding";
        default: return false;
    }
}

// Whether an Upgrade field (RFC 9110 7.8: protocol names, each with a version after a "/" or without one) names a
// protocol that carries HTTP requests of its own: HTTP itself, h2c and h2 (HTTP/2), or TLS (RFC 2817), with HTTP inside.
// Behind an application's 101 agensio only copies bytes, so such requests would reach the application past the site's
// rules, its passwords and its log. Every word of the value is looked at, whatever stands between them: the application
// may read the list its own way.
inline bool upgrade_carries_http(std::string_view value) noexcept {
    while (!value.empty()) {
        std::size_t n = 0;
        while (n < value.size() && is_tchar(static_cast<unsigned char>(value[n]))) ++n;
        for (const std::string_view name : {"h2c", "h2", "http", "tls"})
            if (Headers::iequals(value.substr(0, n), name)) return true;
        value.remove_prefix(n < value.size() ? n + 1 : n);
    }
    return false;
}

}  // namespace agensio::fields
