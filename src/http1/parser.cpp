#include "http1/parser.hpp"

#include <charconv>
#include <cstring>

#include "core/strings.hpp"

namespace agensio {

namespace {

inline char lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

inline std::string_view trim(std::string_view s) noexcept {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t'))
        ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t'))
        --e;
    return slice(s, b, e - b);
}

// Finds the next line end. Returns the line (without CR/LF) and the index just past it.
// Returns false if no LF is present yet.
inline bool next_line(std::string_view buf, std::size_t pos, std::string_view& line, std::size_t& next) noexcept {
    const char* start = buf.data() + pos;
    const void* lf = std::memchr(start, '\n', buf.size() - pos);
    if (!lf) return false;
    std::size_t lf_idx = static_cast<std::size_t>(static_cast<const char*>(lf) - buf.data());
    std::size_t end = lf_idx;
    if (end > pos && buf[end - 1] == '\r') --end;
    line = slice(buf, pos, end - pos);
    next = lf_idx + 1;
    return true;
}

inline bool is_tchar(unsigned char c) noexcept {
    if (c >= 'a' && c <= 'z') return true;
    if (c >= 'A' && c <= 'Z') return true;
    if (c >= '0' && c <= '9') return true;
    switch (c) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

// A Host value's bytes (RFC 9110 7.2: uri-host [ ":" port ]): nothing a path, a quote or markup would
// take, no whitespace or control character. The same rule for the authority of an absolute-form target.
inline bool host_bytes_ok(std::string_view v) noexcept {
    for (unsigned char c : v)
        if (c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '"' || c == '<' || c == '>') return false;
    return true;
}

enum class Absolute { other, done, bad, full };

// The absolute-form of a request-target (RFC 9112 3.2.2), "http://b.test/x?y": a server MUST accept it,
// and an origin server MUST ignore the Host field and use the target's host instead. The authority takes
// Host's place wherever a reader looks (Request::host, and the Host field the handlers pass on as
// HTTP_HOST or to an origin), so the site chosen and the host the application is told never differ, and
// the target becomes its origin-form, the one routing, the logs, the fail2ban filters and an origin read.
// Only http and https (RFC 9110 4.2); any other target is left as it came (CONNECT's authority-form,
// or what the router refuses). 400: userinfo (RFC 9110 4.2.4), an empty host with a port or without
// (RFC 9110 4.2.1: a recipient MUST reject it; "http://:8080/" chose no site and was a 421 until
// 0.1.0-alpha.150, the alpha.149 report's F3), a byte Host refuses, and an empty path before a query or
// fragment, the one form whose origin-form ("/?q") is not in the buffer (RFC 9110 4.2.3: clients send
// the normal form, "/"). Until 0.1.0-alpha.149 every absolute-form target was 400 (the alpha.148
// report, F5). An HTTP/1.1 request without a Host field gets none here, so the dispatcher answers it
// the 400 an origin-form one gets (RFC 9112 3.2); until 0.1.0-alpha.150 the parser refused it, and the
// connection logged a request line that "did not parse" (the alpha.149 report's note).
Absolute absolute_form(Request& out, std::size_t host_index) noexcept {
    std::string_view t = out.target;
    if (t.size() > 7 && iequals(slice(t, 0, 7), "http://")) t.remove_prefix(7);
    else if (t.size() > 8 && iequals(slice(t, 0, 8), "https://")) t.remove_prefix(8);
    else return Absolute::other;
    const std::size_t end = t.find_first_of("/?#");
    const std::string_view authority = slice(t, 0, end == std::string_view::npos ? t.size() : end);
    if (authority.empty() || authority.front() == ':' || authority.find('@') != std::string_view::npos || !host_bytes_ok(authority))
        return Absolute::bad;
    // No path: the normal form "/" (RFC 9110 4.2.3), the second slash of "//" before the authority, so the
    // target is a view of the request's bytes as every view the parser returns is (fuzz_parser's rule;
    // until 0.1.0-alpha.150 it was a string literal, harmless, and the fuzzer's assertion stopped on it).
    std::string_view path = end == std::string_view::npos ? std::string_view(t.data() - 1, 1) : slice(t, end);
    if (path[0] != '/') return Absolute::bad;
    out.target = path;
    if (host_index != Headers::kCapacity) {
        out.host = authority;
        out.headers.set_value(host_index, authority);
    } else if (out.version_minor == 0) {  // HTTP/1.0 may omit Host: the field is added, handlers see HTTP/1.1's shape
        out.host = authority;
        if (!out.headers.add("host", authority)) return Absolute::full;
    }
    return Absolute::done;
}

}  // namespace

bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return true;
}

bool has_token(std::string_view value, std::string_view token) noexcept {
    std::size_t i = 0;
    while (i < value.size()) {
        std::size_t j = value.find(',', i);
        if (j == std::string_view::npos) j = value.size();
        if (iequals(trim(slice(value, i, j - i)), token)) return true;
        i = j + 1;
    }
    return false;
}

ParseStatus parse_request(std::string_view buf, Request& out) noexcept {
    out.reset();
    std::size_t pos = 0;
    std::string_view line;
    std::size_t next = 0;

    // Tolerate leading CRLFs (RFC 7230 3.5).
    while (pos < buf.size() && (buf[pos] == '\r' || buf[pos] == '\n'))
        ++pos;

    if (!next_line(buf, pos, line, next)) return ParseStatus::incomplete;

    // request-line = method SP request-target SP HTTP-version
    std::size_t sp1 = line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) return ParseStatus::bad_request;
    std::size_t sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos || sp2 == sp1 + 1) return ParseStatus::bad_request;

    out.method_name = slice(line, 0, sp1);
    for (unsigned char c : out.method_name)
        if (!is_tchar(c)) return ParseStatus::bad_request;
    if (!parse_method(out.method_name, out.method)) out.method = Method::other;

    out.target = slice(line, sp1 + 1, sp2 - sp1 - 1);
    for (unsigned char c : out.target)  // '#': no form of a target has a fragment (RFC 9112 3.2); core/fields.hpp's rule
        if (c <= 0x20 || c == 0x7f || c == '#') return ParseStatus::bad_request;

    std::string_view version = slice(line, sp2 + 1);
    if (version.size() != 8 || slice(version, 0, 5) != "HTTP/" || version[6] != '.') return ParseStatus::bad_request;
    if (version[5] != '1') return ParseStatus::version_not_supported;
    if (version[7] == '1') out.version_minor = 1;
    else if (version[7] == '0') out.version_minor = 0;
    else return ParseStatus::version_not_supported;

    pos = next;
    std::size_t header_count = 0;
    bool seen_host = false, seen_content_length = false, seen_transfer_encoding = false;
    std::size_t host_index = Headers::kCapacity;  // the Host field's place, for an absolute-form target
    std::string_view content_length;
    for (;;) {
        if (!next_line(buf, pos, line, next)) return ParseStatus::incomplete;
        pos = next;
        if (line.empty()) break;  // end of head
        if (++header_count > kMaxHeaderCount) return ParseStatus::too_many_headers;

        // obs-fold (RFC 9112 5.2) and bare CR (RFC 9112 2.2) are rejected outright.
        if (line[0] == ' ' || line[0] == '\t') return ParseStatus::bad_request;
        if (std::memchr(line.data(), '\r', line.size()) != nullptr) return ParseStatus::bad_request;

        std::size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return ParseStatus::bad_request;
        std::string_view name = slice(line, 0, colon);
        for (unsigned char c : name)
            if (!is_tchar(c)) return ParseStatus::bad_request;  // also rejects whitespace before the colon
        std::string_view value = trim(slice(line, colon + 1));
        if (!out.headers.add(name, value)) return ParseStatus::too_many_headers;
        for (unsigned char c : value)
            if ((c < 0x20 && c != '\t') || c == 0x7f) return ParseStatus::bad_request;  // field-value: no CTLs

        switch (lower(name[0])) {
            case 'a':
                if (iequals(name, "accept-encoding")) out.accept_encoding = value;
                break;
            case 'h':
                if (iequals(name, "host")) {
                    if (seen_host) return ParseStatus::bad_request;  // RFC 9112 3.2: exactly one Host
                    seen_host = true;
                    if (!host_bytes_ok(value)) return ParseStatus::bad_request;
                    host_index = out.headers.size() - 1;
                    out.host = value;
                }
                break;
            case 'c':
                if (iequals(name, "connection")) out.connection = value;
                else if (iequals(name, "content-length")) {
                    if (value.empty() || value.size() > kMaxContentLengthDigits) return ParseStatus::bad_request;
                    bool nonzero = false;
                    for (unsigned char c : value) {
                        if (c < '0' || c > '9') return ParseStatus::bad_request;
                        if (c != '0') nonzero = true;
                    }
                    // Duplicates are only tolerated when identical (RFC 9110 8.6).
                    if (seen_content_length && value != content_length) return ParseStatus::bad_request;
                    seen_content_length = true;
                    content_length = value;
                    if (nonzero) {
                        out.has_body = true;
                        auto r = std::from_chars(value.data(), value.data() + value.size(), out.content_length);
                        if (r.ec != std::errc() || r.ptr != value.data() + value.size())
                            return ParseStatus::bad_request;
                    }
                }
                break;
            case 'e':
                if (iequals(name, "expect") && out.version_minor >= 1) {  // ignored on HTTP/1.0 (RFC 9110 10.1.1)
                    if (!iequals(value, "100-continue")) return ParseStatus::expectation_failed;
                    out.expect_continue = true;
                }
                break;
            case 'i':
                if (iequals(name, "if-none-match")) out.if_none_match = value;
                else if (iequals(name, "if-modified-since")) out.if_modified_since = value;
                else if (iequals(name, "if-range")) out.if_range = value;
                break;
            case 'r':
                if (iequals(name, "range")) out.range = value;
                break;
            case 't':
                if (iequals(name, "transfer-encoding")) {
                    if (out.version_minor == 0) return ParseStatus::bad_request;  // not defined for HTTP/1.0
                    if (seen_transfer_encoding) return ParseStatus::bad_request;
                    seen_transfer_encoding = true;
                    // Only a lone "chunked" is implemented; anything else (gzip, "chunked, x",
                    // "x, chunked") is 501 (RFC 9112 6.1), never silently accepted.
                    if (!iequals(value, "chunked")) return ParseStatus::unsupported_transfer_encoding;
                    out.chunked = true;
                    out.has_body = true;
                }
                break;
            default:
                break;
        }
    }
    // Both framing headers present is the request-smuggling signature (RFC 9112 6.1).
    if (seen_content_length && seen_transfer_encoding) return ParseStatus::bad_request;
    if (out.target[0] != '/') {  // the absolute-form (one test on the hot path: origin-form starts with '/')
        switch (absolute_form(out, host_index)) {
            case Absolute::other: break;
            case Absolute::done: break;
            case Absolute::bad: return ParseStatus::bad_request;
            case Absolute::full: return ParseStatus::too_many_headers;
        }
    }

    if (out.version_minor == 1) out.keep_alive = !has_token(out.connection, "close");
    else out.keep_alive = has_token(out.connection, "keep-alive");
    out.length = pos;
    return ParseStatus::complete;
}

namespace {
struct MethodName {
    std::string_view name;
    Method method;
};
// Ordered by frequency; also the Allow header order below.
constexpr MethodName kMethods[] = {
    {"GET", Method::get},     {"HEAD", Method::head},       {"POST", Method::post},
    {"PUT", Method::put},     {"DELETE", Method::del},      {"PATCH", Method::patch},
    {"OPTIONS", Method::options}, {"TRACE", Method::trace}, {"CONNECT", Method::connect},
};
}  // namespace

bool parse_method(std::string_view name, Method& out) noexcept {
    for (const auto& m : kMethods)
        if (m.name == name) {
            out = m.method;
            return true;
        }
    return false;
}

std::string allow_header(MethodSet set) {
    std::string out;
    for (const auto& m : kMethods) {
        if (!(set & method_bit(m.method))) continue;
        if (!out.empty()) out.append(", ");
        out.append(m.name);
    }
    return out;
}

}  // namespace agensio
