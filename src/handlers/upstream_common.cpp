#include "handlers/upstream_common.hpp"
#include "compress.hpp"
#include "handlers/compress_answer.hpp"
#include "handlers/compressed_body.hpp"

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <string>
#include <system_error>

#include "core/private_cache.hpp"
#include "core/response_fields.hpp"
#include "core/site_notices.hpp"
#include "core/strings.hpp"
#include "response.hpp"
#include "upstream/http_head.hpp"

namespace agensio {

std::string surplus_line(std::string_view what, std::uint64_t declared, std::uint64_t sent) {
    return std::string(what) + ": the script declared Content-Length " + std::to_string(declared) + " and sent " +
           std::to_string(sent) + " bytes; the answer was cut to " + std::to_string(declared);
}

void upstream_error(Stream& s, int status, std::string_view retry_after) {
    Response& r = s.response;
    r.reset();
    const ErrorPage& page = error_page(status);
    r.status = status;
    r.keep_alive = s.request.keep_alive;
    r.head = s.request.method == Method::head;
    r.prebuilt_headers = page.headers;
    r.prebuilt_h2 = page.h2_headers;
    r.prebuilt_h3 = page.h3_headers;
    r.content_type = "text/html; charset=utf-8";
    if (!retry_after.empty()) r.headers.add("Retry-After", retry_after);
    r.body = MemoryBody{page.body};
}

namespace {

struct BodyReader {
    static void step(Stream& s, UpstreamBodyInput& body, std::size_t memory_max, std::vector<char>& chunk,
                     std::shared_ptr<void> holder, std::function<void(bool)> then) {
        StreamBody* src = s.request.body;
        src->async_read(chunk.data(), chunk.size(),
                        [&s, &body, memory_max, &chunk, holder, then = std::move(then)](std::error_code ec,
                                                                                      std::size_t n) mutable {
                            if (ec) return;  // the connection closed itself; nothing to answer
                            if (n == 0) {
                                then(true);
                                return;
                            }
                            body.size += n;
                            if (body.spill.is_open() || body.memory.size() + n > memory_max) {
                                if (!body.spill.is_open()) body.spill = File::temporary();
                                if (!body.spill.is_open() || !body.spill.append(chunk.data(), n)) {
                                    upstream_error(s, 502);
                                    s.response.upstream = "spill_error";
                                    then(false);
                                    return;
                                }
                            } else {
                                body.memory.append(chunk.data(), n);
                            }
                            step(s, body, memory_max, chunk, std::move(holder), std::move(then));
                        });
    }
};

}  // namespace

void collect_request_body(Stream& s, UpstreamBodyInput& body, std::size_t memory_max, std::vector<char>& chunk,
                          std::shared_ptr<void> holder, std::function<void(bool)> then) {
    chunk.resize(64 * 1024);
    BodyReader::step(s, body, memory_max, chunk, std::move(holder), std::move(then));
}

namespace {

// Whether a host or a folder's name ends where `rest` begins (RFC 3986 3.2, 3.3).
bool name_ends(std::string_view rest) { return rest.empty() || rest.front() == '/' || rest.front() == '?' || rest.front() == '#'; }

// "http(s)://<origin address><rewrite prefix>rest" -> "<scheme>://<host><proxied_folder>rest".
// The scheme is the origin's: an https origin's redirects name https (before 2026-10-09 they were
// never rewritten, its key carrying the scheme). Without a URI part the origin was asked the path
// untouched, so its root is the site's root and the path stays as it is, nginx's proxy_redirect
// default for a proxy_pass without a URI (before alpha.62 the location's prefix was added again:
// /app/app/landing, the alpha.61 report). The URI part is a folder by whole segments, as a location's
// path is (Router::covers): "/v2" and "/v2?x" name the folder "/v2/", "/v2x" and the origin's own root
// do not; what follows the folder goes out as the origin wrote it.
bool rewrite_location(std::string& out, std::string_view value, const Stream& s, const LocationConfig& loc) {
    const bool tls = value.starts_with("https://");
    if (!tls && !value.starts_with("http://")) return false;
    std::string_view rest = value.substr(tls ? 8 : 7);
    std::size_t authority = 0;  // the origin's authority at the start of `rest`, its length; 0 for none
    for (const auto& a : loc.proxy.addresses)
        if (!a.unix && a.tls == tls && rest.starts_with(a.authority())) authority = a.authority().size();
    // The name given to the origin as its Host (host = "<name>"): the origin builds its absolute
    // redirects from it, so a Location naming it points at the origin too, either scheme (alpha.71;
    // nginx and Apache rewrite only the upstream's own URL unless told another name).
    const std::string_view named = loc.proxy.host;
    if (authority == 0 && named != "pass" && named != "upstream" && !named.empty() && rest.size() >= named.size() &&
        Headers::iequals(rest.substr(0, named.size()), named))
        authority = named.size();
    if (authority == 0) return false;
    rest.remove_prefix(authority);
    if (!name_ends(rest)) return false;  // a longer host name
    const std::string_view scheme = s.conn.tls || s.conn.forwarded_https ? "https://" : "http://";
    if (loc.proxy.rewrite.empty()) {
        out.append(scheme).append(s.request.host);
        if (!rest.starts_with('/')) out.push_back('/');
        out.append(rest);
        return true;
    }
    const std::string_view here = loc.proxied_folder();
    std::string_view folder = loc.proxy.rewrite;
    folder.remove_suffix(1);  // the loader ends it with a '/'
    if (!rest.starts_with(folder) || !name_ends(rest.substr(folder.size()))) return false;  // outside the mapped folder: leave it
    rest.remove_prefix(folder.size());
    if (here.back() == '/' && rest.starts_with('/')) rest.remove_prefix(1);
    out.append(scheme).append(s.request.host).append(here).append(rest);
    return true;
}

// hsts_narrows_application (docs/redirects.md 4.1): the site's hsts replaces the application's own,
// and one that committed browsers to more is noted, once per generation of the site, so nobody
// weakens it unknowingly. A weaker or equal one is judged again on later answers.
void note_hsts_narrowed(const SiteFields& f, std::string_view app, ErrorLog* log) {
    if (!hsts_stronger(app, f.hsts) || f.hsts_noted.done.exchange(true, std::memory_order_relaxed)) return;
    if (site_notices().note("hsts_narrows_application", f.site, app, std::time(nullptr)) && log && log->enabled(LogLevel::warn))
        log->warn(f.site + ": the application sent Strict-Transport-Security: " + std::string(app) + ", stronger than the site's hsts (" + f.hsts +
                  "), which replaced it; set the site's hsts to the value meant, or hsts = \"application\" to let the application's through (docs/redirects.md 4.1)");
}

// The HSTS a site's application sends where agensio replaces or removes it, noted once per generation
// of the site: a managed site's next change of hsts counts it (docs/redirects.md 4.5) and site_show
// names it. Where it goes out unchanged, health's own request reads it (control/probe.hpp).
void note_application_hsts(const SiteFields& f, std::string_view app) {
    if (!f.application_noted.done.exchange(true, std::memory_order_relaxed))
        site_notices().note("hsts_from_application", f.site, app, std::time(nullptr));
}

bool hidden(std::string_view name, const LocationConfig& loc) {
    for (const auto& h : loc.proxy.hide)
        if (Headers::iequals(h, name)) return true;
    return false;
}

}  // namespace

bool upgrade_location(std::string& out, std::string_view value, const SiteConfig& site) {
    if (value.size() < 8 || !Headers::iequals(value.substr(0, 7), "http://")) return false;
    const std::string_view rest = value.substr(7);
    const std::size_t end = std::min(rest.find_first_of("/?#"), rest.size());
    const std::string_view authority = rest.substr(0, end);
    std::string_view host = authority;
    if (const std::size_t colon = authority.rfind(':'); colon != std::string_view::npos) {
        const std::string_view port = authority.substr(colon + 1);
        host = authority.substr(0, colon);
        if (port != "80" && port != std::to_string(site.https_port)) return false;  // another service's port
    }
    bool named = false;
    for (const auto& n : site.server_names) named = named || (n != "*" && Headers::iequals(n, host));
    if (!named) return false;
    out.append("https://").append(host);
    if (site.https_port != 443) out.append(":").append(std::to_string(site.https_port));
    out.append(rest.substr(end));
    return true;
}

// A Vary value names Accept-Encoding already (case-insensitive, as a member of the list).
static bool vary_lists_accept_encoding(std::string_view v) noexcept {
    std::size_t i = 0;
    while (i <= v.size()) {
        std::size_t j = v.find(',', i);
        if (j == std::string_view::npos) j = v.size();
        std::string_view m = v.substr(i, j - i);
        while (!m.empty() && (m.front() == ' ' || m.front() == '\t')) m.remove_prefix(1);
        while (!m.empty() && (m.back() == ' ' || m.back() == '\t')) m.remove_suffix(1);
        if (Headers::iequals(m, "accept-encoding") || m == "*") return true;
        i = j + 1;
    }
    return false;
}

void apply_upstream_result(Stream& s, UpstreamResult& res, std::unique_ptr<StreamBody> source, const char* log_name,
                           const LocationConfig& loc, ErrorLog* log, asio::io_context* ctx) {
    Response& r = s.response;
    const bool proxied = loc.kind == HandlerKind::proxy;
    r.reset();
    r.status = res.status;
    r.keep_alive = s.request.keep_alive;
    r.head = s.request.method == Method::head;
    r.upstream = log_name;
    // Head: every upstream field except the ones the writer owns (framing, connection) and
    // the ones we set ourselves (Server, Date), as nginx hides them by default.
    const bool no_body_status = res.status == 204 || res.status == 304 || res.status < 200;
    // A password-protected path (core/private_cache.hpp): the answer is never one a shared cache
    // may keep, whatever the application said; an open path pays one test per field.
    const bool guarded = s.auth.protected_path;
    // The site's hsts replaces the application's own (docs/redirects.md 4.1): one field, the site's;
    // hsts = "none" removes it (4.2).
    const bool site_hsts = s.fields && (!s.fields->hsts.empty() || s.fields->strip_hsts);
    // The site's [[site.response_headers]] for the path (docs/headers.md 2), decided here, in the loop
    // that reads every field the application sent: set and remove drop its copies, a copy answers a
    // default, then the rules' own lines, then the guards. Never on a 1xx.
    const HeaderSet* rules = s.header_node && res.status >= 200
                                 ? (response_fields::success(res.status) ? &s.header_node->success : &s.header_node->other)
                                 : nullptr;
    if (rules && rules->empty()) rules = nullptr;
    // A rule's cache decision reads what the answer says to caches first (docs/headers.md 2.4): the
    // application's restrictions stand, and an answer that is one user's gets no shared lifetime.
    response_fields::Upstream seen;
    if (rules && rules->cache_watch && !guarded) {
        for (const HeaderField& h : res.headers)
            if (!(proxied && hidden(h.name, loc))) response_fields::note_cache(*rules, h.name, h.value, seen);
        seen.personal = seen.personal || !s.request.headers.get("authorization").empty();
        response_fields::settle(*rules, seen);
    }
    r.fields_decided = true;
    // response_compression (docs/design-compression.md 6): the fields the decision reads, gathered in
    // one pass the loop below repeats; a site without the key pays one null test. A buffered answer
    // that qualifies is compressed whole after the loop; its ETag is weakened and Vary merged inside it.
    compress_answer::Answer ca;
    ca.status = res.status;
    ca.body_size = res.streamed ? 0 : res.body_size;
    ca.streamed = res.streamed;
    ca.in_file = res.spill.is_open();
    ca.head = s.request.method == Method::head;
    if (s.site_compression) {
        for (const HeaderField& h : res.headers) {
            if (Headers::iequals(h.name, "content-type")) ca.content_type = h.value;
            else if (Headers::iequals(h.name, "content-encoding")) ca.content_encoding = h.value;
            else if (Headers::iequals(h.name, "cache-control")) ca.cache_control = h.value;
            else if (Headers::iequals(h.name, "content-range")) ca.content_range = true;
            else if (res.streamed && Headers::iequals(h.name, "content-length") && !h.value.empty() &&
                     h.value.size() <= 19 && h.value.find_first_not_of("0123456789") == std::string_view::npos) {
                ca.length_known = true;  // a stream measured by the length it declares (min_size); 19 digits fit
                ca.body_size = 0;
                for (const char c : h.value) ca.body_size = ca.body_size * 10 + static_cast<std::uint64_t>(c - '0');
            }
        }
        ca.streams_ok = compress_answer::streams_unknown_length(s.request);
    }
    compress_answer::Reason why = compress_answer::decide(s, ca);
    // The coding is the client's choice among the site's, made once at routing (Stream::coding). A
    // HEAD gets the GET's negotiation (docs/design-compression.md 8): the same head, nothing to compress.
    const Encoding coding = static_cast<Encoding>(s.coding);
    // An answer compressed in pieces takes its encoder now, before the head is written: past the
    // worker's budget it goes out as it came, its ETag strong, its Vary kept (design 6, decision 11).
    // An event stream gets the small encoder of a stream held open (StreamEncoder::Kind::events).
    StreamEncoder pieces;
    if (why == compress_answer::Reason::pieces) {
        const auto* settings = static_cast<const CompressionConfig*>(s.site_compression);
        const auto kind = compress_answer::is_event_stream(ca.content_type) ? StreamEncoder::Kind::events : StreamEncoder::Kind::answer;
        if (!pieces.begin(coding, compress_answer::level_for(*settings, coding), kind, padding_length(), res.streamed ? 0 : res.body_size))
            why = compress_answer::Reason::budget;
    }
    const bool compressing = why == compress_answer::Reason::compress || why == compress_answer::Reason::pieces || why == compress_answer::Reason::head;
    // An answer that could have been compressed for another client gets Vary too (RFC 9110 12.5.5):
    // one for a client without an acceptable coding, a HEAD, one the application compressed itself
    // (PHP's zlib layer leaves Vary off the identity variant), one under min_size, one whose client's
    // protocol cannot take it in pieces, one past the worker's budget.
    const bool vary = s.site_compression && (compressing || why == compress_answer::Reason::no_accept || why == compress_answer::Reason::head ||
                                             why == compress_answer::Reason::already_encoded || why == compress_answer::Reason::no_streaming ||
                                             why == compress_answer::Reason::budget || (why == compress_answer::Reason::size && ca.body_size > 0));
    bool vary_seen = false;
    const bool rewrite = proxied && loc.proxy.rewrite_redirects;
    std::string kept;  // the application's Cache-Control directives a protected answer keeps
    r.scratch.reserve(res.head.size() + 64);
    // The application's Content-Length is the body's on a GET (written below from what was
    // collected) and the GET's length on a HEAD, kept when it is a number (RFC 9110 8.6).
    std::string_view app_length;
    // What the application said of its own connection stays there. Upgrade alone goes on where it is what the answer
    // says, in a 101 and a 426 (RFC 9110 7.8, 15.5.22), named by a Connection of ours. Before 0.1.0-alpha.175 only
    // Connection, Keep-Alive and Transfer-Encoding were taken out, and no field that Connection names.
    const http::HopFields hop(res.headers);
    const bool upgrade = res.upgraded || (res.status == 426 && res.headers.contains("upgrade"));
    for (const HeaderField& h : res.headers) {
        if (Headers::iequals(h.name, "content-length")) {
            if (ca.head && !h.value.empty() && h.value.find_first_not_of("0123456789") == std::string_view::npos) app_length = h.value;
            continue;
        }
        if (Headers::iequals(h.name, "server") || Headers::iequals(h.name, "date") ||
            (hop.has(h.name) && !(upgrade && Headers::iequals(h.name, "upgrade"))))
            continue;
        // A field the proxy hides is gone before anything looks at it: no rule's default takes it for
        // the application's copy (before 2026-10-18 a hidden field and a default on it sent neither),
        // and neither the password guard nor the HSTS notes read it.
        if (proxied && hidden(h.name, loc)) continue;
        if (site_hsts && Headers::iequals(h.name, "strict-transport-security")) {
            if (!s.fields->hsts.empty() && h.value != s.fields->hsts && !s.fields->hsts_noted.done.load(std::memory_order_relaxed))
                note_hsts_narrowed(*s.fields, h.value, log);
            // Replaced or removed, but known: a managed site's next change counts it (docs/redirects.md 4.5).
            if (!s.fields->application_noted.done.load(std::memory_order_relaxed)) note_application_hsts(*s.fields, h.value);
            continue;
        }
        if (rules && !response_fields::keep_upstream(*rules, h.name, guarded, seen)) continue;
        if (guarded) {
            if (Headers::iequals(h.name, "cache-control")) {
                private_cache::keep_directives(h.value, kept);
                continue;
            }
            if (private_cache::shared_only_field(h.name)) continue;
        }
        if (s.site_compression) {
            if (vary && Headers::iequals(h.name, "vary")) {  // merged into the application's one field
                vary_seen = true;
                r.scratch.append("Vary: ").append(h.value);
                if (!vary_lists_accept_encoding(h.value)) r.scratch.append(", Accept-Encoding");
                r.scratch.append("\r\n");
                continue;
            }
            if (Headers::iequals(h.name, "content-encoding") && Headers::iequals(h.value, "identity")) continue;  // the application's opt-out, dropped (RFC 9110 8.4)
            if (compressing) {
                if (Headers::iequals(h.name, "etag") && !(h.value.size() >= 2 && h.value[0] == 'W' && h.value[1] == '/')) {
                    r.scratch.append("ETag: W/").append(h.value).append("\r\n");  // the coded representation shares it: weak (RFC 9110 8.8.1)
                    continue;
                }
                if (Headers::iequals(h.name, "accept-ranges") || Headers::iequals(h.name, "content-md5")) continue;  // of the identity bytes
            }
        }
        // A Location naming the origin is the site's (proxy.redirects); one naming the site over
        // http:// on a site whose plain HTTP redirects is https:// (docs/redirects.md 2.5).
        if ((rewrite || s.https_site) && Headers::iequals(h.name, "location")) {
            r.scratch.append("Location: ");
            if (!(rewrite && rewrite_location(r.scratch, h.value, s, loc)) && !(s.https_site && upgrade_location(r.scratch, h.value, *s.https_site)))
                r.scratch.append(h.value);
            r.scratch.append("\r\n");
            continue;
        }
        r.scratch.append(h.name).append(": ").append(h.value).append("\r\n");
    }
    if (upgrade) r.scratch.append("Connection: upgrade\r\n");
    if (rules) response_fields::append_upstream(r.scratch, *rules, guarded, seen);
    if (guarded) r.scratch.append("Cache-Control: private").append(kept.empty() ? "" : ", ").append(kept).append("\r\n");
    if (vary && !vary_seen) r.scratch.append("Vary: Accept-Encoding\r\n");
    if (compressing && ca.head) {
        // The coding the GET would carry, no Content-Length: the compressed length is not known from
        // the head alone, and 0, the length of an empty encoded stream, would be a lie (RFC 9110 8.6).
        r.scratch.append("Content-Encoding: ").append(encoding_name(coding)).append("\r\n");
        r.prebuilt_headers = r.scratch;
        return;
    }
    if (why == compress_answer::Reason::pieces) {
        // Compressed as the writer pulls it (handlers/compressed_body.hpp): no Content-Length, the
        // writer frames it (chunked on HTTP/1.1, DATA frames on HTTP/2), padded like every answer.
        r.scratch.append("Content-Encoding: ").append(encoding_name(coding)).append("\r\n");
        r.prebuilt_headers = r.scratch;
        if (res.streamed) r.body = std::make_unique<CompressedBody>(std::move(pieces), std::move(source), ctx);
        else if (res.spill.is_open()) r.body = std::make_unique<CompressedBody>(std::move(pieces), std::move(res.spill), res.body_size, ctx);
        else r.body = std::make_unique<CompressedBody>(std::move(pieces), std::move(res.body), ctx, std::move(res.held));
        return;
    }
    if (why == compress_answer::Reason::compress && !no_body_status) {
        // The whole buffered body through the coding's encoder (docs/design-compression.md 6), padded
        // by a length drawn per answer so that one page's compressed length differs from request to
        // request (design 7, the Heal the Breach mitigation: every answer, as Thruster and Django pad);
        // the compressed bytes replace it, with their exact length. A failure, or no gain, sends the
        // body as it came (the head has no coding line yet).
        const auto* settings = static_cast<const CompressionConfig*>(s.site_compression);
        std::string& out = r.buffer;
        const unsigned padding = padding_length();
        if (compress_buffered(coding, compress_answer::level_for(*settings, coding), padding, res.body, out) && out.size() < res.body.size()) {
            r.scratch.append("Content-Encoding: ").append(encoding_name(coding)).append("\r\nContent-Length: ");
            append_number(r.scratch, out.size());
            r.scratch.append("\r\n");
            r.prebuilt_headers = r.scratch;
            r.body = MemoryBody{std::string_view(r.buffer)};
            r.held = std::move(res.held);
            r.held.hold(out.size());
            return;
        }
        out.clear();
    }
    if (res.streamed) {  // buffering off, or the temp-file cap switched it mid-response
        r.prebuilt_headers = r.scratch;  // the writer adds Content-Length or chunked framing
        if (!no_body_status) r.body = std::move(source);
        return;
    }
    if (!no_body_status) {
        // A HEAD's collected body is empty (php-fpm runs the script and sends its headers alone, the
        // HTTP client reads no body after a HEAD) and its length is not the GET's: the application's
        // own Content-Length when it sent one, else none, as nginx does (RFC 9110 8.6). Until
        // 2026-10-30 every HEAD answered here said Content-Length: 0, and a cache refreshing its
        // copy of the page with a HEAD takes a differing length as an invalidation (RFC 9111 4.3.5).
        if (!r.head) {
            r.scratch.append("Content-Length: ");
            append_number(r.scratch, res.body_size);
            r.scratch.append("\r\n");
        } else if (!app_length.empty()) {
            r.scratch.append("Content-Length: ").append(app_length).append("\r\n");
        }
    }
    r.prebuilt_headers = r.scratch;
    if (no_body_status) return;
    if (res.spill.is_open()) {
        r.owned_file = std::move(res.spill);
        r.body = FileBody{&r.owned_file, res.body_size, 0};
    } else {
        r.buffer = std::move(res.body);
        r.held = std::move(res.held);
        r.body = MemoryBody{std::string_view(r.buffer)};
    }
}

}  // namespace agensio
