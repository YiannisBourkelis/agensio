#include "handlers/static.hpp"
#include "services/copy_maker.hpp"

#include "http2/hpack.hpp"
#include "http3/qpack.hpp"

#include "core/response_fields.hpp"
#include "http1/range.hpp"

#include <charconv>
#include <cstring>
#include <ctime>

#include "core/access.hpp"
#include "core/private_cache.hpp"
#include "core/redirect.hpp"
#include "core/script_split.hpp"
#include "core/strings.hpp"
#include "handlers/compress_answer.hpp"
#include "http_date.hpp"
#include "mime.hpp"
#include "path.hpp"
#include "response.hpp"

namespace agensio {

namespace {

inline void append_hex(std::string& s, std::uint64_t v) {
    char buf[24];
    auto r = std::to_chars(buf, buf + sizeof(buf), v, 16);
    s.append(buf, r.ptr);
}

}  // namespace

void make_etag(std::int64_t mtime, std::uint64_t size, std::string& out) {
    out.clear();
    out.push_back('"');
    append_hex(out, static_cast<std::uint64_t>(mtime));
    out.push_back('-');
    append_hex(out, size);
    out.push_back('"');
}

StaticHandler::StaticHandler(const Config& cfg, FileCache& cache) : cfg_(cfg), cache_(cache) {}

void StaticHandler::error(Stream& s, int status, bool keep_alive, std::string_view allow) {
    Response& r = s.response;
    r.reset();
    const ErrorPage& page = error_page(status);
    r.status = status;
    r.keep_alive = keep_alive;
    r.head = s.request.method == Method::head;
    r.prebuilt_headers = page.headers;  // Content-Type + Content-Length, not terminated
    r.prebuilt_h2 = page.h2_headers;
    r.prebuilt_h3 = page.h3_headers;
    r.content_type = "text/html; charset=utf-8";
    if (!allow.empty()) r.headers.add("Allow", allow);
    r.body = MemoryBody{page.body};
}

void StaticHandler::no_content(Stream& s, std::string_view allow) {
    Response& r = s.response;
    r.reset();
    r.status = 204;
    r.keep_alive = s.request.keep_alive;
    r.headers.add("Allow", allow);
}

bool StaticHandler::not_modified(const Request& req, std::string_view etag, std::string_view last_modified) noexcept {
    if (!req.if_none_match.empty()) {
        std::string_view v = req.if_none_match;
        if (v == "*") return true;
        std::size_t i = 0;
        while (i < v.size()) {
            std::size_t j = v.find(',', i);
            if (j == std::string_view::npos) j = v.size();
            std::string_view tag = slice(v, i, j - i);
            while (!tag.empty() && (tag.front() == ' ' || tag.front() == '\t'))
                tag.remove_prefix(1);
            while (!tag.empty() && (tag.back() == ' ' || tag.back() == '\t'))
                tag.remove_suffix(1);
            if (tag.size() > 2 && tag[0] == 'W' && tag[1] == '/') tag.remove_prefix(2);
            if (tag == etag) return true;
            i = j + 1;
        }
        return false;
    }
    if (!req.if_modified_since.empty()) return req.if_modified_since == last_modified;
    return false;
}

// A Range request on a file of known size: 206 with the slice, 416 when it lies past the
// end, or nothing (the caller sends the whole body) when there is no usable single range
// or If-Range says the file changed. Off the plain path: one test of an empty view.
StaticHandler::RangeOutcome StaticHandler::apply_range(Stream& s, std::uint64_t size, std::string_view content_type,
                                                       std::string_view etag, std::string_view last_modified,
                                                       std::uint64_t& first, std::uint64_t& length,
                                                       std::string_view extra) {
    const Request& req = s.request;
    if (req.range.empty() || !if_range_matches(req.if_range, etag, last_modified)) return RangeOutcome::whole;
    std::uint64_t last = 0;
    const RangeStatus st = parse_range(req.range, size, first, last);
    if (st == RangeStatus::none) return RangeOutcome::whole;
    Response& r = s.response;
    if (st == RangeStatus::unsatisfiable) {
        error(s, 416, req.keep_alive);
        r.scratch.assign("bytes */");
        append_number(r.scratch, size);
        r.headers.add("Content-Range", r.scratch);
        return RangeOutcome::done;
    }
    length = last - first + 1;
    r.status = 206;
    r.scratch.assign("Content-Type: ").append(content_type).append("\r\nContent-Range: bytes ");
    append_number(r.scratch, first);
    r.scratch.push_back('-');
    append_number(r.scratch, last);
    r.scratch.push_back('/');
    append_number(r.scratch, size);
    r.scratch.append("\r\nContent-Length: ");
    append_number(r.scratch, length);
    r.scratch.append("\r\nLast-Modified: ")
        .append(last_modified)
        .append("\r\nETag: ")
        .append(etag)
        .append("\r\n")
        .append(extra)
        .append("Accept-Ranges: bytes\r\n\r\n");
    r.prebuilt_headers = r.scratch;
    r.prebuilt_terminated = true;
    return RangeOutcome::partial;
}

void StaticHandler::serve_entry(Stream& s, EntryPtr e) {
    // A pre-compressed twin when the client takes one: the twin is an entry of its own, so
    // the reference moves to it and eviction of the file cannot free bytes in flight. A file
    // without twins pays one byte's load. The variants are read through the entry's published bits
    // alone (CacheEntry::variants): a copy may be attached by the copy maker's thread at any moment,
    // and what was there at the load is what this answer chooses from.
    if (const std::uint8_t have = e->variants(); have != 0 && !s.request.accept_encoding.empty()) {
        switch (choose_encoding(s.request.accept_encoding, (have & CacheEntry::kBr) != 0, (have & CacheEntry::kGzip) != 0)) {
            case Encoding::br: {
                EntryPtr twin = e->share_variant(CacheEntry::kBr);
                e = std::move(twin);
                break;
            }
            case Encoding::gzip: {
                EntryPtr twin = e->share_variant(CacheEntry::kGzip);
                e = std::move(twin);
                break;
            }
            case Encoding::identity:
            case Encoding::zstd: break;  // the twin chooser offers brotli and gzip only (step 2: no zstd copy)
        }
    }
    Response& r = s.response;
    r.head = s.request.method == Method::head;
    if (not_modified(s.request, e->etag, e->last_modified)) {
        r.status = 304;
        r.headers.add("ETag", e->etag);
        r.headers.add("Last-Modified", e->last_modified);
        if (e->vary) r.headers.add("Vary", "Accept-Encoding");
        r.entry = std::move(e);  // keeps the views above alive
        return;
    }
    std::uint64_t first = 0, length = 0;
    switch (apply_range(s, e->size, e->content_type, e->etag, e->last_modified, first, length, e->coding_headers)) {
        case RangeOutcome::done: return;
        case RangeOutcome::partial:
            if (e->descriptor_only) r.body = FileBody{&e->fd, length, 0, first};
            else r.body = MemoryBody{std::string_view(e->data.data() + first, static_cast<std::size_t>(length))};
            r.entry = std::move(e);
            return;
        case RangeOutcome::whole: break;
    }
    // Zero-concatenation path: the entry's prebuilt block already ends with the blank line.
    r.status = 200;
    r.prebuilt_headers = e->headers;
    r.prebuilt_terminated = true;
    r.prebuilt_h2 = e->h2_block;
    r.prebuilt_h3 = e->h3_block;
    r.content_type = e->content_type;
    r.content_encoding = e->content_encoding;
    r.vary = e->vary;
    if (e->descriptor_only) r.body = FileBody{&e->fd, e->size, 0};  // streamed from the cached descriptor
    else r.body = MemoryBody{std::string_view(e->data.data(), e->data.size())};
    r.entry = std::move(e);
}

void StaticHandler::fill_entry(CacheEntry& entry, const FileInfo& fi, std::string_view path,
                               std::string_view content_type, Encoding coding, bool vary, std::time_t now) {
    static constexpr std::string_view kVary = "Vary: Accept-Encoding\r\n";
    static constexpr std::string_view kBr = "Content-Encoding: br\r\nVary: Accept-Encoding\r\n";
    static constexpr std::string_view kGzip = "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n";
    // A file stored compressed (.svgz): its one representation, nothing negotiated, so no Vary.
    static constexpr std::string_view kBrStored = "Content-Encoding: br\r\n";
    static constexpr std::string_view kGzipStored = "Content-Encoding: gzip\r\n";
    entry.file_path = path;
    entry.content_type = content_type;
    entry.mtime = fi.mtime;
    entry.size = fi.size;
    entry.vary = vary;
    entry.coding_headers = coding == Encoding::br     ? (vary ? kBr : kBrStored)
                           : coding == Encoding::gzip ? (vary ? kGzip : kGzipStored)
                           : vary                     ? kVary
                                                      : std::string_view{};
    entry.content_encoding = coding == Encoding::br ? std::string_view("br") : coding == Encoding::gzip ? std::string_view("gzip") : std::string_view{};
    make_etag(fi.mtime, fi.size, entry.etag);
    entry.last_modified.resize(kHttpDateLength);
    format_http_date(static_cast<std::time_t>(fi.mtime), entry.last_modified.data());
    entry.headers.reserve(224);
    entry.headers.append("Content-Type: ").append(content_type).append("\r\nContent-Length: ");
    append_number(entry.headers, fi.size);
    entry.headers.append("\r\nLast-Modified: ")
        .append(entry.last_modified)
        .append("\r\nETag: ")
        .append(entry.etag)
        .append("\r\n")
        .append(entry.coding_headers)
        .append("Accept-Ranges: bytes\r\n\r\n");
    // The HTTP/2 tail: the fields that change per file as one HPACK block of literals,
    // built here and copied per response by the h2 writer (nginx encodes every header of
    // every response; the cache pays once per entry). content-type, content-encoding and
    // vary are not in it: the writer sends those through the connection's dynamic table.
    entry.h2_block.reserve(96);
    std::string length;
    append_number(length, fi.size);
    hpack::append_field(entry.h2_block, "content-length", length);
    hpack::append_field(entry.h2_block, "last-modified", entry.last_modified);
    hpack::append_field(entry.h2_block, "etag", entry.etag);
    hpack::append_field(entry.h2_block, "accept-ranges", "bytes");
    // The HTTP/3 twin: the same fields as a QPACK section over the static table.
    entry.h3_block.reserve(96);
    qpack::append_field(entry.h3_block, "content-length", length);
    qpack::append_field(entry.h3_block, "last-modified", entry.last_modified);
    qpack::append_field(entry.h3_block, "etag", entry.etag);
    qpack::append_field(entry.h3_block, "accept-ranges", "bytes");
    entry.last_access.store(now, std::memory_order_relaxed);
    entry.last_validated.store(now, std::memory_order_relaxed);
}

// Whether a twin of this coding is loaded for the site: always for a site that does not compress
// (cache.precompressed alone decides, as before response compression), and for one that does only
// when the codings an administrator wrote offer it, so the entry holds what the site sends and the
// hit path tests nothing. The default list leaves out what the build cannot produce, not what the
// site's build put on disk.
static bool offered(const SiteConfig* site, Encoding coding) noexcept {
    return !site || !site->compression.enabled || !site->compression.codings_written || site->codings.has(coding);
}

// The pre-compressed twins of the file just loaded, name.br and name.gz beside it (Vite,
// webpack, the brotli and gzip tools write them at build time; nginx's gzip_static and
// brotli_static serve them): a twin at least as new as the file is loaded like the file,
// bytes, a descriptor for sendfile when large enough, the file's Content-Type and an ETag
// of its own. An older twin is a build that was not redone and is left alone rather than
// served stale. Two opens per fill, failing at once when there are none.
void StaticHandler::load_variants(CacheEntry& parent, const FileInfo& fi, const LocationConfig& loc,
                                  WorkerState& ws, std::time_t now) {
    struct Twin {
        const char* suffix;
        Encoding coding;
    };
    static constexpr Twin kTwins[] = {{".br", Encoding::br}, {".gz", Encoding::gzip}};
    const std::size_t base = ws.fs_path.size();
    const auto* site = static_cast<const SiteConfig*>(ws.site);
    for (const Twin& t : kTwins) {
        if (!offered(site, t.coding)) continue;  // a site that compresses serves the codings it offers alone
        ws.fs_path.resize(base);
        ws.fs_path.append(t.suffix);
        File f = File::open(ws.fs_path.c_str());
        FileInfo tfi;
        if (!f.is_open() || !f.info(tfi) || !tfi.is_regular || tfi.size == 0 || tfi.mtime < fi.mtime ||
            tfi.size > cache_.max_file_size())
            continue;
        if (loc.symlinks_deny && !path_within_root(ws.fs_path.c_str(), loc.alias.empty() ? loc.root : loc.alias)) continue;
        auto twin = std::make_shared<CacheEntry>();
        twin->data.resize(static_cast<std::size_t>(tfi.size));
        if (!f.read_all(twin->data.data(), twin->data.size())) continue;
        // A twin still being written is passed over: the file goes out without it, and the
        // revalidation finds the twin once it settled (twins_unchanged).
        if (FileInfo after; !f.info(after) || !file_settled(tfi, after, now)) continue;
        if (cfg_.cache_sendfile_min_size > 0 && tfi.size >= cfg_.cache_sendfile_min_size) twin->fd = std::move(f);
        fill_entry(*twin, tfi, ws.fs_path, parent.content_type, t.coding, true, now);
        parent.set_variant(t.coding == Encoding::br ? CacheEntry::kBr : CacheEntry::kGzip, std::move(twin));  // the parent is not shared yet
    }
    ws.fs_path.resize(base);
}

// Whether the twins beside a cached file are as the entry loaded them: the same two stats
// as a fill, once per revalidation interval, so a twin added, replaced or removed shows
// within the interval like a change of the file itself.
bool StaticHandler::twins_unchanged(const CacheEntry& e, WorkerState& ws) {
    struct Twin {
        const char* suffix;
        const CacheEntry* cached;
        Encoding coding;
    };
    const Twin twins[] = {{".br", e.variant(CacheEntry::kBr), Encoding::br}, {".gz", e.variant(CacheEntry::kGzip), Encoding::gzip}};
    const auto* site = static_cast<const SiteConfig*>(ws.site);
    for (const Twin& t : twins) {
        if (t.cached && t.cached->made) continue;  // a copy agensio made: no file to stat; it goes with the entry
        if (!offered(site, t.coding)) continue;    // a twin of a coding the site does not offer was never loaded
        ws.fs_path.assign(e.file_path).append(t.suffix);
        FileInfo fi;
        const bool usable = stat_path(ws.fs_path.c_str(), fi) && fi.is_regular && fi.size > 0 && fi.mtime >= e.mtime &&
                            fi.size <= cache_.max_file_size();
        if (usable != (t.cached != nullptr)) return false;
        if (t.cached && (t.cached->mtime != fi.mtime || t.cached->size != fi.size)) return false;
    }
    return true;
}

Codings StaticHandler::copies_wanted(const CacheEntry& e, const WorkerState& ws, const ServedType& mi, bool settled) const noexcept {
    // ws.site is the SiteConfig the dispatcher routed to, kept untyped for the access log. The copies
    // are the site's brotli and gzip, the codings it offers: an entry is keyed by its location, which a
    // reload replaces, so an entry never outlives the codings it was made for and the hit path tests
    // nothing (zstd has no copy: brotli 11 is smaller and every browser taking zstd takes brotli).
    const auto* site = static_cast<const SiteConfig*>(ws.site);
    Codings make;
    make.mask = 0;
    if (!copies_ || !settled || !site || !site->compression.enabled) return make;
    if (e.descriptor_only || e.has_variants() || !mi.encoding.empty()) return make;
    const CompressionConfig& c = site->compression;
    if (e.data.size() < c.min_size || e.data.size() > (8u << 20)) return make;
    if (!compressible_type(mi.type) && !compress_answer::added_type(mi.type, c.extra_types)) return make;
    if (site->codings.has(Encoding::br)) make.add(Encoding::br);
    if (site->codings.has(Encoding::gzip)) make.add(Encoding::gzip);
    return make;
}

void StaticHandler::fill_copy(CacheEntry& copy, const CacheEntry& file, const FileInfo& fi, Encoding coding) {
    static constexpr std::string_view kBr = "Content-Encoding: br\r\nVary: Accept-Encoding\r\n";
    static constexpr std::string_view kGzip = "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n";
    copy.file_path = file.file_path;
    copy.content_type = file.content_type;
    copy.mtime = fi.mtime;
    copy.size = fi.size;
    copy.vary = true;
    copy.coding_headers = coding == Encoding::br ? kBr : kGzip;
    copy.content_encoding = coding == Encoding::br ? std::string_view("br") : std::string_view("gzip");
    // The file's tag with the coding: distinct from the file's and from a twin's (whose tag is its
    // own mtime and size), stable for the entry's life, so strong (RFC 9110 8.8.3.3).
    copy.etag = file.etag;
    copy.etag.pop_back();  // the closing quote
    copy.etag.append(coding == Encoding::br ? "-br\"" : "-gzip\"");
    copy.last_modified = file.last_modified;
    copy.headers.reserve(224);
    copy.headers.append("Content-Type: ").append(copy.content_type).append("\r\nContent-Length: ");
    append_number(copy.headers, fi.size);
    copy.headers.append("\r\nLast-Modified: ")
        .append(copy.last_modified)
        .append("\r\nETag: ")
        .append(copy.etag)
        .append("\r\n")
        .append(copy.coding_headers)
        .append("Accept-Ranges: bytes\r\n\r\n");
    std::string length;
    append_number(length, fi.size);
    copy.h2_block.reserve(96);
    hpack::append_field(copy.h2_block, "content-length", length);
    hpack::append_field(copy.h2_block, "last-modified", copy.last_modified);
    hpack::append_field(copy.h2_block, "etag", copy.etag);
    hpack::append_field(copy.h2_block, "accept-ranges", "bytes");
    copy.h3_block.reserve(96);
    qpack::append_field(copy.h3_block, "content-length", length);
    qpack::append_field(copy.h3_block, "last-modified", copy.last_modified);
    qpack::append_field(copy.h3_block, "etag", copy.etag);
    qpack::append_field(copy.h3_block, "accept-ranges", "bytes");
}

// The type and coding of the file at ws.fs_path, served at ws.path (a directory's index by its own
// name): the location's mime_types, then the built-in table (docs/configuration.md 6c). Read at
// cache fill and for an uncached stream, never on a hit.
ServedType StaticHandler::type_of(const LocationConfig& loc, const WorkerState& ws) {
    if (!loc.mime_types || loc.mime_types->paths.empty() || ws.path.empty() || ws.path.back() != '/')
        return served_type(loc.mime_types.get(), ws.path, ws.fs_path);
    const std::size_t slash = ws.fs_path.rfind('/');
    const std::string named = ws.path + ws.fs_path.substr(slash == std::string::npos ? 0 : slash + 1);
    return served_type(loc.mime_types.get(), named, ws.fs_path);
}

void StaticHandler::serve_file(Stream& s, File&& f, const FileInfo& fi, const ServedType& mi) {
    Response& r = s.response;
    r.head = s.request.method == Method::head;
    std::string etag;
    make_etag(fi.mtime, fi.size, etag);
    char lm[kHttpDateLength];
    format_http_date(static_cast<std::time_t>(fi.mtime), lm);
    if (not_modified(s.request, etag, std::string_view(lm, kHttpDateLength))) {
        r.status = 304;
        r.scratch.assign("ETag: ")
            .append(etag)
            .append("\r\nLast-Modified: ")
            .append(lm, kHttpDateLength)
            .append("\r\n");
        r.prebuilt_headers = r.scratch;
        return;
    }
    std::uint64_t first = 0, length = 0;
    const std::string_view coding = stored_coding(mi.encoding) == Encoding::br     ? "Content-Encoding: br\r\n"
                                    : stored_coding(mi.encoding) == Encoding::gzip ? "Content-Encoding: gzip\r\n"
                                                                                   : "";
    switch (apply_range(s, fi.size, mi.type, etag, std::string_view(lm, kHttpDateLength), first, length, coding)) {
        case RangeOutcome::done: return;
        case RangeOutcome::partial:
            r.owned_file = std::move(f);
            r.body = FileBody{&r.owned_file, length, 0, first};
            return;
        case RangeOutcome::whole: break;
    }
    r.status = 200;
    r.scratch.assign("Content-Type: ").append(mi.type).append("\r\nContent-Length: ");
    append_number(r.scratch, fi.size);
    r.scratch.append("\r\nLast-Modified: ")
        .append(lm, kHttpDateLength)
        .append("\r\nETag: ")
        .append(etag)
        .append("\r\n")
        .append(coding)
        .append("Accept-Ranges: bytes\r\n\r\n");
    r.prebuilt_headers = r.scratch;
    r.prebuilt_terminated = true;
    r.owned_file = std::move(f);
    r.body = FileBody{&r.owned_file, fi.size, 0};
}

// A directory asked for without its slash: 301 to the slash form, written as every other redirect
// is (core/redirect.hpp: the path encoded again, the query kept) and with their day's lifetime, so a
// directory that later becomes a page stops redirecting (Chromium keeps a 301 without one forever).
//
// Behind a rewrite rule ([[site.rewrite]], docs/design-rewrite.md 6.5) the redirect goes to the address
// the client asked for with its slash, never to the path the request was answered by, which would
// send the visitor to an address the site never published: /shop2/wp-admin answered by the directory
// /wp-admin goes to /shop2/wp-admin/. The query is the one sent, as always.
void StaticHandler::redirect_slash(Stream& s, WorkerState& ws) {
    Response& r = s.response;
    const ErrorPage& page = error_page(301);
    r.status = 301;
    r.head = s.request.method == Method::head;
    redirect::directory_location(r.scratch, ws.rewritten ? ws.asked_path : ws.path, redirect::query_of(s.request.target));
    r.headers.add("Location", r.scratch);
    r.headers.add("Cache-Control", "max-age=86400");
    r.prebuilt_headers = page.headers;
    r.prebuilt_h2 = page.h2_headers;
    r.prebuilt_h3 = page.h3_headers;
    r.content_type = "text/html; charset=utf-8";
    r.body = MemoryBody{page.body};
}

// The one mapping the rules judge a script by too; a path shorter than an alias location's prefix
// (FastCGI's script split may cut inside it: "/a.php" of "/a.php/x/y") maps to the alias itself,
// where the append threw (the memory-safety review of 2026-11-19, M19).
void fs_path_of(const LocationConfig& loc, WorkerState& ws) { script_split::file_of(loc, ws.path, ws.fs_path); }

rewrite::Outcome take_rewrite(const Stream& s, WorkerState& ws, rewrite::When when) {
    const auto& site = *static_cast<const SiteConfig*>(ws.site);
    const std::string_view query = ws.rewritten ? std::string_view(ws.query) : redirect::query_of(s.request.target);
    const rewrite::Applied a = rewrite::apply(*site.rewrites, when, ws.path, query, ws.rewrite_scratch, ws.path_spare, ws.query_spare, site.rewrite_limit);
    if (a.outcome != rewrite::Outcome::rewritten) return a.outcome;
#ifdef _WIN32
    if (!windows_path_ok(ws.path_spare)) return rewrite::Outcome::not_a_path;
#endif
    if (!ws.rewritten) ws.asked_path.swap(ws.path);  // the normalised path asked for, kept for the slash redirect and the log
    ws.path.swap(ws.path_spare);                     // the result; the spare now holds a text nobody reads
    ws.query.swap(ws.query_spare);
    ws.rewritten = true;
    return a.outcome;
}

rewrite::Outcome ask_no_file(const Stream& s, WorkerState& ws) {
    ws.no_file = false;  // once a request: the result, and a fallback after it, never ask again
    const rewrite::Outcome o = take_rewrite(s, ws, rewrite::When::no_file);
    ws.rule_hop = o == rewrite::Outcome::rewritten;
    return o;
}

// The index file of the directory ws.path (which ends with '/'): `found` with it open and
// ws.fs_path at it, `responded` when there is none (ws.fs_path at the directory), or
// `redirect` when the index belongs to another location. That last case is nginx's
// `index` semantics, an internal redirect to path + index: a Laravel site's "/" becomes
// "/index.php", which the exact FastCGI location owns, not the static one.
//
// An index is a file the site would answer by name (alpha.55): one it refuses by name
// (refused_request: a refuse pattern, a deny location, a refused ending, a dotfile, a backup of
// a protected name) is passed over as if it were missing. nginx's index, Apache's
// DirectoryIndex and Caddy's php_fastcgi choose an index by existence alone and leave the
// refusal to a later rule, which is why their documented configurations special-case such a
// directory by hand (TYPO3's location /typo3/ without $uri/); here the choice and the refusal
// are one decision, so a refused file is never the answer and the directory gets what a
// missing index gets: try_files' next step (TYPO3 13's /typo3/ reaches /index.php), or 403.
StaticHandler::Lookup StaticHandler::index_lookup(const LocationConfig& loc, WorkerState& ws, File& f, FileInfo& fi) {
    fs_path_of(loc, ws);
    const std::size_t base = ws.fs_path.size();
    const auto* site = static_cast<const SiteConfig*>(ws.site);
    for (const auto& index : loc.index) {
        ws.fs_path.resize(base);
        ws.fs_path.append(index);
        f = File::open(ws.fs_path.c_str());
        if (!f.is_open() || !f.info(fi) || !fi.is_regular) {
            f.close();
            continue;
        }
        const std::size_t path_len = ws.path.size();
        ws.path.append(index);
        const LocationConfig& owner = Router::location(*site, ws.path);
        if (refused_request(*site, owner, ws.path)) {
            f.close();
            ws.path.resize(path_len);
            continue;
        }
        // Routed again, as a request for it by name, when another location owns the index or
        // another access rule decides it than decided the directory, so that rule judges the
        // client as it would at the index's own URL (nginx's index redirect re-matches location =
        // /x/index.html; before alpha.55 an exact rule on /index.html was not asked when / served
        // the same file). The same rule already admitted the client: no second pass, and the
        // answer stays cached under the directory (a site restricted whole pays nothing more).
        if (&owner != &loc ||
            (!site->access.empty() && access::rule_for(*site, ws.path) != access::rule_for(*site, std::string_view(ws.path).substr(0, path_len))) ||
            (!site->auth.empty() && access::auth_rule_for(*site, ws.path) != access::auth_rule_for(*site, std::string_view(ws.path).substr(0, path_len)))) {
            f.close();
            ws.no_file = false;       // a directory's index meets no rewrite rule (docs/design-rewrite.md 6.1)
            return Lookup::redirect;  // ws.path is now the index path; the caller routes it again
        }
        ws.path.resize(path_len);
        return Lookup::found;
    }
    ws.fs_path.resize(base);
    return Lookup::responded;
}

// A directory reached without its slash behind a rewrite rule, when the address the client asked for
// already ends in '/' (a rule from /docs/ to the directory /manual): there is no slash to add to that
// address, so nothing is redirected and the directory is answered as if the path it was reached by
// had its slash (docs/design-rewrite.md 6.5). True: ws.path is that form, and the caller routes it
// as it routes a fallback's target, so its own location and the site's protections meet it.
static bool slash_form(WorkerState& ws) {
    if (!ws.rewritten || ws.asked_path.empty() || ws.asked_path.back() != '/') return false;
    ws.path.push_back('/');
    return true;
}

// The rule without try_files: a directory URI serves its index (403 without one, 404 if
// the directory does not exist); a file URI serves the file, redirects to the slash form
// for a directory, and is 404 otherwise.
StaticHandler::Lookup StaticHandler::plain_lookup(Stream& s, const LocationConfig& loc, WorkerState& ws, File& f,
                                                  FileInfo& fi) {
    if (ws.path.back() == '/') {
        const Lookup r = index_lookup(loc, ws, f, fi);
        if (r != Lookup::responded) return r;
        FileInfo dir;
        if (stat_path(ws.fs_path.c_str(), dir) && dir.is_directory) {  // the location's own answer, never a fallback (5.4)
            error(s, 403, s.request.keep_alive);
            return Lookup::responded;
        }
        return not_found(s, loc, ws, nullptr);
    }
    fs_path_of(loc, ws);
    f = File::open(ws.fs_path.c_str());
    if (f.is_open() && f.info(fi)) {
        if (fi.is_regular) return Lookup::found;
        if (fi.is_directory) {
            if (slash_form(ws)) return Lookup::redirect;
            redirect_slash(s, ws);
            return Lookup::responded;
        }
    }
    f.close();
    return not_found(s, loc, ws, nullptr);  // nothing there, nothing the server can open, no regular file
}

// try_files (nginx semantics, minus variables other than $uri): the first element that
// resolves wins; "$uri" is a regular file, "$uri/" a directory (its index when the URI
// ends with '/', otherwise a redirect to the slash form), "=code" answers that status,
// and a path is an internal redirect the caller routes again. Nothing matched is 404.
StaticHandler::Lookup StaticHandler::try_files_lookup(Stream& s, const LocationConfig& loc, WorkerState& ws,
                                                      File& f, FileInfo& fi) {
    const bool dir_uri = ws.path.back() == '/';
    for (const TryStep& step : loc.try_files) {
        switch (step.kind) {
            case TryStep::Kind::uri:
                if (dir_uri) break;
                fs_path_of(loc, ws);
                f = File::open(ws.fs_path.c_str());
                if (f.is_open() && f.info(fi) && fi.is_regular) return Lookup::found;
                f.close();
                break;
            case TryStep::Kind::uri_dir: {
                if (dir_uri) {
                    const Lookup r = index_lookup(loc, ws, f, fi);
                    if (r != Lookup::responded) return r;
                    break;
                }
                fs_path_of(loc, ws);
                FileInfo dir;
                if (stat_path(ws.fs_path.c_str(), dir) && dir.is_directory) {
                    if (slash_form(ws)) return Lookup::redirect;
                    redirect_slash(s, ws);
                    return Lookup::responded;
                }
                break;
            }
            case TryStep::Kind::status:
            case TryStep::Kind::fallback: return not_found(s, loc, ws, &step);  // the last step (parse_try_files)
        }
    }
    return not_found(s, loc, ws, nullptr);
}

// The lookup found nothing to answer with (docs/design-rewrite.md 5.4): the no_file rules are asked
// here, once a request, before the location's fallback or its 404, whatever brought the lookup here;
// never by a location that answers 404 whatever exists. A rule's result goes back to the caller as a
// hop (ws.rule_hop), which the dispatcher judges and routes as a request for it.
StaticHandler::Lookup StaticHandler::not_found(Stream& s, const LocationConfig& loc, WorkerState& ws, const TryStep* last) {
    const bool keep_alive = s.request.keep_alive;
    if (ws.no_file && loc.handler != "deny") switch (ask_no_file(s, ws)) {
            case rewrite::Outcome::rewritten: return Lookup::redirect;
            case rewrite::Outcome::too_long: error(s, 414, keep_alive); return Lookup::responded;
            case rewrite::Outcome::not_a_path: error(s, 404, keep_alive); return Lookup::responded;
            case rewrite::Outcome::none:
            case rewrite::Outcome::unchanged: break;  // as a path no rule took: the location's own last step
        }
    if (last && last->kind == TryStep::Kind::fallback) {
        ws.path = last->target;
        return Lookup::redirect;
    }
    error(s, last ? last->status : 404, keep_alive);
    return Lookup::responded;
}

StaticHandler::Outcome StaticHandler::serve_location(Stream& s, const LocationConfig& loc, WorkerState& ws) {
    const Request& req = s.request;
    // A site without a document root (redirect, proxy) has nothing to serve here; never
    // fall back to the filesystem root or the configuration directory.
    if (loc.root.empty() && loc.alias.empty()) {
        error(s, 404, req.keep_alive);
        return Outcome::done;
    }
    // Refused by name (refused_by_name): dotfiles and dot-directories (.env, .git, .htaccess)
    // unless the location opts in; endings it refuses outright (PHP sources under an uploads
    // directory); endings it serves and nothing else (Grav's user/data: the media and
    // documents, never the yaml and json beside them, so a directory or a bare name is
    // refused too); backup spellings of the names the site never serves (wp-config.php.bak,
    // .wp-config.php.swp), whatever the ending and whatever hidden_files says. All 404 rather
    // than 403, so a refusal never confirms that a file exists.
    if (refused_by_name(loc, ws.path)) {
        error(s, 404, req.keep_alive);
        return Outcome::done;
    }
    // A method this handler does not serve (POST to a Laravel route): only try_files can
    // rescue it by redirecting to an application location, a directory's index another location
    // owns (POST / runs /index.php: Dispatcher::check_method), or a no_file rule; a real file means 405.
    if (!ws.method_allowed) {
        if (ws.no_file)  // out of the GET path's code
            if (const auto r = rules_alone(s, loc, ws)) return *r;
        File f;
        FileInfo fi;
        if (loc.try_files.empty()) {  // only a directory's index form gets here (check_method)
            if (index_lookup(loc, ws, f, fi) == Lookup::redirect) return Outcome::redirect;
            f.close();
            error(s, 405, req.keep_alive, loc.allow);  // its own index, or none: what a POST got before
            return Outcome::done;
        }
        switch (try_files_lookup(s, loc, ws, f, fi)) {
            case Lookup::redirect: return Outcome::redirect;
            case Lookup::found: error(s, 405, req.keep_alive, loc.allow); return Outcome::done;
            case Lookup::responded: return Outcome::done;
        }
    }
    const std::time_t now = ws.now;
    const CacheKeyView key{loc.id, ws.path};

    // 1. Worker-local index (no lock, no refcount traffic), then the shared store.
    //    `raw` is only dereferenced on this thread before any index mutation.
    CacheEntry* raw = nullptr;
    const EntryPtr* local = ws.local.find(key);
    if (local) {
        if ((*local)->stale.load(std::memory_order_acquire)) {
            ws.local.erase(key);
            local = nullptr;
        } else raw = local->get();
    }
    EntryPtr fetched;  // only set when we had to go to the shared store
    if (!raw) {
        fetched = cache_.find(key);
        if (fetched) {
            raw = fetched.get();
            ws.local.insert(key, fetched);  // may rehash: `local` is not used after this point
        }
    }
    // 2. Revalidate against the filesystem at most once per interval.
    if (raw && cfg_.cache_revalidate_s > 0 &&
        now - raw->last_validated.load(std::memory_order_relaxed) >=
            static_cast<std::int64_t>(cfg_.cache_revalidate_s)) {
        FileInfo fi;
        bool same = stat_path(raw->file_path.c_str(), fi) && fi.is_regular && fi.mtime == raw->mtime && fi.size == raw->size;
        if (same && cfg_.cache_precompressed && !raw->descriptor_only && raw->content_encoding.empty()) same = twins_unchanged(*raw, ws);
        if (!same) {
            cache_.erase(key, raw);
            ws.local.erase(key);
            raw = nullptr;
        } else {
            raw->last_validated.store(now, std::memory_order_relaxed);
        }
    }
    if (raw) {
        // Write the shared line at most once per second, not once per hit.
        if (raw->last_access.load(std::memory_order_relaxed) != now)
            raw->last_access.store(now, std::memory_order_relaxed);
        // Exactly one strong reference is taken for the duration of the response.
        EntryPtr ref = fetched ? std::move(fetched) : *local;
        response_fields::served_file(s, raw->file_path);  // endings rules read the file's name (docs/headers.md 2.1)
        serve_entry(s, std::move(ref));
        add_headers(s, loc, ws.path);
        return Outcome::done;
    }

    // 3. Miss: resolve on the filesystem, by the plain rule or the location's try_files.
    File f;
    FileInfo fi;
    switch (loc.try_files.empty() ? plain_lookup(s, loc, ws, f, fi) : try_files_lookup(s, loc, ws, f, fi)) {
        case Lookup::found:
            break;
        case Lookup::responded:
            return Outcome::done;
        case Lookup::redirect:
            return Outcome::redirect;
    }

    // Symlink policy: with symlinks = "deny" the resolved file must stay under the root (or alias).
    if (loc.symlinks_deny && !path_within_root(ws.fs_path.c_str(), loc.alias.empty() ? loc.root : loc.alias)) {
        error(s, 404, req.keep_alive);
        return Outcome::done;
    }
    // The entry's key, taken again: `key` above is a view of ws.path as it was before the lookup,
    // and a directory's index lookup appends the index's name to that buffer and cuts it back, which
    // moves the buffer when the name does not fit. The text is the request's path again here; the
    // view may not be. Until 0.1.0-alpha.151 the inserts below read the old view: freed memory, or
    // the string's stale inline bytes, so the entry went in under a key no request asks for (the
    // memory-safety review's M5).
    const CacheKeyView fill_key{loc.id, ws.path};

    // 4. Small enough: load into the cache and serve from there.
    if (fi.size <= cache_.max_file_size()) {
        auto entry = std::make_shared<CacheEntry>();
        entry->data.resize(static_cast<std::size_t>(fi.size));
        if (fi.size > 0 && !entry->data.empty() && !f.read_all(entry->data.data(), entry->data.size())) {
            error(s, 500, req.keep_alive);
            return Outcome::done;
        }
        // Still being written (file_settled): served once as read, not cached, no twin, no-store.
        FileInfo after;
        const bool settled = f.info(after) && file_settled(fi, after, now);
        if (cfg_.cache_sendfile_min_size > 0 && fi.size >= cfg_.cache_sendfile_min_size) entry->fd = std::move(f);
        else f.close();
        // A file stored compressed (.svgz) gets its coding and no twin: a second coding would be gzip, br.
        const ServedType mi = type_of(loc, ws);
        entry->content_type = mi.type;
        if (settled && cfg_.cache_precompressed && mi.encoding.empty()) load_variants(*entry, fi, loc, ws, now);
        // A file that gets copies (docs/design-compression.md 5) is a negotiable resource from now,
        // so its own answers carry Vary too (RFC 9110 12.5.5), whether or not a copy exists yet.
        const Codings copies = copies_wanted(*entry, ws, mi, settled);
        fill_entry(*entry, fi, ws.fs_path, mi.type, stored_coding(mi.encoding), entry->has_variants() || copies.mask != 0, now);

        EntryPtr canonical = settled ? cache_.insert(fill_key, entry) : nullptr;
        if (canonical) {
            ws.local.insert(fill_key, canonical);
            if (copies.mask != 0 && canonical.get() == entry.get() && copies_->ask(canonical, copies)) canonical->copies_asked = true;
        } else canonical = std::move(entry);  // cache full for this size class, or not settled: serve once, uncached
        response_fields::served_file(s, ws.fs_path);
        serve_entry(s, std::move(canonical));
        s.response.unsettled_file = !settled;
        add_headers(s, loc, ws.path);
        return Outcome::done;
    }

    // 5. Too large to hold in memory: keep the open descriptor and the prebuilt headers in
    //    the cache (descriptor entry), so repeat requests stream it without an
    //    open/fstat/realpath or header formatting. Every reader uses pread/sendfile with
    //    explicit offsets, so one descriptor serves concurrent responses.
    const bool settled = file_settled(fi, fi, now);  // nothing was read: the open's fstat is all there is
    if (settled && cache_.max_open_files() > 0) {
        auto entry = std::make_shared<CacheEntry>();
        entry->descriptor_only = true;
        entry->fd = std::move(f);
        const ServedType mi = type_of(loc, ws);
        fill_entry(*entry, fi, ws.fs_path, mi.type, stored_coding(mi.encoding), false, now);
        EntryPtr canonical = cache_.insert(fill_key, entry);
        if (canonical) {
            ws.local.insert(fill_key, canonical);
            response_fields::served_file(s, ws.fs_path);
            serve_entry(s, std::move(canonical));
            add_headers(s, loc, ws.path);
            return Outcome::done;
        }
        f = std::move(entry->fd);  // store refused it: serve once from the open file
    }
    response_fields::served_file(s, ws.fs_path);
    serve_file(s, std::move(f), fi, type_of(loc, ws));
    s.response.unsettled_file = !settled;
    add_headers(s, loc, ws.path);
    return Outcome::done;
}

bool content_hashed(std::string_view path) noexcept {
    const std::size_t slash = path.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? path : path.substr(slash + 1);
    const std::size_t ext = name.rfind('.');
    if (ext == std::string_view::npos || ext == 0 || ext + 1 == name.size()) return false;
    const std::size_t dot = name.rfind('.', ext - 1);
    if (dot == std::string_view::npos || dot == 0) return false;
    const std::string_view hash = name.substr(dot + 1, ext - dot - 1);
    if (hash.size() < 8 || hash.size() > 64) return false;
    for (char c : hash)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

// Configured response fields (add_headers) on 200 and 304; the values live in the config.
void StaticHandler::add_headers(Stream& s, const LocationConfig& loc, std::string_view path) {
    const auto& fields = !loc.hashed_headers.empty() && content_hashed(path) ? loc.hashed_headers : loc.add_headers;
    // What a password protects ([[site.auth]]) is never stored by a shared cache: a preset's
    // "public" (uploads, /build/, /static/) becomes "private" there, and a field only shared
    // caches act on (CDN-Cache-Control, Surrogate-Control: core/private_cache.hpp) is dropped.
    const bool guarded = s.auth.protected_path;
    // A file still being written (file_settled) is stored by no cache at all: no-store, and none of the
    // location's lifetimes (2026-10-22).
    const bool unsettled = s.response.unsettled_file;
    for (const auto& h : fields)
        if ((!guarded && !unsettled) ||
            (!Headers::iequals(h.first, "cache-control") && !private_cache::shared_only_field(h.first) && !(unsettled && Headers::iequals(h.first, "expires"))))
            s.response.headers.add(h.first, h.second);
    if (unsettled) s.response.headers.add("Cache-Control", "no-store");
    else if (guarded) s.response.headers.add("Cache-Control", "private");
}

}  // namespace agensio
