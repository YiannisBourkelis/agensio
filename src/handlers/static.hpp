// Static file handler: turns a request into a Response served from the cache or a file.
// No socket I/O here; the protocol connection writes the Response. The dispatcher picks the
// site and the location; this handler applies the location's root, index, try_files and
// policies. An internal redirect from try_files re-enters the router with the new path.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "cache.hpp"
#include "config.hpp"
#include "core/router.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "file.hpp"
#include "core/refuse.hpp"
#include "handlers/encoding.hpp"
#include "path.hpp"

namespace agensio {

// Whether a file read on a cache miss is settled enough to be cached (2026-10-22): not modified in
// the current second or the one before (whole seconds, so one to two seconds after its last write),
// and unchanged while it was read (`after`: the descriptor's fstat once the
// bytes are in; `before` again when nothing was read). An in-place update (`npm run build` into
// public/build) is served while it writes, and a prefix cached then went to every client for a
// second with the location's lifetime (Laravel's /build/: immutable for a year). An mtime more than
// a second ahead (an archive's, a skewed NFS clock's) is no writer at work and counts as settled.
// A file that is not settled is served once, uncached, with no-store.
inline bool file_settled(const FileInfo& before, const FileInfo& after, std::int64_t now) noexcept {
    if (after.size != before.size || after.mtime != before.mtime) return false;
    return before.mtime < now - 1 || before.mtime > now + 1;
}

// Whether a path ends with one of `endings`: its last characters compared without regard to case,
// trailing dots dropped, as `refuse` compares (`x.PHP`, `x.PhP`, `x.php.` are all `x.php`; Drupal's
// .htaccess spells the same rule). `x.php.jpg` is a .jpg. Pure, so it is unit tested with the spellings
// a live report found served as source (2026-09-20).
inline bool has_ending(std::string_view path, const std::vector<std::string>& endings) noexcept {
    while (!path.empty() && path.back() == '.') path.remove_suffix(1);
    for (const std::string& d : endings) {
        if (d.size() > path.size()) continue;
        const std::string_view tail = path.substr(path.size() - d.size());
        bool same = true;
        for (std::size_t i = 0; i < d.size() && same; ++i) {
            const unsigned char a = static_cast<unsigned char>(tail[i]), b = static_cast<unsigned char>(d[i]);
            same = a == b || ((a | 0x20) == (b | 0x20) && ((a | 0x20) >= 'a' && (a | 0x20) <= 'z'));
        }
        if (same) return true;
    }
    return false;
}

// What a static location refuses by name before any file is looked up, each answered 404: dotfiles
// (unless it opts in) and, where it serves some endings alone, every other. One rule for a
// request and for the index file found for a directory, so an index the location refuses by
// name is never served from the directory either (alpha.53 report: /sub/ served sub/index.php
// as source on the drupal, laravel and grav presets while /sub/index.php was 404).
inline bool refused_by_name(const LocationConfig& loc, std::string_view path) noexcept {
    return (!loc.hidden_files && has_hidden_segment(path)) || (!loc.allow_suffixes.empty() && !has_ending(path, loc.allow_suffixes));
}

// Whether a GET for `path` by name would be refused before anything is read or run: the site's
// refuse patterns, a location that answers 404 whatever exists (handler = "deny"), or the refusals
// by name of the static location that owns the path. A directory's index this says is refused is
// passed over as if it were missing (alpha.55), so the index is never served or run and try_files
// goes on, to the front controller where there is one.
inline bool refused_request(const SiteConfig& site, const LocationConfig& owner, std::string_view path) noexcept {
    if (!site.refuse.empty() && refuse::match(site.refuse, path)) return true;
    return owner.kind == HandlerKind::static_ && (owner.handler == "deny" || refused_by_name(owner, path));
}

class CopyMaker;
class ErrorLog;

class StaticHandler {
public:
    StaticHandler(const Config& cfg, FileCache& cache);

    // The copies of cached files made once (docs/design-compression.md 5), for a site with
    // response_compression on: set by the server when any site has it; null, no copy is asked.
    void set_copy_maker(CopyMaker* maker) noexcept { copies_ = maker; }
    void set_error_log(ErrorLog* log) noexcept { log_ = log; }
    // A copy's metadata and prebuilt blocks from its file's entry: the file's type, dates and
    // tag with the coding appended ("...-br"), the coding's headers and Vary, Accept-Ranges as a
    // twin has. Called on the copy maker's thread with the copy's bytes in place.
    static void fill_copy(CacheEntry& copy, const CacheEntry& file, const FileInfo& fi, Encoding coding);

    enum class Outcome { done, redirect };  // redirect: ws.path holds the try_files target

    // Serves ws.path under `loc` (cache, file, try_files). ws.now must be set by the caller.
    Outcome serve_location(Stream& s, const LocationConfig& loc, WorkerState& ws);

    // Fills s.response with a canned error page. `allow` adds an Allow header (405).
    void error(Stream& s, int status, bool keep_alive, std::string_view allow = {});

    enum class RangeOutcome { whole, partial, done };
    // `extra`: the representation's Content-Encoding and Vary lines, if any (a pre-compressed twin).
    RangeOutcome apply_range(Stream& s, std::uint64_t size, std::string_view content_type, std::string_view etag,
                             std::string_view last_modified, std::uint64_t& first, std::uint64_t& length,
                             std::string_view extra = {});
    // 503 with Retry-After: a request this worker cannot take on now (static_methods.cpp).
    [[gnu::cold]] static void busy(Stream& s);
    // 204 with an Allow header (OPTIONS).
    void no_content(Stream& s, std::string_view allow);

    static constexpr int kMaxInternalRedirects = 8;  // try_files fallbacks per request (nginx: 10)

    // The type and coding the file at ws.fs_path is served with (docs/configuration.md 6c).
    static ServedType type_of(const LocationConfig& loc, const WorkerState& ws);

private:
    enum class Lookup { found, responded, redirect, no_descriptor };  // the last: nothing could be opened, whatever is there

    Lookup plain_lookup(Stream& s, const LocationConfig& loc, WorkerState& ws, File& f, FileInfo& fi);
    Lookup try_files_lookup(Stream& s, const LocationConfig& loc, WorkerState& ws, File& f, FileInfo& fi);
    Lookup index_lookup(const LocationConfig& loc, WorkerState& ws, File& f, FileInfo& fi);
    // Where a lookup found nothing to answer with: the no_file rules first, then `last` (try_files'
    // fallback or status step), else 404.
    Lookup not_found(Stream& s, const LocationConfig& loc, WorkerState& ws, const TryStep* last);
    // A method the location does not serve on a site with no_file rules (static_methods.cpp): kept
    // out of the GET path's code, compiled apart and cold; nothing for the requests it does not decide.
    [[gnu::cold]] std::optional<Outcome> rules_alone(Stream& s, const LocationConfig& loc, WorkerState& ws);

    // The answer where no descriptor was free to open ws.fs_path, and its line in the error log.
    [[gnu::cold]] Outcome no_descriptor(Stream& s, WorkerState& ws);

    void serve_entry(Stream& s, EntryPtr e);  // takes ownership of the ref; picks a twin by Accept-Encoding
    // The cache guards of a file's 200 or 304: no-store for a file still being written, private behind
    // a password; the site's [[site.response_headers]] rules give way to both (core/response_fields.hpp).
    static void guard_cache(Stream& s);
    // Metadata and prebuilt header blocks shared by memory, descriptor and twin entries:
    // `coding` names the twin's Content-Encoding, `vary` adds Vary: Accept-Encoding.
    void fill_entry(CacheEntry& e, const FileInfo& fi, std::string_view path, std::string_view content_type,
                    Encoding coding, bool vary, std::time_t now);
    void load_variants(CacheEntry& parent, const FileInfo& fi, const LocationConfig& loc, WorkerState& ws,
                       std::time_t now);
    bool twins_unchanged(const CacheEntry& e, WorkerState& ws);
    // Whether a file just cached gets copies (docs/design-compression.md 5): the site has the key on,
    // the type is compressible, the size within [min_size, the maker's cap], no twin on disk, no
    // stored coding, settled.
    // The copies of a cached file to make for the site (its brotli and gzip), none when it gets none.
    Codings copies_wanted(const CacheEntry& e, WorkerState& ws, const ServedType& mi, bool settled) const;
    CopyMaker* copies_ = nullptr;
    ErrorLog* log_ = nullptr;
    void serve_file(Stream& s, File&& f, const FileInfo& fi, const ServedType& type);
    void redirect_slash(Stream& s, WorkerState& ws);
    static bool not_modified(const Request& req, std::string_view etag, std::string_view last_modified) noexcept;

    const Config& cfg_;
    FileCache& cache_;
};

// Helpers shared with tests and the other handlers.
void make_etag(std::int64_t mtime, std::uint64_t size, std::string& out);
// The filesystem path for ws.path under the location: root + path, or with `alias` the
// alias directory in place of the location prefix (nginx semantics). Result in ws.fs_path.
void fs_path_of(const LocationConfig& loc, WorkerState& ws);

// [[site.rewrite]] (docs/design-rewrite.md 6.1 to 6.3): the site's rules of one kind asked once, with
// ws.path and the query as it is at this step (the one sent, or what an always rule built). A rule
// that takes the path writes its result into the worker's spare strings, which nothing reads, and the
// result takes its place by a swap once it is whole: ws.path the path the request is answered by,
// ws.query its query, ws.asked_path the path the client asked for. The target in the request never
// changes (the access log, REQUEST_URI, the redirect to a directory's slash form). Only `rewritten`
// changes ws; the caller judges the result and routes it. A result the Windows path rules refuse is
// `not_a_path`, 404 as a '..' segment.
rewrite::Outcome take_rewrite(const Stream& s, WorkerState& ws, rewrite::When when);
// The rules of when = "no_file" (5.4), asked by a lookup that came to its fallback or its 404 while the
// window is open (ws.no_file, opened by the routing of the request): closes it, and marks the hop
// (ws.rule_hop) when a rule rewrote the request. The lookups call it, and nothing else does.
rewrite::Outcome ask_no_file(const Stream& s, WorkerState& ws);

}  // namespace agensio
