// Routing: which site serves a Host header on a listening address, and which of the
// site's locations serves a normalised path. Both lookups are read-only over structures
// built at startup; per request they cost one hash lookup (host) and one scan over the
// site's locations, which are sorted so that the first match is the winner: exact
// matches, then suffixes (".php"), then prefixes (a folder by whole segments, `covers`), longest
// first within a kind, the implicit "/" last.
// Handlers are chosen per location (only "static" until phase C).
#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "config.hpp"

namespace agensio {

struct StringViewHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
};

class Router {
public:
    // Registers a site's server names. The first "*" name or `default = true` becomes
    // the default site; failing both, the first site added is.
    void add_site(const SiteConfig& site);

    // The site for a raw Host header value (may include a port), or the catch-all, or
    // null when the host matches nothing and the listener has no catch-all.
    const SiteConfig* site(std::string_view host) const noexcept;

    // The location serving `path` (normalised, starting with '/'). A site always has at
    // least the implicit "/" prefix location, so this never fails.
    static const LocationConfig& location(const SiteConfig& site, std::string_view path) noexcept {
        // One pass over the sorted list: an exact hit wins at once; the first suffix and
        // the first (= longest) prefix hits are remembered. A prefix that runs something (proxy,
        // FastCGI, CGI) takes its whole subtree: /api/x.php below a proxied /api/ goes to the
        // origin, as Apache's ProxyPass and Caddy's reverse_proxy send it (docs/design-refusals.md
        // 7.2; a suffix location first until 0.1.0-alpha.164). A static one never takes a script's
        // ending from its suffix location: until 0.1.0-alpha.165 one with `final` did (nginx ^~),
        // and sent the source; what may not run in a directory is a `refuse` pattern.
        const LocationConfig* suffix = nullptr;
        for (const LocationConfig& loc : site.locations) {
            if (loc.exact) {
                if (path == loc.path) return loc;
                // A script's path-info form ("/install.php/x"), which FastCGI runs as the script:
                // decided here, not by a suffix location. Exact locations come longest first, so one
                // naming the whole path has already won.
                if (loc.script_exact && path.size() > loc.path.size() && path[loc.path.size()] == '/' && path.starts_with(loc.path)) return loc;
            } else if (loc.suffix) {
                if (!suffix && suffix_hit(path, loc.path) && (loc.script_dir.empty() || script_in(path, loc.path, loc.script_dir))) suffix = &loc;
            } else if (covers(loc.path, path)) {
                if (!suffix || loc.kind != HandlerKind::static_) return loc;
                return *suffix;
            }
        }
        return suffix ? *suffix : site.locations.back();
    }

    // A prefix location is a folder, as every other path of the configuration is: "/svc" takes "/svc" and
    // everything below "/svc/", never "/svcx"; "/svc/" takes only what is below it. Until 0.1.0-alpha.168
    // the letters alone, as nginx's: "/svc" took "/svcx" and "/svc-old/" too.
    static bool covers(std::string_view prefix, std::string_view path) noexcept {
        return path.starts_with(prefix) && (prefix.back() == '/' || path.size() == prefix.size() || path[prefix.size()] == '/');
    }

    // A suffix matches a segment's name at the end of the path or before a '/' ("/index.php/extra":
    // PATH_INFO), in any ASCII case and with the segment's trailing dots dropped, as `refuse` and the
    // refused endings compare (docs/design-refusals.md 7.2): "/x.PHP" and "/x.php." are ".php" paths.
    // A location that runs scripts runs only the spelling it names (the FastCGI and CGI handlers).
    // Until 0.1.0-alpha.164 the bytes as written: those two went past the .php location and a site
    // that refused no ending on "/" sent them as files, the PHP source with them.
    static bool suffix_hit(std::string_view path, std::string_view suffix) noexcept {
        for (std::size_t p = path.find(suffix); p != std::string_view::npos; p = path.find(suffix, p + 1)) {
            const std::size_t end = p + suffix.size();
            if (end == path.size() || path[end] == '/') return true;
        }
        return other_spelling(path, suffix) != std::string_view::npos;
    }

    // The script a suffix names sits directly in `dir`: "/index.php" and "/index.php/x" in "/",
    // "/core/install.php" in "/core/", never "/modules/x/evil.php". The script is the one the handler
    // runs: the path up to its first ending spelled as written (as FastCGI splits PATH_INFO), so
    // "/A.PHP/x.php" is A.PHP/x.php; only where none is, the first in another spelling, which the
    // handler refuses ("/X.PHP" is a 404 of this location's, not a file sent by the next).
    static bool script_in(std::string_view path, std::string_view suffix, std::string_view dir) noexcept {
        for (std::size_t p = path.find(suffix); p != std::string_view::npos; p = path.find(suffix, p + 1)) {
            const std::size_t end = p + suffix.size();
            if (end != path.size() && path[end] != '/') continue;
            return directly_in(path.substr(0, end), dir);
        }
        const std::size_t end = other_spelling(path, suffix);
        return end != std::string_view::npos && directly_in(path.substr(0, end), dir);
    }

    // The end of the first segment of `path` whose name, its trailing dots dropped, ends with `suffix`
    // in any ASCII case, or npos: what the two above ask when no ending is spelled as written. Out of
    // line, in a file linked after the request path's (core/router_spellings.cpp): inline here it moved
    // the HTTP/3 rows' code, 7 % more cycles with the same instructions (bench/results/layout-20261222-014101.md).
    static std::size_t other_spelling(std::string_view path, std::string_view suffix) noexcept;

    // The listener's catch-all (`server_name = ["*"]` or `default = true`), or null: then a
    // Host no site lists is answered 421 Misdirected Request.
    const SiteConfig* default_site() const noexcept { return default_site_; }

private:
    static bool directly_in(std::string_view script, std::string_view dir) noexcept {
        return script.starts_with(dir) && script.find('/', dir.size()) == std::string_view::npos;
    }

    std::unordered_map<std::string, const SiteConfig*, StringViewHash, std::equal_to<>> by_name_;
    const SiteConfig* default_site_ = nullptr;
    bool single_ = false;  // every name resolves to the default site: no lookup per request
};

}  // namespace agensio
