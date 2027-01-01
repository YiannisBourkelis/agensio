// Configuration model and TOML loader.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <ostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/auth.hpp"
#include "core/request.hpp"
#include "core/response_rules.hpp"
#include "core/rewrite.hpp"
#include "core/site_fields.hpp"
#include "handlers/encoding.hpp"
#include "net/cidr.hpp"
#include "services/log.hpp"
#include "services/json.hpp"
#include "upstream/options.hpp"

namespace agensio {

// `auth` is never configured: the dispatcher returns a location of that kind while a password is
// verified on the pool ([[site.auth]]); the connection waits for it and routes the request again.
enum class HandlerKind : std::uint8_t { static_, fastcgi, proxy, cgi, control, httparena, auth };

struct HttparenaDataset;  // handlers/httparena.hpp: the benchmark handler's dataset, loaded at config time

struct TlsConfig {
    std::filesystem::path cert;
    std::filesystem::path key;
    bool automatic = false;  // `tls = "auto"`: issued and renewed by the built-in ACME client (H3)
};

// [server] acme = { email, directory, ca, storage }: the CA the automatic certificates come from.
struct AcmeConfig {
    bool enabled = false;
    std::string email;  // account contact; the CA sends expiry warnings there
    std::string directory = "https://acme-v02.api.letsencrypt.org/directory";
    std::string ca_file;  // trust anchor for the directory's own TLS ("" = system store; tests: Pebble's)
    std::string storage;  // account key and per-site key.pem/fullchain.pem; default <state_dir>/acme
    int timeout_s = 30;   // each network step of an order (not a configuration key: the unit test shortens it)
};

// One element of a try_files list.
struct TryStep {
    enum class Kind {
        uri,       // "$uri": the request path as a regular file
        uri_dir,   // "$uri/": the request path as a directory (index, or redirect to the slash form)
        fallback,  // "/path": internal redirect, routed again through the locations
        status,    // "=404": answer with this status
    };
    Kind kind = Kind::uri;
    std::string target;  // fallback: normalised path (a "?query" suffix is dropped)
    int status = 0;      // status: 403 or 404
};

// The content types the server sends for the files it serves (docs/configuration.md 6c, 0.1.0-alpha.100),
// over the built-in table (mime.cpp): root's [mime_types] in the main file for every site, and a
// site's own mime_types over it. An entry is by ending (lower case, no leading dot, "sh",
// "js.gzip": the longest ending of the file's name decides) or by the exact path a file is served at
// ("/.well-known/apple-app-site-association"), and gives the type and, for a file stored
// compressed, its coding ("gzip", "br"). Checked at load (mime_entry_problem); merged per site
// into one table its locations share, resolved at cache fill, so a hit pays nothing.
struct MimeType {
    std::string type;
    std::string encoding;            // "", "gzip" or "br"
    enum class From : std::uint8_t { builtin, server, site } from = From::server;  // the layer that decided (path_check)
};
struct MimeTypes {
    std::map<std::string, MimeType, std::less<>> endings;
    std::map<std::string, MimeType, std::less<>> paths;
    bool empty() const noexcept { return endings.empty() && paths.empty(); }
};

// A [[site.location]] block, fully resolved: every field has the site's value unless the
// block set its own. The site always ends with an implicit "/" prefix location.
struct LocationConfig {
    std::string path;  // prefix ("/", "/static/"), the whole path (exact) or an ending (suffix, ".php")
    bool exact = false;
    // Exact, for a .php script with no ".php/" before its end (set by finalize_site): it also takes
    // the script's path-info form, "/x.php/rest", which FastCGI runs as /x.php (core/script_split.hpp),
    // so a refused script never runs through a suffix location and an entry point keeps PATH_INFO.
    bool script_exact = false;
    bool suffix = false;
    bool path_only = false;  // nothing but its path (and match) written: refused where it would replace a preset's prefix or suffix (apply_preset)
    bool no_handler = false;  // written without saying what answers (handler, upstream, cgi): refused for .php files (check_php_handlers)
    // Suffix only, the key scripts_only_directly_in: the script (the path up to the ending) must sit
    // directly in this directory, "/" for the root, "/core/" for Drupal's core entry points; "" =
    // anywhere. The Drupal preset writes two, after Drupal's own .htaccess, which refuses PHP below
    // any other directory.
    std::string script_dir;
    std::vector<std::string> allow_suffixes;  // when set, only paths ending with one of these are served (else 404)
    std::string root;   // absolute, canonical, no trailing slash; the file is root + path
    std::string alias;  // nginx alias: the file is alias + (path minus the location prefix); empty = use root
    std::vector<std::string> index;
    std::vector<TryStep> try_files;  // empty: plain lookup (file, directory index, 404)
    bool hidden_files = false;
    bool symlinks_deny = false;
    std::string handler = "static";  // "static" or "fastcgi" ("proxy" arrives in phase D)
    HandlerKind kind = HandlerKind::static_;
    std::string origin;  // "" when configured by hand, else what generated it: "preset:wordpress", "root:FILE", "agensio" (explain)
    FcgiConfig fastcgi;                        // handler = "fastcgi": upstream and options
    UpstreamConfig proxy;                      // handler = "proxy": the origin (`upstream = "http://..."`) and options
    // The folder of the site that the path in the proxy's upstream stands for ("http://host:port/v2/").
    std::string_view proxied_folder() const noexcept { return proxy.of_site ? std::string_view("/") : std::string_view(path); }
    UpstreamConfig cgi;                        // handler = "cgi": a process per request (`cgi = { ... }`)
    std::shared_ptr<const HttparenaDataset> httparena;  // handler = "httparena" (AGENSIO_HTTPARENA builds only): `httparena = { dataset }`
    bool priority = false;                     // may use the pool slots reserved by priority_reserve
    std::uint64_t id = 0;  // unique for the process's life (cache key scope); set by finalize_site
    std::shared_ptr<const MimeTypes> mime_types;  // the site's, root's under it; null when neither has any (the built-in table alone)
    MethodSet methods = kStaticMethods;      // what the handler serves here (`methods = [...]` narrows it)
    std::string allow = "GET, HEAD, OPTIONS";  // Allow header for 405 and OPTIONS
};

// Every method an application handler may see; TRACE and CONNECT never reach a handler.
constexpr MethodSet kFcgiMethods = kStaticMethods | method_bit(Method::post) | method_bit(Method::put) |
                                   method_bit(Method::del) | method_bit(Method::patch);

// The php-fpm pool agensio generates for a site with `user` and no `php.socket`
// (C3b, docs/design-per-site-users.md): one per site, in the pool directory of its PHP version
// (docs/design-php-versions.md 5); `agensio pools` writes it, `-t --explain` shows it.
struct PhpPool {
    bool generated = false;
    std::string name;       // "agensio-<user>-<8 hex of the domain>", also the pool file's stem
    std::string socket;     // <server.pools_run>/<name>-<version>.sock: two versions' masters may listen for one site
    std::string state_dir;  // <server.state_dir>/<user>/php/<domain>, holding tmp/ and sessions/
    std::string version;    // the PHP version whose runtime runs it ("" = none named and none installed)
    std::string version_from;  // "site" (php.version), "server" ([server] php_version), "newest" (installed), ""
    std::string pm = "ondemand";  // ondemand (nothing resident while idle) | dynamic | static (benchmarks)
    unsigned children = 8;      // pm.max_children
    unsigned max_requests = 500;
    std::string memory_limit = "256M";  // php_size's form, or "-1"
    unsigned max_execution_time = 60;
    unsigned max_input_time = 60;
    std::vector<std::string> open_basedir;                      // default: project root, tmp, sessions
    std::vector<std::pair<std::string, std::string>> extra;    // php_admin_value passthrough
    bool operator==(const PhpPool&) const = default;
};

// [[site.access]] (2026-10-07, docs/configuration.md 19, docs/design-site-operations.md 22):
// who may fetch a path of the site, by client address. Checked on the normalised path after
// the site is found and before a location is chosen, so whichever location would serve the
// request (a .php suffix, a proxy, a static file) the rule has already applied; this is
// where nginx's per-location allow/deny is bypassed by a regex location. The longest rule
// covering a path decides; every rule is an allow list, so nothing is open by omission.
struct AccessRule {
    std::string path;     // a prefix covers whole segments ("/admin": /admin, /admin/x, never /administrator); "/" covers the site
    bool exact = false;   // match = "exact": this path, and the script it names run with path info (access::script_of)
    bool any = false;     // allow = ["any"]: everyone (reopens a subtree of a restricted path)
    bool report = false;  // mode = "report": log who would be refused, refuse nobody
    std::vector<Cidr> allow;              // the entries with named sets expanded
    std::vector<std::string> allow_text;  // as written ("@office", "10.0.0.0/8"): --explain, site_show, the log
    std::string origin;   // "" written in the site file, "preset:wordpress" added by a preset
};

// [[site.auth]] (2026-10-08, docs/configuration.md 19b, design section 25): a password in front
// of a path. The user file is read and checked once per load, shared by the rules that name it.
struct AuthUserFile {
    std::string path;
    std::vector<auth::User> users;
    std::uint64_t id = 0;  // unique per load: a connection's memo of a login names the load it was checked against
};

struct AuthRule {
    std::string path;     // matched like an access rule: whole segments, any case, the longest decides
    bool exact = false;
    bool open = false;    // open = true: no password here, below a protected path
    std::string users_path;
    std::shared_ptr<const AuthUserFile> users;
    std::string realm;    // the challenge's realm (default: the site's first name)
    std::vector<Cidr> skip;              // skip_for, sets expanded: these clients need no password
    std::vector<std::string> skip_text;  // as written
    bool plain_http = false;             // plain_http = "allow": asked over plain HTTP too
    enum class Credentials : std::uint8_t { preset, pass, strip };
    Credentials credentials = Credentials::preset;  // resolved at load: pass for PHP sites, strip otherwise
    std::string origin;        // "" written in the site file, "preset:wordpress" added by a preset
};

// A path pattern the site refuses with 404 (`refuse`, 2026-10-08, core/refuse.hpp): gitignore-
// style, compiled once at load; a preset's refusals are patterns too. One segment of it, lower
// case: the literals around its '*'s.
struct RefuseSegment {
    std::string first;             // before the first '*' (the whole segment when it has none)
    std::string last;              // after the last '*'
    std::vector<std::string> mid;  // between the stars, in order
    bool star = false;
};

struct RefusePattern {
    std::string text;                 // as written: --explain, site_show, path_check
    bool preset = false;              // the preset's own (apply_preset, docs/design-refusals.md 8), not the site's
    bool ending = false;              // one '*' and an ending ("*.sql", "*~"): it names files, so not asked of what follows a script that runs (refuse::past_script)
    std::vector<RefuseSegment> head;  // matched from the site's root; empty for a name in any directory
    bool deep = false;                // a "**" (or a name without '/'): any number of directories, then `tail`
    std::vector<RefuseSegment> tail;
};

// A site's patterns, and what refuse::index builds over them so a path is compared with a few
// patterns only: one that ends in a name at any depth ("*.sql", "/user/**/*.yaml") is found by the
// last byte that name must end with (256: it ends with '*'), another anchored one by its first
// segment when that is a literal (`groups`, one per distinct name), else it is in `anchored_any`;
// "**/a/b" in `anywhere`.
struct RefuseSet {
    struct Group {
        std::string first;                  // the literal first segment, lower case
        std::vector<std::uint8_t> members;  // indexes into patterns
    };
    std::vector<RefusePattern> patterns;
    std::vector<std::uint8_t> names, anchored_any, anywhere;
    std::array<std::uint8_t, 258> name_at{};
    std::vector<Group> groups;
    std::size_t longest_first = 0;  // the longest literal first segment of a group
    bool empty() const noexcept { return patterns.empty(); }
};

// One [[site.redirect]] rule (docs/redirects.md 5, alpha.82), compiled by core/redirect.hpp: the
// path the client asked for (normalised, case-sensitive) and, for an exact rule, the query
// parameters it requires; the target split so the Location is written byte by byte.
struct RedirectRule {
    std::string text;  // `from` as written, for messages
    std::string from;  // the normalised path
    std::vector<std::pair<std::string, std::string>> params;  // an exact rule's query parameters, decoded
    bool exact = false;
    int status = 301;  // 301, 302, 307, 308 or 410 (no target)
    std::string to;    // as written
    std::string origin;  // "https://host[:port]" for an absolute target, "" for a path of the site
    std::string to_path, to_query, to_fragment;  // already valid in a URI; the query and fragment without ? and #
    bool keep_remainder = true;  // prefix rules: the rest of the path follows the target
    bool keep_query = true;      // the request's query follows the target's
    std::string cache_control;   // "max-age=N" for a permanent rule unless cache = "none"; "" otherwise
};

// A site's rules and what redirect::index builds over them: exact rules by path (several when they
// name different query parameters, most parameters first), prefix rules longest first behind a test
// of the path's first byte, so a site without rules pays nothing and one with many pays a lookup.
struct RedirectSet {
    struct Hash {
        using is_transparent = void;
        std::size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    std::vector<RedirectRule> rules;
    std::unordered_map<std::string, std::vector<std::uint16_t>, Hash, std::equal_to<>> exact;
    std::vector<std::uint16_t> prefixes;
    std::array<std::uint64_t, 4> first{};  // a bit per first byte after '/' of a prefix rule
    bool root_prefix = false;              // a prefix rule from "/": every path is a candidate
    bool empty() const noexcept { return rules.empty(); }
};

// response_compression (docs/design-compression.md 3): the main file's [response_compression] holds
// every site's defaults and the encoders' tuning; a site's own response_compression overrides the
// fields it names (codings replaces the list, extra_types adds to it) and alone has exclude_paths.
// Merged when the site loads (SiteConfig::compression), so the request path reads one struct per
// site and every field applies at a reload. Off unless enabled: no CPU is spent unless asked.
// Levels and windows are set explicitly so a library upgrade never changes what agensio sends; the
// windows (zstd 2^19, brotli 2^18) are not keys.
struct CompressionConfig {
    bool enabled = false;
    // An answer agensio itself knows to be a signed-in visitor's (a [[site.auth]] path, an address
    // rule's admission, a browser-replayed Authorization) is compressed too: false is the BREACH guard
    // (section 7); an application's own login is invisible to the server, its pages are padded.
    bool compress_signed_in = false;
    bool compress_event_streams = false;  // text/event-stream too, each event sent as it comes where buffering = false (handlers/compressed_body.hpp)
    bool offload = false;                 // the browser's Accept-Encoding kept from the application, so agensio compresses
    std::vector<std::string> codings = {"zstd", "br", "gzip"};  // offered, the order decides a tie
    // The list was written, in the main file or on the site: it then decides the .br and .gz files
    // beside a cached file too. The default list is trimmed to the codings the build can produce,
    // which says nothing about a file the site's build left on disk (serving it needs no library).
    bool codings_written = false;
    int level_zstd = 3;  // 1..9
    int level_br = 3;    // 1..6; 3 since bench/results/compression-levels-20261030.md (4 before)
    int level_gzip = 5;  // 1..9
    std::size_t min_size = 1024;
    std::vector<std::string> extra_types;    // media types beyond compressible_type, lower-case, no parameters
    std::vector<std::string> exclude_paths;  // a site's alone: "/"-rooted prefixes, at most 32
    // The fields a site's own table named (bits of Field), for -t --explain: the rest came from the
    // main file. 0 in the main file's table itself.
    enum Field : std::uint16_t {
        f_enabled = 1,
        f_signed_in = 2,
        f_event_streams = 4,
        f_offload = 8,
        f_codings = 16,
        f_levels = 32,
        f_min_size = 64,
        f_extra_types = 128,
        f_exclude_paths = 256,
    };
    std::uint16_t own = 0;
};

struct SiteConfig {
    std::vector<std::string> server_names;  // lower-case host names, "*" matches anything
    std::string user;   // hosting: PHP runs as this user in its own pool, logs are owned by it
    std::string group;  // default: the user's primary group
    PhpPool pool;
    std::vector<std::string> listen;        // "host:port" strings, normalised
    bool listen_default = false;            // listen came from [server] listen_tls / listen_plain (docs/configuration.md 1c)
    // The protocols of this site's listeners: [server] protocols unless the site says
    // otherwise (a TLS port that must stay HTTP/1.1 next to one that offers h2). Sites on
    // one address must agree. Resolved at load into the flags the listener takes.
    std::vector<std::string> protocols;
    bool h2 = true;
    bool h2c = false;
    bool h3 = false;  // "h3" in protocols: QUIC on the TLS listener's port (phase I, docs/design-http3.md)
    bool hq_interop = false;  // "hq-interop" in protocols: the interop runner's transport tests (AGENSIO_INTEROP builds only)
    std::string alpn_wire;
    std::string app;                        // preset: "laravel", "php", "static" or "" (none)
    // [[site.redirect]] (docs/redirects.md 5, alpha.82): path redirects, checked after `refuse` and
    // before the access and password rules. redirects_all: a prefix rule from "/" answers every
    // request (a whole domain moved), so the site needs no root. redirect_notes: what -t, the error
    // log and health say about the rules (chains, a soft 404, a rule under a protection). The string
    // `redirect` key went in alpha.82 ("https" in alpha.76).
    RedirectSet redirects;
    bool redirects_all = false;
    std::vector<std::pair<std::string, std::string>> redirect_notes;  // code, text
    // [[site.rewrite]] (docs/design-rewrite.md, docs/configuration.md 14d): a path of the site answered
    // as another path of it, the visitor keeping the address asked for. rewrite_specs: the rules as
    // written, in the file's order (what -t --explain prints). rewrites: the same rules compiled once
    // at load (core/rewrite.hpp), held through a pointer, so the copies of the configuration the
    // server holds share one set; never changed afterwards, and asked by each worker with its own
    // scratch. rewrite_always: the set has rules asked before a location is chosen (when =
    // "always"); rewrite_no_file: rules asked where a lookup comes to its fallback or its 404 (when =
    // "no_file"). rewrite_limit: [server] max_header_size, which bounds
    // what a rule may build (414 past it). rewrite_notes: what -t, the error log and health say
    // about the rules (a pattern that takes every path, a prefix rule a pattern answers before).
    std::vector<rewrite::Spec> rewrite_specs;
    std::shared_ptr<const rewrite::RuleSet> rewrites;
    bool rewrite_always = false;
    bool rewrite_no_file = false;
    std::size_t rewrite_limit = 16 * 1024;
    std::vector<std::pair<std::string, std::string>> rewrite_notes;  // code, text
    // [[site.response_headers]] (alpha.89, docs/headers.md 2, core/response_rules.hpp): the rules as
    // written and their per-field resolution by path; header_notes, what -t, the error log and
    // health say about them (a CSP set over an application's own, X-XSS-Protection turned on).
    ResponseRules response_headers;
    // The preset's own rules (apply_preset: Laravel's /build/, WordPress's uploads, Django's /static/ and
    // /media/), as it makes them, before a written rule at their path leaves a field out; joined to
    // response_headers.rules after the written ones (add_given_rules), and again by a preview.
    std::vector<HeaderRule> preset_headers;
    std::vector<std::pair<std::string, std::string>> header_notes;  // code, text
    // response_headers_baseline (alpha.94, docs/headers.md 4): the preset's baseline, rules marked `baseline`
    // in response_headers below every written one; unset: on for a site with app, off without.
    std::optional<bool> response_headers_baseline;
    // response_compression (docs/design-compression.md 3): the main file's [response_compression]
    // with this site's own fields over it, merged at load. A copy per site, not a pointer into the
    // Config, which is moved into its Generation after loading; a site held back at a reload keeps the
    // copy of its last good version, matching the cache entries keyed by its locations. Read at
    // routing only when enabled: a site that does not compress pays the one test.
    CompressionConfig compression;
    // The codings this site offers in its order (compression.codings), built at load for the one
    // choose_encoding call of a request's routing and for which copies of a cached file are made;
    // empty when compression is off.
    Codings codings;
    // response_headers_offer_declined (alpha.94, docs/headers.md 7): the offered fields (4.1) the owner
    // said the site must not send, in their canonical spelling; path_check's offer and health's
    // response_headers_suggested leave them out.
    std::vector<std::string> response_headers_offer_declined;
    // http (docs/redirects.md 2, alpha.76): what a request over plain HTTP gets. A TLS site on port
    // 443 also listens on port 80 at the same addresses (http_listen) and redirects there; on another
    // port it has none unless `http = { listen = [...] }` names them. A site without TLS serves plain
    // HTTP, or with "redirect" (a proxy in front holds the certificate) redirects the requests a
    // trusted proxy does not mark https. http_redirect is the one flag a request tests.
    enum class Http : std::uint8_t { serve, redirect, off };
    Http http = Http::serve;
    bool http_given = false;               // the key was written (health suggests nothing then)
    bool http_redirect = false;            // plain requests get a 308 to https (certificate validation excepted)
    std::vector<std::string> http_listen;  // a TLS site's plain addresses, normalised like listen
    std::uint16_t https_port = 443;        // the port the redirect names (left out when 443)
    // canonical (docs/redirects.md 3, alpha.81): the one name of the site its other listed names
    // redirect to (308, path and query kept); "" for none. canonical_redirect when there is another
    // name; before_routing (http_redirect or canonical_redirect) is the one flag a request tests.
    std::string canonical;
    bool canonical_redirect = false;
    bool before_routing = false;
    // What a plain request the site redirects gets under /.well-known/acme-challenge/ and
    // /.well-known/pki-validation/ (docs/redirects.md 1, alpha.77): a regular file of the root, else
    // 404; nothing runs, no index, no fallback, the PHP endings and source backups refused; no root
    // for a proxied preset, whose root is a project directory. Built by finalize_site when
    // http_redirect; before alpha.77 those requests went through the site's locations.
    LocationConfig validation;
    std::string root;                       // absolute document root, no trailing slash
    std::string project_root;               // the root as given, before a preset appended its public/ or web/ (site-install's target)
    // app = "php": the project's directory served ("public", "web/public"), relative to the root as given;
    // "" serves the root itself (2026-10-22). PHP's open_basedir and the install stay on the project.
    std::string served_dir;
    // app = "laravel" | "php": the application's .env, relative to the project (2026-11-04, the
    // Laravel answer: "shared/.env" beside the releases); "" none. site_env and site_env_set
    // read and write it (services/dotenv.*), root's, group the site's account, 0640. laravel: ".env".
    std::string env_file;
    // app = "django" | "wagtail": the project's Python package (NAME/settings, NAME/wsgi.py),
    // which the tasks and the rendered unit load (2026-09-28, the owner's decision: a site
    // field given at site_create, not a parameter of every task).
    std::string project;
    // app = "node": the file node runs (relative to the project directory, server/server.js),
    // which the rendered unit starts; optional in the file, needed for the unit (2026-09-28).
    // app = "laravel-rust" | "laravel-go": the application's binary, relative to the project (app,
    // target/release/example-app; docs/design-site-operations.md 28.3).
    std::string entry;
    // app = "laravel-rust" | "laravel-go": the site has the queue worker's unit (ENTRY queue:work,
    // agensio-queue-USER.service; docs/design-site-operations.md 28.5).
    bool queue_worker = false;
    // app = "laravel-rust" | "laravel-go": the site has the scheduler's timer (the schedule_run task every minute,
    // agensio-schedule-SITE.timer; docs/design-site-operations.md 28.5).
    bool scheduler = false;
    std::size_t max_body_size = 0;          // this site's request-body limit (413 above; drives the pool's upload sizes); 0 = [server] max_body_size
    std::vector<std::string> index{"index.html"};
    std::vector<TryStep> try_files;  // default for locations that do not set their own
    FcgiConfig php;                  // `php = { socket = ... }`: default upstream for fastcgi locations
    UpstreamConfig proxy;            // `proxy = { ... }`: defaults for the proxy locations of this site
    std::optional<TlsConfig> tls;
    bool is_default = false;
    bool hidden_files = false;   // serve paths with a segment starting with '.' (.env, .git, .htaccess)
    bool symlinks_deny = false;  // refuse files whose canonical path leaves the root (realpath per cache miss)
    // `encoded_slashes = "allow"`: a path spelling a separator as a percent escape (%2F, %5C)
    // is decoded and looked up as before 2026-10-02, Apache's AllowEncodedSlashes NoDecode
    // in effect for a front controller that reads REQUEST_URI; the default ("deny") answers
    // 404 on every filesystem-backed location, Apache's Off. Proxy locations pass the raw
    // target either way.
    bool encoded_slashes_allow = false;
    // The site's own trusted_proxies (2026-10-13, docs/redirects.md 2.4): which of the server's
    // trusted proxies speak for this site, within the server's list; own and empty believes none.
    // Without the key the server's list holds and a request pays one test of the flag.
    bool own_trusted_proxies = false;
    std::vector<Cidr> trusted_proxies;
    std::vector<std::string> trusted_proxies_text;  // as written
    // hsts (2026-10-13, docs/redirects.md 4): Strict-Transport-Security on every HTTPS answer of the
    // site, PHP, proxied and errors included, replacing an application's own. Not written is none and
    // undecided (health may suggest it later), the application's own field going out unchanged;
    // "application" decides the same; "none" is none on any answer, an application's own removed (4.2).
    enum class Hsts : std::uint8_t { unset, none, on, application };
    Hsts hsts = Hsts::unset;
    std::uint64_t hsts_max_age = 31536000;  // a year
    bool hsts_subdomains = false;
    // What the site adds to the answers it gives over TLS (or that a trusted proxy marks https),
    // resolved at load: the request points at it once the site is known (core/site_fields.hpp).
    SiteFields tls_fields;
    // Sorted for Router::location: exact before prefix, longer before shorter, "/" last.
    std::vector<LocationConfig> locations;
    // Root additions (docs/design-site-operations.md 20): the files beside the managed site
    // file (sites.d/<domain>.root.toml) whose [[location]] tables were merged into this site,
    // each location marked origin "root:<file>"; root's alone, never written or read by the
    // control plane, so a site the tools manage keeps root's freedom.
    std::vector<std::string> root_additions;
    // The file this site was read from (absolute), and whether it is the last good version a
    // reload carried over because that file was set aside (docs/design-site-operations.md 26).
    std::string source;
    bool carried = false;
    // The file of this site, its own or its root additions, that another account than the main file's owner can change
    // (docs/configuration.md 11); empty when there is none, and then the site is root's word as the main file is. sites.d
    // is the server's account's to write, so of the managed files and of anything else there it is the site's own file. It
    // decides which account the site's programs may run as (account_refusal). Always empty without `server.user`: the
    // server is then whoever started it, and nothing is root's against it.
    std::string server_file;
    // The file's first line carries the control plane's marker ("# agensio:managed ", sites.cpp
    // kManagedMarker): site_update rewrites it, so a fix for the site is its command; a hand-written
    // site's fix is its file (the alpha.121 report: the fix sent a main-file site to a sites.d file).
    bool managed = false;
    // The preset this site is its own copy of (from_preset, docs/design-refusals.md 10), from the managed
    // file's first line; its app is "php" then and every rule of the copy is a line of the file. It tells
    // what the files are (application()), never what a request gets.
    std::string copied_from;
    // The digest (file_digest) of the text the site was parsed from: a carried site keeps its
    // own, so the record of the files served names the version that is served.
    std::size_t source_digest = 0;
    // The paths a login form or an authenticating API is posted to (`login_paths`,
    // 2026-10-02, docs/configuration.md 18), on top of the preset's own
    // (preset_login_paths): what the rendered fail2ban jail counts attempts on. Never read
    // when serving; a site without a preset of its own names them here.
    std::vector<std::string> login_paths;
    // Archives and database dumps the site serves on purpose (`public_archives`, 2026-10-17): paths
    // as served from the root, a directory ending in "/" covering all below it, which health's
    // archives_in_root counts as accepted, not as a finding. Never read when serving.
    std::vector<std::string> public_archives;
    // The site's own mime_types, as written (render, site_show); its locations share the table merged
    // with root's (LocationConfig::mime_types).
    MimeTypes mime_types;
    std::string access_log;    // absolute path, or "" for no access log (site `access_log`, default [log] access)
    int access_log_sink = -1;  // set by the Server: index into its log registry
    // access_log_exclude_paths (0.1.0-alpha.128, core/log_exclude.hpp): prefixes as written, "/"-rooted,
    // at most 16; a request under one writes no access-log line and no client address in the error log.
    std::vector<std::string> access_log_exclude;
    // access_log_keep_days (0.1.0-alpha.128, services/log_retention.*): 1 to 14, the rotated files of the
    // site's own access_log (below <log directory>/sites/) that hold a line older than this are deleted
    // hourly; 0, logrotate alone decides (14 days as shipped).
    int access_log_keep_days = 0;
    // [[site.access]], longest path first (an exact rule before a prefix of the same path);
    // empty, a request pays one test. `access_first` has a bit per byte that follows the
    // leading '/' of a rule's path (bit 0 for "/" itself, every bit for a rule on "/"), so a
    // request whose path starts with no such byte skips the scan.
    std::vector<AccessRule> access;
    std::array<std::uint64_t, 4> access_first{};
    // `refuse`: paths answered 404 whichever location would serve them (core/refuse.hpp);
    // empty, a request pays one test.
    RefuseSet refuse;
    // [[site.auth]], longest path first, with the same first-byte bitmap as `access`.
    std::vector<AuthRule> auth;
    std::array<std::uint64_t, 4> auth_first{};
    // An exact access or password rule (2026-10-09, the alpha.58 report, finding 1): a path that
    // runs a script is judged as that script too (access::script_of); and a CGI location, where
    // any path may run one. Without the first, a request pays nothing for it.
    bool exact_rules = false;
    bool cgi_locations = false;
};

// [log]
// [control] (phase F): the unix socket the control API and `agensio ctl` / `agensio mcp`
// talk to. Off unless the table exists. root and server.user are always admin; the
// groups give the roles to other accounts (control/roles.hpp).
struct ControlConfig {
    bool enabled = false;
    std::string socket;     // default: /run/agensio/control.sock (macOS: /usr/local/var/run/agensio/control.sock)
    std::string admins;     // group names, "" = nobody through that role
    std::string operators;
    std::string viewers;
    std::string audit;      // one line per mutating command or refusal; default next to the error log
    std::string sites_root; // where site_create suggests document roots ("" = /var/www)
    bool provision = true;  // fork the root provisioning helper at start (accounts, layout, pools, restart on request)
    bool install = true;    // site-install may download an application from an https URL (false: uploads only)
    bool install_private = false;  // let site-install fetch from loopback, private and link-local addresses (test beds, internal mirrors)
    std::string install_ca;        // PEM bundle site-install trusts instead of the system store (private mirrors, test beds)
    std::size_t upload_max = 512u * 1024 * 1024;  // `agensio ctl upload` body limit (PUT /v1/uploads/NAME)
    // The ceilings a site setting may be raised to through the control plane ([control]
    // site_limits): root owns the range, site-create/site-update move within it.
    struct SiteLimits {
        std::size_t max_body_size = 512u * 1024 * 1024;
        std::size_t memory_limit = 512u * 1024 * 1024;
        unsigned max_execution_time = 300;
        unsigned max_input_time = 300;
        unsigned children = 32;
        unsigned max_requests = 1000000;
    } site_limits;
    // Site tasks (F13, services/tasks.*): where the interpreters live ([control] runtimes,
    // one directory per runtime, root's alone), the bounds of every run ([control]
    // task_limits) and whether tasks that download may run ([control] task_downloads).
    struct Runtimes {
        std::string ruby = "/usr/bin";
        std::string node = "/usr/bin";
        std::string php = "/usr/bin";
        std::string python3 = "/usr/bin";
    } runtimes;
    unsigned task_timeout = 1200;   // seconds before SIGTERM; a task row's own limit is capped by it
    unsigned task_processes = 512;  // RLIMIT_NPROC of the site's account while a task runs
    bool task_downloads = true;
    // How long a site deleted with its files stays in the trash (<sites_root>/.trash, root's
    // alone) before the hourly expiry removes it; 0 keeps entries until trash_delete (F12b,
    // 2026-09-30, the owner's 60 days).
    unsigned trash_keep = 60;  // days
    // [control] app_ports (docs/design-site-operations.md 28.11): the loopback ports agensio assigns to the application of
    // a site with a unit when site_create names no upstream, and the range the firewall rule keeps to agensio's account and
    // root; 0 and 0 when "" turns it off.
    unsigned app_port_low = 8100, app_port_high = 8999;
    // What a change to a site's files through the control plane replaced or removed, kept in
    // <sites_root>/.history (F12, docs/design-site-operations.md 27.6): versions a path keeps, and
    // for how long; versions = 0 keeps nothing (a delete then removes for good).
    unsigned file_history_versions = 5;
    unsigned file_history_days = 30;
    // Host protection (2026-10-02, docs/configuration.md 18): whether health looks for the
    // per-address limits in the kernel's firewall and a fail2ban jail over the access logs.
    // "check" warns when they are missing on a host with a public listener; "external" says
    // a panel or the administrator manages them, so the findings are informational;
    // "off" skips the probe.
    std::string host_protection = "check";
};

// The directory [control] runtimes names for a runtime ("ruby"), "" for an unknown one.
std::string runtime_dir(const ControlConfig& control, std::string_view runtime);

struct LogConfig {
    std::string access;     // default access log path for sites, "" = off; the loader defaults it to
                            // "logs/access.log" next to the configuration file (measured: 0.1-0.2 us/request)
    // format: vhost_combined (Apache's, host:port in front of the combined line; the default since
    // 0.1.0-alpha.120), combined (the classic line) or json. Applies on reload (WorkerLogs::set_format).
    AccessLogFormat format = AccessLogFormat::vhost_combined;
    std::string error = "stderr";  // "stderr" or a path
    std::string level = "warn";    // error | warn | info
    // `access` as a sink (Server::assign_log_sinks), -1 when off: a request no site took (a 421 on a
    // listener without a catch-all) is logged there, so the jails see an address probing by IP.
    int access_sink = -1;
};

struct Config {
    // [server]
    unsigned workers = 0;  // 0 = hardware threads
    std::uint32_t idle_timeout_s = 15;
    std::uint32_t max_requests_per_connection = 1000;  // then Connection: close (0 = unlimited)
    // Connections one worker holds at most, TCP and QUIC together; 0 = from the open-file
    // limit at start (connection_ceiling below). Above it a plain listener answers 503 and
    // closes, a TLS one closes before any handshake work (2026-10-02, hardening item 5).
    std::uint32_t max_connections = 0;
    std::size_t max_header_size = 16 * 1024;
    std::size_t max_body_size = 1024 * 1024;  // request bodies above this get 413 (nginx client_max_body_size)
    std::uint32_t body_timeout_s = 60;        // between two reads of a request body (nginx client_body_timeout)
    // The addresses every site takes unless its file names its own (2026-11-03, docs/configuration.md
    // 1c): listen_tls for a site with tls (its plain redirect listeners are listen_plain), listen_plain
    // for one without. Restart-only, bound at start as root, so a reload never has to bind a privileged
    // port; on a reload the running values are kept and the file's are in listen_file_* for
    // restart_needed. listen_tls_explicit / listen_plain_explicit: that key is in the main file, so the
    // server opens its addresses at start whether or not a site uses them yet, and a site created later
    // attaches by a reload; the other key's defaults are a site's when one uses them (one flag for both
    // opened [::]:443 on a host naming listen_plain alone: the alpha.120 report).
    // Resolved against the host's IPv6 (ipv6_facts): without IPv6 "[::]" becomes "0.0.0.0", without
    // dual-stack sockets "0.0.0.0:P" is bound beside "[::]:P"; ipv6_note says so for -t and health.
    std::vector<std::string> listen_tls{"[::]:443"};
    std::vector<std::string> listen_plain{"[::]:80"};
    bool listen_tls_explicit = false, listen_plain_explicit = false;
    std::vector<std::string> listen_file_tls, listen_file_plain;
    bool listen_file_tls_explicit = false, listen_file_plain_explicit = false;
    std::string ipv6_note;
    std::string reuse_port = "auto";  // auto | on | off
    bool tcp_nodelay = true;
    bool sendfile = true;  // zero-copy streaming of uncached files on plain sockets
    std::size_t sendfile_max_chunk =
        1024 * 1024;  // bytes per sendfile() call; one huge call holds the socket lock and the loop
    std::string server_header = "agensio";
    CompressionConfig compression;  // [response_compression], docs/design-compression.md 3
    // HTTP/2 (phase G, docs/design-http2.md): what TLS listeners offer through ALPN, in order
    // of preference ("h2", "h1"), and whether plain listeners accept prior-knowledge HTTP/2
    // ("h2c" in the list; off by default: browsers never use it). Caddy's spelling; the
    // ALPN identifier "http/1.1" is accepted for "h1" and normalised to it.
    std::vector<std::string> protocols = {"h2", "h1"};
    bool h2 = true;         // "h2" in protocols: offered on TLS listeners
    bool h2c = false;       // "h2c" in protocols: accepted on plain listeners
    bool h3 = false;        // "h3" in protocols: HTTP/3 over QUIC on the TLS listeners' ports (UDP)
    bool hq_interop = false;  // "hq-interop" in protocols (AGENSIO_INTEROP builds): the QUIC interop runner's GET-line protocol
    std::string alpn_wire;  // the ALPN protocol list as OpenSSL wants it (length-prefixed), from protocols
    struct Http2 {
        std::uint32_t max_concurrent_streams = 128;  // SETTINGS_MAX_CONCURRENT_STREAMS (nginx's default)
    } http2;
    struct Http3 {
        std::string retry = "auto";  // Retry before a QUIC handshake: "auto" (under load), "always", "never"
        bool alt_svc = true;         // the alt-svc field on h1 and h2 answers of a TLS listener that also speaks h3
    } http3;
    // Proxies in front of us whose X-Forwarded-For / X-Forwarded-Proto are believed: the
    // rightmost untrusted address becomes the client (REMOTE_ADDR, access log) and the
    // scheme sets HTTPS / REQUEST_SCHEME for FastCGI. Empty (default): headers are ignored.
    std::vector<Cidr> trusted_proxies;
    std::vector<std::string> trusted_proxies_text;  // as written, sets by name ("@cdn_a"): health, site_show
    // [addresses] (2026-10-07): named address sets the sites' access rules name as "@name", so
    // one edit reaches every site that uses them; checked and expanded at load.
    std::map<std::string, std::vector<std::string>> address_sets;
    // [php.runtimes."X.Y"] (docs/design-php-versions.md 4): PHP versions discovery does not find
    // (a build under /opt, a second instance for the tests), each with its php-fpm's files.
    struct PhpRuntimeConfig {
        std::string version;  // major.minor
        std::string fpm, conf, pools, unit, cli;
    };
    std::vector<PhpRuntimeConfig> php_runtimes;
    // [mime_types] (0.1.0-alpha.100, docs/configuration.md 6c): root's content types for every site's files.
    MimeTypes mime_types;
    // The user files of the sites' [[site.auth]] rules, each read and checked once per load.
    std::map<std::string, std::shared_ptr<const AuthUserFile>> auth_files;
    // Hosting (C3b): the group agensio runs as (pool sockets grant it access; "" = the
    // process's group), where generated pools listen, and the per-user state directories.
    std::string user;   // start as root, bind, open logs, then become this user (H2 pulled forward)
    std::string group;
    std::string pools_run;  // defaulted by the loader per platform
    // [server] php_version: the PHP version of every site that names none; without it the newest
    // installed when the configuration loaded (php_newest), which a newer PHP installed moves.
    std::string php_version;
    std::string php_newest;
    std::string state_dir = "/var/lib/agensio";
    bool strict_users = false;  // every site must name a user
    AcmeConfig acme;
    std::string pid_file;       // written at start (before dropping privileges); `agensio reload` signals it.
                                // Default: /run/agensio.pid (Linux), /usr/local/var/run/agensio.pid (macOS),
                                // set by the loader; "" disables it

    LogConfig log;
    ControlConfig control;

    // [cache]
    std::size_t cache_max_file_size = 4u * 1024 * 1024;
    std::size_t cache_max_size = 256u * 1024 * 1024;
    double cache_evict_fraction = 0.2;
    std::uint32_t cache_revalidate_s = 1;
    bool cache_precompressed = true;  // serve name.br / name.gz beside a cached file to a client that accepts it
    std::size_t stream_chunk_size = 64 * 1024;
    std::size_t cache_sendfile_min_size =
        48 * 1024;  // cached files at least this large are served by sendfile on plain sockets (0 = never)
    std::size_t cache_max_open_files =
        1024;  // streamed files (above max_file_size) whose open descriptor is kept in the cache (0 = none)

    std::vector<SiteConfig> sites;

    std::filesystem::path config_path;  // the file this came from
    std::vector<std::string> includes;  // the `include` patterns as written (site_create checks sites.d is covered)
    // Root additions files whose site is not in the configuration (disabled or deleted): the
    // load succeeds, their locations are ignored, -t, the error log and health say so.
    struct OrphanAdditions {
        std::string file, site;
    };
    std::vector<OrphanAdditions> orphan_additions;
    // Included site files set aside (docs/design-site-operations.md 26): the file, the loader's
    // error, and whether the last good version of its sites, carried from the running
    // configuration, keeps serving (a reload) or its sites are not served (a start, or a
    // carried version that lost a conflict). The main file is all or nothing: an error there
    // still fails the load.
    struct HeldBack {
        std::string file, error;
        bool carried = false;
        bool hosting = false;  // set aside by a hosting rule (services/pools.hpp isolate_hosting)
        bool certificate = false;  // set aside because its certificate and key did not load (services/certificates.hpp)
        // One site of the main file set aside alone, its first name (0.1.0-alpha.130, the owner's decision): the
        // main file is all or nothing, but an access log the start cannot open is the log directory's, which
        // the server's account can write, not the main file's (docs/configuration.md 8c); "" the whole file.
        std::string site;
        // Set aside for what stands at its access log's path, not for anything in its file (the alpha.130
        // report, F3c: health told the user to fix a file with nothing wrong in it).
        bool log = false;
        // Set aside for its root additions file (docs/configuration.md 15), this file's path: the file did
        // not load, or a [[location]] of it did not. Root's to correct, which no site_update writes (the
        // alpha.161 upgrade on the test VPS: health sent the user to site-update, and the site stayed down).
        std::string additions{};
        bool php = false;  // set aside because its PHP did not come up at this reload (Server::reload_async)
    };
    std::vector<HeldBack> held_back;
    std::filesystem::path folder_to_come;  // while it loads: FileText::folder
    // The compiled [[site.rewrite]] lists of this configuration, by their rules as written
    // (docs/design-rewrite.md 9, "Reloads"): sites whose rules are the same text share one set, and a
    // reload takes the running configuration's sets with it, so a list that did not change is not
    // compiled again. A set never changes once built, and each worker matches with a scratch of its
    // own. Measured with 2,000 sites of PrestaShop's ten patterns: a reload 1.86 s where every site's
    // list was compiled, and 124 MB a generation (bench/results/rewrite-reload-*.md).
    std::unordered_map<std::string, std::shared_ptr<const rewrite::RuleSet>> rewrite_sets;
    // The compiled patterns of those lists and of the [[site.response_headers]] rules by their text,
    // while a configuration loads: a pattern written more than once (a list a rule apart from another,
    // a list changed by a reload, a rule two sites have) is compiled once. Filled from the running
    // configuration's when a load begins, and empty once it ends: the rules hold the patterns they
    // use, and nothing else keeps one.
    rewrite::Patterns path_patterns;
    // Credential files the hosting rules find readable by others or by a group not the site's
    // (services/pools.hpp isolate_hosting, 2026-10-22). They set no site aside, since a site stopped
    // makes no file private again: the helper tightens them as the site's account at a start and on
    // reload, and health names what is left. Mode and owner as stat gave them.
    struct ExposedCredential {
        std::string site;  // the site's first name
        std::string path;
        bool dir = false;  // a credential directory (.git, Laravel's storage/)
        unsigned mode = 0, uid = 0, gid = 0;
        std::string message;  // the rule's own words, with the fix
    };
    std::vector<ExposedCredential> exposed_credentials;
    // Sites whose account is in the server's own group, one site for each account (services/pools.hpp isolate_hosting); said
    // by access_notices, so by -t, the error log and health.
    struct InServerGroup {
        std::string site, message, fix;
    };
    std::vector<InServerGroup> accounts_in_server_group;
    // A digest of each loaded file's text: a reload tells a file it already runs unchanged from
    // a newcomer when two of them conflict (the running one keeps its place).
    std::map<std::string, std::size_t> file_digests;
    std::set<std::string> managed_files;  // the included files whose first line is the control plane's marker
    std::map<std::string, std::string> preset_copies;  // of those, the ones that are a copy of a preset, and which
    // At start (no running configuration): the site files the server served at its last start or
    // reload, with their digests, from the record (served_record): the ranking of conflicts uses
    // them as a reload uses the running configuration (the alpha.63 report, finding 1).
    std::map<std::string, std::size_t> served_before;
    bool served_record_read = false;  // the record existed and was read
    std::string served_record_problem;  // why a record that exists could not be read ("" when absent or read)
    // At a start without the record: each conflict between site files that load order decided,
    // naming the name and the file that kept it, for a warning (the alpha.64 report, finding 2).
    std::vector<std::string> order_decided;
    const HeldBack* held(std::string_view file) const noexcept {
        for (const auto& h : held_back)
            if (h.file == file) return &h;
        return nullptr;
    }
};

// The per-worker connection ceiling in force: the configured value, else from the open-file
// limit the server raised at start, (limit - 2048 kept for the cache's descriptors, logs and
// upstream connections) / workers, never below 128 (128 too when the limit is unknown).
// Per-address limits are the firewall's (docs/configuration.md 18).
inline std::uint64_t connection_ceiling(const Config& cfg, std::uint64_t fd_limit, unsigned workers) noexcept {
    if (cfg.max_connections) return cfg.max_connections;
    const std::uint64_t spare = fd_limit > 2048 + 128 ? fd_limit - 2048 : 128;
    const std::uint64_t per = spare / (workers ? workers : 1);
    return per < 128 ? 128 : per;
}

// The file beside a managed site's where root extends it: sites.d/<domain>.root.toml.
inline constexpr std::string_view kRootAdditionsSuffix = ".root.toml";

// Parses "4MB", "256k", "1G", "65536". Throws std::invalid_argument.
std::size_t parse_size(std::string_view text);
std::string php_size(std::size_t bytes);  // a size as PHP's settings take it: "512M", or bytes ("512MB" is none of its forms)
// The request-body limit of a site: its own max_body_size, else the server's.
inline std::size_t body_limit_of(const SiteConfig& site, const Config& cfg) noexcept {
    return site.max_body_size ? site.max_body_size : cfg.max_body_size;
}
// The error-log line for a request refused with 413 because its declared length is above
// the limit, naming the site, the sizes and the fix (nginx logs the same case as "client
// intended to send too large body"): the first upload above a site's limit is otherwise
// visible in the access log alone (2026-09-27 report). Error path only.
// `at_least`: a body without a declared length (chunked, or HTTP/2 and HTTP/3 without
// content-length), counted as it arrived and refused once past the limit.
std::string body_refused_text(const SiteConfig* site, std::string_view remote, std::uint64_t declared, std::size_t limit, bool at_least = false);

// Parses a try_files list: "$uri", "$uri/", "=403"/"=404", or "/path" (last element only
// for the latter two). Throws std::invalid_argument.
std::vector<TryStep> parse_try_files(const std::vector<std::string>& items);

// Appends the implicit "/" location from the site's own settings if none is configured
// and sorts the locations for Router::location. The loader calls it; exposed for tests.
void finalize_site(SiteConfig& site);

// The file cache across a reload (2026-11-02, docs/configuration.md 12b): an entry is keyed by its
// location's id, so a location of the loaded configuration that serves the same files the same way
// as the running one (the facts an entry bakes in at fill: root or alias, index, try_files, the
// symlink policy, the content types, the site's compression) takes the running location's id and
// its entries and their compressed copies are found again; any other difference, a new site or a
// renamed one gets fresh ids and starts over. What a request checks on its own (hidden files, the
// endings refused or served alone, the access, password, redirect and response-header rules)
// is not in an entry and changes at once. A site is the running one with the same names
// (its listen addresses decide between two with the same names); a carried site keeps everything.
struct CacheCarry {
    std::size_t sites_kept = 0;        // every static location kept its entries
    std::size_t sites_new = 0;         // nothing to keep
    std::size_t locations_kept = 0;
    std::vector<std::pair<std::string, std::string>> started_over;  // site, and the first location with what changed ("/assets/: root")
    std::string words() const;  // one line for the error log and the reload's answer; "" when nothing was running
};
CacheCarry carry_cache_scopes(Config& fresh, const Config& running);
// The ids a generation's entries may be keyed by (every location of every site, the validation
// location included), sorted: what FileCache::retain_scopes keeps after the switch.
std::vector<std::uint64_t> cache_scopes(const Config& cfg);

// Access by client address (2026-10-07): the checks the loader, site_update's rules.restricted
// and the access-check command share. "" when fine, else why not.
std::string check_access_path(std::string_view path);
// One allow entry: "any", "@set" (from cfg.address_sets) or an address or range; appended to
// `out` (a set's members) unless it is "any".
std::string access_entry(std::string_view text, const Config& cfg, std::vector<Cidr>& out, bool& any);
// One entry of a site's trusted_proxies (2026-10-13): an address, a range or an [addresses] set,
// never "any", each range within [server] trusted_proxies; "" or the reason. Shared with site_update.
std::string site_trusted_entry(const std::string& text, const Config& cfg, std::vector<Cidr>& out);
// What -t, the error log at start and reload, and health say about the sites' access rules:
// an entry that holds a trusted proxy, a loopback entry with no local proxy trusted, an IPv4-only
// list on a site reachable over IPv6, a single IPv6 address, a whole site restricted.
struct AccessNotice {
    std::string code;      // access_allows_proxy, access_loopback, access_ipv4_only, access_single_ipv6, access_site_restricted,
                           // exact_rule_proxied_script, auth_plain_http, auth_users_mixed_methods, php_keep_conn_ondemand,
                           // php_keep_conn_exceeds_children, listen_ipv6_only, listen_ipv4_only, listen_family_split, listen_address_missing, redirect_chain, redirect_soft_404,
                           // redirect_under_protection, redirect_skips_validation, public_archive_refused, log_path_link,
                           // alias_script_location, suffix_location_not_asked, script_not_run, ending_refused, location_refused,
                           // site_account_in_server_group, root_file_writable (services/pools.hpp main_file_notices),
                           // certificate_names_missing, certificate_not_yet_valid, certificate_expired, certificate_not_checked (services/certificates.hpp)
    std::string severity;  // "warning" or "info"
    std::string site, text;
    std::string fix;       // for health, where the notice knows it (the listen notices name the sites to hand back); else health's own
};
std::vector<AccessNotice> access_notices(const Config& cfg);
// What a site's locations are to serve and its refuse answers 404 for: a directory whole (location_refused), endings of a
// list (ending_refused, one notice for what a pattern takes of it).
std::vector<AccessNotice> ending_notices(const SiteConfig& site);

// A normalised listen address ("host:port", an IPv6 host unbracketed: "::1:443") that only this
// machine reaches: 127.0.0.0/8, ::1 (an IPv4-mapped 127.x too) or localhost. Judged on the parsed
// address, never its spelling (the alpha.58 report's finding 4: "[::1]" was looked for and "::1"
// stored). Health, -t and the host-protection renderer share it.
bool loopback_listen(std::string_view listen);
// [[site.redirect]] rules sent as JSON objects (site_update's redirects, path_check's preview), judged
// by the loader's own parse and checks against `site`, whose rules they replace (alpha.83): "" when
// they load, else the loader's reason. The notes land in site.redirect_notes.
std::string load_redirect_rules(const json::Value& rules, SiteConfig& site);
// [[site.rewrite]] rules sent as JSON objects (site_update's rewrites, path_check's preview;
// docs/design-rewrite.md 8), every value a text, compiled by the loader's own parse into `site`, whose
// rules they replace: "" when they load, else the loader's reason. With `check`, the load's checks
// against the site's other rules and locations too (a copy of a running site), the notes landing in
// site.rewrite_notes; without, the rules alone (a site_update's request, judged whole by the reload).
std::string load_rewrite_rules(const json::Value& rules, SiteConfig& site, std::size_t max_header_size, bool check);
// [[site.response_headers]] (docs/headers.md 2.2): the site's rules (response_headers.rules)
// resolved per field into its nodes; throws as a load does on a combination browsers refuse.
void build_response_headers(SiteConfig& site, const std::string& where);
// The fields path_check offers and health suggests (docs/headers.md 4.1, 7), which
// response_headers_offer_declined may name: the canonical spelling of `name` (any case), or "".
std::string offered_response_field(std::string_view name);
inline constexpr std::string_view kOfferedResponseFields = "X-Frame-Options, Content-Security-Policy, Permissions-Policy, X-Content-Type-Options";
// Proposed rules as JSON (path_check's preview), replacing the site's: the loader's parse and checks;
// "" when they load, else why. The notes land in site.header_notes.
std::string load_response_header_rules(const json::Value& rules, SiteConfig& site);
// A site's own response_compression as JSON (site_update, docs/design-compression.md 9): an object of
// the fields a table names (booleans, lists of strings), judged by the loader's own parse over the
// main file's `server` into site.compression: "" when it loads, else the loader's reason.
std::string load_site_compression(const json::Value& own, const CompressionConfig& server, SiteConfig& site);
// The fields of a site's response_compression the site named itself (CompressionConfig::own), for
// -t --explain and site_show; every other came from the main file.
std::vector<std::string_view> compression_own_fields(const CompressionConfig& c);
// A site file's text. False, with none, for what is no regular file of at most kSiteFileMax bytes: sites.d is the server's
// account's, and nobody who reads a file there, root's helper least of all, waits for a FIFO or takes in what fills the memory.
inline constexpr std::size_t kSiteFileMax = 16u << 20;
bool read_site_file(const std::filesystem::path& file, std::string& text);
// The names a site file's [[site]] blocks claim, read as the loader reads a file set aside (its
// text scanned when it is not TOML): what site_update names when it cannot help (alpha.80).
std::vector<std::string> claimed_names(const std::string& file);
// The same address as written in a configuration: "[::1]:443" for IPv6 (the stored form since
// 2026-11-03; an older unbracketed "::1:443" is bracketed).
std::string display_listen(std::string_view listen);
// A stored listen address split into its host (brackets removed) and port text. False without a port.
inline bool split_listen(std::string_view listen, std::string& host, std::string& port) {
    const std::size_t colon = listen.rfind(':');
    if (colon == std::string_view::npos) return false;
    host = std::string(listen.substr(0, colon));
    port = std::string(listen.substr(colon + 1));
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    return true;
}
// A listen address as the loader stores it: "host:port", an IPv6 host in brackets ("[::]:443");
// a bare port means 0.0.0.0. Throws (fail) on a bad port.
std::string normalise_listen(const std::string& in);
// What the host's IPv6 allows the [::] defaults (docs/configuration.md 1c): an AF_INET6 socket at
// all, and dual-stack sockets (Linux: net.ipv6.bindv6only = 0). Probed once per process; the unit
// tests set it.
struct Ipv6Facts {
    bool available = true;
    bool dual_stack = true;
};
Ipv6Facts probe_ipv6();
void set_ipv6_facts(std::optional<Ipv6Facts> facts);
Ipv6Facts ipv6_facts();
// The host's IPv4 addresses apart from loopback, as the IP stack prints them, of the interfaces that
// are up (getifaddrs; empty where it cannot be asked). For the listen notices: a site's own address
// that is the host's one IPv4 address takes every outside IPv4 connection of its port, as 0.0.0.0
// does (the alpha.121 report). Probed once per process; the unit tests set it.
struct HostAddresses {
    std::vector<std::string> ipv4;
    bool routed = false;  // filtered to the default route's interfaces (else every address counted)
    // The global IPv6 addresses (not loopback, link-local, unique-local or mapped), of the interfaces
    // with a default IPv6 route where there is one (the alpha.123 report: the check had no IPv6 side).
    std::vector<std::string> ipv6;
    bool routed6 = false;
};
// Linux: the interfaces that carry a default IPv4 route (/proc/net/route: destination 0, route up), so
// a bridge, a tunnel or a container network (docker0's 172.17.0.1, up on most hosts) is not an address
// outside visitors reach (the alpha.122 report: the check was silent on the VPS for it); empty when
// there is none, and then every address counts.
std::set<std::string> default_route_interfaces(std::istream& route);
// The same for IPv6 (/proc/net/ipv6_route: destination ::/0, route up, not a reject route; the kernel
// keeps an unreachable default on lo).
std::set<std::string> default_route6_interfaces(std::istream& route);
HostAddresses probe_host_addresses();
void set_host_addresses(std::optional<HostAddresses> addresses);
// The tests' override, else probed on every call (cheap, never on the request path): health, -t and
// the dry run see an address added or removed since the start (the alpha.122 report).
HostAddresses host_addresses();
// The default addresses as this host can bind them: "[::]:P" alone, "0.0.0.0:P" without IPv6, both
// without dual-stack sockets; `note` says which, "" when nothing changed.
std::vector<std::string> resolve_default_listen(const std::vector<std::string>& given, const Ipv6Facts& facts, std::string& note);
// Every address a site listens on: its own, then a TLS site's plain ones (http_listen).
inline std::vector<std::string> site_addresses(const SiteConfig& s) {
    std::vector<std::string> out = s.listen;
    out.insert(out.end(), s.http_listen.begin(), s.http_listen.end());
    return out;
}
// A site's http as written in a configuration: "redirect", "serve" or "off".
inline const char* http_mode(const SiteConfig& s) noexcept {
    return s.http == SiteConfig::Http::redirect ? "redirect" : s.http == SiteConfig::Http::serve ? "serve" : "off";
}
// The synthetic site the control listener routes to: one location of kind `control`.
SiteConfig control_site();
// Every value `app = "..."` accepts: "static", the PHP presets in table order, "proxy",
// "rails". The control API and the MCP tool schema list these, so a new preset is exposed at once.
std::vector<std::string> app_presets();
// A preset that hands every request to the site's upstream ("proxy", "rails", "redmine", "django",
// "wagtail", "node", "laravel-rust", "laravel-go"): no PHP, no document root served, `upstream` required.
bool proxy_app(std::string_view app) noexcept;
// A Rails application preset ("rails", and "redmine" built on it): the Rails refusals, the
// Rails tasks, the credential files of Rails.
bool rails_app(std::string_view app) noexcept;
// A Django application preset ("django", and "wagtail" built on it): /static/ and /media/
// from disk, the rest to the upstream (Gunicorn); a virtualenv per site; the Python tasks.
bool python_app(std::string_view app) noexcept;
// The Node.js preset ("node"): everything to the upstream, npm's tasks, a unit that runs node.
bool node_app(std::string_view app) noexcept;
// A preset whose application is a binary of the site's own, built elsewhere ("laravel-rust",
// "laravel-go"; docs/design-site-operations.md 28): everything to the upstream but the built frontend,
// which is served from public/build/; the binary's own commands as tasks.
bool binary_app(std::string_view app) noexcept;
// The request-body limit a preset gives a site that sets none, 0 for the server's: 16 MB for Laravel Rust and
// Laravel Go, a form with files as their requests guide takes it (docs/design-site-operations.md 28.2).
std::size_t preset_max_body_size(std::string_view app) noexcept;
// An entry `entry = "..."` takes: a relative path inside the project directory of letters, digits and
// . _ - /, no "..", no "//", no segment starting with '.'; for app = "node" ending in .js, .mjs or .cjs
// (the file node runs), for a binary_app any name (the binary). "" or why.
std::string check_entry(std::string_view entry, std::string_view app = "node");
// server_name of a site: what a browser asks for, a host name as the DNS has them (RFC 3986 3.2.2, RFC 1123 2.1) or an IP address, or
// "*" or "*." before a host name. "" when it is one, else why. A site's folders, units and jails are named after it, so
// it is never a path or more than one word (docs/security-findings.md K11).
std::string check_site_name(std::string_view name);
// proxy.tls.server_name: the one name asked of an origin as SNI and looked for in its certificate. A host
// name (labels of ASCII letters, digits, '-' and '_', 63 bytes each at most, 253 in all, no final dot, the
// last label not a number: RFC 6066 3, valid_host_name in core/host.hpp; an IDN in its xn-- form) or an IP address as the stack
// reads one (no brackets, port or zone). "" when it is one, else why. What it calls an address the TLS client
// checks as an address and never sends as SNI (tls::send_server_name), held together by the unit test.
std::string check_peer_name(std::string_view name);
// served_dir: a plain directory path relative to the project (public, web/public); "" when it is one.
std::string check_served_dir(std::string_view dir);
// env_file: a plain file path relative to the project (.env, shared/.env): letters, digits, '.', '_',
// '-' and '/', no '..' or '.' segment, only its last segment may start with '.'; "" when it is one.
std::string check_env_file(std::string_view path);
// A preset whose application service agensio renders and watches (site_service_unit,
// site_service_status, health): the Rails, Django, Node, Laravel Rust and Laravel Go presets.
bool service_app(std::string_view app) noexcept;
// The systemd units that run a site's application, the server's first: agensio-app-USER.service, and for a
// Laravel Rust or Laravel Go site with queue_worker its agensio-queue-USER.service; none for a site without
// a service preset or an account (docs/design-site-operations.md 28.5).
std::vector<std::string> app_unit_names(const SiteConfig& site);
// A preset whose Laravel scheduler agensio renders and watches (2026-11-04, the Laravel report):
// "laravel", and "php" for a Laravel application on it (an artisan file where its tasks run).
bool schedule_app(std::string_view app) noexcept;
// The scheduler units of a site: agensio-schedule-<site>.timer starts agensio-schedule-<site>.service.
std::string schedule_unit_name(std::string_view site, bool timer);
// Whether agensio renders and watches the site's scheduler: a Laravel site (schedule_app), or a Laravel Rust
// or Laravel Go site with scheduler = true.
bool site_scheduler(const SiteConfig& site) noexcept;
// A project name `project = "..."` takes: ^[a-z_][a-z0-9_]{0,63}$ and not a module the
// project would shadow (django, wagtail, site, test, ...). "" or why.
std::string check_project_name(std::string_view name);
// What a Django site's settings and unit are told about the site itself: its host names
// (server_name and aliases, "*.example.com" as Django's ".example.com"), the origins with
// the scheme it is reached by (https when a block of the site has TLS), and the first
// origin as the base URL. Comma-separated, no spaces: environment values and unit lines.
struct AppContext {
    std::string hosts, origins, base_url;
    bool https_redirect = false;  // the site redirects plain HTTP to https (its http key)
    bool hsts = false;            // a block of the site sends Strict-Transport-Security (its hsts key)
};
AppContext app_context(const Config& cfg, const SiteConfig& site);
// A PHP preset (a row of the PHP preset table).
bool php_app(std::string_view app);
// A preset a site can have its own copy of (from_preset): a PHP application's. "php" is what a copy stands
// on, and an application server's preset is more than its rules (its tasks, its unit).
bool copyable_preset(std::string_view app);
// What a site's files are: its preset's application, or that of the preset it is a copy of. For what
// agensio knows about the files (credentials, requirements, the official source), never for routing.
const std::string& application(const SiteConfig& site) noexcept;
// The preset a managed site's file says it is a copy of, from the specification on its first line
// (control::SiteSpec::copied_from); "" for a file that is none, or names no preset this agensio has.
std::string copied_preset(std::string_view text);
// A PHP preset's routing as data: what a site's own copy of it writes out, and what the checks of a managed
// site's rules ask (does this script run already?). What it refuses is preset_patterns.
struct PresetRules {
    std::string subdir;  // the directory of the project it serves, "" the project itself
    bool subdir_required = false;
    bool any_php = false;  // every .php runs, or with script_dirs those directly in one of them
    bool front_controller = false;
    [[nodiscard]] bool every_php() const noexcept { return any_php && script_dirs.empty(); }
    std::vector<std::string> script_dirs, entry_points;
    std::vector<std::pair<std::string, std::vector<std::string>>> only_endings;  // directories that serve these endings alone
    std::vector<std::pair<std::string, std::string>> lifetimes;                  // the Cache-Control of a directory's files
    std::vector<std::pair<std::string, bool>> directories;                       // each it has a location for: does a file missing there go to the front controller?
};
std::optional<PresetRules> preset_rules(const std::string& app);
// The pattern that refuses every file whose name ends with `ending` below `dir` (which ends with '/'), or null.
const RefusePattern* refuses_ending(const RefuseSet& set, const std::string& dir, const std::string& ending);
// A rule of a site by its path (an address rule or a password rule), and what WordPress's public pages and
// its login page need open below /wp-admin when `rules` cover /wp-admin and not the whole site: the
// loader adds these to a WordPress site, the control plane writes them into a copy of its preset.
struct PathRule {
    std::string_view path;
    bool exact = false;
    bool open = false;  // admits everyone
};
std::vector<PathRule> wordpress_openings(const std::vector<PathRule>& rules);
// The endings a PHP engine would run (.php, .phtml, .phar, ...).
const std::vector<std::string>& php_suffixes();
// Whether the path ends as PHP source does, or as what every PHP preset refuses besides it (.inc, editor
// backups, logs, dumps, SQLite files): never answered over plain HTTP where only certificate validation
// is (Dispatcher::route), whatever the site has under /.well-known/.
bool source_ending(std::string_view path);
// The exact paths an application-server preset answers 404 itself (rails and redmine: config/master.key,
// config/database.yml, ...; django and wagtail: manage.py, db.sqlite3, ...; node: package.json, node_modules/,
// ...; a trailing slash a directory), empty for any other app: what static would serve in their place.
const std::vector<const char*>& preset_refused_paths(std::string_view app);
// What a site of this app refuses whatever its locations are, as `refuse` patterns (docs/design-refusals.md
// 8): the list -t --explain prints and presets_list gives. Empty for an app that refuses nothing.
std::vector<std::string> preset_patterns(const std::string& app);
// What each `app` value does, for `agensio ctl presets` and the MCP tool: served root,
// which .php runs, front controller, refused suffixes, shielded directories, files never served.
json::Value preset_catalog();
// The official download of a preset's application ("" when the preset has none): the
// newest release, or `version` when given. Pure; used by site-install.
std::string preset_source(const std::string& app, const std::string& version);
// The preset's credential files, relative to the served root ("/wp-config.php"): what the
// hosting rules require to be unreadable by the server's group and what every write path
// creates 0600. A subset of the preset's never-served list. Empty for presets without one.
std::vector<std::string> preset_secrets(const std::string& app);
// The login paths a preset's application is known to post credentials to (wordpress:
// /wp-login.php, drupal: /user/login, ...), for the rendered fail2ban jail; empty for a preset
// whose applications differ (php, rails, node, proxy, static).
std::vector<std::string> preset_login_paths(const std::string& app);
// The paths of a preset's administration (2026-10-07), what `rules.admin` restricts when the user
// asks; nothing restricts them by default. `login` marks the login page, which visitors use too
// on a shop or a members site, so it joins only on request.
struct AdminPath {
    std::string path;
    bool exact = false;
    bool login = false;
};
std::vector<AdminPath> preset_admin_paths(const std::string& app);
// The name of `known` nearest to `key`, as the loader's "did you mean" names it (a few edits away, the
// third of the key's length or 2 at least); "" when none is that near. Shared with the control API and
// the MCP bridge, which refuse a field or an argument nobody reads (the alpha.98 report).
std::string nearest_name(std::string_view key, const std::vector<std::string_view>& known);
// A `login_paths` entry: "/"-rooted, plain characters, no "..", no "//", at most 255; "" or why not.
std::string check_login_path(const std::string& path);
// A path left out of something (`access_log_exclude_paths`, `response_compression.exclude_paths`): a login
// path's alphabet without a query, not "/" alone, where `whole_site` says what to write; "" or why not.
std::string check_exclude_path(const std::string& path, std::string_view whole_site);
std::string check_log_exclude_path(const std::string& path);
// What keeps the site's exclusions out of the paths the fail2ban jails count (core/log_exclude.hpp):
// a login path (the preset's and the site's), also reached through the site's front controller
// (/index.php/login runs as /login: the alpha.128 report, P1) and /index.php itself; a path a password
// rule protects or an address rule restricts (report mode included), an exact rule on a script covering
// the paths that run it with path info (/adm.php/x runs /adm.php: P2); "" when none, else the refusal.
// Called by the loader once the site's rules are final, by the control plane's request checks too (P3).
std::string check_log_exclusions(const SiteConfig& site);
// The script every missing path is routed to ("/index.php"): the first .php fallback of the site's
// try_files or a location's; "" without one.
std::string front_controller_of(const SiteConfig& site);
// Whether the preset `app` routes missing paths to /index.php (its front controller).
bool preset_front_controller(const std::string& app);
// agensio's log directory: the [log] access file's, else /var/log/agensio (what the shipped logrotate
// configuration covers). access_log_keep_days needs the site's access_log below its sites/.
std::string log_directory(const Config& cfg);
// <log directory>/sites/<name>.log, the one site log every site file may name (docs/configuration.md
// 8c): `name` set when `path` has that form, whatever its characters.
bool site_log_name(const std::string& path, const Config& cfg, std::string* name = nullptr);
// What the start does with the logs below the log directory, judged read-only (services/log.hpp
// probe_below_log_dir) for -t, which the packaged unit runs before the start (the alpha.129 report, P2: -t
// passed what the start then refused): a site whose log the start cannot open is set aside as the start sets
// it aside (set_aside_for_logs); the server's own files are returned, each a refusal of the start (none:
// empty). For validate, what a reload does (the alpha.130 report, F2): `kept` names the logs the server has
// open, which a reload keeps and neither walks nor sets aside, and `running` carries a set-aside site's
// running version as the reload carries it.
std::vector<std::string> isolate_log_paths(Config& cfg, const Config* running = nullptr, const std::function<bool(const std::string&)>& kept = {});
// Sets aside every site whose access log `problem` refuses ("" fine; else why): a site file's with its file
// (set_aside_until_clean, its running version carried on a reload), a main-file site alone (HeldBack::site),
// its running version carried on a reload, the main file's other sites served. Shared by the start, the
// reload (Server::isolate_logs) and -t (isolate_log_paths).
void set_aside_for_logs(Config& cfg, const Config* running, const std::function<std::string(const SiteConfig&)>& problem);
// Where a site's access_log may be (docs/configuration.md 8c, security row 59): "" when `log` (resolved,
// or "" for none) may be named by a site file that is the main configuration owner's word
// (`owner_file`: any path, as nginx's and Apache's configuration names any) or by any other file (sites/
// <name>.log of a plain name, [log] access, or none); else why not. The start opens every log as root
// and the site files are the server account's, so a file that account can write names nothing root
// would open, create or hand over elsewhere.
std::string site_log_problem(const std::string& log, const Config& cfg, bool owner_file);
// An `public_archives` entry: a path as served from the site's root ("/downloads/world.sql.gz") or
// a directory ending in "/", any character but a control one or a wildcard ('*', '?', '['), no empty,
// "." or ".." segment, not "/" alone, at most 1024 bytes; "" or why not.
std::string check_public_archive(const std::string& path);
// hsts's lifetime as written ("1y", "1w", "604800", "0"; docs/redirects.md 4): seconds into `out`, at
// most `max`; false when it is not one (the control plane caps a managed site at two years).
bool hsts_duration(std::string_view text, std::uint64_t max, std::uint64_t& out);
// mime_types (docs/configuration.md 6c, 0.1.0-alpha.100). An entry's key as stored: an ending
// lower-cased without a leading dot ("SH" and ".sh" are "sh"), a path as written; "" when it is
// neither (mime_entry_problem says why).
std::string mime_key(const std::string& key);
// "" when an entry may stand, else why not: an ending of letters, digits, '+', '-', '_' and inner
// dots, at most 32, or a normalised path ("/" first, no "//", "." or "..") of URL characters
// without '%', '?' or '#', at most 256; a media type ("type/subtype", charset its one parameter,
// RFC 9110 8.3.1) at most 128; a coding "gzip" or "br", never on an archive's ending (a browser
// would unpack the download). `site`: the per-site layer, which may not give a key a type
// browsers run scripts in (scriptable_type) unless the built-in table already gives its ending
// one; root's layer may, with a note (access_notices: mime_type_scriptable).
std::string mime_entry_problem(const std::string& key, const MimeType& t, bool site);
// A type browsers run scripts in, as a page or a script: text/html, XHTML, SVG and any XML, JavaScript.
bool scriptable_type(std::string_view type);
// One table as JSON ({ending or path: type | {type, encoding}}), judged as the loader judges a
// site file's: "" and `out` filled, or why not (managed sites, site_update's mime_types).
std::string load_mime_types(const json::Value& v, MimeTypes& out, bool site);
// The type of a file served at `site_path` (the path of the file as served: a directory's index
// named) from `fs_path`: an exact path entry, then the longest ending of the file's name, of the
// location's table (null: none), then the built-in table by the last ending.
struct ServedType {
    std::string_view type;
    std::string_view encoding;
    MimeType::From from = MimeType::From::builtin;
};
ServedType served_type(const MimeTypes* table, std::string_view site_path, std::string_view fs_path) noexcept;
// A table as a TOML inline table, every key quoted (an ending with a dot is no dotted key):
// { "sh" = "text/plain; charset=utf-8", "svgz" = { type = "image/svg+xml", encoding = "gzip" } }.
std::string mime_types_toml(const MimeTypes& t);
// The same as JSON, the form site_update takes: {"sh": "text/plain; charset=utf-8", "svgz": {"type": ..., "encoding": "gzip"}}.
json::Value mime_types_json(const MimeTypes& t);
// Where the preset's application keeps what users upload, relative to the served root
// ("/wp-content/uploads"); "" when the preset has no such place.
std::string preset_uploads(const std::string& app);

// Prints the effective configuration after presets, one TOML-like block per site and
// location, so nothing a preset did is hidden (`agensio -t --explain`).
void explain_config(const Config& cfg, std::ostream& out);

// An upstream's members as a configuration writes them, its path included ("127.0.0.1:3000/v2/").
std::vector<std::string> upstream_origins(const UpstreamConfig& u);

// Loads and validates a configuration file. Throws std::runtime_error with a human readable
// message on a problem of the main file or one every site shares; an included site file with
// an error, or one that conflicts with another, is set aside (Config::held_back) and the rest
// loads. With `running` (a reload), a file set aside keeps the version of its sites the running
// configuration has, and in a conflict a file the running configuration loaded unchanged keeps
// its place (docs/design-site-operations.md 26).
// `use_record`: at start and -t, without `running`, read the record of the site files served
// (served_record) so a conflict between files is decided as the last reload decided it.
// `replace`: a site file's text read in place of the file on disk (a site_update's dry run: what the next
// reload would say of the file it would write, its root additions with it; 2026-12-21), or of a new site's file, not there
// yet; `folder` is the site's root where the change makes it, or gives it to the site's account, before that reload: taken
// as there, and what this account may not look at in it as right.
struct FileText {
    std::filesystem::path file;
    std::string text;
    std::filesystem::path folder{};
};
Config load_config(const std::filesystem::path& path, const Config* running = nullptr, bool use_record = false, const FileText* replace = nullptr);

// A stable digest of a file's text (FNV-1a, 64 bits): the same across builds and library versions,
// as the record outlives the binary that wrote it.
std::size_t file_digest(std::string_view text) noexcept;
// <state_dir>/.server/served: one line per site file whose sites are served, "<digest> <path>".
std::filesystem::path served_record(const Config& cfg);
// Writes it for `cfg` (atomically: a temporary file renamed); false and why when it cannot.
bool write_served_record(const Config& cfg, std::string& error);
// "no record of the site files served before (<path>)", or that it could not be read and why:
// what the start and -t say before each of Config::order_decided.
std::string served_record_absence(const Config& cfg);

// A problem the sites of a configuration have (docs/design-site-operations.md 26): between two
// sites, the earlier first, or of one site alone (`second` = npos).
struct SiteConflict {
    std::size_t first = 0, second = npos;  // indexes into Config::sites
    std::string message;
    static constexpr std::size_t npos = static_cast<std::size_t>(-1);
};
// Sets site files aside until `find` reports no problem: a problem of one site sets its file
// aside, one between two sites the file that yields (the main file never; then a file the
// running configuration serves unchanged or carried, then one served but edited, then a new one;
// at a tie the later in load order). A served file set aside keeps its running version once:
// a carried version with a problem of its own is dropped, which ends the loop. A problem of the
// main file alone throws, as load_config does. Used by load_config for the conflicts between
// files and by isolate_hosting (services/pools.hpp) for the hosting rules.
void set_aside_until_clean(Config& cfg, const Config* running,
                           const std::function<std::optional<SiteConflict>(const Config&)>& find);
// What two site files cannot both have (a name on one address, a catch-all, protocols, a pool): the first such.
std::optional<SiteConflict> first_site_conflict(const Config& cfg);
// What the next load would say about a [[site.auth]] users file: "" when it loads, else the
// loader's own refusal (missing, a symlink, another owner than the main configuration's,
// writable by group or others, readable by others, over 1 MB, a line it cannot read). Health
// asks it for every file a rule names, so a file broken under a running server is reported
// before a restart that would not start (2026-10-09). "" in a build without passwords.
std::string auth_users_problem(const std::string& path, const Config& cfg);

}  // namespace agensio
