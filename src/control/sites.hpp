// Site files the control API writes (F3): a specification, its TOML rendering, the
// decisions an incomplete request still needs, and the file operations under
// <config dir>/sites.d. Pure functions, unit tested; the handler calls them.
#pragma once

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "services/json.hpp"

namespace agensio::tasks {
struct Row;
}

namespace agensio::control {

// The preset a site is its own copy of (from_preset, docs/design-refusals.md 10): which, the agensio that wrote
// the copy and what the preset refused then, so that health can say what it refuses since.
struct PresetCopy {
    std::string preset, version;
    std::vector<std::string> refuse;
};

struct SiteSpec {
    std::string domain;
    std::vector<std::string> aliases;
    std::string https;  // "auto" | "none" | "manual"
    std::string cert, key;  // manual
    bool redirect_http = true;
    // HSTS (docs/redirects.md 4): the lifetime as given ("1y", "604800", "0" to clear; empty: none),
    // at most two years on a managed site, with includeSubDomains when hsts_subdomains; hsts_decided
    // records a no (false), rendered as hsts = false so health stops suggesting it.
    std::string hsts;
    bool hsts_subdomains = false;
    bool hsts_decided = false;
    bool hsts_application = false;
    // Read from a spec an earlier version wrote with hsts: true (a year, never named; refused since
    // alpha.101): every change names the lifetime, or false, so none renders the site without HSTS.
    bool hsts_unnamed = false;
    // The latest moment a browser may still hold a lifetime the site no longer sends (each change of
    // hsts raises it to the change's time plus the lifetime sent until then); while hsts is "0" the
    // site is clearing until then, and a second false is refused (docs/redirects.md 4.5).
    std::int64_t hsts_held_until = 0;
    // When the site began sending the lifetime it sends now (its value and includeSubDomains), for
    // health's hsts_ramp (docs/redirects.md 4.4); 0 when it sends none, or the spec is older than that.
    std::int64_t hsts_since = 0;
    std::string encoded_slashes;  // "" (deny, the default) | "allow": a %2F or %5C in the path decoded and looked up (2026-10-02)
    std::string canonical;        // the domain or an alias the other names redirect to (docs/redirects.md 3); "" none
    // The proxies that speak for this site (2026-10-13, docs/redirects.md 2.4): entries as written,
    // within [server] trusted_proxies; own and empty believes none; not own: the server's list.
    bool own_trusted_proxies = false;
    std::vector<std::string> trusted_proxies;
    std::string user, group;
    bool user_decided = false;  // "user" was given (possibly as none); a managed file always has it
    bool no_user = false;       // `no_user: true`: decided, and no account (the same as user null)
    std::string app;  // static | php | laravel | wordpress | proxy
    PresetCopy copied_from;  // app = php with a preset's rules written as the site's own; preset "" for none
    std::string root;
    std::string upstream;    // app = proxy, rails, redmine, django, wagtail
    std::string project;     // app = django | wagtail: the project's Python package
    std::string entry;       // app = node: the file node runs, relative to root; laravel-rust | laravel-go: the binary
    bool queue_worker = false;  // app = laravel-rust | laravel-go: the queue worker's unit too (docs/design-site-operations.md 28.5)
    bool scheduler = false;     // app = laravel-rust | laravel-go: the scheduler's timer too (the schedule_run task every minute)
    std::string served_dir;  // app = php: the project's directory served (public), relative to root; "" the root itself
    std::string env_file;    // app = laravel | php: the application's .env, relative to root (shared/.env); "" laravel's own .env, or none
    std::string php_socket;  // php without a user: an existing pool
    int php_children = 0;    // generated pool sizing (with a user); the same as settings.children
    std::string php_version;
    json::Value settings;    // the allowlisted per-site limits (control/settings.hpp), normalised: {key: value}
    // An application's own server rules (2026-10-01, the Kanboard proposal), bounded so a
    // caller can only make the site serve less: {"refuse": [patterns], "entry_points": [the
    // only .php that run], "script_dirs": [directories whose own .php run too], "only_endings":
    // [{"path", "endings"}], "cache": [{"path", "max_age"}], "front_controller": "/index.php"};
    // normalised by check_rules, rendered as keys, locations and header rules of the managed file.
    json::Value rules;
    // Path redirects (docs/redirects.md 5, alpha.83): [[site.redirect]] rules as objects (from,
    // match, to, status, remainder, query, cache), the list sent whole; judged by the loader's own
    // parse and checks (load_redirect_rules) and rendered as tables of the managed file.
    json::Value redirects;
    // Rewrite rules (docs/design-rewrite.md 8, step 4): [[site.rewrite]] rules as objects (from, match,
    // to, when, remainder, query), every value a text, the list sent whole; compiled by the loader's own
    // parse (load_rewrite_rules), judged with the site's other rules by the reload, rendered as tables
    // of the managed file in the order given. Every change waits for a person's approval (decision 5).
    json::Value rewrites;
    // Response headers (docs/headers.md 6, alpha.94): [[site.response_headers]] rules as objects (path,
    // match, when, endings, set, default, remove), the list sent whole; judged by the loader's own
    // parse and checks (load_response_header_rules) and rendered as tables of the managed file.
    // response_headers_baseline: the preset's baseline (docs/headers.md 4), unset is on (a managed
    // site always has an app); false is rendered, true is the default.
    json::Value response_headers;
    std::optional<bool> response_headers_baseline;
    // The offered fields the owner declined (docs/headers.md 7): canonical names, the list sent whole.
    std::vector<std::string> response_headers_offer_declined;
    // The site's own response_compression (docs/design-compression.md 9, 0.1.0-alpha.119): the fields
    // the owner set, an object of enabled, exclude_paths, compress_signed_in, compress_event_streams,
    // offload (0.1.0-alpha.137, with the streamed answers they act on) and codings, each other
    // field the main file's [response_compression]; empty: the site follows the main file whole.
    // Judged by load_site_compression, rendered as the site's response_compression key.
    json::Value response_compression;
    // Where the application's login form or authenticating API is posted to, on top of the
    // preset's known paths (2026-10-02): the rendered fail2ban jail counts attempts there;
    // nothing is served or refused by it. Plain paths (check_login_path), at most 16.
    std::vector<std::string> login_paths;
    // Paths of a proxying site whose answers go to the client as they arrive (0.1.0-alpha.147): event
    // streams, long polling, output written piece by piece. Each is rendered as a location of the
    // managed file with the site's upstream and proxy = { buffering = false }; the rest of the site
    // keeps buffering. Plain paths (check_access_path), never "/" (that is settings.proxy_buffering),
    // at most 16.
    std::vector<std::string> stream_paths;
    // Archives and dumps the site serves on purpose (2026-10-17): health's archives_in_root counts them
    // as accepted. Paths as served (check_public_archive), a directory ending in "/", at most 64.
    std::vector<std::string> public_archives;
    // The Content-Type of its files by ending or path, over [mime_types] and the built-in table
    // (0.1.0-alpha.100, docs/configuration.md 6c): judged by load_mime_types, at most 64.
    MimeTypes mime_types;
    std::string access_log;  // a site with a user gets its own (rule: nothing shared between users)
    // access_log_exclude_paths and access_log_keep_days (0.1.0-alpha.128, docs/configuration.md 8b): the
    // paths kept out of the logs, the list given whole (check_log_exclude_path, at most 16); the days the
    // rotated lines of the site's own log are kept, 1 to 14, 0 for logrotate's. Judged again by the load.
    std::vector<std::string> access_log_exclude_paths;
    int access_log_keep_days = 0;
    // The site's own addresses, "" for the server's ([server] listen_plain / listen_tls, docs/configuration.md
    // 1c; the default since 2026-11-03, before it "0.0.0.0:80" and "0.0.0.0:443" written into every file).
    std::string listen_plain;
    std::string listen_tls;

    json::Value to_json() const;
    static bool from_json(const json::Value& v, SiteSpec& out);
};

// A decision the caller has not made: the field, the question to ask, a suggestion.
struct Decision {
    std::string field;
    std::string question;
    std::string suggestion;
    std::vector<std::string> options;
};

// Host names only: lower-case labels of letters, digits and hyphens, dots between; or an IPv4 address. A site's file,
// folders, log and units are named after it; never ending in ".root", which root's additions files do.
bool valid_domain(std::string_view name);
// An account name we would put into `useradd` and `chown`: ^[a-z_][a-z0-9_-]{0,31}$, not a
// word an agent may use for "none" (null, none, nil, undefined, false, true, ~), not a
// system account (root, daemon, nobody, www-data, ...). `why` says what was wrong.
bool valid_account(std::string_view name, std::string& why);
// A path we would put into `mkdir` and a recursive `chown`: absolute, normalised, only
// letters, digits and ._/- , no "..", no whitespace, nothing a shell would interpret.
bool safe_path(std::string_view path, std::string& why);
// A short account name derived from the domain ("www.example.com" -> "example").
std::string suggest_user(std::string_view domain);
// A project name suggested from the domain ("blog.example.com" -> "blog"), a valid package name.
std::string suggest_project(std::string_view domain);
// The application the files under `root` suggest: laravel, wordpress, php, wagtail, django, proxy, static.
std::string detect_app(const std::filesystem::path& root);
// What detect_app looked at for that answer, for a message ("bin/grav and system/defines.php").
std::string detect_app_marker(const std::string& app);
// How a site's preset fits the application detect_app found in its project directory: health's preset_mismatch and
// site-create's note, `reason` following "but app = A: ". level "" when it fits or nothing tells: index.php,
// package.json and a Gemfile are what a static or PHP site keeps for its frontend; app = "proxy" runs nothing of its
// own; a static site over a PHP application is the approval's to name (0.1.0-alpha.133). "warn" when the preset
// serves what the application's own keeps from visitors: another PHP application's files, or a Django, Wagtail,
// Laravel Rust or Laravel Go project under a static or PHP site serving the project's directory itself
// (`serves_project_dir`: not Laravel's public/, not a served_dir), and a Wagtail project's documents under django.
// "info" when it only does not run it: such a project under a PHP site serving its public directory, or any of
// those applications under another application's preset (0.1.0-alpha.156, the alpha.154 trial).
struct PresetFit {
    std::string level;  // "" | "warn" | "info"
    std::string reason;
};
PresetFit preset_fit(std::string_view app, const std::string& detected, bool serves_project_dir);

// A site's rules against the preset they apply to: every path a URL path below the root
// (plain characters, no "..", no "//", never "/" alone); `refuse` patterns (core/refuse.hpp), any
// app; `entry_points` exact .php paths and `script_dirs` directories whose own .php run, PHP presets only: with
// either, no other .php of the site's runs; `only_endings` directories that serve files with the endings named
// alone, PHP and static presets, refused where a .php would run there; `cache` directories with a
// max_age of 0 to 31536000, PHP and static presets only (a proxy preset's root is the
// application's directory, which must never be served); `front_controller` a script the site
// runs, PHP presets only. An entry point or a cached directory that `refuse` answers 404 is a
// contradiction, refused.
// "" with `normalised` filled, else why. An empty object clears the rules.
// `cfg`, when given, also checks that every "@set" a restricted rule names is in [addresses].
std::string check_rules(const json::Value& given, const SiteSpec& spec, json::Value& normalised, const Config* cfg = nullptr);

// Applies `body` onto `spec` (fields present win; absent ones keep what spec had) and
// lists the decisions still open. `error` names a value that is wrong outright.
// The fields site_create and site_update read; any other is refused, naming the nearest (the alpha.98
// report). The MCP bridge's site_create and site_update schemas list the same.
const std::vector<std::string_view>& site_request_fields();
// The same with what each takes and whether what it changes can wait for a person's code (control/site_approval.hpp); a
// field added here says so in its row, and test_every_field_has_its_approval asks a change of every one.
struct RequestField {
    enum class Gate : std::uint8_t {
        judged,  // site_approval_reasons compares what it changes
        free,    // never waits (docs/design-site-operations.md 27.2)
        call,    // about the call, not the site
    };
    std::string_view name;
    unsigned kinds;  // the JSON kinds it takes beside null (request_fields' bits), 0: its own reader says
    Gate gate;
};
const std::vector<RequestField>& request_fields();
// The site's protections as the loader would hold them, made from the request: its address rules (rules.restricted, and
// those of rules.admin, whose origin is "admin"), its password rules, what WordPress needs open below them, and what the
// fail2ban jails count (check_log_exclusions). So a change is judged by the functions that judge a visitor's request.
SiteConfig protections_view(const SiteSpec& spec, const Config& cfg);
std::vector<Decision> apply_request(const json::Value& body, const Config& cfg, SiteSpec& spec, std::string& error);
// What a change needs from outside the request (docs/redirects.md 4.5): the clock, and the latest
// Strict-Transport-Security the site's application sent (the control handler reads it from the
// server's notices). `note` comes back with what the change does to the HSTS browsers hold.
struct ApplyContext {
    std::time_t now = 0;
    std::string application_hsts;
    std::string note;
    // The TCP ports something listens on, for [control] app_ports' assignment (listening_tcp_ports when unset; the unit tests
    // give their own), and the port it gave the site's application, 0 when none.
    std::function<std::vector<unsigned>()> listening;
    unsigned assigned_port = 0;
};
// The TCP ports a socket listens on in this host's network namespace, any address (/proc/net/tcp and tcp6, state LISTEN);
// empty where /proc has none (macOS).
std::vector<unsigned> listening_tcp_ports();
// The ports that belong to a site, each with its name: those the upstreams of `cfg` name (a site's or a location's, proxy or
// FastCGI, on any address), and every one named in the file of a site that is not served, disabled or set aside. Two sites on
// one port have one application, and it answers the visitors of each past the rules of the other (the alpha.176 report, F2).
std::map<unsigned, std::string> ports_of_sites(const Config& cfg);
// The lowest port of [control] app_ports that is no site's (ports_of_sites) and no socket in `listening` holds; 0 when the
// range is off or every port is taken (docs/design-site-operations.md 28.11).
unsigned assign_app_port(const Config& cfg, const std::vector<unsigned>& listening);
std::vector<Decision> apply_request(const json::Value& body, const Config& cfg, SiteSpec& spec, std::string& error, ApplyContext& ctx);
std::string utc_minute(std::time_t t);  // "2026-10-19 01:35 UTC"

// The TOML for the spec, with the managed header that carries the spec as JSON.
constexpr std::string_view kManagedMarker = "# agensio:managed ";
std::string render_site(const SiteSpec& spec, std::string_view stamp);
// The locations a site's rules render, as the loader will see them (a suffix location's path
// without its leading slash): the renderer writes them, site_show labels them "rules"
// (2026-10-02 report: they said nothing, like hand-written ones). A cached directory's is one of files, so
// that a file missing there is a 404 and never the front controller's page under the rule's lifetime.
struct RuleLocation {
    enum class Kind { entry, script_dir, no_other_php, only_endings, cached } kind;
    std::string path;
    bool exact = false, suffix = false;
    std::string dir = {};                   // script_dir: scripts_only_directly_in
    std::vector<std::string> endings = {};  // only_endings: allow_suffixes
    bool same(const LocationConfig& l) const { return l.path == path && l.exact == exact && l.suffix == suffix && l.script_dir == dir; }
};
std::vector<RuleLocation> rule_locations(const SiteSpec& spec);
// The [[site.response_headers]] rules a site's rules.cache renders (alpha.161), in the form site_update takes:
// per directory a default Cache-Control: public, max-age=N (immutable when asked) on successful answers.
// Rendered before the site's own rules, judged with them, kept beside proposed ones in path_check's
// preview, and left out of site_show's response_headers (rules.cache shows them).
json::Value cache_header_rules(const SiteSpec& spec);
json::Value cache_header_rule(const json::Value& entry);  // the one of a rules.cache entry
// The locations a site's stream_paths render (0.1.0-alpha.149), each (path, exact) once: a path
// ending in '/' covers what lies below it; any other covers itself (an exact location) and what lies
// below it (a prefix location of the path and '/'), whole segments as the access rules and Apache's
// <Location> match, so "/events" never streams "/events.json" (the alpha.148 report, F3: a prefix of
// the bare string did). The renderer writes them, site_show labels them "stream_paths".
struct StreamLocation {
    std::string path;
    bool exact = false;
};
std::vector<StreamLocation> stream_locations(const SiteSpec& spec);
// rules.admin expanded into restricted-shaped rules ({path, allow, match?, mode?}): the preset's
// administration paths, the login page with login: true, Drupal's language prefixes.
json::Value admin_rules(const SiteSpec& spec);
// What a site's files are: its app's, or those of the preset it is a copy of (config.hpp's application(), of a
// specification).
const std::string& application(const SiteSpec& spec) noexcept;
// What -t would note about a managed site's rules.restricted (config.hpp access_notices): a site
// restricted as a whole, an entry holding a trusted proxy or loopback, an IPv4-only list on an
// IPv6 listener, a single IPv6 address. site_create and site_update answer them as warnings,
// so the agent relays them before the user confirms (alpha.52 report).
std::vector<AccessNotice> access_notices_for(const SiteSpec& spec, const Config& cfg);
// What rules.only_endings, rules.cache and stream_paths are to serve and the site's refuse answers 404 for (config.hpp
// ending_notices): warnings of site_create and site_update, in the words -t and health have for them.
std::vector<AccessNotice> ending_notices_for(const SiteSpec& spec);
// What a visitor's browser holds against a certificate of the site's own that loads: a name of the site it does not name
// (services/certificates.hpp, certificate_gap), and dates that are past or not come yet (certificate_dates). Warnings of
// site_create and site_update.
std::vector<std::string> certificate_warnings(const SiteSpec& spec, std::time_t now);
// The addresses a site of this spec listens on (docs/configuration.md 1c): its own, else the server's
// listen_tls / listen_plain; a TLS site's plain ones into `plain`; `by_default` when they are the server's.
std::vector<std::string> spec_listen(const SiteSpec& spec, const Config& cfg, std::vector<std::string>& plain, bool& by_default);
// Reads the spec back from a managed file; false for a hand-written file.
bool read_managed(const std::filesystem::path& file, SiteSpec& out);
bool parse_managed(std::string_view text, SiteSpec& out);  // the same of a file's text

// <config dir>/sites.d and the file of a domain there.
std::filesystem::path sites_dir(const Config& cfg);
std::filesystem::path site_file(const Config& cfg, std::string_view domain);
// What the next reload would say of the site file `file` holding `text`: empty when it loads, else the
// loader's error. The whole configuration is loaded as a reload loads it, `text` read in place of the
// file, so the site's root additions and the checks across files take part (a site_update's dry run).
// When it loads and `loaded` is given, that configuration goes there, with what the load noted.
std::string load_refusal(const Config& running, const std::filesystem::path& file, const std::string& text, Config* loaded = nullptr, const std::string& folder = {});
// The managed file of a site whose file the configuration set aside (Config::held_back), by its
// domain or one of its aliases, or "": what site_update renders again from the file's first line
// when an earlier version wrote a form this one refuses (alpha.78). Its domain into `domain`.
std::filesystem::path held_back_managed(const Config& cfg, std::string_view name, std::string* domain = nullptr);
// The managed file of the site `name` means, a domain or an alias in any capitals, running or set aside; else "".
// The one lookup of site_update, which changes the file, and of the approval gate, which compares the change
// with it (docs/security-findings.md M11: each had its own, and they disagreed on a site set aside).
std::filesystem::path managed_file(const Config& cfg, std::string_view name);
// Any file the configuration set aside whose [[site]] blocks claim `name`, or null: a hand-written
// file site_update cannot render, named in its refusal (alpha.80).
const Config::HeldBack* held_back_named(const Config& cfg, std::string_view name);
// True when an include pattern of the main file covers sites.d/*.toml.
bool sites_dir_included(const Config& cfg);

// One thing that stands between the specification and a working site, with the command
// that fixes it (empty for a condition nothing but a restart resolves).
struct Problem {
    std::string code;         // missing_account, missing_group, account_not_for_sites, root_missing, root_unreadable, certificate_missing, certificate_not_loaded, listen_unbound
    std::string detail;
    std::string run_as_root;  // "" when there is no command to run
    bool blocks = true;       // false: the site can be written now and served after the restart
    json::Value fix;          // the provisioning helper's request that resolves it, or null
};
// Every problem at once, so the caller fixes all of them and retries once. `privileged`
// says whether the server still runs as root (before the drop it can bind any port).
std::vector<Problem> preflight(const SiteSpec& spec, const Config& cfg, bool privileged);
// The commands of the blocking problems (what the older callers and the tests use).
std::vector<std::string> prerequisites(const SiteSpec& spec, const Config& cfg);
// What to run after the site is live (generated pool files, php-fpm reload). `helper`: the provisioning
// helper runs, so the application's units are site_service's (units_install_step).
std::vector<std::string> next_steps(const SiteSpec& spec, const Config& cfg, bool helper);
// The step that puts a site's units in place (F14), as an answer names it: where the provisioning helper
// runs, site_service install (agensio's render written, enabled and started once the person gave the code
// from their authenticator app); without it root's, from site_service_unit's run_as_root lines. `ctl`
// spells agensio ctl's commands, as next_steps' lines do, in place of the tools' names.
std::string units_install_step(std::string_view site, bool helper, bool ctl = false);
// The step that restarts a site's installed units so the application reads a change (its environment,
// gems, a fix): where the provisioning helper runs, site_service restart (at once, the operator's);
// without it root's systemctl restart of `units`, space-separated.
std::string units_restart_step(std::string_view site, std::string_view units, bool helper);

// The systemd unit that runs a Rails site's Puma or a Django site's Gunicorn until agensio
// manages it (roadmap F14):
// rendered from the site (its account, directory, loopback upstream port), [control]
// runtimes (the Ruby the tasks bundled with) and the site's environment file, never from the
// caller (2026-09-27 Redmine report: a unit copied from docs/examples/puma.service started
// Debian's Ruby on a bundle built by /opt's). Text for root to put in place; every value in
// it is checked to be a plain path or name, so nothing can add a line to the unit.
// {"ok", "site", "unit_name", "path", "unit", "run_as_root": [...], "hint"} or {"ok": false, "error"}.
// Where a site's task runs and with what (the Laravel report, 2026-11-04). A row of the "php"
// runtime (Laravel's) runs in the directory that holds artisan: the nearest from served_dir up to the
// project, reached without a symlink (a release below the project), else the project; its interpreter
// is the command-line binary of the site's own PHP version from the runtimes discovered (the pool's,
// else [server] php_version, else the newest), never the host's default php. Every other row runs in
// the project directory with its [control] runtimes interpreter (program ""). error, with
// run_as_root, when the site's version has no command-line binary.
struct TaskSetup {
    std::string dir;
    std::string program;
    std::string error;
    std::string run_as_root;
    std::string link;  // the first symbolic link on the way from served_dir up, relative to the project (current)
};
TaskSetup task_setup(const Config& cfg, const SiteConfig& site, const tasks::Row& row);
// Why a Laravel row finds no artisan when the way from served_dir up passed a symbolic link (the
// release layout with current -> releases/N): the link, which the tasks never follow, and the way;
// empty when the way passed none.
std::string linked_release_note(const TaskSetup& ts);
json::Value service_unit(const SiteConfig& site, const Config& cfg);
// Why root is not to install the units of this site, though they render: the account they would run as is agensio's own under
// another name, or not one that the site's file may name (account_refusal). Empty when nothing stands against them.
std::string unit_refusal(const Config& cfg, const SiteConfig& site);
// The units of a service_unit answer, uniformly (docs/design-site-operations.md 28.9): its `units`, or its one `unit`;
// each with its kind, "server" (a site's application), "queue" (a Laravel Rust or Go site's worker) or "scheduler" (a
// scheduler's service and timer). Empty for an answer that is not ok.
struct RenderedUnit {
    std::string name, kind, text;
};
std::vector<RenderedUnit> rendered_units(const json::Value& render);
// The site a unit file names in the first line agensio writes into every unit it renders ("# agensio: the application
// service of SITE (...)", "# agensio: the Laravel scheduler of SITE, ..."); "" for any other file: root's own unit,
// which agensio never replaces or removes.
std::string rendered_unit_site(std::string_view text);
// The value of a unit's first `KEY=` line ("ExecStart", "User", a timer's "OnCalendar" and "Unit"), "" when it has none:
// what a unit runs and as whom, read from agensio's own render for the helper's answer and the person's preview.
std::string unit_setting(std::string_view text, std::string_view key);
// What site_service's ACTION does to the site's units, for the person approving it (the alpha.153 trial, F4: the request's
// JSON): from the helper's dry run (`units`: each file's path and state, what it runs and as whom, a timer's calendar and
// unit; `would_run`: the systemctl commands), each unit's file and its fate (written new, rewritten, kept), what it runs as
// which account, then root's commands. Not escaped: the caller escapes the whole preview for the terminal.
std::string service_preview(std::string_view site, std::string_view action, const json::Value& checked);

// Why a site without an account of its own runs no task and gets no unit (security page rows 26 and 66): `what`
// ("a site's task", "Puma", "the application's binary") never runs as the server's account or root. One text for
// the server, the helper and site-unit.
std::string needs_account_error(std::string_view what);
// A preset whose tasks are the site's own (tasks::has_tasks: rails, redmine, django, wagtail, node, laravel, laravel-rust,
// laravel-go), app = "php" aside, whose rows are Laravel's for a Laravel application alone: such a site gets nothing done
// without an account of its own. It runs no task and no unit, and takes no install, copy or change to its files
// (0.1.0-alpha.156): the files would be the server account's, which neither its tasks nor an account given later could
// work on.
bool account_required(std::string_view app);
// The warning for a Laravel Rust or Go site without an account of its own whose spec sets queue_worker or scheduler: no
// unit of theirs is rendered until it has one, so nothing of them runs (0.1.0-alpha.157, the alpha.156 trial's N3: a dry
// run that set the scheduler answered ok with nothing to say so); "" for any other. A warning, never a refusal: the user
// may come after.
std::string units_without_account(const SiteSpec& spec);
// Which program of a Laravel Rust or Go release an install makes the site's binary, as install::binary_release chooses
// it: the site's entry, else (Go) app, else the release's only program at its top or in target/release/, none when it
// holds several. For the person
// approving the install, who cannot be shown its checksum before the archive is opened (the alpha.154 trial, F3).
std::string release_program(std::string_view app, std::string_view entry);
// The lines of a crontab's text that run a Laravel site's scheduler (the helper reads the account's
// crontab, /etc/crontab and /etc/cron.d as root; the account writes its own): a line, not a comment,
// that runs schedule:run and names the project directory, or any such line when `any_line` (the
// account's own crontab when it has no other Laravel site). Line numbers from 1, increasing, at most
// `max`; never the text, which may carry a secret. Fuzzed (fuzz_cron_lines).
std::vector<std::size_t> scheduler_cron_lines(std::string_view text, std::string_view project, bool any_line, std::size_t max);
// The command of the last line of schedule:run's output that says it started one in background
// ("Running [COMMAND] in background": Laravel 9 and later, ScheduleRunCommand::runEvent, for an event
// with runInBackground()), which the task runner ends when schedule:run exits (the alpha.126 report,
// problem 4); nullopt when no line says so. At most 160 bytes of the command, never cut inside a
// UTF-8 character.
std::optional<std::string> scheduled_in_background(std::string_view output);
// How a PHP version's master rereads its pools ("systemctl reload php8.4-fpm" on Debian); "" = the
// server's default version. A version not installed gets the Debian line with a note.
std::string php_fpm_reload_command(const Config& cfg, const std::string& version);

}  // namespace agensio::control
