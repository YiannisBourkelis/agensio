// Host protection (2026-10-02, docs/configuration.md 18): what the server does not do itself,
// rendered for root and checked by health. Per-address connection and rate limits belong to
// the kernel's firewall, brute force on logins to fail2ban over the access logs; agensio
// renders both for this host (the ruleset in a table of its own, the jails over its logs
// with the login paths of its sites), gives root the commands that apply them for a trial
// and keep them, and reads back, through the helper, whether they are in place. Pure
// functions over the Config and the helper's answer; the unit tests hold the shipped files
// in packaging/ to the renderers.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "control/commands.hpp"
#include "services/json.hpp"

namespace agensio::control {

// A login path with what its application allows around it: a PHP preset's front controller
// (/index.php before the path, path info after a .php file), a Rails application's optional
// .format suffix (2026-10-02 alpha.45 report: allowed everywhere, these counted Joomla's and
// Kanboard's ordinary form posts as logins).
struct LoginPath {
    std::string path;
    bool php = false;
    bool format = false;
};
// One agensio-login jail per access log: the login paths of the sites writing into it, so
// Grav's /admin is not counted on a Wagtail site's log (alpha.45 report).
struct LoginJail {
    std::string name;  // agensio-login for the server-wide log, agensio-login-<site> for a site's own
    std::string log;
    std::vector<std::string> sites;
    std::vector<LoginPath> paths;
};

// The failure tier (2026-10-03): a jail over the lines an application writes itself when a
// login fails, read with the filter fail2ban or the application ships, so failures are
// counted rather than attempts and no URL spelling matters. Rendered per preset present on
// the host; enabled only when its filter file and its log exist, since fail2ban refuses a
// configuration naming either when missing. What the application's side needs is said in
// `needs`: agensio installs no plugin and changes no application, it suggests (the owner's
// rule).
struct FailureJail {
    std::string name;    // agensio-wordpress-soft, agensio-wordpress-hard, agensio-drupal-auth
    std::string app;
    std::vector<std::string> sites;
    std::string filter;  // wordpress-soft (the WP fail2ban plugin's), drupal-auth (fail2ban's own)
    std::string log;     // /var/log/auth.log or /var/log/secure; /var/log/syslog or /var/log/messages
    // A host where no syslog daemon writes files (journald only: Debian 13 by default) reads
    // the journal instead, backend = systemd with this match, so neither application needs
    // rsyslog and a stale file that nothing writes never passes for a log (alpha.47 report).
    // The match names each site account's uid, `_UID`, a field journald sets from the sender's
    // credentials (with the php-fpm unit for WordPress, Drupal's identity for Drupal), never
    // the identity alone, which any process may claim with openlog() or `logger -t` (alpha.49
    // report: five forged lines from any account would have banned any address). A site
    // without an account of its own has no trusted field and is not read: `unidentified`.
    bool journal = false;
    std::string journalmatch;               // "FIELD=v FIELD=v + FIELD=v ...": and within a group, "+" (or) between accounts
    std::vector<std::string> unidentified;  // journal mode: "<site> (<why>)" for the sites the jail cannot read
    // fail2ban's systemd backend reads the system journal alone by default (journalflags 4,
    // docs/fail2ban-ref/filtersystemd.py) and journald files a process of an ordinary uid under
    // the user's own journal: an account of uid 1000 or above needs journalflags=1 (the wiki's
    // page on WP fail2ban and 0.10.5, docs/fail2ban-ref/wiki/); a system account does not.
    bool user_journals = false;
    std::string silent;  // what a journal with no such line means: the module off, the plugin not active yet
    unsigned maxretry = 5;
    std::string findtime = "10m", bantime = "1h";
    std::string source;  // one line: what writes the log lines
    std::vector<std::string> needs;  // the administrator's steps, in order
    bool filter_installed = false;   // /etc/fail2ban/filter.d/<filter>.conf exists
    bool log_present = false;        // file mode only
    bool enabled() const noexcept { return filter_installed && (journal ? !journalmatch.empty() : log_present); }
};
// The steps an administrator takes so that a site's failed logins are counted (the
// application's plugin or module, root's filter copy, on a journald-only host an account of
// the site's own when `site_without_account` names it, the re-render); empty for a preset
// without a failure tier. What site_install's next_steps carry for wordpress and drupal.
std::vector<std::string> failure_tier_steps(const std::string& app, const std::string& root, const std::string& site_without_account = "");
// Whether a syslog daemon writes files on this host (rsyslog's, syslog-ng's or syslogd's pid
// file under /run); without one the journal is the log and the failure jails read it.
bool syslog_daemon_present();

// What the files are rendered from.
struct ProtectionInput {
    std::vector<unsigned> tcp_ports;          // every listener's port the world can reach (plain and TLS), ascending
    std::vector<unsigned> udp_ports;          // the TLS ports that also speak h3 (QUIC)
    std::vector<std::string> logs;            // the access logs fail2ban reads, ascending
    std::vector<std::string> login_paths;     // the presets' and the sites' own, ascending, unique
    std::vector<LoginJail> login_jails;       // per access log, the server-wide log's first
    std::vector<FailureJail> failure_jails;   // per preset present, over the application's own log
    std::vector<std::string> unlogged;        // sites without an access log (fail2ban cannot see them)
    // Failed passwords ([[site.auth]], 2026-10-08, docs/configuration.md 19b): one "auth failed"
    // warn line each in the error log, which agensio-auth counts. A 401 in an access log is no
    // failure: it is the challenge every browser meets first (fail2ban's apache-auth and
    // nginx-http-auth read the error logs for the same reason, docs/fail2ban-ref/config/filter.d/).
    std::string error_log;                    // the error log's file; empty when it goes to stderr
    bool error_log_warn = true;               // [log] level writes warn lines (the auth failed lines are warn)
    std::vector<std::string> auth_sites;      // sites with a password on some path, ascending
    bool combined = true;                     // [log] format is vhost_combined or combined: what the filters read (not JSON)
    std::string log_format = "vhost_combined";  // its name, for the report
    bool exposed = false;                     // at least one listener is not loopback
    std::string firewall_file;                // where this host keeps the ruleset: <config dir>/firewall.nft
    std::string host_protection = "check";    // [control] host_protection
    std::vector<std::string> trusted_proxies; // [server] trusted_proxies: every jail ignores them, never bans a proxy
    // [control] app_ports (docs/design-site-operations.md 28.11): the range on loopback only `server_account` and root may
    // connect to (an output chain of the table); 0 and 0 for none. `app_port_sites`: the sites whose upstream lies in it.
    unsigned app_port_low = 0, app_port_high = 0;
    std::string server_account = "root";
    std::vector<std::string> app_port_sites;
};
// The comment of the rule that keeps [control] app_ports to agensio's account and root: what health looks for.
inline constexpr std::string_view kAppPortsComment = "agensio: application ports, agensio and root only";
// The uid of an account on this host, nullopt when it does not exist: the server asks
// getpwnam, the tests describe a machine. `journal` forces the mode (the tests again); by
// default it follows the syslog daemons' pid files.
using UidLookup = std::function<std::optional<unsigned>(const std::string&)>;
ProtectionInput protection_input(const Config& cfg, const UidLookup& uid_of = {}, std::optional<bool> journal = std::nullopt);
// The shipped files: ports 80 and 443 with QUIC on 443, /var/log/agensio/access.log, every
// preset's login paths, the packaged configuration directory.
ProtectionInput default_protection_input();

// The files. Every value rendered into them is a port number, a path check_login_path
// accepted, or a log path from the configuration; nothing a caller typed.
std::string render_nft(const ProtectionInput& in);
std::string render_jail(const ProtectionInput& in);
std::string render_firewall_unit(const ProtectionInput& in);
struct ProtectionFilter {
    const char* name;  // agensio-login, agensio-auth, agensio-scan, agensio-post, agensio-denied
    std::string text;
};
const std::vector<ProtectionFilter>& protection_filters();
// One login path as the regex the jail matches it with, in every spelling the server and the
// applications accept (2026-10-02 alpha.44 report, the owner's call that this is the
// filter's work): each character literal or percent-encoded (written \x25XX, so no '%'
// reaches configparser), slashes repeated, "./" and "seg/../" segments, an optional
// /index.php front controller, a trailing slash, a .format suffix, and for a query entry its
// parameters in any order with others allowed; case-insensitive through the filter's (?i).
std::string spelling_regex(const LoginPath& login_path);
// The alternatives of a jail's paths joined, the `paths` parameter of the agensio-login filter.
std::string login_paths_regex(const std::vector<LoginPath>& paths);

constexpr std::string_view kProtectionShippedDir = "/usr/share/agensio";
constexpr std::string_view kFirewallTable = "inet agensio";
constexpr std::string_view kFirewallUnit = "agensio-firewall.service";
constexpr std::string_view kFirewallTrialUnit = "agensio-firewall-trial";
constexpr std::string_view kDefaultFirewallFile = "/etc/agensio/firewall.nft";
// The trial's own file, in the kernel's run-time directory like the trial itself: the kept file
// (in.firewall_file) changes only at keep (the alpha.111 report).
constexpr std::string_view kFirewallTrialFile = "/run/agensio-firewall-trial.nft";
constexpr std::string_view kJailFile = "/etc/fail2ban/jail.d/agensio.conf";
// The commands root runs, in order: a trial that undoes itself, keeping it, removing it, and
// the fail2ban install. The trial's timer goes back to the kept ruleset when the host has one
// (`back_to_kept`: the file agensio-firewall.service loads at boot), else removes the table; keep
// writes the kept file and loads it, whether the unit is active or not and the timer fired or not.
std::vector<std::string> firewall_trial_commands(const ProtectionInput& in, bool back_to_kept);
std::vector<std::string> firewall_keep_commands(const ProtectionInput& in);
std::vector<std::string> firewall_remove_commands();
std::vector<std::string> fail2ban_install_commands();

// The helper's host_protection answer, read: {"ok", "nft": {"available", "why", "ruleset",
// "terse"}, "units": {unit: {systemctl properties}} | null, "units_why", "fail2ban":
// {"available", "why", "service", "status", "jails": [{"name", "status"}]}}.
struct ProtectionProbe {
    bool checked = false;      // something was learned; else `why`
    std::string why;
    // The firewall
    bool nft_available = false;
    std::string nft_why;
    bool table = false;                       // table inet agensio is loaded
    std::vector<unsigned> limited_tcp, limited_udp;  // ports a per-source limit or count rule covers, in any table
    struct Rule {
        std::string comment;
        std::uint64_t packets = 0;
    };
    std::vector<Rule> rules;                  // our table's counted rules
    std::string firewall_unit;                // "enabled", "disabled", "not-found", "" (unknown)
    std::string firewall_unit_active;         // its ActiveState ("active", "inactive", "failed"), "" unknown
    bool trial_running = false;               // agensio-firewall-trial.timer is active
    std::string units_why;                    // systemctl unavailable: units unknown
    std::vector<std::pair<std::string, std::string>> managers;  // nftables, firewalld, ufw: ActiveState of each present
    // fail2ban
    bool fail2ban_available = false;
    std::string fail2ban_why;
    std::string fail2ban_service;             // ActiveState, "" unknown
    struct Jail {
        std::string name;
        std::vector<std::string> files;
        std::uint64_t banned = 0, total_banned = 0;
        bool ours = false;                    // reads one of this host's access logs
        bool error_log = false;               // reads this host's error log (agensio-auth)
    };
    std::vector<Jail> jails;
    // The journal, for the failure jails in journal mode (alpha.48 report: an enabled jail over
    // a journal the application never writes to said nothing): whether one line matching the
    // jail's journalmatch exists from the last 30 days; a jail is absent when the helper could
    // not ask (`journal_why`), and nothing is claimed then.
    std::vector<std::pair<std::string, bool>> journal_seen;  // jail name, seen
    std::string journal_why;
};
ProtectionProbe read_probe(const json::Value& reply, const ProtectionInput& in);

// What the server read from disk itself (both files are world-readable): the ruleset kept
// at in.firewall_file and the installed jail file; nullopt when absent.
struct ProtectionFiles {
    std::optional<std::string> firewall_file;
    std::optional<std::string> installed_jail;
    // /etc/fail2ban/filter.d/<name>.conf for each shipped filter, in protection_filters() order;
    // nullopt when absent (2026-10-02 alpha.44 report: an upgrade changed a filter's text and
    // nothing said the installed copy was old).
    std::vector<std::optional<std::string>> installed_filters;
};
// The installed filter files' paths, in protection_filters() order (what the server reads).
std::vector<std::string> installed_filter_paths();
// Root's line that installs the shipped filters.
std::string filter_install_command();

// The answer of GET /v1/protection (agensio ctl protection, MCP protection_show).
json::Value protection_report(const ProtectionInput& in, const ProtectionProbe& probe, const ProtectionFiles& files);
// Health's findings: nothing for a host without a public listener or with host_protection =
// "off"; with "external" the missing pieces are informational.
std::vector<Finding> protection_findings(const ProtectionInput& in, const ProtectionProbe& probe, const ProtectionFiles& files);
// What a site change hands root in next_steps (2026-10-02 alpha.43 addendum): the files root installed
// judged as health judges them (comment lines aside: the alpha.97 report), a step for each whose rules
// differ from the rendering for the sites as they are now; none for a file that is absent (health says
// that) or differs in comments only.
std::vector<std::string> protection_steps(const ProtectionInput& in, const ProtectionFiles& files);

}  // namespace agensio::control
