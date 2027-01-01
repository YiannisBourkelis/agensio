#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <ctime>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#endif
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>

#include "config.hpp"
#include "file.hpp"
#include "control/client.hpp"
#include "control/mcp.hpp"
#include "control/protection.hpp"
#include "control/approvals.hpp"
#include "control/reference.hpp"
#include "services/approvers.hpp"
#include "services/cgi_starter.hpp"
#include "services/files.hpp"
#include "core/strings.hpp"
#include "services/json.hpp"
#include "services/tasks.hpp"
#include "services/totp.hpp"
#include "server.hpp"
#include "services/pools.hpp"
#include "upstream/fcgi_client.hpp"

namespace {

void usage(std::ostream& out = std::cout) {
    out << "agensio " AGENSIO_VERSION
                 " - a fast static web server built on Asio\n\n"
                 "usage: agensio [-c config.toml] [-t] [-v]\n"
                 "       agensio pools [-c config.toml] [--dry-run]\n"
                 "       agensio reload [-c config.toml]\n"
                 "       agensio keys [--markdown]      every configuration key with type, default, meaning, reload or restart,\n"
                 "                                      and who may change it (docs/keys.md is this output)\n"
                 "       agensio ctl <command> [--socket PATH] [-c config.toml]\n"
                 "       agensio mcp [--socket PATH] [-c config.toml]\n"
                 "       agensio approver-add NAME [--replace] [-c config.toml]   root, on the server: a person who approves the changes\n"
                 "                                      that wait (docs/approvals.md); prints the authenticator app's secret once\n"
                 "       agensio approver-remove NAME [-c config.toml] | agensio approvers [-c config.toml]\n"
                 "  -c, --config FILE   configuration file (default: /etc/agensio/agensio.toml, then\n"
                 "                      /usr/local/etc/agensio and /opt/homebrew/etc/agensio; never the current folder)\n"
                 "  -t, --test          check the configuration (FastCGI upstreams, certificate and key\n"
                 "                      pairs as the start loads them) and exit\n"
                 "      --explain       with -t: print the effective configuration after presets\n"
                 "      --strict        with -t: a site file set aside (an error of its own, a conflict\n"
                 "                      with another file, a hosting rule, a certificate that does not\n"
                 "                      load) fails the check too; without it the check\n"
                 "                      passes with a warning, as the server starts the other sites\n"
                 "  -v, --version       print the version and exit\n"
                 "  passwd [--method yescrypt|bcrypt|sha512] [--cost N] USER\n"
                 "                      print a line for a [[site.auth]] user file (USER:hash), the\n"
                 "                      password asked twice at a terminal or read from stdin\n"
                 "  reload              validate the configuration, then signal the running server\n"
                 "                      (server.pid_file, SIGHUP) to switch to it without a restart\n"
                 "  ctl                 talk to the running server's control socket ([control]) as the\n"
                 "                      invoking user. Read: status | sites | site NAME | validate | health | protection |\n"
                 "                      logs [--site NAME] [--since 3h] [--level error|warn|info]\n"
                 "                           [--status 5xx|4xx|all|404] [--limit N]\n"
                 "                      Change (need --yes, take --reason TEXT): reload | logs-reopen |\n"
                 "                      site-create --domain D [--alias A]... [--https auto|none] [--cert F --key F]\n"
                 "                           [--user U|--no-user] [--group G] [--app static|php|laravel|drupal|wordpress|grav|proxy|rails|redmine|django|wagtail|node|laravel-rust|laravel-go]\n"
                 "                           [--from-preset wordpress|laravel|drupal|grav] (the site's own copy of that preset's rules, in place of --app)\n"
                 "                           [--root DIR] [--served-dir DIR] [--env-file F] [--upstream URL] [--project NAME] [--entry FILE] [--php-socket S] [--php-children N]\n"
                 "                           [--no-served-dir] [--no-env-file] [--no-project] [--no-entry] (site-update: emptied, with a change of app)\n"
                 "                           [--queue-worker|--no-queue-worker] [--scheduler|--no-scheduler] (laravel-rust, laravel-go: those units too)\n"
                 "                           [--php-version V] [--cut-requests] [--ignore-requirements]\n"
                 "                           [--no-redirect] [--hsts LIFETIME [--hsts-subdomains]|--no-hsts] [--canonical NAME] [--listen-plain A] [--listen-tls A|--listen-default]\n"
                 "                      site-update NAME (same flags) | site-disable NAME | site-enable NAME |\n"
                 "                      site-delete NAME [--files] | site-restore ENTRY | trash-delete ENTRY | trash | cert-renew NAME |\n"
                 "                      site-install NAME [--url https://... | --file UPLOAD | --version V] [--sha256 H]\n"
                 "                           [--path SUB] [--create-path] [--strip 0|1] [--dry-run] [--ignore-requirements]\n"
                 "                      site-copy NAME --from SUB --to SUB [--overwrite] [--dry-run]\n"
                 "                      site-task NAME TASK [--param KEY=VALUE]... [--dry-run] (site-tasks NAME lists them)\n"
                 "                      site-env-set NAME [--set KEY=VALUE]... [--unset KEY]... [--generate KEY]... [--dry-run]\n"
                 "                           (site-env NAME [--reveal KEY]... shows names, lengths, fingerprints; admin)\n"
                 "                      site-auth-user-set NAME USER [--generate | --prompt] [--expires YYYY-MM-DD | --no-expiry]\n"
                 "                           [--note TEXT | --no-note] [--lock | --unlock] | site-auth-user-delete NAME USER\n"
                 "                           (site-auth-users NAME lists them; a managed site's passwords; admin)\n"
                 "                      application service (read; rails, redmine, django, wagtail, node):\n"
                 "                           site-unit NAME [--raw | --out FILE] | site-service NAME [install|start|stop|restart] |\n"
                 "                           site-service-logs NAME [--lines N] [--since 3h] [--raw] (admin) |\n"
                 "                           site-task-output NAME [--offset N] [--length N] [--raw] (admin)\n"
                 "                      site-update NAME --set KEY=VALUE ... (settings [NAME] lists the keys and ceilings)\n"
                 "                      site-update NAME --login-path /login ... (where the fail2ban jail counts attempts)\n"
                 "                      site-update NAME --stream-path /events ... (answered as it arrives; a site that proxies)\n"
                 "                      site-update NAME --public-archive /data/world.sql.gz ... (a dump served on purpose)\n"
                 "                      site-update NAME --access-log-exclude /api/notices/ ... [--access-log-keep-days N]\n"
                 "                           (paths kept out of the logs, days the rotated lines stay; --no-access-log-exclude)\n"
                 "                      site-update NAME --redirect \"/blog /news 301\" --gone /old ... (path redirects)\n"
                 "                      site-update NAME --rewrite \"/downloads /files\" --rewrite-regex 'PATTERN TO' ...\n"
                 "                           [--rewrite-exact \"FROM TO\"] [--rewrites-file F.json] (rewrite rules; --no-rewrites)\n"
                 "                      site-update NAME --response-header \"/ set X-Frame-Options=SAMEORIGIN\" ...\n"
                 "                           [--response-header-remove \"/ X-Powered-By\"] [--response-headers-file F.json]\n"
                 "                           (the site's response header rules, the list replaced; --no-response-headers)\n"
                 "                           --no-response-headers-baseline | --response-headers-baseline (the preset's own fields)\n"
                 "                           --decline-response-header NAME ... | --no-declined-response-headers (offered, declined)\n"
                 "                      site-update NAME --compression on|off|main [--compression-codings br,zstd,gzip|main]\n"
                 "                           [--compression-exclude PATH ...] [--compression-signed-in on|off|main]\n"
                 "                           [--compression-events on|off|main] [--compression-offload on|off|main] | --compression-reset\n"
                 "                      site-update NAME --restrict PATH=ADDR[,ADDR...] ... (only those addresses reach PATH)\n"
                 "                      site-update NAME --restrict-admin ADDR[,ADDR...] [--admin-login] [--admin-language L]...\n"
                 "                      site-update NAME --auth PATH | --auth-exact PATH | --auth-open PATH ... [--auth-realm TEXT]\n"
                 "                           [--auth-skip ADDR[,ADDR...]] [--auth-plain-http] | --no-auth (a password; the site's users first)\n"
                 "                           (WordPress, Drupal: only those addresses reach the admin; --no-restrict-admin)\n"
                 "                      site-update NAME --refuse PATTERN ... (paths answered 404, gitignore-style; --no-refuse) |\n"
                 "                           --refuse-remove PATTERN ... (taken out of the site's list, the others kept)\n"
                 "                      site-update NAME --entry-point /x.php ... | --script-dir /core/ ... (the only .php that run)\n"
                 "                           [--front-controller /index.php] [--only-endings /files/=.jpg,.pdf] [--cache /assets/=604800]\n"
                 "                      access-check NAME PATH ADDRESS: what the site's access rules decide for that client\n"
                 "                      path-check NAME PATH: what the site does with PATH and why (refuse, rewrite rule, location, file, script)\n"
                 "                      protection [--nft | --jail | --unit | --filter NAME] [--out FILE]: the firewall\n"
                 "                           ruleset and the fail2ban jails rendered for this host, with what is in place;\n"
                 "                           --nft and the others print one file alone, --out FILE writes it whole, 0644,\n"
                 "                           and leaves it as it was when the render fails (never a shell's `>`); it is made from\n"
                 "                           the configuration file, -c FILE where that is not /etc/agensio/agensio.toml\n"
                 "                      Uploads: upload NAME [FILE] (stdin by default) | uploads | uploads-delete NAME\n"
                 "  mcp                 Model Context Protocol server on stdin/stdout for an AI agent host,\n"
                 "                      exposing the control commands as tools as the invoking user\n"
                 "                      (spawn it locally or over SSH: ssh admin@host /usr/sbin/agensio mcp)\n"
                 "  protection          render the host protection files from the configuration alone, no server\n"
                 "                      needed: --nft | --jail | --unit | --filter NAME print one file, --out FILE writes it\n"
                 "                      (whole, 0644); --defaults renders the packaged copies (ports 80 and 443) instead of\n"
                 "                      this configuration's listeners\n"
                 "  pools               write the php-fpm pool of every site with `user` into the pool directory\n"
                 "                      of its PHP version, remove the ones no site has there, test each changed\n"
                 "                      directory with its php-fpm (as root); exit 3 when files changed (reload\n"
                 "                      the versions it names), 0 when up to date; --dry-run only reports\n";
}

// The value of the flag at argv[j], into `into` (the alpha.95 and alpha.96 reports). None when the flag is
// the last word, when the next word is a flag (`--out --nft` wrote the jail into a file named --nft) or
// when it is empty (`--socket ""` fell back to the configured socket): one line on stderr, "WHO: FLAG
// needs a value", and the caller exits 2. A value that truly starts with "--" is written ./--name.
// A path (`path`: -c, --config, --out, --socket) never starts with '-' either (the alpha.97 report:
// `agensio -c -t` took -t for the configuration file); a file so named is written ./-name.
bool flag_value(int argc, char** argv, int& j, std::string& into, std::string_view who, bool path = false) {
    const std::string_view next = j + 1 < argc ? std::string_view(argv[j + 1]) : std::string_view();
    if (next.empty() || next.starts_with("--") || (path && next.starts_with('-'))) {
        std::cerr << who << ": " << argv[j] << " needs a value\n";
        return false;
    }
    into = argv[++j];
    return true;
}

// Without -c: the system's places alone, so `agensio`, `agensio -t` and `agensio reload` need no arguments on an
// installed machine. Never the current folder (docs/security-findings.md L10): root may stand in a site's, whose account
// can write a configuration there, and what a configuration says to run, root runs.
std::filesystem::path default_config() {
    static constexpr const char* kPlaces[] = {"/etc/agensio/agensio.toml", "/usr/local/etc/agensio/agensio.toml",
                                              "/opt/homebrew/etc/agensio/agensio.toml"};
    for (const char* place : kPlaces) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(place, ec)) return place;
        // A file the account may not look at (/etc/agensio is root's and the group's, 0750): named, so
        // the loader says why. The alpha.119 report: an administrator outside the group typed `agensio`
        // and the filesystem_error of the throwing overload ended the process with SIGABRT.
        if (ec == std::errc::permission_denied) return place;
    }
    return kPlaces[0];   // the loader's error names it
}

#ifdef AGENSIO_HAS_AUTH
// A password for `user` from the terminal (asked twice, not echoed) or one line of stdin; false
// when the two differ. For `agensio passwd` and `agensio ctl site-auth-user-set --prompt`, which
// hash it here, so the password itself goes nowhere.
bool read_password(const std::string& user, std::string& password) {
    password.clear();
    if (::isatty(STDIN_FILENO)) {
        termios old_mode{};
        ::tcgetattr(STDIN_FILENO, &old_mode);
        termios quiet = old_mode;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
        std::string again;
        std::cerr << "Password for " << user << ": ";
        std::getline(std::cin, password);
        std::cerr << "\nAgain: ";
        std::getline(std::cin, again);
        std::cerr << "\n";
        ::tcsetattr(STDIN_FILENO, TCSANOW, &old_mode);
        if (password != again) return false;
    } else {
        std::getline(std::cin, password);
    }
    if (!password.empty() && password.back() == '\r') password.pop_back();
    return true;
}
#endif

#ifndef _WIN32
// The code from an authenticator app, asked on the terminal itself (/dev/tty), never on standard
// input, so nothing piped into agensio can answer it (docs/design-site-operations.md 27.4). False
// without a terminal; an empty answer is a cancel.
bool ask_code(std::size_t changes, std::string& code) {
    code.clear();
    const int fd = ::open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        std::cerr << "no terminal to ask for the code on: run agensio ctl approve in a terminal on the server\n";
        return false;
    }
    const std::string prompt = "Code from your authenticator app for " +
                               (changes == 1 ? std::string("this change") : "these " + std::to_string(changes) + " changes") + " (empty to cancel): ";
    (void)!::write(fd, prompt.data(), prompt.size());
    std::string line;
    char buf[64];
    while (line.size() < 64 && line.find('\n') == std::string::npos) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n <= 0) break;
        line.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    for (const char c : line)
        if (c >= '0' && c <= '9') code.push_back(c);
        else if (c == '\n') break;
    return true;
}

// Approves `ids` (every change waiting when empty) with a code asked on the terminal; prints what ran.
// `asked_here`: this command asked for the change itself, so a secret it hands out is fetched and shown.
int approve_with_code(const std::string& socket, const std::vector<std::string>& ids, bool asked_here) {
    std::string code;
    if (!ask_code(ids.size(), code)) return 1;
    if (code.empty()) {
        std::cout << "nothing approved\n";
        return 1;
    }
    agensio::json::Value list = agensio::json::Value::array();
    for (const auto& id : ids) list.push(id);
    const agensio::json::Value body = agensio::json::Value::object().set("code", code).set("ids", list);
    agensio::ControlReply reply;
    std::string error;
    if (!agensio::control_request(socket, "POST", "/v1/approvals", body.dump(), reply, error)) {
        std::cerr << error << "\n";
        return 1;
    }
    agensio::json::Value v;
    std::string perr;
    if (!agensio::json::parse(reply.body, v, perr) || reply.status != 200) {
        std::cerr << "not approved: " << (v.is_object() && !v.get("error").empty() ? std::string(v.get("error")) : reply.body) << "\n";
        return 1;
    }
    bool all_done = true;
    std::cout << "approved by " << v.get("approved_by") << "\n";
    for (const auto& r : v["results"].items()) {
        const std::string state(r.get("state")), rid(r.get("id"));
        all_done = all_done && state == "done";
        agensio::json::Value shown = r["result"];
        // A secret (a revealed value, a generated password, a credential file) is handed out once, by
        // id, to whoever asked: fetched and shown here only when this command asked for it (typed at a
        // terminal). agensio ctl approve leaves it to the requester (the alpha.126 report: approving an
        // agent's reveal printed the value here, and the agent got "handed out once already").
        if (asked_here && shown.is_object() && std::string(shown.get("note")).find("handed out once") != std::string::npos) {
            agensio::ControlReply one;
            agensio::json::Value o;
            if (agensio::control_request(socket, "GET", "/v1/approvals/" + rid, "", one, error) && one.status == 200 && agensio::json::parse(one.body, o, perr)) shown = o["result"];
        }
        std::cout << "[" << rid << "] " << state << " (" << static_cast<int>(r["status"].num()) << "): "
                  << agensio::control::escape_for_terminal(shown.dump()) << "\n";
    }
    return all_done ? 0 : 1;
}

// agensio ctl approve [ID ...] [--list | --show ID | --reject ID]: the changes waiting for approval as
// the server describes them, then one code for exactly the list shown.
int ctl_approve(const std::string& socket, const std::vector<std::string>& ids, bool list_only, const std::string& show, const std::string& reject) {
    agensio::ControlReply reply;
    std::string error;
    if (!reject.empty()) {
        if (!agensio::control_request(socket, "POST", "/v1/approvals/" + reject + "/reject", "{}", reply, error)) {
            std::cerr << error << "\n";
            return 1;
        }
        std::cout << reply.body;
        return reply.status == 200 ? 0 : 1;
    }
    if (!agensio::control_request(socket, "GET", "/v1/approvals", "", reply, error)) {
        std::cerr << error << "\n";
        return 1;
    }
    agensio::json::Value v;
    std::string perr;
    if (reply.status != 200 || !agensio::json::parse(reply.body, v, perr)) {
        std::cerr << reply.body << "\n";
        return 1;
    }
    std::vector<std::string> chosen;
    std::string text;
    for (const auto& a : v["approvals"].items()) {
        const std::string id(a.get("id"));
        if (!show.empty()) {
            if (id != show) continue;
            std::cout << agensio::control::escape_for_terminal(std::string(a.get("text")));
            return 0;
        }
        if (a.get("state") != "waiting") continue;
        if (!ids.empty() && std::find(ids.begin(), ids.end(), id) == ids.end()) continue;
        chosen.push_back(id);
        text += agensio::control::escape_for_terminal(std::string(a.get("text"))) + "\n";
    }
    if (!show.empty()) {
        std::cerr << "no change " << show << " (agensio ctl approve --list shows what waits)\n";
        return 1;
    }
    for (const auto& id : ids)
        if (std::find(chosen.begin(), chosen.end(), id) == chosen.end()) {
            std::cerr << "no change " << id << " waits for approval\n";
            return 1;
        }
    if (chosen.empty()) {
        std::cout << "nothing waits for approval\n";
        return 0;
    }
    std::cout << chosen.size() << (chosen.size() == 1 ? " change waits" : " changes wait") << " for approval:\n\n" << text;
    if (list_only) return 0;
    return approve_with_code(socket, chosen, false);
}
#endif

// agensio approver-add NAME [--replace] | approver-remove NAME | approvers, each with [-c FILE]: the
// approver files beside the main configuration (services/approvers.hpp), written here and nowhere
// else: the control plane has no way to enroll an approver.
int approver_command(int argc, char** argv, int i) {
    const std::string cmd = argv[i];
    std::string name, config = "/etc/agensio/agensio.toml";
    bool replace = false;
    for (int j = i + 1; j < argc; ++j) {
        const std::string b = argv[j];
        if (b == "-c" || b == "--config") {
            if (!flag_value(argc, argv, j, config, cmd, true)) return 2;
        } else if (b == "--replace") replace = true;
        else if (name.empty() && !b.empty() && b[0] != '-' && cmd != "approvers") name = b;
        else {
            std::cerr << cmd << ": unexpected argument " << b << "\n";
            return 2;
        }
    }
    const std::filesystem::path dir = std::filesystem::path(config).parent_path() / "approvers";
#ifndef _WIN32
    const uid_t me = ::geteuid();
#else
    const uid_t me = 0;
#endif
    if (cmd == "approvers") {
        std::string problem;
        const auto all = agensio::approvers::list(dir, me, problem);
        if (!problem.empty()) std::cout << dir.string() << ": " << problem << "\n";
        for (const auto& a : all) {
            std::cout << a.name << "  created " << (a.created.empty() ? "?" : a.created);
            if (a.last_step >= 0) {
                const std::time_t t = static_cast<std::time_t>(a.last_step * agensio::totp::kPeriod);
                char buf[32];
                std::tm tm{};
                ::gmtime_r(&t, &tm);
                std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
                std::cout << "  last code " << buf;
            }
            if (!a.problem.empty()) std::cout << "  NOT USED: " << a.problem;
            std::cout << "\n";
        }
        if (all.empty() && problem.empty()) std::cout << "no approver in " << dir.string() << " (agensio approver-add NAME)\n";
        return 0;
    }
    if (name.empty()) {
        std::cerr << "usage: agensio " << cmd << " NAME [-c config.toml]\n";
        return 2;
    }
    std::string why;
    if (cmd == "approver-remove") {
        if (!agensio::approvers::remove(dir, name, why)) {
            std::cerr << cmd << ": " << why << "\n";
            return 1;
        }
        std::cout << "approver " << name << " removed: codes from that app no longer approve anything\n";
        return 0;
    }
    if (!agensio::totp::available()) {
        std::cerr << cmd << ": this agensio was built without OpenSSL, which approval codes need\n";
        return 2;
    }
    const std::string secret = agensio::totp::new_secret();
    if (!agensio::approvers::add(dir, name, secret, replace, why)) {
        std::cerr << cmd << ": " << why << (why.find("exists") != std::string::npos ? " (--replace gives the approver a new secret)" : "") << "\n";
        return 1;
    }
    char host[256] = "server";
#ifndef _WIN32
    ::gethostname(host, sizeof host - 1);
#endif
    const std::string b32 = agensio::totp::base32_encode(secret);
    std::string grouped;
    for (std::size_t k = 0; k < b32.size(); ++k) grouped += (k && k % 4 == 0 ? " " : "") + std::string(1, b32[k]);
    const std::string uri = agensio::totp::otpauth_uri(name + "@" + host, secret);
    std::cout << "approver " << name << " added: " << (dir / (name + ".totp")).string() << " (0600)\n\n"
              << "Add it to an authenticator app on your phone (any TOTP app: Aegis, 2FAS, Google Authenticator, 1Password):\n"
              << "  secret:  " << grouped << "\n"
              << "  or scan: qrencode -t ansiutf8 '" << uri << "'\n\n"
              << "This is the only time the secret is shown; it never leaves this server otherwise. A change made through the\n"
              << "control plane that waits for approval is approved with agensio ctl approve and a code from that app.\n";
#ifndef _WIN32
    if (me != 0)
        std::cout << "\nNote: not root. Only a server running without the root helper, as uid " << me
                  << ", checks this approver; with the helper the files must be root's (docs/approvals.md).\n";
#endif
    return 0;
}

// One of the host's protection files (docs/configuration.md 18): "nft", "jail", "unit" or "filter" with its name; empty,
// with the reason, for a filter there is none of.
std::string protection_file(const agensio::control::ProtectionInput& in, const std::string& part, const std::string& filter, std::string& why) {
    if (part == "nft") return agensio::control::render_nft(in);
    if (part == "jail") return agensio::control::render_jail(in);
    if (part == "unit") return agensio::control::render_firewall_unit(in);
    for (const auto& f : agensio::control::protection_filters())
        if (filter == f.name) return f.text;
    why = "no filter " + filter + " (agensio-login, agensio-auth, agensio-scan, agensio-post, agensio-denied)";
    return {};
}

// The unit of a site that the file's name names, or its only one; `rc` is 2 where the command asked for one it has not.
std::string unit_file(const agensio::Config& cfg, const std::string& name, const std::string& file, std::string& why, int& rc) {
    const agensio::SiteConfig* site = agensio::control::find_site(cfg, name);
    if (!site) {
        why = "no site " + name + " in " + cfg.config_path.string();
        return {};
    }
    const agensio::json::Value u = agensio::control::service_unit(*site, cfg);
    if (!u["ok"].boolean()) {
        why = std::string(u.get("error"));
        return {};
    }
    if (why = agensio::control::unit_refusal(cfg, *site); !why.empty()) return {};
    if (!u["units"].is_array()) return std::string(u.get("unit"));
    const std::string base = std::filesystem::path(file).filename().string();
    std::string names;
    for (const auto& one : u["units"].items()) {
        if (std::string(one.get("name")) == base) return std::string(one.get("unit"));
        names += (names.empty() ? "" : ", ") + std::string(one.get("name"));
    }
    why = "the site has " + names + ": --out names one of them by its file name";
    rc = 2;
    return {};
}

// `ctl ... --out FILE`: a file that root loads (a jail, a ruleset, a unit) comes from the configuration on disk, never from
// what answers at the socket: that is the server's account, and root would do what it wrote (docs/security-findings.md L13).
// It is written whole, 0644, and anything but a complete render leaves the file as it was.
int write_root_file(const std::filesystem::path& config, const std::string& socket, const std::string& site, const std::string& part, const std::string& filter,
                    const std::string& out) {
    const std::filesystem::path from = config.empty() ? default_config() : config;
    std::string text, why;
    int rc = 1;
    try {
        const agensio::Config cfg = agensio::load_config(from, nullptr, true);
        if (config.empty() && !socket.empty() && socket != cfg.control.socket)
            why = "it is written from the configuration file, and the server at " + socket + " is not that of " + from.string() + ": name its file with -c";
        else {
            for (const auto& h : cfg.held_back) std::cerr << "note: " << h.file << " is set aside, so nothing of it is in " << out << ": " << h.error << "\n";
            if (!site.empty()) text = unit_file(cfg, site, out, why, rc);
            else if (text = protection_file(agensio::control::protection_input(cfg), part, filter, why); text.empty()) rc = 2;
        }
    } catch (const std::exception& e) {
        why = "it is written from the configuration file (-c FILE for another one): " + std::string(e.what());
    }
    if (why.empty()) why = agensio::write_file_atomic(out, text);
    if (!why.empty()) {
        std::cerr << "ctl: " << out << " is unchanged: " << why << "\n";
        return rc;
    }
    std::cout << "wrote " << out << "\n";
    return 0;
}

}  // namespace

// NOLINTNEXTLINE(bugprone-exception-escape): everything that can throw is inside the try blocks below.
int main(int argc, char** argv) {
    if (argc > 1 && std::string_view(argv[1]) == "cgi-starter") return agensio::cgi::starter_main(argc - 2, argv + 2);  // the server's own (services/cgi_starter.hpp)
    std::filesystem::path config_path;
    bool test_only = false;
    bool explain = false;
    bool strict = false;  // -t --strict: a site file set aside fails the check too
    bool pools = false;
    bool reload = false;
    bool dry_run = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-c" || a == "--config") {
            std::string v;
            if (!flag_value(argc, argv, i, v, "agensio", true)) return 2;
            config_path = v;
        } else if (a == "-t" || a == "--test") test_only = true;
        else if (a == "--explain") explain = true;
        else if (a == "--strict") strict = true;
        else if (a == "pools" && i == 1) pools = true;
        else if (a == "reload" && i == 1) reload = true;
        else if ((a == "approver-add" || a == "approver-remove" || a == "approvers") && i == 1) {  // root's, on the server
            return approver_command(argc, argv, i);
        }
        else if (a == "keys" && i == 1) {  // the configuration reference, no server needed
            const bool markdown = i + 1 < argc && std::string(argv[i + 1]) == "--markdown";
            if (markdown) std::cout << agensio::control::reference_markdown();
            else std::cout << agensio::control::config_reference(nullptr).dump() << "\n";
            return 0;
        }
        else if (a == "passwd" && i == 1) {  // one line of a [[site.auth]] user file, no server needed
#ifdef AGENSIO_HAS_AUTH
            std::string user, method;
            unsigned long cost = 0;
            for (int j = i + 1; j < argc; ++j) {
                std::string b = argv[j];
                if (b == "--method") {
                    if (!flag_value(argc, argv, j, method, "passwd")) return 2;
                } else if (b == "--cost") {
                    std::string v;
                    if (!flag_value(argc, argv, j, v, "passwd")) return 2;
                    try {
                        cost = std::stoul(v);
                    } catch (const std::exception&) {
                        std::cerr << "passwd: --cost takes a number\n";
                        return 2;
                    }
                } else if (user.empty() && !b.empty() && b[0] != '-') user = b;
                else {
                    std::cerr << "passwd: unexpected argument " << b << "\n";
                    return 2;
                }
            }
            bool name_ok = !user.empty() && user.size() <= 255;
            for (const unsigned char c : user) name_ok = name_ok && c > 0x20 && c != 0x7f && c != ':';
            if (!name_ok) {
                std::cerr << "usage: agensio passwd [--method yescrypt|bcrypt|sha512] [--cost N] USER\n"
                             "       (a user name of 1 to 255 characters, no ':' or space; the password from the terminal or stdin)\n";
                return 2;
            }
            std::string password;
            if (!read_password(user, password)) {
                std::cerr << "passwd: the two passwords differ\n";
                return 1;
            }
            std::string error;
            const std::string hash = agensio::auth::make_hash(password, method, cost, error);
            if (hash.empty()) {
                std::cerr << "passwd: " << error << "\n";
                return 2;
            }
            std::cout << user << ":" << hash << "\n";
            return 0;
#else
            std::cerr << "passwd: this agensio was built without authentication (libxcrypt and OpenSSL)\n";
            return 2;
#endif
        }
        else if (a == "protection" && i == 1) {  // the host protection files, rendered from the configuration alone
            std::string part, filter, out;
            bool defaults = false;
            for (int j = i + 1; j < argc; ++j) {
                std::string b = argv[j];
                if (b == "-c" || b == "--config") {
                    std::string v;
                    if (!flag_value(argc, argv, j, v, "protection", true)) return 2;
                    config_path = v;
                } else if (b == "--nft" || b == "--jail" || b == "--unit") part = b.substr(2);
                else if (b == "--filter") {
                    part = "filter";
                    if (!flag_value(argc, argv, j, filter, "protection")) return 2;
                } else if (b == "--defaults") defaults = true;
                else if (b == "--out") {  // written by this process, whole, 0644 (the alpha.94 report)
                    if (!flag_value(argc, argv, j, out, "protection", true)) return 2;
                } else { std::cerr << "protection: unexpected argument " << b << "\n"; return 2; }
            }
            if (!out.empty() && part.empty()) {
                std::cerr << "protection: --out FILE goes with --nft, --jail, --unit or --filter NAME\n";
                return 2;
            }
            agensio::control::ProtectionInput in;
            if (defaults) in = agensio::control::default_protection_input();
            else {
                try {
                    in = agensio::control::protection_input(agensio::load_config(config_path.empty() ? default_config() : config_path));
                } catch (const std::exception& e) {
                    std::cerr << "protection: " << e.what() << "\n";
                    return 1;
                }
            }
            if (!part.empty()) {
                std::string why;
                const std::string text = protection_file(in, part, filter, why);
                if (text.empty()) {
                    std::cerr << "protection: " << why << "\n";
                    return 2;
                }
                if (out.empty()) {
                    std::cout << text;
                    return 0;
                }
                if (why = agensio::write_file_atomic(out, text); !why.empty()) {
                    std::cerr << "protection: " << why << "; the file is unchanged\n";
                    return 1;
                }
                std::cout << "wrote " << out << "\n";
                return 0;
            }
            // The kept ruleset, whose presence decides where a trial's timer goes back to (the alpha.111 report).
            agensio::control::ProtectionFiles files;
            if (std::ifstream kept(in.firewall_file, std::ios::binary); kept) files.firewall_file = std::string((std::istreambuf_iterator<char>(kept)), std::istreambuf_iterator<char>());
            std::cout << agensio::control::protection_report(in, agensio::control::read_probe(agensio::json::Value(nullptr), in), files).dump() << "\n";
            return 0;
        }
        else if (a == "mcp" && i == 1) {
            std::string socket_path;
            for (int j = i + 1; j < argc; ++j) {
                std::string b = argv[j];
                if (b == "--socket") {
                    if (!flag_value(argc, argv, j, socket_path, "mcp", true)) return 2;
                } else if (b == "-c" || b == "--config") {
                    std::string v;
                    if (!flag_value(argc, argv, j, v, "mcp", true)) return 2;
                    config_path = v;
                } else { std::cerr << "mcp: unexpected argument " << b << "\n"; return 2; }
            }
            if (socket_path.empty()) {
                try {
                    agensio::Config cfg = agensio::load_config(config_path.empty() ? default_config() : config_path);
                    socket_path = cfg.control.enabled ? cfg.control.socket : agensio::default_control_socket();
                } catch (const std::exception&) {
                    socket_path = agensio::default_control_socket();
                }
            }
            return agensio::run_mcp(socket_path, std::cin, std::cout);
        }
        else if (a == "ctl" && i == 1) {
            auto ctl_usage = [] {
                std::cout << "usage: agensio ctl <command> [options] [--socket PATH] [-c config.toml]\n"
                             "read:   status | sites | site NAME | validate | health | presets | uploads | settings [NAME] | reference [KEY] | trash |\n"
                             "        site-files NAME [PATH] | site-file-read NAME PATH [--offset N] [--tail N] [--base64] |\n"
                             "        site-file-history NAME PATH (a site's files as its own account, admin; a credential or database\n"
                             "                    file's read waits for approval, docs/approvals.md) |\n"
                             "        php (the PHP versions installed, their extensions, service and support status, and those the system's\n"
                             "                    repositories can install; installing is root's) |\n"
                             "        protection [--nft | --jail | --unit | --filter NAME] [--out FILE] (the firewall ruleset and the fail2ban jails rendered\n"
                             "                    for this host's listeners, logs and login paths, the root commands that try, keep and remove\n"
                             "                    them, and what the kernel and fail2ban do now; one file alone with --nft, --jail, --unit or\n"
                             "                    --filter agensio-login|agensio-auth|agensio-scan|agensio-post|agensio-denied; --out FILE writes it in place,\n"
                             "                    whole and 0644 whatever root's umask, and leaves it as it was when the render fails: never a shell's `>`;\n"
                             "                    it is made from the configuration file, -c FILE where that is not /etc/agensio/agensio.toml) |\n"
                             "        site-unit NAME [--raw | --out FILE] (the unit that runs the site's application, rendered for root: Puma for rails\n"
                             "                    and redmine, Gunicorn for django and wagtail, node for node, the binary for laravel-rust and\n"
                             "                    laravel-go; --raw prints the unit alone, --out FILE writes it in place, whole and 0644) |\n"
                             "        site-service NAME (whether the site's application service, agensio-app-USER.service, runs, from\n"
                             "                    systemctl show) |\n"
                             "        site-service NAME install|start|stop|restart (through the root helper: install puts the site's units in\n"
                             "                    place and starts them (admin; waits for a person's code), the others act on them (operator);\n"
                             "                    a Laravel Rust or Go site's binary starts only once a person approved its checksum) |\n"
                             "        site-service-logs NAME [--lines N] [--since 30m|3h|2d] [--raw] (admin, audited: its journal;\n"
                             "                    --raw prints the lines alone) |\n"
                             "        site-task-output NAME [--offset N] [--length N] [--raw] (admin: the last task's whole output\n"
                             "                    in slices of up to 64 KB; a task's answer carries only a part) |\n"
                             "        site-tasks NAME | site-env NAME [--reveal KEY]... (admin: the site's environment as names, lengths\n"
                             "                    and fingerprints; a value only for each --reveal KEY, audited as a secret read) |\n"
                             "        logs [--site NAME] [--since 3h] [--level error|warn|info] [--status 5xx|4xx|all|404] [--limit N]\n"
                             "change (each needs --yes, takes --reason TEXT):\n"
                             "        reload | logs-reopen | site-disable NAME | site-enable NAME |\n"
                             "        cert-renew NAME (tls = \"auto\": order again now; own certificate files: load them now,\n"
                             "                    whatever their dates, and say what happened)\n"
                             "        site-delete NAME [--files]: the configuration alone (a .bak stays), or with --files everything of the\n"
                             "                    site (directory, account state, logs, environment file) into root's trash, <sites_root>/.trash,\n"
                             "                    for [control] trash_keep days; the account is kept\n"
                             "        site-restore ENTRY | trash-delete ENTRY | trash-expire (the trash's entries: `trash` lists them)\n"
                             "        site-create --domain D [--alias A]... [--https auto|none] [--cert F --key F] [--user U|--no-user]\n"
                             "                    (--user: the site's own account, never root, another system account or server.user)\n"
                             "                    [--group G] [--app NAME | --from-preset NAME] [--root DIR] [--served-dir DIR] [--env-file F] [--upstream URL] [--project NAME] [--entry FILE] [--php-socket S]\n"
                             "                    [--php-children N] [--php-version V] [--no-redirect] [--canonical NAME] [--listen-plain A] [--listen-tls A]\n"
                             "                    [--no-served-dir] [--no-env-file] [--no-project] [--no-entry] (site-update: each emptied, as a change\n"
                             "                    of app away from the preset it belongs to needs)\n"
                             "                    [--queue-worker | --no-queue-worker] (app laravel-rust or laravel-go: the queue worker's unit, the\n"
                             "                    binary's queue:work, rendered beside the server's by site-unit) [--scheduler | --no-scheduler]\n"
                             "                    (the same presets: the scheduler's timer, the schedule_run task every minute; both only\n"
                             "                    for a site with an account of its own, --user)\n"
                             "                    [--listen-default] (the server's addresses, [server] listen_tls / listen_plain, which a site takes unless\n"
                             "                    given its own; --listen-default hands one with its own back to them)\n"
                             "                    [--hsts LIFETIME [--hsts-subdomains] | --no-hsts] (HSTS for the lifetime browsers commit to: 1w, 1y,\n"
                             "                    seconds, at most 2y; 0 has browsers forget it; --hsts-subdomains adds includeSubDomains, best\n"
                             "                    started at 5m and raised as health's hsts_ramp names each stage; --hsts application:\n"
                             "                    agensio sends none, the application's own goes out unchanged; --no-hsts (--hsts none): none on\n"
                             "                    any answer, an application's own removed; either silences health's hsts_suggested; on a site whose\n"
                             "                    answers carry HSTS --no-hsts sends max-age=0 first, until the last lifetime sent has ended, and is\n"
                             "                    refused again before that date)\n"
                             "                    [--canonical NAME | --no-canonical] (the domain or an alias the site's other names redirect to)\n"
                             "                    [--encoded-slashes deny|allow] (allow: a %2F in the path is decoded and looked up, Apache's NoDecode,\n"
                             "                    for an application that encodes a slash inside a path segment; deny, the default, answers 404)\n"
                             "        --cut-requests (site-create, site-update, reload): a site moving to another PHP version goes ahead\n"
                             "                    though a version's php-fpm.conf lacks process_control_timeout, so its reload cuts the PHP\n"
                             "                    requests in flight on that version's sites; without it such a switch is refused with the line\n"
                             "        --ignore-requirements (site-create, site-update, site-install, reload): go ahead though the PHP\n"
                             "                    version lacks what the application requires (its range, a required extension), once\n"
                             "                    the user agreed; without it a site's switch or install is refused, naming what is missing\n"
                             "        site-update NAME (same options as site-create); --dry-run on either checks and shows the\n"
                             "                    file without writing, listing every problem at once; it writes the file in this\n"
                             "                    version's form, with or without options, also when the server set the file aside\n"
                             "                    (a hand-written file set aside is refused with its error: fix it by hand)\n"
                             "        --login-path PATH (site-create and site-update, repeatable): where the application posts\n"
                             "                    credentials, on top of the preset's known paths; the fail2ban jail counts attempts there;\n"
                             "                    given together they replace the site's list; --no-login-paths clears\n"
                             "        --stream-path PATH (site-create and site-update, repeatable; a site that proxies): a path whose\n"
                             "                    answers go to the client as they arrive (event streams, long polling), the rest of\n"
                             "                    the site staying buffered; /events covers /events and /events/..., never /events.json,\n"
                             "                    /events/ only what lies below it; given together they replace the list; --no-stream-paths\n"
                             "                    clears. --set proxy_buffering=off streams the whole site; --set proxy_read_timeout=300,\n"
                             "                    proxy_tunnel_timeout=N and proxy_max_connections=N are the site's other proxy settings\n"
                             "        --public-archive PATH (site-create and site-update, repeatable): an archive or a database\n"
                             "                    dump the site serves on purpose, as served from its root (a directory ending in /\n"
                             "                    for all below it); health's archives_in_root accepts it; given together they\n"
                             "                    replace the site's list; --no-public-archives clears\n"
                             "        --access-log-exclude PATH (site-create and site-update, repeatable): requests under the\n"
                             "                    path write no access-log line and no client address in the error log, on every\n"
                             "                    method (never a login path, nor one a password or an address rule covers); given\n"
                             "                    together they replace the site's list; --no-access-log-exclude clears; adding or\n"
                             "                    widening one waits for approval\n"
                             "        --access-log-keep-days N (site-create and site-update): the site's rotated access-log\n"
                             "                    lines older than N days (1 to 14) are deleted, hourly; none for logrotate's own\n"
                             "                    (14 days as shipped); setting or lowering it waits for approval\n"
                             "        --mime-type ENDING=TYPE or PATH=TYPE (site-create and site-update, repeatable): the\n"
                             "                    Content-Type of the files the site serves with that ending (sh, js.gzip) or at that\n"
                             "                    path (/.well-known/apple-app-site-association), over [mime_types] and the built-in\n"
                             "                    table; '; encoding=gzip' (or br) after the type for a file stored compressed:\n"
                             "                    --mime-type 'js.gzip=text/javascript; charset=utf-8; encoding=gzip'; given together\n"
                             "                    they replace the site's table; --no-mime-types clears\n"
                             "        --trusted-proxy ENTRY (site-create and site-update, repeatable): an address, a range or an\n"
                             "                    @set of [server] trusted_proxies that speaks for this site (a CDN in front of it);\n"
                             "                    given together they replace the site's list; --no-trusted-proxies believes none\n"
                             "                    (visitors connect directly), --trusted-proxies-default goes back to the server's list\n"
                             "        --from-preset wordpress|laravel|drupal|grav (site-create and site-update, in place of --app): the\n"
                             "                    preset's rules written into the site as its own, on app = \"php\", so that one of them can\n"
                             "                    be changed (a file the preset refuses published); the site keeps the rules it has. site-update\n"
                             "                    without --yes checks it: whether the site keeps working and what to look at later,\n"
                             "                    nothing changed. What the\n"
                             "                    preset refuses later does not reach a copy by itself: health's preset_copy_behind names it,\n"
                             "                    and the same flag again adds it. site-create, or a change to another application's rules,\n"
                             "                    waits for approval where the site's directory holds files\n"
                             "        --entry-point /x.php, --script-dir DIR, --only-endings DIR=.jpg[,.pdf...], --cache PATH=SECONDS[,immutable],\n"
                             "                    --front-controller /x.php (site-create and site-update, all but the last repeatable): an\n"
                             "                    application's own rules. --entry-point and --script-dir name the only .php that run: that\n"
                             "                    script, or the scripts directly in that directory (/ or /core/), none below it.\n"
                             "                    --only-endings: below DIR those files are served and nothing else. Each replaces its own\n"
                             "                    part and keeps the site's other rules (what is never\n"
                             "                    served: --refuse); --no-rules clears them all, with other flags all but theirs.\n"
                             "                    --cache: a lifetime for the files below PATH, and a missing one is 404 (where the\n"
                             "                    application makes files on request, give the lifetime with --response-header);\n"
                             "                    ',immutable' after the seconds (/build/=31536000,immutable)\n"
                             "                    only for a directory whose file names change with their content (RFC 8246)\n"
                             "        --restrict PATH=ADDR[,ADDR...], --restrict-exact PATH=ADDR[,...] (site-update, repeatable): only\n"
                             "                    those clients reach PATH and everything below it (or PATH alone); ADDR is an address,\n"
                             "                    a range (203.0.113.0/24, 2001:db8:5::/64), a set root named in [addresses] (@office),\n"
                             "                    or any (reopens a path below a restricted one); \"/\" restricts the whole site; others\n"
                             "                    get 403. Given together they replace the site's restricted list and keep its other\n"
                             "                    rules; --no-restrict clears the list. Try first: access-check NAME PATH ADDRESS\n"
                             "        --restrict-admin ADDR[,ADDR...] (site-update, app = wordpress or drupal): only those clients\n"
                             "                    reach the preset's administration (WordPress /wp-admin, with admin-ajax.php and the login\n"
                             "                    page's files kept open; Drupal /admin, update.php, core/install.php, authorize.php,\n"
                             "                    rebuild.php); --admin-login adds the login page, --admin-language L (Drupal, repeatable)\n"
                             "                    the admin and login under /L/; --no-restrict-admin removes it. The admin is open to\n"
                             "                    everyone until this is set. `presets` lists each preset's admin paths\n"
                             "        --auth PATH, --auth-exact PATH, --auth-open PATH (site-update, repeatable): a password on PATH\n"
                             "                    and everything below it (or PATH alone), with the site's own users (site-auth-user-set\n"
                             "                    first: refused until the site has one); --auth-open frees a path below a protected\n"
                             "                    one. --auth-realm TEXT (the dialog's name), --auth-skip ADDR[,ADDR...] (let in without a\n"
                             "                    password) and --auth-plain-http (ask over plain HTTP too, readable on the network) apply\n"
                             "                    to each --auth of the command. Given together they replace the site's password rules;\n"
                             "                    --no-auth removes them. Check with path-check NAME PATH\n"
                             "        --refuse PATTERN (site-create and site-update, repeatable): paths the site answers 404\n"
                             "                    whichever location would serve them, gitignore-style: /vendor/ from the root,\n"
                             "                    composer.json or *.yaml in any directory, * within one segment\n"
                             "                    (/ext/*/Resources/Private/), ** any number of directories (/a/**/*.ts); at most\n"
                             "                    128, beside the preset's own, which nothing lifts (site-show); given\n"
                             "                    together they replace the site's list and keep its other rules; --no-refuse clears it.\n"
                             "                    --refuse-remove PATTERN (site-update, repeatable) takes that one out and keeps the others.\n"
                             "                    A pattern taken out waits for approval, unless another still covers its path\n"
                             "        --redirect \"FROM TO STATUS\", --redirect-exact \"FROM TO STATUS\", --gone FROM (site-create,\n"
                             "                    site-update and path-check, repeatable): path redirects. FROM and everything below it\n"
                             "                    (or FROM alone; an exact one may name query parameters: /index.php?page=about) to TO,\n"
                             "                    a path of the site or an https:// URL; STATUS 301 or 308 for a move for good, 302 or 307\n"
                             "                    for now (307 and 308 keep a POST a POST); --gone FROM answers 410. The most specific\n"
                             "                    rule decides, never the order; the rest of the path and the query are kept.\n"
                             "                    --redirects-file F adds a JSON list ([{\"from\", \"to\", \"status\", \"match\", \"remainder\",\n"
                             "                    \"query\", \"cache\"}], a migration's list); given together they replace the site's rules;\n"
                             "                    --no-redirects clears them. With path-check they are a preview: nothing changes\n"
                             "        --rewrite \"FROM TO\", --rewrite-exact \"FROM TO\", --rewrite-regex \"PATTERN TO\" (site-create,\n"
                             "                    site-update and path-check, repeatable): rewrite rules, the path answered as another\n"
                             "                    path of the site while the visitor keeps the address (a redirect sends them to it).\n"
                             "                    FROM and everything below it (whole segments), FROM alone, or the whole path a\n"
                             "                    pattern describes from its first '/', its groups placed in TO as $1, ${12}, ${name};\n"
                             "                    TO is the last word: a path with an optional query, or unchanged (a rule that\n"
                             "                    keeps its paths from the rules after it). The first pattern that matches decides,\n"
                             "                    after an exact rule and before the longest prefix; a result is never matched again.\n"
                             "                    A pattern's syntax, what it refuses and its limits: docs/configuration.md 14d.\n"
                             "                    These are asked for every request (when = \"always\"); --rewrites-file F adds a JSON\n"
                             "                    list ([{\"from\", \"to\", \"match\", \"when\", \"remainder\", \"query\"}], every value a\n"
                             "                    text) for when = \"no_file\" (asked only where no file or script answers) and the other\n"
                             "                    keys. Given together they replace the site's rules, in the order given; --no-rewrites\n"
                             "                    clears them. A change waits for a person's approval. With path-check they are a\n"
                             "                    preview: nothing changes\n"
                             "        --response-header \"PATH set|default NAME=VALUE\", --response-header-remove \"PATH NAME\"\n"
                             "                    (site-create, site-update and path-check, repeatable): the site's response header rules on every\n"
                             "                    answer of PATH and below it; the most specific rule naming a field decides; set replaces\n"
                             "                    the application's copy, default only fills a gap, remove deletes; the flags of one path\n"
                             "                    make one rule. --response-headers-file F adds a JSON list ([{\"path\", \"set\", \"default\",\n"
                             "                    \"remove\", \"match\", \"when\", \"endings\"}]; match \"regex\": path is a pattern of the whole\n"
                             "                    path, for a build's hashed names; a cache lifetime needs \"when\": \"success\", which only\n"
                             "                    the file can say). Given together they replace the site's list;\n"
                             "                    --no-response-headers clears it. --no-response-headers-baseline turns the preset's own\n"
                             "                    fields off (Referrer-Policy, nosniff on its files, no X-Powered-By), --response-headers-baseline\n"
                             "                    back on. Check with path-check NAME PATH (response_headers, response_headers_offer);\n"
                             "                    with path-check the rules given are a preview: nothing changes\n"
                             "        --decline-response-header NAME (site-create and site-update, repeatable): an offered field the\n"
                             "                    site must not send (X-Frame-Options when other sites embed its pages, Content-Security-Policy,\n"
                             "                    Permissions-Policy, X-Content-Type-Options): health's response_headers_suggested and\n"
                             "                    path-check's offer stop naming it; given together they replace the list;\n"
                             "                    --no-declined-response-headers clears it\n"
                             "        --compression on|off|main (site-create and site-update): the site's own switch of response\n"
                             "                    compression over the main file's [response_compression] (main: the main file decides);\n"
                             "                    --compression-codings br,zstd,gzip|main the codings in their order (br first behind\n"
                             "                    Cloudflare, CloudFront or Fastly); --compression-exclude PATH (repeatable, given together\n"
                             "                    they replace the list; --no-compression-exclude clears it) a path prefix never compressed,\n"
                             "                    its files included (/checkout: that path and below; /checkout/: only below);\n"
                             "                    --compression-signed-in on|off|main the site's password and address-rule answers too;\n"
                             "                    --compression-events on|off|main its text/event-stream answers too, each event out as\n"
                             "                    it comes (only for streams that never put a secret beside what a visitor sent);\n"
                             "                    --compression-offload on|off|main keeps Accept-Encoding from the application, so it\n"
                             "                    answers plain and agensio compresses (a PHP site with zlib.output_compression, Next.js);\n"
                             "                    each flag changes its own field, the others stay; --compression-reset drops them all, so\n"
                             "                    the site follows the main file whole. site NAME shows the values in force (own: the\n"
                             "                    site's)\n"
                             "        path-check NAME PATH: what the site does with a GET for PATH and why, as the server decides\n"
                             "                    it: refused (by which refuse pattern or refusal by name), redirected (by which rule, to\n"
                             "                    which Location), answered as another path (by which [[site.rewrite]] rule, the path and\n"
                             "                    query it became), the file served, the script run, the application it goes to; every\n"
                             "                    step on the way (try_files, index, internal redirects) (viewer)\n"
                             "        access-check NAME PATH ADDRESS: which access rule decides PATH for a client at ADDRESS,\n"
                             "                    allowed or refused (viewer); the path as the client sends it, the address as the\n"
                             "                    server sees it (the 403 page shows it)\n"
                             "        --set KEY=VALUE (site-create and site-update, repeatable): a per-site limit, e.g.\n"
                             "                    --set max_body_size=200MB --set memory_limit=512M; `settings NAME` lists the keys,\n"
                             "                    their units, the current value and the ceiling [control] site_limits allows\n"
                             "        site-install NAME [--url https://host/app.tar.gz | --file UPLOAD | --version V] [--sha256 HEX]\n"
                             "                    [--path SUB] [--create-path] [--strip 0|1] [--dry-run]: puts an application's files\n"
                             "                    into the site's (empty) directory as the site's account; no source = the preset's\n"
                             "                    official archive. A plugin or theme: --path wp-content/plugins/NAME --create-path\n"
                             "                    makes the missing directories (as the site's account, below the site's directory).\n"
                             "                    On a PHP site a release the site's PHP cannot run (outside the range its composer.json\n"
                             "                    or version.php declares, a required extension missing) is refused and taken out again;\n"
                             "                    --ignore-requirements installs it anyway\n"
                             "        site-file-write NAME PATH [FILE] [--overwrite] [--executable] | site-file-edit NAME PATH --old TEXT --new TEXT |\n"
                             "        site-dir-create NAME PATH [--parents] | site-path-move NAME FROM TO [--overwrite] |\n"
                             "        site-path-delete NAME PATH [--recursive] | site-file-restore NAME PATH VERSION [--overwrite]:\n"
                             "                    the site's files as its own account, below its directory, never through a symlink (FILE or\n"
                             "                    standard input, at most 180 KB; --dry-run shows the change); each waits for a person's\n"
                             "                    approval with a code (agensio ctl approve, which shows the diff and what the site does with\n"
                             "                    the path); what a change replaces or removes is kept in <sites_root>/.history ([control]\n"
                             "                    file_history), and site-file-history and site-file-restore undo it\n"
                             "        site-copy NAME --from SUB --to SUB [--overwrite] [--dry-run]: copies one of the site's files\n"
                             "                    to another path of the same site, as the site's account (drop-ins such as\n"
                             "                    wp-content/db.php from a plugin's db.copy); the destination's directory must exist.\n"
                             "                    A site whose preset has tasks (Rails to Laravel Go) takes no install, copy or file\n"
                             "                    change without an account of its own: site-update NAME --user USER first\n"
                             "        site-task NAME TASK [--param KEY=VALUE]... [--dry-run]: runs one named task of the site's\n"
                             "                    preset as the site's account in its directory (app = rails: gem_install_rails,\n"
                             "                    rails_new --param name=NAME, bundle_install, db_prepare, db_migrate, assets_precompile;\n"
                             "                    app = django | wagtail: venv_create, pip_install --param \"packages=wagtail gunicorn\"\n"
                             "                    (any packages; it prints a warning, and your --yes is the confirmation), startproject,\n"
                             "                    pip_install_requirements, django_settings, migrate, collectstatic,\n"
                             "                    createsuperuser --param username=U --param email=E, check_deploy;\n"
                             "                    app = node: npm_ci, npm_run --param script=NAME);\n"
                             "                    `site-tasks NAME` lists them with their parameters. Never a command line.\n"
                             "        site-env-set NAME [--set KEY=VALUE]... [--unset KEY]... [--generate KEY]... [--dry-run]: the variables the\n"
                             "                    site's tasks and its application service get (app = rails, redmine, django, wagtail, node\n"
                             "                    or proxy), in a file\n"
                             "                    root's and 0600; --generate SECRET_KEY_BASE fills a missing name with a random secret\n"
                             "        site-auth-user-set NAME USER [--generate | --prompt] [--expires YYYY-MM-DD | --no-expiry]\n"
                             "                    [--note TEXT | --no-note] [--lock | --unlock]: a user of the managed site's password\n"
                             "                    file (<config dir>/auth/NAME.users, root's, 0640): --generate makes a password and\n"
                             "                    answers it once; --prompt asks for one here (twice, not echoed; or one line of stdin)\n"
                             "                    and sends only its hash; --lock refuses every login and keeps the password\n"
                             "        site-auth-user-delete NAME USER | site-auth-users NAME (names, methods, expiry, notes;\n"
                             "                    never a hash; admin)\n"
                             "        uploads-delete NAME\n"
                             "approve: approve [ID ...] [--list | --show ID | --reject ID]   the changes that wait for a person's approval\n"
                             "                    (an install a caller names, ...; docs/approvals.md): each as the server describes it, then\n"
                             "                    the code from your authenticator app, asked on this terminal; one code approves the list\n"
                             "                    shown; no --yes, the code is the confirmation (admin; root sets an app up with\n"
                             "                    agensio approver-add NAME). A change that waits, typed here at a terminal, asks at once\n"
                             "                    and shows a secret it asked for; approve shows none (a revealed value, a generated\n"
                             "                    password, a credential file go once to whoever asked, by id)\n"
                             "upload: upload NAME [FILE]   stores FILE (or stdin) on the server for site-install --file NAME;\n"
                             "                    needs the operator role, no --yes\n"
                             "Answers are the control API's JSON; exit 1 on any refusal. Without --yes a change is\n"
                             "refused (428) and nothing happens.\n";
            };
            if (i + 1 >= argc) {
                ctl_usage();
                return 2;
            }
            for (int j = i + 1; j < argc; ++j)
                if (std::string(argv[j]) == "--help" || std::string(argv[j]) == "-h") {
                    ctl_usage();
                    return 0;
                }
            std::string command, socket_path, site_name, query, upload_file, reveal, raw_part, raw_filter;
            std::string out_file;  // --out: protection --nft/--jail/--unit/--filter, site-unit (the alpha.94 report)
            std::string check_path, check_address;  // access-check NAME PATH ADDRESS, path-check NAME PATH
            agensio::json::Value restrict_rules = agensio::json::Value::array();  // --restrict / --restrict-exact
            bool restrict_given = false;  // --restrict, --restrict-exact or --no-restrict: rules.restricted is replaced
            agensio::json::Value admin_rule = agensio::json::Value::object();  // --restrict-admin, --admin-login, --admin-language
            bool admin_given = false;  // rules.admin is replaced (--no-restrict-admin: removed)
            agensio::json::Value refuse_list = agensio::json::Value::array();  // --refuse
            bool refuse_given = false;  // --refuse or --no-refuse: rules.refuse is replaced
            std::vector<std::string> refuse_removed;  // --refuse-remove: taken out of the site's own list
            agensio::json::Value auth_rules = agensio::json::Value::array();  // --auth, --auth-exact, --auth-open
            agensio::json::Value auth_skip = agensio::json::Value::array();   // --auth-skip: every password rule of this command
            std::string auth_realm;                                           // --auth-realm: likewise
            bool auth_plain = false, auth_given = false;                      // --auth-plain-http; any auth flag or --no-auth: rules.auth replaced
            bool app_rules_given = false;  // --entry-point, --cache, --front-controller: each replaces its own part
            bool no_rules = false;         // --no-rules: every rule of the site removed
            // --response-header, --response-header-remove, --response-headers-file, --no-response-headers:
            // the site's response_headers list replaced, the flags naming one path made one rule.
            std::vector<std::pair<std::string, agensio::json::Value>> header_rules;
            agensio::json::Value header_file_rules = agensio::json::Value::array();
            bool headers_given = false;
            // --compression, --compression-signed-in, --compression-events, --compression-offload,
            // --compression-codings, --compression-exclude: the
            // fields of the site's own response_compression they name, merged by the server into what the
            // site set; --compression-reset drops them all.
            agensio::json::Value compression = agensio::json::Value::object();
            agensio::json::Value compression_exclude = agensio::json::Value::array();
            bool compression_given = false, compression_exclude_given = false, compression_reset = false;
            bool raw = false;
            agensio::json::Value body = agensio::json::Value::object();
            agensio::json::Value aliases = agensio::json::Value::array();
            bool yes = false;
            bool prompt = false;  // site-auth-user-set --prompt: the password asked and hashed here
            bool missing_value = false;  // a flag without its value, said by flag_value
            std::vector<std::string> approve_ids;  // ctl approve ID ...
            std::vector<std::string> file_args;    // the site's files (F12): PATH, then TO, VERSION or FILE
            bool approve_list = false;
            std::string approve_show, approve_reject;
            for (int j = i + 1; j < argc && !missing_value; ++j) {
                std::string b = argv[j];
                // A flag without its value is a usage error (the alpha.95 report: `--out "$F"` with F unset
                // printed the jail and exited 0, so the `&& fail2ban-client reload` after it ran).
                auto value = [&](std::string& into, bool path = false) {
                    if (!missing_value && !flag_value(argc, argv, j, into, "ctl", path)) missing_value = true;
                };
                auto field = [&](const char* key) { std::string v; value(v); body.set(key, v); };
                if (b == "--socket") value(socket_path, true);
                else if (b == "-c" || b == "--config") { std::string v; value(v, true); config_path = v; }
                else if (b == "--site" || b == "--since" || b == "--level" || b == "--status" || b == "--limit" || b == "--lines" || b == "--offset" ||
                         b == "--length") {
                    std::string v;
                    value(v);
                    query += (query.empty() ? "?" : "&") + b.substr(2) + "=" + v;
                } else if (b == "--yes") yes = true;
                else if (b == "--reason") field("reason");
                else if (b == "--domain") field("domain");
                else if (b == "--alias") { std::string v; value(v); aliases.push(v); }
                else if (b == "--https") field("https");
                else if (b == "--cert" || b == "--key") {
                    std::string v; value(v);
                    agensio::json::Value h = body["https"].is_object() ? body["https"] : agensio::json::Value::object();
                    h.set(b.substr(2), v);
                    body.set("https", h);
                } else if (b == "--user") field("user");
                else if (b == "--no-user") body.set("no_user", true);
                else if (b == "--dry-run") body.set("dry_run", true);
                else if (b == "--scheduled") body.set("scheduled", true);  // site-task schedule_run from the site's scheduler timer
                else if (b == "--cut-requests") body.set("cut_requests", true);
                else if (b == "--ignore-requirements") body.set("ignore_requirements", true);
                else if (b == "--group") field("group");
                else if (b == "--app") field("app");
                else if (b == "--from-preset") field("from_preset");
                else if (b == "--root") field("root");
                else if (b == "--upstream") field("upstream");
                else if (b == "--project") field("project");
                else if (b == "--entry") field("entry");
                else if (b == "--served-dir") field("served_dir");
                else if (b == "--env-file") field("env_file");
                // Each emptied, as a change of app needs (a value cannot be "", flag_value; the alpha.132 report, S1).
                else if (b == "--no-served-dir") body.set("served_dir", "");
                else if (b == "--no-env-file") body.set("env_file", "");
                else if (b == "--no-project") body.set("project", "");
                else if (b == "--no-entry") body.set("entry", "");
                else if (b == "--queue-worker") body.set("queue_worker", true);
                else if (b == "--no-queue-worker") body.set("queue_worker", false);
                else if (b == "--scheduler") body.set("scheduler", true);
                else if (b == "--no-scheduler") body.set("scheduler", false);
                else if (b == "--files") body.set("files", true);
                else if (b == "--entry-point") {
                    std::string v; value(v);
                    app_rules_given = true;
                    agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                    agensio::json::Value list = rules["entry_points"].is_array() ? rules["entry_points"] : agensio::json::Value::array();
                    list.push(v);
                    rules.set("entry_points", list);
                    body.set("rules", rules);
                } else if (b == "--script-dir") {
                    std::string v; value(v);
                    app_rules_given = true;
                    agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                    agensio::json::Value list = rules["script_dirs"].is_array() ? rules["script_dirs"] : agensio::json::Value::array();
                    list.push(v);
                    rules.set("script_dirs", list);
                    body.set("rules", rules);
                } else if (b == "--only-endings") {
                    std::string v; value(v);
                    app_rules_given = true;
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0 || eq + 1 == v.size()) { std::cerr << "ctl: --only-endings needs DIR=.jpg[,.pdf...]\n"; return 2; }
                    agensio::json::Value endings = agensio::json::Value::array();
                    for (std::size_t from = eq + 1; from <= v.size();) {
                        const std::size_t comma = std::min(v.find(',', from), v.size());
                        if (comma > from) endings.push(v.substr(from, comma - from));
                        from = comma + 1;
                    }
                    agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                    agensio::json::Value list = rules["only_endings"].is_array() ? rules["only_endings"] : agensio::json::Value::array();
                    list.push(agensio::json::Value::object().set("path", v.substr(0, eq)).set("endings", endings));
                    rules.set("only_endings", list);
                    body.set("rules", rules);
                } else if (b == "--cache") {
                    std::string v; value(v);
                    app_rules_given = true;
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0) { std::cerr << "ctl: --cache needs PATH=SECONDS[,immutable]\n"; return 2; }
                    std::string age = v.substr(eq + 1);
                    const bool immutable = age.ends_with(",immutable");  // RFC 8246: for names that change with their content
                    if (immutable) age.resize(age.size() - 10);
                    agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                    agensio::json::Value list = rules["cache"].is_array() ? rules["cache"] : agensio::json::Value::array();
                    agensio::json::Value entry = agensio::json::Value::object().set("path", v.substr(0, eq)).set("max_age", static_cast<double>(std::atol(age.c_str())));
                    if (immutable) entry.set("immutable", true);
                    list.push(entry);
                    rules.set("cache", list);
                    body.set("rules", rules);
                } else if (b == "--front-controller") {
                    std::string v; value(v);
                    app_rules_given = true;
                    agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                    rules.set("front_controller", v);
                    body.set("rules", rules);
                } else if (b == "--no-rules") {
                    no_rules = true;
                    body.set("rules", agensio::json::Value::object());
                }
                else if (b == "--restrict" || b == "--restrict-exact") {
                    std::string v; value(v);
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0 || eq + 1 == v.size()) { std::cerr << "ctl: " << b << " needs PATH=ADDRESS[,ADDRESS...] (addresses, ranges, @sets or any)\n"; return 2; }
                    agensio::json::Value allow = agensio::json::Value::array();
                    for (std::size_t from = eq + 1; from <= v.size();) {
                        std::size_t comma = v.find(',', from);
                        if (comma == std::string::npos) comma = v.size();
                        if (comma > from) allow.push(v.substr(from, comma - from));
                        from = comma + 1;
                    }
                    agensio::json::Value rule = agensio::json::Value::object().set("path", v.substr(0, eq)).set("allow", allow);
                    if (b == "--restrict-exact") rule.set("match", "exact");
                    restrict_rules.push(rule);
                    restrict_given = true;
                } else if (b == "--no-restrict") restrict_given = true;
                else if (b == "--restrict-admin") {
                    std::string v; value(v);
                    agensio::json::Value allow = agensio::json::Value::array();
                    for (std::size_t from = 0; from <= v.size();) {
                        std::size_t comma = v.find(',', from);
                        if (comma == std::string::npos) comma = v.size();
                        if (comma > from) allow.push(v.substr(from, comma - from));
                        from = comma + 1;
                    }
                    admin_rule.set("allow", allow);
                    admin_given = true;
                } else if (b == "--admin-login") { admin_rule.set("login", true); admin_given = true; }
                else if (b == "--admin-language") {
                    std::string v; value(v);
                    agensio::json::Value langs = admin_rule["languages"].is_array() ? admin_rule["languages"] : agensio::json::Value::array();
                    langs.push(v);
                    admin_rule.set("languages", langs);
                    admin_given = true;
                } else if (b == "--no-restrict-admin") { admin_rule = agensio::json::Value::object(); admin_given = true; }
                else if (b == "--auth" || b == "--auth-exact" || b == "--auth-open") {
                    std::string v; value(v);
                    agensio::json::Value rule = agensio::json::Value::object().set("path", v);
                    if (b == "--auth-exact") rule.set("match", "exact");
                    if (b == "--auth-open") rule.set("open", true);
                    auth_rules.push(rule);
                    auth_given = true;
                } else if (b == "--auth-realm") { value(auth_realm); auth_given = true; }
                else if (b == "--auth-skip") {
                    std::string v; value(v);
                    for (std::size_t from = 0; from <= v.size();) {
                        std::size_t comma = v.find(',', from);
                        if (comma == std::string::npos) comma = v.size();
                        if (comma > from) auth_skip.push(v.substr(from, comma - from));
                        from = comma + 1;
                    }
                    auth_given = true;
                } else if (b == "--auth-plain-http") { auth_plain = true; auth_given = true; }
                else if (b == "--no-auth") auth_given = true;
                else if (b == "--refuse") {
                    std::string v; value(v);
                    refuse_list.push(v);
                    refuse_given = true;
                } else if (b == "--no-refuse") refuse_given = true;
                else if (b == "--refuse-remove") value(refuse_removed.emplace_back());
                else if (b == "--login-path") {
                    std::string v; value(v);
                    agensio::json::Value list = body["login_paths"].is_array() ? body["login_paths"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("login_paths", list);
                } else if (b == "--no-login-paths") body.set("login_paths", agensio::json::Value::array());
                else if (b == "--stream-path") {  // a path answered as it arrives; given together they replace the list
                    std::string v; value(v);
                    agensio::json::Value list = body["stream_paths"].is_array() ? body["stream_paths"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("stream_paths", list);
                } else if (b == "--no-stream-paths") body.set("stream_paths", agensio::json::Value::array());
                else if (b == "--public-archive") {  // served on purpose; given together they replace the list
                    std::string v; value(v);
                    agensio::json::Value list = body["public_archives"].is_array() ? body["public_archives"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("public_archives", list);
                } else if (b == "--no-public-archives") body.set("public_archives", agensio::json::Value::array());
                else if (b == "--access-log-exclude") {  // kept out of the logs; given together they replace the list
                    std::string v; value(v);
                    agensio::json::Value list = body["access_log_exclude_paths"].is_array() ? body["access_log_exclude_paths"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("access_log_exclude_paths", list);
                } else if (b == "--no-access-log-exclude") body.set("access_log_exclude_paths", agensio::json::Value::array());
                else if (b == "--access-log-keep-days") {  // N, or none for logrotate's; anything else the server refuses
                    std::string v; value(v);
                    if (v == "none") body.set("access_log_keep_days", agensio::json::Value(nullptr));
                    else if (!v.empty() && v.size() <= 3 && v.find_first_not_of("0123456789") == std::string::npos) body.set("access_log_keep_days", std::atoi(v.c_str()));
                    else body.set("access_log_keep_days", v);
                }
                else if (b == "--mime-type") {  // KEY=TYPE[; encoding=gzip]; given together they replace the table
                    std::string v; value(v);
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0) {
                        std::cerr << "ctl: --mime-type takes ENDING=TYPE or PATH=TYPE (sh=text/plain; charset=utf-8)\n";
                        return 2;
                    }
                    std::string type = v.substr(eq + 1), encoding;
                    if (const std::size_t at = type.find("; encoding="); at != std::string::npos) {
                        encoding = type.substr(at + 11);
                        type.erase(at);
                    }
                    agensio::json::Value table = body["mime_types"].type() == agensio::json::Value::Type::object ? body["mime_types"] : agensio::json::Value::object();
                    if (encoding.empty()) table.set(v.substr(0, eq), type);
                    else table.set(v.substr(0, eq), agensio::json::Value::object().set("type", type).set("encoding", encoding));
                    body.set("mime_types", table);
                } else if (b == "--no-mime-types") body.set("mime_types", agensio::json::Value::object());
                else if (b == "--redirect" || b == "--redirect-exact" || b == "--gone") {
                    // Path redirects (docs/redirects.md 5): "FROM TO STATUS", the target and the status the
                    // last two words (a path may hold '=', a target ':'); --gone FROM is a 410.
                    std::string v; value(v);
                    agensio::json::Value rule = agensio::json::Value::object();
                    if (b == "--gone") {
                        rule.set("from", v).set("status", 410);
                    } else {
                        const std::size_t s2 = v.rfind(' ');
                        const std::size_t s1 = s2 == std::string::npos || s2 == 0 ? std::string::npos : v.rfind(' ', s2 - 1);
                        if (s1 == std::string::npos || s1 == 0) { std::cerr << "ctl: " << b << " needs \"FROM TO STATUS\" (for example: \"/blog /news 301\")\n"; return 2; }
                        rule.set("from", v.substr(0, s1)).set("to", v.substr(s1 + 1, s2 - s1 - 1)).set("status", std::atoi(v.c_str() + s2 + 1));
                        if (b == "--redirect-exact") rule.set("match", "exact");
                    }
                    agensio::json::Value list = body["redirects"].is_array() ? body["redirects"] : agensio::json::Value::array();
                    list.push(rule);
                    body.set("redirects", list);
                } else if (b == "--redirects-file") {  // a JSON list of rules: a migration's list
                    std::string v; value(v);
                    std::ifstream in(v);
                    std::stringstream text;
                    text << in.rdbuf();
                    agensio::json::Value given;
                    std::string why;
                    if (!in || !agensio::json::parse(text.str(), given, why) || !given.is_array()) {
                        std::cerr << "ctl: --redirects-file " << v << " is not a readable JSON list of rules ([{\"from\": \"/old\", \"to\": \"/new\", \"status\": 301}])" << (why.empty() ? "" : ": " + why) << "\n";
                        return 2;
                    }
                    agensio::json::Value list = body["redirects"].is_array() ? body["redirects"] : agensio::json::Value::array();
                    for (const auto& r : given.items()) list.push(r);
                    body.set("redirects", list);
                } else if (b == "--no-redirects") body.set("redirects", agensio::json::Value::array());
                else if (b == "--rewrite" || b == "--rewrite-exact" || b == "--rewrite-regex") {
                    // Rewrite rules (docs/configuration.md 14d): "FROM TO", TO the last word (a pattern may
                    // hold a space, a path rarely does); when and the other keys: --rewrites-file.
                    std::string v; value(v);
                    std::size_t to_at = v.rfind(' '), from_end = to_at;
                    while (from_end != std::string::npos && from_end > 0 && v[from_end - 1] == ' ') --from_end;
                    if (to_at == std::string::npos || from_end == 0 || to_at + 1 == v.size()) {
                        std::cerr << "ctl: " << b << " needs \"FROM TO\" (for example: "
                                  << (b == "--rewrite-regex" ? "'^/product/(\\d+)$ /index.php?id=$1'" : b == "--rewrite-exact" ? "\"/team /about/people.html\"" : "\"/downloads /files\"")
                                  << ")\n";
                        return 2;
                    }
                    agensio::json::Value rule = agensio::json::Value::object().set("from", v.substr(0, from_end));
                    if (b != "--rewrite") rule.set("match", b == "--rewrite-exact" ? "exact" : "regex");
                    rule.set("to", v.substr(to_at + 1));
                    agensio::json::Value list = body["rewrites"].is_array() ? body["rewrites"] : agensio::json::Value::array();
                    list.push(rule);
                    body.set("rewrites", list);
                } else if (b == "--rewrites-file") {  // a JSON list of rules: when = "no_file", remainder, query
                    std::string v; value(v);
                    std::ifstream in(v);
                    std::stringstream text;
                    text << in.rdbuf();
                    agensio::json::Value given;
                    std::string why;
                    if (!in || !agensio::json::parse(text.str(), given, why) || !given.is_array()) {
                        std::cerr << "ctl: --rewrites-file " << v << " is not a readable JSON list of rules ([{\"from\": \"^/p/(\\\\d+)$\", \"match\": \"regex\", \"to\": \"/index.php?id=$1\", \"when\": \"no_file\"}])"
                                  << (why.empty() ? "" : ": " + why) << "\n";
                        return 2;
                    }
                    agensio::json::Value list = body["rewrites"].is_array() ? body["rewrites"] : agensio::json::Value::array();
                    for (const auto& r : given.items()) list.push(r);
                    body.set("rewrites", list);
                } else if (b == "--no-rewrites") body.set("rewrites", agensio::json::Value::array());
                else if (b == "--response-header" || b == "--response-header-remove") {
                    // Response headers (docs/headers.md 6): "PATH set NAME=VALUE" or "PATH default NAME=VALUE"
                    // (the value may hold spaces and '='), and with -remove "PATH NAME"; a prefix rule on every
                    // answer, the flags of one path one rule. match, when and endings: --response-headers-file.
                    std::string v; value(v);
                    const std::size_t s1 = v.find(' ');
                    if (s1 == std::string::npos || s1 == 0) {
                        std::cerr << "ctl: " << b << (b == "--response-header" ? " needs \"PATH set|default NAME=VALUE\" (for example: \"/ set X-Frame-Options=SAMEORIGIN\")\n"
                                                                              : " needs \"PATH NAME\" (for example: \"/ X-Powered-By\")\n");
                        return 2;
                    }
                    const std::string path = v.substr(0, s1);
                    std::string verb = "remove", rest = v.substr(s1 + 1);
                    if (b == "--response-header") {
                        const std::size_t s2 = v.find(' ', s1 + 1);
                        verb = v.substr(s1 + 1, s2 == std::string::npos ? std::string::npos : s2 - s1 - 1);
                        rest = s2 == std::string::npos ? std::string() : v.substr(s2 + 1);
                        if ((verb != "set" && verb != "default") || rest.find('=') == std::string::npos || rest.front() == '=') {
                            std::cerr << "ctl: --response-header needs \"PATH set|default NAME=VALUE\" (for example: \"/ default Content-Security-Policy=default-src 'self'\")\n";
                            return 2;
                        }
                    }
                    auto at = std::find_if(header_rules.begin(), header_rules.end(), [&](const auto& r) { return r.first == path; });
                    if (at == header_rules.end()) at = header_rules.insert(header_rules.end(), {path, agensio::json::Value::object().set("path", path)});
                    agensio::json::Value& rule = at->second;
                    if (verb == "remove") {
                        agensio::json::Value list = rule["remove"].is_array() ? rule["remove"] : agensio::json::Value::array();
                        list.push(rest);
                        rule.set("remove", list);
                    } else {
                        const std::size_t eq = rest.find('=');
                        agensio::json::Value fields = rule[verb].is_object() ? rule[verb] : agensio::json::Value::object();
                        fields.set(rest.substr(0, eq), rest.substr(eq + 1));
                        rule.set(verb, fields);
                    }
                    headers_given = true;
                } else if (b == "--response-headers-file") {  // a JSON list of rules, with match, when and endings
                    std::string v; value(v);
                    std::ifstream in(v);
                    std::stringstream text;
                    text << in.rdbuf();
                    agensio::json::Value given;
                    std::string why;
                    if (!in || !agensio::json::parse(text.str(), given, why) || !given.is_array()) {
                        std::cerr << "ctl: --response-headers-file " << v << " is not a readable JSON list of rules ([{\"path\": \"/\", \"set\": {\"X-Frame-Options\": \"SAMEORIGIN\"}}])"
                                  << (why.empty() ? "" : ": " + why) << "\n";
                        return 2;
                    }
                    for (const auto& r : given.items()) header_file_rules.push(r);
                    headers_given = true;
                } else if (b == "--no-response-headers") headers_given = true;
                else if (b == "--decline-response-header") {  // an offered field the site must not send; given together they replace the list
                    std::string v; value(v);
                    agensio::json::Value list = body["response_headers_offer_declined"].is_array() ? body["response_headers_offer_declined"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("response_headers_offer_declined", list);
                } else if (b == "--no-declined-response-headers") body.set("response_headers_offer_declined", agensio::json::Value::array());
                else if (b == "--compression" || b == "--compression-signed-in" || b == "--compression-events" || b == "--compression-offload") {  // on | off | main (the main file decides)
                    std::string v; value(v);
                    if (v != "on" && v != "off" && v != "main") {
                        std::cerr << "ctl: " << b << " takes on, off or main (the main file's [response_compression] decides)\n";
                        return 2;
                    }
                    const char* field = b == "--compression" ? "enabled" : b == "--compression-signed-in" ? "compress_signed_in"
                                      : b == "--compression-events" ? "compress_event_streams" : "offload";
                    compression.set(field, v == "main" ? agensio::json::Value(nullptr) : agensio::json::Value(v == "on"));
                    compression_given = true;
                } else if (b == "--compression-codings") {  // zstd,br,gzip in the order wanted, or main
                    std::string v; value(v);
                    agensio::json::Value list = agensio::json::Value::array();
                    for (std::size_t at = 0; v != "main" && at <= v.size();) {
                        const std::size_t comma = std::min(v.find(',', at), v.size());
                        if (comma > at) list.push(v.substr(at, comma - at));
                        at = comma + 1;
                    }
                    compression.set("codings", v == "main" ? agensio::json::Value(nullptr) : list);
                    compression_given = true;
                } else if (b == "--compression-exclude") {  // repeatable: given together they replace the list
                    std::string v; value(v);
                    compression_exclude.push(v);
                    compression_exclude_given = true;
                } else if (b == "--no-compression-exclude") compression_exclude_given = true;
                else if (b == "--compression-reset") compression_reset = true;
                else if (b == "--no-response-headers-baseline") body.set("response_headers_baseline", false);
                else if (b == "--response-headers-baseline") body.set("response_headers_baseline", true);
                else if (b == "--trusted-proxy") {
                    std::string v; value(v);
                    agensio::json::Value list = body["trusted_proxies"].is_array() ? body["trusted_proxies"] : agensio::json::Value::array();
                    list.push(v);
                    body.set("trusted_proxies", list);
                } else if (b == "--no-trusted-proxies") body.set("trusted_proxies", agensio::json::Value::array());
                else if (b == "--trusted-proxies-default") body.set("trusted_proxies", agensio::json::Value(nullptr));
                else if (b == "--nft" || b == "--jail" || b == "--unit") { raw = true; raw_part = b.substr(2); }
                else if (b == "--filter") { raw = true; raw_part = "filter"; value(raw_filter); }
                else if (b == "--out") value(out_file, true);
                else if (b == "--php-socket") field("php_socket");
                else if (b == "--php-children") { std::string v; value(v); body.set("php_children", std::atoi(v.c_str())); }
                else if (b == "--php-version") field("php_version");
                else if (b == "--no-redirect") body.set("redirect_http", false);
                else if (b == "--hsts" || b == "--hsts-subdomains") {
                    // The lifetime browsers commit to (RFC 6797 11.2: named, never a default); --hsts-subdomains
                    // adds includeSubDomains to it, in either order.
                    agensio::json::Value h = body["hsts"];
                    agensio::json::Value obj = h.is_object() ? h : agensio::json::Value::object();
                    if (h.is_string()) obj.set("max_age", h);
                    if (b == "--hsts") {
                        std::string v; value(v);
                        obj.set("max_age", v);
                    } else {
                        obj.set("subdomains", true);
                    }
                    if (obj["subdomains"].is_null()) body.set("hsts", obj["max_age"]);
                    else body.set("hsts", obj);
                } else if (b == "--no-hsts") body.set("hsts", "none");
                else if (b == "--encoded-slashes") field("encoded_slashes");
                else if (b == "--canonical") field("canonical");
                else if (b == "--no-canonical") body.set("canonical", "");
                else if (b == "--listen-plain") field("listen_plain");
                else if (b == "--listen-tls") field("listen_tls");
                else if (b == "--listen-default") body.set("listen_plain", "").set("listen_tls", "");  // the server's addresses (1c)
                else if (b == "--url") field("url");
                else if (b == "--file") field("file");
                else if (b == "--version") field("version");
                else if (b == "--sha256") field("sha256");
                else if (b == "--path") field("path");
                else if (b == "--strip") { std::string v; value(v); body.set("strip", std::atoi(v.c_str())); }
                else if (b == "--create-path") body.set("create_path", true);
                else if (b == "--from") field("from");
                else if (b == "--to") field("to");
                else if (b == "--overwrite") body.set("overwrite", true);
                else if (b == "--reveal") { std::string v; value(v); reveal += (reveal.empty() ? "" : ",") + v; }
                else if (b == "--raw") raw = true;
                else if (command == "site-auth-user-set" && b == "--generate") body.set("generate", true);  // a flag here, no name
                else if (b == "--prompt") prompt = true;
                else if (b == "--lock" || b == "--unlock") body.set("locked", b == "--lock");
                else if (b == "--expires") field("expires");
                else if (b == "--no-expiry") body.set("expires", "");
                else if (b == "--note") field("note");
                else if (b == "--no-note") body.set("note", "");
                else if (b == "--unset" || b == "--generate") {
                    std::string v; value(v);
                    const char* key = b == "--unset" ? "unset" : "generate";
                    agensio::json::Value list = body[key].is_array() ? body[key] : agensio::json::Value::array();
                    list.push(v);
                    body.set(key, list);
                }
                else if (b == "--param") {
                    std::string v; value(v);
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0) { std::cerr << "ctl: --param needs KEY=VALUE\n"; return 2; }
                    agensio::json::Value pm = body["params"].is_object() ? body["params"] : agensio::json::Value::object();
                    pm.set(v.substr(0, eq), v.substr(eq + 1));
                    body.set("params", pm);
                }
                else if (b == "--set") {
                    std::string v; value(v);
                    const std::size_t eq = v.find('=');
                    if (eq == std::string::npos || eq == 0) { std::cerr << "ctl: --set needs KEY=VALUE\n"; return 2; }
                    agensio::json::Value st = body["settings"].is_object() ? body["settings"] : agensio::json::Value::object();
                    st.set(v.substr(0, eq), v.substr(eq + 1));
                    body.set("settings", st);
                }
                else if (command == "approve" && b == "--list") approve_list = true;
                else if (command == "approve" && b == "--show") value(approve_show);
                else if (command == "approve" && b == "--reject") value(approve_reject);
                else if (command.empty()) command = b;
                else if (command == "approve" && !b.empty() && b[0] != '-') approve_ids.push_back(b);
                else if (command.starts_with("site-file") || command.starts_with("site-dir") || command.starts_with("site-path")) {
                    if (b == "--old") field("old");
                    else if (b == "--new") field("new");
                    else if (b == "--parents") body.set("parents", true);
                    else if (b == "--recursive") body.set("recursive", true);
                    else if (b == "--executable") body.set("executable", true);
                    else if (b == "--tail") { std::string v; value(v); query += (query.empty() ? "?" : "&") + std::string("tail=") + v; }
                    else if (b == "--base64") query += (query.empty() ? "?" : "&") + std::string("base64=1");
                    else if (site_name.empty() && !b.empty() && b[0] != '-') site_name = b;
                    else if (b == "-" || (!b.empty() && b[0] != '-')) file_args.push_back(b);
                    else { std::cerr << "ctl: unexpected argument " << b << "\n"; return 2; }
                }
                else if (site_name.empty() && command.starts_with("site") && command != "sites") site_name = b;
                else if (command == "site-task" && body["task"].is_null()) body.set("task", b);
                // site-service NAME install|start|stop|restart (F14, docs/design-site-operations.md 28.9); without a verb, its state.
                else if (command == "site-service" && body["action"].is_null() && (b == "install" || b == "start" || b == "stop" || b == "restart")) body.set("action", b);
                else if ((command == "site-auth-user-set" || command == "site-auth-user-delete") && body["user"].is_null()) body.set("user", b);
                else if (site_name.empty() && (command == "cert-renew" || command == "upload" || command == "uploads-delete" || command == "settings" || command == "reference" || command == "trash-delete")) site_name = b;
                else if (command == "access-check" && site_name.empty()) site_name = b;
                else if (command == "access-check" && check_path.empty()) check_path = b;
                else if (command == "access-check" && check_address.empty()) check_address = b;
                else if (command == "path-check" && site_name.empty()) site_name = b;
                else if (command == "path-check" && check_path.empty()) check_path = b;
                else if (command == "upload" && upload_file.empty()) upload_file = b;
                else { std::cerr << "ctl: unexpected argument " << b << "\n"; return 2; }
            }
            if (missing_value) return 2;
            if (!aliases.items().empty()) body.set("aliases", aliases);
            if (command == "site-env-set" && body["settings"].is_object()) {  // --set KEY=VALUE names variables here, not settings
                agensio::json::Value nb = agensio::json::Value::object();
                for (const auto& m : body.members())
                    if (m.first != "settings") nb.set(m.first, m.second);
                nb.set("set", body["settings"]);
                body = nb;
            }
            std::string path, method = "GET";
            // tests/examples.py's ctl_changes mirrors this list (a recipe's line for a change carries --yes).
            const bool mutation = command == "reload" || command == "logs-reopen" || (command == "site-service" && body["action"].is_string()) ||
                                  (command.starts_with("site-") && command != "site-tasks" && command != "site-env" && command != "site-unit" && command != "site-auth-users" &&
                                   command != "site-service" && command != "site-service-logs" && command != "site-task-output" && command != "site-files" &&
                                   command != "site-file-read" && command != "site-file-history") ||
                                  command == "cert-renew" || command == "uploads-delete" || command == "trash-delete" || command == "trash-expire";
            const bool upload = command == "upload";
            if (command == "status" || command == "sites" || command == "health" || command == "presets" || command == "uploads" || command == "trash" || command == "protection" ||
                command == "php")
                path = "/v1/" + command;
            else if (command == "site-restore" && !site_name.empty()) path = "/v1/trash/" + site_name + "/restore";
            else if (command == "trash-delete" && !site_name.empty()) path = "/v1/trash/" + site_name + "/delete";
            else if (command == "trash-expire") path = "/v1/trash/expire";
            else if (command == "settings") path = site_name.empty() ? "/v1/settings" : "/v1/sites/" + site_name + "/settings";
            else if (command == "reference") {
                if (site_name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) {
                    std::cerr << "ctl: reference [KEY]: KEY is a key's name, idle_timeout (without one, the whole table)\n";
                    return 2;
                }
                path = "/v1/config/reference" + (site_name.empty() ? "" : "?key=" + site_name);
            }
            else if (command == "site" && !site_name.empty()) path = "/v1/sites/" + site_name;
            else if (command == "access-check") {
                if (site_name.empty() || check_path.empty() || check_address.empty()) {
                    std::cerr << "ctl: access-check NAME PATH ADDRESS (for example: access-check example.com /wp-admin/ 203.0.113.7)\n";
                    return 2;
                }
                auto enc = [](const std::string& t) {
                    std::string o;
                    for (const char c : t) {
                        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_' || c == ':') o.push_back(c);
                        else { char h[4]; std::snprintf(h, sizeof h, "%%%02X", static_cast<unsigned char>(c)); o += h; }
                    }
                    return o;
                };
                path = "/v1/sites/" + site_name + "/access?path=" + enc(check_path) + "&address=" + enc(check_address);
            }
            else if (command == "path-check") {
                if (site_name.empty() || check_path.empty()) {
                    std::cerr << "ctl: path-check NAME PATH (for example: path-check example.com /vendor/autoload.php)\n";
                    return 2;
                }
                std::string q;
                for (const char c : check_path) {
                    if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_' || c == ':') q.push_back(c);
                    else { char h[4]; std::snprintf(h, sizeof h, "%%%02X", static_cast<unsigned char>(c)); q += h; }
                }
                path = "/v1/sites/" + site_name + "/path?path=" + q;
                // Proposed rules, as the MCP tool takes them: a preview, nothing changes.
                auto propose = [&](const char* name, const agensio::json::Value& rules) {
                    path += std::string("&") + name + "=";
                    for (const char c : rules.dump()) {
                        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_' || c == ':') path.push_back(c);
                        else { char h[4]; std::snprintf(h, sizeof h, "%%%02X", static_cast<unsigned char>(c)); path += h; }
                    }
                };
                if (body["redirects"].is_array()) propose("redirects", body["redirects"]);
                if (body["rewrites"].is_array()) propose("rewrites", body["rewrites"]);
                if (headers_given) {  // the flags' rules, then the file's (before alpha.163 read and dropped here)
                    agensio::json::Value list = agensio::json::Value::array();
                    for (const auto& r : header_rules) list.push(r.second);
                    for (const auto& r : header_file_rules.items()) list.push(r);
                    propose("response_headers", list);
                }
            }
            else if (command == "validate") path = "/v1/config/validate";
            else if (command == "approve") path = "/v1/approvals";
            else if (command == "logs") path = "/v1/logs" + query;
            else if (command == "reload") path = "/v1/reload";
            else if (command == "logs-reopen") path = "/v1/logs/reopen";
            else if (command == "site-create") path = "/v1/sites";
            else if (command == "site-update" && !site_name.empty()) path = "/v1/sites/" + site_name;
            else if ((command == "site-disable" || command == "site-enable" || command == "site-delete") && !site_name.empty())
                path = "/v1/sites/" + site_name + "/" + command.substr(5);
            else if (command == "cert-renew" && !site_name.empty()) path = "/v1/sites/" + site_name + "/renew";
            else if (command == "site-install" && !site_name.empty()) path = "/v1/sites/" + site_name + "/install";
            else if (command == "site-copy" && !site_name.empty()) path = "/v1/sites/" + site_name + "/copy";
            else if ((command == "site-files" || command == "site-file-read" || command == "site-file-history") && !site_name.empty()) {
                if (command != "site-files" && file_args.empty()) {
                    std::cerr << "ctl: " << command << " NAME PATH\n";
                    return 2;
                }
                std::string q;
                for (const char c : file_args.empty() ? std::string() : file_args[0]) {
                    if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_' || c == '/') q.push_back(c);
                    else { char h[4]; std::snprintf(h, sizeof h, "%%%02X", static_cast<unsigned char>(c)); q += h; }
                }
                path = "/v1/sites/" + site_name + (command == "site-file-history" ? "/history?path=" : "/files?path=") + q + (command == "site-file-read" ? "&read=1" : "");
                if (command == "site-file-read" && !query.empty()) path += "&" + query.substr(1);
            }
            else if ((command == "site-file-write" || command == "site-file-edit" || command == "site-dir-create" || command == "site-path-move" ||
                      command == "site-path-delete" || command == "site-file-restore") && !site_name.empty()) {
                const std::size_t need = command == "site-path-move" || command == "site-file-restore" ? 2 : 1;
                if (file_args.size() < need) {
                    std::cerr << "ctl: " << command << " NAME PATH" << (command == "site-path-move" ? " TO" : command == "site-file-restore" ? " VERSION" : command == "site-file-write" ? " [FILE]" : "") << "\n";
                    return 2;
                }
                const std::string op = command == "site-file-write" ? "write" : command == "site-file-edit" ? "edit" : command == "site-dir-create" ? "mkdir"
                                     : command == "site-path-move" ? "move" : command == "site-path-delete" ? "delete" : "restore";
                body.set("op", op).set("path", file_args[0]);
                if (op == "move") body.set("to", file_args[1]);
                if (op == "restore") body.set("version", file_args[1]);
                if (op == "write") {  // the content from FILE, or standard input
                    std::string bytes;
                    if (file_args.size() > 1 && file_args[1] != "-") {
                        std::ifstream in(file_args[1], std::ios::binary);
                        if (!in) {
                            std::cerr << "ctl: cannot read " << file_args[1] << "\n";
                            return 2;
                        }
                        bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
                    } else {
                        bytes.assign(std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>());
                    }
                    bool text = true;
                    for (std::size_t i = 0; i < bytes.size() && text;) {
                        const std::size_t n = bytes[i] == '\0' ? 0 : agensio::utf8_sequence(bytes, i);
                        if (n == 0) text = false;
                        i += n;
                    }
                    if (text) body.set("content", bytes);
                    else body.set("content_base64", agensio::files::base64_encode(bytes));
                }
                path = "/v1/sites/" + site_name + "/file";
            }
            else if (command == "site-task" && !site_name.empty() && !body["task"].is_null()) path = "/v1/sites/" + site_name + "/task";
            else if (command == "site-tasks" && !site_name.empty()) path = "/v1/sites/" + site_name + "/tasks";
            else if (command == "site-unit" && !site_name.empty()) path = "/v1/sites/" + site_name + "/unit";
            else if (command == "site-service" && !site_name.empty()) path = "/v1/sites/" + site_name + "/service";  // with a verb, a mutation: POST
            else if (command == "site-service-logs" && !site_name.empty()) path = "/v1/sites/" + site_name + "/service/logs" + query;
            else if (command == "site-task-output" && !site_name.empty()) path = "/v1/sites/" + site_name + "/task-output" + query;
            else if ((command == "site-env" || command == "site-env-set") && !site_name.empty())
                path = "/v1/sites/" + site_name + "/env" + (command == "site-env" && !reveal.empty() ? "?reveal=" + reveal : std::string());
            else if (command == "site-auth-users" && !site_name.empty()) path = "/v1/sites/" + site_name + "/auth-users";
            else if ((command == "site-auth-user-set" || command == "site-auth-user-delete") && !site_name.empty() && !body["user"].is_null())
                path = "/v1/sites/" + site_name + "/auth-users" + (command == "site-auth-user-delete" ? "/delete" : "");
            else if (command == "uploads-delete" && !site_name.empty()) path = "/v1/uploads/" + site_name + "/delete";
            else if (upload && !site_name.empty()) path = "/v1/uploads/" + site_name;
            else {
                std::cerr << "ctl: unknown or incomplete command '" << command << "' (see agensio --help)\n";
                return 2;
            }
            if (mutation) {
                method = "POST";
                if (yes || body["dry_run"].boolean()) body.set("confirm", true);  // a dry run changes nothing: no --yes needed (the alpha.122 report)
            } else if (body["dry_run"].boolean()) {
                // A read has no dry run, and a GET carries no body: the flag was dropped, so a reveal or a
                // credential file's read was queued for real (the alpha.126 report).
                // What waits without the flag, said only where something can (the alpha.127 report: every
                // site-env and site-file-read was told its read would wait).
                std::cerr << "ctl: " << command << " has no dry run: nothing was done"
                          << (command == "site-env" && !reveal.empty() ? " (without it, a reveal waits for a person's code)"
                              : command == "site-file-read"            ? " (without it, a credential file's read waits for a person's code; any other file is read at once)"
                                                                       : "")
                          << "\n";
                return 2;
            }
            // --prompt: the password is asked here and hashed here; only the hash goes to the server
            // (2026-10-09, design section 25), so no server, helper, log or agent ever holds it.
            if (prompt) {
                if (command != "site-auth-user-set") {
                    std::cerr << "ctl: --prompt belongs to site-auth-user-set\n";
                    return 2;
                }
                if (body["generate"].boolean()) {
                    std::cerr << "ctl: --prompt or --generate, not both\n";
                    return 2;
                }
#ifdef AGENSIO_HAS_AUTH
                std::string password, error;
                if (!read_password(std::string(body.get("user")), password)) {
                    std::cerr << "ctl: the two passwords differ\n";
                    return 1;
                }
                const std::string hash = agensio::auth::make_hash(password, "yescrypt", 0, error);
                std::fill(password.begin(), password.end(), '\0');
                if (hash.empty()) {
                    std::cerr << "ctl: " << error << "\n";
                    return 2;
                }
                body.set("hash", hash);
#else
                std::cerr << "ctl: --prompt needs a build with password support (libxcrypt and OpenSSL)\n";
                return 2;
#endif
            }
            std::string upload_bytes;
            if (upload) {
                method = "PUT";
                std::istream* in = &std::cin;
                std::ifstream f;
                if (!upload_file.empty()) {
                    f.open(upload_file, std::ios::binary);
                    if (!f) {
                        std::cerr << "upload: cannot read " << upload_file << "\n";
                        return 1;
                    }
                    in = &f;
                }
                upload_bytes.assign(std::istreambuf_iterator<char>(*in), std::istreambuf_iterator<char>());
                if (upload_bytes.empty()) {
                    std::cerr << "upload: nothing to send (give a file, or pipe the archive on stdin)\n";
                    return 1;
                }
            }
            if (!out_file.empty() && !(command == "protection" && !raw_part.empty()) && command != "site-unit") {
                std::cerr << "ctl: --out FILE goes with protection --nft, --jail, --unit or --filter NAME, or with site-unit NAME\n";
                return 2;
            }
            if (!out_file.empty()) return write_root_file(config_path, socket_path, command == "site-unit" ? site_name : "", raw_part, raw_filter, out_file);
            if (socket_path.empty()) {
                try {
                    agensio::Config cfg = agensio::load_config(config_path.empty() ? default_config() : config_path);
                    socket_path = cfg.control.enabled ? cfg.control.socket : agensio::default_control_socket();
                } catch (const std::exception&) {
                    socket_path = agensio::default_control_socket();  // the file may be unreadable for this user
                }
            }
            if (compression_reset && (compression_given || compression_exclude_given)) {
                std::cerr << "ctl: --compression-reset drops every field of the site's own response_compression; give it alone\n";
                return 2;
            }
            if (compression_reset) body.set("response_compression", agensio::json::Value(nullptr));
            else if (compression_given || compression_exclude_given) {
                if (compression_exclude_given) compression.set("exclude_paths", compression_exclude);
                body.set("response_compression", compression);
            }
            if (headers_given) {  // the whole list: the flags' rules, then the file's
                agensio::json::Value list = agensio::json::Value::array();
                for (auto& [path, rule] : header_rules) list.push(std::move(rule));
                for (const auto& r : header_file_rules.items()) list.push(r);
                body.set("response_headers", list);
            }
            // A new site's rules are what this command says.
            if (refuse_given && command == "site-create") {
                agensio::json::Value rules = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                if (!refuse_list.items().empty()) rules.set("refuse", refuse_list);
                body.set("rules", rules);
                refuse_given = false;
            }
            // Every rule flag of site-update changes its own part of the rules (--restrict the address
            // rules, --cache the cached directories, ...): the site's other parts are read and sent back
            // with it, since the server takes the rules object whole. Before alpha.61
            // --entry-point, --cache and --front-controller skipped this, so given alone they dropped
            // the site's address rules, passwords and refused paths (the cookbook's finding).
            if (auth_given) {  // the realm, skip_for and plain_http of this command go on each of its password rules
                bool any_closed = false;
                agensio::json::Value built = agensio::json::Value::array();
                for (const auto& given : auth_rules.items()) {
                    agensio::json::Value r = given;
                    if (!r["open"].boolean()) {
                        any_closed = true;
                        if (!auth_realm.empty()) r.set("realm", auth_realm);
                        if (!auth_skip.items().empty()) r.set("skip_for", auth_skip);
                        if (auth_plain) r.set("plain_http", true);
                    }
                    built.push(std::move(r));
                }
                auth_rules = std::move(built);
                if ((!auth_realm.empty() || !auth_skip.items().empty() || auth_plain) && !any_closed) {
                    std::cerr << "ctl: --auth-realm, --auth-skip and --auth-plain-http go with --auth PATH or --auth-exact PATH\n";
                    return 2;
                }
            }
            if (restrict_given || admin_given || refuse_given || !refuse_removed.empty() || auth_given || (app_rules_given && command == "site-update")) {
                if (command != "site-update" || site_name.empty()) {
                    std::cerr << "ctl: --restrict, --restrict-exact, --no-restrict, the --restrict-admin flags, the --auth flags, --refuse and --refuse-remove"
                                 " go with site-update NAME (--refuse with site-create too)\n";
                    return 2;
                }
                if (!refuse_removed.empty() && (refuse_given || no_rules)) {
                    std::cerr << "ctl: --refuse-remove takes patterns out of the site's list, --refuse, --no-refuse and --no-rules replace it: give one or the other\n";
                    return 2;
                }
                if (admin_given && !admin_rule.members().empty() && admin_rule["allow"].is_null()) {
                    std::cerr << "ctl: --admin-login and --admin-language go with --restrict-admin ADDR[,ADDR...]\n";
                    return 2;
                }
                agensio::json::Value merged = agensio::json::Value::object();
                const agensio::json::Value given = body["rules"].is_object() ? body["rules"] : agensio::json::Value::object();
                // --no-rules with another flag: that flag's part alone remains, so there is nothing to read,
                // and a site whose file the server set aside, which is no site to ask about, can be written.
                if (!no_rules) {
                    agensio::ControlReply current;
                    std::string err;
                    if (!agensio::control_request(socket_path, "GET", "/v1/sites/" + site_name, std::string(), current, err)) {
                        std::cerr << err << "\n";
                        return 1;
                    }
                    agensio::json::Value site_json;
                    std::string perr;
                    if (current.status != 200 || !agensio::json::parse(current.body, site_json, perr)) {
                        std::cerr << "ctl: cannot read the site's current rules (" << current.status << "): " << current.body
                                  << "\n     a site whose file was set aside (agensio ctl health) has none to read: give all its rules, with --no-rules\n";
                        return 1;
                    }
                    for (const auto& m : site_json["rules"].members())
                        if (!(restrict_given && m.first == "restricted") && !(admin_given && m.first == "admin") &&
                            !(refuse_given && m.first == "refuse") && !(auth_given && m.first == "auth") && given[m.first].is_null())
                            merged.set(m.first, m.second);
                    if (!refuse_removed.empty()) {
                        agensio::json::Value kept = agensio::json::Value::array();
                        std::vector<std::string> missing = refuse_removed;
                        for (const auto& p : site_json["rules"]["refuse"].items()) {
                            if (std::find(refuse_removed.begin(), refuse_removed.end(), p.str()) == refuse_removed.end()) kept.push(p);
                            else std::erase(missing, p.str());
                        }
                        if (!missing.empty()) {
                            std::cerr << "ctl: '" << missing.front() << "' is not one of the site's own patterns (ctl site " << site_name
                                      << ": rules, refuse; a preset's, refuse_preset there, are changed on a copy of it: --from-preset)\n";
                            return 2;
                        }
                        merged.set("refuse", kept);
                    }
                }
                for (const auto& m : given.members()) merged.set(m.first, m.second);  // the parts --entry-point, --script-dir, --only-endings, --cache, --front-controller name
                if (!restrict_rules.items().empty()) merged.set("restricted", restrict_rules);
                if (!refuse_list.items().empty()) merged.set("refuse", refuse_list);
                if (admin_given && !admin_rule.members().empty()) merged.set("admin", admin_rule);
                if (auth_given && !auth_rules.items().empty()) merged.set("auth", auth_rules);
                body.set("rules", merged);
            }
#ifndef _WIN32
            if (command == "approve") return ctl_approve(socket_path, approve_ids, approve_list, approve_show, approve_reject);
#endif
            agensio::ControlReply reply;
            std::string error;
            if (!agensio::control_request(socket_path, method, path, upload ? upload_bytes : mutation ? body.dump() : std::string(), reply, error)) {
                std::cerr << error << "\n";
                return 1;
            }
#ifndef _WIN32
            // A change that waits for approval, typed by a person at a terminal: shown, and the code asked
            // at once, so one command and one code do it (docs/design-site-operations.md 27.4). Without a
            // terminal (an agent's shell, a script) the change waits for agensio ctl approve.
            if (reply.status == 202 && ::isatty(STDIN_FILENO)) {
                agensio::json::Value pending;
                std::string perr;
                if (agensio::json::parse(reply.body, pending, perr) && pending["pending"].boolean()) {
                    agensio::ControlReply one;
                    std::string text;
                    if (agensio::control_request(socket_path, "GET", "/v1/approvals/" + std::string(pending.get("id")), "", one, error) && one.status == 200) {
                        agensio::json::Value c;
                        if (agensio::json::parse(one.body, c, perr)) text = c.get("text");
                    }
                    std::cout << "This change waits for approval:\n\n" << agensio::control::escape_for_terminal(text) << "\n";
                    return approve_with_code(socket_path, {std::string(pending.get("id"))}, true);
                }
            }
#endif
            // The check before a site takes its own copy of a preset (--from-preset without --yes): what the
            // server found, in its words. --dry-run prints the whole answer.
            if (command == "site-update" && !yes && !body["from_preset"].is_null() && body["dry_run"].is_null()) {
                agensio::json::Value checked;
                std::string perr;
                if (agensio::json::parse(reply.body, checked, perr) && checked["summary"].is_string()) {
                    std::cout << agensio::control::escape_for_terminal(checked.get("summary"));
                    return checked["ok"].boolean() ? 0 : 1;
                }
            }
            if (reply.status == 428 && !yes) {
                std::cerr << "this command changes the server: add --yes (and --reason \"why\") to confirm\n";
                return 1;
            }
            if (raw && (command == "site-unit" || command == "site-service-logs" || command == "site-task-output") && reply.status == 200) {
                // The unit alone (--out writes it into place); the journal's or the task's lines alone.
                agensio::json::Value u;
                std::string perr;
                if (agensio::json::parse(reply.body, u, perr)) {
                    if (command == "site-unit" && u["units"].is_array()) {  // a Laravel site's scheduler: each unit under its name
                        for (const auto& one : u["units"].items()) std::cout << "### " << std::string(one.get("path")) << "\n" << std::string(one.get("unit")) << "\n";
                        return 0;
                    }
                    std::cout << u.get(command == "site-unit" ? "unit" : "output");
                    return 0;
                }
            }
            if (raw && command == "protection" && reply.status == 200) {
                // One of the host protection files alone (--nft, --jail, --unit, --filter NAME), to read;
                // --out writes it into place.
                agensio::json::Value u;
                std::string perr;
                if (agensio::json::parse(reply.body, u, perr)) {
                    if (raw_part == "nft") std::cout << u["firewall"].get("ruleset");
                    else if (raw_part == "unit") std::cout << u["firewall"].get("unit_text");
                    else if (raw_part == "jail") std::cout << u["fail2ban"].get("jail");
                    else if (raw_part == "filter") {
                        if (u["fail2ban"]["filters"].get(raw_filter).empty()) {
                            std::cerr << "protection: no filter " << raw_filter << " (agensio-login, agensio-auth, agensio-scan, agensio-post, agensio-denied)\n";
                            return 2;
                        }
                        std::cout << u["fail2ban"]["filters"].get(raw_filter);
                    }
                    return 0;
                }
            }
            // Raw output is the text alone: anything else goes to stderr, so a refused call never lands in a
            // file a shell redirects stdout to (the alpha.95 report: `site-unit --raw > f` filled f with the
            // server's JSON error).
            if (raw && (command == "site-unit" || command == "site-service-logs" || command == "site-task-output" || command == "protection")) {
                std::cerr << "ctl: the server answered " << reply.status << ": " << reply.body << (reply.body.ends_with('\n') ? "" : "\n");
                return 1;
            }
            // The scheduler's run every minute (the alpha.125 report: each one's whole record went to the
            // journal, 5,760 lines a day for one site): a success like the run before prints nothing; a
            // failure, a skip and a changed outcome print the record, as the audit log names only those.
            if (command == "site-task" && body["scheduled"].boolean()) {
                agensio::json::Value u;
                std::string perr;
                const bool parsed = agensio::json::parse(reply.body, u, perr);
                if (reply.status == 200 && parsed && u["outcome_changed"].type() == agensio::json::Value::Type::boolean && !u["outcome_changed"].boolean())
                    return 0;
                // A skip (a task runs on the site, or the last minute's run still does) is no failure: its
                // record printed, exit 0, so systemd does not mark the unit failed for each minute of a
                // deploy (the alpha.126 report, the owner's decision); agensio counts it as skipped.
                if (reply.status == 409 && parsed && u["skipped"].boolean()) {
                    std::cout << reply.body;
                    return 0;
                }
            }
            if ((command == "access-check" || command == "path-check") && reply.status == 200) {  // the verdict first, the details after
                agensio::json::Value u;
                std::string perr;
                if (agensio::json::parse(reply.body, u, perr)) std::cout << u.get("summary") << "\n";
            }
            // A cache lifetime needs a rule for 2xx and 304 only, which --response-header cannot make (its rules
            // hold for every answer): the refusal asks for when = "success", the file's rules can say it (the
            // test VPS's report on alpha.163, F8).
            if (!header_rules.empty() && reply.status >= 300 && reply.body.find("when = \\\"success\\\"") != std::string::npos)
                std::cerr << "ctl: --response-header makes a rule for every answer; a rule with when = \"success\" goes in --response-headers-file "
                             "([{\"path\": \"/build/\", \"when\": \"success\", \"set\": {\"Cache-Control\": \"public, max-age=60\"}}])\n";
            std::cout << reply.body;
            return reply.status < 300 ? 0 : 1;
        }
        else if (pools && a == "--dry-run") dry_run = true;
        else if (a == "-v" || a == "--version") {
            std::cout << "agensio " AGENSIO_VERSION "\n";
            return 0;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else {
            std::cerr << "unknown argument: " << a << "\n";
            usage(std::cerr);  // a usage error: stdout stays empty
            return 2;
        }
    }
    if (config_path.empty()) config_path = default_config();

    agensio::Config cfg;
    // Hosting rules (sites with `user`): ownership and sharing, checked the same way before a
    // start, under -t and before a reload is signalled, so the message names the path and the
    // mode to fix. A site that breaks one is set aside with its file (design section 26, C2);
    // what remains is the server's own account and the main file's sites, which refuse it all.
    // Not for `agensio pools`: writing the pools is how a socket rule is fixed (but for the account itself).
    // The certificates the same way (C3): the start loads each pair in the server, which sets aside a
    // site whose pair does not load; -t, --explain and reload load them here as the start would.
    std::vector<std::string> hosting_errors;
    std::vector<agensio::AccessNotice> certificate_notes;
    try {
        cfg = agensio::load_config(config_path, nullptr, true);  // the record of the files served ranks conflicts as at the last reload
        if (!pools) hosting_errors = agensio::isolate_hosting(cfg, agensio::system_facts(), nullptr);
        // But the rules no pool can fix: a site whose PHP would run as server.user, or as an account its file may not name
        // (HostingError::account), so no pool is written while there is one.
        if (pools)
            for (auto& e : agensio::hosting_errors(cfg, agensio::system_facts()))
                if (e.account) hosting_errors.push_back(std::move(e.message));
        // The logs as the start opens them (docs/configuration.md 8c; the alpha.129 report, P2), before the
        // certificates as in the server; not for a reload, which keeps the files it has open.
        if (!pools && (test_only || explain) && !reload)
            for (auto& e : agensio::isolate_log_paths(cfg)) hosting_errors.push_back(std::move(e));
        if (!pools && (test_only || explain || reload)) certificate_notes = agensio::check_certificates(cfg);
    } catch (const std::exception& e) {
        std::cerr << "configuration error: " << e.what() << "\n";
        return 1;
    }
    for (const auto& e : hosting_errors) std::cerr << "configuration error: " << e << "\n";
    if (!hosting_errors.empty() && !explain) return 1;
    // A credential file readable by others sets no site aside (2026-10-22): said, and made private
    // as the site's account by the helper at a start or a reload made as root.
    if (test_only || explain || reload)
        for (const auto& x : cfg.exposed_credentials)
            std::cerr << "warning: " << x.message << "; the site is served, and a start or reload made as root makes the file private as the site's account\n";
    // Site files set aside (docs/design-site-operations.md 26): the other sites load, so -t passes
    // (the packaged unit's ExecStartPre runs it) unless --strict; a reload keeps their last good
    // version.
    for (const auto& h : cfg.held_back)
        std::cerr << "warning: " << (h.site.empty() ? h.file + " set aside, its sites not loaded: " : "site " + h.site + " of " + h.file + " set aside, not loaded (the file's other sites are): ")
                  << h.error
                  << (reload ? " (the running server keeps serving the version it loaded before, if any)" : "") << "\n";
    for (const auto& n : certificate_notes)
        std::cerr << (n.severity == "warning" ? "warning: " : "note: ") << n.text << (n.fix.empty() ? "" : "; fix: " + n.fix) << "\n";
    // As the start would say it (a reload ranks by the running configuration, not by load order).
    if (!reload)
        for (const auto& d : cfg.order_decided) std::cerr << "warning: " << agensio::served_record_absence(cfg) << ": load order decided: " << d << "\n";
    if (strict && !cfg.held_back.empty()) {
        std::cerr << "configuration error: " << cfg.held_back.size() << " site file(s) set aside (--strict)\n";
        return 1;
    }
    if (reload) {
#ifdef _WIN32
        std::cerr << "reload is not available on Windows\n";
        return 1;
#else
        std::ifstream pf(cfg.pid_file);
        long pid = 0;
        if (!(pf >> pid) || pid <= 0) {
            std::cerr << "error: no pid in " << cfg.pid_file << "; is agensio running with " << cfg.config_path.string()
                      << "? (server.pid_file names the file; a server that could not write it says so in its error log)\n";
            return 2;
        }
        if (::kill(static_cast<pid_t>(pid), SIGHUP) != 0) {
            std::cerr << "error: cannot signal pid " << pid << ": " << std::strerror(errno) << "\n";
            return 2;
        }
        std::cout << "configuration valid; reload signalled to pid " << pid << " (see the error log for the result)\n";
        return 0;
#endif
    }
    if (pools) {
        // Each pool into its PHP version's directory (docs/design-php-versions.md 5); php-fpm's own test
        // of each directory that changed, which needs root, before the reload this prints.
        const auto runtimes = agensio::php::discover(cfg, agensio::php::system_fs());
        agensio::PoolTest test;
#ifndef _WIN32
        if (!dry_run && ::geteuid() == 0) {
            const agensio::php::Exec exec = agensio::php::system_exec();
            test = [exec](const agensio::php::Runtime& r) { return agensio::test_runtime(r, exec); };
        } else if (!dry_run) {
            std::cout << "note: not root, so php-fpm's configuration test is not run; run agensio pools as root before reloading php-fpm\n";
        }
#endif
        const int rc = agensio::write_pools(cfg, runtimes, dry_run, std::cout, test).rc;
        std::cout.flush();
        for (const auto& r : runtimes)
            for (const auto& p : agensio::pools_without_account(r, agensio::system_facts())) std::cerr << "warning: " << p << "\n";
        return rc;
    }
    if (test_only || explain) {
        if (explain) agensio::explain_config(cfg, std::cout);
        std::cout.flush();
        if (!hosting_errors.empty()) return 1;
        for (const auto& n : agensio::main_file_notices(cfg, agensio::system_facts())) std::cerr << "warning: " << n.text << "; fix: " << n.fix << "\n";
        for (const auto& w : agensio::check_upstreams(cfg))
            std::cerr << "warning: " << w << "\n";
        if (const std::string own = agensio::cgi_account_notice(cfg, agensio::system_facts()); !own.empty()) std::cerr << "warning: " << own << "\n";
        for (const auto& p : agensio::tls_read_problems(cfg, agensio::system_facts()))  // read as root here, as the account on reload
            std::cerr << "warning: " << p.message << "; fix: " << p.fix << "\n";
        for (const auto& o : cfg.orphan_additions)
            std::cerr << "warning: " << o.file << " holds root additions for site " << o.site
                      << ", which is not in the configuration (disabled or deleted): ignored\n";
        bool log_refused = false;  // log_path_link, log_path_refused: the next start refuses it by name, so --strict fails here first
        for (const auto& n : agensio::access_notices(cfg)) {
            std::cerr << (n.severity == "warning" ? "warning: " : "note: ") << n.text << (n.fix.empty() ? "" : "; fix: " + n.fix) << "\n";
            log_refused = log_refused || n.code == "log_path_link" || n.code == "log_path_refused";
        }
        if (strict && log_refused) {
            std::cerr << "configuration error: a log below the log directory the next start refuses (--strict)\n";
            return 1;
        }
        std::cout << "configuration " << cfg.config_path.string() << " is OK (" << cfg.sites.size() << " site(s)"
                  << (cfg.held_back.empty() ? std::string() : ", " + std::to_string(cfg.held_back.size()) + " site file(s) set aside") << ")\n";
        return 0;
    }

    try {
        const bool cfg_h2 = cfg.h2, cfg_h2c = cfg.h2c;
        agensio::Server server(std::move(cfg));
        std::cout << "agensio " AGENSIO_VERSION " starting with " << server.worker_count() << " worker(s)"
                  << (server.reuse_port_enabled() ? ", SO_REUSEPORT per worker" : ", shared acceptor") << "\n";
        for (const auto& l : server.listeners()) {
            std::cout << "  listening on " << (l.tls ? "https://" : "http://") << l.address
                      << (l.tls ? (cfg_h2 ? " (h2, h1)" : " (h1)") : (cfg_h2c ? " (h2c, h1)" : " (h1)"))
                      << "  sites:";
            for (const auto& n : l.site_names)
                std::cout << ' ' << n;
            std::cout << "\n";
        }
        server.run();
        std::cout << "agensio stopped" << std::endl;
        server.end_process();
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
