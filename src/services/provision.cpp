#include "services/provision.hpp"

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <chrono>
#include <functional>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <ctime>
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <thread>

#include "control/approvals.hpp"
#include "control/commands.hpp"
#include "control/php.hpp"
#include "control/protection.hpp"
#include "control/sites.hpp"
#include "services/appenv.hpp"
#include "services/approvers.hpp"
#ifdef AGENSIO_HAS_AUTH
#include "services/authusers.hpp"
#endif
#include "services/archive.hpp"
#include "services/cgi_starter.hpp"
#include "services/fetch.hpp"
#include "services/files.hpp"
#include "services/history.hpp"
#include "file.hpp"
#include "services/install.hpp"
#include "services/log_retention.hpp"
#include "services/tree.hpp"
#include "services/pools.hpp"
#include "services/root_commands.hpp"
#include "services/root_paths.hpp"
#include "services/dotenv.hpp"
#include "services/sitebinary.hpp"
#include "services/tasks.hpp"

namespace agensio {

namespace fs = std::filesystem;

namespace provision {

std::string sites_root(const Config& cfg) { return cfg.control.sites_root.empty() ? std::string("/var/www") : cfg.control.sites_root; }

std::string logs_root(const Config& cfg) { return log_directory(cfg); }

std::string uploads_dir(const Config& cfg) { return cfg.state_dir + "/uploads"; }
std::string trash_dir(const Config& cfg) { return sites_root(cfg) + "/.trash"; }

bool valid_trash_entry(std::string_view name) noexcept {
    // <domain>-YYYYMMDD-HHMMSS: the domain lower-case letters, digits, dots and hyphens.
    if (name.size() < 1 + 1 + 8 + 1 + 6 || name.size() > 253 + 16) return false;
    const std::size_t stamp = name.size() - 16;
    if (name[stamp] != '-' || name[stamp + 9] != '-') return false;
    for (std::size_t i = stamp + 1; i < name.size(); ++i)
        if (i != stamp + 9 && !(name[i] >= '0' && name[i] <= '9')) return false;
    return control::valid_domain(name.substr(0, stamp));
}

std::string site_tree(const Config& cfg, const SiteConfig& site, std::string& why) {
    const std::string root = site.project_root.empty() ? site.root : site.project_root;
    const std::string base = sites_root(cfg);
    why = site_dir_problem(cfg, root);
    if (!why.empty()) {
        why = "the site's directory: " + why + "; remove its files by hand";
        return "";
    }
    const std::string top = root.substr(0, root.find('/', base.size() + 1));
    bool shared = false;
    for (const auto& s : cfg.sites) {
        if (&s == &site) continue;
        const std::string other = s.project_root.empty() ? s.root : s.project_root;
        if (!other.empty() && under_root(other, top) && !(s.server_names == site.server_names)) shared = true;
    }
    return shared ? root : top;
}

bool under_root(const std::string& path, const std::string& root) {
    return path == root || (path.size() > root.size() && path.compare(0, root.size(), root) == 0 && path[root.size()] == '/');
}

bool kept_folder(const Config& cfg, const std::string& dir) { return under_root(dir, sites_root(cfg)) && dir.compare(sites_root(cfg).size(), 2, "/.") == 0; }

std::string site_dir_problem(const Config& cfg, const std::string& dir) {
    const std::string base = sites_root(cfg);
    if (!under_root(dir, base) || dir == base || fs::path(dir).lexically_normal() != dir) return (dir.empty() ? std::string("(none)") : dir) + " is not below sites_root " + base;
    if (kept_folder(cfg, dir)) return dir + " is in a folder that agensio keeps for itself (" + base + "/.trash, " + base + "/.history and any other there that begins with a dot)";
    return "";
}

std::string validate(const json::Value& req, const Config& cfg) {
    const std::string op(req.get("op"));
    std::string why;
    const auto site_dir = [&](const char* key) {
        const std::string dir(req.get(key));
        return control::safe_path(dir, why) ? site_dir_problem(cfg, dir) : (dir.empty() ? std::string("(none)") : dir) + " " + why;
    };
    if (op == "account_add") {
        const std::string name(req.get("name"));
        if (!control::valid_account(name, why)) return "account_add: " + why;
        return "";
    }
    if (op == "site_layout") {
        const std::string owner(req.get("owner"));
        if (why = site_dir("dir"); !why.empty()) return "site_layout: " + why;
        if (!control::valid_account(owner, why)) return "site_layout: owner " + why;
        return "";
    }
    if (op == "log_own") {
        const std::string file(req.get("file")), group(req.get("group"));
        if (!control::safe_path(file, why)) return "log_own: file " + why;
        // The one log site-create gives a site (docs/configuration.md 8c), never a path elsewhere.
        if (!site_log_name(file, cfg)) return "log_own: " + file + " is not " + logs_root(cfg) + "/sites/<name>.log";
        if (!control::valid_account(group, why)) return "log_own: group " + why;
        return "";
    }
    if (op == "app_install") {
        const std::string target(req.get("target")), user(req.get("user")), url(req.get("url")), upload(req.get("upload"));
        const std::string site_root(req.get("site_root"));
        if (!control::safe_path(target, why)) return "app_install: target " + why;
        if (why = site_dir("site_root"); !why.empty()) return "app_install: " + why;
        if (!under_root(target, site_root)) return "app_install: " + target + " is not below the site's directory " + site_root;
        for (const char* flag : {"create_path", "dry_run", "ruby_check", "node_check", "ignore_requirements"})
            if (!req[flag].is_null() && req[flag].type() != json::Value::Type::boolean) return std::string("app_install: ") + flag + " must be a boolean";
        // The site's PHP version and preset, for judging what the release needs: names, never paths
        // (the version's programs come from the helper's own discovery).
        const std::string php_version(req.get("php_version")), php_app(req.get("php_app"));
        if (!php_version.empty() && (php_version.size() > 8 || php_version.find_first_not_of("0123456789.") != std::string::npos))
            return "app_install: php_version must be a PHP version as major.minor";
        if (php_app.size() > 32 || php_app.find_first_not_of("abcdefghijklmnopqrstuvwxyz") != std::string::npos) return "app_install: php_app must be a preset's name";
        // A Laravel Rust or Go release (docs/design-site-operations.md 28.6): the preset and the site's entry, both checked.
        const std::string binary_app_name(req.get("binary_app")), entry(req.get("entry"));
        if (!binary_app_name.empty() && !binary_app(binary_app_name)) return "app_install: binary_app is laravel-rust or laravel-go";
        if (!entry.empty() && (binary_app_name.empty() || !check_entry(entry, binary_app_name).empty())) return "app_install: entry is a binary_app's plain relative path";
        if (!user.empty() && !control::valid_account(user, why)) return "app_install: user " + why;
        if (url.empty() == upload.empty()) return "app_install: exactly one of url and upload";
        std::string h, p, path;
        if (!url.empty() && !fetch::split_url(url, h, p, path)) return "app_install: url must be https://host/path without credentials";
        if (!url.empty() && !cfg.control.install) return "app_install: downloads are off ([control] install = false); upload the archive instead";
        if (!upload.empty() && !install::valid_upload_name(upload)) return "app_install: upload is not a plain file name";
        if (!req.get("sha256").empty() && !install::valid_sha256(req.get("sha256"))) return "app_install: sha256 must be 64 hex digits";
        const json::Value& strip = req["strip"];
        if (!strip.is_null() && (strip.type() != json::Value::Type::number || (strip.num() != -1 && strip.num() != 0 && strip.num() != 1)))
            return "app_install: strip must be -1, 0 or 1";
        std::string clean;
        for (const auto& sec : req["secrets"].items())
            if (!sec.is_string() || !archive::clean_path(sec.str(), clean, why) || clean != sec.str()) return "app_install: secrets must be clean relative paths";
        return "";
    }
    if (op == "file_copy") {
        const std::string site_root(req.get("site_root")), user(req.get("user")), from(req.get("from")), to(req.get("to"));
        if (why = site_dir("site_root"); !why.empty()) return "file_copy: " + why;
        if (!user.empty() && !control::valid_account(user, why)) return "file_copy: user " + why;
        std::string clean;
        for (const auto* which : {"from", "to"}) {
            const std::string v(req.get(which));
            if (!archive::clean_path(v, clean, why) || clean != v) return std::string("file_copy: ") + which + " must be a clean relative path below the site: " + (why.empty() ? "not normalised" : why);
        }
        if (from == to) return "file_copy: from and to are the same path";
        for (const char* flag : {"overwrite", "dry_run"})
            if (!req[flag].is_null() && req[flag].type() != json::Value::Type::boolean) return std::string("file_copy: ") + flag + " must be a boolean";
        for (const auto& sec : req["secrets"].items())
            if (!sec.is_string() || !archive::clean_path(sec.str(), clean, why) || clean != sec.str()) return "file_copy: secrets must be clean relative paths";
        return "";
    }
    if (op == "file_op" || op == "history_expire") {
        // F12 (docs/design-site-operations.md 3, 27.6): one operation on one site's tree, the paths
        // cleaned, the content bounded, the history's bounds; the helper finds the account from the
        // site's directory as for a copy, and keeps the history in root's own directory.
        const json::Value& h = req["history"];
        if (!h.is_null()) {
            if (!h.is_object() || h["versions"].type() != json::Value::Type::number || h["days"].type() != json::Value::Type::number || h["versions"].num() < 0 ||
                h["versions"].num() > 100 || h["days"].num() < 1 || h["days"].num() > 3650)
                return op + ": history must be {versions 0 to 100, days 1 to 3650}";
        }
        if (op == "history_expire") return "";
        const std::string user(req.get("user"));
        if (why = site_dir("site_root"); !why.empty()) return "file_op: " + why;
        if (!user.empty() && !control::valid_account(user, why)) return "file_op: user " + why;
        if (!control::valid_domain(req.get("site"))) return "file_op: site must be a site's host name";
        files::Op parsed;
        if (std::string bad = files::parse(req, parsed); !bad.empty()) return "file_op: " + bad;
        return "";
    }
    if (op == "credentials_tighten") {
        // A site's name only: the helper finds the site and what its rule flags on disk.
        if (!control::valid_domain(req.get("site"))) return "credentials_tighten: site must be a site's host name";
        return "";
    }
    if (op == "task_run") {
        // Names and parameters only: the helper looks the site up in the configuration on
        // disk and takes the command from the task table (task_run below).
        const std::string site(req.get("site")), task(req.get("task"));
        if (!control::valid_domain(site)) return "task_run: site must be a site's host name";
        if (task.empty() || task.size() > 64 || task.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos)
            return "task_run: task must be a task's name (lower-case letters, digits, _)";
        const json::Value& params = req["params"];
        if (!params.is_null() && !params.is_object()) return "task_run: params must be an object";
        for (const auto& m : params.members())
            if (m.first.empty() || m.first.size() > 64 || !m.second.is_string() || m.second.str().size() > 256) return "task_run: parameters are short strings";
        if (!req["dry_run"].is_null() && req["dry_run"].type() != json::Value::Type::boolean) return "task_run: dry_run must be a boolean";
        // The checksum a person approved for a site's binary (docs/design-site-operations.md 28.10), as the server's ledger holds it.
        if (const std::string a(req.get("approved_sha256")); !a.empty() && !sitebinary::valid_sha256(a)) return "task_run: approved_sha256 is 64 hex digits";
        return "";
    }
    if (op == "env_read" || op == "env_write") {
        // A site's name, and for a write the change; the helper finds the site on disk.
        if (!control::valid_domain(req.get("site"))) return op + ": site must be a site's host name";
        const json::Value& reveal = req["reveal"];
        if (!reveal.is_null() && (!reveal.is_array() || reveal.items().size() > 128)) return op + ": reveal must be a list of names";
        for (const auto& r : reveal.items())
            if (!r.is_string() || r.str().empty() || r.str().size() > 64 || r.str().find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos)
                return op + ": reveal names variables";
        if (op == "env_write") {
            appenv::Change change;
            if (std::string bad = appenv::parse_change(req, change); !bad.empty()) return "env_write: " + bad;
            if (!req["dry_run"].is_null() && req["dry_run"].type() != json::Value::Type::boolean) return "env_write: dry_run must be a boolean";
        }
        return "";
    }
    if (op == "auth_users_read" || op == "auth_users_write") {
        // A site's name, and for a write one user's change; the helper finds the site on disk,
        // checks it is managed and names the file from the main configuration's directory.
        if (!control::valid_domain(req.get("site"))) return op + ": site must be a site's host name";
#ifdef AGENSIO_HAS_AUTH
        if (op == "auth_users_write") {
            authusers::Change change;
            if (std::string bad = authusers::parse_change(req, change); !bad.empty()) return "auth_users_write: " + bad;
        }
        return "";
#else
        return op + ": this build has no password support";
#endif
    }
    if (op == "app_status" || op == "app_logs") {
        // A site's name, and for the journal how much; the helper finds the site on disk and
        // derives the unit from its account, so no unit name comes from the server.
        if (!control::valid_domain(req.get("site"))) return op + ": site must be a site's host name";
        const json::Value& lines = req["lines"];
        if (!lines.is_null() && (lines.type() != json::Value::Type::number || lines.num() < 1 || lines.num() > 1000)) return op + ": lines is 1 to 1000";
        const std::string since(req.get("since"));
        if (!since.empty() && (since.size() < 2 || since.size() > 5 || since.find_first_not_of("0123456789") != since.size() - 1 ||
                               std::string("smhd").find(since.back()) == std::string::npos))
            return op + ": since is a number and s, m, h or d (e.g. 3h)";
        return "";
    }
    if (op == "site_trash") {
        if (!control::valid_domain(req.get("site"))) return "site_trash: site must be a site's host name";
        return "";
    }
    if (op == "service") {
        // A site's name and what to do; the helper renders the units from the configuration on disk (F14, design 28.9).
        if (!control::valid_domain(req.get("site"))) return "service: site must be a site's host name";
        const std::string action(req.get("action"));
        if (action != "install" && action != "start" && action != "stop" && action != "restart" && action != "remove")
            return "service: action is install, start, stop, restart or remove";
        if (const std::string a(req.get("approved_sha256")); !a.empty() && !sitebinary::valid_sha256(a)) return "service: approved_sha256 is 64 hex digits";
        if (!req["dry_run"].is_null() && req["dry_run"].type() != json::Value::Type::boolean) return "service: dry_run must be a boolean";
        return "";
    }
    if (op == "site_restore" || op == "trash_delete") {
        if (!valid_trash_entry(req.get("entry"))) return op + ": entry must be a trash entry's name (<domain>-<date>-<time>)";
        return "";
    }
    if (op == "pools_apply") {  // the phases of docs/design-php-versions.md 6.1 and 6.2, and files whose pools stay as they are
        const std::string phase(req.get("phase"));
        if (!phase.empty() && phase != "full" && phase != "up" && phase != "start") return "pools_apply: phase must be full, up or start";
        for (const char* list : {"without", "running"})
            if (!req[list].is_null() && req[list].type() != json::Value::Type::array) return std::string("pools_apply: ") + list + " must be a list";
        return "";
    }
    if (op == "approval_check") {
        // A code and nothing else (docs/design-site-operations.md 27.5): the helper reads root's approver
        // files itself, and answers whose code it was, never a secret.
        const std::string code(req.get("code"));
        if (code.size() != 6 || code.find_first_not_of("0123456789") != std::string::npos) return "approval_check: code is six digits";
        return "";
    }
    if (op == "ping" || op == "env_check" || op == "app_check" || op == "trash_list" || op == "trash_expire" || op == "log_expire" ||
        op == "host_protection" || op == "php_runtimes" || op == "approvers_list")
        return "";
    return "unknown operation '" + op + "'";
}

bool reader_op(std::string_view op) noexcept {
    // Not the expiries (history_expire, trash_expire), which remove files, nor env_read and
    // auth_users_read, which may tighten a file's mode: they wait for the main helper.
    for (std::string_view r : {"approval_check", "approvers_list", "env_check", "app_check", "app_status", "app_logs", "host_protection", "php_runtimes", "trash_list"})
        if (op == r) return true;
    return false;
}

}  // namespace provision

#ifndef _WIN32

namespace {

// Runs a program by absolute path with a fixed argv and an empty environment; the
// combined output and the exit status come back. Never a shell. At most `cap` bytes of
// output are kept: the first ones, or with `keep_tail` the last (a journal's newest lines).
int run(const char* path, const std::vector<std::string>& args, std::string& output, std::size_t cap = 8192, bool keep_tail = false) {
    int pipefd[2];
    if (::pipe(pipefd) != 0) {
        output = std::strerror(errno);
        return -1;
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        output = std::strerror(errno);
        return -1;
    }
    if (pid == 0) {
        ::dup2(pipefd[1], 1);
        ::dup2(pipefd[1], 2);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(path));
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        const char* env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", nullptr};
        ::execve(path, argv.data(), const_cast<char**>(env));
        ::_exit(127);
    }
    ::close(pipefd[1]);
    char buf[512];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof buf);
        if (n <= 0) break;
        output.append(buf, static_cast<std::size_t>(n));
        if (!keep_tail && output.size() > cap) break;
        if (keep_tail && output.size() > 2 * cap) output.erase(0, output.size() - cap);
    }
    if (keep_tail && output.size() > cap) output.erase(0, output.size() - cap);
    ::close(pipefd[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

const char* find_binary(std::initializer_list<const char*> candidates) {
    for (const char* c : candidates)
        if (::access(c, X_OK) == 0) return c;
    return nullptr;
}

// server.user, by its name or by another name of its uid: never a site's account (0.1.0-alpha.156, the alpha.155 trial's
// F1). The server refuses it first and the hosting rules at load; the helper reads the configuration as it lies on disk.
bool is_server_account(const Config& cfg, const std::string& name, uid_t uid) {
    if (cfg.user.empty()) return false;
    if (name == cfg.user) return true;
    const struct passwd* sp = ::getpwnam(cfg.user.c_str());
    return sp && sp->pw_uid == uid;
}

// An account the helper may hand directories to: a system account with a nologin shell
// whose home is its state directory, i.e. one created for a site (by us or by hand), and
// never the server's own (server.user), whose home could be such a directory too.
bool site_account(const Config& cfg, const std::string& name, uid_t& uid, gid_t& gid, std::string& why) {
    const struct passwd* pw = ::getpwnam(name.c_str());
    if (!pw) {
        why = "account " + name + " does not exist";
        return false;
    }
    const std::string shell = pw->pw_shell ? pw->pw_shell : "";
    const std::string home = pw->pw_dir ? pw->pw_dir : "";
    const uid_t found_uid = pw->pw_uid;
    const gid_t found_gid = pw->pw_gid;
    if (is_server_account(cfg, name, found_uid)) {  // after the copies: getpwnam's buffer is shared
        why = "account " + server_user_refusal(name, cfg.user);
        return false;
    }
    if (const std::string other = not_a_site_account(cfg, name, home, shell); !other.empty()) {
        why = "account " + name + " " + other + "; only an account made for sites (nologin, home " + cfg.state_dir + "/NAME) can own a site";
        return false;
    }
    uid = found_uid;
    gid = found_gid;
    return true;
}

// Walks `dir` component by component without following symlinks, creating what is
// missing, and gives every directory from the first one below sites_root down to `dir`
// the layout owner:group 2750. A directory owned by anyone but root, the server or the
// owner is refused: that would hand another site's directory over.
bool lay_out(const Config& cfg, const std::string& dir, uid_t owner, gid_t group, uid_t server_uid, std::string& why) {
    const std::string root = provision::sites_root(cfg);
    int fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        why = std::strerror(errno);
        return false;
    }
    std::string so_far;
    std::size_t pos = 1;
    while (pos <= dir.size()) {
        const std::size_t next = dir.find('/', pos);
        const std::string part = dir.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        pos = next == std::string::npos ? dir.size() + 1 : next + 1;
        if (part.empty()) continue;
        so_far += "/" + part;
        const bool in_layout = so_far.size() > root.size() && so_far.compare(0, root.size(), root) == 0;
        int child = ::openat(fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0 && errno == ENOENT && in_layout) {
            if (::mkdirat(fd, part.c_str(), 0750) != 0 && errno != EEXIST) {
                why = "mkdir " + so_far + ": " + std::strerror(errno);
                ::close(fd);
                return false;
            }
            child = ::openat(fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (child < 0) {
            why = so_far + ": " + (errno == ELOOP || errno == ENOTDIR ? "is a symlink or not a directory; refused" : std::strerror(errno));
            ::close(fd);
            return false;
        }
        ::close(fd);
        fd = child;
        if (!in_layout) continue;
        struct stat st {};
        if (::fstat(fd, &st) != 0) {
            why = so_far + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
        if (st.st_uid != 0 && st.st_uid != server_uid && st.st_uid != owner) {
            why = so_far + " belongs to uid " + std::to_string(st.st_uid) + ", another site; refused";
            ::close(fd);
            return false;
        }
        if (::fchown(fd, owner, group) != 0 || ::fchmod(fd, 02750) != 0) {
            why = so_far + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
    }
    ::close(fd);
    return true;
}

// Which account installs: the site's user when the site has one, else the owner of the
// site's directory, and in both cases only a site account or the server's own account.
// Root, a login account or another site's account is refused before anything runs. The
// site's directory is what is looked at, not the target: a plugin's directory may not
// exist yet (create_path), and the child checks every component on its own walk.
bool install_account(const Config& cfg, const std::string& site_root, const std::string& user, uid_t& uid, gid_t& gid, std::string& why) {
    struct stat st {};
    if (::lstat(site_root.c_str(), &st) != 0) {
        why = "site directory " + site_root + ": " + std::strerror(errno);
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        why = "site directory " + site_root + " is not a directory (or is a symlink); refused";
        return false;
    }
    if (!user.empty()) {
        if (!site_account(cfg, user, uid, gid, why)) return false;
        if (st.st_uid != uid) {
            why = "site directory " + site_root + " belongs to uid " + std::to_string(st.st_uid) + ", not to " + user + "; refused";
            return false;
        }
        return true;
    }
    if (st.st_uid == 0) {
        why = "site directory " + site_root + " belongs to root; give it to a site account (or the server's account) first";
        return false;
    }
    const struct passwd* pw = ::getpwuid(st.st_uid);
    if (!pw) {
        why = "site directory " + site_root + " belongs to unknown uid " + std::to_string(st.st_uid);
        return false;
    }
    const std::string owner = pw->pw_name;
    if (owner == cfg.user) {
        uid = pw->pw_uid;
        gid = pw->pw_gid;
        return true;
    }
    return site_account(cfg, owner, uid, gid, why);
}

// Closes every descriptor from 3 up but these, however high (a host can have more listeners and site logs than 1,024); the
// second may be -1.
void close_all_but(int keep, int other = -1) {
    const int low = std::min(keep, other), high = std::max(keep, other);
    const auto between = [](int first, unsigned last) {
#if defined(__linux__) && defined(SYS_close_range)
        if (static_cast<unsigned>(first) > last || ::syscall(SYS_close_range, static_cast<unsigned>(first), last, 0u) == 0) return;
#endif
        struct rlimit rl {};
        const unsigned top = ::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY ? static_cast<unsigned>(rl.rlim_cur) : 1u << 20;
        for (unsigned i = static_cast<unsigned>(first); i <= last && i < top; ++i) ::close(static_cast<int>(i));
    };
    if (low > 3) between(3, static_cast<unsigned>(low - 1));
    if (high > 3) between(std::max(low + 1, 3), static_cast<unsigned>(high - 1));
    between(std::max(high + 1, 3), ~0u);
}

// Runs `work` in a child that has become the given account (setgroups, setgid, setuid,
// root not regainable); the reply comes back through a pipe as one JSON line. Bounded
// by a deadline. `extra_fd` (an upload) is closed in the parent afterwards.
json::Value run_as_account(uid_t uid, gid_t gid, int extra_fd, const std::function<json::Value()>& work,
                           std::chrono::seconds limit = std::chrono::minutes(20)) {
    json::Value reply = json::Value::object();
    int pipefd[2];
    if (::pipe(pipefd) != 0) {
        if (extra_fd >= 0) ::close(extra_fd);
        return reply.set("ok", false).set("error", std::string("pipe: ") + std::strerror(errno));
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        if (extra_fd >= 0) ::close(extra_fd);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return reply.set("ok", false).set("error", std::string("fork: ") + std::strerror(errno));
    }
    if (pid == 0) {
        close_all_but(pipefd[1], extra_fd);  // the line to the server and the one to the process that starts scripts are root's
        ::umask(0);  // the extractor and the copy set exact modes; nothing else is created here
        json::Value out = json::Value::object();
        if (::setgroups(0, nullptr) != 0 || ::setgid(gid) != 0 || ::setuid(uid) != 0 || ::setuid(0) == 0 || ::geteuid() != uid)
            out.set("ok", false).set("error", std::string("cannot become uid ") + std::to_string(uid) + ": " + std::strerror(errno));
        else
            out = work();
        const std::string text = out.dump() + "\n";
        (void)!::write(pipefd[1], text.data(), text.size());
        ::_exit(0);
    }
    ::close(pipefd[1]);
    if (extra_fd >= 0) ::close(extra_fd);
    std::string in;
    char buf[4096];
    const auto deadline = std::chrono::steady_clock::now() + limit;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) {
            ::kill(pid, SIGKILL);
            reply.set("ok", false).set("error", "the operation did not finish within " + std::to_string(limit.count() / 60) + " minutes; stopped");
            break;
        }
        struct pollfd pfd {pipefd[0], POLLIN, 0};
        const int pr = ::poll(&pfd, 1, static_cast<int>(std::min<long long>(left, 60000)));
        if (pr == 0) continue;
        if (pr < 0 && errno == EINTR) continue;
        const ssize_t n = ::read(pipefd[0], buf, sizeof buf);
        if (n <= 0) break;
        in.append(buf, static_cast<std::size_t>(n));
        if (in.size() > (4u << 20)) break;  // a task's answer carries up to 64 KB of output, escaped
    }
    ::close(pipefd[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (reply["ok"].is_null()) {
        std::string err;
        const std::size_t nl = in.find('\n');
        if (nl == std::string::npos || !json::parse(in.substr(0, nl), reply, err))
            reply = json::Value::object().set("ok", false).set("error", "the process ended without a result" + (WIFSIGNALED(status) ? std::string(" (signal ") + std::to_string(WTERMSIG(status)) + ")" : ""));
    }
    return reply;
}

// app_install: the site's account installs an archive (install::execute) in a child.
json::Value app_install(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    const std::string target(req.get("target")), user(req.get("user")), upload(req.get("upload")), site_root(req.get("site_root"));
    uid_t uid = 0;
    gid_t gid = 0;
    std::string why;
    if (!install_account(cfg, site_root, user, uid, gid, why)) return reply.set("ok", false).set("error", why);
    if (uid == 0) return reply.set("ok", false).set("error", "refusing to install as root");
    // ruby_check: the Ruby of [control] runtimes in root's file on disk, held to the
    // interpreter rule here, so the install child asks a trusted program for its version.
    std::string ruby, node;
    for (const char* runtime : {"ruby", "node"})
        if (req[std::string(runtime) + "_check"].boolean()) {
            try {
                const Config fresh = load_config(cfg.config_path);
                std::string canonical;
                bool missing = false;
                if (tasks::trusted_program(runtime_dir(fresh.control, runtime) + "/" + runtime, provision::sites_root(cfg), canonical, missing).empty())
                    (std::string_view(runtime) == "ruby" ? ruby : node) = canonical;
            } catch (const std::exception&) {
            }
        }
    int upload_fd = -1;
    if (!upload.empty()) {
        // Root opens it, in a folder of the server's account: neither the folder nor the file may be a link.
        const rootpath::Fd dir = rootpath::open_dir(provision::uploads_dir(cfg), false, why);
        rootpath::Fd file = dir ? rootpath::open_file(dir, upload, O_RDONLY, why) : rootpath::Fd();
        if (!file) return reply.set("ok", false).set("error", "upload " + upload + ": " + (why.empty() ? std::strerror(ENOENT) : why));
        upload_fd = file.release();
    }
    // The site's PHP as its own php-fpm runs it (docs/design-php-versions.md 7), asked here as root before
    // the child drops to the account: the version from the helper's own discovery, never a caller's path.
    php::Loaded php_loaded;
    if (const std::string v(req.get("php_version")); !v.empty()) {
        try {
            const Config fresh = load_config(cfg.config_path);
            const std::vector<php::Runtime> runtimes = php::discover(fresh, php::system_fs());  // kept: `rt` points into it
            if (const php::Runtime* rt = php::find(runtimes, v))
                php_loaded = php::loaded(*rt, [&](const std::string& path, const std::vector<std::string>& args, std::string& o) { return run(path.c_str(), args, o, 64 * 1024); });
            if (php_loaded.exact.empty()) php_loaded.exact = v;
        } catch (const std::exception&) {
            php_loaded.exact = v;
        }
    }
    return run_as_account(uid, gid, upload_fd, [&] {
        install::Request r;
        r.php_app = std::string(req.get("php_app"));
        r.php_version = php_loaded.exact;
        r.php_modules = php_loaded.modules;
        r.php_modules_known = php_loaded.known;
        r.ignore_requirements = req["ignore_requirements"].boolean();
        r.site_root = site_root;
        r.target = target;
        r.create_path = req["create_path"].boolean();
        r.dry_run = req["dry_run"].boolean();
        r.url = std::string(req.get("url"));
        r.upload_fd = upload_fd;
        r.upload_name = upload;
        r.sha256 = std::string(req.get("sha256"));
        r.strip = req["strip"].is_null() ? -1 : static_cast<int>(req["strip"].num());
        r.allow_private = cfg.control.install_private;
        r.ca_file = cfg.control.install_ca;
        r.ruby = ruby;
        r.node = node;
        r.binary_app = std::string(req.get("binary_app"));
        r.entry = std::string(req.get("entry"));
        for (const auto& sec : req["secrets"].items()) r.secrets.push_back(sec.str());
        return install::execute(r);
    });
}

// A PHP version's master rereads its pools (docs/design-php-versions.md 6.1): `systemctl reload` of its
// unit; without one or without systemd (Alpine, a build root named, a container), SIGUSR2 to the master
// whose pid file its own php-fpm.conf names, once /proc says that process runs this version's binary. A
// master that is not running is not an error here: its pools are read when it starts (a switch of a live
// site was refused by the preflight before it came to this).
enum class Reload { sent, not_running, failed };
Reload reload_runtime(const php::Runtime& r, std::string& why) {
    const std::string sc = php::systemctl();
    const char* systemctl = sc.empty() ? nullptr : sc.c_str();
    if (!r.unit.empty() && systemctl) {
        const php::Exec exec = [](const std::string& path, const std::vector<std::string>& args, std::string& o) { return run(path.c_str(), args, o); };
        const std::string state = php::unit_state(r, exec, systemctl);
        if (state == "inactive" || state == "failed" || state == "deactivating") {
            why = r.unit + " is " + state;
            return Reload::not_running;
        }
        std::string o;
        if (run(systemctl, {"reload", r.unit}, o) == 0) return Reload::sent;
        why = "could not reload " + r.unit + " (" + o + ")";
        return Reload::failed;
    }
    std::ifstream conf(r.conf);
    const std::string text((std::istreambuf_iterator<char>(conf)), {});
    const std::string file = php::pid_file(text);
    if (file.empty()) {
        why = r.conf + " names no absolute pid file in [global], so its master cannot be found: " + reload_command(r);
        return Reload::failed;
    }
    std::ifstream pf(file);
    long pid = 0;
    if (!(pf >> pid) || pid <= 1 || ::kill(static_cast<pid_t>(pid), 0) != 0) {
        why = "no master in " + file;
        return Reload::not_running;
    }
    std::error_code ec;
    const fs::path exe = fs::read_symlink("/proc/" + std::to_string(pid) + "/exe", ec);
    const fs::path want = fs::weakly_canonical(r.fpm, ec);
    if (exe.empty() || exe != want) {
        why = "pid " + std::to_string(pid) + " in " + file + " is not " + r.fpm + "; not signalled";
        return Reload::failed;
    }
    if (::kill(static_cast<pid_t>(pid), SIGUSR2) != 0) {
        why = "cannot signal php-fpm " + r.version + " (pid " + std::to_string(pid) + "): " + std::strerror(errno);
        return Reload::failed;
    }
    return Reload::sent;
}

// Whether a pool's unix socket takes a connection: its master listens there.
bool socket_accepts(const std::string& path) {
    sockaddr_un a{};
    if (path.size() >= sizeof a.sun_path) return false;
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    const bool ok = ::connect(fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0;
    ::close(fd);
    return ok;
}

// pools_apply (docs/design-php-versions.md 5, 6.1, 6.2): the configuration on disk read again, the hosting
// rules, then every version's pool directory as it assigns them, each changed one tested by its own php-fpm
// and put back when refused, and the versions that changed reloaded. Phase "full" (the default) writes and
// removes; "up" writes and removes nothing, then waits for each written pool's socket, and puts a
// file back (and reloads its version again) when it does not come up, that site refused and no other; "start" is "full"
// plus the wait. `without`: the site files the server set aside, whatever for, which this reading may not see (a log, a
// certificate, a pool that did not come up): nothing of theirs is written. `running`: what the sites it serves now run their
// code in (pools VERSION/NAME, the sockets of CGI accounts), never taken away: after a refused reload the files say otherwise.
// Also the process that starts the CGI scripts, for the accounts of that configuration (docs/design-cgi.md): "up" adds
// those that are new and keeps the others.
json::Value pools_apply(const json::Value& req, const Config& cfg, cgi::Starter& scripts) {
    json::Value reply = json::Value::object();
    const std::string phase = req.get("phase").empty() ? std::string("full") : std::string(req.get("phase"));
    const auto t0 = std::chrono::steady_clock::now();
    try {
        // A site that breaks a hosting rule is left out (design section 26, C2); the server's own account and
        // the main file's sites still refuse it.
        Config fresh = load_config(cfg.config_path, nullptr, true);  // as the server would start
        const auto errors = isolate_hosting(fresh, system_facts(), nullptr);
        if (!errors.empty()) return reply.set("ok", false).set("error", "hosting rules: " + errors.front());
        for (const auto& f : req["without"].items())
            if (std::erase_if(fresh.sites, [&](const SiteConfig& s) { return s.source == f.str() && s.source != fresh.config_path.string(); }))
                fresh.held_back.push_back({std::string(f.str()), "set aside by the server", true});
        std::set<std::string> running;
        const bool told = req["running"].is_array();  // a start does not say: then nothing goes while a file is set aside
        for (const auto& name : req["running"].items()) running.emplace(name.str());
        const auto runtimes = php::discover(fresh, php::system_fs());
        const php::Exec exec = [&](const std::string& path, const std::vector<std::string>& args, std::string& o) { return run(path.c_str(), args, o); };
        std::ostringstream log;
        PoolsOutcome po = write_pools(fresh, runtimes, false, log, [&](const php::Runtime& r) { return test_runtime(r, exec); }, phase != "up", told ? &running : nullptr);
        bool failed = po.rc == 1;
        std::string text = log.str();
        std::string started, refused;
        if (!scripts.apply(fresh, cgi::folder(cfg), phase != "up" && (told || fresh.held_back.empty()) ? &running : nullptr, started, refused)) {
            text += "error: " + refused + "\n";
            failed = po.other = true;
        }
        if (!started.empty()) reply.set("cgi", started);
        std::vector<std::string> reloaded;
        std::vector<PoolsOutcome::Written> down;  // did not come up: that site's, no other's
        const auto not_up = [&](const PoolsOutcome::Written& w, const std::string& why) {
            down.push_back(w);
            po.refused.emplace(w.source, why);
            failed = true;
        };
        for (const auto& v : po.changed) {
            const php::Runtime* r = php::find(runtimes, v);
            if (!r) continue;
            std::string why;
            switch (reload_runtime(*r, why)) {
            case Reload::sent:
                reloaded.push_back(v);
                text += "reloaded PHP " + v + "'s php-fpm" + (r->unit.empty() ? std::string(" (SIGUSR2 to its master)") : " (" + r->unit + ")") + "\n";
                break;
            case Reload::not_running:
                text += "PHP " + v + "'s php-fpm is not running (" + why + "): its pools are read when it starts" +
                        (r->unit.empty() ? std::string() : "; as root: systemctl enable --now " + r->unit) + "\n";
                break;
            case Reload::failed:
                text += "error: " + why + "\n";
                failed = true;
                for (const auto& w : po.written)
                    if (w.version == v) not_up(w, "the PHP pool of its site does not come up: " + why);
                if (down.empty() || down.back().version != v) po.other = true;
                break;
            }
        }
        // The wait: a reload brings a new pool up once its master's children finished what they were
        // doing (process_control_timeout), so at most 30 s for all of them.
        json::Value waited = json::Value::array();
        if (phase != "full") {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            for (const auto& w : po.written) {
                const std::string &v = w.version, &sock = w.socket;
                if (std::find(reloaded.begin(), reloaded.end(), v) == reloaded.end()) continue;
                const auto w0 = std::chrono::steady_clock::now();
                bool up = socket_accepts(sock);
                while (!up && std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                    up = socket_accepts(sock);
                }
                const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - w0).count();
                waited.push(json::Value::object().set("version", v).set("socket", sock).set("up", up).set("ms", ms));
                if (!up) {
                    const std::string why = sock + " did not come up within 30 s of PHP " + v + "'s reload";
                    text += "error: " + why + "\n";
                    not_up(w, why);
                }
            }
        }
        if (phase == "up") {  // the site never leaves its old pool: its file as it was
            std::set<std::string> again;
            std::ostringstream back;
            for (const auto& w : down) {
                restore_pool(po, w.file, back);
                again.insert(w.version);
            }
            text += back.str();
            std::string why;
            for (const auto& v : again)
                if (const php::Runtime* r = php::find(runtimes, v)) reload_runtime(*r, why);
        }
        json::Value versions = json::Value::array();
        for (const auto& v : reloaded) versions.push(v);
        const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        reply.set("ok", !failed).set("output", text).set("phase", phase).set("reloaded", std::move(versions)).set("waited", std::move(waited)).set("seconds", secs);
        // The site files whose own pools could not be placed; `other`: something failed besides.
        json::Value refusals = json::Value::array();
        for (const auto& [file, error] : po.refused) refusals.push(json::Value::object().set("file", file).set("error", error));
        reply.set("refused", std::move(refusals)).set("other", po.other);
        if (failed) {  // the first thing that could not be done; the output has the rest
            const std::size_t at = text.find("error: ");
            reply.set("error", at == std::string::npos ? std::string("agensio pools failed") : text.substr(at + 7, text.find('\n', at) - at - 7));
        }
    } catch (const std::exception& e) {
        reply.set("ok", false).set("error", e.what());
    }
    return reply;
}

// file_copy (F9b): the site's account copies one of the site's files to another path of
// the same site (install::copy_file) in a child; narrower than app_install in every way.
json::Value file_copy(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    const std::string site_root(req.get("site_root")), user(req.get("user"));
    uid_t uid = 0;
    gid_t gid = 0;
    std::string why;
    if (!install_account(cfg, site_root, user, uid, gid, why)) return reply.set("ok", false).set("error", why);
    if (uid == 0) return reply.set("ok", false).set("error", "refusing to copy as root");
    return run_as_account(uid, gid, -1, [&] {
        install::CopyRequest r;
        r.site_root = site_root;
        r.from = std::string(req.get("from"));
        r.to = std::string(req.get("to"));
        r.overwrite = req["overwrite"].boolean();
        r.dry_run = req["dry_run"].boolean();
        r.max_bytes = cfg.control.upload_max;
        for (const auto& sec : req["secrets"].items()) r.secrets.push_back(sec.str());
        return install::copy_file(r);
    });
}

// file_op (F12): one operation on a site's tree. The history's part (keep, list, restore) runs here,
// as root, in <sites_root>/.history (root's alone); the account's part in a child after the drop, as
// a copy does; the account comes from the site's directory, never root.
json::Value file_op(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    files::Op op;
    if (std::string bad = files::parse(req, op); !bad.empty()) return reply.set("ok", false).set("error", bad);
    uid_t uid = 0;
    gid_t gid = 0;
    std::string why;
    if (!install_account(cfg, op.site_root, std::string(req.get("user")), uid, gid, why)) return reply.set("ok", false).set("error", why);
    if (uid == 0) return reply.set("ok", false).set("error", "refusing to change files as root");
    files::Context ctx;
    ctx.place.hist_dir = history::dir_of(provision::sites_root(cfg));
    ctx.place.hist_owner = 0;
    ctx.place.domain = std::string(req.get("site"));
    ctx.place.site_root = op.site_root;
    ctx.place.site_uid = uid;
    if (req["history"].is_object()) {
        ctx.place.settings.versions = static_cast<int>(req["history"]["versions"].num());
        ctx.place.settings.days = static_cast<int>(req["history"]["days"].num());
    }
    return files::run(op, ctx, [&](const std::function<json::Value()>& work) { return run_as_account(uid, gid, -1, work, std::chrono::minutes(5)); });
}

// The account's home, <state_dir>/<account> (useradd gave it; for an account without a PHP
// pool nothing created it), and its tmp/, for the programs a task runs (gem and bundler
// write below HOME): created 0700 as the account when missing. An existing one must be a
// directory the account owns; one this call did not create is never handed over.
bool ensure_home(const Config& cfg, const std::string& name, uid_t uid, gid_t gid, std::string& why) {
    const int sfd = ::open(cfg.state_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        why = "state directory " + cfg.state_dir + ": " + std::strerror(errno);
        return false;
    }
    auto own = [&](int parent, const std::string& leaf, const std::string& path) {
        bool created = false;
        if (::mkdirat(parent, leaf.c_str(), 0700) == 0) created = true;
        else if (errno != EEXIST) {
            why = "mkdir " + path + ": " + std::strerror(errno);
            return -1;
        }
        const int fd = ::openat(parent, leaf.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            why = path + ": " + (errno == ELOOP || errno == ENOTDIR ? std::string("a symlink or not a directory; refused") : std::strerror(errno));
            return -1;
        }
        struct stat st {};
        if (created && ::fchown(fd, uid, gid) != 0) {
            why = path + ": " + std::strerror(errno);
            ::close(fd);
            return -1;
        }
        if (::fstat(fd, &st) != 0 || st.st_uid != uid) {
            why = path + " belongs to uid " + std::to_string(st.st_uid) + ", not to " + name + "; refused";
            ::close(fd);
            return -1;
        }
        return fd;
    };
    const int hfd = own(sfd, name, cfg.state_dir + "/" + name);
    ::close(sfd);
    if (hfd < 0) return false;
    const int tfd = own(hfd, "tmp", cfg.state_dir + "/" + name + "/tmp");
    ::close(hfd);
    if (tfd < 0) return false;
    ::close(tfd);
    return true;
}

// env_read and env_write: a site's application environment (services/appenv.*), the file
// root's under <config dir>/env/. The site comes from the configuration on disk and must be
// one agensio runs an application for (app = "rails" or "proxy"); its first host name
// names the file, so an alias reaches the same one.
json::Value env_op(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    const std::string dir = appenv::dir_of(cfg.config_path);
    // A Laravel site (2026-11-04, the Laravel answer): its own .env where env_file says, root's with
    // the group PHP runs the site's pool as, 0640; the account and the group from the system, the path
    // from the site on disk, nothing of either from the server.
    if (schedule_app(site->app)) {
        if (site->env_file.empty())
            return fail("site " + name + " names no env_file: site_update with env_file (shared/.env beside the releases, or .env), the file the application reads");
        const std::string project = site->project_root.empty() ? site->root : site->project_root;
        uid_t uid = 0;
        gid_t gid = 0;
        std::string why;
        if (!install_account(cfg, project, site->user, uid, gid, why)) return fail(why);
        if (uid == 0) return fail("the site runs as root; its .env is not written for it");
        if (why = account_refusal(fresh, *site, system_facts(), "application"); !why.empty()) return fail(why);
        if (!site->group.empty()) {
            const struct group* g = ::getgrnam(site->group.c_str());
            if (!g) return fail("the site's group " + site->group + " does not exist");
            gid = g->gr_gid;
        }
        const std::string fkey = appenv::fingerprint_key_of(dir, 0);
        if (req.get("op") == "env_read") {
            std::vector<std::string> reveal;
            for (const auto& r : req["reveal"].items()) reveal.emplace_back(r.str());
            return dotenv::read_file(project, site->env_file, fkey, reveal, uid).set("site", site->server_names.front()).set("dotenv", true);
        }
        appenv::Change change;
        if (std::string bad = appenv::parse_change(req, change); !bad.empty()) return fail(bad);
        return dotenv::write_file(project, site->env_file, 0, gid, change, uid, req["dry_run"].boolean()).set("site", site->server_names.front()).set("dotenv", true);
    }
    if (!proxy_app(site->app)) return fail("site " + name + " has app = \"" + site->app + "\"; a site's environment is for applications agensio runs (rails, redmine, django, wagtail, node, proxy) and Laravel sites");
    const std::string key = site->server_names.front();
    if (req.get("op") == "env_read") {
        // Names, lengths and fingerprints; a value only when named in reveal (the owner's
        // decision of 2026-09-27: a secret leaves the helper only when asked for).
        std::vector<std::string> reveal;
        for (const auto& r : req["reveal"].items()) reveal.emplace_back(r.str());
        return appenv::describe(dir, key, 0, reveal);
    }
    appenv::Change change;
    if (std::string bad = appenv::parse_change(req, change); !bad.empty()) return fail(bad);
    if (std::string bad = appenv::check_change_for_app(site->app, change); !bad.empty()) return fail(bad);
    return appenv::apply(dir, key, 0, change, req["dry_run"].boolean(), site->app).set("site", key);
}

#ifdef AGENSIO_HAS_AUTH
// auth_users_read and auth_users_write (2026-10-09, design section 25, step 4b): a managed site's
// password users, the file root's with the server's group, 0640, under <config dir>/auth/ (a
// 0750 directory of root's): the server reads it after its privilege drop, the site's account
// neither reads nor replaces it. The site comes from the configuration on disk and must be one
// the control plane manages; its first host name names the file, the main configuration's
// directory holds it, and whether a rule reads it (its last user kept) is worked out here too,
// so nothing of the path or the policy comes from the server.
json::Value auth_users_op(const json::Value& req, const Config& cfg) {
    auto fail = [](std::string why) { return json::Value::object().set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    const std::string key = site->server_names.front();
    control::SiteSpec spec;
    if (!control::read_managed(control::site_file(fresh, key), spec)) return fail("site " + key + " is not managed by the control plane (hand-written or edited)");
    const std::string dir = authusers::dir_of(cfg.config_path);
    if (req.get("op") == "auth_users_read") return authusers::describe(dir, key, 0, std::time(nullptr));
    // The group the server runs as ([server] group, else its account's), which reads the file.
    unsigned group = 0;
    if (!fresh.group.empty()) {
        const struct group* gr = ::getgrnam(fresh.group.c_str());
        if (!gr) return fail("the server's group " + fresh.group + " does not exist");
        group = gr->gr_gid;
    } else if (!fresh.user.empty()) {
        const struct passwd* pw = ::getpwnam(fresh.user.c_str());
        if (!pw) return fail("the server's account " + fresh.user + " does not exist");
        group = pw->pw_gid;
    }
    authusers::Change change;
    if (std::string bad = authusers::parse_change(req, change); !bad.empty()) return fail(bad);
    return authusers::apply(dir, key, 0, group, change, authusers::used_by(fresh, authusers::file_of(dir, key)));
}
#endif

// app_status and app_logs: a Rails site's application service (the unit site_service_unit
// renders, agensio-app-<user>.service), read-only, root running systemctl and journalctl
// by absolute path with fixed arguments (2026-09-27 report: when Puma did not come up, its
// cause was in a journal no tool could read). The unit comes from the site's account in the
// configuration on disk, never from the request.
// The state of every unit in `units` from one `systemctl show` (health asks for all of a
// server's Rails sites at once and must not fork per site): {unit: {property: value}}, or
// null with `why` when systemctl is missing.
json::Value unit_states(const std::vector<std::string>& units, std::string& why) {
    const char* systemctl = find_binary({"/usr/bin/systemctl", "/bin/systemctl"});
    if (!systemctl) {
        why = "systemctl not available on this host";
        return json::Value(nullptr);
    }
    std::vector<std::string> args{"show"};
    args.insert(args.end(), units.begin(), units.end());
    for (const char* a : {"--no-pager", "-p",
                          "Id,LoadState,ActiveState,SubState,Result,MainPID,ExecMainStatus,ExecMainCode,ActiveEnterTimestamp,InactiveEnterTimestamp,MemoryCurrent,NRestarts,UnitFileState,"
                          "FragmentPath,LastTriggerUSec,NextElapseUSecRealtime"})
        args.emplace_back(a);
    std::string out;
    run(systemctl, args, out, 16384 * (units.size() + 1));
    // Blocks of NAME=value lines separated by a blank line, one per unit, each with its Id.
    json::Value states = json::Value::object();
    json::Value block = json::Value::object();
    auto close_block = [&] {
        const std::string id(block.get("Id"));
        if (std::find(units.begin(), units.end(), id) != units.end()) states.set(id, std::move(block));
        block = json::Value::object();
    };
    std::size_t p = 0;
    while (p < out.size()) {
        std::size_t nl = out.find('\n', p);
        if (nl == std::string::npos) nl = out.size();
        const std::string line = out.substr(p, nl - p);
        p = nl + 1;
        if (line.empty()) {
            close_block();
            continue;
        }
        const std::size_t eq = line.find('=');
        if (eq != std::string::npos && eq > 0) block.set(line.substr(0, eq), tasks::clean_text(line.substr(eq + 1)));
    }
    close_block();
    if (states.members().empty()) {  // no block at all: systemctl's own words (no systemd as init, no bus)
        const std::string first = tasks::clean_text(out.substr(0, out.find('\n')));
        why = "systemctl show answered nothing usable" + (first.empty() ? std::string() : ": " + first);
        return json::Value(nullptr);
    }
    return states;
}

// A small regular file read as root without following a symlink: its text, or "" (missing, too big,
// not a regular file).
std::string read_small_file(const std::string& path, std::size_t max) {
    const rootpath::Fd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st {};
    std::string text;
    if (fd && ::fstat(fd.get(), &st) == 0 && S_ISREG(st.st_mode)) (void)rootpath::read_text(fd, max, text);
    return text;
}

// The cron lines that run a Laravel site's scheduler (2026-11-04, the Laravel answer: the agent
// must know one exists before it makes another): the account's own crontab, /etc/crontab and
// /etc/cron.d, a line not a comment that runs schedule:run and names the site's project directory (in
// the account's own crontab, any such line when the account has no other Laravel site). Named by file
// and line number only, never by text: a cron line may carry a secret.
json::Value cron_lines(const std::string& project, const std::string& account, bool account_alone) {
    json::Value out = json::Value::array();
    auto scan = [&](const std::string& file, bool own) {
        const std::size_t left = 16 - std::min<std::size_t>(16, out.items().size());
        for (std::size_t no : control::scheduler_cron_lines(read_small_file(file, 64 * 1024), project, own && account_alone, left))
            out.push(json::Value::object().set("file", file).set("line", static_cast<double>(no)));
    };
    std::string why;
    if (control::valid_account(account, why)) {
        scan("/var/spool/cron/crontabs/" + account, true);  // Debian, Ubuntu
        scan("/var/spool/cron/" + account, true);           // RHEL, Fedora
    }
    scan("/etc/crontab", false);
    if (DIR* d = ::opendir("/etc/cron.d")) {
        std::vector<std::string> names;
        while (const struct dirent* e = ::readdir(d))
            if (e->d_name[0] != '.' && names.size() < 64) names.emplace_back(e->d_name);
        ::closedir(d);
        std::sort(names.begin(), names.end());
        for (const auto& n : names) scan("/etc/cron.d/" + n, false);
    }
    return out;
}

// A Laravel site's scheduler as root sees it: agensio's two units (from one systemctl show the caller
// made), whether their installed text is still what site_service_unit renders now, and the cron lines
// that run schedule:run for the site.
json::Value schedule_view(const Config& fresh, const SiteConfig& site, const json::Value& states) {
    const std::string name = site.server_names.front();
    const std::string timer = schedule_unit_name(name, true), service = schedule_unit_name(name, false);
    const json::Value& ts = states[timer];
    const json::Value& ss = states[service];
    json::Value v = json::Value::object().set("timer_unit", timer).set("service_unit", service).set("timer", ts).set("service", ss);
    const bool installed = std::string(ts.get("LoadState")) == "loaded";
    v.set("installed", installed).set("enabled", std::string(ts.get("UnitFileState")) == "enabled").set("active", std::string(ts.get("ActiveState")) == "active");
    if (installed) {
        // The text installed against the render: a moved binary or control socket, a renamed account.
        const json::Value render = control::service_unit(site, fresh);
        bool matches = render["ok"].boolean();
        for (const auto& u : render["units"].items()) {
            if (u.get("name") != timer && u.get("name") != service) continue;  // a Laravel Rust or Go site's server and queue units are not the scheduler's
            const json::Value& st = states[std::string(u.get("name"))];
            const std::string frag(st.get("FragmentPath"));
            const bool system_dir = frag.starts_with("/etc/systemd/system/") || frag.starts_with("/usr/lib/systemd/system/") || frag.starts_with("/lib/systemd/system/");
            matches = matches && system_dir && read_small_file(frag, 16 * 1024) == u.get("unit");
        }
        v.set("matches_render", matches);
    }
    const std::string project = site.project_root.empty() ? site.root : site.project_root;
    std::size_t laravel_of_account = 0;
    for (const auto& o : fresh.sites)
        if (site_scheduler(o) && o.user == site.user) ++laravel_of_account;
    v.set("cron", site.user.empty() ? json::Value::array() : cron_lines(project, site.user, laravel_of_account <= 1));
    return v;
}

// app_check: health's pass, every Rails site with its own account in the configuration on
// disk and its unit's state. {"ok", "services": [{"site", "unit", "state"}]}.
json::Value app_check(const Config& cfg) {
    json::Value reply = json::Value::object();
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return reply.set("ok", false).set("error", std::string("the configuration on disk does not load: ") + e.what());
    }
    struct Watched {
        std::string site, unit, kind;
    };
    std::vector<Watched> sites;
    std::vector<std::string> units;
    std::vector<const SiteConfig*> laravel;  // the Laravel sites, whose scheduler is looked at too (the Laravel answer)
    for (const auto& s : fresh.sites) {
        std::string why;
        if (s.server_names.empty()) continue;
        if (schedule_app(s.app) && control::valid_domain(s.server_names.front())) {
            if (const tasks::Row* row = tasks::find(s.app, "schedule_run")) {
                std::error_code ec;
                const control::TaskSetup ts = control::task_setup(fresh, s, *row);
                if (std::filesystem::symlink_status(std::filesystem::path(ts.dir) / "artisan", ec).type() == std::filesystem::file_type::regular) {
                    laravel.push_back(&s);
                    units.push_back(schedule_unit_name(s.server_names.front(), true));
                    units.push_back(schedule_unit_name(s.server_names.front(), false));
                }
            }
            continue;
        }
        // A Laravel Rust or Go site's scheduler (docs/design-site-operations.md 28.5), beside its server's unit below.
        if (site_scheduler(s) && !s.entry.empty() && control::valid_domain(s.server_names.front())) {
            laravel.push_back(&s);
            units.push_back(schedule_unit_name(s.server_names.front(), true));
            units.push_back(schedule_unit_name(s.server_names.front(), false));
        }
        if (!service_app(s.app) || s.user.empty() || !control::valid_account(s.user, why)) continue;
        for (const auto& unit : app_unit_names(s)) {
            sites.push_back({s.server_names.front(), unit, unit.starts_with("agensio-queue-") ? "queue" : "server"});
            if (std::find(units.begin(), units.end(), unit) == units.end()) units.push_back(unit);
        }
    }
    // A Laravel Rust or Go site's binary as it lies on disk (docs/design-site-operations.md 28.10): its identity, found as root
    // without following a link and without opening it (fstatat), for health to compare with the ledger of approved ones.
    json::Value binaries = json::Value::array();
    for (const auto& s : fresh.sites) {
        if (!binary_app(s.app) || s.entry.empty() || s.user.empty() || s.server_names.empty() || !check_entry(s.entry, s.app).empty()) continue;
        const struct passwd* pw = ::getpwnam(s.user.c_str());
        const std::string site_root = s.project_root.empty() ? s.root : s.project_root;
        const int rfd = pw ? ::open(site_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        if (rfd < 0) continue;
        std::string dir, leaf, err;
        install::split_leaf(s.entry, dir, leaf);
        bool missing = false;
        const int dfd = dir.empty() ? ::dup(rfd) : install::walk_dirs_owned(rfd, site_root, dir, pw->pw_uid, err, missing);
        ::close(rfd);
        struct stat st {};
        const bool exists = dfd >= 0 && ::fstatat(dfd, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
        if (dfd >= 0) ::close(dfd);
        json::Value b = json::Value::object().set("site", s.server_names.front()).set("path", site_root + "/" + s.entry).set("exists", exists);
        if (exists)
            b.set("identity", sitebinary::identity_of(static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_size),
                                                     static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec));
        binaries.push(std::move(b));
    }
    json::Value services = json::Value::array(), schedules = json::Value::array();
    if (!units.empty()) {
        std::string why;
        const json::Value states = unit_states(units, why);
        // No systemd to ask (a container): nothing to say of the units, the binaries' identities still are.
        if (states.is_null()) return reply.set("ok", true).set("units_error", why).set("services", std::move(services)).set("schedules", std::move(schedules))
                                       .set("binaries", std::move(binaries));
        for (const auto& w : sites)
            if (!states[w.unit].is_null()) services.push(json::Value::object().set("site", w.site).set("unit", w.unit).set("kind", w.kind).set("state", states[w.unit]));
        for (const SiteConfig* s : laravel) schedules.push(schedule_view(fresh, *s, states).set("site", s->server_names.front()));
    }
    return reply.set("ok", true).set("services", std::move(services)).set("schedules", std::move(schedules)).set("binaries", std::move(binaries));
}

// host_protection (2026-10-02, docs/configuration.md 18): health's read-only look at what the
// kernel's firewall and fail2ban do for the web ports, which only root can see (nft needs
// CAP_NET_ADMIN, fail2ban's socket is root's). Three programs by absolute path with fixed
// arguments: `nft -j list ruleset` (again with -t, without set contents, when the full listing
// does not fit the 8 MB kept), `systemctl show` over six unit names, `fail2ban-client
// status` plus `fail2ban-client status <jail>` for each jail the first answer named (a plain
// name of up to 64 characters, at most 64 jails), and, for each failure jail that reads the
// journal, `journalctl -q -n 1 -o cat --since=-30d` with the jail's own match words, built
// here from the configuration on disk (alpha.48 report: an enabled jail over a journal the
// application never wrote to said nothing). The answers travel raw; the server reads them
// (control::read_probe), so the parsing is unit-tested and nothing here interprets.
// A journalctl match word of a rendered jail: "+" (or), the site account's uid, the php-fpm
// unit or the fixed identity, each a field name and a value of plain characters; nothing else
// reaches the argument list (alpha.49 report: the match is the trusted _UID, as the jail's).
bool journal_term_ok(const std::string& term) {
    if (term == "+") return true;
    if (term.starts_with("_UID=")) return term.size() > 5 && term.size() <= 15 && term.find_first_not_of("0123456789", 5) == std::string::npos;
    std::string value;
    if (term.starts_with("SYSLOG_IDENTIFIER=")) value = term.substr(18);
    else if (term.starts_with("_SYSTEMD_UNIT=")) value = term.substr(14);
    else return false;
    return !value.empty() && value.size() <= 256 &&
           value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._()@-") == std::string::npos;
}

json::Value host_protection(const Config& cfg) {
    auto printable = [](std::string s) {
        for (char& c : s)
            if ((static_cast<unsigned char>(c) < 32 && c != '\n' && c != '\t') || c == 127) c = ' ';
        return s;
    };
    json::Value reply = json::Value::object().set("ok", true);
    json::Value nft = json::Value::object();
    if (const char* bin = find_binary({"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"})) {
        std::string out;
        int rc = run(bin, {"-j", "list", "ruleset"}, out, 8u << 20);
        json::Value rs;
        std::string err;
        bool terse = false;
        if (rc != 0 || !json::parse(out, rs, err)) {
            out.clear();
            rc = run(bin, {"-j", "-t", "list", "ruleset"}, out, 8u << 20);
            terse = true;
        }
        if (rc != 0) nft.set("available", false).set("why", "nft list ruleset failed: " + printable(out.substr(0, 200)));
        else if (!json::parse(out, rs, err)) nft.set("available", false).set("why", "nft's listing could not be read: " + err);
        else nft.set("available", true).set("ruleset", std::move(rs)).set("terse", terse);
    } else {
        nft.set("available", false).set("why", "nft is not installed (package nftables)");
    }
    reply.set("nft", std::move(nft));
    std::string why;
    const json::Value units = unit_states({"agensio-firewall.service", "agensio-firewall-trial.timer", "fail2ban.service", "nftables.service", "firewalld.service", "ufw.service"}, why);
    reply.set("units", units);
    if (!why.empty()) reply.set("units_why", why);
    json::Value f2b = json::Value::object();
    if (const char* client = find_binary({"/usr/bin/fail2ban-client", "/usr/local/bin/fail2ban-client"})) {
        std::string status;
        const int rc = run(client, {"status"}, status, 65536);
        f2b.set("available", true);
        json::Value jails = json::Value::array();
        if (rc == 0) {
            // "|- Jail list:\tsshd, agensio-login"
            if (const std::size_t at = status.find("Jail list:"); at != std::string::npos) {
                const std::size_t nl = status.find('\n', at);
                const std::string list = status.substr(at + 10, nl == std::string::npos ? std::string::npos : nl - at - 10);
                std::size_t i = 0;
                while (i <= list.size() && jails.items().size() < 64) {
                    const std::size_t comma = list.find(',', i);
                    std::string name = list.substr(i, comma == std::string::npos ? std::string::npos : comma - i);
                    while (!name.empty() && (name.front() == ' ' || name.front() == '\t')) name.erase(0, 1);
                    while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\r')) name.pop_back();
                    if (!name.empty() && name.size() <= 64 && name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == std::string::npos) {
                        std::string js;
                        run(client, {"status", name}, js, 65536);
                        jails.push(json::Value::object().set("name", name).set("status", printable(js)));
                    }
                    if (comma == std::string::npos) break;
                    i = comma + 1;
                }
            }
        } else {
            f2b.set("error", "fail2ban-client status failed (not running?): " + printable(status.substr(0, 200)));
        }
        f2b.set("status", printable(status)).set("jails", std::move(jails));
    } else {
        f2b.set("available", false).set("why", "fail2ban is not installed (package fail2ban)");
    }
    reply.set("fail2ban", std::move(f2b));
    json::Value journal = json::Value::object();
    if (const char* journalctl = find_binary({"/usr/bin/journalctl", "/bin/journalctl"})) {
        try {
            const Config fresh = load_config(cfg.config_path);
            json::Value jails = json::Value::array();
            for (const auto& f : control::protection_input(fresh).failure_jails) {
                if (!f.journal) continue;
                if (f.journalmatch.empty()) continue;  // no site with an account of its own: the jail is disabled, nothing to ask
                json::Value row = json::Value::object().set("name", f.name).set("match", f.journalmatch);
                std::vector<std::string> args{"-q", "-n", "1", "-o", "cat", "--no-pager", "--since=-30d"};
                bool ok = true;
                for (std::size_t i = 0; ok && i <= f.journalmatch.size();) {  // the words as the jail has them: and within a group, "+" between
                    const std::size_t sp = f.journalmatch.find(' ', i);
                    const std::string word = f.journalmatch.substr(i, sp == std::string::npos ? std::string::npos : sp - i);
                    if (!(ok = journal_term_ok(word))) break;
                    args.push_back(word);
                    if (sp == std::string::npos) break;
                    i = sp + 1;
                }
                if (!ok) {
                    jails.push(std::move(row.set("why", "the jail's match is not of the expected form")));
                    continue;
                }
                std::string out;
                const int rc = run(journalctl, args, out, 4096);
                if (rc != 0) row.set("why", "journalctl exited " + std::to_string(rc) + ": " + printable(out.substr(0, 200)));
                else row.set("seen", out.find_first_not_of(" \t\r\n") != std::string::npos);
                jails.push(std::move(row));
            }
            journal.set("available", true).set("jails", std::move(jails));
        } catch (const std::exception& e) {
            journal.set("available", false).set("why", std::string("the configuration on disk does not load: ") + e.what());
        }
    } else {
        journal.set("available", false).set("why", "journalctl is not installed on this host");
    }
    reply.set("journal", std::move(journal));
    return reply;
}

json::Value app_op(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    std::string why;
    if (schedule_app(site->app)) {
        // A Laravel site: its scheduler (2026-11-04), the units' state and the cron lines; its journal for app_logs.
        const std::string timer = schedule_unit_name(site->server_names.front(), true), service = schedule_unit_name(site->server_names.front(), false);
        reply.set("site", site->server_names.front()).set("kind", "scheduler").set("unit", service);
        if (req.get("op") == "app_status") {
            json::Value states = unit_states({timer, service}, why);
            if (states.is_null()) return fail(why);
            return reply.set("ok", true).set("scheduler", schedule_view(fresh, *site, states));
        }
    } else if (!service_app(site->app) || site->user.empty() || !control::valid_account(site->user, why)) {
        return fail("site " + name + " has no application service: a Rails or Django site with its own account has one (agensio-app-<user>.service)");
    }
    // The site's units, the server's first (a Laravel Rust or Go site's queue worker after it); a Laravel PHP site's scheduler.
    const std::vector<std::string> units = schedule_app(site->app) ? std::vector<std::string>{schedule_unit_name(site->server_names.front(), false)} : app_unit_names(*site);
    const std::string& unit = units.front();
    reply.set("site", site->server_names.front()).set("unit", unit);
    if (req.get("op") == "app_status") {
        std::vector<std::string> asked = units;
        const bool scheduler = binary_app(site->app) && site_scheduler(*site);  // its timer and service beside the server's unit
        if (scheduler) asked.insert(asked.end(), {schedule_unit_name(site->server_names.front(), true), schedule_unit_name(site->server_names.front(), false)});
        json::Value states = unit_states(asked, why);
        if (states.is_null()) return fail(why);
        if (states[unit].is_null()) return fail("systemctl show " + unit + " gave no answer");
        reply.set("ok", true).set("state", states[unit]);
        if (scheduler) reply.set("scheduler", schedule_view(fresh, *site, states));
        if (units.size() > 1) {
            json::Value all = json::Value::array();
            for (const auto& u : units) all.push(json::Value::object().set("unit", u).set("kind", u.starts_with("agensio-queue-") ? "queue" : "server").set("state", states[u]));
            reply.set("units", std::move(all));
        }
        return reply;
    }
    const char* journalctl = find_binary({"/usr/bin/journalctl", "/bin/journalctl"});
    if (!journalctl) return fail("journalctl not available on this host");
    const int lines = req["lines"].is_null() ? 200 : static_cast<int>(req["lines"].num());
    // One unit's lines as they always were; several units' lines in one stream, each naming its unit (the server's and the
    // queue worker's run the same binary, so the process name alone would not tell them apart).
    std::vector<std::string> args;
    for (const auto& u : units) args.insert(args.end(), {"-u", u});
    args.insert(args.end(), {"-n", std::to_string(lines), "--no-pager", "-q", "-o", units.size() > 1 ? "with-unit" : "short-iso"});
    if (const std::string since(req.get("since")); !since.empty()) args.push_back("--since=-" + since);
    std::string out;
    const int rc = run(journalctl, args, out, 256 * 1024, true);
    if (rc != 0 && out.empty()) return fail("journalctl exited " + std::to_string(rc));
    return reply.set("ok", true).set("lines", static_cast<double>(lines)).set("output", tasks::clean_text(out));
}

json::Value strings_json(const std::vector<std::string>& v) {
    json::Value a = json::Value::array();
    for (const auto& x : v) a.push(x);
    return a;
}

// service (F14, docs/design-site-operations.md 28.9): the site's units, rendered here from the configuration on disk by
// the renderer site_service_unit uses, put in place and run by systemd. Nothing of a unit comes from the server: its
// name, its text and its program are the render's. A file at a unit's path is replaced or removed only when its first
// line is agensio's for this site (control::rendered_unit_site), never root's own unit or another site's. A Laravel Rust
// or Go site's binary is checked first as the site's account, the way a task runs it: only the checksum the server's
// ledger sent as approved starts.
json::Value service_op(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site")), action(req.get("action"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    const std::string key = site->server_names.front();
    reply.set("site", key).set("action", action);
    // What is installed can still be started and stopped: root wrote it.
    if (const std::string why = action == "install" ? control::unit_refusal(fresh, *site) : std::string(); !why.empty())
        return fail("site " + key + ": " + why);
    const json::Value render = control::service_unit(*site, fresh);
    const std::vector<control::RenderedUnit> units = control::rendered_units(render);
    if (units.empty()) return fail(render.get("error").empty() ? "site " + key + " has no unit agensio renders" : std::string(render.get("error")));
    const char* systemctl = find_binary({"/usr/bin/systemctl", "/bin/systemctl"});
    if (!systemctl) return fail("systemctl is not installed on this host: the units are root's to put in place (site_service_unit)");
    // The site's binary, as its account: what would start is the file a person approved, or nothing starts. A binary no person
    // approved is refused once the units and what the action would run are known, so the refusal, which the server stores for a
    // person's code, carries them for the preview (the alpha.153 trial, F4).
    const bool starts = action == "install" || action == "start" || action == "restart";
    std::string binary_refusal;
    if (starts && binary_app(site->app)) {
        const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
        std::string why;
        uid_t uid = 0;
        gid_t gid = 0;
        if (!control::safe_path(site_root, why)) return fail("the site's directory: " + why);
        if (!install_account(cfg, site_root, site->user, uid, gid, why)) return fail(why);
        if (uid == 0) return fail("refusing to check a site's binary as root");
        const json::Value checked = run_as_account(uid, gid, -1, [&] {
            const int fd = ::open(site_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) return json::Value::object().set("ok", false).set("error", site_root + ": " + std::strerror(errno));
            sitebinary::Facts b;
            std::string bad;
            const int bfd = sitebinary::open_binary(fd, site_root, site->entry, b, bad);
            ::close(fd);
            if (bfd < 0) return json::Value::object().set("ok", false).set("error", bad);
            b.sha256 = sitebinary::digest(bfd);
            ::close(bfd);
            return json::Value::object().set("ok", !b.sha256.empty()).set("binary", json::Value::object().set("path", b.path).set("sha256", b.sha256)
                                                                                    .set("size", static_cast<double>(b.size)).set("machine", b.machine).set("identity", b.identity));
        }, std::chrono::seconds(60));
        if (!checked["ok"].boolean()) return fail("the site's binary: " + std::string(checked.get("error").empty() ? "no checksum could be made" : checked.get("error")));
        reply.set("binary", checked["binary"]);
        const std::string approved(req.get("approved_sha256"));
        reply.set("binary_approved", !approved.empty() && approved == checked["binary"].get("sha256"));
        if (!reply["binary_approved"].boolean())
            binary_refusal = "the site's binary " + std::string(checked["binary"].get("path")) +
                             (approved.empty() ? " was never approved by a person" : " is not the one a person approved") + ": nothing was " +
                             (action == "install" ? "installed" : action + "ed");
    }
    // Each unit's file as it is now: agensio's for this site, absent, or someone else's. A file agensio may not touch refuses
    // an install or a removal, a dry run included, with every unit's state said.
    json::Value list = json::Value::array();
    std::vector<std::string> ours, written, changed;
    std::string refused;
    for (const auto& u : units) {
        const std::string path = "/etc/systemd/system/" + u.name;
        struct stat st {};
        const bool exists = ::lstat(path.c_str(), &st) == 0;
        const std::string now = exists && S_ISREG(st.st_mode) ? read_small_file(path, 64 * 1024) : std::string();
        const std::string owner = control::rendered_unit_site(now);
        json::Value row = json::Value::object().set("unit", u.name).set("kind", u.kind).set("path", path);
        // What the unit runs and as whom, from agensio's render (a timer: its calendar and the unit it starts).
        for (const auto& [field, key] : {std::pair{"runs", "ExecStart"}, std::pair{"as", "User"}, std::pair{"on_calendar", "OnCalendar"}, std::pair{"starts", "Unit"}})
            if (std::string v = control::unit_setting(u.text, key); !v.empty()) row.set(field, std::move(v));
        if (exists && (!S_ISREG(st.st_mode) || owner.empty())) {
            list.push(row.set("state", "root's own"));
            if ((action == "install" || action == "remove") && refused.empty())
                refused = path + " is not a unit agensio rendered (root's own, or a link): agensio never replaces or removes it; root moves it aside first";
            continue;
        }
        if (exists && owner != key) {
            list.push(row.set("state", "another site's").set("site_of_file", owner));
            if ((action == "install" || action == "remove") && refused.empty())
                refused = path + " is the unit of the site " + owner + " (one application unit per account): give " + key + " an account of its own";
            continue;
        }
        if (exists) ours.push_back(u.name);
        row.set("state", !exists ? "absent" : now == u.text ? "current" : "changed");
        if (!exists || now != u.text) changed.push_back(u.name);
        list.push(std::move(row));
    }
    reply.set("units", list);
    if (!refused.empty()) return fail(refused);
    // What runs: the server's and the queue worker's units, and a scheduler's timer; a scheduler's service is started by its timer.
    auto runs = [](const control::RenderedUnit& u) { return u.kind != "scheduler" || u.name.ends_with(".timer"); };
    auto has = [](const std::vector<std::string>& v, const std::string& n) { return std::find(v.begin(), v.end(), n) != v.end(); };
    // What the action does, decided once: the systemctl commands a dry run reports (the approval's preview shows them) and the run
    // carries out, in this order. install: written, the changed units; systemd reloaded when any was; every unit that runs enabled
    // and started; one already there and rendered anew restarted, so it runs the new text (a timer: its schedule).
    std::vector<std::string> enable{"enable", "--now"}, restart{"restart"}, act{action}, disable{"disable", "--now"};
    if (action == "install") {
        for (const auto& u : units) {
            if (!runs(u)) continue;
            enable.push_back(u.name);
            if (has(ours, u.name) && has(changed, u.name)) restart.push_back(u.name);
        }
    } else if (action == "start" || action == "stop" || action == "restart") {
        for (const auto& u : units)
            if (has(ours, u.name) && (runs(u) || action == "stop")) act.push_back(u.name);
        // Refused before a dry run says yes or a person is asked about it (design 27.3: never about a change that fails anyway).
        if (act.size() == 1) return fail("none of the site's units is installed: site_service install puts them in place");
    } else if (action == "remove") {
        disable.insert(disable.end(), ours.begin(), ours.end());
    }
    json::Value would = json::Value::array();
    auto line = [](const std::vector<std::string>& args) {
        std::string l = "systemctl";
        for (const auto& a : args) l += " " + a;
        return l;
    };
    if (action == "install") {
        if (!changed.empty()) would.push("systemctl daemon-reload");
        would.push(line(enable));
        if (restart.size() > 1) would.push(line(restart));
    } else if (action == "remove") {
        if (!ours.empty()) would.push(line(disable)).push("systemctl daemon-reload");
    } else {
        would.push(line(act));
    }
    reply.set("would_run", std::move(would));
    if (!binary_refusal.empty() && !req["dry_run"].boolean()) return reply.set("ok", false).set("binary_unapproved", true).set("error", binary_refusal);
    if (req["dry_run"].boolean()) return reply.set("ok", true).set("dry_run", true);
    // What the units need of the account before they start: its home and its tmp/, which they may write (ReadWritePaths)
    // and which systemd refuses to start them without; the helper makes them as it does before a task.
    if (action == "install" || action == "start" || action == "restart") {
        const struct passwd* pw = site->user.empty() ? nullptr : ::getpwnam(site->user.c_str());
        std::string why;
        if (pw && !ensure_home(cfg, pw->pw_name, pw->pw_uid, pw->pw_gid, why)) return fail("the account's home: " + why);
    }
    json::Value ran = json::Value::array();
    auto ctl = [&](const std::vector<std::string>& args) {
        std::string out;
        const int rc = run(systemctl, args, out, 8192);
        ran.push(json::Value::object().set("command", line(args)).set("exit", rc).set("output", tasks::clean_text(out.substr(0, 2048))));
        return rc == 0;
    };
    bool ok = true;
    if (action == "install") {
        for (const auto& u : units) {
            if (!has(changed, u.name)) continue;
            if (const std::string why = write_file_atomic("/etc/systemd/system/" + u.name, u.text, 0644); !why.empty()) return fail(why).set("written", strings_json(written));
            written.push_back(u.name);
        }
        if (!written.empty()) ok = ctl({"daemon-reload"});
        ok = ok && ctl(enable);
        if (restart.size() > 1) ok = ctl(restart) && ok;
    } else if (action == "start" || action == "stop" || action == "restart") {
        ok = ctl(act);
    } else if (action == "remove") {
        if (!ours.empty()) {
            ok = ctl(disable);
            for (const auto& u : ours)
                if (::unlink(("/etc/systemd/system/" + u).c_str()) == 0) written.push_back(u);
            ok = ctl({"daemon-reload"}) && ok;
        }
    }
    reply.set("written", strings_json(written)).set("ran", std::move(ran));
    // The state after, read back.
    std::vector<std::string> names;
    for (const auto& u : units) names.push_back(u.name);
    std::string why;
    if (const json::Value states = unit_states(names, why); !states.is_null()) reply.set("states", states);
    if (!ok) return reply.set("ok", false).set("error", "systemctl failed: the ran commands say how");
    return reply.set("ok", true);
}

// task_run (F13): a named task of the site's preset (services/tasks.*) run by the site's
// account in a child. What runs is decided here, not by the server: the site (its app,
// its directory, its user) comes from the configuration file on disk, the command from the
// task table, the interpreter from root's [control] runtimes and the bounds from its
// task_limits, both read from that same file for every task (a reload changes them; only
// root's main file can hold [control], included files carry sites alone), and the site's
// environment from its root-owned file; the server sends names and parameters only.
// The credential files of one site that the hosting rule finds readable by others or by a group not
// the site's (2026-10-22: an update's `cp .env.example .env` leaves 0644), made private as the
// site's account with the installer's modes: tasks::sweep, a file 0600, a directory secret_dir_mode,
// never through a link, never another account's file (that one is answered under `exposed`). The
// site and the rule's findings come from the configuration and the files on disk, never the server's
// word; nothing the rule does not flag is touched (a 0640 file of the site's own group stays).
json::Value credentials_tighten(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    std::size_t index = fresh.sites.size();
    for (std::size_t i = 0; i < fresh.sites.size(); ++i)
        if (&fresh.sites[i] == site) index = i;
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string why = provision::site_dir_problem(cfg, site_root);
    if (!why.empty()) return fail("the site's directory: " + why);
    std::vector<std::string> rel;
    for (const auto& e : hosting_errors(fresh, system_facts()))
        if (!e.credential.empty() && std::find(e.sites.begin(), e.sites.end(), index) != e.sites.end() &&
            provision::under_root(e.credential, site_root) && e.credential != site_root)
            rel.push_back(e.credential.substr(site_root.size() + 1));
    if (rel.empty()) return reply.set("ok", true).set("secured", json::Value::array()).set("exposed", json::Value::array());
    uid_t uid = 0;
    gid_t gid = 0;
    if (!install_account(cfg, site_root, site->user, uid, gid, why)) return fail(why);
    if (uid == 0) return fail("refusing to change a site's files as root");
    const struct passwd* pw = ::getpwuid(uid);
    const std::string account = pw ? pw->pw_name : std::to_string(uid);
    json::Value out = run_as_account(uid, gid, -1, [&] {
        const int fd = ::open(site_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return json::Value::object().set("ok", false).set("error", site_root + ": " + std::strerror(errno));
        json::Value r = tasks::sweep(fd, site_root, rel, {});
        ::close(fd);
        return r.set("ok", true);
    }, std::chrono::seconds(30));
    return out.set("account", account).set("site", site->server_names.front());
}

json::Value task_run(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load, so no task runs: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    const std::string app = site->app.empty() ? "static" : site->app;
    const tasks::Row* row = tasks::find(app, req.get("task"));
    if (!row) return fail("no task '" + std::string(req.get("task")) + "' for app = \"" + app + "\"");
    if (std::string bad = tasks::check_params(*row, req["params"]); !bad.empty()) return fail(bad);
    // A task runs as the site's own account alone, never as the server's (the server refuses it first; security page
    // row 26): before 0.1.0-alpha.156 a site without one ran its tasks as its directory's owner, the server's account
    // when that owned it (since 0.1.0-alpha.155 not the binary's).
    if (site->user.empty()) return fail(control::needs_account_error("a site's task"));
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string why = provision::site_dir_problem(cfg, site_root);
    if (!why.empty()) return fail("the site's directory: " + why);
    uid_t uid = 0;
    gid_t gid = 0;
    if (!install_account(cfg, site_root, site->user, uid, gid, why)) return fail(why);
    if (uid == 0) return fail("refusing to run a task as root");
    const struct passwd* pw = ::getpwuid(uid);
    if (!pw) return fail("uid " + std::to_string(uid) + " has no name");
    const std::string account = pw->pw_name;
    const bool dry_run = req["dry_run"].boolean();
    if (!dry_run && !ensure_home(cfg, account, uid, pw->pw_gid, why)) return fail("the account's home: " + why);
    std::vector<appenv::Var> vars;
    // A site named "*" has no environment file (appenv names files by host name).
    appenv::Status est;
    if (appenv::valid_site(site->server_names.front()) && !appenv::read(appenv::dir_of(cfg.config_path), site->server_names.front(), 0, vars, est)) {
        reply = fail("the site's environment: " + est.error);
        if (!est.fix.empty()) reply.set("run_as_root", json::Value::array().push(est.fix));
        return reply;
    }
    // Where and with what, from the file on disk as everything else here: Laravel's rows in the release
    // that holds artisan (inside the site's directory by construction), with the site's PHP binary.
    const control::TaskSetup setup = control::task_setup(fresh, *site, *row);
    if (!setup.error.empty()) {
        reply = fail(setup.error);
        if (!setup.run_as_root.empty()) reply.set("run_as_root", json::Value::array().push(setup.run_as_root));
        return reply;
    }
    if (setup.dir != site_root && !provision::under_root(setup.dir, site_root)) return fail("the task's directory " + setup.dir + " is not inside " + site_root);
    tasks::Request tr;
    tr.row = row;
    tr.params = req["params"];
    tr.ctx.runtime_dir = runtime_dir(fresh.control, row->runtime);
    tr.ctx.program = setup.program;
    tr.ctx.root = setup.dir;
    tr.ctx.home = cfg.state_dir + "/" + account;
    // What the preset's family and a Django site's settings are told, from the site on disk.
    tr.ctx.app = app;
    tr.ctx.site = site->server_names.front();
    tr.ctx.project = site->project;
    tr.ctx.entry = site->entry;  // a Laravel Rust or Go site's binary, from the file on disk as everything else here
    const AppContext ac = app_context(fresh, *site);
    tr.ctx.hosts = ac.hosts;
    tr.ctx.origins = ac.origins;
    tr.ctx.base_url = ac.base_url;
    tr.ctx.https_redirect = ac.https_redirect;
    tr.ctx.hsts = ac.hsts;
    tr.ctx.timeout = std::min(row->timeout, fresh.control.task_timeout);
    tr.ctx.processes = fresh.control.task_processes;
    for (auto& v : vars) tr.ctx.app_env.emplace_back(std::move(v.name), std::move(v.value));
    tr.sites_root = provision::sites_root(cfg);
    for (const auto& abs : secret_paths(*site))
        if (provision::under_root(abs, setup.dir) && abs != setup.dir) tr.secrets.push_back(abs.substr(setup.dir.size() + 1));
    tr.downloads_allowed = fresh.control.task_downloads;
    tr.dry_run = dry_run;
    tr.approved_sha256 = std::string(req.get("approved_sha256"));
    json::Value out = run_as_account(uid, gid, -1, [&] { return tasks::execute(tr); }, std::chrono::seconds(tr.ctx.timeout + 120));
    if (!est.notes.empty()) {  // the environment's directory or file, tightened on the way: said, not hidden
        json::Value notes = json::Value::array();
        for (const auto& n : est.notes) notes.push(n);
        out.set("tightened", notes);
    }
    return out;
}

// ---- the trash (F12b, 2026-09-30): a site deleted with its files ----
//
// Everything of a site goes into <sites_root>/.trash/<domain>-<stamp>/, root's alone (0700), by
// rename, so nothing is copied and a tenant cannot read another tenant's deleted files: the
// site's directory (its tree below sites_root), the account's state directory when no other
// site uses the account (else the site's virtualenv alone), its access log with its rotations,
// its environment file, and the text of its site file in the manifest. A piece on another
// filesystem (the state directory, a log) goes to a trash beside it (<state_dir>/.trash,
// <logs_root>/.trash) or, a small file, is copied. The account is kept (the owner's decision:
// the files carry its uid, and a restore needs it). Restore moves everything back only where
// nothing new stands (an empty directory at most), rewrites the site file, and the caller
// reloads. Expiry after [control] trash_keep days, hourly from worker 0.
namespace {
using provision::logs_root;
using provision::sites_root;
using provision::site_tree;
using provision::trash_dir;
using provision::under_root;
using provision::valid_trash_entry;

constexpr std::size_t kManifestMax = 2 * kSiteFileMax + (1 << 20);  // the site file's text, escaped, and what stands beside it

std::string iso_time(std::time_t t) {
    std::tm tm{};
    ::gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

std::time_t parse_iso(const std::string& s) {
    std::tm tm{};
    if (s.size() != 20 || !::strptime(s.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm)) return 0;
    return ::timegm(&tm);
}

// Opens `dir`, a folder that is root's alone, made 0700 when `create` and missing. No descriptor: `why`.
rootpath::Fd open_private_dir(const std::string& dir, bool create, std::string& why) {
    rootpath::Fd fd = rootpath::open_dir(dir, create, why);
    struct stat st {};
    // Root's own but opened too wide: closed.
    if (fd && (::fstat(fd.get(), &st) != 0 || st.st_uid != 0 || ((st.st_mode & 077) != 0 && ::fchmod(fd.get(), 0700) != 0))) {
        why = dir + " must be root's alone (0700); refused";
        return rootpath::Fd();
    }
    return fd;
}

// What stands at a path, or may stand there: its folder, opened once, and its name in it. All that the trash looks at, moves,
// makes and removes goes through one, so a link that the server's account or a site's puts on the way leads root nowhere
// (services/root_paths.hpp).
struct Spot {
    rootpath::Fd dir;
    std::string name, path;
};

// A place outside the trash. No folder there is no fault; one that root does not follow is (`why`).
Spot spot(const std::string& path, std::string& why) {
    const fs::path p = path;
    std::string error;
    rootpath::Fd dir = rootpath::open_dir(p.parent_path(), false, error);
    if (!dir && errno != ENOENT) why = error;
    return {std::move(dir), p.filename().string(), path};
}

// A place in the trash, in a folder that is root's alone.
Spot kept_spot(const std::string& path, bool create, std::string& why) {
    const fs::path p = path;
    return {open_private_dir(p.parent_path().string(), create, why), p.filename().string(), path};
}

struct stat look(const Spot& s) {
    struct stat st {};
    if (!s.dir || ::fstatat(s.dir.get(), s.name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) st.st_mode = 0;
    return st;
}

// The names in a folder.
std::vector<std::string> names_in(int dir, const char* name = ".") {
    std::vector<std::string> names;
    const int fd = ::openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR* d = fd >= 0 ? ::fdopendir(fd) : nullptr;
    if (!d) return names;
    while (const struct dirent* e = ::readdir(d))
        if (std::string_view(e->d_name) != "." && std::string_view(e->d_name) != "..") names.emplace_back(e->d_name);
    ::closedir(d);
    return names;
}

// Bytes of the regular files below `name` in `dir` (a file's own size when it is one), and their count.
void tree_size(int dir, const std::string& name, std::uint64_t& bytes, std::uint64_t& files, int depth = 0) {
    struct stat st {};
    if (depth > 64 || files > 500000 || ::fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) return;
    if (S_ISREG(st.st_mode)) {
        bytes += static_cast<std::uint64_t>(st.st_size);
        ++files;
    } else if (S_ISDIR(st.st_mode)) {
        const rootpath::Fd at(::openat(dir, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        for (const auto& c : names_in(at.get())) tree_size(at.get(), c, bytes, files, depth + 1);
    }
}

bool write_all(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t n = ::write(fd, text.data(), text.size());
        if (n > 0) text.remove_prefix(static_cast<std::size_t>(n));
        else if (n == 0 || errno != EINTR) return false;
    }
    return true;
}

// Copies a regular file with its mode and owner, then removes the original: the way a small file crosses a filesystem
// boundary (a log, an environment file).
bool copy_then_remove(const Spot& from, const Spot& to, std::string& why) {
    const rootpath::Fd in(::openat(from.dir.get(), from.name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat st {};
    if (!in || ::fstat(in.get(), &st) != 0 || !S_ISREG(st.st_mode)) return why = from.path + ": not a regular file", false;
    const rootpath::Fd out(::openat(to.dir.get(), to.name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!out) return why = to.path + ": " + std::strerror(errno), false;
    char buf[65536];
    ssize_t n = 0;
    while ((n = ::read(in.get(), buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0 && !write_all(out.get(), std::string_view(buf, static_cast<std::size_t>(n)))) break;
    if (n != 0 || ::fchown(out.get(), st.st_uid, st.st_gid) != 0 || ::fchmod(out.get(), st.st_mode & 0777) != 0 || ::fsync(out.get()) != 0) {
        why = "copy " + from.path + ": " + std::strerror(errno);
        ::unlinkat(to.dir.get(), to.name.c_str(), 0);
        return false;
    }
    if (::unlinkat(from.dir.get(), from.name.c_str(), 0) == 0) return true;
    why = "remove " + from.path + " after copying: " + std::strerror(errno);
    return false;
}

// Moves what stands at `from` to `to`: by rename, or a copy for a regular file on another filesystem. A folder on another
// filesystem is `exdev` to the caller.
bool move(const Spot& from, const Spot& to, std::string& why, bool& exdev) {
    exdev = false;
    if (::renameat(from.dir.get(), from.name.c_str(), to.dir.get(), to.name.c_str()) == 0) return true;
    const int e = errno;
    if (e == EXDEV && S_ISREG(look(from).st_mode)) return copy_then_remove(from, to, why);
    exdev = e == EXDEV;
    why = "move " + from.path + " to " + to.path + ": " + std::strerror(e);
    return false;
}

// One piece of a site on its way into the trash or out of it.
struct Piece {
    std::string kind, name;  // its place in the entry: "site", "logs/a.test.log"
    Spot from, to;
};

// Puts back the first `moved` pieces, the last one first. "" or what could not be put back, which stays where it is.
std::string put_back(const std::vector<Piece>& pieces, std::size_t moved) {
    std::string left;
    while (moved-- > 0) {
        std::string why;
        bool exdev = false;
        if (!move(pieces[moved].to, pieces[moved].from, why, exdev)) left += (left.empty() ? "" : "; ") + why;
    }
    return left;
}

// The manifest of an entry, read from <entry dir>/manifest.json; null with why. Root's word, so only of a folder that is
// root's alone.
json::Value read_manifest(const std::string& entry_dir, std::string& why) {
    const rootpath::Fd dir = open_private_dir(entry_dir, false, why);
    if (!dir) return json::Value(nullptr);
    std::string text, err;
    const rootpath::Fd file = rootpath::open_file(dir, "manifest.json", O_RDONLY | O_NOFOLLOW, err);
    json::Value m;
    if (!file || !rootpath::read_text(file, kManifestMax, text) || !json::parse(text, m, err) || !m.is_object() || !control::valid_domain(m.get("site"))) {
        why = entry_dir + "/manifest.json " + (file ? "does not parse" : "is missing") + (err.empty() ? "" : " (" + err + ")");
        return json::Value(nullptr);
    }
    return m;
}

// The folder of an entry beside the state directory or the logs that holds `to`, for a piece that could not be moved into the
// trash's own filesystem: <base>/.trash/<entry>. "" when `to` is in none; nothing else is ever removed.
std::string side_folder(const Config& cfg, const std::string& entry, const std::string& to) {
    for (const std::string& base : {cfg.state_dir, logs_root(cfg)})
        if (const std::string dir = base + "/.trash/" + entry; !base.empty() && fs::path(to).parent_path() == dir) return dir;
    return "";
}

// Removes one entry: what of it stands beside the state directory and the logs, then its folder in the trash. The first
// failure ends it (`why`), so an entry with something left stays in the list and is tried again.
bool remove_entry(const Config& cfg, const std::string& entry, std::string& why) {
    const rootpath::Fd trash = open_private_dir(trash_dir(cfg), false, why);
    if (!trash) return false;
    for (const std::string& base : {cfg.state_dir, logs_root(cfg)}) {
        if (base.empty()) continue;
        std::string none;  // most entries have nothing there
        const rootpath::Fd side = open_private_dir(base + "/.trash", false, none);
        if (side && !tree::remove(side.get(), entry, why)) return false;
    }
    return tree::remove(trash.get(), entry, why);
}

// The entry's expiry from its manifest and the trash_keep in force (0: never).
std::time_t expires_at(const json::Value& manifest, unsigned keep_days) {
    if (keep_days == 0) return 0;
    const std::time_t deleted = parse_iso(std::string(manifest.get("deleted_at")));
    return deleted ? deleted + static_cast<std::time_t>(keep_days) * 86400 : 0;
}

json::Value site_trash(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string name(req.get("site"));
    const SiteConfig* site = control::find_site(fresh, name);
    if (!site) return fail("no site " + name + " in the configuration on disk");
    const std::string domain = site->server_names.front();
    if (!control::valid_domain(domain)) return fail("site " + domain + " has no host name a trash entry can carry");
    std::string why;
    const std::string tree = site_tree(fresh, *site, why);
    if (tree.empty()) return fail(why);
    // The site file, whose text the manifest keeps (the server removes the file afterwards): the one the site is served from,
    // read as what stands in the server's account's folder, never through a link.
    const std::string site_file_path = control::site_file(fresh, domain).string();
    if (fs::path(site->source).lexically_normal() != fs::path(site_file_path).lexically_normal())
        return fail("no managed site file for " + domain + " under " + control::sites_dir(fresh).string() + " (a hand-written site is removed by hand)");
    std::string site_file_text;
    {
        const Spot at = spot(site_file_path, why);
        const rootpath::Fd file = at.dir ? rootpath::open_file(at.dir, at.name, O_RDONLY | O_NONBLOCK, why) : rootpath::Fd();
        if (!file || !rootpath::read_text(file, kSiteFileMax, site_file_text)) return fail(site_file_path + ": " + (why.empty() ? "cannot be read" : why));
    }
    // A running service would keep writing into the trash: root stops it first.
    json::Value root_cmds = json::Value::array();
    if (const std::vector<std::string> units = app_unit_names(*site); !units.empty()) {
        std::string w, running;
        std::vector<std::string> installed;
        const json::Value states = unit_states(units, w);
        for (const std::string& unit : units) {
            if (states.is_null() || states[unit].is_null()) continue;
            const std::string active(states[unit].get("ActiveState")), load(states[unit].get("LoadState"));
            if (active == "active" || active == "activating" || active == "reloading" || active == "deactivating")
                running += (running.empty() ? "" : ", ") + unit + " is " + active;
            if (load != "not-found") installed.push_back(unit);
        }
        if (!running.empty()) {
            json::Value cmds = json::Value::array();
            for (const std::string& unit : units) cmds.push("systemctl disable --now " + shell_word(unit)).push("rm " + shell_word("/etc/systemd/system/" + unit));
            return reply.set("ok", false).set("error", "the site's service " + running + ": its files cannot be moved while it runs from them")
                .set("run_as_root", cmds.push("systemctl daemon-reload"));
        }
        if (!installed.empty()) {
            for (const std::string& unit : installed) root_cmds.push("systemctl disable " + shell_word(unit)).push("rm " + shell_word("/etc/systemd/system/" + unit));
            root_cmds.push("systemctl daemon-reload");
        }
    }
    // The account and the pieces.
    uid_t uid = 0;
    gid_t gid = 0;
    bool account_shared = false;
    if (!site->user.empty()) {
        if (!site_account(fresh, site->user, uid, gid, why)) return fail(why);
        for (const auto& s : fresh.sites)
            if (s.user == site->user && !(s.server_names == site->server_names)) account_shared = true;
    }
    std::vector<Piece> pieces;
    // Adds what stands at `path` when it is a folder or a file as asked. A folder on the way that root does not follow ends the
    // delete before anything moved (`why`).
    const auto add = [&](const char* kind, const std::string& path, const std::string& name, mode_t type) {
        Spot at = spot(path, why);
        if ((look(at).st_mode & S_IFMT) != type) return false;
        pieces.push_back({kind, name, std::move(at), Spot()});
        return true;
    };
    if (!add("site", tree, "site", S_IFDIR)) return fail(why.empty() ? "the site's directory " + tree + " is missing or not a directory; nothing moved" : why);
    if (site->user.empty()) {
        const struct stat st = look(pieces.front().from);
        uid = st.st_uid;
        gid = st.st_gid;
    }
    if (!site->user.empty() && !fresh.state_dir.empty()) {
        const std::string state = fresh.state_dir + "/" + site->user;
        if (account_shared || !add("state", state, "state", S_IFDIR)) {
            // The account serves other sites: the site's own pieces of it, its virtualenv and its PHP
            // pool's tmp/ and sessions/ (a site created again under the name must not resume its sessions).
            add("venv", state + "/venvs/" + domain, "venv", S_IFDIR);
            if (site->pool.generated) add("php", site->pool.state_dir, "php", S_IFDIR);
        }
    }
    // Its own log, with its rotations: never the one the server and every site without a log of its own write to.
    const auto others = std::count_if(fresh.sites.begin(), fresh.sites.end(), [&](const SiteConfig& s) { return s.access_log == site->access_log; }) - 1;
    if (site->access_log != fresh.log.access && others == 0 && under_root(site->access_log, logs_root(fresh))) {
        const Spot log = spot(site->access_log, why);
        for (const std::string& n : names_in(log.dir.get()))
            if (n == log.name || n.starts_with(log.name + ".")) add("log", (fs::path(log.path).parent_path() / n).string(), "logs/" + n, S_IFREG);
    }
    if (appenv::valid_site(domain)) {
        add("env", appenv::dir_of(fresh.config_path) + "/" + domain + ".env", "env/" + domain + ".env", S_IFREG);
        // Its password users (<config dir>/auth/<domain>.users, 2026-10-09): a site created again
        // under the name must not inherit them; they come back with the site.
        const fs::path parent = fresh.config_path.parent_path().empty() ? fs::path(".") : fresh.config_path.parent_path();
        add("auth", (parent / "auth" / (domain + ".users")).string(), "auth/" + domain + ".users", S_IFREG);
    }
    // Root's additions to the site (sites.d/<domain>.root.toml, design section 20) go with the
    // site file and come back with it: only the files beside the site file, as the loader found them.
    for (const auto& f : site->root_additions)
        if (fs::path(f).parent_path() == fs::path(site_file_path).parent_path()) add("root", f, "root/" + fs::path(f).filename().string(), S_IFREG);
    if (!why.empty()) return fail(why + "; nothing was moved");
    // The entry: <domain>-<stamp>, root's 0700, in the trash (created likewise).
    const std::string tdir = trash_dir(fresh);
    const rootpath::Fd trash = open_private_dir(tdir, true, why);
    if (!trash) return fail(why);
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    ::gmtime_r(&now, &tm);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tm);
    std::string entry = domain + "-" + stamp;
    const std::string edir = tdir + "/" + entry;
    if (::mkdirat(trash.get(), entry.c_str(), 0700) != 0) return fail(edir + ": " + std::strerror(errno));
    json::Value moved = json::Value::array();
    std::size_t done = 0;
    for (; done < pieces.size(); ++done) {
        Piece& p = pieces[done];
        bool exdev = false;
        p.to = kept_spot(edir + "/" + p.name, true, why);
        if (!p.to.dir) break;
        if (!move(p.from, p.to, why, exdev)) {
            if (!exdev) break;
            // A directory on another filesystem (the account's state directory, usually): a trash
            // beside it, <base>/.trash/<entry>/<name>, root's alone as well.
            const std::string side = (under_root(p.from.path, fresh.state_dir) ? fresh.state_dir : logs_root(fresh)) + "/.trash";
            why.clear();
            if (open_private_dir(side, true, why)) p.to = kept_spot(side + "/" + entry + "/" + p.to.name, true, why);
            if (!why.empty() || !move(p.from, p.to, why, exdev)) break;
        }
        moved.push(json::Value::object().set("kind", p.kind).set("from", p.from.path).set("to", p.to.path));
    }
    const json::Value manifest = json::Value::object()
                                     .set("site", domain).set("app", site->app.empty() ? "static" : site->app).set("account", site->user)
                                     .set("uid", static_cast<double>(uid)).set("gid", static_cast<double>(gid)).set("deleted_at", iso_time(now))
                                     .set("trash_keep", static_cast<double>(fresh.control.trash_keep))
                                     .set("site_file", json::Value::object().set("path", site_file_path).set("text", site_file_text))
                                     .set("pieces", moved);
    if (const rootpath::Fd dir = why.empty() ? open_private_dir(edir, false, why) : rootpath::Fd()) why = write_file_atomic("manifest.json", manifest.dump(), 0600, dir.get());
    if (!why.empty()) {  // back where it was, the entry removed; what does not go back is not removed
        const std::string left = put_back(pieces, done);
        std::string w;
        if (left.empty()) remove_entry(fresh, entry, w);
        return fail(why + (left.empty() ? "; nothing was moved" : "; NOT put back, and still there: " + left));
    }
    reply.set("ok", true).set("entry", entry).set("directory", edir).set("site", domain).set("account", site->user)
        .set("account_shared", account_shared).set("pieces", moved).set("site_file", site_file_path)
        .set("deleted_at", iso_time(now));
    if (const std::time_t exp = expires_at(manifest, fresh.control.trash_keep)) reply.set("expires_at", iso_time(exp));
    else reply.set("expires_at", json::Value(nullptr));
    if (!root_cmds.items().empty()) reply.set("run_as_root", root_cmds);
    return reply;
}

json::Value site_restore(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    auto fail = [&](std::string why) { return reply.set("ok", false).set("error", std::move(why)); };
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return fail(std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string entry(req.get("entry"));
    const std::string tdir = trash_dir(fresh), edir = tdir + "/" + entry;
    std::string why;
    if (!open_private_dir(tdir, false, why)) return fail("the trash is empty (" + why + ")");
    const json::Value m = read_manifest(edir, why);
    if (m.is_null()) return fail("no trash entry " + entry + (why.empty() ? "" : " (" + why + ")"));
    const std::string domain(m.get("site")), account(m.get("account"));
    if (!entry.starts_with(domain + "-")) return fail("entry " + entry + " does not belong to " + domain);
    // The site must not exist again, and its file's place must be free.
    if (control::find_site(fresh, domain)) return fail("a site " + domain + " exists again; delete it first, or restore under another name by hand");
    const fs::path sfile = control::site_file(fresh, domain);
    if (look(spot(sfile.string(), why)).st_mode != 0 || look(spot(sfile.string() + ".disabled", why)).st_mode != 0) return fail(sfile.string() + " exists; the restore would overwrite it");
    // The account, with the uid the files carry.
    const uid_t uid = static_cast<uid_t>(m["uid"].num());
    const gid_t gid = static_cast<gid_t>(m["gid"].num());
    if (!account.empty()) {
        const struct passwd* pw = ::getpwnam(account.c_str());
        if (!pw)
            return reply.set("ok", false)
                .set("error", "the account " + account + " no longer exists, and the files belong to uid " + std::to_string(uid))
                .set("run_as_root", json::Value::array().push("useradd --system --no-create-home --home-dir " + shell_word(fresh.state_dir + "/" + account) +
                                                              " --shell /usr/sbin/nologin --uid " + std::to_string(uid) + " " + shell_word(account)));
        if (pw->pw_uid != uid)
            return fail("the account " + account + " has uid " + std::to_string(pw->pw_uid) + " now, but the files belong to uid " + std::to_string(uid) +
                        "; a restore needs the same uid (chown the trash entry by hand, or recreate the account with --uid " + std::to_string(uid) + ")");
    }
    // Every piece's original place must be free: missing, or an empty directory (the owner's
    // rule: never merge into files that appeared since).
    std::vector<Piece> pieces;
    for (const auto& p : m["pieces"].items()) {
        const std::string from(p.get("from")), to(p.get("to"));
        if (!under_root(to, edir) && side_folder(fresh, entry, to).empty()) return fail("the manifest names a piece outside the trash (" + to + "); refused");
        Piece piece{std::string(p.get("kind")), "", kept_spot(to, false, why), Spot()};
        if (why.empty()) piece.to = spot(from, why);
        if (!why.empty()) return fail(why + "; nothing was restored");
        const mode_t there = look(piece.to).st_mode;
        if (there != 0 && !(S_ISDIR(there) && names_in(piece.to.dir.get(), piece.to.name.c_str()).empty()))
            return fail(from + " exists and is not empty: the site is restored only into an empty place");
        pieces.push_back(std::move(piece));
    }
    gid_t server_gid = 0;
    if (const struct group* gr = ::getgrnam((fresh.group.empty() ? fresh.user : fresh.group).c_str())) server_gid = gr->gr_gid;
    else if (const struct passwd* pw = ::getpwnam(fresh.user.c_str())) server_gid = pw->pw_gid;
    // Last, since a person is asked only about a restore that would go through: the port its application answers on may be another
    // site's by now ([control] app_ports). The server asks, and comes back with the site the answer was about.
    if (control::SiteSpec spec; control::parse_managed(m["site_file"].get("text"), spec) && !control::upstream_is_socket(spec.upstream) && !control::upstream_off_host(spec.upstream)) {
        const auto ports = control::ports_of_sites(fresh);
        if (const auto with = ports.find(control::url_port(spec.upstream)); with != ports.end() && with->second != req.get("port_with"))
            return fail("the application of " + domain + " answers on port " + std::to_string(with->first) + ", by now the port of " + with->second + " too: while it runs, visitors of " +
                        with->second + " may reach it past the address and password rules of " + domain).set("port_with", with->second);
    }
    json::Value restored = json::Value::array();
    std::size_t done = 0;
    for (; done < pieces.size(); ++done) {
        Piece& p = pieces[done];
        bool exdev = false;
        if (p.to.dir) {
            ::unlinkat(p.to.dir.get(), p.to.name.c_str(), AT_REMOVEDIR);  // an empty folder, else nothing
        } else {
            // The folder it stood in is gone too, and made again: for logs/ and auth/ root's, 0750, with the server's group,
            // through which the server reaches them after the privilege drop; env/ root's alone; below the account's folder,
            // which another site's delete may have taken, the account's. One that cannot be given ends the restore.
            const fs::path parent = fs::path(p.to.path).parent_path();
            if (p.kind == "log" || p.kind == "auth") p.to.dir = rootpath::prepare_dir(parent, {0, static_cast<int>(server_gid)}, 0750, why);
            else if (p.kind == "env") p.to.dir = rootpath::prepare_dir(parent, {0, 0}, 0700, why);
            else if (p.kind != "venv" && p.kind != "php") p.to.dir = rootpath::prepare_dir(parent, {0, 0}, 0755, why);
            else if (ensure_home(fresh, account, uid, gid, why)) p.to.dir = rootpath::prepare_dir(parent, {static_cast<int>(uid), static_cast<int>(gid)}, 0700, why);
        }
        if (!why.empty() || !move(p.from, p.to, why, exdev)) break;
        restored.push(json::Value::object().set("kind", p.kind).set("path", p.to.path));
    }
    // The site file back, owned as its directory is (the server's account), 0640, never over another.
    if (why.empty()) {
        const Spot at = spot(sfile.string(), why);
        struct stat st {};
        const rootpath::Fd file(at.dir ? ::openat(at.dir.get(), at.name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640) : -1);
        if (!file || !write_all(file.get(), m["site_file"].get("text")) || ::fstat(at.dir.get(), &st) != 0 || ::fchown(file.get(), st.st_uid, st.st_gid) != 0 ||
            ::fsync(file.get()) != 0) {
            if (why.empty()) why = "write " + sfile.string() + ": " + std::strerror(errno);
            if (file) ::unlinkat(at.dir.get(), at.name.c_str(), 0);
        }
    }
    if (!why.empty()) {
        const std::string left = put_back(pieces, done);
        return fail(why + (left.empty() ? "; nothing was restored" : "; NOT put back into the trash, and still there: " + left));
    }
    std::string w;
    remove_entry(fresh, entry, w);  // the manifest and the empty directories
    return reply.set("ok", true).set("entry", entry).set("site", domain).set("account", account).set("site_file", sfile.string()).set("restored", restored)
        .set("app", m.get("app"));
}

json::Value trash_list(const Config& cfg) {
    json::Value reply = json::Value::object();
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return reply.set("ok", false).set("error", std::string("the configuration on disk does not load: ") + e.what());
    }
    json::Value entries = json::Value::array();
    const std::string tdir = trash_dir(fresh);
    std::string why;
    const rootpath::Fd trash = open_private_dir(tdir, false, why);
    if (!trash) return reply.set("ok", true).set("entries", entries).set("directory", tdir).set("trash_keep", static_cast<double>(fresh.control.trash_keep));
    std::vector<std::string> names = names_in(trash.get());
    std::erase_if(names, [](const std::string& n) { return !valid_trash_entry(n); });
    std::sort(names.begin(), names.end());
    const std::time_t now = std::time(nullptr);
    for (const auto& n : names) {
        std::string w;
        const json::Value m = read_manifest(tdir + "/" + n, w);
        json::Value item = json::Value::object().set("entry", n);
        if (m.is_null()) {
            entries.push(item.set("error", w));
            continue;
        }
        std::uint64_t bytes = 0, files = 0;
        for (const auto& p : m["pieces"].items())
            if (const Spot at = kept_spot(std::string(p.get("to")), false, w); at.dir) tree_size(at.dir.get(), at.name, bytes, files);
        const std::string account(m.get("account"));
        bool in_use = false;
        for (const auto& s : fresh.sites) in_use = in_use || (!account.empty() && s.user == account);
        const std::time_t exp = expires_at(m, fresh.control.trash_keep);
        item.set("site", m.get("site")).set("app", m.get("app")).set("account", account).set("account_in_use", in_use)
            .set("deleted_at", m.get("deleted_at")).set("expires_at", exp ? json::Value(iso_time(exp)) : json::Value(nullptr))
            .set("expired", exp != 0 && exp <= now).set("bytes", static_cast<double>(bytes)).set("files", static_cast<double>(files));
        json::Value pieces = json::Value::array();
        for (const auto& p : m["pieces"].items()) pieces.push(json::Value::object().set("kind", p.get("kind")).set("from", p.get("from")));
        item.set("pieces", std::move(pieces));
        entries.push(std::move(item));
    }
    return reply.set("ok", true).set("entries", entries).set("directory", tdir).set("trash_keep", static_cast<double>(fresh.control.trash_keep));
}

json::Value trash_delete(const json::Value& req, const Config& cfg) {
    json::Value reply = json::Value::object();
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return reply.set("ok", false).set("error", std::string("the configuration on disk does not load: ") + e.what());
    }
    const std::string entry(req.get("entry"));
    std::string why;
    if (look(kept_spot(trash_dir(fresh) + "/" + entry, false, why)).st_mode == 0) return reply.set("ok", false).set("error", "no trash entry " + entry + (why.empty() ? "" : " (" + why + ")"));
    if (!remove_entry(fresh, entry, why)) return reply.set("ok", false).set("error", why);
    return reply.set("ok", true).set("entry", entry).set("removed", true);
}

json::Value trash_expire(const Config& cfg) {
    json::Value reply = json::Value::object();
    const json::Value list = trash_list(cfg);
    if (!list["ok"].boolean()) return list;
    Config fresh;
    try {
        fresh = load_config(cfg.config_path);
    } catch (const std::exception& e) {
        return reply.set("ok", false).set("error", e.what());
    }
    json::Value removed = json::Value::array(), failed = json::Value::array();
    std::size_t kept = 0;
    for (const auto& e : list["entries"].items()) {
        if (!e["expired"].boolean()) {
            ++kept;
            continue;
        }
        std::string why;
        if (remove_entry(fresh, std::string(e.get("entry")), why)) removed.push(std::string(e.get("entry")));
        else failed.push(std::string(e.get("entry")) + ": " + why);
    }
    return reply.set("ok", true).set("removed", removed).set("failed", failed).set("kept", static_cast<double>(kept));
}

}  // namespace

// The helper's loop: one JSON line in, one out, until the server closes its end.
[[noreturn]] void helper_loop(int fd, const Config& cfg, provision::Role role, bool reader_apart) {
    // A root process that must not inherit the listeners or anything else: only the socket
    // (stdio points at /dev/null; program output comes back through our own pipe).
    close_all_but(fd);
    const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        ::dup2(devnull, 0);
        ::dup2(devnull, 1);
        ::dup2(devnull, 2);
        ::close(devnull);
    }
    uid_t server_uid = 0;
    if (!cfg.user.empty())
        if (const struct passwd* pw = ::getpwnam(cfg.user.c_str())) server_uid = pw->pw_uid;
    // Approval codes are checked here, against root's files, with the wrong codes counted in this
    // process, which the server cannot reset (docs/design-site-operations.md 27.5).
    approvers::Checker approval_checker;
    cgi::Starter scripts;  // its process goes when this one does
    std::string in;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;  // a signal is not the server closing its end
        if (n <= 0) break;
        in.append(buf, static_cast<std::size_t>(n));
        std::size_t nl;
        while ((nl = in.find('\n')) != std::string::npos) {
            std::string line = in.substr(0, nl);
            in.erase(0, nl + 1);
            // The server's id for this request, digits and a space in front of it, goes back in
            // front of the reply (provision::exchange): the server takes a reply only with the id
            // it sent. A line without one (the unit tests' own) is answered without one.
            std::string tag;
            if (const std::size_t sp = line.find(' '); sp != std::string::npos && sp > 0 && sp <= 20 &&
                                                       line.find_first_not_of("0123456789") == sp) {
                tag = line.substr(0, sp + 1);
                line.erase(0, sp + 1);
            }
            json::Value req, reply = json::Value::object();
            std::string err;
            if (!json::parse(line, req, err)) {
                reply.set("ok", false).set("error", "bad request: " + err);
            } else if (const bool read = provision::reader_op(req.get("op")), ping = req.get("op") == "ping";
                       role == provision::Role::reader ? !read && !ping : read && reader_apart) {
                // Each request has one helper (2026-11-04): the reader none but its reads and the
                // approval codes, the main helper none of those while a reader serves them, so no
                // request finds a second way in and the wrong codes are counted in one process.
                reply.set("ok", false).set("error", role == provision::Role::reader ? "the reading helper serves reads and approval codes only"
                                                                                    : "this request is the reading helper's");
            } else if (const std::string bad = provision::validate(req, cfg); !bad.empty()) {
                reply.set("ok", false).set("error", bad);
            } else {
                const std::string op(req.get("op"));
                std::string out, why;
                if (op == "ping") {
                    reply.set("ok", true);
                } else if (op == "account_add") {
                    const std::string name(req.get("name"));
                    if (::getpwnam(name.c_str())) {
                        reply.set("ok", true).set("output", "account exists");
                    } else if (const char* useradd = find_binary({"/usr/sbin/useradd", "/sbin/useradd"})) {
                        const int rc = run(useradd, {"--system", "--no-create-home", "--home-dir", cfg.state_dir + "/" + name,
                                                     "--shell", "/usr/sbin/nologin", name}, out);
                        reply.set("ok", rc == 0).set("output", out);
                        if (rc != 0) reply.set("error", "useradd exited " + std::to_string(rc));
                    } else {
                        reply.set("ok", false).set("error", "useradd not found");
                    }
                } else if (op == "site_layout") {
                    uid_t uid = 0;
                    gid_t gid = 0;
                    const std::string owner(req.get("owner"));
                    gid_t server_gid = 0;
                    if (const struct group* gr = ::getgrnam((cfg.group.empty() ? cfg.user : cfg.group).c_str())) server_gid = gr->gr_gid;
                    else if (const struct passwd* pw = ::getpwnam(cfg.user.c_str())) server_gid = pw->pw_gid;
                    if (!site_account(cfg, owner, uid, gid, why) || !lay_out(cfg, std::string(req.get("dir")), uid, server_gid, server_uid, why))
                        reply.set("ok", false).set("error", why);
                    else
                        reply.set("ok", true);
                } else if (op == "log_own") {
                    // The site's log, created by the reload as the server's account in sites/ (its own
                    // directory), given the site's group: reached as the server opens its logs (services/
                    // log.hpp open_below_log_dir: no link followed, a regular file with one name, the
                    // server account's or root's), then fchown on the descriptor, never by path.
                    const std::string file(req.get("file")), group(req.get("group"));
                    const struct group* gr = ::getgrnam(group.c_str());
                    std::string why;
                    const int f = gr ? open_below_log_dir(LogPlacement{logs_root(cfg), static_cast<long>(server_uid), -1}, file, O_RDONLY, 0, why) : -1;
                    if (!gr) reply.set("ok", false).set("error", "group " + group + " does not exist");
                    else if (f < 0) reply.set("ok", false).set("error", why);
                    else {
                        if (::fchown(f, server_uid, gr->gr_gid) == 0 && ::fchmod(f, 0640) == 0) reply.set("ok", true);
                        else reply.set("ok", false).set("error", file + ": " + std::strerror(errno));
                        ::close(f);
                    }
                } else if (op == "php_runtimes") {
                    // The PHP versions as root (docs/configuration.md 7b): php-fpm's configuration test
                    // opens its own log; every program by absolute path from discovery or root's file.
                    try {
                        const Config fresh = load_config(cfg.config_path, nullptr, true);
                        const php::Exec exec = [](const std::string& path, const std::vector<std::string>& args, std::string& out) {
                            return run(path.c_str(), args, out, 512 * 1024);
                        };
                        reply = control::php_versions_json(fresh, control::php_inventory(fresh, exec, true), std::time(nullptr));
                        reply.set("ok", true);
                    } catch (const std::exception& e) {
                        reply.set("ok", false).set("error", e.what());
                    }
                } else if (op == "pools_apply") {
                    reply = pools_apply(req, cfg, scripts);
                } else if (op == "app_install") {
                    reply = app_install(req, cfg);
                } else if (op == "file_op") {
                    reply = file_op(req, cfg);
                } else if (op == "history_expire") {
                    history::Settings hs;
                    if (req["history"].is_object()) {
                        hs.versions = static_cast<int>(req["history"]["versions"].num());
                        hs.days = static_cast<int>(req["history"]["days"].num());
                    }
                    reply = history::expire(history::dir_of(provision::sites_root(cfg)), 0, hs, std::time(nullptr));
                } else if (op == "file_copy") {
                    reply = file_copy(req, cfg);
                } else if (op == "task_run") {
                    reply = task_run(req, cfg);
                } else if (op == "credentials_tighten") {
                    reply = credentials_tighten(req, cfg);
                } else if (op == "env_read" || op == "env_write") {
                    reply = env_op(req, cfg);
#ifdef AGENSIO_HAS_AUTH
                } else if (op == "auth_users_read" || op == "auth_users_write") {
                    reply = auth_users_op(req, cfg);
#endif
                } else if (op == "approval_check") {
                    const auto r = approval_checker.check(approvers::dir_of(cfg), 0, req.get("code"), static_cast<std::int64_t>(std::time(nullptr)));
                    reply.set("ok", r.ok).set("approver", r.approver).set("error", r.error).set("locked_until", static_cast<double>(r.locked_until))
                        .set("failures", r.failures);
                } else if (op == "approvers_list") {
                    std::string problem;
                    json::Value list = json::Value::array();
                    for (const auto& a : approvers::list(approvers::dir_of(cfg), 0, problem))
                        list.push(json::Value::object().set("name", a.name).set("created", a.created).set("last_used_step", static_cast<double>(a.last_step))
                                      .set("problem", a.problem));
                    reply.set("ok", true).set("approvers", std::move(list)).set("dir", approvers::dir_of(cfg).string()).set("dir_problem", problem);
                } else if (op == "app_status" || op == "app_logs") {
                    reply = app_op(req, cfg);
                } else if (op == "service") {
                    reply = service_op(req, cfg);
                } else if (op == "app_check") {
                    reply = app_check(cfg);
                } else if (op == "host_protection") {
                    reply = host_protection(cfg);
                } else if (op == "site_trash") {
                    reply = site_trash(req, cfg);
                } else if (op == "site_restore") {
                    reply = site_restore(req, cfg);
                } else if (op == "trash_list") {
                    reply = trash_list(cfg);
                } else if (op == "trash_delete") {
                    reply = trash_delete(req, cfg);
                } else if (op == "trash_expire") {
                    reply = trash_expire(cfg);
                } else if (op == "log_expire") {
                    // access_log_keep_days (docs/configuration.md 8b, security row 58): the sites, their
                    // logs and days from the configuration on disk, nothing from the request; only the
                    // numbered rotations of logs below the log directory's sites/ (log_retention).
                    try {
                        const Config fresh = load_config(cfg.config_path);
                        reply = log_retention::expire(log_retention::keeps_of(fresh), std::time(nullptr));
                    } catch (const std::exception& e) {
                        reply = json::Value::object().set("ok", false).set("error", e.what());
                    }
                } else if (op == "env_check") {
                    // Health's read-only pass over the sites' environment files (appenv::inspect),
                    // the sites from the configuration on disk; no value leaves the helper.
                    try {
                        const Config fresh = load_config(cfg.config_path);
                        std::vector<std::string> sites;
                        std::map<std::string, std::string> apps;
                        for (const auto& s : fresh.sites)
                            if (proxy_app(s.app) && !s.server_names.empty() && apps.emplace(s.server_names.front(), s.app).second)
                                sites.push_back(s.server_names.front());
                        reply = appenv::inspect(appenv::dir_of(cfg.config_path), 0, sites, apps);
                    } catch (const std::exception& e) {
                        reply.set("ok", false).set("error", e.what());
                    }
                }
            }
            // The line written whole, the request's id in front of it.
            const std::string text = tag + reply.dump() + "\n";
            bool sent = true;
            for (std::size_t done = 0; done < text.size();) {
                const ssize_t w = ::write(fd, text.data() + done, text.size() - done);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) {
                    sent = false;
                    break;
                }
                done += static_cast<std::size_t>(w);
            }
            if (!sent) break;
        }
    }
    ::_exit(0);
}

// Forks one helper process on a socketpair of its own: the server's end in `fd`, its pid in `pid`.
bool spawn(const Config& cfg, provision::Role role, bool reader_apart, int& fd, int& pid, std::string& why) {
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) {
        why = std::string("socketpair: ") + std::strerror(errno);
        return false;
    }
    const pid_t child = ::fork();
    if (child < 0) {
        why = std::string("fork: ") + std::strerror(errno);
        ::close(pair[0]);
        ::close(pair[1]);
        return false;
    }
    if (child == 0) {
        ::close(pair[0]);
        helper_loop(pair[1], cfg, role, reader_apart);
    }
    ::close(pair[1]);
    fd = pair[0];
    pid = child;
    return true;
}

}  // namespace

namespace provision {
void serve(int fd, const Config& cfg, Role role, bool reader_apart) { helper_loop(fd, cfg, role, reader_apart); }

json::Value exchange(int fd, const json::Value& req, std::uint64_t id, bool& broken) {
    const auto lost = [&](const char* why) {
        broken = true;
        return json::Value::object().set("ok", false).set("error", why);
    };
    // The id goes in front of the request, not into it: it is the channel's, and a request's keys
    // are checked one by one by the helper's validators.
    const std::string tag = std::to_string(id) + " ";
    const std::string text = tag + req.dump() + "\n";
    // Written whole: a signal may interrupt the call before anything went or after a part of it.
    for (std::size_t done = 0; done < text.size();) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return lost("helper gone");
        done += static_cast<std::size_t>(n);
    }
    // The reply is the next line, however long the helper takes and whatever signal arrives
    // meanwhile. Until 0.1.0-alpha.152 an interrupted read was "helper gone" with the request
    // written: its reply stayed in the socket and answered the next request, and so on for every
    // request after (the memory-safety review of 2026-11-19, N4).
    std::string in;
    char buf[4096];
    while (in.find('\n') == std::string::npos) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return lost("helper gone");
        in.append(buf, static_cast<std::size_t>(n));
    }
    const std::size_t nl = in.find('\n');
    // One line, with this request's id in front: anything else is a reply to another request or
    // more than a reply, and neither may be taken for this one's (an approval_check must never
    // read another request's "ok").
    if (nl + 1 != in.size() || in.compare(0, tag.size(), tag) != 0) return lost("the helper answered out of step: its channel is closed");
    json::Value reply;
    std::string err;
    if (!json::parse(in.substr(tag.size(), nl - tag.size()), reply, err) || !reply.is_object()) return lost("the helper's reply is not JSON");
    return reply;
}
}  // namespace provision

bool Provisioner::start(const Config& cfg, ErrorLog& log) {
    if (::geteuid() != 0) {
        log.info("provisioning helper not started: the server does not start as root");
        return false;
    }
    // The reader first, so that neither child is forked holding the other's socket (each closes every
    // descriptor but its own anyway).
    std::string why;
    const bool reader = spawn(cfg, provision::Role::reader, false, reader_.fd, reader_.pid, why);
    if (!reader) log.warn("provisioning helper: its reader did not start (" + why + "): reads and approval codes wait for tasks, as before 0.1.0-alpha.127");
    if (!spawn(cfg, provision::Role::main, reader, main_.fd, main_.pid, why)) {
        log.error("provisioning helper: " + why);
        stop();  // the reader too: the server runs without the helper
        return false;
    }
    log.info("provisioning helper started (pid " + std::to_string(main_.pid) + "): accounts, site layout, pools, tasks, application install on request" +
             (reader ? "; its reader (pid " + std::to_string(reader_.pid) + "): the reads and approval codes, apart from tasks" : std::string()));
    return true;
}

Provisioner::Channel& Provisioner::channel_for(const json::Value& req) noexcept {
    return reader_.fd >= 0 && provision::reader_op(req.get("op")) ? reader_ : main_;
}

json::Value Provisioner::try_request(const json::Value& req) {
    Channel& c = channel_for(req);
    std::unique_lock lock(c.mutex, std::try_to_lock);
    if (!lock.owns_lock()) return json::Value::object().set("ok", false).set("busy", true);
    return exchange(c, req);  // under the lock taken here: nothing can slip in and make this wait
}

json::Value Provisioner::request(const json::Value& req) {
    Channel& c = channel_for(req);
    if (&c == &reader_) {  // reads take milliseconds to seconds; one that hangs is not waited for forever
        std::unique_lock lock(c.mutex, std::chrono::seconds(kReadWait));
        if (!lock.owns_lock()) return json::Value::object().set("ok", false).set("busy", true);
        return exchange(c, req);
    }
    std::lock_guard lock(c.mutex);
    return exchange(c, req);
}

json::Value Provisioner::read(const json::Value& req) { return &channel_for(req) == &reader_ ? request(req) : try_request(req); }

json::Value Provisioner::exchange(Channel& c, const json::Value& req) {
    if (c.fd < 0) return json::Value::object().set("ok", false).set("error", "no provisioning helper");
    bool broken = false;
    json::Value reply = provision::exchange(c.fd, req, c.next_id++, broken);
    if (broken) {  // a helper whose replies can no longer be paired with requests is asked nothing more: its end closed, it exits
        ::close(c.fd);
        c.fd = -1;
    }
    return reply;
}

void Provisioner::stop() noexcept {
    for (Channel* c : {&main_, &reader_}) {
        if (c->fd >= 0) {
            ::close(c->fd);
            c->fd = -1;
        }
        if (c->pid > 0) {
            int status = 0;
            ::waitpid(c->pid, &status, WNOHANG);
            c->pid = -1;
        }
    }
}

#else
bool Provisioner::start(const Config&, ErrorLog& log) {
    log.info("provisioning helper: not available on this platform");
    return false;
}
json::Value Provisioner::request(const json::Value&) { return json::Value::object().set("ok", false).set("error", "not available"); }
json::Value Provisioner::try_request(const json::Value&) { return json::Value::object().set("ok", false).set("error", "not available"); }
json::Value Provisioner::read(const json::Value&) { return json::Value::object().set("ok", false).set("error", "not available"); }
void Provisioner::stop() noexcept {}
#endif

Provisioner::~Provisioner() { stop(); }

}  // namespace agensio
