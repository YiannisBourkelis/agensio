#include "services/install.hpp"

#include "services/php_requirements.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <functional>
#include <ctime>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "services/accounts.hpp"
#include "services/archive.hpp"
#include "services/fetch.hpp"
#include "services/pools.hpp"
#include "services/tasks.hpp"
#include "config.hpp"
#include "services/sitebinary.hpp"

namespace agensio::install {

bool valid_upload_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 128 || name.front() == '.') return false;
    for (unsigned char c : name)
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    return true;
}

namespace {
// "20.4.0", "v20", "20.x": up to three numbers, x/X/* for any; false for anything else
// (a pre-release tag). `parts` counts the numbers given (an x ends the count).
bool parse_version(std::string_view v, int (&out)[3], int& parts) {
    if (!v.empty() && (v[0] == 'v' || v[0] == '=')) v.remove_prefix(1);
    out[0] = out[1] = out[2] = 0;
    parts = 0;
    if (v.empty() || v == "*" || v == "x" || v == "X") return true;
    for (int i = 0; i < 3; ++i) {
        const std::size_t dot = v.find('.');
        const std::string_view seg = v.substr(0, dot);
        if (seg == "x" || seg == "X" || seg == "*") return dot == std::string_view::npos || v.substr(dot + 1).find_first_not_of("xX*.") == std::string_view::npos;
        if (seg.empty() || seg.size() > 6 || seg.find_first_not_of("0123456789") != std::string_view::npos) return false;
        out[i] = std::atoi(std::string(seg).c_str());
        parts = i + 1;
        if (dot == std::string_view::npos) return true;
        v.remove_prefix(dot + 1);
    }
    return false;  // more than three parts
}
int compare(const int (&a)[3], const int (&b)[3]) {
    for (int i = 0; i < 3; ++i)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
}  // namespace

bool node_range_matches(std::string_view range, std::string_view version, bool& known) {
    known = false;
    int have[3], have_parts = 0;
    if (!parse_version(version, have, have_parts) || have_parts != 3) return false;
    bool any = false;
    for (std::size_t p = 0; p <= range.size();) {
        std::size_t bar = range.find("||", p);
        if (bar == std::string_view::npos) bar = range.size();
        std::string_view alt = range.substr(p, bar - p);
        p = bar + 2;
        // Comparators separated by spaces; ">= 20.4.0" is one comparator in two words.
        std::vector<std::string> comps;
        std::string pending;
        for (std::size_t q = 0; q < alt.size();) {
            while (q < alt.size() && alt[q] == ' ') ++q;
            std::size_t e = q;
            while (e < alt.size() && alt[e] != ' ') ++e;
            if (e > q) {
                std::string word(alt.substr(q, e - q));
                if (word == "-") return false;  // a hyphen range: not read
                if (word.find_first_not_of("<>=^~") == std::string::npos) pending += word;
                else {
                    comps.push_back(pending + word);
                    pending.clear();
                }
            }
            q = e;
        }
        if (!pending.empty()) return false;
        bool ok = true;
        for (const auto& c : comps) {
            std::size_t op_len = 0;
            for (std::string_view op : {">=", "<=", ">", "<", "=", "^", "~"})
                if (std::string_view(c).starts_with(op)) {
                    op_len = op.size();
                    break;
                }
            const std::string op = c.substr(0, op_len);
            int v[3], parts = 0;
            if (!parse_version(std::string_view(c).substr(op_len), v, parts)) return false;
            int hi[3] = {v[0], v[1], v[2]};  // the first version past a partial one (20 -> 21.0.0, 20.4 -> 20.5.0)
            if (parts == 1) hi[0] += 1, hi[1] = hi[2] = 0;
            else if (parts == 2) hi[1] += 1, hi[2] = 0;
            if (parts == 0) continue;  // "*": anything
            bool pass = false;
            if (op == ">=") pass = compare(have, v) >= 0;
            else if (op == ">") pass = parts == 3 ? compare(have, v) > 0 : compare(have, hi) >= 0;
            else if (op == "<") pass = compare(have, v) < 0;
            else if (op == "<=") pass = parts == 3 ? compare(have, v) <= 0 : compare(have, hi) < 0;
            else if (op == "^") {
                int top[3] = {v[0] + 1, 0, 0};
                if (v[0] == 0 && parts >= 2) top[0] = 0, top[1] = v[1] + 1, top[2] = 0;
                if (v[0] == 0 && v[1] == 0 && parts == 3) top[1] = 0, top[2] = v[2] + 1;
                pass = compare(have, v) >= 0 && compare(have, top) < 0;
            } else if (op == "~") {
                int top[3] = {v[0], v[1] + 1, 0};
                if (parts == 1) top[0] = v[0] + 1, top[1] = 0;
                pass = compare(have, v) >= 0 && compare(have, top) < 0;
            } else {  // "=" or none: exact, or the whole partial range
                pass = parts == 3 ? compare(have, v) == 0 : compare(have, v) >= 0 && compare(have, hi) < 0;
            }
            ok = ok && pass;
        }
        any = any || ok;
        if (bar == range.size()) break;
    }
    known = true;
    return any;
}

bool htaccess_denies_all(std::string_view text) noexcept {
    auto lower = [](std::string_view v) {
        std::string out(v);
        for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return out;
    };
    auto squeeze = [](std::string_view v) {  // trimmed, inner whitespace runs as one space
        std::string out;
        bool space = false;
        for (unsigned char c : v) {
            if (c == ' ' || c == '\t' || c == '\r') {
                space = !out.empty();
                continue;
            }
            if (space) out.push_back(' ');
            space = false;
            out.push_back(static_cast<char>(c));
        }
        return out;
    };
    int scoped = 0;  // depth of blocks that narrow the directive to some files or methods
    for (std::size_t p = 0; p < text.size();) {
        std::size_t nl = text.find('\n', p);
        if (nl == std::string_view::npos) nl = text.size();
        const std::string line = lower(squeeze(text.substr(p, nl - p)));
        p = nl + 1;
        if (line.empty() || line[0] == '#') continue;
        if (line[0] == '<') {
            const bool closing = line.size() > 1 && line[1] == '/';
            std::string tag = line.substr(closing ? 2 : 1);
            tag = tag.substr(0, tag.find_first_of(" >"));
            const bool transparent = tag == "ifmodule" || tag == "ifversion" || tag == "ifdefine";
            if (!transparent) scoped += closing ? -1 : 1;
            if (scoped < 0) scoped = 0;
            continue;
        }
        if (scoped > 0) continue;
        if (line == "require all denied" || line == "deny from all") return true;
    }
    return false;
}

std::string guess_node_entry(const json::Value& pj) {
    auto node_file = [](std::string_view cmd) -> std::string {
        while (!cmd.empty() && cmd.front() == ' ') cmd.remove_prefix(1);
        if (!cmd.starts_with("node ")) return "";
        cmd.remove_prefix(5);
        while (!cmd.empty() && cmd.front() == ' ') cmd.remove_prefix(1);
        std::string file(cmd.substr(0, cmd.find(' ')));
        if (file.starts_with("./")) file.erase(0, 2);
        return check_entry(file).empty() ? file : "";
    };
    const json::Value& scripts = pj["scripts"];
    std::string guess = node_file(scripts.get("start"));
    if (guess.empty() && scripts.get("start").starts_with("npm run ")) {
        std::string_view name = scripts.get("start").substr(8);
        name = name.substr(0, name.find(' '));
        guess = node_file(scripts.get(name));
    }
    if (guess.empty() && pj["main"].is_string()) {
        std::string m(pj.get("main"));
        if (m.starts_with("./")) m.erase(0, 2);
        if (check_entry(m).empty()) guess = m;
    }
    return guess;
}

bool valid_sha256(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (unsigned char c : hex)
        if (!std::isxdigit(c)) return false;
    return true;
}

#ifndef _WIN32

namespace {

json::Value failure(const std::string& what) { return json::Value::object().set("ok", false).set("error", what); }


// Removes everything below an open directory (not the directory itself), never following
// a symlink: what a failed extraction left behind.
void clear_directory(int dir_fd) {
    const int dup = ::dup(dir_fd);
    if (dup < 0) return;
    DIR* d = ::fdopendir(dup);
    if (!d) {
        ::close(dup);
        return;
    }
    ::rewinddir(d);
    std::vector<std::string> names;
    while (const struct dirent* e = ::readdir(d)) {
        const std::string_view n = e->d_name;
        if (n != "." && n != "..") names.emplace_back(n);
    }
    for (const auto& n : names) {
        struct stat st {};
        if (::fstatat(dir_fd, n.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            const int child = ::openat(dir_fd, n.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child >= 0) {
                clear_directory(child);
                ::close(child);
            }
            ::unlinkat(dir_fd, n.c_str(), AT_REMOVEDIR);
        } else {
            ::unlinkat(dir_fd, n.c_str(), 0);
        }
    }
    ::closedir(d);  // closes dup
}

bool directory_empty(int dir_fd, bool& empty) {
    const int dup = ::dup(dir_fd);
    if (dup < 0) return false;
    DIR* d = ::fdopendir(dup);
    if (!d) {
        ::close(dup);
        return false;
    }
    ::rewinddir(d);
    empty = true;
    while (const struct dirent* e = ::readdir(d)) {
        const std::string_view n = e->d_name;
        if (n != "." && n != "..") {
            empty = false;
            break;
        }
    }
    ::closedir(d);
    return true;
}

// Moves the children of `top` up into the target and removes `top`; false, with nothing
// moved, when a child carries the same name as `top`.
bool unwrap(int dir_fd, const std::string& top, std::string& error) {
    const int tfd = ::openat(dir_fd, top.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tfd < 0) {
        error = top + ": " + std::strerror(errno);
        return false;
    }
    DIR* d = ::fdopendir(::dup(tfd));
    std::vector<std::string> names;
    if (d) {
        ::rewinddir(d);
        while (const struct dirent* e = ::readdir(d)) {
            const std::string_view n = e->d_name;
            if (n != "." && n != "..") names.emplace_back(n);
        }
        ::closedir(d);
    }
    for (const auto& n : names)
        if (n == top) {
            ::close(tfd);
            error = "the top directory holds an entry of its own name";
            return false;
        }
    for (const auto& n : names) {
        if (::renameat(tfd, n.c_str(), dir_fd, n.c_str()) != 0) {
            error = "moving " + top + "/" + n + " up: " + std::strerror(errno);
            ::close(tfd);
            return false;
        }
    }
    ::close(tfd);
    if (::unlinkat(dir_fd, top.c_str(), AT_REMOVEDIR) != 0) {
        error = "removing the unwrapped " + top + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

// The name of the executing account, for the answer.
std::string account_name() {
    if (const auto u = accounts::user_with_uid(static_cast<unsigned>(::geteuid()))) return u->name;
    return "uid " + std::to_string(::geteuid());
}

std::string mode_text(mode_t mode) {
    char buf[8];
    std::snprintf(buf, sizeof buf, "%04o", static_cast<unsigned>(mode & 07777));
    return buf;
}

std::string group_name(gid_t gid) {
    if (const auto g = accounts::group_with_gid(static_cast<unsigned>(gid))) return g->name;
    return std::to_string(gid);
}

// Removes the directories a call created, deepest first; they are empty or were emptied.
void remove_created(const std::vector<std::string>& created) {
    for (auto it = created.rbegin(); it != created.rend(); ++it) ::rmdir(it->c_str());
}

// Why an openat(O_DIRECTORY | O_NOFOLLOW) failed, in words: a symlink is named as such.
std::string open_failure(int parent_fd, const std::string& name, const std::string& path) {
    const int e = errno;
    struct stat ls {};
    if ((e == ELOOP || e == ENOTDIR) && ::fstatat(parent_fd, name.c_str(), &ls, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(ls.st_mode))
        return path + " is a symlink; refused";
    return path + ": " + std::strerror(e);
}

}  // namespace

// What the next steps of a whole application's install depend on, seen as the account that
// installed it (2026-09-27 Writebook report): a Gemfile, the Ruby a .ruby-version pins, and
// whether Rails credentials came with it (without them the application reads
// SECRET_KEY_BASE from its environment, which the control handler then generates).
namespace {

// A small file of the installed tree, read as the installing account without following a symlink:
// "" when missing, not a regular file or larger than 512 KB (composer.json, WordPress's version.php).
std::string read_small(int dir_fd, const char* rel) {
    std::string text;
    const int fd = ::openat(dir_fd, rel, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return text;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= 512 * 1024) {
        char buf[16384];
        for (ssize_t n; (n = ::read(fd, buf, sizeof buf)) > 0 && text.size() <= 512 * 1024;) text.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return text;
}

json::Value strings_of(const std::vector<std::string>& v) {
    json::Value a = json::Value::array();
    for (const auto& x : v) a.push(x);
    return a;
}

}  // namespace

json::Value app_facts(int dir_fd, const std::string& ruby, const std::string& node) {
    auto regular = [&](const char* rel) {
        struct stat st {};
        return ::fstatat(dir_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
    };
    json::Value f = json::Value::object().set("gemfile", regular("Gemfile"))
                        .set("credentials", regular("config/credentials.yml.enc") || regular("config/credentials/production.yml.enc"))
                        .set("database_yml", regular("config/database.yml")).set("database_yml_example", regular("config/database.yml.example"))
                        .set("redmine", regular("lib/redmine/version.rb"))
                        .set("manage_py", regular("manage.py")).set("requirements_txt", regular("requirements.txt"));
    // A Django project's package: a top-level directory with wsgi.py (what `project` must name).
    json::Value packages = json::Value::array();
    if (const int dd = ::dup(dir_fd); dd >= 0) {
        if (DIR* d = ::fdopendir(dd)) {
            std::size_t seen = 0;
            while (const struct dirent* e = ::readdir(d)) {
                if (++seen > 4096 || packages.items().size() >= 16) break;
                const std::string n = e->d_name;
                if (n == "." || n == ".." || n.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) continue;
                if (regular((n + "/wsgi.py").c_str())) packages.push(n);
            }
            ::closedir(d);
        } else {
            ::close(dd);
        }
    }
    f.set("wsgi_packages", std::move(packages));
    const int fd = ::openat(dir_fd, ".ruby-version", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st {};
        char buf[64];
        const ssize_t n = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? ::read(fd, buf, sizeof buf) : -1;
        ::close(fd);
        std::string v;
        for (ssize_t i = 0; i < n && buf[i] != '\n' && buf[i] != '\r'; ++i) v.push_back(buf[i]);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
        if (v.starts_with("ruby-")) v.erase(0, 5);
        const bool clean = !v.empty() && v.size() <= 32 && v.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-_") == std::string::npos;
        if (clean) f.set("ruby_version", v);
    }
    // The pin against what the tasks will run (2026-09-27 report: the answer said "when that
    // is another version" without looking): the interpreter asked for its version, as this
    // account, in the site's directory, with nothing of ours in its environment.
    if (!f.get("ruby_version").empty() && !ruby.empty()) {
        tasks::Plan plan;
        plan.argv = {ruby, "-e", "print RUBY_VERSION"};
        plan.env = {"PATH=/usr/bin:/bin", "LANG=C.UTF-8"};
        plan.timeout = 20;
        plan.processes = 4096;  // the account's processes count (Puma's threads too); one fork is all this needs
        plan.term_grace = 2;
        plan.drain = 1;
        const json::Value r = tasks::run(plan, dir_fd);
        std::string out = tasks::clean_text(r.get("output"));
        while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) out.pop_back();
        const bool version = !out.empty() && out.size() <= 32 && out.find_first_not_of("0123456789.") == std::string::npos;
        if (r["exit"].type() == json::Value::Type::number && r["exit"].num() == 0 && version) f.set("runtime_ruby", out);
        else f.set("runtime_ruby_error", std::string(ruby) + " did not report its version: " + (r.get("error").empty() ? out.substr(0, 200) : std::string(r.get("error"))));
    }
    // A Node application (2026-09-28, the Uptime Kuma report): its package.json's name, the Node
    // it asks for, its scripts, whether a lockfile ships, and the file node would run.
    if (regular("package.json")) {
        std::string text;
        const int pf = ::openat(dir_fd, "package.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (pf >= 0) {
            char buf[16384];
            for (ssize_t n; (n = ::read(pf, buf, sizeof buf)) > 0 && text.size() < 256 * 1024;) text.append(buf, static_cast<std::size_t>(n));
            ::close(pf);
        }
        json::Value pj;
        std::string err;
        f.set("package_json", true).set("lockfile", regular("package-lock.json") || regular("npm-shrinkwrap.json"));
        if (text.size() < 256 * 1024 && json::parse(text, pj, err) && pj.is_object()) {
            const std::string name = tasks::clean_text(std::string(pj.get("name")).substr(0, 100));
            if (!name.empty()) f.set("package_name", name);
            if (const std::string_view eng = pj["engines"].get("node"); !eng.empty()) f.set("engines_node", tasks::clean_text(std::string(eng.substr(0, 100))));
            json::Value scripts = json::Value::array();
            for (const auto& m : pj["scripts"].members())
                if (scripts.items().size() < 64) scripts.push(tasks::clean_text(m.first.substr(0, 64)));
            f.set("scripts", std::move(scripts));
            if (const std::string guess = guess_node_entry(pj); !guess.empty()) f.set("entry_guess", guess);
        }
        if (!f.get("engines_node").empty() && !node.empty()) {
            tasks::Plan plan;
            plan.argv = {node, "--version"};
            plan.env = {"PATH=/usr/bin:/bin", "LANG=C.UTF-8"};
            plan.timeout = 20;
            plan.processes = 4096;
            plan.term_grace = 2;
            plan.drain = 1;
            const json::Value r = tasks::run(plan, dir_fd);
            std::string out = tasks::clean_text(r.get("output"));
            while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) out.pop_back();
            if (out.starts_with("v")) out.erase(0, 1);
            const bool version = !out.empty() && out.size() <= 32 && out.find_first_not_of("0123456789.") == std::string::npos;
            if (r["exit"].type() == json::Value::Type::number && r["exit"].num() == 0 && version) {
                f.set("runtime_node", out);
                bool known = false;
                const bool match = node_range_matches(f.get("engines_node"), out, known);
                f.set("engines_match", known ? json::Value(match) : json::Value(nullptr));
            } else {
                f.set("runtime_node_error", node + " did not report its version: " + (r.get("error").empty() ? out.substr(0, 200) : std::string(r.get("error"))));
            }
        }
    }
    // Directories the application's own .htaccess files deny to the web (2026-10-01, the
    // Kanboard proposal): read once, here, never at request time; the control plane proposes
    // the matching rules. Three levels deep, never through a symlink, parents cover children.
    {
        json::Value denied = json::Value::array();
        std::function<void(int, const std::string&, int)> walk = [&](int fd, const std::string& rel, int depth) {
            if (depth > 3 || denied.items().size() >= 32) return;
            if (!rel.empty()) {
                const int hf = ::openat(fd, ".htaccess", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                if (hf >= 0) {
                    struct stat hs {};
                    std::string text;
                    if (::fstat(hf, &hs) == 0 && S_ISREG(hs.st_mode) && hs.st_size <= 65536) {
                        char buf[8192];
                        for (ssize_t n; (n = ::read(hf, buf, sizeof buf)) > 0;) text.append(buf, static_cast<std::size_t>(n));
                    }
                    ::close(hf);
                    if (htaccess_denies_all(text)) {
                        denied.push(rel);
                        return;  // the parent covers what is below
                    }
                }
            }
            // A fresh description of the same directory: a dup would share the offset the listing
            // above left at the end, and the walk would see no subdirectory at all.
            const int dd = ::openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            DIR* d = dd >= 0 ? ::fdopendir(dd) : nullptr;
            if (!d) {
                if (dd >= 0) ::close(dd);
                return;
            }
            std::vector<std::string> subs;
            std::size_t seen = 0;
            while (const struct dirent* e = ::readdir(d)) {
                if (++seen > 4096) break;
                const std::string n = e->d_name;
                if (n == "." || n == ".." || n[0] == '.' || n.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos) continue;
                struct stat st {};
                if (::fstatat(::dirfd(d), n.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) subs.push_back(n);
            }
            ::closedir(d);
            std::sort(subs.begin(), subs.end());
            for (const auto& n : subs) {
                const int sub = ::openat(fd, n.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (sub < 0) continue;
                walk(sub, rel.empty() ? n : rel + "/" + n, depth + 1);
                ::close(sub);
            }
        };
        walk(dir_fd, "", 0);
        if (!denied.items().empty()) f.set("htaccess_denied", std::move(denied));
    }
    return f;
}

namespace {

}  // namespace

json::Value execute(const Request& req) {
    if (req.url.empty() == (req.upload_fd < 0)) return failure("give exactly one source: a url or an uploaded file");
    if (!req.sha256.empty() && !valid_sha256(req.sha256)) return failure("sha256 must be 64 hex digits");
    if (req.site_root.empty() || req.site_root.front() != '/') return failure("no site directory");
    if (!(req.target == req.site_root || (req.target.size() > req.site_root.size() && req.target.compare(0, req.site_root.size(), req.site_root) == 0 &&
                                          req.target[req.site_root.size()] == '/')))
        return failure("target " + req.target + " is not below the site's directory " + req.site_root);
    const uid_t me = ::geteuid();
    // The walk: the site's directory first, then every component of the target below it,
    // each opened without following symlinks and owned by this account. A missing one is
    // created with create_path (as this account, the parent's permission bits, the
    // set-gid bit and group handed down by the kernel) or ends the call.
    int cur = ::open(req.site_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur < 0) return failure("site directory " + open_failure(AT_FDCWD, req.site_root, req.site_root));
    struct stat st {};
    if (::fstat(cur, &st) != 0 || st.st_uid != me) {
        const std::string why = st.st_uid != me ? "belongs to uid " + std::to_string(st.st_uid) + ", not to the account installing (" + account_name() + "); refused" : std::strerror(errno);
        ::close(cur);
        return failure("site directory " + req.site_root + " " + why);
    }
    std::vector<std::string> created, would_create;
    std::string so_far = req.site_root;
    std::string rel = req.target.size() > req.site_root.size() ? req.target.substr(req.site_root.size() + 1) : "";
    auto fail_walk = [&](const std::string& what) {
        ::close(cur);
        remove_created(created);
        return failure(what);
    };
    std::size_t pos = 0;
    while (pos < rel.size()) {
        const std::size_t slash = rel.find('/', pos);
        const std::string part = rel.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
        pos = slash == std::string::npos ? rel.size() : slash + 1;
        if (part.empty() || part == "." || part == "..") return fail_walk("target " + req.target + ": '" + part + "' in the path; refused");
        const std::string path = so_far + "/" + part;
        if (!would_create.empty()) {  // a dry run past the first missing component: the rest would be created too
            would_create.push_back(path);
            so_far = path;
            continue;
        }
        int child = ::openat(cur, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0 && errno == ENOENT) {
            if (!req.create_path)
                return fail_walk("target " + path + " does not exist; send create_path: true to create it (as " + account_name() + ", below " + req.site_root + ")");
            if (req.dry_run) {
                would_create.push_back(path);
                so_far = path;
                continue;
            }
            struct stat parent {};
            ::fstat(cur, &parent);
            if (::mkdirat(cur, part.c_str(), parent.st_mode & 0777) != 0)
                return fail_walk(path + (errno == EEXIST ? " appeared meanwhile; refused (send the command again)" : std::string(": ") + std::strerror(errno)));
            created.push_back(path);
            child = ::openat(cur, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child < 0) return fail_walk(open_failure(cur, part, path));
            struct stat made {};
            if (::fstat(child, &made) != 0 || made.st_uid != me) {
                ::close(child);
                return fail_walk(path + " was not created by this account; refused");
            }
            if ((made.st_mode & 0777) != (parent.st_mode & 0777) && ::fchmod(child, (parent.st_mode & 0777) | (made.st_mode & 02000)) != 0) {
                ::close(child);
                return fail_walk(path + ": chmod: " + std::strerror(errno));
            }
        } else if (child < 0) {
            return fail_walk(open_failure(cur, part, path));
        } else {
            struct stat cs {};
            if (::fstat(child, &cs) != 0 || cs.st_uid != me) {
                const std::string why = cs.st_uid != me ? " belongs to uid " + std::to_string(cs.st_uid) + ", another account; refused" : std::string(": ") + std::strerror(errno);
                ::close(child);
                return fail_walk(path + why);
            }
        }
        ::close(cur);
        cur = child;
        so_far = path;
    }
    const int dir_fd = cur;
    if (would_create.empty()) {
        if (::fstat(dir_fd, &st) != 0) return fail_walk("target " + req.target + ": " + std::strerror(errno));
        bool empty = false;
        if (!directory_empty(dir_fd, empty)) return fail_walk("target " + req.target + ": cannot list it");
        if (!empty) return fail_walk("target " + req.target + " is not empty; an application is installed only into an empty directory");
    }
    json::Value created_json = json::Value::array();
    for (const auto& c : created) {
        struct stat cs {};
        ::stat(c.c_str(), &cs);
        created_json.push(json::Value::object().set("path", c).set("owner", account_name() + ":" + group_name(cs.st_gid)).set("mode", mode_text(cs.st_mode)));
    }
    if (req.dry_run) {
        ::close(dir_fd);
        json::Value wc = json::Value::array();
        for (const auto& w : would_create) wc.push(w);
        return json::Value::object().set("ok", true).set("dry_run", true).set("target", req.target).set("as", account_name()).set("would_create", wc);
    }
    // From here on, a failure empties the target and removes what was created.
    auto fail_install = [&](const std::string& what) {
        clear_directory(dir_fd);
        ::close(dir_fd);
        remove_created(created);
        return failure(what);
    };
    // The archive: the upload as given, or a download into an unlinked temporary file in
    // the target itself (same filesystem, the account's own space, gone with the descriptor).
    int archive_fd = req.upload_fd;
    std::uint64_t downloaded = 0;
    std::string final_url;
    if (!req.url.empty()) {
        archive_fd = ::openat(dir_fd, ".agensio-download", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (archive_fd < 0) return fail_install("cannot create a temporary file in " + req.target + ": " + std::strerror(errno));
        ::unlinkat(dir_fd, ".agensio-download", 0);
        fetch::Options opts;
        opts.max_bytes = req.max_download;
        opts.allow_private = req.allow_private;
        opts.ca_file = req.ca_file;
        fetch::Result r;
        std::string error;
        const bool ok = fetch::https_get(req.url, opts, [&](const char* p, std::size_t n, std::string& err) {
            while (n > 0) {
                const ssize_t w = ::write(archive_fd, p, n);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    err = std::string("writing the download: ") + std::strerror(errno);
                    return false;
                }
                p += w;
                n -= static_cast<std::size_t>(w);
            }
            return true;
        }, r, error);
        if (!ok) {
            ::close(archive_fd);
            return fail_install("download: " + error);
        }
        downloaded = r.bytes;
        final_url = r.final_url;
    }
    const std::string digest = sitebinary::digest(archive_fd);
    if (!req.sha256.empty()) {
        std::string want = req.sha256;
        for (auto& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (digest.empty()) {
            if (archive_fd != req.upload_fd) ::close(archive_fd);
            return fail_install("this build cannot compute sha256 (no OpenSSL); drop the check or use a build with TLS");
        }
        if (digest != want) {
            if (archive_fd != req.upload_fd) ::close(archive_fd);
            return fail_install("sha256 mismatch: the archive is " + digest + ", expected " + want + "; nothing installed");
        }
    }
    archive::FdSource source(archive_fd);
    archive::DirectorySink sink(dir_fd, st.st_mode & 0777);
    archive::Limits limits;
    archive::Summary summary;
    std::string error;
    const bool ok = archive::extract(source, sink, limits, summary, error);
    if (archive_fd != req.upload_fd) ::close(archive_fd);
    if (!ok) return fail_install("archive refused: " + error + "; " + (created.empty() ? "the directory is empty again" : "the directories created for it are gone again"));
    json::Value result = json::Value::object().set("ok", true).set("as", account_name()).set("target", req.target).set("created", created_json)
                             .set("files", static_cast<double>(summary.files))
                             .set("directories", static_cast<double>(summary.directories))
                             .set("bytes", static_cast<double>(summary.bytes))
                             .set("downloaded", static_cast<double>(downloaded))
                             .set("sha256", digest);
    if (!final_url.empty()) result.set("url", final_url);
    const bool unwrap_it = req.strip == 1 || (req.strip < 0 && summary.single_top && summary.files > 0);
    if (unwrap_it && !summary.top.empty() && summary.single_top) {
        std::string why;
        if (unwrap(dir_fd, summary.top, why)) result.set("unwrapped", summary.top);
        else result.set("warning", "kept the top directory " + summary.top + ": " + why);
    } else if (req.strip == 1) {
        result.set("warning", "strip requested but the archive has no single top directory; kept as is");
    }
    // The credential files of the preset (wp-config.php, Drupal's settings.php) are the
    // site's alone whatever the directory's pattern gave them: 0600, then checked with
    // the hosting rule itself, so the answer is never an ok the validator would refuse.
    json::Value secured = json::Value::array();
    const std::string sub = req.target.size() > req.site_root.size() ? req.target.substr(req.site_root.size() + 1) + "/" : "";
    for (const auto& secret : req.secrets) {
        std::string rel;
        if (sub.empty()) rel = secret;
        else if (secret.starts_with(sub)) rel = secret.substr(sub.size());
        else continue;
        const int f = ::openat(dir_fd, rel.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (f < 0) continue;
        // A file becomes 0600; a directory (.git, Laravel's config/ and storage/, Rails'
        // storage/) loses its group's read and write and everything for others (2750 ->
        // 2710). Before 2026-09-26 a directory here failed every install that carried one.
        struct stat fs {};
        const bool dir = ::fstat(f, &fs) == 0 && S_ISDIR(fs.st_mode);
        const unsigned want = dir ? secret_dir_mode(fs.st_mode & 07777) : 0600u;
        bool ok_mode = (dir || S_ISREG(fs.st_mode)) && ::fchmod(f, want) == 0 && ::fstat(f, &fs) == 0 &&
                       !secret_exposed(fs.st_mode & 07777, fs.st_gid, ::getegid());
        ::close(f);
        if (!ok_mode) return fail_install(req.target + "/" + rel + " holds credentials and could not be made private (owner " + std::to_string(fs.st_uid) + "); nothing installed");
        secured.push(req.target + "/" + rel);
    }
    result.set("secured", secured);
    if (sub.empty()) {
        json::Value facts = app_facts(dir_fd, req.ruby, req.node);
        // The PHP the site runs against what this release needs (docs/design-php-versions.md 7).
        if (!req.php_version.empty()) {
            std::string composer = read_small(dir_fd, "composer.json");  // Drupal's project declares nothing, its core/ does
            if (const php::Declared c = php::parse_composer(composer); c.php.empty() && c.ext.empty()) composer = read_small(dir_fd, "core/composer.json");
            const php::Declared declared = php::declared_from(composer, read_small(dir_fd, "wp-includes/version.php"));
            const php::RequirementCheck c = php::check_requirements(php::app_requirements(req.php_app), declared, req.php_version, req.php_modules, req.php_modules_known);
            json::Value p = json::Value::object().set("version", req.php_version);
            if (!declared.from.empty()) p.set("declared", json::Value::object().set("php", declared.php).set("from", declared.from).set("ext", strings_of(declared.ext)));
            if (c.judged) {
                p.set("range", c.range).set("outside", c.outside).set("untested", c.untested).set("missing", strings_of(c.missing))
                    .set("missing_recommended", strings_of(c.missing_recommended));
                if (!req.php_modules_known) p.set("extensions_unknown", true);
            }
            facts.set("php", p);
            if (c.blocks() && !req.ignore_requirements) {
                std::string why = c.outside ? "it needs PHP " + c.range + " and the site runs " + req.php_version : std::string();
                if (!c.missing.empty()) {
                    std::string list;
                    for (const auto& e : c.missing) list += (list.empty() ? "" : ", ") + e;
                    why += (why.empty() ? "" : "; ") + std::string("it requires the PHP extension") + (c.missing.size() == 1 ? " " : "s ") + list +
                           ", which the site's PHP " + req.php_version + " does not load";
                }
                return fail_install("this release cannot run on the site's PHP: " + why + "; nothing installed (switch the site to a version php_versions lists "
                                    "that meets it, or have root install what is missing; ignore_requirements installs it anyway)");
            }
        }
        // A Laravel Rust or Laravel Go release (docs/design-site-operations.md 28.6): its binary, checked and hashed as this
        // account; a release with no program for this machine is taken out again.
        if (!req.binary_app.empty()) {
            std::string refused;
            const json::Value release = binary_release(dir_fd, req.target, req.binary_app, req.entry, refused);
            if (!refused.empty()) return fail_install(refused + "; nothing installed");
            for (const auto& [k, v] : release.members()) facts.set(k, v);
        }
        result.set("facts", facts);
    }
    ::close(dir_fd);
    return result;
}

namespace {
// Whether `rel` below `dir_fd` is a program a site could run: a regular file with its owner's execute bit whose first
// bytes are an ELF header, opened without following a link and without waiting.
bool elf_program(int dir_fd, const std::string& rel) {
    const int fd = ::openat(dir_fd, rel.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    char head[4];
    const bool ok = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IXUSR) && ::pread(fd, head, 4, 0) == 4 &&
                    std::string_view(head, 4) == std::string_view("\x7f" "ELF", 4);
    ::close(fd);
    return ok;
}

// The programs of a release: at its top and in target/release/ (where Cargo writes one), names only, at most 16.
std::vector<std::string> release_programs(int dir_fd) {
    std::vector<std::string> out;
    for (const char* sub : {"", "target/release"}) {
        // Opened anew, never a dup: a duplicate shares the directory's read position, which an earlier walk left at its end.
        const int d = ::openat(dir_fd, *sub ? sub : ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (d < 0) continue;
        DIR* dir = ::fdopendir(d);
        if (!dir) {
            ::close(d);
            continue;
        }
        std::size_t seen = 0;
        while (const struct dirent* e = ::readdir(dir)) {
            const std::string n = e->d_name;
            if (++seen > 4096 || out.size() >= 16) break;
            if (n.empty() || n[0] == '.') continue;
            const std::string rel = *sub ? std::string(sub) + "/" + n : n;
            if (check_entry(rel, "laravel-go").empty() && elf_program(dir_fd, rel)) out.push_back(rel);
        }
        ::closedir(dir);
    }
    std::sort(out.begin(), out.end());
    return out;
}
}  // namespace

json::Value binary_release(int dir_fd, const std::string& root, const std::string& app, const std::string& entry, std::string& refused) {
    json::Value f = json::Value::object();
    auto regular = [&](const char* rel) {
        struct stat st {};
        return ::fstatat(dir_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
    };
    auto directory = [&](const char* rel) {
        struct stat st {};
        return ::fstatat(dir_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode);
    };
    // The binary: the site's entry, else Go's own name, else the one program the release holds.
    std::string chosen = entry;
    if (chosen.empty()) {
        const std::vector<std::string> found = release_programs(dir_fd);
        if (app == "laravel-go" && std::find(found.begin(), found.end(), "app") != found.end()) chosen = "app";
        else if (found.size() == 1) chosen = found.front();
        if (chosen.empty() && !found.empty()) {
            json::Value c = json::Value::array();
            for (const auto& p : found) c.push(p);
            f.set("binary_candidates", std::move(c));  // several: the site's entry decides (site_update with entry)
        }
        if (chosen.empty() && found.empty()) {
            refused = "the archive holds no program for this site to run: a " + std::string(app == "laravel-rust" ? "Laravel Rust" : "Laravel Go") +
                      " release is the binary (" + (app == "laravel-rust" ? "target/release/NAME, or at the top" : "app") + "), public/ and storage/" +
                      (app == "laravel-rust" ? std::string(", resources/views/") : std::string()) + ", built for this machine";
            return f;
        }
    }
    if (!chosen.empty()) {
        sitebinary::Facts b;
        std::string why;
        const int fd = sitebinary::open_binary(dir_fd, root, chosen, b, why);
        if (fd < 0) {
            refused = "the release's binary: " + why;
            return f;
        }
        b.sha256 = sitebinary::digest(fd);
        ::close(fd);
        f.set("binary", json::Value::object().set("path", b.path).set("entry", chosen).set("sha256", b.sha256).set("size", static_cast<double>(b.size))
                            .set("machine", b.machine).set("identity", b.identity));
        if (entry.empty()) f.set("entry_guess", chosen);
    }
    f.set("frontend_built", regular("public/build/manifest.json"));
    if (app == "laravel-rust") f.set("views", directory("resources/views"));
    // What the application writes (uploads, its files): made here when the archive brought none, the account's own.
    if (!directory("storage")) f.set("storage_created", ::mkdirat(dir_fd, "storage", 0750) == 0);
    // A key the archive's .env brings: perhaps the build machine's (the guides: a production key of its own).
    bool key = false;
    if (regular(".env")) {
        const int ef = ::openat(dir_fd, ".env", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        std::string text;
        if (ef >= 0) {
            char buf[8192];
            for (ssize_t n; text.size() < 64 * 1024 && (n = ::read(ef, buf, sizeof buf)) > 0;) text.append(buf, static_cast<std::size_t>(n));
            ::close(ef);
        }
        for (std::size_t p = 0; p < text.size();) {
            const std::size_t end = std::min(text.find('\n', p), text.size());
            std::string_view line(text.data() + p, end - p);
            if (line.starts_with("export ")) line.remove_prefix(7);
            if (line.starts_with("APP_KEY=") && line.size() > 8 && line.substr(8) != "\"\"" && line.substr(8) != "''") key = true;
            p = end + 1;
        }
    }
    f.set("dotenv_app_key", key);
    return f;
}

int walk_dirs(int root_fd, const std::string& root_path, const std::string& rel, std::string& error, bool& missing) {
    return walk_dirs_owned(root_fd, root_path, rel, ::geteuid(), error, missing);
}

int walk_dirs_owned(int root_fd, const std::string& root_path, const std::string& rel, uid_t owner, std::string& error, bool& missing) {
    missing = false;
    int cur = ::dup(root_fd);
    if (cur < 0) {
        error = std::strerror(errno);
        return -1;
    }
    std::string so_far = root_path;
    std::size_t pos = 0;
    while (pos < rel.size()) {
        const std::size_t slash = rel.find('/', pos);
        const std::string part = rel.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
        pos = slash == std::string::npos ? rel.size() : slash + 1;
        if (part.empty()) continue;
        const std::string path = so_far + "/" + part;
        const int child = ::openat(cur, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0) {
            missing = errno == ENOENT;
            error = missing ? path + " does not exist" : open_failure(cur, part, path);
            ::close(cur);
            return -1;
        }
        struct stat st {};
        if (::fstat(child, &st) != 0 || st.st_uid != owner) {
            error = st.st_uid != owner ? path + " belongs to uid " + std::to_string(st.st_uid) + ", another account; refused" : path + ": " + std::strerror(errno);
            ::close(child);
            ::close(cur);
            return -1;
        }
        ::close(cur);
        cur = child;
        so_far = path;
    }
    return cur;
}

void split_leaf(const std::string& rel, std::string& dir, std::string& leaf) {
    const std::size_t slash = rel.rfind('/');
    dir = slash == std::string::npos ? "" : rel.substr(0, slash);
    leaf = slash == std::string::npos ? rel : rel.substr(slash + 1);
}

std::string executing_account() { return account_name(); }
std::string mode_string(unsigned mode) { return mode_text(static_cast<mode_t>(mode)); }

json::Value copy_file(const CopyRequest& req) {
    std::string cf, ct, why;
    if (!archive::clean_path(req.from, cf, why) || cf != req.from) return failure("from: " + (why.empty() ? "not a clean relative path" : why));
    if (!archive::clean_path(req.to, ct, why) || ct != req.to) return failure("to: " + (why.empty() ? "not a clean relative path" : why));
    if (cf == ct) return failure("from and to are the same path");
    if (req.site_root.empty() || req.site_root.front() != '/') return failure("no site directory");
    const uid_t me = ::geteuid();
    const int root_fd = ::open(req.site_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) return failure("site directory " + open_failure(AT_FDCWD, req.site_root, req.site_root));
    struct stat rs {};
    if (::fstat(root_fd, &rs) != 0 || rs.st_uid != me) {
        ::close(root_fd);
        return failure("site directory " + req.site_root + " belongs to uid " + std::to_string(rs.st_uid) + ", not to the account copying (" + account_name() + "); refused");
    }
    const std::string from_abs = req.site_root + "/" + cf, to_abs = req.site_root + "/" + ct;
    // The source: a regular file reached without following a symlink.
    std::string fdir, fleaf, tdir, tleaf, error;
    split_leaf(cf, fdir, fleaf);
    split_leaf(ct, tdir, tleaf);
    bool missing = false;
    const int from_dir = walk_dirs(root_fd, req.site_root, fdir, error, missing);
    if (from_dir < 0) {
        ::close(root_fd);
        return failure("from: " + error);
    }
    const int src = ::openat(from_dir, fleaf.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src < 0) {
        const std::string what = errno == ENOENT ? from_abs + " does not exist" : open_failure(from_dir, fleaf, from_abs);
        ::close(from_dir);
        ::close(root_fd);
        return failure("from: " + what);
    }
    ::close(from_dir);
    struct stat ss {};
    if (::fstat(src, &ss) != 0 || !S_ISREG(ss.st_mode)) {
        ::close(src);
        ::close(root_fd);
        return failure("from: " + from_abs + (S_ISDIR(ss.st_mode) ? " is a directory; only a single regular file is copied" : " is not a regular file; refused"));
    }
    if (static_cast<std::uint64_t>(ss.st_size) > req.max_bytes) {
        ::close(src);
        ::close(root_fd);
        return failure("from: " + from_abs + " is " + std::to_string(ss.st_size) + " bytes, above the limit of " + std::to_string(req.max_bytes));
    }
    // The destination: its parent must exist (create_path is site-install's job), the
    // leaf must not, unless overwrite; a symlink or a directory there is refused outright.
    const int to_dir = walk_dirs(root_fd, req.site_root, tdir, error, missing);
    ::close(root_fd);
    if (to_dir < 0) {
        ::close(src);
        return failure("to: " + error + (missing ? " (create it first with site-install --create-path)" : ""));
    }
    struct stat ds {}, es {};
    ::fstat(to_dir, &ds);
    json::Value replaced;
    if (::fstatat(to_dir, tleaf.c_str(), &es, AT_SYMLINK_NOFOLLOW) == 0) {
        std::string what;
        if (S_ISLNK(es.st_mode)) what = to_abs + " is a symlink; refused";
        else if (S_ISDIR(es.st_mode)) what = to_abs + " is a directory; refused";
        else if (!S_ISREG(es.st_mode)) what = to_abs + " is not a regular file; refused";
        else if (es.st_dev == ss.st_dev && es.st_ino == ss.st_ino) what = to_abs + " is the same file as the source";
        else if (!req.overwrite) what = to_abs + " exists; send overwrite: true to replace it";
        if (!what.empty()) {
            ::close(to_dir);
            ::close(src);
            return failure("to: " + what);
        }
        char stamp[32];
        std::tm tm{};
        ::localtime_r(&es.st_mtime, &tm);
        std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%S", &tm);
        replaced = json::Value::object().set("bytes", static_cast<double>(es.st_size)).set("mtime", stamp);
    } else if (errno != ENOENT) {
        const std::string what = std::strerror(errno);
        ::close(to_dir);
        ::close(src);
        return failure("to: " + to_abs + ": " + what);
    }
    const bool secret = std::find(req.secrets.begin(), req.secrets.end(), ct) != req.secrets.end();
    const unsigned mode = secret ? 0600u : (ds.st_mode & 0666) | ((ss.st_mode & 0111) ? (ds.st_mode & 0111) : 0);
    if (req.dry_run) {
        ::close(to_dir);
        ::close(src);
        json::Value v = json::Value::object().set("ok", true).set("dry_run", true).set("as", account_name()).set("from", from_abs).set("to", to_abs)
                            .set("bytes", static_cast<double>(ss.st_size)).set("mode", mode_text(mode)).set("secured", secret);
        if (!replaced.is_null()) v.set("would_replace", replaced);
        return v;
    }
    // Written under a temporary name, then linked (no overwrite: an EEXIST here is the
    // race the check could not see) or renamed (overwrite) into place.
    const std::string tmp = ".agensio-copy." + std::to_string(::getpid());
    const int dst = ::openat(to_dir, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst < 0) {
        const std::string what = std::strerror(errno);
        ::close(to_dir);
        ::close(src);
        return failure("to: cannot create a temporary file next to " + to_abs + ": " + what);
    }
    auto abort_copy = [&](const std::string& what) {
        ::close(dst);
        ::unlinkat(to_dir, tmp.c_str(), 0);
        ::close(to_dir);
        ::close(src);
        return failure(what);
    };
    std::vector<char> buf(64 * 1024);
    std::uint64_t copied = 0;
    for (;;) {
        const ssize_t n = ::read(src, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            return abort_copy("reading " + from_abs + ": " + std::strerror(errno));
        }
        if (n == 0) break;
        copied += static_cast<std::uint64_t>(n);
        if (copied > req.max_bytes) return abort_copy(from_abs + " grew past the limit while copying");
        const char* p = buf.data();
        std::size_t left = static_cast<std::size_t>(n);
        while (left > 0) {
            const ssize_t w = ::write(dst, p, left);
            if (w < 0) {
                if (errno == EINTR) continue;
                return abort_copy("writing " + to_abs + ": " + std::strerror(errno));
            }
            p += w;
            left -= static_cast<std::size_t>(w);
        }
    }
    if (::fchmod(dst, mode) != 0 || ::fsync(dst) != 0) return abort_copy(to_abs + ": " + std::strerror(errno));
    if (secret) {  // the hosting rule on what was just written, before it is placed
        struct stat ws {};
        if (::fstat(dst, &ws) != 0 || secret_exposed(ws.st_mode & 07777, ws.st_gid, ::getegid()))
            return abort_copy(to_abs + " holds credentials and would be readable by others; refused");
    }
    ::close(dst);
    const bool placed = replaced.is_null() ? ::linkat(to_dir, tmp.c_str(), to_dir, tleaf.c_str(), 0) == 0 : ::renameat(to_dir, tmp.c_str(), to_dir, tleaf.c_str()) == 0;
    if (!placed) {
        const std::string what = errno == EEXIST ? to_abs + " appeared meanwhile; refused (send overwrite: true to replace it)" : to_abs + ": " + std::strerror(errno);
        ::unlinkat(to_dir, tmp.c_str(), 0);
        ::close(to_dir);
        ::close(src);
        return failure("to: " + what);
    }
    if (replaced.is_null()) ::unlinkat(to_dir, tmp.c_str(), 0);
    ::close(to_dir);
    ::close(src);
    json::Value v = json::Value::object().set("ok", true).set("as", account_name()).set("from", from_abs).set("to", to_abs)
                        .set("bytes", static_cast<double>(copied)).set("mode", mode_text(mode)).set("secured", secret);
    if (!replaced.is_null()) v.set("replaced", replaced);
    return v;
}

#else
json::Value execute(const Request&) { return json::Value::object().set("ok", false).set("error", "not available on this platform"); }
json::Value copy_file(const CopyRequest&) { return json::Value::object().set("ok", false).set("error", "not available on this platform"); }
#endif

}  // namespace agensio::install
