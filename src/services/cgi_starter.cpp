#include "services/cgi_starter.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>

#ifndef _WIN32
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <iostream>
#include <poll.h>
#include <random>
#include <spawn.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "services/accounts.hpp"
#include "services/pools.hpp"

extern char** environ;
#endif

namespace agensio::cgi {

std::string socket_name(const SiteConfig& site) {
    // No account's name holds a '.' or an '@' (account_name in config.cpp).
    if (site.user.empty()) return "@server.sock";
    return site.user + (site.group.empty() ? "" : "." + site.group) + ".sock";
}

bool adds_account(const Config& running, const Config& fresh) {
    return std::any_of(fresh.sites.begin(), fresh.sites.end(), [&](const SiteConfig& s) {
        return s.cgi_locations && std::none_of(running.sites.begin(), running.sites.end(), [&](const SiteConfig& r) {
            return r.cgi_locations && socket_name(r) == socket_name(s);
        });
    });
}

void encode_script(std::string& out, std::string_view cwd, const std::vector<std::string>& argv, const std::vector<std::string>& env) {
    const std::size_t at = out.size();
    out.append(kScriptHead, '\0');
    auto put = [&out](std::string_view s) { out.append(s.substr(0, s.find('\0'))).push_back('\0'); };
    put(cwd);
    for (const auto& a : argv) put(a);
    put("");  // no argument is empty: the end of them
    for (const auto& e : env) put(e);
    const auto size = static_cast<std::uint32_t>(out.size() - at - kScriptHead);
    std::memcpy(out.data() + at, &size, kScriptHead);
}

bool parse_script(std::string& text, Script& out) {
    if (text.empty() || text.back() != '\0') return false;
    char* p = text.data();
    char* const end = p + text.size();
    auto next = [&p] {
        char* const s = p;
        p += std::strlen(p) + 1;
        return s;
    };
    out.cwd = next();
    bool ended = false;
    while (p != end && !ended) {
        char* const s = next();
        ended = *s == '\0';
        out.argv.push_back(ended ? nullptr : s);
    }
    while (p != end) out.env.push_back(next());
    out.env.push_back(nullptr);
    return ended && out.argv.size() > 1;
}

#ifdef _WIN32
std::string folder(const Config&) { return {}; }
int ask(const std::string&, int, int) noexcept { return -1; }
bool Starter::apply(const Config&, const std::string&, const std::set<std::string>*, std::string&, std::string&) { return true; }
int starter_main(int, char**) { return 2; }
#else

using rootpath::Fd;

namespace {

constexpr int kLine = 3;  // the connection to the launcher; in a script's process, to the worker that asked for it

bool address_of(const std::string& path, sockaddr_un& a) noexcept {
    a = {};
    a.sun_family = AF_UNIX;
    if (path.size() >= sizeof a.sun_path) {
        errno = ENAMETOOLONG;
        return false;
    }
    std::memcpy(a.sun_path, path.data(), path.size());
    return true;
}

void on_exec_close(int fd) noexcept { ::fcntl(fd, F_SETFD, FD_CLOEXEC); }
void not_blocking(int fd) noexcept { ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK); }

void close_from(int from) noexcept {
#if defined(__linux__) && defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
    if (::close_range(static_cast<unsigned>(from), ~0U, 0) == 0) return;
#endif
    struct rlimit rl {};
    const long top = ::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY ? static_cast<long>(rl.rlim_cur) : 1L << 20;
    for (long fd = from; fd < top; ++fd) ::close(static_cast<int>(fd));
}

}  // namespace

std::string folder(const Config& cfg) {
    if (::geteuid() == 0) return cfg.state_dir + "/.server/cgi";  // `.server`: no account's name (served_record)
    const char* tmp = std::getenv("TMPDIR");
    std::random_device random;
    char name[40];
    std::snprintf(name, sizeof name, "/agensio-cgi-%08x%08x", random(), random());
    return (tmp && *tmp == '/' ? std::string(tmp) : std::string("/tmp")) + name;
}

// ---- the worker ----

int ask(const std::string& socket, int io, int errors) noexcept {
    sockaddr_un to;
    if (!address_of(socket, to)) return -1;
    Fd line(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!line) return -1;
    on_exec_close(line.get());
    not_blocking(line.get());
    if (::connect(line.get(), reinterpret_cast<const sockaddr*>(&to), sizeof to) != 0) return -1;
    char byte = 0;
    iovec one{&byte, 1};
    const int fds[2] = {io, errors};
    alignas(cmsghdr) char room[CMSG_SPACE(sizeof fds)] = {};
    msghdr m{};
    m.msg_iov = &one;
    m.msg_iovlen = 1;
    m.msg_control = room;
    m.msg_controllen = sizeof room;
    cmsghdr* const c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof fds);
    std::memcpy(CMSG_DATA(c), fds, sizeof fds);
    return ::sendmsg(line.get(), &m, 0) == 1 ? line.release() : -1;
}

// ---- the process ----

namespace {

struct Account {
    uid_t uid = 0;
    gid_t gid = 0;
    std::vector<gid_t> groups;
};

struct Door {
    Fd fd;
    std::string name;
    ino_t file = 0;
    Account who;
};

struct Running {
    pid_t pid = 0;
    int line = -1;  // -1: its asker has gone and it was ended; it stays here until it is waited for
};

// "NAME UID GID GROUP,GROUP": the launcher's text (Starter::apply).
bool read_account(const std::string& text, bool root, Door& out) {
    const std::size_t space = text.find(' ');
    out.name = text.substr(0, space);
    if (!root) return true;
    if (space == std::string::npos) return false;
    char* at = nullptr;
    out.who.uid = static_cast<uid_t>(std::strtoul(text.c_str() + space, &at, 10));
    out.who.gid = static_cast<gid_t>(std::strtoul(at, &at, 10));
    while (*at != '\0') out.who.groups.push_back(static_cast<gid_t>(std::strtoul(at + 1, &at, 10)));
    return out.who.uid != 0 && out.who.gid != 0;
}

// The socket under a name of its own first, listening. The names are taken over when every one is there (starter_main), so
// whoever connects meanwhile reaches the process before this one or this one, never nobody, and a process that could not
// open them all leaves the one before as it was. In the folder, which is the current directory.
bool open_door(Door& door, gid_t server) {
    const std::string fresh = door.name + ".new";
    sockaddr_un at;
    struct stat st {};
    ::unlink(fresh.c_str());
    if (!address_of(fresh, at)) return false;
    door.fd = Fd(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!door.fd) return false;
    not_blocking(door.fd.get());
    ::umask(0117);
    const bool bound = ::bind(door.fd.get(), reinterpret_cast<const sockaddr*>(&at), sizeof at) == 0;
    ::umask(022);
    if (!bound || (::geteuid() == 0 && ::lchown(fresh.c_str(), 0, server) != 0) || ::lstat(fresh.c_str(), &st) != 0) return false;
    door.file = st.st_ino;
    return ::listen(door.fd.get(), SOMAXCONN) == 0;
}

// The sockets of accounts that are no longer given.
void remove_others(const std::vector<Door>& doors) {
    DIR* const dir = ::opendir(".");
    if (!dir) return;
    std::vector<std::string> gone;
    while (const dirent* e = ::readdir(dir)) {
        const std::string name = e->d_name;
        if (name.front() != '.' && std::none_of(doors.begin(), doors.end(), [&](const Door& d) { return d.name == name; })) gone.push_back(name);
    }
    ::closedir(dir);
    for (const auto& name : gone) ::unlink(name.c_str());
}

[[noreturn]] void give_up(int error) {
    (void)!::write(kLine, &error, sizeof error);
    ::_exit(127);
}

bool read_whole(int fd, char* to, std::size_t n) {
    while (n != 0) {
        const ssize_t got = ::read(fd, to, n);
        if (got < 0 && errno == EINTR) continue;
        if (got == 0) errno = ECONNRESET;
        if (got <= 0) return false;
        to += got;
        n -= static_cast<std::size_t>(got);
    }
    return true;
}

bool receive(int (&fds)[2]) {
    char byte = 0;
    iovec one{&byte, 1};
    alignas(cmsghdr) char room[CMSG_SPACE(sizeof fds)] = {};
    msghdr m{};
    m.msg_iov = &one;
    m.msg_iovlen = 1;
    m.msg_control = room;
    m.msg_controllen = sizeof room;
    ssize_t got = 0;
    do got = ::recvmsg(kLine, &m, 0);
    while (got < 0 && errno == EINTR);
    if (got < 0) return false;
    const cmsghdr* const c = CMSG_FIRSTHDR(&m);
    if (got != 1 || !c || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof fds)) {
        errno = EPROTO;
        return false;
    }
    std::memcpy(fds, CMSG_DATA(c), sizeof fds);
    return true;
}

// The fork. It is root until the account is taken for good, and reads nothing before that.
[[noreturn]] void become_script(int line, const Account& who) {
    ::dup2(line, kLine);
    on_exec_close(kLine);
    close_from(kLine + 1);
    for (const int s : {SIGHUP, SIGINT, SIGTERM, SIGUSR1, SIGPIPE, SIGCHLD}) std::signal(s, SIG_DFL);
    ::setsid();  // a group of its own, ended whole, and a session no other account's script is in
    if (::geteuid() == 0) {
        if (::setgroups(static_cast<int>(who.groups.size()), who.groups.data()) != 0 || ::setgid(who.gid) != 0 || ::setuid(who.uid) != 0)
            give_up(errno);
        if (::setuid(0) == 0 || ::geteuid() != who.uid || ::getegid() != who.gid) give_up(EPERM);
    }
    (void)::fcntl(kLine, F_SETFL, 0);  // on BSD and macOS accept gives it the listener's O_NONBLOCK
    int fds[2];
    if (!receive(fds)) give_up(errno);
    std::uint32_t size = 0;
    if (!read_whole(fds[0], reinterpret_cast<char*>(&size), kScriptHead)) give_up(errno);
    if (size > kScriptMax) give_up(E2BIG);
    std::string text(size, '\0');
    Script script;
    if (!read_whole(fds[0], text.data(), size)) give_up(errno);
    if (!parse_script(text, script)) give_up(EPROTO);
    ::dup2(fds[0], 0);
    ::dup2(fds[0], 1);
    ::dup2(fds[1], 2);
    close_from(kLine + 1);
    if (::chdir(script.cwd) == 0) ::execve(script.argv[0], script.argv.data(), script.env.data());
    give_up(errno);
}

int child_ended[2] = {-1, -1};  // a byte for each SIGCHLD: poll cannot wait for a process
void on_child(int) {
    const int e = errno;
    (void)!::write(child_ended[1], "", 1);
    errno = e;
}

class Serving {
public:
    explicit Serving(std::vector<Door> doors) : doors_(std::move(doors)) {}

    void run() {
        while (!(finishing_ && running_.empty()) && turn()) {}
    }

private:
    // One wait and what it brought; false: the launcher has gone.
    bool turn() {
        std::vector<pollfd> on{{kLine, POLLIN, 0}, {child_ended[0], POLLIN, 0}};
        for (const auto& r : running_) on.push_back({r.line, POLLHUP, 0});  // that it closed, nothing else
        const std::size_t scripts = running_.size();
        for (const auto& d : doors_) on.push_back({d.fd.get(), POLLIN, 0});
        if (::poll(on.data(), static_cast<nfds_t>(on.size()), -1) < 0) return errno == EINTR;
        for (std::size_t i = 0; i < scripts; ++i)
            if (on[i + 2].revents != 0) end(running_[i]);
        if (on[1].revents != 0) collect();
        if (on[0].revents != 0 && !heard()) {
            for (auto& r : running_) end(r);
            return false;
        }
        for (std::size_t i = 0; i < doors_.size(); ++i)
            if (finishing_ || on[i + 2 + scripts].revents != 0) admit(doors_[i]);
        if (finishing_) doors_.clear();
        return true;
    }

    // The launcher's one word, "another has taken over", or its end.
    bool heard() {
        char word = 0;
        const ssize_t n = ::read(kLine, &word, 1);
        if (n < 0) return errno == EINTR || errno == EAGAIN;
        finishing_ = finishing_ || n == 1;
        return n == 1;
    }

    void admit(const Door& door) {
        do {
            const int line = ::accept(door.fd.get(), nullptr, nullptr);
            if (line < 0) {
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) ::usleep(100'000);
                return;
            }
            const pid_t pid = ::fork();
            if (pid == 0) become_script(line, door.who);
            if (pid > 0) {
                running_.push_back({pid, line});
                continue;
            }
            const int e = errno;
            (void)!::write(line, &e, sizeof e);
            ::close(line);
        } while (finishing_);  // then all that wait, since nobody will after
    }

    // The script and all it started: its group, and itself where it has none yet. Never one that was waited for: its number
    // may be another's by then.
    static void end(Running& r) {
        if (r.line < 0) return;
        ::kill(-r.pid, SIGKILL);
        ::kill(r.pid, SIGKILL);
        ::close(r.line);
        r.line = -1;
    }

    void collect() {
        char bytes[64];
        while (::read(child_ended[0], bytes, sizeof bytes) > 0) {}
        for (pid_t pid; (pid = ::waitpid(-1, nullptr, WNOHANG)) > 0;) {
            const auto r = std::find_if(running_.begin(), running_.end(), [&](const Running& x) { return x.pid == pid; });
            if (r == running_.end()) continue;
            if (r->line >= 0) ::close(r->line);  // tells the worker
            running_.erase(r);
        }
    }

    std::vector<Door> doors_;
    std::vector<Running> running_;
    bool finishing_ = false;
};

}  // namespace

int starter_main(int argc, char** argv) {
    struct stat st {};
    if (argc < 2 || ::fstat(kLine, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        std::cerr << "agensio cgi-starter is started by the server, for the sites with a CGI location\n";
        return 2;
    }
    close_from(kLine + 1);
    on_exec_close(kLine);
    sigset_t none;
    ::sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, nullptr);
    for (const int s : {SIGHUP, SIGINT, SIGTERM, SIGUSR1, SIGPIPE}) std::signal(s, SIG_IGN);  // the server's: it ends with it
    ::umask(022);
    const bool root = ::geteuid() == 0;
    const std::string where = argv[0];
    const auto server = static_cast<gid_t>(std::strtoul(argv[1], nullptr, 10));

    std::string why;
    std::vector<Door> doors;
    const Fd dir = rootpath::prepare_dir(where, root ? rootpath::Account{0, static_cast<int>(server)} : rootpath::Account{}, root ? 0750 : 0700, why);
    // The folder is what keeps others from the sockets. In /tmp another account can have made one of this name first.
    if (dir && why.empty() && (::fstat(dir.get(), &st) != 0 || st.st_uid != ::geteuid() || (st.st_mode & 07777) != (root ? 0750 : 0700)))
        why = where + ": not a folder of this account's alone";
    if (dir && why.empty() && ::fchdir(dir.get()) != 0) why = where + ": " + std::strerror(errno);
    for (int i = 2; i < argc && why.empty(); ++i) {
        Door door;
        if (!read_account(argv[i], root, door)) why = std::string(argv[i]) + ": no account a script may run as";
        else if (!open_door(door, server)) why = where + "/" + door.name + ": " + std::strerror(errno);
        doors.push_back(std::move(door));
    }
    if (why.empty() && ::pipe(child_ended) != 0) why = std::strerror(errno);
    for (std::size_t i = 0; i < doors.size() && why.empty(); ++i)
        if (::rename((doors[i].name + ".new").c_str(), doors[i].name.c_str()) != 0) why = where + "/" + doors[i].name + ": " + std::strerror(errno);
    if (!why.empty()) {
        why += "\n";
        (void)!::write(kLine, why.data(), why.size());
        return 1;
    }
    remove_others(doors);
    not_blocking(child_ended[0]);
    not_blocking(child_ended[1]);
    struct sigaction sa {};
    sa.sa_handler = on_child;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    ::sigaction(SIGCHLD, &sa, nullptr);
    std::vector<std::pair<std::string, ino_t>> files;
    for (const auto& d : doors) files.emplace_back(d.name, d.file);
    (void)!::write(kLine, "ready\n", 6);
    Serving(std::move(doors)).run();
    // Its own sockets go with it, unless another process took their names, or, as root, may be taking them now: a server
    // started again the moment the one before ended.
    if (root) return 0;
    for (const auto& [name, file] : files)
        if (::lstat(name.c_str(), &st) == 0 && st.st_ino == file) ::unlink(name.c_str());
    ::rmdir(where.c_str());
    return 0;
}

// ---- the launcher ----

bool Starter::ended(const Process& p) noexcept { return p.pid <= 0 || ::waitpid(static_cast<pid_t>(p.pid), nullptr, WNOHANG) != 0; }

bool Starter::launch(std::vector<std::string> args, Process& out, std::string& why) {
#ifdef __linux__
    const char* const program = "/proc/self/exe";  // this very program, whatever an upgrade put in its place
#elif defined(__APPLE__)
    char program[4096];
    std::uint32_t size = sizeof program;
    if (_NSGetExecutablePath(program, &size) != 0) {
        why = "its own path is too long";
        return false;
    }
#else
    const char* const program = "agensio";
#endif
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        why = std::strerror(errno);
        return false;
    }
    Fd line(pair[0]), theirs(pair[1]);
    on_exec_close(line.get());
    on_exec_close(theirs.get());
    not_blocking(line.get());
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    posix_spawn_file_actions_t files;
    ::posix_spawn_file_actions_init(&files);
    ::posix_spawn_file_actions_adddup2(&files, theirs.get(), kLine);
    pid_t pid = 0;
    const int e = ::posix_spawnp(&pid, program, &files, nullptr, argv.data(), environ);
    ::posix_spawn_file_actions_destroy(&files);
    theirs = Fd();
    if (e != 0) {
        why = std::strerror(e);
        return false;
    }
    // Its one line: "ready", or what went wrong.
    std::string said;
    pollfd on{line.get(), POLLIN, 0};
    char buf[512];
    while (said.find('\n') == std::string::npos) {
        const int n = ::poll(&on, 1, 10'000);
        if (n < 0 && errno == EINTR) continue;
        const ssize_t got = n > 0 ? ::read(line.get(), buf, sizeof buf) : 0;
        if (got <= 0) break;
        said.append(buf, static_cast<std::size_t>(got));
    }
    if (said == "ready\n") {
        out.pid = pid;
        out.line = std::move(line);
        return true;
    }
    why = said.empty() ? "it did not start" : said.substr(0, said.find('\n'));
    ::kill(pid, SIGKILL);
    ::waitpid(pid, nullptr, 0);
    return false;
}

bool Starter::apply(const Config& cfg, const std::string& folder, const std::set<std::string>* stay, std::string& said, std::string& why) {
    std::erase_if(finishing_, [](const Process& p) { return ended(p); });
    const bool root = ::geteuid() == 0;
    std::map<std::string, std::string> wanted;
    for (const auto& site : cfg.sites) {
        if (!site.cgi_locations) continue;
        const std::string name = socket_name(site);
        std::string account = name;
        if (root) {
            const auto user = site.user.empty() ? std::nullopt : accounts::user_named(site.user);
            const auto group = site.group.empty() ? std::nullopt : accounts::group_named(site.group);
            if (!user || (!site.group.empty() && !group)) continue;  // the hosting rules refused the site
            const unsigned gid = group ? group->gid : user->gid;
            account += " " + std::to_string(user->uid) + " " + std::to_string(gid);
            char before = ' ';
            for (const unsigned g : accounts::groups_of(user->name, gid)) {
                account += before + std::to_string(g);
                before = ',';
            }
        }
        wanted.emplace(name, std::move(account));
    }
    for (const auto& had : accounts_)
        if (!stay || stay->contains(had.first)) wanted.insert(had);
    const bool gone = now_.line && ended(now_);
    if (wanted == accounts_ && !gone && !failed_) return true;
    Process next;
    if (!wanted.empty()) {
        std::vector<std::string> args{"agensio", "cgi-starter", folder, std::to_string(server_account(cfg, system_facts()).gid)};
        for (const auto& [name, account] : wanted) args.push_back(account);
        failed_ = !launch(std::move(args), next, why);  // the next reload tries again, whatever its accounts are
        if (failed_) {
            why = "the process that starts CGI scripts: " + why;
            return false;
        }
        said = "CGI scripts start through process " + std::to_string(next.pid) + (root ? ", as" : ", as the server's own account");
        for (const auto& [name, account] : wanted)
            if (root) said += " " + name.substr(0, name.rfind('.'));
    } else {
        said = "no site has CGI scripts any more";
    }
    if (now_.line && !gone) {
        (void)!::write(now_.line.get(), "", 1);
        finishing_.push_back(std::move(now_));
    }
    now_ = std::move(next);
    accounts_ = std::move(wanted);
    return true;
}
#endif

}  // namespace agensio::cgi
