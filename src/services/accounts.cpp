// See accounts.hpp.
#include "services/accounts.hpp"

#ifndef _WIN32
#include <grp.h>
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#endif

namespace agensio::accounts {

#ifndef _WIN32
namespace {

// One reentrant lookup into a buffer of its own: the size the system suggests, doubled while the
// record does not fit (a group with many members), up to 16 MB; an interrupted call made again.
template <class Record, class Key, class Call>
bool lookup(Call call, Key key, int size_name, Record& out, std::vector<char>& buf) {
    const long hint = ::sysconf(size_name);
    buf.resize(hint > 0 && hint < (1L << 20) ? static_cast<std::size_t>(hint) : 4096);
    for (;;) {
        Record* found = nullptr;
        const int rc = call(key, &out, buf.data(), buf.size(), &found);
        if (rc == EINTR) continue;
        if (rc == ERANGE && buf.size() < (std::size_t{1} << 24)) {
            buf.resize(buf.size() * 2);
            continue;
        }
        return rc == 0 && found != nullptr;
    }
}

User user_of(const struct passwd& pw) {
    const auto text = [](const char* s) { return std::string(s ? s : ""); };
    return User{text(pw.pw_name), static_cast<unsigned>(pw.pw_uid), static_cast<unsigned>(pw.pw_gid), text(pw.pw_dir), text(pw.pw_shell)};
}

Group group_of(const struct group& gr) {
    Group g{gr.gr_name ? gr.gr_name : "", static_cast<unsigned>(gr.gr_gid), {}};
    for (char* const* m = gr.gr_mem; m && *m; ++m) g.members.emplace_back(*m);
    return g;
}

}  // namespace

std::optional<User> user_named(const std::string& name) {
    struct passwd pw {};
    std::vector<char> buf;
    if (!lookup(::getpwnam_r, name.c_str(), _SC_GETPW_R_SIZE_MAX, pw, buf)) return std::nullopt;
    return user_of(pw);
}

std::optional<User> user_with_uid(unsigned uid) {
    struct passwd pw {};
    std::vector<char> buf;
    if (!lookup(::getpwuid_r, static_cast<uid_t>(uid), _SC_GETPW_R_SIZE_MAX, pw, buf)) return std::nullopt;
    return user_of(pw);
}

std::optional<Group> group_named(const std::string& name) {
    struct group gr {};
    std::vector<char> buf;
    if (!lookup(::getgrnam_r, name.c_str(), _SC_GETGR_R_SIZE_MAX, gr, buf)) return std::nullopt;
    return group_of(gr);
}

std::optional<Group> group_with_gid(unsigned gid) {
    struct group gr {};
    std::vector<char> buf;
    if (!lookup(::getgrgid_r, static_cast<gid_t>(gid), _SC_GETGR_R_SIZE_MAX, gr, buf)) return std::nullopt;
    return group_of(gr);
}

std::vector<unsigned> groups_of(const std::string& name, unsigned gid) {
#ifdef __APPLE__
    using gid_type = int;
#else
    using gid_type = gid_t;
#endif
    int n = 64;
    std::vector<gid_type> g(static_cast<std::size_t>(n));
    if (::getgrouplist(name.c_str(), static_cast<gid_type>(gid), g.data(), &n) < 0) {
        g.resize(static_cast<std::size_t>(n));
        if (::getgrouplist(name.c_str(), static_cast<gid_type>(gid), g.data(), &n) < 0) n = 0;
    }
    std::vector<unsigned> out;
    for (int i = 0; i < n && i < static_cast<int>(g.size()); ++i) out.push_back(static_cast<unsigned>(g[static_cast<std::size_t>(i)]));
    return out;
}

Acting::Acting(const std::string& name, unsigned gid) : gid_(static_cast<unsigned>(::getegid())) {
    const auto user = user_named(name);
    if (::geteuid() != 0 || !user) return;
    std::vector<gid_t> had(static_cast<std::size_t>(std::max(0, ::getgroups(0, nullptr))));
    if (!had.empty()) had.resize(static_cast<std::size_t>(std::max(0, ::getgroups(static_cast<int>(had.size()), had.data()))));
    groups_.assign(had.begin(), had.end());
#ifdef __APPLE__
    if (::initgroups(name.c_str(), static_cast<int>(gid)) != 0) return;
#else
    if (::initgroups(name.c_str(), static_cast<gid_t>(gid)) != 0) return;
#endif
    on_ = true;
    if (::setegid(static_cast<gid_t>(gid)) != 0 || ::seteuid(static_cast<uid_t>(user->uid)) != 0) back();
}

void Acting::back() {
    if (!on_) return;
    on_ = false;
    const std::vector<gid_t> had(groups_.begin(), groups_.end());
    if (::seteuid(0) != 0 || ::setegid(static_cast<gid_t>(gid_)) != 0 || ::setgroups(static_cast<int>(had.size()), had.data()) != 0) std::abort();  // never half of either
}

#else
Acting::Acting(const std::string&, unsigned) {}
void Acting::back() {}
std::optional<User> user_named(const std::string&) { return std::nullopt; }
std::optional<User> user_with_uid(unsigned) { return std::nullopt; }
std::optional<Group> group_named(const std::string&) { return std::nullopt; }
std::optional<Group> group_with_gid(unsigned) { return std::nullopt; }
std::vector<unsigned> groups_of(const std::string&, unsigned) { return {}; }
#endif

}  // namespace agensio::accounts
