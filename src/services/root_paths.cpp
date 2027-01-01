#include "services/root_paths.hpp"

#ifndef _WIN32
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <list>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace agensio::rootpath {

namespace {
// A folder on the way is passed through, not read: it needs no permission to list it.
#ifdef O_PATH
constexpr int kPass = O_PATH;
#else
constexpr int kPass = O_RDONLY;
#endif
}  // namespace

Fd::~Fd() {
    if (fd_ >= 0) ::close(fd_);
}

bool links_count(int dir) noexcept {
    struct stat st {};
    return ::geteuid() != 0 || (::fstat(dir, &st) == 0 && st.st_uid == 0 && (st.st_mode & (S_IWGRP | S_IWOTH)) == 0);
}

namespace {
// Takes the path one name at a time, every link by itself, and gives what stands at its end; empty when it leads nowhere.
// `loose` gets each part of it, the end too, that somebody other than root and `owner` can change; `below` what follows the
// first of them.
std::filesystem::path follow(const std::filesystem::path& path, unsigned owner, std::vector<std::filesystem::path>& loose,
                             std::filesystem::path* below = nullptr) {
    std::error_code ec;
    std::list<std::string> rest;  // the names still ahead
    const auto ahead = [&rest](const std::filesystem::path& p) {
        const auto first = rest.begin();
        for (const auto& name : p.relative_path()) rest.insert(first, name.string());
    };
    ahead(std::filesystem::absolute(path, ec));
    std::filesystem::path at = "/";
    struct stat st {};
    for (int links = 0; !ec && ::lstat(at.c_str(), &st) == 0;) {
        if (S_ISLNK(st.st_mode)) {  // it stands in a folder judged already; what it names is judged next
            const std::filesystem::path to = std::filesystem::read_symlink(at, ec);
            if (++links > 40) return {};
            at = to.is_absolute() ? std::filesystem::path("/") : at.parent_path();
            ahead(to);
            continue;
        }
        if (((st.st_uid != 0 && st.st_uid != owner) || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) && std::find(loose.begin(), loose.end(), at) == loose.end()) {
            if (below && loose.empty())
                for (const auto& name : rest) *below /= name;
            loose.push_back(at);
        }
        if (rest.empty()) return at;
        const std::string name = std::move(rest.front());
        rest.pop_front();
        if (name == "..") at = at.parent_path();
        else if (!name.empty() && name != ".") at /= name;
    }
    return {};
}
}  // namespace

std::filesystem::path safe_path(const std::filesystem::path& path, unsigned owner) {
    std::error_code ec;
    std::vector<std::filesystem::path> loose;
    std::filesystem::path at = follow(path, owner, loose);
    return loose.empty() && std::filesystem::is_directory(at, ec) ? at : std::filesystem::path();
}

std::vector<std::filesystem::path> loose_parts(const std::filesystem::path& path) {
    std::vector<std::filesystem::path> loose;
    follow(path, 0, loose);
    return loose;
}

std::filesystem::path first_loose(const std::filesystem::path& path, std::filesystem::path& below) {
    std::vector<std::filesystem::path> loose;
    below.clear();
    std::error_code ec;
    follow(std::filesystem::absolute(path, ec).lexically_normal(), 0, loose, &below);
    below = below.lexically_normal();
    if (!below.has_filename()) below = below.parent_path();  // a slash at the end
    return loose.empty() ? std::filesystem::path() : loose.front();
}

Fd open_dir(const std::filesystem::path& path, bool make, std::string& why) {
    std::vector<std::string> parts;
    for (const auto& part : path.relative_path())
        if (!part.empty() && part != ".") parts.push_back(part.string());
    std::string at = path.is_absolute() ? "/" : ".";
    bool follow = true;
    Fd dir(::open(at.c_str(), (parts.empty() ? O_RDONLY : kPass) | O_DIRECTORY | O_CLOEXEC));
    for (std::size_t i = 0; dir && i < parts.size(); ++i) {
        const bool last = i + 1 == parts.size();
        const int flags = (last ? O_RDONLY : kPass) | O_DIRECTORY | O_CLOEXEC;
        at += (at.back() == '/' ? "" : "/") + parts[i];
        follow = links_count(dir.get());
        Fd next(::openat(dir.get(), parts[i].c_str(), flags | (follow ? 0 : O_NOFOLLOW)));
        if (!next && errno == ENOENT && make && (::mkdirat(dir.get(), parts[i].c_str(), last ? 0700 : 0755) == 0 || errno == EEXIST))
            next = Fd(::openat(dir.get(), parts[i].c_str(), flags | O_NOFOLLOW));
        dir = std::move(next);
    }
    if (const int error = errno; !dir) {
        why = at + ": " + (!follow && (error == ELOOP || error == ENOTDIR) ? "a symbolic link or not a directory; an account other than root can change the folder it stands in, so "
                                                                             "root does not follow it: put a real folder there, or mount the other disk on it"
                                                                           : std::strerror(error));
        errno = error;
    }
    return dir;
}

Fd prepare_dir(const std::filesystem::path& path, const Account& to, unsigned mode, std::string& why) {
    Fd dir = open_dir(path, true, why);
    if (!dir) return dir;
    if (to.uid >= 0 && ::fchown(dir.get(), static_cast<uid_t>(to.uid), static_cast<gid_t>(to.gid)) != 0)
        why = path.string() + ": cannot give it to uid " + std::to_string(to.uid) + ": " + std::strerror(errno);
    (void)::fchmod(dir.get(), static_cast<mode_t>(mode));
    return dir;
}

Fd open_file(const Fd& dir, const std::string& name, int flags, std::string& why) {
    const bool any = links_count(dir.get());
    Fd file(::openat(dir.get(), name.c_str(), O_CLOEXEC | (any ? flags : (flags & ~O_TRUNC) | O_NOFOLLOW | O_NONBLOCK), 0644));
    if (!file && errno != ENOENT) why = errno == ELOOP ? "a symbolic link, which root does not follow in a folder another account can change" : std::strerror(errno);
    if (!file || any) return file;
    struct stat st {};
    if (::fstat(file.get(), &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 && ((flags & O_TRUNC) == 0 || ::ftruncate(file.get(), 0) == 0)) return file;
    why = "not a regular file with one name, the only kind root takes in a folder another account can change";
    return Fd();
}

bool read_text(const Fd& file, std::size_t max, std::string& text) {
    text.clear();
    char buf[16384];
    for (;;) {
        const ssize_t n = ::read(file.get(), buf, sizeof buf);
        if (n == 0) return true;
        if (n > 0) text.append(buf, static_cast<std::size_t>(n));
        if (text.size() > max || (n < 0 && errno != EINTR)) return text.clear(), false;
    }
}

}  // namespace agensio::rootpath
#endif
