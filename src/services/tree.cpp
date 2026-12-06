// See tree.hpp.
#include "services/tree.hpp"

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string_view>
#include <vector>
#endif

namespace agensio::tree {

#ifndef _WIN32
namespace {

// One directory being emptied: its stream (which owns its descriptor) and its name in the one above.
struct Level {
    DIR* dir = nullptr;
    std::string name;
};

bool failed(std::string& why, const std::string& name, const char* what = nullptr) {
    why = name + ": " + (what ? std::string(what) : std::string(std::strerror(errno)));
    return false;
}

// Opens dir_fd/name as a directory stream, refusing a link (O_NOFOLLOW).
DIR* open_level(int dir_fd, const std::string& name) {
    const int fd = ::openat(dir_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return nullptr;
    DIR* d = ::fdopendir(fd);
    if (!d) {
        const int e = errno;
        ::close(fd);
        errno = e;
    }
    return d;
}

}  // namespace

bool remove(int dir_fd, const std::string& name, std::string& why) {
    struct stat st {};
    if (::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT || failed(why, name);
    if (!S_ISDIR(st.st_mode)) return ::unlinkat(dir_fd, name.c_str(), 0) == 0 || errno == ENOENT || failed(why, name);
    std::vector<Level> held;
    held.reserve(kHeld);
    const auto close_all = [&] {
        for (auto& l : held) ::closedir(l.dir);
        held.clear();
    };
    DIR* top = open_level(dir_fd, name);
    if (!top) return errno == ENOENT || failed(why, name);
    held.push_back({top, name});
    unsigned long lifted = 0;  // directories moved up into the top one, for their names
    bool lifted_unseen = false;  // the top's stream may have missed one moved in since its last rewind
    while (!held.empty()) {
        Level& here = held.back();
        const int here_fd = ::dirfd(here.dir);
        errno = 0;
        const struct dirent* e = ::readdir(here.dir);
        if (!e) {
            if (errno != 0) {
                const bool r = failed(why, here.name);
                close_all();
                return r;
            }
            // The top directory once more when something was moved into it while its stream was read.
            if (held.size() == 1 && lifted_unseen) {
                lifted_unseen = false;
                ::rewinddir(here.dir);
                continue;
            }
            const std::string done = here.name;
            ::closedir(here.dir);
            held.pop_back();
            const int parent = held.empty() ? dir_fd : ::dirfd(held.back().dir);
            if (::unlinkat(parent, done.c_str(), AT_REMOVEDIR) != 0 && errno != ENOENT) {
                const bool r = failed(why, done);
                close_all();
                return r;
            }
            continue;
        }
        const std::string_view n = e->d_name;
        if (n == "." || n == "..") continue;
        const std::string child(n);
        if (::fstatat(here_fd, child.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            const bool r = failed(why, child);
            close_all();
            return r;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (::unlinkat(here_fd, child.c_str(), 0) != 0 && errno != ENOENT) {
                const bool r = failed(why, child);
                close_all();
                return r;
            }
            continue;
        }
        if (held.size() < kHeld) {
            DIR* d = open_level(here_fd, child);
            if (!d) {
                if (errno == ENOENT) continue;
                const bool r = failed(why, child);
                close_all();
                return r;
            }
            held.push_back({d, child});
            continue;
        }
        // As deep as the walk holds: the directory moves up into the top one, under a name nothing
        // there has, and is emptied from there. It stays inside the tree being removed.
        const int top_fd = ::dirfd(held.front().dir);
        std::string to;
        for (;;) {
            to = ".agensio-lift-" + std::to_string(lifted++);
            struct stat taken {};
            if (::fstatat(top_fd, to.c_str(), &taken, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT) break;
            if (lifted > 1000000) {
                const bool r = failed(why, child, "no free name to move it up to");
                close_all();
                return r;
            }
        }
        if (::renameat(here_fd, child.c_str(), top_fd, to.c_str()) != 0) {
            const bool r = failed(why, child);
            close_all();
            return r;
        }
        lifted_unseen = true;
    }
    return true;
}

#else
bool remove(int, const std::string& name, std::string& why) {
    why = name + ": not on Windows";
    return false;
}
#endif

}  // namespace agensio::tree
