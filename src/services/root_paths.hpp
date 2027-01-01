// Root at work in folders that another account can change (docs/security-findings.md L6, docs/security-control-plane.md
// row 80). agensio starts as root and prepares folders for its own account: uploads/, .server/, the certificates, the
// control socket's. They stand in <state_dir> and /run/agensio, which are that account's, so whoever holds the account can
// put a link there. Here a path is walked one folder below the other, a link is followed only in a folder that nobody but
// root can change (there it is the administrator's), and what is changed is changed through the descriptor. Started as
// anyone else, a path is taken as the system takes it: a link leads nowhere that account could not go itself.
#pragma once

#ifndef _WIN32
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace agensio::rootpath {

// A descriptor, closed with its scope.
class Fd {
public:
    Fd() = default;
    explicit Fd(int fd) noexcept : fd_(fd) {}
    Fd(Fd&& o) noexcept : fd_(o.release()) {}
    Fd& operator=(Fd&& o) noexcept {
        std::swap(fd_, o.fd_);
        return *this;
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd();
    explicit operator bool() const noexcept { return fd_ >= 0; }
    int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }

private:
    int fd_ = -1;
};

// Whom a folder or a file is given to; -1: nobody, it stays whose it is.
struct Account {
    int uid = -1;
    int gid = -1;
};

// Whether a link in this folder is followed (above).
bool links_count(int dir) noexcept;

// The folder's real path when nobody but root and `owner` can change what stands at `path`: every folder on the way, those
// its links lead through too, is one of theirs and no other account may write there (what sshd's StrictModes asks of the
// folders of authorized_keys). Empty otherwise. What is opened below that path stays what root put there.
std::filesystem::path safe_path(const std::filesystem::path& path, unsigned owner);

// The parts of the path that somebody other than root can change, judged the same way: the folders and what stands at its end.
std::vector<std::filesystem::path> loose_parts(const std::filesystem::path& path);

// The first folder on the way to `path` in which somebody other than root can change the names, by its real path, and in
// `below` what comes after it. `below` is empty where nobody can put something else in the place of what stands at `path`.
std::filesystem::path first_loose(const std::filesystem::path& path, std::filesystem::path& below);

// Opens the folder, or with `make` the missing part of its path too (0755, the folder itself 0700). No descriptor: `why`
// names the part refused and errno says what was wrong with it.
Fd open_dir(const std::filesystem::path& path, bool make, std::string& why);

// open_dir with `make`, then the folder given to the account with this mode. A folder that could not be given is returned
// with `why` said.
Fd prepare_dir(const std::filesystem::path& path, const Account& to, unsigned mode, std::string& why);

// Opens the file `name` of the folder; where no link is followed it is a regular file with this one name, looked at before
// O_TRUNC empties it. No descriptor and nothing in `why`: there is no such file.
Fd open_file(const Fd& dir, const std::string& name, int flags, std::string& why);

// The whole text of an open file; false, with none, when it is longer than `max` or cannot be read.
bool read_text(const Fd& file, std::size_t max, std::string& text);

}  // namespace agensio::rootpath
#endif
