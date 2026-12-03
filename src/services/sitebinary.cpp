#include "services/sitebinary.hpp"

#include <cerrno>
#include <cstring>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "services/install.hpp"
#endif

#ifdef AGENSIO_HAS_TLS
#include <openssl/evp.h>
#endif

namespace agensio::sitebinary {

namespace {
constexpr unsigned kX86_64 = 62, kAArch64 = 183;

unsigned u16le(std::string_view b, std::size_t at) noexcept {
    return static_cast<unsigned>(static_cast<unsigned char>(b[at])) | (static_cast<unsigned>(static_cast<unsigned char>(b[at + 1])) << 8);
}

// The build line that makes a binary for this host, by framework.
std::string build_hint() {
    switch (host_machine()) {
        case kX86_64: return "build it for Linux on x86-64: GOOS=linux GOARCH=amd64 go build -o app . (Laravel Go), cargo build --release --target x86_64-unknown-linux-gnu (Laravel Rust)";
        case kAArch64: return "build it for Linux on AArch64: GOOS=linux GOARCH=arm64 go build -o app . (Laravel Go), cargo build --release --target aarch64-unknown-linux-gnu (Laravel Rust)";
        default: return "build it for this machine's Linux";
    }
}
}  // namespace

unsigned host_machine() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    return kX86_64;
#elif defined(__aarch64__) || defined(_M_ARM64)
    return kAArch64;
#else
    return 0;
#endif
}

std::string machine_name(unsigned machine) {
    switch (machine) {
        case kX86_64: return "x86-64";
        case kAArch64: return "AArch64";
        case 40: return "ARM";
        case 3: return "i386";
        case 243: return "RISC-V";
        case 21: return "PowerPC64";
        case 22: return "s390x";
        default: return "machine " + std::to_string(machine);
    }
}

std::string elf_problem(std::string_view head, unsigned& machine) {
    machine = 0;
    if (head.size() < 4 || head.substr(0, 4) != std::string_view("\x7f" "ELF", 4)) {
        // What it is instead, when its first bytes say: the builds people upload by mistake.
        std::string what = "its first bytes are not an ELF header";
        if (head.starts_with("#!")) what = "it is a script (#!), not a compiled binary";
        else if (head.size() >= 4 && (head.substr(0, 4) == std::string_view("\xcf\xfa\xed\xfe", 4) || head.substr(0, 4) == std::string_view("\xca\xfe\xba\xbe", 4)))
            what = "it is a macOS build (Mach-O)";
        else if (head.starts_with("MZ")) what = "it is a Windows build";
        return "not a program for Linux: " + what + "; " + build_hint();
    }
    if (head.size() < 20) return "a truncated ELF header (" + std::to_string(head.size()) + " bytes)";
    if (head[5] != 1) return "a big-endian ELF program; " + build_hint();
    if (head[4] != 2) {
        if (head[4] == 1) machine = u16le(head, 18);
        return "a 32-bit program" + (machine ? " (" + machine_name(machine) + ")" : std::string()) + "; " + build_hint();
    }
    machine = u16le(head, 18);
    const unsigned type = u16le(head, 16);
    if (type != 2 && type != 3) return "an ELF file that is not a program (a " + std::string(type == 1 ? "relocatable object" : type == 4 ? "core dump" : "file of another type") + ")";
    if (host_machine() == 0) return "this host's machine is not one agensio knows to check a binary for";
    if (machine != host_machine()) return "built for " + machine_name(machine) + "; this host is " + machine_name(host_machine()) + ": " + build_hint();
    return "";
}

bool valid_sha256(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (char c : hex)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

#ifndef _WIN32

std::string identity_of(std::uint64_t dev, std::uint64_t ino, std::uint64_t size, std::int64_t mtime_ns) {
    return std::to_string(dev) + ":" + std::to_string(ino) + ":" + std::to_string(size) + ":" + std::to_string(mtime_ns);
}

int open_binary(int root_fd, const std::string& root_path, const std::string& entry, Facts& facts, std::string& why) {
    facts.path = root_path + "/" + entry;
    std::string dir, leaf;
    install::split_leaf(entry, dir, leaf);
    bool missing = false;
    std::string error;
    const int dir_fd = dir.empty() ? ::dup(root_fd) : install::walk_dirs(root_fd, root_path, dir, error, missing);
    if (dir_fd < 0) {
        why = "the binary's directory: " + (error.empty() ? std::string(std::strerror(errno)) : error);
        return -1;
    }
    const int fd = ::openat(dir_fd, leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const int open_errno = errno;
    ::close(dir_fd);
    if (fd < 0) {
        why = facts.path + (open_errno == ENOENT ? std::string(" does not exist: the site's entry names no file (site_install puts the release there)")
                            : open_errno == ELOOP ? std::string(" is a symbolic link; agensio runs only the file itself")
                                                  : ": " + std::string(std::strerror(open_errno)));
        return -1;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        why = facts.path + " is not a regular file";
        return -1;
    }
    facts.size = static_cast<std::uint64_t>(st.st_size);
    facts.identity = identity_of(static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), facts.size,
                                 static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec);
    if (st.st_uid != ::geteuid()) {
        ::close(fd);
        why = facts.path + " belongs to uid " + std::to_string(st.st_uid) + ", not to the site's account; agensio runs only the account's own binary";
        return -1;
    }
    if ((st.st_mode & S_IXUSR) == 0) {
        ::close(fd);
        why = facts.path + " is not executable (mode " + install::mode_string(st.st_mode & 07777) + "): the archive lost its execute bit; chmod u+x, or an archive made with it";
        return -1;
    }
    char head[64];
    const ssize_t n = ::pread(fd, head, sizeof head, 0);
    unsigned machine = 0;
    const std::string problem = elf_problem(std::string_view(head, n > 0 ? static_cast<std::size_t>(n) : 0), machine);
    if (machine) facts.machine = machine_name(machine);
    if (!problem.empty()) {
        ::close(fd);
        why = facts.path + ": " + problem;
        return -1;
    }
    return fd;
}

std::string digest(int fd) {
#ifdef AGENSIO_HAS_TLS
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        return "";
    }
    std::vector<char> buf(256 * 1024);
    off_t off = 0;
    bool ok = true;
    for (;;) {
        const ssize_t n = ::pread(fd, buf.data(), buf.size(), off);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) ok = false;
        if (n <= 0) break;
        EVP_DigestUpdate(ctx, buf.data(), static_cast<std::size_t>(n));
        off += n;
    }
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    ok = ok && EVP_DigestFinal_ex(ctx, out, &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return "";
    static constexpr char hex[] = "0123456789abcdef";
    std::string s;
    for (unsigned i = 0; i < len; ++i) {
        s.push_back(hex[out[i] >> 4]);
        s.push_back(hex[out[i] & 15]);
    }
    return s;
#else
    (void)fd;
    return "";
#endif
}

#endif

}  // namespace agensio::sitebinary
