// Thin portable wrapper over a read-only file descriptor.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace agensio {

struct FileInfo {
    std::uint64_t size = 0;
    std::int64_t mtime = 0;  // seconds since epoch
    bool is_regular = false;
    bool is_directory = false;
};

// stat() without opening. Returns false if the path does not exist or is inaccessible.
bool stat_path(const char* path, FileInfo& out) noexcept;

// A file root loads or runs (a fail2ban jail, an nftables ruleset, a systemd unit, a php-fpm pool)
// written whole or not at all (the alpha.94 report): a temporary file beside `path`, created with
// `mode` itself and never the caller's umask, its bytes flushed to disk, then renamed over `path`.
// Readers see the old file or the new one, never an empty or half one, and an existing file of a
// looser mode is replaced by one of `mode`. On any error the old file is untouched and nothing is
// left behind. Returns "" or why. `below`: an open folder that a relative path starts from, for a folder
// whose own path an account could change meanwhile (services/root_paths.hpp); -1: the working directory.
std::string write_file_atomic(const std::string& path, std::string_view text, unsigned mode = 0644, int below = -1);

// The first `max` bytes of a regular file, for a file an account other than the server's may have
// written (a site's requirements.txt, a .sql file under its root) and a thread that must not stop:
// the open never waits (File::open), anything but a regular file is refused (a FIFO, a device, a
// directory), and no more than `max` bytes are read whatever the file holds. False, with `out`
// empty, when the path cannot be opened or is not a regular file.
bool read_regular_file(const std::string& path, std::size_t max, std::string& out);

class File {
public:
    File() = default;
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    File(File&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    File& operator=(File&& o) noexcept {
        if (this != &o) {
            close();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    ~File() { close(); }

    // Opens read-only. Returns an invalid File on failure (check is_open()).
    static File open(const char* path) noexcept;
    // A read/write temporary file on disk without a name: nothing but this File leads to it, and it is gone when closed.
    static File temporary() noexcept;
    // Appends len bytes (temporary files only). False on a short write or error.
    bool append(const void* data, std::size_t len) noexcept;

    bool is_open() const noexcept { return fd_ >= 0; }
    // The open failed because no descriptor was free, of the process's or the system's: nothing is known of
    // the file, not even whether it is there.
    bool no_descriptor() const noexcept { return fd_ == kNoDescriptor; }
    bool info(FileInfo& out) const noexcept;

    // Reads up to len bytes at offset. Returns bytes read, 0 at EOF, -1 on error.
    std::int64_t read_at(void* buf, std::size_t len, std::uint64_t offset) const noexcept;
    // Reads into several buffers with one call (preadv): the HTTP/2 writer fills the payload
    // slots of a pre-framed chunk this way. Returns the bytes read in total, 0 at the end,
    // -1 on error; a short read fills the slots in order.
    struct MutSlice {
        char* data;
        std::size_t len;
    };
    std::int64_t read_at(const MutSlice* slices, int count, std::uint64_t offset) const noexcept;

    // Reads exactly len bytes starting at offset 0 into buf. Returns false on short read.
    bool read_all(void* buf, std::size_t len) const noexcept;

    void close() noexcept;

    int native_handle() const noexcept { return fd_; }

private:
    static constexpr int kNoDescriptor = -2;
    static int why(int error) noexcept;  // what fd_ says of an open that failed

    int fd_ = -1;
};

// Why an answer from a file was cut at a read, for its error-log line: `error` the read's errno, 0 for a
// file that ended before its length (it shrank on disk). Cold; out of the protocols' files.
std::string file_cut_cause(int error);

// The error-log text of an answer cut at body byte `sent` of `size` (what the access log counts):
// `error` as above, or -1 for bytes an HTTP/3 stream no longer held. `read_at`, the body byte the
// read that failed asked for, is named where it is not `sent`: HTTP/3 reads a packet's bytes whole
// before the packet goes, so its read fails past what was sent, or behind it for a lost packet's
// bytes read again (the test VPS's report on alpha.163, F10: "cut at byte 6866083", 6865980 logged).
std::string file_cut_text(std::uint64_t sent, std::uint64_t size, std::uint64_t read_at, int error);

struct IoSlice {
    const void* data;
    std::size_t len;
};

struct SendFileResult {
    std::int64_t sent = 0;             // bytes handed to the socket in this call (headers included)
    bool would_block = false;          // socket buffer full; wait for writability and call again
    bool unsupported = false;          // platform has no sendfile: use the read/write path
    bool headers_unsupported = false;  // platform cannot attach headers: write them first, then call again
};

// Zero-copy file-to-socket transfer (sendfile on macOS, Linux, FreeBSD). The socket
// must be non-blocking. Up to `header_count` header slices are sent before the file
// data where the platform supports it (macOS, FreeBSD). `sent` counts header bytes
// first, then file bytes. sent == 0 with would_block == false and no headers pending
// means EOF (file shrank). sent < 0 means a socket error (errno set).
SendFileResult send_file(int socket_fd, const File& file, std::uint64_t offset, std::uint64_t count,
                         const IoSlice* headers = nullptr, int header_count = 0) noexcept;

// TCP_CORK (Linux) / TCP_NOPUSH (BSD, macOS): while set, the kernel coalesces sendfile
// page batches into full-size segments instead of pushing each one; must be cleared at the
// end of the response to flush the tail. No-op on other platforms.
void set_tcp_cork(int socket_fd, bool on) noexcept;

// Raises the soft open-file limit to the hard limit. Returns the resulting soft limit.
std::uint64_t raise_open_file_limit() noexcept;

// True if the canonical (symlink-resolved) form of `path` is `root` itself or lies
// under `root/`. `root` must already be canonical. False if the path cannot be
// resolved. Costs one realpath() call; only used on cache misses.
bool path_within_root(const char* path, std::string_view root) noexcept;

}  // namespace agensio
