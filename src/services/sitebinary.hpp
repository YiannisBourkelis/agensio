// A site's own binary (docs/design-site-operations.md 28.4 and 28.10): the program of a Laravel Rust or
// Laravel Go site, which agensio runs only as the site's account and only once a person approved its
// checksum. One place says what such a file must be (where it lies, whose it is, that it is a program
// for this machine), how it is opened to be run from the descriptor that was checked, and what
// identifies it on disk for health.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace agensio::sitebinary {

// The ELF machine this build runs on (EM_X86_64 62, EM_AARCH64 183), 0 on any other.
unsigned host_machine() noexcept;
// A machine's name for an answer: "x86-64", "AArch64", "ARM", "i386", "RISC-V", "PowerPC64", "s390x",
// else "machine N".
std::string machine_name(unsigned machine);
// What the first bytes of a file say against this host: "" for a 64-bit little-endian ELF executable or
// position-independent executable (ET_EXEC, ET_DYN) of host_machine(); else why, in words that name the
// build to make ("built for AArch64; this host is x86-64: GOOS=linux GOARCH=amd64 go build"). Pure, so the
// unit tests give it headers made by hand. `machine` is set when the bytes are an ELF header at all.
std::string elf_problem(std::string_view head, unsigned& machine);

// What one look at the binary found.
struct Facts {
    std::string path;      // as the answers name it: the site's directory and entry
    std::string sha256;    // hex; "" until digest() or without OpenSSL
    std::uint64_t size = 0;
    std::string machine;   // machine_name of its header
    std::string identity;  // "dev:ino:size:mtime_ns": what health compares with the ledger without opening it
};

#ifndef _WIN32
// The binary `entry` (a relative path check_entry accepted) below the open directory `root_fd`, as the
// calling account: every directory on the way opened O_NOFOLLOW | O_DIRECTORY and the calling account's,
// the file opened O_RDONLY | O_NOFOLLOW | O_NONBLOCK (a FIFO never waits) and required to be a regular
// file the account owns with its execute bit, and an ELF program for this machine. The descriptor
// (close-on-exec) to digest and to run with fexecve, or -1 with `why`; `facts` filled as far as it got.
int open_binary(int root_fd, const std::string& root_path, const std::string& entry, Facts& facts, std::string& why);
// The SHA-256 of a descriptor's whole content, hex; "" without OpenSSL or on a read error.
std::string digest(int fd);
// The identity of an fstat: "dev:ino:size:mtime_ns".
std::string identity_of(std::uint64_t dev, std::uint64_t ino, std::uint64_t size, std::int64_t mtime_ns);
#endif

// Whether `hex` is a SHA-256 as digest() writes it (64 lower-case hex digits).
bool valid_sha256(std::string_view hex) noexcept;

}  // namespace agensio::sitebinary
