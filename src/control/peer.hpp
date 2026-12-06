// Peer credentials of a unix-socket connection (F0): the kernel tells us the uid and gid
// of the process at the other end, whatever the socket's file mode says. Supplementary
// groups come from the account database. POSIX only.
#pragma once

#include <optional>
#include <vector>

#include "services/accounts.hpp"

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace agensio {

inline bool peer_credentials(int fd, long& uid, long& gid) noexcept {
#if defined(__linux__)
    struct ucred cred{};
    socklen_t len = sizeof cred;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return false;
    uid = cred.uid;
    gid = cred.gid;
    return true;
#elif !defined(_WIN32)
    uid_t u = 0;
    gid_t g = 0;
    if (::getpeereid(fd, &u, &g) != 0) return false;
    uid = u;
    gid = g;
    return true;
#else
    (void)fd;
    (void)uid;
    (void)gid;
    return false;
#endif
}

// The groups of `uid` (empty when the account is unknown). The account's record is a copy of our own
// (accounts.hpp): getpwuid's, shared by every thread, could be another lookup's by the time
// getgrouplist read its name (the memory-safety review of 2026-11-19, M17).
inline std::vector<long> groups_of(long uid) {
    std::vector<long> out;
    const std::optional<accounts::User> u = accounts::user_with_uid(static_cast<unsigned>(uid));
    if (!u) return out;
    for (const unsigned g : accounts::groups_of(u->name, u->gid)) out.push_back(static_cast<long>(g));
    return out;
}

}  // namespace agensio
