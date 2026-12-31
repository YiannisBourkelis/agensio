// Who is at the other end of a connection to the control socket (F0): the kernel names the account and the process,
// whatever the socket's path or file mode says. Supplementary groups come from the account database. POSIX only.
#pragma once

#include <optional>
#include <vector>

#include "services/accounts.hpp"

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace agensio {

struct Peer {
    long uid = -1;  // -1: the system does not say
    long gid = -1;
    long pid = -1;
};

inline Peer socket_peer(int fd) noexcept {
    Peer peer;
#if defined(__linux__)
    struct ucred cred{};
    socklen_t len = sizeof cred;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0) peer = {static_cast<long>(cred.uid), static_cast<long>(cred.gid), cred.pid};
#elif !defined(_WIN32)
    uid_t u = 0;
    gid_t g = 0;
    if (::getpeereid(fd, &u, &g) != 0) return peer;
    peer.uid = u;
    peer.gid = g;
#ifdef LOCAL_PEERPID
    pid_t p = 0;
    socklen_t len = sizeof p;
    if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &p, &len) == 0) peer.pid = p;
#endif
#else
    (void)fd;
#endif
    return peer;
}

// agensio itself: its account is an admin, but its process connects to the control socket only for a visitor, through a
// site whose application that socket was made to be (docs/security-findings.md N2). Where the system names no process,
// the account stands for it: refused rather than let in.
inline bool is_own_process(const Peer& peer) noexcept {
#ifndef _WIN32
    return peer.pid < 0 ? peer.uid == static_cast<long>(::geteuid()) : peer.pid == static_cast<long>(::getpid());
#else
    (void)peer;
    return true;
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
