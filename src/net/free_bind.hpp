// An address the machine does not have yet may be listened on (IP_FREEBIND, ip(7), as HAProxy's and systemd's options do):
// a site's own `listen` that names one, mistyped or not up yet at a boot, stops no start and no other site's reload; its
// site is reached there as soon as the machine has it. Where the kernel has no such option the bind fails as ever.
#pragma once

#ifdef __linux__
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace agensio {

inline constexpr bool kFreeBind =
#ifdef IP_FREEBIND
    true;
#else
    false;
#endif

inline void free_bind(int fd, bool v6) noexcept {
#ifdef IP_FREEBIND
    const int on = 1;
#ifdef IPV6_FREEBIND
    if (v6) {
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &on, sizeof on);
        return;
    }
#endif
    ::setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &on, sizeof on);
#else
    (void)fd, (void)v6;
#endif
}

}  // namespace agensio
