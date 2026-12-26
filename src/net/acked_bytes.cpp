#include "net/acked_bytes.hpp"

#ifdef __linux__
#include <cstddef>

#include <linux/sockios.h>
#include <linux/tcp.h>  // tcpi_bytes_acked and tcpi_delivered, which the C library's own tcp_info does not have
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif

namespace agensio {

bool AckedBytes::look([[maybe_unused]] int fd) noexcept {
#ifdef __linux__
    tcp_info info{};
    socklen_t len = sizeof info;
    int waiting = 0;  // written and not acknowledged, whether it has left the machine or not
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0 ||
        len < offsetof(tcp_info, tcpi_bytes_acked) + sizeof info.tcpi_bytes_acked || ::ioctl(fd, SIOCOUTQ, &waiting) != 0)
        return false;
    // The bytes in sequence stand still while a lost packet is missing; the packets behind it that arrive raise this
    // count (Linux 4.18; 0 from an older kernel, which then counts bytes alone).
    const bool arrived = info.tcpi_delivered != delivered_;
    delivered_ = info.tcpi_delivered;
    before_ = acked_;
    acked_ = info.tcpi_bytes_acked;
    given_ = acked_ + static_cast<std::uint64_t>(waiting);
    return arrived || acked_ != before_;
#else
    return false;
#endif
}

}  // namespace agensio
