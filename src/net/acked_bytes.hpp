#pragma once

#include <cstdint>

namespace agensio {

// How far the other side of a TCP connection has got with what it was sent.
//
// A write completes when the kernel has the bytes, not the client. After a fast start the socket's send
// buffer has grown to as much as 4 MB (net.ipv4.tcp_wmem), and it takes more only once about a third of
// that has been acknowledged: some 13 s at 100 KB/s, a minute at 20 KB/s. A limit on a client that takes
// nothing of an answer therefore asks the kernel what the client has acknowledged. The connections' timers ask,
// at most every two seconds and only while an answer waits: nothing of it runs for a request.
class AckedBytes {
public:
    // Asks the kernel. True when the peer has acknowledged data since the look before this one (the first has none
    // to compare with), in sequence or behind a packet that was lost (RFC 2018 3). Until 0.1.0-alpha.170 the bytes
    // in sequence were all that counted, and on a slow link that loses packets one that stayed missing for
    // idle_timeout cut a download whose other packets were arriving. Always false where the kernel does not say: on
    // a unix socket, and on a system other than Linux, whose limits count completed writes alone.
    bool look(int fd) noexcept;

    std::uint64_t before() const noexcept { return before_; }  // acknowledged in sequence at the look before this one
    std::uint64_t given() const noexcept { return given_; }    // all the socket had been given, at this look
    bool waiting() const noexcept { return given_ > acked_; }  // some of it not acknowledged yet, at this look

private:
    std::uint64_t before_ = 0;
    std::uint64_t acked_ = 0;
    std::uint64_t given_ = 0;
    std::uint32_t delivered_ = 0;  // packets the peer has, those behind a lost one too
};

}  // namespace agensio
