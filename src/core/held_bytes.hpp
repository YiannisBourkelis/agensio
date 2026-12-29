// What the answers of applications take of a worker's memory while they wait for their visitors. Each is bounded by
// its location's buffer_max (1 MB); this bounds their sum. A visitor may ask for a page on each of a connection's 128
// streams and take none of them, for a few bytes a request (RFC 9113 10.5): before 0.1.0-alpha.175 five connections
// that had sent 8 KB held 617 MB until idle_timeout. An answer that does not fit waits in a temporary file, as one
// above buffer_max does (UpstreamRequest::store_body).
//
// It stands beside the bytes it counts and gives them back when they go, whichever way the answer ends: in
// UpstreamResult, then where the bytes move to, Response or CompressedBody. One sum a thread (a worker is a
// thread): no lock, and nothing for a request without such an answer.
#pragma once

#include <cstddef>
#include <utility>

namespace agensio {

class HeldBytes {
public:
    static constexpr std::size_t kMax = 64 * 1024 * 1024;  // a worker's answers together
    // An answer up to this is not counted and never goes to a file for the others' sake: most pages are smaller,
    // and it takes no more than the buffers its stream has anyway.
    static constexpr std::size_t kSmall = 64 * 1024;

    HeldBytes() = default;
    HeldBytes(HeldBytes&& o) noexcept : n_(std::exchange(o.n_, 0)) {}
    HeldBytes& operator=(HeldBytes&& o) noexcept {
        if (this != &o) {
            drop();
            n_ = std::exchange(o.n_, 0);
        }
        return *this;
    }
    ~HeldBytes() { drop(); }

    // The answer holds `size` bytes from now on. False, and nothing changed, where it would grow past the worker's limit.
    bool hold(std::size_t size) noexcept {
        if (size <= kSmall) size = 0;
        if (size > n_ && total_ + (size - n_) > kMax) return false;
        total_ += size - n_;
        n_ = size;
        return true;
    }
    void drop() noexcept {
        if (n_ == 0) return;
        total_ -= n_;
        n_ = 0;
    }
    static std::size_t total() noexcept { return total_; }  // this worker's

private:
    static inline thread_local std::size_t total_ = 0;
    std::size_t n_ = 0;
};

}  // namespace agensio
