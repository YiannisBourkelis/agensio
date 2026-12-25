#include "core/compress_exclude.hpp"

#include "core/access.hpp"

namespace agensio::compress_exclude {

bool covered(const std::vector<std::string>& prefixes, std::string_view path, std::string& scratch) {
    bool found = false;
    const auto judge = [&](std::string_view p) {
        for (const std::string& x : prefixes)
            if (access::iequal_prefix(p, x) && (p.size() == x.size() || x.back() == '/' || p[x.size()] == '/')) found = true;
    };
    judge(path);
    if (!found) access::other_readings(path, scratch, judge);
    return found;
}

}  // namespace agensio::compress_exclude
