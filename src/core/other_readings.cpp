#include <cctype>
#include <string>
#include <string_view>

#include "core/access.hpp"

namespace agensio::access {

bool read_again(std::string_view path, bool drop_parameters, bool decode, std::string& out) {
    const auto digit = [&](std::size_t i) { return i < path.size() && std::isxdigit(static_cast<unsigned char>(path[i])) != 0; };
    // Written as a target that normalize_target, which decodes, reads as `path` itself: a '?', a '#' and a '%' are
    // characters of the path here (RFC 3986 2.4: an escape is decoded once). Left as they were, before
    // 0.1.0-alpha.174, "/;/admin/x%" and "/x?/..;/admin" had no other reading. With `decode` an escape stays one.
    std::string target;
    target.reserve(path.size() + 8);
    bool skip = false;
    for (std::size_t i = 0; i < path.size(); ++i) {
        const char c = path[i];
        if (c == '/') skip = false;
        else if (c == ';' && drop_parameters) skip = true;
        if (skip) continue;
        if (c == '?') target.append("%3F");
        else if (c == '#') target.append("%23");
        else if (c == '%' && !(decode && digit(i + 1) && digit(i + 2))) target.append("%25");
        else target.push_back(c);
    }
    return normalize_target(target, out);
}

}  // namespace agensio::access
