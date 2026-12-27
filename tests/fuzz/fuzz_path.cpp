// libFuzzer target for request-target normalisation and the path policies.
#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "path.hpp"

// A "." or ".." between slashes of the target as sent, the dots plain or escaped: found without the normaliser's code.
static bool sent_dot_segment(std::string_view target) {
    std::string path(target.substr(0, target.find_first_of("?#")));
    for (std::size_t at = 0; (at = path.find('%', at)) != std::string::npos; ++at)
        if (path.compare(at, 3, "%2e") == 0 || path.compare(at, 3, "%2E") == 0) path.replace(at, 3, ".");
    path += '/';
    return path.find("/./") != std::string::npos || path.find("/../") != std::string::npos;
}

// A segment of the decoded path that is "." or ".." up to its first ';', which it has.
static bool dot_parameter(std::string_view path) {
    for (std::size_t at = 0; at < path.size();) {
        const std::size_t end = std::min(path.find('/', at), path.size());
        const std::string_view segment = path.substr(at, end - at), name = segment.substr(0, segment.find(';'));
        if (name.size() < segment.size() && (name == "." || name == "..")) return true;
        at = end + 1;
    }
    return false;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    std::string_view target(reinterpret_cast<const char*>(data), size);
    std::string out;
    if (agensio::normalize_target(target, out)) {
        // Invariants a traversal would violate.
        assert(!out.empty() && out[0] == '/');
        assert(out.find("//") == std::string::npos);
        assert(out.find("/./") == std::string::npos && out.find("/../") == std::string::npos);
        assert(!(out.size() >= 3 && out.compare(out.size() - 3, 3, "/..") == 0));
        assert(!(out.size() >= 2 && out.compare(out.size() - 2, 2, "/.") == 0));
        for (unsigned char c : out)
            assert(c >= 0x20 && c != 0x7f);
        // The proxy sends an application the target as the client spelled it unless this is reported.
        std::string again;
        bool dots = false, parameter = false;
        assert(agensio::normalize_target(target, again, nullptr, &dots, &parameter) && again == out);
        assert(dots || !sent_dot_segment(target));
        assert(parameter || !dot_parameter(out));  // one that a later ".." took away may be reported too
        (void)agensio::has_hidden_segment(out);
        (void)agensio::windows_path_ok(out);
    }
    return 0;
}
