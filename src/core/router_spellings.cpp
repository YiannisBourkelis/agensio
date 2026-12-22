// A suffix location's ending in another spelling than the one written (Router::other_spelling,
// docs/design-refusals.md 7.2): ASCII case and a segment's trailing dots, as refuse compares. In a
// file of its own, listed after the request path's sources, so that what it adds moves none of
// their code: inline in the router it cost the HTTP/3 rows 7 % more cycles with the same instructions,
// the instruction cache's layout (bench/results/layout-20261222-014101.md).
#include "core/router.hpp"

namespace agensio {

std::size_t Router::other_spelling(std::string_view path, std::string_view suffix) noexcept {
    auto lower = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
    for (std::size_t slash = path.find('/', 1);; slash = path.find('/', slash + 1)) {
        const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
        std::size_t name = end;
        while (name > 0 && path[name - 1] == '.') --name;
        if (name >= suffix.size()) {
            const std::string_view tail = path.substr(name - suffix.size(), suffix.size());
            std::size_t i = 0;
            while (i < suffix.size() && lower(tail[i]) == lower(suffix[i])) ++i;
            if (i == suffix.size()) return end;
        }
        if (slash == std::string_view::npos) return std::string_view::npos;
    }
}

}  // namespace agensio
