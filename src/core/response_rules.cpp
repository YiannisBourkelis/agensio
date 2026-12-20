// The pattern rules of [[site.response_headers]] asked for a request (core/response_rules.hpp,
// docs/headers.md 2.2). In a file of its own: beside the routing code it would be inlined there and
// move the code every request runs.
#include "core/response_rules.hpp"

namespace agensio {

const HeaderNode* ResponseRules::refine(const HeaderNode* n, std::string_view path, linre::Scratch& scratch) const noexcept {
    for (std::size_t i = 0; i < n->patterns.size();) {
        const PatternStep& step = n->patterns[i];
        if (step.pattern.test(path, scratch)) {
            n = &variants[step.variant];
            i = 0;  // the variant's are the patterns written after this one
        } else {
            ++i;
        }
    }
    return n;
}

}  // namespace agensio
