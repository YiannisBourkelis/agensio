// libFuzzer target for the refused-path patterns (`refuse` on a site, core/refuse.hpp): the input
// is patterns, one per line, an empty line, then paths. Each pattern is compiled as a site file's
// would be; each path is normalised as a request target is, then judged by the indexed lookup the
// dispatcher uses on every request (refuse::match) and by a plain scan of every pattern
// (refuse::matches): the two must agree, or a path slips past a refusal or a page answers 404
// for nothing. decide() adds the other readings of the path an origin may take. The run's timeout
// catches a pattern and path whose matching is not linear (one "**" per pattern keeps it so). The
// set is filled to what a site and its preset hold together, the index's 8 bits. Since 0.1.0-alpha.165
// the same paths are judged for a site that runs its .php with path info (past_script in core/refuse.cpp): it
// lifts nothing but an ending, and only where the script itself is not refused.
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "core/refuse.hpp"
#include "path.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    std::string_view in(reinterpret_cast<const char*>(data), size);
    agensio::RefuseSet set;
    std::size_t pos = 0;
    while (pos <= in.size()) {  // the patterns, up to the empty line
        const std::size_t nl = in.find('\n', pos);
        const std::string_view line = in.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = nl == std::string_view::npos ? in.size() + 1 : nl + 1;
        if (line.empty()) break;
        if (set.patterns.size() == agensio::refuse::kMaxInAll || line.size() > agensio::refuse::kMaxLength) continue;
        agensio::RefusePattern p;
        if (agensio::refuse::compile(line, p).empty()) set.patterns.push_back(std::move(p));
    }
    agensio::refuse::index(set);
    agensio::SiteConfig site;
    agensio::LocationConfig files, php;
    files.path = "/";
    php.path = ".php";
    php.suffix = true;
    php.kind = agensio::HandlerKind::fastcgi;
    site.locations = {files, php};
    site.refuse = set;
    std::string path, scratch;
    while (pos <= in.size()) {  // the paths
        const std::size_t nl = in.find('\n', pos);
        const std::string_view raw = in.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = nl == std::string_view::npos ? in.size() + 1 : nl + 1;
        if (!agensio::normalize_target(raw, path)) continue;
        const agensio::RefusePattern* hit = agensio::refuse::match(set, path);
        bool any = false;
        for (const auto& p : set.patterns) any = any || agensio::refuse::matches(p, path);
        assert((hit != nullptr) == any);  // the index finds what a scan of every pattern finds
        if (hit) assert(agensio::refuse::matches(*hit, path));
        const agensio::RefusePattern* decided = agensio::refuse::decide(set, path, scratch);
        if (hit) assert(decided != nullptr);  // the other readings only add refusals
        const agensio::RefusePattern* here = agensio::refuse::decide(site, path, scratch);
        if (here) assert(decided != nullptr);  // the site's locations only ever lift
        if (hit && !hit->ending) assert(here != nullptr);
        if (decided && !here) {  // an ending lifted: the path goes on after a script no ending refuses
            const std::size_t cut = path.find(".php/");
            assert(cut != std::string::npos);
            for (const auto& p : set.patterns) assert(p.ending ? !agensio::refuse::matches(p, path.substr(0, cut + 4)) : !agensio::refuse::matches(p, path));
        }
    }
    return 0;
}
