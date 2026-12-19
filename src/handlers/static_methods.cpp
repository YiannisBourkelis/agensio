// What the static handler keeps out of static.cpp, compiled apart: there, a body changed what the compiler
// inlined into serve_location and moved the GET path's code. The answer to a method its location does not
// serve, on a site with no_file rules (docs/design-rewrite.md 5.4; 2026-12-18: the same instructions a
// request, up to 13 % more cycles and twice the L1 instruction misses on the HTTP/2 rows), and the match of
// a location's hashed_names (2026-12-19: beside add_headers, a third more L1 instruction misses on a page
// whose location has none).
#include "core/script_split.hpp"
#include "handlers/static.hpp"

namespace agensio {

const std::vector<std::pair<std::string, std::string>>& hashed_fields(const LocationConfig& loc, std::string_view path,
                                                                       linre::Scratch& scratch) noexcept {
    const std::string_view name = path.substr(path.rfind('/') + 1);  // npos + 1 is 0: the whole path
    return loc.hashed->pattern.test(name, scratch) ? loc.hashed->fields : loc.add_headers;
}

// A method the location does not serve on a site with no_file rules, which Dispatcher::check_method
// lets through for them where no fallback is listed: a file or a directory there is 405, nothing there
// asks the rules, and a path no rule takes is 405, as such a request was answered before. Nothing for a
// directory's address or a location with a fallback, which go on as they do without such rules.
std::optional<StaticHandler::Outcome> StaticHandler::rules_alone(Stream& s, const LocationConfig& loc, WorkerState& ws) {
    if (ws.path.back() == '/' || (!loc.try_files.empty() && loc.try_files.back().kind == TryStep::Kind::fallback))
        return std::nullopt;
    const bool keep_alive = s.request.keep_alive;
    script_split::file_of(loc, ws.path, ws.fs_path);
    File f = File::open(ws.fs_path.c_str());
    FileInfo fi;
    if (!(f.is_open() && f.info(fi) && (fi.is_regular || fi.is_directory)) && loc.handler != "deny") switch (ask_no_file(s, ws)) {
            case rewrite::Outcome::rewritten: return Outcome::redirect;
            case rewrite::Outcome::too_long: error(s, 414, keep_alive); return Outcome::done;
            case rewrite::Outcome::not_a_path: error(s, 404, keep_alive); return Outcome::done;
            case rewrite::Outcome::none:
            case rewrite::Outcome::unchanged: break;
        }
    error(s, 405, keep_alive, loc.allow);
    return Outcome::done;
}

}  // namespace agensio
