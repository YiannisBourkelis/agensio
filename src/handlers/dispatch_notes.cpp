// What an error-log line about a request adds when the request asked for another address than the
// path the line names, in a file of its own: written only beside a refusal or a failed password, it
// stays out of dispatch.cpp, whose routing code is on every request's path and moves with what is
// compiled beside it (2026-12-18: route()'s tail as a call of its own, the same instructions, the h2
// rows 10 to 14 % more cycles).
#include "handlers/dispatch.hpp"
#include "path.hpp"

namespace agensio {

std::string asked_note(const Stream& s, const WorkerState& ws, std::string_view path, bool escaped) {
    std::string asked;
    if (ws.rewritten) asked = ws.asked_path;
    else if (!normalize_target(s.request.target, asked) || asked == path) return {};
    const std::string_view shown = std::string_view(asked).substr(0, 200);
    std::string note(ws.rewritten ? " (a rewrite rule's answer for " : " (the answer for ");
    if (escaped) note.append(log_text(shown));
    else note.append(shown);
    note.push_back(')');
    return note;
}

}  // namespace agensio
