// Paths a site never sends compressed (`response_compression.exclude_paths`, docs/configuration.md 20):
// a page that shows what a visitor typed beside a secret (BREACH), an API an odd client reads. Judged
// once a request in Dispatcher::route and again on what a rewrite rule makes of the path, kept in
// Stream::compress_excluded, which a file's answer (StaticHandler::serve_entry) and an application's
// (compress_answer::decide) both read.
//
// The path is judged as `refuse`, [[site.access]] and [[site.auth]] judge it: the cleaned one, in any
// capitalisation and in the other readings an application may have of it (access::other_readings), since
// whoever attacks the page chooses the spelling and a match too many costs a few bytes on the wire.
// Until 0.1.0-alpha.170 the target was compared as sent, so /%63heckout/ and //checkout/ were compressed.
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace agensio::compress_exclude {

inline constexpr std::size_t kMaxPaths = 32;

// One of `prefixes` covers the cleaned `path`: "/checkout" its path and whole segments below it, never
// /checkouts; "/checkout/" what is below it. `scratch` is a buffer the caller keeps. Not inline: only a
// site with the list comes here (core/refuse.cpp says why such code stays out of the request path's files).
bool covered(const std::vector<std::string>& prefixes, std::string_view path, std::string& scratch);

}  // namespace agensio::compress_exclude
