// Paths a site refuses by pattern (`refuse`, 2026-10-08, docs/configuration.md 6b, design
// section 24): gitignore-style globs, written in a site file or rendered from a managed site's
// rules.refuse, most often translated from an application's official server configuration, and
// what the site's preset refuses (docs/design-refusals.md 8).
//
//   "/vendor/"                          from the site's root: the directory and everything below
//   "composer.json", "*.yaml", "_temp_/"  a name in any directory (no '/' but a trailing one)
//   "/typo3/sysext/*/Resources/Private/"  '*' is any run of characters within one segment
//   "/fileadmin/templates/**/*.ts"        "**" is any number of directories, zero included
//
// A pattern refuses the path it matches and everything below it. No regex, no order, no
// exception: a match is a 404 whichever location would have served the path, so nothing can
// be shadowed the way an nginx regex location shadows another. Matching ignores ASCII case
// and a segment's trailing dots (as the endings rule does), allocates nothing, and is linear:
// at most one "**" per pattern. Used by the dispatcher on every request of a site that has
// patterns, by the static handler on a directory's index file, by path_check and by the tests.
//
// The one thing a site's locations decide (past_script): an ending ("*.sql", "*~") names files,
// and what follows a script that runs is that script's own to read (RFC 3875 4.1.5), so
// "/pluginfile.php/5/dump.sql" reaches the script where "/dump.sql" is refused. Any other
// pattern judges that part too: "/admin/" refuses "/index.php/admin".
#pragma once

#include <string>
#include <string_view>

#include "config.hpp"

namespace agensio::refuse {

inline constexpr std::size_t kMaxPatterns = 128;  // a site's own, enough for any preset written out (Grav's are 106); its preset's are counted apart
inline constexpr std::size_t kMaxInAll = 255;     // both together: what RefuseSet's 8-bit indexes hold
inline constexpr std::size_t kMaxLength = 200;

// One path segment against one pattern segment. The literals between the stars are taken
// leftmost, which is exact for a pattern made of literals and '*' only.
bool segment_matches(const RefuseSegment& g, std::string_view s) noexcept;

// Whether `p` refuses `path`: its head matches the first segments and, after a "**", its tail
// matches at some depth below them. Matching a prefix of the path refuses the rest of it.
bool matches(const RefusePattern& p, std::string_view path) noexcept;

// The pattern refusing `path` (normalised, from its leading '/'), or null.
const RefusePattern* match(const RefuseSet& set, std::string_view path) noexcept;

// The path and the other ways an origin may read it (access::other_readings: a ";parameter",
// a second decoding, the path after a script), so a proxied application's own reading cannot
// reach what the site refuses either. An ordinary path is judged once.
const RefusePattern* decide(const RefuseSet& set, std::string_view path, std::string& scratch);

// The pattern that refuses `path` on `site`, or null: decide() above, less an ending that only what
// follows a script matched. Asked by the dispatcher, path_check and the checks at load.
const RefusePattern* decide(const SiteConfig& site, std::string_view path, std::string& scratch);

// `text` compiled into `out`, or why the pattern is refused: what it would mean is said
// back in the message, so whoever translated it from another server's syntax can correct it.
std::string compile(std::string_view text, RefusePattern& out);

// What match() looks in; called once the patterns are in place.
void index(RefuseSet& set);

}  // namespace agensio::refuse
