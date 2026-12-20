// Rewrite rules (`[[site.rewrite]]`, docs/design-rewrite.md): a path of a site answered as another
// path of that site, while the visitor keeps the address asked for. A rule never answers the
// client, never leaves the site and never names a status: that is `[[site.redirect]]`.
//
//   match = "regex"   from = '^/((\d)(?:-[\w-]*)?)/.+\.(jpe?g|png)$'   to = "/img/p/$2/$1.$3"
//       /2-home_default/shirt.jpg          -> /img/p/2/2-home_default.jpg
//   match = "regex"   from = '^/api(?:/(.*))?$'   to = "/webservice/dispatcher.php?url=$1"
//       /api/products/12?display=full      -> /webservice/dispatcher.php ? url=products/12&display=full
//   from = "/downloads"   to = "/archive"                   (a prefix on whole segments)
//       /downloads/2024/report.pdf         -> /archive/2024/report.pdf
//   match = "regex"   from = '^/(?:api|assets)(?:/.*)?$'   to = "unchanged"
//       /api/x                             -> left as it is, and no other rule of its kind is asked
//
// Which rule decides, among the rules of one `when` (design 5.5): an exact rule for the path, else
// the first pattern that matches in the order written, else the longest prefix. The two kinds
// (`when = "always"`, `"no_file"`) are two tables, never asked together. apply() asks one of them
// once; a result is not asked again, so no loop can be written and no flag ends one (6.1).
//
// A result is built from four kinds of text, each treated one way (6.3): the path `to` writes
// (decoded when the rule loads), a group placed in the path (its bytes as matched: decoded bytes of
// the request's path, in which a '?', '#' or '%' is data), the query `to` writes (as written), and a
// group placed in the query (percent-encoded but for the unreserved characters and '/', so it can
// neither end a value nor add a parameter, and decoding it once gives the group's bytes back).
// Repeated slashes at a join are merged; a result with a '.' or '..' segment is not resolved, it
// is no path (404); a result past the caller's bound is 414 and nothing of it is used.
//
// Patterns are `lib/linre`'s: linear time whatever the pattern and the path, every size settled
// when the rule loads. A pattern must describe the whole path, and one no path can match is
// refused (5.2). Step 1 of the design: nothing here is on the request path yet, and the server
// does not link it.
#pragma once

#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "linre.hpp"

namespace agensio::rewrite {

inline constexpr std::size_t kMaxRules = 1000;                // exact and prefix rules a site, as [[site.redirect]]
inline constexpr std::size_t kMaxPatterns = 64;               // pattern rules a site
inline constexpr std::size_t kMaxPatternBytes = 256 * 1024;   // a site's compiled patterns with their joint tables
inline constexpr std::size_t kMaxReferences = 32;             // groups placed by one `to`: as many as a pattern may have
static_assert(linre::Limits{}.groups <= kMaxReferences, "apply() holds a match's groups in kMaxReferences + 1 spans");
inline constexpr std::size_t kMaxLength = 2048;               // `to`, and a `from` that is no pattern, as written
// A match's groups are found in one pass for a path of at most this many bytes (linre's walk). A
// longer path under a rule that places a group is 414 (decision 15); every other rule goes on.
inline constexpr std::size_t kMaxGroupPath = 16384;

enum class Match : std::uint8_t { prefix, exact, regex };
enum class When : std::uint8_t { always, no_file };
enum class Part : std::uint8_t { unset, keep, drop };  // `remainder` and `query`, as written or not

// A rule as the configuration writes it.
struct Spec {
    std::string from;
    std::string to;
    Match match = Match::prefix;
    When when = When::always;
    Part remainder = Part::unset;
    Part query = Part::unset;
};

// A part of what `to` writes: a group of the match, or bytes of the rule's own text.
struct Piece {
    std::uint32_t begin = 0;
    std::uint32_t size = 0;
    std::uint8_t group = 0;  // 0: [begin, begin + size) of path_text or query_text
};

struct Rule {
    Match match = Match::prefix;
    When when = When::always;
    bool unchanged = false;       // to = "unchanged": the path is taken and left as it is
    bool keep_remainder = true;   // prefix rules: the rest of the path follows `to`
    bool keep_query = true;       // the query so far follows the query `to` writes
    std::uint8_t spans = 0;       // what a match must fill for `to`: its highest group and all before it; 0 when it places none
    std::uint8_t groups_in_path = 0;  // how often `to` places a group in the path: such a result is checked for '.' and '..' segments
    std::uint16_t pattern = 0;    // a pattern rule: its number among its kind's patterns
    std::uint16_t index = 0;      // its place among the site's rules, as written
    std::string from;             // exact, prefix: the normalised path; regex: the pattern as written
    std::string to;               // as written
    std::string path_text;        // the bytes `to` writes into the path, decoded
    std::string query_text;       // the bytes `to` writes into the query, as written
    std::vector<Piece> path;
    std::vector<Piece> query;
};

// The rules of one `when`: exact rules by their path, the patterns as one set in the order
// written, prefix rules longest first behind a test of the path's first byte.
struct Kind {
    struct Hash {
        using is_transparent = void;
        std::size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    std::unordered_map<std::string, std::uint16_t, Hash, std::equal_to<>> exact;
    linre::Set patterns;
    std::vector<std::uint16_t> pattern_rule;  // a pattern's number to its rule
    std::vector<std::uint16_t> prefixes;
    std::array<std::uint64_t, 4> first{};  // a bit per first byte after '/' of a prefix rule
    bool root_prefix = false;              // a prefix rule from "/": every path is a candidate
    bool every_pattern_places = false;     // each pattern rule places a group: the set finds them as it finds the rule
    std::uint8_t spans = 0;                // the most any of its pattern rules needs
    bool empty() const noexcept { return exact.empty() && pattern_rule.empty() && prefixes.empty(); }
};

// Compiled patterns by their text, for the lists of one configuration load: a pattern several lists
// write is compiled once, and every list that writes it holds that one (each list's joint table stays
// its own). Every pattern is compiled with linre's default options, so its text is the whole key.
using Patterns = std::unordered_map<std::string, linre::Regex, Kind::Hash, std::equal_to<>>;

// A site's rules, compiled. Never changed once built: a site holds one through a shared pointer,
// and every worker asks it with its own linre::Scratch.
struct RuleSet {
    std::vector<Rule> rules;         // as written
    Kind kinds[2];                   // by When
    std::size_t pattern_bytes = 0;   // what the patterns and their joint tables hold
    const Kind& of(When when) const noexcept { return kinds[static_cast<std::size_t>(when)]; }
    bool empty(When when) const noexcept { return of(when).empty(); }
};

// Why a list of rules did not load: the rule (its place in the list, from 0; `site` for a limit of
// the whole list) and the sentence, written for whoever wrote the rule.
struct Problem {
    static constexpr std::size_t site = static_cast<std::size_t>(-1);
    std::size_t rule = site;
    std::string message;
};

// What a request's path may hold after its first '/', once decoded and normalised: every byte but a
// control character (0x00 to 0x1F and 0x7F, which path.cpp answers 400). The class a pattern rule's
// load checks ask with (linre::Regex::takes_all, takes_some).
const std::bitset<256>& path_bytes() noexcept;

// A pattern of a whole request path compiled into `pattern`, or why it cannot be one, with what to
// write: tied to both ends, matched through its table, and matching some path a request can have.
// `key` is the key that holds it ("from"; `path` of a [[site.response_headers]] rule), which the
// message names. A pattern `known` holds is taken from there, and
// one compiled here is added to it.
std::string compile_path_pattern(std::string_view text, std::string_view key, linre::Regex& pattern, Patterns* known = nullptr);

// One rule compiled: "" and `rule` filled (`pattern` too for match = "regex"), else why not, with
// what to write. Everything that can be said of a rule by itself (5.2, 5.3, section 7). A pattern
// `known` holds is taken from there, and one compiled here is added to it.
std::string compile(const Spec& spec, Rule& rule, linre::Regex& pattern, Patterns* known = nullptr);

// The rules compiled and indexed, or null with `problem`: a rule that does not compile, two rules
// of one `match` with the same `from` and `when`, a limit of the site. A site is charged for all its
// patterns hold, whether another list of `known` holds them too: whether a list loads never depends
// on the others.
std::shared_ptr<const RuleSet> build(std::span<const Spec> specs, Problem& problem, Patterns* known = nullptr);

// All the memory asking `set` can need, allocated now: afterwards a match allocates nothing.
void prepare(const RuleSet& set, linre::Scratch& scratch);

enum class Outcome : std::uint8_t {
    none,       // no rule of this kind takes the path
    unchanged,  // a rule takes it and leaves it (to = "unchanged"): the request goes on as one no rule took
    rewritten,  // `out_path` and `out_query` hold the result
    too_long,   // 414: the result passes `limit`, or the path passes kMaxGroupPath under a rule that places a group
    not_a_path  // 404: the result holds a '.' or '..' segment, which no rule means
};

struct Applied {
    Outcome outcome = Outcome::none;
    const Rule* rule = nullptr;  // the rule that took the path, for every outcome but `none`
};

// The rules of one kind asked once. `path` is the decoded, normalised path as it is at this step
// and `query` the query as it is (without its '?'): the request's own, or what the other kind made
// of them (6.1). A result is written into `out_path` and `out_query`, which must not be the texts
// `path` and `query` view; they keep their capacity, and hold nothing to use unless the outcome
// is `rewritten`. An empty `out_query` is no query: the caller writes a '?' only before one that is
// not empty. `limit` bounds the result's path, '?' and query together (the server's
// max_header_size); it is checked before each piece is added.
//
// Not asked here, the caller's: a request that names no path (`OPTIONS *`), a certificate
// validation path, and a path that spelled a separator as an escape (%2F, %5C), which is never
// rewritten: a group would carry a '/' the client did not write as one. And of a result: the
// protections of the site on the new path (6.2), and on Windows the path rules once more.
Applied apply(const RuleSet& set, When when, std::string_view path, std::string_view query, linre::Scratch& scratch, std::string& out_path,
              std::string& out_query, std::size_t limit);

}  // namespace agensio::rewrite
