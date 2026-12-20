// [[site.rewrite]] (docs/design-rewrite.md): a rule compiled, a site's rules indexed, one kind
// asked. The header says what each means; this file is how. Only apply() and what it calls run for
// a request, and they allocate nothing but what the caller's two strings grow by.
#include "core/rewrite.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "core/redirect.hpp"

namespace agensio::rewrite {
namespace {

constexpr std::string_view::size_type npos = std::string_view::npos;

// What a group's bytes keep in a query (6.3): the unreserved characters of RFC 3986 2.3, and '/',
// which a query may hold (3.4) and scripts that take a path there read raw. Everything else goes
// as an escape, so a group can neither end a value ('&', '#') nor name one ('=') nor be decoded
// twice ('%', '+').
constexpr std::array<bool, 256> kQueryKeeps = [] {
    std::array<bool, 256> keep{};
    for (unsigned c = 0; c < 256; ++c)
        keep[c] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' || c == '/';
    return keep;
}();

bool digit(char c) noexcept { return c >= '0' && c <= '9'; }

std::string count_of(std::uint32_t groups) {
    return groups == 0 ? "no groups" : groups == 1 ? "1 group" : std::to_string(groups) + " groups";
}

// ------------------------------------------------------------------------------------- `from`

// The pattern ends with a '$' that is one (not "\$").
bool ends_with_dollar(std::string_view text) noexcept {
    if (text.empty() || text.back() != '$') return false;
    std::size_t slashes = 0;
    while (slashes + 1 < text.size() && text[text.size() - 2 - slashes] == '\\') ++slashes;
    return slashes % 2 == 0;
}

}  // namespace

// A pattern as `from` (5.2), and as the `path` of a response-header rule: compiled, and judged by
// what the compiled pattern says of every text, never by how its text begins or ends.
std::string compile_path_pattern(std::string_view text, std::string_view key, linre::Regex& pattern, Patterns* known) {
    const std::string name(key);
    if (text.empty()) return name + " is missing: a pattern for the whole path ('^/old/(.*)$')";
    if (const auto kept = known ? known->find(text) : Patterns::iterator(); known && kept != known->end()) {
        pattern = kept->second;  // judged below as one compiled here: the checks are what the pattern says of every text
    } else {
        linre::Error err;
        if (!linre::Regex::compile(text, {}, pattern, err)) return name + ", at byte " + std::to_string(err.offset) + " of the pattern: " + err.message;
        if (known) known->emplace(text, pattern);
    }
    const bool start = pattern.anchored_start(), end = pattern.anchored_end();
    if (!start || !end) {
        std::string why = name + " must describe the whole path, and this pattern is ";
        why += !start && !end ? "tied to neither the path's start nor its end" : !start ? "not tied to the path's start" : "not tied to the path's end";
        // "^/a|/b$" reads "starts with /a, or ends with /b". The grouped form is offered when it is
        // a pattern and is tied at both ends, which is asked of it as of any other. Flags written
        // first ("(?i)") stay first.
        std::size_t flags = 0;
        if (text.starts_with("(?")) {
            flags = 2;
            while (flags < text.size() && text[flags] >= 'a' && text[flags] <= 'z') ++flags;
            flags = flags < text.size() && text[flags] == ')' ? flags + 1 : 0;
        }
        const std::string_view body = text.substr(flags);
        if (body.size() >= 2 && body.front() == '^' && ends_with_dollar(body)) {
            const std::string grouped = std::string(text.substr(0, flags)) + "^(?:" + std::string(body.substr(1, body.size() - 2)) + ")$";
            linre::Regex check;
            linre::Error ignored;
            if (linre::Regex::compile(grouped, {}, check, ignored) && check.anchored_start() && check.anchored_end())
                return why + ": an alternative at its top level ('a|b') parts the whole pattern, its '^' and '$' with it. Grouped, it is '" + grouped + "'";
        }
        return why + (!start && !end ? ": it begins with '^' and ends with '$' whichever of its alternatives matches ('^/old/(.*)$')"
                                     : !start ? ": begin it with '^'" : ": end it with '$' (every path below a directory is '^/dir/.*$')");
    }
    // Decision 11: only what is matched through its table is let in. A pattern without one would be
    // matched by the engine's slower matchers, and says "may" to the question below.
    if (pattern.table_states() == 0)
        return name + " is a pattern too large for its match table, and a pattern is matched through its table only: shorten its counted repeats "
               "('x{n,m}' of something with alternatives is what grows it) or write two rules";
    if (!pattern.may_begin_with("/"))
        return name + " can match no path: every path begins with '/', and no text that begins with '/' matches this pattern. A pattern of an .htaccess "
               "file is written without the leading slash and without its directory: '^products/(.*)$' in /shop/.htaccess is '^/shop/products/(.*)$' here";
    // A path never holds a control character: the request that sends one, decoded, is answered 400 before
    // any rule is asked, so a pattern every match of which holds one is a rule no request reaches.
    if (!pattern.takes_some("/", path_bytes()))
        return name + " can match no path: every text it matches holds a control character (a byte below 0x20 or 0x7F: \\x01, \\n, \\t), and a "
               "request whose path holds one, as %01 or %0A, is answered 400 before any rule is asked";
    return "";
}

namespace {

// --------------------------------------------------------------------------------------- `to`

// Bytes of `to` between its references, as written: checked, and for the path decoded once. What
// they decode to is never read again as syntax (5.3), so an escaped '$' or '?' is a byte of the
// result. A '/' written twice in a row is one, as it is in a request's path.
std::string add_literal(std::string_view text, bool query, Rule& rule) {
    if (!redirect::valid_part(text, query))
        return "to holds a byte a URL cannot carry as it is (\" < > [ ] ^ ` { | }), or a broken %-escape: percent-encode it";
    if (query) {
        rule.query.push_back(Piece{static_cast<std::uint32_t>(rule.query_text.size()), static_cast<std::uint32_t>(text.size()), 0});
        rule.query_text.append(text);
        return "";
    }
    const std::size_t begin = rule.path_text.size();
    for (std::size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        if (c == '%') {  // two hex digits follow: valid_part
            const auto byte = static_cast<unsigned char>(redirect::hex(text[i + 1]) * 16 + redirect::hex(text[i + 2]));
            i += 2;
            if (byte == '/' || byte == '\\')
                return "to's path spells a separator as an escape (%2F, %5C): a rule does not write one, and a request that sends one is never rewritten";
            if (byte < 0x20 || byte == 0x7f) return "to's path holds the escape of a control character (%00 to %1F, %7F)";
            c = static_cast<char>(byte);
        } else if (c == '/' && rule.path_text.size() > begin && rule.path_text.back() == '/') {
            continue;
        }
        rule.path_text.push_back(c);
    }
    rule.path.push_back(Piece{static_cast<std::uint32_t>(begin), static_cast<std::uint32_t>(rule.path_text.size() - begin), 0});
    return "";
}

// One part of `to` as written, the path or the query: its references found, the text between them
// handed to add_literal. `references` counts over both parts.
std::string read_part(std::string_view part, bool query, bool has_pattern, const linre::Regex& pattern, Rule& rule, std::size_t& references) {
    std::size_t at = 0;
    while (at < part.size()) {
        const std::size_t dollar = part.find('$', at);
        const std::string_view literal = part.substr(at, dollar == npos ? npos : dollar - at);
        if (!literal.empty())
            if (std::string why = add_literal(literal, query, rule); !why.empty()) return why;
        if (dollar == npos) break;
        std::size_t end = dollar + 1;
        std::uint32_t group = 0;
        std::string_view name;
        static constexpr std::string_view kWhole =
            "to: $0 (the whole match) is no reference here: a pattern describes the whole path, so the whole match is the path itself; a group around "
            "what is wanted says it ('^/(.*)$' and $1)";
        if (end < part.size() && digit(part[end])) {
            std::size_t stop = end;
            while (stop < part.size() && digit(part[stop])) ++stop;
            const std::string number(part.substr(end, stop - end));
            if (number.front() == '0') return std::string(kWhole);
            // "$10" is the second to nginx and Apache, whose references end at $9, and the first to
            // PCRE's own replacement: neither is guessed.
            if (number.size() > 1)
                return "to: '$" + number + "' can be read two ways. Write ${" + number + "} for group " + number + ", or ${" + number.substr(0, 1) + "}" +
                       number.substr(1) + " for group " + number.substr(0, 1) + " followed by '" + number.substr(1) + "'";
            group = static_cast<std::uint32_t>(number.front() - '0');
            end = stop;
        } else if (end < part.size() && part[end] == '{') {
            const std::size_t close = part.find('}', end);
            name = close == npos ? std::string_view() : part.substr(end + 1, close - end - 1);
            if (name.empty())
                return "to: '${' opens a reference that is not closed or names nothing: ${12} for a group by its number, ${name} for a group written (?<name>...)";
            end = close + 1;
            if (std::all_of(name.begin(), name.end(), digit)) {
                group = 1000;  // past any pattern's groups
                if (name.size() <= 3) {
                    group = 0;
                    for (const char c : name) group = group * 10 + static_cast<std::uint32_t>(c - '0');
                }
                if (group == 0) return std::string(kWhole);
                name = {};
            }
        } else {
            return "to: a '$' that is not a group reference ($1, ${12}, ${name}) is written %24";
        }
        if (!has_pattern)
            return "to places a group (" + std::string(part.substr(dollar, end - dollar)) +
                   "), and only a pattern has groups: the rule needs match = \"regex\" and a pattern as its from";
        if (!name.empty()) {
            group = pattern.group_index(name);
            if (group == 0) return "to names the group ${" + std::string(name) + "}, and the pattern has no group of that name ((?<" + std::string(name) + ">...))";
        }
        if (group > pattern.group_count()) return "to places group " + std::to_string(group) + ", and the pattern has " + count_of(pattern.group_count());
        if (++references > kMaxReferences) return "to places more than " + std::to_string(kMaxReferences) + " groups";
        (query ? rule.query : rule.path).push_back(Piece{0, 0, static_cast<std::uint8_t>(group)});
        rule.spans = std::max(rule.spans, static_cast<std::uint8_t>(group));
        if (!query) ++rule.groups_in_path;
        at = end;
    }
    return "";
}

// A '.' or '..' segment the path of `to` writes itself, judged on its decoded form (so one spelled
// as escapes is refused as the plain one is). A segment a group has a part in is judged when the
// result is built: `mark` stands for a group, a byte no decoded piece holds.
bool writes_dot_segment(const Rule& rule) {
    constexpr char mark = '\x01';
    std::string shape;
    for (const Piece& piece : rule.path) {
        if (piece.group != 0) shape.push_back(mark);
        else shape.append(rule.path_text, piece.begin, piece.size);
    }
    std::string_view rest = shape;
    while (!rest.empty()) {
        const std::size_t slash = rest.find('/');
        const std::string_view segment = rest.substr(0, slash);
        if (segment == "." || segment == "..") return true;
        rest = slash == npos ? std::string_view() : rest.substr(slash + 1);
    }
    return false;
}

std::string compile_to(const Spec& spec, const linre::Regex& pattern, Rule& rule) {
    const std::string_view to = spec.to;
    const bool has_pattern = spec.match == Match::regex;
    if (to == "unchanged") {
        // Decisions 10 and 14: the path and its query are left as they are, so there is nothing
        // for these two to act on.
        if (spec.query != Part::unset || spec.remainder != Part::unset)
            return std::string(spec.query != Part::unset ? "query" : "remainder") +
                   " has nothing to act on beside to = \"unchanged\": the rule leaves the path and its query as they are";
        rule.unchanged = true;
        return "";
    }
    if (to.empty()) return "to is missing: a path of this site (\"/new\"), or \"unchanged\" to leave the path as it is";
    if (to.size() > kMaxLength) return "to is longer than " + std::to_string(kMaxLength) + " bytes";
    if (to.front() != '/') {
        if (to.find("://") != npos)
            return "to names another host, and a rewrite stays inside the site: to send the visitor elsewhere write a [[site.redirect]] rule, to fetch "
                   "the answer from elsewhere a proxy location (upstream = \"http://...\")";
        return "to must be a path of this site starting with '/' (\"/new\"), or \"unchanged\" to leave the path as it is";
    }
    if (to.starts_with("//")) return "to cannot start with \"//\": it would name another host, and a rewrite stays inside the site";
    for (std::size_t i = 0; i < to.size(); ++i) {
        const auto c = static_cast<unsigned char>(to[i]);
        if (c == '\\' && i + 1 < to.size() && digit(to[i + 1]))
            return "to: '\\" + std::string(1, to[i + 1]) + "' is no group reference here: write $" + std::string(1, to[i + 1]);
        if (c <= 0x20 || c >= 0x7f || c == '\\')
            return "to holds a space, a control character, a backslash or a byte beyond ASCII: percent-encode it (%20, %5C, %C3%A9)";
    }
    if (to.find('#') != npos) return "to cannot carry a fragment (#...): nothing inside the server reads one";
    // nginx's way to drop the request's query; here it would be a value ending in a question mark.
    if (to.back() == '?')
        return "to ends with '?': to leave the request's query out write query = \"drop\" on the rule; a query that must end in a question mark writes %3F";
    // Read as written (5.3): the first '?' parts the path from the query, and the references are
    // found, before anything is decoded.
    const std::size_t mark = to.find('?');
    std::size_t references = 0;
    if (std::string why = read_part(to.substr(0, mark), false, has_pattern, pattern, rule, references); !why.empty()) return why;
    if (mark != npos)
        if (std::string why = read_part(to.substr(mark + 1), true, has_pattern, pattern, rule, references); !why.empty()) return why;
    if (writes_dot_segment(rule)) return "to's path has a '.' or '..' segment, as written or as escapes: write the path it leads to";
    // Decision 15: a match's groups are found in one pass or not at all.
    if (rule.spans != 0 && !pattern.walks())
        return std::string("to places a group, and this pattern's groups cannot be found in one pass") +
               (pattern.repeats_empty() ? ": it repeats something that can match nothing, as '(a*)*' does; write the repeat once ('(a*)')"
                                        : ": the pattern is too large for it; shorten its counted repeats or write two rules");
    rule.keep_remainder = spec.remainder != Part::drop;
    rule.keep_query = spec.query != Part::drop;
    return "";
}

// ---------------------------------------------------------------------------------- the result

bool covers(std::string_view from, std::string_view path) noexcept {
    if (!path.starts_with(from)) return false;
    return from.back() == '/' || path.size() == from.size() || path[from.size()] == '/';
}

// The path of a result, written in place: the caller makes the string as long as the result can
// be, never longer than the bound, and cuts it to what was written. A '/' never follows a '/' (6.3:
// slashes merged at a join).
struct PathWriter {
    char* base;
    std::size_t room;  // the bytes `base` holds
    std::size_t at = 0;

    // False when the piece does not fit: the result would pass the bound. `merged` says the piece
    // holds no "//" itself: a rule's own text, merged when it loaded.
    bool put(std::string_view piece, bool merged) noexcept {
        if (at != 0 && base[at - 1] == '/')
            while (!piece.empty() && piece.front() == '/') piece.remove_prefix(1);
        if (piece.empty()) return true;
        if (merged || piece.find("//") == npos) {
            if (piece.size() > room - at) return false;
            if (piece.size() == 1) base[at] = piece.front();
            else std::memcpy(base + at, piece.data(), piece.size());
            at += piece.size();
            return true;
        }
        for (const char c : piece) {
            if (c == '/' && at != 0 && base[at - 1] == '/') continue;
            if (at == room) return false;
            base[at++] = c;
        }
        return true;
    }
};

// No rule means a '.' or '..' segment, and two groups can join into one neither held: such a result
// is no path. It is not resolved.
bool has_dot_segment(std::string_view path) noexcept {
    for (std::size_t at = path.find("/."); at != npos; at = path.find("/.", at + 1)) {
        std::size_t next = at + 2;
        if (next < path.size() && path[next] == '.') ++next;
        if (next == path.size() || path[next] == '/') return true;
    }
    return false;
}

// `n` more bytes of query within `limit`: the '?' is counted with the first of them.
bool query_fits(std::size_t path, std::size_t query, std::size_t n, std::size_t limit) noexcept {
    const std::size_t used = path + 1 + query;
    return used <= limit && n <= limit - used;
}

// 6.3: what `rule` makes of a path it takes. `groups` are its match's; a rule that places none
// never reads them.
Applied write(const Rule& rule, const linre::Span* groups, std::string_view path, std::string_view query, std::string& out_path,
              std::string& out_query, std::size_t limit) {
    if (rule.unchanged) return {Outcome::unchanged, &rule};
    const auto none_of_it = [&](Outcome why) {
        out_path.clear();
        out_query.clear();
        return Applied{why, &rule};
    };
    out_query.clear();
    // The path: the rule's own bytes and its groups' as matched, then a prefix rule's remainder.
    // Counted first, the most the result can be (a '/' for the join with it), so the string is
    // sized once.
    const std::string_view rest = rule.match == Match::prefix && rule.keep_remainder ? path.substr(rule.from.size()) : std::string_view();
    std::size_t most = rule.path_text.size() + rest.size() + 1;
    if (rule.groups_in_path != 0)
        for (const Piece& piece : rule.path)
            if (piece.group != 0) most += groups[piece.group].of(path).size();
    out_path.resize(std::min(most, limit));
    PathWriter to{out_path.data(), out_path.size()};
    for (const Piece& piece : rule.path) {
        const bool own = piece.group == 0;
        if (!to.put(own ? std::string_view(rule.path_text).substr(piece.begin, piece.size) : groups[piece.group].of(path), own))
            return none_of_it(Outcome::too_long);
    }
    if (!rest.empty()) {  // one '/' at the join, as a prefix redirect's
        if (to.base[to.at - 1] != '/' && rest.front() != '/' && !to.put("/", true)) return none_of_it(Outcome::too_long);
        if (!to.put(rest, false)) return none_of_it(Outcome::too_long);
    }
    out_path.resize(to.at);
    if (rule.groups_in_path != 0 && has_dot_segment(out_path)) return none_of_it(Outcome::not_a_path);
    // The query: what `to` writes, a group's bytes encoded, then the query so far.
    for (const Piece& piece : rule.query) {
        if (piece.group == 0) {
            if (!query_fits(out_path.size(), out_query.size(), piece.size, limit)) return none_of_it(Outcome::too_long);
            out_query.append(rule.query_text, piece.begin, piece.size);
            continue;
        }
        const std::string_view bytes = groups[piece.group].of(path);
        if (bytes.empty()) continue;  // a group that took no part, or matched nothing, gives nothing
        std::size_t encoded = bytes.size();
        for (const char c : bytes) encoded += kQueryKeeps[static_cast<unsigned char>(c)] ? 0 : 2;
        if (!query_fits(out_path.size(), out_query.size(), encoded, limit)) return none_of_it(Outcome::too_long);
        if (encoded == bytes.size()) {
            out_query.append(bytes);
            continue;
        }
        for (const char c : bytes) {
            if (kQueryKeeps[static_cast<unsigned char>(c)]) out_query.push_back(c);
            else redirect::append_escaped(out_query, static_cast<unsigned char>(c));
        }
    }
    if (rule.keep_query && !query.empty()) {
        const std::size_t joint = out_query.empty() ? 0 : 1;  // an '&' only between two that are not empty
        if (!query_fits(out_path.size(), out_query.size(), query.size() + joint, limit)) return none_of_it(Outcome::too_long);
        if (joint != 0) out_query.push_back('&');
        out_query.append(query);
    }
    return {Outcome::rewritten, &rule};
}

// The patterns of one kind: the first that matches in the order written, and what its rule makes
// of the path. No rule in the answer when none matches. A function of its own, so that a kind
// without patterns never makes room for a match's groups.
Applied ask_patterns(const RuleSet& set, const Kind& kind, std::string_view path, std::string_view query, linre::Scratch& scratch, std::string& out_path,
                     std::string& out_query, std::size_t limit) {
    // The whole match, then a pattern's groups (linre allows 32). Every one a rule reads is written
    // by its match; one that took no part in it reads as empty.
    linre::Span groups[kMaxReferences + 1];
    std::uint32_t at = linre::Set::none;
    if (kind.every_pattern_places && path.size() <= kMaxGroupPath) {
        // Which pattern, and its groups in the same call: the set's table, then that pattern's walk.
        at = kind.patterns.match(path, std::span<linre::Span>(groups, std::size_t{kind.spans} + 1), scratch);
        if (at == linre::Set::none) return {};
        return write(set.rules[kind.pattern_rule[at]], groups, path, query, out_path, out_query, limit);
    }
    at = kind.patterns.first(path, scratch);  // at any length
    if (at == linre::Set::none) return {};
    const Rule& rule = set.rules[kind.pattern_rule[at]];
    if (rule.spans != 0) {
        // Decision 15: past the one-pass bound the groups would be the engine's slower matchers'.
        if (path.size() > kMaxGroupPath) return {Outcome::too_long, &rule};
        if (!kind.patterns[at].match(path, std::span<linre::Span>(groups, std::size_t{rule.spans} + 1), scratch)) return {};
    }
    return write(rule, groups, path, query, out_path, out_query, limit);
}

}  // namespace

const std::bitset<256>& path_bytes() noexcept {
    static const std::bitset<256> bytes = [] {
        std::bitset<256> b;
        for (std::size_t c = 0x20; c < 256; ++c)
            if (c != 0x7f) b.set(c);
        return b;
    }();
    return bytes;
}

std::string compile(const Spec& spec, Rule& rule, linre::Regex& pattern, Patterns* known) {
    rule = Rule{};
    pattern = linre::Regex{};
    rule.match = spec.match;
    rule.when = spec.when;
    rule.to = spec.to;
    if (spec.match == Match::regex) {
        if (std::string why = compile_path_pattern(spec.from, "from", pattern, known); !why.empty()) return why;
        rule.from = spec.from;
    } else {
        // The redirect table's matchers and its code. Asked first, what its messages would say
        // wrongly of a rewrite.
        if (spec.from.starts_with('^')) return "from starts with '^', as a pattern does: a pattern needs match = \"regex\" on its rule";
        if (spec.from.find('?') != std::string::npos)
            return "from names a query, and a rewrite rule is chosen by the path alone: an old address with a query is a [[site.redirect]] rule's "
                   "(match = \"exact\")";
        RedirectRule as_redirect;
        if (std::string why = redirect::compile_from(spec.from, spec.match == Match::exact, as_redirect); !why.empty()) return why;
        rule.from = std::move(as_redirect.from);
    }
    if (spec.remainder != Part::unset && spec.match != Match::prefix)
        return std::string("remainder is the rest of the path after a prefix rule's from, and this rule's match is \"") +
               (spec.match == Match::exact ? "exact" : "regex") + "\": only a prefix rule has one";
    return compile_to(spec, pattern, rule);
}

std::shared_ptr<const RuleSet> build(std::span<const Spec> specs, Problem& problem, Patterns* known) {
    problem = Problem{};
    const auto fail = [&](std::size_t rule, std::string message) -> std::shared_ptr<const RuleSet> {
        problem.rule = rule;
        problem.message = std::move(message);
        return nullptr;
    };
    auto set = std::make_shared<RuleSet>();
    set->rules.reserve(std::min(specs.size(), kMaxRules + kMaxPatterns));
    std::vector<linre::Regex> patterns[2];
    std::unordered_map<std::string, std::size_t> seen;  // match, when and from: the rule that has them
    std::size_t literal = 0, bytes = 0, passed_at = Problem::site;
    for (std::size_t i = 0; i < specs.size(); ++i) {
        Rule rule;
        linre::Regex pattern;
        if (std::string why = compile(specs[i], rule, pattern, known); !why.empty()) return fail(i, std::move(why));
        const auto k = static_cast<std::size_t>(rule.when);
        Kind& kind = set->kinds[k];
        if (rule.match == Match::regex) {
            if (patterns[0].size() + patterns[1].size() >= kMaxPatterns)
                return fail(i, "more than " + std::to_string(kMaxPatterns) + " pattern rules (match = \"regex\") on one site");
        } else if (++literal > kMaxRules) {
            return fail(i, "more than " + std::to_string(kMaxRules) + " exact and prefix rewrite rules on one site");
        }
        std::string key{static_cast<char>('0' + static_cast<int>(rule.match)), static_cast<char>('0' + static_cast<int>(rule.when))};
        key += rule.from;
        if (const auto [it, fresh] = seen.emplace(std::move(key), i); !fresh)
            return fail(i, "the same from, match and when as rule " + std::to_string(it->second + 1) + " of the site: this one could never be asked");
        rule.index = static_cast<std::uint16_t>(i);  // at most kMaxRules + kMaxPatterns rules get here
        switch (rule.match) {
        case Match::exact: kind.exact.emplace(rule.from, rule.index); break;
        case Match::prefix:
            kind.prefixes.push_back(rule.index);
            if (rule.from == "/") kind.root_prefix = true;
            else kind.first[static_cast<unsigned char>(rule.from[1]) >> 6] |= std::uint64_t{1} << (static_cast<unsigned char>(rule.from[1]) & 63);
            break;
        case Match::regex:
            rule.pattern = static_cast<std::uint16_t>(patterns[k].size());
            kind.pattern_rule.push_back(rule.index);
            kind.spans = std::max(kind.spans, rule.spans);
            bytes += pattern.memory();  // in full, shared or not
            if (passed_at == Problem::site && bytes > kMaxPatternBytes) passed_at = i;
            patterns[k].push_back(std::move(pattern));
            break;
        }
        set->rules.push_back(std::move(rule));
    }
    const auto too_much = [&](std::string_view where) {
        return fail(passed_at, "the site's patterns hold " + std::to_string((bytes + 1023) / 1024) + " KB once compiled, and a site may hold " +
                                   std::to_string(kMaxPatternBytes / 1024) + " KB: " + std::string(where));
    };
    if (passed_at != Problem::site) return too_much("this rule is where they pass it");  // before any joint table is built
    for (std::size_t k = 0; k < 2; ++k) {
        Kind& kind = set->kinds[k];
        if (!patterns[k].empty()) {
            kind.patterns = linre::Set::join(patterns[k]);
            bytes += kind.patterns.memory();
            kind.every_pattern_places =
                std::all_of(kind.pattern_rule.begin(), kind.pattern_rule.end(), [&](std::uint16_t r) { return set->rules[r].spans != 0; });
        }
        std::stable_sort(kind.prefixes.begin(), kind.prefixes.end(),
                         [&](std::uint16_t a, std::uint16_t b) { return set->rules[a].from.size() > set->rules[b].from.size(); });
    }
    if (bytes > kMaxPatternBytes) return too_much("their joint tables are what passes it; fewer pattern rules, or shorter ones");
    set->pattern_bytes = bytes;
    return set;
}

void prepare(const RuleSet& set, linre::Scratch& scratch) {
    for (const Kind& kind : set.kinds) kind.patterns.prepare(scratch);
}

Applied apply(const RuleSet& set, When when, std::string_view path, std::string_view query, linre::Scratch& scratch, std::string& out_path,
              std::string& out_query, std::size_t limit) {
    const Kind& kind = set.of(when);
    // 5.5: an exact rule for the path;
    if (!kind.exact.empty())
        if (const auto it = kind.exact.find(path); it != kind.exact.end()) return write(set.rules[it->second], nullptr, path, query, out_path, out_query, limit);
    // else the first pattern that matches, in the order written;
    if (!kind.pattern_rule.empty())
        if (const Applied by = ask_patterns(set, kind, path, query, scratch, out_path, out_query, limit); by.rule != nullptr) return by;
    // else the longest prefix.
    if (!kind.prefixes.empty()) {
        bool candidate = kind.root_prefix;
        if (!candidate && path.size() >= 2) {
            const auto b = static_cast<unsigned char>(path[1]);
            candidate = (kind.first[b >> 6] & (std::uint64_t{1} << (b & 63))) != 0;
        }
        if (candidate)
            for (const std::uint16_t i : kind.prefixes)
                if (covers(set.rules[i].from, path)) return write(set.rules[i], nullptr, path, query, out_path, out_query, limit);
    }
    return {};
}

}  // namespace agensio::rewrite
