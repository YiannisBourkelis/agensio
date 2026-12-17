// libFuzzer target for the rewrite rules ([[site.rewrite]], core/rewrite.hpp, docs/design-rewrite.md
// section 12): the input is rules, three lines each (from, to, flags: 'r' a pattern, 'e' exact, 'n'
// when = "no_file", 'q' / 'Q' query drop / keep, 'd' / 'D' remainder drop / keep), up to an empty
// line, then request targets, one a line; a target that begins with '+' is made longer than the
// engine's one-pass bound before it is asked. Each rule is compiled as a site file's would be and
// the list built as a site's is; each target is normalised as a request is and asked of both kinds,
// the second kind also with what the first made of it (6.1). Held:
//   - the rule that takes a path is the one a scan in 5.5's order finds: an exact rule, else the
//     first pattern in the order written (each asked by itself), else the longest prefix;
//   - a result is a path under '/': one '/' first, no "//", no '.' or '..' segment, no control
//     character. It is, byte for byte, what a plain builder makes of the rule's pieces and of the
//     match's groups as the engine's reference matcher finds them (the one-pass matcher the server
//     uses is not asked);
//   - what a group adds to a query holds only unreserved characters, '/' and whole escapes, and
//     decodes once to the group's bytes;
//   - a result is whole or it is 414: used at a bound of exactly its length, refused one byte under
//     it with nothing left in the caller's strings; a path past the one-pass bound is 414 under a
//     rule that places a group and under no other;
//   - a compiled rule lies within its own texts, places only groups its pattern has, and a pattern
//     that loaded describes the whole path, has its table and can match a text that begins with '/'.
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/redirect.hpp"
#include "core/rewrite.hpp"
#include "path.hpp"

namespace {

using namespace agensio::rewrite;
constexpr std::size_t npos = std::string_view::npos;

std::string_view next_line(std::string_view in, std::size_t& pos) {
    const std::size_t nl = in.find('\n', pos);
    const std::string_view line = in.substr(pos, nl == npos ? npos : nl - pos);
    pos = nl == npos ? in.size() + 1 : nl + 1;
    return line;
}

bool has(std::string_view flags, char c) { return flags.find(c) != npos; }

bool unreserved_or_slash(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' || c == '/';
}

// A group's bytes as 6.3 puts them into a query, written the plain way and held to what the
// design promises of them.
std::string encoded(std::string_view group) {
    std::string out;
    for (const char ch : group) {
        const auto c = static_cast<unsigned char>(ch);
        if (unreserved_or_slash(c)) {
            out.push_back(ch);
        } else {
            char escape[4];
            std::snprintf(escape, sizeof escape, "%%%02X", static_cast<unsigned>(c));
            out.append(escape, 3);
        }
    }
    for (std::size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '%') {
            assert(i + 2 < out.size() && agensio::redirect::hex(out[i + 1]) >= 0 && agensio::redirect::hex(out[i + 2]) >= 0);
            i += 2;
        } else {
            assert(unreserved_or_slash(static_cast<unsigned char>(out[i])));
        }
    }
    std::string back;
    assert(agensio::redirect::decode(out, back) && back == group);
    return out;
}

bool dot_segment(std::string_view path) {
    std::string_view rest = path;
    while (!rest.empty()) {
        const std::size_t slash = rest.find('/');
        const std::string_view segment = rest.substr(0, slash);
        if (segment == "." || segment == "..") return true;
        rest = slash == npos ? std::string_view() : rest.substr(slash + 1);
    }
    return false;
}

void check_path(std::string_view path) {
    assert(!path.empty() && path.front() == '/');
    assert(path.find("//") == npos);
    assert(!dot_segment(path));
    for (const char ch : path) {
        const auto c = static_cast<unsigned char>(ch);
        assert(c >= 0x20 && c != 0x7f);
    }
}

// What compile() left in a rule it accepted.
void check_rule(const Spec& spec, const Rule& rule, const linre::Regex& pattern) {
    assert(rule.match == spec.match && rule.when == spec.when && rule.to == spec.to);
    if (rule.match == Match::regex) {
        assert(pattern.valid() && pattern.anchored_start() && pattern.anchored_end() && pattern.table_states() != 0 && pattern.may_begin_with("/"));
        assert(rule.spans <= pattern.group_count() && (rule.spans == 0 || pattern.walks()));
    } else {
        assert(rule.spans == 0 && !rule.from.empty() && rule.from.front() == '/');
    }
    if (rule.unchanged) {
        assert(rule.path.empty() && rule.query.empty());
        return;
    }
    assert(!rule.path.empty() && rule.path.front().group == 0 && rule.path_text[rule.path.front().begin] == '/');
    std::size_t references = 0;
    std::size_t in_path = 0;
    for (const bool query : {false, true}) {
        const std::string& text = query ? rule.query_text : rule.path_text;
        for (const Piece& piece : query ? rule.query : rule.path) {
            if (piece.group == 0) {
                assert(piece.size != 0 && piece.begin <= text.size() && piece.size <= text.size() - piece.begin);
            } else {
                assert(piece.group <= rule.spans);
                ++references;
                in_path += query ? 0 : 1;
            }
        }
    }
    assert(references <= kMaxReferences && in_path == rule.groups_in_path && (references != 0) == (rule.spans != 0));
    for (const char ch : rule.path_text) {
        const auto c = static_cast<unsigned char>(ch);
        assert(c >= 0x20 && c != 0x7f && c != '\\');
    }
    assert(agensio::redirect::valid_part(rule.query_text, true));
}

bool covers(std::string_view from, std::string_view path) {
    if (!path.starts_with(from)) return false;
    return from.back() == '/' || path.size() == from.size() || path[from.size()] == '/';
}

// 5.5, read off the rules as written: nothing of the set's index or of its joint table is asked.
const Rule* scan(const RuleSet& set, When when, std::string_view path, linre::Scratch& scratch) {
    for (const Rule& r : set.rules)
        if (r.when == when && r.match == Match::exact && r.from == path) return &r;
    for (const Rule& r : set.rules)
        if (r.when == when && r.match == Match::regex && set.of(when).patterns[r.pattern].test(path, scratch)) return &r;
    const Rule* longest = nullptr;
    for (const Rule& r : set.rules)
        if (r.when == when && r.match == Match::prefix && covers(r.from, path) && (longest == nullptr || r.from.size() > longest->from.size())) longest = &r;
    return longest;
}

struct Expected {
    Outcome outcome = Outcome::none;
    std::string path, query;
};

// 6.3, the plain way: every piece after the other, then the slashes merged.
Expected expected(const RuleSet& set, const Rule* rule, std::string_view path, std::string_view query, linre::Scratch& scratch) {
    if (rule == nullptr) return {};
    if (rule->unchanged) return {Outcome::unchanged, {}, {}};
    linre::Span groups[kMaxReferences + 1];
    if (rule->spans != 0) {
        if (path.size() > kMaxGroupPath) return {Outcome::too_long, {}, {}};
        const int found = set.of(rule->when).patterns[rule->pattern].probe(linre::Engine::pike, path, std::span<linre::Span>(groups, rule->spans + 1u), scratch);
        assert(found == 1);
    }
    std::string joined;
    for (const Piece& piece : rule->path) {
        if (piece.group == 0) joined.append(rule->path_text, piece.begin, piece.size);
        else joined.append(groups[piece.group].of(path));
    }
    if (rule->match == Match::prefix && rule->keep_remainder && path.size() > rule->from.size()) {
        const std::string_view rest = path.substr(rule->from.size());
        if (joined.back() != '/' && rest.front() != '/') joined.push_back('/');
        joined.append(rest);
    }
    Expected want;
    for (const char c : joined)
        if (c != '/' || want.path.empty() || want.path.back() != '/') want.path.push_back(c);
    if (dot_segment(want.path)) return {Outcome::not_a_path, {}, {}};
    for (const Piece& piece : rule->query) {
        if (piece.group == 0) want.query.append(rule->query_text, piece.begin, piece.size);
        else want.query.append(encoded(groups[piece.group].of(path)));
    }
    if (rule->keep_query && !query.empty()) {
        if (!want.query.empty()) want.query.push_back('&');
        want.query.append(query);
    }
    want.outcome = Outcome::rewritten;
    return want;
}

// One kind asked for one path. True, with the result in `out_path` and `out_query`, when a rule
// rewrote it.
bool ask(const RuleSet& set, When when, std::string_view path, std::string_view query, linre::Scratch& scratch, std::string& out_path,
         std::string& out_query) {
    const Rule* rule = scan(set, when, path, scratch);
    const Expected want = expected(set, rule, path, query, scratch);
    const std::size_t unbounded = std::size_t{1} << 30;
    Applied got = apply(set, when, path, query, scratch, out_path, out_query, unbounded);
    assert(got.rule == rule && got.outcome == want.outcome);
    if (got.outcome != Outcome::rewritten) return false;
    assert(out_path == want.path && out_query == want.query);
    check_path(out_path);
    // The bound: the result's own length holds it, one byte less refuses it whole.
    const std::size_t whole = out_path.size() + (out_query.empty() ? 0 : 1 + out_query.size());
    std::string path2 = "left over", query2 = "left over";
    got = apply(set, when, path, query, scratch, path2, query2, whole);
    assert(got.rule == rule && got.outcome == Outcome::rewritten && path2 == want.path && query2 == want.query);
    for (const std::size_t limit : {whole - 1, whole / 2, std::size_t{0}}) {
        got = apply(set, when, path, query, scratch, path2, query2, limit);
        assert(got.rule == rule && got.outcome == Outcome::too_long && path2.empty() && query2.empty());
    }
    return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    std::vector<Spec> specs;
    std::shared_ptr<const RuleSet> set;
    Problem problem;
    std::size_t pos = 0;
    while (pos <= in.size() && specs.size() < 12) {
        const std::string_view from = next_line(in, pos);
        if (from.empty() || pos > in.size()) break;
        const std::string_view to = next_line(in, pos);
        const std::string_view flags = pos <= in.size() ? next_line(in, pos) : std::string_view();
        Spec spec;
        spec.from = std::string(from);
        spec.to = std::string(to);
        spec.match = has(flags, 'r') ? Match::regex : has(flags, 'e') ? Match::exact : Match::prefix;
        spec.when = has(flags, 'n') ? When::no_file : When::always;
        spec.query = has(flags, 'q') ? Part::drop : has(flags, 'Q') ? Part::keep : Part::unset;
        spec.remainder = has(flags, 'd') ? Part::drop : has(flags, 'D') ? Part::keep : Part::unset;
        Rule rule;
        linre::Regex pattern;
        if (!compile(spec, rule, pattern).empty()) continue;
        check_rule(spec, rule, pattern);
        specs.push_back(std::move(spec));
    }
    // The list as a site's. What the list refuses of rules that each load (the same rule twice, the
    // bound on what a site's patterns hold) names its rule, which is left out, until the rest loads.
    for (;;) {
        set = build(specs, problem);
        if (set) break;
        assert(!problem.message.empty());
        const std::size_t out = problem.rule == Problem::site ? specs.size() - 1 : problem.rule;
        assert(out < specs.size());
        specs.erase(specs.begin() + static_cast<std::ptrdiff_t>(out));
    }
    assert(problem.message.empty() && problem.rule == Problem::site);  // a list that loads leaves no problem
    assert(set->rules.size() == specs.size() && set->pattern_bytes <= kMaxPatternBytes);
    for (std::size_t i = 0; i < set->rules.size(); ++i) assert(set->rules[i].index == i);
    static linre::Scratch scratch;  // a worker's: sized for the set it serves, kept between requests
    prepare(*set, scratch);
    std::string path, first_path, first_query, second_path, second_query;
    while (pos <= in.size()) {
        std::string_view target = next_line(in, pos);
        const bool stretch = target.starts_with('+');
        if (stretch) target.remove_prefix(1);
        bool encoded_separator = false;
        // A path that spelled a separator as an escape is never rewritten: the caller's rule.
        if (!agensio::normalize_target(target, path, &encoded_separator) || encoded_separator) continue;
        if (stretch) path.insert(path.rfind('/') + 1, kMaxGroupPath + 600, 'a');
        const std::string_view query = agensio::redirect::query_of(target);
        // 6.1: the rules of the first kind, then, where the lookup finds no file, those of the
        // second, asked with what the first made of the request; and the second kind by itself.
        if (ask(*set, When::always, path, query, scratch, first_path, first_query))
            ask(*set, When::no_file, first_path, first_query, scratch, second_path, second_query);
        ask(*set, When::no_file, path, query, scratch, second_path, second_query);
    }
    return 0;
}
