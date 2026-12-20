// [[site.response_headers]] (docs/headers.md 2, alpha.89): the fields a site sets, defaults or
// removes by path, resolved per field when the configuration loads. For each field the most
// specific rule naming it decides (an exact rule, else the first pattern written that takes the
// path, else the longest prefix); rules naming different fields all apply, and only among patterns
// does the order they are written in matter. The result is one node per rule path, each with what a
// successful answer (2xx, 304) and any other answer get, and for each set of patterns that can
// decide something there a variant of it; so a request finds its node once, when its site is known,
// and the writers and the upstream loop apply it (core/response_fields.hpp). A site with `app` also has the security
// baseline's rules (docs/headers.md 4); a site with neither has no nodes and pays one test of an
// empty vector.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "linre.hpp"

namespace agensio {

// One rule as written, kept for -t --explain and the control plane.
struct HeaderRule {
    std::string path;  // normalised; a prefix without its trailing '/' ("/" stays); a regex rule's pattern as written
    bool exact = false;
    bool regex = false;     // match = "regex": `path` is a pattern of the whole path (never with endings)
    linre::Regex pattern;   // compiled, for a regex rule
    bool success_only = false;  // when = "success"
    std::vector<std::pair<std::string, std::string>> set, fallback;  // fallback: the `default` table
    std::vector<std::string> remove;
    // endings (2.1): only the files agensio serves from disk whose name ends so ("svg", "tar.gz"; lower
    // case, no leading dot), never an application's answer; empty: every answer of the path.
    std::vector<std::string> endings;
    // The security baseline (docs/headers.md 4), added by the loader after the written rules: it
    // decides below every rule written at its path; `own_only` for a field agensio adds to its own
    // answers alone (nosniff on the files and error pages it serves, never an application's answer).
    bool baseline = false;
    bool own_only = false;
    // A preset's own (apply_preset, docs/headers.md 4.3): the lifetimes and fields of the directories it
    // serves from disk, ranked as a written rule; a field the site writes at the same path leaves it out.
    bool preset = false;
};

// One field's decision for the answers of a node.
struct FieldDecision {
    enum class Verb : std::uint8_t { set, fallback, remove };
    std::string name;   // as written (HTTP/2 and HTTP/3 send it in lower case)
    std::string value;  // set and default; empty for remove
    Verb verb = Verb::set;
    bool cache_field = false;  // Cache-Control or a field only shared caches read: the password guard decides those
    bool own_only = false;     // agensio's own answers only: an application's answer neither loses nor gains the field
    // What the value says to caches (core/private_cache.hpp, docs/headers.md 2.4): its restrictions,
    // which must hold the application's for a set or remove of a cache field to replace its copy;
    // whether it lets a shared cache keep the answer (Cache-Control with a shared lifetime, a
    // field only shared caches read without a restriction, Expires), never on an answer that is one
    // user's; and for Cache-Control the private value such an answer gets in its place.
    bool cache_control = false;
    bool expires = false;
    std::uint8_t restricts = 0;
    bool lifetime = false;
    std::string private_value;
    std::uint16_t rule = 0;    // the deciding rule, an index into ResponseRules::rules (a copy of the site keeps it)
};

// What one kind of answer gets at a node: one decision per field name (at most 64), and the set
// and default lines as HTTP/1 text, sent as they are when the answer has nothing for the rules to
// look at (a cached file: HTTP/1's borrowed block stays borrowed).
struct HeaderSet {
    std::vector<FieldDecision> fields;
    std::string h1;
    bool cache_watch = false;  // a decision on a cache field, Expires or with a lifetime: the upstream loop reads the answer's first
    bool empty() const noexcept { return fields.empty(); }
};

// What a file with one ending gets at a node: the rules without endings, then at each path the ones
// naming this ending, which decide before those without (2.2).
struct EndingSets {
    std::string ending;  // lower case, no dot: the longest ending a rule names that the file has
    HeaderSet success, other;
};

// A pattern that can still decide a field at a node, and the node to take once it matched.
struct PatternStep {
    linre::Regex pattern;
    std::uint32_t variant = 0;  // an index into ResponseRules::variants (a copy of the site keeps it)
};

struct HeaderNode {
    std::string path;  // as HeaderRule::path
    bool exact = false;
    HeaderSet success, other;  // 2xx and 304; every other answer (when = "always" rules only)
    std::vector<EndingSets> by_ending;  // one per ending a rule of the node names, the longest first
    std::vector<PatternStep> patterns;  // in the order written; none where no pattern can decide anything
};

namespace response_rules {

inline bool iequal_prefix(std::string_view path, std::string_view prefix) noexcept {
    if (path.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        unsigned char a = static_cast<unsigned char>(path[i]), b = static_cast<unsigned char>(prefix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
        if (a != b) return false;
    }
    return true;
}

// One rule path: the same letters in any case.
inline bool same_path(std::string_view a, std::string_view b) noexcept { return a.size() == b.size() && iequal_prefix(a, b); }

// As the access rules: a prefix covers its path and everything below it on a segment boundary, in
// any capitalisation ("/admin": /admin, /Admin/ and /admin/x, never /administrator); "/" covers the
// whole site; an exact rule its path alone.
inline bool covers(std::string_view rule_path, bool exact, std::string_view path) noexcept {
    if (exact) return path.size() == rule_path.size() && iequal_prefix(path, rule_path);
    if (rule_path.size() == 1) return true;
    return iequal_prefix(path, rule_path) && (path.size() == rule_path.size() || path[rule_path.size()] == '/');
}

inline unsigned char first_byte(std::string_view path) noexcept {
    if (path.size() < 2) return 0;
    unsigned char c = static_cast<unsigned char>(path[1]);
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + 32);
    return c;
}

// An ending every file with `longer` has too: the same, or a dot-suffix of it ("gz" in "tar.gz").
// Both lower case.
inline bool ending_within(std::string_view e, std::string_view longer) noexcept {
    return e == longer || (longer.size() > e.size() + 1 && longer[longer.size() - e.size() - 1] == '.' && longer.substr(longer.size() - e.size()) == e);
}

// The sets for a file agensio serves (its path on disk or in the cache), or null when no rule of
// the node names its ending: the name's last segment ends with "." and the ending, in any case.
inline const EndingSets* ending_sets(const HeaderNode& node, std::string_view file) noexcept {
    const std::size_t slash = file.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? file : file.substr(slash + 1);
    for (const EndingSets& e : node.by_ending) {
        const std::size_t n = e.ending.size();
        if (name.size() > n + 1 && name[name.size() - n - 1] == '.' && iequal_prefix(name.substr(name.size() - n), e.ending)) return &e;
    }
    return nullptr;
}

}  // namespace response_rules

struct ResponseRules {
    std::vector<HeaderRule> rules;  // as written
    std::vector<HeaderNode> nodes;  // longest path first, an exact node before the prefix one of its path; "/" last
    std::vector<HeaderNode> variants;  // a node once some of its patterns matched, found through PatternStep::variant
    std::array<std::uint64_t, 4> first{};  // the first byte after '/' of every node path but "/"
    bool endings = false;                  // some rule names endings: a served file's name is looked up
    bool empty() const noexcept { return nodes.empty(); }

    // The node whose decisions the answers of `path` (normalised) get, or null when no rule covers it:
    // the rule path's, then the variant of it the patterns lead to. A node without patterns, every one
    // of a site without a regex rule, costs one test more.
    const HeaderNode* node_for(std::string_view path, linre::Scratch& scratch) const noexcept {
        const HeaderNode* n = lookup(path);
        return n && !n->patterns.empty() ? refine(n, path, scratch) : n;
    }
    // The node `n` leads to for `path`: its patterns asked in the order written, the first that
    // matches taking its variant, whose own patterns are those written after it. In response_rules.cpp,
    // out of the routing code's file.
    const HeaderNode* refine(const HeaderNode* n, std::string_view path, linre::Scratch& scratch) const noexcept;

    // The node of the rule path deciding `path`, its patterns not asked; null when no rule covers it.
    const HeaderNode* lookup(std::string_view path) const noexcept {
        if (nodes.empty()) return nullptr;
        const unsigned char c = response_rules::first_byte(path);
        if (((first[c >> 6] >> (c & 63)) & 1u) != 0)
            for (const HeaderNode& n : nodes)
                if (response_rules::covers(n.path, n.exact, path)) return &n;
        const HeaderNode& last = nodes.back();  // only "/" can cover a path no deeper node's first byte names
        return last.path.size() == 1 && !last.exact ? &last : nullptr;
    }
};

}  // namespace agensio
