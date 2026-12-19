// One input, every matcher: what tests/fuzz_linre.cpp gives libFuzzer and what tests/unit.cpp
// replays from tests/corpus/. The input is a byte of options, the pattern up to the first line
// feed, and the text after it. A pattern is compiled under the options' limits; when it compiles,
// the table, the backtracker, the Pike machine and the automatic choice must agree on whether the
// text matches, the three that record groups on every group, and what the pattern says of itself
// (its shortest match, where its matches begin and end, which bytes a matching text may begin
// with, whether some or every text that begins with some bytes matches, what every match begins
// with) must hold of the match found. Any disagreement aborts.
//
// An input whose first byte has its top bit set is a list of patterns instead: a line each, an
// empty line, then the text. Those that compile are joined into a Set, whose answer must be the
// first of them that matches when asked one by one, with that pattern's own groups.
#pragma once

#include <bitset>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <vector>

#include "linre.hpp"

namespace linre_check {

[[noreturn]] inline void fail(const char* what, std::string_view pattern, std::string_view text) {
    std::fprintf(stderr, "linre check failed: %s\n  pattern (%zu bytes): %.*s\n  text (%zu bytes): %.*s\n", what, pattern.size(),
                 static_cast<int>(pattern.size()), pattern.data(), text.size(), static_cast<int>(text.size()), text.data());
    std::abort();
}

inline void one(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return;
    const unsigned flags = data[0];
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);  // bytes as a text
    const std::size_t nl = rest.find('\n');
    const std::string_view pattern = rest.substr(0, nl);
    const std::string_view text = nl == std::string_view::npos ? std::string_view() : rest.substr(nl + 1);

    linre::Options options;
    options.case_insensitive = (flags & 1) != 0;
    options.dot_newline = (flags & 2) != 0;
    options.limits.program = 1024;
    if ((flags & 4) != 0) options.limits.table_cells = 0;
    if ((flags & 8) != 0) options.limits.table_cells = 256;
    if ((flags & 16) != 0) {
        options.limits.program = 64;
        options.limits.nesting = 4;
        options.limits.groups = 4;
        options.limits.repeat = 8;
        options.limits.pattern_bytes = 48;
    }
    linre::Regex re;
    linre::Error err;
    if (!linre::Regex::compile(pattern, options, re, err)) {
        if (err.message.empty()) fail("a refusal without a message", pattern, text);
        if (err.offset > pattern.size() && err.offset > options.limits.pattern_bytes) fail("a refusal's offset is outside the pattern", pattern, text);
        if (re.valid()) fail("a refused pattern left a compiled one", pattern, text);
        return;
    }
    if (re.program_size() > options.limits.program) fail("the program is over its limit", pattern, text);
    if (re.group_count() > options.limits.groups) fail("more groups than the limit", pattern, text);

    linre::Scratch scratch;
    if ((flags & 32) != 0) re.prepare(scratch);
    const std::size_t count = re.group_count() + 1;
    std::vector<linre::Span> pike(count), back(count), chosen(count), walked(count);
    const int by_pike = re.probe(linre::Engine::pike, text, pike, scratch);
    const int by_table = re.probe(linre::Engine::table, text, {}, scratch);
    const int by_back = re.probe(linre::Engine::backtrack, text, back, scratch);
    const int by_choice = re.probe(linre::Engine::automatic, text, chosen, scratch);
    const int by_walk = re.probe(linre::Engine::walk, text, walked, scratch);
    if ((by_walk >= 0) != (re.walks() && text.size() <= 16384)) fail("the walk answered where it does not apply, or not where it does", pattern, text);
    if (re.walks() && (re.table_states() == 0 || re.repeats_empty())) fail("a walk without its table, or over an empty repeat", pattern, text);
    if (by_walk >= 0 && by_walk != by_pike) fail("the walk and the Pike machine disagree", pattern, text);
    if (by_pike != 0 && by_pike != 1) fail("the Pike machine did not answer", pattern, text);
    if (by_table >= 0 && by_table != by_pike) fail("the table and the Pike machine disagree", pattern, text);
    if (by_back >= 0 && by_back != by_pike) fail("the backtracker and the Pike machine disagree", pattern, text);
    if (by_choice != by_pike) fail("the automatic choice and the Pike machine disagree", pattern, text);
    if (re.test(text, scratch) != (by_pike == 1)) fail("test() and the Pike machine disagree", pattern, text);
    if (re.match(text, {}, scratch) != (by_pike == 1)) fail("match() without groups and the Pike machine disagree", pattern, text);

    // What the pattern says of every text must hold of this one. Once no text that begins with
    // these bytes matches, none that begins with more of them does, and this text does not.
    bool may = true;
    for (std::size_t k = 0; k <= text.size(); k = k < 96 || k == text.size() ? k + 1 : text.size()) {
        const bool now = re.may_begin_with(text.substr(0, k));
        if (now && !may) fail("a text may match again after bytes that no matching text begins with", pattern, text);
        may = now;
    }
    if (by_pike == 1 && !may) fail("a text matches that no matching text may begin with", pattern, text);
    // And once every text that begins with these bytes matches, this one does, and so does every
    // text that begins with more of them.
    {
        std::bitset<256> any;
        any.set();
        bool all = false;
        for (std::size_t k = 0; k <= text.size(); k = k < 16 || k == text.size() ? k + 1 : text.size()) {
            const bool now = re.takes_all(text.substr(0, k), any);
            if (all && !now) fail("not every text matches any more after bytes that only matching texts begin with", pattern, text);
            all = now;
            if (now && by_pike != 1) fail("a text does not match though every text that begins as it does matches", pattern, text);
            if (now && re.table_states() == 0) fail("a pattern without its table says what it cannot know", pattern, text);
            // Some text that begins with these bytes and goes on with any bytes matches exactly when
            // one may: the walk and the row bits kept at compile answer the same question.
            if (re.takes_some(text.substr(0, k), any) != re.may_begin_with(text.substr(0, k)))
                fail("takes_some and may_begin_with disagree where any byte may follow", pattern, text);
        }
        // What every matching text begins with: this one, when it matches, begins with those bytes
        // and is them alone where one may be, or goes on with a byte a longer one may; a pattern
        // that matches no text answers the empty bytes, no and none.
        const linre::Regex::Lead lead = re.lead({}, any);
        if (by_pike == 1) {
            if (!text.starts_with(lead.bytes)) fail("a text matches that does not begin with what every match begins with", pattern, text);
            const bool goes_on = text.size() == lead.bytes.size() ? lead.ends : lead.next.test(static_cast<unsigned char>(text[lead.bytes.size()]));
            if (!goes_on) fail("a text matches that goes on from what every match begins with as no match may", pattern, text);
        }
        if (!re.takes_some({}, any) && (!lead.bytes.empty() || lead.ends || lead.next.any()))
            fail("a pattern that matches no text says what its matches begin with", pattern, text);
    }
    if (re.table_states() == 0 && !may) fail("a pattern without its table says what it cannot know", pattern, text);
    if (by_pike != 1) return;
    if (re.anchored_start() && pike[0].begin != 0) fail("a match begins after the start, of a pattern tied to it", pattern, text);
    if (re.anchored_end() && pike[0].end != text.size()) fail("a match ends before the end, of a pattern tied to it", pattern, text);

    if (text.size() < re.min_length()) fail("a match shorter than the pattern's shortest", pattern, text);
    for (std::size_t k = 0; k < count; ++k) {
        if (by_back == 1 && (back[k].begin != pike[k].begin || back[k].end != pike[k].end)) fail("the backtracker's groups differ from the Pike machine's", pattern, text);
        if (chosen[k].begin != pike[k].begin || chosen[k].end != pike[k].end) fail("the automatic choice's groups differ from the Pike machine's", pattern, text);
        if (by_walk == 1 && (walked[k].begin != pike[k].begin || walked[k].end != pike[k].end)) fail("the walk's groups differ from the Pike machine's", pattern, text);
        const linre::Span& g = pike[k];
        if (k == 0 && !g.matched()) fail("a match without its span", pattern, text);
        if (!g.matched()) {
            if (g.end != linre::Span::npos) fail("a group half recorded", pattern, text);
            continue;
        }
        if (g.begin > g.end || g.end > text.size()) fail("a group outside the text", pattern, text);
        if (g.begin < pike[0].begin || g.end > pike[0].end) fail("a group outside the match", pattern, text);
    }
    linre::Span whole[1];
    if (!re.match(text, whole, scratch) || whole[0].begin != pike[0].begin || whole[0].end != pike[0].end)
        fail("the match alone differs from the match with its groups", pattern, text);
}

inline void set(const std::uint8_t* data, std::size_t size) {
    const unsigned flags = data[0];
    std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    linre::Options options;
    options.case_insensitive = (flags & 1) != 0;
    options.dot_newline = (flags & 2) != 0;
    options.limits.program = (flags & 16) != 0 ? 64 : 512;
    linre::Limits joint;
    if ((flags & 4) != 0) joint.table_cells = 0;
    if ((flags & 8) != 0) joint.table_cells = 512;

    std::vector<linre::Regex> rules;
    std::string_view all = rest;
    while (rules.size() < 12) {
        const std::size_t nl = rest.find('\n');
        if (nl == std::string_view::npos) {
            rest = {};
            break;
        }
        const std::string_view pattern = rest.substr(0, nl);
        rest.remove_prefix(nl + 1);
        if (pattern.empty()) break;
        linre::Regex re;
        linre::Error err;
        linre::Regex::compile(pattern, options, re, err);
        if ((flags & 64) != 0 || re.valid()) rules.push_back(re);  // with the flag, a refused one keeps its place and matches nothing
    }
    const std::string_view text = rest;
    const linre::Set joined = linre::Set::join(rules, joint);
    if (joined.size() != rules.size()) fail("a set of another size than its patterns", all, text);
    if (joined.joined() && (joined.table_states() == 0 || joined.passes() != 1)) fail("one table for the list, without rows or in several parts", all, text);
    if (joined.passes() > rules.size() || (joined.passes() == 0) != rules.empty()) fail("a list cut into more parts than its patterns, or into none", all, text);

    linre::Scratch scratch;
    if ((flags & 32) != 0) joined.prepare(scratch);
    std::uint32_t want = linre::Set::none;
    for (std::size_t k = 0; k < rules.size() && want == linre::Set::none; ++k)
        if (rules[k].test(text, scratch)) want = static_cast<std::uint32_t>(k);
    if (joined.first(text, scratch) != want) fail("the set's first pattern is not the first that matches", all, text);
    if (joined.match(text, {}, scratch) != want) fail("the set's match without groups is another pattern", all, text);
    std::vector<linre::Span> theirs(66), own(66);
    if (joined.match(text, theirs, scratch) != want) fail("the set's match is another pattern", all, text);
    if (want == linre::Set::none) {
        if (theirs[0].matched()) fail("the set filled groups without a match", all, text);
        return;
    }
    if (!rules[want].match(text, own, scratch)) fail("a pattern that tests true does not match", all, text);
    for (std::size_t k = 0; k < own.size(); ++k)
        if (theirs[k].begin != own[k].begin || theirs[k].end != own[k].end) fail("the set's groups differ from its pattern's own", all, text);
}

inline void any(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return;
    if ((data[0] & 128) != 0) set(data, size);
    else one(data, size);
}

}  // namespace linre_check
