// linre held to RE2: the same pattern and text given to both, and every answer compared: whether
// there is a match, where it is, and what every group recorded; and linre's three matchers each
// compared too, so a difference names the one that is wrong. What a pattern says of every text
// (where its matches begin and end, which bytes a matching text may begin with) is held to RE2's
// match of each text. RE2 runs in its Latin-1 mode, which is linre's reading of a text: bytes.
//
//   linre_diff_re2 random  SEED COUNT   COUNT random patterns, each against random texts
//   linre_diff_re2 exhaust TOKENS LEN   every pattern of up to TOKENS pieces against every text of
//                                       up to LEN bytes over a small alphabet
//
// A pattern RE2 takes and linre refuses is counted, not an error: linre's syntax is the smaller. A
// pattern linre takes and RE2 refuses is an error, and so is any answer that differs. Exit 1 on one.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include <re2/re2.h>

#include "linre.hpp"

namespace {

struct Totals {
    unsigned long patterns = 0, both = 0, only_re2 = 0, only_linre = 0, texts = 0, matches = 0, differences = 0;
    unsigned long empty_repeats = 0, empty_repeat_differences = 0;  // the class where the engines are known to differ
    unsigned long walks = 0;                                        // patterns whose groups the walk finds
    unsigned long sets = 0, sets_joined = 0, set_texts = 0;         // lists of four patterns asked as one
    std::vector<std::string> list;                                  // the patterns of the list being gathered
};

std::string show(std::string_view s) {
    std::string out;
    for (const char c : s) {
        if (c == '\n') out += "\\n";
        else if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7f) {
            char b[8];
            std::snprintf(b, sizeof b, "\\x%02X", static_cast<unsigned char>(c));
            out += b;
        } else out += c;
    }
    return out;
}

std::string spans(const std::vector<linre::Span>& g) {
    std::string out;
    for (const linre::Span& s : g) out += s.matched() ? " " + std::to_string(s.begin) + "-" + std::to_string(s.end) : " ?";
    return out;
}

// One pattern against the texts: every answer of linre's against RE2's.
void compare(const std::string& pattern, const std::vector<std::string>& texts, Totals& t) {
    ++t.patterns;
    RE2::Options opt;
    opt.set_encoding(RE2::Options::EncodingLatin1);
    opt.set_log_errors(false);
    const RE2 theirs(pattern, opt);
    linre::Regex ours;
    linre::Error err;
    const bool ok = linre::Regex::compile(pattern, {}, ours, err);
    if (!ok) {
        if (theirs.ok()) ++t.only_re2;
        return;
    }
    if (!theirs.ok()) {
        ++t.only_linre;
        ++t.differences;
        std::printf("ONLY LINRE COMPILES /%s/: RE2 says %s\n", show(pattern).c_str(), theirs.error().c_str());
        return;
    }
    ++t.both;
    // A repeat of something that can match nothing: every engine matches the same texts from the
    // same place, and they are known to differ in the rest (README.md, "Empty repeats").
    const bool loose = ours.repeats_empty();
    t.empty_repeats += loose ? 1 : 0;
    t.walks += ours.walks() ? 1 : 0;
    bool counted = false;
    const int groups = theirs.NumberOfCapturingGroups();
    if (groups != static_cast<int>(ours.group_count())) {
        ++t.differences;
        std::printf("GROUPS /%s/: linre %u, RE2 %d\n", show(pattern).c_str(), ours.group_count(), groups);
        return;
    }
    linre::Scratch scratch;
    std::vector<re2::StringPiece> g2(static_cast<std::size_t>(groups) + 1);
    std::vector<linre::Span> want(g2.size()), got(g2.size());
    for (const std::string& text : texts) {
        ++t.texts;
        const bool m2 = theirs.Match(text, 0, text.size(), RE2::UNANCHORED, g2.data(), groups + 1);
        for (std::size_t k = 0; k < g2.size(); ++k) {
            want[k] = linre::Span{};
            if (m2 && g2[k].data() != nullptr) {
                want[k].begin = static_cast<std::uint32_t>(g2[k].data() - text.data());
                want[k].end = want[k].begin + static_cast<std::uint32_t>(g2[k].size());
            }
        }
        t.matches += m2 ? 1 : 0;
        static const char* const names[] = {"automatic", "table", "backtrack", "pike", "walk"};
        for (const linre::Engine e : {linre::Engine::automatic, linre::Engine::table, linre::Engine::backtrack, linre::Engine::pike,
                                      linre::Engine::walk}) {
            const int found = ours.probe(e, text, got, scratch);
            if (found < 0) continue;  // that matcher does not apply here
            bool same = (found == 1) == m2;
            if (same && m2 && e != linre::Engine::table) {
                for (std::size_t k = 0; k < got.size(); ++k) same = same && got[k].begin == want[k].begin && got[k].end == want[k].end;
            }
            if (same) continue;
            if (loose && (found == 1) == m2 && got[0].begin == want[0].begin) {
                if (!counted) ++t.empty_repeat_differences;
                counted = true;
                continue;
            }
            ++t.differences;
            std::printf("DIFFERENT /%s/ on \"%s\" (%s): linre %s%s, RE2 %s%s\n", show(pattern).c_str(), show(text).c_str(),
                        names[static_cast<int>(e)], found == 1 ? "match" : "none",
                        found == 1 && e != linre::Engine::table ? spans(got).c_str() : "", m2 ? "match" : "none",
                        m2 ? spans(want).c_str() : "");
        }
        if (ours.test(text, scratch) != m2) {
            ++t.differences;
            std::printf("DIFFERENT /%s/ on \"%s\" (test): linre %d, RE2 %d\n", show(pattern).c_str(), show(text).c_str(), !m2, m2);
        }
        // What linre says of every text, held to RE2's match of this one: a text that matches
        // begins, at every length, with bytes a matching text may begin with; and the match of a
        // pattern tied to the text's start or end begins or ends there.
        if (m2) {
            const char* wrong = nullptr;
            for (std::size_t k = 0; k <= text.size(); ++k)
                if (!ours.may_begin_with(std::string_view(text).substr(0, k))) wrong = "no matching text may begin as this one does";
            if (ours.anchored_start() && want[0].begin != 0) wrong = "tied to the start, and RE2's match begins later";
            if (ours.anchored_end() && want[0].end != text.size()) wrong = "tied to the end, and RE2's match ends before it";
            if (wrong != nullptr) {
                ++t.differences;
                std::printf("SAYS /%s/ on \"%s\": %s\n", show(pattern).c_str(), show(text).c_str(), wrong);
            }
        }
        if (t.differences > 200) return;
    }

    // Every fourth pattern that both compile closes a list: the set of the four against RE2 asked
    // one by one, on this pattern's texts. The first that RE2 matches is the answer, and its match
    // and groups are RE2's (the list's order decides, whatever the place in the text).
    t.list.push_back(pattern);
    if (t.list.size() < 4) return;
    std::vector<linre::Regex> rules(t.list.size());
    std::vector<std::unique_ptr<RE2>> oracle;
    bool strict = true;
    for (std::size_t k = 0; k < t.list.size(); ++k) {
        linre::Regex::compile(t.list[k], {}, rules[k], err);
        oracle.push_back(std::make_unique<RE2>(t.list[k], opt));
        strict = strict && !rules[k].repeats_empty();
    }
    const linre::Set set = linre::Set::join(rules);
    ++t.sets;
    t.sets_joined += set.joined() ? 1 : 0;
    std::vector<re2::StringPiece> g(66);
    std::vector<linre::Span> mine(66);
    for (const std::string& text : texts) {
        ++t.set_texts;
        std::uint32_t expect = linre::Set::none;
        for (std::size_t k = 0; k < oracle.size() && expect == linre::Set::none; ++k)
            if (oracle[k]->Match(text, 0, text.size(), RE2::UNANCHORED, g.data(), 1 + oracle[k]->NumberOfCapturingGroups())) expect = static_cast<std::uint32_t>(k);
        const std::uint32_t by_first = set.first(text, scratch), by_match = set.match(text, mine, scratch);
        bool same = by_first == expect && by_match == expect;
        if (same && expect != linre::Set::none) {
            const std::size_t count = 1 + rules[expect].group_count();
            for (std::size_t k = 0; k < count; ++k) {
                const bool took = g[k].data() != nullptr;
                const std::uint32_t begin = took ? static_cast<std::uint32_t>(g[k].data() - text.data()) : linre::Span::npos;
                const std::uint32_t end = took ? begin + static_cast<std::uint32_t>(g[k].size()) : linre::Span::npos;
                if (k == 0 ? mine[k].begin != begin : strict && (mine[k].begin != begin || mine[k].end != end)) same = false;
                if (k == 0 && strict && mine[k].end != end) same = false;
            }
        }
        if (same) continue;
        ++t.differences;
        std::string all;
        for (const std::string& p : t.list) all += " /" + show(p) + "/";
        std::printf("DIFFERENT SET%s on \"%s\": linre first %d, match %d, RE2 %d\n", all.c_str(), show(text).c_str(), static_cast<int>(by_first),
                    static_cast<int>(by_match), static_cast<int>(expect));
    }
    t.list.clear();
}

// ------------------------------------------------------------------------------------ random

struct Random {
    std::mt19937_64 rng;
    explicit Random(unsigned long seed) : rng(seed) {}
    unsigned below(unsigned n) { return static_cast<unsigned>(rng() % n); }
    bool one_in(unsigned n) { return below(n) == 0; }

    std::string atom() {
        static const char* const atoms[] = {"a", "b", "c", "/", "\\.", "-", "1", "x", "A",  ".", ".", "\\d", "\\w", "\\s", "\\D", "\\W",
                                            "[ab]", "[^a]", "[a-c]", "[^/]", "[\\w-]", "[0-9]", "[[:alpha:]]", "[^\\d/]", "[a\\-c]", "[]a]",
                                            "\\x61", "\\/", "ab", "abc", "/a", "\\.jpg", "[.*_a-zA-Z0-9-]", "\\S", "[^ab]", "[b-]"};
        return atoms[below(sizeof atoms / sizeof atoms[0])];
    }

    std::string repeat_of(const std::string& operand) {
        static const char* const ops[] = {"*", "+", "?", "*?", "+?", "??", "{2}", "{0,1}", "{1,2}", "{2,}", "{0}", "{1,3}?", "{0,2}", "{3}", "{2,}?"};
        return "(?:" + operand + ")" + ops[below(sizeof ops / sizeof ops[0])];
    }

    std::string piece(int depth) {
        if (depth <= 0) return atom();
        switch (below(12)) {
        case 0:
        case 1:
        case 2: return atom();
        case 3: return piece(depth - 1) + piece(depth - 1);
        case 4: return piece(depth - 1) + piece(depth - 1) + piece(depth - 1);
        case 5: return "(" + piece(depth - 1) + ")";
        case 6: return "(?:" + piece(depth - 1) + "|" + piece(depth - 1) + ")";
        case 7: return "(" + piece(depth - 1) + "|" + piece(depth - 1) + (one_in(3) ? "|" + piece(depth - 1) : "") + ")";
        case 8:
        case 9: return repeat_of(piece(depth - 1));
        case 10: return "(" + piece(depth - 1) + ")" + (one_in(2) ? "*" : one_in(2) ? "+" : "?");
        default: return one_in(4) ? "(?:" + piece(depth - 1) + "|)" : one_in(3) ? "(|" + piece(depth - 1) + ")" : atom() + (one_in(2) ? "*" : "+");
        }
    }

    std::string pattern() {
        std::string p = piece(static_cast<int>(1 + below(4)));
        if (one_in(3)) p = "^" + p;
        if (one_in(3)) p += "$";
        if (one_in(12)) p = "(?i)" + p;
        if (one_in(25)) p = "(?s)" + p;
        if (one_in(30)) p = p + "|" + piece(2);
        if (one_in(40)) p = "(?:^|/)" + p + "(?:/|$)";
        return p;
    }

    std::string text() {
        static const char alphabet[] = "aabbc/.-1xA_ \n";
        std::string s;
        const unsigned n = one_in(6) ? below(40) : below(10);
        for (unsigned k = 0; k < n; ++k) s += alphabet[below(sizeof alphabet - 1)];
        if (one_in(5)) s += ".jpg";
        return s;
    }
};

int random_run(unsigned long seed, unsigned long count) {
    Random r(seed);
    Totals t;
    for (unsigned long k = 0; k < count && t.differences <= 200; ++k) {
        const std::string pattern = r.pattern();
        std::vector<std::string> texts{""};
        for (int j = 0; j < 24; ++j) texts.push_back(r.text());
        compare(pattern, texts, t);
    }
    std::printf("random seed %lu: %lu patterns, %lu compiled by both, %lu only by RE2, %lu texts, %lu matches, %lu differences; "
                "%lu patterns repeat something empty, %lu of them answered differently; %lu walked; %lu sets, %lu joined, %lu asked\n",
                seed, t.patterns, t.both, t.only_re2, t.texts, t.matches, t.differences, t.empty_repeats, t.empty_repeat_differences, t.walks,
                t.sets, t.sets_joined, t.set_texts);
    return t.differences == 0 ? 0 : 1;
}

// --------------------------------------------------------------------------------- exhaustive

int exhaustive_run(unsigned tokens, unsigned length, unsigned part, unsigned parts) {
    static const char* const pieces[] = {"a", "b", ".", "[^a]", "*", "+", "?", "*?", "+?", "??", "{2}", "{1,2}", "{0,1}?", "|", "(", "(?:", ")", "^", "$"};
    const unsigned npieces = sizeof pieces / sizeof pieces[0];
    std::vector<std::string> texts{""};
    for (std::size_t from = 0, len = 1; len <= length; ++len) {
        const std::size_t to = texts.size();
        for (std::size_t k = from; k < to; ++k)
            for (const char c : {'a', 'b', '\n'}) texts.push_back(texts[k] + c);
        from = to;
    }
    Totals t;
    std::vector<unsigned> at;
    unsigned long index = 0;
    for (unsigned n = 1; n <= tokens; ++n) {
        at.assign(n, 0);
        for (;;) {
            if (index++ % parts == part) {
                std::string pattern;
                for (const unsigned k : at) pattern += pieces[k];
                compare(pattern, texts, t);
                if (t.differences > 200) break;
            }
            unsigned k = 0;
            while (k < n && ++at[k] == npieces) at[k++] = 0;
            if (k == n) break;
        }
    }
    std::printf("exhaustive part %u of %u, up to %u pieces, texts up to %u bytes (%zu): %lu patterns, %lu compiled by both, %lu only by RE2, "
                "%lu texts, %lu matches, %lu differences; %lu patterns repeat something empty, %lu of them answered differently; %lu walked; "
                "%lu sets, %lu joined, %lu asked\n",
                part, parts, tokens, length, texts.size(), t.patterns, t.both, t.only_re2, t.texts, t.matches, t.differences, t.empty_repeats,
                t.empty_repeat_differences, t.walks, t.sets, t.sets_joined, t.set_texts);
    return t.differences == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc >= 4 && std::strcmp(argv[1], "random") == 0) return random_run(std::strtoul(argv[2], nullptr, 10), std::strtoul(argv[3], nullptr, 10));
    if (argc >= 4 && std::strcmp(argv[1], "exhaust") == 0)
        return exhaustive_run(static_cast<unsigned>(std::atoi(argv[2])), static_cast<unsigned>(std::atoi(argv[3])),
                              argc >= 6 ? static_cast<unsigned>(std::atoi(argv[4])) : 0, argc >= 6 ? static_cast<unsigned>(std::atoi(argv[5])) : 1);
    if (argc >= 4 && std::strcmp(argv[1], "one") == 0) {  // one pattern and text: both answers
        RE2::Options opt;
        opt.set_encoding(RE2::Options::EncodingLatin1);
        opt.set_log_errors(false);
        const RE2 theirs(argv[2], opt);
        linre::Regex ours;
        linre::Error err;
        const bool ok = linre::Regex::compile(argv[2], {}, ours, err);
        std::printf("/%s/ on \"%s\"\n", argv[2], show(argv[3]).c_str());
        if (!ok) std::printf("  linre refuses: %s\n", err.message.c_str());
        if (!theirs.ok()) std::printf("  RE2 refuses: %s\n", theirs.error().c_str());
        if (!ok || !theirs.ok()) return 0;
        const std::string text = argv[3];
        linre::Scratch scratch;
        std::vector<linre::Span> got(ours.group_count() + 1);
        std::vector<re2::StringPiece> g2(got.size());
        const bool m2 = theirs.Match(text, 0, text.size(), RE2::UNANCHORED, g2.data(), static_cast<int>(g2.size()));
        std::vector<linre::Span> want(got.size());
        for (std::size_t k = 0; m2 && k < g2.size(); ++k)
            if (g2[k].data() != nullptr) want[k] = linre::Span{static_cast<std::uint32_t>(g2[k].data() - text.data()), static_cast<std::uint32_t>(g2[k].data() - text.data() + g2[k].size())};
        const bool m1 = ours.match(text, got, scratch);
        std::printf("  linre %s%s\n  RE2   %s%s\n", m1 ? "match" : "none", m1 ? spans(got).c_str() : "", m2 ? "match" : "none", m2 ? spans(want).c_str() : "");
        return 0;
    }
    std::fprintf(stderr, "usage: %s random SEED COUNT | exhaust TOKENS LENGTH [PART PARTS] | one PATTERN TEXT\n", argv[0]);
    return 2;
}
