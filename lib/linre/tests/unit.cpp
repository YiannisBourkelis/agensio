// linre's unit tests: what matches and where, what is refused and with which words, the limits, the
// three matchers held to each other, linear time on the patterns that stall a backtracking matcher,
// what a pattern says of every text at once, and no allocation in a match. No framework: a failed
// check prints its line and the run exits 1.
#include <bitset>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "check.hpp"
#include "linre.hpp"

namespace {

int g_failed = 0;
long g_allocations = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failed;                                                 \
        }                                                               \
    } while (0)

// "0-5 1-2 ?" for a match and its groups (? for one that took no part), "-" for no match,
// "refused: ..." when the pattern does not compile.
std::string run(std::string_view pattern, std::string_view text, linre::Engine engine = linre::Engine::automatic,
                const linre::Options& options = {}) {
    linre::Regex re;
    linre::Error err;
    if (!linre::Regex::compile(pattern, options, re, err)) return "refused: " + err.message;
    linre::Scratch scratch;
    std::vector<linre::Span> g(re.group_count() + 1);
    const int found = re.probe(engine, text, g, scratch);
    if (found < 0) return "n/a";
    if (found == 0) return "-";
    if (engine == linre::Engine::table) return "yes";
    std::string out;
    for (const linre::Span& s : g) {
        if (!out.empty()) out += ' ';
        out += s.matched() ? std::to_string(s.begin) + "-" + std::to_string(s.end) : "?";
    }
    return out;
}

int g_walked = 0;

// One case through every matcher: the automatic choice, the backtracker, the Pike machine and,
// where the pattern has one, the walk give `want`; the table, where the pattern has one, agrees
// on whether.
void expect(std::string_view pattern, std::string_view text, std::string_view want, const linre::Options& options = {}) {
    for (const linre::Engine e : {linre::Engine::automatic, linre::Engine::backtrack, linre::Engine::pike, linre::Engine::walk}) {
        const std::string got = run(pattern, text, e, options);
        if (e == linre::Engine::walk) {
            if (got == "n/a") continue;
            ++g_walked;
        }
        if (got != want) {
            std::printf("FAIL /%.*s/ on \"%.*s\" (matcher %d): got %s, want %.*s\n", static_cast<int>(pattern.size()),
                        pattern.data(), static_cast<int>(text.size()), text.data(), static_cast<int>(e), got.c_str(),
                        static_cast<int>(want.size()), want.data());
            ++g_failed;
        }
    }
    const std::string table = run(pattern, text, linre::Engine::table, options);
    if (table != "n/a" && (table == "yes") != (want != "-")) {
        std::printf("FAIL /%.*s/ on \"%.*s\": the table says %s, want %.*s\n", static_cast<int>(pattern.size()), pattern.data(),
                    static_cast<int>(text.size()), text.data(), table.c_str(), static_cast<int>(want.size()), want.data());
        ++g_failed;
    }
}

void refused(std::string_view pattern, std::string_view words, const linre::Options& options = {}) {
    linre::Regex re;
    linre::Error err;
    const bool ok = linre::Regex::compile(pattern, options, re, err);
    if (ok || err.message.find(words) == std::string::npos) {
        std::printf("FAIL /%.*s/ should be refused with \"%.*s\": %s\n", static_cast<int>(pattern.size()), pattern.data(),
                    static_cast<int>(words.size()), words.data(), ok ? "it compiled" : err.message.c_str());
        ++g_failed;
    }
}

void test_matching() {
    // Literals, the dot, sets.
    expect("abc", "abc", "0-3");
    expect("abc", "xabcx", "1-4");
    expect("abc", "ab", "-");
    expect("", "abc", "0-0");
    expect("", "", "0-0");
    expect("a.c", "abc", "0-3");
    expect("a.c", "a\nc", "-");
    expect("(?s)a.c", "a\nc", "0-3");
    expect("[abc]+", "xxbcaxx", "2-5");
    expect("[^abc]+", "abxyab", "2-4");
    expect("[a-c0-2]+", "zb1c2z", "1-5");
    expect("[]a]+", "x]a]x", "1-4");
    expect("[^]a]+", "]xy]", "1-3");
    expect("[a-]+", "x-a-x", "1-4");
    expect("[-a]+", "x-a-x", "1-4");
    expect("[\\w-]+", "/large_default-2/", "1-16");
    expect("[\\d.]+", "v1.25.3-rc", "1-7");
    expect("[[:alpha:]]+", "12abc34", "2-5");
    expect("[[:^alpha:]]+", "ab12cd", "2-4");
    expect("[[:digit:][:upper:]]+", "abC1Dx", "2-5");
    expect("\\d+", "ab123cd", "2-5");
    expect("\\D+", "12ab34", "2-4");
    expect("\\w+", "--a_1--", "2-5");
    expect("\\W+", "ab--cd", "2-4");
    expect("\\s+", "a \t\nb", "1-4");
    expect("\\S+", "  ab  ", "2-4");
    expect("\\.\\*\\+\\?\\(\\)\\[\\]\\{\\}\\|\\^\\$\\\\\\/", ".*+?()[]{}|^$\\/", "0-15");
    expect("\\x41\\x{42}\\t", "AB\t", "0-3");
    expect("a}b]", "a}b]", "0-4");
    // Bytes beyond ASCII are literals, matched byte by byte.
    expect("/προϊόντα/(\\d+)", "/προϊόντα/42", "0-20 18-20");
    expect("[^/]+", "/καφές/", "1-11");
    expect("\\xCE\\xBA", "κ", "0-2");

    // Anchors.
    expect("^abc$", "abc", "0-3");
    expect("^abc$", "abcd", "-");
    expect("^abc$", "xabc", "-");
    expect("^abc", "abcd", "0-3");
    expect("abc$", "xabc", "1-4");
    expect("\\Aabc\\z", "abc", "0-3");
    expect("^$", "", "0-0");
    expect("^$", "a", "-");
    expect("$^", "", "0-0");
    expect("$", "abc", "3-3");
    expect("^", "abc", "0-0");
    expect("(^|/)admin(/|$)", "admin", "0-5 0-0 5-5");
    expect("(^|/)admin(/|$)", "x/admin/y", "1-8 1-2 7-8");
    expect("(^|/)admin(/|$)", "xadmin", "-");
    expect("a$|b", "ab", "1-2");
    expect("^a|b", "bb", "0-1");
    expect("x^a", "xa", "-");
    expect("a$b", "ab", "-");

    // Alternation takes the first that matches at the leftmost place, not the longest.
    expect("a|ab", "ab", "0-1");
    expect("ab|a", "ab", "0-2");
    expect("a|ab", "xab", "1-2");
    expect("(a|ab)(c|bcd)", "abcd", "0-4 0-1 1-4");
    expect("a||b", "b", "0-0");
    expect("(|a)+", "aa", "0-0 0-0");
    // A repeat's turn that matches nothing ends the repeat and records nothing: as RE2, where Perl
    // and PCRE record the empty turn (2-2 in the three below).
    expect("(a|)+", "aa", "0-2 1-2");
    expect("jpe?g|png|gif", "x.jpeg", "2-6");

    // Repeats: greedy, lazy, counted.
    expect("a*", "aaa", "0-3");
    expect("a*?", "aaa", "0-0");
    expect("a+", "baaa", "1-4");
    expect("a+?", "baaa", "1-2");
    expect("a?", "a", "0-1");
    expect("a??", "a", "0-0");
    expect("a{2}", "aaaa", "0-2");
    expect("a{2,}", "aaaa", "0-4");
    expect("a{2,3}", "aaaa", "0-3");
    expect("a{2,3}?", "aaaa", "0-2");
    expect("a{0}b", "ab", "1-2");
    expect("a{0,1}b", "ab", "0-2");
    expect("^a{3}$", "aa", "-");
    expect("^a{3}$", "aaa", "0-3");
    expect("^a{3}$", "aaaa", "-");
    expect("^(ab){2,3}$", "ababab", "0-6 4-6");
    expect("^(ab){2,3}$", "abababab", "-");
    expect("(a+)(b+)", "aaabb", "0-5 0-3 3-5");
    expect("(a+?)(a*)", "aaa", "0-3 0-1 1-3");
    expect("<.*>", "<a><b>", "0-6");
    expect("<.*?>", "<a><b>", "0-3");
    expect("(a*)*", "b", "0-0 0-0");
    expect("(a*)+", "b", "0-0 0-0");
    expect("(a*)*", "aa", "0-2 0-2");
    expect("(a*)+", "aa", "0-2 0-2");
    expect("(a|b)*", "abba", "0-4 3-4");
    expect("(?:a|(b))*", "ba", "0-2 0-1");  // a group keeps what its last turn recorded

    // Groups, names, flags.
    expect("(a)(b)?(c)", "ac", "0-2 0-1 ? 1-2");
    expect("(?:a)(b)", "ab", "0-2 1-2");
    expect("(?<year>\\d{4})-(?P<month>\\d\\d)", "on 2026-12", "3-10 3-7 8-10");
    expect("((a)|(b))+", "ab", "0-2 1-2 0-1 1-2");
    expect("(?i)abc", "xABcx", "1-4");
    expect("(?i)[a-c]+", "xAbCx", "1-4");
    expect("(?i)[^a]+", "Aab", "2-3");
    expect("a(?i)b", "aB", "0-2");
    expect("a(?i)b", "AB", "-");
    expect("(?i:a)b", "Ab", "0-2");
    expect("(?i:a)b", "AB", "-");
    expect("(a(?i)b)c", "aBc", "0-3 0-2");
    expect("(a(?i)b)c", "aBC", "-");
    expect("(?i)a(?-i)b", "Ab", "0-2");
    expect("(?i)a(?-i)b", "AB", "-");
    linre::Options fold;
    fold.case_insensitive = true;
    expect("\\.JPG$", "/a/b.jpg", "4-8", fold);
    linre::Options dot;
    dot.dot_newline = true;
    expect("a.b", "a\nb", "0-3", dot);

    // The rules this was written for.
    const char* const image = "^/(\\d)(-[\\w-]+)?/.+\\.jpg$";
    expect(image, "/1-large_default/blue-shirt.jpg", "0-31 1-2 2-16");
    expect(image, "/7/x.jpg", "0-8 1-2 ?");
    expect(image, "/1-large_default/blue-shirt.png", "-");
    expect(image, "/index.php", "-");
    expect(image, "/12/x.jpg", "-");
    expect("^/(\\d)(\\d)(-[\\w-]+)?/.+\\.jpg$", "/12-home/x.jpg", "0-14 1-2 2-3 3-8");
    expect("^/c/([0-9]+)(-[.*_a-zA-Z0-9-]*)(-[0-9]+)?/.+\\.jpg$", "/c/3-category_default/clothes.jpg", "0-33 3-4 4-21 ?");
    expect("^/blog/(\\d{4})/(\\d{2})/([^/]+)/?$", "/blog/2026/12/hello-world/", "0-26 6-10 11-13 14-25");
    expect("\\.(?:css|js|png)$", "/a/b.min.js", "8-11");
    expect("^/(?:index\\.php/)?api/(.*)$", "/api/v1/users", "0-13 5-13");
}

void test_group_api() {
    linre::Regex re;
    linre::Error err;
    CHECK(!re.valid());
    linre::Scratch scratch;
    CHECK(!re.test("x", scratch));
    CHECK(linre::Regex::compile("(?<year>\\d{4})-(\\d\\d)-(?P<day>\\d\\d)", {}, re, err));
    CHECK(re.valid() && re.group_count() == 3);
    CHECK(re.group_index("year") == 1 && re.group_index("day") == 3 && re.group_index("month") == 0 && re.group_index("") == 0);
    CHECK(re.pattern() == "(?<year>\\d{4})-(\\d\\d)-(?P<day>\\d\\d)");
    CHECK(re.min_length() == 10);
    const std::string_view text = "born 2026-12-13.";
    linre::Span g[4];
    CHECK(re.match(text, g, scratch));
    CHECK(g[0].of(text) == "2026-12-13" && g[1].of(text) == "2026" && g[2].of(text) == "12" && g[3].of(text) == "13");
    // Fewer spans than groups: those are filled; more: the rest are unset; none: only whether.
    linre::Span two[2];
    CHECK(re.match(text, two, scratch) && two[0].of(text) == "2026-12-13" && two[1].of(text) == "2026");
    linre::Span six[6];
    six[5] = linre::Span{1, 2};
    CHECK(re.match(text, six, scratch) && six[3].of(text) == "13" && !six[4].matched() && !six[5].matched());
    CHECK(re.match(text, {}, scratch));
    CHECK(re.test(text, scratch));
    // No match leaves the spans as they were.
    g[0] = linre::Span{7, 9};
    CHECK(!re.match("born 2026-12", g, scratch) && g[0].begin == 7 && g[0].end == 9);
    // A copy shares the compiled pattern.
    const linre::Regex copy = re;
    CHECK(copy.test(text, scratch) && copy.memory() == re.memory() && re.memory() > 0);
    CHECK(re.program_size() > 0 && re.table_states() > 2);
}

// What a compiled pattern holds is what it uses, and memory() counts all of it.
void test_memory() {
    const auto held = [](std::string_view pattern) {
        linre::Regex re;
        linre::Error err;
        return linre::Regex::compile(pattern, {}, re, err) ? re.memory() : 0;
    };
    // Each further `a` of ^a{K}$ adds one instruction and one row of the match table, and so the
    // same bytes every time: nothing keeps room it does not use.
    std::vector<std::size_t> sizes;
    for (int k = 1; k <= 12; ++k) sizes.push_back(held("^a{" + std::to_string(k) + "}$"));
    for (std::size_t k = 2; k < sizes.size(); ++k) CHECK(sizes[k] - sizes[k - 1] == sizes[1] - sizes[0]);
    // The same program and table: a group's name is what differs, and only a pattern that names a
    // group keeps the names.
    linre::Regex unnamed;
    linre::Error err;
    CHECK(linre::Regex::compile("(a)(b)(c)", {}, unnamed, err) && unnamed.group_count() == 3 && unnamed.group_index("c") == 0);
    CHECK(held("(a)(b)(c)") > 0 && held("(a)(b)(c)") < held("(a)(b)(?<c>c)"));
    // The walk's second table holds a row as wide as the pattern's byte classes. In z^b^c^d... no
    // `^` after a byte ever holds, so each further `^b` adds two instructions and a byte class, and
    // a row to neither table: the same bytes each time (six steps, while the pattern's text stays
    // inside its string's own buffer).
    std::vector<std::size_t> widths;
    std::string pattern = "z";
    for (const char c : std::string_view("bcdefg")) {
        pattern += '^';
        pattern += c;
        widths.push_back(held(pattern));
    }
    for (std::size_t k = 2; k < widths.size(); ++k) CHECK(widths[k] - widths[k - 1] == widths[1] - widths[0]);
    linre::Regex unanchored;
    CHECK(linre::Regex::compile(pattern, {}, unanchored, err) && unanchored.walks());
}

void test_refusals() {
    // What the syntax leaves out, each named.
    refused("(a)\\1", "back-references");
    refused("(?P<n>a)(?P=n)", "back-references");
    refused("\\k<n>", "back-references");
    refused("a(?=b)", "look-ahead");
    refused("a(?!b)", "look-ahead");
    refused("(?<=a)b", "look-behind");
    refused("(?<!a)b", "look-behind");
    refused("(?>a+)b", "atomic");
    refused("a*+", "possessive");
    refused("a++", "possessive");
    refused("(?R)", "recursion");
    refused("(a)(?1)", "recursion");
    refused("(?(1)a|b)", "conditions");
    refused("(?#note)a", "comments");
    refused("(?|a|b)", "branch-reset");
    refused("\\bword\\b", "word boundaries");
    refused("\\p{Greek}", "Unicode classes");
    refused("\\Qa.b\\E", "\\Q");
    refused("a\\Z", "\\Z");
    refused("(?m)^a", "multi-line");
    refused("(?U)a*", "lazy by default");
    refused("(?x) a", "free spacing");
    refused("\\0", "\\x00");
    refused("\\_", "not supported");
    refused("\\e", "not supported");
    refused("\\x{100}", "above FF");
    refused("\\x4", "two hexadecimal");
    refused("[α]", "beyond ASCII");
    refused("[a-α]", "beyond ASCII");
    // (?i) folds ASCII letters only: a character beyond ASCII where it is on would match only as
    // written, which no other engine's case-insensitive reading does. Refused with the form to write.
    refused("(?i)^/ΚΑΤΗΓΟΡΙΑ/", "(?-i:", {});
    refused("^/a(?i:é)$", "beyond ASCII", {});
    refused("(?i)a|é", "beyond ASCII", {});
    {
        linre::Options folded;
        folded.case_insensitive = true;
        refused("^/é$", "beyond ASCII", folded);
    }
    expect("(?i)^/a(?-i:é|É)$", "/Aé", "0-4");
    expect("(?i)^/a(?-i:é|É)$", "/aÉ", "0-4");
    expect("é(?i)a", "éA", "0-3");
    expect("(?i)\\xC3\\xA9", "é", "0-2");  // bytes written as escapes are bytes
    // Mistakes.
    refused("(a", "without its ')'");
    refused("a)", "without a '('");
    refused("[a", "without its ']'");
    refused("[]", "without its ']'");
    refused("a\\", "pattern's end");
    refused("*a", "nothing to repeat");
    refused("(*a)", "nothing to repeat");
    refused("a|*", "nothing to repeat");
    refused("a**", "repeat directly after a repeat");
    refused("a{2}{3}", "repeat directly after a repeat");
    refused("^*", "anchor");
    refused("a{,2}", "repeat count");
    refused("a{x}", "repeat count");
    refused("a{", "repeat count");
    refused("a{3,2}", "out of order");
    refused("[z-a]", "out of order");
    refused("[\\d-z]", "cannot begin with a class");
    refused("[a-\\d]", "cannot end with a class");
    refused("[[:nope:]]", "unknown class name");
    refused("[\\b]", "backspace");
    refused("(?<1a>x)", "group's name");
    refused("(?<a>x)(?<a>y)", "two groups are named");
    refused("(?)", "without a flag");
    refused("(?i", "without a flag");
    refused("(?'n'a)", "(?<name>");

    // Every refusal says where.
    linre::Regex re;
    linre::Error err;
    CHECK(!linre::Regex::compile("abc(?=d)", {}, re, err) && err.offset == 3);
    CHECK(!linre::Regex::compile("ab[c", {}, re, err) && err.offset == 2);
    CHECK(!re.valid());
}

void test_limits() {
    linre::Options o;
    o.limits.pattern_bytes = 16;
    refused("aaaaaaaaaaaaaaaaa", "longer than 16 bytes", o);
    expect("aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "0-16", o);

    o = {};
    o.limits.nesting = 3;
    refused("((((a))))", "nested more than 3", o);
    expect("(((a)))", "a", "0-1 0-1 0-1 0-1", o);
    // The default holds against a pattern that is nothing but parentheses, and against a long one.
    refused(std::string(500, '(') + std::string(500, ')'), "nested more than 32");
    refused(std::string(2000, 'a'), "longer than 1024");

    o = {};
    o.limits.repeat = 10;
    refused("a{11}", "over 10", o);
    refused("a{2,11}", "over 10", o);
    refused("a{11,}", "over 10", o);
    refused("a{9999999999}", "repeat count");
    refused("a{1001}", "over 1000");

    o = {};
    o.limits.groups = 2;
    refused("(a)(b)(c)", "more than 2 capturing groups", o);
    expect("(a)(b)(?:c)", "abc", "0-3 0-1 1-2", o);
    o.limits.groups = 1000;  // never past what a match's record holds
    refused(std::string(65, '(') + "a" + std::string(65, ')'), "nested more than", o);
    std::string many;
    for (int k = 0; k < 65; ++k) many += "(a)";
    refused(many, "more than 64 capturing groups", o);

    // Counted repeats multiply; the program's size is the bound.
    refused("((a{100}){100}){100}", "instructions");
    refused("(?:a{1000}){1000}", "instructions");
    refused("[a-z]{1,1000}[a-z]{1,1000}[a-z]{1,1000}[a-z]{1,1000}[a-z]{1,1000}", "instructions");
    o = {};
    o.limits.program = 50;
    refused("a{60}", "more than 50 instructions", o);
    expect("a{40}", std::string(40, 'a'), "0-40", o);

    // A pattern whose table would be too large is matched without one, and the same.
    linre::Regex re;
    linre::Error err;
    linre::Scratch scratch;
    const char* const blowup = "(?:a|b)*a(?:a|b){15}";  // 2^16 rows
    CHECK(linre::Regex::compile(blowup, {}, re, err) && re.table_states() == 0);
    const std::string text = "bbbab" + std::string(15, 'b') + "bb";
    linre::Span g[1];
    CHECK(re.test(text, scratch) && re.match(text, g, scratch) && g[0].begin == 0 && g[0].end == 19);
    CHECK(linre::Regex::compile("(?:a|b)*a(?:a|b){12}", {}, re, err) && re.table_states() > 4000);  // 2^12 rows: it fits
    CHECK(!re.test(std::string(30, 'b'), scratch));
    o = {};
    o.limits.table_cells = 0;
    expect("^/(\\d)(-[\\w-]+)?/.+\\.jpg$", "/1-large_default/blue-shirt.jpg", "0-31 1-2 2-16", o);
    expect("^/(\\d)(-[\\w-]+)?/.+\\.jpg$", "/1-large_default/blue-shirt.png", "-", o);
    CHECK(linre::Regex::compile("abc", o, re, err) && re.table_states() == 0 && re.test("xabc", scratch) && !re.test("xab", scratch));
}

// The patterns that stall a backtracking matcher, on texts that make it try every way: each must
// take time in proportion to the text. A hundred times the bound here would still be a pass for a
// linear matcher on a slow machine, and a backtracking one would not finish.
void test_linear_time() {
    struct Case {
        const char* pattern;
        std::string text;
    };
    const std::string a(20000, 'a');
    const std::vector<Case> cases = {
        {"(a|aa)*b", a},
        {"(a*)*b", a},
        {"(a+)+b", a},
        {"^(a+)+$", a + "b"},
        {"(\\w|-)*\\.jpg", a},
        {"(a|a)*$", a + "b"},
        {"(?:a?){20}a{20}", a},
        {"^(?:(?:a|b)*c)*d", a},
        {"(.*)(.*)(.*)(.*)x", a},
        {"(?:a|b)*a(?:a|b){15}", a},  // no table: the Pike machine
    };
    for (const Case& c : cases) {
        linre::Regex re;
        linre::Error err;
        linre::Scratch scratch;
        CHECK(linre::Regex::compile(c.pattern, {}, re, err));
        std::vector<linre::Span> g(re.group_count() + 1);
        for (const linre::Engine e : {linre::Engine::automatic, linre::Engine::backtrack, linre::Engine::pike, linre::Engine::walk}) {
            const auto t0 = std::chrono::steady_clock::now();
            const int found = re.probe(e, c.text, g, scratch);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (ms > 2000.0) {
                std::printf("FAIL /%s/ on %zu bytes took %.0f ms with matcher %d\n", c.pattern, c.text.size(), ms, static_cast<int>(e));
                ++g_failed;
            }
            static_cast<void>(found);
        }
    }
    // The backtracker gives up on a text too long for its memory, and the automatic choice still answers.
    linre::Regex re;
    linre::Error err;
    linre::Scratch scratch;
    CHECK(linre::Regex::compile("^(a+)+(b)$", {}, re, err));
    linre::Span g[3];
    const std::string long_text = std::string(100000, 'a') + "b";
    CHECK(re.probe(linre::Engine::backtrack, long_text, g, scratch) == -1);
    CHECK(re.match(long_text, g, scratch) && g[0].end == 100001 && g[1].begin == 0 && g[1].end == 100000 && g[2].begin == 100000);
    // Its stack fills on a text that is one long repeat: the Pike machine takes over.
    CHECK(linre::Regex::compile("^(?:(a))+$", {}, re, err));
    const std::string run_of_a(30000, 'a');
    CHECK(re.probe(linre::Engine::backtrack, run_of_a, g, scratch) == -1);
    CHECK(re.match(run_of_a, g, scratch) && g[0].end == 30000 && g[1].begin == 29999 && g[1].end == 30000);
}

// The walk: a match's groups in one pass. Which patterns have it, and the cases where the way to
// take is not what the next byte says.
void test_walk() {
    const auto walks = [](const char* pattern, const linre::Options& options = {}) {
        linre::Regex re;
        linre::Error err;
        return linre::Regex::compile(pattern, options, re, err) && re.walks();
    };
    CHECK(walks("^/(\\d)(-[\\w-]+)?/.+\\.jpg$"));
    CHECK(walks("^/blog/(\\d{4})/(\\d{2})/([\\w-]+)/?$"));
    CHECK(walks("\\.(php|phtml|phar)$"));
    CHECK(walks("(a+)+b"));
    CHECK(walks("abc"));
    CHECK(!walks("(a|)+"));                 // a repeat of something that can match nothing
    CHECK(!walks("(a*)*"));
    CHECK(!walks("(?:a|b)*a(?:a|b){15}"));  // no match table, so none for the walk
    linre::Options small;
    small.limits.table_cells = 64;
    CHECK(!walks("^/(\\d)(-[\\w-]+)?/.+\\.jpg$", small));

    const int before = g_walked;
    // The first way wherever it can still reach a match, which only the rest of the text says.
    expect("^(.*)/(.*)$", "/a/b/c", "0-6 0-4 5-6");
    expect("^(.*?)/(.*)$", "/a/b/c", "0-6 0-0 1-6");
    expect("^(.+)(\\d+)$", "ab123", "0-5 0-4 4-5");
    expect("^(.+?)(\\d+)$", "ab123", "0-5 0-2 2-5");
    expect("^(a|ab)(c|bcd)(d*)$", "abcd", "0-4 0-1 1-4 4-4");
    expect("(a|ab)(c|bcd)", "xabcd", "1-5 1-2 2-5");
    expect("^(?:(a)|(ab)|(abc))+$", "abcab", "0-5 ? 3-5 0-3");  // a group keeps what it last took
    expect("(\\d+)-(\\d+)", "a1-b22-333c", "4-10 4-6 7-10");
    expect("x*", "aaa", "0-0");
    expect("(x+)$", "axxbxx", "4-6 4-6");
    expect("^(.*)\\.(jpg|jpeg|png)$", "/img/a.b.jpeg", "0-13 0-8 9-13");
    expect("^/(\\d)(\\d)?(\\d)?(\\d)?/x$", "/12/x", "0-5 1-2 2-3 ? ?");
    expect("^(a+?)(a*)$", "aaaa", "0-4 0-1 1-4");
    expect("(?i)^/(INDEX|index2)\\.(php)$", "/Index2.PHP", "0-11 1-7 8-11");
    expect("^$", "", "0-0");
    expect("$", "abc", "3-3");
    expect("^", "abc", "0-0");
    expect("b$|a", "ab", "0-1");
    expect("(b$)|a", "bab", "1-2 ?");
    CHECK(g_walked - before == 19);

    // A fork for each of 150 alternatives, each looking at all that follow: the analysis is held to
    // the builder's budget (past it the pattern has no walk), and the answer is the same either way.
    std::string many = "^(?:";
    for (int b = 0x30; b < 0x30 + 150; ++b) {
        char piece[8];
        std::snprintf(piece, sizeof piece, "%s\\x%02X", b == 0x30 ? "" : "|", static_cast<unsigned>(b));
        many += piece;
    }
    many += ")+(z)$";
    const auto t0 = std::chrono::steady_clock::now();
    expect(many, "abcz", "0-4 3-4");
    expect(many, "abc", "-");
    const std::chrono::duration<double> took = std::chrono::steady_clock::now() - t0;
    CHECK(took.count() < 2.0);

    // A text at the walk's bound, and one past it.
    linre::Regex re;
    linre::Error err;
    linre::Scratch scratch;
    CHECK(linre::Regex::compile("^(.*)/([^/]*)$", {}, re, err));
    linre::Span g[3];
    for (const std::size_t size : {std::size_t{16383}, std::size_t{16384}, std::size_t{16385}}) {
        std::string text(size, 'a');
        text[size / 2] = '/';
        const int walked = re.probe(linre::Engine::walk, text, g, scratch);
        CHECK(walked == (size <= 16384 ? 1 : -1));
        CHECK(re.match(text, g, scratch) && g[0].end == size && g[1].end == size / 2 && g[2].begin == size / 2 + 1);
    }
}

// A list of patterns asked as one.
void test_set() {
    const auto compile = [](std::initializer_list<const char*> patterns) {
        std::vector<linre::Regex> out;
        for (const char* p : patterns) {
            linre::Regex re;
            linre::Error err;
            if (!linre::Regex::compile(p, {}, re, err)) {
                std::printf("FAIL: /%s/ does not compile: %s\n", p, err.message.c_str());
                ++g_failed;
            }
            out.push_back(re);
        }
        return out;
    };
    // The answer of a set, and that asking its patterns one by one gives the same; with the joint
    // table and, under a bound too small for it, without.
    const auto first = [](const std::vector<linre::Regex>& rules, std::string_view text) {
        linre::Scratch scratch;
        std::uint32_t want = linre::Set::none;
        for (std::size_t k = 0; k < rules.size() && want == linre::Set::none; ++k)
            if (rules[k].test(text, scratch)) want = static_cast<std::uint32_t>(k);
        linre::Limits tiny;
        tiny.table_cells = 0;
        const linre::Set joined = linre::Set::join(rules), apart = linre::Set::join(rules, tiny);
        CHECK(apart.size() == rules.size() && apart.table_states() == 0 && apart.passes() == rules.size() && (rules.size() == 1) == false ? !apart.joined() : true);
        std::vector<linre::Span> a(12), b(12), c(12);
        const std::uint32_t got = joined.first(text, scratch);
        CHECK(got == want);
        CHECK(apart.first(text, scratch) == want);
        CHECK(joined.match(text, a, scratch) == want);
        CHECK(apart.match(text, b, scratch) == want);
        if (want != linre::Set::none) {
            CHECK(rules[want].match(text, c, scratch));
            for (std::size_t k = 0; k < c.size(); ++k) {
                CHECK(a[k].begin == c[k].begin && a[k].end == c[k].end);
                CHECK(b[k].begin == c[k].begin && b[k].end == c[k].end);
            }
        } else {
            CHECK(!a[0].matched() && !b[0].matched());
        }
        return got == linre::Set::none ? -1 : static_cast<int>(got);
    };

    const std::vector<linre::Regex> shop = compile({
        "^/(\\d)(-[\\w-]+)?/.+\\.jpg$",
        "^/(\\d)(\\d)(-[\\w-]+)?/.+\\.jpg$",
        "^/(\\d)(\\d)(\\d)(-[\\w-]+)?/.+\\.jpg$",
        "^/c/([\\w.-]+)/.+\\.jpg$",
        "^/c/(\\d+)(-[\\w.-]+)/.+\\.jpg$",
        "^/api/?(.*)$",
    });
    const linre::Set set = linre::Set::join(shop);
    CHECK(set.joined() && set.passes() == 1 && set.size() == 6 && set.table_states() > 6 && set.memory() > 0);
    CHECK(set[5].pattern() == "^/api/?(.*)$");
    CHECK(first(shop, "/index.php") == -1);
    CHECK(first(shop, "/2-home_default/shirt.jpg") == 0);
    CHECK(first(shop, "/27-home_default/shirt.jpg") == 1);
    CHECK(first(shop, "/271/shirt.jpg") == 2);
    CHECK(first(shop, "/2718/shirt.jpg") == -1);
    CHECK(first(shop, "/c/3-category_default/clothes.jpg") == 3);  // both category rules match: the first wins
    CHECK(first(shop, "/api") == 5);
    CHECK(first(shop, "/api/products/12") == 5);
    CHECK(first(shop, "/apiary") == 5);
    CHECK(first(shop, "") == -1);
    CHECK(first(shop, "/2-home_default/shirt.jpg\n") == -1);

    // Patterns that match anywhere, with ones held to the start or the end.
    const std::vector<linre::Regex> mixed = compile({"\\.php$", "/vendor/", "^/static/", "wp-(?:login|admin)", "^$", "a$|b"});
    CHECK(linre::Set::join(mixed).joined());
    CHECK(first(mixed, "/index.php") == 0);
    CHECK(first(mixed, "/vendor/x.php") == 0);   // the later pattern matches earlier in the text: the list's order decides
    CHECK(first(mixed, "/vendor/x.phps") == 1);
    CHECK(first(mixed, "/static/vendor/x") == 1);
    CHECK(first(mixed, "/static/x") == 2);
    CHECK(first(mixed, "/x/static/") == -1);
    CHECK(first(mixed, "/wp-login") == 3);
    CHECK(first(mixed, "") == 4);
    CHECK(first(mixed, "/xa") == 5);
    CHECK(first(mixed, "/axb") == 5);
    CHECK(first(mixed, "/ax") == -1);

    // The first pattern always matches: nothing after it is ever the answer.
    const std::vector<linre::Regex> always = compile({"", "^/a"});
    CHECK(first(always, "/a") == 0 && first(always, "") == 0);
    // One that is not valid keeps its place and matches nothing.
    std::vector<linre::Regex> holed = compile({"^/a", "^/b"});
    holed.insert(holed.begin() + 1, linre::Regex());
    CHECK(first(holed, "/b") == 2 && first(holed, "/a") == 0 && first(holed, "/c") == -1);
    CHECK(linre::Set::join(holed).joined());
    // No pattern, and no set.
    linre::Scratch scratch;
    linre::Span g[2];
    const linre::Set empty = linre::Set::join({}), unset;
    CHECK(empty.size() == 0 && !empty.joined() && empty.passes() == 0 && empty.first("/a", scratch) == linre::Set::none);
    CHECK(unset.size() == 0 && unset.first("/a", scratch) == linre::Set::none && unset.match("/a", g, scratch) == linre::Set::none);
    CHECK(unset.memory() == 0 && unset.table_states() == 0);
    // Patterns too wide for a table are asked one by one.
    const std::vector<linre::Regex> wide = compile({"(?:a|b)*a(?:a|b){15}", "(?:a|b)*b(?:a|b){15}c", "(?:a|c)*c(?:a|c){15}"});
    CHECK(!linre::Set::join(wide).joined() && linre::Set::join(wide).passes() == 3 && linre::Set::join(wide).table_states() == 0);
    CHECK(first(wide, "ab" + std::string(15, 'a') + "c") == 0);
    CHECK(first(wide, "cc" + std::string(15, 'a')) == 2);
    CHECK(first(wide, "ccc") == -1);
    // A hundred rules, one pass: every one is found, and a text none of them takes.
    std::vector<linre::Regex> many;
    for (int k = 0; k < 100; ++k) {
        linre::Regex re;
        linre::Error err;
        CHECK(linre::Regex::compile("^/section-" + std::to_string(k) + "/([\\w-]+)/?$", {}, re, err));
        many.push_back(re);
    }
    const linre::Set hundred = linre::Set::join(many);
    CHECK(hundred.joined());
    // Under a bound the list's table passes, the list is cut into parts, each with its table, and
    // answers the same; a pattern too wide for any table sits between two parts.
    linre::Limits narrow;
    narrow.table_cells = 4096;
    const linre::Set cut = linre::Set::join(many, narrow);
    CHECK(!cut.joined() && cut.passes() > 1 && cut.passes() < 20 && cut.table_states() > 0);
    if (cut.joined() || cut.passes() >= 20) std::printf("  the hundred under a narrow bound: %zu parts, %u rows\n", cut.passes(), cut.table_states());
    std::vector<linre::Regex> broken = many;
    broken.insert(broken.begin() + 50, wide[0]);
    const linre::Set around = linre::Set::join(broken);
    CHECK(!around.joined() && around.passes() == 3);
    for (int k = 0; k < 100; k += 3) {
        const std::string text = "/section-" + std::to_string(k) + "/a-page";
        CHECK(cut.match(text, g, scratch) == static_cast<std::uint32_t>(k) && g[1].of(text) == "a-page");
        CHECK(around.match(text, g, scratch) == static_cast<std::uint32_t>(k < 50 ? k : k + 1) && g[1].of(text) == "a-page");
    }
    const std::string wide_text = "ab" + std::string(15, 'a');
    CHECK(around.first(wide_text, scratch) == 50 && cut.first(wide_text, scratch) == linre::Set::none);
    CHECK(cut.first("/other", scratch) == linre::Set::none && around.first("/other", scratch) == linre::Set::none);
    for (int k = 0; k < 100; k += 7) {
        const std::string text = "/section-" + std::to_string(k) + "/a-page";
        CHECK(hundred.match(text, g, scratch) == static_cast<std::uint32_t>(k) && g[1].of(text) == "a-page");
    }
    CHECK(hundred.first("/section-100/a-page", scratch) == linre::Set::none);
    CHECK(hundred.first("/other", scratch) == linre::Set::none);
}

// What a pattern says of every text at once, for whoever checks a rule when it is loaded: whether
// its matches are tied to the text's start and to its end, and whether a text that begins with
// given bytes can match at all.
void test_every_text() {
    const auto compiled = [](std::string_view pattern, const linre::Options& options = {}) {
        linre::Regex re;
        linre::Error err;
        if (!linre::Regex::compile(pattern, options, re, err)) {
            std::printf("FAIL: /%.*s/ does not compile: %s\n", static_cast<int>(pattern.size()), pattern.data(), err.message.c_str());
            ++g_failed;
        }
        return re;
    };

    // Tied to the start, to the end: judged on the compiled pattern, so "^/a|/b$", which reads as
    // "starts with /a, or ends with /b", is tied to neither.
    struct Tie {
        const char* pattern;
        bool start, end;
    };
    for (const Tie& c : std::initializer_list<Tie>{
             {"^/a$", true, true},
             {"\\A/a\\z", true, true},
             {"^(?:/a|/b)$", true, true},
             {"^/old/.*$", true, true},
             {"^.*$", true, true},
             {"^/a.*?$", true, true},
             {"^(/[a-z]+)*/?$", true, true},
             {"(?i)^/API$", true, true},
             {"^(a$|b$)", true, true},
             {"^(?:a|b)c$|^d$", true, true},
             {"^$", true, true},
             {"^/((\\d)(?:-[\\w-]*)?)/.+\\.(jpe?g|png|webp|avif)$", true, true},
             {"^/a|/b$", false, false},
             {"/a", false, false},
             {"a*", false, false},
             {"x|^y$", false, false},
             {"^/a", true, false},
             {"^", true, false},
             {"^a$|^b", true, false},
             {"^(a|b$)", true, false},
             {"/a$", false, true},
             {"$", false, true},  // it matches at the end of any text, which is not its start
             {"(?:^|x)a$", false, true},
             {"\\.(?:css|js)$", false, true},
         }) {
        const linre::Regex re = compiled(c.pattern);
        if (re.anchored_start() != c.start || re.anchored_end() != c.end) {
            std::printf("FAIL /%s/: tied to the start %d and to the end %d, want %d and %d\n", c.pattern, re.anchored_start() ? 1 : 0,
                        re.anchored_end() ? 1 : 0, c.start ? 1 : 0, c.end ? 1 : 0);
            ++g_failed;
        }
    }

    // Whether some text that begins with these bytes matches.
    struct Begin {
        const char* pattern;
        const char* prefix;
        bool may;
    };
    for (const Begin& c : std::initializer_list<Begin>{
             // A rule for a request path: does any path, which begins with '/', match it?
             {"^[/]a$", "/", true},
             {"^\\x2Fa$", "/", true},
             {"^(?:/a|/b)$", "/", true},
             {"^.*$", "/", true},
             {"^.(.*)$", "/", true},
             {"^(?:abc)?/a$", "/", true},
             {"^(?:b)?/a$", "/", true},
             {"^(?:a|/a)$", "/", true},
             {"^a/(.*)$", "/", false},
             {"^[a-z]+$", "/", false},
             {"^$", "/", false},
             {"^images_ie/?([^/]+)\\.(jpe?g|png|gif)$", "/", false},  // a rule written for an .htaccess file
             // A rule beside a prefix: does it take anything below it?
             {"^/api/(.*)$", "/api/", true},
             {"^/api/(.*)$", "/api", true},
             {"^/api/(.*)$", "", true},
             {"^/api/(.*)$", "/blog/", false},
             {"^/api/(.*)$", "/apiculture", false},
             {"^/blog/(.*)$", "/api/", false},
             {"^/api(?:/(.*))?$", "/ap", true},
             {"^/api(?:/(.*))?$", "/api", true},
             {"^/api(?:/(.*))?$", "/api/products", true},
             {"^/api(?:/(.*))?$", "/apiculture", false},
             {"^/api(?:/(.*))?$", "/b", false},
             // A pattern that may match anywhere takes a text whatever it begins with.
             {"foo", "zzz", true},
             {"foo$", "zzz", true},
             {"a*", "zzz", true},
             {"^foo", "f", true},
             {"^foo", "foobar", true},
             {"^foo", "g", false},
             {"^foo$", "fo", true},
             {"^foo$", "foo", true},
             {"^foo$", "foox", false},
             // After "a" the first way waits for the text's end and then for a "b": nothing leads on
             // from there, though the table has a row for it.
             {"^a$b|^c$", "", true},
             {"^a$b|^c$", "c", true},
             {"^a$b|^c$", "a", false},
             {"^a$b|^c$", "cc", false},
             // Patterns no text matches.
             {"a^b", "", false},
             {"$a", "", false},
             {"$a", "a", false},
             {"(?i)^/API$", "/a", true},
             {"(?i)^/API$", "/Ap", true},
             {"(?i)^/API$", "/b", false},
             {"^/καφές/(\\d+)$", "/κ", true},
             {"^/καφές/(\\d+)$", "/καφές/1", true},
             {"^/καφές/(\\d+)$", "/καφές/x", false},
         }) {
        const linre::Regex re = compiled(c.pattern);
        CHECK(re.table_states() != 0);
        if (re.may_begin_with(c.prefix) != c.may) {
            std::printf("FAIL /%s/: a text that begins with \"%s\" %s match, want the other\n", c.pattern, c.prefix,
                        c.may ? "cannot" : "may");
            ++g_failed;
        }
    }

    // A table of thousands of rows, each asked whether it leads on.
    linre::Regex wide = compiled("^(?:a|b)*a(?:a|b){12}$");
    CHECK(wide.table_states() > 4000);
    CHECK(wide.may_begin_with("") && wide.may_begin_with("abba") && wide.may_begin_with(std::string(40, 'b')));
    CHECK(!wide.may_begin_with("c") && !wide.may_begin_with("abc") && !wide.may_begin_with(std::string(40, 'b') + "/"));

    // Held to the matcher itself: over a small alphabet, a text of up to four bytes may begin a
    // matching text exactly when one of its continuations by up to five bytes matches. (Each
    // pattern here that can still match does so within five more bytes.)
    std::vector<std::string> texts{""};
    std::vector<std::size_t> first_of_length{0};
    for (int length = 1; length <= 5; ++length) {
        first_of_length.push_back(texts.size());
        const std::size_t from = first_of_length[static_cast<std::size_t>(length) - 1], to = texts.size();
        for (std::size_t k = from; k < to; ++k)
            for (const char ch : {'/', 'a', 'b'}) texts.push_back(texts[k] + ch);
    }
    linre::Scratch scratch;
    for (const char* pattern : {"^/a$", "^(?:/a|/b)$", "^a/(.*)$", "^/a+b$", "^(?:ab)*/$", "a/b", "b$", "^$", "^a$b|^b$",
                                "^/(?:a|b){2}$", "^.(.*)$", "^[^/]+/a$", "^/a|/b$", "(?:^|/)ab$", "^(?:a|/a)b?$", "a^b",
                                "^(?:/[ab]+)*$", "^/(a|b/)*a$", "^(?i)/A/B$", "$", "^"}) {
        const linre::Regex re = compiled(pattern);
        CHECK(re.table_states() != 0);
        for (std::size_t p = 0; p < first_of_length[5]; ++p) {  // every text of up to four bytes
            bool want = false;
            for (std::size_t w = 0; w < texts.size() && !want; ++w) want = re.test(texts[p] + texts[w], scratch);
            if (re.may_begin_with(texts[p]) != want) {
                std::printf("FAIL /%s/: a text that begins with \"%s\" %s match, and the matcher says the other\n", pattern,
                            texts[p].c_str(), want ? "cannot" : "may");
                ++g_failed;
            }
        }
    }

    // takes_all: every text that begins with these bytes and goes on with bytes of a class
    // matches. A path holds no control character, which is the class a rule's check asks with.
    std::bitset<256> printable;
    for (unsigned b = 0x20; b < 256; ++b)
        if (b != 0x7f) printable.set(b);
    std::bitset<256> any;
    any.set();
    struct All {
        const char* pattern;
        const char* prefix;
        bool takes;
    };
    for (const All& c : std::initializer_list<All>{
             {"^/(.*)$", "/", true},
             {"^/.*$", "/", true},
             {"^.*$", "/", true},
             {"^.*$", "", true},
             {"^.(.*)$", "/", true},
             {"^/(?:x|.*)$", "/", true},
             {"^/(?:api|assets)(?:/.*)?$", "/", false},
             {"^/(?:api|assets)(?:/.*)?$", "/api/", true},
             {"^/(?:api|assets)(?:/.*)?$", "/api", false},  // "/apiculture"
             {"^/[^/]*$", "/", false},                      // a second slash
             {"^/a.*$", "/", false},
             {"^/a.*$", "/a", true},
             {"^/.*\\.php$", "/", false},
             {"^/.+$", "/", false},  // "/" itself
             {"^/.+$", "/x", true},
             {"^/(.*)$", "", false},  // a text that begins otherwise
             {"^/(.*)$", "a", false},
             {"(?i)^/A(.*)$", "/a", true},
             {"^/καφές/.*$", "/καφές/", true},
             {"^/καφές/.*$", "/καφέ", false},
             // Not tied to an end: a match anywhere in the text counts, as test() has it.
             {"/", "/", true},
             {"a", "/", false},
             {"", "", true},
             {"$", "x", true},
             {"a^b", "", false},
         }) {
        const linre::Regex re = compiled(c.pattern);
        CHECK(re.table_states() != 0);
        if (re.takes_all(c.prefix, printable) != c.takes) {
            std::printf("FAIL /%s/: %s text that begins with \"%s\" matches, want the other\n", c.pattern, c.takes ? "not every" : "every",
                        c.prefix);
            ++g_failed;
        }
    }
    // The class decides: a dot takes no line feed unless the pattern says so, and a class of no
    // byte leaves the prefix alone to be asked.
    CHECK(!compiled("^/(.*)$").takes_all("/", any) && compiled("(?s)^/(.*)$").takes_all("/", any));
    CHECK(compiled("^/a$").takes_all("/a", std::bitset<256>{}) && !compiled("^/a$").takes_all("/", std::bitset<256>{}));
    CHECK(wide.takes_all("", std::bitset<256>{}) == false && compiled("^(?:a|b)*$").takes_all("ab", std::bitset<256>{}.set('a').set('b')));
    CHECK(!compiled("^(?:a|b)*$").takes_all("ab", std::bitset<256>{}.set('a').set('c')));
    // Held to the matcher itself, over the alphabet of the texts above: a text of up to three
    // bytes begins only matching texts exactly when each of its continuations by up to five bytes
    // matches. (Each pattern here that some continuation fails does so within five bytes.)
    std::bitset<256> small;
    small.set('/').set('a').set('b');
    for (const char* pattern : {"^/a$", "^/.*$", "^.*$", "^/(a|b|/)*$", "^(?:/[ab]+)*$", "^/[ab]*(?:/.*)?$", "^.(.*)$", "^[^/]+/a$", "^/a|/b$", "a", "/",
                                "^(?:a|/a)b?$", "^/(?:a|b)(?:/.*)?$", "^/(?:a.*|b.*|/.*)?$", "$", "^", "a^b", "^/(?:[ab/]{0,3}|.{4,})$",
                                "^/(?:[ab/]{0,3}|.{5,})$"}) {
        const linre::Regex re = compiled(pattern);
        CHECK(re.table_states() != 0);
        for (std::size_t p = 0; p < first_of_length[4]; ++p) {  // every text of up to three bytes
            bool want = true;
            for (std::size_t w = 0; w < texts.size() && want; ++w) want = re.test(texts[p] + texts[w], scratch);
            if (re.takes_all(texts[p], small) != want) {
                std::printf("FAIL /%s/: %s text that begins with \"%s\" matches, and the matcher says the other\n", pattern,
                            want ? "not every" : "every", texts[p].c_str());
                ++g_failed;
            }
        }
    }

    // takes_some: some text that begins with these bytes and goes on with bytes of a class matches.
    // A path holds no control character: a pattern that needs one matches no path.
    struct Some {
        const char* pattern;
        const char* prefix;
        bool some;
    };
    for (const Some& c : std::initializer_list<Some>{
             {"^/(.*)$", "/", true},
             {"^/c\x01(.*)$", "/", false},
             {"^/c\x01(.*)$", "/c", false},
             {"^/c\x01(.*)$", "/c\x01", true},  // the prefix is not held to the class
             {"^/a\\nb$", "/", false},
             {"^/[\\x00-\\x1f]+$", "/", false},
             {"^/(?:a|b)\\x7f$", "/", false},
             {"^/a(?:\\x01|b)$", "/", true},
             {"^/a(?:\\x01|b)$", "/ab", true},
             {"^/a(?:\\x01|b)$", "/ac", false},
             {"(?s)^/(.*)$", "/", true},
             {"^/[^\\n]*$", "/", true},
             {"^/a$", "/", true},
             {"^/a$", "/b", false},
             {"^a$", "/", false},
             {"^/(?:a\\x01|b\\x02)(?:x|y)*$", "/", false},  // a loop past the control character changes nothing
             {"^/a(?:\\x01|x*)*b$", "/", true},
             {"a^b", "", false},
             {"", "", true},
             {"\\x01", "/", false},  // not tied to the start: still needs the byte somewhere
         }) {
        const linre::Regex re = compiled(c.pattern);
        CHECK(re.table_states() != 0);
        if (re.takes_some(c.prefix, printable) != c.some) {
            std::printf("FAIL /%s/: %s text that begins with \"%s\" matches, want the other\n", c.pattern, c.some ? "no" : "some", c.prefix);
            ++g_failed;
        }
    }
    CHECK(compiled("^/c\x01(.*)$").takes_some("/", any) && !compiled("^/c\x01(.*)$").takes_some("/", printable));
    CHECK(compiled("^/a$").takes_some("/a", std::bitset<256>{}) && !compiled("^/a$").takes_some("/", std::bitset<256>{}));
    // Held to the matcher, over the texts above: some continuation over the small alphabet matches
    // exactly when a continuation of up to five bytes does (each pattern here that can match does so
    // within five bytes).
    for (const char* pattern : {"^/a$", "^(?:/a|/b)$", "^a/(.*)$", "^/a+b$", "^(?:ab)*/$", "a/b", "b$", "^$", "^a$b|^b$", "^/(?:a|b){2}$", "^.(.*)$",
                                "^[^/]+/a$", "^/a|/b$", "(?:^|/)ab$", "^(?:a|/a)b?$", "a^b", "^(?:/[ab]+)*$", "^/(a|b/)*a$", "^(?i)/A/B$", "$", "^",
                                "^/(?:a|\\x01)b$", "^/[^ab]$"}) {
        const linre::Regex re = compiled(pattern);
        CHECK(re.table_states() != 0);
        for (std::size_t p = 0; p < first_of_length[4]; ++p) {  // every text of up to three bytes
            bool want = false;
            for (std::size_t w = 0; w < texts.size() && !want; ++w) want = re.test(texts[p] + texts[w], scratch);
            if (re.takes_some(texts[p], small) != want) {
                std::printf("FAIL /%s/: %s text that begins with \"%s\" matches, and the matcher says the other\n", pattern, want ? "some" : "no",
                            texts[p].c_str());
                ++g_failed;
            }
        }
    }

    // lead: the bytes every match shares, whether one is those bytes alone, and the bytes a longer
    // one goes on with; among texts that begin with a prefix and go on with bytes of a class.
    struct Shared {
        const char* pattern;
        const char* prefix;
        const char* bytes;
        bool ends;
        const char* next;  // every byte a longer match goes on with, or "any" for the whole class
    };
    for (const Shared& c : std::initializer_list<Shared>{
             {"^/old/(.*)$", "/", "/old/", true, "any"},
             {"^/old/(\\d+)$", "/", "/old/", false, "0123456789"},
             {"^/old(?:/.*)?$", "/", "/old", true, "/"},
             {"^/old(?:/(.*))?$", "/", "/old", true, "/"},
             {"^/old/?$", "/", "/old", true, "/"},
             {"^/old$", "/", "/old", true, ""},
             {"^/old.*$", "/", "/old", true, "any"},
             {"^/(?:old|older)/(.*)$", "/", "/old", false, "/e"},
             {"^/(?:abc|abd)$", "/", "/ab", false, "cd"},
             {"(?i)^/old/(.*)$", "/", "/", false, "Oo"},
             {"^/old\\x01(.*)$", "/", "/", false, ""},          // no path matches
             {"^/old(?:\\x01|/)(.*)$", "/", "/old/", true, "any"},  // the control character is no path's
             {"^/a+$", "/", "/a", true, "a"},
             {"^/(?:a|b)/x$", "/", "/", false, "ab"},
             {"^/[a]/x$", "/", "/a/x", true, ""},
             {"^/καφές/.*$", "/", "/καφές/", true, "any"},
             {"^/old/(.*)$", "/old/x", "/old/x", true, "any"},
             {"^/old/(.*)$", "/new", "/new", false, ""},
             {"^a$", "/", "/", false, ""},
             {".*", "/", "/", true, "any"},  // not tied to an end: every text matches
         }) {
        const linre::Regex re = compiled(c.pattern);
        CHECK(re.table_states() != 0);
        std::bitset<256> next;
        if (std::string_view(c.next) == "any") next = printable;
        else
            for (const char ch : std::string_view(c.next)) next.set(static_cast<unsigned char>(ch));
        const linre::Regex::Lead lead = re.lead(c.prefix, printable);
        if (lead.bytes != c.bytes || lead.ends != c.ends || lead.next != next) {
            std::printf("FAIL /%s/ from \"%s\": lead \"%s\" ends %d, %zu bytes go on; want \"%s\" ends %d, %zu\n", c.pattern, c.prefix, lead.bytes.c_str(),
                        lead.ends, lead.next.count(), c.bytes, c.ends, next.count());
            ++g_failed;
        }
    }
    // Held to the matcher over the texts above: the matches of up to five more bytes after each text
    // of up to three, their longest shared start, whether it matches, and the bytes after it in the
    // longer ones (each pattern here that matches past five more bytes matches within them too).
    for (const char* pattern : {"^/a$", "^(?:/a|/b)$", "^a/(.*)$", "^/a+b$", "^(?:ab)*/$", "a/b", "b$", "^$", "^/(?:a|b){2}$", "^.(.*)$", "^[^/]+/a$",
                                "^/a|/b$", "(?:^|/)ab$", "^(?:a|/a)b?$", "a^b", "^(?:/[ab]+)*$", "^/(a|b/)*a$", "^(?i)/A/B$", "$", "^", "^/ab(?:/.*)?$",
                                "^/ab/?$", "^/a/(?:a|b)$", "^/(?:a|\\x01)b$"}) {
        const linre::Regex re = compiled(pattern);
        CHECK(re.table_states() != 0);
        for (std::size_t p = 0; p < first_of_length[4]; ++p) {
            std::vector<std::string> matches;
            for (const std::string& w : texts)
                if (re.test(texts[p] + w, scratch)) matches.push_back(texts[p] + w);
            linre::Regex::Lead want{texts[p], false, {}};
            if (!matches.empty()) {
                want.bytes = matches[0];
                for (const std::string& m : matches) {
                    std::size_t k = 0;
                    while (k < want.bytes.size() && k < m.size() && want.bytes[k] == m[k]) ++k;
                    want.bytes.resize(k);
                }
                for (const std::string& m : matches) {
                    if (m.size() == want.bytes.size()) want.ends = true;
                    else want.next.set(static_cast<unsigned char>(m[want.bytes.size()]));
                }
            }
            const linre::Regex::Lead lead = re.lead(texts[p], small);
            if (lead.bytes != want.bytes || lead.ends != want.ends || lead.next != want.next) {
                std::printf("FAIL /%s/ from \"%s\": lead \"%s\" ends %d, and the matcher says \"%s\" ends %d\n", pattern, texts[p].c_str(), lead.bytes.c_str(),
                            lead.ends, want.bytes.c_str(), want.ends);
                ++g_failed;
            }
        }
    }

    // Without its table a pattern does not know: it says "may", which says nothing. Where its
    // matches begin and end it knows all the same.
    linre::Options no_table;
    no_table.limits.table_cells = 0;
    const linre::Regex blind = compiled("^a$", no_table);
    CHECK(blind.table_states() == 0 && blind.may_begin_with("zzz") && blind.may_begin_with(""));
    CHECK(!compiled("^.*$", no_table).takes_all("", any) && !linre::Regex{}.takes_all("", any));
    CHECK(compiled("^\x01$", no_table).takes_some("/", printable) && !linre::Regex{}.takes_some("", any));
    const linre::Regex::Lead unknown = compiled("^/a$", no_table).lead("/", printable), nothing = linre::Regex{}.lead("/", printable);
    CHECK(unknown.bytes == "/" && unknown.ends && unknown.next == printable && nothing.bytes == "/" && !nothing.ends && nothing.next.none());
    CHECK(blind.anchored_start() && blind.anchored_end());
    CHECK(!compiled("a", no_table).anchored_start() && !compiled("a", no_table).anchored_end());
    // A pattern not compiled matches nothing and says nothing.
    const linre::Regex none;
    CHECK(!none.anchored_start() && !none.anchored_end() && !none.may_begin_with("") && !none.may_begin_with("/"));
}

void test_no_allocation() {
    const char* const patterns[] = {"^/(\\d)(-[\\w-]+)?/.+\\.jpg$", "(?:a|b)*a(?:a|b){15}", "(a+)+b", "\\.(?:css|js)$"};
    const std::string texts[] = {"/1-large_default/blue-shirt.jpg", "/index.php", std::string(9000, 'a') + "b",
                                 "bbab" + std::string(16, 'b'), "/a/b.css", ""};
    linre::Scratch scratch;
    std::vector<linre::Regex> compiled;
    for (const char* p : patterns) {
        linre::Regex re;
        linre::Error err;
        CHECK(linre::Regex::compile(p, {}, re, err));
        re.prepare(scratch);
        compiled.push_back(re);
    }
    linre::Span g[4];
    const long before = g_allocations;
    int matches = 0;
    for (const linre::Regex& re : compiled) {
        for (const std::string& t : texts) {
            matches += re.test(t, scratch) ? 1 : 0;
            matches += re.match(t, g, scratch) ? 1 : 0;
            for (const linre::Engine e : {linre::Engine::table, linre::Engine::backtrack, linre::Engine::pike, linre::Engine::walk})
                matches += re.probe(e, t, g, scratch) > 0 ? 1 : 0;
        }
    }
    CHECK(g_allocations == before);
    CHECK(matches > 0);

    const linre::Set set = linre::Set::join(compiled);
    CHECK(!set.joined() && set.passes() == 3);  // the second pattern has no table of its own, so it stands between the others
    const linre::Set small = linre::Set::join(std::span<const linre::Regex>(compiled).last(2));
    CHECK(small.joined());
    set.prepare(scratch);
    small.prepare(scratch);
    const long before_sets = g_allocations;
    for (const std::string& t : texts) {
        matches += set.first(t, scratch) != linre::Set::none ? 1 : 0;
        matches += set.match(t, g, scratch) != linre::Set::none ? 1 : 0;
        matches += small.first(t, scratch) != linre::Set::none ? 1 : 0;
        matches += small.match(t, g, scratch) != linre::Set::none ? 1 : 0;
    }
    CHECK(g_allocations == before_sets);
    CHECK(scratch.memory() > 0 && scratch.memory() < 1024 * 1024);
}

// The fuzzer's seeds and what it found, each through the fuzzer's own check (tests/check.hpp),
// which aborts on a disagreement between the matchers.
void test_corpus() {
    int files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(LINRE_CORPUS_DIR)) {
        std::ifstream in(entry.path(), std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        linre_check::any(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
        ++files;
    }
    CHECK(files >= 28);
}

}  // namespace

// Every allocation of the program is counted, so a match can be shown to make none.
void* operator new(std::size_t size) {
    ++g_allocations;
    if (void* p = std::malloc(size == 0 ? 1 : size)) return p;
    throw std::bad_alloc();
}
// The pair is malloc and free on both sides; GCC, seeing the two inlined into one caller, takes the
// free for a mismatch.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

int main() {
    test_matching();
    test_group_api();
    test_memory();
    test_refusals();
    test_limits();
    test_linear_time();
    test_walk();
    test_set();
    test_every_text();
    test_no_allocation();
    test_corpus();
    if (g_failed != 0) {
        std::printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    std::printf("linre: all checks passed\n");
    return 0;
}
