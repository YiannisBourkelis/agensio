// linre measured against RE2, PCRE2 (interpreted, as nginx and Apache httpd run it by default, and
// with its JIT) and the standard library's std::regex, on the rules and paths a web server sees:
// nanoseconds a call and heap allocations a call, as a Markdown table on stdout, after it what
// compiling a pattern costs and what the compiled pattern holds, and last what a pattern says of
// every text (tied to the start, to the end, may begin with these bytes) and what asking costs.
//
//   taskset -c 3 linre_bench            every row
//   taskset -c 3 linre_bench --quick    shorter samples
//
// Each cell is the fastest of nine samples of at least 20 ms each: the least disturbed one. "whether"
// asks only if the text matches; "groups" asks for the match and every group, which is what a
// rewrite needs. PCRE2 always records groups, so its two columns are one measurement. A row of
// several rules asks them in order until one matches; its "set" columns ask them as one
// (linre::Set, RE2::Set, which says which rules match and records no groups).
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <new>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

#include <re2/re2.h>
#include <re2/set.h>
#ifdef LINRE_BENCH_PCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#include "linre.hpp"

namespace {

long g_allocations = 0;
volatile unsigned long g_sink = 0;
bool g_quick = false;

struct Cell {
    double ns = -1;      // a call; below 0: not measured
    double allocs = 0;   // a call
    std::string note;
};

// The fastest of the samples: `call` run in a loop long enough to time, its result kept.
Cell measure(const std::function<int()>& call) {
    using clock = std::chrono::steady_clock;
    const double want_ns = g_quick ? 2e6 : 2e7;
    unsigned long n = 1;
    for (;;) {  // how many calls fill a sample
        const auto t0 = clock::now();
        for (unsigned long k = 0; k < n; ++k) g_sink = g_sink + static_cast<unsigned long>(call());
        const double ns = std::chrono::duration<double, std::nano>(clock::now() - t0).count();
        if (ns >= want_ns || n >= (1ul << 30)) break;
        n = ns < want_ns / 100 ? n * 10 : n * 2;
    }
    Cell c;
    c.ns = 1e300;
    for (int sample = 0; sample < (g_quick ? 3 : 9); ++sample) {
        const long a0 = g_allocations;
        const auto t0 = clock::now();
        for (unsigned long k = 0; k < n; ++k) g_sink = g_sink + static_cast<unsigned long>(call());
        const double ns = std::chrono::duration<double, std::nano>(clock::now() - t0).count() / static_cast<double>(n);
        if (ns < c.ns) c.ns = ns;
        c.allocs = static_cast<double>(g_allocations - a0) / static_cast<double>(n);
    }
    return c;
}

std::string show(const Cell& c) {
    if (c.ns < 0) return c.note.empty() ? "-" : c.note;
    char b[64];
    if (c.ns >= 1e6) std::snprintf(b, sizeof b, "%.1f ms", c.ns / 1e6);
    else if (c.ns >= 1e4) std::snprintf(b, sizeof b, "%.1f us", c.ns / 1e3);
    else std::snprintf(b, sizeof b, "%.1f", c.ns);
    std::string out = b;
    if (c.allocs >= 0.5) {
        std::snprintf(b, sizeof b, " (%.0f a)", c.allocs);
        out += b;
    }
    if (!c.note.empty()) out += ", " + c.note;  // a timed call that ended without an answer
    return out;
}

struct Row {
    std::string label;
    std::vector<std::string> patterns;  // tried in order: the first that matches decides
    std::string text;
    bool slow = false;  // a text that stalls a backtracking matcher: those are timed once
};

#ifdef LINRE_BENCH_PCRE2
struct Pcre {
    pcre2_code* code = nullptr;
    pcre2_match_data* data = nullptr;
    bool jit = false;
};
#endif

void run(const Row& row) {
    const std::size_t count = row.patterns.size();
    const std::string& text = row.text;
    Cell cells[11];  // linre whether, groups; RE2 whether, groups; PCRE2, PCRE2 JIT; std::regex whether, groups; linre set, set groups; RE2 set
    bool expect = false;

    {  // linre
        std::vector<linre::Regex> res(count);
        linre::Scratch scratch;
        linre::Error err;
        for (std::size_t k = 0; k < count; ++k) {
            if (!linre::Regex::compile(row.patterns[k], {}, res[k], err)) {
                std::fprintf(stderr, "linre refuses %s: %s\n", row.patterns[k].c_str(), err.message.c_str());
                std::exit(1);
            }
            res[k].prepare(scratch);
        }
        for (const linre::Regex& re : res) expect = expect || re.test(text, scratch);
        cells[0] = measure([&] {
            for (const linre::Regex& re : res)
                if (re.test(text, scratch)) return 1;
            return 0;
        });
        linre::Span g[16];
        cells[1] = measure([&] {
            for (const linre::Regex& re : res)
                if (re.match(text, g, scratch)) return static_cast<int>(g[0].end);
            return 0;
        });
        if (count > 1) {
            const linre::Set set = linre::Set::join(res);
            set.prepare(scratch);
            cells[8] = measure([&] { return set.first(text, scratch) != linre::Set::none ? 1 : 0; });
            cells[9] = measure([&] { return set.match(text, g, scratch) != linre::Set::none ? static_cast<int>(g[0].end) : 0; });
        }
    }
    {  // RE2
        RE2::Options opt;
        opt.set_encoding(RE2::Options::EncodingLatin1);
        opt.set_log_errors(false);
        std::vector<std::unique_ptr<RE2>> res;
        for (const std::string& p : row.patterns) res.push_back(std::make_unique<RE2>(p, opt));
        for (int warm = 0; warm < 3; ++warm)
            for (const auto& re : res) re->Match(text, 0, text.size(), RE2::UNANCHORED, nullptr, 0);
        cells[2] = measure([&] {
            for (const auto& re : res)
                if (re->Match(text, 0, text.size(), RE2::UNANCHORED, nullptr, 0)) return 1;
            return 0;
        });
        re2::StringPiece g[16];
        cells[3] = measure([&] {
            for (const auto& re : res)
                if (re->Match(text, 0, text.size(), RE2::UNANCHORED, g, 1 + re->NumberOfCapturingGroups())) return static_cast<int>(g[0].size());
            return 0;
        });
        if (count > 1) {
            RE2::Set set(opt, RE2::UNANCHORED);
            for (const std::string& p : row.patterns) set.Add(p, nullptr);
            set.Compile();
            std::vector<int> which;
            which.reserve(count);
            for (int warm = 0; warm < 3; ++warm) set.Match(text, &which);
            cells[10] = measure([&] {
                which.clear();
                if (!set.Match(text, &which)) return 0;
                int low = which[0];
                for (const int k : which) low = k < low ? k : low;
                return 1 + low;
            });
        }
    }
#ifdef LINRE_BENCH_PCRE2
    for (const bool jit : {false, true}) {
        std::vector<Pcre> res;
        for (const std::string& p : row.patterns) {
            int code = 0;
            PCRE2_SIZE at = 0;
            Pcre r;
            r.code = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(p.data()), p.size(), 0, &code, &at, nullptr);
            if (r.code == nullptr) {
                std::fprintf(stderr, "PCRE2 refuses %s\n", p.c_str());
                std::exit(1);
            }
            r.jit = jit && pcre2_jit_compile(r.code, PCRE2_JIT_COMPLETE) == 0;
            r.data = pcre2_match_data_create_from_pattern(r.code, nullptr);
            res.push_back(r);
        }
        const auto call = [&] {
            for (const Pcre& r : res) {
                const int rc = r.jit ? pcre2_jit_match(r.code, reinterpret_cast<PCRE2_SPTR>(text.data()), text.size(), 0, 0, r.data, nullptr)
                                     : pcre2_match(r.code, reinterpret_cast<PCRE2_SPTR>(text.data()), text.size(), 0, 0, r.data, nullptr);
                if (rc >= 0) return 1;
                if (rc != PCRE2_ERROR_NOMATCH) return 2;  // its match limit: gave up
            }
            return 0;
        };
        Cell& c = cells[jit ? 5 : 4];
        if (row.slow) {
            const auto t0 = std::chrono::steady_clock::now();
            const int rc = call();
            c.ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count();
            if (rc == 2) c.note = "gave up";
        } else {
            c = measure(call);
        }
        if (!res.empty() && jit && !res[0].jit) c = Cell{-1, 0, "no JIT"};
        for (const Pcre& r : res) {
            pcre2_match_data_free(r.data);
            pcre2_code_free(r.code);
        }
    }
#endif
    {  // std::regex
        std::vector<std::regex> res;
        bool ok = true;
        try {
            for (const std::string& p : row.patterns) res.emplace_back(p, std::regex::ECMAScript | std::regex::optimize);
        } catch (const std::regex_error&) {
            ok = false;
        }
        if (!ok) {
            cells[6].note = cells[7].note = "refuses";
        } else if (row.slow) {
            const auto t0 = std::chrono::steady_clock::now();
            int found = 0;
            for (const std::regex& re : res) found += std::regex_search(text, re) ? 1 : 0;
            g_sink = g_sink + static_cast<unsigned long>(found);
            cells[6].ns = cells[7].ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count();
        } else {
            cells[6] = measure([&] {
                for (const std::regex& re : res)
                    if (std::regex_search(text, re)) return 1;
                return 0;
            });
            std::smatch m;
            cells[7] = measure([&] {
                for (const std::regex& re : res)
                    if (std::regex_search(text, m, re)) return static_cast<int>(m.length(0));
                return 0;
            });
        }
    }
    std::printf("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", row.label.c_str(), expect ? "yes" : "no",
                show(cells[0]).c_str(), show(cells[1]).c_str(), show(cells[8]).c_str(), show(cells[9]).c_str(), show(cells[2]).c_str(),
                show(cells[3]).c_str(), show(cells[10]).c_str(), show(cells[4]).c_str(), show(cells[5]).c_str(), show(cells[6]).c_str(),
                show(cells[7]).c_str());
    std::fflush(stdout);
}

// The patterns of the two tables that follow the calls: rules of the kind a site writes, then one
// with a long program and the two textbook ones whose table doubles with every repeat.
const char* const kLoadPatterns[] = {
    R"(^/(\d)(-[\w-]+)?/.+\.jpg$)",
    R"(^/blog/(\d{4})/(\d{2})/([^/]+)/?$)",
    R"(\.(?:css|js|png|jpg|gif|svg|woff2)$)",
    R"((?:wp-login|xmlrpc)\.php)",
    R"(^/api/?(.*)$)",
    R"((?i)^/(?:index|home|default)\.(?:php|html?)$)",
    R"(^/[a-z]{1,500}$)",
    R"((?:a|b)*a(?:a|b){12})",
    R"((?:a|b)*a(?:a|b){15})",
};

// What a pattern costs before its first match: compiling it (once, when the configuration loads)
// and what it then holds.
void compile_costs(const std::vector<std::string>& shop) {
    std::printf("\n| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |\n|---|---|---|---|---|---|\n");
    for (const char* p : kLoadPatterns) {
        linre::Regex re;
        linre::Error err;
        const Cell c = measure([&] { return linre::Regex::compile(p, {}, re, err) ? 1 : 0; });
        std::printf("| `%s` | %u | %s | %s | %zu | %.1f us |\n", p, re.program_size(),
                    re.table_states() != 0 ? std::to_string(re.table_states()).c_str() : "none", re.walks() ? "yes" : "no", re.memory(),
                    c.ns / 1e3);
        std::fflush(stdout);
    }
    std::vector<linre::Regex> rules(shop.size());
    linre::Error err;
    std::size_t held = 0;
    for (std::size_t k = 0; k < shop.size(); ++k) {
        linre::Regex::compile(shop[k], {}, rules[k], err);
        held += rules[k].memory();
    }
    linre::Set set;
    const Cell c = measure([&] {
        set = linre::Set::join(rules);
        return static_cast<int>(set.passes());
    });
    std::printf("| the eleven shop rules, joined (beyond the rules' own %zu bytes) | - | %u in %zu table(s) | - | %zu | %.1f us |\n", held,
                set.table_states(), set.passes(), set.memory(), c.ns / 1e3);
}

// What the checks of a rule ask of a compiled pattern when the configuration loads, and what asking
// costs: the two ties are flags kept at compile, may_begin_with() one lookup a byte of the prefix
// in the match table and then one bit. The 64-byte prefix is a slash and 63 letters, which the
// patterns that take any path read to its end.
void says_costs() {
    std::printf("\n| pattern | tied to the start | tied to the end | may begin with `/` | the two ties | may_begin_with, 1 byte | may_begin_with, 64 "
                "bytes |\n|---|---|---|---|---|---|---|\n");
    const std::string longer = "/" + std::string(63, 'a');
    for (const char* p : kLoadPatterns) {
        linre::Regex re;
        linre::Error err;
        if (!linre::Regex::compile(p, {}, re, err)) continue;
        const Cell ties = measure([&] { return (re.anchored_start() ? 1 : 0) + (re.anchored_end() ? 2 : 0); });
        const Cell one = measure([&] { return re.may_begin_with("/") ? 1 : 0; });
        const Cell many = measure([&] { return re.may_begin_with(longer) ? 1 : 0; });
        std::printf("| `%s` | %s | %s | %s | %.1f | %.1f | %.1f |\n", p, re.anchored_start() ? "yes" : "no", re.anchored_end() ? "yes" : "no",
                    re.table_states() == 0 ? "not known (no table)" : re.may_begin_with("/") ? "yes" : "no", ties.ns, one.ns, many.ns);
        std::fflush(stdout);
    }
}

}  // namespace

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

int main(int argc, char** argv) {
    g_quick = argc > 1 && std::strcmp(argv[1], "--quick") == 0;
    const std::string image = R"(^/(\d)(-[\w-]+)?/.+\.jpg$)";
    // PrestaShop's friendly-URL rules for an nginx server, in its documentation's order: product
    // images by the digits of their id, category images, then the API and the two front controllers.
    const std::vector<std::string> shop = {
        R"(^/(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/(\d)(\d)(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$)",
        R"(^/c/([\w.-]+)/.+\.jpg$)",
        R"(^/c/(\d+)(-[\w.-]+)/.+\.jpg$)",
        R"(^/api/?(.*)$)",
    };
    const std::string long_tail = "/1-large_default/" + std::string(2000, 'x');
    const std::vector<Row> rows = {
        {"image rule, a product image", {image}, "/1-large_default/blue-shirt.jpg"},
        {"image rule, a page", {image}, "/index.php"},
        {"image rule, another ending", {image}, "/1-large_default/blue-shirt.png"},
        {"image rule, 2 KB image path", {image}, long_tail + ".jpg"},
        {"image rule, 2 KB other path", {image}, long_tail + ".png"},
        {"blog rule, a post", {R"(^/blog/(\d{4})/(\d{2})/([^/]+)/?$)"}, "/blog/2026/12/hello-world/"},
        {"blog rule, a page", {R"(^/blog/(\d{4})/(\d{2})/([^/]+)/?$)"}, "/products/blue-shirt"},
        {"endings, a script", {R"(\.(?:css|js|png|jpg|gif|svg|woff2)$)"}, "/assets/build/app.min.js"},
        {"endings, a page", {R"(\.(?:css|js|png|jpg|gif|svg|woff2)$)"}, "/products/blue-shirt"},
        {"anywhere in the path, absent", {R"((?:wp-login|xmlrpc)\.php)"}, "/products/category/blue-shirt-with-a-long-name/reviews"},
        {"anywhere in the path, present", {R"((?:wp-login|xmlrpc)\.php)"}, "/blog/wp-login.php"},
        {"eleven shop rules, a page", shop, "/index.php"},
        {"eleven shop rules, a product page", shop, "/men/1-hummingbird-printed-t-shirt.html"},
        {"eleven shop rules, a 1-digit image", shop, "/2-home_default/hummingbird-printed-t-shirt.jpg"},
        {"eleven shop rules, a 5-digit image", shop, "/12345-home_default/hummingbird-printed-t-shirt.jpg"},
        {"eleven shop rules, the API", shop, "/api/products/12"},
        {"(a|aa)*b, 28 a's", {"(a|aa)*b"}, std::string(28, 'a'), true},
        {"(\\w|-)*\\.jpg, 2,000 a's", {R"((\w|-)*\.jpg)"}, std::string(2000, 'a'), true},
        {"^(a+)+$, 24 a's and a !", {"^(a+)+$"}, std::string(24, 'a') + "!", true},
    };
    std::printf("| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | "
                "PCRE2 JIT | std::regex whether | std::regex groups |\n");
    std::printf("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for (const Row& row : rows) run(row);
    compile_costs(shop);
    says_costs();
    return 0;
}
