// What agensio's own path matchers cost beside the same rules written as regular expressions and
// matched by linre (lib/linre): the question behind a `[[site.rewrite]]` with patterns. Nothing here
// is on the request path; the program only measures.
//
//   taskset -c 3 build/agensio_bench_regex            every table
//   taskset -c 3 build/agensio_bench_regex --quick    shorter samples
//
// Each cell is nanoseconds a call, the fastest of nine samples of at least 20 ms (the least
// disturbed one), with heap allocations a call where there are any. Three ways to ask a list of
// rules about one path:
//   - agensio's matcher as the dispatcher calls it: refuse::match over a RefuseSet (bucketed by a
//     segment's last byte and by the first segment), redirect::match over a RedirectSet (exact
//     rules by hash, prefix rules behind a first-byte bitmap);
//   - the rules as regular expressions, each asked in turn until one matches (what nginx does with
//     a list of regex locations or rewrites);
//   - the same expressions joined into one linre::Set: one pass over the path whatever their number
//     where one table holds them all, and one pass a part where the list had to be cut.
// Every row first checks that the three agree on whether the path is taken.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "core/redirect.hpp"
#include "core/refuse.hpp"
#include "linre.hpp"

using namespace agensio;

namespace {

long g_allocations = 0;
volatile unsigned long g_sink = 0;
bool g_quick = false;

struct Cell {
    double ns = -1;
    double allocs = 0;
    std::string note;
};

Cell measure(const std::function<int()>& call) {
    using clock = std::chrono::steady_clock;
    const double want_ns = g_quick ? 2e6 : 2e7;
    unsigned long n = 1;
    for (;;) {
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
    if (c.ns >= 1e4) std::snprintf(b, sizeof b, "%.1f us", c.ns / 1e3);
    else std::snprintf(b, sizeof b, "%.1f", c.ns);
    std::string out = b;
    if (c.allocs >= 0.5) {
        std::snprintf(b, sizeof b, " (%.0f a)", c.allocs);
        out += b;
    }
    return out;
}

[[noreturn]] void die(const std::string& what) {
    std::fprintf(stderr, "bench_regex: %s\n", what.c_str());
    std::exit(1);
}

double ms_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

// A literal as a regular expression.
std::string as_literal(std::string_view s) {
    std::string out;
    for (const char c : s) {
        if (std::strchr("\\.+*?()[]{}|^$", c) != nullptr) out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

linre::Regex compile(const std::string& pattern, bool fold) {
    linre::Regex re;
    linre::Error err;
    linre::Options options;
    options.case_insensitive = fold;
    if (!linre::Regex::compile(pattern, options, re, err)) die("linre refuses " + pattern + ": " + err.message);
    return re;
}

// ------------------------------------------------------------------------------- refused paths

// One `refuse` pattern as the regular expression that refuses the same paths (core/refuse.hpp):
// a segment's '*' is any run within the segment, a segment's trailing dots are ignored, a pattern
// from the root holds from the path's start, a name holds in any directory, "**" is any number of
// directories, and what a pattern matches is refused with everything below it. Case is ignored by
// the option the expression is compiled with.
std::string refuse_as_regex(std::string_view text) {
    const bool anchored = text.front() == '/';
    if (anchored) text.remove_prefix(1);
    if (text.back() == '/') text.remove_suffix(1);
    std::string out = anchored ? "^" : "";
    for (std::size_t from = 0;;) {
        const std::size_t slash = text.find('/', from);
        const std::string_view seg = text.substr(from, slash == std::string_view::npos ? std::string_view::npos : slash - from);
        if (seg == "**") {
            out += "(?:/[^/]+)*";
        } else {
            out += "/";
            for (std::size_t at = 0;;) {
                const std::size_t star = seg.find('*', at);
                out += as_literal(seg.substr(at, star == std::string_view::npos ? std::string_view::npos : star - at));
                if (star == std::string_view::npos) break;
                out += "[^/]*";
                at = star + 1;
            }
            out += "\\.*";
        }
        if (slash == std::string_view::npos) break;
        from = slash + 1;
    }
    return out + "(?:/|$)";
}

// The 48 patterns TYPO3's documentation lists for a server (the `refuse` row of bench/ab.sh -A).
const char* const kTypo3[] = {
    "composer.json", "composer.lock", "flexform*.xml", "locallang*.xml", "locallang*.xlf", "ext_conf_template.txt",
    "ext_typoscript_*.txt", "*.bak", "*.conf", "*.cnf", "*.cfg", "*.yaml", "*.yml", "*.ts", "*.typoscript",
    "*.tsconfig", "*.dist", "*.fla", "*.inc", "*.ini", "*.log", "*.sh", "*.sql", "*.sqlite", "_recycler_/", "_temp_/",
    "/fileadmin/templates/**/*.txt", "/vendor/", "/typo3_src/", "/typo3temp/var/",
    "/typo3conf/ext/*/Configuration/", "/typo3conf/ext/*/Resources/Private/", "/typo3conf/ext/*/Tests/",
    "/typo3conf/ext/*/Test/", "/typo3conf/ext/*/docs/", "/typo3conf/ext/*/doc/",
    "/typo3/sysext/*/Configuration/", "/typo3/sysext/*/Resources/Private/", "/typo3/sysext/*/Tests/",
    "/typo3/sysext/*/Test/", "/typo3/sysext/*/docs/", "/typo3/sysext/*/doc/",
    "/typo3/ext/*/Configuration/", "/typo3/ext/*/Resources/Private/", "/typo3/ext/*/Tests/",
    "/typo3/ext/*/Test/", "/typo3/ext/*/docs/", "/typo3/ext/*/doc/"};

void refused_paths() {
    RefuseSet typed;
    std::vector<linre::Regex> rules;
    for (const char* text : kTypo3) {
        RefusePattern p;
        if (const std::string why = refuse::compile(text, p); !why.empty()) die(why);
        typed.patterns.push_back(std::move(p));
        rules.push_back(compile(refuse_as_regex(text), true));
    }
    refuse::index(typed);
    const auto t0 = std::chrono::steady_clock::now();
    const linre::Set set = linre::Set::join(rules);
    const double join_ms = ms_since(t0);
    linre::Scratch scratch;
    set.prepare(scratch);
    std::size_t own = 0;
    for (const linre::Regex& re : rules) own += re.memory();

    std::printf("### Refused paths: TYPO3's 48 patterns\n\n");
    std::printf("`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The "
                "expressions hold %zu KB compiled; the set is %zu part(s), %u rows, %zu KB, built in %.1f ms.\n\n",
                own / 1024, set.passes(), set.table_states(), set.memory() / 1024, join_ms);
    std::printf("| path | refused | refuse::match | linre, each in turn | linre, as one set |\n|---|---|---|---|---|\n");
    const char* const paths[] = {
        "/",
        "/index.php",
        "/fileadmin/user_upload/images/photo-2026.jpg",
        "/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg",
        "/typo3conf/ext/news/Resources/Public/Css/news-basic.css",
        "/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js",
        "/typo3conf/ext/news/Resources/Private/Templates/News/List.html",
        "/vendor/autoload.php",
        "/config/system/settings.yaml",
        "/fileadmin/templates/site/setup/main.txt",
    };
    for (const std::string_view path : paths) {
        const bool want = refuse::match(typed, path) != nullptr;
        bool turn = false;
        for (const linre::Regex& re : rules) turn = turn || re.test(path, scratch);
        if (turn != want || (set.first(path, scratch) != linre::Set::none) != want) die("the matchers disagree on " + std::string(path));
        const Cell a = measure([&] { return refuse::match(typed, path) != nullptr ? 1 : 0; });
        const Cell b = measure([&] {
            for (const linre::Regex& re : rules)
                if (re.test(path, scratch)) return 1;
            return 0;
        });
        const Cell c = measure([&] { return set.first(path, scratch) != linre::Set::none ? 1 : 0; });
        std::printf("| `%.*s` | %s | %s | %s | %s |\n", static_cast<int>(path.size()), path.data(), want ? "yes" : "no", show(a).c_str(),
                    show(b).c_str(), show(c).c_str());
        std::fflush(stdout);
    }
    std::printf("\n");
}

// ----------------------------------------------------------------------------------- redirects

struct Redirects {
    RedirectSet typed;
    std::vector<linre::Regex> rules;
    linre::Set set;
    double join_ms = 0;
};

// A site after a move: `exact` pages that went elsewhere one by one and `prefixes` sections that
// moved whole. The same rules as expressions: an exact one is the path between ^ and $, a prefix
// one takes the path itself or anything below it, the rest of the path in a group.
Redirects redirects(int exact, int prefixes) {
    Redirects r;
    const auto add = [&](const std::string& from, bool is_exact) {
        RedirectRule rule;
        if (const std::string why = redirect::compile_from(from, is_exact, rule); !why.empty()) die(why);
        rule.exact = is_exact;
        r.typed.rules.push_back(std::move(rule));
        r.rules.push_back(compile(is_exact ? "^" + as_literal(from) + "$" : "^" + as_literal(from) + "(/.*)?$", false));
    };
    static const char* const words[] = {"about", "contact", "news", "press", "team", "jobs", "terms", "privacy", "help", "prices"};
    for (int k = 0; k < exact; ++k) add("/" + std::string(words[k % 10]) + "/old-page-" + std::to_string(k) + ".html", true);
    for (int k = 0; k < prefixes; ++k) add("/" + std::string(words[(k * 3) % 10]) + "-archive-" + std::to_string(k), false);
    redirect::index(r.typed);
    const auto t0 = std::chrono::steady_clock::now();
    r.set = linre::Set::join(r.rules);
    r.join_ms = ms_since(t0);
    return r;
}

void redirect_rows(int exact, int prefixes) {
    const Redirects r = redirects(exact, prefixes);
    linre::Scratch scratch;
    r.set.prepare(scratch);
    std::printf("### Redirects: %d exact rules and %d prefix rules\n\n", exact, prefixes);
    std::printf("The set of the %d expressions is %zu part(s), %u rows, %zu KB, built in %.1f ms.\n\n", exact + prefixes, r.set.passes(),
                r.set.table_states(), r.set.memory() / 1024, r.join_ms);
    std::printf("| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |\n"
                "|---|---|---|---|---|---|\n");
    const std::string last_exact = r.typed.rules[static_cast<std::size_t>(exact) - 1].from;
    const std::string last_prefix = r.typed.rules.back().from + "/2019/05/a-post.html";
    const std::string paths[] = {"/", "/index.php", "/products/blue-shirt", "/news/2026/12/a-new-page.html", "/about/old-page-0.html", last_exact,
                                 last_prefix};
    for (const std::string& path : paths) {
        const bool want = redirect::match(r.typed, path, "", false) != nullptr;
        bool turn = false;
        for (const linre::Regex& re : r.rules) turn = turn || re.test(path, scratch);
        if (turn != want || (r.set.first(path, scratch) != linre::Set::none) != want) die("the matchers disagree on " + path);
        linre::Span g[2];
        const Cell a = measure([&] { return redirect::match(r.typed, path, "", false) != nullptr ? 1 : 0; });
        const Cell b = measure([&] {
            for (const linre::Regex& re : r.rules)
                if (re.test(path, scratch)) return 1;
            return 0;
        });
        const Cell c = measure([&] { return r.set.first(path, scratch) != linre::Set::none ? 1 : 0; });
        const Cell d = measure([&] { return r.set.match(path, g, scratch) != linre::Set::none ? static_cast<int>(g[0].end) : 0; });
        std::printf("| `%s` | %s | %s | %s | %s | %s |\n", path.c_str(), want ? "yes" : "no", show(a).c_str(), show(b).c_str(), show(c).c_str(),
                    show(d).c_str());
        std::fflush(stdout);
    }
    std::printf("\n");
}

// A site without rules: what every request pays for the feature being there.
void no_rules() {
    const RedirectSet no_redirects;
    const RefuseSet no_refusals;
    const linre::Set no_set;
    linre::Scratch scratch;
    const std::string_view path = "/products/blue-shirt";
    const Cell a = measure([&] { return redirect::match(no_redirects, path, "", false) != nullptr ? 1 : 0; });
    const Cell b = measure([&] { return refuse::match(no_refusals, path) != nullptr ? 1 : 0; });
    const Cell c = measure([&] { return no_set.first(path, scratch) != linre::Set::none ? 1 : 0; });
    std::printf("### A site without rules\n\n| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |\n|---|---|---|\n"
                "| %s | %s | %s |\n\n",
                show(a).c_str(), show(b).c_str(), show(c).c_str());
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
    refused_paths();
    redirect_rows(30, 10);
    redirect_rows(200, 20);
    redirect_rows(900, 100);
    no_rules();
    return 0;
}
