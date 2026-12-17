// What agensio's own path matchers cost beside the same rules written as regular expressions and
// matched by linre (lib/linre): the question behind a `[[site.rewrite]]` with patterns. Nothing here
// is on the request path; the program only measures.
//
//   taskset -c 3 build/agensio_bench_regex              every table
//   taskset -c 3 build/agensio_bench_regex --quick      shorter samples
//   taskset -c 3 build/agensio_bench_regex --rewrite    the rewrite rules alone (below)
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
//
// Then the rewrite rules themselves (core/rewrite.hpp, step 1 of docs/design-rewrite.md, whose
// section 9 names the rows): the rule sets of the design's section 10 asked as a request will ask
// them, rewrite::apply beside the set's own two questions (which rule; which rule and its groups),
// so that the writer's share shows; the largest sets a site's limits allow; what compiling a site's
// rules costs and holds; and the engine's one-pass bound, with the matchers the server does not use
// (the backtracker and the simulation, asked through Regex::probe) beside the one it does, on paths
// of 16,383, 16,384, 16,385 and 32,768 bytes. Every row first checks the result it measures.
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
#include "core/rewrite.hpp"
#include "linre.hpp"

#if defined(__GLIBC__)
#include <malloc.h>
#define AGENSIO_BENCH_USABLE(p) malloc_usable_size(p)
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#define AGENSIO_BENCH_USABLE(p) malloc_size(p)
#else
#define AGENSIO_BENCH_USABLE(p) std::size_t{0}
#endif

using namespace agensio;

namespace {

long g_allocations = 0;
long g_live = 0;  // bytes the program's new holds now, as the allocator rounds them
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


// ------------------------------------------------------------------------------ rewrite rules

using rewrite::Match;
using rewrite::Outcome;
using rewrite::Part;
using rewrite::Spec;
using rewrite::When;

Spec rule(std::string from, std::string to, Match match = Match::regex, When when = When::always, Part query = Part::unset) {
    Spec s;
    s.from = std::move(from);
    s.to = std::move(to);
    s.match = match;
    s.when = when;
    s.query = query;
    return s;
}

// The ten rules of the design's section 10 for PrestaShop: an image rule for each count of digits,
// the category images, the webservice. `under` puts a copy below a first segment ("/shop3").
std::vector<Spec> prestashop(const std::string& under = "") {
    std::vector<Spec> rules;
    std::string digits, dirs;
    for (int n = 1; n <= 8; ++n) {
        digits += R"((\d))";
        dirs += "/$" + std::to_string(n + 1);
        const std::string ending = n + 2 > 9 ? "${" + std::to_string(n + 2) + "}" : "$" + std::to_string(n + 2);
        rules.push_back(rule("^" + under + "/(" + digits + R"((?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$)", under + "/img/p" + dirs + "/$1." + ending));
    }
    rules.push_back(rule("^" + under + R"(/c/([\w.-]+)/.+\.(jpe?g|png|webp|avif)$)", under + "/img/c/$1.$2"));
    rules.push_back(rule("^" + under + R"(/api(?:/(.*))?$)", under + "/webservice/dispatcher.php?url=$1"));
    return rules;
}

std::shared_ptr<const rewrite::RuleSet> load(const std::vector<Spec>& specs) {
    rewrite::Problem problem;
    auto set = rewrite::build(specs, problem);
    if (!set) die("rule " + std::to_string(problem.rule) + " does not load: " + problem.message);
    return set;
}

// A site's rules as a worker holds them, and one request's answer as text: "path?query", "=" for a
// path a rule leaves, "-" for one no rule takes, "414", "404".
struct Site {
    std::shared_ptr<const rewrite::RuleSet> set;
    linre::Scratch scratch;
    std::string path, query;
    explicit Site(const std::vector<Spec>& specs) : set(load(specs)) {
        rewrite::prepare(*set, scratch);
        path.reserve(1 << 16);
        query.reserve(1 << 16);
    }
    rewrite::Applied apply(When when, std::string_view p, std::string_view q, std::size_t limit) {
        return rewrite::apply(*set, when, p, q, scratch, path, query, limit);
    }
    std::string answer(When when, std::string_view p, std::string_view q, std::size_t limit) {
        switch (apply(when, p, q, limit).outcome) {
        case Outcome::none: return "-";
        case Outcome::unchanged: return "=";
        case Outcome::too_long: return "414";
        case Outcome::not_a_path: return "404";
        case Outcome::rewritten: break;
        }
        return query.empty() ? path : path + "?" + query;
    }
};

constexpr std::size_t kNoLimit = std::size_t{1} << 30;  // a bound no row reaches
constexpr std::size_t kHeader = 16384;                  // the server's default max_header_size

// A long path is shown by its ends and the length of the run of 'a' between them.
std::string shown(std::string_view text) {
    static const std::string run(64, 'a');
    const std::size_t at = text.find(run);
    if (at == std::string_view::npos) return std::string(text);
    const std::size_t stop = std::min(text.find_first_not_of('a', at), text.size());
    return std::string(text.substr(0, at)) + "{" + std::to_string(stop - at) + " x a}" + std::string(text.substr(stop));
}

// One row: the request, what it is answered as, and the cost of the set's two questions and of
// apply(), which is one of them and then the writer.
void rewrite_row(Site& site, When when, const std::string& path, const std::string& query, const std::string& want, std::size_t limit = kHeader,
                 const char* label = "") {
    const std::string got = site.answer(when, path, query, limit);
    if (got != want) die("rewrite: " + path + " is answered as " + got + ", not " + want);
    const linre::Set& patterns = site.set->of(when).patterns;
    linre::Span groups[rewrite::kMaxReferences + 1];
    Cell first, match;
    first.note = match.note = "no pattern";
    if (patterns.size() != 0) {
        first = measure([&] { return patterns.first(path, site.scratch) != linre::Set::none ? 1 : 0; });
        if (path.size() <= rewrite::kMaxGroupPath)
            match = measure([&] { return patterns.match(path, groups, site.scratch) != linre::Set::none ? 1 : 0; });
        else match = Cell{-1, 0, "not asked"};
    }
    const Cell whole = measure([&] { return static_cast<int>(site.apply(when, path, query, limit).outcome); });
    std::printf("| %s`%s%s%s` | `%s` | %s | %s | %s |\n", label, shown(path).c_str(), query.empty() ? "" : "?", query.c_str(), shown(want).c_str(),
                show(first).c_str(), show(match).c_str(), show(whole).c_str());
    std::fflush(stdout);
}

void rewrite_head(const char* title, const char* text) {
    std::printf("### %s\n\n%s\n\n| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |\n|---|---|---|---|---|\n",
                title, text);
}

// What building a site's rules costs and what the built set holds: the time of rewrite::build (the
// rules compiled, their set joined), the bytes linre counts for the patterns and their joint
// tables, and the bytes the allocator holds for the whole set.
void rewrite_load(const char* name, const std::vector<Spec>& specs) {
    const long before = g_live;
    auto set = load(specs);
    const long held = g_live - before;
    linre::Scratch scratch;
    rewrite::prepare(*set, scratch);
    std::size_t patterns = 0, passes = 0;
    for (const rewrite::Kind& kind : set->kinds) {
        patterns += kind.pattern_rule.size();
        passes = std::max(passes, kind.patterns.passes());
    }
    const Cell build = measure([&] {
        rewrite::Problem problem;
        return rewrite::build(specs, problem) != nullptr ? 1 : 0;
    });
    std::printf("| %s | %zu | %zu | %s | %.1f KB | %.1f KB | %zu | %.1f KB |\n", name, specs.size(), patterns, show(build).c_str(),
                static_cast<double>(set->pattern_bytes) / 1024, static_cast<double>(held) / 1024, passes, static_cast<double>(scratch.memory()) / 1024);
    std::fflush(stdout);
}

// The matchers one at a time on one pattern and one path, with the groups a rule would place. The
// table says whether; the walk is the one-pass matcher the server uses (the table, then the walk);
// the backtracker and the simulation are the ones it does not.
void matcher_row(const linre::Regex& re, const std::string& path, std::size_t spans) {
    linre::Span groups[rewrite::kMaxReferences + 1];
    const std::span<linre::Span> filled(groups, spans + 1);
    Cell cells[4];
    long held[4] = {0, 0, 0, 0};
    const linre::Engine engines[] = {linre::Engine::table, linre::Engine::walk, linre::Engine::backtrack, linre::Engine::pike};
    for (int k = 0; k < 4; ++k) {
        linre::Scratch scratch;  // its own: what this matcher alone makes a thread hold
        const int answer = re.probe(engines[k], path, filled, scratch);
        if (answer < 0) {
            cells[k].note = "does not apply";
            continue;
        }
        cells[k] = measure([&] { return re.probe(engines[k], path, filled, scratch); });
        held[k] = static_cast<long>(scratch.memory());
    }
    linre::Scratch scratch;
    const bool matches = re.test(path, scratch);
    std::printf("| `%s` | %zu | %s | %s | %s | %s | %s | %.0f / %.0f / %.0f KB |\n", shown(path).c_str(), path.size(), matches ? "yes" : "no", show(cells[0]).c_str(),
                show(cells[1]).c_str(), show(cells[2]).c_str(), show(cells[3]).c_str(), static_cast<double>(held[1]) / 1024, static_cast<double>(held[2]) / 1024,
                static_cast<double>(held[3]) / 1024);
    std::fflush(stdout);
}

void rewrite_rows() {
    const When always = When::always, no_file = When::no_file;

    // ---- A site without rules, and the ten rules of section 10.
    {
        Site none(std::vector<Spec>{});
        const std::string path = "/products/blue-shirt";
        const Cell a = measure([&] { return static_cast<int>(none.apply(always, path, "", kHeader).outcome); });
        const Cell b = measure([&] { return none.set->empty(always) ? 0 : 1; });
        std::printf("### Rewrite rules: a site without any\n\n| `rewrite::apply` on an empty set | the test a caller makes first (`RuleSet::empty`) |\n|---|---|\n| %s | %s |\n\n",
                    show(a).c_str(), show(b).c_str());
    }
    Site shop(prestashop());
    rewrite_head("Rewrite rules: PrestaShop's ten (design section 10)",
                 "Eight image rules, the category images and the webservice, every rule placing groups: the set finds the rule and its groups in "
                 "one call. `rewrite::apply` is that call and then the writer.");
    rewrite_row(shop, always, "/", "", "-");
    rewrite_row(shop, always, "/index.php", "controller=cart", "-");
    rewrite_row(shop, always, "/men/1-hummingbird-printed-t-shirt.html", "", "-");
    rewrite_row(shop, always, "/2-home_default/hummingbird-printed-t-shirt.html", "", "-");
    rewrite_row(shop, always, "/12345678-large_default/hummingbird-printed-t-shirt.gif", "", "-");
    rewrite_row(shop, always, "/c/3-category_default/clothes.css", "", "-");
    rewrite_row(shop, always, "/apiculture", "", "-");
    rewrite_row(shop, always, "/2-home_default/hummingbird-printed-t-shirt.jpg", "", "/img/p/2/2-home_default.jpg");
    rewrite_row(shop, always, "/21-medium_default/brown-bear-cushion.webp", "", "/img/p/2/1/21-medium_default.webp");
    rewrite_row(shop, always, "/12345678-large_default/hummingbird-printed-t-shirt.avif", "", "/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif");
    rewrite_row(shop, always, "/c/3-category_default/clothes.jpg", "", "/img/c/3-category_default.jpg");
    rewrite_row(shop, always, "/api", "", "/webservice/dispatcher.php?url=");
    rewrite_row(shop, always, "/api/products/12", "display=full", "/webservice/dispatcher.php?url=products/12&display=full");
    rewrite_row(shop, always, "/api/a&admin=1", "", "/webservice/dispatcher.php?url=a%26admin%3D1");
    std::printf("\n");

    // ---- The other sets of section 10, and a kind in which not every pattern places a group.
    rewrite_head("Rewrite rules: the other applications of section 10",
                 "Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader "
                 "behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule "
                 "and only a rule that places a group asks for its groups.");
    Site magento({rule(R"(^/static/version\d*/(.*)$)", "/static/$1"), rule(R"(^/static/(.*)$)", "/static.php?resource=$1", Match::regex, no_file)});
    rewrite_row(magento, always, "/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css", "", "/static/frontend/Magento/luma/en_US/css/styles-m.css");
    rewrite_row(magento, no_file, "/static/frontend/Magento/luma/en_US/css/styles-m.css", "", "/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css");
    rewrite_row(magento, always, "/media/catalog/product/a/b/shirt.jpg", "", "-");
    Site wordpress({rule(R"(^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$)", "/$1", Match::regex, no_file),
                    rule(R"(^/[_0-9a-zA-Z-]+/(.*\.php)$)", "/$1", Match::regex, no_file),
                    rule(R"(^/(?:[_0-9a-zA-Z-]+/)?files/(.+)$)", "/wp-includes/ms-files.php?file=$1", Match::regex, always, Part::drop)});
    rewrite_row(wordpress, no_file, "/shop2/wp-admin/post.php", "post=7&action=edit", "/wp-admin/post.php?post=7&action=edit");
    rewrite_row(wordpress, no_file, "/shop2/wp-login.php", "", "/wp-login.php");
    rewrite_row(wordpress, no_file, "/shop2/hello-world/", "", "-");
    rewrite_row(wordpress, always, "/shop2/hello-world/", "", "-");
    Site dokuwiki({rule("/", "/doku.php", Match::exact), rule("/index.php", "/doku.php", Match::exact), rule(R"(^/_media/(.*)$)", "/lib/exe/fetch.php?media=$1"),
                   rule(R"(^/_detail/(.*)$)", "/lib/exe/detail.php?media=$1"), rule(R"(^/_export/([^/]+)/(.*)$)", "/doku.php?do=export_$1&id=$2"),
                   rule(R"(^/(.*)$)", "/doku.php?id=$1", Match::regex, no_file)});
    rewrite_row(dokuwiki, always, "/", "", "/doku.php");
    rewrite_row(dokuwiki, always, "/_export/pdf/docs/start", "", "/doku.php?do=export_pdf&id=docs/start");
    rewrite_row(dokuwiki, always, "/docs/start", "do=edit", "-");
    rewrite_row(dokuwiki, no_file, "/docs/start", "do=edit", "/doku.php?id=docs/start&do=edit");
    Site moved({rule("/downloads", "/archive", Match::prefix)});
    rewrite_row(moved, always, "/downloads/2024/report.pdf", "v=2", "/archive/2024/report.pdf?v=2");
    rewrite_row(moved, always, "/products/blue-shirt", "", "-");
    Site exception({rule(R"(^/(?:api|assets)(?:/.*)?$)", "unchanged"), rule(R"(^/(.*)$)", "/pages/$1")});
    rewrite_row(exception, always, "/api/products/12", "display=full", "=");
    rewrite_row(exception, always, "/about/team", "", "/pages/about/team");
    std::printf("\n");

    // ---- The largest sets the limits allow: by what a site's patterns may hold (256 KB), by their
    // number (64), and the exact and prefix rules (1,000) with them.
    std::vector<Spec> heavy;  // copies of the ten under their own first segment, as many as load
    for (int k = 0; heavy.size() + 10 <= rewrite::kMaxPatterns; ++k) {
        std::vector<Spec> more = heavy;
        const std::vector<Spec> copy = prestashop("/shop" + std::to_string(k));
        more.insert(more.end(), copy.begin(), copy.end());
        rewrite::Problem problem;
        if (!rewrite::build(more, problem)) break;
        heavy = std::move(more);
    }
    const std::size_t shops = heavy.size() / 10;
    std::vector<Spec> full;
    for (std::size_t k = 0; k < rewrite::kMaxPatterns; ++k) full.push_back(rule("^/section-" + std::to_string(k) + "/(.*)$", "/pages/$1"));
    for (std::size_t k = 0; k < rewrite::kMaxRules; ++k)
        full.push_back(k % 2 == 0 ? rule("/old/page-" + std::to_string(k) + ".html", "/new/page-" + std::to_string(k), Match::exact)
                                  : rule("/moved-" + std::to_string(k), "/archive/" + std::to_string(k), Match::prefix));
    {
        Site most(heavy);
        const std::string last = "/shop" + std::to_string(shops - 1);
        const std::string title = "Rewrite rules: the most patterns 256 KB holds (" + std::to_string(heavy.size()) + ": PrestaShop's ten under " +
                                  std::to_string(shops) + " first segments)";
        rewrite_head(title.c_str(), "The bound on what a site's compiled patterns hold is reached before the bound on their number.");
        rewrite_row(most, always, "/index.php", "", "-");
        rewrite_row(most, always, last + "/2-home_default/hummingbird-printed-t-shirt.html", "", "-");
        rewrite_row(most, always, "/shop0/2-home_default/hummingbird-printed-t-shirt.jpg", "", "/shop0/img/p/2/2-home_default.jpg");
        rewrite_row(most, always, last + "/12345678-large_default/hummingbird-printed-t-shirt.avif", "",
                    last + "/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif");
        rewrite_row(most, always, last + "/api/products/12", "display=full", last + "/webservice/dispatcher.php?url=products/12&display=full");
        std::printf("\n");
        Site all(full);
        rewrite_head("Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)",
                     "A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the "
                     "first-byte test.");
        rewrite_row(all, always, "/index.php", "", "-");
        rewrite_row(all, always, "/moved-9999/2019/05/a-post.html", "", "-");
        rewrite_row(all, always, "/section-64/2026/a-new-page.html", "", "-");
        rewrite_row(all, always, "/section-0/2026/a-new-page.html", "", "/pages/2026/a-new-page.html");
        rewrite_row(all, always, "/section-63/2026/a-new-page.html", "", "/pages/2026/a-new-page.html");
        rewrite_row(all, always, "/old/page-998.html", "", "/new/page-998");
        rewrite_row(all, always, "/moved-999/2019/05/a-post.html", "v=2", "/archive/999/2019/05/a-post.html?v=2");
        std::printf("\n");
    }

    // ---- What a site's rules cost to build and hold.
    std::printf("### Rewrite rules: building a site's set, and what it holds\n\n"
                "`rewrite::build` compiles every rule and joins each kind's patterns. \"linre's count\" is the patterns and their joint tables as "
                "the library counts them (the figure the 256 KB bound is held to); \"allocated\" is every byte the allocator holds for the built "
                "set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.\n\n"
                "| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |\n|---|---|---|---|---|---|---|---|\n");
    rewrite_load("PrestaShop's ten", prestashop());
    rewrite_load("Magento's two", {rule(R"(^/static/version\d*/(.*)$)", "/static/$1"), rule(R"(^/static/(.*)$)", "/static.php?resource=$1", Match::regex, no_file)});
    rewrite_load("DokuWiki's six", {rule("/", "/doku.php", Match::exact), rule("/index.php", "/doku.php", Match::exact),
                                    rule(R"(^/_media/(.*)$)", "/lib/exe/fetch.php?media=$1"), rule(R"(^/_detail/(.*)$)", "/lib/exe/detail.php?media=$1"),
                                    rule(R"(^/_export/([^/]+)/(.*)$)", "/doku.php?do=export_$1&id=$2"), rule(R"(^/(.*)$)", "/doku.php?id=$1", Match::regex, no_file)});
    rewrite_load("one prefix rule", {rule("/downloads", "/archive", Match::prefix)});
    rewrite_load("the most patterns 256 KB holds", heavy);
    rewrite_load("every limit at once", full);
    std::printf("\n");

    // ---- The one-pass bound (decision 15): the ten rules and one more whose result is fixed.
    std::vector<Spec> eleven = prestashop();
    eleven.push_back(rule(R"(^/download/.+$)", "/files/latest.zip"));
    Site bound(eleven);
    const std::size_t big = std::size_t{1} << 20;  // max_header_size raised: the only way to such a path
    rewrite_head("Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)",
                 "PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must "
                 "have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, "
                 "and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked "
                 "for its groups).");
    for (const std::size_t length : {std::size_t{16383}, std::size_t{16384}, std::size_t{16385}, std::size_t{32768}}) {
        const std::string miss = "/2-home_default/" + std::string(length - 21, 'a') + ".html";
        const std::string fixed = "/download/" + std::string(length - 14, 'a') + ".zip";
        const std::string image = "/2-home_default/" + std::string(length - 20, 'a') + ".jpg";
        if (miss.size() != length || fixed.size() != length || image.size() != length) die("a path of the wrong length");
        const std::string taken = length <= rewrite::kMaxGroupPath ? "/img/p/2/2-home_default.jpg" : "414";
        rewrite_row(bound, always, miss, "", "-", big, "the eleven: ");
        rewrite_row(bound, always, fixed, "", "/files/latest.zip", big, "the eleven: ");
        rewrite_row(shop, always, image, "", taken, big, "the ten: ");
        rewrite_row(bound, always, image, "", taken, big, "the eleven: ");
    }
    std::printf("\n");

    // ---- The matchers, each alone (decisions 11 and 15: only the first two are let in).
    std::printf("### The engine's matchers one at a time, on the first image rule\n\n"
                "`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and "
                "then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation "
                "are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a "
                "rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and "
                "the simulation.\n\n"
                "| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |\n|---|---|---|---|---|---|---|---|\n");
    const linre::Regex& image_rule = shop.set->of(always).patterns[0];
    matcher_row(image_rule, "/2-home_default/hummingbird-printed-t-shirt.jpg", 3);
    matcher_row(image_rule, "/2-home_default/hummingbird-printed-t-shirt.html", 3);
    for (const std::size_t length : {std::size_t{1024}, std::size_t{4096}, std::size_t{16383}, std::size_t{16384}, std::size_t{16385}, std::size_t{32768}}) {
        matcher_row(image_rule, "/2-home_default/" + std::string(length - 20, 'a') + ".jpg", 3);
        if (length >= 16384) matcher_row(image_rule, "/2-home_default/" + std::string(length - 21, 'a') + ".html", 3);
    }
    std::printf("\n");
}

}  // namespace

void* operator new(std::size_t size) {
    ++g_allocations;
    if (void* p = std::malloc(size == 0 ? 1 : size)) {
        g_live += static_cast<long>(AGENSIO_BENCH_USABLE(p));
        return p;
    }
    throw std::bad_alloc();
}
// The pair is malloc and free on both sides; GCC, seeing the two inlined into one caller, takes the
// free for a mismatch.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
void operator delete(void* p) noexcept {
    if (p != nullptr) g_live -= static_cast<long>(AGENSIO_BENCH_USABLE(p));
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept { operator delete(p); }
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

int main(int argc, char** argv) {
    bool only_rewrite = false;
    for (int k = 1; k < argc; ++k) {
        if (std::strcmp(argv[k], "--quick") == 0) g_quick = true;
        else if (std::strcmp(argv[k], "--rewrite") == 0) only_rewrite = true;
        else die(std::string("unknown argument ") + argv[k]);
    }
    if (!only_rewrite) {
        refused_paths();
        redirect_rows(30, 10);
        redirect_rows(200, 20);
        redirect_rows(900, 100);
        no_rules();
    }
    rewrite_rows();
    return 0;
}
