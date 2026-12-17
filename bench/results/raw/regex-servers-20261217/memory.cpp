// What a compiled pattern holds in each engine, in bytes, for the patterns of lib/linre/bench/bench.cpp:
// linre (Regex::memory()), PCRE2 interpreted (PCRE2_INFO_SIZE) and with its JIT (plus
// PCRE2_INFO_JITSIZE), and RE2 by the bytes it has allocated and not freed: after it is compiled,
// and after it has been asked the benchmark's sixteen paths, whether and with groups (RE2 builds its
// tables while it matches, within a budget, 8 MB a pattern by default).
//
//   docker run --rm -m 8g --cpuset-cpus 3 -v "$PWD":/work -w /work agensio-devbox:regex sh -c 'g++ -O2
//     -std=c++20 -I lib/linre bench/results/raw/regex-servers-20261217/memory.cpp lib/linre/linre.cpp
//     -lre2 -lpcre2-8 -o /tmp/regex-memory && /tmp/regex-memory'
//
// RE2's two columns differ by up to three per cent from run to run: they are the allocator's sizes.
#include <cstdio>
#include <cstdlib>
#include <malloc.h>
#include <memory>
#include <new>
#include <string>
#include <vector>

#include <re2/re2.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include "linre.hpp"

namespace {
long g_live = 0;  // bytes allocated through operator new and not freed
}

void* operator new(std::size_t size) {
    void* p = std::malloc(size == 0 ? 1 : size);
    if (p == nullptr) throw std::bad_alloc();
    g_live += static_cast<long>(malloc_usable_size(p));
    return p;
}
void* operator new(std::size_t size, std::align_val_t align) {
    void* p = std::aligned_alloc(static_cast<std::size_t>(align), (size + static_cast<std::size_t>(align) - 1) / static_cast<std::size_t>(align) * static_cast<std::size_t>(align));
    if (p == nullptr) throw std::bad_alloc();
    g_live += static_cast<long>(malloc_usable_size(p));
    return p;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
void operator delete(void* p) noexcept {
    if (p != nullptr) g_live -= static_cast<long>(malloc_usable_size(p));
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept { operator delete(p); }
void operator delete(void* p, std::align_val_t) noexcept { operator delete(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { operator delete(p); }

namespace {

struct Sizes {
    std::size_t linre = 0, pcre = 0, jit = 0;
    long re2_compiled = 0, re2_asked = 0;
};

Sizes sizes(const std::string& p, const std::vector<std::string>& paths) {
    Sizes s;
    {
        linre::Regex re;
        linre::Error err;
        if (!linre::Regex::compile(p, {}, re, err)) {
            std::fprintf(stderr, "linre refuses %s\n", p.c_str());
            std::exit(1);
        }
        s.linre = re.memory();
    }
    {
        int code = 0;
        PCRE2_SIZE at = 0;
        pcre2_code* re = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(p.data()), p.size(), 0, &code, &at, nullptr);
        if (re == nullptr) {
            std::fprintf(stderr, "PCRE2 refuses %s\n", p.c_str());
            std::exit(1);
        }
        std::size_t n = 0;
        pcre2_pattern_info(re, PCRE2_INFO_SIZE, &n);
        s.pcre = n;
        if (pcre2_jit_compile(re, PCRE2_JIT_COMPLETE) == 0) {
            n = 0;
            pcre2_pattern_info(re, PCRE2_INFO_JITSIZE, &n);
            s.jit = n;
        }
        pcre2_code_free(re);
    }
    {
        RE2::Options opt;
        opt.set_encoding(RE2::Options::EncodingLatin1);
        opt.set_log_errors(false);
        const long before = g_live;
        auto re = std::make_unique<RE2>(p, opt);
        s.re2_compiled = g_live - before;
        re2::StringPiece g[16];
        for (int round = 0; round < 3; ++round) {
            for (const std::string& t : paths) {
                re->Match(t, 0, t.size(), RE2::UNANCHORED, nullptr, 0);
                re->Match(t, 0, t.size(), RE2::UNANCHORED, g, 1 + re->NumberOfCapturingGroups());
            }
        }
        s.re2_asked = g_live - before;
    }
    return s;
}

std::string escaped(const std::string& p) {
    std::string out;
    for (const char c : p) {
        if (c == '|') out += '\\';
        out += c;
    }
    return out;
}

}  // namespace

int main() {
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
    const std::vector<std::string> load = {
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
    const std::vector<std::string> paths = {
        "/1-large_default/blue-shirt.jpg",
        "/index.php",
        "/1-large_default/blue-shirt.png",
        "/1-large_default/" + std::string(2000, 'x') + ".jpg",
        "/1-large_default/" + std::string(2000, 'x') + ".png",
        "/blog/2026/12/hello-world/",
        "/products/blue-shirt",
        "/assets/build/app.min.js",
        "/products/category/blue-shirt-with-a-long-name/reviews",
        "/blog/wp-login.php",
        "/men/1-hummingbird-printed-t-shirt.html",
        "/2-home_default/hummingbird-printed-t-shirt.jpg",
        "/12345-home_default/hummingbird-printed-t-shirt.jpg",
        "/api/products/12",
        "/home.HTML",
        "/" + std::string(40, 'a') + std::string(20, 'b') + "abab",
    };
    char version[64];
    pcre2_config(PCRE2_CONFIG_VERSION, version);
    std::printf("PCRE2 %s\n\n", version);
    std::printf("| pattern | linre | PCRE2 | PCRE2 with its JIT code | RE2, compiled | RE2, after the sixteen paths |\n");
    std::printf("|---|---|---|---|---|---|\n");
    for (const std::string& p : load) {
        const Sizes s = sizes(p, paths);
        std::printf("| `%s` | %zu | %zu | %zu | %ld | %ld |\n", escaped(p).c_str(), s.linre, s.pcre, s.pcre + s.jit, s.re2_compiled, s.re2_asked);
    }
    Sizes sum;
    for (const std::string& p : shop) {
        const Sizes s = sizes(p, paths);
        sum.linre += s.linre;
        sum.pcre += s.pcre;
        sum.jit += s.jit;
        sum.re2_compiled += s.re2_compiled;
        sum.re2_asked += s.re2_asked;
    }
    {
        std::vector<linre::Regex> res(shop.size());
        linre::Error err;
        linre::Scratch scratch;
        for (std::size_t k = 0; k < shop.size(); ++k) linre::Regex::compile(shop[k], {}, res[k], err);
        const linre::Set set = linre::Set::join(res);
        set.prepare(scratch);
        std::printf("| the eleven shop rules, together | %zu, and %zu for their joint table | %zu | %zu | %ld | %ld |\n", sum.linre, set.memory(), sum.pcre,
                    sum.pcre + sum.jit, sum.re2_compiled, sum.re2_asked);
        std::printf("\nlinre, a thread's scratch for the eleven as a set: %zu bytes\n", scratch.memory());
        int code = 0;
        PCRE2_SIZE at = 0;
        pcre2_code* re = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(shop[7].data()), shop[7].size(), 0, &code, &at, nullptr);
        pcre2_match_data* md = pcre2_match_data_create_from_pattern(re, nullptr);
        std::printf("PCRE2, the match data of the rule with nine groups: %zu bytes\n", static_cast<std::size_t>(pcre2_get_match_data_size(md)));
        pcre2_match_data_free(md);
        pcre2_code_free(re);
    }
    return 0;
}
