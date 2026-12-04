# refused_suffix: the PHP presets' root list with the SQLite journals

- Date: 2026-12-04 14:17 UTC
- Machine: AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, Debian GNU/Linux 13 (trixie)
- Compiler: c++ (Debian 14.2.0-19) 14.2.0
- Commit: ebbf6cf5 plus the working change (kSqliteFiles in src/config.cpp)
- Command: `c++ -DASIO_STANDALONE -D_FORTIFY_SOURCE=2 -D_GLIBCXX_ASSERTIONS -Isrc -isystem build/_deps/asio-src/include -isystem third_party/tomlplusplus -O3 -DNDEBUG -std=c++20 -fstack-protector-strong -ftrivial-auto-var-init=zero sfx.cpp -o sfx && taskset -c 5 ./sfx` (the flags of build/compile_commands.json for src/handlers/static.cpp)

What it measures: `refused_suffix` (src/handlers/static.hpp), which `refused_by_name` calls once for every static answer of a site on a PHP preset (the root location, or a shield), over the root's refused endings before (13 PHP spellings and 12 of kSourceBackups) and after (13 and 21: the nine journals of .db, .sqlite and .sqlite3 added), on six typical paths in turn (style.css, a minified js, /, a jpg, favicon.ico, index.php), 20 million calls a side, three rounds. No row of bench/ab.sh serves a PHP preset.

## Output

```
old list (25 endings): 21.89 ns a call
new list (34 endings): 31.22 ns a call
old list (25 endings): 22.63 ns a call
new list (34 endings): 31.09 ns a call
old list (25 endings): 22.85 ns a call
new list (34 endings): 31.43 ns a call
```

## Reading

About 8 to 9 ns more a static answer of a PHP site (21.9-22.9 to 31.1-31.4 ns a check), against the 2 to 3 us such an answer costs: about 0.3 %, below the 3 % noise of an A/B row. A site on app = "static" pays nothing (its locations have no such list), and the proxy presets' lists are unchanged.

## Source

```cpp
// refused_suffix (src/handlers/static.hpp) over the old and new root deny lists of a PHP preset.
#include <chrono>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>
#include "handlers/static.hpp"
using namespace agensio;
int main() {
    const std::vector<std::string> php = {".php", ".phtml", ".phar", ".pht", ".phtm", ".php2", ".php3", ".php4", ".php5", ".php6", ".php7", ".php8", ".phps"};
    std::vector<std::string> oldl = php, newl = php;
    for (const char* s : {".inc", ".bak", ".orig", ".save", ".swp", ".swo", "~", ".log", ".sql", ".sqlite", ".sqlite3", ".db"}) oldl.emplace_back(s);
    for (const char* s : {".inc", ".bak", ".orig", ".save", ".swp", ".swo", "~", ".log", ".sql", ".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite",
                          ".sqlite-wal", ".sqlite-shm", ".sqlite-journal", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal"}) newl.emplace_back(s);
    const std::vector<std::string> paths = {"/wp-content/themes/twentytwentyfive/style.css", "/wp-includes/js/jquery/jquery.min.js", "/",
                                            "/wp-content/uploads/2026/12/photo-1024x768.jpg", "/favicon.ico", "/index.php"};
    for (int round = 0; round < 3; ++round)
        for (const auto* l : {&oldl, &newl}) {
            constexpr int N = 20'000'000;
            volatile int hits = 0;
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < N; ++i) hits += refused_suffix(paths[i % paths.size()], *l);
            const double ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count() / N;
            std::printf("%s list (%zu endings): %.2f ns a call\n", l == &oldl ? "old" : "new", l->size(), ns);
        }
}
```
