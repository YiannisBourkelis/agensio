# The rules broken on purpose, 2026-12-17

Fifteen copies of `src/core/rewrite.cpp`, each with one rule of the design broken, and the file as it is.
Each was built into the fuzz target (clang, ASan and UBSan) and given the seeds of
`tests/fuzz/regressions/rewrite/` (`-runs=0`), and linked into the unit tests in place of the rules'
library (GCC 14, the release build's flags), which were then run whole, one copy at a time in a container
of its own. A copy is stopped when an assertion of the fuzz target fails (exit 77) or a check of
`test_rewrite_rules` fails. No check outside that test failed in any run.

| copy | what is broken | the fuzz target on its seeds | the unit tests: failing checks, the first |
|---|---|---|---|
| m00 | the code as committed | passes | pass |
| m01 | a group's `&` kept as it is in a query | stopped: `out_path == want.path && out_query == want.query` | 4: `tests.cpp:13734: s.ask(always, "/api/a&admin=1") == std::string("/webservice/dispatcher.php?url=a%26admin%3D1"` |
| m02 | a result with a `.` or `..` segment not refused | stopped: `got.rule == rule && got.outcome == want.outcome` | 4: `tests.cpp:13761: s.ask(always, "/a..b/y") == std::string("404")` |
| m03 | the bound on the result one byte late, in the query | stopped: `got.rule == rule && got.outcome == Outcome::too_long && path2.empty() && query2.empty()` | 3: `tests.cpp:13777: s.ask(always, path, "q=1", whole.size() - 1) == std::string("414")` |
| m04 | a prefix rule asked before a pattern (under `/api`) | stopped: `got.rule == rule && got.outcome == want.outcome` | 15: `tests.cpp:13701: s.ask(kind, "/api/x", "a=1") == std::string("=")` |
| m05 | the shortest prefix rule first | stopped: `got.rule == rule && got.outcome == want.outcome` | 5: `tests.cpp:13675: s.ask(always, "/a/b/c") == std::string("/y/c")` |
| m06 | slashes not merged where two pieces join | stopped: `out_path == want.path && out_query == want.query` | 3: `tests.cpp:13757: s.ask(always, "/old/x") == std::string("/new/x")` |
| m07 | a query the rule drops kept | stopped: `out_path == want.path && out_query == want.query` | 5: `tests.cpp:13720: s.ask(always, "/de/chair", "page=2") == std::string("/catalog/chair?lang=de")` |
| m08 | the one-pass bound not held: no 414 past 16,384 bytes | stopped: `got.rule == rule && got.outcome == want.outcome` | 3: `tests.cpp:13829: s.ask(always, image(16385), "", big) == std::string("414")` |
| m09 | a group's bytes written into the query without encoding | stopped: `out_path == want.path && out_query == want.query` | 6: `tests.cpp:13734: s.ask(always, "/api/a&admin=1") == std::string("/webservice/dispatcher.php?url=a%26admin%3D1"` |
| m10 | the bound on the result one byte late, in the path | stopped: `got.rule == rule && got.outcome == Outcome::too_long && path2.empty() && query2.empty()` | 5: `tests.cpp:13785: s.ask(always, "/one", "", 3) == std::string("414")` |
| m11 | the groups' bytes not counted when the result's path is sized | stopped: `got.rule == rule && got.outcome == want.outcome` | 41: `tests.cpp:13653: s.ask(always, "/report/42") == std::string("/archive/$1/report-42.pdf")` |
| m12 | a piece written without asking whether it fits | stopped: `got.rule == rule && got.outcome == Outcome::too_long && path2.empty() && query2.empty()` | 3: `tests.cpp:13785: s.ask(always, "/one", "", 3) == std::string("414")` |
| m13 | a piece whose slashes are merged byte by byte written without asking whether it fits | passes | 3: `tests.cpp:13813: s.ask(always, "/g/a//b///c", "", 7) == std::string("414")` |
| m14 | no `/` between a prefix rule's `to` and the rest of the path | stopped: `out_path == want.path && out_query == want.query` | 4: `tests.cpp:13797: s.ask(always, "/legacy/x/y") == std::string("/modern/x/y")` |
| m15 | an exact rule passed over where the kind has patterns | stopped: `got.rule == rule && got.outcome == want.outcome` | 9: `tests.cpp:13669: s.ask(always, "/static/v1/app.js") == std::string("/exact.js")` |

m13 passes the fuzz target: the loop it breaks runs only for a group or a remainder that holds `//`, and
a normalised path, the only kind the target asks with, holds none. The unit tests ask with such a path
at the bound (`/g/a//b///c` with a bound of 7) and stop it.
