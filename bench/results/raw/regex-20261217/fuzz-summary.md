scripts/fuzz-all.sh -t 300 -w 20 -o DIR linre, in agensio-devbox:latest (libFuzzer, AddressSanitizer, UBSan), 2026-12-17.
The harness (lib/linre/tests/fuzz.cpp over tests/check.hpp) asks the three answers of step 0 of every input
and holds them to the Pike VM's match.

1. With the checks in the harness, 28 seeds (before the bits became the last member of a compiled pattern):
| fuzzer | runs | seconds | cov | corpus | result |
|---|---|---|---|---|---|
| linre | 1502996 | 302 | 2520 | 1541 | clean |

2. The source as committed, 33 seeds:
| fuzzer | runs | seconds | cov | corpus | result |
|---|---|---|---|---|---|
| linre | 2019524 | 302 | 2517 | 1620 | clean |
