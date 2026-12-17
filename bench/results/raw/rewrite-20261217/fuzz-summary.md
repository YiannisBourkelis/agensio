# fuzz_rewrite, 2026-12-17 (clang, ASan and UBSan, build-fuzz-all, on the host)

The seeds alone, one process, 45 s, on the first version of the code: 18,369 runs, no finding.

## The first version of the code

`scripts/fuzz-all.sh -t 300 -w 12 -o bench/tmp/fuzz-rewrite-20261217 rewrite`

| fuzzer | runs | seconds | cov | corpus | result |
|---|---|---|---|---|---|
| rewrite | 1837704 | 303 | 3655 | 2247 | clean |

## The code as committed (the result's path written in place), from the first run's corpus of 13,042 inputs

`scripts/fuzz-all.sh -t 300 -w 12 -o bench/tmp/fuzz-rewrite-20261217b rewrite`

| fuzzer | runs | seconds | cov | corpus | result |
|---|---|---|---|---|---|
| rewrite | 1312918 | 302 | 3677 | 2381 | clean |
