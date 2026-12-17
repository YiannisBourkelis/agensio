# Security regression inputs

One directory per fuzz target (`tests/fuzz/fuzz_<name>.cpp`), named without the `fuzz_`
prefix. `scripts/fuzz-all.sh` seeds each target with its directory; new inputs go to a scratch
corpus, never here. `agensio_tests` replays `parser/`, `chunked/`, `fcgi/`, `path/` and `json/`
on every build with the invariants the fuzzers assert. Hand-written attack strings, the seeds
that show a target its input format (`refuse/`: patterns, an empty line, paths; `redirect/`: rules
as three lines, from, to and flags, an empty line, then request targets; `rewrite/`: the same shape,
its flags `r` a pattern, `e` exact, `n` `when = "no_file"`, `q`/`Q` and `d`/`D` the query and the
remainder dropped or kept, and a target that begins with `+` made longer than the engine's one-pass
bound; `response_headers/`: rules
one per line, path, flags, verb, name, value and endings separated by tabs, an empty line, then
probes, path, a status byte, the served file, flags and the answer's own fields; the input's length
modulo 3 makes the site php, static or without app, the first two with the security baseline;
`sql_scan/`: a .sql file's text, a TYPO3 schema, a mysqldump, a pg_dump and loose statements;
`php_constraint/`: a PHP version on the first line, then a Composer constraint, a composer.json or
WordPress's version.php; `dotenv/`: a .env's text, a NUL, then a change, one per line, `S NAME=value`,
`U NAME`, `G NAME`; `cron_lines/`: a byte whose low bit is any_line, a byte for the limit, the project
directory on the first line, then a crontab; `h2_bodies/`: a setup byte, then the script's steps,
an operation byte and its arguments each, as `fuzz_h2_bodies.cpp`'s `step` reads them), and the
fuzzers' most interesting corpus entries live here.

Rule: any input that crashes, hangs, or violates an invariant in a fuzzer or in production
is saved here first, then fixed, with a replay in `test_security_regressions` when its target
has none yet. The test then fails until the fix lands and stays as a permanent regression check.
