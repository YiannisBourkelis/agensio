# linre

A regular-expression engine for the rules of a web server: the patterns come from a site's
configuration, the texts from the network. It answers in time proportional to the text, with memory
fixed when the pattern is compiled, and it never recurses. C++20, one header and one source file,
the standard library and nothing else.

The name is short for linear-time regular expressions. Status: a prototype (2026-12-13), built in
agensio's tree, not yet used by the server.

## What it promises

- **Linear time.** A text of n bytes is matched in O(n) steps for a fixed pattern, whatever the
  pattern and whatever the text. There is no pattern that makes a request slow: `(a+)+b` against a
  run of `a` costs what `a+b` costs. The features that cannot be matched that way
  (back-references, look-around, recursion) are refused when the pattern is compiled, with a
  message that says so.
- **Bounded memory.** Every size is settled at compile time against `Limits`: the pattern's length,
  its nesting, its repeat counts, its groups, the compiled program, the tables. A thread's working
  memory (`Scratch`) is sized by `prepare()`, after which a match allocates nothing.
- **No recursion.** The parser, the compiler, the table builders and the matchers use explicit
  stacks of bounded size. A pattern nested to the limit and a text of any length use the same
  machine stack.
- **Refusals that explain.** A pattern the engine does not take is refused with the byte offset and
  a sentence that says what to write instead, for the administrator or the agent that wrote it.

## Using it

```cpp
#include "linre.hpp"

linre::Regex re;
linre::Error err;
if (!linre::Regex::compile(R"(^/blog/(\d{4})/(\d{2})/([^/]+)/?$)", {}, re, err))
    return fail(err.offset, err.message);

linre::Scratch scratch;          // one a thread
re.prepare(scratch);             // from here on a match allocates nothing

linre::Span g[4];
if (re.match("/blog/2026/12/hello/", g, scratch))
    year = g[1].of(path);        // "2026"
if (re.test(path, scratch)) ...  // whether, without groups
```

A list of rules is asked as one:

```cpp
std::vector<linre::Regex> rules = ...;           // each compiled, in the list's order
const linre::Set set = linre::Set::join(rules);  // never fails
const std::uint32_t at = set.match(path, g, scratch);   // the first rule that matches, with its groups
if (at != linre::Set::none) ...
```

`Set::first` and `Set::match` read the text once whatever the number of rules, through the rules'
joint table. A list whose joint table would pass its bound is cut into consecutive parts, each
with a table of its own, and the text is read once a part (`passes()` says how many; a thousand
exact paths make eight); a pattern too wide for any table is asked by itself. The answer is the
same however the list was cut.

A compiled `Regex` or `Set` is immutable and may be shared by any number of threads. A `Scratch`
belongs to one thread.

### What a pattern says of every text

A rule can be judged when it is loaded, before any text is asked:

```cpp
re.anchored_start();       // no match begins after the text's start
re.anchored_end();         // no match ends before the text's end
re.may_begin_with("/");    // whether some text that begins with these bytes matches
re.takes_all("/", bytes);  // whether every text that begins with them, and goes on with bytes of that class, matches
re.takes_some("/", bytes); // whether some such text matches
re.lead("/", bytes);       // the bytes every such match begins with, and what follows them
```

- `anchored_start()` and `anchored_end()` are read off the compiled program, so they see what the
  pattern's text hides: `^/a|/b$` is tied to neither end (it reads "starts with `/a`, or ends with
  `/b`"), `^(?:/a|/b)$` to both. True is a proof. A pattern that holds a way no text can take
  (`b^c|^a$`) may answer false though each of its matches is so tied.
- `may_begin_with(prefix)` is read off the match table, one lookup a byte of the prefix, and is
  exact: `^a/(.*)$` cannot match a text that begins with `/`, `^(?:a|/a)$` can; `^/api/(.*)$`
  takes texts below `/api/` and none below `/blog/`. The pattern is asked as `test()` asks it, so
  one that may match anywhere takes a text whatever it begins with. A pattern without its match
  table (`table_states() == 0`) answers true, which says nothing.
- `takes_all(prefix, rest)` is the other question of a rule list: whether this rule takes
  everything below a point, so that nothing after it is ever asked. `rest` is a `std::bitset<256>`,
  a bit a byte value the texts may go on with (a request path holds no control character, so a
  dot's refusal of a line feed does not count against `^/(.*)$`). It walks the rows of the match
  table that such texts reach, and each must answer yes for a text that ends there: exact, a
  proof when true, at most one visit a row. `^/(?:api|assets)(?:/.*)?$` takes everything that
  begins with `/api/` and not everything that begins with `/api` (`/apiculture`). A pattern
  without its table answers false, which says nothing. It allocates a bit a row, so it is for
  when a rule is loaded.
- `takes_some(prefix, rest)` asks the same rows whether any of them answers yes: whether the
  pattern matches some text that begins with `prefix` and goes on with bytes of `rest` only.
  `^/a\nb$` matches no request path, a line feed being a byte no path holds, and `^/a(?:\n|b)$`
  does. Exact, a proof when false; a pattern without its table answers true, which says nothing.
  It allocates as `takes_all` does.
- `lead(prefix, rest)` answers what the matches among those texts share: `bytes`, what every one
  begins with (`prefix` and more); `ends`, whether one is `bytes` alone; `next`, the bytes of
  `rest` a longer one goes on with after them. `^/old/(\d+)$` from `/`: `/old/`, no, the ten
  digits; `^/old(?:/.*)?$`: `/old`, yes, `/`; a pattern that matches none of them: `prefix`, no,
  none. "Does this rule take only paths another rule takes?" is answered from them. Exact: the
  rows from which a match can still be reached are found once, backwards over the columns of
  `rest`, then the walk goes forwards while no match ends and one byte alone goes on to such a
  row. A pattern without its table answers `prefix`, yes and `rest`, which says nothing. It
  allocates (a few words a row and column).

## The syntax

What Perl, PCRE and RE2 share, less what cannot be matched in linear time:

| | |
|---|---|
| literals | any byte; `\` before a punctuation character takes it literally |
| any byte | `.` (not a line feed unless `(?s)` or `Options::dot_newline`) |
| classes | `[abc]`, `[a-z]`, `[^/]`, `\d \D \w \W \s \S`, `[[:alpha:]]` and the other POSIX names |
| escapes | `\n \r \t \f \v \a`, `\xHH`, `\x{HH}` |
| anchors | `^` and `\A` (the text's start), `$` and `\z` (the text's end) |
| groups | `(...)`, `(?:...)`, `(?<name>...)`, `(?P<name>...)` |
| alternation | `a|b` |
| repeats | `* + ?`, `{n}`, `{n,}`, `{n,m}`, each lazy with a `?` after it |
| flags | `(?i)`, `(?s)`, `(?i:...)`, `(?-i)`; `Options::case_insensitive` |

Refused, each with its reason: back-references (`\1`, `(?P=name)`), look-ahead and look-behind,
recursion and calls, conditions, atomic groups and possessive repeats, `\b` and `\B`, `\p{...}`,
`\Q...\E`, `\Z`, comments, the flags `m`, `U` and `x`, a repeat directly after a repeat (`a**`), a
repeat of an anchor, and a character beyond ASCII inside `[...]` or where `(?i)` is on (below).

### Meaning

- **Leftmost, first way first.** The match is the one Perl, PCRE and RE2 find: the leftmost, and
  among those the one a backtracking matcher reaches first (`a|ab` on `ab` matches `a`). Not POSIX's
  longest.
- **Bytes, not characters.** The text is matched byte by byte, as nginx and Apache httpd match a
  request path by default. `.` is one byte; a character beyond ASCII in a pattern is its bytes, so
  `/καφές/(\d+)` works as written. Inside `[...]` such a character is refused (the set would hold
  its bytes separately); write `(?:é|è)`.
- **One line.** `^` and `$` are the text's start and end, nothing else. `$` does not match before a
  final line feed (in Perl and PCRE it does, and a path ending in `%0A` then passes a rule meant to
  refuse it).
- **ASCII case.** `(?i)` folds `A-Z` and `a-z` only. A character beyond ASCII written where `(?i)`
  is on is refused: it would match only as written, where RE2 and PCRE, told the text is UTF-8, take
  its other case too. Write each spelling with the flag off around them, `(?i)/a/(?-i:É|é)`; bytes
  written as escapes (`\xC3\xA9`) are bytes and are taken.
- `\s` is space, tab, line feed, form feed and carriage return (RE2's set; Perl adds `\v`).

### Empty repeats

A repeat of something that can match nothing, as `(a*)*` or `(a|)+`, matches the same texts from
the same position in every engine, but which turn of the repeat a group inside it records, and
with lazy repeats inside where the match ends, differs between Perl, PCRE and RE2 (RE2 rewrites
such nests before compiling them). linre takes the first way in the order the ways are tried and
never goes round a repeat without consuming a byte. `Regex::repeats_empty()` says whether a pattern
is of this kind; rules written for a web server almost never are.

## Limits

`Options::limits`, with the defaults a server's configuration should get:

| limit | default | what it bounds |
|---|---|---|
| `pattern_bytes` | 1,024 | the pattern's length |
| `nesting` | 32 | groups inside groups |
| `repeat` | 1,000 | the largest count in `{n,m}` |
| `groups` | 32 (64 at most) | capturing groups |
| `program` | 4,096 (65,000 at most) | compiled instructions; `x{1000}` is a thousand |
| `table_cells` | 65,536 | cells of each table: 128 KB a table at the very most, about 1 KB for a typical rule's three |

A pattern over a limit is refused with the limit named. A pattern whose tables pass their bound,
or would take more than a fixed amount of work to build (a few milliseconds), is not refused: it is
matched by the matchers that need no table, in linear time all the same.

A text longer than 2 GB matches nothing.

## How it works

1. **Parse** the pattern into a flat tree with an explicit stack.
2. **Compile** the tree into a program for a small machine (Thompson's construction): match a byte,
   a range or a set, split two ways, record a position, test an anchor.
3. **Tables**, built when the pattern is compiled, each within `table_cells` and a work budget:
   - the *match table*: a deterministic automaton over the program (bytes folded into the classes
     the pattern tells apart), which says whether a text matches at about a nanosecond a byte; and
     a bit for each of its rows, whether any text still leads from there to a match (more rows
     than the one "no" can be without: `a$b` after its `a`), which is what `may_begin_with` reads;
   - for the groups, what the next byte says at every fork of the program, and a second table read
     from the text's end, whose rows say which instructions can still reach a match.
4. **Four matchers**, each linear:
   - the *table* answers no (most texts, for most rules) and yes;
   - the *walk* finds a match's groups in one pass that never goes back: at a fork it takes the
     first way that can still reach a match, which the next byte says or else the second table;
   - the *backtracker* runs the program the way Perl would, remembering every (instruction,
     position) it has been at, so it never does one twice: for patterns the walk does not cover;
   - the *Pike machine* runs every way at once, a byte at a time, with memory that does not depend
     on the text: for texts too long for the backtracker's memory.
5. **A set** lays its patterns' programs one after another and builds one table over all of them,
   each row remembering the best pattern matched so far and dropping what belongs to later ones.
   The table says which pattern; that pattern's walk then finds the groups. A list too large for
   one table is cut in its order into as few parts as fit, by halving.

Before any of them: a text shorter than the pattern's shortest match, or without the literal a
pattern ends with (`...\.jpg$`), is answered without being read.

## How it is tested

- `tests/unit.cpp`: the syntax, the refusals, the limits, linear time on the classic pathological
  patterns, no allocation after `prepare()`, the set; every case through every matcher. What a
  pattern says of every text is held to the matcher itself: over a small alphabet, a prefix may
  begin a matching text exactly when one of its continuations matches.
- `tests/diff_re2.cpp` (`tests/diff.sh`): linre against RE2 on random patterns and on every pattern
  of up to six pieces over a small alphabet: whether each text matches, where, and every group, for
  every matcher, and for lists of four patterns the set's answer and groups. Outside the empty
  repeats above, not one difference is accepted. The run of 2026-12-13: 12,000,000 random patterns
  and 49,659,540 enumerated ones (1,496,954 compiled by both), 481 million texts, and 3,374,232
  lists asked 120 million texts; 0 differences. Since 2026-12-17 the same run holds what a pattern
  says of every text to RE2's match of each: 243 million matches, 0 differences.
- `tests/fuzz_linre.cpp` (libFuzzer with AddressSanitizer and UBSan; `tests/check.hpp` says what is
  held): the matchers against each other on arbitrary patterns and texts under arbitrary limits,
  what a pattern says of every text against the match found, and a set against its patterns asked
  one by one. `tests/corpus/` seeds it and is replayed by the
  unit tests. The run of 2026-12-13: 1,790,836 inputs, clean; its corpus of 12,300 inputs replayed
  under valgrind's memcheck, no read of memory never written.

RE2 is a reference for the tests and the benchmark; the library does not link it.

## Building

```
cmake -S lib/linre -B build-linre -G Ninja && cmake --build build-linre && build-linre/linre_tests
```

With RE2 installed (Debian: `libre2-dev`; `libpcre2-dev` adds PCRE2's columns) the build also has
`linre_diff_re2` and `linre_bench`. `-DLINRE_FUZZ=ON` with clang builds `fuzz_linre`;
`-DLINRE_SANITIZE=address,undefined` builds everything under the sanitizers. In agensio's tree the
library is part of the ordinary build (the root `CMakeLists.txt`), compiled with the server's
hardening, and `scripts/fuzz-all.sh` runs its fuzzer with the others.

## Measurements

`bench/bench.cpp` measures linre beside RE2, PCRE2 (interpreted and with its JIT) and `std::regex`
on a server's rules and paths; agensio's `tests/bench_regex.cpp` measures it beside agensio's own
redirect and refuse matchers. Results with the machine, the date and the commands:
`bench/results/regex-20261213.md` in agensio's tree. In short (nanoseconds a call, one core of a
Ryzen 9 9900X, the server's hardened build):

| | linre | RE2 | PCRE2 | PCRE2 JIT | std::regex |
|---|---|---|---|---|---|
| a rule that does not match | 3 to 36 | 5 to 80 | 12 to 136 | 8 to 18 | 133 to 924 |
| a rule that matches, yes or no | 10 to 21 | 44 to 62 | 38 to 91 | 11 to 19 | 157 to 562 |
| a rule that matches, with groups | 38 to 64 | 48 to 223 | 38 to 91 | 11 to 19 | 163 to 567 |
| eleven rules, none matches | 3.6 as a set | 53 to 79 as a set | 133 to 288 | 91 to 103 | 1,551 to 4,377 |
| eleven rules, one matches, with groups | 50 to 112 as a set | 299 to 574 | 100 to 377 | 22 to 98 | 877 to 3,111 |
| `^(a+)+$` on 24 a's and a `!` | 14 | 53 | 70 ms, no answer | 10 ms, no answer | 339 ms |

PCRE2's JIT is faster where a rule matches and its groups are wanted (three to five times on one
rule), and every other engine is faster per byte on texts of kilobytes (linre 1.07 ns a byte, RE2
0.92, PCRE2 0.59, its JIT 0.20).

What a pattern says of every text (`bench/results/regex-20261217.md`, the benchmark's last table):
the two ties are flags, `may_begin_with` about 0.85 ns a byte of the prefix; marking the table's
rows adds 0 to 5 % to compiling a rule of the kind a site writes (7 % on a table of 4,099 rows) and
32 bytes to what it holds; a match runs the instructions it ran before.

## Not built

- Unicode classes and case folding beyond ASCII (an option that reads the text as UTF-8).
- A set's answer to "does any of them match" alone: for patterns that may match anywhere in the
  text, a table that does not keep their order would be one pass where the ordered one is several.
- Replacing: the caller builds the new text from the groups.
