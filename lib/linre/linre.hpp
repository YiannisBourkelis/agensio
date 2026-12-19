// linre: regular expressions matched in linear time, for text an attacker chooses (request paths)
// against patterns an administrator, or an agent, wrote.
//
//   linre::Regex re;
//   linre::Error err;
//   if (!linre::Regex::compile(R"(^/(\d)(-[\w-]+)?/.+\.jpg$)", {}, re, err)) { ... err.message, err.offset ... }
//   linre::Scratch scratch;                    // one per thread
//   linre::Span g[3];
//   if (re.match("/1-large_default/blue-shirt.jpg", g, scratch)) { ... g[1], g[2] ... }
//   if (!re.anchored_start() || !re.anchored_end() || !re.may_begin_with("/")) ...  // a rule judged when loaded
//
// What it promises:
//   - Time. A match takes time proportional to the text's length times the pattern's size, whatever
//     the two are. No pattern backtracks without bound: there are no back-references, look-arounds
//     or recursion in the syntax, and a pattern that uses one is refused with a message saying so.
//   - Memory. Everything a pattern needs is allocated when it is compiled, within Limits; a match
//     allocates nothing once the thread's Scratch has been prepared for the pattern.
//   - No recursion in the library: the pattern reader, the compiler and the three matchers keep
//     their own bounded stacks, so neither a pattern nor a text can run the thread's stack out.
//   - No exceptions from matching (the functions are noexcept), none from compiling but
//     std::bad_alloc.
//   - A compiled Regex is immutable: any number of threads match with one, each with its own Scratch.
//
// Syntax: the part of Perl's that RE2 and PCRE read alike, matched byte by byte as nginx's and
// Apache's rules are without their UTF-8 option: literals (any byte), `.`, `[a-z]` `[^/]`
// `[[:alpha:]]`, `\d \w \s` and their negations, `\t \n \r \f \v \a \xHH \x{HH}`, `^ $ \A \z`,
// groups `( )`, `(?: )`, `(?<name> )`, `(?P<name> )`, alternation, `* + ? {n} {n,} {n,m}` and their
// lazy forms, the flags `(?i)` and `(?s)`. The leftmost match is found and, of the ways to match
// there, the one a backtracking matcher would find first (Perl's rule, RE2's default). README.md has
// the whole list, what is refused and why.
#pragma once

#include <bitset>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace linre {

// The bounds a pattern is compiled within. A pattern past one is refused, never truncated.
struct Limits {
    std::uint32_t pattern_bytes = 1024;  // the pattern's length
    std::uint32_t nesting = 32;          // groups inside groups
    std::uint32_t repeat = 1000;         // the counts of x{n,m}
    std::uint32_t groups = 32;           // capturing groups
    std::uint32_t program = 4096;        // instructions of the compiled program (at most 65,000)
    std::uint32_t table_cells = 65536;   // cells of the match table, two bytes each (at most 65,536);
                                         // a pattern that needs more is matched without the table
};

struct Options {
    bool case_insensitive = false;  // as `(?i)` at the pattern's start: ASCII letters match both cases
    bool dot_newline = false;       // as `(?s)`: `.` matches a line feed too
    Limits limits;
};

// Why a pattern was refused: the byte of the pattern the message is about, and the message, written
// for whoever wrote the pattern.
struct Error {
    std::size_t offset = 0;
    std::string message;
};

// A part of the text: [begin, end). A group that took no part in the match is unset.
struct Span {
    static constexpr std::uint32_t npos = 0xffffffffu;
    std::uint32_t begin = npos;
    std::uint32_t end = npos;
    bool matched() const noexcept { return begin != npos; }
    std::string_view of(std::string_view text) const noexcept {
        return matched() ? text.substr(begin, end - begin) : std::string_view();
    }
};

// A thread's working memory for matching. Regex::prepare sizes it for a pattern, after which matches
// of that pattern allocate nothing; an unprepared one grows at its first use.
class Scratch {
public:
    Scratch();
    ~Scratch();
    Scratch(Scratch&&) noexcept;
    Scratch& operator=(Scratch&&) noexcept;
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    std::size_t memory() const noexcept;  // bytes held

private:
    friend class Regex;
    friend class Set;
    struct Data;
    std::unique_ptr<Data> d_;
};

// The matchers, for tests that hold them to each other: `automatic` is what match() runs.
enum class Engine { automatic, table, backtrack, pike, walk };

class Regex {
public:
    Regex() = default;  // matches nothing until compiled

    // `pattern` compiled into `out`, or false with `err` saying why not.
    static bool compile(std::string_view pattern, const Options& options, Regex& out, Error& err);

    bool valid() const noexcept { return impl_ != nullptr; }

    // Whether the pattern matches anywhere in `text`.
    bool test(std::string_view text, Scratch& scratch) const noexcept;

    // The leftmost match: groups[0] is the whole match, groups[i] the i-th capturing group; as many
    // as `groups` holds are filled (none is fine), the rest of the pattern's groups are not computed.
    // False, and `groups` untouched, when nothing matches.
    bool match(std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept;

    // All the memory matching this pattern can need, allocated now.
    void prepare(Scratch& scratch) const;

    std::uint32_t group_count() const noexcept;  // capturing groups, the whole match not counted
    // The number of the group named `name`, 0 when there is none.
    std::uint32_t group_index(std::string_view name) const noexcept;
    const std::string& pattern() const noexcept;

    // What compiling produced, for an administrator's report and for the tests.
    std::size_t memory() const noexcept;         // bytes the compiled pattern holds
    std::uint32_t program_size() const noexcept;  // instructions
    std::uint32_t table_states() const noexcept;  // 0 when the pattern has no match table
    bool walks() const noexcept;                  // a match's groups are found without backtracking
    std::uint32_t min_length() const noexcept;    // no shorter text matches
    // The pattern repeats something that can match nothing, as (a*)* or (a|)+ do. Such a pattern
    // matches the same texts under every engine, but which turn of the repeat a group inside it
    // records, and with lazy repeats inside where the match ends, differs between Perl, PCRE and
    // RE2; linre takes the first way in the order they are tried (README.md, "Empty repeats").
    bool repeats_empty() const noexcept;

    // What the pattern says of every text at once, for whoever checks a rule when it is loaded
    // and not when it is asked. The first two are proofs when true: a pattern that holds a way no
    // text can take (`b^c|^a$`) may answer false though each of its matches is so tied.
    bool anchored_start() const noexcept;  // no match begins after the text's start
    bool anchored_end() const noexcept;    // no match ends before the text's end
    // Whether some text that begins with `prefix` matches, the pattern asked as test() asks it
    // (anywhere in the text). Read off the match table with one lookup a byte of `prefix`, and
    // exact: false says that no text with these bytes first is worth asking. A pattern without its
    // table (table_states() == 0) answers true, which says nothing.
    bool may_begin_with(std::string_view prefix) const noexcept;
    // Whether every text matches that begins with `prefix` and holds after it only bytes of `rest`
    // (a bit a byte value): the question "does this rule take everything below here?". A walk over
    // the match table's rows that such texts reach, each asked whether a text that ends there
    // matches; exact, and a proof when true. A pattern without its table answers false, which
    // says nothing. It allocates (a bit a row): for when a rule is loaded, not for a request.
    bool takes_all(std::string_view prefix, const std::bitset<256>& rest) const;
    // Whether some text matches that begins with `prefix` and holds after it only bytes of `rest`:
    // "can this rule match any text there may be?" (a request path holds no control character, so
    // ^/a\x01$ matches none). The same walk, ended by the first row that answers yes; exact, and a
    // proof when false. A pattern without its table answers true, which says nothing. It allocates.
    bool takes_some(std::string_view prefix, const std::bitset<256>& rest) const;
    // What every text this pattern matches begins with, among those that begin with `prefix` and
    // hold after it only bytes of `rest`: the bytes they all share, whether one of them is those
    // bytes alone, and the bytes a longer one goes on with. ^/old/(\d+)$ from "/": "/old/", no, the
    // ten digits; ^/old(?:/.*)?$: "/old", yes, '/'. A pattern that matches no such text: `prefix`,
    // no, none. "Do these rules cover every path this one takes?" Exact, read off the match table
    // (the rows from which a match can still be reached, found once backwards); a pattern without
    // its table answers `prefix`, yes and `rest`, which says nothing. It allocates.
    struct Lead {
        std::string bytes;
        bool ends = false;
        std::bitset<256> next;
    };
    Lead lead(std::string_view prefix, const std::bitset<256>& rest) const;

    // One matcher alone: 1 a match, 0 none, -1 when that matcher does not apply to this pattern and
    // text (no table was built; the text is too long for the backtracker's memory). For tests.
    int probe(Engine engine, std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept;

    // Texts longer than this never match (positions are 32 bits).
    static constexpr std::size_t kMaxText = 0x7fffffff;

private:
    friend class Set;
    struct Impl;
    std::shared_ptr<const Impl> impl_;
};

// A list of patterns asked as one: which is the first, in the list's order, to match a text. That
// is a rule list's question, and its cost here is one pass over the text whatever the number of
// patterns: the patterns' joint table, built by join() within the same bound as one pattern's
// (Limits::table_cells). A list whose joint table passes the bound is cut into consecutive parts,
// each with its table, and a text is read once a part (passes()); a pattern that fits with no
// other is asked by itself. The answer is the same however the list was cut. Immutable once
// joined, shared between threads like a Regex.
class Set {
public:
    static constexpr std::uint32_t none = 0xffffffffu;

    Set() = default;  // no pattern: nothing matches

    // The patterns, already compiled, joined in this order. A pattern that is not valid matches nothing.
    static Set join(std::span<const Regex> patterns, const Limits& limits = {});

    // The number of the first pattern that matches anywhere in `text`, or `none`.
    std::uint32_t first(std::string_view text, Scratch& scratch) const noexcept;

    // The same, with that pattern's match and groups as Regex::match fills them.
    std::uint32_t match(std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept;

    // All the memory matching any of the patterns can need, allocated now.
    void prepare(Scratch& scratch) const;

    std::size_t size() const noexcept;
    const Regex& operator[](std::size_t at) const noexcept;  // at < size()

    std::size_t passes() const noexcept;          // the parts the list was cut into: how often a text is read at most
    bool joined() const noexcept;                 // one table holds every pattern
    std::uint32_t table_states() const noexcept;  // the rows of its tables together
    std::size_t memory() const noexcept;          // bytes the set holds beyond its patterns

private:
    struct Impl;
    std::shared_ptr<const Impl> impl_;
};

}  // namespace linre
