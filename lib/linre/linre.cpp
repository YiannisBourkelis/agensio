// linre: the pattern reader, the compiler and the matchers. See linre.hpp for the promises and
// README.md for the design. In order:
//
//   1. The reader turns the pattern into a tree, with a stack of its own (no recursion), refusing
//      what the syntax leaves out with a message that says what it was.
//   2. The compiler turns the tree into a program for a nondeterministic machine: instructions that
//      eat one byte, split into two ways (the first preferred), record a position, or test for the
//      text's start or end. Counted repeats are written out as copies, within Limits::program.
//   3. The table builder turns the program into a deterministic table that answers one question,
//      "is there a match", with one lookup a byte. It is built whole at compile time and bounded;
//      a pattern whose table would pass the bound is matched without one.
//   4. Four matchers. The table answers "no" (most texts, for most rules) and "yes". For the groups
//      of a "yes", the walk goes through the program once, never back: where two ways part it takes
//      the first that can still reach a match, which the next byte says, or else a second table read
//      from the text's end. A pattern the walk does not cover (a repeat of something that can match
//      nothing; tables past their bound) goes to the backtracker, which runs the program the way Perl
//      would, remembering every (instruction, position) it has been at so it never does one twice.
//      When the text is too long for that memory, or the backtracker's stack fills, the Pike machine
//      runs every way through the program at once, a byte at a time, with memory that does not
//      depend on the text. All are linear in the text.
//
// The four are held to each other by tests/fuzz_linre.cpp and to RE2 by tests/diff_re2.cpp.
#include "linre.hpp"

// A matcher's slots are written before they are read, and a build that zeroes every local
// (-ftrivial-auto-var-init=zero, as agensio's hardened build does) would clear 520 bytes a match.
#if defined(__has_attribute)
#if __has_attribute(uninitialized)
#define LINRE_UNINITIALIZED __attribute__((uninitialized))
#endif
#endif
#ifndef LINRE_UNINITIALIZED
#define LINRE_UNINITIALIZED
#endif

#include <algorithm>
#include <cstring>
#include <map>
#include <unordered_map>
#include <utility>

namespace linre {
namespace {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

constexpr u32 kInf = 0xffffffffu;     // a repeat without an upper count
constexpr u32 kHole = 0xffffffffu;    // a target not yet known, while compiling
constexpr u32 kNone = 0xffffffffu;
constexpr u32 kUnset = Span::npos;

constexpr u32 kMaxProgram = 65000;    // instruction numbers are 16 bits in the compiled program
constexpr u32 kMaxCells = 65536;      // the table's cells are 16 bits and hold a row's offset
constexpr u64 kMemoBits = 1u << 16;   // the backtracker's memory of where it has been: 8 KB
constexpr u32 kJobs = 4096;           // its stack: 32 KB
constexpr u32 kWalkText = 16384;      // the longest text the walk takes: two bytes a position of its second table's rows
constexpr u32 kMaxGroups = 64;        // slots are numbered in a byte, and a match's fit on the stack
constexpr u32 kMaxName = 32;
constexpr std::size_t kMaxSuffix = 32;

// ------------------------------------------------------------------------------------ byte sets

struct ByteSet {
    u64 w[4] = {0, 0, 0, 0};

    void add(unsigned b) noexcept { w[(b >> 6) & 3] |= u64{1} << (b & 63); }
    void add_range(unsigned lo, unsigned hi) noexcept {
        for (unsigned b = lo; b <= hi; ++b) add(b);
    }
    void add_set(const ByteSet& o) noexcept {
        for (int i = 0; i < 4; ++i) w[i] |= o.w[i];
    }
    void negate() noexcept {
        for (u64& x : w) x = ~x;
    }
    bool has(unsigned b) const noexcept { return ((w[(b >> 6) & 3] >> (b & 63)) & 1) != 0; }
    bool operator==(const ByteSet& o) const noexcept { return std::memcmp(w, o.w, sizeof w) == 0; }
    unsigned count() const noexcept {
        unsigned n = 0;
        for (unsigned b = 0; b < 256; ++b) n += has(b) ? 1u : 0u;
        return n;
    }
    // ASCII letters in the set bring their other case.
    void fold() noexcept {
        for (unsigned b = 'a'; b <= 'z'; ++b) {
            if (has(b) || has(b - 32)) {
                add(b);
                add(b - 32);
            }
        }
    }
};

ByteSet set_of(unsigned lo, unsigned hi) noexcept {
    ByteSet s;
    s.add_range(lo, hi);
    return s;
}

ByteSet digit_set() noexcept { return set_of('0', '9'); }

ByteSet word_set() noexcept {
    ByteSet s = set_of('0', '9');
    s.add_range('a', 'z');
    s.add_range('A', 'Z');
    s.add('_');
    return s;
}

// Perl's \s as RE2 reads it: without the vertical tab, which [[:space:]] has.
ByteSet space_set() noexcept {
    ByteSet s;
    for (const unsigned b : {0x09u, 0x0au, 0x0cu, 0x0du, 0x20u}) s.add(b);
    return s;
}

// [[:name:]], as RE2 and PCRE define them for ASCII.
bool posix_set(std::string_view name, ByteSet& out) noexcept {
    ByteSet s;
    if (name == "alnum") {
        s = set_of('0', '9');
        s.add_range('a', 'z');
        s.add_range('A', 'Z');
    } else if (name == "alpha") {
        s = set_of('a', 'z');
        s.add_range('A', 'Z');
    } else if (name == "ascii") {
        s = set_of(0, 0x7f);
    } else if (name == "blank") {
        s.add('\t');
        s.add(' ');
    } else if (name == "cntrl") {
        s = set_of(0, 0x1f);
        s.add(0x7f);
    } else if (name == "digit") {
        s = digit_set();
    } else if (name == "graph") {
        s = set_of('!', '~');
    } else if (name == "lower") {
        s = set_of('a', 'z');
    } else if (name == "print") {
        s = set_of(' ', '~');
    } else if (name == "punct") {
        s = set_of('!', '/');
        s.add_range(':', '@');
        s.add_range('[', '`');
        s.add_range('{', '~');
    } else if (name == "space") {
        s = set_of('\t', '\r');
        s.add(' ');
    } else if (name == "upper") {
        s = set_of('A', 'Z');
    } else if (name == "word") {
        s = word_set();
    } else if (name == "xdigit") {
        s = set_of('0', '9');
        s.add_range('a', 'f');
        s.add_range('A', 'F');
    } else {
        return false;
    }
    out = s;
    return true;
}

int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
bool is_letter(char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool is_word(char c) noexcept { return is_letter(c) || is_digit(c) || c == '_'; }

// ------------------------------------------------------------------------------------- the tree

enum class Kind : u8 { empty, set, begin, end, concat, alternate, repeat, group };

// Nodes are appended as the reader finishes them, so a node's children come before it and a
// subtree is a run of consecutive nodes: the compiler walks the vector once, front to back.
struct Node {
    Kind kind = Kind::empty;
    bool greedy = true;
    u32 a = 0;    // set: which; concat, alternate: the first of its kids; repeat, group: the child
    u32 b = 0;    // concat, alternate: how many kids; group: its number
    u32 min = 0;  // repeat
    u32 max = 0;
};

struct Tree {
    std::vector<Node> nodes;
    std::vector<u32> kids;
    std::vector<ByteSet> sets;
    std::vector<std::string> names;  // of group i + 1, "" without one
    u32 root = 0;
};

// ----------------------------------------------------------------------------------- the reader

class Reader {
public:
    Reader(std::string_view pattern, const Options& options, Tree& tree, Error& err)
        : p_(pattern), lim_(options.limits), tree_(tree), err_(err), fold_(options.case_insensitive),
          dotnl_(options.dot_newline) {}

    bool run() {
        if (p_.size() > lim_.pattern_bytes)
            return fail(lim_.pattern_bytes, "the pattern is longer than " + std::to_string(lim_.pattern_bytes) + " bytes");
        std::size_t i = 0;
        while (i < p_.size()) {
            const char c = p_[i];
            if (c == '(') {
                if (!open_group(i)) return false;
            } else if (c == ')') {
                if (!close_group(i)) return false;
            } else if (c == '|') {
                concat_top();
                stack_.push_back(Item{0, kBar, 0, false, false, i});
                ++i;
                operand_ = Operand::none;
            } else if (c == '*' || c == '+' || c == '?' || c == '{') {
                if (!repeat(i)) return false;
            } else if (c == '^' || c == '$') {
                push(Node{c == '^' ? Kind::begin : Kind::end});
                ++i;
                operand_ = Operand::anchor;
            } else if (c == '.') {
                ByteSet s;
                s.negate();
                if (!dotnl_) s.w[0] &= ~(u64{1} << '\n');
                push_set(s);
                ++i;
            } else if (c == '[') {
                if (!char_class(i)) return false;
            } else if (c == '\\') {
                if (!escape(i)) return false;
            } else {
                // (?i) folds ASCII letters only, so such a character would match only as written,
                // where a reader of (?i) expects its other case too; RE2 and PCRE read it as
                // characters when told the text is UTF-8. Written as escapes (\xC3), bytes are bytes.
                if (fold_ && static_cast<u8>(c) >= 0x80)
                    return fail(i, "a character beyond ASCII where (?i) is on: (?i) folds the ASCII letters only and the text is matched byte by "
                                   "byte, so it would match only as written; write each spelling with (?i) off around them, (?-i:É|é)");
                push_byte(static_cast<u8>(c));
                ++i;
            }
        }
        if (depth_ != 0) {
            std::size_t at = 0;
            for (const Item& it : stack_)
                if (it.mark == kOpen) at = it.at;
            return fail(at, "'(' without its ')'");
        }
        concat_top();
        alternate_top();
        tree_.root = stack_.back().node;
        return true;
    }

private:
    enum : u8 { kNode = 0, kOpen = 1, kBar = 2 };
    enum class Operand { none, atom, repeat, anchor };  // what a repeat operator would apply to

    struct Item {
        u32 node;
        u8 mark;
        u32 group;       // kOpen: the group's number, 0 for one that captures nothing
        bool fold;       // kOpen: the flags to go back to at its ')'
        bool dotnl;
        std::size_t at;  // kOpen: where it is, for the message
    };

    bool fail(std::size_t at, std::string message) {
        err_.offset = at;
        err_.message = std::move(message);
        return false;
    }

    void push(const Node& n) {
        tree_.nodes.push_back(n);
        stack_.push_back(Item{static_cast<u32>(tree_.nodes.size() - 1), kNode, 0, false, false, 0});
    }

    void push_set(const ByteSet& s) {
        u32 at = 0;
        while (at < tree_.sets.size() && !(tree_.sets[at] == s)) ++at;
        if (at == tree_.sets.size()) tree_.sets.push_back(s);
        Node n{Kind::set};
        n.a = at;
        push(n);
        operand_ = Operand::atom;
    }

    void push_byte(u8 b) {
        ByteSet s;
        s.add(b);
        if (fold_) s.fold();
        push_set(s);
    }

    // The nodes above the nearest '(' or '|' become one: a concatenation, or nothing at all.
    void concat_top() {
        std::size_t k = stack_.size();
        while (k > 0 && stack_[k - 1].mark == kNode) --k;
        const std::size_t count = stack_.size() - k;
        if (count == 1) return;
        Node n{count == 0 ? Kind::empty : Kind::concat};
        if (count > 1) {
            n.a = static_cast<u32>(tree_.kids.size());
            n.b = static_cast<u32>(count);
            for (std::size_t j = k; j < stack_.size(); ++j) tree_.kids.push_back(stack_[j].node);
            stack_.resize(k);
        }
        push(n);
    }

    // After concat_top: node '|' node '|' node above the nearest '(' become one alternation.
    void alternate_top() {
        std::size_t k = stack_.size() - 1;
        while (k >= 2 && stack_[k - 1].mark == kBar) k -= 2;
        if (k == stack_.size() - 1) return;
        Node n{Kind::alternate};
        n.a = static_cast<u32>(tree_.kids.size());
        for (std::size_t j = k; j < stack_.size(); j += 2) tree_.kids.push_back(stack_[j].node);
        n.b = static_cast<u32>(tree_.kids.size()) - n.a;
        stack_.resize(k);
        push(n);
    }

    bool open_group(std::size_t& i) {
        const std::size_t at = i;
        u32 group = 0;
        bool fold = fold_, dotnl = dotnl_;
        std::string name;
        bool capture = true;
        if (at + 1 < p_.size() && p_[at + 1] == '?') {
            capture = false;
            const char c = at + 2 < p_.size() ? p_[at + 2] : '\0';
            const char d = at + 3 < p_.size() ? p_[at + 3] : '\0';
            if (c == ':') {
                i = at + 3;
            } else if (c == '=' || c == '!') {
                return fail(at, "look-ahead ((?=...) and (?!...)) is not supported: it cannot be matched in linear time here");
            } else if (c == '<' && (d == '=' || d == '!')) {
                return fail(at, "look-behind ((?<=...) and (?<!...)) is not supported");
            } else if (c == '<' || (c == 'P' && d == '<')) {
                std::size_t j = at + (c == '<' ? 3 : 4);
                const std::size_t from = j;
                while (j < p_.size() && is_word(p_[j])) ++j;
                if (j == from || j >= p_.size() || p_[j] != '>' || is_digit(p_[from]) || j - from > kMaxName)
                    return fail(at, "a group's name is letters, digits and '_', not starting with a digit, at most " +
                                        std::to_string(kMaxName) + " characters, closed by '>'");
                name = std::string(p_.substr(from, j - from));
                for (const std::string& other : tree_.names)
                    if (other == name) return fail(at, "two groups are named '" + name + "'");
                capture = true;
                i = j + 1;
            } else if (c == 'P' && d == '=') {
                return fail(at, "back-references ((?P=name)) are not supported: they cannot be matched in linear time");
            } else if (c == '>') {
                return fail(at, "atomic groups ((?>...)) are not supported");
            } else if (c == '#') {
                return fail(at, "comments ((?#...)) are not supported");
            } else if (c == '(') {
                return fail(at, "conditions ((?(...)...)) are not supported");
            } else if (c == '|') {
                return fail(at, "branch-reset groups ((?|...)) are not supported");
            } else if (c == 'R' || c == '&' || c == 'P' || c == '+' || is_digit(c) || (c == '-' && is_digit(d))) {
                return fail(at, "recursion and calls to groups ((?R), (?1), (?&name)) are not supported");
            } else if (c == '\'') {
                return fail(at, "write a named group as (?<name>...)");
            } else {
                // Flags: (?i), (?s), (?is), (?-i), (?i:...), until the end of the group they are set in.
                std::size_t j = at + 2;
                bool on = true, any = false;
                for (; j < p_.size() && p_[j] != ')' && p_[j] != ':'; ++j) {
                    const char f = p_[j];
                    if (f == '-' && on) {
                        on = false;
                        continue;
                    }
                    any = true;
                    if (f == 'i') fold = on;
                    else if (f == 's') dotnl = on;
                    else if (f == 'm') return fail(j, "the flag m (multi-line) is not supported: ^ and $ are the text's start and end");
                    else if (f == 'U') return fail(j, "the flag U (lazy by default) is not supported: write x*? for a lazy repeat");
                    else if (f == 'x') return fail(j, "the flag x (free spacing) is not supported");
                    else return fail(at, "'(?' begins something this syntax does not have; the groups are (...), (?:...), (?<name>...) and the flags (?i), (?s)");
                }
                if (j >= p_.size() || !any) return fail(at, "'(?' without a flag or a group after it");
                if (p_[j] == ')') {  // set for the rest of the enclosing group; nothing to repeat
                    fold_ = fold;
                    dotnl_ = dotnl;
                    i = j + 1;
                    operand_ = Operand::none;
                    return true;
                }
                i = j + 1;
            }
        } else {
            i = at + 1;
        }
        if (depth_ == lim_.nesting)
            return fail(at, "groups are nested more than " + std::to_string(lim_.nesting) + " deep");
        if (capture) {
            const u32 most = std::min(lim_.groups, kMaxGroups);
            if (tree_.names.size() == most)
                return fail(at, "more than " + std::to_string(most) + " capturing groups; write (?:...) for one that captures nothing");
            tree_.names.push_back(std::move(name));
            group = static_cast<u32>(tree_.names.size());
        }
        ++depth_;
        stack_.push_back(Item{0, kOpen, group, fold_, dotnl_, at});
        fold_ = fold;
        dotnl_ = dotnl;
        operand_ = Operand::none;
        return true;
    }

    bool close_group(std::size_t& i) {
        if (depth_ == 0) return fail(i, "')' without a '(' before it; write \\) for the character");
        concat_top();
        alternate_top();
        const u32 body = stack_.back().node;
        stack_.pop_back();
        const Item open = stack_.back();
        stack_.pop_back();
        fold_ = open.fold;
        dotnl_ = open.dotnl;
        --depth_;
        if (open.group != 0) {
            Node n{Kind::group};
            n.a = body;
            n.b = open.group;
            push(n);
        } else {
            stack_.push_back(Item{body, kNode, 0, false, false, 0});
        }
        ++i;
        operand_ = Operand::atom;
        return true;
    }

    // {n}, {n,} or {n,m} at `i`: the counts and the byte after the '}'.
    bool counts(std::size_t i, u32& min, u32& max, std::size_t& after) const noexcept {
        auto number = [&](std::size_t& j, u32& out) {
            const std::size_t from = j;
            u64 v = 0;
            while (j < p_.size() && is_digit(p_[j]) && j - from < 9) v = v * 10 + static_cast<u64>(p_[j++] - '0');
            out = static_cast<u32>(v);
            return j > from && !(j < p_.size() && is_digit(p_[j]));
        };
        std::size_t j = i + 1;
        if (!number(j, min)) return false;
        max = min;
        if (j < p_.size() && p_[j] == ',') {
            ++j;
            if (j < p_.size() && p_[j] == '}') max = kInf;
            else if (!number(j, max)) return false;
        }
        if (j >= p_.size() || p_[j] != '}') return false;
        after = j + 1;
        return true;
    }

    bool repeat(std::size_t& i) {
        const std::size_t at = i;
        u32 min = 0, max = kInf;
        std::size_t j = at + 1;
        if (p_[at] == '+') {
            min = 1;
        } else if (p_[at] == '?') {
            max = 1;
        } else if (p_[at] == '{' && !counts(at, min, max, j)) {
            return fail(at, "'{' begins a repeat count ({2}, {2,} or {2,5}, at most nine digits); write \\{ for the character");
        }
        if (operand_ == Operand::repeat)
            return fail(at, "a repeat directly after a repeat; put the first in a group: (?:x*)* (and x*+, a possessive repeat, is not supported)");
        if (operand_ == Operand::anchor) return fail(at, "an anchor (^, $, \\A, \\z) cannot be repeated");
        if (operand_ == Operand::none) return fail(at, "nothing to repeat before '" + std::string(1, p_[at]) + "'; write \\" + std::string(1, p_[at]) + " for the character");
        if (max != kInf && min > max) return fail(at, "the repeat's counts are out of order: {" + std::to_string(min) + "," + std::to_string(max) + "}");
        if (min > lim_.repeat || (max != kInf && max > lim_.repeat))
            return fail(at, "a repeat count is over " + std::to_string(lim_.repeat));
        Node n{Kind::repeat};
        n.min = min;
        n.max = max;
        if (j < p_.size() && p_[j] == '?') {
            n.greedy = false;
            ++j;
        }
        n.a = stack_.back().node;
        stack_.pop_back();
        push(n);
        operand_ = Operand::repeat;
        i = j;
        return true;
    }

    // What a backslash and the bytes after it stand for: one byte, a set, or an anchor.
    struct Escaped {
        enum { byte, set, begin, end } kind = byte;
        u8 value = 0;
        ByteSet members;
    };

    bool escaped(std::size_t& i, bool in_class, Escaped& out) {
        const std::size_t at = i;
        if (at + 1 >= p_.size()) return fail(at, "a backslash at the pattern's end; write \\\\ for the character");
        const char c = p_[at + 1];
        i = at + 2;
        switch (c) {
        case 'd':
        case 'D':
            out.kind = Escaped::set;
            out.members = digit_set();
            break;
        case 'w':
        case 'W':
            out.kind = Escaped::set;
            out.members = word_set();
            break;
        case 's':
        case 'S':
            out.kind = Escaped::set;
            out.members = space_set();
            break;
        case 't': out.value = '\t'; return true;
        case 'n': out.value = '\n'; return true;
        case 'r': out.value = '\r'; return true;
        case 'f': out.value = '\f'; return true;
        case 'v': out.value = '\v'; return true;
        case 'a': out.value = '\a'; return true;
        case 'x': {
            int v = -1;
            if (i < p_.size() && p_[i] == '{') {
                std::size_t j = i + 1;
                int acc = 0, digits = 0;
                while (j < p_.size() && hex_value(p_[j]) >= 0 && digits < 8) {
                    acc = acc < 0x1000 ? acc * 16 + hex_value(p_[j]) : 0x1000;
                    ++j;
                    ++digits;
                }
                if (digits == 0 || j >= p_.size() || p_[j] != '}') return fail(at, "\\x{ takes hexadecimal digits and a '}'");
                if (acc > 0xff) return fail(at, "\\x{...} above FF: the text is matched byte by byte; write a character beyond ASCII as its bytes, or as itself");
                v = acc;
                i = j + 1;
            } else if (i + 1 < p_.size() && hex_value(p_[i]) >= 0 && hex_value(p_[i + 1]) >= 0) {
                v = hex_value(p_[i]) * 16 + hex_value(p_[i + 1]);
                i += 2;
            } else {
                return fail(at, "\\x takes two hexadecimal digits (\\x2F)");
            }
            out.value = static_cast<u8>(v);
            return true;
        }
        case 'A':
        case 'z':
            if (in_class) return fail(at, "an anchor inside [...]");
            out.kind = c == 'A' ? Escaped::begin : Escaped::end;
            return true;
        case 'b':
        case 'B':
            return fail(at, in_class ? "\\b inside [...] is not supported; write \\x08 for a backspace" : "word boundaries (\\b, \\B) are not supported");
        case 'Z': return fail(at, "\\Z is not supported; \\z and $ are the text's end");
        case 'Q':
        case 'E':
            return fail(at, "\\Q...\\E is not supported; escape each character");
        case 'p':
        case 'P':
            return fail(at, "Unicode classes (\\p{...}) are not supported: the text is matched byte by byte");
        case 'k':
        case 'g':
            return fail(at, "back-references are not supported: they cannot be matched in linear time");
        default: break;
        }
        if (out.kind == Escaped::set) {
            if (c == 'D' || c == 'W' || c == 'S') out.members.negate();
            return true;
        }
        if (is_digit(c))
            return fail(at, c == '0' ? "\\0 is not supported; write \\x00" : "back-references (\\1) are not supported: they cannot be matched in linear time");
        if (static_cast<u8>(c) < 0x80 && !is_word(c)) {  // punctuation stands for itself
            out.value = static_cast<u8>(c);
            return true;
        }
        return fail(at, "the escape \\" + (static_cast<u8>(c) < 0x80 ? std::string(1, c) : std::string("(byte)")) + " is not supported");
    }

    bool escape(std::size_t& i) {
        Escaped e;
        if (!escaped(i, false, e)) return false;
        if (e.kind == Escaped::byte) {
            push_byte(e.value);
        } else if (e.kind == Escaped::set) {
            if (fold_) e.members.fold();  // none of \d \w \s changes; kept for the day one does
            push_set(e.members);
        } else {
            push(Node{e.kind == Escaped::begin ? Kind::begin : Kind::end});
            operand_ = Operand::anchor;
        }
        return true;
    }

    bool char_class(std::size_t& i) {
        const std::size_t at = i;
        std::size_t j = at + 1;
        bool negated = false;
        if (j < p_.size() && p_[j] == '^') {
            negated = true;
            ++j;
        }
        ByteSet s;
        bool first = true;
        for (;; first = false) {
            if (j >= p_.size()) return fail(at, "'[' without its ']'; write \\[ for the character");
            if (p_[j] == ']' && !first) break;
            if (p_[j] == '[' && j + 1 < p_.size() && p_[j + 1] == ':') {
                const std::size_t end = p_.find(":]", j + 2);
                ByteSet named;
                std::string_view name = end == std::string_view::npos ? std::string_view() : p_.substr(j + 2, end - j - 2);
                const bool inverted = !name.empty() && name.front() == '^';
                if (inverted) name.remove_prefix(1);
                if (!posix_set(name, named)) return fail(j, "an unknown class name inside [...]; the names are alnum, alpha, ascii, blank, cntrl, digit, graph, lower, print, punct, space, upper, word, xdigit");
                if (inverted) named.negate();
                s.add_set(named);
                j = end + 2;
                continue;
            }
            // One member, or the low end of a range.
            Escaped lo;
            const std::size_t lo_at = j;
            if (p_[j] == '\\') {
                if (!escaped(j, true, lo)) return false;
            } else {
                if (static_cast<u8>(p_[j]) >= 0x80)
                    return fail(j, "a character beyond ASCII inside [...]: the text is matched byte by byte, so the set would hold its bytes, not the character; write it outside the brackets, (?:é|è), or its bytes as \\xHH");
                lo.value = static_cast<u8>(p_[j]);
                ++j;
            }
            const bool range = j + 1 < p_.size() && p_[j] == '-' && p_[j + 1] != ']';
            if (!range) {
                if (lo.kind == Escaped::set) s.add_set(lo.members);
                else s.add(lo.value);
                continue;
            }
            if (lo.kind == Escaped::set) return fail(lo_at, "a range inside [...] cannot begin with a class such as \\d; put the '-' last for the character");
            ++j;
            Escaped hi;
            const std::size_t hi_at = j;
            if (p_[j] == '\\') {
                if (!escaped(j, true, hi)) return false;
            } else {
                if (static_cast<u8>(p_[j]) >= 0x80) return fail(j, "a character beyond ASCII inside [...]; write its bytes as \\xHH");
                hi.value = static_cast<u8>(p_[j]);
                ++j;
            }
            if (hi.kind == Escaped::set) return fail(hi_at, "a range inside [...] cannot end with a class such as \\d");
            if (hi.value < lo.value) return fail(lo_at, "a range inside [...] is out of order");
            s.add_range(lo.value, hi.value);
        }
        if (fold_) s.fold();
        if (negated) s.negate();
        push_set(s);
        i = j + 1;
        return true;
    }

    std::string_view p_;
    const Limits& lim_;
    Tree& tree_;
    Error& err_;
    std::vector<Item> stack_;
    bool fold_;
    bool dotnl_;
    u32 depth_ = 0;
    Operand operand_ = Operand::none;
};

// ----------------------------------------------------------------------------------- the program

enum class Op : u8 { byte, range, set, split, save, begin, end, match, fail, nop };

// One instruction of the compiled program, twelve bytes.
struct Inst {
    Op op = Op::fail;
    u8 a = 0;      // byte: the byte; range: the low end; save: the slot; split: 1 for a loop over one eater
    u16 out = 0;   // where to go on; split: the way tried first
    u16 b = 0;     // split: the other way; range: the high end; set: which
    u16 mark = 0;  // 1 + the row of the backtracker's memory, 0 for an instruction with one way in
    u32 look = 0;  // split: where its row of `decide` begins; an eater: how many eaters follow one
                   // another from here, each the next instruction (0: go by `out`)
};

struct Compiled {
    std::string pattern;
    std::vector<Inst> prog;       // prog[0] is where a match starts
    std::vector<ByteSet> sets;
    std::vector<std::string> names;  // of group i + 1; none when no group has one
    u32 groups = 0;
    u32 marks = 0;
    bool anchored = false;        // a match can only begin at the text's start
    bool anchored_end = false;    // a match can only end at the text's end
    bool empty_loop = false;      // a repeat that can run again over an operand that can match nothing
    u32 min_len = 0;
    std::string suffix;           // every match ends the text, with these bytes

    // The match table: row * stride + class -> the next row's offset. Row 0 is "no match is
    // possible any more", row 1 "there is a match"; both lead to themselves.
    std::vector<u16> table;
    u8 cls[256] = {};
    u32 stride = 0;
    u32 start = 0;
    u32 states = 0;

    // For the walk. `decide`: for each split and each class of the next byte (the last column: the
    // text's end), 0 the first way, 1 the other, 2 when the byte does not say and `live` is asked.
    // `back`: the second table, read from the text's end: a row is the set of instructions from
    // which the rest of the text still reaches a match, one cell for each class of byte (the text's
    // end is not one); row * (stride - 1) + class -> the offset of the row one byte earlier.
    // `back_inverse` is 65,536 / (stride - 1) rounded up, so that offset * back_inverse >> 16 is the
    // row: with width w and w * back_inverse = 65,536 + e, e < w, a row r gives r * 65,536 + r * e,
    // and r * e < r * w, an offset, below 65,536. `live`: each row's set as bits, twice: at a
    // position inside the text, and at the text's start, where `^` holds.
    bool walk = false;
    bool walk_live = false;  // some split, or the match's start, needs `live`
    std::vector<u8> decide;
    std::vector<u16> back;
    std::vector<u64> live;
    u32 back_inverse = 0;
    u32 live_words = 0;

    // The match table's rows from which some text still reaches a match, a bit a row: more than
    // row 0 can be without one (`a$b` after its "a"). What Regex::may_begin_with answers from, when
    // a configuration loads: last here, so that what a match reads lies where it did without it.
    std::vector<u64> reach;
};

bool is_eater(Op op) noexcept { return op == Op::byte || op == Op::range || op == Op::set; }

bool eats(const Inst& in, const ByteSet* sets, u8 c) noexcept {
    switch (in.op) {
    case Op::byte: return c == in.a;
    case Op::range: return c >= in.a && c <= in.b;
    case Op::set: return sets[in.b].has(c);
    default: return false;
    }
}

// ---------------------------------------------------------------------------------- the compiler

// A piece of program under construction: where it starts, and the targets still to be filled in
// (2 * instruction + which of its two).
struct Frag {
    u32 begin = 0;
    std::vector<u32> holes;
    bool nullable = false;  // can match without eating a byte
};

struct Wide {  // an instruction while compiling: targets not yet narrowed
    Op op = Op::fail;
    u8 a = 0;
    u8 hi = 0;
    u32 out = kHole;
    u32 b = kHole;
};

class Compiler {
public:
    Compiler(const Tree& tree, const Limits& lim, Compiled& out, Error& err)
        : tree_(tree), limit_(std::min(lim.program, kMaxProgram)), out_(out), err_(err) {}

    bool run() {
        const std::size_t n = tree_.nodes.size();
        std::vector<Frag> frag(n);
        std::vector<u32> lo(n), hi(n);
        for (std::size_t id = 0; id < n; ++id) {
            const Node& nd = tree_.nodes[id];
            Frag f;
            switch (nd.kind) {
            case Kind::empty:
                f = one(Wide{Op::nop}, true);
                lo[id] = f.begin;
                break;
            case Kind::begin:
            case Kind::end:
                f = one(Wide{nd.kind == Kind::begin ? Op::begin : Op::end}, true);
                lo[id] = f.begin;
                break;
            case Kind::set:
                f = one(eater(tree_.sets[nd.a]), false);
                lo[id] = f.begin;
                break;
            case Kind::concat: {
                f = std::move(frag[tree_.kids[nd.a]]);
                for (u32 k = 1; k < nd.b; ++k) f = cat(std::move(f), std::move(frag[tree_.kids[nd.a + k]]));
                lo[id] = lo[tree_.kids[nd.a]];
                break;
            }
            case Kind::alternate: {  // a|b|c is a|(b|c): the first is tried first
                f = std::move(frag[tree_.kids[nd.a + nd.b - 1]]);
                for (u32 k = nd.b - 1; k-- > 0;) {
                    Frag& left = frag[tree_.kids[nd.a + k]];
                    Wide w{Op::split};
                    w.out = left.begin;
                    w.b = f.begin;
                    const u32 pc = emit(w);
                    left.holes.insert(left.holes.end(), f.holes.begin(), f.holes.end());
                    f = Frag{pc, std::move(left.holes), left.nullable || f.nullable};
                }
                lo[id] = lo[tree_.kids[nd.a]];
                break;
            }
            case Kind::group: {
                Frag& body = frag[nd.a];
                Wide open{Op::save};
                open.a = static_cast<u8>(2 * nd.b);
                open.out = body.begin;
                const u32 s0 = emit(open);
                Wide close{Op::save};
                close.a = static_cast<u8>(2 * nd.b + 1);
                const u32 s1 = emit(close);
                patch(body.holes, s1);
                f = Frag{s0, {2 * s1}, body.nullable};
                lo[id] = lo[nd.a];
                break;
            }
            case Kind::repeat:
                if (!repeat(nd, std::move(frag[nd.a]), lo[nd.a], hi[nd.a], f)) return false;
                lo[id] = lo[nd.a];
                break;
            }
            if (prog_.size() > limit_) return too_large();
            hi[id] = static_cast<u32>(prog_.size());
            frag[id] = std::move(f);
        }
        // Group 0 around everything, then the match.
        Frag& body = frag[tree_.root];
        Wide open{Op::save};
        open.out = body.begin;
        const u32 s0 = emit(open);
        Wide close{Op::save};
        close.a = 1;
        const u32 s1 = emit(close);
        patch(body.holes, s1);
        prog_[s1].out = emit(Wide{Op::match});
        dead_ = emit(Wide{Op::fail});
        if (prog_.size() > limit_) return too_large();
        return finish(s0);
    }

private:
    bool too_large() {
        err_.offset = 0;
        err_.message = "the pattern compiles to more than " + std::to_string(limit_) +
                       " instructions; counted repeats multiply: x{100} is a hundred copies of x";
        return false;
    }

    u32 emit(const Wide& w) {
        prog_.push_back(w);
        return static_cast<u32>(prog_.size() - 1);
    }

    Frag one(const Wide& w, bool nullable) {
        const u32 pc = emit(w);
        return Frag{pc, {2 * pc}, nullable};
    }

    // The instruction that eats one byte of `s`: a byte, a range, or a set when it is neither.
    Wide eater(const ByteSet& s) {
        unsigned first = 256, last = 0, count = 0;
        for (unsigned b = 0; b < 256; ++b) {
            if (!s.has(b)) continue;
            if (first == 256) first = b;
            last = b;
            ++count;
        }
        Wide w;
        if (count == 1) {
            w.op = Op::byte;
            w.a = static_cast<u8>(first);
        } else if (count > 1 && count == last - first + 1) {
            w.op = Op::range;
            w.a = static_cast<u8>(first);
            w.hi = static_cast<u8>(last);
        } else {  // also the empty set, which eats nothing
            w.op = Op::set;
            u32 at = 0;
            while (at < out_.sets.size() && !(out_.sets[at] == s)) ++at;
            if (at == out_.sets.size()) out_.sets.push_back(s);
            w.b = at;  // a set's number, not a target
        }
        return w;
    }

    void patch(const std::vector<u32>& holes, u32 target) {
        for (const u32 h : holes) (h & 1 ? prog_[h >> 1].b : prog_[h >> 1].out) = target;
    }

    Frag cat(Frag a, Frag b) {
        patch(a.holes, b.begin);
        return Frag{a.begin, std::move(b.holes), a.nullable && b.nullable};
    }

    // A split whose first way is `body` when greedy, the way out when lazy; the way out is the hole.
    u32 split(u32 body, bool greedy, u32& hole) {
        Wide w{Op::split};
        (greedy ? w.out : w.b) = body;
        const u32 pc = emit(w);
        hole = 2 * pc + (greedy ? 1 : 0);
        return pc;
    }

    Frag plus(Frag a, bool greedy) {
        u32 hole = 0;
        const u32 pc = split(a.begin, greedy, hole);
        patch(a.holes, pc);
        return Frag{a.begin, {hole}, a.nullable};
    }

    Frag quest(Frag a, bool greedy) {
        u32 hole = 0;
        const u32 pc = split(a.begin, greedy, hole);
        a.holes.push_back(hole);
        return Frag{pc, std::move(a.holes), true};
    }

    // x* loops back to one split. When x can match nothing, that split alone would let the empty
    // way through x take the loop's place in the order the ways are tried, so it is (x+)? instead,
    // which is how RE2 compiles it too.
    Frag star(Frag a, bool greedy) {
        if (a.nullable) return quest(plus(std::move(a), greedy), greedy);
        u32 hole = 0;
        const u32 pc = split(a.begin, greedy, hole);
        patch(a.holes, pc);
        return Frag{pc, {hole}, true};
    }

    // Another copy of the instructions [lo, hi) of `src`, none of whose holes is filled yet.
    Frag clone(const Frag& src, u32 lo, u32 hi) {
        const u32 delta = static_cast<u32>(prog_.size()) - lo;
        for (u32 pc = lo; pc < hi; ++pc) {
            Wide w = prog_[pc];
            if (w.out != kHole) w.out += delta;
            if (w.op == Op::split && w.b != kHole) w.b += delta;
            prog_.push_back(w);
        }
        Frag f{src.begin + delta, src.holes, src.nullable};
        for (u32& h : f.holes) h += 2 * delta;
        return f;
    }

    // x{n,m} written out: n copies of x, then m - n optional ones nested, x{2,4} = xx(x(x)?)?;
    // x{n,} = n - 1 copies and x+.
    bool repeat(const Node& nd, Frag child, u32 lo, u32 hi, Frag& out) {
        if (nd.max == 0) {  // x{0}: nothing; x's instructions are left unreachable
            out = one(Wide{Op::nop}, true);
            return true;
        }
        const u32 copies = nd.max == kInf ? std::max(nd.min, 1u) : nd.max;
        if (child.nullable && copies + (nd.max == kInf ? 1u : 0u) > 1) out_.empty_loop = true;
        const u64 size = hi - lo;
        const u64 splits = nd.max == kInf ? 1 : nd.max - nd.min;
        if (prog_.size() + (copies - 1) * size + splits > limit_) return too_large();
        std::vector<Frag> c;
        c.reserve(copies);
        c.push_back(std::move(child));
        for (u32 k = 1; k < copies; ++k) c.push_back(clone(c[0], lo, hi));
        Frag tail;
        u32 required = nd.min;
        if (nd.max == kInf) {
            if (nd.min == 0) {
                out = star(std::move(c[0]), nd.greedy);
                return true;
            }
            tail = plus(std::move(c[copies - 1]), nd.greedy);
            required = nd.min - 1;
        } else if (nd.max > nd.min) {
            tail = quest(std::move(c[copies - 1]), nd.greedy);
            for (u32 k = copies - 1; k-- > nd.min;) tail = quest(cat(std::move(c[k]), std::move(tail)), nd.greedy);
        } else {  // x{n}
            tail = std::move(c[copies - 1]);
            required = nd.min - 1;
        }
        for (u32 k = required; k-- > 0;) tail = cat(std::move(c[k]), std::move(tail));
        out = std::move(tail);
        return true;
    }

    // The instruction `pc` leads to once the do-nothing ones are stepped over.
    u32 follow(u32 pc) const noexcept {
        for (std::size_t steps = 0; prog_[pc].op == Op::nop; ++steps) {
            if (steps > prog_.size()) return dead_;
            pc = prog_[pc].out;
        }
        return pc;
    }

    // The reachable instructions renumbered in the order they are tried, the first way after an
    // instruction next to it, and the ones with two ways in given a row of the backtracker's memory.
    bool finish(u32 start) {
        std::vector<u32> number(prog_.size(), kNone), order, todo{follow(start)};
        while (!todo.empty()) {
            const u32 pc = todo.back();
            todo.pop_back();
            if (number[pc] != kNone) continue;
            number[pc] = static_cast<u32>(order.size());
            order.push_back(pc);
            const Wide& w = prog_[pc];
            if (w.op == Op::split) todo.push_back(follow(w.b));
            if (w.op != Op::match && w.op != Op::fail) todo.push_back(follow(w.out));
        }
        out_.prog.resize(order.size());
        std::vector<u32> ways_in(order.size(), 0);
        for (std::size_t k = 0; k < order.size(); ++k) {
            const Wide& w = prog_[order[k]];
            Inst& in = out_.prog[k];
            in.op = w.op;
            in.a = w.a;
            if (w.op == Op::match || w.op == Op::fail) continue;
            in.out = static_cast<u16>(number[follow(w.out)]);
            ++ways_in[in.out];
            if (w.op == Op::split) {
                in.b = static_cast<u16>(number[follow(w.b)]);
                ++ways_in[in.b];
            } else if (w.op == Op::range) {
                in.b = w.hi;
            } else if (w.op == Op::set) {
                in.b = static_cast<u16>(w.b);
            }
        }
        for (std::size_t k = 0; k < order.size(); ++k)
            if (ways_in[k] >= 2) out_.prog[k].mark = static_cast<u16>(++out_.marks);
        for (std::size_t k = order.size(); k-- > 0;) {
            Inst& in = out_.prog[k];
            if (is_eater(in.op) && in.out == k + 1) in.look = 1 + (is_eater(out_.prog[k + 1].op) ? out_.prog[k + 1].look : 0);
            if (in.op == Op::split && is_eater(out_.prog[in.out].op) && out_.prog[in.out].out == k) in.a = 1;  // x+, x*: greedy
        }
        return true;
    }

    const Tree& tree_;
    u32 limit_;
    Compiled& out_;
    Error& err_;
    std::vector<Wide> prog_;
    u32 dead_ = 0;
};

// ------------------------------------------------------------------------------- the match table

// The program made deterministic for one question: is there a match anywhere in the text. A row is
// a set of instructions the nondeterministic machine could be at; a column is a class of bytes the
// pattern cannot tell apart, and one more for the text's end, where `$` is decided. Since the
// question is only whether, the order the ways are tried in does not matter and a row with a match
// in it is the one row "yes". Built whole, here, within `cells` and a bound on the work.
class TableBuilder {
public:
    TableBuilder(Compiled& m, u32 cells) : m_(m), cells_(std::min(cells, kMaxCells)), seen_(m.prog.size(), 0) {}

    // What `seeds` lead to without eating a byte: the instructions that eat one, and the `$` not
    // yet decided; true when a match is among them. `at_begin` lets `^` through, `at_end` `$`.
    bool closure(const std::vector<u16>& seeds, bool at_begin, bool at_end, std::vector<u16>& kernel) {
        ++gen_;
        kernel.clear();
        bool match = false;
        low_ = kNoPc;
        todo_.assign(seeds.begin(), seeds.end());
        while (!todo_.empty()) {
            const u16 pc = todo_.back();
            todo_.pop_back();
            if (seen_[pc] == gen_) continue;
            seen_[pc] = gen_;
            ++work_;
            const Inst& in = m_.prog[pc];
            switch (in.op) {
            case Op::byte:
            case Op::range:
            case Op::set:
                if (!at_end) kernel.push_back(pc);
                break;
            case Op::match:
                match = true;
                low_ = std::min<u32>(low_, pc);
                break;
            case Op::split:
                todo_.push_back(in.b);
                todo_.push_back(in.out);
                break;
            case Op::save: todo_.push_back(in.out); break;
            case Op::begin:
                if (at_begin) todo_.push_back(in.out);
                break;
            case Op::end:
                if (at_end) todo_.push_back(in.out);
                else kernel.push_back(pc);
                break;
            case Op::fail:
            case Op::nop: break;
            }
        }
        std::sort(kernel.begin(), kernel.end());
        return match;
    }

    // Whether a match can begin only at the text's start: from any later position nothing leads to
    // an instruction that eats a byte, nor to a match, the text's end included.
    bool anchored() {
        std::vector<u16> kernel, ends, none;
        if (closure({0}, false, false, kernel)) return false;
        for (const u16 pc : kernel) {
            if (m_.prog[pc].op != Op::end) return false;
            ends.push_back(m_.prog[pc].out);
        }
        return !closure(ends, false, true, none);
    }

    // Whether a match can end only at the text's end: no way leads from the program's start to a
    // match without passing a `$`, which holds nowhere else, and after which nothing is eaten. A
    // `^` is let through wherever it stands, so a way no text can take (`a^b`) counts as one, and
    // the answer errs to "no".
    bool anchored_end() {
        ++gen_;
        todo_.clear();
        todo_.push_back(0);
        while (!todo_.empty()) {
            const u16 pc = todo_.back();
            todo_.pop_back();
            if (seen_[pc] == gen_) continue;
            seen_[pc] = gen_;
            const Inst& in = m_.prog[pc];
            switch (in.op) {
            case Op::match: return false;
            case Op::split:
                todo_.push_back(in.b);
                todo_.push_back(in.out);
                break;
            case Op::byte:
            case Op::range:
            case Op::set:
            case Op::save:
            case Op::begin: todo_.push_back(in.out); break;
            case Op::end:
            case Op::fail:
            case Op::nop: break;
            }
        }
        return true;
    }

    // Bytes the program treats alike share a class: every set an instruction eats splits the
    // classes it cuts through.
    void classes() {
        u32 count = 1;
        for (const Inst& in : m_.prog) {
            if (in.op != Op::byte && in.op != Op::range && in.op != Op::set) continue;
            int inside[256], outside[256];
            std::fill(inside, inside + 256, -1);
            std::fill(outside, outside + 256, -1);
            u32 next = 0;
            for (unsigned b = 0; b < 256; ++b) {
                int& slot = eats(in, m_.sets.data(), static_cast<u8>(b)) ? inside[m_.cls[b]] : outside[m_.cls[b]];
                if (slot < 0) slot = static_cast<int>(next++);
                m_.cls[b] = static_cast<u8>(slot);
            }
            count = next;
        }
        m_.stride = count + 1;  // and the text's end
    }

    bool build() {
        classes();
        const u32 stride = m_.stride, eot = stride - 1;
        if (u64{2} * stride > cells_) return false;
        u8 sample[256];
        for (unsigned b = 256; b-- > 0;) sample[m_.cls[b]] = static_cast<u8>(b);

        std::map<std::vector<u16>, u32> rows;       // a row's instructions (and whether it is the start) -> its number
        std::vector<std::vector<u16>> kernels(2);   // rows 0 and 1 hold none
        std::vector<u16>& t = m_.table;
        t.assign(std::size_t{2} * stride, 0);
        std::fill(t.begin() + stride, t.end(), static_cast<u16>(stride));

        std::vector<u16> seeds{0}, kernel;
        if (closure(seeds, true, false, kernel)) {
            m_.start = stride;  // the empty match at the start: every text matches
        } else if (kernel.empty()) {
            m_.start = 0;
        } else {
            if (u64{3} * stride > cells_) return false;
            kernel.push_back(0xffff);  // the start row is its own: only there does `^` hold at the text's end
            rows.emplace(kernel, 2);
            kernels.push_back(kernel);
            t.resize(t.size() + stride, 0);
            m_.start = 2 * stride;
        }
        for (u32 row = 2; row < kernels.size(); ++row) {
            const bool first = kernels[row].back() == 0xffff;
            const std::size_t count = kernels[row].size() - (first ? 1 : 0);
            for (u32 c = 0; c < eot; ++c) {
                seeds.clear();
                seeds.push_back(0);  // a match may begin at any byte
                for (std::size_t k = 0; k < count; ++k) {
                    const Inst& in = m_.prog[kernels[row][k]];
                    if (eats(in, m_.sets.data(), sample[c])) seeds.push_back(in.out);
                }
                u32 to = 0;
                if (closure(seeds, false, false, kernel)) {
                    to = 1;
                } else if (!kernel.empty()) {
                    const auto [it, added] = rows.emplace(kernel, static_cast<u32>(kernels.size()));
                    if (added) {
                        if ((kernels.size() + 1) * u64{stride} > cells_) return false;
                        kernels.push_back(kernel);
                        t.resize(t.size() + stride, 0);
                    }
                    to = it->second;
                }
                t[std::size_t{row} * stride + c] = static_cast<u16>(to * stride);
                if (work_ > kWork) return false;
            }
            seeds.clear();
            for (std::size_t k = 0; k < count; ++k)
                if (m_.prog[kernels[row][k]].op == Op::end) seeds.push_back(m_.prog[kernels[row][k]].out);
            t[std::size_t{row} * stride + eot] = closure(seeds, first, true, kernel) ? static_cast<u16>(stride) : u16{0};
        }
        m_.states = static_cast<u32>(kernels.size());
        return true;
    }

    // Which rows of the match table still lead to a match: the row "yes", a row that answers yes
    // when the text ends there, and every row a byte takes to one of those. Found backwards from
    // them, each cell of the table looked at twice.
    void build_reach() {
        const u32 stride = m_.stride, eot = stride - 1, rows = m_.states;
        const std::vector<u16>& t = m_.table;
        // The rows that lead to each row, listed one row after another: `at[r]` ends up where the
        // list of row r begins, and `at[r + 1]` where it ends.
        std::vector<u32> at(std::size_t{rows} + 1, 0);
        for (u32 r = 2; r < rows; ++r)
            for (u32 c = 0; c < eot; ++c) ++at[t[std::size_t{r} * stride + c] / stride];
        for (u32 r = 0; r < rows; ++r) at[r + 1] += at[r];
        std::vector<u16> from(at[rows]);
        for (u32 r = 2; r < rows; ++r)
            for (u32 c = 0; c < eot; ++c) from[--at[t[std::size_t{r} * stride + c] / stride]] = static_cast<u16>(r);

        m_.reach.assign((std::size_t{rows} + 63) / 64, 0);
        todo_.clear();
        const auto reached = [&](u32 r) {
            u64& word = m_.reach[r >> 6];
            const u64 bit = u64{1} << (r & 63);
            if ((word & bit) != 0) return;
            word |= bit;
            todo_.push_back(static_cast<u16>(r));
        };
        reached(1);
        for (u32 r = 2; r < rows; ++r)
            if (t[std::size_t{r} * stride + eot] == stride) reached(r);
        while (!todo_.empty()) {
            const u32 r = todo_.back();
            todo_.pop_back();
            for (u32 k = at[r]; k < at[r + 1]; ++k) reached(from[k]);
        }
    }

    // The joint table of several programs laid one after another (`entries[k]`: where the k-th
    // begins; one more entry: where the last ends): which is the first of them to match a text. A
    // row is the instructions waiting together with the best pattern matched so far, and whatever
    // belongs to a pattern after the best is dropped: nothing it finds changes the answer. A row's
    // last cell is the answer if the text ends there, a pattern's number or kNoRule. Row 0 answers
    // none and stays: the run stops there.
    bool build_set(const std::vector<u16>& entries, const std::vector<u8>& anchored) {
        work_ = 0;
        classes();
        const u32 stride = m_.stride, last = stride - 1;
        if (u64{2} * stride > cells_) return false;
        u8 sample[256];
        for (unsigned b = 256; b-- > 0;) sample[m_.cls[b]] = static_cast<u8>(b);
        const std::size_t rules = entries.size() - 1;
        const auto rule_of = [&](u32 pc) {
            return static_cast<u32>(std::upper_bound(entries.begin(), entries.begin() + static_cast<std::ptrdiff_t>(rules), pc) - entries.begin()) - 1;
        };
        std::vector<u16> restart;  // where a match may begin at a later byte
        for (std::size_t r = 0; r < rules; ++r)
            if (anchored[r] == 0) restart.push_back(entries[r]);

        // A row's instructions, its best and whether it is the start -> its number.
        struct Hash {
            std::size_t operator()(const std::vector<u16>& key) const noexcept {
                u64 h = 0xcbf29ce484222325ull;
                for (const u16 v : key) h = (h ^ v) * 0x100000001b3ull;
                return static_cast<std::size_t>(h ^ (h >> 29));
            }
        };
        std::unordered_map<std::vector<u16>, u32, Hash> rows;
        std::vector<std::vector<u16>> kernels(1);  // row 0 holds none
        std::vector<u16>& t = m_.table;
        t.assign(stride, 0);
        t[last] = static_cast<u16>(kNoRule);

        // After a closure: the best of `best` and the patterns it reached a match of, `kernel` cut
        // down to the patterns before that one.
        const auto settle = [&](u32 best, std::vector<u16>& kernel) {
            if (low_ != kNoPc) best = std::min(best, rule_of(low_));
            if (best != kNoRule) kernel.erase(std::lower_bound(kernel.begin(), kernel.end(), entries[best]), kernel.end());
            return best;
        };
        // The row of a kernel and its best, added if new; -1 past the bound.
        const auto row_of = [&](std::vector<u16>& kernel, u32 best, bool first) -> long {
            if (kernel.empty() && best == kNoRule && restart.empty()) return 0;
            kernel.push_back(static_cast<u16>(best));
            kernel.push_back(first ? 1 : 0);
            work_ += kernel.size();
            const auto [it, added] = rows.emplace(kernel, static_cast<u32>(kernels.size()));
            if (added) {
                if ((kernels.size() + 1) * u64{stride} > cells_) return -1;
                kernels.push_back(kernel);
                t.resize(t.size() + stride, 0);
            }
            return it->second;
        };

        std::vector<u16> seeds(entries.begin(), entries.begin() + static_cast<std::ptrdiff_t>(rules)), kernel;
        closure(seeds, true, false, kernel);
        const long start = row_of(kernel, settle(kNoRule, kernel), true);
        if (start < 0) return false;
        m_.start = static_cast<u32>(start) * stride;
        for (u32 row = 1; row < kernels.size(); ++row) {
            const std::size_t count = kernels[row].size() - 2;
            const u32 best = kernels[row][count];
            const bool first = kernels[row][count + 1] == 1;
            const u32 limit = best == kNoRule ? 0x10000u : entries[best];
            for (u32 c = 0; c < last; ++c) {
                seeds.clear();
                for (const u16 e : restart) {
                    if (e >= limit) break;
                    seeds.push_back(e);
                }
                for (std::size_t k = 0; k < count; ++k) {
                    const Inst& in = m_.prog[kernels[row][k]];
                    if (eats(in, m_.sets.data(), sample[c])) seeds.push_back(in.out);
                }
                closure(seeds, false, false, kernel);
                const long to = row_of(kernel, settle(best, kernel), false);
                if (to < 0 || work_ > kSetWork) return false;
                t[std::size_t{row} * stride + c] = static_cast<u16>(static_cast<u32>(to) * stride);
            }
            seeds.clear();
            for (std::size_t k = 0; k < count; ++k)
                if (m_.prog[kernels[row][k]].op == Op::end) seeds.push_back(m_.prog[kernels[row][k]].out);
            closure(seeds, first, true, kernel);
            t[std::size_t{row} * stride + last] = static_cast<u16>(low_ != kNoPc ? std::min(best, rule_of(low_)) : best);
        }
        m_.states = static_cast<u32>(kernels.size());
        return true;
    }

    // What the next byte says at each split: the classes each way can begin with (or the text's
    // end, or anything at all when the way reaches the match without a byte). More than the truth is
    // safe: where both ways can, `live` decides.
    bool decisions() {
        const u32 stride = m_.stride, eot = stride - 1;
        u64 splits = 0;
        for (const Inst& in : m_.prog) splits += in.op == Op::split ? 1 : 0;
        if (splits * stride > cells_) return false;  // a byte each
        u8 sample[256];
        for (unsigned b = 256; b-- > 0;) sample[m_.cls[b]] = static_cast<u8>(b);
        std::vector<u16> kernel, none;
        std::vector<u8> can[2];
        for (Inst& in : m_.prog) {
            if (in.op != Op::split) continue;
            in.look = static_cast<u32>(m_.decide.size());
            for (int way = 0; way < 2; ++way) {
                const std::vector<u16> seed{way == 0 ? in.out : in.b};
                const bool now = closure(seed, true, false, kernel);
                can[way].assign(stride, now ? 1 : 0);
                for (const u16 pc : kernel)
                    for (u32 c = 0; c < eot; ++c)
                        if (eats(m_.prog[pc], m_.sets.data(), sample[c])) can[way][c] = 1;
                work_ += kernel.size() * u64{stride};
                if (closure(seed, true, true, none)) can[way][eot] = 1;
            }
            if (work_ > kWork) return false;
            for (u32 c = 0; c < stride; ++c) {
                const u8 d = can[0][c] != 0 && can[1][c] != 0 ? 2 : can[1][c] != 0 ? 1 : 0;
                m_.decide.push_back(d);
                if (d == 2) m_.walk_live = true;
            }
        }
        if (!m_.anchored) m_.walk_live = true;  // where the leftmost match begins
        return true;
    }

    // The instructions from which a match is still reached, given those that eat the next byte and
    // go on (`kernel`): everything that leads to one of them, or to the match, without eating.
    void alive(const std::vector<u16>& kernel, std::size_t count, bool at_end, bool at_begin, u64* bits) {
        const std::size_t size = m_.prog.size();
        const auto get = [&](u32 pc) { return ((bits[pc >> 6] >> (pc & 63)) & 1) != 0; };
        for (std::size_t k = 0; k < count; ++k) bits[kernel[k] >> 6] |= u64{1} << (kernel[k] & 63);
        for (bool changed = true; changed;) {
            changed = false;
            for (std::size_t pc = size; pc-- > 0;) {
                if (get(static_cast<u32>(pc))) continue;
                const Inst& in = m_.prog[pc];
                bool on = false;
                switch (in.op) {
                case Op::match: on = true; break;
                case Op::split: on = get(in.out) || get(in.b); break;
                case Op::save: on = get(in.out); break;
                case Op::begin: on = at_begin && get(in.out); break;
                case Op::end: on = at_end && get(in.out); break;
                default: break;
                }
                ++work_;
                if (on) {
                    bits[pc >> 6] |= u64{1} << (pc & 63);
                    changed = true;
                }
            }
        }
    }

    // The second table, for the walk: rows from the text's end backwards. Row 0 is the end itself.
    bool build_back() {
        const u32 classes = m_.stride - 1;
        u32 padded = 1;  // the bound below counts a row this wide: see there
        while (padded < classes) padded <<= 1;
        const u32 words = static_cast<u32>((m_.prog.size() + 63) / 64);
        u8 sample[256];
        for (unsigned b = 256; b-- > 0;) sample[m_.cls[b]] = static_cast<u8>(b);
        std::map<std::vector<u16>, u32> rows;
        std::vector<std::vector<u16>> kernels;
        const auto add = [&](std::vector<u16> kernel) {
            const bool end = !kernel.empty() && kernel.back() == 0xffff;
            const std::size_t count = kernel.size() - (end ? 1 : 0);
            const std::size_t at = m_.live.size();
            m_.live.resize(at + 2 * std::size_t{words}, 0);
            alive(kernel, count, end, false, m_.live.data() + at);
            alive(kernel, count, end, true, m_.live.data() + at + words);
            m_.back.resize(m_.back.size() + classes, 0);
            rows.emplace(kernel, static_cast<u32>(kernels.size()));
            kernels.push_back(std::move(kernel));
        };
        add({0xffff});
        std::vector<u16> kernel;
        for (u32 row = 0; row < kernels.size(); ++row) {
            for (u32 c = 0; c < classes; ++c) {
                kernel.clear();
                const u64* from = m_.live.data() + std::size_t{row} * 2 * words;  // inside the text: the byte before is not its start
                for (u32 pc = 0; pc < m_.prog.size(); ++pc) {
                    const Inst& in = m_.prog[pc];
                    if (is_eater(in.op) && ((from[in.out >> 6] >> (in.out & 63)) & 1) != 0 && eats(in, m_.sets.data(), sample[c]))
                        kernel.push_back(static_cast<u16>(pc));
                }
                work_ += m_.prog.size();
                auto it = rows.find(kernel);
                if (it == rows.end()) {
                    // The bound of the match table, in bytes, for each of the two: rows of two bytes a cell,
                    // and the sets, eight bytes a word. A row is counted as wide as the next power of two,
                    // as wide as rows were until 2026-12-17, so that the same patterns have the walk; within
                    // it every offset is below 65,536.
                    if ((kernels.size() + 1) * u64{padded} > cells_ || (kernels.size() + 1) * u64{8} * words > cells_ || work_ > kWork)
                        return false;
                    add(kernel);
                    it = rows.find(kernel);
                }
                m_.back[std::size_t{row} * classes + c] = static_cast<u16>(it->second * classes);
            }
            if (work_ > kWork) return false;
        }
        m_.back_inverse = (65536 + classes - 1) / classes;
        m_.live_words = words;
        return true;
    }

    // The walk's tables, where it applies: a pattern with its match table and no repeat of
    // something that can match nothing (there the first way that can reach a match may be one the
    // matchers drop for coming back to where it has been).
    void build_walk() {
        if (m_.table.empty() || m_.empty_loop) return;
        work_ = 0;
        if (!decisions() || (m_.walk_live && !build_back())) {
            m_.decide = {};
            m_.back = {};
            m_.live = {};
            m_.walk_live = false;
            return;
        }
        m_.decide.shrink_to_fit();
        m_.back.shrink_to_fit();
        m_.live.shrink_to_fit();
        m_.walk = true;
    }

    static constexpr u32 kNoRule = 0xffff;
    // A joint table's budget: a list that fits is built well inside it (a millisecond or two), and
    // one that does not costs no more than this to find out, which a long list pays a few times.
    static constexpr u64 kSetWork = 600'000;

private:
    static constexpr u64 kWork = 2'000'000;  // instructions visited: a few milliseconds
    static constexpr u32 kNoPc = 0xffffffffu;

    Compiled& m_;
    u32 cells_;
    std::vector<u32> seen_;
    u32 gen_ = 0;
    std::vector<u16> todo_;
    u64 work_ = 0;
    u32 low_ = kNoPc;  // the lowest match the last closure reached
};

// ------------------------------------------------------------------------------- what a tree says

// The shortest text the pattern matches, and the bytes every match must end the text with (a
// pattern that ends "...\.jpg$"): two tests that answer "no" before any matcher runs.
void measure(const Tree& tree, Compiled& m) {
    std::vector<u64> shortest(tree.nodes.size(), 0);
    constexpr u64 kCap = 0x7fffffff;
    for (std::size_t id = 0; id < tree.nodes.size(); ++id) {
        const Node& nd = tree.nodes[id];
        u64 v = 0;
        switch (nd.kind) {
        case Kind::set: v = 1; break;
        case Kind::concat:
            for (u32 k = 0; k < nd.b; ++k) v += shortest[tree.kids[nd.a + k]];
            break;
        case Kind::alternate:
            v = kCap;
            for (u32 k = 0; k < nd.b; ++k) v = std::min(v, shortest[tree.kids[nd.a + k]]);
            break;
        case Kind::repeat: v = shortest[nd.a] * nd.min; break;
        case Kind::group: v = shortest[nd.a]; break;
        default: break;
        }
        shortest[id] = std::min(v, kCap);
    }
    m.min_len = static_cast<u32>(shortest[tree.root]);

    const Node& root = tree.nodes[tree.root];
    if (root.kind != Kind::concat || tree.nodes[tree.kids[root.a + root.b - 1]].kind != Kind::end) return;
    for (u32 k = root.b - 1; k-- > 0 && m.suffix.size() < kMaxSuffix;) {
        const Node& nd = tree.nodes[tree.kids[root.a + k]];
        if (nd.kind != Kind::set || tree.sets[nd.a].count() != 1) break;
        for (unsigned b = 0; b < 256; ++b)
            if (tree.sets[nd.a].has(b)) m.suffix.insert(m.suffix.begin(), static_cast<char>(b));
    }
}

// ---------------------------------------------------------------------------------- the matchers

struct Job {
    u32 v;     // a way to try: the position; a slot to put back: its value
    u16 pc;    // a way to try: the instruction; a slot to put back: which
    u16 kind;
};
enum : u16 { kTry = 0, kPutBack = 1 };

struct Work {
    std::vector<u64> bits;   // backtracker: (row, position) it has been at
    std::vector<Job> jobs;   // backtracker and Pike: the stack
    std::vector<u32> slots;  // the positions being recorded
    std::vector<u32> seen;   // Pike: instruction -> the list it was last added to
    std::vector<u16> list[2];
    std::vector<u32> caps[2];  // Pike: each listed instruction's slots
    u32 gen = 0;
    std::vector<u16> rows;     // the walk: its second table's row at each position
};

// One lookup a byte. Rows 0 and 1 lead to themselves, so the test for them is made every four bytes.
bool table_run(const Compiled& m, const u8* p, std::size_t n) noexcept {
    const u16* t = m.table.data();
    const u8* cls = m.cls;
    const u32 stride = m.stride;
    u32 s = m.start;
    const u8* const end = p + n;
    while (end - p >= 4) {
        if (s <= stride) return s == stride;
        s = t[s + cls[p[0]]];
        s = t[s + cls[p[1]]];
        s = t[s + cls[p[2]]];
        s = t[s + cls[p[3]]];
        p += 4;
    }
    while (p < end) s = t[s + cls[*p++]];
    if (s <= stride) return s == stride;
    return t[s + stride - 1] == stride;
}

// The groups of a match the table has found, in one pass that never goes back. Every instruction
// the walk is at can still reach a match: the start can (the table said so), an instruction with
// one way on passes that on, and where two ways part the walk takes the first that can. Whether a
// way can is what the next byte says when only one of the two can begin with it; when both can,
// the second table is read from the text's end down to here (once: later questions are further on)
// and its row says which instructions are still alive. So no byte is compared again, nothing is
// remembered and nothing undone; a loop always eats, so the walk ends.
// 1 with `out` filled; -1 if it finds itself where it cannot be, which the caller answers by the
// backtracker (and the tests by failing).
int walk(const Compiled& m, const u8* t, u32 n, u32* out, u32 nslots, Work& w) noexcept {
    const Inst* prog = m.prog.data();
    const u8* cls = m.cls;
    const u8* decide = m.decide.data();
    const u32 eot = m.stride - 1;
    u16* rows = w.rows.data();
    u32 known = n + 1;  // rows[known..n] are read
    const auto alive = [&](u32 pc, u32 pos) noexcept {
        if (pos < known) {
            u32 p = known;
            u32 s = 0;
            if (p > n) {
                rows[n] = 0;
                p = n;
            } else {
                s = rows[p];
            }
            const u16* back = m.back.data();
            while (p > pos) {
                --p;
                s = back[s + cls[t[p]]];
                rows[p] = static_cast<u16>(s);
            }
            known = pos;
        }
        const u64* bits = m.live.data() + std::size_t{(u32{rows[pos]} * m.back_inverse) >> 16} * 2 * m.live_words + (pos == 0 ? m.live_words : 0);
        return ((bits[pc >> 6] >> (pc & 63)) & 1) != 0;
    };
    u32 pos = 0;
    if (!m.anchored) {  // the leftmost position a match begins at
        while (pos <= n && !alive(0, pos)) ++pos;
        if (pos > n) return -1;
    }
    for (u32 k = 0; k < nslots; ++k) out[k] = kUnset;
    u32 pc = 0;
    for (;;) {
        const Inst& in = prog[pc];
        switch (in.op) {
        case Op::byte:
        case Op::range:
        case Op::set:
            if (in.look != 0) {
                pos += in.look;
                pc += in.look;
            } else {
                ++pos;
                pc = in.out;
            }
            if (pos > n) return -1;
            break;
        case Op::split: {
            const u8* row = decide + in.look;
            for (;;) {
                u32 d = row[pos < n ? cls[t[pos]] : eot];
                if (d == 2) d = alive(in.out, pos) ? 0 : 1;
                if (d != 0) {
                    pc = in.b;
                    break;
                }
                if (in.a == 0) {
                    pc = in.out;
                    break;
                }
                if (pos >= n) return -1;  // a loop over one eater: it eats, and is back at this split
                ++pos;
            }
            break;
        }
        case Op::save:
            if (in.a < nslots) out[in.a] = pos;
            pc = in.out;
            break;
        case Op::begin:
        case Op::end: pc = in.out; break;
        case Op::match: return 1;
        case Op::fail:
        case Op::nop: return -1;
        }
    }
}

// The program run as Perl would run it: the first way first, the other kept on a stack. Each
// instruction with two ways in is entered at most once at each position (`bits`), and every loop
// has one, so no (instruction, position) is done twice: at most program x text steps. The first
// match reached is the one: the leftmost start, and there the way tried first.
// 1 with `out` filled, 0 for no match, -1 when the text is too long for the memory or the stack fills.
int backtrack(const Compiled& m, const u8* t, u32 n, u32* out, u32 nslots, Work& w) noexcept {
    const u64 width = u64{n} + 1;
    const u64 nbits = m.marks * width;
    if (nbits > kMemoBits) return -1;
    u64* bits = w.bits.data();
    std::memset(bits, 0, static_cast<std::size_t>((nbits + 63) / 64) * sizeof(u64));
    u32* slots = w.slots.data();
    for (u32 k = 0; k < nslots; ++k) slots[k] = kUnset;
    Job* stack = w.jobs.data();
    const Inst* prog = m.prog.data();
    const ByteSet* sets = m.sets.data();
    const u32 last = m.anchored ? 0 : n;
    for (u32 from = 0; from <= last; ++from) {
        u32 sp = 0, pc = 0, pos = from;
        for (;;) {
            const Inst& in = prog[pc];
            bool on = false;
            bool fresh = true;
            if (in.mark != 0) {
                const u64 bit = (in.mark - 1) * width + pos;
                u64& word = bits[bit >> 6];
                const u64 mask = u64{1} << (bit & 63);
                fresh = (word & mask) == 0;
                word |= mask;
            }
            if (fresh) {
                switch (in.op) {
                case Op::byte:
                    if (pos < n && t[pos] == in.a) {
                        ++pos;
                        on = true;
                    }
                    break;
                case Op::range:
                    if (pos < n && t[pos] >= in.a && t[pos] <= in.b) {
                        ++pos;
                        on = true;
                    }
                    break;
                case Op::set:
                    if (pos < n && sets[in.b].has(t[pos])) {
                        ++pos;
                        on = true;
                    }
                    break;
                case Op::split:
                    if (sp == kJobs) return -1;
                    stack[sp++] = Job{pos, in.b, kTry};
                    on = true;
                    break;
                case Op::save:
                    if (in.a < nslots) {
                        if (sp == kJobs) return -1;
                        stack[sp++] = Job{slots[in.a], in.a, kPutBack};
                        slots[in.a] = pos;
                    }
                    on = true;
                    break;
                case Op::begin: on = pos == 0; break;
                case Op::end: on = pos == n; break;
                case Op::match:
                    for (u32 k = 0; k < nslots; ++k) out[k] = slots[k];
                    return 1;
                case Op::fail:
                case Op::nop: break;
                }
            }
            if (on) {
                pc = in.out;
                continue;
            }
            bool resumed = false;  // this way ended: the last one set aside
            while (sp > 0) {
                const Job j = stack[--sp];
                if (j.kind == kPutBack) {
                    slots[j.pc] = j.v;
                    continue;
                }
                pc = j.pc;
                pos = j.v;
                resumed = true;
                break;
            }
            if (!resumed) break;
        }
    }
    return 0;
}

// Pike's machine: every way through the program at once, a byte at a time. A list holds the
// instructions waiting to eat the next byte, in the order a backtracker would have tried them, each
// with the positions recorded on its way; an instruction is listed once a position, by the first way
// that reaches it. Memory is two lists of the program's size, whatever the text.
struct Pike {
    const Compiled& m;
    const u8* t;
    u32 n;
    u32 nslots;
    Work& w;

    // What `pc` leads to at `pos` without eating a byte, appended to the list. `slots` is the way's
    // record so far: changed on the way down, put back on the way up.
    void add(u16* list, u32& count, u32* caps, u32 pc, u32 pos, u32* slots) noexcept {
        Job* stack = w.jobs.data();
        u32* seen = w.seen.data();
        const Inst* prog = m.prog.data();
        u32 sp = 0;
        stack[sp++] = Job{0, static_cast<u16>(pc), kTry};
        while (sp > 0) {
            const Job j = stack[--sp];
            if (j.kind == kPutBack) {
                slots[j.pc] = j.v;
                continue;
            }
            pc = j.pc;
            for (;;) {
                if (seen[pc] == w.gen) break;
                seen[pc] = w.gen;
                const Inst& in = prog[pc];
                bool on = false;
                switch (in.op) {
                case Op::byte:
                case Op::range:
                case Op::set:
                case Op::match:
                    list[count++] = static_cast<u16>(pc);
                    if (nslots != 0) std::memcpy(caps + std::size_t{pc} * nslots, slots, nslots * sizeof(u32));
                    break;
                case Op::split:
                    stack[sp++] = Job{0, in.b, kTry};
                    on = true;
                    break;
                case Op::save:
                    if (in.a < nslots) {
                        stack[sp++] = Job{slots[in.a], in.a, kPutBack};
                        slots[in.a] = pos;
                    }
                    on = true;
                    break;
                case Op::begin: on = pos == 0; break;
                case Op::end: on = pos == n; break;
                case Op::fail:
                case Op::nop: break;
                }
                if (!on) break;
                pc = in.out;
            }
        }
    }

    void next_list() noexcept {
        if (++w.gen == 0) {
            std::fill(w.seen.begin(), w.seen.end(), 0u);
            w.gen = 1;
        }
    }

    bool run(u32* out) noexcept {
        const Inst* prog = m.prog.data();
        const ByteSet* sets = m.sets.data();
        u16* now = w.list[0].data();
        u16* then = w.list[1].data();
        u32* now_caps = w.caps[0].data();
        u32* then_caps = w.caps[1].data();
        u32* fresh = w.slots.data();
        u32 count = 0;
        bool matched = false;
        next_list();
        for (u32 pos = 0;; ++pos) {
            if (!matched && (pos == 0 || !m.anchored)) {  // a match may begin here: tried after those begun before
                for (u32 k = 0; k < nslots; ++k) fresh[k] = kUnset;
                add(now, count, now_caps, 0, pos, fresh);
            }
            if (count == 0 && (matched || m.anchored)) break;
            next_list();
            u32 then_count = 0;
            for (u32 k = 0; k < count; ++k) {
                const u32 pc = now[k];
                const Inst& in = prog[pc];
                if (in.op == Op::match) {  // the ways listed after this one would only match later in the order
                    if (nslots != 0) std::memcpy(out, now_caps + std::size_t{pc} * nslots, nslots * sizeof(u32));
                    matched = true;
                    if (nslots == 0) return true;
                    break;
                }
                if (pos < n && eats(in, sets, t[pos]))
                    add(then, then_count, then_caps, in.out, pos + 1, now_caps + std::size_t{pc} * nslots);
            }
            std::swap(now, then);
            std::swap(now_caps, then_caps);
            count = then_count;
            if (pos == n) break;
        }
        return matched;
    }
};

void grow_walk(Work& w, const Compiled& m) {
    if (m.walk_live && w.rows.size() < kWalkText + 1) w.rows.resize(kWalkText + 1);
}

void grow(Work& w, const Compiled& m, bool pike) {
    const std::size_t size = m.prog.size();
    const std::size_t nslots = 2 * (std::size_t{m.groups} + 1);
    if (w.slots.size() < nslots) w.slots.resize(nslots);
    if (w.jobs.size() < std::max<std::size_t>(kJobs, size + 1)) w.jobs.resize(std::max<std::size_t>(kJobs, size + 1));
    if (!pike) {
        if (w.bits.size() < kMemoBits / 64) w.bits.resize(kMemoBits / 64);
        return;
    }
    if (w.seen.size() < size) {
        w.seen.assign(size, 0);
        w.gen = 0;
    }
    for (int k = 0; k < 2; ++k) {
        if (w.list[k].size() < size) w.list[k].resize(size);
        if (w.caps[k].size() < size * nslots) w.caps[k].resize(size * nslots);
    }
}

bool prefilter(const Compiled& m, std::string_view text) noexcept {
    if (text.size() < m.min_len || text.size() > Regex::kMaxText) return false;
    return m.suffix.empty() || std::memcmp(text.data() + text.size() - m.suffix.size(), m.suffix.data(), m.suffix.size()) == 0;
}

void to_spans(const u32* slots, std::span<Span> groups, u32 filled) noexcept {
    for (u32 k = 0; k < groups.size(); ++k) groups[k] = k < filled ? Span{slots[2 * k], slots[2 * k + 1]} : Span{};
}

}  // namespace

struct Regex::Impl : Compiled {};
struct Scratch::Data : Work {};

Scratch::Scratch() : d_(std::make_unique<Data>()) {}
Scratch::~Scratch() = default;
Scratch::Scratch(Scratch&&) noexcept = default;
Scratch& Scratch::operator=(Scratch&&) noexcept = default;

std::size_t Scratch::memory() const noexcept {
    if (!d_) return 0;
    const Work& w = *d_;
    return w.bits.capacity() * sizeof(u64) + w.jobs.capacity() * sizeof(Job) + w.slots.capacity() * sizeof(u32) +
           w.seen.capacity() * sizeof(u32) + (w.list[0].capacity() + w.list[1].capacity()) * sizeof(u16) +
           (w.caps[0].capacity() + w.caps[1].capacity()) * sizeof(u32) + w.rows.capacity() * sizeof(u16);
}

bool Regex::compile(std::string_view pattern, const Options& options, Regex& out, Error& err) {
    err = Error{};
    Tree tree;
    if (!Reader(pattern, options, tree, err).run()) return false;
    auto impl = std::make_shared<Impl>();
    impl->pattern = std::string(pattern);
    impl->groups = static_cast<u32>(tree.names.size());
    if (std::any_of(tree.names.begin(), tree.names.end(), [](const std::string& name) { return !name.empty(); }))
        impl->names = tree.names;  // without a name, group_index answers 0 for every one, as it would
    if (!Compiler(tree, options.limits, *impl, err).run()) return false;
    measure(tree, *impl);
    TableBuilder builder(*impl, options.limits.table_cells);
    impl->anchored = builder.anchored();
    impl->anchored_end = builder.anchored_end();
    if (builder.build()) {
        builder.build_reach();
    } else {
        impl->table.clear();
        impl->states = 0;
    }
    impl->table.shrink_to_fit();  // grown a row at a time: room for twice its rows at the end
    builder.build_walk();
    out.impl_ = std::move(impl);
    return true;
}

std::uint32_t Regex::group_count() const noexcept { return impl_ ? impl_->groups : 0; }

std::uint32_t Regex::group_index(std::string_view name) const noexcept {
    if (!impl_ || name.empty()) return 0;
    for (std::size_t k = 0; k < impl_->names.size(); ++k)
        if (impl_->names[k] == name) return static_cast<u32>(k + 1);
    return 0;
}

const std::string& Regex::pattern() const noexcept {
    static const std::string none;
    return impl_ ? impl_->pattern : none;
}

std::size_t Regex::memory() const noexcept {
    if (!impl_) return 0;
    const Compiled& m = *impl_;
    std::size_t bytes = sizeof(Impl) + m.prog.capacity() * sizeof(Inst) + m.sets.capacity() * sizeof(ByteSet) +
                        m.table.capacity() * sizeof(u16) + m.pattern.capacity() + m.suffix.capacity() + m.decide.capacity() +
                        m.back.capacity() * sizeof(u16) + m.live.capacity() * sizeof(u64) + m.reach.capacity() * sizeof(u64) +
                        m.names.capacity() * sizeof(std::string);
    for (const std::string& name : m.names) bytes += name.capacity();
    return bytes;
}

std::uint32_t Regex::program_size() const noexcept { return impl_ ? static_cast<u32>(impl_->prog.size()) : 0; }
std::uint32_t Regex::table_states() const noexcept { return impl_ ? impl_->states : 0; }
bool Regex::walks() const noexcept { return impl_ && impl_->walk; }
std::uint32_t Regex::min_length() const noexcept { return impl_ ? impl_->min_len : 0; }
bool Regex::repeats_empty() const noexcept { return impl_ && impl_->empty_loop; }
bool Regex::anchored_start() const noexcept { return impl_ && impl_->anchored; }
bool Regex::anchored_end() const noexcept { return impl_ && impl_->anchored_end; }

bool Regex::may_begin_with(std::string_view prefix) const noexcept {
    if (!impl_ || prefix.size() > kMaxText) return false;
    const Compiled& m = *impl_;
    if (m.table.empty()) return true;  // not known without the table
    const u16* t = m.table.data();
    u32 s = m.start;
    for (const char ch : prefix) {
        if (s <= m.stride) break;  // "no" and "yes" lead to themselves
        s = t[s + m.cls[static_cast<u8>(ch)]];
    }
    const u32 row = s / m.stride;
    return ((m.reach[row >> 6] >> (row & 63)) & 1) != 0;
}

// The row a text that begins with `prefix` is in after it.
static u32 row_after(const Compiled& m, std::string_view prefix) noexcept {
    u32 s = m.start;
    for (const char ch : prefix) {
        if (s <= m.stride) break;  // "no" and "yes" lead to themselves
        s = m.table[s + m.cls[static_cast<u8>(ch)]];
    }
    return s / m.stride;
}

// The classes a byte of `rest` falls in: a row is left through these columns alone.
static std::vector<u32> columns_of(const Compiled& m, const std::bitset<256>& rest) {
    std::vector<u32> columns;
    std::bitset<256> listed;
    for (u32 b = 0; b < 256; ++b)
        if (rest[b] && !listed[m.cls[b]]) {
            listed.set(m.cls[b]);
            columns.push_back(m.cls[b]);
        }
    return columns;
}

// Whether a text that ends in this row matches: row 1 whatever follows, row 0 never.
static bool ends_here(const Compiled& m, u32 row) noexcept {
    return row == 1 || (row != 0 && m.table[std::size_t{row} * m.stride + m.stride - 1] == m.stride);
}

// The rows of the match table a text that begins with `prefix` and goes on with bytes of `rest` can
// be in when it ends, each asked whether such a text matches there: whether every one does (`all`), or
// some one. Row 1 matches whatever follows, row 0 nothing; each row is visited once.
static bool ends_matching(const Compiled& m, std::string_view prefix, const std::bitset<256>& rest, bool all) {
    const u16* t = m.table.data();
    const u32 stride = m.stride;
    const std::vector<u32> columns = columns_of(m, rest);
    const u32 first = row_after(m, prefix);
    std::vector<u64> seen((std::size_t{m.states} + 63) / 64, 0);
    std::vector<u32> todo{first};
    seen[first >> 6] |= u64{1} << (first & 63);
    while (!todo.empty()) {
        const u32 row = todo.back();
        todo.pop_back();
        const bool yes = ends_here(m, row);
        if (yes != all) return yes;  // all: a row that answers no settles it; some: one that answers yes
        if (row <= 1) continue;      // both lead to themselves
        for (const u32 c : columns) {
            const u32 next = t[std::size_t{row} * stride + c] / stride;
            u64& word = seen[next >> 6];
            const u64 bit = u64{1} << (next & 63);
            if ((word & bit) != 0) continue;
            word |= bit;
            todo.push_back(next);
        }
    }
    return all;
}

bool Regex::takes_all(std::string_view prefix, const std::bitset<256>& rest) const {
    if (!impl_ || impl_->table.empty() || prefix.size() > kMaxText) return false;  // not known without the table
    return ends_matching(*impl_, prefix, rest, true);
}

bool Regex::takes_some(std::string_view prefix, const std::bitset<256>& rest) const {
    if (!impl_ || prefix.size() > kMaxText) return false;
    if (impl_->table.empty()) return true;  // not known without the table
    return ends_matching(*impl_, prefix, rest, false);
}

Regex::Lead Regex::lead(std::string_view prefix, const std::bitset<256>& rest) const {
    if (!impl_ || prefix.size() > kMaxText) return Lead{std::string(prefix), false, {}};
    const Compiled& m = *impl_;
    if (m.table.empty()) return Lead{std::string(prefix), true, rest};  // not known without the table
    const u16* t = m.table.data();
    const u32 stride = m.stride;
    // The rows from which bytes of `rest` still reach a match: the rows that match where the text
    // ends, and every row that leads to one, found backwards over the columns of `rest`.
    // The edges into each row are kept together: `first[r]` to `first[r + 1]` of `from`.
    const std::vector<u32> columns = columns_of(m, rest);
    std::vector<u32> first(std::size_t{m.states} + 1, 0), from(std::size_t{m.states} * columns.size());
    for (u32 row = 2; row < m.states; ++row)
        for (const u32 c : columns) ++first[t[std::size_t{row} * stride + c] / stride + 1];
    for (u32 row = 0; row < m.states; ++row) first[row + 1] += first[row];
    std::vector<u32> filled(first.begin(), first.end() - 1);
    for (u32 row = 2; row < m.states; ++row)
        for (const u32 c : columns) from[filled[t[std::size_t{row} * stride + c] / stride]++] = row;
    std::vector<bool> live(m.states);
    std::vector<u32> todo;
    for (u32 row = 1; row < m.states; ++row)
        if (ends_here(m, row)) {
            live[row] = true;
            todo.push_back(row);
        }
    while (!todo.empty()) {
        const u32 row = todo.back();
        todo.pop_back();
        for (u32 e = first[row]; e < first[row + 1]; ++e)
            if (!live[from[e]]) {
                live[from[e]] = true;
                todo.push_back(from[e]);
            }
    }
    // Then forwards while no match ends and one byte alone goes on to one. A row passed twice would
    // be a loop no match leaves, which no live row is, so the walk ends; the bound is for certainty.
    Lead lead{std::string(prefix), false, {}};
    for (u32 row = row_after(m, prefix);;) {
        lead.ends = ends_here(m, row);
        lead.next.reset();
        u32 byte = 0, to = 0;
        for (u32 b = 0; b < 256; ++b) {
            if (!rest[b]) continue;
            const u32 next = row <= 1 ? row : t[std::size_t{row} * stride + m.cls[b]] / stride;
            if (!live[next]) continue;
            lead.next.set(b);
            byte = b;
            to = next;
        }
        if (lead.ends || lead.next.count() != 1 || lead.bytes.size() >= std::size_t{prefix.size()} + m.states) return lead;
        lead.bytes.push_back(static_cast<char>(byte));
        row = to;
    }
}

void Regex::prepare(Scratch& scratch) const {
    if (!impl_) return;
    grow(*scratch.d_, *impl_, false);
    grow(*scratch.d_, *impl_, true);
    if (impl_->walk) grow_walk(*scratch.d_, *impl_);
}

bool Regex::test(std::string_view text, Scratch& scratch) const noexcept {
    if (!impl_) return false;
    const Compiled& m = *impl_;
    if (!prefilter(m, text)) return false;
    const u8* t = reinterpret_cast<const u8*>(text.data());  // bytes are compared as unsigned
    if (!m.table.empty()) return table_run(m, t, text.size());
    grow(*scratch.d_, m, true);
    return Pike{m, t, static_cast<u32>(text.size()), 0, *scratch.d_}.run(nullptr);
}

bool Regex::match(std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept {
    if (!impl_) return false;
    const Compiled& m = *impl_;
    if (!prefilter(m, text)) return false;
    const u8* t = reinterpret_cast<const u8*>(text.data());
    const u32 n = static_cast<u32>(text.size());
    if (!m.table.empty() && !table_run(m, t, n)) return false;
    const u32 filled = static_cast<u32>(std::min<std::size_t>(groups.size(), std::size_t{m.groups} + 1));
    Work& w = *scratch.d_;
    if (filled == 0) {
        if (!m.table.empty()) return true;
        grow(w, m, true);
        return Pike{m, t, n, 0, w}.run(nullptr);
    }
    LINRE_UNINITIALIZED u32 slots[2 * (kMaxGroups + 1)];
    int found = -1;
    if (m.walk && n <= kWalkText) {  // the table has said yes
        grow_walk(w, m);
        found = walk(m, t, n, slots, 2 * filled, w);
    }
    if (found < 0) {
        grow(w, m, false);
        found = backtrack(m, t, n, slots, 2 * filled, w);
    }
    if (found < 0) {
        grow(w, m, true);
        found = Pike{m, t, n, 2 * filled, w}.run(slots) ? 1 : 0;
    }
    if (found != 1) return false;
    to_spans(slots, groups, filled);
    return true;
}

int Regex::probe(Engine engine, std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept {
    if (!impl_ || text.size() > kMaxText) return -1;
    const Compiled& m = *impl_;
    const u8* t = reinterpret_cast<const u8*>(text.data());
    const u32 n = static_cast<u32>(text.size());
    const u32 filled = static_cast<u32>(std::min<std::size_t>(groups.size(), std::size_t{m.groups} + 1));
    Work& w = *scratch.d_;
    LINRE_UNINITIALIZED u32 slots[2 * (kMaxGroups + 1)];
    int found = 0;
    switch (engine) {
    case Engine::automatic: return match(text, groups, scratch) ? 1 : 0;
    case Engine::table: return m.table.empty() ? -1 : table_run(m, t, n) ? 1 : 0;
    case Engine::walk:
        if (!m.walk || n > kWalkText) return -1;
        grow_walk(w, m);
        if (!table_run(m, t, n)) {
            // Nothing matches, so the walk has no way to be on; run all the same, for the tests to see
            // that it stays inside the text and ends. What it answers means nothing.
            static_cast<void>(walk(m, t, n, slots, 2 * filled, w));
            return 0;
        }
        found = walk(m, t, n, slots, 2 * filled, w) == 1 ? 1 : 0;  // lost its way: a wrong answer, for the tests to see
        break;
    case Engine::backtrack:
        grow(w, m, false);
        found = backtrack(m, t, n, slots, 2 * filled, w);
        break;
    case Engine::pike:
        grow(w, m, true);
        found = Pike{m, t, n, 2 * filled, w}.run(slots) ? 1 : 0;
        break;
    }
    if (found == 1) to_spans(slots, groups, filled);
    return found;
}

// ------------------------------------------------------------------------------- a list as one

struct Set::Impl {
    // Consecutive patterns under one table, or one pattern asked by itself.
    struct Part {
        u32 first = 0;
        u32 count = 0;
        std::vector<u16> table;  // empty: the one pattern is asked by its own matchers
        u8 cls[256] = {};
        u32 stride = 0;
        u32 start = 0;
        u32 states = 0;
        u32 min_len = 0;  // no shorter text matches any of its patterns
    };
    std::vector<Regex> rules;
    std::vector<Part> parts;  // in the list's order: the first part that matches holds the answer

    static bool join(std::span<const Regex> patterns, u32 cells, Part& part);
    static u32 run(const Part& m, const u8* p, std::size_t n) noexcept;
};

// The joint table of `patterns`, into `part`; false when it does not fit the bound or the budget.
bool Set::Impl::join(std::span<const Regex> patterns, u32 cells, Part& part) {
    u64 size = 0, sets = 0;
    for (const Regex& re : patterns) {
        size += re.impl_ ? re.impl_->prog.size() : 1;
        sets += re.impl_ ? re.impl_->sets.size() : 0;
    }
    if (patterns.size() >= TableBuilder::kNoRule || size > kMaxProgram || sets > 0xffff) return false;
    // The programs one after another, each one's targets moved by where it now begins.
    Compiled all;
    std::vector<u16> entries;
    std::vector<u8> anchored;
    all.prog.reserve(size);
    all.sets.reserve(sets);
    for (const Regex& re : patterns) {
        const u16 base = static_cast<u16>(all.prog.size());
        const u16 set_base = static_cast<u16>(all.sets.size());
        entries.push_back(base);
        anchored.push_back(!re.impl_ || re.impl_->anchored ? 1 : 0);
        if (!re.impl_) {
            all.prog.push_back(Inst{});  // fails
            continue;
        }
        for (Inst in : re.impl_->prog) {
            in.mark = 0;
            in.look = 0;
            if (in.op != Op::match && in.op != Op::fail) in.out = static_cast<u16>(in.out + base);
            if (in.op == Op::split) in.b = static_cast<u16>(in.b + base);
            if (in.op == Op::set) in.b = static_cast<u16>(in.b + set_base);
            all.prog.push_back(in);
        }
        all.sets.insert(all.sets.end(), re.impl_->sets.begin(), re.impl_->sets.end());
    }
    entries.push_back(static_cast<u16>(all.prog.size()));
    TableBuilder builder(all, cells);
    if (!builder.build_set(entries, anchored)) return false;
    all.table.shrink_to_fit();
    part.table = std::move(all.table);
    std::memcpy(part.cls, all.cls, sizeof all.cls);
    part.stride = all.stride;
    part.start = all.start;
    part.states = all.states;
    return true;
}

// The list cut into parts in its order. A pattern without a table of its own shares none, and is a
// part by itself; each run of patterns between such ones is cut greedily: as many as fit one table,
// then the next ones. A size that does not fit is halved, the size that fitted is tried for what
// follows, and doubled first where the table it gave left half its bound unused. So a run of n
// patterns costs a few failed attempts, each within the builder's budget, and then a table a part.
Set Set::join(std::span<const Regex> patterns, const Limits& limits) {
    auto impl = std::make_shared<Impl>();
    impl->rules.assign(patterns.begin(), patterns.end());
    const std::size_t n = patterns.size();
    const auto alone = [&](std::size_t k) { return patterns[k].impl_ && patterns[k].impl_->table.empty(); };
    const auto add = [&](Impl::Part&& part, std::size_t at, std::size_t size) {
        part.first = static_cast<u32>(at);
        part.count = static_cast<u32>(size);
        u32 shortest = kInf;
        for (const Regex& re : patterns.subspan(at, size))
            if (re.impl_) shortest = std::min(shortest, re.impl_->min_len);
        part.min_len = shortest == kInf ? 0 : shortest;
        impl->parts.push_back(std::move(part));
    };
    for (std::size_t at = 0; at < n;) {
        if (alone(at)) {
            add(Impl::Part{}, at, 1);
            ++at;
            continue;
        }
        std::size_t end = at;
        while (end < n && !alone(end)) ++end;
        for (std::size_t size = end - at; at < end;) {
            Impl::Part part;
            size = std::min(size, end - at);
            while (size > 1 && !Impl::join(patterns.subspan(at, size), limits.table_cells, part)) size = (size + 1) / 2;
            const bool roomy = size > 1 && u64{2} * part.table.size() <= std::min(limits.table_cells, kMaxCells);
            add(std::move(part), at, size);
            at += size;
            if (roomy) size *= 2;
        }
    }
    impl->parts.shrink_to_fit();
    Set out;
    out.impl_ = std::move(impl);
    return out;
}

// A part's answer for a text: the number, within the part, of its first pattern that matches.
u32 Set::Impl::run(const Part& m, const u8* p, std::size_t n) noexcept {
    const u16* t = m.table.data();
    const u8* cls = m.cls;
    const u8* const end = p + n;
    u32 s = m.start;
    while (end - p >= 4) {
        if (s == 0) return TableBuilder::kNoRule;
        s = t[s + cls[p[0]]];
        s = t[s + cls[p[1]]];
        s = t[s + cls[p[2]]];
        s = t[s + cls[p[3]]];
        p += 4;
    }
    while (p < end) s = t[s + cls[*p++]];
    return t[s + m.stride - 1];
}

std::uint32_t Set::first(std::string_view text, Scratch& scratch) const noexcept {
    if (!impl_ || text.size() > Regex::kMaxText) return none;
    const u8* t = reinterpret_cast<const u8*>(text.data());
    for (const Impl::Part& part : impl_->parts) {
        if (text.size() < part.min_len) continue;
        if (part.table.empty()) {
            if (impl_->rules[part.first].test(text, scratch)) return part.first;
            continue;
        }
        const u32 answer = Impl::run(part, t, text.size());
        if (answer != TableBuilder::kNoRule) return part.first + answer;
    }
    return none;
}

std::uint32_t Set::match(std::string_view text, std::span<Span> groups, Scratch& scratch) const noexcept {
    if (!impl_ || text.size() > Regex::kMaxText) return none;
    const u8* t = reinterpret_cast<const u8*>(text.data());
    const u32 n = static_cast<u32>(text.size());
    for (const Impl::Part& part : impl_->parts) {
        if (text.size() < part.min_len) continue;
        if (part.table.empty()) {
            if (impl_->rules[part.first].match(text, groups, scratch)) return part.first;
            continue;
        }
        const u32 answer = Impl::run(part, t, n);
        if (answer == TableBuilder::kNoRule) continue;
        const std::uint32_t at = part.first + answer;
        const Regex& re = impl_->rules[at];
        const Compiled& one = *re.impl_;  // a pattern that is not valid is never the answer
        const u32 filled = static_cast<u32>(std::min<std::size_t>(groups.size(), std::size_t{one.groups} + 1));
        if (filled == 0) return at;
        if (one.walk && n <= kWalkText) {  // the table has said this one matches: its groups, without asking it again
            LINRE_UNINITIALIZED u32 slots[2 * (kMaxGroups + 1)];
            Work& w = *scratch.d_;
            grow_walk(w, one);
            if (walk(one, t, n, slots, 2 * filled, w) == 1) {
                to_spans(slots, groups, filled);
                return at;
            }
        }
        return re.match(text, groups, scratch) ? at : none;
    }
    return none;
}

void Set::prepare(Scratch& scratch) const {
    if (!impl_) return;
    for (const Regex& re : impl_->rules) re.prepare(scratch);
}

std::size_t Set::size() const noexcept { return impl_ ? impl_->rules.size() : 0; }
const Regex& Set::operator[](std::size_t at) const noexcept { return impl_->rules[at]; }
std::size_t Set::passes() const noexcept { return impl_ ? impl_->parts.size() : 0; }
bool Set::joined() const noexcept { return impl_ && impl_->parts.size() == 1 && !impl_->parts[0].table.empty(); }
std::uint32_t Set::table_states() const noexcept {
    std::uint32_t rows = 0;
    if (impl_)
        for (const Impl::Part& part : impl_->parts) rows += part.table.empty() ? 0 : part.states;
    return rows;
}
std::size_t Set::memory() const noexcept {
    if (!impl_) return 0;
    std::size_t bytes = sizeof(Impl) + impl_->rules.capacity() * sizeof(Regex) + impl_->parts.capacity() * sizeof(Impl::Part);
    for (const Impl::Part& part : impl_->parts) bytes += part.table.capacity() * sizeof(u16);
    return bytes;
}

}  // namespace linre
