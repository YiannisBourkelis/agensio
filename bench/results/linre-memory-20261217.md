# Holding less per rewrite list: decision note, 2026-12-17

**Share immutable patterns at configuration load first.** It cut the cost of the
benchmark's unique lists by 61%, but saved nothing when every pattern differed.
For that case, compaction cut 15%. Neither needs a change to the joint match loop.
These are disposable measurements, not a change to agensio.

## What a site costs

Incremental Pss in KiB/site over no rules, 1,000 sites, mean of two fresh starts.
Each comparison is **down** a column: adding `/shopN/` also grows the tables.

| Option | Identical lists | Only `to` differs | Only API pattern differs (`own`) | All patterns differ |
|---|---:|---:|---:|---:|
| Current | 8.7 | 68.2 | 69.5 | 88.3 |
| Share patterns | 8.7 | 22.7 | 26.8 | 88.3 |
| Skip empty names + trim forward tables | - | - | 65.0 | 80.6 |
| Both trims + exact back rows | 8.6 | 57.3 | 58.3 | 75.4 |
| Share + all three reductions | 8.5 | 22.6 | 26.2 | 75.4 |

`own` changes only the last of ten patterns. The other nine account for **42,288
bytes** of the original 50,154. Once shared, shrinking them saves almost nothing
per additional site. At 2,000 `own` sites, sharing alone took first answer from
1.51 to 0.61 s and peak RSS on one unchanged reload from 219.9 to 136.9 MiB.
Reload time was comparable (0.54 vs 0.55 s): whole lists already survive it.
This is not a measurement of how often real sites overlap.

## What one request costs

Server CPU in microseconds/request, one worker, 32 `own` sites, one hot host,
three rotated 5 s rounds, medians. The miss and image are the two rewrite A/B
paths. All medians were within 1% of stock, below the roughly 3% noise floor;
no measurable penalty, not proof of zero cost.

| Option | Miss | Image hit | Main risk |
|---|---:|---:|---|
| Current | 2.707 | 2.901 | Baseline |
| Share patterns | 2.709 | 2.908 | Reuse depends on locality; bound the loader's references |
| Both trims | 2.705 | 2.912 | Forward capacity affects admission |
| Both trims + exact back rows | 2.698 | 2.925 | Correct row recovery at the limits |
| Share + all three reductions | 2.733 | 2.899 | Same risks; little extra gain on `own` |

## Small steps for approval

1. **Sharing, outside linre.** Keep the whole-list lookup first. On a miss, reuse
   `Regex` handles by exact pattern bytes and identical compile options/limits
   (fixed today). The probe used 32 recent handles, FIFO; eviction only loses a
   reuse opportunity. Scope this to **one configuration load**, not a global or
   worker cache. Let sets own the handles afterwards. Recheck each replacement,
   build each ordered joint table and charge each site in full on a hit too.
   No request lookup, lock or additional ownership transfer. Test changed lists
   beside carried lists; don't promise reuse across widely separated sites.
2. **Two independent low-risk trims.** On the original ten, 55 unnamed groups
   retain **1,760 bytes** in string slots *outside* `Regex::memory()`. Skip the copy
   only when all names are empty; preserve group count and mixed-name indices.
   This alone removed ten allocations. Successful forward tables held 10,992
   bytes for 8,352 used: `shrink_to_fit` recovered **2,640 bytes** here at nine
   extra load allocations, not guaranteed by C++. No matching work added.
3. **Exact back rows if distinct lists matter.** Keep 16-bit premultiplied
   offsets. Width `C = stride - 1` instead of the next power of two saved **6,626
   bytes** (15,040 to 8,414). The reverse byte loop stays unchanged. Only when
   consulting `live`, recover the row as `(uint32_t(offset) * ceil(65536/C)) >> 16`,
   with the multiplier computed once. The offset is a multiple of `C` below
   65,536, so rounding adds less than one row and the product fits 32 bits.
   Verified every representable multiple for widths 1..256. Preserve the old
   padded feasibility checks. With both trims, linre counted 40,888 bytes and
   the allocator held 45.9 vs 56.8 KiB for the whole rule set.

**Keep admission separate from storage.** Leave 256 KiB and the accepted rule
sets unchanged unless the owner decides otherwise. For steps 2 and 3 capture
the original forward capacity before trimming and the old padded back charge
at compile time; retain that charge alongside reused handles for both checks
in [rewrite.cpp](../../src/core/rewrite.cpp#L459). Merely keeping the constant
would change admission: the same 40-pattern fixture fell from 248.5 to 211.1 KiB.
Sharing and skipping empty names need no accounting change.

**Defer removing forward tables.** [Set::match](../../lib/linre/linre.cpp#L2258)
normally walks the winner directly for these ten. In a [mixed list](../../src/core/rewrite.cpp#L369),
`first` then `Regex::match` **does** scan the winning table again for captures.
Singleton parts, standalone handles, fallback and [checks on reused lists](../../src/config.cpp#L2663)
also need it. Removal saves at most another 8,352 bytes after trimming here,
not 10,992 more. Joint minimisation preserving the winning rule reached 152
of 161 rows (only 360 bytes saved). Nine `live` pairs differ; don't discard
one side blindly. Leave sparse/byte cells, packed allocations and shape-specific
sharing unpriced rather than change the per-byte loop or add a second format.

## Evidence and limits

Ryzen 9 9900X, Debian 13, Linux 6.12.121+deb13-amd64, GCC 14.2 C++20 Release,
`031fba7d4e8b6c4bc7cdbc3af94e27f48bd991fa`.
[Exact command, fixtures, raw measurements and disposable driver](raw/linre-memory-20261217/measurements.md).
The two layout probes passed linre and server unit tests and 58 live rewrite checks.
Sharing was measured only on the controlled fixtures. These focused runs do not
replace the implementation gates: GCC 12, boundary and reload tests, RE2 differential
and fuzz runs, integration, then `bench/ab.sh 031fba7d -A -r 3` on a quiet host.
