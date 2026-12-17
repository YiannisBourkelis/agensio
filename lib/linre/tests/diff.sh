#!/usr/bin/env bash
# linre against RE2 on every core: random patterns from as many seeds as there are cores, then
# every pattern of up to TOKENS pieces. Needs a build with RE2 (the agensio-devbox:regex image).
#   lib/linre/tests/diff.sh BUILD_DIR [RANDOM_PER_SEED] [TOKENS] [TEXT_LENGTH]
set -uo pipefail
B=${1:?build directory}; COUNT=${2:-200000}; TOKENS=${3:-6}; LEN=${4:-4}
OUT=$(mktemp -d); N=$(nproc); fail=0
for s in $(seq 1 "$N"); do "$B/linre_diff_re2" random "$s" "$COUNT" > "$OUT/random-$s.log" 2>&1 & done
wait
for p in $(seq 0 $((N - 1))); do "$B/linre_diff_re2" exhaust "$TOKENS" "$LEN" "$p" "$N" > "$OUT/exhaust-$p.log" 2>&1 & done
wait
grep -h -E "^(DIFFERENT|ONLY LINRE|GROUPS|SAYS)" "$OUT"/*.log | head -40 && fail=1
for kind in random exhaust; do
  tail -q -n 1 "$OUT"/$kind-*.log | awk -v kind=$kind '
    { for (i = 1; i <= NF; i++) {
        if ($(i+1) == "patterns," ) p += $i; if ($(i+1) == "compiled") b += $i; if ($(i+1) == "only") o += $i
        if ($(i+1) == "texts,") t += $i; if ($(i+1) == "matches,") m += $i; if ($(i+1) == "differences;") d += $i
        if ($(i+1) == "patterns" && $(i+2) == "repeat") e += $i; if ($(i+1) == "of" && $(i+2) == "them") x += $i
        if ($(i+1) == "walked;") w += $i; if ($(i+1) == "sets,") ss += $i; if ($(i+1) == "joined,") sj += $i; if ($(i+1) == "asked") sa += $i } }
    END { printf "%s: %d patterns, %d compiled by both, %d only by RE2, %d texts, %d matches, %d differences; %d repeat something empty, %d of them answered differently; the walk took %d; %d lists of four, %d with a joint table, asked %d texts\n", kind, p, b, o, t, m, d, e, x, w, ss, sj, sa }'
done
rm -rf "$OUT"
exit $fail
