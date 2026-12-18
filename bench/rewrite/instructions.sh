#!/usr/bin/env bash
# What the rewrite rules cost a request in instructions (docs/design-rewrite.md 9): the commit
# before the rules and the working tree's binary, alternated, each row counted with `perf stat` on
# the server alone while wrk loads it: user-space instructions, user-space cycles, L1
# instruction-cache misses and kernel instructions, each divided by the requests wrk counted.
# Instructions say what work was added, whatever else the machine is doing; the misses say whether
# a difference in time is the code's layout (CLAUDE.md, "An A/B's two sides must be built alike").
# The A/B's us/req rows swing 3 % on static rows and 10 % on proxied ones; these do not.
#
# The rows are bench/ab.sh's: it must have run with -A -P for the same base first, which leaves the
# base's build under bench/tmp/ab/<commit>/ and the sites' configurations under bench/tmp/.
#
# usage, from the repository's root, as root in agensio-devbox-perf with --cap-add SYS_ADMIN
# --cap-add PERFMON:
#   bench/rewrite/instructions.sh BASE_BINARY [-r ROUNDS] [-d SECONDS]
set -uo pipefail
export LC_ALL=C
BASE=${1:?the binary of the commit before}; shift
ROUNDS=3; SECS=4
while getopts "r:d:" o; do case $o in r) ROUNDS=$OPTARG ;; d) SECS=$OPTARG ;; *) exit 2 ;; esac; done
ROOT=$(pwd); NEW=$ROOT/build/agensio; BASE=$(readlink -f "$BASE"); B=$ROOT/bench/tmp
for f in ab-agensio.toml ab-agensio-proxy.toml ab-rw-none.toml ab-rw-rules.toml; do
  [ -f "$B/$f" ] || { echo "bench/tmp/$f is missing: run bench/ab.sh <base> -A -P first"; exit 1; }
done
STAMP=$(date -u +%Y%m%d-%H%M%S)
RAW=$ROOT/bench/results/raw/rewrite-instructions-$STAMP; mkdir -p "$RAW"
OUT=$ROOT/bench/results/rewrite-instructions-$STAMP.md
cat "$B/ab-agensio.toml" "$B/ab-rw-none.toml" > "$RAW/none.toml"
cat "$B/ab-agensio.toml" "$B/ab-rw-rules.toml" > "$RAW/rules.toml"
# The A/B's password site names a users file, which must belong to the configuration's owner.
chown --reference="$B/ab-agensio.toml" "$RAW/none.toml" "$RAW/rules.toml"
for f in none rules; do "$NEW" -t -c "$RAW/$f.toml" > "$RAW/$f.check" 2>&1 || { echo "$f.toml does not load:"; head -n 3 "$RAW/$f.check"; exit 1; }; done
"$ROOT/build/agensio_upstream" -p 9100 -w 1 > "$RAW/upstream.log" 2>&1 & UP=$!
trap 'kill -TERM $UP 2>/dev/null' EXIT
sleep 0.5

measure() {  # row side round binary config url
  local pid req
  "$4" -c "$5" > "$RAW/$1-$2-server.log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null "$6" && break; sleep 0.05; done
  wrk -t4 -c64 -d1s "$6" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p "$pid" -- \
    wrk -t4 -c64 -d"${SECS}s" "$6" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$pid"; wait "$pid" 2>/dev/null
  req=$(awk '/requests in/{print $1}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /instructions:u/{iu=$1} $3 ~ /cycles:u/{cu=$1} $3 ~ /L1-icache/{l1=$1} $3 ~ /instructions:k/{ik=$1}
    END { printf "%.0f %.0f %.1f %.0f\n", iu/req, cu/req, l1/req, ik/req }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
: > "$RAW/table.md"
row() {  # name label base-config base-url new-config new-url
  local r side
  for r in $(seq 1 "$ROUNDS"); do
    measure "$1" base "$r" "$BASE" "$3" "$4"
    measure "$1" new "$r" "$NEW" "$5" "$6"
  done
  for side in base new; do  # the median of each column over the rounds
    for col in 1 2 3 4; do cut -d' ' -f$col "$RAW/$1-$side.rows" | sort -n | sed -n "$(( (ROUNDS + 1) / 2 ))p"; done | paste -sd' ' > "$RAW/$1-$side.median"
  done
  awk -v label="$2" 'NR==FNR { for (i = 1; i <= 4; i++) b[i] = $i; next }
    { printf "| %s | %d | %d | %+d | %d / %d | %.0f / %.0f | %d / %d |\n", label, b[1], $1, $1 - b[1], b[2], $2, b[3], $3, b[4], $4 }' "$RAW/$1-base.median" "$RAW/$1-new.median" >> "$RAW/table.md"
  echo "  $2: base $(cat "$RAW/$1-base.median") new $(cat "$RAW/$1-new.median")"
}
row plain   "no rules, the cached 1 KB page"                                  "$RAW/none.toml"  http://127.0.0.1:8080/                           "$RAW/none.toml"  http://127.0.0.1:8080/
row rw-miss "ten patterns, a cached file none takes (the base: no rules)"     "$RAW/none.toml"  http://127.0.0.1:8086/sub/index.html             "$RAW/rules.toml" http://127.0.0.1:8086/sub/index.html
row rw-hit  "ten patterns, an image the first rewrites (the base: the file's own path)" "$RAW/none.toml" http://127.0.0.1:8086/img/p/2/2-small_default.jpg "$RAW/rules.toml" http://127.0.0.1:8086/2-small_default/shirt.jpg
row proxy   "no rules, a proxied request (/json)"                             "$B/ab-agensio-proxy.toml" http://127.0.0.1:8093/json              "$B/ab-agensio-proxy.toml" http://127.0.0.1:8093/json
# when = "no_file" (step 3): bench/ab.sh's sites on 8081 to 8083, for a base that has the always rules;
# the base form holds Magento's always rule alone and 8083 without rules.
if [ -f "$B/ab-nf-rules.toml" ]; then
  cat "$B/ab-agensio.toml" "$B/ab-nf-base.toml" > "$RAW/nf-base.toml"
  cat "$B/ab-agensio.toml" "$B/ab-nf-rules.toml" > "$RAW/nf-rules.toml"
  chown --reference="$B/ab-agensio.toml" "$RAW/nf-base.toml" "$RAW/nf-rules.toml"
  "$BASE" -t -c "$RAW/nf-base.toml" > "$RAW/nf-base.check" 2>&1 || { echo "nf-base.toml does not load in the base:"; head -n 3 "$RAW/nf-base.check"; exit 1; }
  "$NEW" -t -c "$RAW/nf-rules.toml" > "$RAW/nf-rules.check" 2>&1 || { echo "nf-rules.toml does not load:"; head -n 3 "$RAW/nf-rules.check"; exit 1; }
  row nf-found "Magento's two rules, the file the always rule leads to is there (the base: the always rule alone)" \
      "$RAW/nf-base.toml" http://127.0.0.1:8081/static/version1702/a.css "$RAW/nf-rules.toml" http://127.0.0.1:8081/static/version1702/a.css
  row nf-alone "WordPress multisite's no_file rules alone, a cached file (the base: no rules)" \
      "$RAW/nf-base.toml" http://127.0.0.1:8083/sub/index.html "$RAW/nf-rules.toml" http://127.0.0.1:8083/sub/index.html
  row nf-none "no rules, a file that is not there" "$RAW/nf-base.toml" http://127.0.0.1:8082/missing.html "$RAW/nf-rules.toml" http://127.0.0.1:8082/missing.html
  row rw-404 "ten patterns, a file that is not there and no rule takes" "$RAW/rules.toml" http://127.0.0.1:8086/missing.html "$RAW/rules.toml" http://127.0.0.1:8086/missing.html
fi

{
  echo "# Instructions a request, with rewrite rules and without, $(date -u +%Y-%m-%d)"
  echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'); $(. /etc/os-release && echo "$PRETTY_NAME") (container), kernel $(uname -r)"
  echo "- Base: $("$BASE" --version 2>/dev/null | head -n 1) at \`${BASE#"$ROOT"/}\`; new: \`build/agensio\`, commit $(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$(git -c safe.directory="$ROOT" -C "$ROOT" diff --quiet 2>/dev/null || echo ' with the working tree'"'"'s changes')"
  echo "- Command: \`bench/rewrite/instructions.sh ${BASE#"$ROOT"/} -r $ROUNDS -d $SECS\` (as root in agensio-devbox-perf); one worker, wrk with 4 threads and 64 connections, $SECS s a round after a second of warm-up, base and new alternated, the median of $ROUNDS rounds"
  echo "- Counted with \`perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k -p <server>\` around wrk, divided by wrk's requests; raw in \`bench/results/raw/rewrite-instructions-$STAMP/\`"
  echo
  echo "| the row | user instructions a request, base | new | difference | user cycles, base / new | L1 instruction-cache misses, base / new | kernel instructions, base / new |"
  echo "|---|---|---|---|---|---|---|"
  cat "$RAW/table.md"
} > "$OUT"
chown -R --reference="$ROOT/bench/results" "$RAW" "$OUT" 2>/dev/null
cat "$OUT"
