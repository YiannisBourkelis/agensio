#!/usr/bin/env bash
# The code-layout check before a tag (CLAUDE.md, "The HTTP/3 rows and the code's layout"): the rows
# whose hot code is about the size of the L1 instruction cache, HTTP/3 at 10 and 64 streams a
# connection and h2c at 10, counted with `perf stat` for a base binary and the new one: user-space
# instructions, cycles, L1 instruction-cache misses and the dispatch slots the front end left empty
# (AMD's de_no_dispatch_per_slot.no_ops_from_frontend, where the CPU counts it), each a request.
# The server runs alone on one core with its SMT sibling idle (the two share the instruction cache)
# and h2load on CPUs of other cores, the binaries alternated in one session. Every run starts a fresh
# copy of its binary: byte-identical copies of one binary differ in cycles, 3 % over six of them and 9 %
# over twenty-two, and each keeps its own figure from run to run, so one file a side measured the copy
# as much as the code (bench/results/h2c-row-20261222-063056.md, layout-20261222-075520.md). The ratio
# is of the medians over the copies, read beside each copy's cycles, which the table prints. More
# cycles with the same instructions is where the code lies, not what it does.
#
# bench/ab.sh <base> -3 must have run first: it leaves the base's build under bench/tmp/ab/<commit>/
# and the HTTP/3 configuration in bench/tmp/ab-agensio-h3.toml.
#
# usage, from the repository's root, as root in agensio-devbox-perf with --cap-add SYS_ADMIN
# --cap-add PERFMON:
#   bench/layout.sh BASE_BINARY [-n NEW_BINARY] [-r ROUNDS] [-d SECONDS] [-s CPU] [-l CPUS]
#   -n  the new side (default build/agensio)
#   -r  rounds, a fresh copy of each side in every one (default 11: the medians of eleven copies agree
#       within 2 % between two sets); -d  seconds counted a run, after a second of warm-up (default 2)
#   -s  the server's CPU (default 2); -l  h2load's CPUs (default 3,4,5,16: other cores of the
#       same CCD on the Ryzen 9 9900X, where CPU n and n+12 share a core); neither may be the
#       server's sibling
set -uo pipefail
export LC_ALL=C
BASE=${1:?the base binary}; shift
ROOT=$(pwd); NEW=$ROOT/build/agensio; ROUNDS=11; SECS=2; SCPU=2; LCPUS=3,4,5,16
while getopts "n:r:d:s:l:" o; do
  case $o in n) NEW=$OPTARG ;; r) ROUNDS=$OPTARG ;; d) SECS=$OPTARG ;; s) SCPU=$OPTARG ;; l) LCPUS=$OPTARG ;; *) exit 2 ;; esac
done
BASE=$(readlink -f "$BASE"); NEW=$(readlink -f "$NEW"); B=$ROOT/bench/tmp
H2LOAD_H3=${H2LOAD_H3:-/opt/nghttp2/bin/h2load}
[ -f "$B/ab-agensio-h3.toml" ] || { echo "bench/tmp/ab-agensio-h3.toml is missing: run bench/ab.sh <base> -3 first"; exit 1; }
siblings=$(cat "/sys/devices/system/cpu/cpu$SCPU/topology/thread_siblings_list")
for c in ${LCPUS//,/ }; do
  case ",$siblings," in *",$c,"*) echo "CPU $c shares the server's core ($siblings): choose other load CPUs (-l)"; exit 2 ;; esac
done
EVENTS=instructions:u,cycles:u,L1-icache-load-misses:u
perf stat -e de_no_dispatch_per_slot.no_ops_from_frontend:u true > /dev/null 2>&1 && EVENTS=$EVENTS,de_no_dispatch_per_slot.no_ops_from_frontend:u
STAMP=$(date -u +%Y%m%d-%H%M%S)
RAW=$ROOT/bench/results/raw/layout-$STAMP; mkdir -p "$RAW"
OUT=$ROOT/bench/results/layout-$STAMP.md

PID=""
trap '[ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null; rm -f "$B/layout-copy"' EXIT
measure() {  # row side round binary url streams
  local req
  rm -f "$B/layout-copy"; cp "$4" "$B/layout-copy"
  (cd "$ROOT/bench" && exec taskset -c "$SCPU" "$B/layout-copy" -c "$B/ab-agensio-h3.toml") > "$RAW/$2-server.log" 2>&1 & PID=$!
  for _ in $(seq 1 100); do curl -sk -o /dev/null "$5" && break; sleep 0.05; done
  local load=(taskset -c "$LCPUS" "$H2LOAD_H3"); [ "$1" != h2c ] && load+=(--alpn-list=h3)
  "${load[@]}" -D 1 -c64 -m"$6" -t4 "$5" > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-$2-r$3.csv" -e "$EVENTS" -p "$PID" -- "${load[@]}" -D "$SECS" -c64 -m"$6" -t4 "$5" > "$RAW/$1-$2-r$3.txt" 2>&1
  kill -TERM "$PID"; wait "$PID" 2>/dev/null; PID=""
  req=$(awk '/^requests:/{print $6}' "$RAW/$1-$2-r$3.txt")
  awk -F, -v req="$req" '$3 ~ /^instructions/{i=$1} $3 ~ /^cycles/{c=$1} $3 ~ /L1-icache/{l=$1} $3 ~ /no_ops_from_frontend/{f=$1}
    END { if (req > 0) printf "%.0f %.0f %.1f %.0f\n", i/req, c/req, l/req, f/req; else print "0 0 0 0" }' "$RAW/$1-$2-r$3.csv" >> "$RAW/$1-$2.rows"
}
median() { sort -n | sed -n "$(( (ROUNDS + 1) / 2 ))p"; }
: > "$RAW/table.md"
row() {  # name label url streams
  local r side col
  for r in $(seq 1 "$ROUNDS"); do
    measure "$1" base "$r" "$BASE" "$3" "$4"
    measure "$1" new "$r" "$NEW" "$3" "$4"
  done
  for side in base new; do
    for col in 1 2 3 4; do cut -d' ' -f$col "$RAW/$1-$side.rows" | median; done | paste -sd' ' > "$RAW/$1-$side.median"
    cut -d' ' -f2 "$RAW/$1-$side.rows" | paste -sd/ | sed 's#/# / #g' > "$RAW/$1-$side.cycles"
  done
  awk -v label="$2" -v bc="$(cat "$RAW/$1-base.cycles")" -v nc="$(cat "$RAW/$1-new.cycles")" \
    'NR==FNR { for (i = 1; i <= 4; i++) b[i] = $i; next }
     { ratio = $2 / b[2]; same = ($1 > 0.99 * b[1] && $1 < 1.01 * b[1])
       printf "| %s | %d / %d | %d / %d (%s; %s) | **%.3f** | %.1f / %.1f | %d / %d | %s |\n", label, b[1], $1, b[2], $2, bc, nc, ratio, b[3], $3, b[4], $4,
         (ratio > 1.03 && same) ? "more cycles with the same instructions: the layout" : ((ratio > 1.03) ? "more cycles and other work: see the instructions" : "") }' \
    "$RAW/$1-base.median" "$RAW/$1-new.median" >> "$RAW/table.md"
  echo "  $2: base $(cat "$RAW/$1-base.median") new $(cat "$RAW/$1-new.median")"
}
LOAD0=$(cut -d' ' -f1 /proc/loadavg)
row h3-10 "HTTP/3, 64 connections, 10 streams" https://127.0.0.1:8443/ 10
row h3-64 "HTTP/3, 64 connections, 64 streams" https://127.0.0.1:8443/ 64
row h2c   "h2c, 64 connections, 10 streams"    http://127.0.0.1:8080/ 10
LOAD1=$(cut -d' ' -f1 /proc/loadavg)

rel() { case $1 in "$ROOT"/*) echo "${1#"$ROOT"/}" ;; *) echo "$1" ;; esac; }
{
  echo "# The code-layout check, $(date -u +%Y-%m-%d)"
  echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'); $(. /etc/os-release && echo "$PRETTY_NAME") (container), kernel $(uname -r)"
  echo "- Base: $("$BASE" --version 2>/dev/null | head -n 1) at \`$(rel "$BASE")\`; new: $("$NEW" --version 2>/dev/null | head -n 1) at \`$(rel "$NEW")\`, commit $(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$(git -c safe.directory="$ROOT" -C "$ROOT" diff --quiet 2>/dev/null || echo ' with the working tree'"'"'s changes')"
  echo "- Command: \`bench/layout.sh $(rel "$BASE") -n $(rel "$NEW") -r $ROUNDS -d $SECS -s $SCPU -l $LCPUS\` (as root in agensio-devbox-perf); one worker on CPU $SCPU (its sibling idle), h2load on CPUs $LCPUS with 4 threads, the cached 1 KB page, $SECS s a run after a second of warm-up, base and new alternated, a fresh copy of the binary for every run, the median of $ROUNDS rounds"
  echo "- Counted with \`perf stat -e $EVENTS -p <server>\` around h2load, divided by h2load's requests; raw in \`bench/results/raw/layout-$STAMP/\`"
  echo "- The machine's load average (one minute) before the first row and after the last: $LOAD0 and $LOAD1, the second with the run's own server and load generator in it"
  echo
  echo "| the row | user instructions a request, base / new | user cycles, base / new (each copy) | cycles, new / base | L1 instruction-cache misses, base / new | slots the front end left empty, base / new | |"
  echo "|---|---|---|---|---|---|---|"
  cat "$RAW/table.md"
} > "$OUT"
chown -R --reference="$ROOT/bench/results" "$RAW" "$OUT" 2>/dev/null
cat "$OUT"
