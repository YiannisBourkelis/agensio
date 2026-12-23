#!/usr/bin/env bash
# The plain 10 MB file, counted: alpha.164 (base), alpha.165 (new) and alpha.164 once more (again: what one binary
# differs from itself), a fresh copy of the binary every run, the server alone on CPU 2, wrk on other cores, the order
# rotated every round. perf stat on the server around wrk, user and kernel apart, divided by wrk's requests.
# From the repository's root, as root in agensio-devbox-perf with SYS_ADMIN and PERFMON, after bench/ab.sh <base> -3.
set -uo pipefail; export LC_ALL=C
R=$(pwd); B=$R/bench/tmp; BASE=$R/bench/tmp/ab/30a035b3/build/agensio; NEW=$R/build/agensio; N=${1:-8}
S=$(date -u +%Y%m%d-%H%M%S); RAW=$R/bench/results/raw/big-file-$S; OUT=$R/bench/results/big-file-$S.md; mkdir -p "$RAW"; cp "$0" "$RAW/"
one() { # side round binary
  local p n; rm -f "$B/bigfile-copy"; cp "$3" "$B/bigfile-copy"
  (cd "$R/bench" && exec taskset -c 2 "$B/bigfile-copy" -c "$B/ab-agensio-h3.toml") > "$RAW/$1-server.log" 2>&1 & p=$!
  for _ in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:8080/ && break; sleep 0.05; done
  taskset -c 3,4,5,16 wrk -t4 -c16 -d 0.5s http://127.0.0.1:8080/big.bin > /dev/null 2>&1
  perf stat -x, -o "$RAW/$1-r$2.csv" -e task-clock,instructions:u,instructions:k,cycles:u,cycles:k -p $p -- \
    taskset -c 3,4,5,16 wrk -t4 -c16 -d 2s http://127.0.0.1:8080/big.bin > "$RAW/$1-r$2.txt" 2>&1
  kill -TERM $p; wait $p 2>/dev/null; n=$(awk '/requests in/{print $1}' "$RAW/$1-r$2.txt")
  awk -F, -v n="$n" '$3~/^task-clock/{t=$1} $3~/^instructions:u/{iu=$1} $3~/^instructions:k/{ik=$1} $3~/^cycles:u/{cu=$1} $3~/^cycles:k/{ck=$1}
    END{printf "%.1f %.0f %.0f %.0f %.0f\n", t*1000/n, iu/n, ik/n, cu/n, ck/n}' "$RAW/$1-r$2.csv" >> "$RAW/$1.rows"
}
for r in $(seq "$N"); do case $((r % 3)) in 0) o="base new again" ;; 1) o="new again base" ;; 2) o="again base new" ;; esac
  for s in $o; do [ "$s" = new ] && b=$NEW || b=$BASE; one "$s" "$r" "$b"; done; done
med() { cut -d' ' -f"$2" "$RAW/$1.rows" | sort -n | awk '{a[NR]=$1} END{print NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2}'; }
{ echo "# The plain 10 MB file, alpha.164 beside alpha.165, $(date -u +%F)"; echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), kernel $(uname -r); base $($BASE -v), new $($NEW -v), \"again\" the base once more"
  echo "- Command: \`big-file.sh $N\` (in the raw directory) as root in agensio-devbox-perf: one worker on CPU 2, wrk -t4 -c16 -d 2s on CPUs 3,4,5,16 after half a second of warm-up, a fresh copy of the binary for every run, the order rotated, medians of $N rounds"
  echo "- Raw: \`bench/results/raw/big-file-$S/\`"; echo
  echo "| a response | base | new | base again | new / base | again / base |"; echo "|---|---|---|---|---|---|"
  i=0; for l in "CPU time, us" "user instructions" "kernel instructions" "user cycles" "kernel cycles"; do i=$((i+1))
    b=$(med base $i); n=$(med new $i); a=$(med again $i); awk -v l="$l" -v b="$b" -v n="$n" -v a="$a" 'BEGIN{printf "| %s | %.0f | %.0f | %.0f | **%.3f** | %.3f |\n", l,b,n,a,n/b,a/b}'; done
  echo; echo "CPU time of each round, us: base $(cut -d' ' -f1 "$RAW/base.rows" | paste -sd' '); new $(cut -d' ' -f1 "$RAW/new.rows" | paste -sd' '); base again $(cut -d' ' -f1 "$RAW/again.rows" | paste -sd' ')."; } > "$OUT"
rm -f "$B/bigfile-copy"; chown -R --reference="$R/bench/results" "$RAW" "$OUT"; echo "$OUT"
