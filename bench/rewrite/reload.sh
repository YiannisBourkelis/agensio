#!/usr/bin/env bash
# What a reload costs a host of many sites with rewrite rules (docs/design-rewrite.md 9, "Reloads"):
# a reload parses every site's file again; a list of rules is compiled once for all the sites that
# write it the same, and a list the running configuration holds is not compiled again. Measured for
# SITES sites without rules, with PrestaShop's ten (the design's section 10) the same in every site,
# and with the ten where every site's last rule names a path of its own, so that no two sites share
# a list: the reload's whole time (SIGHUP to the error log's "reloaded" line), the longest wait of
# a request meanwhile (a request every 2 ms on each of eight kept connections, beside the same
# clients on a quiet server), the CPU the server spent, and its memory before, at the peak while
# the old generation still serves, and after. The start (to the first answer) is where every list
# is compiled: what a reload cost before lists were kept across it.
#
# usage, from the repository's root, in the devbox:
#   bench/rewrite/reload.sh [-n SITES, default 2000] [-w WORKERS, default 2] [-k RELOADS, default 3] [-b BINARY]
set -uo pipefail
export LC_ALL=C
BIN=build/agensio; SITES=2000; WORKERS=2; RELOADS=3
while getopts "n:w:k:b:" o; do case $o in n) SITES=$OPTARG ;; w) WORKERS=$OPTARG ;; k) RELOADS=$OPTARG ;; b) BIN=$OPTARG ;; *) exit 2 ;; esac; done
COMMAND="bench/rewrite/reload.sh $*"
BIN=$(readlink -f "$BIN"); ROOT=$(pwd); TOOL="python3 -I $ROOT/bench/rewrite/tool.py"; PORT=18611
T=$ROOT/bench/tmp/rewrite-reload; rm -rf "$T"; mkdir -p "$T/www/sub" "$T/www/img/p/2" "$T/run"
STAMP=$(date -u +%Y%m%d-%H%M%S)
RAW=$ROOT/bench/results/raw/rewrite-reload-$STAMP; mkdir -p "$RAW"
OUT=$ROOT/bench/results/rewrite-reload-$STAMP.md
yes 'agensio rewrite benchmark: one kilobyte of a page.' | head -c 1024 > "$T/www/sub/index.html"
yes 'agensio rewrite benchmark: one kilobyte of an image.' | head -c 1024 > "$T/www/img/p/2/2-small_default.jpg"
# agensio serves a file modified in the last second or two uncached, read again for every request
# (file_settled in src/handlers/static.hpp): the files are left to settle before anything is measured.
sleep 2.5
PID=""; trap '[ -n "$PID" ] && kill $PID 2>/dev/null' EXIT
now() { date +%s.%N; }
rss() { awk '/^VmRSS:/{print $2}' "/proc/$PID/status"; }          # KB
peak() { awk '/^VmHWM:/{print $2}' "/proc/$PID/status"; }
mb() { awk -v k="$1" 'BEGIN{printf "%.1f", k/1024}'; }
: > "$T/rows.md"

label_of() { case $1 in plain) echo 'no rules' ;; rules) echo 'ten patterns a site, the same in every site' ;; own) echo "ten patterns a site, every site's its own" ;; esac; }
for variant in plain rules own; do
  conf="$T/run/$variant.toml"; log="$T/run/agensio-error.log"; : > "$log"
  $TOOL config agensio "$T" $PORT "$SITES" "$variant" | sed "s/^workers = 1\$/workers = $WORKERS/" > "$conf"
  t0=$(now); "$BIN" -c "$conf" > "$T/run/$variant.out" 2>&1 & PID=$!
  for _ in $(seq 1 600); do curl -s -o /dev/null --max-time 1 -H 'Host: shop1.test' "http://127.0.0.1:$PORT/sub/index.html" && break; sleep 0.05; done
  started=$(awk -v a="$t0" -v b="$(now)" 'BEGIN{printf "%.2f", b-a}')
  sleep 1; before=$(rss)
  # The same clients on a quiet server, two seconds: what "the longest wait" is without a reload.
  rm -f "$T/stop"; $TOOL latency $PORT "$T/stop" 8 > "$RAW/$variant-quiet.txt" & CL=$!; sleep 2; touch "$T/stop"; wait $CL
  quiet=$(cut -d' ' -f3 "$RAW/$variant-quiet.txt")
  for k in $(seq 1 "$RELOADS"); do
    rm -f "$T/stop"; $TOOL latency $PORT "$T/stop" 8 > "$RAW/$variant-reload$k.txt" & CL=$!
    sleep 0.5
    echo 5 > "/proc/$PID/clear_refs"                       # the peak from here on
    seen=$(grep -c ' reloaded ' "$log"); c0=$($TOOL cpu $PID); t0=$(now)
    kill -HUP $PID
    for _ in $(seq 1 6000); do [ "$(grep -c ' reloaded ' "$log")" -gt "$seen" ] && break; sleep 0.005; done
    t1=$(now); c1=$($TOOL cpu $PID)
    sleep 1; touch "$T/stop"; wait $CL
    read -r answered failed worst < "$RAW/$variant-reload$k.txt"
    high=$(peak); after=$(rss)
    printf '| %s | %s | %s | %s | %s | %s | %s (quiet: %s) | %s / %s / %s |\n' "$(label_of $variant)" "$k" \
      "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')" "$(awk -v a="$c0" -v b="$c1" 'BEGIN{printf "%.2f", b-a}')" "$answered" "$failed" "$worst" "$quiet" \
      "$(mb "$before")" "$(mb "$high")" "$(mb "$after")" >> "$T/rows.md"
    before=$after
  done
  grep ' reloaded ' "$log" > "$RAW/$variant-reloaded-lines.txt"
  echo "$(label_of $variant) $started s" >> "$RAW/starts.txt"
  kill $PID; wait $PID 2>/dev/null; PID=""
done

{
  echo "# A reload of $SITES sites, without rewrite rules and with them, $(date -u +%Y-%m-%d)"
  echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) threads; $(. /etc/os-release && echo "$PRETTY_NAME") (container), kernel $(uname -r)"
  echo "- Commit: $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$(git -C "$ROOT" diff --quiet 2>/dev/null || echo ' with the working tree'"'"'s changes')"
  echo "- Command: \`$COMMAND\`; $WORKERS workers, $SITES sites in one file on one listener, each with PrestaShop's ten patterns (docs/design-rewrite.md 10) or none"
  echo "- Start to the first answer, every list compiled: $(sed 's/$/; /' "$RAW/starts.txt" | tr -d '\n' | sed 's/; $//')"
  echo "- Raw: \`bench/results/raw/rewrite-reload-$STAMP/\`"
  echo
  echo "| the sites | reload | SIGHUP to \"reloaded\", s | CPU meanwhile, s | requests answered | failed | the longest wait, ms | resident MB: before / peak / after |"
  echo "|---|---|---|---|---|---|---|---|"
  cat "$T/rows.md"
  echo
  echo "The clients send a request every 2 ms on each of eight kept connections from half a second before the signal to a second after the"
  echo "\"reloaded\" line; \"quiet\" is the longest wait of the same clients over two seconds with no reload. The peak is the resident"
  echo "high-water mark from the signal on (the counter reset just before it): the old generation still serving while the new one is built."
  echo "A reload is prepared on the first worker, so its connections wait while the configuration loads: the longest wait is the reload's"
  echo "time, with rules and without. A list of rules is compiled once for all the sites that write it the same, and a reload takes the"
  echo "running configuration's lists with it: the configuration reloaded here is unchanged, so no list is compiled again, which is the"
  echo "common reload (one site's file changed). A reload after which every site's list is new compiles them all, as the start does."
} > "$OUT"
cat "$OUT"
