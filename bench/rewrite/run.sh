#!/usr/bin/env bash
# Rewrite rules beside other servers (docs/design-rewrite.md 9, decision 16): PrestaShop's image,
# category and webservice rules (the design's section 10) in agensio, in nginx as it runs by
# default and with `pcre_jit on`, in Apache httpd, lighttpd and Caddy, one worker each, every
# server with the rules in its own form (bench/rewrite/tool.py says which). Three requests a
# server: the same site without the rules (the server's own baseline, so that a row says what the
# rules add), a path no rule takes, and an image a rule rewrites to a file; each answers the same
# 1 KB. What is measured is the CPU a request costs the server (its processes' time over the
# requests answered), and the memory each holds with a thousand sites of those rules, read once
# after its start. The whole run lasts at most five minutes (the owner's bound): 5 s a row, two
# rounds alternated; the script prints its time.
#
# usage, from the repository's root, in the image of bench/rewrite/Dockerfile:
#   docker run --rm --init --ulimit nofile=65536:65536 -v $PWD:$PWD -w $PWD --user 1000:1000 -e HOME=/home/dev \
#     agensio-devbox:rewrite bench/rewrite/run.sh [-d SECONDS] [-r ROUNDS] [-b BINARY] [-s "SERVERS"]
set -uo pipefail
export LC_ALL=C
BEGAN=$(date +%s)
BIN=build/agensio; DURATION=5; ROUNDS=2; SERVERS="agensio nginx nginx-jit apache lighttpd caddy"
while getopts "d:r:b:s:" o; do case $o in d) DURATION=$OPTARG ;; r) ROUNDS=$OPTARG ;; b) BIN=$OPTARG ;; s) SERVERS=$OPTARG ;; *) exit 2 ;; esac; done
COMMAND="bench/rewrite/run.sh $*"
BIN=$(readlink -f "$BIN"); ROOT=$(pwd); TOOL="python3 -I $ROOT/bench/rewrite/tool.py"
T=$ROOT/bench/tmp/rewrite-bench; rm -rf "$T"; mkdir -p "$T/www/sub" "$T/www/img/p/2" "$T/run/apache"
STAMP=$(date -u +%Y%m%d-%H%M%S)
RAW=$ROOT/bench/results/raw/rewrite-servers-$STAMP; mkdir -p "$RAW"
OUT=$ROOT/bench/results/rewrite-servers-$STAMP.md
yes 'agensio rewrite benchmark: one kilobyte of a page.' | head -c 1024 > "$T/www/sub/index.html"
yes 'agensio rewrite benchmark: one kilobyte of an image.' | head -c 1024 > "$T/www/img/p/2/2-small_default.jpg"
# agensio serves a file modified in the last second or two uncached, read again for every request
# (file_settled in src/handlers/static.hpp): the files are left to settle before anything is measured.
sleep 2.5
MISS=/sub/index.html; HIT=/2-small_default/shirt.jpg
: > "$T/rows.tsv"; : > "$T/memory.tsv"
PID=""
trap '[ -n "$PID" ] && kill $PID 2>/dev/null' EXIT

port_of() { case $1 in agensio) echo 18601 ;; nginx) echo 18602 ;; nginx-jit) echo 18603 ;; apache) echo 18604 ;; lighttpd) echo 18605 ;; caddy) echo 18606 ;; esac; }
version_of() {
  case $1 in
    agensio) "$BIN" --version 2>/dev/null | head -1 ;;
    nginx) nginx -v 2>&1 | sed 's/^nginx version: //' ;;
    nginx-jit) echo "the same, pcre_jit on" ;;
    apache) apache2 -v | sed -n 's/^Server version: //p' ;;
    lighttpd) lighttpd -v | head -1 ;;
    caddy) caddy version | cut -d' ' -f1 ;;
  esac
}
start() {  # server plain|rules sites: PID, and 0 when it answers
  local server=$1 conf="$T/run/$1-$2-$3.conf" port; port=$(port_of "$1")
  $TOOL config "$server" "$T" "$port" "$3" "$2" > "$conf"
  case $server in
    agensio)  "$BIN" -c "$conf" > "$T/run/$server.out" 2>&1 & ;;
    nginx*)   nginx -e "$T/run/nginx-error.log" -c "$conf" > "$T/run/$server.out" 2>&1 & ;;
    apache)   apache2 -D FOREGROUND -f "$conf" > "$T/run/$server.out" 2>&1 & ;;
    lighttpd) lighttpd -D -f "$conf" > "$T/run/$server.out" 2>&1 & ;;
    caddy)    GOMAXPROCS=1 caddy run --config "$conf" --adapter caddyfile > "$T/run/$server.out" 2>&1 & ;;
  esac
  PID=$!
  for _ in $(seq 1 150); do
    curl -s -o /dev/null --max-time 1 -H 'Host: shop1.test' "http://127.0.0.1:$port$MISS" && return 0
    kill -0 $PID 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}
stop() { [ -n "$PID" ] && { kill $PID 2>/dev/null; wait $PID 2>/dev/null; }; PID=""; }
same() { curl -s --max-time 5 "$1" | cmp -s - "$2"; }   # correctness before speed: the bytes of the file
row() {  # server round label path
  local server=$1 url raw c0 c1 n rps; url="http://127.0.0.1:$(port_of "$1")$4"; raw="$RAW/$1-r$2-$3.txt"
  c0=$($TOOL cpu $PID)
  wrk -t4 -c64 -d"${DURATION}s" "$url" > "$raw" 2>&1
  c1=$($TOOL cpu $PID)
  n=$(awk '/requests in/{print $1}' "$raw"); rps=$(awk '/^Requests\/sec/{print $2}' "$raw")
  if [ -z "$n" ] || [ "$n" = 0 ] || grep -q 'Non-2xx' "$raw"; then echo "  $server $3: no clean answers (see $raw)"; return; fi
  printf '%s %s %s %s %s %s\n' "$server" "$2" "$3" "$n" "$rps" "$(awk -v a="$c0" -v b="$c1" -v n="$n" 'BEGIN{printf "%.3f", (b-a)*1e6/n}')" >> "$T/rows.tsv"
}

# The machine's first second of load is slower than the rest (the cores' frequency): spent before the first row.
first=${SERVERS%% *}
if start "$first" plain 1; then wrk -t4 -c64 -d1s "http://127.0.0.1:$(port_of "$first")$MISS" > /dev/null 2>&1; fi; stop

for round in $(seq 1 "$ROUNDS"); do
  for server in $SERVERS; do
    port=$(port_of "$server")
    if start "$server" plain 1 && same "http://127.0.0.1:$port$MISS" "$T/www/sub/index.html"; then row "$server" "$round" none "$MISS"; else echo "  $server without rules did not answer"; fi
    stop
    if start "$server" rules 1 && same "http://127.0.0.1:$port$MISS" "$T/www/sub/index.html" && same "http://127.0.0.1:$port$HIT" "$T/www/img/p/2/2-small_default.jpg"; then
      row "$server" "$round" miss "$MISS"; row "$server" "$round" hit "$HIT"
    else echo "  $server with the rules did not answer both requests with the files' bytes (see $T/run/$server.out)"; fi
    stop
    echo "round $round: $server done"
  done
done

# Memory with a thousand sites, without the rules and with them: read once, after one answer of the last site.
for server in $SERVERS; do
  [ "$server" = nginx-jit ] && continue    # the same tables; the compiled code comes with the first match of each
  for variant in plain rules $([ "$server" = agensio ] && echo own); do   # own: no two sites with the same rules, nothing shared
    if start "$server" "$variant" 1000 && curl -s -o /dev/null --max-time 5 -H 'Host: shop1000.test' "http://127.0.0.1:$(port_of "$server")$([ $variant = plain ] && echo "$MISS" || echo "$HIT")"; then
      printf '%s %s %s\n' "$server" "$variant" "$($TOOL pss $PID)" >> "$T/memory.tsv"
    else echo "  $server with a thousand sites ($variant) did not start"; fi
    stop
  done
done

TOOK=$(( $(date +%s) - BEGAN ))
{
  echo "# Rewrite rules beside other servers, $(date -u +%Y-%m-%d)"
  echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) threads; $(. /etc/os-release && echo "$PRETTY_NAME") (container), kernel $(uname -r)"
  echo "- Commit: $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$(git -C "$ROOT" diff --quiet 2>/dev/null || echo ' with the working tree'"'"'s changes')"
  echo "- Command: \`$COMMAND\` (in agensio-devbox:rewrite); wrk 4 threads, 64 connections, ${DURATION} s a row, $ROUNDS rounds alternated; one worker each"
  echo "- The whole run: $TOOK s$([ $TOOK -gt 300 ] && echo ' (OVER the five minutes the design allows)')"
  echo "- Raw wrk output: \`bench/results/raw/rewrite-servers-$STAMP/\`"
  echo
  echo "| server | version |"; echo "|---|---|"
  for server in $SERVERS; do echo "| $server | $(version_of "$server") |"; done
  echo
  echo "Server CPU microseconds a request (mean of the rounds; in brackets what the rules add to that server's own row without them)."
  echo "A difference below about 3 % is the noise of such rows, not a figure. The rules are PrestaShop's of docs/design-rewrite.md 10,"
  echo "each server in its own form (bench/rewrite/tool.py): ten rules in agensio, nginx and Caddy, fourteen in Apache and lighttpd, whose"
  echo "replacements name nine groups. Apache is one process of 64 threads (its event MPM), the others one thread."
  echo
  $TOOL report "$T/rows.tsv" "$T/memory.tsv"
  echo
  echo "Memory is the processes' Pss after the start and one answer; the last column is the difference over a thousand sites."
  echo "agensio compiles a list of rules once for all the sites that write it the same, so its first row is one compiled list and"
  echo "a thousand sites' rules as written; in its second row every site's last rule names a path of its own, so each site's list"
  echo "is compiled for itself. The other servers hold each site's rules for themselves either way."
} > "$OUT"
cat "$OUT"
echo
echo "whole run: $TOOK s; results in $OUT"
