#!/usr/bin/env bash
# What a request costs in system calls and allocations with rewrite rules and without
# (docs/design-rewrite.md 9, the gate's last line): one agensio worker, PrestaShop's ten patterns
# (the design's section 10) or none, asked for a cached file no rule takes, an image a rule
# rewrites to a cached file, a file that is not there and, where php-fpm is installed, a script
# (asked by its own name, and through the webservice rule). Each case runs twice, with 100 and with
# 1,100 requests on one kept connection, once under `strace -c -f` and once with an allocation
# counter preloaded (bench/rewrite/malloc-count.c): the difference between the two runs over the
# thousand requests is what one request costs, the start, the first requests and the end taken out.
# Only agensio is traced and counted, never php-fpm.
#
# usage, from the repository's root, in the image of bench/rewrite/Dockerfile:
#   bench/rewrite/calls.sh [-b BINARY] [-B BASE_BINARY]
#   -B  a binary of an earlier commit: the rows of a site without rules are measured with it too,
#       so the file says what a site that has none pays for the code added since
set -uo pipefail
export LC_ALL=C
BIN=build/agensio; BASE=""; ARGS="$*"
while getopts "b:B:" o; do case $o in b) BIN=$OPTARG ;; B) BASE=$OPTARG ;; *) exit 2 ;; esac; done
BIN=$(readlink -f "$BIN"); [ -n "$BASE" ] && BASE=$(readlink -f "$BASE"); ROOT=$(pwd); TOOL="python3 -I $ROOT/bench/rewrite/tool.py"; PORT=18621
T=$ROOT/bench/tmp/rewrite-calls; rm -rf "$T"; mkdir -p "$T/www/sub" "$T/www/img/p/2" "$T/www/webservice" "$T/run" "$T/php"
STAMP=$(date -u +%Y%m%d-%H%M%S)
RAW=$ROOT/bench/results/raw/rewrite-calls-$STAMP; mkdir -p "$RAW"
OUT=$ROOT/bench/results/rewrite-calls-$STAMP.md
yes 'agensio rewrite benchmark: one kilobyte of a page.' | head -c 1024 > "$T/www/sub/index.html"
yes 'agensio rewrite benchmark: one kilobyte of an image.' | head -c 1024 > "$T/www/img/p/2/2-small_default.jpg"
printf '<?php\necho "url=", $_GET["url"] ?? "-", "\\n";\n' > "$T/www/webservice/dispatcher.php"
# when = "no_file" (step 3): Magento's static file and the script that makes one, WordPress's admin script.
mkdir -p "$T/www/static" "$T/www/wp-admin"
yes 'agensio rewrite benchmark: one kilobyte of a stylesheet.' | head -c 1024 > "$T/www/static/a.css"
printf '<?php\necho "made ", $_GET["resource"] ?? "-", "\\n";\n' > "$T/www/static.php"
printf '<?php\necho "admin\\n";\n' > "$T/www/wp-admin/index.php"
# php-fpm, for the script rows (skipped where it is not installed): two children, a connection a request.
PHPFPM=$(command -v php-fpm8.4 || command -v php-fpm8.3 || command -v php-fpm || true); FPM_PID=""; PHP=no
if [ -n "$PHPFPM" ]; then
  printf '[global]\npid = %s/php/fpm.pid\nerror_log = %s/php/fpm.log\ndaemonize = no\n[www]\nlisten = %s/php/fpm.sock\nlisten.mode = 0666\npm = static\npm.max_children = 2\n' "$T" "$T" "$T" > "$T/php/fpm.conf"
  "$PHPFPM" -y "$T/php/fpm.conf" -F -p "$T/php" > /dev/null 2>&1 & FPM_PID=$!
  for _ in $(seq 1 50); do [ -S "$T/php/fpm.sock" ] && break; sleep 0.1; done
  [ -S "$T/php/fpm.sock" ] && PHP=yes
fi
trap '[ -n "$FPM_PID" ] && kill -TERM $FPM_PID 2>/dev/null' EXIT
# agensio serves a file modified in the last second or two uncached, read again for every request
# (file_settled in src/handlers/static.hpp): the files are left to settle before anything is measured.
sleep 2.5
cc -O2 -shared -fPIC -o "$T/malloc-count.so" "$ROOT/bench/rewrite/malloc-count.c" || { echo "cannot build the allocation counter"; exit 1; }
for variant in plain rules; do
  $TOOL config agensio "$T" $PORT 1 "$variant" | sed 's/^workers = 1$/workers = 1\nmax_requests_per_connection = 1000000/' > "$T/run/$variant.toml"
  # The script's location last: a `[[site.location]]` table belongs to the site above it, whatever stands between.
  [ $PHP = yes ] && printf '\n[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\nfastcgi = { socket = "unix:%s/php/fpm.sock" }\n' "$T" >> "$T/run/$variant.toml"
  "$BIN" -t -c "$T/run/$variant.toml" > "$T/run/$variant.check" 2>&1 || { echo "the $variant configuration does not load:"; head -n 3 "$T/run/$variant.check"; rmdir "$RAW"; exit 1; }
done

# Magento's two rules (an always rule into /static/, a no_file rule to its script) and WordPress
# multisite's two no_file rules alone (docs/design-rewrite.md 10), on the site without rules.
rw() {  # from, to, [no_file]
  printf '\n[[site.rewrite]]\nmatch = "regex"\nfrom = '\''%s'\''\nto = "%s"\n' "$1" "$2"
  [ -z "${3:-}" ] || printf 'when = "no_file"\n'
}
{ cat "$T/run/plain.toml"; rw '^/static/version\d*/(.*)$' '/static/$1'; rw '^/static/(.*)$' '/static.php?resource=$1' nf; } > "$T/run/magento.toml"
{ cat "$T/run/plain.toml"; rw '^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$' '/$1' nf; rw '^/[_0-9a-zA-Z-]+/(.*\.php)$' '/$1' nf; } > "$T/run/multisite.toml"
for variant in magento multisite; do
  "$BIN" -t -c "$T/run/$variant.toml" > "$T/run/$variant.check" 2>&1 || { echo "the $variant configuration does not load:"; head -n 3 "$T/run/$variant.check"; rmdir "$RAW"; exit 1; }
done

USE=$BIN
run() {  # variant path count how(strace|malloc) out
  local pid
  if [ "$4" = strace ]; then strace -c -f -o "$5" "$USE" -c "$T/run/$1.toml" > /dev/null 2>&1 & pid=$!
  else MALLOC_COUNT_FILE="$5" LD_PRELOAD="$T/malloc-count.so" "$USE" -c "$T/run/$1.toml" > /dev/null 2>&1 & pid=$!; fi
  for _ in $(seq 1 100); do nc -z 127.0.0.1 $PORT 2>/dev/null && break; sleep 0.05; done
  [ "$($TOOL requests $PORT "$2" "$3")" = "$3" ] || echo "  $1 $2: not every request was answered"
  if [ "$4" = strace ]; then pkill -TERM -P $pid; else kill -TERM $pid; fi
  wait $pid 2>/dev/null
}
: > "$T/rows.md"
case_row() {  # label variant path [prefix of the raw files' names]
  local name; name=$(echo "${4:-}$2$3" | tr '/?=' '___')
  run "$2" "$3" 100 strace "$RAW/$name-strace-100.txt"; run "$2" "$3" 1100 strace "$RAW/$name-strace-1100.txt"
  run "$2" "$3" 100 malloc "$RAW/$name-malloc-100.txt"; run "$2" "$3" 1100 malloc "$RAW/$name-malloc-1100.txt"
  local calls allocations
  # strace -c: "% time seconds usecs/call calls errors syscall"; the calls of each name, the long run less the short one.
  calls=$(awk 'FNR==1{f++} $NF ~ /^[a-z_0-9]+$/ && $4 ~ /^[0-9]+$/ && $NF != "total" { if (f==1) a[$NF]=$4; else b[$NF]=$4 }
               END { for (k in b) { d=(b[k]-a[k])/1000; if (d >= 0.01) printf "%s %.2f\n", k, d } }' "$RAW/$name-strace-100.txt" "$RAW/$name-strace-1100.txt" | sort | paste -sd, | sed 's/,/, /g')
  allocations=$(awk -v a="$(cat "$RAW/$name-malloc-100.txt")" -v b="$(cat "$RAW/$name-malloc-1100.txt")" 'BEGIN{printf "%.2f", (b-a)/1000}')
  printf '| %s | %s | %s |\n' "$1" "$calls" "$allocations" >> "$T/rows.md"
}
case_row "no rules, a cached file"                                    plain /sub/index.html
case_row "ten patterns, a cached file none takes"                     rules /sub/index.html
case_row "ten patterns, an image the first rewrites to a cached file" rules /2-small_default/shirt.jpg
case_row "no rules, a file that is not there"                         plain /missing.html
case_row "ten patterns, a file that is not there and no rule takes"   rules /missing.html
if [ $PHP = yes ]; then
  case_row "no rules, a script"                                       plain /webservice/dispatcher.php
  case_row "ten patterns, a script no rule takes"                     rules /webservice/dispatcher.php
  case_row "ten patterns, an address the last rewrites to the script" rules /api/products
  # The exchange keeps its own copy of the query a rule built: one allocation where it is longer than a
  # string's own space (15 bytes). The row before it asks the script with that query itself, so the two
  # differ by the rule alone (the script's longer answer is an allocation of its own in both).
  case_row "no rules, the script with a query of 28 bytes"            plain "/webservice/dispatcher.php?url=products/12/combinations"
  case_row "ten patterns, an address rewritten to the script with that query" rules /api/products/12/combinations
fi
case_row "Magento's rules, the file the always rule leads to is there (the no_file rule not asked)" magento /static/version1702/a.css
case_row "Magento's rules, a file that is not there and no rule takes (the no_file rules asked)"    magento /missing.html
case_row "WordPress multisite's no_file rules alone, a cached file"                                 multisite /sub/index.html
if [ $PHP = yes ]; then
  case_row "no rules, Magento's script with the query its rule writes"                              plain "/static.php?resource=b.css"
  case_row "Magento's rules, a file that is not there: the no_file rule gives it to the script"    magento /static/version1702/b.css
  case_row "no rules, a script that is there"                                                       plain /wp-admin/index.php
  case_row "WordPress multisite's no_file rules alone, a script that is there (no rule asked)"      multisite /wp-admin/index.php
  case_row "WordPress multisite's no_file rules alone, a sub-site's address of that script"         multisite /site2/wp-admin/index.php
else
  echo "the script rows are skipped: php-fpm is not installed"
fi
if [ -n "$BASE" ]; then
  USE=$BASE
  case_row "the commit before: no rules, a cached file"               plain /sub/index.html base-
  case_row "the commit before: no rules, a file that is not there"    plain /missing.html base-
  [ $PHP = yes ] && case_row "the commit before: no rules, a script"  plain /webservice/dispatcher.php base-
fi

{
  echo "# System calls and allocations a request, with rewrite rules and without, $(date -u +%Y-%m-%d)"
  echo
  echo "- Machine: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'); $(. /etc/os-release && echo "$PRETTY_NAME") (container), kernel $(uname -r)"
  echo "- Commit: $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)$(git -C "$ROOT" diff --quiet 2>/dev/null || echo ' with the working tree'"'"'s changes')"
  echo "- Command: \`bench/rewrite/calls.sh $ARGS\` (in agensio-devbox:rewrite); one worker, one kept HTTP/1.1 connection, access log off"
  echo "- Each figure: a run of 1,100 requests less a run of 100, over 1,000; raw \`strace -c\` tables and counts in \`bench/results/raw/rewrite-calls-$STAMP/\`"
  [ $PHP = yes ] && echo "- The script rows: $("$PHPFPM" -v | head -n 1), two children on a unix socket, a connection a request (\`keep_conn\` off, the default); only agensio is traced and counted"
  [ -n "$BASE" ] && echo "- \"The commit before\": $("$BASE" --version 2>/dev/null | head -n 1) at \`${BASE#"$ROOT"/}\`, asked only on a site without rules"
  echo
  echo "| the site and the request | system calls a request | allocations a request |"
  echo "|---|---|---|"
  cat "$T/rows.md"
  echo
  echo "\`recvfrom\` above a whole number and \`epoll_wait\` are the read that found nothing yet and the wait after it (Asio reads"
  echo "before it waits): they follow the moment the client's next request arrives, so they move between runs of one binary"
  echo "and say nothing about the rules. The calls that do are the whole numbers, and the allocations."
} > "$OUT"
cat "$OUT"
