#!/usr/bin/env bash
# User instructions a request, base and new alternated, on the site of each row (configuration left by bench/ab.sh -A).
export LC_ALL=C
B=$PWD/bench/tmp; CFG=$(ls -t $B/ab-side-hdr.toml | head -1)
ask() { # port path codeword
  perf stat -x, -e instructions:u,cycles:u -p $S -- wrk -t2 -c64 -d1s "http://127.0.0.1:$1$2" > /tmp/w 2> /tmp/p
  n=$(awk '/requests in/ {print $1}' /tmp/w)
  awk -F, -v n=$n '/instructions/ {i=$1} /cycles/ {c=$1} END {printf " %6.0f/%5.0f", i/n, c/n}' /tmp/p
}
printf '%-6s %15s %15s %15s %15s %15s %15s\n' side plain refuse wp-file wp-404 grav-file grav-404
for r in 1 2 3; do for s in s3base s3bin; do
  (cd bench && exec taskset -c 2 ../bench/tmp/$s/agensio -c $CFG) > /tmp/s.log 2>&1 & S=$!; sleep 1.2
  S=$(pgrep -f "bench/tmp/$s/agensio" | head -1)
  curl -s -o /dev/null http://127.0.0.1:8076/sub/index.html
  printf '%-6s' $s; ask 8080 /sub/index.html; ask 8097 /sub/index.html; ask 8076 /sub/index.html; ask 8076 /sub/dump.sql; ask 8077 /user/themes/q/a.css; ask 8077 /user/themes/q/a.yaml; echo
  kill $S; sleep 0.4
done; done
