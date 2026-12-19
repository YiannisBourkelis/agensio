#!/usr/bin/env bash
# pinned.sh OUT ROUNDS NAME=BIN...: the HTTP/3 rows of the A/B (one worker, cached 1 KB page, 64 connections,
# 10 and 64 streams) under perf stat, the server alone on CPU 2 and h2load on 3, 4, 5 and 16, each binary in turn, ROUNDS rounds; one line a run.
set -uo pipefail
cd /home/yiannis/projects/agensio
export LC_ALL=C
OUT=$1 ROUNDS=$2; shift 2; mkdir -p "$OUT"
H2LOAD=/opt/nghttp2/bin/h2load
for r in $(seq 1 "$ROUNDS"); do
  for nb in "$@"; do
    side=${nb%%=*} BIN=${nb#*=}
    for m in ${MS:-10 64}; do
      (cd bench && exec taskset -c 2 ../$BIN -c tmp/ab-agensio-h3.toml) > $OUT/server.log 2>&1 & pid=$!
      for _ in $(seq 100); do curl -sk -o /dev/null https://127.0.0.1:8443/ && break; sleep 0.05; done
      taskset -c 3,4,5,16 $H2LOAD --alpn-list=h3 -D 1 -c64 -m$m -t4 https://127.0.0.1:8443/ > /dev/null 2>&1
      perf stat -x, -o $OUT/$side-m$m-r$r.csv -e instructions:u,cycles:u,L1-icache-load-misses:u,de_no_dispatch_per_slot.no_ops_from_frontend:u,de_no_dispatch_per_slot.backend_stalls:u,branch-misses:u -p $pid -- taskset -c 3,4,5,16 $H2LOAD --alpn-list=h3 -D 4 -c64 -m$m -t4 https://127.0.0.1:8443/ > $OUT/$side-m$m-r$r.txt 2>&1
      kill -TERM $pid; wait $pid 2>/dev/null
      n=$(awk '/^requests:/{print $6}' $OUT/$side-m$m-r$r.txt)
      awk -F, -v n=$n -v k="$side m=$m r$r" '$3 ~ /instructions:u/{i=$1} $3 ~ /cycles:u/{c=$1} $3 ~ /L1-icache/{l=$1} $3 ~ /no_ops_from_frontend/{f=$1} $3 ~ /backend_stalls/{b=$1} $3 ~ /branch-misses/{m=$1} END{printf "%s: %.0f instr, %.0f cycles, %.1f L1i, %.0f fe-slots, %.0f be-slots, %.1f br-miss a request (%d requests)\n", k, i/n, c/n, l/n, f/n, b/n, m/n, n}' $OUT/$side-m$m-r$r.csv
    done
  done
done
