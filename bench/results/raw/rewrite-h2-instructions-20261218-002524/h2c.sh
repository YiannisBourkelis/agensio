set -uo pipefail
cd /home/yiannis/projects/agensio
export LC_ALL=C
OUT=bench/tmp/h2instr; mkdir -p $OUT
H2LOAD=$(command -v h2load || echo /opt/nghttp2/bin/h2load)
for r in 1 2 3; do
  for side in base new; do
    BIN=build/agensio; [ $side = base ] && BIN=bench/tmp/ab/f2e7b3ab/build/agensio
    for m in 1 10; do
      (cd bench && exec ../$BIN -c tmp/ab-agensio.toml) > $OUT/server.log 2>&1 & pid=$!
      for _ in $(seq 100); do curl -s --http2-prior-knowledge -o /dev/null http://127.0.0.1:8080/ && break; sleep 0.05; done
      $H2LOAD -D 1 -c64 -m$m -t4 http://127.0.0.1:8080/ > /dev/null 2>&1
      perf stat -x, -o $OUT/$side-m$m-r$r.csv -e instructions:u,cycles:u,L1-icache-load-misses:u -p $pid -- $H2LOAD -D 4 -c64 -m$m -t4 http://127.0.0.1:8080/ > $OUT/$side-m$m-r$r.txt 2>&1
      kill -TERM $pid; wait $pid 2>/dev/null
      n=$(awk '/^requests:/{print $6}' $OUT/$side-m$m-r$r.txt)
      awk -F, -v n=$n -v k="$side m=$m r$r" '$3 ~ /instructions:u/{i=$1} $3 ~ /cycles:u/{c=$1} $3 ~ /L1-icache/{l=$1} END{printf "%s: %.0f instructions, %.0f cycles, %.1f L1i misses a request\n", k, i/n, c/n, l/n}' $OUT/$side-m$m-r$r.csv
    done
  done
done
