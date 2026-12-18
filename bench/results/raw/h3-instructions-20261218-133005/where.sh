set -uo pipefail
cd /home/yiannis/projects/agensio
export LC_ALL=C
R=$1; OUT=$R/where; mkdir -p $OUT
for side in base new; do
  BIN=build/agensio; [ $side = base ] && BIN=bench/tmp/ab/7acb11cf/build/agensio
  (cd bench && exec ../$BIN -c tmp/ab-agensio-h3.toml) > $OUT/server.log 2>&1 & pid=$!
  for _ in $(seq 100); do curl -sk -o /dev/null https://127.0.0.1:8443/ && break; sleep 0.05; done
  /opt/nghttp2/bin/h2load --alpn-list=h3 -D 1 -c64 -m64 -t4 https://127.0.0.1:8443/ > /dev/null 2>&1
  perf record -q -e L1-icache-load-misses:u -c 2000 -o $OUT/$side.data -p $pid -- /opt/nghttp2/bin/h2load --alpn-list=h3 -D 4 -c64 -m64 -t4 https://127.0.0.1:8443/ > /dev/null 2>&1
  kill -TERM $pid; wait $pid 2>/dev/null
  perf report -q -i $OUT/$side.data --stdio --sort sym --percent-limit 1.5 2>/dev/null | head -25 > $OUT/$side-top.txt
  echo "== $side"; cat $OUT/$side-top.txt
done
