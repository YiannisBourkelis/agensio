set -uo pipefail
cd /home/yiannis/projects/agensio
export LC_ALL=C
OUT=bench/tmp/h1instr; mkdir -p $OUT
for r in 1 2 3; do
  for side in base new; do
    BIN=build/agensio; [ $side = base ] && BIN=bench/tmp/ab/9059f442/build/agensio
    for u in /style.css /big.bin; do
      c=64; [ $u = /big.bin ] && c=16
      tag=$(echo $u | tr -d /.)
      (cd bench && exec ../$BIN -c tmp/ab-agensio.toml) > $OUT/server.log 2>&1 & pid=$!
      for _ in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:8080/ && break; sleep 0.05; done
      wrk -t4 -c$c -d1s http://127.0.0.1:8080$u > /dev/null 2>&1
      perf stat -x, -o $OUT/$side-$tag-r$r.csv -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k,cycles:k -p $pid -- wrk -t4 -c$c -d4s http://127.0.0.1:8080$u > $OUT/$side-$tag-r$r.txt 2>&1
      kill -TERM $pid; wait $pid 2>/dev/null
      n=$(awk '/requests in/{print $1}' $OUT/$side-$tag-r$r.txt)
      awk -F, -v n=$n -v k="$side $u r$r" '$3 ~ /instructions:u/{i=$1} $3 ~ /cycles:u/{c=$1} $3 ~ /L1-icache/{l=$1} $3 ~ /instructions:k/{ik=$1} $3 ~ /cycles:k/{ck=$1} END{printf "%s: user %.0f instr %.0f cycles %.1f L1i, kernel %.0f instr %.0f cycles a request\n", k, i/n, c/n, l/n, ik/n, ck/n}' $OUT/$side-$tag-r$r.csv
    done
  done
done
