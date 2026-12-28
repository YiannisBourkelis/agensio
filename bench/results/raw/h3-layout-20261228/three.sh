#!/usr/bin/env bash
# three.sh ROUNDS: alpha.174, alpha.174 again and the new binary in one session, the order turned every round; layout.sh's way of counting.
set -uo pipefail; export LC_ALL=C
ROOT=$(pwd); B=$ROOT/bench/tmp; K=$B/scratch-keep/r401; O=$K/three; rm -f "$K"/three/*.rows; mkdir -p "$O"; H=/opt/nghttp2/bin/h2load
EV=instructions:u,cycles:u,L1-icache-load-misses:u,de_no_dispatch_per_slot.no_ops_from_frontend:u,cycles:k
one() {  # side binary streams
  rm -f "$B/three-copy"; cp "$2" "$B/three-copy"
  (cd "$ROOT/bench" && exec taskset -c 2 "$B/three-copy" -c "$B/ab-agensio-h3.toml") > "$O/server.log" 2>&1 & P=$!
  for _ in $(seq 100); do curl -sk -o /dev/null https://127.0.0.1:8443/ && break; sleep 0.05; done
  L=(taskset -c 3,4,5,16 $H --alpn-list=h3); "${L[@]}" -D 1 -c64 -m"$3" -t4 https://127.0.0.1:8443/ > /dev/null 2>&1
  perf stat -x, -o "$O/p.csv" -e $EV -p $P -- "${L[@]}" -D 1 -c64 -m"$3" -t4 https://127.0.0.1:8443/ > "$O/p.txt" 2>&1
  kill -TERM $P; wait $P 2>/dev/null; r=$(awk '/^requests:/{print $6}' "$O/p.txt")
  awk -F, -v r="$r" '$3~/^instructions/{i=$1} $3~/^cycles:u/{c=$1} $3~/L1-ic/{l=$1} $3~/no_ops/{f=$1} $3~/^cycles:k/{k=$1} END{if(r>0)printf "%.0f %.0f %.1f %.0f %.0f\n",i/r,c/r,l/r,f/r,(c+k)/r}' "$O/p.csv" >> "$O/$3-$1.rows"
}
for m in 64 10; do for r in $(seq "$1"); do
  case $((r % 3)) in 0) s="a b n";; 1) s="b n a";; 2) s="n a b";; esac
  for x in $s; do [ $x = n ] && one n "$K/agensio-new" $m || one $x "$K/agensio-174" $m; done; done
  for x in a b n; do echo "$m $x $(for c in 1 2 3 4 5; do cut -d' ' -f$c "$O/$m-$x.rows" | sort -n | awk '{v[NR]=$1} END{print (v[int((NR+1)/2)]+v[int(NR/2)+1])/2, "("v[1]"-"v[NR]")"}'; done | paste -sd' ')"; done; done
rm -f "$B/three-copy"; chown -R 1000:1000 "$O"
