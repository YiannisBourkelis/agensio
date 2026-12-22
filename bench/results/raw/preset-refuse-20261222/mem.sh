#!/usr/bin/env bash
# load time (-t) and resident memory of 2,000 sites of one preset, base and new
export LC_ALL=C; d=$(mktemp -d); mkdir -p "$d/w/public" "$d/w/user"; echo '<?php' | tee "$d/w/index.php" > "$d/w/public/index.php"
one() { # app
  { printf '[server]\nworkers = 1\n[log]\naccess = "off"\n'; for i in $(seq 2000); do printf '[[site]]\nserver_name = ["s%d.test"]\nlisten = ["127.0.0.1:%s"]\nroot = "%s/w"\napp = "%s"\n%s\n' $i $2 "$d" $1 "$3"; done; } > "$d/$1.toml"
  for r in 1 2; do for s in s3base s3bin; do
    t0=$(date +%s%N); bench/tmp/$s/agensio -c "$d/$1.toml" > "$d/$1.log" 2>&1 & p=$!
    for _ in $(seq 400); do nc -z 127.0.0.1 $2 && break; sleep 0.02; done
    t1=$(date +%s%N); sleep 0.5
    printf '%-10s %-7s listening after %4d ms, resident %6d KB\n' $1 $s $(( (t1 - t0) / 1000000 )) "$(awk '/VmRSS/ {print $2}' /proc/$p/status)"; kill $p; wait $p 2>/dev/null
  done; done
}
S='php = { socket = "unix:/tmp/n.sock" }'
one wordpress 7101 "$S" > "$d/o1" & one grav 7102 "$S" > "$d/o2" & one laravel 7103 "$S" > "$d/o3" & one node 7104 'upstream = "http://127.0.0.1:3000"' > "$d/o4" & one drupal 7105 "$S" > "$d/o5" &
wait; cat "$d"/o?; rm -rf "$d"
