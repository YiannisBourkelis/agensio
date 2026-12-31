#!/usr/bin/env bash
# What a start and a reload cost a host of many PHP sites, each with an account of its own and a pool of root's writing:
# every one of those accounts is judged at each load (docs/configuration.md 11: a site file that the server's own account
# can change names an account made for sites). SITES accounts and site files, the files the server account's, one real
# php-fpm with a pool a site (ondemand, so no child runs). Two binaries in turn, ROUNDS rounds: `agensio -t` (its CPU too),
# the start to the first answer (as root, the pools checked and php-fpm asked), and `agensio ctl reload` (three a round).
#
# usage, as root in the devbox, from the repository's root:
#   bench/php/accounts.sh BASE_BINARY [-n NEW, default build/agensio] [-s SITES, default 2000] [-r ROUNDS, default 3]
set -uo pipefail
export LC_ALL=C
[ $# -ge 1 ] && [ -x "$1" ] || { echo "usage: bench/php/accounts.sh BASE_BINARY [-n NEW] [-s SITES] [-r ROUNDS]" >&2; exit 2; }
COMMAND="bench/php/accounts.sh $*"; BASE=$(readlink -f "$1"); shift; NEW=build/agensio; SITES=2000; ROUNDS=3
while getopts "n:s:r:" o; do case $o in n) NEW=$OPTARG ;; s) SITES=$OPTARG ;; r) ROUNDS=$OPTARG ;; *) exit 2 ;; esac; done
NEW=$(readlink -f "$NEW"); [ "$(id -u)" = 0 ] || { echo "as root, in a container" >&2; exit 2; }
FPM=$(ls /usr/sbin/php-fpm[0-9]* | sort -V | tail -1); V=${FPM##*php-fpm}; ulimit -n 65536
STAMP=$(date -u +%Y%m%d-%H%M%S); RAW=$PWD/bench/results/raw/accounts-$STAMP; OUT=$PWD/bench/results/accounts-$STAMP.md; mkdir -p "$RAW"
T=$(mktemp -d /srv/accounts.XXXX); chmod 755 "$T"; PID=""; trap '[ -n "$PID" ] && kill $PID 2>/dev/null; [ -f $T/fpm.pid ] && kill "$(cat $T/fpm.pid)" 2>/dev/null; rm -rf "$T"' EXIT
mkdir -p "$T"/{sites.d,logs,run,state,www,pool.d}; useradd -r -M -s /usr/sbin/nologin agensio; AG=$(id -g agensio)
python3 -I - "$T" "$SITES" "$AG" <<'P'
import os, sys
t, n, ag = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open('/etc/passwd', 'a') as p, open('/etc/group', 'a') as g:
    for i in range(1, n + 1):
        p.write(f'web{i}:x:{20000 + i}:{20000 + i}::{t}/state/web{i}:/usr/sbin/nologin\n'); g.write(f'web{i}:x:{20000 + i}:\n')
for i in range(1, n + 1):
    d = f'{t}/www/web{i}'; os.mkdir(d); open(d + '/index.php', 'w').write('<?php echo "ok";')
    os.chown(d + '/index.php', 20000 + i, ag); os.chown(d, 20000 + i, ag); os.chmod(d, 0o2750)
    open(f'{t}/sites.d/web{i}.test.toml', 'w').write(f'[[site]]\nserver_name = ["web{i}.test"]\nlisten = ["127.0.0.1:18621"]\nroot = "{d}"\napp = "php"\nuser = "web{i}"\n')
P
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\n[x]\nuser = nobody\ngroup = nogroup\nlisten = %s/x.sock\npm = ondemand\npm.max_children = 1\ninclude = %s/pool.d/agensio-*.conf\n' "$T" "$T" "$T" "$T" > "$T/fpm.conf"
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\nuser = "agensio"\npid_file = "%s/a.pid"\npools_run = "%s/run"\nstate_dir = "%s/state"\nphp_version = "%s"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n[control]\nsocket = "%s/run/c.sock"\naudit = "%s/logs/audit.log"\n[php.runtimes."%s"]\nfpm = "%s"\nconf = "%s/fpm.conf"\npools = "%s/pool.d"\n' \
  "$T" "$T" "$T" "$V" "$T" "$T" "$T" "$V" "$FPM" "$T" "$T" > "$T/a.toml"
chown -R agensio:agensio "$T/sites.d" "$T/state" "$T/logs"; chmod 751 "$T/state"
"$FPM" -y "$T/fpm.conf" -D 2> /dev/null
ms() { echo $((($2 - $1) / 1000000)); }
run() {  # run SIDE BINARY ROUND: one line a figure in the raw file
  local t0 t1 cpu
  t0=$(date +%s%N); cpu=$( { TIMEFORMAT='%U %S'; time "$2" -t -c "$T/a.toml" > "$RAW/$1-t.txt" 2>&1; } 2>&1 ); t1=$(date +%s%N)
  echo "$1 $3 check_ms $(ms "$t0" "$t1") cpu_s $cpu" >> "$RAW/rounds.txt"
  t0=$(date +%s%N); "$2" -c "$T/a.toml" > "$RAW/$1-server.txt" 2>&1 & PID=$!
  for _ in $(seq 1 6000); do [ "$(curl -s --max-time 5 -H "Host: web$SITES.test" http://127.0.0.1:18621/)" = ok ] && break; sleep .01; done
  t1=$(date +%s%N); echo "$1 $3 start_ms $(ms "$t0" "$t1")" >> "$RAW/rounds.txt"
  for k in 1 2 3; do
    t0=$(date +%s%N); "$2" ctl reload --yes --reason bench --socket "$T/run/c.sock" > "$RAW/$1-reload.json" 2>&1; t1=$(date +%s%N)
    grep -q '"held_back":\[\]' "$RAW/$1-reload.json" || { echo "$1: a site was set aside" >&2; head -c 600 "$RAW/$1-reload.json" >&2; exit 1; }
    echo "$1 $3 reload_ms $(ms "$t0" "$t1")" >> "$RAW/rounds.txt"
  done
  kill $PID; wait $PID 2>/dev/null; PID=""
}
run warm "$BASE" 0   # the pools written, php-fpm with them: not counted
for r in $(seq 1 "$ROUNDS"); do if [ $((r % 2)) = 1 ]; then run base "$BASE" "$r"; run new "$NEW" "$r"; else run new "$NEW" "$r"; run base "$BASE" "$r"; fi; done
python3 -I - "$RAW/rounds.txt" > "$RAW/rows.md" <<'P'
import statistics as st, sys
v = {}
for line in open(sys.argv[1]):
    f = line.split(); v.setdefault((f[0], f[2]), []).append(float(f[3]))
    if len(f) == 7: v.setdefault((f[0], 'cpu'), []).append(1000 * (float(f[5]) + float(f[6])))
for k, name in (('check_ms', '`agensio -t`, time'), ('cpu', '`agensio -t`, processor time'), ('start_ms', 'a start, to the first answer'), ('reload_ms', 'a reload, to its answer')):
    b, n = v['base', k], v['new', k]
    say = lambda x: f'{st.median(x):.0f} ({min(x):.0f} to {max(x):.0f})'
    print(f'| {name} | {say(b)} | {say(n)} | {st.median(n) - st.median(b):+.0f} |')
P
{ echo "# $SITES PHP sites, each with its own account: a start and a reload, $STAMP"; echo
  echo "Every account judged at each load (\`docs/configuration.md\` 11). Milliseconds, median (lowest to highest); the two binaries in turn, $ROUNDS rounds, three reloads a round. No request-path code runs here."; echo
  echo "- command: \`$COMMAND\`"; echo "- base: \`$(sha256sum "$BASE" | cut -c1-12)\`, new: \`$(sha256sum "$NEW" | cut -c1-12)\` on $(git -c safe.directory='*' rev-parse --short HEAD 2>/dev/null) with the change; $(uname -sr), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), php-fpm $V"; echo
  echo "| | before | after | difference |"; echo "|---|---|---|---|"; cat "$RAW/rows.md"; echo; echo "Raw: \`bench/results/raw/accounts-$STAMP/\`."; } > "$OUT"
chown -R "$(stat -c %u:%g bench)" "$RAW" "$OUT"; cat "$OUT"
