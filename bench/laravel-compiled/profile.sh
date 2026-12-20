#!/usr/bin/env bash
# What one request costs each front, counted, on one row of the Laravel bed (docs/design-proxy-cost.md):
# CPU time, cycles and instructions per request (perf stat, three runs, the median), system calls per
# request by name, heap allocations per request (uprobes on libc's malloc and free), and the memory an
# idle kept connection holds (2,000 of them, hold.py). Pinned as run.sh pins: the application on two
# CPUs, the front on two others, the load on eight more; one worker each.
#
# It needs perf with tracepoints and uprobes, so it runs in the perf devbox, privileged, as root; the
# application and the fronts run as the owner of this tree:
#   docker run --rm --privileged --init --ulimit nofile=65536:65536 --user root \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox-perf bench/laravel-compiled/profile.sh
#
# usage: profile.sh [-a rust|go] [-u kind:path:connections] [-s "base agensio nginx"] [-d SECONDS] [-m IDLE]
#   -a  the application (default rust)    -u  the row (default h1:/api/version:64); kind h1 or tls
#   -s  fronts (default "agensio nginx", "base agensio nginx" when AGENSIO_BASE is set)
#   -d  seconds per run (default 6)       -m  idle connections held for the memory column (default 2000, 0 skips)
# AGENSIO_BASE: another agensio binary, the front `base`, to count a change against the build before it.
# The site lines are run.sh's AGENSIO_SITE default.
#
# Results: bench/results/profile-laravel-<stamp>.md, the tools' output under bench/results/raw/.
# The uprobes on malloc and free are removed when the run ends.
set -uo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
BED=$ROOT/bench/laravel-compiled
APP=rust; ROW=h1:/api/version:64; FRONTS=""; DUR=6; IDLE=2000
while getopts 'a:u:s:d:m:' o; do
  case $o in a) APP=$OPTARG ;; u) ROW=$OPTARG ;; s) FRONTS=$OPTARG ;; d) DUR=$OPTARG ;; m) IDLE=$OPTARG ;; *) sed -n '13,20p' "$0"; exit 2 ;; esac
done
AGENSIO_BASE=${AGENSIO_BASE:-}
[ -n "$FRONTS" ] || FRONTS="$([ -n "$AGENSIO_BASE" ] && echo 'base ')agensio nginx"
[ "$(id -u)" = 0 ] || { echo "profile: run as root in the privileged perf devbox (see the head of this file)"; exit 2; }
for tool in perf wrk curl taskset setpriv python3 nginx; do command -v "$tool" > /dev/null || { echo "profile: $tool is not here"; exit 2; }; done
[[ " $FRONTS " != *" base "* ]] || [ -x "$AGENSIO_BASE" ] || { echo "profile: the front base needs AGENSIO_BASE, an agensio binary"; exit 2; }
IFS=: read -r KIND RPATH CONNS <<< "$ROW"; CONNS=${CONNS:-64}
case $KIND in h1|tls) ;; *) echo "profile: kind $KIND: h1 or tls"; exit 2 ;; esac
OWNER=$(stat -c %u "$ROOT"); GROUP=$(stat -c %g "$ROOT")
AS_OWNER=(setpriv --reuid="$OWNER" --regid="$GROUP" --clear-groups)  # an array, not a function: `f &` gives a subshell's pid
as_owner() { "${AS_OWNER[@]}" "$@"; }
case $APP in rust) BIN=$BED/apps/rust/target/release/rust ;; go) BIN=$BED/apps/go/app ;; *) echo "profile: no application $APP"; exit 2 ;; esac
[ -x "$BIN" ] || { echo "profile: the $APP application is not built; run bench/laravel-compiled/setup.sh $APP"; exit 2; }
APP_CPUS=${APP_CPUS:-0,1}; FRONT_CPUS=${FRONT_CPUS:-2,3}; LOAD_CPUS=${LOAD_CPUS:-4-11}
APP_PORT=8000; PLAIN=8100; TLS=8143
[ -f "$ROOT/bench/certs/cert.pem" ] || as_owner "$ROOT/bench/certs/gen-cert.sh" > /dev/null
CERT=$ROOT/bench/certs/cert.pem; KEY=$ROOT/bench/certs/key.pem
AGENSIO_SITE=${AGENSIO_SITE:-$'proxy = { buffering = false, max_idle = 256 }\nresponse_compression = true'}
export LC_NUMERIC=C
STAMP=$(date -u +%Y%m%d-%H%M%S)
OUT=$ROOT/bench/results/profile-laravel-$STAMP.md
RAW=$ROOT/bench/results/raw/profile-laravel-$STAMP; TMP=$ROOT/bench/tmp/profile-laravel
rm -rf "$TMP"; mkdir -p "$RAW" "$TMP/nginx"

mountpoint -q /sys/kernel/tracing || mount -t tracefs nodev /sys/kernel/tracing
LIBC=$(ldconfig -p | awk '/libc.so.6 .*x86-64/ { print $NF; exit }')
perf probe -q -d 'probe_libc:*' 2> /dev/null
perf probe -q -x "$LIBC" malloc && perf probe -q -x "$LIBC" free || { echo "profile: no uprobes on $LIBC"; exit 1; }

pub=$BED/apps/$APP/public
site() {  # listen line, tls line
  printf '[[site]]\nserver_name = ["*"]\n%s\n%sapp = "proxy"\nupstream = "http://127.0.0.1:%s"\nmax_body_size = "16MB"\n%s\n\n' "$1" "$2" "$APP_PORT" "$AGENSIO_SITE"
  printf '[[site.location]]\npath = "/build/"\nalias = "%s/build"\n\n[[site.response_headers]]\npath = "/build/"\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=31536000, immutable" }\n\n' "$pub"
}
{
  printf '[server]\nworkers = 1\nprotocols = ["h1", "h2"]\nidle_timeout = 65\nmax_requests_per_connection = 1000000\n\n'
  printf '[log]\naccess = "off"\nerror = "%s/agensio-error.log"\n\n' "$TMP"
  site "listen = [\"127.0.0.1:$PLAIN\"]" ""
  site "listen = [\"127.0.0.1:$TLS\"]" "tls = { cert = \"$CERT\", key = \"$KEY\" }"$'\n'
} > "$TMP/agensio.toml"
cat > "$TMP/nginx.conf" <<EOF
worker_processes 1;
pid $TMP/nginx/nginx.pid;
error_log $TMP/nginx-error.log warn;
events { worker_connections 8192; multi_accept on; }
http {
  include /etc/nginx/mime.types;
  access_log off;
  sendfile on; tcp_nopush on; tcp_nodelay on;
  keepalive_timeout 65; keepalive_requests 1000000;
  open_file_cache max=1000 inactive=60s; open_file_cache_valid 60s;
  gzip on; gzip_min_length 256; gzip_proxied any;
  gzip_types text/css application/javascript text/javascript application/json image/svg+xml text/plain;
  client_max_body_size 16m;
  client_body_temp_path $TMP/nginx/body; fastcgi_temp_path $TMP/nginx/fastcgi;
  proxy_temp_path $TMP/nginx/proxy; uwsgi_temp_path $TMP/nginx/uwsgi; scgi_temp_path $TMP/nginx/scgi;
  ssl_certificate $CERT; ssl_certificate_key $KEY;
  ssl_session_cache shared:SSL:10m; ssl_protocols TLSv1.2 TLSv1.3;
  upstream app { server 127.0.0.1:$APP_PORT; keepalive 64; keepalive_requests 1000000; }
  server {
    listen 127.0.0.1:$PLAIN backlog=4096;
    listen 127.0.0.1:$TLS ssl backlog=4096;
    http2 on;
    location /build/ {
      alias $pub/build/;
      add_header Cache-Control "public, max-age=31536000, immutable";
    }
    location / {
      proxy_pass http://app;
      proxy_http_version 1.1;
      proxy_buffering off;
      proxy_set_header Connection "";
      proxy_set_header Host \$host;
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_set_header X-Forwarded-Proto \$scheme;
    }
  }
}
EOF
chown -R "$OWNER:$GROUP" "$TMP" "$RAW"

APP_PID=""; FRONT_PID=""
stop_pid() { [ -n "$1" ] && { kill "$1" 2> /dev/null; wait "$1" 2> /dev/null; }; true; }
trap 'stop_pid "$FRONT_PID"; stop_pid "$APP_PID"; perf probe -q -d "probe_libc:*" 2> /dev/null' EXIT
wait_port() { for _ in $(seq 1 100); do curl -s -o /dev/null -m 1 "http://127.0.0.1:$1/up" && return 0; sleep 0.1; done; echo "profile: nothing answers on $1"; exit 1; }
URL="http://127.0.0.1:$PLAIN$RPATH"; [ "$KIND" = tls ] && URL="https://127.0.0.1:$TLS$RPATH"
load() { taskset -c "$LOAD_CPUS" wrk -t4 -c"$CONNS" -d"$1"s "$URL"; }
requests() { awk '/requests in/ { print $1 }' "$1"; }
rss_kb() { awk '$1 == "VmRSS:" { print $2 }' "/proc/$1/status"; }
version_of() { case $1 in agensio) "$ROOT/build/agensio" -v ;; base) "$AGENSIO_BASE" -v ;; nginx) nginx -v 2>&1 | sed 's#nginx version: ##' ;; esac; }

printf 'front\trun\trequests\tmetric\tvalue\n' > "$RAW/samples.tsv"
for front in $FRONTS; do
  ( cd "$BED/apps/$APP" && exec "${AS_OWNER[@]}" taskset -c "$APP_CPUS" "$BIN" ) > "$TMP/app.out" 2>&1 &
  APP_PID=$!; wait_port $APP_PORT
  case $front in
    agensio) "${AS_OWNER[@]}" taskset -c "$FRONT_CPUS" "$ROOT/build/agensio" -c "$TMP/agensio.toml" > "$TMP/agensio.out" 2>&1 & ;;
    base) "${AS_OWNER[@]}" taskset -c "$FRONT_CPUS" "$AGENSIO_BASE" -c "$TMP/agensio.toml" > "$TMP/base.out" 2>&1 & ;;
    nginx) "${AS_OWNER[@]}" taskset -c "$FRONT_CPUS" nginx -c "$TMP/nginx.conf" -g 'daemon off;' > "$TMP/nginx.out" 2>&1 & ;;
    *) echo "profile: no front $front"; exit 2 ;;
  esac
  FRONT_PID=$!; wait_port $PLAIN
  WORKER=$FRONT_PID; [ "$front" = nginx ] && WORKER=$(pgrep -P "$FRONT_PID" | head -1)
  load 2 > /dev/null; sleep 1  # warm: the kept connections to the application exist
  record() {  # run, wrk output, perf csv
    local n; n=$(requests "$2")
    awk -F, -v f="$front" -v r="$1" -v n="$n" '!/^#/ && NF > 2 && $1 !~ /^</ && $1 != "" { printf "%s\t%s\t%s\t%s\t%s\n", f, r, n, $3, $1 }' "$3" >> "$RAW/samples.tsv"
  }
  for run in 1 2 3; do
    perf stat -x, -e task-clock,cycles,instructions,context-switches,L1-icache-load-misses -p "$WORKER" -o "$RAW/$front-stat-$run.csv" -- sleep $((DUR + 1)) &
    P=$!; load "$DUR" > "$RAW/$front-stat-$run.wrk"; wait $P; record "$run" "$RAW/$front-stat-$run.wrk" "$RAW/$front-stat-$run.csv"; sleep 1
  done
  perf stat -x, -e 'syscalls:sys_enter_*' -p "$WORKER" -o "$RAW/$front-syscalls.csv" -- sleep $((DUR + 1)) &
  P=$!; load "$DUR" > "$RAW/$front-syscalls.wrk"; wait $P; record syscalls "$RAW/$front-syscalls.wrk" "$RAW/$front-syscalls.csv"; sleep 1
  perf stat -x, -e probe_libc:malloc,probe_libc:free -p "$WORKER" -o "$RAW/$front-allocs.csv" -- sleep $((DUR + 1)) &
  P=$!; load "$DUR" > "$RAW/$front-allocs.wrk"; wait $P; record allocs "$RAW/$front-allocs.wrk" "$RAW/$front-allocs.csv"; sleep 1
  if [ "$IDLE" -gt 0 ]; then
    sleep 2; rest=$(rss_kb "$WORKER")
    port=$PLAIN; [ "$KIND" = tls ] && port=""  # hold.py speaks plain HTTP/1.1
    if [ -n "$port" ]; then
      "${AS_OWNER[@]}" python3 "$BED/hold.py" 127.0.0.1 "$port" "$IDLE" > "$TMP/hold.out" 2>&1 & HOLD=$!
      for _ in $(seq 1 300); do grep -q '^holding' "$TMP/hold.out" 2> /dev/null && break; sleep 0.1; done
      sleep 3; idle=$(rss_kb "$WORKER"); held=$(awk '/^holding/ { print $2 }' "$TMP/hold.out")
      stop_pid "$HOLD"
      printf '%s\tidle\t%s\tidle_rss_rest_kb\t%s\n%s\tidle\t%s\tidle_rss_held_kb\t%s\n' "$front" "$held" "$rest" "$front" "$held" "$idle" >> "$RAW/samples.tsv"
    fi
  fi
  echo "profile: $front done"
  stop_pid "$FRONT_PID"; FRONT_PID=""; stop_pid "$APP_PID"; APP_PID=""; sleep 1
done

{
  echo "# What one request costs each front, $STAMP"
  echo
  echo "- machine: $(uname -m), $(grep -m1 'model name' /proc/cpuinfo | sed 's/.*: //'), $(uname -sr), $(nproc) threads"
  echo "- commit: $(git -C "$ROOT" rev-parse --short HEAD 2> /dev/null)$(git -C "$ROOT" diff --quiet 2> /dev/null || echo '+dirty')"
  echo "- application: $(paste -sd';' "$BED/apps/$APP/.bed-versions" | sed 's/;/; /g')"
  echo "- fronts: $(for f in $FRONTS; do printf '%s: %s; ' "$f" "$(version_of "$f")"; done | sed 's/; $//')$([ -n "$AGENSIO_BASE" ] && echo "; base is $AGENSIO_BASE")"
  echo "- row: $KIND $RPATH, $CONNS connections, wrk 4 threads, $DUR s a run; CPUs: application $APP_CPUS, front $FRONT_CPUS, load $LOAD_CPUS; one worker each"
  echo "- agensio's sites: $(echo "$AGENSIO_SITE" | paste -sd';' | sed 's/;/; /g')"
  echo "- command: \`$0 $*\`"
  echo "- counted with perf on the front's worker process: CPU time, cycles, instructions, context switches and L1 instruction-cache misses per request (three runs: the median, the lowest and highest beside it), system calls per request by name (one run, tracepoints), heap allocations per request (one run, uprobes on malloc and free), and the worker's resident memory at rest and with $IDLE idle kept plain HTTP/1.1 connections that each made one request"
  echo
} > "$OUT"
python3 - "$RAW/samples.tsv" "$DUR" >> "$OUT" <<'PY'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
dur = float(sys.argv[2])
fronts = list(dict.fromkeys(r["front"] for r in rows))
def per_request(front, run_filter, metric):
    out = []
    for r in rows:
        if r["front"] == front and run_filter(r["run"]) and r["metric"] == metric and float(r["requests"] or 0) > 0:
            out.append(float(r["value"]) / float(r["requests"]))
    return out
def cell(v, scale=1.0, digits=0):
    if not v: return "-"
    m = statistics.median(v) * scale
    lo, hi = min(v) * scale, max(v) * scale
    return f"{m:,.{digits}f}" + (f" ({lo:,.{digits}f} to {hi:,.{digits}f})" if len(v) > 1 else "")
counted = lambda run: run in ("1", "2", "3")
print("| front | req/s | CPU us/req | cycles/req | instructions/req | context switches/req | L1i misses/req | system calls/req | allocations/req | idle connection KB |")
print("|---|---|---|---|---|---|---|---|---|---|")
for f in fronts:
    rps = [float(r["requests"]) for r in rows if r["front"] == f and counted(r["run"]) and r["metric"] == "task-clock"]
    sysc = sum(per_request(f, lambda run: run == "syscalls", m)[0] for m in {r["metric"] for r in rows if r["front"] == f and r["run"] == "syscalls"})
    allocs = per_request(f, lambda run: run == "allocs", "probe_libc:malloc")
    rest = [r for r in rows if r["front"] == f and r["metric"] == "idle_rss_rest_kb"]
    held = [r for r in rows if r["front"] == f and r["metric"] == "idle_rss_held_kb"]
    idle = "-"
    if rest and held and float(held[0]["requests"] or 0) > 0:
        idle = f"{(float(held[0]['value']) - float(rest[0]['value'])) / float(held[0]['requests']):.1f}"
    print(f"| {f} | {cell(rps, 1 / dur)} | {cell(per_request(f, counted, 'task-clock'), 1000, 2)} | {cell(per_request(f, counted, 'cycles'))} | "
          f"{cell(per_request(f, counted, 'instructions'))} | {cell(per_request(f, counted, 'context-switches'), 1, 3)} | {cell(per_request(f, counted, 'L1-icache-load-misses'))} | "
          f"{sysc:.2f} | {cell(allocs, 1, 2)} | {idle} |")
print()
print("System calls per request, by name (those at 0.01 or more):\n")
names = sorted({r["metric"] for r in rows if r["run"] == "syscalls"})
table = {}
for f in fronts:
    for m in names:
        v = per_request(f, lambda run: run == "syscalls", m)
        if v and v[0] >= 0.01: table.setdefault(m, {})[f] = v[0]
print("| system call | " + " | ".join(fronts) + " |")
print("|---|" + "---|" * len(fronts))
for m in sorted(table, key=lambda m: -max(table[m].values())):
    print(f"| {m.replace('syscalls:sys_enter_', '')} | " + " | ".join(f"{table[m].get(f, 0):.2f}" for f in fronts) + " |")
PY
chown -R "$OWNER:$GROUP" "$OUT" "$RAW" "$TMP"
echo "profile: $OUT"
