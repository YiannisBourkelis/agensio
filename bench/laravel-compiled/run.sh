#!/usr/bin/env bash
# Laravel Rust and Laravel Go, bare and behind agensio, nginx and Caddy: throughput, latency, CPU per
# request of the front and of the application apart, bytes per answer and memory. The applications are
# the ones bench/laravel-compiled/setup.sh builds; each front is given the same work: forward to the
# application on 127.0.0.1:8000 over kept connections, serve the built frontend (public/build/) from
# disk, compress what compresses, end TLS, and speak HTTP/2 and HTTP/3 where it can.
#
# Run it where wrk, h2load, nginx and caddy are, which here is the devbox:
#   docker run --rm --init --ulimit nofile=65536:65536 -u "$(id -u):$(id -g)" -e HOME=/home/dev \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox bench/laravel-compiled/run.sh
#
# usage: run.sh [-a "rust go"] [-s "direct agensio nginx caddy apache"] [-r ROUNDS] [-d SECONDS] [-t THREADS] [-m IDLE] [-u ROW ...]
#   -a  applications (default both)       -s  fronts; `direct` is the application alone, on its own port;
#       apache only where apache2 is installed (the agensio-devbox:apache image, Dockerfile.apache)
#   -r  rounds (default 3): in each round every front runs every row, one front after the other, so
#       that drift over the run falls on all of them; a cell of the result is the median of its rounds
#   -d  seconds per row (default 6)       -t  load threads (default 4)
#   -m  idle connections held for the memory table (default 2000; 0 skips it)
#   -u  a row, repeatable: kind:path:connections[:streams]
#         h1, tls   HTTP/1.1, plain and over TLS (wrk)
#         h2, h3    HTTP/2 and HTTP/3 over TLS (h2load; streams per connection, default 10)
#         a trailing z (h1z, tlsz, h2z, h3z) sends a browser's Accept-Encoding
#         @asset as the path is the largest script of public/build/
# AGENSIO_SITE: the lines of the agensio sites that set buffering, kept connections and compression
# (default: answers streamed, 256 idle connections kept, compression on). The front `agensio2` is agensio with AGENSIO_SITE2 in their place, so two
# settings are measured against each other in one session. CADDY_PROXY: lines for Caddy's
# reverse_proxy block (its transport's settings), empty by default.
# CPUs: APP_CPUS (default 0,1), FRONT_CPUS (2,3), LOAD_CPUS (4-11). Every front runs one worker; the
# application gets as many runtime threads as APP_CPUS holds. A row's CPU columns are the CPU time
# the processes of the front, and of the application, used during the row, over its requests.
#
# Results: bench/results/laravel-compiled-<stamp>.md, the tools' output under bench/results/raw/.
set -uo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
BED=$ROOT/bench/laravel-compiled
TMP=$ROOT/bench/tmp/laravel-compiled
APPS="rust go"; FRONTS=""; ROUNDS=3; DUR=6; THREADS=4; IDLE=2000; ROWS=()
while getopts 'a:s:r:d:t:m:u:' o; do
  case $o in a) APPS=$OPTARG ;; s) FRONTS=$OPTARG ;; r) ROUNDS=$OPTARG ;; d) DUR=$OPTARG ;; t) THREADS=$OPTARG ;; m) IDLE=$OPTARG ;; u) ROWS+=("$OPTARG") ;; *) sed -n '12,30p' "$0"; exit 2 ;; esac
done
APACHE=$(command -v apache2 || { [ -x /usr/sbin/apache2 ] && echo /usr/sbin/apache2; } || true)
[ -n "$FRONTS" ] || FRONTS="direct agensio nginx caddy$([ -n "$APACHE" ] && echo ' apache')"
[[ " $FRONTS " != *" apache "* ]] || [ -n "$APACHE" ] || { echo "run: apache2 is not here; see Dockerfile.apache"; exit 2; }
[ ${#ROWS[@]} -gt 0 ] || ROWS=(h1:/up:64 h1:/api/version:64 h1z:/:64 h1:@asset:64 h1z:@asset:64 tls:/api/version:64 tlsz:/:64 h2:/api/version:64:10 h2z:/:64:10 h3:/api/version:64:10)
APP_CPUS=${APP_CPUS:-0,1}; FRONT_CPUS=${FRONT_CPUS:-2,3}; LOAD_CPUS=${LOAD_CPUS:-4-11}
# The settings the report gives a site of this kind (section 7), each on its own line; AGENSIO_SITE
# replaces them, to measure one against the other. (The sessions of 2026-12-03 ran without max_idle,
# agensio's default of 64, as their headers say; one of them measured 64 against 256.)
AGENSIO_SITE=${AGENSIO_SITE:-$'proxy = { buffering = false, max_idle = 256 }\nresponse_compression = true'}
AGENSIO_SITE2=${AGENSIO_SITE2:-}; CADDY_PROXY=${CADDY_PROXY:-}
[[ " $FRONTS " != *" agensio2 "* ]] || [ -n "$AGENSIO_SITE2" ] || { echo "run: the front agensio2 needs AGENSIO_SITE2"; exit 2; }
APP_PORT=8000; PLAIN=8100; TLS=8143
AE='Accept-Encoding: gzip, deflate, br, zstd'
H2LOAD="${H2LOAD:-$( [ -x /opt/nghttp2/bin/h2load ] && echo /opt/nghttp2/bin/h2load || echo h2load )}"
export LC_NUMERIC=C
for tool in wrk curl taskset python3 "$H2LOAD"; do command -v "$tool" > /dev/null || { echo "run: $tool is not here; run this in the devbox (see the head of this file)"; exit 2; }; done
[ -x "$ROOT/build/agensio" ] || [[ " $FRONTS " != *" agensio "* ]] || { echo "run: build/agensio missing"; exit 2; }
[ -f "$ROOT/bench/certs/cert.pem" ] || "$ROOT/bench/certs/gen-cert.sh" > /dev/null
CERT=$ROOT/bench/certs/cert.pem; KEY=$ROOT/bench/certs/key.pem
rm -rf "$TMP"; mkdir -p "$TMP"

app_dir() { echo "$BED/apps/$1"; }
app_bin() { case $1 in rust) echo "$BED/apps/rust/target/release/rust" ;; go) echo "$BED/apps/go/app" ;; esac; }
for a in $APPS; do [ -x "$(app_bin "$a")" ] || { echo "run: the $a application is not built; run bench/laravel-compiled/setup.sh $a"; exit 2; }; done

# ---- the fronts' configurations: the same work, each in its own words ----
write_configs() {  # application
  export FIRST_SITE=$AGENSIO_SITE
  local pub; pub=$(app_dir "$1")/public
  cat > "$TMP/agensio.toml" <<EOF
[server]
workers = 1
protocols = ["h1", "h2", "h3"]
idle_timeout = 65
max_requests_per_connection = 1000000

[log]
access = "off"
error = "$TMP/agensio-error.log"

[[site]]
server_name = ["*"]
listen = ["127.0.0.1:$PLAIN"]
app = "proxy"
upstream = "http://127.0.0.1:$APP_PORT"
max_body_size = "16MB"
$AGENSIO_SITE

[[site.location]]
path = "/build/"
alias = "$pub/build"

[[site.response_headers]]
path = "/build/"
when = "success"
set = { "Cache-Control" = "public, max-age=31536000, immutable" }

[[site]]
server_name = ["*"]
listen = ["127.0.0.1:$TLS"]
tls = { cert = "$CERT", key = "$KEY" }
app = "proxy"
upstream = "http://127.0.0.1:$APP_PORT"
max_body_size = "16MB"
$AGENSIO_SITE

[[site.location]]
path = "/build/"
alias = "$pub/build"

[[site.response_headers]]
path = "/build/"
when = "success"
set = { "Cache-Control" = "public, max-age=31536000, immutable" }
EOF
  if [ -n "$AGENSIO_SITE2" ]; then  # the same file with the other site lines
    AGENSIO_SITE=$AGENSIO_SITE2 python3 - "$TMP/agensio.toml" "$TMP/agensio2.toml" "$1" <<'PY'
import os, sys
src, dst = sys.argv[1:3]
text = open(src).read()
first = os.environ["FIRST_SITE"]
assert text.count(first) == 2, "the first agensio site lines were not found twice"
open(dst, "w").write(text.replace(first, os.environ["AGENSIO_SITE"]))
PY
  fi
  mkdir -p "$TMP/nginx"
  local quic=""; nginx -V 2>&1 | grep -q http_v3_module && quic="listen 127.0.0.1:$TLS quic reuseport; http3 on; add_header Alt-Svc 'h3=\":$TLS\"; ma=86400' always;"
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
  gzip on; gzip_min_length 256; gzip_proxied any;   # nginx's own level, 1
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
    $quic
    location /build/ {
      alias $pub/build/;
      add_header Cache-Control "public, max-age=31536000, immutable";
    }
    location / {
      proxy_pass http://app;
      proxy_http_version 1.1;
      proxy_buffering off;
      proxy_set_header Connection "";
      proxy_set_header Host \$host;   # \$http_host is empty over HTTP/3, and the application answers 400
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_set_header X-Forwarded-Proto \$scheme;
    }
  }
}
EOF
  cat > "$TMP/Caddyfile" <<EOF
{
  admin off
  auto_https off
  servers {
    protocols h1 h2 h3
  }
}
(app) {
  encode zstd gzip
  handle /build/* {
    root * $pub
    header Cache-Control "public, max-age=31536000, immutable"
    file_server
  }
  handle {
    reverse_proxy 127.0.0.1:$APP_PORT {
      flush_interval -1
      $CADDY_PROXY
    }
  }
}
http://127.0.0.1:$PLAIN {
  import app
}
https://127.0.0.1:$TLS {
  tls $CERT $KEY
  import app
}
EOF
  # Apache httpd: the event MPM as one process of 256 threads, mod_proxy_http with its kept connections,
  # brotli where the client takes it and gzip otherwise, each at the module's own level, per request.
  mkdir -p "$TMP/apache"
  local types="text/html text/css application/javascript text/javascript application/json image/svg+xml text/plain"
  local site="Alias /build/ \"$pub/build/\"
  ProxyPass /build/ !
  ProxyPass / http://127.0.0.1:$APP_PORT/"
  cat > "$TMP/apache.conf" <<EOF
ServerRoot "/usr/lib/apache2"
ServerName 127.0.0.1
DefaultRuntimeDir "$TMP/apache"
PidFile "$TMP/apache/httpd.pid"
Mutex file:$TMP/apache default
Listen 127.0.0.1:$PLAIN http
Listen 127.0.0.1:$TLS https
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule mime_module modules/mod_mime.so
LoadModule alias_module modules/mod_alias.so
LoadModule headers_module modules/mod_headers.so
LoadModule filter_module modules/mod_filter.so
LoadModule deflate_module modules/mod_deflate.so
LoadModule brotli_module modules/mod_brotli.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
LoadModule ssl_module modules/mod_ssl.so
LoadModule http2_module modules/mod_http2.so
ServerLimit 1
StartServers 1
ThreadLimit 256
ThreadsPerChild 256
MaxRequestWorkers 256
MaxConnectionsPerChild 0
AsyncRequestWorkerFactor 32
KeepAlive On
MaxKeepAliveRequests 0
KeepAliveTimeout 65
Timeout 60
LimitRequestBody 16777216
ErrorLog "$TMP/apache-error.log"
LogLevel warn
TypesConfig /etc/mime.types
Protocols h2 http/1.1
SSLSessionCache "shmcb:$TMP/apache/ssl_scache(512000)"
ProxyPreserveHost On
AddOutputFilterByType BROTLI_COMPRESS $types
AddOutputFilterByType DEFLATE $types
<Directory "$pub/build">
  Require all granted
  Header set Cache-Control "public, max-age=31536000, immutable"
</Directory>
<VirtualHost 127.0.0.1:$PLAIN>
  $site
  RequestHeader set X-Forwarded-Proto "http"
</VirtualHost>
<VirtualHost 127.0.0.1:$TLS>
  SSLEngine on
  SSLCertificateFile "$CERT"
  SSLCertificateKeyFile "$KEY"
  $site
  RequestHeader set X-Forwarded-Proto "https"
</VirtualHost>
EOF
}

# ---- processes ----
APP_PID=""; FRONT_PID=""
start_app() {  # application
  ( cd "$(app_dir "$1")" && exec taskset -c "$APP_CPUS" "$(app_bin "$1")" ) > "$TMP/app-$1.out" 2>&1 &
  APP_PID=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null -m 1 "http://127.0.0.1:$APP_PORT/up" && return 0; sleep 0.1; done
  echo "run: the $1 application did not start"; tail -5 "$TMP/app-$1.out"; exit 1
}
start_front() {  # front
  case $1 in
    direct) return 0 ;;
    agensio) taskset -c "$FRONT_CPUS" "$ROOT/build/agensio" -c "$TMP/agensio.toml" > "$TMP/agensio.out" 2>&1 & ;;
    agensio2) taskset -c "$FRONT_CPUS" "$ROOT/build/agensio" -c "$TMP/agensio2.toml" > "$TMP/agensio2.out" 2>&1 & ;;
    nginx) taskset -c "$FRONT_CPUS" nginx -c "$TMP/nginx.conf" -g 'daemon off;' > "$TMP/nginx.out" 2>&1 & ;;
    caddy) GOMAXPROCS=1 taskset -c "$FRONT_CPUS" caddy run --config "$TMP/Caddyfile" --adapter caddyfile > "$TMP/caddy.out" 2>&1 & ;;
    apache) taskset -c "$FRONT_CPUS" "$APACHE" -D FOREGROUND -f "$TMP/apache.conf" > "$TMP/apache.out" 2>&1 & ;;
  esac
  FRONT_PID=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null -m 1 "http://127.0.0.1:$PLAIN/up" && return 0; sleep 0.1; done
  echo "run: $1 did not come up on $PLAIN"; tail -5 "$TMP/$1.out"; exit 1
}
stop_pid() { [ -n "$1" ] && { kill "$1" 2> /dev/null; wait "$1" 2> /dev/null; }; true; }
trap 'stop_pid "$FRONT_PID"; stop_pid "$APP_PID"' EXIT
pids_of() { { echo "$1"; pgrep -P "$1" 2> /dev/null; } | paste -sd' ' -; }
cpu_seconds() {  # root pid ("" = 0)
  [ -n "$1" ] || { echo 0; return; }
  local tck; tck=$(getconf CLK_TCK)
  for p in $(pids_of "$1"); do cat "/proc/$p/stat" 2> /dev/null; done | awk -v tck="$tck" '{ s += ($14 + $15) / tck } END { printf "%.3f", s + 0 }'
}
# Connections accepted in this network namespace since boot (/proc/net/snmp, Tcp PassiveOpens): the
# front's, from the load generator, and the application's, from the front.
accepted() { awk '$1 == "Tcp:" { if (col) { print $col; exit } for (i = 1; i <= NF; i++) if ($i == "PassiveOpens") col = i }' /proc/net/snmp; }
status_mb() {  # root pid, field (VmRSS or VmHWM)
  [ -n "$1" ] || { echo "-"; return; }
  for p in $(pids_of "$1"); do awk -v f="$2:" '$1 == f { print $2 }' "/proc/$p/status" 2> /dev/null; done | awk '{ s += $1 } END { printf "%.1f", s / 1024 }'
}
port_of() { [ "$1" = direct ] && echo $APP_PORT || echo $PLAIN; }
version_of() {
  case $1 in
    direct) echo "the application alone" ;;
    agensio) "$ROOT/build/agensio" -v ;;
    agensio2) echo "agensio2 (agensio with: $(echo "$AGENSIO_SITE2" | paste -sd';' | sed 's/;/; /g'))" ;;
    nginx) nginx -v 2>&1 | sed 's#nginx version: ##' ;;
    caddy) caddy version | awk '{print "caddy " $1}' ;;
    apache) "$APACHE" -v | sed -n 's/^Server version: //p' ;;
  esac
}

# ---- one row ----
# Prints: req/s p50 p99 requests bytes errors
measure() {  # front, kind, path, connections, streams, raw file
  local front=$1 kind=$2 path=$3 conns=$4 streams=$5 raw=$6 enc=() z=${2: -1}
  local base=${kind%z}
  case $base in
    h1|tls)
      local url="http://127.0.0.1:$(port_of "$front")$path"; [ "$base" = tls ] && url="https://127.0.0.1:$TLS$path"
      [ "$z" = z ] && enc=(-H "$AE")
      taskset -c "$LOAD_CPUS" wrk -t"$THREADS" -c"$conns" -d"${DUR}s" --latency "${enc[@]}" "$url" > "$raw" 2>&1
      awk '
        /requests in/ { reqs = $1; read = $5 }
        /Requests\/sec/ { rps = $2 }
        $1 == "50%" { p50 = $2 } $1 == "99%" { p99 = $2 }
        /Non-2xx/ { bad = $NF } /Socket errors/ { sock = $0; sub(/^ *Socket errors: /, "", sock) }
        END {
          n = read + 0; u = read; sub(/^[0-9.]+/, "", u)
          bytes = n * (u == "GB" ? 1073741824 : u == "MB" ? 1048576 : u == "KB" ? 1024 : 1)
          err = (bad ? "non-2xx " bad : "") (sock ? (bad ? "; " : "") sock : "")
          printf "%s %s %s %d %.0f %s\n", rps, p50, p99, reqs, (reqs ? bytes / reqs : 0), (err == "" ? "-" : err)
        }' "$raw" ;;
    h2|h3)
      local alpn=(); [ "$base" = h3 ] && alpn=(--alpn-list=h3)
      [ "$z" = z ] && enc=(-H "${AE,,}")
      taskset -c "$LOAD_CPUS" "$H2LOAD" "${alpn[@]}" -D "$DUR" -c "$conns" -m "$streams" -t "$THREADS" "${enc[@]}" "https://127.0.0.1:$TLS$path" > "$raw" 2>&1
      awk '
        /^finished in/ { rps = $4 }
        /^requests:/ { total = $2; ok = $8; for (i = 1; i <= NF; i++) if ($(i + 1) ~ /^succeeded/) ok = $i }
        /^status codes:/ { twos = $3 }
        /^traffic:/ { bytes = $3; gsub(/[()]/, "", bytes) }
        /^request +:/ { p50 = $5; p99 = $7 }   # min max median p95 p99 mean sd
        END {
          err = (total > 0 && twos < total) ? "non-2xx or failed " (total - twos) : "-"
          printf "%s %s %s %d %.0f %s\n", rps, (p50 ? p50 : "-"), (p99 ? p99 : "-"), total, (total ? bytes / total : 0), err
        }' "$raw" ;;
  esac
}

# ---- the run ----
STAMP=$(date -u +%Y%m%d-%H%M%S)
OUT=$ROOT/bench/results/laravel-compiled-$STAMP.md
RAW=$ROOT/bench/results/raw/laravel-compiled-$STAMP; mkdir -p "$RAW"
SAMPLES=$RAW/samples.tsv; MEMORY=$RAW/memory.tsv
printf 'app\tfront\trow\tround\treq_s\tp50\tp99\tfront_us\tapp_us\tbytes\tapp_conns\terrors\n' > "$SAMPLES"
printf 'app\tfront\tfront_peak\tapp_peak\tfront_rest\tfront_idle\tapp_rest\tapp_idle\theld\n' > "$MEMORY"
{
  echo "# Laravel Rust and Laravel Go behind each front, $STAMP"
  echo
  echo "- machine: $(uname -m), $(grep -m1 'model name' /proc/cpuinfo | sed 's/.*: //'), $(uname -sr), $(nproc) threads"
  echo "- commit: $(git -C "$ROOT" rev-parse --short HEAD 2> /dev/null)$(git -C "$ROOT" diff --quiet 2> /dev/null || echo '+dirty')"
  for a in $APPS; do echo "- $a application: $(paste -sd';' "$(app_dir "$a")/.bed-versions" | sed 's/;/; /g')"; done
  echo "- fronts: $(for s in $FRONTS; do printf '%s; ' "$(version_of "$s")"; done)one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1, Apache one event-MPM process of 256 threads)"
  echo "- CPUs: application $APP_CPUS, front $FRONT_CPUS, load $LOAD_CPUS; wrk $(wrk -v 2>&1 | awk 'NR==1{print $2}') and $($H2LOAD --version | head -1), $THREADS threads"
  echo "- $ROUNDS round(s) of ${DUR} s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round"
  echo "- command: \`$0 $*\`"
  echo "- agensio's sites: $(echo "$AGENSIO_SITE" | paste -sd';' | sed 's/;/; /g')"
  [ -z "$CADDY_PROXY" ] || echo "- Caddy's reverse_proxy block also has: $CADDY_PROXY"
  echo "- every front: forwards to the application on 127.0.0.1:$APP_PORT over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request; Apache: brotli, gzip, at the modules' own levels, per request), ends TLS with one self-signed certificate. \`direct\` is the application alone: plain HTTP/1.1, its own static file serving, no compression."
  echo "- a row is kind path c=connections [m=streams]; a z after the kind sends \`$AE\`; front and app us/req are the CPU time each used during the row over the row's requests; app conns is how many connections the application accepted during the row (for direct, the load generator's own); p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)"
  echo
} > "$OUT"

for app in $APPS; do
  write_configs "$app"
  asset=$(cd "$(app_dir "$app")/public" && find build -type f -name '*.js' -printf '%s %p\n' | sort -rn | head -1)
  asset_path=/${asset#* }; asset_size=${asset%% *}
  echo "$app: the script is $asset_path, $asset_size bytes" >> "$RAW/notes.txt"
  for round in $(seq 1 "$ROUNDS"); do
    for front in $FRONTS; do
      start_app "$app"; start_front "$front"
      port=$(port_of "$front")
      # The same answers through every front, before anything is timed.
      want=$(curl -s "http://127.0.0.1:$APP_PORT/api/version")
      [ "$(curl -s "http://127.0.0.1:$port/api/version")" = "$want" ] && [ -n "$want" ] || { echo "run: $app behind $front: /api/version differs"; exit 1; }
      [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ] || { echo "run: $app behind $front: / is not 200"; exit 1; }
      [ "$(curl -s -o /dev/null -w '%{size_download}' "http://127.0.0.1:$port$asset_path")" = "$asset_size" ] || { echo "run: $app behind $front: $asset_path is not $asset_size bytes"; exit 1; }
      taskset -c "$LOAD_CPUS" wrk -t"$THREADS" -c64 -d2s "http://127.0.0.1:$port/api/version" > /dev/null 2>&1  # warm-up
      sleep 1
      for spec in "${ROWS[@]}"; do
        IFS=: read -r kind path conns streams <<< "$spec"
        streams=${streams:-10}; [ "$path" = @asset ] && path=$asset_path
        base=${kind%z}
        if [ "$front" = direct ] && [ "$base" != h1 ]; then continue; fi  # the application speaks plain HTTP/1.1 only
        label="$kind $path c=$conns$( { [ "$base" = h2 ] || [ "$base" = h3 ]; } && echo " m=$streams")"
        if [ "$base" = h3 ] && ! curl -sk --http3-only -m 3 -o /dev/null "https://127.0.0.1:$TLS/up" 2> /dev/null; then
          printf '%s\t%s\t%s\t%s\t-\t-\t-\t-\t-\t-\t-\tno HTTP/3 answer\n' "$app" "$front" "$label" "$round" >> "$SAMPLES"; continue
        fi
        raw="$RAW/$app-$front-$(echo "$kind$path" | tr '/?=@' '____')-c$conns-r$round.txt"
        f0=$(cpu_seconds "$FRONT_PID"); a0=$(cpu_seconds "$APP_PID"); k0=$(accepted)
        read -r rps p50 p99 reqs bytes errs <<< "$(measure "$front" "$kind" "$path" "$conns" "$streams" "$raw")"
        f1=$(cpu_seconds "$FRONT_PID"); a1=$(cpu_seconds "$APP_PID"); k1=$(accepted)
        # What the application accepted during the row: everything accepted, less what the front accepted
        # from the load generator (nothing over HTTP/3, which is UDP).
        own=0; { [ "$front" != direct ] && [ "$base" != h3 ]; } && own=$conns
        opened=$((k1 - k0 - own)); [ "$opened" -ge 0 ] || opened=0
        fus=$(awk -v a="$f0" -v b="$f1" -v n="$reqs" -v f="$front" 'BEGIN { if (f == "direct") print "-"; else if (n > 0) printf "%.2f", (b - a) * 1e6 / n; else print "n/a" }')
        aus=$(awk -v a="$a0" -v b="$a1" -v n="$reqs" 'BEGIN { if (n > 0) printf "%.2f", (b - a) * 1e6 / n; else print "n/a" }')
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$app" "$front" "$label" "$round" "$rps" "$p50" "$p99" "$fus" "$aus" "$bytes" "$opened" "$errs" >> "$SAMPLES"
        echo "  r$round $app $front $label: $rps req/s, front $fus us, app $aus us, $bytes bytes, $opened connection(s) to the app, errors $errs"
        sleep 1
      done
      if [ "$round" = "$ROUNDS" ]; then  # memory once, behind the last round's rows
        peak_front=$(status_mb "$FRONT_PID" VmHWM); peak_app=$(status_mb "$APP_PID" VmHWM)
        rest_front=-; idle_front=-; rest_app=-; idle_app=-; held=-
        if [ "$IDLE" -gt 0 ]; then
          sleep 2
          rest_front=$(status_mb "$FRONT_PID" VmRSS); rest_app=$(status_mb "$APP_PID" VmRSS)
          python3 "$BED/hold.py" 127.0.0.1 "$port" "$IDLE" > "$TMP/hold.out" 2>&1 & HOLD=$!
          for _ in $(seq 1 300); do grep -q '^holding' "$TMP/hold.out" 2> /dev/null && break; sleep 0.1; done
          sleep 3
          idle_front=$(status_mb "$FRONT_PID" VmRSS); idle_app=$(status_mb "$APP_PID" VmRSS)
          held=$(awk '/^holding/ {print $2}' "$TMP/hold.out")
          kill $HOLD 2> /dev/null; wait $HOLD 2> /dev/null
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$app" "$front" "$peak_front" "$peak_app" "$rest_front" "$idle_front" "$rest_app" "$idle_app" "${held:-0}" >> "$MEMORY"
      fi
      stop_pid "$FRONT_PID"; FRONT_PID=""; stop_pid "$APP_PID"; APP_PID=""
      sleep 1
    done
  done
done

# ---- the tables: a cell is the median of its rounds ----
python3 - "$SAMPLES" "$MEMORY" "$RAW/notes.txt" "$IDLE" >> "$OUT" <<'PY'
import csv, statistics, sys
samples, memory, notes, idle = sys.argv[1:5]
rows = list(csv.DictReader(open(samples), delimiter="\t"))
mem = list(csv.DictReader(open(memory), delimiter="\t"))
note = dict(line.split(": ", 1) for line in open(notes).read().splitlines())
def num(v):
    try: return float(v)
    except ValueError: return None
def med(values, digits):
    v = [x for x in map(num, values) if x is not None]
    return f"{statistics.median(v):.{digits}f}" if v else "-"
def spread(values):
    v = [x for x in map(num, values) if x is not None]
    if not v: return "-"
    return f"{statistics.median(v):.1f}" + (f" ({min(v):.1f} to {max(v):.1f})" if len(v) > 1 else "")
def first(values):  # latencies carry their unit: the median round's text
    v = sorted(values, key=lambda t: (num(t.split()[0].rstrip("usm")) or 0, t))
    return v[len(v) // 2] if v else "-"
apps = list(dict.fromkeys(r["app"] for r in rows))
for app in apps:
    print(f"## {app}\n\nThe page is `/`, the starter's welcome page; {note.get(app, '')} on disk.\n")
    print("| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    mine = [r for r in rows if r["app"] == app]
    labels = list(dict.fromkeys(r["row"] for r in mine))
    fronts = list(dict.fromkeys(r["front"] for r in mine))
    for label in labels:
        for front in fronts:
            cell = [r for r in mine if r["row"] == label and r["front"] == front]
            if not cell: continue
            errs = sorted({r["errors"] for r in cell if r["errors"] != "-"})
            print(f"| {front} | {label} | {med([r['req_s'] for r in cell], 0)} | {first([r['p50'] for r in cell])} | {first([r['p99'] for r in cell])} | "
                  f"{spread([r['front_us'] for r in cell])} | {spread([r['app_us'] for r in cell])} | {med([r['bytes'] for r in cell], 0)} | {med([r['app_conns'] for r in cell], 0)} | {'; '.join(errs) or '-'} |")
    print(f"\nMemory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with {idle} idle kept connections that each made one request:\n")
    print(f"| front | front peak | app peak | front at rest | front, {idle} idle | app at rest | app, {idle} idle |")
    print("|---|---|---|---|---|---|---|")
    for m in mem:
        if m["app"] != app: continue
        short = "" if m["held"] in (idle, "-") else f" (only {m['held']} held)"
        print(f"| {m['front']} | {m['front_peak']} | {m['app_peak']} | {m['front_rest']} | {m['front_idle']}{short} | {m['app_rest']} | {m['app_idle']} |")
    print()
PY
echo "results: $OUT"
