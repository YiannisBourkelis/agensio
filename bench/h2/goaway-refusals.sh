#!/usr/bin/env bash
# bench/h2/goaway-refusals.sh [AGENSIO_BIN]: bench/h2/goaway-refusals.py against agensio, nginx and Apache
# httpd (mod_http2), each with a request cap of 10 per connection (max_requests_per_connection,
# keepalive_requests, MaxKeepAliveRequests) in front of the benchmark upstream (build/agensio_upstream,
# 127.0.0.1:9100), over TLS with ALPN h2 and the same self-signed certificate. Runs in the image
# agensio-devbox:apache (bench/laravel-compiled/Dockerfile.apache: the devbox, which has nginx, plus
# Apache), from the repository's root:
#   docker run --rm --init -v $PWD:$PWD -w $PWD --user 1000:1000 -e HOME=/home/dev \
#     agensio-devbox:apache bench/h2/goaway-refusals.sh build/agensio
# Prints the versions and two markdown tables; the servers' logs stay in bench/tmp/goaway-refusals/.
set -u
BIN=${1:-build/agensio}
FLOOD=${FLOOD:-2000000}
ONLY=${ONLY:-agensio,nginx,Apache}  # the servers whose rows are printed
APACHE_LOG=${APACHE_LOG:-warn}
T=$PWD/bench/tmp/goaway-refusals
rm -rf "$T"
mkdir -p "$T/nginx"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
  -keyout "$T/key.pem" -out "$T/cert.pem" 2> /dev/null

build/agensio_upstream > "$T/upstream.log" 2>&1 &
pids=($!)

cat > "$T/agensio.toml" <<EOF
[server]
workers = 1
protocols = ["h1", "h2"]
max_requests_per_connection = 10
pid_file = "$T/agensio.pid"
state_dir = "$T/state"
[log]
access = "off"
error = "$T/agensio-error.log"
[[site]]
server_name = ["localhost"]
listen = ["127.0.0.1:8481"]
tls = { cert = "$T/cert.pem", key = "$T/key.pem" }
app = "proxy"
upstream = "http://127.0.0.1:9100"
EOF
"$BIN" -c "$T/agensio.toml" > "$T/agensio.out" 2>&1 &
agensio_pid=$!
pids+=($agensio_pid)

cat > "$T/nginx/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $T/nginx/nginx.pid;
error_log $T/nginx-error.log warn;
events {}
http {
  access_log off;
  keepalive_requests 10;
  client_body_temp_path $T/nginx/body;
  proxy_temp_path $T/nginx/proxy;
  fastcgi_temp_path $T/nginx/fastcgi;
  uwsgi_temp_path $T/nginx/uwsgi;
  scgi_temp_path $T/nginx/scgi;
  server {
    listen 127.0.0.1:8482 ssl;
    http2 on;
    ssl_certificate $T/cert.pem;
    ssl_certificate_key $T/key.pem;
    location / { proxy_pass http://127.0.0.1:9100; }
  }
}
EOF
nginx -p "$T/nginx/" -c "$T/nginx/nginx.conf" -e "$T/nginx-error.log" > "$T/nginx.out" 2>&1 &
nginx_pid=$!
pids+=($nginx_pid)

M=/usr/lib/apache2/modules
cat > "$T/apache.conf" <<EOF
ServerName localhost
DefaultRuntimeDir $T
PidFile $T/apache.pid
ErrorLog $T/apache-error.log
LogLevel $APACHE_LOG
LoadModule mpm_event_module $M/mod_mpm_event.so
LoadModule authz_core_module $M/mod_authz_core.so
LoadModule ssl_module $M/mod_ssl.so
LoadModule http2_module $M/mod_http2.so
LoadModule proxy_module $M/mod_proxy.so
LoadModule proxy_http_module $M/mod_proxy_http.so
Listen 127.0.0.1:8483
Protocols h2 http/1.1
MaxKeepAliveRequests 10
<VirtualHost 127.0.0.1:8483>
  SSLEngine on
  SSLCertificateFile $T/cert.pem
  SSLCertificateKeyFile $T/key.pem
  ProxyPass / http://127.0.0.1:9100/
</VirtualHost>
EOF
apache2 -f "$T/apache.conf" -DFOREGROUND > "$T/apache.out" 2>&1 &
apache_pid=$!
pids+=($apache_pid)

for port in 9100 8481 8482 8483; do
  for _ in $(seq 100); do
    (exec 3<> /dev/tcp/127.0.0.1/$port) 2> /dev/null && break
    sleep 0.05
  done
done
sleep 0.5
nginx_workers=$(pgrep -P "$nginx_pid" | paste -sd,)
apache_all=$(echo "$apache_pid" $(pgrep -P "$apache_pid") | tr ' ' ,)

run() { case ",$ONLY," in *",$7,"*) "$@" ;; esac; }

echo "- agensio: $("$BIN" -v 2>&1 | head -1) ($(git rev-parse --short HEAD 2> /dev/null)$(git diff --quiet 2> /dev/null || echo +dirty))"
echo "- nginx: $(nginx -v 2>&1 | sed 's/^nginx version: //')"
echo "- Apache: $(apache2 -v | sed -n 's/^Server version: //p'), mod_http2 over libnghttp2 $(dpkg-query -W -f '${Version}' libnghttp2-14 2> /dev/null)"
echo
echo "A browser loading a page when the cap falls: 9 GETs, then at once the 10th (/slow?ms=1500) and 19 more."
echo
echo "| server | case | answered on the connection | REFUSED_STREAM received | failed (three refusals) | moved to a new connection | GOAWAY | left |"
echo "|---|---|---|---|---|---|---|---|"
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8481 --cap 10 --name agensio --cases burst
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8482 --cap 10 --name nginx --cases burst
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8483 --cap 10 --name Apache --cases burst
echo
echo "A client that goes on opening streams after the cap, reading nothing while it sends: $FLOOD header blocks of 12 bytes."
echo
echo "| server | case | header blocks sent | server memory, client not reading | RST_STREAM received afterwards | bytes received afterwards | connection |"
echo "|---|---|---|---|---|---|---|"
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8481 --cap 10 --name agensio --cases flood --flood "$FLOOD" --pids "$agensio_pid"
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8482 --cap 10 --name nginx --cases flood --flood "$FLOOD" --pids "$nginx_workers"
run python3 bench/h2/goaway-refusals.py 127.0.0.1:8483 --cap 10 --name Apache --cases flood --flood "$FLOOD" --pids "$apache_all" --graceful "$apache_pid"

kill "${pids[@]}" 2> /dev/null
wait 2> /dev/null
