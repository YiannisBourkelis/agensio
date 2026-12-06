#!/usr/bin/env bash
# bench/h2/data-after-reset.sh [AGENSIO_BIN]: bench/h2/data-after-reset.py against agensio, nginx and
# Apache httpd (mod_http2), each with a 1 MB request body limit in front of the benchmark upstream
# (build/agensio_upstream, 127.0.0.1:9100), over TLS with ALPN h2 and the same self-signed certificate.
# Runs in the image agensio-devbox:apache (bench/laravel-compiled/Dockerfile.apache: the devbox, which
# has nginx, plus Apache), from the repository's root:
#   docker run --rm --init -v $PWD:$PWD -w $PWD --user 1000:1000 -e HOME=/home/dev \
#     agensio-devbox:apache bench/h2/data-after-reset.sh build/agensio
# Prints the versions and one markdown table; the servers' error logs stay in bench/tmp/data-after-reset/.
set -u
BIN=${1:-build/agensio}
T=$PWD/bench/tmp/data-after-reset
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
max_body_size = "1MB"
pid_file = "$T/agensio.pid"
state_dir = "$T/state"
[log]
access = "off"
error = "$T/agensio-error.log"
level = "info"
[[site]]
server_name = ["localhost"]
listen = ["127.0.0.1:8471"]
tls = { cert = "$T/cert.pem", key = "$T/key.pem" }
app = "proxy"
upstream = "http://127.0.0.1:9100"
[[site.access]]
path = "/denied"
allow = ["192.0.2.1"]
EOF
"$BIN" -c "$T/agensio.toml" > "$T/agensio.out" 2>&1 &
pids+=($!)

cat > "$T/nginx/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $T/nginx/nginx.pid;
error_log $T/nginx-error.log info;
events {}
http {
  access_log off;
  client_body_temp_path $T/nginx/body;
  proxy_temp_path $T/nginx/proxy;
  fastcgi_temp_path $T/nginx/fastcgi;
  uwsgi_temp_path $T/nginx/uwsgi;
  scgi_temp_path $T/nginx/scgi;
  server {
    listen 127.0.0.1:8472 ssl;
    http2 on;
    ssl_certificate $T/cert.pem;
    ssl_certificate_key $T/key.pem;
    client_max_body_size 1m;
    location / { proxy_pass http://127.0.0.1:9100; }
    location /denied { return 403; }
  }
}
EOF
nginx -p "$T/nginx/" -c "$T/nginx/nginx.conf" -e "$T/nginx-error.log" > "$T/nginx.out" 2>&1 &
pids+=($!)

M=/usr/lib/apache2/modules
cat > "$T/apache.conf" <<EOF
ServerName localhost
DefaultRuntimeDir $T
PidFile $T/apache.pid
ErrorLog $T/apache-error.log
LogLevel warn http2:info
LoadModule mpm_event_module $M/mod_mpm_event.so
LoadModule authz_core_module $M/mod_authz_core.so
LoadModule ssl_module $M/mod_ssl.so
LoadModule http2_module $M/mod_http2.so
LoadModule proxy_module $M/mod_proxy.so
LoadModule proxy_http_module $M/mod_proxy_http.so
Listen 127.0.0.1:8473
Protocols h2 http/1.1
<VirtualHost 127.0.0.1:8473>
  SSLEngine on
  SSLCertificateFile $T/cert.pem
  SSLCertificateKeyFile $T/key.pem
  LimitRequestBody 1048576
  ProxyPass /denied !
  ProxyPass / http://127.0.0.1:9100/
  <Location /denied>
    Require all denied
  </Location>
</VirtualHost>
EOF
apache2 -f "$T/apache.conf" -DFOREGROUND > "$T/apache.out" 2>&1 &
pids+=($!)

for port in 9100 8471 8472 8473; do
  for _ in $(seq 100); do
    (exec 3<> /dev/tcp/127.0.0.1/$port) 2> /dev/null && break
    sleep 0.05
  done
done

echo "- agensio: $("$BIN" -v 2>&1 | head -1) ($(git rev-parse --short HEAD 2> /dev/null)$(git diff --quiet 2> /dev/null || echo +dirty))"
echo "- nginx: $(nginx -v 2>&1 | sed 's/^nginx version: //')"
echo "- Apache: $(apache2 -v | sed -n 's/^Server version: //p'), mod_http2 over libnghttp2 $(dpkg-query -W -f '${Version}' libnghttp2-14 2> /dev/null)"
echo
echo "| server | case | DATA frames | answer (five: answer: resets for the frames in flight) | resets with the answer | in flight after it | resets for those frames | connection | then a GET and a PING |"
echo "|---|---|---|---|---|---|---|---|---|"
python3 bench/h2/data-after-reset.py 127.0.0.1:8471 --name agensio
python3 bench/h2/data-after-reset.py 127.0.0.1:8472 --name nginx
# Apache: LimitRequestBody did not refuse these uploads through mod_proxy (a 4 MB POST was passed on whole,
# over HTTP/1.1 too), so its rows are the early refusal only.
python3 bench/h2/data-after-reset.py 127.0.0.1:8473 --name Apache --cases early

kill "${pids[@]}" 2> /dev/null
wait 2> /dev/null
