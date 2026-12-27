#!/usr/bin/env bash
# The server under the outside checks, inside a container (run.sh starts it): php-fpm and agensio, one worker,
# the limits at their defaults. 8080 plain and 8443 TLS answer Http11Probe's paths, 8081 HTTP Garden's.
set -euo pipefail
D=/tmp/outside; mkdir -p $D
cp -rp /outside/www $D/www
head -c 1048576 /dev/zero | tr '\0' x > $D/www/probe/big.txt
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout $D/key.pem -out $D/cert.pem 2>/dev/null
cat > $D/fpm.conf <<C
[global]
error_log = $D/fpm.log
daemonize = no
[www]
listen = $D/fpm.sock
pm = static
pm.max_children = 8
C
cat > $D/agensio.toml <<'C'
[server]
workers = 1
protocols = ["h1", "h2", "h3"]
pid_file = "/tmp/outside/agensio.pid"
[log]
access = "/tmp/outside/access.log"
error = "/tmp/outside/error.log"
level = "info"
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:8080"]
app = "php"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]
root = "/tmp/outside/www/probe"
php = { socket = "unix:/tmp/outside/fpm.sock" }
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:8443"]
http = "off"
app = "php"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]
root = "/tmp/outside/www/probe"
php = { socket = "unix:/tmp/outside/fpm.sock" }
tls = { cert = "/tmp/outside/cert.pem", key = "/tmp/outside/key.pem" }
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:8081"]
app = "php"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]
root = "/tmp/outside/www/garden"
php = { socket = "unix:/tmp/outside/fpm.sock" }
C
php-fpm8.4 -y $D/fpm.conf -F >/dev/null 2>&1 &
exec /agensio -c $D/agensio.toml
