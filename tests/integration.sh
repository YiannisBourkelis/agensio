#!/usr/bin/env bash
# End-to-end checks against a running agensio built from this tree.
# usage: tests/integration.sh <path-to-agensio-binary>
set -uo pipefail
BIN="${1:-build/agensio}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
umask 022  # the modes the rows check are the server's (0644, 0755); Ubuntu's default account runs under 002
# The benchmark origin built beside the binary under test: CI builds into build-san/ alone, and with
# build/ looked up the proxied sites were left out and three rows outside the proxy section failed.
UPSTREAM_BIN="$(dirname "$BIN")/agensio_upstream"; export UPSTREAM_BIN
[ -f bench/www/big.bin ] && [ -L bench/www/outside.txt ] || bench/gen-www.sh >/dev/null
[ -f bench/certs/cert.pem ] || bench/certs/gen-cert.sh >/dev/null
printf '<html><body>sub index</body></html>\n' > bench/www/sub/index.html
printf '<html><body>app shell</body></html>\n' > bench/www/app.html
# The exact location's own root: the same page with a comment that says which location answered.
mkdir -p bench/tmp/exact/sub; printf '<html><body>sub index</body></html><!-- the exact location -->\n' > bench/tmp/exact/sub/index.html

mkdir -p bench/tmp
# How long an automatic certificate's order waits (docs/tls.md 2.2; tests/acme-wait.sh, its own servers and CAs): beside the
# rest of the suite, its row further down.
tests/acme-wait.sh "$BIN" > bench/tmp/acme-wait.out 2>&1 & ACME_WAIT=$!
# A pattern rule (match = "regex"): Django's form, a plain name and a date that is no hash, written an hour ago (file_settled).
rm -rf bench/tmp/hashed; mkdir -p bench/tmp/hashed
for n in app.css app.55e7cbb9ba48.css app.20261219.css; do echo 'body{}' > bench/tmp/hashed/$n; done; touch -d '-1 hour' bench/tmp/hashed/*
rm -f bench/tmp/access.log bench/tmp/access.log.1 bench/tmp/error.log bench/tmp/error.log.1 bench/tmp/error.log.2.gz bench/tmp/loga.log bench/tmp/logb.log
# php-fpm for the FastCGI checks (skipped when not installed): a pool on a unix socket in bench/tmp.
PHPFPM=$(command -v php-fpm8.4 || command -v php-fpm8.3 || command -v php-fpm || true)
FPM_PID=""
if [ -n "$PHPFPM" ]; then
  mkdir -p bench/tmp/php
  cat > bench/tmp/php/fpm.conf <<FPMCONF
[global]
pid = $ROOT/bench/tmp/php/fpm.pid
error_log = $ROOT/bench/tmp/php/fpm.log
daemonize = no
[www]
listen = $ROOT/bench/tmp/php/fpm.sock
listen.mode = 0666
pm = static
pm.max_children = 4
catch_workers_output = yes
php_admin_flag[display_errors] = off
FPMCONF
  "$PHPFPM" -y bench/tmp/php/fpm.conf -F -p "$ROOT/bench/tmp/php" >/dev/null 2>&1 &
  FPM_PID=$!
  for _ in $(seq 1 50); do [ -S bench/tmp/php/fpm.sock ] && break; sleep 0.1; done
  printf '<?php echo "hello ", $_SERVER["REQUEST_METHOD"], " ", $_GET["x"] ?? "-";\n' > bench/www/hello.php
fi
# HTTP/3 (phase I) when this binary has it (OpenSSL 3.5 on Linux): "h3" joins the protocols
# and the TLS listeners also answer over QUIC; curl with HTTP/3 runs the h3 checks below.
H3=0
printf '[server]\nprotocols = ["h2", "h1", "h3"]\n[[site]]\nlisten = ["127.0.0.1:18443"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$ROOT" "$ROOT" "$ROOT" > bench/tmp/h3-probe.toml
"$BIN" -t -c bench/tmp/h3-probe.toml >/dev/null 2>&1 && H3=1
H3LIST=""; H3JSON=""; H3STATUS=""; [ $H3 = 1 ] && { H3LIST=', "h3"'; H3JSON=',"h3"'; H3STATUS=",h3"; }
export H3 H3JSON
sed "s#@WORKERS@#0#g; s#@BENCH@#$ROOT/bench#g; s#@SENDFILE_MIN@#${SENDFILE_MIN:-48KB}#g; s#@ACCESS_LOG@#$ROOT/bench/tmp/access.log#; s#@H3@#$H3LIST#g; s#^tcp_nodelay = true#tcp_nodelay = true\ntrusted_proxies = [\"127.0.0.1\"]#" bench/agensio.toml > bench/tmp/agensio-test.toml
printf '\n[control]\nsocket = "%s/bench/tmp/control.sock"\naudit = "%s/bench/tmp/audit.log"\nupload_max = "1M"\nruntimes = { ruby = "%s/bench/tmp/rt" }\n' "$ROOT" "$ROOT" "$ROOT" >> bench/tmp/agensio-test.toml
sed -i "s#^\[server\]#[server]\nstate_dir = \"$ROOT/bench/tmp/state\"#" bench/tmp/agensio-test.toml
rm -rf bench/tmp/state bench/tmp/inst bench/tmp/env bench/tmp/audit.log; mkdir -p bench/tmp/state bench/tmp/inst
rm -rf bench/tmp/sites.d; mkdir -p bench/tmp/sites.d bench/tmp/sites/created.test/web; echo created > bench/tmp/sites/created.test/web/index.html
sed -i '1i include = ["sites.d/*.toml"]' bench/tmp/agensio-test.toml
# Locations (A4) on the plain site: an SPA fallback, an aliased root, an exact match and a
# try_files status. Inserted after the site's `default = true` line.
# The suite's certificates live in bench/tmp across runs and are made again fifteen days before they
# expire: a kept 30-day one ran out on 2026-10-19 and the origin verification check got 502, and one
# with fewer than 14 days left is health's certificate_expiring, which holds back the findings that
# need a certificate without trouble (hsts_ramp failed so from 2026-11-03 23:39 UTC, a week before
# the old renewal at seven days).
mkdir -p bench/tmp/certs-b
openssl x509 -checkend 1296000 -noout -in bench/tmp/certs-b/cert.pem >/dev/null 2>&1 || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-b/key.pem -out bench/tmp/certs-b/cert.pem -days 30 -subj "/CN=b.test" >/dev/null 2>&1
# The stalled WebSocket client's site (ws.test): a TLS connection is authoritative only for the
# names of its certificate, so with localhost's the request is 421 and the client never sees a frame.
mkdir -p bench/tmp/certs-ws
openssl x509 -checkend 1296000 -noout -in bench/tmp/certs-ws/cert.pem >/dev/null 2>&1 || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-ws/key.pem -out bench/tmp/certs-ws/cert.pem -days 30 -subj "/CN=ws.test" >/dev/null 2>&1
# A SAN certificate covering a.test and b.test (connection coalescing), a wildcard one, and
# a copy of b's to swap back after the renewal-during-a-connection check.
mkdir -p bench/tmp/certs-ab bench/tmp/certs-wild bench/tmp/certs-live
openssl x509 -checkend 1296000 -noout -in bench/tmp/certs-ab/cert.pem >/dev/null 2>&1 || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-ab/key.pem -out bench/tmp/certs-ab/cert.pem -days 30 -subj "/CN=a.test" -addext "subjectAltName=DNS:a.test,DNS:b.test" >/dev/null 2>&1
openssl x509 -checkend 1296000 -noout -in bench/tmp/certs-wild/cert.pem >/dev/null 2>&1 || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-wild/key.pem -out bench/tmp/certs-wild/cert.pem -days 30 -subj "/CN=*.wild.test" -addext "subjectAltName=DNS:*.wild.test" >/dev/null 2>&1
cp bench/tmp/certs-b/cert.pem bench/tmp/certs-b/key.pem bench/tmp/certs-live/
# A certificate whose CN is not among its subjectAltName's names, and with an IPv6 address there:
# what a certificate covers is read as a client reads it (the alpha.145 report's O3).
mkdir -p bench/tmp/certs-cnsan
openssl x509 -checkend 1296000 -noout -in bench/tmp/certs-cnsan/cert.pem >/dev/null 2>&1 || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-cnsan/key.pem -out bench/tmp/certs-cnsan/cert.pem -days 30 -subj "/CN=cn-old.test" -addext "subjectAltName=DNS:san-new.test,IP:::1" >/dev/null 2>&1
# The HttpArena benchmark handler is a build option: its site and checks run only when this
# binary accepts handler = "httparena" (a three-item dataset stands in for the arena's).
cat > bench/tmp/arena-dataset.json <<'JSON'
[{"id": 1, "name": "Alpha Widget", "category": "electronics", "price": 328, "quantity": 15, "active": true, "tags": ["sale", "popular"], "rating": {"score": 48, "count": 53}},
 {"id": 2, "name": "Pro Valve", "category": "tools", "price": 347, "quantity": 95, "active": false, "tags": [], "rating": {"score": 40, "count": 7}},
 {"id": 3, "name": "Gizmo", "category": "toys", "price": 5, "quantity": 2, "active": true, "tags": ["new"], "rating": {"score": 10, "count": 1}}]
JSON
printf '[[site]]\nlisten = ["127.0.0.1:8083"]\nroot = "%s/bench/www"\n[[site.location]]\npath = "/"\nhandler = "httparena"\nhttparena = { dataset = "%s/bench/tmp/arena-dataset.json" }\n' "$ROOT" "$ROOT" > bench/tmp/arena-probe.toml
ARENA=0; "$BIN" -t -c bench/tmp/arena-probe.toml >/dev/null 2>&1 && ARENA=1; export ARENA
python3 - bench/tmp/agensio-test.toml "$ROOT/bench/www" "$ROOT" <<'PY'
import sys
path, www, root = sys.argv[1], sys.argv[2], sys.argv[3]
block = f"""default = true
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock", read_timeout = 3 }}
refuse = ["/uploads/**/*.php"]

[[site.location]]
path = "/php/"
alias = "{root}/tests/php"
index = ["index.php"]
handler = "fastcgi"

[[site.location]]
path = "/phpstream/"
alias = "{root}/tests/php"
handler = "fastcgi"
fastcgi = {{ buffering = false }}

[[site.location]]
path = "/phpcap/"
alias = "{root}/tests/php"
handler = "fastcgi"
fastcgi = {{ buffer_max = "64KB", buffer_file_max = "1MB" }}

[[site.location]]
path = "/phpslow/"
alias = "{root}/tests/php"
handler = "fastcgi"
fastcgi = {{ read_timeout = 1 }}

[[site.location]]
path = "/app/"
try_files = ["$uri", "$uri/", "/app.html"]

[[site.location]]
path = "/alias/"
alias = "{www}/sub"

[[site.location]]
path = "/spa/"
try_files = ["$uri", "/sub/index.html"]

[[site.location]]
path = "/sub/index.html"
match = "exact"
root = "{root}/bench/tmp/exact"

[[site.location]]
path = "/hashed/"
alias = "{root}/bench/tmp/hashed"

[[site.response_headers]]
path = "/hashed/"
when = "success"
set = {{ "Cache-Control" = "public, max-age=300", "X-Hashed-Loc" = "yes" }}

[[site.response_headers]]   # names with their content's hash (docs/headers.md 3.5)
path = '^/hashed/.+\\.[0-9a-f]{{12}}\\.[^./]+$'
match = "regex"
when = "success"
set = {{ "Cache-Control" = "public, max-age=31536000, immutable" }}

[[site.location]]
path = "/private/"
try_files = ["=403"]

[[site.location]]
path = "/uploads/"
alias = "{root}/tests/php"

[[site.location]]
path = "/readonly/"
alias = "{www}/sub"
methods = ["GET", "HEAD"]
"""
import os
text = open(path).read().replace("default = true\n", block, 1)
# The TLS site gets the same php upstream and a /php/ location (HTTPS=on check).
tls_line = [l for l in text.splitlines() if l.startswith("tls = ")][0]
text = text.replace(tls_line + "\n", tls_line + f'\nphp = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}\n\n[[site.location]]\npath = "/php/"\nalias = "{root}/tests/php"\nindex = ["index.php"]\nhandler = "fastcgi"\n'
                    # exact rules on two scripts (the alpha.58 report, finding 1): they cover the same
                    # script reached with path info and as a directory's index, never another script
                    '\n[[site.access]]\npath = "/php/headers.php"\nmatch = "exact"\nallow = ["192.0.2.1"]\n'
                    '\n[[site.access]]\npath = "/php/index.php"\nmatch = "exact"\nallow = ["192.0.2.1"]\n', 1)
text = text.replace("[log]\n", f'[log]\nerror = "{root}/bench/tmp/error.log"\n', 1)
# A Laravel-shaped project through the preset, on its own port.
text += f"""
[[site]]
server_name = ["laravel.test"]
default = true
listen = ["127.0.0.1:8090"]
root = "{root}/tests/laravel"
app = "laravel"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}

[[site.location]]   # a location of the site's own, outside the preset's (alpha.163: a .php there was sent as source)
path = "/docs/"
try_files = ["$uri", "=404"]
"""
# Drupal-shaped and WordPress-shaped projects through their presets (2026-09-19 source
# disclosure regression), each on its own port.
text += f"""
[[site]]
server_name = ["drupal.test"]
default = true
listen = ["127.0.0.1:8095"]
root = "{root}/tests/drupal"
app = "drupal"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}

[[site.location]]   # a location of the site's own, outside the preset's (alpha.163: a .php there was sent as source)
path = "/docs/"
try_files = ["$uri", "=404"]

[[site]]
server_name = ["wp.test"]
default = true
listen = ["127.0.0.1:8096"]
root = "{root}/tests/wordpress"
app = "wordpress"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}
refuse = ["*.yaml", "/held/", "/wp-content/private/"]   # the site's own beside the preset's (docs/design-refusals.md step 3)

[[site.location]]   # a location of the site's own, outside the preset's
path = "/docs/"
try_files = ["$uri", "=404"]

[[site.location]]   # an application behind the site, nothing listening: 502 is a request that was forwarded
path = "/api/"
upstream = "http://127.0.0.1:18097"

[[site.location]]   # written below the uploads shield (the alpha.160 report's F2)
path = "/wp-content/uploads/pub/"
try_files = ["$uri", "=404"]

"""
# A Grav-shaped project through its preset, and the same files on the drupal preset: the
# 2026-09-23 live report's shape (logs/grav.log named the backup archive, both served).
text += f"""
[[site]]
server_name = ["grav.test"]
default = true
listen = ["127.0.0.1:8098"]
root = "{root}/tests/grav"
app = "grav"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}

[[site.location]]   # a location of the site's own, outside the preset's (alpha.163: a .php there was sent as source)
path = "/docs/"
try_files = ["$uri", "=404"]

[[site.location]]   # a location the site writes below the user/ shield (the alpha.119 report; the row by the shield checks)
path = "/user/themes/"
index = ["index.html"]

[[site.response_headers]]
path = "/user/themes/"
when = "success"
set = {{ "Cache-Control" = "public, max-age=604800" }}

[[site]]
server_name = ["gravmis.test"]
default = true
listen = ["127.0.0.1:8093"]
root = "{root}/tests/grav"
app = "drupal"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}
"""
# Strict host matching (2026-09-19): a listener with a named site only, and a TLS listener
# with two named sites and two certificates chosen by SNI (the second one made by the shell above).
text += f"""
[[site]]
server_name = ["strict.test"]
listen = ["127.0.0.1:8099"]
root = "{root}/bench/www"

[[site]]
server_name = ["a.test"]
listen = ["127.0.0.1:8446"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-ab/cert.pem", key = "{root}/bench/tmp/certs-ab/key.pem" }}

[[site]]
server_name = ["b.test"]
listen = ["127.0.0.1:8446"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-live/cert.pem", key = "{root}/bench/tmp/certs-live/key.pem" }}

[[site]]
server_name = ["x.wild.test"]
listen = ["127.0.0.1:8449"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-wild/cert.pem", key = "{root}/bench/tmp/certs-wild/key.pem" }}

# A TLS listener kept at HTTP/1.1 while the server offers h2 (per-site protocols, HttpArena's 8081).
[[site]]
server_name = ["h1only.test"]
default = true
listen = ["127.0.0.1:8447"]
root = "{root}/bench/www"
protocols = ["h1"]
tls = {{ cert = "{root}/bench/tmp/certs-live/cert.pem", key = "{root}/bench/tmp/certs-live/key.pem" }}
"""
# The HttpArena benchmark handler, when this binary was built with it (-DAGENSIO_HTTPARENA=ON).
import os
if os.environ.get("ARENA") == "1":
    text += f"""
[[site]]
server_name = ["arena.test"]
default = true
listen = ["127.0.0.1:8083"]
root = "{root}/bench/www"

[[site.location]]
path = "/static/"
alias = "{root}/bench/www/"

[[site.location]]
path = "/"
handler = "httparena"
httparena = {{ dataset = "{root}/bench/tmp/arena-dataset.json" }}
"""
# The wildcard sibling and the TLS catch-all, for every build: until 2026-10-07 they sat
# inside the arena block above, so a binary without the handler (the default, CI, the
# sanitizer build) failed the seven SNI, authority and status checks that use them.
text += f"""
[[site]]
server_name = ["y.wild.test"]
listen = ["127.0.0.1:8449"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-wild/cert.pem", key = "{root}/bench/tmp/certs-wild/key.pem" }}

[[site]]
server_name = ["*"]
listen = ["127.0.0.1:8448"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-b/cert.pem", key = "{root}/bench/tmp/certs-b/key.pem" }}

[[site]]                                 # CN cn-old.test, subjectAltName san-new.test and ::1 (O3)
server_name = ["san-new.test", "cn-old.test"]
listen = ["127.0.0.1:18451"]
default = true
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/tmp/certs-cnsan/cert.pem", key = "{root}/bench/tmp/certs-cnsan/key.pem" }}
"""
# Redirects on a plain listener: http = "redirect" (docs/redirects.md 2.4, a proxy in front holds
# the certificate: what 127.0.0.1, a trusted proxy here, marks https is served), and a domain that
# moved: a rule from / to another host (the string key `redirect` until alpha.82).
text += f"""
[[site]]
server_name = ["redir.test"]
listen = ["127.0.0.1:8092"]
default = true
root = "{root}/bench/www"
http = "redirect"

[[site]]
server_name = ["fixed.test"]
listen = ["127.0.0.1:8092"]

[[site.redirect]]
from = "/"
to = "https://secure.test:8443"
status = 301
"""
# The reverse proxy (D1) in front of the benchmark upstream on 127.0.0.1:9107, on its own port.
if os.access(os.environ["UPSTREAM_BIN"], os.X_OK):
    text += f"""
[[site]]
server_name = ["tp.test"]
listen = ["127.0.0.1:8091"]
root = "{root}/bench/www"
trusted_proxies = []   # believes no proxy: a request through the server's trusted 127.0.0.1 is 127.0.0.1's own
proxy = {{ idle_timeout = 1 }}   # the pool of 127.0.0.1:9107 is shared with proxy.test: the same limits

[[site.location]]
path = "/api/"
upstream = "http://127.0.0.1:9107/"
"""
    text += f"""
[[site]]
server_name = ["proxy.test"]
default = true
listen = ["127.0.0.1:8091"]
root = "{root}/bench/www"
proxy = {{ idle_timeout = 1 }}   # kept origin connections closed after 1 s idle (the suite watches them go)

[[site.location]]
path = "/api/"
upstream = "http://127.0.0.1:9107/"
proxy = {{ read_timeout = 1 }}

[[site.location]]
path = "/stream/"
upstream = "http://127.0.0.1:9107/"
proxy = {{ buffering = false, request_buffering = false }}

[[site.location]]                       # without the last slash: that folder, and not "/headers", which "/" below takes
path = "/head"
upstream = "http://127.0.0.1:9107/"

[[site.location]]                       # an address rule below a location whose upstream carries a path
path = "/guarded/"
upstream = "http://127.0.0.1:9107/"

[[site.access]]
path = "/guarded/headers"
allow = ["192.0.2.1"]

[[site.location]]
path = "/down/"
upstream = "http://127.0.0.1:9199"

[[site.location]]                       # D2: header policy
path = "/policy/"
upstream = "http://127.0.0.1:9107/"
proxy = {{ host = "app.internal", forwarded = "both", request_headers = {{ "X-Real-IP" = "$remote_addr", "X-Site" = "$scheme://$host", "Accept" = "" }}, hide = ["X-Powered-By"] }}

[[site.location]]                       # a configured field agensio also writes replaces agensio's own line
path = "/dup/"
upstream = "http://127.0.0.1:9107/"
proxy = {{ forwarded = "both", request_headers = {{ "X-Forwarded-Proto" = "https", "Host" = "configured.test", "Forwarded" = "for=192.0.2.9" }} }}

[[site.location]]                       # D4: a group of two origins, round-robin
path = "/group/"
upstream = ["http://127.0.0.1:9107/", "http://127.0.0.1:9108/"]

[[site.location]]                       # the same two origins behind a 1 KB head limit (their /bighead is 2 KB)
path = "/group-head/"
upstream = ["http://127.0.0.1:9107/", "http://127.0.0.1:9108/"]
proxy = {{ head_max = "1KB" }}

[[site.location]]                       # D4: one dead member, skipped after max_fails
path = "/failover/"
upstream = ["http://127.0.0.1:9199/", "http://127.0.0.1:9108/"]
proxy = {{ max_fails = 2, fail_timeout = 30 }}

[[site.location]]                       # D4b: TLS to an origin (this suite's own HTTPS site), self-signed
path = "/tls/"
upstream = "https://127.0.0.1:8443/"
proxy = {{ tls = {{ verify = false }} }}

[[site.location]]                       # D4b: verified against the bench CA with its name
path = "/tlsverify/"
upstream = "https://127.0.0.1:8443/"
proxy = {{ tls = {{ ca = "{root}/bench/certs/cert.pem", server_name = "localhost" }} }}

[[site.location]]                       # D4b: verification against the system store must fail
path = "/tlsbad/"
upstream = "https://127.0.0.1:8443/"

[[site.location]]                       # the origin's certificate names *.wild.test, never 127.0.0.1: without server_name the address is the name checked
path = "/tlsname/"
upstream = "https://127.0.0.1:9131/"
proxy = {{ tls = {{ ca = "{root}/bench/tmp/certs-wild/cert.pem" }} }}

[[site.location]]                       # the same origin with the name its certificate carries
path = "/tlsnamed/"
upstream = "https://127.0.0.1:9131/"
proxy = {{ tls = {{ ca = "{root}/bench/tmp/certs-wild/cert.pem", server_name = "x.wild.test" }} }}

[[site.location]]                       # Host = the origin's address over TLS, and the origin's absolute redirects
path = "/tlshost/"
upstream = "https://127.0.0.1:9131/"
proxy = {{ host = "upstream", tls = {{ verify = false }} }}

[[site.location]]                       # a server_name written as an address is never sent as SNI (RFC 6066 3)
path = "/tlsip/"
upstream = "https://127.0.0.1:9131/"
proxy = {{ tls = {{ verify = false, server_name = "127.0.0.1" }} }}

[[site.location]]
path = "/tlsip6/"
upstream = "https://127.0.0.1:9131/"
proxy = {{ tls = {{ verify = false, server_name = "0:0:0:0:0:0:0:1" }} }}

[[site.location]]                       # D5: CGI scripts, a process per request
path = "/cgi-bin/"
alias = "{root}/tests/cgi"
index = ["index.cgi"]
cgi = {{ env = {{ "APP_ENV" = "test" }} }}

[[site.location]]                       # the same scripts with no index of its own: index.cgi, never the site's index.html
path = "/cgi-noindex/"
alias = "{root}/tests/cgi"
handler = "cgi"

[[site.location]]                       # D5: a short timeout and a cap of one process
path = "/cgi-slow/"
alias = "{root}/tests/cgi"
cgi = {{ read_timeout = 1, max_connections = 1, queue_depth = 0 }}

[[site.location]]                       # one process, a queue of one that waits a second, a 1 KB head
path = "/cgi-queue/"
alias = "{root}/tests/cgi"
cgi = {{ max_connections = 1, queue_depth = 1, queue_wait = 1, head_max = "1KB" }}

[[site.location]]                       # streamed both ways, one process and no queue: a slot not given back is the next request's 503
path = "/cgi-stream/"
alias = "{root}/tests/cgi"
cgi = {{ buffering = false, request_buffering = false, max_connections = 1, queue_depth = 0 }}

[[site.location]]                       # E9: one slot, no queue (its own origin: pool limits are per upstream)
path = "/abort/"
upstream = "http://127.0.0.1:9109/"
proxy = {{ max_connections = 1, queue_depth = 0 }}

[[site.location]]                       # no URI part: the origin sees the path whole, its redirects name it
path = "/whole/"
upstream = "http://127.0.0.1:9107"

[[site.location]]                       # the same over TLS
path = "/tlswhole/"
upstream = "https://127.0.0.1:9131"
proxy = {{ tls = {{ verify = false }} }}

[[site.location]]                       # D2: redirects passed through untouched
path = "/raw/"
upstream = "http://127.0.0.1:9107/"
proxy = {{ redirects = "pass" }}

[[site.location]]
path = "/"
upstream = "http://127.0.0.1:9107"

# Two sites, each with its own access log, on one listener: an answer that waits on its
# origin is logged in its own site's file whatever the worker served meanwhile
# (2026-09-27: HTTP/1 took the worker's last routed site).
[[site]]
server_name = ["loga.test"]
listen = ["127.0.0.1:8086"]
root = "{root}/bench/www"
access_log = "{root}/bench/tmp/loga.log"
proxy = {{ idle_timeout = 1 }}   # the pool of 9107 is proxy.test's: its limits agree

[[site.location]]
path = "/api/"
upstream = "http://127.0.0.1:9107/"

[[site]]
server_name = ["logb.test"]
listen = ["127.0.0.1:8086"]
root = "{root}/bench/www"
access_log = "{root}/bench/tmp/logb.log"
"""
# Access by client address (2026-10-07, docs/configuration.md 19): sites whose rules refuse
# 127.0.0.1 on some paths and admit it on others; a named set; the TLS sibling for HTTP/3; a
# Refused paths (2026-10-08): gitignore-style patterns answered 404 whichever location would
# serve them, on a tree shaped like the applications they come from (tests/refuse).
text += f"""
[[site]]
server_name = ["refuse.test", "*"]
listen = ["127.0.0.1:8105"]
root = "{root}/tests/refuse"
refuse = ["/vendor/", "*.yaml", "/ext/*/Resources/Private/", "_recycler_/", "/docs/index.html"]
"""
# WordPress copy whose admin is restricted.
text += f"""
[[site]]
server_name = ["access.test"]
listen = ["127.0.0.1:8102"]
root = "{root}/bench/www"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}

[[site.location]]
path = "/php/"
alias = "{root}/tests/php"
handler = "fastcgi"

[[site.access]]
path = "/admin"
allow = ["10.0.0.0/8"]

[[site.access]]
path = "/admin/open"
allow = ["any"]

[[site.access]]
path = "/sub"
allow = ["@loop"]

[[site.access]]
path = "/php"
allow = ["10.0.0.0/8"]

[[site.access]]
path = "/index.html"
match = "exact"
allow = ["203.0.113.0/24"]

[[site.access]]
path = "/report"
allow = ["10.0.0.0/8"]
mode = "report"

[[site]]
server_name = ["localhost", "127.0.0.1"]
default = true
listen = ["127.0.0.1:8103"]
root = "{root}/bench/www"
tls = {{ cert = "{root}/bench/certs/cert.pem", key = "{root}/bench/certs/key.pem" }}

[[site.access]]
path = "/admin"
allow = ["10.0.0.0/8"]

[[site]]
server_name = ["wpr.test"]
listen = ["127.0.0.1:8104"]
root = "{root}/tests/wordpress"
app = "wordpress"
php = {{ socket = "unix:{root}/bench/tmp/php/fpm.sock" }}

[[site.access]]
path = "/wp-admin"
allow = ["10.0.0.0/8"]

[[site.access]]
path = "/wp-login.php"
match = "exact"
allow = ["10.0.0.0/8"]

[addresses]
loop = ["127.0.0.1", "::1"]

[mime_types]   # root's, for every site (docs/configuration.md 6c)
"agensio-test" = "text/x-agensio-test; charset=utf-8"
"sh" = "application/x-sh"
"""
open(path, "w").write(text)
PY
UP_PID=""; UP2_PID=""; UP3_PID=""
if [ -x "$UPSTREAM_BIN" ]; then
  "$UPSTREAM_BIN" -p 9107 >/dev/null 2>&1 &
  UP_PID=$!
  "$UPSTREAM_BIN" -p 9108 >/dev/null 2>&1 &
  UP2_PID=$!
  "$UPSTREAM_BIN" -p 9109 >/dev/null 2>&1 &
  UP3_PID=$!
fi
# An HTTPS origin with the wildcard certificate, for the proxy's TLS name, pool and redirect checks.
python3 -I tests/tls-origin.py 9131 bench/tmp/certs-wild/cert.pem bench/tmp/certs-wild/key.pem 2>/dev/null &
TLSO_PID=$!
"$BIN" -c bench/tmp/agensio-test.toml >/dev/null 2>bench/tmp/server.err &   # stderr kept: a sanitizer build reports there
PID=$!
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null; [ -n "$FPM_PID" ] && kill $FPM_PID 2>/dev/null; [ -n "$UP_PID" ] && kill $UP_PID 2>/dev/null; [ -n "$UP2_PID" ] && kill $UP2_PID 2>/dev/null; [ -n "$UP3_PID" ] && kill $UP3_PID 2>/dev/null; kill $TLSO_PID 2>/dev/null; true' EXIT
for _ in $(seq 1 50); do nc -z 127.0.0.1 8080 2>/dev/null && nc -z 127.0.0.1 8443 2>/dev/null && break; sleep 0.1; done

fails=0
failed_names=""
check() {  # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2] got [$3]"; fails=$((fails+1)); failed_names="$failed_names
  - $1"; fi
}
# Every check in this file was written against HTTP/1.1, and curl negotiates HTTP/2 on the
# TLS listener by default (lower-case header names, a different first line): pin the
# suite to HTTP/1.1 and let the HTTP/2 section below call `command curl --http2`.
curl() { command curl --http1.1 "$@"; }
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
# One table of PHP-source and backup spellings planted under every preset's shield and root
# and asserted refused on each (2026-09-20 report: testing each preset against its own list
# let wordpress fall behind drupal: .inc and .php~ under uploads were served as source), with
# SQLite files and their journals (alpha.156: a .sqlite-wal was served beside its refused database).
SPELL="ag.PHP ag.PhP ag.php. ag.pht ag.phtm ag.php3 ag.php7 ag.PHTML ag.phar ag.php~ ag.inc ag.INC ag.inc~ ag.php.bak ag.php.orig ag.php.save ag.php.swp ag.php.swo ag.inc.bak ag.log ag.sql ag.LOG ag.sqlite ag.sqlite-wal ag.db-journal ag.SQLITE3-SHM"
shield_check() {  # label url-prefix directory
  for n in $SPELL; do printf '<?php echo "LEAK";' > "$3/$n"; done
  check "$1: PHP source and backups are refused in every spelling ($(echo $SPELL | wc -w | tr -d ' ') planted)" "$(for n in $SPELL; do echo -n '404 '; done)" "$(for n in $SPELL; do code "$2/$n"; echo -n ' '; done)"
  check "$1: none of those reached PHP or leaked a byte" "0" "$(for n in $SPELL; do curl -sS "$2/$n"; done | grep -c 'LEAK\|front\|laravel /')"
  for n in $SPELL; do rm -f "$3/$n"; done
}
# Copies of a credential file, planted in its directory with a canary, each fetched and classified
# (2026-09-20 report: wp-config.php~, .bak, .save, .orig and .txt were served with the database
# password; the exact name was 404): those ending in a refused ending or hidden, and the four names
# the preset lists (docs/design-preset-keys.md 6).
COPIES="NAME~ NAME.bak NAME.save NAME.orig NAME.swp .NAME.swp STEM.bak NAME.txt NAME.old STEM.txt STEM.old"
copies_check() {  # label url-prefix-of-the-directory directory name-with-extension
  local stem="${4%.*}" names="" n
  for n in $COPIES; do n="${n//NAME/$4}"; n="${n//STEM/$stem}"; names="$names $n"; printf '<?php define("DB_PASSWORD","AGENSIO-CANARY-9931");' > "$3/$n"; done
  check "$1: the common copies of $4 are 404 ($(echo $names | wc -w | tr -d ' ') planted)" "$(for n in $names; do echo -n '404 '; done)" "$(for n in $names; do code "$2/$n"; echo -n ' '; done)"
  check "$1: none of those copies gave the canary away" "0" "$(for n in $names; do curl -sS "$2/$n"; done | grep -c 'CANARY')"
  for n in $names; do rm -f "$3/$n"; done
}
if command -v sha256sum >/dev/null; then sum() { sha256sum | cut -c1-16; }; else sum() { shasum -a 256 | cut -c1-16; }; fi
# Debian's netcat-openbsd needs -q to exit after stdin EOF; macOS nc has no -q.
if nc -h 2>&1 | grep -q -- '-q'; then ncq() { nc -q 1 "$@"; }; else ncq() { nc "$@"; }; fi
BIG=$(sum < bench/www/big.bin); CSS=$(sum < bench/www/style.css); IDX=$(sum < bench/www/index.html); IDXLEN=$(stat -c %s bench/www/index.html)

for base in http://127.0.0.1:8080 https://127.0.0.1:8443; do
  p=${base%%:*}
  check "$p index body"         "$IDX" "$(curl -sSk $base/ | sum)"
  check "$p cached 100KB body"  "$CSS" "$(curl -sSk $base/style.css | sum)"
  check "$p streamed 10MB body" "$BIG" "$(curl -sSk $base/big.bin | sum)"
  check "$p content-length big" "10485760" "$(curl -sSkI $base/big.bin | tr -d '\r' | awk '/^Content-Length/{print $2}')"
  check "$p HEAD has no body"   "0" "$(curl -sSk -I $base/ -o /dev/null -w '%{size_download}')"
  check "$p 404"                "404" "$(code -k $base/nope)"
  check "$p 405 POST"           "405" "$(code -k -X POST -d x=1 $base/)"
  check "$p dir redirect"       "301 /sub/" "$(curl -sSkI $base/sub | tr -d '\r' | awk '/^HTTP/{c=$2} /^Location/{l=$2} END{print c, l}')"
  check "$p index in subdir"    "sub index" "$(curl -sSk $base/sub/ | sed 's/<[^>]*>//g')"
  check "$p traversal raw"      "400" "$(code -k --path-as-is $base/../etc/passwd)"
  check "$p traversal encoded"  "400" "$(code -k --path-as-is $base/%2e%2e/etc/passwd)"
  ET=$(curl -sSkI $base/ | tr -d '\r' | awk '/^ETag/{print $2}')
  check "$p 304 etag"           "304" "$(code -k -H "If-None-Match: $ET" $base/)"
  LM=$(curl -sSkI $base/ | tr -d '\r' | sed -n 's/^Last-Modified: //p')
  check "$p 304 last-modified"  "304" "$(code -k -H "If-Modified-Since: $LM" $base/)"
  check "$p keep-alive reuse"   "1 0" "$(curl -sSk -o /dev/null -o /dev/null -w '%{num_connects} ' $base/ $base/style.css | sed 's/ $//' | tr '\n' ' ' | sed 's/ $//')"
  check "$p 3 x 10MB one conn"  "$BIG $BIG $BIG" "$(curl -sSk $base/big.bin $base/big.bin $base/big.bin | (a=$(head -c 10485760 | sum); b=$(head -c 10485760 | sum); c=$(sum); echo "$a $b $c"))"
done
# ---- strict host matching: 421 for a Host no site lists, "*" / default = true is the only catch-all ----
S=http://127.0.0.1:8099
check "strict: the named site answers its own name" "200" "$(code -H 'Host: strict.test' $S/)"
check "strict: a Host no site lists is 421 with no-store, not served" "421 no-store" "$(curl -sSi -H 'Host: evil.example.com' $S/ | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="cache-control:"{h=$2} END{print c, h}')"
check "strict: the IP address as Host is 421 too" "421" "$(code $S/)"
check "strict: the 421 body is constant and says nothing about other sites" "yes" "$(a=$(curl -sS -H 'Host: x.invalid' $S/); b=$(curl -sS -H 'Host: y.invalid' $S/other); [ "$a" = "$b" ] && ! echo "$a" | grep -q 'strict\|laravel' && echo yes)"
check "strict: HTTP/1.0 without Host on a listener without catch-all is 421, keep-alive unaffected" "421" "$(printf 'GET / HTTP/1.0\r\n\r\n' | ncq 127.0.0.1 8099 | head -1 | awk '{print $2}')"
check "strict: HTTP/1.1 without Host stays 400" "400" "$(printf 'GET / HTTP/1.1\r\n\r\n' | ncq 127.0.0.1 8099 | head -1 | awk '{print $2}')"
check "strict: a listener with a catch-all serves unknown Hosts as before" "200" "$(code -H 'Host: evil.example.com' http://127.0.0.1:8080/)"
check "strict: OPTIONS * with an unknown Host is 421" "421" "$(printf 'OPTIONS * HTTP/1.1\r\nHost: nobody.invalid\r\n\r\n' | ncq 127.0.0.1 8099 | head -1 | awk '{print $2}')"
# Host is a name or an address and a port, nothing else (RFC 9110 7.2, RFC 9112 3.2). Until 0.1.0-alpha.172 a name
# with "@elsewhere" behind its colon, or in brackets, was served as the site's, and PHP or an origin was given it all.
hostf() { printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$1" | ncq 127.0.0.1 8099 | head -1 | awk '{print $2}'; }
check "strict: a Host with userinfo, a port that is no number or a name in brackets is 400; the name with a port, or a colon alone, is served" \
  "400 400 400 400 400 200 200" "$(echo $(for h in strict.test:@evil.test strict.test:80@evil.test u@strict.test strict.test:80x '[strict.test]' strict.test:8099 strict.test:; do hostf "$h"; done))"
# The absolute-form of a request-target (RFC 9112 3.2.2; 0.1.0-alpha.149, the alpha.148 report's F5:
# every one was 400): the target's host chooses the site over the Host field, whichever way round, and
# is what PHP is told (HTTP_HOST); the access log has the origin-form path under it. Userinfo is 400,
# and HTTP/1.1 still needs a Host field.
absf() { printf "$1" | ncq 127.0.0.1 "$2" | head -1 | awk '{print $2}'; }
check "absolute-form: the target's host chooses the site over Host, either way round; an upper-case scheme and a port; HTTP/1.0 without Host; userinfo and HTTP/1.1 without Host are 400" "200 421 200 200 400 400" \
  "$(absf 'GET http://strict.test/ HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET http://evil.example.com/ HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET HTTP://STRICT.TEST:8099/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET http://strict.test/ HTTP/1.0\r\n\r\n' 8099) $(absf 'GET http://u@strict.test/ HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET http://strict.test/ HTTP/1.1\r\nConnection: close\r\n\r\n' 8099)"
# An empty host is no host, with a port or without (RFC 9110 4.2.1: a recipient MUST reject such a URI;
# the alpha.149 report's F3: http://:PORT/ was a 421). An HTTP/1.1 request in the absolute-form without a
# Host field is the dispatcher's 400, as an origin-form one is, never a "did not parse" warning (its note).
check "absolute-form: an empty host is 400, with a port too; HTTP/1.1 without Host is the 400 an origin-form request gets, with no warning" "400 400 400 400 0" \
  "$(absf 'GET http://:8099/ HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET http://:8099/ HTTP/1.0\r\n\r\n' 8099) $(absf 'GET http://:/x HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n' 8099) $(absf 'GET http://strict.test/no-host-probe HTTP/1.1\r\nConnection: close\r\n\r\n' 8099) $(sleep 0.3; grep -c 'did not parse.*no-host-probe' bench/tmp/error.log)"
ABSP=$(printf 'GET http://abs.example/php/params.php?abs=1 HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080)
absf 'GET http://strict.test/abs-form-probe HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n' 8099 > /dev/null
sleep 1.3
check "absolute-form: PHP is told the target's host and path (HTTP_HOST, REQUEST_URI), and the access log has the origin-form request line under the target's host" "yes yes 1" \
  "$(echo "$ABSP" | grep -q '"HTTP_HOST":"abs.example"' && echo yes) $(echo "$ABSP" | grep -q '"REQUEST_URI":"/php/params.php?abs=1"' && echo yes) $(grep -c '^strict.test:8099 127.0.0.1 - - .*"GET /abs-form-probe HTTP/1.1" 404 ' bench/tmp/access.log)"
# A request no site took (no catch-all on the listener) is written to [log] access, so a scanner
# probing by address is in the log the jails read (before alpha.70 it was in no log at all).
curl -s -o /dev/null -H 'Host: four21.invalid' $S/four21-probe-h1
curl -s -o /dev/null --http2-prior-knowledge -H 'Host: four21.invalid' $S/four21-probe-h2
sleep 1.3
check "strict: a 421 over HTTP/1 and HTTP/2 is in the server's access log ([log] access), its line starting with the name asked for and the port (vhost_combined); an HTTP/1.0 request without Host starts with -:port" "1 1 1" \
  "$(grep -c '^four21.invalid:8099 127.0.0.1 - - .*"GET /four21-probe-h1 HTTP/1.1" 421 ' bench/tmp/access.log) $(grep -c '^four21.invalid:8099 127.0.0.1 - - .*"GET /four21-probe-h2 HTTP/2.0" 421 ' bench/tmp/access.log) $(grep -c '^-:8099 127.0.0.1 - - .*"GET / HTTP/1.0" 421 ' bench/tmp/access.log)"
sni() { echo | openssl s_client -connect 127.0.0.1:8446 "$@" 2>/dev/null | openssl x509 -noout -subject 2>/dev/null | sed 's/.*CN *= *//'; }
check "sni: each site gets its own certificate" "a.test b.test" "$(sni -servername a.test) $(sni -servername b.test)"
check "sni: a name no site lists is refused, no other site's certificate shown" "" "$(sni -servername c.test)"
check "sni: no SNI on a listener without catch-all is refused" "" "$(sni -noservername)"
check "sni: no SNI on a listener with a catch-all gets its certificate" "b.test" "$(echo | openssl s_client -connect 127.0.0.1:8448 -noservername 2>/dev/null | openssl x509 -noout -subject 2>/dev/null | sed 's/.*CN *= *//')"
check "sni: the matched site serves over TLS" "200" "$(curl -sSk -o /dev/null -w '%{http_code}' --resolve b.test:8446:127.0.0.1 https://b.test:8446/)"
# The handshakes refused above for their name are counted in status with the client's address (the
# alpha.70 report: a scanner probing 443 by bare address was in no log and no counter).
check "sni: handshakes refused for their name are counted in status, with the client's address" "yes yes" \
  "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin); n=d.get("tls_handshakes_refused", 0); a=[x["address"] for x in d.get("tls_handshakes_refused_detail", {}).get("addresses", [])]; print("yes" if n >= 2 else "no", "yes" if "127.0.0.1" in a else "no")')"
# Authority (2026-09-20): on TLS a connection answers only names the certificate it presented
# covers, whatever sites the listener holds (RFC 9110 7.4, RFC 6125).
hostcode() { curl -sSk -o /dev/null -w '%{http_code}' --resolve "$1:$3:127.0.0.1" -H "Host: $2" "https://$1:$3/"; }
check "authority: SNI b, Host a: b's certificate does not cover a.test, so 421 although the listener holds a.test" "421 no-store" "$(curl -sSik --resolve b.test:8446:127.0.0.1 -H 'Host: a.test' https://b.test:8446/ | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="cache-control:"{h=$2} END{print c, h}')"
check "authority: the 421 body is the constant one, nothing about either site" "yes" "$(a=$(curl -sSk --resolve b.test:8446:127.0.0.1 -H 'Host: a.test' https://b.test:8446/); b=$(curl -sS -H 'Host: nobody.test' http://127.0.0.1:8099/); [ "$a" = "$b" ] && ! echo "$a" | grep -qi 'a.test\|b.test' && echo yes)"
check "authority: SNI a, Host b: a's SAN certificate covers both, so served (the coalescing case)" "200" "$(hostcode a.test b.test 8446)"
check "authority: a wildcard certificate covers the sibling site" "200 200" "$(hostcode x.wild.test y.wild.test 8449) $(hostcode y.wild.test x.wild.test 8449)"
check "authority: the bare domain is not covered by the wildcard (no site either)" "421" "$(hostcode x.wild.test wild.test 8449)"
check "authority: a Host no site lists over a valid TLS connection is still 421" "421" "$(hostcode b.test c.test 8446)"
abstls() { printf "GET $3 HTTP/1.1\r\nHost: $2\r\nConnection: close\r\n\r\n" | openssl s_client -quiet -connect 127.0.0.1:8446 -servername "$1" 2>/dev/null | head -1 | awk '{print $2}'; }
check "authority: an absolute-form target's host is the one the certificate must cover (SNI b, Host b, target a.test: 421; SNI a, whose SAN covers b: 200)" "421 200" \
  "$(abstls b.test b.test https://a.test/) $(abstls a.test a.test https://b.test/)"
check "authority: case, a trailing dot and a port in Host match as before" "200 200 200" "$(hostcode b.test B.TEST 8446) $(hostcode b.test b.test. 8446) $(hostcode b.test b.test:8446 8446)"
# A connection idle past the shed point (2 s) gives its request state back to its worker and takes it
# again when the client sends (docs/design-proxy-cost.md, step 4); the connection's own facts come back
# with it, among them its certificate's names: the next request for a name they do not cover is still 421.
idle_authority() {
  python3 - <<'PY2'
import socket, ssl, time
s = socket.create_connection(("127.0.0.1", 8446)); s.settimeout(5)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
c.set_alpn_protocols(["http/1.1"]); s = c.wrap_socket(s, server_hostname="b.test")
def get(host):
    s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    d = b""
    while b"\r\n\r\n" not in d: d += s.recv(65536)
    head, body = d.split(b"\r\n\r\n", 1)
    n = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1])
    while len(body) < n: body += s.recv(65536)
    return head.split(b" ")[1].decode()
a = get("b.test"); time.sleep(2.6); b = get("a.test")
print(a, b)
PY2
}
check "authority: after 2.6 s idle (the shed) the same TLS connection still answers 421 for a name its certificate does not cover" "200 421" "$(idle_authority)"
# One reader for a certificate's names (the alpha.145 report's O3): the CN counts only when the
# subjectAltName holds no DNS name, as a client's check has it (b.test's certificate above has no
# subjectAltName and is served for its CN), an IPv6 address there covers a Host written in brackets
# (until 0.1.0-alpha.146 cut at its last colon, so 421), and the listing prints what is served.
check "authority: a certificate with DNS names in its subjectAltName covers those and not its CN; its IPv6 address covers [::1]" "200 421 200" \
  "$(hostcode san-new.test san-new.test 18451) $(hostcode cn-old.test cn-old.test 18451) $(curl -sSk -o /dev/null -w '%{http_code}' -H 'Host: [::1]:18451' https://127.0.0.1:18451/)"
tlsnames() { curl -sS --unix-socket bench/tmp/control.sock "http://control/v1/sites/$1" | python3 -c 'import json,sys; t=json.load(sys.stdin)["tls"]; print(",".join(t["names"]) + "=" + ",".join(t.get("served", {}).get("names", ["?"])))'; }
check "control: a site's tls.names are what its connections answer for, on disk and as served: the CN of a certificate without a subjectAltName, else the subjectAltName's names and addresses" \
  "b.test=b.test san-new.test,::1=san-new.test,::1" "$(tlsnames b.test) $(tlsnames san-new.test)"
check "authority: no SNI, the catch-all's certificate is presented: a Host it covers is served, another is 421" "200 421" "$(curl -sSk -o /dev/null -w '%{http_code}' -H 'Host: b.test' https://127.0.0.1:8448/) $(curl -sSk -o /dev/null -w '%{http_code}' -H 'Host: other.test' https://127.0.0.1:8448/)"
check "authority: HTTP/1.0 without Host over TLS still reaches the catch-all (no name claimed); HTTP/1.1 without Host stays 400" "200 400" "$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -quiet -connect 127.0.0.1:8448 -noservername 2>/dev/null | head -1 | awk '{print $2}') $(printf 'GET / HTTP/1.1\r\n\r\n' | openssl s_client -quiet -connect 127.0.0.1:8448 -noservername 2>/dev/null | head -1 | awk '{print $2}')"
check "authority: plain HTTP is unchanged: any site on the listener, 421 for none" "200 421" "$(code -H 'Host: strict.test' $S/) $(code -H 'Host: a.test' $S/)"
check "authority: a certificate renewed during an open connection: the connection keeps the one it presented, a new connection gets the new one" "200 421 421 200" "$(python3 - "$ROOT" "$BIN" <<'PYT'
import socket, ssl, subprocess, shutil, sys
root, binary = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def get(conn, host):
    conn.sendall(("GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host).encode())
    data = b""
    while b"\r\n\r\n" not in data: data += conn.recv(65536)
    head, body = data.split(b"\r\n\r\n", 1)
    length = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length")][0].split(":")[1])
    while len(body) < length: body += conn.recv(65536)
    return head.split(b" ")[1].decode()
def connect():
    return ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8446)), server_hostname="b.test")
kept = connect()
out = [get(kept, "b.test"), get(kept, "a.test")]
# b.test's certificate is renewed as one that also covers a.test; the running server reloads.
for f in ("cert.pem", "key.pem"): shutil.copy(root + "/bench/tmp/certs-ab/" + f, root + "/bench/tmp/certs-live/" + f)
subprocess.run([binary, "ctl", "reload", "--yes", "--reason", "renewal", "--socket", root + "/bench/tmp/control.sock"], capture_output=True)
out.append(get(kept, "a.test"))          # the kept connection presented the old certificate: still 421
fresh = connect()
out.append(get(fresh, "a.test"))         # a new handshake presents the renewed one: served
kept.close(); fresh.close()
for f in ("cert.pem", "key.pem"): shutil.copy(root + "/bench/tmp/certs-b/" + f, root + "/bench/tmp/certs-live/" + f)
subprocess.run([binary, "ctl", "reload", "--yes", "--reason", "renewal-back", "--socket", root + "/bench/tmp/control.sock"], capture_output=True)
print(" ".join(out))
PYT
)"
# The same rule over HTTP/1.1 on a server with no trusted proxies (the test VPS's report on
# 0.1.0-alpha.146, F2): the suite's own server believes 127.0.0.1, and that path filled the
# connection's certificate before routing, so its HTTP/1.1 rows were checked; without trusted
# proxies the certificate reached a request only after something else filled it (a proxied request,
# a log line), so a connection's first request was never held to it and later ones were.
printf '[server]\nworkers = 1\npid_file = "%s/bench/tmp/authority-h1.pid"\n[log]\naccess = "off"\nerror = "%s/bench/tmp/authority-h1.log"\n' "$ROOT" "$ROOT" > bench/tmp/authority-h1.toml
for pair in "b.test certs-b" "a.test certs-ab"; do set -- $pair
  printf '[[site]]\nserver_name = ["%s"]\nlisten = ["127.0.0.1:18452"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/tmp/%s/cert.pem", key = "%s/bench/tmp/%s/key.pem" }\n' "$1" "$ROOT" "$ROOT" "$2" "$ROOT" "$2" >> bench/tmp/authority-h1.toml
done
"$BIN" -c bench/tmp/authority-h1.toml > bench/tmp/authority-h1.out 2>&1 & AH1=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18452 2>/dev/null && break; sleep 0.1; done
check "authority, HTTP/1.1 without trusted proxies: SNI b, Host a is 421 on a connection's first request and on every later one; b itself is served" "421 200 421 421" "$(python3 - <<'PYT'
import socket, ssl
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
def get(conn, host):
    conn.sendall(("GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host).encode())
    data = b""
    while b"\r\n\r\n" not in data: data += conn.recv(65536)
    head, body = data.split(b"\r\n\r\n", 1)
    length = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length")][0].split(":")[1])
    while len(body) < length: body += conn.recv(65536)
    return head.split(b" ")[1].decode()
kept = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 18452)), server_hostname="b.test")
out = [get(kept, "a.test"), get(kept, "b.test"), get(kept, "a.test")]
kept.close()
print(" ".join(out), end=" ")
PYT
)$(curl -sSk --http1.1 -o /dev/null -w '%{http_code}' --resolve b.test:18452:127.0.0.1 -H 'Host: a.test' https://b.test:18452/)"
check "authority, HTTP/1.1 without trusted proxies: SNI a, Host b is served (a's certificate names both)" "200" "$(curl -sSk --http1.1 -o /dev/null -w '%{http_code}' --resolve a.test:18452:127.0.0.1 -H 'Host: b.test' https://a.test:18452/)"
kill $AH1 2>/dev/null; wait $AH1 2>/dev/null
echo "skip authority: HTTP/2 connection coalescing retry after 421 (HTTP/2 not implemented yet: a client that reuses the 8446 a.test connection for b.test, which a.test's SAN certificate covers, is served; one that reuses a connection whose certificate does not cover the origin gets 421 and must succeed on a new connection)"
check "control: status names each listener's catch-all or none" "8099=none 8080=localhost 8448=*" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/status | python3 -c 'import json,sys; d={l["address"]:l["catch_all"] for l in json.load(sys.stdin)["listeners"]}; print("8099=%s 8080=%s 8448=%s" % (d["127.0.0.1:8099"] or "none", d["127.0.0.1:8080"], d["127.0.0.1:8448"]))')"

# ---- locations and try_files (A4) ----
check "location: SPA fallback serves the app shell for a missing path" "app shell" "$(curl -sS http://127.0.0.1:8080/app/some/route | sed 's/<[^>]*>//g')"
check "location: SPA fallback for the directory URI" "app shell" "$(curl -sS http://127.0.0.1:8080/app/ | sed 's/<[^>]*>//g')"
check "location: alias replaces the prefix" "sub index" "$(curl -sS http://127.0.0.1:8080/alias/ | sed 's/<[^>]*>//g')"
check "location: alias file path" "sub index" "$(curl -sS http://127.0.0.1:8080/alias/index.html | sed 's/<[^>]*>//g')"
check "location: fallback is routed again (hits the exact location, served from its own root)" "sub index exact" "$(curl -sS http://127.0.0.1:8080/spa/missing | sed 's/<!-- the \(exact\) location -->/ \1/; s/<[^>]*>//g')"
check "location: exact match wins over the root prefix" "sub index exact" "$(curl -sS http://127.0.0.1:8080/sub/index.html | sed 's/<!-- the \(exact\) location -->/ \1/; s/<[^>]*>//g')"
check "location: directory index is routed to the location owning it" "exact" "$(curl -sS http://127.0.0.1:8080/sub/ | sed -n 's/.*<!-- the \(exact\) location -->.*/\1/p')"
check "response_headers: a pattern rule (match = \"regex\") gives a name with its content's hash its Cache-Control, the directory's rule the others, its other field all three" "public, max-age=31536000, immutable yes|public, max-age=300 yes|public, max-age=300 yes" "$(for n in app.55e7cbb9ba48.css app.css app.20261219.css; do curl -sSI http://127.0.0.1:8080/hashed/$n | tr -d '\r' | awk -F': ' 'tolower($1)=="cache-control"{c=$2} tolower($1)=="x-hashed-loc"{x=$2} END{printf "%s %s|", c, x}'; done | sed 's/|$//')"
check "location: exact does not prefix-match" "404" "$(code http://127.0.0.1:8080/sub/index.htmlx)"
check "location: root prefix still serves the site" "$IDX" "$(curl -sS http://127.0.0.1:8080/ | sum)"
check "location: try_files =403" "403" "$(code http://127.0.0.1:8080/private/anything)"
check "location: a script below a prefix the site refuses it under (refuse = /uploads/**/*.php) never reaches the suffix location, 404" "404" "$(code http://127.0.0.1:8080/uploads/index.php)"
check "location: fallback result served again (cache hit on the target)" "app shell" "$(curl -sS http://127.0.0.1:8080/app/some/route | sed 's/<[^>]*>//g')"
check "dotfile hidden (404)" "404" "$(code http://127.0.0.1:8080/.env)"
check "dot-directory hidden (404)" "404" "$(code http://127.0.0.1:8080/.git/config)"
# /.well-known/ at the root is served (RFC 8615: security.txt, app links), a dot segment below it
# and a .well-known further down stay hidden (before alpha.70 the first was 404 too).
mkdir -p bench/www/.well-known/.inner bench/www/sub/.well-known
echo "Contact: mailto:security@example.com" > bench/www/.well-known/security.txt
echo inner > bench/www/.well-known/.inner/secret; echo deeper > bench/www/sub/.well-known/x
check "/.well-known/security.txt served; a dot segment below it and a .well-known further down are 404" "200 404 404" \
  "$(code http://127.0.0.1:8080/.well-known/security.txt) $(code http://127.0.0.1:8080/.well-known/.inner/secret) $(code http://127.0.0.1:8080/sub/.well-known/x)"
rm -rf bench/www/.well-known bench/www/sub/.well-known
check "symlink outside root served with symlinks=allow" "200" "$(code http://127.0.0.1:8080/outside.txt)"
check "smuggling CL+TE rejected" "HTTP/1.1 400 Bad Request" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nGET /sub/ HTTP/1.1\r\nHost: l\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "smuggling: connection closed after 400" "1" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nGET /sub/ HTTP/1.1\r\nHost: l\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c '^HTTP/1.1')"
check "obs-fold rejected" "HTTP/1.1 400 Bad Request" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nX: a\r\n b\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "pipelining" "2" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\n\r\nGET /sub/ HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c 'HTTP/1.1 200')"
check "bad request" "HTTP/1.1 400 Bad Request" "$(printf 'GARBAGE\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "tls 1.2 accepted" "200" "$(code -k --tls-max 1.2 https://127.0.0.1:8443/)"
# -brief prints the protocol at connect time; the SSL-Session block only appears once a
# ticket arrived, which OpenSSL 3.0 (Ubuntu 24.04) does not wait for when stdin is closed.
check "tls 1.3 negotiated" "TLSv1.3" "$(echo | openssl s_client -connect 127.0.0.1:8443 -tls1_3 -brief 2>&1 | sed -n 's/^Protocol version: //p' | head -1)"
# A renegotiation the client starts on TLS 1.2 is refused (OpenSSL 3's default, held here so
# no option or library change turns it back on: each one would cost a handshake's CPU).
reneg=$( (echo R; sleep 1) | openssl s_client -tls1_2 -connect 127.0.0.1:8443 2>&1)  # captured: grep -q under pipefail would fail the pipe
check "tls 1.2: client-initiated renegotiation refused" "refused" "$(case "$reneg" in *"no renegotiation"*) echo refused ;; *) echo accepted ;; esac)"
check "no plain http on tls port" "000" "$(code http://127.0.0.1:8443/ 2>/dev/null)"
# ---- methods (B1): OPTIONS answered, others 405 with the location's Allow ----
check "OPTIONS /: 204 with Allow" "204 GET, HEAD, OPTIONS" "$(curl -sSi -X OPTIONS http://127.0.0.1:8080/ | tr -d '\r' | awk '/^HTTP/{s=$2} /^Allow:/{sub(/^Allow: /,""); a=$0} END{print s, a}')"
check "OPTIONS * (server-wide): 204" "HTTP/1.1 204 No Content" "$(printf 'OPTIONS * HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "OPTIONS: no body, keep-alive works" "204 200" "$(printf 'OPTIONS / HTTP/1.1\r\nHost: l\r\n\r\nGET / HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | awk '/^HTTP\/1.1/{printf "%s ", $2}' | sed 's/ $//')"
check "TRACE: 405" "405 GET, HEAD, OPTIONS" "$(curl -sSi -X TRACE http://127.0.0.1:8080/ | tr -d '\r' | awk '/^HTTP/{s=$2} /^Allow:/{sub(/^Allow: /,""); a=$0} END{print s, a}')"
check "DELETE: 405 with Allow" "405 GET, HEAD, OPTIONS" "$(curl -sSi -X DELETE http://127.0.0.1:8080/style.css | tr -d '\r' | awk '/^HTTP/{s=$2} /^Allow:/{sub(/^Allow: /,""); a=$0} END{print s, a}')"
check "PUT with body: 405, connection reused" "405 200" "$(printf 'PUT /x HTTP/1.1\r\nHost: l\r\nContent-Length: 2\r\n\r\nhiGET / HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | awk '/^HTTP\/1.1/{printf "%s ", $2}' | sed 's/ $//')"
check "unknown method: 405" "405" "$(code -X PURGE http://127.0.0.1:8080/)"
check "location methods: OPTIONS refused where narrowed" "405 GET, HEAD" "$(curl -sSi -X OPTIONS http://127.0.0.1:8080/readonly/ | tr -d '\r' | awk '/^HTTP/{s=$2} /^Allow:/{sub(/^Allow: /,""); a=$0} END{print s, a}')"
check "location methods: GET still served" "sub index" "$(curl -sS http://127.0.0.1:8080/readonly/ | sed 's/<[^>]*>//g')"
BIGMD5=$(python3 -c "import hashlib,sys; print(hashlib.md5(b'0123456789abcdef'*196608).hexdigest())")
# ---- FastCGI (C1): php-fpm behind /php/ (buffered), /phpstream/ (streaming), a .php suffix location ----
if [ -n "$FPM_PID" ]; then
check "php: index via directory URI" "index ok" "$(curl -sS http://127.0.0.1:8080/php/)"
check "php: status and content type" "200 text/html; charset=UTF-8" "$(curl -sSi http://127.0.0.1:8080/php/ | tr -d '\r' | awk '/^HTTP/{s=$2} tolower($0) ~ /^content-type:/{sub(/^[Cc]ontent-[Tt]ype: /,""); c=$0} END{print s, c}')"
P=$(curl -sS -H 'X-Test: yes' 'http://127.0.0.1:8080/php/params.php?a=1&b=2')
# A browser sends one cookie field per pair over HTTP/2 (RFC 9113 8.2.3); PHP gets them in
# one HTTP_COOKIE, "; " between, in order (2026-09-27 report: only the first arrived).
check "php: HTTP/2 cookie fields reach HTTP_COOKIE joined, in order; two HTTP/1.1 Cookie lines too" '"HTTP_COOKIE":"a=1; b=2; c=3" "HTTP_COOKIE":"a=1; b=2"' "$(command curl -sS --http2-prior-knowledge -H 'cookie: a=1' -H 'cookie: b=2' -H 'cookie: c=3' http://127.0.0.1:8080/php/params.php | grep -o '"HTTP_COOKIE":"[^"]*"') $(curl -sS -H 'Cookie: a=1' -H 'Cookie: b=2' http://127.0.0.1:8080/php/params.php | grep -o '"HTTP_COOKIE":"[^"]*"')"
check "php: QUERY_STRING" "yes" "$(echo "$P" | grep -q '"QUERY_STRING":"a=1&b=2"' && echo yes)"
check "php: SCRIPT_FILENAME under the alias" "yes" "$(echo "$P" | grep -q "\"SCRIPT_FILENAME\":\"$ROOT/tests/php/params.php\"" && echo yes)"
check "php: REMOTE_ADDR and SERVER_PORT" "yes" "$(echo "$P" | grep -q '"REMOTE_ADDR":"127.0.0.1"' && echo "$P" | grep -q '"SERVER_PORT":"8080"' && echo yes)"
check "php: HTTP_ header passed" "yes" "$(echo "$P" | grep -q '"HTTP_X_TEST":"yes"' && echo yes)"
# PHP makes a '_' of a '.' as of a '-': X.Real.IP was HTTP_X_REAL_IP, and first when a proxy's own field came behind it.
check "php: a field with a dot or an underscore in its name is not passed, its dashed name is" '"HTTP_X_REAL_IP":"192.0.2.7"' \
  "$(curl -sS -H 'X.Real.IP: 10.0.0.1' -H 'X_Real_IP: 10.0.0.2' -H 'X-Real-IP: 192.0.2.7' -H 'Client.IP: 10.0.0.3' http://127.0.0.1:8080/php/params.php | grep -o -E '"HTTP_(X_REAL|CLIENT)[^,}]*' | paste -sd' ')"
check "php: SERVER_NAME from the site" "yes" "$(echo "$P" | grep -q '"SERVER_NAME":"localhost"' && echo yes)"
check "php: no HTTPS on plain" "yes" "$(echo "$P" | grep -qv '"HTTPS"' && echo yes)"
check "php: HTTPS=on over TLS" "yes" "$(curl -sSk https://127.0.0.1:8443/php/params.php | grep -q '"HTTPS":"on"' && echo yes)"
# An exact rule covers the script that runs (the alpha.58 report, finding 1): /php/headers.php with
# path info runs headers.php, and /php/ runs the location's index, /php/index.php; until alpha.59 the
# rule judged only the literal path, so both ran for any client. Another script with path info still
# runs, with its PATH_INFO.
check "exact rule on a PHP script: the script, its path-info forms and the directory whose index it is are refused; another script with path info runs" \
  "403 403 403 403 200 /extra" \
  "$(for u in /php/headers.php /php/headers.php/extra /php/headers.php/ /php/; do curl -sSk -o /dev/null -w '%{http_code} ' https://127.0.0.1:8443$u; done)$(curl -sSk -o bench/tmp/pi.json -w '%{http_code}' https://127.0.0.1:8443/php/params.php/extra) $(python3 -c 'import json; print(json.load(open("bench/tmp/pi.json")).get("PATH_INFO"))')"
check "php: OPTIONS reaches the application" "yes" "$(curl -sS -X OPTIONS http://127.0.0.1:8080/php/params.php | grep -q '"REQUEST_METHOD":"OPTIONS"' && echo yes)"
check "php: TRACE still 405" "405" "$(code -X TRACE http://127.0.0.1:8080/php/params.php)"
check "php: POST form body" "7 $(printf 'a=1&b=2' | md5sum | cut -d' ' -f1) a=1&b=2" "$(curl -sS -d 'a=1&b=2' http://127.0.0.1:8080/php/post.php)"
head -c 600000 /dev/urandom > bench/tmp/big-post.bin
check "php: large POST body spilled to a temp file, intact" "600000 $(md5sum < bench/tmp/big-post.bin | cut -d' ' -f1) " "$(curl -sS -H 'Content-Type: application/octet-stream' --data-binary @bench/tmp/big-post.bin http://127.0.0.1:8080/php/post.php)"
check "php: request fields intact after a body that arrives late (Expect)" "yes" "$(curl -sS -H 'Expect: 100-continue' -d 'a=1' 'http://127.0.0.1:8080/php/params.php?late=1' | grep -q '"REQUEST_URI":"/php/params.php?late=1"' && echo yes)"
check "php: request fields intact after a body larger than the head buffer" "yes" "$(curl -sS -H 'Content-Type: application/octet-stream' --data-binary @bench/tmp/big-post.bin 'http://127.0.0.1:8080/php/params.php?big=1' | grep -q '"REQUEST_URI":"/php/params.php?big=1"' && echo yes)"
check "php: chunked request body" "7 $(printf 'a=1&b=2' | md5sum | cut -d' ' -f1) a=1&b=2" "$(curl -sS -H 'Transfer-Encoding: chunked' -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=1&b=2' http://127.0.0.1:8080/php/post.php)"
H=$(curl -sSi http://127.0.0.1:8080/php/headers.php | tr -d '\r')
check "php: Status from the script" "201" "$(echo "$H" | awk '/^HTTP/{print $2}')"
check "php: custom and repeated headers passed through" "2 1" "$(echo "$H" | grep -c '^Set-Cookie: ') $(echo "$H" | grep -c '^X-Custom: v')"
check "php: Location alone means 302" "302 /php/index.php" "$(curl -sSi http://127.0.0.1:8080/php/redirect.php | tr -d '\r' | awk '/^HTTP/{s=$2} /^Location:/{l=$2} END{print s, l}')"
check "php: http_response_code(404) with body" "404 custom 404" "$(curl -sS -w ' %{http_code}' http://127.0.0.1:8080/php/status404.php | awk '{print $NF, $1, $2}')"
check "php: 3 MB response spilled to a temp file, intact" "$BIGMD5 3145728" "$(curl -sS -o bench/tmp/big.out -w '%{size_download}' http://127.0.0.1:8080/php/big.php | (read n; echo "$(md5sum < bench/tmp/big.out | cut -d' ' -f1) $n"))"
check "php: HEAD answered without a body" "200 0" "$(curl -sSI -o /dev/null -w '%{http_code} %{size_download}' http://127.0.0.1:8080/php/big.php)"
# php-fpm runs a script for a HEAD and sends its headers alone, so the collected body is empty and
# its length is not the GET's: a HEAD carries no Content-Length unless the script sent one (RFC 9110
# 8.6; nginx sends none), over HTTP/1.1 and HTTP/2 alike. Until 2026-10-30 every HEAD to a PHP site
# said Content-Length: 0.
cl() { tr -d '\r' | awk 'tolower($1)=="content-length:"{l=$2} END{print (l=="")?"-":l}'; }  # "0" is a value: compare the string
check "php: a HEAD carries no Content-Length the script did not send, over h1 and h2; a script's own passes through, with no body" "- - 200 12345 0" \
  "$(curl -sSI http://127.0.0.1:8080/php/big.php | cl) $(curl -sSk --http2 -I https://127.0.0.1:8443/php/big.php | cl) $(curl -sSI -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/php/length.php) $(curl -sSI http://127.0.0.1:8080/php/length.php | cl) $(curl -sSI -o /dev/null -w '%{size_download}' http://127.0.0.1:8080/php/length.php)"
check "php: streaming location sends chunked" "yes" "$(curl -sSi http://127.0.0.1:8080/phpstream/stream.php | tr -d '\r' | grep -q '^Transfer-Encoding: chunked' && echo yes)"
check "php: streaming body intact" "chunk0 chunk1 chunk2 chunk3 chunk4" "$(curl -sS http://127.0.0.1:8080/phpstream/stream.php | tr '\n' ' ' | sed 's/ $//')"
check "php: streamed, a script's surplus past its Content-Length is dropped, and logged as for a whole answer" "xxxxx yes" \
  "$(curl -sS --max-time 5 'http://127.0.0.1:8080/phpstream/wronglen.php?d=5&n=600000&flush=1') $(sleep 0.8; grep -q 'wronglen.php: the script declared Content-Length 5 and sent 600000 bytes; the answer was cut to 5' bench/tmp/error.log && echo yes)"
check "php: streamed Content-Length enforced: surplus cut, connection reusable" "xxxxxHTTP/1.1 200 OK" "$(printf 'GET /phpstream/wronglen.php?m=long HTTP/1.1\r\nHost: l\r\n\r\nGET / HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | tr -d '\r' | grep -o 'x\+HTTP/1.1 200 OK')"
# A script's own Content-Length holds its answer, buffered or streamed (0.1.0-alpha.149, nginx's rule
# since 1.19.1; the alpha.148 report's F4: a buffering location sent the length it counted, so a script
# that died mid-download reached the client as a complete file). Whole and shorter: a 502 with both
# lengths in the error log; longer: cut to it, with a warning; streamed past its head and short: the
# body cut (the connection closed) and the failure's line naming both lengths. A HEAD keeps the length.
check "php: a buffered script's Content-Length holds: shorter is a 502, longer is cut to it; a HEAD keeps it; the error log names both lengths" "502 200 5 xxxxx 200 100 yes yes" \
  "$(code http://127.0.0.1:8080/php/wronglen.php?m=short) $(curl -sS -o /dev/null -w '%{http_code} %{size_download}' 'http://127.0.0.1:8080/php/wronglen.php?m=long') $(curl -sS 'http://127.0.0.1:8080/php/wronglen.php?m=long') $(curl -sSI -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/php/wronglen.php?m=short) $(curl -sSI http://127.0.0.1:8080/php/wronglen.php?m=short | cl) $(grep -q 'short_body for .*wronglen.php: the script declared Content-Length 100 and sent 5 bytes' bench/tmp/error.log && echo yes) $(grep -q 'wronglen.php: the script declared Content-Length 5 and sent 100 bytes; the answer was cut to 5' bench/tmp/error.log && echo yes)"
check "php: the same past the temp-file spill (3 MB declared, 2.5 MB sent: 502; the reverse: 2.5 MB)" "502 200 2500000" \
  "$(code 'http://127.0.0.1:8080/php/wronglen.php?d=3000000&n=2500000') $(curl -sS -o /dev/null -w '%{http_code} %{size_download}' 'http://127.0.0.1:8080/php/wronglen.php?d=2500000&n=3000000')"
check "php: streaming, a whole answer short of its length is a 502 as a buffered one is; one whose head went first is cut (curl 18), the error log naming both lengths" "502 18 yes" \
  "$(code http://127.0.0.1:8080/phpstream/wronglen.php?m=short) $(curl -s -o /dev/null --max-time 5 'http://127.0.0.1:8080/phpstream/wronglen.php?d=400000&n=300000&flush=1'; echo $?) $(sleep 0.3; grep -q 'cut mid-stream: fastcgi .* short_body after 300000 bytes of the answer: the script declared Content-Length 400000 and sent 300000 bytes' bench/tmp/error.log && echo yes)"
check "php: temp-file cap switches to streaming, body intact" "$BIGMD5 chunked" "$(curl -sS http://127.0.0.1:8080/phpcap/big.php -o bench/tmp/cap.out -D bench/tmp/cap.hdr; md5sum < bench/tmp/cap.out | cut -d' ' -f1) $(grep -qi '^Transfer-Encoding: chunked' bench/tmp/cap.hdr && echo chunked)"
check "php: Proxy header never forwarded (httpoxy)" "yes" "$(curl -sS -H 'Proxy: http://evil.example/' http://127.0.0.1:8080/php/params.php | grep -qv 'HTTP_PROXY' && echo yes)"
check "php: repeated header joined" "yes" "$(curl -sS -H 'X-Dup: a' -H 'X-Dup: b' http://127.0.0.1:8080/php/params.php | grep -q '"HTTP_X_DUP":"a, b"' && echo yes)"
check "php: read_timeout gives 504" "504" "$(code 'http://127.0.0.1:8080/phpslow/slow.php?s=2')"
check "php: timeout reason in the error log" "yes" "$(grep -q 'read_timeout' bench/tmp/error.log && echo yes)"
check "php: missing script is 404 before fpm" "404" "$(code http://127.0.0.1:8080/php/missing.php)"
check "php: fatal error gives PHP's 500" "500" "$(code http://127.0.0.1:8080/php/fatal.php)"
check "php: stderr of the fatal error logged" "yes" "$(grep -q 'undefined_function_xyz' bench/tmp/error.log && echo yes)"
check "php: keep-alive reuse across requests" "index okindex okindex ok" "$(curl -sS http://127.0.0.1:8080/php/ http://127.0.0.1:8080/php/ http://127.0.0.1:8080/php/)"
PI=$(curl -sS 'http://127.0.0.1:8080/php/params.php/extra/path?q=1')
check "php: PATH_INFO split off the script" "yes" "$(echo "$PI" | grep -q '"SCRIPT_NAME":"/php/params.php"' && echo "$PI" | grep -q '"PATH_INFO":"/extra/path"' && echo yes)"
check "php: PATH_TRANSLATED and REQUEST_URI keep the whole path" "yes" "$(echo "$PI" | grep -q "\"PATH_TRANSLATED\":\"$ROOT/tests/php/extra/path\"" && echo "$PI" | grep -q '"REQUEST_URI":"/php/params.php/extra/path?q=1"' && echo yes)"
check "php: REDIRECT_STATUS present" "yes" "$(echo "$PI" | grep -q '"REDIRECT_STATUS":"200"' && echo yes)"
FW=$(curl -sS -H 'X-Forwarded-For: 203.0.113.9, 127.0.0.1' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/php/params.php)
check "php: trusted proxy: REMOTE_ADDR from X-Forwarded-For" "yes" "$(echo "$FW" | grep -q '"REMOTE_ADDR":"203.0.113.9"' && echo yes)"
check "php: trusted proxy: HTTPS from X-Forwarded-Proto" "yes" "$(echo "$FW" | grep -q '"HTTPS":"on"' && echo yes)"
# Several X-Forwarded-For lines are one list, walked from the end of the last line (2026-10-07):
# a client's own line first and the trusted proxy's line last, the proxy's hop is the client,
# over HTTP/1 and HTTP/2 alike; a client's earlier "https" does not survive the proxy's "http".
check "php: trusted proxy: two X-Forwarded-For lines, the last one decides (h1, h2); two X-Forwarded-Proto lines, the last one decides" "203.0.113.20 203.0.113.20 no" "$(curl -sS -H 'X-Forwarded-For: 10.66.66.66' -H 'X-Forwarded-For: 203.0.113.20' http://127.0.0.1:8080/php/params.php | grep -o '"REMOTE_ADDR":"[^"]*"' | cut -d'"' -f4) $(command curl -sS --http2-prior-knowledge -H 'X-Forwarded-For: 10.66.66.66' -H 'X-Forwarded-For: 203.0.113.20' http://127.0.0.1:8080/php/params.php | grep -o '"REMOTE_ADDR":"[^"]*"' | cut -d'"' -f4) $(curl -sS -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-Proto: http' http://127.0.0.1:8080/php/params.php | grep -q '"HTTPS":"on"' && echo yes || echo no)"
check "php: forwarded headers still passed as HTTP_" "yes" "$(echo "$FW" | grep -q '"HTTP_X_FORWARDED_FOR"' || echo "$FW" | grep -q 'X_FORWARDED' || curl -sS -H 'X-Forwarded-For: 1.2.3.4' http://127.0.0.1:8080/php/params.php | grep -q '"REMOTE_ADDR":"1.2.3.4"' && echo yes)"
else
  echo "skip php-fpm checks (php-fpm not installed)"
fi
# A location of the site's own serves no script's source (alpha.163): where only some .php run, the
# preset's .php routing ends with a suffix location that answers 404 (handler = "deny"), as a managed
# site's entry_points do. Before, only the preset's own locations refused .php.
docs_check() {  # docs_check NAME BASE_URL DIRECTORY: a script and a text file below the site's /docs/
  mkdir -p "$3/docs"
  printf '<?php echo "docs script ran";' > "$3/docs/x.php"; printf 'doc' > "$3/docs/a.txt"
  check "$1: a .php below a location the site wrote is 404, never run, never sent as source; its other files are served" "404 no-run 200 doc" \
    "$(code $2/docs/x.php) $(curl -sS $2/docs/x.php | grep -q 'docs script ran\|<?php' && echo LEAK || echo no-run) $(code $2/docs/a.txt) $(curl -sS $2/docs/a.txt)"
  # What the preset refuses it refuses there too (2026-12-22): its endings were its own locations' alone, so a
  # dump, a backup of a script or a log below a location the site wrote was served as it stands.
  for f in dump.sql debug.log x.php.bak x.inc x.phtml; do printf 'DOCS-CANARY' > "$3/docs/$f"; done
  check "$1: a dump, a log, a backup and PHP's other spellings below a location the site wrote are 404, nothing leaked" "404 404 404 404 404 0" \
    "$(for f in dump.sql debug.log x.php.bak x.inc x.phtml; do code $2/docs/$f; echo -n ' '; done)$(for f in dump.sql debug.log x.php.bak x.inc x.phtml; do curl -sS $2/docs/$f; done | grep -c DOCS-CANARY)"
  rm -rf "$3/docs"
}
# patterns_check NAME BASE_URL SITE: every pattern site_show lists as the preset's refuses a path made from it
# (a star some letters, "**" two directories, a name without '/' in a directory), and a directory's bare name.
patterns_check() {
  check "$1: every pattern site-show lists as the preset's answers 404 for a path it names, a directory's bare name too" "yes" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/sites/$3 | python3 -c '
import json,sys,urllib.request,urllib.error
pats=json.load(sys.stdin).get("refuse_preset", [])
bad=[]
for p in pats:
    path=p.replace("**/","a/b/").replace("*","x")
    if not path.startswith("/"): path="/some/dir/"+path
    for ask in ([path, path[:-1], path+"y/z"] if path.endswith("/") else [path, path.upper()]):
        try: c=urllib.request.urlopen(sys.argv[1]+ask).status
        except urllib.error.HTTPError as e: c=e.code
        if c!=404: bad.append((ask,c))
print("yes" if len(pats)>20 and not bad else (len(pats), bad), end="")' $2)"
}
# ---- presets (C3): app = "laravel" ----
if [ -n "$FPM_PID" ]; then
check "laravel: any route reaches the front controller" "laravel /some/route?x=1 /index.php -" "$(curl -sS 'http://127.0.0.1:8090/some/route?x=1')"
check "laravel: root goes to index.php" "laravel / /index.php -" "$(curl -sS http://127.0.0.1:8090/)"
check "laravel: static asset served from public/ with immutable caching" "console.log(\"app\"); public, max-age=31536000, immutable" "$(curl -sS http://127.0.0.1:8090/build/app.js | tr -d '\n') $(curl -sSI http://127.0.0.1:8090/build/app.js | tr -d '\r' | awk '/^Cache-Control:/{sub(/^Cache-Control: /,""); print}')"
# A file still being written (2026-10-22): an in-place `npm run build` writes into public/build while it
# is served. Fresh from its writer (modified in this second or the one before) a file is served once with
# no-store and not cached, so neither agensio's cache nor a browser keeps a partial copy for the year
# the location gives built assets; settled, it gets that lifetime. A twin still being written is
# passed over until it settles.
fieldof() { tr -d '\r' | awk -v f="$1" 'tolower($0) ~ "^"f":" {sub(/^[^:]*: */, ""); v=$0} END {print (v == "" ? "-" : v)}'; }
printf 'console.log("fresh");' > tests/laravel/public/build/fresh.js
printf 'console.log("twin");' > tests/laravel/public/build/tw.js; touch -d '-1 hour' tests/laravel/public/build/tw.js
printf 'not-really-brotli' > tests/laravel/public/build/tw.js.br
check "laravel: a built file still being written is served with no-store, its twin passed over; settled, the year and the twin" \
  "no-store - | public, max-age=31536000, immutable br" \
  "$(curl -sS -D - -o /dev/null http://127.0.0.1:8090/build/fresh.js | fieldof cache-control) $(curl -sS -D - -o /dev/null -H 'Accept-Encoding: br' http://127.0.0.1:8090/build/tw.js | fieldof content-encoding) | $(sleep 2.2; curl -sS -D - -o /dev/null http://127.0.0.1:8090/build/fresh.js | fieldof cache-control) $(curl -sS -D - -o /dev/null -H 'Accept-Encoding: br' http://127.0.0.1:8090/build/tw.js | fieldof content-encoding)"
rm -f tests/laravel/public/build/fresh.js tests/laravel/public/build/tw.js tests/laravel/public/build/tw.js.br
check "laravel: dotfiles in public/ hidden" "404" "$(code http://127.0.0.1:8090/.env)"
check "laravel: project files outside public/ unreachable" "400" "$(code --path-as-is 'http://127.0.0.1:8090/../.env')"
check "laravel: a .php that does not exist is refused, not routed" "404" "$(code http://127.0.0.1:8090/anything.php)"
# The regression: a second .php under public/ was served as a download with its source.
check "laravel: an existing second .php is refused (404), never executed, never disclosed" "404 no-source" "$(code http://127.0.0.1:8090/admin.php) $(curl -sS http://127.0.0.1:8090/admin.php | grep -q '<?php\|hunter2\|second-entry' && echo LEAK || echo no-source)"
# The front controller's exact location takes its path-info form itself (2026-10-22), as Laravel's own
# nginx configuration does; before, the path went round try_files and arrived without PATH_INFO.
docs_check laravel http://127.0.0.1:8090 tests/laravel/public
check "laravel: /index.php/extra runs the front controller with PATH_INFO /extra" "laravel /index.php/extra /index.php /extra" "$(curl -sS 'http://127.0.0.1:8090/index.php/extra')"
shield_check "laravel build/" http://127.0.0.1:8090/build tests/laravel/public/build
shield_check "laravel root" http://127.0.0.1:8090 tests/laravel/public
fi
"$BIN" -t --explain -c bench/tmp/agensio-test.toml > bench/tmp/explain.out 2>bench/tmp/explain.err
check "explain: preset expansion is printed" "yes" "$(grep -q '# from preset:laravel' bench/tmp/explain.out && echo yes)"
check "explain: -t reports OK" "yes" "$("$BIN" -t -c bench/tmp/agensio-test.toml 2>/dev/null | grep -q 'is OK' && echo yes)"
# ---- http = "redirect" on a plain site (docs/redirects.md 2.4) and a fixed prefix ----
R=http://127.0.0.1:8092
check "redirect: 308 to https on the same host, port dropped, query kept" "308 https://redir.test/a/b?x=1" "$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: redir.test:8092' "$R/a/b?x=1")"
check "redirect: a domain that moved, a rule from / to a host with a port, keeps the path and query" "301 https://secure.test:8443/p?q" "$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: fixed.test' "$R/p?q")"
check "redirect: POST is redirected too, method kept (308), HEAD has no body" "308 308 0" "$(curl -sS -o /dev/null -w '%{http_code} ' -X POST -d a=b "$R/x" -H 'Host: redir.test')$(curl -sS -I -o /dev/null -w '%{http_code} %{size_download}' "$R/x" -H 'Host: redir.test')"
check "redirect: HTTP/1.0 without Host uses the site's name" "https://redir.test/y" "$(printf 'GET /y HTTP/1.0\r\n\r\n' | ncq 127.0.0.1 8092 | tr -d '\r' | awk '/^Location:/{print $2}')"
check "redirect: an unknown ACME token is answered from the site's files (404), not redirected" "404" "$(code -H 'Host: redir.test' "$R/.well-known/acme-challenge/nothing")"
check "redirect: keep-alive survives" "308 1 308 0" "$(curl -sS -o /dev/null -o /dev/null -w '%{http_code} %{num_connects} ' -H 'Host: redir.test' "$R/1" "$R/2" | sed 's/ $//')"
check "redirect: a listed name is kept a day, a name only the catch-all took is never stored and written as sent" \
  "max-age=86400 308 https://Other.Test/z no-store" \
  "$(curl -sS -D - -o /dev/null -H 'Host: REDIR.test' "$R/z" | tr -d '\r' | grep -i '^cache-control:' | sed 's/^[^:]*: //') $(curl -sS -D - -o /dev/null -H 'Host: Other.Test' "$R/z" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} tolower($1)=="cache-control:"{k=$2} END{print c, l, k}')"
check "redirect: what a trusted proxy marks https is served, what it marks http is redirected" "200 308" "$(code -H 'Host: redir.test' -H 'X-Forwarded-Proto: https' "$R/") $(code -H 'Host: redir.test' -H 'X-Forwarded-Proto: http' "$R/")"

# ---- control socket (F0/F1): status as the server's own user, roles, JSON errors ----
CS=bench/tmp/control.sock
# A change that waits for a person's approval is approved here with a fresh approver's code and its own
# answer handed back (tests/approve-lib.sh), so the checks below read what the change did.
source "$(dirname "$0")/approve-lib.sh"; GATED_REPLY=bench/tmp/ctl-reply.json; gated_setup "$BIN" bench/tmp/agensio-test.toml $CS
ctl() { gated "$BIN" ctl "$@"; }
check "control: status answers JSON with our role" "yes" "$(curl -sS --unix-socket $CS http://control/v1/status | grep -q '"version":"' && curl -sS --unix-socket $CS http://control/v1/status | grep -q '"role":"admin"' && echo yes)"
check "control: status lists the sites and listeners" "yes" "$(curl -sS --unix-socket $CS http://control/v1/status | grep -q '"listeners":\[{"address":"127.0.0.1:8080"' && echo yes)"
# What the build serves (2026-10-22): status's protocols from the build and the OpenSSL loaded; this
# build's HTTP/3 as the probe above found it, and no http3_package_available finding either way here
# (a build with HTTP/3, or a system whose OpenSSL has no QUIC API).
check "control: status says what this build serves and with which OpenSSL; health suggests no other package" \
  "$([ "$H3" = 1 ] && echo 'h1 h2c h2 h3 True OpenSSL -' || echo 'h1 h2c h2 False OpenSSL why') none" \
  "$(curl -sS --unix-socket $CS http://control/v1/status | python3 -c 'import json,sys; p=json.load(sys.stdin)["protocols"]; print(" ".join(p["supported"]), p["h3"], p["openssl"].split()[0], "why" if p.get("h3_unavailable") else "-")') $(curl -sS --unix-socket $CS http://control/v1/health | grep -q http3_package_available && echo shown || echo none)"
# HTTP/3 datagrams the sockets did not take (alpha.143): counted per worker, none on this quiet suite.
check "control: status counts the HTTP/3 datagrams the sockets did not take" "0" \
  "$(curl -sS --unix-socket $CS http://control/v1/status | python3 -c 'import json,sys; v=json.load(sys.stdin).get("h3_datagrams_dropped"); print(int(v) if isinstance(v, (int, float)) else "missing")')"
check "control: unknown command is a JSON 404" '404 {"error":"unknown command","path":"/v1/nothing"}' "$(curl -sS -o /dev/null -w '%{http_code} ' --unix-socket $CS http://control/v1/nothing)$(curl -sS --unix-socket $CS http://control/v1/nothing | tr -d '\n')"
check "control: POST to a read command is 405 with Allow" "405 GET, HEAD" "$(curl -sSi -X POST --unix-socket $CS http://control/v1/status | tr -d '\r' | awk 'NR==1{c=$2} /^Allow:/{a=$2" "$3} END{print c" "a}')"
check "control: agensio ctl status uses the socket" "0 yes" "$(ctl status --socket $CS > bench/tmp/ctl.out; echo -n "$? "; grep -q '"pid":' bench/tmp/ctl.out && echo yes)"
check "control: sites lists every site with its tls mode" "yes" "$(curl -sS --unix-socket $CS http://control/v1/sites | grep -q '"server_name":\["laravel.test"\]' && echo yes)"
check "control: site shows the preset's locations" "yes" "$(curl -sS --unix-socket $CS http://control/v1/sites/laravel.test | grep -q '"path":"/index.php".*"handler":"fastcgi".*"from":"preset:laravel"' && echo yes)"
check "control: unknown site is a 404" "404" "$(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS http://control/v1/sites/nope.test)"
check "control: validate reads the file on disk" "yes" "$(curl -sS --unix-socket $CS http://control/v1/config/validate | grep -q '"ok":true' && echo yes)"
curl -sS -o /dev/null http://127.0.0.1:8080/control-probe-404 >/dev/null; sleep 1.2
check "control: logs finds the 404 just made; the catch-all writes into the server-wide log, so the line's source is access, never a site's name, and the sources list says who writes where; the site's own query says it shares the file" "yes access many yes access True" "$(curl -sS -o bench/tmp/logs.json --unix-socket $CS 'http://control/v1/logs?since=1m&status=4xx'; grep -q 'control-probe-404' bench/tmp/logs.json && echo yes) $(python3 -c 'import json; d=json.load(open("bench/tmp/logs.json")); l=[x for x in d["lines"] if "control-probe-404" in x["text"]][0]; s=[x for x in d["sources"] if x["file"].endswith("/bench/tmp/access.log")][0]; print(l["source"], "many" if len(s["sites"]) >= 3 else s["sites"], "yes" if all(x["source"] != "access" for x in d["sources"] if x["file"].endswith("loga.log")) else "no")') $(curl -sS --unix-socket $CS 'http://control/v1/logs?site=localhost&since=1m&status=4xx' | python3 -c 'import json,sys; d=json.load(sys.stdin); l=[x for x in d["lines"] if "control-probe-404" in x["text"]]; print(l[0]["source"] if l else "none", d.get("shared"))')"
# The status filter (alpha.72 report): "5xx" given explicitly, the documented default, filters as the
# default does (before, atoi read it as 5 and every 2xx and 4xx line came back as if it were an error);
# a value it does not know is refused with the forms, never guessed at.
below500() { python3 -c 'import json,sys; print(sum(1 for x in json.load(sys.stdin)["lines"] if 0 < x.get("status", 0) < 500))'; }
check "logs: an explicit status=5xx shows no line below 500, like the default; 4xx still finds the 404; an unknown status is a 400 naming the forms" "0 0 yes 400 yes" \
  "$(curl -sS --unix-socket $CS 'http://control/v1/logs?since=1h&status=5xx' | below500) $(curl -sS --unix-socket $CS 'http://control/v1/logs?since=1h' | below500) $(curl -sS --unix-socket $CS 'http://control/v1/logs?since=1h&status=4xx' | grep -q 'control-probe-404' && echo yes) $(curl -sS -o bench/tmp/ctl-reply.json -w '%{http_code}' --unix-socket $CS 'http://control/v1/logs?status=oops') $(grep -q 'another class such as 4xx' bench/tmp/ctl-reply.json && echo yes)"
check "control: presets catalogue comes from the preset table" "14 drupal yes" "$(curl -sS --unix-socket $CS http://control/v1/presets | python3 -c 'import json,sys; d=json.load(sys.stdin); p={x["app"]:x for x in d["presets"]}; print(len(p), "drupal" if "drupal" in p else "-", "yes" if "web/" in p["drupal"]["root"] and "*.theme" in p["drupal"]["refuse"] and "/wp-includes/**/*.php" in p["wordpress"]["refuse"] and p["laravel"]["php"].startswith("only /index.php") else "no")')"
check "control: health answers with findings" "yes" "$(curl -sS --unix-socket $CS http://control/v1/health | grep -q '"findings":\[' && echo yes)"
check "control: ctl logs and health through the client" "0 0" "$(ctl logs --since 5m --status all --socket $CS > /dev/null; echo -n "$? "; ctl health --socket $CS > /dev/null; echo $?)"
# Mutations (F3): confirm required, the decision form, create, update, disable, enable, delete, reload.
check "control: a mutation without confirm is 428" "428" "$(cpost /v1/reload '{}')"
check "control: reload through the socket" "200 yes" "$(cpost /v1/reload '{"confirm":true,"reason":"test"}') $(grep -q 'role=admin reload (test): ok' bench/tmp/audit.log && echo yes)"
check "control: site-create asks for the open decisions" "422 https root app user" "$(cpost /v1/sites '{"domain":"created.test","confirm":true}') $(grep -o '"field":"[a-z_]*"' bench/tmp/ctl-reply.json | cut -d'"' -f4 | tr '\n' ' ' | sed 's/ $//')"
check "control: site-create refuses a bad domain" "400" "$(cpost /v1/sites '{"domain":"Bad_Host","confirm":true}')"
check "control: dry_run lists every problem at once and writes nothing" "200 root_missing yes no" "$(cpost /v1/sites "{\"domain\":\"dry.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/nothere/web\",\"listen_plain\":\"127.0.0.1:8094\",\"dry_run\":true,\"confirm\":true}") $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(",".join(p["code"] for p in d["problems"]))') $(grep -q '"would_write":"# agensio:managed' bench/tmp/ctl-reply.json && echo yes) $([ -f bench/tmp/sites.d/dry.test.toml ] && echo yes || echo no)"
check "control: prerequisites come with codes and are all listed in one answer" "409 missing_account,root_missing" "$(cpost /v1/sites "{\"domain\":\"dry.test\",\"https\":\"none\",\"user\":\"nosuchuser\",\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/nothere/web\",\"listen_plain\":\"127.0.0.1:8094\",\"confirm\":true}") $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(",".join(p["code"] for p in d["problems"]))')"
check "control: the string \"null\" is not a user name; no command is generated" "400 yes no" "$(cpost /v1/sites '{"domain":"created.test","https":"none","app":"static","root":"/var/www/html","user":"null","confirm":true}') $(grep -q 'no_user: true' bench/tmp/ctl-reply.json && echo yes) $(grep -q 'useradd\|chown' bench/tmp/ctl-reply.json && echo yes || echo no)"
check "control: a shell metacharacter in root is refused before any command" "400 no" "$(cpost /v1/sites '{"domain":"created.test","https":"none","app":"static","user":null,"root":"/var/www/x;id","confirm":true}') $(grep -q 'chown' bench/tmp/ctl-reply.json && echo yes || echo no)"
check "control: no_user together with a user is refused" "400" "$(cpost /v1/sites '{"domain":"created.test","https":"none","app":"static","root":"/var/www/html","user":"web9","no_user":true,"confirm":true}')"
check "control: site-create names the root work still missing" "409 yes" "$(cpost /v1/sites "{\"domain\":\"created.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/nothere/web\",\"confirm\":true}") $(grep -q '"run_as_root":\["mkdir -p' bench/tmp/ctl-reply.json && echo yes)"
check "control: site-create writes the file, reloads, the site answers" "201 created" "$(cpost /v1/sites "{\"domain\":\"created.test\",\"aliases\":[\"www.created.test\"],\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/created.test/web\",\"listen_plain\":\"127.0.0.1:8094\",\"confirm\":true,\"reason\":\"test\"}") $(curl -sS -H 'Host: www.created.test' http://127.0.0.1:8094/)"
check "control: site-create warns that the new listener has no catch-all" "yes" "$(grep -q '"warnings":\["requests to 127.0.0.1:8094 with a Host this site does not list answer 421' bench/tmp/ctl-reply.json && echo yes)"
# A site on the server's addresses (no listen of its own): the warning names each address once (the alpha.132
# report, S3: the spec's empty field printed "requests to  with", once for listen_plain and once for listen_tls).
check "control: site-create on the server's addresses warns once per address, naming it" "yes" "$(cpost /v1/sites "{\"domain\":\"lsn.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/created.test/web\",\"dry_run\":true,\"confirm\":true}" > /dev/null; python3 -c 'import json; w=[x for x in json.load(open("bench/tmp/ctl-reply.json")).get("warnings", []) if "421" in x]; print("yes" if w and len(w) == len(set(w)) and not any("requests to  " in x for x in w) else w)')"
check "control: the managed file carries its spec and is listed by sites" "yes yes" "$(head -1 bench/tmp/sites.d/created.test.toml | grep -q '^# agensio:managed {"domain":"created.test"' && echo yes) $(curl -sS --unix-socket $CS http://control/v1/sites | grep -q '"server_name":\["created.test","www.created.test"\]' && echo yes)"
check "control: no_user: true on update is accepted and keeps the site without an account" "200 true" "$(cpost /v1/sites/created.test '{"no_user":true,"confirm":true}') $(python3 -c 'import json; print(str(json.load(open("bench/tmp/ctl-reply.json"))["spec"]["no_user"]).lower())')"
check "control: site-update adds an alias without re-asking decided fields" "200 created" "$(cpost /v1/sites/created.test '{"aliases":["www.created.test","m.created.test"],"confirm":true}') $(curl -sS -H 'Host: m.created.test' http://127.0.0.1:8094/)"
# Response headers on a managed site (alpha.94, docs/headers.md 6, the test host's request: a managed
# WordPress site could not carry them): site_update takes the rules whole, judged as the load judges
# them; the file carries them as tables; every answer gets them over the baseline; a refused rule
# leaves the file as it was; response_headers_baseline turns the baseline off; ctl's flags; site_show shows
# them; path_check names what the site does not send, to offer; the MCP tools take both fields.
ch() {  # path: created.test's fields of interest, "name=value" sorted
  curl -sS -D - -o /dev/null -H 'Host: created.test' "http://127.0.0.1:8094$1" | tr -d '\r' |
    awk -F': ' 'tolower($1) ~ /^(referrer-policy|x-content-type-options|x-frame-options|permissions-policy|cache-control|x-xss-protection|content-security-policy)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
}
MRP='referrer-policy=strict-origin-when-cross-origin'; MNS='x-content-type-options=nosniff'
check "managed response_headers: site_update takes the rules, the file carries them as tables, the page and a 404 get them over the baseline; the answer carries what the load noted" \
  "200 2 yes cache-control=no-cache|permissions-policy=camera=()|$MRP|$MNS|x-frame-options=SAMEORIGIN|x-xss-protection=1; mode=block ; $MRP|$MNS" \
  "$(cpost /v1/sites/created.test '{"response_headers":[{"path":"/","set":{"X-Frame-Options":"SAMEORIGIN","Permissions-Policy":"camera=()","X-XSS-Protection":"1; mode=block"}},{"path":"/embed/","remove":["X-Frame-Options","Permissions-Policy","X-XSS-Protection"]}],"confirm":true,"reason":"headers"}') $(grep -c '^\[\[site.response_headers\]\]$' bench/tmp/sites.d/created.test.toml) $(grep -q '"code":"header_xss_protection"' bench/tmp/ctl-reply.json && echo yes) $(ch /) ; $(ch /embed/gone)"
MSUM=$(md5sum < bench/tmp/sites.d/created.test.toml)
check "managed response_headers: a dry run carries what the load would note, the file as it was (the alpha.162 report's F4)" "200 True yes yes" \
  "$(cpost /v1/sites/created.test '{"response_headers":[{"path":"/","set":{"X-XSS-Protection":"1; mode=block"}}],"dry_run":true,"reason":"headers"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(d.get("ok"), "yes" if any(n.get("code") == "header_xss_protection" for n in d.get("response_header_notes") or []) else "no")') $([ "$(md5sum < bench/tmp/sites.d/created.test.toml)" = "$MSUM" ] && echo yes)"
check "managed response_headers: a rule the load refuses is refused with its reason, the file as it was" "400 yes yes" \
  "$(cpost /v1/sites/created.test '{"response_headers":[{"path":"/","set":{"Set-Cookie":"a=b"}}],"confirm":true,"reason":"headers"}') $(grep -q "cookies are the application's" bench/tmp/ctl-reply.json && echo yes) $([ "$(md5sum < bench/tmp/sites.d/created.test.toml)" = "$MSUM" ] && echo yes)"
check "managed response_headers_baseline: false turns the baseline off and keeps the rules, null brings it back" \
  "200 yes permissions-policy=camera=()|x-frame-options=SAMEORIGIN|x-xss-protection=1; mode=block ; 200 no cache-control=no-cache|permissions-policy=camera=()|$MRP|$MNS|x-frame-options=SAMEORIGIN|x-xss-protection=1; mode=block" \
  "$(cpost /v1/sites/created.test '{"response_headers_baseline":false,"confirm":true,"reason":"headers"}') $(grep -q '^response_headers_baseline = false' bench/tmp/sites.d/created.test.toml && echo yes || echo no) $(ch /) ; $(cpost /v1/sites/created.test '{"response_headers_baseline":null,"confirm":true,"reason":"headers"}') $(grep -q '^response_headers_baseline' bench/tmp/sites.d/created.test.toml && echo yes || echo no) $(ch /)"
check "managed response_headers: site_show shows the rules in the form site_update takes and the baseline's state" "2 / SAMEORIGIN true" \
  "$(curl -sS --unix-socket $CS http://control/v1/sites/created.test | python3 -c 'import json,sys; d=json.load(sys.stdin); r=d["response_headers"]; print(len(r), r[0]["path"], r[0]["set"]["X-Frame-Options"], str(d["response_headers_baseline"]).lower())')"
check "ctl site-update: --response-header and --response-header-remove replace the rules (one rule per path); --no-response-headers-baseline, --response-headers-baseline; --no-response-headers leaves the baseline" \
  "0 1 cache-control=no-cache|content-security-policy=default-src 'self'|$MRP|$MNS|x-frame-options=DENY ; content-security-policy=default-src 'self'|x-frame-options=DENY ; cache-control=no-cache|content-security-policy=default-src 'self'|$MRP|$MNS|x-frame-options=DENY ; 0 cache-control=no-cache|$MRP|$MNS" \
  "$(ctl site-update created.test --response-header "/ set X-Frame-Options=DENY" --response-header "/ default Content-Security-Policy=default-src 'self'" --response-header-remove "/ X-Powered-By" --yes --reason headers --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c '^\[\[site.response_headers\]\]$' bench/tmp/sites.d/created.test.toml) $(ch /) ; $(ctl site-update created.test --no-response-headers-baseline --yes --reason headers --socket $CS > /dev/null 2>&1; ch /) ; $(ctl site-update created.test --response-headers-baseline --yes --reason headers --socket $CS > /dev/null 2>&1; ch /) ; $(ctl site-update created.test --no-response-headers --yes --reason headers --socket $CS > /dev/null 2>&1; echo -n "$? "; ch /)"
# A cache lifetime needs when = "success", which no --response-header flag gives: ctl names the file that
# can (the test VPS's report on alpha.163, F8), on site-update and on path-check's preview; the site keeps its rules.
check "ctl: a --response-header rule refused for want of when = \"success\" names --response-headers-file (site-update and path-check), nothing changes" "1 yes 1 yes 0" \
  "$(ctl site-update created.test --response-header '/ set Cache-Control=public, max-age=60' --yes --reason headers --socket $CS > /dev/null 2> bench/tmp/f8.err; echo -n "$? "; grep -q -- '--response-headers-file (\[{"path": "/build/", "when": "success"' bench/tmp/f8.err && echo yes || echo no) $(ctl path-check created.test / --response-header '/ set Cache-Control=public, max-age=60' --socket $CS > /dev/null 2> bench/tmp/f8.err; echo -n "$? "; grep -q -- '--response-headers-file' bench/tmp/f8.err && echo yes || echo no) $(grep -c '^\[\[site.response_headers\]\]$' bench/tmp/sites.d/created.test.toml)"
printf 'body { color: #333; margin: 0 auto; }\n%.0s' $(seq 1 100) > bench/tmp/sites/created.test/web/big.css
mcg() {  # the Content-Encoding a gzip-only client gets for created.test's CSS, once the site's copy is made
  local e=""
  for _ in $(seq 1 30); do e=$(curl -sS -o /dev/null -D - -H 'Host: created.test' -H 'Accept-Encoding: gzip' http://127.0.0.1:8094/big.css | tr -d '\r' | sed -n 's/^[Cc]ontent-[Ee]ncoding: //p'); [ "$1" = "${e:-identity}" ] && break; sleep 0.1; done
  echo -n "${e:-identity}"
}
check "ctl site-update: --compression on with codings and an excluded path writes the site's own fields alone, site_show names them as its own, the CSS goes gzip; a bad value is refused; --compression-reset leaves the main file's (off)" \
  "0 1 enabled,exclude_paths,codings gzip 2 0 0 identity" \
  "$(ctl site-update created.test --compression on --compression-codings gzip --compression-exclude /private/ --yes --reason comp --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c '^response_compression = { enabled = true, exclude_paths = \["/private/"\], codings = \["gzip"\] }' bench/tmp/sites.d/created.test.toml) $(curl -sS --unix-socket $CS http://control/v1/sites/created.test | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)["response_compression"]["own"]))') $(mcg gzip) $(ctl site-update created.test --compression yes --yes --socket $CS > /dev/null 2>&1; echo -n "$?") $(ctl site-update created.test --compression-reset --yes --reason comp --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c '^response_compression' bench/tmp/sites.d/created.test.toml) $(mcg identity)"
check "path_check names the fields the site does not send, each with what it could break, for the agent to offer" "Content-Security-Policy Permissions-Policy X-Frame-Options yes" \
  "$(curl -sS --unix-socket $CS -G http://control/v1/sites/created.test/path --data-urlencode path=/ | python3 -c 'import json,sys; d=json.load(sys.stdin); o=d.get("response_headers_offer", []); print(" ".join(sorted(x["field"] for x in o)), "yes" if o and all(x.get("breaks") for x in o) else "no")')"
check "MCP site_create and site_update take response_headers and response_headers_baseline" "yes yes" "$(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
def has(name):
    props = tools.get(name, {}).get("inputSchema", {}).get("properties", {})
    return "yes" if "response_headers" in props and "response_headers_baseline" in props else "no"
print(has("site_create"), has("site_update"))
p.stdin.close(); p.wait()
PYT
)"
# An argument a tool does not list, or a field the control API does not read, is refused naming the
# nearest (the alpha.98 report: "public_archive" and the old "archives_accepted" were dropped, ok).
check "MCP refuses an unknown argument naming the nearest, nothing written; the control API refuses an unknown field the same way" "yes yes yes 400 yes no" "$(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def call(i, name, args):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    return r["result"].get("isError", False), " ".join(c["text"] for c in r["result"]["content"])
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}) + "\n"); p.stdin.flush()
p.stdout.readline()
e1, t1 = call(2, "site_update", {"name": "created.test", "public_archive": ["/db/"], "confirm": True, "reason": "t"})
e2, t2 = call(3, "site_update", {"name": "created.test", "archives_accepted": ["/db/"], "confirm": True, "reason": "t"})
e3, t3 = call(4, "health_check", {"verbose": True})
print("yes" if e1 and "did you mean 'public_archives'" in t1 and "Nothing was done" in t1 else t1[:200],
      "yes" if e2 and "unknown argument 'archives_accepted'" in t2 else t2[:200],
      "yes" if e3 and "unknown argument 'verbose'" in t3 else t3[:200])
p.stdin.close(); p.wait()
PYT
) $(curl -sS -o bench/tmp/unknown-field.json -w '%{http_code}' --unix-socket $CS -X POST -d '{"public_archive":["/db/"],"confirm":true,"reason":"t"}' http://control/v1/sites/created.test) $(grep -q "unknown field 'public_archive' (did you mean 'public_archives'?)" bench/tmp/unknown-field.json && echo yes || echo no) $(grep -q '^public_archives' bench/tmp/sites.d/created.test.toml && echo yes || echo no)"
# A bridge left running across an upgrade (the alpha.148 report's note: a bridge on alpha.146 refused
# stream_paths, its note on the versions unseen): against a server of another version every tool answer
# carries the note first in its structured answer, and an argument the bridge refuses itself asks the
# server's version and carries it too (0.1.0-alpha.149; tests/mcp-version-note.py, a fake control socket).
check "MCP: a bridge facing a server of another version puts the note first in every answer, and in its own refusal of an unknown argument" "first bridge note yes text yes refused yes" \
  "$(timeout 30 tests/mcp-version-note.py "$BIN" bench/tmp/mcpnote 2>&1)"
# A dump on a static site is downloadable as it stands (the alpha.96 report: health said nothing about
# it): health names it with its path as served, a zip there is a download and is not named, and
# public_archives through site-update records it as served on purpose; cleared, it is named again.
W=bench/tmp/sites/created.test/web
mkdir -p $W/db; printf "INSERT INTO users VALUES (1,'admin','x');\n" > $W/db/dump.sql; echo PK > $W/site.zip
aih() {  # created.test's archives_in_root finding: the count it names and whether it gives the served path, or none
  curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="archives_in_root" and x["site"]=="created.test"]; print((f[0]["message"].split()[0] + (" served-as" if "served as they stand" in f[0]["message"] and "(served as /db/dump.sql," in f[0]["message"] else " ?")) if f else "none")'
}
check "health: a dump on a static site is named, served as it stands, a zip there not; public_archives through site-update accepts it, --no-public-archives names it again" \
  "200 1 served-as ; 0 yes none ; 0 1 served-as" \
  "$(code -H 'Host: created.test' http://127.0.0.1:8094/db/dump.sql) $(aih) ; $(ctl site-update created.test --public-archive /db/ --socket $CS --yes --reason "published" > /dev/null; echo -n "$? "; grep -q '^public_archives = \["/db/"\]' bench/tmp/sites.d/created.test.toml && echo -n "yes " || echo -n "no "; aih) ; $(ctl site-update created.test --no-public-archives --socket $CS --yes --reason "unpublished" > /dev/null; echo -n "$? "; aih)"
rm -rf $W/db $W/site.zip
check "control: a hand-written site cannot be updated" "409" "$(cpost /v1/sites/laravel.test '{"aliases":["x.test"],"confirm":true}')"
check "control: site-disable stops serving, keeps the file" "200 000 yes" "$(cpost /v1/sites/created.test/disable '{"confirm":true}') $(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:8094/ 2>/dev/null) $([ -f bench/tmp/sites.d/created.test.toml.disabled ] && echo yes)"
check "control: site-enable brings it back" "200 created" "$(cpost /v1/sites/created.test/enable '{"confirm":true}') $(curl -sS -H 'Host: created.test' http://127.0.0.1:8094/)"
check "control: cert-renew on a site without automatic TLS is refused" "409" "$(cpost /v1/sites/created.test/renew '{"confirm":true}')"
check "control: site-delete keeps a .bak and reloads" "200 yes 000" "$(cpost /v1/sites/created.test/delete '{"confirm":true}') $([ -f bench/tmp/sites.d/created.test.toml.bak ] && [ ! -f bench/tmp/sites.d/created.test.toml ] && echo yes) $(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:8094/ 2>/dev/null)"
printf '[[site]\n' > bench/tmp/sites.d/broken.toml
check "control: reload with a broken site file on disk sets it aside and names it; the other sites serve (design section 26)" "200 yes 200" "$(cpost /v1/reload '{"confirm":true}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print("yes" if [h["file"].endswith("broken.toml") for h in d["held_back"]] == [True] else d)') $(code http://127.0.0.1:8080/)"
rm -f bench/tmp/sites.d/broken.toml
cpost /v1/reload '{"confirm":true}' > /dev/null
# A restart-only key changed on disk: the reload's own answer names it (alpha.61 report, finding 3:
# only the error log, validate and health did), and a reload once it is back names none.
sed -i 's#^\[cache\]#[cache]\nrevalidate_interval = 7#' bench/tmp/agensio-test.toml
check "control: a reload names in its answer the restart-only keys changed on disk; none once they are back" "200 cache.revalidate_interval 200 none" \
  "$(cpost /v1/reload '{"confirm":true}') $(python3 -c 'import json; print(",".join(json.load(open("bench/tmp/ctl-reply.json")).get("restart_needed", [])) or "none")') $(sed -i '/^revalidate_interval = 7$/d' bench/tmp/agensio-test.toml; cpost /v1/reload '{"confirm":true}') $(python3 -c 'import json; print(",".join(json.load(open("bench/tmp/ctl-reply.json")).get("restart_needed", [])) or "none")')"
check "control: ctl site-create through the client reports the decisions" "1 yes" "$(ctl site-create --domain cli.test --yes --socket $CS > bench/tmp/ctl.out 2>&1; echo -n "$? "; grep -q 'decisions needed' bench/tmp/ctl.out && echo yes)"
check "control: audit has every mutation with its result" "yes" "$(grep -q 'sites (test): created' bench/tmp/audit.log && grep -q 'sites/created.test/delete: delete' bench/tmp/audit.log && grep -q 'reload: .*broken.toml' bench/tmp/audit.log && echo yes)"
# One rule set for hosting (2026-09-19): the ownership rules and the server's account live in
# services/pools.* only; a second implementation anywhere else fails this check.
check "hosting rules: one implementation, the server's account derived in one place" "1 1" "$(grep -l 'expected group\|readable by other users' src/*.cpp src/*/*.cpp | wc -l | tr -d ' ') $(grep -l 'current_group_name()' src/*.cpp src/*/*.cpp | wc -l | tr -d ' ')"

# ---- uploads and site-install (F9): as the server's own account (no helper here) ----
tar czf bench/tmp/inst/wp.tgz -C tests wordpress
head -c 2097152 /dev/zero > bench/tmp/inst/big.bin
rm -rf bench/tmp/sites/inst.test bench/tmp/sites/wpinst.test; mkdir -p bench/tmp/sites/inst.test/web bench/tmp/sites/wpinst.test
check "install: an upload is stored under the state directory, 0600, and listed" "0 yes 600 yes" "$(ctl upload wp.tgz bench/tmp/inst/wp.tgz --socket $CS > bench/tmp/ctl.out; echo -n "$? "; grep -q '"file":"wp.tgz"' bench/tmp/ctl.out && echo -n yes; echo -n " $(stat -c %a bench/tmp/state/uploads/wp.tgz 2>/dev/null || stat -f %Lp bench/tmp/state/uploads/wp.tgz) "; ctl uploads --socket $CS | grep -q '"file":"wp.tgz","bytes":' && echo yes)"
check "install: the uploads directory is the server's own, 0700" "700" "$(stat -c %a bench/tmp/state/uploads 2>/dev/null || stat -f %Lp bench/tmp/state/uploads)"
check "install: an upload above upload_max is refused with 413 before it is stored" "413 no" "$(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS -X PUT --data-binary @bench/tmp/inst/big.bin http://control/v1/uploads/big.bin 2>/dev/null) $([ -e bench/tmp/state/uploads/big.bin ] && echo yes || echo no)"
check "install: an upload name with a slash or a leading dot is refused" "400 400" "$(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS -X PUT --data-binary @bench/tmp/inst/wp.tgz http://control/v1/uploads/.hidden) $(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS -X PUT --data-binary @bench/tmp/inst/wp.tgz 'http://control/v1/uploads/')"
cpost /v1/sites "{\"domain\":\"inst.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/inst.test/web\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"install\"}" > /dev/null
check "install: site-install without a source on a static site asks for one" "422" "$(cpost /v1/sites/inst.test/install '{"confirm":true,"reason":"t"}')"
check "install: a plain http url is refused, a private https address is fenced" "400 409 yes" "$(cpost /v1/sites/inst.test/install '{"url":"http://127.0.0.1/x.tgz","confirm":true}') $(cpost /v1/sites/inst.test/install '{"url":"https://127.0.0.1:8443/wp.tgz","confirm":true}') $(grep -q 'private or local address' bench/tmp/ctl-reply.json && echo yes)"
check "install: dry_run names the target, the account and the source without installing" "200 yes yes" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","dry_run":true,"confirm":true}') $(grep -q "\"target\":\"$ROOT/bench/tmp/sites/inst.test/web\"" bench/tmp/ctl-reply.json && echo yes) $([ -z "$(ls -A bench/tmp/sites/inst.test/web)" ] && echo yes)"
check "install: from the upload: files land in the site, the top directory unwrapped, next steps given" "201 wordpress 644 yes" "$(ctl site-install inst.test --file wp.tgz --yes --reason t --socket $CS > bench/tmp/ctl.out; python3 -c 'import json; d=json.load(open("bench/tmp/ctl.out")); print(201 if d["ok"] else d, d.get("unwrapped"))' | tr -d '\n') $(stat -c %a bench/tmp/sites/inst.test/web/index.php 2>/dev/null || stat -f %Lp bench/tmp/sites/inst.test/web/index.php) $(grep -q '"next_steps":\[' bench/tmp/ctl.out && echo yes)"
check "install: the site serves what was installed" "200" "$(code -H 'Host: inst.test' http://127.0.0.1:8096/wp-login.php)"
check "install: a second install into the same directory is refused" "409 yes" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","confirm":true}') $(grep -q 'not empty' bench/tmp/ctl-reply.json && echo yes)"
check "install: a wrong sha256 is refused and leaves nothing behind" "409 yes yes" "$(rm -rf bench/tmp/sites/inst.test/web/*; cpost /v1/sites/inst.test/install "{\"file\":\"wp.tgz\",\"sha256\":\"$(printf '0%.0s' $(seq 1 64))\",\"confirm\":true}") $(grep -q 'sha256 mismatch' bench/tmp/ctl-reply.json && echo yes) $([ -z "$(ls -A bench/tmp/sites/inst.test/web)" ] && echo yes)"
check "install: the right sha256 passes" "201" "$(cpost /v1/sites/inst.test/install "{\"file\":\"wp.tgz\",\"sha256\":\"$(sha256sum bench/tmp/inst/wp.tgz | cut -c1-64)\",\"confirm\":true}")"
check "install: a plugin path that does not exist is refused without create_path, and dry_run says the same" "409 yes 409 yes" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"plugins/demo","confirm":true}') $(grep -q 'send create_path' bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"plugins/demo","dry_run":true,"confirm":true}') $(grep -q '"dry_run":true' bench/tmp/ctl-reply.json && echo yes)"
check "install: dry_run with create_path lists what would be created and makes nothing" "200 2 no" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"plugins/demo","create_path":true,"dry_run":true,"confirm":true}') $(python3 -c 'import json; print(len(json.load(open("bench/tmp/ctl-reply.json"))["would_create"]))') $([ -e bench/tmp/sites/inst.test/web/plugins ] && echo yes || echo no)"
check "install: a plugin lands in a created directory below the site, reported under created" "201 2 yes 755" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"plugins/demo","create_path":true,"confirm":true,"reason":"plugin"}') $(python3 -c 'import json; print(len(json.load(open("bench/tmp/ctl-reply.json"))["created"]))') $([ -f bench/tmp/sites/inst.test/web/plugins/demo/index.php ] && echo yes) $(stat -c %a bench/tmp/sites/inst.test/web/plugins/demo 2>/dev/null || stat -f %Lp bench/tmp/sites/inst.test/web/plugins/demo)"
ln -s /tmp bench/tmp/sites/inst.test/web/out
check "install: a symlinked component, a '..' path and a refused multi-level creation leave nothing" "409 400 409 no" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"out/x","create_path":true,"confirm":true}') $(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","path":"plugins/../../x","create_path":true,"confirm":true}') $(cpost /v1/sites/inst.test/install "{\"file\":\"wp.tgz\",\"path\":\"themes/contrib/bad\",\"create_path\":true,\"sha256\":\"$(printf '0%.0s' $(seq 1 64))\",\"confirm\":true}") $([ -e bench/tmp/sites/inst.test/web/themes ] && echo yes || echo no)"
check "install: the audit log records the created directories" "yes" "$(grep -q 'install (plugin): installed .* created .*/plugins/demo' bench/tmp/audit.log && echo yes)"
# site-copy (F9b): a drop-in from the plugin into an existing directory, as the site's account.
check "copy: dry_run reports the resolved paths and mode without writing" "200 yes no" "$(cpost /v1/sites/inst.test/install '{"file":"wp.tgz","confirm":true}' > /dev/null; cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/index.php","to":"wp-content/dropin.php","dry_run":true,"confirm":true}') $(grep -q "\"to\":\"$ROOT/bench/tmp/sites/inst.test/web/wp-content/dropin.php\"" bench/tmp/ctl-reply.json && echo yes) $([ -e bench/tmp/sites/inst.test/web/wp-content/dropin.php ] && echo yes || echo no)"
check "copy: the file lands with the directory's pattern and the same bytes; 201; audited" "0 201 yes yes 644" "$(ctl site-copy inst.test --from plugins/demo/index.php --to wp-content/dropin.php --yes --reason dropin --socket $CS > bench/tmp/ctl.out; echo -n "$? "; echo -n "$(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/index.php","to":"wp-content/dropin2.php","confirm":true,"reason":"dropin"}') "; cmp -s bench/tmp/sites/inst.test/web/plugins/demo/index.php bench/tmp/sites/inst.test/web/wp-content/dropin.php && echo -n yes; echo -n " "; grep -q 'copy (dropin): wrote .*wp-content/dropin.php from .*plugins/demo/index.php' bench/tmp/audit.log && echo -n yes; echo " $(stat -c %a bench/tmp/sites/inst.test/web/wp-content/dropin.php 2>/dev/null || stat -f %Lp bench/tmp/sites/inst.test/web/wp-content/dropin.php)")"
check "copy: an existing destination (the fixture's db.php) is refused, replaced with overwrite (old size reported, 200)" "409 yes 200 yes" "$(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/index.php","to":"wp-content/db.php","confirm":true}') $(grep -q 'send overwrite' bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/wp-login.php","to":"wp-content/db.php","overwrite":true,"confirm":true}') $(grep -q '"replaced":{"bytes":' bench/tmp/ctl-reply.json && echo yes)"
check "copy: '..', a missing source, a directory, a missing destination directory and a symlinked component are refused" "400 409 409 409 409 yes" "$(cpost /v1/sites/inst.test/copy '{"from":"../x","to":"wp-content/a","confirm":true}') $(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/nope.php","to":"wp-content/a","confirm":true}') $(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo","to":"wp-content/a","confirm":true}') $(cpost /v1/sites/inst.test/copy '{"from":"plugins/demo/index.php","to":"wp-content/cache/a","confirm":true}') $(cpost /v1/sites/inst.test/copy '{"from":"out/passwd","to":"wp-content/a","confirm":true}') $(grep -q 'symlink' bench/tmp/ctl-reply.json && echo yes)"
check "copy: nothing was written for any refusal, no temporary file left" "0" "$(ls -A bench/tmp/sites/inst.test/web/wp-content | grep -c 'agensio-copy\|^a$\|^cache$')"
check "install: a wordpress site picks the preset's official archive by itself (dry run)" "201 200 https://wordpress.org/wordpress-6.7.1.tar.gz" "$(cpost /v1/sites "{\"domain\":\"wpinst.test\",\"https\":\"none\",\"user\":null,\"app\":\"wordpress\",\"root\":\"$ROOT/bench/tmp/sites/wpinst.test\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true}")$(grep -q '"ok":true' bench/tmp/ctl-reply.json || cat bench/tmp/ctl-reply.json) $(cpost /v1/sites/wpinst.test/install '{"version":"6.7.1","dry_run":true,"confirm":true}') $(python3 -c 'import json; print(json.load(open("bench/tmp/ctl-reply.json"))["source"])')"
sed -i 's/^\[control\]$/[control]\ninstall = false/' bench/tmp/agensio-test.toml; cpost /v1/reload '{"confirm":true}' > /dev/null
check "install: with [control] install = false a download is refused and the upload path is offered" "403 yes 200" "$(cpost /v1/sites/wpinst.test/install '{"url":"https://wordpress.org/latest.tar.gz","confirm":true}') $(grep -q 'upload the archive' bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/wpinst.test/install '{"file":"wp.tgz","dry_run":true,"confirm":true}')"
sed -i '/^install = false$/d' bench/tmp/agensio-test.toml; cpost /v1/reload '{"confirm":true}' > /dev/null
check "secrets: installing WordPress makes wp-config.php 0600 (reported under secured), the configuration validates" "201 yes 600 true" "$(cpost /v1/sites/wpinst.test/install '{"file":"wp.tgz","confirm":true,"reason":"wp"}') $(grep -q "\"secured\":\[\"$ROOT/bench/tmp/sites/wpinst.test/wp-config.php\"\]" bench/tmp/ctl-reply.json && echo yes) $(stat -c %a bench/tmp/sites/wpinst.test/wp-config.php 2>/dev/null || stat -f %Lp bench/tmp/sites/wpinst.test/wp-config.php) $(curl -sS --unix-socket $CS http://control/v1/config/validate | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["ok"]).lower())')"
check "secrets: a copy onto wp-config.php is 0600 whatever the directory's pattern; health has no hosting finding" "200 0600 true 600 0" "$(cpost /v1/sites/wpinst.test/copy '{"from":"index.php","to":"wp-config.php","overwrite":true,"confirm":true,"reason":"cfg"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(d["mode"], str(d["secured"]).lower())') $(stat -c %a bench/tmp/sites/wpinst.test/wp-config.php 2>/dev/null || stat -f %Lp bench/tmp/sites/wpinst.test/wp-config.php) $(curl -sS --unix-socket $CS http://control/v1/health | grep -o '"code":"hosting_rule"' | wc -l | tr -d ' ')"
# A PHP site made static (the alpha.131 addendum, N1, the owner's decision): no refusal on the request path; the
# change waits for approval like any app change, and the reasons say that static serves the PHP files as their
# source, naming a configuration file found under the root. A dry run says so and changes nothing.
check "a PHP site's app changed to static: the dry run's needs_approval says static serves every PHP file as its source and names wp-config.php; nothing written" "200 yes wordpress" "$(cpost /v1/sites/wpinst.test '{"app":"static","dry_run":true,"confirm":true,"reason":"n1"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); n=" ".join(d.get("needs_approval", [])); print("yes" if "is served to anyone as its source" in n and "(/wp-config.php among them)" in n else n or d)') $(grep -q '^app = "wordpress"' bench/tmp/sites.d/wpinst.test.toml && echo wordpress)"
# A static site created over a root that is not empty (the alpha.132 report, F3a; since alpha.136 whatever it holds,
# the alpha.135 report, F1): it waits, the reason saying what static serves there and naming no file. A dry run says
# so and writes nothing.
check "a static site created over a WordPress tree waits: the dry run's needs_approval says static serves what is there, PHP files as their source, naming no file; nothing written" "200 yes no" "$(cpost /v1/sites "{\"domain\":\"wpstatic.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/wpinst.test\",\"listen_plain\":\"127.0.0.1:8096\",\"dry_run\":true,\"confirm\":true,\"reason\":\"f3a\"}") $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); n=" ".join(d.get("needs_approval", [])); print("yes" if "is not empty, and once the site exists everything it serves to anyone comes from there, PHP files as their source" in n and "among them" not in n else n or d)') $([ -f bench/tmp/sites.d/wpstatic.test.toml ] && echo yes || echo no)"
# A static site's root moved (the alpha.132 report, F3b): the root's reason says what static serves there, whatever
# the new root holds (alpha.136, the alpha.135 report, F2), naming no file.
check "a static site's root moved onto a WordPress tree: the dry run's needs_approval says static serves what is there, PHP files as their source, naming no file; nothing written" "200 yes yes" "$(cpost /v1/sites/inst.test "{\"root\":\"$ROOT/bench/tmp/sites/wpinst.test\",\"dry_run\":true,\"confirm\":true,\"reason\":\"f3b\"}") $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); n=" ".join(d.get("needs_approval", [])); print("yes" if "another directory: " in n and "everything a static site serves to anyone comes from there, PHP files as their source" in n and "among them" not in n else n or d)') $(grep -q "^root = \"$ROOT/bench/tmp/sites/inst.test/web\"" bench/tmp/sites.d/inst.test.toml && echo yes)"
# Per-site settings (F10): an allowlist within root's ceilings, discoverable, per site.
head -c 3145728 /dev/zero > bench/tmp/inst/3mb.bin; head -c 1572864 /dev/zero > bench/tmp/inst/1.5mb.bin
check "settings: the catalogue lists every key with unit, default, ceiling and cost" "max_body_size,memory_limit,max_execution_time,max_input_time,children,pm,max_requests,proxy_pool,proxy_buffering,proxy_read_timeout,proxy_tunnel_timeout,proxy_max_connections 512MB 1MB yes" "$(curl -sS --unix-socket $CS http://control/v1/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; m=[x for x in d if x["key"]=="max_body_size"][0]; print(",".join(x["key"] for x in d), m["maximum"], m["default"], "yes" if all(x["applies"] and x["meaning"] and x["type"] for x in d) else "no")')"
check "settings: site-update raises one site's max_body_size; the other site keeps the server's 1 MB" "200 413 405 413" "$(ctl site-update inst.test --set max_body_size=2MB --yes --reason limit --socket $CS > bench/tmp/ctl.out; echo -n "$? " | sed 's/^0 /200 /'; curl -sS -o /dev/null -w '%{http_code} ' -H 'Host: inst.test' --data-binary @bench/tmp/inst/3mb.bin http://127.0.0.1:8096/; curl -sS -o /dev/null -w '%{http_code} ' -H 'Host: inst.test' --data-binary @bench/tmp/inst/1.5mb.bin http://127.0.0.1:8096/; curl -sS -o /dev/null -w '%{http_code}' --data-binary @bench/tmp/inst/1.5mb.bin http://127.0.0.1:8080/)"
check "settings: the answer says what was written and reloaded; site NAME shows the value and its source" "yes 2MB site 1MB server" "$(grep -q '"done":\["site file .*written, agensio reloaded"' bench/tmp/ctl.out && echo yes) $(curl -sS --unix-socket $CS http://control/v1/sites/inst.test | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]["max_body_size"]; print(d["value"], d["source"])') $(curl -sS --unix-socket $CS http://control/v1/sites/strict.test | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]["max_body_size"]; print(d["value"], d["source"])')"
check "settings: a value above the ceiling is refused naming key, value and ceiling; nothing written" "400 yes 2MB" "$(cpost /v1/sites/inst.test '{"settings":{"max_body_size":"10GB"},"confirm":true}') $(grep -q 'max_body_size: 10GB is above the ceiling 512MB' bench/tmp/ctl-reply.json && echo yes) $(grep -o 'max_body_size = .*' bench/tmp/sites.d/inst.test.toml | head -1 | cut -d= -f2 | tr -d ' \"')"
check "settings: every ini key outside the allowlist is refused as unknown, through settings" "400 400 400 400 400 400 yes" "$(for k in sendmail_path auto_prepend_file extension disable_functions open_basedir extra; do cpost /v1/sites/inst.test "{\"settings\":{\"$k\":\"/bin/sh\"},\"confirm\":true}"; echo -n ' '; done; grep -q 'unknown setting' bench/tmp/ctl-reply.json && echo yes)"
check "settings: pool keys need a site with its own user; the refusal says so" "400 yes" "$(cpost /v1/sites/inst.test '{"settings":{"memory_limit":"512M"},"confirm":true}') $(grep -q 'needs a PHP site with its own user' bench/tmp/ctl-reply.json && echo yes)"
check "settings: the MCP schema, the catalogue and what site_update accepts are one set" "same same" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys, urllib.request
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
schema = set(tools["site_update"]["inputSchema"]["properties"]["settings"]["properties"])
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "site_settings_list", "arguments": {}}}) + "\n"); p.stdin.flush()
catalogue = set(x["key"] for x in json.loads(p.stdout.readline())["result"]["structuredContent"]["settings"])
accepted = set()
for k in schema | catalogue | {"bogus_key"}:
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "site_update", "arguments": {"name": "inst.test", "settings": {k: 1}, "confirm": True, "reason": "drift"}}}) + "\n"); p.stdin.flush()
    text = json.loads(p.stdout.readline())["result"]["content"][0]["text"]
    if "unknown setting" not in text: accepted.add(k)
p.stdin.close(); p.wait()
print("same" if schema == catalogue else "schema!=catalogue", "same" if accepted == catalogue else "accepted!=catalogue %s" % sorted(accepted ^ catalogue))
PYT
)"
ctl site-update inst.test --set max_body_size=1MB --yes --reason back --socket $CS > /dev/null
# Site tasks (F13): named commands of a preset, run as the site's account; here, without the
# helper, as the server's own account in a directory it owns. [control] runtimes points at
# a directory the test's account owns, which is exactly what the rule refuses.
mkdir -p bench/tmp/sites/rails.test/app bench/tmp/rt; printf '#!/bin/sh\necho ran\n' > bench/tmp/rt/ruby; printf '#!/bin/sh\necho ran\n' > bench/tmp/rt/bundle; chmod 755 bench/tmp/rt/ruby bench/tmp/rt/bundle
check "tasks: a rails site: its file says app = rails with the upstream, and no PHP pool or PHP finding comes with it" "201 yes no" "$(cpost /v1/sites "{\"domain\":\"rails.test\",\"https\":\"none\",\"user\":null,\"app\":\"rails\",\"root\":\"$ROOT/bench/tmp/sites/rails.test/app\",\"upstream\":\"http://127.0.0.1:8097\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"rails\"}") $(grep -q '^app = "rails"' bench/tmp/sites.d/rails.test.toml && grep -q '^upstream = "http://127.0.0.1:8097"' bench/tmp/sites.d/rails.test.toml && echo yes) $(curl -sS --unix-socket $CS http://control/v1/health | grep -q 'php_tmp_missing\|pools_stale' && echo yes || echo no)"
# A site's tasks run only as its own account (0.1.0-alpha.156, the owner's decision): rails.test has none and runs
# none; without the helper they run as the account the server runs as, so only for a site whose account that is: rt.test.
mkdir -p bench/tmp/sites/rt.test/app
check "tasks: a rails site whose account is the one the server runs as (no helper)" "201" "$(cpost /v1/sites "{\"domain\":\"rt.test\",\"https\":\"none\",\"user\":\"$(id -un)\",\"app\":\"rails\",\"root\":\"$ROOT/bench/tmp/sites/rt.test/app\",\"upstream\":\"http://127.0.0.1:8097\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"rails\"}")"
# A Rails site made static (the alpha.132 report, S2): static serves the project directory whole, which the reason
# says in general terms, naming none of the files there (2026-11-06; the files made here and removed after).
mkdir -p bench/tmp/sites/rails.test/app/config; printf 'k\n' > bench/tmp/sites/rails.test/app/config/master.key; printf 'production: {}\n' > bench/tmp/sites/rails.test/app/config/database.yml
check "a rails site's app changed to static: the dry run's needs_approval says static serves the project whole, its secrets with it, naming no file; nothing written" "200 yes rails" "$(cpost /v1/sites/rails.test '{"app":"static","dry_run":true,"confirm":true,"reason":"s2"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); n=" ".join(d.get("needs_approval", [])); print("yes" if "static serves every file under " in n and "the project\x27s code, its configuration and secrets, its databases and logs" in n and "master.key" not in n else n or d)') $(grep -q '^app = "rails"' bench/tmp/sites.d/rails.test.toml && echo rails)"
rm -rf bench/tmp/sites/rails.test/app/config
check "tasks: site-tasks lists the preset's seven tasks, who runs them and where; a site without an account runs none (runs_as null, refused saying why)" "7 rails_new None yes yes $(id -un)" "$(ctl site-tasks rails.test --socket $CS | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["tasks"]), d["tasks"][1]["task"], d["runs_as"], "yes" if "runs only as the site'"'"'s own account" in d.get("refused", "") else d.get("refused"), "yes" if d["directory"].endswith("rails.test/app") else d["directory"], end=" ")'; ctl site-tasks rt.test --socket $CS | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("refused") or d["runs_as"])')"
check "tasks: a preset without tasks, an unknown task, an option smuggled as a parameter and an unknown parameter are refused" "422 400 400 400 yes" "$(cpost /v1/sites/strict.test/task '{"task":"db_prepare","confirm":true}') $(cpost /v1/sites/rails.test/task '{"task":"sh","confirm":true}') $(cpost /v1/sites/rails.test/task '{"task":"rails_new","params":{"name":"-m https://evil.example/t.rb"},"confirm":true}') $(cpost /v1/sites/rails.test/task '{"task":"rails_new","params":{"name":"blog","template":"x"},"confirm":true}') $(grep -q "takes no parameter 'template'" bench/tmp/ctl-reply.json && echo yes)"
check "tasks: a site without an account of its own runs no task, dry run or not, never as the server's account (0.1.0-alpha.156); nothing ran" "409 yes 409 yes 0" "$(cpost /v1/sites/rails.test/task '{"task":"rails_new","params":{"name":"blog"},"dry_run":true,"confirm":true}') $(grep -q "a site's task runs only as the site's own account" bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/rails.test/task '{"task":"db_prepare","confirm":true,"reason":"t"}') $(grep -q 'site_update with user' bench/tmp/ctl-reply.json && echo yes) $(ls -A bench/tmp/sites/rails.test/app | wc -l | tr -d ' ')"
check "install: a site whose preset has tasks takes no install without an account of its own, dry run or not (0.1.0-alpha.156); nothing written or audited" "409 yes 409 yes 0 0" "$(cpost /v1/sites/rails.test/install '{"file":"wp.tgz","dry_run":true,"confirm":true}') $(grep -q "an install into a rails site runs only as the site's own account" bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/rails.test/install '{"file":"wp.tgz","confirm":true,"reason":"t"}') $(grep -q 'site_update with user' bench/tmp/ctl-reply.json && echo yes) $(ls -A bench/tmp/sites/rails.test/app | wc -l | tr -d ' ') $(grep -c 'sites/rails.test/install.*installing' bench/tmp/audit.log)"
printf 'keep\n' > bench/tmp/sites/rails.test/app/a.txt
check "copy: nor a copy in it, dry run or not (0.1.0-alpha.156); nothing written or audited" "409 409 yes a.txt 0" "$(cpost /v1/sites/rails.test/copy '{"from":"a.txt","to":"b.txt","dry_run":true,"confirm":true}') $(cpost /v1/sites/rails.test/copy '{"from":"a.txt","to":"b.txt","confirm":true,"reason":"t"}') $(grep -q "a copy in a rails site runs only as the site's own account" bench/tmp/ctl-reply.json && grep -q 'site_update with user' bench/tmp/ctl-reply.json && echo yes) $(ls -A bench/tmp/sites/rails.test/app | tr '\n' ' ' | sed 's/ $//') $(grep -c 'sites/rails.test/copy' bench/tmp/audit.log)"
rm -f bench/tmp/sites/rails.test/app/a.txt
check "tasks: an interpreter the site's side could have written is refused, dry run or not; nothing ran" "409 yes yes 409 0" "$(cpost /v1/sites/rt.test/task '{"task":"rails_new","params":{"name":"blog"},"dry_run":true,"confirm":true}') $(grep -q 'not root' bench/tmp/ctl-reply.json && echo yes) $(grep -q 'runtimes' bench/tmp/ctl-reply.json && echo yes) $(cpost /v1/sites/rt.test/task '{"task":"db_prepare","confirm":true,"reason":"t"}') $(ls -A bench/tmp/sites/rt.test/app | wc -l | tr -d ' ')"
check "tasks: the listing names each interpreter refused (the runtime directory is not root's) and the effective time limit" "False yes 1200" "$(curl -sS --unix-socket $CS http://control/v1/sites/rails.test/tasks | python3 -c 'import json,sys; d=json.load(sys.stdin); t=d["tasks"][1]; e=t["interpreter"]["error"]; print(t["interpreter"]["ok"], "yes" if "not root" in e or "writable by" in e else e, int(t["timeout"]))')"
check "control: every answer names the server's version, the one status reports" "same" "$(v=$(curl -sSi --unix-socket $CS http://control/v1/status | tr -d '\r' | awk -F': ' 'tolower($1)=="x-agensio-version"{print $2}'); b=$(curl -sS --unix-socket $CS http://control/v1/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])'); [ -n "$v" ] && [ "$v" = "$b" ] && echo same || echo "differ [$v] [$b]")"
check "tasks: the refusal is in the audit log with the task's name" "yes" "$(grep -q 'sites/rt.test/task (t): refused: the ruby runtime' bench/tmp/audit.log && echo yes)"
check "service: a Rails site without its own account has none (409 with the hint); no task output before a task ran (404)" "409 yes 404" "$(curl -sS -o bench/tmp/svc.json -w '%{http_code}' --unix-socket $CS http://control/v1/sites/rails.test/service) $(python3 -c 'import json; d=json.load(open("bench/tmp/svc.json")); print("yes" if "has no application service" in d["error"] and "site_service_unit" in d["hint"] else d)') $(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS http://control/v1/sites/rails.test/task-output)"
# The site's environment (2026-09-27 Writebook report), here without the helper: the
# server's own file beside the configuration, under its own account.
check "env: the hint before a file exists follows the preset: SECRET_KEY_BASE for rails, no Rails advice for a proxy site" "yes 201 yes 200" "$(curl -sS --unix-socket $CS http://control/v1/sites/rails.test/env | python3 -c 'import json,sys; d=json.load(sys.stdin); print("yes" if not d["exists"] and "SECRET_KEY_BASE" in d["hint"] else d)') $(cpost /v1/sites '{"domain":"px.test","https":"none","user":null,"app":"proxy","upstream":"http://127.0.0.1:18098","listen_plain":"127.0.0.1:8096","confirm":true,"reason":"env hint"}') $(curl -sS --unix-socket $CS http://control/v1/sites/px.test/env | python3 -c 'import json,sys; d=json.load(sys.stdin); h=d["hint"]; print("yes" if not d["exists"] and "generate: [NAME]" in h and "EnvironmentFile=" in h and "Rails" not in h and "SECRET_KEY_BASE" not in h else d)') $(cpost /v1/sites/px.test/delete '{"confirm":true,"reason":"env hint"}')"
# How a proxying site talks to its application, through the control plane (0.1.0-alpha.147): the paths
# answered as they arrive and the proxy_* settings, with no root additions file.
SPF=bench/tmp/sites.d/sp.test.toml
check "proxy settings: site-create takes stream_paths, site-update the CLI's --stream-path and --set proxy_*; the file gets the locations of each path (/events itself and below it, /api/chat/ below it) and one proxy table" "201 0 3 1 yes" \
  "$(cpost /v1/sites '{"domain":"sp.test","https":"none","user":null,"app":"proxy","upstream":"http://127.0.0.1:18098","listen_plain":"127.0.0.1:8096","stream_paths":["/events"],"confirm":true,"reason":"stream"}') $(ctl site-update sp.test --stream-path /events --stream-path /api/chat/ --set proxy_read_timeout=300 --set proxy_max_connections=32 --yes --reason stream --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c 'stream_paths: answered as it arrives' $SPF | tr '\n' ' '; grep -c '^proxy = { read_timeout = 300, max_connections = 32 }' $SPF | tr '\n' ' '; "$BIN" -t -c bench/tmp/agensio-test.toml > /dev/null 2>&1 && echo yes)"
check "proxy settings: the site shows its streamed paths, the settings show the site's values and the application's buffering still on" "/events,/api/chat/ /api/chat/,/events,/events/ 300 site on default" \
  "$(curl -sS --unix-socket $CS http://control/v1/sites/sp.test | python3 -c 'import json,sys; d=json.load(sys.stdin); print(",".join(d.get("stream_paths", [])), ",".join(sorted(l["path"] for l in d["locations"] if l.get("from") == "stream_paths" and l.get("buffering") is False)), end=" ")'; curl -sS --unix-socket $CS http://control/v1/sites/sp.test/settings | python3 -c 'import json,sys; d={x["key"]:x for x in json.load(sys.stdin)["settings"]}; print(int(d["proxy_read_timeout"]["current"]), d["proxy_read_timeout"]["source"], d["proxy_buffering"]["current"], d["proxy_buffering"]["source"])')"
check "proxy settings: refused on a site that does not proxy, and / is not a streamed path; --no-stream-paths clears" "400 400 0 0" \
  "$(mkdir -p bench/tmp/sites/spx; cpost /v1/sites "{\"domain\":\"spx.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/spx\",\"listen_plain\":\"127.0.0.1:8096\",\"stream_paths\":[\"/events\"],\"confirm\":true,\"reason\":\"x\"}") $(cpost /v1/sites/sp.test '{"stream_paths":["/"],"confirm":true,"reason":"x"}') $(ctl site-update sp.test --no-stream-paths --yes --reason clear --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c 'stream_paths: answered' $SPF)"
cpost /v1/sites/sp.test/delete '{"confirm":true,"reason":"done"}' > /dev/null
check "env: SECRET_KEY_BASE generated into the server's own file (0600 in 0700), named in the answer, its value in neither the answer nor the audit log; a static site has none; a name that chooses a program is refused" "200 SECRET_KEY_BASE 600 700 no 422 400" "$(cpost /v1/sites/rails.test/env '{"generate":["SECRET_KEY_BASE"],"confirm":true,"reason":"env"}') $(python3 -c 'import json; print(",".join(json.load(open("bench/tmp/ctl-reply.json"))["generated"]))') $(stat -c %a bench/tmp/env/rails.test.env) $(stat -c %a bench/tmp/env) $(grep -q "$(sed -n 's/^SECRET_KEY_BASE="\(.*\)"$/\1/p' bench/tmp/env/rails.test.env)" bench/tmp/ctl-reply.json bench/tmp/audit.log && echo yes || echo no) $(cpost /v1/sites/strict.test/env '{"set":{"A":"b"},"confirm":true}') $(cpost /v1/sites/rails.test/env '{"set":{"PATH":"/tmp"},"confirm":true}')"
check "env: names, lengths and fingerprints by default, never a value; audited by name" "SECRET_KEY_BASE 128 16 False yes" "$(curl -sS --unix-socket $CS http://control/v1/sites/rails.test/env | python3 -c 'import json,sys; v=json.load(sys.stdin)["variables"][0]; print(v["name"], int(v["length"]), len(v["fingerprint"]), "value" in v)') $(grep -q 'sites/rails.test/env: read the names of SECRET_KEY_BASE$' bench/tmp/audit.log && echo yes)"
check "health: an environment file others could write is named for its site (the server's own files, no helper)" "yes no" "$(chmod 666 bench/tmp/env/rails.test.env; curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; print("yes" if any(f["code"] == "site_env_unsafe" and f.get("site") == "rails.test" for f in json.load(sys.stdin)["findings"]) else "no")'; chmod 600 bench/tmp/env/rails.test.env) $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; print("yes" if any(f["code"].startswith("site_env") for f in json.load(sys.stdin)["findings"]) else "no")')"
check "env: ?reveal=NAME waits for approval and the approved read returns that value, audited as REVEALED; a reveal that is not a name is 400" "128 yes 400" "$(id=$(curl -sS --unix-socket $CS 'http://control/v1/sites/rails.test/env?reveal=SECRET_KEY_BASE' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id", "") if d.get("pending") else "")'); python3 tests/approve-code.py $CS bench/tmp/agensio-test.toml "$BIN" "$id" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["results"][0]["result"]["variables"][0]["value"]))') $(grep -q 'rails.test/env: read the names of SECRET_KEY_BASE; REVEALED the value of SECRET_KEY_BASE' bench/tmp/audit.log && echo yes) $(curl -sS -o /dev/null -w '%{http_code}' --unix-socket $CS 'http://control/v1/sites/rails.test/env?reveal=A;B')"
check "rails: databases, logs, dumps by their ending and everything under /storage/ are 404 at the edge; any other path goes to the application (502: none listens)" "404 404 404 404 502" "$(for p in /storage/db/production.sqlite3 /x/production.SQLITE3-wal /log/development.log /backup.sql /books/1; do curl -sS -o /dev/null -w '%{http_code} ' -H 'Host: rails.test' http://127.0.0.1:8096$p; done | sed 's/ $//')"
check "a request body above the site's limit: 413, and the error log names the site, the size, the limit and the fix" "413 yes" "$(head -c 1200000 /dev/zero | curl -sS -o /dev/null -w '%{http_code}' -H 'Host: rails.test' -H 'Expect: 100-continue' -X POST --data-binary @- http://127.0.0.1:8096/upload) $(grep -q 'site rails.test: a request body of 1.1 MB from 127.0.0.1 refused with 413: its max_body_size is 1 MB (the server.s default); site_update' bench/tmp/error.log && echo yes)"
check "a chunked HTTP/1.1 body past the limit: 413 and close, not a cut connection; the warning says at least" "413 413 yes" "$(head -c 2000000 /dev/zero | curl -sS -o /dev/null -w '%{http_code}' -H 'Host: rails.test' -H 'Transfer-Encoding: chunked' -X POST --data-binary @- http://127.0.0.1:8096/upload) $(head -c 2000000 /dev/zero | curl -sS -o /dev/null -w '%{http_code}' -H 'Host: rails.test' -H 'Expect: 100-continue' -H 'Transfer-Encoding: chunked' -X POST --data-binary @- http://127.0.0.1:8096/upload) $(grep -q 'site rails.test: a request body of at least 1 MB from 127.0.0.1 refused with 413' bench/tmp/error.log && echo yes)"
check "tasks: ctl site-task sends the task and --param, without --yes nothing happens (428), a missing task is a usage error" "1 yes 1 2" "$(ctl site-task rt.test rails_new --param name=blog --dry-run --yes --socket $CS > bench/tmp/ctl.out 2>&1; echo -n "$? "; grep -q 'the ruby runtime' bench/tmp/ctl.out && echo -n yes; echo -n ' '; ctl site-task rt.test db_prepare --socket $CS > /dev/null 2>&1; echo -n "$? "; ctl site-task rt.test --yes --socket $CS > /dev/null 2>&1; echo $?)"
check "tasks: the MCP task enum and parameters come from the table; listing reads, running is destructive; project's pattern takes the \"\" a change of app sends" "32 email,lang,name,packages,script,username,version True False True True ^[A-Z ^([a-z_][a-z0-9_]{0,63})?$" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
run = tools["site_task"]["inputSchema"]["properties"]
p.stdin.close(); p.wait()
print(len(run["task"]["enum"]), ",".join(sorted(run["params"]["properties"])), tools["site_tasks_list"]["annotations"]["readOnlyHint"],
      tools["site_task"]["annotations"]["readOnlyHint"], tools["site_task"]["annotations"]["destructiveHint"],
      # version means a Rails 8 release for one task and any release for the pip rows: no one pattern
      "pattern" in run["params"]["properties"]["version"], run["params"]["properties"]["username"].get("pattern", "")[:5],
      tools["site_create"]["inputSchema"]["properties"]["project"]["pattern"])
PYT
)"
# pip_install names any package, so it waits for a person's approval with a code (alpha.120; the
# client's dialog alone could be answered by any process of the agent's account before).
mkdir -p bench/tmp/sites/dj.test/app
check "a django site: created with its project, its account the one the server runs as (its tasks run below)" "201" "$(cpost /v1/sites "{\"domain\":\"dj.test\",\"https\":\"none\",\"user\":\"$(id -un)\",\"app\":\"django\",\"project\":\"blog\",\"root\":\"$ROOT/bench/tmp/sites/dj.test/app\",\"upstream\":\"http://127.0.0.1:18099\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"django\"}")"
mkdir -p bench/tmp/sites/nd.test/app
check "a node site: created with its entry; HOST in its environment is refused (the unit binds the upstream's loopback), DATA_DIR is its own; an entry outside the project is refused" "201 400 200 400" "$(cpost /v1/sites "{\"domain\":\"nd.test\",\"https\":\"none\",\"user\":null,\"app\":\"node\",\"entry\":\"server/server.js\",\"root\":\"$ROOT/bench/tmp/sites/nd.test/app\",\"upstream\":\"http://127.0.0.1:18098\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"node\"}") $(cpost /v1/sites/nd.test/env '{"set":{"HOST":"0.0.0.0"},"confirm":true,"reason":"node"}') $(cpost /v1/sites/nd.test/env '{"set":{"DATA_DIR":"/tmp/x"},"confirm":true,"reason":"node"}') $(cpost /v1/sites/nd.test '{"entry":"../x.js","confirm":true,"reason":"node"}')"
check "without the helper: a delete with files and the trash listing say they need it, the site stays; the trash reference row exists" "409 yes 409 yes" "$(cpost /v1/sites/nd.test/delete '{"files":true,"confirm":true,"reason":"trash"}') $(grep -q 'needs the provisioning helper' bench/tmp/ctl-reply.json && ctl_ok=1; curl -sS --unix-socket $CS http://control/v1/sites | grep -q '"nd.test"' && echo yes) $(curl -sS -o bench/tmp/trash.json -w '%{http_code}' --unix-socket $CS http://control/v1/trash) $(curl -sS --unix-socket $CS http://control/v1/config/reference | python3 -c 'import json,sys; r=[k for k in json.load(sys.stdin)["keys"] if k["key"] == "trash_keep"]; print("yes" if r and r[0]["default"] == "60" else r)')"
# An application's own rules (2026-10-01): refused paths, entry points, a cached directory and a
# front controller through site_create, rendered into the managed file and enforced at the edge.
mkdir -p bench/tmp/sites/kb.test/web/app/Core bench/tmp/sites/kb.test/web/data bench/tmp/sites/kb.test/web/assets/css bench/tmp/sites/kb.test/web/libs
printf '<?php echo "index ", $_SERVER["REQUEST_URI"];\n' > bench/tmp/sites/kb.test/web/index.php; printf '<?php echo "other";\n' > bench/tmp/sites/kb.test/web/other.php
printf '<?php echo "base";\n' > bench/tmp/sites/kb.test/web/app/Core/Base.php; echo 'SQLite format 3' > bench/tmp/sites/kb.test/web/data/db.sqlite; echo 'db' > bench/tmp/sites/kb.test/web/data/other.db
echo 'body{}' > bench/tmp/sites/kb.test/web/assets/css/app.css; printf '<?php echo "lib";\n' > bench/tmp/sites/kb.test/web/assets/css/x.php; echo '<x/>' > bench/tmp/sites/kb.test/web/web.config
find bench/tmp/sites/kb.test -type f -exec touch -d '-1 minute' {} +  # deployed before it is served: a file written a second ago is not cached (alpha.110)
if [ -n "$PHPFPM" ]; then
  check "rules: a php site with refused paths, two entry points, a cached directory and a front controller is created; site_show reports the rules and labels the four locations they made" "201 2 4 yes" "$(cpost /v1/sites "{\"domain\":\"kb.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/sites/kb.test/web\",\"listen_plain\":\"127.0.0.1:8096\",\"rules\":{\"refuse\":[\"/app/\",\"/data/\",\"/libs/\",\"/cli\"],\"entry_points\":[\"/index.php\",\"/jsonrpc.php\"],\"cache\":[{\"path\":\"/assets/\",\"max_age\":604800}],\"front_controller\":\"/index.php\"},\"confirm\":true,\"reason\":\"rules\"}") $(curl -sS --unix-socket $CS http://control/v1/sites/kb.test | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["rules"]["entry_points"]), len([l for l in d["locations"] if l.get("from") == "rules"]))') $(grep -q '^refuse = \["/app/", "/data/", "/libs/", "/cli"\]' bench/tmp/sites.d/kb.test.toml && echo yes)"
  check "rules on the wire: only the entry points run, every other .php is 404, refused paths are 404 whatever they hold, the cached directory serves files with its header and runs nothing, a missing path reaches the front controller, and one below the cached directory is a 404 with no lifetime" "200 index /index.php 404 404 404 404 404 404 200 public, max-age=604800 404 200 index /board/1 404 none" "$(curl -sS -w ' %{http_code}' -H 'Host: kb.test' http://127.0.0.1:8096/index.php | awk '{print $NF, $1, $2}') $(for p in /other.php /app/Core/Base.php /data/db.sqlite /data/other.db /libs/ /web.config; do curl -sS -o /dev/null -w '%{http_code} ' -H 'Host: kb.test' http://127.0.0.1:8096$p; done)$(curl -sS -D bench/tmp/kb.h -o /dev/null -w '%{http_code}' -H 'Host: kb.test' http://127.0.0.1:8096/assets/css/app.css) $(grep -i '^cache-control:' bench/tmp/kb.h | sed 's/^[^:]*: //' | tr -d '\r') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: kb.test' http://127.0.0.1:8096/assets/css/x.php) $(curl -sS -w ' %{http_code}' -H 'Host: kb.test' http://127.0.0.1:8096/board/1 | awk '{print $NF, $1, $2}') $(curl -sS -D bench/tmp/kb.h -o /dev/null -w '%{http_code}' -H 'Host: kb.test' http://127.0.0.1:8096/assets/css/gone.css) $(grep -qi '^cache-control:' bench/tmp/kb.h && echo a lifetime || echo none)"
  check "rules that would widen the site are refused: an entry point on a static site, a cache on a proxy site, a front controller that is no entry point, an entry point under a refused path; an app change the rules no longer fit" "400 400 400 400 400" "$(cpost /v1/sites "{\"domain\":\"r1.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/kb.test/web\",\"rules\":{\"entry_points\":[\"/index.php\"]},\"confirm\":true}") $(cpost /v1/sites "{\"domain\":\"r2.test\",\"https\":\"none\",\"user\":null,\"app\":\"proxy\",\"upstream\":\"http://127.0.0.1:9\",\"rules\":{\"cache\":[{\"path\":\"/x/\",\"max_age\":1}]},\"confirm\":true}") $(cpost /v1/sites/kb.test "{\"rules\":{\"entry_points\":[\"/index.php\"],\"front_controller\":\"/admin.php\"},\"confirm\":true}") $(cpost /v1/sites/kb.test "{\"rules\":{\"refuse\":[\"/api/\"],\"entry_points\":[\"/api/x.php\"]},\"confirm\":true}") $(cpost /v1/sites/kb.test "{\"app\":\"proxy\",\"upstream\":\"http://127.0.0.1:9\",\"confirm\":true}")"
  cpost /v1/sites/kb.test/delete '{"confirm":true,"reason":"rules"}' > /dev/null
fi
echo 'wal' > bench/tmp/sites/kb.test/web/data/db.sqlite-wal; echo 'shm' > bench/tmp/sites/kb.test/web/data/db.sqlite-shm; touch -d '-1 minute' bench/tmp/sites/kb.test/web/data/db.sqlite-*
check "the php preset alone refuses SQLite files with their journals (alpha.156) and web.config now" "404 404 404 404 404" "$(cpost /v1/sites "{\"domain\":\"kbp.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/sites/kb.test/web\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"rules\"}" > /dev/null; for p in /data/db.sqlite /data/db.sqlite-wal /data/db.sqlite-shm /data/other.db /web.config; do curl -sS -o /dev/null -w '%{http_code} ' -H 'Host: kbp.test' http://127.0.0.1:8096$p; done | sed 's/ $//'; cpost /v1/sites/kbp.test/delete '{"confirm":true}' > /dev/null)"
# Root additions (2026-10-02, design section 20): a file beside the managed one, owned by whoever
# owns the main configuration (this suite's account), extends a managed site with locations no
# field covers; the site stays managed, and site_show tells an agent where the block goes.
cpost /v1/sites "{\"domain\":\"frag.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/kb.test/web\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"ra\"}" > /dev/null
RA=bench/tmp/sites.d/frag.test.root.toml
check "root additions: site_show names the file before it exists, with the first line it needs" "false $ROOT/$RA yes" "$(curl -sS --unix-socket $CS http://control/v1/sites/frag.test | python3 -c 'import json,sys; d=json.load(sys.stdin)["root_additions"]; print(str(d["present"]).lower(), d["file"], "yes" if "site = \"frag.test\"" in d["note"] else d["note"])')"
printf 'site = "frag.test"\n\n[[location]]\npath = "/outside/"\nalias = "%s/bench/www/"\n\n[[location]]\npath = "/assets/"\ntry_files = ["$uri", "=404"]\n\n[[location]]\npath = "/one.txt"\nmatch = "exact"\n' "$ROOT" > $RA; chmod 644 $RA
check "root additions: after a reload the alias outside the root is served, site_show reports the file and its three locations, explain marks their origin" "200 200 yes true 3 0 yes" "$(cpost /v1/reload '{"confirm":true,"reason":"ra"}') $(curl -sS -o bench/tmp/ra.body -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/outside/index.html) $(cmp -s bench/tmp/ra.body bench/www/index.html && echo yes) $(curl -sS --unix-socket $CS http://control/v1/sites/frag.test | python3 -c 'import json,sys; d=json.load(sys.stdin)["root_additions"]; print(str(d["present"]).lower(), int(d["locations"]))') $("$BIN" -t --explain -c bench/tmp/agensio-test.toml > bench/tmp/ra-explain.out 2> bench/tmp/ra-explain.err; echo -n "$? "; grep -q '# from root:frag.test.root.toml' bench/tmp/ra-explain.out && echo yes || tail -c 400 bench/tmp/ra-explain.err)"
check "root additions: the site stays managed (site_update works, the additions stay served); a pattern that covers an added location for one path is refused naming the file and undone; a group-writable file sets the site's file aside, its running version serving" "200 200 409 yes 200 200 yes 200 200" "$(cpost /v1/sites/frag.test '{"aliases":["www.frag.test"],"confirm":true,"reason":"ra"}') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/outside/index.html) $(cpost /v1/sites/frag.test '{"rules":{"refuse":["/one.txt"]},"confirm":true,"reason":"ra"}') $(grep -q 'the location /one.txt (exact) in frag.test.root.toml can never answer: refuse ./one.txt. refuses every path it takes' bench/tmp/ctl-reply.json && echo yes) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/outside/index.html) $(chmod 664 $RA; cpost /v1/reload '{"confirm":true,"reason":"ra"}') $(grep -q 'writable by its group' bench/tmp/ctl-reply.json && echo yes; chmod 644 $RA) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/outside/index.html) $(cpost /v1/reload '{"confirm":true,"reason":"ra"}')"
check "root additions: that change as a dry run says the reload would refuse it (ok false, load_refused naming the location); nothing written" "200 False load_refused yes no" "$(cpost /v1/sites/frag.test '{"rules":{"refuse":["/one.txt"]},"dry_run":true,"reason":"ra"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); p=[x for x in d.get("problems", []) if x.get("code") == "load_refused"]; print(d.get("ok"), p[0]["code"] if p else d, "yes" if p and "the location /one.txt (exact) in frag.test.root.toml can never answer" in p[0]["detail"] else "no")') $(grep -q '/one.txt' bench/tmp/sites.d/frag.test.toml && echo yes || echo no)"
check "root additions: a pattern that covers an added directory whole is taken: the directory is a 404, health and -t name the two lines, and the site takes the pattern out again" "200 200 200 404 location_refused True True 200 200" "$(cpost /v1/sites/frag.test '{"rules":{"refuse":["/assets/"]},"dry_run":true,"reason":"ra"}') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/assets/css/app.css) $(cpost /v1/sites/frag.test '{"rules":{"refuse":["/assets/"]},"confirm":true,"reason":"ra"}') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/assets/css/app.css) $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x.get("site") == "frag.test" and x["code"].endswith("_refused")]; print(*(sorted({x["code"] for x in f}) or ["none"]), any("the location /assets/ in frag.test.root.toml serves nothing" in x["message"] for x in f))') $("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 | grep "the location /assets/ in frag.test.root.toml serves nothing: refuse '/assets/'" > /dev/null && echo True) $(cpost /v1/sites/frag.test '{"rules":{},"confirm":true,"reason":"ra"}') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: frag.test' http://127.0.0.1:8096/assets/css/app.css)"
check "root additions: a disabled site leaves an orphan the load keeps with a warning; health says so with the fix; enabling brings it back" "200 yes yes 200 0" "$(cpost /v1/sites/frag.test/disable '{"confirm":true,"reason":"ra"}') $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["findings"] if x["code"] == "root_additions_orphan"]; print("yes" if len(f) == 1 and f[0]["site"] == "frag.test" and "disabled" in f[0]["message"] and "site-enable frag.test" in f[0]["fix"] else f)') $(t=$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 >/dev/null); grep -q 'frag.test.root.toml holds root additions for site frag.test' <<< "$t" && echo yes) $(cpost /v1/sites/frag.test/enable '{"confirm":true,"reason":"ra"}') $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len([x for x in d["findings"] if x["code"] == "root_additions_orphan"]))')"
check "root additions: a plain delete sets the file aside as .bak beside the site file's .bak, still there to rename back, names it in the answer; no orphan warning follows" "200 yes yes yes yes 0" "$(cpost /v1/sites/frag.test/delete '{"confirm":true,"reason":"ra"}') $([ -f $RA.bak ] && [ ! -e $RA ] && echo yes) $([ -f bench/tmp/sites.d/frag.test.toml.bak ] && echo yes) $(python3 -c "import json; d=json.load(open('bench/tmp/ctl-reply.json')); print('yes' if d['root_additions_set_aside'] == ['$ROOT/$RA.bak'] and 'rename both back' in d['root_additions_note'] else d)") $(grep -q "sites/frag.test/delete (ra): delete .*; root additions set aside: $ROOT/$RA -> $ROOT/$RA.bak" bench/tmp/audit.log && echo yes) $("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 >/dev/null | grep -c 'holds root additions')"
rm -f $RA.bak
# Approvals (docs/design-site-operations.md 27): pip_install waits for a person's approval with a code
# from an authenticator app. This server runs without the root helper, so it checks codes itself
# against its own approver files (bench/tmp/approvers, this account's, 0600); the codes are computed
# here from the secret, as the app would.
rm -rf bench/tmp/approvers
"$BIN" approver-add tester -c bench/tmp/agensio-test.toml > bench/tmp/approver-add.out 2>&1
check "approver-add: the secret once, as base32 and an otpauth URI; the directory 0700 and the file 0600, this account's; approvers lists it; a second add is refused" "yes 700 600 tester 1" \
  "$(grep -q 'otpauth://totp/agensio:tester@' bench/tmp/approver-add.out && grep -q 'secret:' bench/tmp/approver-add.out && echo yes) $(stat -c %a bench/tmp/approvers) $(stat -c %a bench/tmp/approvers/tester.totp) $("$BIN" approvers -c bench/tmp/agensio-test.toml | cut -d' ' -f1) $("$BIN" approver-add tester -c bench/tmp/agensio-test.toml > /dev/null 2>&1; echo $?)"
# The site's virtualenv as pip_install's dry run needs it (the change is checked before it waits).
V=bench/tmp/state/$(id -un)/venvs/dj.test; mkdir -p $V/bin; touch $V/pyvenv.cfg; printf '#!/bin/sh\necho pip "$@"\n' > $V/bin/pip; chmod 755 $V/bin/pip
check "approvals: pip_install through MCP waits (pending, the server's reasons and warning), a code or user_confirmed argument is refused, a forged user_confirmed through the API waits all the same, a dry run says it would wait and stores nothing; approvals_ask without a dialog hands the person ctl approve, with one a wrong code approves nothing; the right code approves the change named and only it; a code without the ids it approves is refused, and the same code twice; ctl approve --list shows the reasons, without a terminal it asks nothing; --reject drops one" \
  "pending code-refused uc-refused 202 dry-noted 0 terminal-line elicit wrong-refused 200 done-or-failed 1 reused-refused listed no-terminal rejected" \
  "$(python3 - "$BIN" "$CS" bench/tmp/approvers/tester.totp <<'PYT'
import base64, hashlib, hmac, json, struct, subprocess, sys, time
binary, sock, secret_file = sys.argv[1], sys.argv[2], sys.argv[3]
secret = [l.split("=", 1)[1].strip() for l in open(secret_file) if l.startswith("secret")][0]
def code(at):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)
def api(method, path, body=None):
    args = ["curl", "-sS", "-o", "/dev/stdout", "-w", "\n%{http_code}", "--unix-socket", sock, "-X", method, "http://control" + path]
    if body is not None: args += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(args, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return int(out[1]), (json.loads(out[0]) if out[0].strip() else {})
def start(caps):
    p = subprocess.Popen([binary, "mcp", "--socket", sock], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    send(p, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": caps, "clientInfo": {"name": "test", "version": "1.0"}}})
    read(p)
    return p
def send(p, m): p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
def read(p): return json.loads(p.stdout.readline())
def text(r): return " ".join(c["text"] for c in r["result"]["content"])
def call(i, tool="site_task", **extra):
    args = {"name": "dj.test", "task": "pip_install", "params": {"packages": "wagtail"}, "confirm": True, "reason": "t"} if tool == "site_task" else {}
    args.update(extra)
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": args}}
out = []
p = start({})
send(p, call(2)); r = read(p)
sc = r["result"].get("structuredContent", {})
first = sc.get("id", "")
out.append("pending" if not r["result"]["isError"] and sc.get("pending") and "Python packages" in " ".join(sc.get("needs_approval", [])) and "pypi.org" in sc.get("preview", "") else text(r)[:300])
send(p, call(3, code="123456")); r = read(p)
out.append("code-refused" if r["result"]["isError"] and "typed by the person" in text(r) else text(r)[:200])
send(p, call(4, user_confirmed="mcp")); r = read(p)
out.append("uc-refused" if r["result"]["isError"] and "no argument" in text(r) else text(r)[:200])
st, forged = api("POST", "/v1/sites/dj.test/task", {"task": "pip_install", "params": {"packages": "wagtail"}, "confirm": True, "reason": "forged", "user_confirmed": "terminal"})
out.append(str(st) if forged.get("pending") else str(st) + str(forged)[:200])
waiting = len([a for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting"])
st, dry = api("POST", "/v1/sites/dj.test/task", {"task": "pip_install", "params": {"packages": "wagtail"}, "confirm": True, "dry_run": True})
after = len([a for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting"])
out.append("dry-noted" if dry.get("needs_approval") and "approval_note" in dry else str(dry)[:200])
out.append(str(after - waiting))
send(p, call(5, tool="approvals_ask")); r = read(p)
out.append("terminal-line" if "agensio ctl approve" in text(r) and "Never ask the person for the code" in text(r) else text(r)[:200])
p.stdin.close(); p.wait()
p = start({"elicitation": {}})
send(p, call(6, tool="approvals_ask")); q = read(p)
out.append("elicit" if q.get("method") == "elicitation/create" and "pypi.org" in q["params"]["message"] and q["params"]["requestedSchema"]["properties"]["code"]["type"] == "string" else str(q)[:200])
send(p, {"jsonrpc": "2.0", "id": q["id"], "result": {"action": "accept", "content": {"code": "000000" if code(time.time()) != "000000" else "111111"}}}); r = read(p)
out.append("wrong-refused" if r["result"]["isError"] and "matches no approver" in text(r) else text(r)[:200])
p.stdin.close(); p.wait()
now = time.time()
st, ok = api("POST", "/v1/approvals", {"code": code(now), "ids": [first]})
out.append(str(st))
res = ok.get("results", [{}])[0]
out.append("done-or-failed" if res.get("id") == first and res.get("state") in ("done", "failed") and ok.get("approved_by") == "tester" else str(ok)[:300])
out.append(str(len(ok.get("results", []))))
still = [a["id"] for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting"]
st, noids = api("POST", "/v1/approvals", {"code": code(now)})  # never "whatever waits now"
st2, again = api("POST", "/v1/approvals", {"code": code(now), "ids": still[:1]})
out.append("reused-refused" if st == 400 and "ids" in noids.get("error", "") and st2 == 403 and "matches no approver" in again.get("error", "") else str(st) + str(noids)[:100] + str(st2) + str(again)[:200])
lst = subprocess.run([binary, "ctl", "approve", "--list", "--socket", sock], capture_output=True, text=True).stdout
out.append("listed" if "!! installs the Python packages" in lst and "forged" in lst else lst[:300])
na = subprocess.run([binary, "ctl", "approve", "--socket", sock], capture_output=True, text=True, stdin=subprocess.DEVNULL, start_new_session=True)
out.append("no-terminal" if na.returncode == 1 and "no terminal" in na.stderr else na.stderr[:200])
pend = [a["id"] for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting"]
rj = subprocess.run([binary, "ctl", "approve", "--reject", pend[0], "--socket", sock], capture_output=True, text=True)
st = [a["state"] for a in api("GET", "/v1/approvals")[1]["approvals"] if a["id"] == pend[0]]
out.append("rejected" if rj.returncode == 0 and st == ["rejected"] else rj.stdout[:200] + str(st))
print(" ".join(out))
PYT
)"
# Step 3 of design 27.7: what else waits (the raw API, nothing approved by the lib here): a site_update
# that makes other files run or widens access, a redirect elsewhere, the environment, a password user,
# the trash; what does not: hsts, a redirect or canonical to the site's own domain, a new static site; a secret
# handed out once, by id; an install the dry run refuses is never stored.
mkdir -p bench/tmp/sites/g3.test/web bench/tmp/sites/g3php/web; echo '<?php echo 1;' > bench/tmp/sites/g3php/web/index.php
check "approvals, step 3: what waits and what does not" "201 200 202-diff 202-redirect 200 202-alias 200 202-canonical 202-taken 200 202-taken 202-widen 200 200 202-refuse 202-env-names 202-reveal secret-by-id-once 202-user password-by-id-once 400-no-store 202-php-root 202-trash" \
  "$(python3 - "$BIN" "$CS" "$ROOT" <<'PYT'
import json, subprocess, sys
binary, sock, root = sys.argv[1:4]
def api(method, path, body=None):
    args = ["curl", "-sS", "-o", "/dev/stdout", "-w", "\n%{http_code}", "--unix-socket", sock, "-X", method, "http://control" + path]
    if body is not None: args += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(args, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return int(out[1]), (json.loads(out[0]) if out[0].strip() else {})
def approve(*ids):
    out = subprocess.run([sys.executable, "tests/approve-code.py", "--raw", sock, "bench/tmp/agensio-test.toml", binary, *ids], capture_output=True, text=True).stdout  # raw: the handout by id is what the rows below test
    return json.loads(out) if out.strip() else {}
out = []
st, _ = api("POST", "/v1/sites", {"domain": "g3.test", "https": "none", "user": None, "app": "static", "root": root + "/bench/tmp/sites/g3.test/web", "listen_plain": "127.0.0.1:8096",
                                  "rules": {"restricted": [{"path": "/admin/", "allow": ["10.0.0.1"]}]}, "confirm": True, "reason": "g3"})
out.append(str(st))  # a new static site into an empty directory: at once
st, _ = api("POST", "/v1/sites/g3.test", {"hsts": "1w", "confirm": True, "reason": "hsts"}); out.append(str(st))  # hardening: at once
st, d = api("POST", "/v1/sites/g3.test", {"app": "php", "php_socket": "unix:" + root + "/bench/tmp/php/fpm.sock", "confirm": True, "reason": "php"})
out.append("202-diff" if st == 202 and d.get("pending") and "app static becomes php" in " ".join(d["needs_approval"]) and '+app = "php"' in d["preview"] else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, d = api("POST", "/v1/sites/g3.test", {"redirects": [{"from": "/go", "to": "https://elsewhere.example/", "status": 302}], "confirm": True, "reason": "r"})
out.append("202-redirect" if st == 202 and "another host" in " ".join(d.get("needs_approval", [])) else str(st))
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, _ = api("POST", "/v1/sites/g3.test", {"redirects": [{"from": "/go", "to": "https://g3.test/there", "status": 302}], "confirm": True, "reason": "r"}); out.append(str(st))
# An alias is not the site's own host: whoever writes the redirect could add it, in the same call or the one before (alpha.167).
st, d = api("POST", "/v1/sites/g3.test", {"aliases": ["elsewhere.example"], "redirects": [{"from": "/go", "to": "https://elsewhere.example/", "status": 302}], "confirm": True, "reason": "r"})
out.append("202-alias" if st == 202 and "another host" in " ".join(d.get("needs_approval", [])) else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, _ = api("POST", "/v1/sites/g3.test", {"redirects": [], "aliases": ["elsewhere.example", "www.g3.test"], "confirm": True, "reason": "r"}); out.append(str(st))
st, d = api("POST", "/v1/sites/g3.test", {"canonical": "elsewhere.example", "confirm": True, "reason": "r"})
out.append("202-canonical" if st == 202 and "another host: canonical elsewhere.example" in " ".join(d.get("needs_approval", [])) else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
# The other way round: a site that redirects to its own domain takes a name outside it, whichever comes last (alpha.167).
gone = "sends the visitors of elsewhere.example, outside the site's domain g3.test, to www.g3.test"
st, d = api("POST", "/v1/sites/g3.test", {"canonical": "www.g3.test", "confirm": True, "reason": "r"})
out.append("202-taken" if st == 202 and d.get("needs_approval") == [gone] else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, _ = api("POST", "/v1/sites/g3.test", {"aliases": ["www.g3.test"], "canonical": "www.g3.test", "confirm": True, "reason": "r"}); out.append(str(st))
st, d = api("POST", "/v1/sites/g3.test", {"aliases": ["elsewhere.example", "www.g3.test"], "confirm": True, "reason": "r"})
out.append("202-taken" if st == 202 and d.get("needs_approval") == [gone] else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, _ = api("POST", "/v1/sites/g3.test", {"canonical": "", "aliases": [], "confirm": True, "reason": "r"})
st, d = api("POST", "/v1/sites/g3.test", {"rules": {"restricted": [{"path": "/admin/", "allow": ["10.0.0.1", "10.0.0.2"]}]}, "confirm": True, "reason": "w"})
out.append("202-widen" if st == 202 and "widens the address rule on /admin to 10.0.0.2" in " ".join(d.get("needs_approval", [])) else str(st) + " ".join(d.get("needs_approval", [])))
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
# A refused path: added at once, dropped at once where a pattern kept covers it, answered again only with a code.
g3 = [{"path": "/admin/", "allow": ["10.0.0.1"]}]
st, _ = api("POST", "/v1/sites/g3.test", {"rules": {"restricted": g3, "refuse": ["/vendor/", "/vendor/bin/", "/readme.html"]}, "confirm": True, "reason": "rf"}); out.append(str(st))
st, _ = api("POST", "/v1/sites/g3.test", {"rules": {"restricted": g3, "refuse": ["/vendor/", "/readme.html"]}, "confirm": True, "reason": "rf"}); out.append(str(st))
st, d = api("POST", "/v1/sites/g3.test", {"rules": {"restricted": g3, "refuse": ["/vendor/"]}, "confirm": True, "reason": "rf"})
out.append("202-refuse" if st == 202 and d.get("needs_approval") == ["answers paths the site refused until now: /readme.html"] else str(st) + str(d)[:300])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, d = api("POST", "/v1/sites/dj.test/env", {"set": {"DATABASE_URL": "postgres://u:hunter2@db.example/x"}, "generate": ["DJANGO_SECRET_KEY"], "confirm": True, "reason": "env"})
out.append("202-env-names" if st == 202 and "DATABASE_URL" in d.get("preview", "") and "hunter2" not in json.dumps(d) else str(st) + str(d)[:200])
ok = approve(d.get("id", ""))
st, d = api("GET", "/v1/sites/dj.test/env?reveal=DATABASE_URL")
rid = d.get("id", "")
out.append("202-reveal" if st == 202 and "reveals the values of DATABASE_URL" in " ".join(d.get("needs_approval", [])) and "hunter2" not in json.dumps(d) else str(st) + str(d)[:200])
ok = approve(rid)
_, lst = api("GET", "/v1/approvals"); _, one = api("GET", "/v1/approvals/" + rid); _, two = api("GET", "/v1/approvals/" + rid)
out.append("secret-by-id-once" if "hunter2" not in json.dumps(lst) and "hunter2" in json.dumps(one.get("result", {})) and "hunter2" not in json.dumps(two) else "leak:" + str(ok)[:100] + str(one)[:200])
st, d = api("POST", "/v1/sites/g3.test/auth-users", {"user": "anna", "generate": True, "confirm": True, "reason": "u"})
uid_ = d.get("id", "")
out.append("202-user" if st == 202 and "password user anna" in " ".join(d.get("needs_approval", [])) else str(st) + str(d)[:200])
ok = approve(uid_)
_, lst = api("GET", "/v1/approvals"); _, one = api("GET", "/v1/approvals/" + uid_); _, two = api("GET", "/v1/approvals/" + uid_)
pw = one.get("result", {}).get("password", "")
out.append("password-by-id-once" if len(pw) == 19 and pw not in json.dumps(lst) and pw not in json.dumps(two) and pw not in json.dumps(ok) else "pw:" + str(one)[:200])
st, d = api("POST", "/v1/sites/g3.test/install", {"url": "http://plain.example/a.tgz", "confirm": True, "reason": "i"})
_, lst = api("GET", "/v1/approvals")
out.append("400-no-store" if st == 400 and not any(a["state"] == "waiting" and a["path"].endswith("/install") for a in lst["approvals"]) else str(st))
st, d = api("POST", "/v1/sites", {"domain": "g3php.test", "https": "none", "user": None, "app": "php", "php_socket": "unix:" + root + "/bench/tmp/php/fpm.sock", "root": root + "/bench/tmp/sites/g3php/web", "listen_plain": "127.0.0.1:8096", "confirm": True, "reason": "p"})
out.append("202-php-root" if st == 202 and "is not empty, and once the site exists everything it serves or runs as PHP comes from there" in " ".join(d.get("needs_approval", [])) else str(st) + str(d)[:200])
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
st, d = api("POST", "/v1/trash/g3.test-20260101-000000/delete", {"confirm": True, "reason": "t"})
out.append("202-trash" if st == 202 and "for good" in " ".join(d.get("needs_approval", [])) else str(st))
api("POST", "/v1/approvals/" + d.get("id", "x") + "/reject", {})
print(" ".join(out))
PYT
)"
# A dry run runs nothing (the alpha.125 report). The gate lets a dry run through unapproved for the
# handler to answer without changing anything, but the environment, a reveal by POST, the trash and a
# site's disable read no dry_run and ran (a password user refused the field): a command without a dry
# run now refuses one before anything. The environment has its own, and a change it refuses is never
# stored for a person.
check "dry runs: a command without one refuses it, the environment's writes nothing, a change its dry run refuses waits for no one and says no approval" \
  "env-dry-unwritten 400-dry-unnoted 400-reveal 400-user 400-trash 400-disable 400-unstored" \
  "$(python3 - "$CS" <<'PYT'
import json, subprocess, sys
sock = sys.argv[1]
def api(method, path, body=None):
    args = ["curl", "-sS", "-o", "/dev/stdout", "-w", "\n%{http_code}", "--unix-socket", sock, "-X", method, "http://control" + path]
    if body is not None: args += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(args, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return int(out[1]), (json.loads(out[0]) if out[0].strip() else {})
def waiting(suffix):
    return [a["id"] for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting" and a["path"].endswith(suffix)]
out = []
st, d = api("POST", "/v1/sites/dj.test/env", {"set": {"DRY_ONLY": "x"}, "dry_run": True, "confirm": True, "reason": "dry"})
env = open("bench/tmp/env/dj.test.env").read()
out.append("env-dry-unwritten" if st == 200 and d.get("dry_run") and "DRY_ONLY" in d.get("set", []) and "DRY_ONLY" not in env and d.get("needs_approval") and "approval_note" in d else str(st) + " written:" + str("DRY_ONLY" in env) + str(d)[:200])
# A dry run the server refuses says nothing of an approval: the real change is refused too (the alpha.127 report, S1).
st, d = api("POST", "/v1/sites/dj.test/env", {"set": {"e": "1"}, "dry_run": True, "confirm": True, "reason": "dry"})
out.append("400-dry-unnoted" if st == 400 and "needs_approval" not in d and "approval_note" not in d else str(st) + str(d)[:200])
st, d = api("POST", "/v1/sites/dj.test/env", {"reveal": ["DATABASE_URL"], "dry_run": True, "confirm": True, "reason": "dry"})
out.append("400-reveal" if st == 400 and "hunter2" not in json.dumps(d) else str(st) + (" leaked" if "hunter2" in json.dumps(d) else ""))
st, d = api("POST", "/v1/sites/g3.test/auth-users", {"user": "dryrun", "generate": True, "dry_run": True, "confirm": True, "reason": "dry"})
_, users = api("GET", "/v1/sites/g3.test/auth-users")
out.append("400-user" if st == 400 and "dryrun" not in json.dumps(users) else str(st) + " created:" + str("dryrun" in json.dumps(users)))
st, d = api("POST", "/v1/trash/g3.test-20260101-000000/delete", {"dry_run": True, "confirm": True, "reason": "dry"})
out.append("400-trash" if st == 400 and "has no dry run" in d.get("error", "") else str(st))
st, d = api("POST", "/v1/sites/g3.test/disable", {"dry_run": True, "confirm": True, "reason": "dry"})
s2, _ = api("GET", "/v1/sites/g3.test")
out.append("400-disable" if st == 400 and s2 == 200 else str(st) + " site:" + str(s2))
if s2 != 200: api("POST", "/v1/sites/g3.test/enable", {"confirm": True, "reason": "dry"})
st, d = api("POST", "/v1/sites/dj.test/env", {"set": {"PATH": "/tmp"}, "confirm": True, "reason": "dry"})
left = waiting("/env")
out.append("400-unstored" if st == 400 and not left and "needs_approval" not in d and "approval_note" not in d else str(st) + " waiting:" + str(len(left)) + str(d)[:200])
for i in left: api("POST", "/v1/approvals/" + i + "/reject", {})
print(" ".join(out))
PYT
)"
# ctl and a secret (the alpha.126 report): --dry-run on a read (a reveal, a file's read) was dropped, so
# the real read was queued; ctl approve took a secret the requester was to get by id. On a terminal, as
# a person types them: approving another's reveal shows no value, the requester gets it; a reveal typed
# at the terminal is that terminal's, shown there.
check "ctl: --dry-run on a read refused, saying what waits only where something does, nothing queued; ctl approve leaves a secret to whoever asked; a reveal typed at a terminal shows it there" \
  "2-refused 2-refused 2-refused 0-waiting approve-shows-none requester-gets-it typed-shown" \
  "$(python3 - "$BIN" "$CS" <<'PYT'
import importlib.util, json, os, pty, secrets, select, subprocess, sys, time
binary, sock = sys.argv[1:3]
config = "bench/tmp/agensio-test.toml"
spec = importlib.util.spec_from_file_location("approve_code", "tests/approve-code.py")
ac = importlib.util.module_from_spec(spec); spec.loader.exec_module(ac)
def api(method, path, body=None):
    args = ["curl", "-sS", "-o", "/dev/stdout", "-w", "\n%{http_code}", "--unix-socket", sock, "-X", method, "http://control" + path]
    if body is not None: args += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(args, capture_output=True, text=True).stdout.rsplit("\n", 1)
    return int(out[1]), (json.loads(out[0]) if out[0].strip() else {})
def waiting():
    return [a["id"] for a in api("GET", "/v1/approvals")[1]["approvals"] if a["state"] == "waiting"]
def on_tty(argv):  # argv on a pseudo-terminal with a fresh approver whose code is typed when asked
    name = "pty-" + secrets.token_hex(3)
    subprocess.run([binary, "approver-add", name, "-c", config], check=True, capture_output=True)
    secret = [l.split("=", 1)[1].strip() for l in open(os.path.join(os.path.dirname(os.path.abspath(config)), "approvers", name + ".totp")) if l.startswith("secret")][0]
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(argv[0], argv)
    text, typed = b"", False
    try:
        while select.select([fd], [], [], 20)[0]:
            try: chunk = os.read(fd, 4096)
            except OSError: break
            if not chunk: break
            text += chunk
            if not typed and b"Code from your authenticator app" in text:
                os.write(fd, (ac.code_at(secret, int(time.time() // 30)) + "\n").encode()); typed = True
    finally:
        try: os.kill(pid, 9)  # gone already, or stuck waiting: never hang the suite
        except OSError: pass
        os.waitpid(pid, 0)
        subprocess.run([binary, "approver-remove", name, "-c", config], capture_output=True)
    return text.decode(errors="replace")
out = []
# What waits without the flag is said where something does: a reveal, a credential file's read (the alpha.127 report, S2).
for argv, says in ((["site-env", "dj.test", "--reveal", "DATABASE_URL"], "without it, a reveal waits for a person's code"),
                   (["site-file-read", "g3.test", "index.html"], "a credential file's read waits for a person's code; any other file is read at once"), (["site-env", "dj.test"], None)):
    r = subprocess.run([binary, "ctl", *argv, "--dry-run", "--socket", sock], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    said = says in r.stderr if says else "person's code" not in r.stderr
    out.append("2-refused" if r.returncode == 2 and "has no dry run" in r.stderr and said else str(r.returncode) + ":" + (r.stdout + r.stderr)[:160].replace(" ", "_"))
left = waiting()
out.append(str(len(left)) + "-waiting")
for i in left: api("POST", "/v1/approvals/" + i + "/reject", {})
st, d = api("GET", "/v1/sites/dj.test/env?reveal=DATABASE_URL")
rid = d.get("id", "")
shown = on_tty([binary, "ctl", "approve", rid, "--socket", sock])
out.append("approve-shows-none" if "done (200)" in shown and "hunter2" not in shown and "handed out once" in shown else "approve:" + shown[-160:].replace(" ", "_").replace("\n", "|"))
_, one = api("GET", "/v1/approvals/" + rid)
out.append("requester-gets-it" if "hunter2" in json.dumps(one.get("result", {})) else "requester:" + json.dumps(one.get("result", {}))[:120].replace(" ", "_"))
typed = on_tty([binary, "ctl", "site-env", "dj.test", "--reveal", "DATABASE_URL", "--socket", sock])
out.append("typed-shown" if "hunter2" in typed else "typed:" + typed[-160:].replace(" ", "_").replace("\n", "|"))
for i in waiting(): api("POST", "/v1/approvals/" + i + "/reject", {})
print(" ".join(out))
PYT
)"
check "the audit log: the queued change and the approval, by the approver's name; the run recorded as approved with a code" "yes yes yes" \
  "$(grep -q 'sites/dj.test/task (t): waits for approval [0-9a-f]\{12\}: installs the Python packages' bench/tmp/audit.log && echo yes) $(grep -q 'approvals ([0-9a-f]\{12\}): approved by tester' bench/tmp/audit.log && echo yes) $(grep -q 'running task pip_install packages=wagtail in .*, approved by tester with an authenticator code (approval [0-9a-f]\{12\})' bench/tmp/audit.log && echo yes)"
# Without the helper, as the account the server runs as (rt.test's own): the template row needs the
# application's Gemfile first; the unit is refused for a site without an account of its own.
check "database_config needs the application first (rt.test); site-unit refuses a site without its own account (rails.test)" "409 yes 409 yes" "$(cpost /v1/sites/rt.test/task '{"task":"database_config","confirm":true,"reason":"t"}') $(grep -q 'Gemfile, which does not exist' bench/tmp/ctl-reply.json && echo yes) $(curl -sS -o bench/tmp/unit.json -w '%{http_code}' --unix-socket $CS http://control/v1/sites/rails.test/unit) $(grep -q 'no account of its own' bench/tmp/unit.json && echo yes)"
cpost /v1/sites/rails.test/delete '{"confirm":true}' > /dev/null
# The configuration cookbook (docs/examples.md): every recipe loads with -t, its ctl lines and
# MCP names exist, its links resolve (tests/examples.sh, which says how).
check "cookbook: every recipe of docs/examples.md loads and names what exists (tests/examples.sh)" "0" \
  "$(tests/examples.sh "$BIN" > bench/tmp/examples.out 2>&1; echo $?)"
# Connections to origins shared by the workers (docs/design-upstream-pool.md; tests/shared-pool.sh, its own server).
check "shared pool: four workers hold one connection to an origin they ask seldom (tests/shared-pool.sh)" "0" \
  "$(tests/shared-pool.sh "$BIN" > bench/tmp/shared-pool.out 2>&1; echo $?)"
# An origin's answer on its way to the client (docs/design-proxy-streaming.md; tests/proxy-streaming.sh, its own server and origin).
check "proxy answers: every size in every framing, streamed and buffered, over each protocol (tests/proxy-streaming.sh)" "0" \
  "$(tests/proxy-streaming.sh "$BIN" > bench/tmp/proxy-streaming.out 2>&1; echo $?)"
# An automatic certificate's order a CA refuses (docs/tls.md 2.2; tests/acme-retry.sh, its own server and a CA that only refuses).
check "automatic certificates: what an order does when the CA refuses it (tests/acme-retry.sh)" "0" \
  "$(tests/acme-retry.sh "$BIN" > bench/tmp/acme-retry.out 2>&1; echo $?)"
wait "$ACME_WAIT"; ACME_WAIT=$?
check "automatic certificates: a stop ends an order's waits at once, and how long they are is the CA's to say (tests/acme-wait.sh)" "0" "$ACME_WAIT"
# A path answered as another path (docs/design-rewrite.md; tests/rewrite.sh, its own server, application, scripts and php-fpm).
check "rewrite rules: what each handler is told, the protections on both paths, the limits, every protocol, a reload (tests/rewrite.sh)" "0" \
  "$(tests/rewrite.sh "$BIN" > bench/tmp/rewrite.out 2>&1; echo $?)"
# One broken site file never stops the others (design section 26; tests/isolation.sh, its own server).
check "isolation: a site file that does not load is set aside, the other sites serve (tests/isolation.sh)" "0" \
  "$(tests/isolation.sh "$BIN" > bench/tmp/isolation.out 2>&1; echo $?)"
check "docs/known-vulnerabilities.md is what its list and its history give" "same" "$(python3 -I scripts/known-vulnerabilities.py verify 2>&1 && echo -n same)"
check "reference: docs/keys.md is what the binary prints, and the socket serves the table with running values" "same 268 0 restart file" "$(diff -q <("$BIN" keys --markdown) docs/keys.md > /dev/null && echo -n same || echo -n differ; curl -sS --unix-socket $CS http://control/v1/config/reference | python3 -c 'import json,sys; d=json.load(sys.stdin); w=[k for k in d["keys"] if k["key"]=="workers" and k["table"]=="[server]"][0]; print("", len(d["keys"]), w["running"], w["applies"], w["via"])')"
# The key table in parts: whole it is 113,000 characters, which an MCP host cuts or puts into a file (bench/mcp/questions.md).
refq() { curl -sS --unix-socket $CS -w '\n%{http_code}' "http://control/v1/config/reference?$1" | python3 -c '
import json,sys
*body, code = sys.stdin.read().split("\n"); d = json.loads("\n".join(body)); keys = d.get("keys", [])
print(code, len(keys), "/".join(sorted({k["table"] for k in keys})), len(d.get("tables", {})), d.get("error", "-")[:70], sep="|")'; }
check "reference: the names alone in a few KB, one key in every table that has it, one table, both" \
  "200|0||31|- yes | 200|3|[server]/php = {}/proxy = {}|0|- | 200|18|[[site.location]]|0|- | 200|1|[server]|0|-" \
  "$(refq names=1) $([ "$(curl -sS --unix-socket $CS 'http://control/v1/config/reference?names=1' | wc -c)" -lt 6000 ] && echo yes) | $(refq key=idle_timeout) | $(refq table=site.location) | $(refq 'key=idle_timeout&table=%5Bserver%5D')"
check "reference: what does not exist is said, with the nearest name" \
  "404|0||0|agensio has no key 'idle_timeuot' (did you mean 'idle_timeout'?); a ke | 404|0||0|the table cache has no key 'idle_timeout'; it is a key of [server], ph | 404|0||0|agensio has no table 'location'; the tables are [server], [[site.locat" \
  "$(refq key=idle_timeuot) | $(refq 'key=idle_timeout&table=cache') | $(refq table=location)"
mcpref() { printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"config_reference","arguments":'"$1"'}}' | "$BIN" mcp --socket $CS | python3 -c '
import json,sys
r = json.loads(sys.stdin.readline())["result"]; d = json.loads(r["content"][0]["text"])
print(len(d.get("tables", {})), len(d.get("keys", [])), r["isError"])'; }
check "reference: the MCP tool gives the names first, then the key or the table asked for; ctl one key" "31 0 False | 0 1 False | 0 8 False | 0 0 True | 31 0 False | max_size" \
  "$(mcpref '{}') | $(mcpref '{"key":"exclude_paths"}') | $(mcpref '{"table":"[cache]"}') | $(mcpref '{"key":"autoindex"}') | $(mcpref '{"key":""}') | $("$BIN" ctl --socket $CS reference max_size | python3 -c 'import json,sys; print(" ".join(k["key"] for k in json.load(sys.stdin)["keys"]))')"
check "secrets: the presets catalogue lists each preset's credential files" "/wp-config.php /sites/default/settings.php" "$(curl -sS --unix-socket $CS http://control/v1/presets | python3 -c 'import json,sys; p={x["app"]:x for x in json.load(sys.stdin)["presets"]}; print(p["wordpress"]["secrets"][0], p["drupal"]["secrets"][0])')"
check "install: uploads-delete removes the file; the list is empty" "0 no 0" "$(ctl uploads-delete wp.tgz --yes --reason done --socket $CS > /dev/null; echo -n "$? "; [ -e bench/tmp/state/uploads/wp.tgz ] && echo -n yes || echo -n no; echo -n " "; ctl uploads --socket $CS | grep -o '"file":' | wc -l | tr -d ' ')"
check "install: every step is in the audit log" "yes yes yes" "$(grep -q 'uploads/wp.tgz: stored' bench/tmp/audit.log && echo yes) $(grep -q 'sites/inst.test/install (t): installed' bench/tmp/audit.log && echo yes) $(grep -q 'uploads/wp.tgz/delete (done): deleted' bench/tmp/audit.log && echo yes)"
cpost /v1/sites/inst.test/delete '{"confirm":true}' > /dev/null; cpost /v1/sites/wpinst.test/delete '{"confirm":true}' > /dev/null

# A control command is chosen by its own request's path (the memory-safety review of 2026-11-19, N2): a
# POST whose body comes after its head was run, once the body had been read, as a command for the path of
# whichever request worker 0 had routed meanwhile, with the caller's role and body. An unknown command
# answers with the path it was taken for, so this row changes nothing on the server.
late_body=$(python3 - "$CS" <<'PYT'
import json, socket, sys, time
def conn():
    c = socket.socket(socket.AF_UNIX); c.settimeout(5); c.connect(sys.argv[1]); return c
body = b'{"confirm":true,"reason":"a body that comes after its head"}'
a = conn()
a.sendall(b"POST /v1/no-such-command HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body))
time.sleep(0.2)
b = conn()
b.sendall(b"GET /v1/status HTTP/1.1\r\nHost: control\r\nConnection: close\r\n\r\n")
while b.recv(65536): pass
b.close()
a.sendall(body)
data = b""
while True:
    d = a.recv(65536)
    if not d: break
    data += d
try:
    print(json.loads(data.split(b"\r\n\r\n", 1)[1]).get("path"))
except Exception:
    print(data.split(b"\r\n")[0].decode(errors="replace"))
PYT
)
check "control: a POST whose body comes after its head runs as its own path, whatever worker 0 routed meanwhile" "/v1/no-such-command" "$late_body"

# ---- read boundaries (2026-09-20, the "GETGET" report): every split of a request line,
# hundreds of requests on one connection, two requests in one write, and the exact
# trigger: a request answered after the abort watch of a slow exchange was armed. ----
boundary=$(python3 - "$ROOT" <<'PYT'
import os, socket, ssl, sys, time
root = sys.argv[1]
INDEX = os.path.getsize(root + "/bench/www/index.html"); CSS = os.path.getsize(root + "/bench/www/style.css")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def read_response(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk: return None, b""
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    length = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length")][0].split(":")[1])
    while len(body) < length: body += conn.recv(65536)
    return head.split(b"\r\n")[0].decode(), body
def plain(): return socket.create_connection(("127.0.0.1", 8080))
def tls(): return ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8443)), server_hostname="localhost")
out = []
req = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n"
# A: every split point of the request, plain and TLS, one connection each.
for name, connect in (("plain", plain), ("tls", tls)):
    bad = []
    for i in range(1, len(req)):
        c = connect(); c.settimeout(5)
        c.sendall(req[:i]); time.sleep(0.02); c.sendall(req[i:])
        status, body = read_response(c)
        c.close()
        if status != "HTTP/1.1 200 OK" or len(body) != INDEX: bad.append(i)
    out.append("%s-splits=%s" % (name, "ok" if not bad else "bad@%s" % bad[:5]))
# B: 240 requests down one keep-alive connection, varied method, path length and headers.
c = plain(); c.settimeout(5); wrong = 0
for i in range(240):
    path = "/index.html" if i % 3 else "/style.css"
    extra = "".join("X-H%d: %s\r\n" % (k, "v" * (i % 17)) for k in range(i % 7))
    q = "?" + "a" * (i % 53)
    c.sendall(("HEAD" if i % 5 == 4 else "GET").encode() + b" " + (path + q).encode() + b" HTTP/1.1\r\nHost: localhost\r\n" + extra.encode() + b"\r\n")
    data = b""
    while b"\r\n\r\n" not in data: data += c.recv(65536)
    head, body = data.split(b"\r\n\r\n", 1)
    length = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length")][0].split(":")[1])
    if i % 5 != 4:
        while len(body) < length: body += c.recv(65536)
    want = INDEX if path == "/index.html" else CSS
    if not head.startswith(b"HTTP/1.1 200") or length != want: wrong += 1
c.close(); out.append("keepalive-wrong=%d" % wrong)
# C: two requests in one write, answered in order.
c = plain(); c.settimeout(5)
c.sendall(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\nGET /style.css HTTP/1.1\r\nHost: localhost\r\n\r\n")
s1, b1 = read_response(c); s2, b2 = read_response(c); c.close()
out.append("pipelined=%s" % ("ok" if s1 == s2 == "HTTP/1.1 200 OK" and len(b1) == INDEX and len(b2) == CSS else "bad %s %d %s %d" % (s1, len(b1), s2, len(b2))))
# D: the trigger. A proxied request slow enough for the abort watch (one pool tick), then,
# only after its answer, a request of a different length on the same connection.
def proxied(path, extra=b""):
    c = socket.create_connection(("127.0.0.1", 8091)); c.settimeout(10)
    c.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: proxy.test\r\n" + extra + b"\r\n")
    r = read_response(c); c.close(); return r
JSON = proxied(b"/api/json"); BIG = proxied(b"/api/big")
c = socket.create_connection(("127.0.0.1", 8091)); c.settimeout(10)
c.sendall(b"GET /api/slow?ms=600 HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
s1, b1 = read_response(c)
c.sendall(b"GET /api/json HTTP/1.1\r\nHost: proxy.test\r\nX-Pad: abc\r\n\r\n")  # a different length from the slow request
s2, b2 = read_response(c)
c.sendall(b"GET /api/big HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
s3, b3 = read_response(c); c.close()
out.append("after-slow=%s" % ("ok" if s1 == "HTTP/1.1 200 OK" and (s2, b2) == JSON and (s3, b3) == BIG else "bad %s %s %d %s %d" % (s1, s2, len(b2), s3, len(b3))))
print(" ".join(out))
PYT
)
check "boundaries: every split of the request line on plain and TLS, 240 keep-alive requests, two in one write, a request after a slow exchange" "plain-splits=ok tls-splits=ok keepalive-wrong=0 pipelined=ok after-slow=ok" "$boundary"
# One read from the client at a time (the memory-safety review of 2026-11-19, M3). A proxied request slow
# enough for the client watch (a pool tick) and, in the same write, the head of a request the server
# answers itself without reading its body (OPTIONS *, a 204), whose body comes later: the watch's read was
# still out when that request was parsed from the buffer and answered, the drain
# of its body armed a second read beside it, the watch took the body's bytes and they were parsed as a
# request (and two body reads into one buffer could add their counts past its end). The body must be
# drained as a body and the next request answered; with a fast first request (no watch) it always was.
afterbody=$(python3 - <<'PYT'
import socket
def run(ms):
    c = socket.create_connection(("127.0.0.1", 8091)); c.settimeout(3)
    c.sendall(b"GET /api/slow?ms=%d HTTP/1.1\r\nHost: proxy.test\r\n\r\n" % ms +
              b"OPTIONS * HTTP/1.1\r\nHost: proxy.test\r\nContent-Length: 40000\r\n\r\n")
    def some(wait):
        c.settimeout(wait); out = b""
        try:
            while True:
                d = c.recv(65536)
                if not d: return out + b"<EOF>"
                out += d
        except socket.timeout:
            return out
    first = some(2.0)
    if first.count(b"HTTP/1.1 ") != 2: return "answers-before-the-body=%d" % first.count(b"HTTP/1.1 ")
    for _ in range(4): c.sendall(b"x" * 10000)   # the body, in four writes: nothing answers it
    quiet = some(0.5)
    c.sendall(b"GET /api/json HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
    last = some(1.5); c.close()
    return "ok" if not quiet and last.startswith(b"HTTP/1.1 200 ") else "body-answered=%d next=%s" % (len(quiet), last.split(b"\r\n")[0].decode(errors="replace") or "nothing")
print("after-slow=%s after-fast=%s" % (run(600), run(5)))
PYT
)
check "boundaries: after a slow exchange, a pipelined request's body sent later is drained as a body and the next request answered" "after-slow=ok after-fast=ok" "$afterbody"
check "boundaries: an unrecognised method is 405 and the line is logged, escaped; a malformed line is 400 and logged" "405 400 yes yes" "$(printf 'GETGET /x HTTP/1.1\r\nHost: localhost\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | awk '{print $2}') $(printf 'GET\x01 /x HTTP/1.1\r\nHost: localhost\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | awk '{print $2}') $(grep -q "unrecognised method 'GETGET' for /x from 127.0.0.1 (405)" bench/tmp/error.log && echo yes) $(grep -q 'request line did not parse from 127.0.0.1: GET\\x01 /x HTTP/1.1' bench/tmp/error.log && echo yes)"

# The rendered files are grepped as captured strings, never as `ctl ... | grep -q`: under
# pipefail the writer's SIGPIPE after grep's early exit fails the check (the sanitizer
# build's ctl, every time; 2026-10-07).
# Host protection (2026-10-02, docs/configuration.md 18): the firewall ruleset and the fail2ban
# jails rendered for this host, read without a helper; every listener here is loopback, so
# nothing is exposed and health stays quiet; the packaged copies are the renderer's default
# output; login_paths through the control plane and the command line.
check "protection: rendered for this host; loopback only, so nothing is exposed and health has no protection finding; one file alone with --nft, --jail (the four host-wide jails, a login jail for the server-wide log and one per site log), --filter; the packaged copies are the renderer's default output" "200 False [] vhost_combined loopback 0 0 #!/usr/sbin/nft -f 4 both 1 same same same same" "$(curl -sS -o bench/tmp/prot.json -w '%{http_code}' --unix-socket $CS http://control/v1/protection) $(python3 -c 'import json; d=json.load(open("bench/tmp/prot.json")); print(d["exposed"], d["ports"]["tcp"], d["log_format"], "loopback" if d["summary"].startswith("every listener is on loopback") else d["summary"], len(d["findings"]))') $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len([f for f in d["findings"] if f["code"].startswith(("firewall_", "fail2ban_", "protection_"))]))') $(ctl protection --nft --socket $CS | head -1) $(ctl protection --jail --socket $CS | grep -c -E '^\[agensio-(auth|denied|scan|post)\]') $(grep -q '^\[agensio-login\]' <<< "$(ctl protection --jail --socket $CS)" && grep -q '^\[agensio-login-' <<< "$(ctl protection --jail --socket $CS)" && echo both) $(ctl protection --filter agensio-auth --socket $CS | grep -c '^failregex') $(diff -q <("$BIN" protection --defaults --nft) packaging/firewall/agensio.nft > /dev/null && echo same) $(diff -q <("$BIN" protection --defaults --jail) packaging/fail2ban/jail.d/agensio.conf > /dev/null && echo same) $(diff -q <("$BIN" protection --defaults --unit) packaging/agensio-firewall.service > /dev/null && echo same) $(for f in agensio-login agensio-auth agensio-scan agensio-post agensio-denied; do diff -q <("$BIN" protection --defaults --filter $f) packaging/fail2ban/filter.d/$f.conf > /dev/null || echo differ; done; echo same)"
# The files root loads, written by agensio itself (the alpha.94 report): --out creates them with their
# own mode whatever root's umask, replaces a looser file, and leaves the file as it was when the render
# fails (a `>` emptied it first, or filled it with the error); health names a group-writable one; no
# command root is given writes with `>`. The ruleset of this host is bench/tmp/firewall.nft.
FW=bench/tmp/firewall.nft
fwsum() { md5sum < $FW; }
rfw() {  # health's root_file_writable findings for the ruleset, or none
  curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(f["code"] for f in d["findings"] if f["code"] == "root_file_writable" and "firewall.nft" in f["message"]) or "none")'
}
check "protection --out: 0644 under umask 0002 and a 0664 file replaced by one; an unreachable server or an unknown part leaves the file byte for byte; health names it while group-writable" \
  "0 644 yes ; 0 644 ; 1 same ; 2 same ; root_file_writable ; 0 none" \
  "$( (umask 0002; ctl protection --nft --out $FW --socket $CS > /dev/null 2>&1; echo -n "$? "); stat -c %a $FW | tr '\n' ' '; grep -q 'table inet agensio' $FW && echo yes) ; $(chmod 664 $FW; (umask 0002; ctl protection --nft --out $FW --socket $CS > /dev/null 2>&1; echo -n "$? "); stat -c %a $FW) ; $(S=$(fwsum); ctl protection --nft --out $FW --socket /nonexistent.sock > /dev/null 2>&1; echo -n "$? "; [ "$(fwsum)" = "$S" ] && echo same || echo changed) ; $(S=$(fwsum); ctl protection --filter nosuch --out $FW --socket $CS > /dev/null 2>&1; echo -n "$? "; [ "$(fwsum)" = "$S" ] && echo same || echo changed) ; $(chmod 664 $FW; rfw) ; $(ctl protection --nft --out $FW --socket $CS > /dev/null 2>&1; echo -n "$? "; rfw)"
check "agensio protection --out (the offline render) writes 0644 under umask 0002; a site-unit that cannot render writes nothing; no command root is given writes with > or loads after a ;" \
  "0 644 yes ; 1 absent ; 0 yes" \
  "$( (umask 0002; "$BIN" protection -c bench/tmp/agensio-test.toml --jail --out bench/tmp/jail-out.conf > /dev/null 2>&1; echo -n "$? "); stat -c %a bench/tmp/jail-out.conf | tr '\n' ' '; grep -q '^\[agensio-login\]' bench/tmp/jail-out.conf && echo yes) ; $(ctl site-unit wp.test --out bench/tmp/unit-out.service --socket $CS > /dev/null 2>&1; echo -n "$? "; [ -e bench/tmp/unit-out.service ] && echo present || echo absent) ; $(t=$(curl -sS --unix-socket $CS http://control/v1/protection); grep -c ' > /\|; fail2ban-client reload\|; nft -f' <<< "$t" | tr '\n' ' '; grep -q -- '--jail --out /etc/fail2ban/jail.d/agensio.conf' <<< "$t" && echo yes)"
# A flag without its value was skipped (the alpha.95 report): `--out "$F"` with F unset printed the
# jail, exited 0 and the `&& fail2ban-client reload` after it ran, the file never written.
o=bench/tmp/ctl-out.txt
check "ctl: a flag without its value, or --out with an empty one, is a usage error (exit 2, nothing on stdout), so the step chained after it never runs" \
  "2 0 ; 2 0 ; 2 0 ; 2 0 ; stopped" \
  "$(ctl protection --jail --socket $CS --out > $o 2> /dev/null; echo -n "$? "; wc -c < $o) ; $(ctl protection --jail --out "" --socket $CS > $o 2> /dev/null; echo -n "$? "; wc -c < $o) ; $(ctl site-unit wp.test --socket $CS --out > $o 2> /dev/null; echo -n "$? "; wc -c < $o) ; $(ctl logs --socket $CS --site > $o 2> /dev/null; echo -n "$? "; wc -c < $o) ; $(ctl protection --jail --socket $CS --out > /dev/null 2>&1 && echo reloaded || echo stopped)"
# In raw mode stdout is the file's text or the log's lines alone (the alpha.95 report: `site-unit --raw
# > f` of a refused call filled f with the server's JSON error): a refusal goes to stderr, exit 1.
e=bench/tmp/ctl-err.txt
check "ctl --raw: a refused call (no such site, a WordPress site's unit, which cannot render) leaves stdout empty and says why on stderr, exit 1" \
  "1 0 1 ; 1 0 1 ; 1 0 ; 1 0" \
  "$(ctl site-unit nosuch.test --raw --socket $CS > $o 2> $e; echo -n "$? "; wc -c < $o | tr '\n' ' '; grep -c 'no such site' $e) ; $(ctl site-unit wp.test --raw --socket $CS > $o 2> $e; echo -n "$? "; wc -c < $o | tr '\n' ' '; grep -c 'answered 409' $e) ; $(ctl site-service-logs nosuch.test --raw --socket $CS > $o 2> /dev/null; echo -n "$? "; wc -c < $o) ; $(ctl site-task-output nosuch.test --raw --socket $CS > $o 2> /dev/null; echo -n "$? "; wc -c < $o)"
rm -f $FW $o $e bench/tmp/jail-out.conf bench/tmp/unit-out.service
# A value that is the next flag, or an empty word, is no value (the alpha.96 report: `--out --nft` wrote
# the jail into a file named --nft, `--socket ""` fell back to the configured socket, and the three
# commands said it three ways, pools with its whole usage on stdout): every command says "needs a value"
# on one line of stderr, exit 2, nothing on stdout. They run in an empty directory, where a file named
# after a flag would show.
A=bench/tmp/argcheck; rm -rf $A; mkdir -p $A
AB=$(readlink -f "$BIN"); ACS=$ROOT/$CS; ACF=$ROOT/bench/tmp/agensio-test.toml
nv() {  # agensio's arguments: its exit status, the bytes on stdout, "said" for one line naming the missing value, the files left
  (cd $A && "$AB" "$@" > ../argcheck.out 2> ../argcheck.err < /dev/null; echo -n "$? ")
  echo -n "$(wc -c < bench/tmp/argcheck.out) "
  [ "$(wc -l < bench/tmp/argcheck.err)" = 1 ] && grep -q 'needs a value' bench/tmp/argcheck.err && echo -n "said " || echo -n "unsaid "
  ls -A $A | wc -l
}
check "a flag whose value is the next flag or empty: one line, needs a value, exit 2, nothing on stdout, no file (ctl, protection, pools, mcp, passwd)" \
  "2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0" \
  "$(nv ctl protection --jail --socket $ACS --out --nft) ; $(nv ctl site-unit wp.test --socket $ACS --out --raw) ; $(nv ctl logs --socket $ACS --since --limit 3) ; $(nv ctl status --socket "") ; $(nv protection -c $ACF --jail --out) ; $(nv protection -c $ACF --jail --out --nft) ; $(nv pools -c "" --dry-run) ; $(nv mcp --socket) ; $(nv passwd --method)"
# A path's value is never a short flag either (the alpha.97 report: `agensio -c -t` took -t for the
# configuration file); a file whose name starts with '-' is written ./-name.
check "a path flag whose value starts with '-' has no value: -c, --config, --out, --socket on every command" \
  "2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0 ; 2 0 said 0" \
  "$(nv -c -t) ; $(nv --config -v) ; $(nv protection -c -x --jail) ; $(nv pools -c -t) ; $(nv mcp --socket -x) ; $(nv ctl status --socket -x) ; $(nv ctl protection --jail --socket $ACS --out -x)"
rm -rf $A bench/tmp/argcheck.out bench/tmp/argcheck.err
mkdir -p bench/tmp/sites/lp.test/www
check "login_paths: through site_create and --login-path, into the managed file, site_show and the rendered jail; a bad path is refused; [] clears" "201 2 1 yes 1 400 yes 200 none" "$(cpost /v1/sites "{\"domain\":\"lp.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/lp.test/www\",\"listen_plain\":\"127.0.0.1:8096\",\"login_paths\":[\"/login\",\"/api/token\"],\"confirm\":true,\"reason\":\"lp\"}") $(curl -sS --unix-socket $CS http://control/v1/sites/lp.test | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["login_paths"]))') $(grep -c '^login_paths = \["/login", "/api/token"\]' bench/tmp/sites.d/lp.test.toml) $(grep -qF '(?:t|\x25[57]4)(?:o|\x25[46]F)(?:k|\x25[46]B)(?:e|\x25[46]5)(?:n|\x25[46]E)' <<< "$(ctl protection --jail --socket $CS)" && echo yes) $(ctl site-update lp.test --login-path /signin --login-path /signin --yes --reason lp --socket $CS > /dev/null && grep -c '^login_paths = \["/signin"\]' bench/tmp/sites.d/lp.test.toml) $(cpost /v1/sites/lp.test '{"login_paths":["signin"],"confirm":true}') $(grep -q "must start with '/'" bench/tmp/ctl-reply.json && echo yes) $(ctl site-update lp.test --no-login-paths --yes --reason lp --socket $CS > /dev/null; grep -c '^login_paths' bench/tmp/sites.d/lp.test.toml | sed 's/^0$/200/') $(curl -sS --unix-socket $CS http://control/v1/sites/lp.test | python3 -c 'import json,sys; print(json.load(sys.stdin).get("login_paths", "none"))')"
cpost /v1/sites/lp.test/delete '{"confirm":true,"reason":"lp"}' > /dev/null
check "the failure tier: the suite's Drupal site brings agensio-drupal-auth over the system log with fail2ban's own filter, rendered disabled here with the Syslog module step; protection lists it" "1 drupal-auth yes" "$(ctl protection --jail --socket $CS | grep -c '^\[agensio-drupal-auth\]') $(curl -sS --unix-socket $CS http://control/v1/protection | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["failure_jails"] if x["app"]=="drupal"]; print(f[0]["filter"] if f else "none")') $(grep -q '^#   enable Drupal.s Syslog module in the site (Extend > Syslog)' <<< "$(ctl protection --jail --socket $CS)" && echo yes)"
# A window across the nightly rotation (the alpha.101 report: only the current files were read, so a
# since before the rotation was cut with nothing said): the rotated .1 and .N.gz are read on, the
# answer lists them and says from when the lines go back when that is later than asked.
printf '%s [error] rotated-probe-one\n' "$(date -d '20 hours ago' '+%Y/%m/%d %H:%M:%S')" > bench/tmp/error.log.1
printf '%s [error] rotated-probe-two\n' "$(date -d '40 hours ago' '+%Y/%m/%d %H:%M:%S')" | gzip > bench/tmp/error.log.2.gz
check "logs: a window across the rotation reads the rotated .1 and .2.gz, lists them, and says from when the lines go back; for a window its .1 reaches the error log says nothing" \
  "yes yes yes yes error.log.1 none" \
  "$(curl -sS -o bench/tmp/logs.json --unix-socket $CS 'http://control/v1/logs?since=3d&level=error&limit=5000'; python3 -c 'import json; d=json.load(open("bench/tmp/logs.json")); t=" ".join(x["text"] for x in d["lines"]); print("yes" if "rotated-probe-one" in t else "no", "yes" if "rotated-probe-two" in t else "no", "yes" if any(f.endswith("error.log.1") for f in d["files"]) and any(f.endswith("error.log.2.gz") for f in d["files"]) else d["files"], "yes" if "nothing older is kept" in d.get("incomplete", "") else d.get("incomplete"))') $(curl -sS --unix-socket $CS 'http://control/v1/logs?since=12h&level=error&limit=5000' | python3 -c 'import json,sys; s=[x for x in json.load(sys.stdin)["sources"] if x["file"].endswith("/bench/tmp/error.log")][0]; print(",".join(r.rsplit("/", 1)[1] for r in s.get("rotated", [])), s.get("incomplete") or "none")')"
rm -f bench/tmp/error.log.1 bench/tmp/error.log.2.gz
# The PHP versions installed (docs/configuration.md 7b): the devbox's php-fpm 8.4, read as this
# account (no root helper here, so no configuration test, said in the note), with its extensions and
# PHP's support status.
PHPV=$(basename "${PHPFPM:-}" | sed -n 's/^php-fpm\([0-9]\.[0-9]\)$/\1/p')
if [ -n "$PHPV" ]; then
check "php: ctl php lists the installed php-fpm ($PHPV) with its exact version, extensions and support status; without root the configuration test is said to need it" \
  "yes yes yes yes" \
  "$(ctl php --socket $CS > bench/tmp/php.json 2>&1; python3 -c 'import json,sys; v=sys.argv[1]; d=json.load(open("bench/tmp/php.json")); r=[x for x in d["runtimes"] if x["version"] == v]; print("yes" if r and r[0].get("exact", "").startswith(v + ".") else d)' "$PHPV") $(python3 -c 'import json,sys; v=sys.argv[1]; d=json.load(open("bench/tmp/php.json")); r=[x for x in d["runtimes"] if x["version"] == v][0]; print("yes" if "core" in r["extensions"] and "date" in r["extensions"] else r["extensions"])' "$PHPV") $(python3 -c 'import json,sys; v=sys.argv[1]; d=json.load(open("bench/tmp/php.json")); r=[x for x in d["runtimes"] if x["version"] == v][0]; print("yes" if r["support"]["status"] in ("active", "security") and r["support"].get("security_until", "") >= "2026" else r["support"])' "$PHPV") $(python3 -c 'import json,sys; v=sys.argv[1]; d=json.load(open("bench/tmp/php.json")); r=[x for x in d["runtimes"] if x["version"] == v][0]; print("yes" if "needs root" in d.get("note", "") and "config_test" not in r else d.get("note"))' "$PHPV")"
else
  echo "skip php: no php-fpm installed (ctl php lists what is installable instead)"
fi
check "logs: a site that does not exist is a 404, not an empty answer" "404 yes" "$(curl -sS -o bench/tmp/ctl-reply.json -w '%{http_code}' --unix-socket $CS 'http://control/v1/logs?site=nope.test') $(grep -q '"error":"no such site"' bench/tmp/ctl-reply.json && echo yes)"
printf 'GET /caf\xe9-\xee\xff HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | nc -w 2 127.0.0.1 8080 > /dev/null 2>&1; sleep 1.2
check "logs: a client's raw bytes are written \\xHH in the access log, as nginx does, and the logs answer is valid text" "1 yes" "$(grep -c 'caf\\xE9-\\xEE\\xFF' bench/tmp/access.log) $(curl -sS --unix-socket $CS 'http://control/v1/logs?since=1m&status=all' | python3 -c 'import sys,json; d=json.loads(sys.stdin.buffer.read().decode("utf-8", "strict")); print("yes" if any("caf\\xE9-\\xEE\\xFF" in x["text"] for x in d["lines"]) else "no")')"
check "an encoded separator in the path (%2F, %2f, %5C) is 404 on a filesystem-backed site, Apache's AllowEncodedSlashes Off, while an encoded dot still decodes and a proxied site hands the raw target to its origin (the origin's own 404, as JSON)" "404 404 404 200 application/json" "$(code 'http://127.0.0.1:8080/%2Fstyle.css') $(code 'http://127.0.0.1:8080/x%2f..%2fstyle.css') $(code 'http://127.0.0.1:8080/sub%5Cstyle.css') $(code 'http://127.0.0.1:8080/style%2Ecss') $(curl -sS -o /dev/null -w '%{content_type}' 'http://127.0.0.1:8091/api/x%2Fy')"
# A stalled TLS WebSocket client must not stop the server (2026-10-04 live incident: every accepted
# socket ran in blocking mode, since Asio 1.38 passes MSG_DONTWAIT to its own receive and send calls
# and never sets O_NONBLOCK on the socket, which Linux's accept does not inherit; OpenSSL's write(2) of the next tunnel record
# then slept until the kernel gave the dead connection up, 15 minutes, and with one worker every site
# stopped). A backend that streams 64 KB frames sixty times a second fills the send buffer within a
# second once the client stops reading.
mkdir -p bench/tmp/ws
python3 - > bench/tmp/ws/backend.log 2>&1 <<'PYT' &
import socket, struct, threading, time
def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d: return
        buf += d
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
    frame = b"\x82\x7f" + struct.pack(">Q", 65536) + b"x" * 65536
    try:
        while True:
            c.sendall(frame); time.sleep(1 / 60)
    except OSError:
        pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18990)); s.listen(8)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
PYT
WSB=$!
cpost /v1/sites "{\"domain\":\"ws.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-ws/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-ws/key.pem\"},\"redirect_http\":false,\"user\":null,\"app\":\"proxy\",\"upstream\":\"http://127.0.0.1:18990\",\"listen_plain\":\"127.0.0.1:8096\",\"listen_tls\":\"127.0.0.1:18447\",\"confirm\":true,\"reason\":\"ws\"}" > /dev/null
python3 - > bench/tmp/ws/client.log 2>&1 <<'PYT' &
import socket, ssl, time
raw = socket.socket(); raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096); raw.connect(("127.0.0.1", 18447))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE; ctx.set_alpn_protocols(["http/1.1"])
s = ctx.wrap_socket(raw, server_hostname="ws.test")
s.sendall(b"GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
data = b""
while len(data) < 3000:
    d = s.recv(4096)
    if not d: break
    data += d
print("read", len(data), flush=True)
time.sleep(60)
PYT
WSC=$!
for _ in $(seq 1 50); do grep -q '^read' bench/tmp/ws/client.log 2>/dev/null && break; sleep 0.2; done  # the handshake and the first frames
sleep 3  # the client reads nothing more: the send buffers fill, the tunnel's next write cannot complete
check "a TLS WebSocket client that stops reading (the 2026-10-04 incident): the tunnel's writes wait in the loop instead of sleeping in write(2), a plain request is answered within 3 s meanwhile, and every socket of the server carries O_NONBLOCK" "200 yes all-nonblocking" "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8080/) $(grep -q '^read' bench/tmp/ws/client.log && echo yes) $(bad=0; for f in /proc/$PID/fd/*; do case "$(readlink "$f" 2>/dev/null)" in socket*) grep -qE '^flags:[[:space:]]*[0-7]*[4-7][0-7]{3}$' /proc/$PID/fdinfo/$(basename "$f") || bad=$((bad+1));; esac; done; [ $bad = 0 ] && echo all-nonblocking || echo "$bad blocking")"
kill $WSC $WSB 2>/dev/null; wait $WSC $WSB 2>/dev/null
cpost /v1/sites/ws.test/delete '{"confirm":true,"reason":"ws"}' > /dev/null
# A tunnel write that does not finish within proxy.send_timeout ends the tunnel (the follow-up of
# the 2026-10-04 incident): before, a client that stopped reading held its connection and the
# origin's until the kernel gave up, fifteen minutes. A private instance with send_timeout = 2 and an
# origin with three paths: /flood sends without pause (its client stops reading), /sink never reads
# (its client sends without pause), /quiet only waits (its client sends four bytes after 5 s): the
# first two are cut, in each direction (the flood's origin within 10 s, while its client still holds
# the connection for 14), the quiet one, with nothing waiting to be written, stays.
mkdir -p bench/tmp/tunnel
printf '[server]\nworkers = 1\n[log]\naccess = "off"\nerror = "%s/bench/tmp/tunnel/error.log"\nlevel = "info"\n[[site]]\nserver_name = ["tun.test"]\nlisten = ["127.0.0.1:18448"]\napp = "proxy"\nupstream = "http://127.0.0.1:18991"\nproxy = { send_timeout = 2 }\n[[site]]\nserver_name = ["idle.test"]\nlisten = ["127.0.0.1:18449"]\napp = "proxy"\nupstream = "http://127.0.0.1:18991"\nproxy = { tunnel_timeout = 2 }\n' "$ROOT" > bench/tmp/tunnel/agensio.toml
rm -f bench/tmp/tunnel/error.log
python3 - > bench/tmp/tunnel/origin.log 2>&1 <<'PYT' &
import socket, threading, time
def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d: return
        buf += d
    path = buf.split(b" ")[1]
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
    if path == b"/flood":
        t0 = time.time()
        try:
            while True: c.sendall(b"x" * 65536)
        except OSError:
            print("flood closed after", "early" if time.time() - t0 < 10 else "late", flush=True)  # its client lets go after 14 s
    elif path == b"/quiet":
        while True:
            d = c.recv(4096)
            if not d: break
            print("quiet got", len(d), flush=True)
    else:
        time.sleep(60)  # /sink: never reads
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18991)); s.listen(8)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
PYT
TUO=$!
"$BIN" -c bench/tmp/tunnel/agensio.toml > bench/tmp/tunnel/server.out 2>&1 & TUP=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18448 2>/dev/null && nc -z 127.0.0.1 18991 2>/dev/null && break; sleep 0.1; done
python3 - > bench/tmp/tunnel/clients.log 2>&1 <<'PYT'
import socket, threading, time
def upgrade(path, rcvbuf=None, port=18448, host=b"tun.test"):
    s = socket.socket()
    if rcvbuf: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.connect(("127.0.0.1", port))
    s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(1)  # byte by byte: nothing past the head is taken
        if not d: break
        head += d
    return s, head.split(b" ")[1] if b" " in head else b"-"
out = {}
def flood():  # reads the 101 and stops: the origin's bytes pile up towards it
    s, code = upgrade(b"/flood", 4096)
    out["flood"] = code.decode()
    time.sleep(14)
def sink():  # sends without pause towards an origin that never reads
    s, code = upgrade(b"/sink")
    s.settimeout(0.5)
    end = time.time() + 14
    state = "open"
    while time.time() < end:
        try:
            s.send(b"y" * 65536)
        except socket.timeout:
            continue
        except OSError:
            state = "closed"
            break
    out["sink"] = code.decode() + ":" + state
def quiet():  # nothing either way for 5 s, then four bytes: the tunnel still carries them
    s, code = upgrade(b"/quiet")
    time.sleep(5)
    try:
        s.sendall(b"ping")
        out["quiet"] = code.decode() + ":sent"
    except OSError:
        out["quiet"] = code.decode() + ":closed"
    time.sleep(1)
def idle():  # tunnel_timeout = 2 on its site: nothing moves, so the tunnel ends after 2 s
    s, code = upgrade(b"/quiet", port=18449, host=b"idle.test")
    s.settimeout(6)
    try:
        out["idle"] = code.decode() + (":closed" if s.recv(16) == b"" else ":data")
    except socket.timeout:
        out["idle"] = code.decode() + ":open"
    except OSError:
        out["idle"] = code.decode() + ":closed"
ts = [threading.Thread(target=f) for f in (flood, sink, quiet, idle)]
for t in ts: t.start()
for t in ts: t.join()
print("flood", out.get("flood"), "sink", out.get("sink"), "quiet", out.get("quiet"), "idle", out.get("idle"), flush=True)
PYT
check "a tunnel write that does not finish within proxy.send_timeout (2 s) ends the tunnel, toward the client (origin bytes for a client that stopped reading: the origin sees its connection end) and toward the origin (a client's bytes for an origin that never reads), each said in the error log; a quiet tunnel, nothing waiting, still carries bytes after 5 s; tunnel_timeout (2 s) still ends a quiet one" \
  "flood 101 sink 101:closed quiet 101:sent idle 101:closed|flood closed after early|quiet got 4|yes yes" \
  "$(cat bench/tmp/tunnel/clients.log)|$(grep -m1 '^flood closed' bench/tmp/tunnel/origin.log)|$(grep -m1 '^quiet got' bench/tmp/tunnel/origin.log)|$(grep -q 'the client took nothing for 2 s, a write of [0-9]* bytes waiting' bench/tmp/tunnel/error.log && echo yes || echo no) $(grep -q 'the origin took nothing for 2 s, a write of [0-9]* bytes waiting' bench/tmp/tunnel/error.log && echo yes || echo no)"
kill -INT $TUP 2>/dev/null; kill $TUO 2>/dev/null; wait $TUP $TUO 2>/dev/null
check "encoded_slashes = allow on a site (site_create, then --encoded-slashes deny through ctl): the escape is decoded and looked up, then 404 again; a bad value is refused; site_show says which" "201 200 404 allow 404 deny 400" "$(cpost /v1/sites "{\"domain\":\"es.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8096\",\"encoded_slashes\":\"allow\",\"confirm\":true,\"reason\":\"es\"}") $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: es.test' 'http://127.0.0.1:8096/x%2F..%2Fstyle.css') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: es.test' 'http://127.0.0.1:8096/x%2F..%2Fnothing.css') $(curl -sS --unix-socket $CS http://control/v1/sites/es.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["encoded_slashes"])') $(ctl site-update es.test --encoded-slashes deny --yes --reason es --socket $CS > /dev/null; curl -sS -o /dev/null -w '%{http_code}' -H 'Host: es.test' 'http://127.0.0.1:8096/x%2F..%2Fstyle.css') $(curl -sS --unix-socket $CS http://control/v1/sites/es.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["encoded_slashes"])') $(cpost /v1/sites/es.test '{"encoded_slashes":"maybe","confirm":true}')"
cpost /v1/sites/es.test/delete '{"confirm":true,"reason":"es"}' > /dev/null
check "mcp: protection_show is a read-only viewer tool and answers the rendering" "True False 5" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
out = [str(tools["protection_show"]["annotations"]["readOnlyHint"])]
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "protection_show", "arguments": {}}}) + "\n"); p.stdin.flush()
r = json.loads(p.stdout.readline())["result"]["structuredContent"]
out += [str(r["exposed"]), str(len(r["fail2ban"]["filters"]))]
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
)"

# ---- access by client address (2026-10-07, docs/configuration.md 19) ----
# access.test (8102) refuses 127.0.0.1 on /admin, /php and the exact /index.html (which only
# 203.0.113.0/24 may fetch, through the trusted proxy 127.0.0.1), admits it on /sub through the
# named set @loop, reopens /admin/open to anyone, and only reports on /report.
A=http://127.0.0.1:8102
ah() { code --path-as-is -H 'Host: access.test' "$@"; }
check "access: a rule refuses a client outside it on the path, below it and without the slash; a longer path open to anyone reopens its subtree; a name that only starts the same is not covered" "403 403 403 404 404" "$(ah $A/admin) $(ah $A/admin/) $(ah $A/admin/deep/x.html) $(ah $A/admin/open/x.html) $(ah $A/administrator)"
check "access: a client in a named set is served" "200" "$(ah $A/sub/)"
check "access: the 403 names the address it tested, is not stored by caches, and is plain HTML" "403 no-store yes" "$(curl -sS -D bench/tmp/acc.h -o bench/tmp/acc.b -w '%{http_code}' -H 'Host: access.test' $A/admin/) $(grep -i '^cache-control:' bench/tmp/acc.h | tr -d '\r' | cut -d' ' -f2) $(grep -q '127\.0\.0\.1' bench/tmp/acc.b && grep -qi '^content-type: text/html' bench/tmp/acc.h && echo yes)"
check "access: other spellings of a restricted path are refused: dot segments, a ;parameter segment (Tomcat reads ..; as ..), a double-encoded name, the path after a script (PATH_INFO)" "403 403 403 403" "$(ah $A/sub/../admin/) $(ah "$A/sub/..;/admin/") $(ah $A/%2561dmin/) $(ah $A/index.php/admin)"
check "access: behind a trusted proxy the forwarded client decides" "200 403" "$(ah -H 'X-Forwarded-For: 203.0.113.5' $A/index.html) $(ah $A/index.html)"
# An exact rule on an index file holds at its directory too (alpha.55): "/" would answer with
# /index.html, so the index is routed as a request for it and the rule judges the client, as
# nginx's internal redirect to the index re-matches location = /index.html. Before, "/" served it.
check "access: a rule on a directory's index file holds when the directory is asked for: refused outside it, served inside it" "403 200 403" "$(ah $A/) $(ah -H 'X-Forwarded-For: 203.0.113.5' $A/) $(ah $A/index.html)"
check "access: report mode serves and logs the refusal it would have made" "404 yes" "$(sleep 1.1; ah $A/report/x) $(sleep 1.2; grep -q 'access would refuse: .*rule /report' bench/tmp/error.log && echo yes)"
check "access: a refusal is logged with the rule and the address tested" "yes" "$(grep -q 'access refused: .*access.test.*rule /admin.*127\.0\.0\.1' bench/tmp/error.log && echo yes)"
check "access: a refusal on the path the request was led to (a directory's index) names the address asked for too" "yes" \
  "$(sleep 1.1; ah $A/ > /dev/null; sleep 1.2; grep -q 'access refused: site access.test rule /index.html (exact) .* GET /index.html (the answer for /)$' bench/tmp/error.log && echo yes)"
check "access: HTTP/2 refuses the same way" "403 200" "$(command curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_code}' -H 'Host: access.test' $A/admin/) $(command curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_code}' -H 'Host: access.test' $A/sub/)"
check "access: a TLS site refuses the same way" "403 200" "$(command curl -sSk -o /dev/null -w '%{http_code}' https://127.0.0.1:8103/admin/) $(command curl -sSk -o /dev/null -w '%{http_code}' https://127.0.0.1:8103/)"
if [ $H3 = 1 ]; then
  check "access: HTTP/3 refuses the same way" "403 200" "$(command curl -sSk --http3-only -o /dev/null -w '%{http_code}' https://127.0.0.1:8103/admin/) $(command curl -sSk --http3-only -o /dev/null -w '%{http_code}' https://127.0.0.1:8103/)"
fi
if [ -n "$PHPFPM" ]; then
  check "access: a PHP file under a restricted path is refused before it runs" "403 0" "$(ah $A/php/params.php) $(curl -sS -H 'Host: access.test' $A/php/params.php | grep -c REMOTE_ADDR)"
  check "access: wordpress: with /wp-admin restricted, the login page's own files under wp-admin/css, js and images stay open (wp-login.php loads them; WooCommerce's password meter too)" "200 200 200 403" "$(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/css/login.css) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/js/user-profile.js) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/images/w-logo-blue.png) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/options.php)"
  # The openings serve WordPress's static files only: a script planted in one of them is 404 and
  # never runs, while /wp-admin is restricted (the opening would otherwise run it for anyone).
  check "access: wordpress: a .php under the opened wp-admin/css, js and images is 404 and never runs" "404 404 404 0" "$(for d in css js images; do printf '<?php echo "LEAK";' > tests/wordpress/wp-admin/$d/planted.php; done; for d in css js images; do code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/$d/planted.php; echo -n ' '; done; for d in css js images; do curl -sS -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/$d/planted.php; done | grep -c 'LEAK\|<?php'; rm -f tests/wordpress/wp-admin/{css,js,images}/planted.php)"
  # The login page's concatenated styles and scripts (WordPress's script_concat_settings on login_init,
  # the alpha.58 report's finding 5): load-styles.php and load-scripts.php stay open below a restricted
  # /wp-admin, exactly; run with path info they are restricted again.
  check "access: wordpress: the login page's load-styles.php and load-scripts.php stay open below a restricted /wp-admin, exactly" "200 200 403 yes" \
    "$(code -H 'Host: wpr.test' 'http://127.0.0.1:8104/wp-admin/load-styles.php?c=1&dir=ltr&load%5Bchunk_0%5D=dashicons,login') $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/load-scripts.php) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/load-styles.php/x) $(curl -sS -H 'Host: wpr.test' 'http://127.0.0.1:8104/wp-admin/load-styles.php?load%5B%5D=login' | grep -q 'load-styles: login' && echo yes)"
  check "access: wordpress: /wp-admin and /wp-login.php refused, admin-ajax.php kept open by the preset for the public front end" "403 403 403 200 yes" "$(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/post.php) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-login.php) $(code -H 'Host: wpr.test' http://127.0.0.1:8104/wp-admin/admin-ajax.php) $(grep -q 'preset:wordpress.*admin-ajax' <<< "$("$BIN" -t --explain -c bench/tmp/agensio-test.toml 2>/dev/null)" && echo yes)"
fi
# The error log's access lines (alpha.52 report, finding 1): report mode has a limiter of its
# own, keyed by rule and client, so each client it would refuse is named; refusals held back are
# counted "since the last line" and written after a quiet second without another refusal. One
# keep-alive connection, so every request meets the same worker's limiters; only the part of
# the error log written by each test is read.
acclog() {  # what: pair | burst | clients
  python3 - "$1" <<'PYT'
import os, re, socket, sys, time
what = sys.argv[1]
log = "bench/tmp/error.log"
time.sleep(2.2)  # a fresh second for this worker's limiters, and counts held by earlier checks flushed
start = os.path.getsize(log)
s = socket.create_connection(("127.0.0.1", 8102)); s.settimeout(5)
def get(path, xff=None):
    extra = "X-Forwarded-For: %s\r\n" % xff if xff else ""
    s.sendall(("GET %s HTTP/1.1\r\nHost: access.test\r\n%s\r\n" % (path, extra)).encode())
    d = b""
    while b"\r\n\r\n" not in d: d += s.recv(65536)
    head, body = d.split(b"\r\n\r\n", 1)
    n = int([l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0].split(b":")[1])
    while len(body) < n: body += s.recv(65536)
    return head.split(b" ")[1].decode()
if what == "pair":
    # The report request from a client of its own: 127.0.0.1 met /report earlier in the suite,
    # and report mode names a rule and client once a minute (a held line here is that, not a bug).
    codes = [get("/admin/limiter-a"), get("/report/limiter-b", "198.51.100.31")]
elif what == "burst":
    codes = [get("/admin/burst-%d" % i) for i in range(20)]
else:
    codes = [get("/report/c1", "198.51.100.21"), get("/report/c2", "198.51.100.22"), get("/report/c3", "198.51.100.21")]
time.sleep(2.5)  # past the second, and the flush tick that writes what was held
with open(log, "rb") as f:
    f.seek(start)
    new = f.read().decode("utf-8", "replace")
if what == "pair":
    print(" ".join(sorted(set(codes))), "refused" if re.search(r"access refused: .*/admin/limiter-a", new) else "-",
          "report" if re.search(r"access would refuse: .*/report/limiter-b", new) else "-")
elif what == "burst":
    written = len(re.findall(r"access refused: site .*/admin/burst-", new))
    held = sum(int(n) for n in re.findall(r"(\d+) more refusals since the last such line", new))  # inline on a written line, or the closing line
    print(" ".join(sorted(set(codes))), written + held, "closing" if re.search(r"access refused: \d+ more refusals since the last such line", new) else "-",
          "old-wording" if "in the last second" in new else "-")
else:
    named = [c for c in ("198.51.100.21", "198.51.100.22") if len(re.findall(r"access would refuse: .*client %s " % re.escape(c), new)) == 1]
    print(" ".join(sorted(set(codes))), " ".join(named))
PYT
}
check "access: a refusal and a report-mode line in the same second are both written (each has its own limiter)" "403 404 refused report" "$(acclog pair)"
check "access: twenty quick refusals: the lines written and the ones counted add up to 20, the count is written after a quiet second without another refusal, worded since the last line" "403 20 closing -" "$(acclog burst)"
check "access: report mode names every client it would refuse once a minute, not one a second per worker" "404 198.51.100.21 198.51.100.22" "$(acclog clients)"

# ---- refuse: paths a site refuses by pattern (2026-10-08, core/refuse.hpp) ----
RF=http://127.0.0.1:8105
check "refuse: what the patterns name is 404 (a directory from the root, an ending anywhere, '*' within one segment, a directory name anywhere), whatever exists" "404 404 404 404 404" "$(code $RF/vendor/autoload.php) $(code $RF/config/sites/main/config.yaml) $(code $RF/ext/news/Resources/Private/Templates/t.html) $(code $RF/fileadmin/_recycler_/old.jpg) $(code $RF/vendor/)"
check "refuse: none of those leaked a byte; their neighbours are served" "0 200 200 200 200" "$(curl -sS $RF/vendor/autoload.php $RF/config/sites/main/config.yaml $RF/ext/news/Resources/Private/Templates/t.html $RF/fileadmin/_recycler_/old.jpg $RF/docs/ $RF/docs/index.html | grep -c 'REFUSE-CANARY') $(code $RF/) $(code $RF/ext/news/Resources/Public/Css/n.css) $(code $RF/fileadmin/photo.jpg) $(code $RF/docs/guide.html)"
check "refuse: a directory whose only index file is refused has no index: 403 like any directory without one (no try_files here), never the index; the index by name is 404" "403 404 0" "$(code $RF/docs/) $(code $RF/docs/index.html) $(curl -sS $RF/docs/ | grep -c 'REFUSE-CANARY')"
check "refuse: path-check names the deciding pattern, the file a path serves, and a directory whose only index is refused" "404: /ext/news/Resources/Private/Templates/t.html is refused by the site's refuse pattern '/ext/*/Resources/Private/'|200: the file $ROOT/tests/refuse/fileadmin/photo.jpg (location / (prefix, static))|forbidden 403" "$(ctl path-check refuse.test /ext/news/Resources/Private/Templates/t.html --socket $CS | head -1)|$(ctl path-check refuse.test /fileadmin/photo.jpg --socket $CS | head -1)|$(curl -sS --unix-socket $CS 'http://control/v1/sites/refuse.test/path?path=/docs/' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["decision"], d["status"])')"
printf '[[site]]\nlisten = ["127.0.0.1:18105"]\nroot = "%s/tests/refuse"\nrefuse = ["*.html"]\n' "$ROOT" > bench/tmp/refuse-conflict.toml
check "refuse: -t refuses a pattern that would refuse what the site serves, naming both; --explain lists the patterns" "1 yes yes" "$("$BIN" -t -c bench/tmp/refuse-conflict.toml > bench/tmp/refuse-t.out 2>&1; echo -n $?) $(grep -q "'\*.html' refuses /index.html" bench/tmp/refuse-t.out && echo yes) $(grep -q 'refuse = \["/vendor/", "\*.yaml", "/ext/\*/Resources/Private/", "_recycler_/", "/docs/index.html"\]' <<< "$("$BIN" -t --explain -c bench/tmp/agensio-test.toml 2>/dev/null)" && echo yes)"

# What -t refuses: an empty list, a zone id, an unknown set, an unknown key, a path that is not
# normalised, "any" next to addresses.
acc_t() { printf '[[site]]\nlisten = ["127.0.0.1:1"]\nroot = "%s/bench/www"\n[[site.access]]\n%b' "$ROOT" "$1" > bench/tmp/acc-bad.toml; "$BIN" -t -c bench/tmp/acc-bad.toml > /dev/null 2>&1 && echo accepted || echo refused; }
check "access: -t refuses an empty list, a zone id, an unknown set, an unknown key, an unnormalised path, any next to addresses; accepts a good rule" "refused refused refused refused refused refused accepted" "$(acc_t 'path = "/a"\nallow = []\n') $(acc_t 'path = "/a"\nallow = ["fe80::1%eth0"]\n') $(acc_t 'path = "/a"\nallow = ["@nosuch"]\n') $(acc_t 'path = "/a"\nallow = ["10.0.0.1"]\nalow = ["x"]\n') $(acc_t 'path = "/a/../b"\nallow = ["10.0.0.1"]\n') $(acc_t 'path = "/a"\nallow = ["any", "10.0.0.1"]\n') $(acc_t 'path = "/a"\nallow = ["10.0.0.0/8", "2001:db8::/48"]\n')"
# A managed site: rules.restricted through the control API, rendered into the site file,
# enforced, checked with access-check (ctl and MCP), set and cleared through ctl.
mkdir -p bench/tmp/sites/acc.test/www; echo acc > bench/tmp/sites/acc.test/www/index.html
cpost /v1/sites "{\"domain\":\"acc.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/sites/acc.test/www\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"acc\"}" > /dev/null
check "access: managed site: rules.restricted through site_update is written, enforced and shown; a bad entry is refused" "200 1 403 1 400" "$(cpost /v1/sites/acc.test '{"rules":{"restricted":[{"path":"/","allow":["10.0.0.0/8"]}]},"confirm":true,"reason":"acc"}') $(grep -c '^\[\[site.access\]\]' bench/tmp/sites.d/acc.test.toml) $(code -H 'Host: acc.test' http://127.0.0.1:8096/) $(curl -sS --unix-socket $CS http://control/v1/sites/acc.test | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["rules"]["restricted"]))') $(cpost /v1/sites/acc.test '{"rules":{"restricted":[{"path":"/","allow":[]}]},"confirm":true,"reason":"acc"}')"
check "access: an unknown set is refused with the sets that exist; config_reference shows root's sets with their entries and the trusted proxies' ranges" "400 yes 127.0.0.1,::1 127.0.0.1/32" "$(cpost /v1/sites/acc.test '{"rules":{"restricted":[{"path":"/","allow":["@nosuch"]}]},"confirm":true,"reason":"acc"}') $(grep -q 'the sets are @loop' bench/tmp/ctl-reply.json && echo yes) $(curl -sS --unix-socket $CS http://control/v1/config/reference | python3 -c 'import json,sys; k={(x["table"],x["key"]):x for x in json.load(sys.stdin)["keys"]}; print(",".join(k[("top level","addresses")]["running"]["loop"]), ",".join(k[("[server]","trusted_proxies")]["running"]))')"
check "access: site_update's answer carries the notes -t prints for the rules (a site restricted as a whole)" "200 yes" "$(cpost /v1/sites/acc.test '{"rules":{"restricted":[{"path":"/","allow":["10.0.0.0/8"]}]},"dry_run":true,"confirm":true,"reason":"acc"}') $(python3 -c 'import json; w=json.load(open("bench/tmp/ctl-reply.json")).get("warnings") or []; print("yes" if any("restricted as a whole" in x for x in w) else "no")')"
check "access: access-check answers refused and allowed with the deciding rule" "refused allowed" "$(ctl access-check acc.test / 127.0.0.1 --socket $CS | grep -o '^refused') $(ctl access-check acc.test /x 10.1.2.3 --socket $CS | grep -o '^allowed')"
check "access: ctl --restrict sets a rule, --no-restrict clears it" "1 0" "$(ctl site-update acc.test --restrict /admin=127.0.0.1,10.0.0.0/8 --yes --reason acc --socket $CS > /dev/null; grep -c 'path = "/admin"' bench/tmp/sites.d/acc.test.toml) $(ctl site-update acc.test --no-restrict --yes --reason acc --socket $CS > /dev/null; grep -c '^\[\[site.access\]\]' bench/tmp/sites.d/acc.test.toml)"
# A managed site's own trusted_proxies (2026-10-13, docs/redirects.md 2.4): written to the file, an entry
# outside [server] trusted_proxies (here 127.0.0.1) refused with the reason, [] for none, and back to the
# server's list.
check "trusted_proxies on a managed site: --trusted-proxy writes it, one outside the server's list is refused, --no-trusted-proxies is [], --trusted-proxies-default removes it" "1 400 yes 1 0" \
  "$(ctl site-update acc.test --trusted-proxy 127.0.0.1 --yes --reason tp --socket $CS > /dev/null; grep -c '^trusted_proxies = \["127.0.0.1"\]' bench/tmp/sites.d/acc.test.toml) $(cpost /v1/sites/acc.test '{"trusted_proxies":["10.0.0.1"],"confirm":true,"reason":"tp"}') $(grep -q 'is not within \[server\] trusted_proxies' bench/tmp/ctl-reply.json && echo yes) $(ctl site-update acc.test --no-trusted-proxies --yes --reason tp --socket $CS > /dev/null; grep -c '^trusted_proxies = \[\]' bench/tmp/sites.d/acc.test.toml) $(ctl site-update acc.test --trusted-proxies-default --yes --reason tp --socket $CS > /dev/null; grep -c '^trusted_proxies' bench/tmp/sites.d/acc.test.toml)"
# A rule flag given alone replaces its own part of the rules and keeps the rest (2026-10-09, the
# cookbook's finding: --cache or --entry-point alone sent a rules object without the others, which the
# server replaces whole, so the site's address rules and refused paths were dropped unseen).
check "access: ctl --cache and --refuse given alone keep the site's address rules, and the other's part" "cache refuse restricted ['/private/']" \
  "$(ctl site-update acc.test --restrict /admin=127.0.0.1 --yes --reason acc --socket $CS > /dev/null; ctl site-update acc.test --cache /assets/=60 --yes --reason acc --socket $CS > /dev/null; ctl site-update acc.test --refuse /private/ --yes --reason acc --socket $CS > /dev/null; ctl site acc.test --socket $CS | python3 -c 'import json,sys; r=json.load(sys.stdin).get("rules") or {}; print(" ".join(sorted(r)), r.get("refuse"))')"
ctl site-update acc.test --no-rules --yes --reason acc --socket $CS > /dev/null
# rules.cache's immutable (0.1.0-alpha.101, RFC 8246; the review's D8): written, served; refused without
# a lifetime; a misspelt field refused naming it (it was dropped before, the file carrying nothing).
mkdir -p bench/tmp/sites/acc.test/www/build; echo 'x' > bench/tmp/sites/acc.test/www/build/app.3f9a1c.js; touch -d '-1 minute' bench/tmp/sites/acc.test/www/build/app.3f9a1c.js
check "rules.cache immutable: ctl --cache PATH=SECONDS,immutable writes and serves it; max_age 0 and an unknown field are refused, naming it" \
  "1 public, max-age=31536000, immutable 400 fresh 400 yes" \
  "$(ctl site-update acc.test --cache /build/=31536000,immutable --yes --reason acc --socket $CS > /dev/null; grep -c '"Cache-Control" = "public, max-age=31536000, immutable"' bench/tmp/sites.d/acc.test.toml) $(curl -sS -D - -o /dev/null -H 'Host: acc.test' http://127.0.0.1:8096/build/app.3f9a1c.js | tr -d '\r' | sed -n 's/^Cache-Control: //p') $(cpost /v1/sites/acc.test '{"rules":{"cache":[{"path":"/build/","max_age":0,"immutable":true}]},"confirm":true,"reason":"acc"}') $(grep -o 'fresh' bench/tmp/ctl-reply.json | head -1) $(cpost /v1/sites/acc.test '{"rules":{"cache":[{"path":"/build/","max_age":60,"imutable":true}]},"confirm":true,"reason":"acc"}') $(grep -q "did you mean 'immutable'" bench/tmp/ctl-reply.json && echo yes || echo no)"
ctl site-update acc.test --no-rules --yes --reason acc --socket $CS > /dev/null
check "mcp: access_check is a read-only viewer tool and answers the decision; the instructions' map sends the agent to site_update, whose description and the new_site prompt tell it about rules.restricted" "True refused /wp-admin yes yes yes" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}) + "\n"); p.stdin.flush()
instructions = json.loads(p.stdout.readline())["result"]["instructions"]
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
out = [str(tools["access_check"]["annotations"]["readOnlyHint"])]
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "access_check", "arguments": {"name": "wpr.test", "path": "/wp-admin/post.php", "address": "127.0.0.1"}}}) + "\n"); p.stdin.flush()
r = json.loads(p.stdout.readline())["result"]["structuredContent"]
out += [r["decision"], r["rule"]["path"]]
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "new_site"}}) + "\n"); p.stdin.flush()
prompt = json.loads(p.stdout.readline())["result"]["messages"][0]["content"]["text"]
out += ["yes" if "site_update" in instructions and "access_check" in tools["site_update"]["description"] else "no",
        "yes" if "restricted" in tools["site_update"]["description"] and "restricted" in json.dumps(tools["site_update"]["inputSchema"]) and "languages" in json.dumps(tools["site_update"]["inputSchema"]) else "no",
        "yes" if "rules.restricted" in prompt else "no"]
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
)"
cpost /v1/sites/acc.test/delete '{"confirm":true,"reason":"acc"}' > /dev/null
# Plain HTTP of an HTTPS site (docs/redirects.md 1, 2): certificate validation is answered from the
# site's files before the redirect, so a tool that writes into the root (certbot --webroot, a CA's
# file check) works; everything else gets a 308 to the TLS port, kept for a day. Before alpha.76 the
# plain block was a separate `redirect = "https"` site with no root: a 301 for the challenge too, to
# port 443 whatever port the site's TLS listened on.
mkdir -p bench/tmp/certsite/.well-known/acme-challenge bench/tmp/certsite/.well-known/pki-validation
printf 'tok1-body' > bench/tmp/certsite/.well-known/acme-challenge/tok1
printf 'pki-body' > bench/tmp/certsite/.well-known/pki-validation/fileauth.txt
printf 'home\n' > bench/tmp/certsite/index.html
cpost /v1/sites "{\"domain\":\"certs.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/certsite\",\"listen_plain\":\"127.0.0.1:8454\",\"listen_tls\":\"127.0.0.1:8453\",\"confirm\":true,\"reason\":\"certs\"}" > /dev/null
plain80() { curl -s -H 'Host: certs.wild.test' "$@"; }
check "http: a managed HTTPS site's plain port serves the ACME challenge and a pki-validation file from the root, a missing one is 404, the rest is a 308 to the TLS port kept for a day" \
  "tok1-body pki-body 404 308 https://certs.wild.test:8453/x?y=1 max-age=86400" \
  "$(plain80 http://127.0.0.1:8454/.well-known/acme-challenge/tok1) $(plain80 http://127.0.0.1:8454/.well-known/pki-validation/fileauth.txt) $(code -H 'Host: certs.wild.test' http://127.0.0.1:8454/.well-known/acme-challenge/nope) $(plain80 -o /dev/null -w '%{http_code} %{redirect_url}' 'http://127.0.0.1:8454/x?y=1') $(plain80 -D - -o /dev/null http://127.0.0.1:8454/ | tr -d '\r' | grep -i '^cache-control:' | sed 's/^[^:]*: //')"
cpost /v1/sites/certs.wild.test/delete '{"confirm":true,"reason":"certs"}' > /dev/null
# ...and only its files (alpha.77, the alpha.76 report): before, the two prefixes went through the
# site's whole routing over plain HTTP, into a front controller, a .php location or a proxied
# application. A proxied preset's root is a project directory, so nothing is served there: the
# upstream here is dead, and a request that reached it would be a 502.
cpost /v1/sites "{\"domain\":\"certp.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"proxy\",\"upstream\":\"http://127.0.0.1:1\",\"listen_plain\":\"127.0.0.1:8456\",\"listen_tls\":\"127.0.0.1:8455\",\"confirm\":true,\"reason\":\"certs\"}" > /dev/null
check "http: a proxied site's plain port answers the validation prefixes itself (404), never through the application" "404 404 308" \
  "$(code -H 'Host: certp.wild.test' http://127.0.0.1:8456/.well-known/acme-challenge/x) $(code -H 'Host: certp.wild.test' http://127.0.0.1:8456/.well-known/pki-validation/x.txt) $(code -H 'Host: certp.wild.test' http://127.0.0.1:8456/x)"
cpost /v1/sites/certp.wild.test/delete '{"confirm":true,"reason":"certs"}' > /dev/null
# A proxied application's own http:// Location for the Host it was given (docs/redirects.md 2.5,
# alpha.79): the benchmark upstream's /host-redirect builds it from Host, as an application that does
# not trust its proxy does; /redirect names the origin's own address, which the proxy's rewrite
# already turned into the site (https, as the request came).
if [ -x "$UPSTREAM_BIN" ]; then
  "$UPSTREAM_BIN" -p 9111 >/dev/null 2>&1 & UP9111=$!
  cpost /v1/sites "{\"domain\":\"certu.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"proxy\",\"upstream\":\"http://127.0.0.1:9111\",\"listen_plain\":\"127.0.0.1:8463\",\"listen_tls\":\"127.0.0.1:8462\",\"confirm\":true,\"reason\":\"certs\"}" > /dev/null
  locu() { curl -sk -D - -o /dev/null --resolve certu.wild.test:8462:127.0.0.1 "https://certu.wild.test:8462$1" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}'; }
  check "http: a proxied application's http:// Location for the Host it was given is sent as https://; one naming the origin is the site's as before" \
    "https://certu.wild.test:8462/json https://certu.wild.test:8462/json" "$(locu /host-redirect) $(locu /redirect)"
  cpost /v1/sites/certu.wild.test/delete '{"confirm":true,"reason":"certs"}' > /dev/null
  kill $UP9111 2>/dev/null; wait $UP9111 2>/dev/null
fi
# canonical (docs/redirects.md 3, alpha.81): the site's other names redirect to it with a 308, path
# and query kept, a day; over plain HTTP scheme and host in one hop, or with hsts the same name's
# HTTPS first (4.3); certificate validation over plain HTTP is answered on every name; a name the
# site does not list is not redirected. A file of its own, so a version without the key sets it aside.
cat > bench/tmp/sites.d/canon.toml <<CANON
[[site]]
server_name = ["c.wild.test", "c2.wild.test"]
canonical = "c.wild.test"
listen = ["127.0.0.1:8465"]
http = { listen = ["127.0.0.1:8466"] }
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }

[[site]]
server_name = ["d.wild.test", "d2.wild.test"]
canonical = "d.wild.test"
listen = ["127.0.0.1:8467"]
http = { listen = ["127.0.0.1:8468"] }
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }
hsts = "1y"

[[site]]
server_name = ["e.wild.test", "e2.wild.test"]
canonical = "e.wild.test"
listen = ["127.0.0.1:8469"]
root = "$ROOT/bench/www"
CANON
cpost /v1/reload '{"confirm":true,"reason":"canon"}' > /dev/null
hop() {  # "status location cache-control hsts" of one request: hop SCHEME PORT PATH NAME
  curl -sk -D - -o /dev/null --resolve "$4:$2:127.0.0.1" "$1://$4:$2$3" 2>/dev/null | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} tolower($1)=="cache-control:"{k=$2} tolower($1)=="strict-transport-security:"{h="hsts"} END{print c, (l ? l : "-"), (k ? k : "-"), (h ? h : "-")}'
}
check "canonical: another name over HTTPS goes to the canonical one (port kept), over plain HTTP in one hop with the scheme, the canonical name over plain HTTP to its HTTPS; a challenge over plain HTTP is answered on every name; the canonical name serves" \
  "308 https://c.wild.test:8465/a?b=1 max-age=86400 - | 308 https://c.wild.test:8465/a?b=1 max-age=86400 - | 308 https://c.wild.test:8465/a max-age=86400 - | 404 | 200" \
  "$(hop https 8465 '/a?b=1' c2.wild.test) | $(hop http 8466 '/a?b=1' c2.wild.test) | $(hop http 8466 /a c.wild.test) | $(code -H 'Host: c2.wild.test' http://127.0.0.1:8466/.well-known/acme-challenge/x) | $(code -k --resolve c.wild.test:8465:127.0.0.1 https://c.wild.test:8465/)"
check "canonical with hsts: plain HTTP for another name goes to that name's HTTPS first, which redirects to the canonical one with HSTS; the canonical one serves with HSTS" \
  "308 https://d2.wild.test:8467/x max-age=86400 - | 308 https://d.wild.test:8467/x max-age=86400 hsts | 200 - - hsts" \
  "$(hop http 8468 /x d2.wild.test) | $(hop https 8467 /x d2.wild.test) | $(hop https 8467 / d.wild.test)"
check "canonical on a plain site: another name goes to the canonical one over plain HTTP, port kept; a name the site does not list is not redirected" \
  "308 http://e.wild.test:8469/x max-age=86400 - | 421" \
  "$(hop http 8469 /x e2.wild.test) | $(code -H 'Host: other.test' http://127.0.0.1:8469/x)"
rm -f bench/tmp/sites.d/canon.toml
cpost /v1/reload '{"confirm":true,"reason":"canon"}' > /dev/null
# The same through the control plane: site-create's canonical, one of the site's names, rendered as
# the key; any other name refused.
check "canonical on a managed site: a name that is not the site's is refused, the alias redirects to the domain" \
  "400 201 yes 308 https://cm.wild.test:8471/y max-age=86400 -" \
  "$(cpost /v1/sites "{\"domain\":\"cm.wild.test\",\"aliases\":[\"cm2.wild.test\"],\"canonical\":\"x.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8472\",\"listen_tls\":\"127.0.0.1:8471\",\"confirm\":true,\"reason\":\"canon\"}") $(cpost /v1/sites "{\"domain\":\"cm.wild.test\",\"aliases\":[\"cm2.wild.test\"],\"canonical\":\"cm.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8472\",\"listen_tls\":\"127.0.0.1:8471\",\"confirm\":true,\"reason\":\"canon\"}") $(grep -q '^canonical = "cm.wild.test"' bench/tmp/sites.d/cm.wild.test.toml && echo yes || echo no) $(hop https 8471 /y cm2.wild.test)"
# A dry run loads the site's own certificate as the reload would (alpha.167): before, it answered ok for another
# certificate's key and for a file that is none, and the change itself was undone.
echo "not a certificate" > bench/tmp/note.pem
check "a dry run with a certificate that does not load says so, on a create and an update, and the change writes nothing" \
  "certificate_not_loaded:key certificate_not_loaded:certificate ok 409 certificate_not_loaded:key unchanged" \
  "$(python3 - "$CS" "$ROOT/bench/tmp" "$ROOT/bench/www" <<'PYT'
import json, subprocess, sys
sock, tmp, www = sys.argv[1:4]
def api(path, body):
    out = subprocess.run(["curl", "-sS", "-w", "\n%{http_code}", "--unix-socket", sock, "-H", "Content-Type: application/json", "-d", json.dumps(body), "http://control" + path], capture_output=True, text=True).stdout.rsplit("\n", 1)
    return int(out[1]), json.loads(out[0])
def said(d):
    return "ok" if d.get("ok") else " ".join(p["code"] + ":" + p["detail"].split("could not be loaded: ")[1].split(" ")[0] for p in d.get("problems", []))
good, other, none = tmp + "/certs-wild/cert.pem", tmp + "/certs-b/key.pem", tmp + "/note.pem"
new = {"domain": "cl.wild.test", "user": None, "app": "static", "root": www, "listen_plain": "127.0.0.1:8472", "listen_tls": "127.0.0.1:8473", "confirm": True, "reason": "cert"}
out = [said(api("/v1/sites", dict(new, dry_run=True, https={"cert": c, "key": k}))[1]) for c, k in ((good, other), (none, other), (good, tmp + "/certs-wild/key.pem"))]
before = open(tmp + "/sites.d/cm.wild.test.toml").read()
st, _ = api("/v1/sites/cm.wild.test", {"https": {"cert": good, "key": other}, "confirm": True, "reason": "cert"}); out.append(str(st))
out.append(said(api("/v1/sites/cm.wild.test", {"https": {"cert": good, "key": other}, "dry_run": True, "reason": "cert"})[1]))
out.append("unchanged" if open(tmp + "/sites.d/cm.wild.test.toml").read() == before else "written")
print(" ".join(out))
PYT
)"
cpost /v1/sites/cm.wild.test/delete '{"confirm":true,"reason":"canon"}' > /dev/null
# A certificate of the site's own that leaves out one of its names (the alpha.167 report, S1): that name's visitors got a
# certificate error, then 421, and nothing said so. A warning; the site is served.
mkdir -p bench/tmp/certs-gap; cp bench/tmp/certs-wild/cert.pem bench/tmp/certs-wild/key.pem bench/tmp/certs-gap/
cat > bench/tmp/sites.d/gap.toml <<GAP
[[site]]
server_name = ["gap.wild.test", "gap.other.test"]
listen = ["127.0.0.1:8473"]
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-gap/cert.pem", key = "$ROOT/bench/tmp/certs-gap/key.pem" }
GAP
cpost /v1/reload '{"confirm":true,"reason":"gap"}' > /dev/null
GAP="the certificate does not name gap.other.test, so its visitors get a certificate error and then 421; it names \*.wild.test; fix: use a certificate with every name"
gap_health() { ctl health --socket $CS 2>/dev/null | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="certificate_names_missing" and x["site"]=="gap.wild.test"]; print(f[0]["severity"] if f else "none")'; }
check "a certificate that leaves out one of the site's names: that name is 421, the other served; -t, the error log and health say which" \
  "200 421 yes yes warn" \
  "$(code -k --resolve gap.wild.test:8473:127.0.0.1 https://gap.wild.test:8473/) $(code -k --resolve gap.other.test:8473:127.0.0.1 https://gap.other.test:8473/) $(said=$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1); grep -q "^warning: site gap.wild.test: $GAP" <<< "$said" && echo yes) $(grep -q "site gap.wild.test: $GAP" bench/tmp/error.log && echo yes) $(gap_health)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-gap/key.pem -out bench/tmp/certs-gap/cert.pem -days 30 -subj "/CN=gap" -addext "subjectAltName=DNS:*.wild.test,DNS:gap.other.test" >/dev/null 2>&1
ctl cert-renew gap.wild.test --yes --reason gap --socket $CS > /dev/null 2>&1
check "the certificate replaced by one with both names: both served, health is quiet; one with fewer names again: the log names it when it is loaded" \
  "200 200 none | 421 yes warn" \
  "$(code -k --resolve gap.wild.test:8473:127.0.0.1 https://gap.wild.test:8473/) $(code -k --resolve gap.other.test:8473:127.0.0.1 https://gap.other.test:8473/) $(gap_health) | $(cp bench/tmp/certs-wild/cert.pem bench/tmp/certs-wild/key.pem bench/tmp/certs-gap/; N=$(grep -c "site gap.wild.test: $GAP" bench/tmp/error.log); ctl cert-renew gap.wild.test --yes --reason gap --socket $CS > /dev/null 2>&1; code -k --resolve gap.other.test:8473:127.0.0.1 https://gap.other.test:8473/; echo " $([ "$(grep -c "site gap.wild.test: $GAP" bench/tmp/error.log)" -gt "$N" ] && echo yes) $(gap_health)")"
rm -f bench/tmp/sites.d/gap.toml
cpost /v1/reload '{"confirm":true,"reason":"gap"}' > /dev/null
# The site's commands say it before anything is written, and after; an expired certificate too, which loads.
# (`openssl ca` for the dates, as with certs-old below: `x509 -not_before` is not in the CI runner's OpenSSL 3.0.)
mkdir -p bench/tmp/certs-gap/ca; : > bench/tmp/certs-gap/ca/index.txt
printf '[ca]\ndefault_ca = c\n[c]\ndatabase = %s/index.txt\nnew_certs_dir = %s\nrand_serial = yes\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n' \
  bench/tmp/certs-gap/ca bench/tmp/certs-gap/ca > bench/tmp/certs-gap/ca.cnf
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-gap/old.key -out bench/tmp/certs-gap/old.csr -subj "/CN=wg.wild.test" >/dev/null 2>&1
openssl ca -batch -config bench/tmp/certs-gap/ca.cnf -selfsign -keyfile bench/tmp/certs-gap/old.key -in bench/tmp/certs-gap/old.csr -out bench/tmp/certs-gap/old.pem -notext \
  -startdate 20260101000000Z -enddate 20260201000000Z >/dev/null 2>&1
openssl ca -batch -config bench/tmp/certs-gap/ca.cnf -selfsign -keyfile bench/tmp/certs-gap/old.key -in bench/tmp/certs-gap/old.csr -out bench/tmp/certs-gap/early.pem -notext \
  -startdate 20490101000000Z -enddate 20491231000000Z >/dev/null 2>&1
wsays() {  # PATH FIELDS: what the change's answer says of the certificate (cpost approves the creation, whose root is not empty)
  cpost "$1" "{$2,\"reason\":\"gap\",\"confirm\":true}" > /dev/null
  python3 -c '
import json
w = [x for x in json.load(open("bench/tmp/ctl-reply.json")).get("warnings", []) if x.startswith("the certificate ")]
print(" ".join("expired" if x.startswith("the certificate expired on 2026-02-01") else "early" if x.startswith("the certificate is not valid before 2049-01-01") else x.split("does not name ")[1].split(",")[0] for x in w) or "none")'
}
WG="\"domain\":\"wg.wild.test\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8472\",\"listen_tls\":\"127.0.0.1:8473\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"}"
check "site-create and site-update warn of a name the certificate leaves out, of an expired one and of one not valid yet, in a dry run too; a certificate that names them all draws none" \
  "none | wg.other.test | wg.other.test written | none | expired | early | wg.other.test" \
  "$(wsays /v1/sites "$WG,\"dry_run\":true") | $(wsays /v1/sites "$WG,\"aliases\":[\"wg.other.test\"],\"dry_run\":true") | $(wsays /v1/sites "$WG,\"aliases\":[\"wg.other.test\"]") $([ -f bench/tmp/sites.d/wg.wild.test.toml ] && echo written) | $(wsays /v1/sites/wg.wild.test '"aliases":[]') | $(wsays /v1/sites/wg.wild.test "\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-gap/old.pem\",\"key\":\"$ROOT/bench/tmp/certs-gap/old.key\"},\"dry_run\":true") | $(wsays /v1/sites/wg.wild.test "\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-gap/early.pem\",\"key\":\"$ROOT/bench/tmp/certs-gap/old.key\"},\"dry_run\":true") | $(wsays /v1/sites/wg.wild.test '"aliases":["wg.other.test"]')"
cpost /v1/sites/wg.wild.test/delete '{"confirm":true,"reason":"gap"}' > /dev/null
# A certificate of the site's own that is not valid yet, or not any more: every visitor gets a certificate error, and of the first
# nothing said so, of the second -t and the error log said nothing. A warning: the site is served, and right when its day comes.
for when in early old; do
  cat > bench/tmp/sites.d/dated.toml <<DATED
[[site]]
server_name = ["wg.wild.test"]
listen = ["127.0.0.1:8473"]
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-gap/$when.pem", key = "$ROOT/bench/tmp/certs-gap/old.key" }
DATED
  cpost /v1/reload '{"confirm":true,"reason":"dated"}' > /dev/null
  [ $when = early ] && SAYS="is not valid before 2049-01-01 00:00 UTC, so visitors get a certificate error until then" || SAYS="expired on 2026-02-01 00:00 UTC, so visitors get a certificate error"
  [ $when = early ] && FILE=", unless the server already serves a valid one from these files, which it keeps until that day" || FILE=""  # what -t cannot know
  check "a certificate $([ $when = early ] && echo "not valid yet" || echo "that expired"): the site is served and visitors get a certificate error; -t, the error log and health say so" \
    "200 60 yes yes error" \
    "$(code -k --resolve wg.wild.test:8473:127.0.0.1 https://wg.wild.test:8473/) $(curl -s --cacert bench/tmp/certs-gap/$when.pem --resolve wg.wild.test:8473:127.0.0.1 https://wg.wild.test:8473/ > /dev/null; echo $?) $(said=$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1); grep -q "^warning: site wg.wild.test: the certificate $SAYS$FILE; fix: " <<< "$said" && echo yes || echo no) $(grep -q "site wg.wild.test: the certificate $SAYS; fix: " bench/tmp/error.log && echo yes || echo no) $(ctl health --socket $CS 2>/dev/null | SAYS="the certificate served $SAYS" python3 -c 'import json,os,sys; f=[x for x in json.load(sys.stdin)["findings"] if x.get("site")=="wg.wild.test" and x["message"]==os.environ["SAYS"]]; print(f[0]["severity"] if f else "none")')"
done
rm -f bench/tmp/sites.d/dated.toml
cpost /v1/reload '{"confirm":true,"reason":"dated"}' > /dev/null
# Path redirects on a managed site (alpha.83, docs/redirects.md 5, 8): site_create's redirects
# rendered as the file's tables, the ctl flags replacing the list, path-check naming the rule, a
# preview of proposed rules through ctl and MCP that changes nothing, site_show listing the rules.
check "redirects on a managed site: site_create renders them, a request is redirected; a rule that loops is refused" \
  "201 yes 301 /news/x 400" \
  "$(cpost /v1/sites "{\"domain\":\"rm.wild.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8477\",\"redirects\":[{\"from\":\"/blog\",\"to\":\"/news\",\"status\":301}],\"confirm\":true,\"reason\":\"rd\"}") $(grep -q '^\[\[site.redirect\]\]' bench/tmp/sites.d/rm.wild.test.toml && echo yes || echo no) $(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: rm.wild.test' http://127.0.0.1:8477/blog/x | sed 's#http://127.0.0.1:8477##') $(cpost /v1/sites/rm.wild.test '{"redirects":[{"from":"/a","to":"/a/b","status":301}],"confirm":true,"reason":"rd"}')"
ctl site-update rm.wild.test --redirect "/old /new 308" --gone /press --yes --reason rd --socket $CS > /dev/null 2>&1
check "redirects through ctl: the flags replace the list, --gone answers 410; path-check names the rule and the Location" \
  "308 410 404 redirect /new/x" \
  "$(code -H 'Host: rm.wild.test' http://127.0.0.1:8477/old/x) $(code -H 'Host: rm.wild.test' http://127.0.0.1:8477/press) $(code -H 'Host: rm.wild.test' http://127.0.0.1:8477/blog/x) $(ctl path-check rm.wild.test /old/x --socket $CS 2>/dev/null | python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t[t.index("{"):]); print(d["decision"], d["redirect_location"])')"
check "a preview of proposed rules through ctl and MCP: path-check answers as if they applied, the site is unchanged; site_show lists the rules in force" \
  "/offers True 404 /sale True 2" \
  "$(ctl path-check rm.wild.test /promo --redirect-exact '/promo /offers 302' --socket $CS 2>/dev/null | python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t[t.index("{"):]); print(d.get("redirect_location"), d.get("preview"))') $(code -H 'Host: rm.wild.test' http://127.0.0.1:8477/promo) $(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
r = rpc(1, "tools/call", {"name": "path_check", "arguments": {"name": "rm.wild.test", "path": "/summer", "redirects": [{"from": "/summer", "match": "exact", "to": "/sale", "status": 302}]}})["result"]
d = r.get("structuredContent") or {}
s = rpc(2, "tools/call", {"name": "site_show", "arguments": {"name": "rm.wild.test"}})["result"].get("structuredContent") or {}
print(d.get("redirect_location"), d.get("preview"), len(s.get("redirects", [])))
p.stdin.close(); p.wait()
PYT
)"
# Proposed response header rules through ctl, as the MCP tool takes them (the alpha.162 report's F5: the
# flags were read and dropped, the answer no preview and an invalid pattern not refused).
printf '[{"path":"^/x/[0-9]+$","match":"regex","set":{"X-Preview":"2"}}]\n' > bench/tmp/rh-preview.json
printf '[{"path":"/x/(","match":"regex","set":{"X-Preview":"2"}}]\n' > bench/tmp/rh-bad.json
rhp() { python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t[t.index("{"):]) if "{" in t else {}; print(d.get("preview"), " ".join(sorted(f["field"] + "=" + f["value"] for f in d.get("response_headers") or [] if f.get("field", "").startswith("X-Preview"))) or "none")'; }
check "a preview of proposed response header rules through ctl: path-check answers as if they applied, a pattern that does not compile is refused" \
  "True X-Preview=1 ; True X-Preview=2 ; refused" \
  "$(ctl path-check rm.wild.test / --response-header '/ set X-Preview=1' --socket $CS 2>/dev/null | rhp) ; $(ctl path-check rm.wild.test /x/12 --response-headers-file bench/tmp/rh-preview.json --socket $CS 2>/dev/null | rhp) ; $(ctl path-check rm.wild.test /x/12 --response-headers-file bench/tmp/rh-bad.json --socket $CS > /dev/null 2>&1 && echo previewed || echo refused)"
# The load's notes in the change's own answer (the alpha.83 report: ok and warnings [] for a chain that
# -t, health and site_show then noted), as path_check's preview gives them.
notes() { python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(" ".join(sorted({n["code"] for n in d.get("redirect_notes", [])})) or "none")'; }
check "a change's answer carries the load's redirect notes: a chain made by site_update, one by site_create; none when there is nothing to note" \
  "200 redirect_chain 201 redirect_chain 200 none" \
  "$(cpost /v1/sites/rm.wild.test '{"redirects":[{"from":"/c1","match":"exact","to":"/c2","status":301},{"from":"/c2","match":"exact","to":"/c3","status":301}],"confirm":true,"reason":"rd"}') $(notes) $(cpost /v1/sites "{\"domain\":\"rn.wild.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8477\",\"redirects\":[{\"from\":\"/a\",\"match\":\"exact\",\"to\":\"/b\",\"status\":301},{\"from\":\"/b\",\"match\":\"exact\",\"to\":\"/c\",\"status\":301}],\"confirm\":true,\"reason\":\"rd\"}") $(notes) $(cpost /v1/sites/rm.wild.test '{"redirects":[{"from":"/c1","match":"exact","to":"/c3","status":301}],"confirm":true,"reason":"rd"}') $(notes)"
cpost /v1/sites/rn.wild.test/delete '{"confirm":true,"reason":"rd"}' > /dev/null
cpost /v1/sites/rm.wild.test/delete '{"confirm":true,"reason":"rd"}' > /dev/null
# Rewrite rules on a managed site (docs/design-rewrite.md 8, step 4): any change waits for a person's
# approval, the reason saying what the rules do; approved, they are the file's tables and a path answers
# with another file while the address stays; the ctl flags replace the list; path-check names the rule
# and previews proposed ones through ctl and MCP; site_show lists them; a change's answer carries notes.
RW_CREATE="{\"domain\":\"rw.wild.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8477\",\"rewrites\":[{\"from\":\"/page\",\"match\":\"exact\",\"to\":\"/app.html\"},{\"from\":\"/docs\",\"to\":\"/sub\"}],\"confirm\":true,\"reason\":\"rw\"}"
rw_same() { curl -sS -H 'Host: rw.wild.test' "http://127.0.0.1:8477$1" -o bench/tmp/rw-body && cmp -s bench/tmp/rw-body "bench/www$2" && echo yes || echo no; }
check "rewrite rules on a managed site wait for approval: the reason says what they do, the preview holds the tables; approved, a path answers with another file, the address kept" \
  "202 yes yes 201 yes yes yes 404" \
  "$(curl -sS -o bench/tmp/rw-pending.json -w '%{http_code}' --unix-socket $CS -X POST -H 'Content-Type: application/json' -d "$RW_CREATE" http://control/v1/sites) $(python3 -c 'import json; d=json.load(open("bench/tmp/rw-pending.json")); print("yes" if d.get("pending") and "its rewrite rules" in " ".join(d.get("needs_approval", [])) else d)') $(python3 -c 'import json; d=json.load(open("bench/tmp/rw-pending.json")); print("yes" if "[[site.rewrite]]" in d.get("preview", "") else "no")') $(python3 tests/approve-code.py $CS bench/tmp/agensio-test.toml "$BIN" "$(python3 -c 'import json; print(json.load(open("bench/tmp/rw-pending.json"))["id"])')" | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["status"])') $(grep -c '^\[\[site.rewrite\]\]' bench/tmp/sites.d/rw.wild.test.toml | sed 's/^2$/yes/') $(rw_same /page /app.html) $(rw_same /docs/ /sub/index.html) $(code -H 'Host: rw.wild.test' http://127.0.0.1:8477/pagex)"
ctl site-update rw.wild.test --rewrite-exact "/page /index.html" --rewrite-regex '^/p/(\d+)$ /app.html?id=$1' --yes --reason rw --socket $CS > /dev/null 2>&1
check "rewrites through ctl: the flags replace the list; path-check names the rule and the path that answers" \
  "yes yes 404 /app.html id=12" \
  "$(rw_same /page /index.html) $(rw_same /p/12 /app.html) $(code -H 'Host: rw.wild.test' http://127.0.0.1:8477/docs/) $(ctl path-check rw.wild.test /p/12 --socket $CS 2>/dev/null | python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t[t.index("{"):]); print(d["rewrite"]["path"], d["rewrite"]["query"])')"
check "a preview of proposed rewrite rules through ctl and MCP: path-check answers as if they applied, the site is unchanged; site_show lists the rules in force" \
  "/style.css True 404 /index.html True 2" \
  "$(ctl path-check rw.wild.test /look --rewrite-exact '/look /style.css' --socket $CS 2>/dev/null | python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t[t.index("{"):]); print(d.get("rewrite", {}).get("path"), d.get("preview"))') $(code -H 'Host: rw.wild.test' http://127.0.0.1:8477/look) $(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
r = rpc(1, "tools/call", {"name": "path_check", "arguments": {"name": "rw.wild.test", "path": "/summer", "rewrites": [{"from": "/summer", "match": "exact", "to": "/index.html"}]}})["result"]
d = r.get("structuredContent") or {}
s = rpc(2, "tools/call", {"name": "site_show", "arguments": {"name": "rw.wild.test"}})["result"].get("structuredContent") or {}
print(d.get("rewrite", {}).get("path"), d.get("preview"), len(s.get("rewrites", [])))
p.stdin.close(); p.wait()
PYT
)"
rw_notes() { python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(" ".join(sorted({n["code"] for n in d.get("rewrite_notes", [])})) or "none")'; }
check "a change's answer carries the load's rewrite notes, none when there is nothing to note; --no-rewrites clears the rules" \
  "200 rewrite_one_answer 200 none 404 no" \
  "$(cpost /v1/sites/rw.wild.test '{"rewrites":[{"from":"^/.*$","match":"regex","to":"/index.html"}],"confirm":true,"reason":"rw"}') $(rw_notes) $(cpost /v1/sites/rw.wild.test '{"rewrites":[{"from":"/page","match":"exact","to":"/index.html"}],"confirm":true,"reason":"rw"}') $(rw_notes) $(ctl site-update rw.wild.test --no-rewrites --yes --reason rw --socket $CS > /dev/null 2>&1; code -H 'Host: rw.wild.test' http://127.0.0.1:8477/page) $(grep -q '^\[\[site.rewrite\]\]' bench/tmp/sites.d/rw.wild.test.toml && echo yes || echo no)"
cpost /v1/sites/rw.wild.test/delete '{"confirm":true,"reason":"rw"}' > /dev/null
# [[site.redirect]] (docs/redirects.md 5, alpha.82): the design's examples over HTTPS (relative
# Locations), the order against refuse and the access rules, case and encoded separators, and over
# plain HTTP scheme, host and rule in one hop; a domain that moved; the load refusals and notes.
cat > bench/tmp/sites.d/redir.toml <<REDIR
[[site]]
server_name = ["r.wild.test", "r2.wild.test"]
canonical = "r.wild.test"
listen = ["127.0.0.1:8473"]
http = { listen = ["127.0.0.1:8474"] }
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }
refuse = ["/area/hidden/"]

[[site.access]]
path = "/private"
allow = ["10.0.0.0/8"]

[[site.redirect]]
from = "/blog"
to = "/news"
status = 301

[[site.redirect]]
from = "/about-us"
match = "exact"
to = "/about"
status = 301

[[site.redirect]]
from = "/index.php?page=contact"
match = "exact"
to = "/contact"
status = 301

[[site.redirect]]
from = "/catalog"
to = "/shop"
status = 301
remainder = "drop"
query = "drop"

[[site.redirect]]
from = "/docs"
to = "https://docs.example.com"
status = 301

[[site.redirect]]
from = "/contact/send"
match = "exact"
to = "/api/contact"
status = 308

[[site.redirect]]
from = "/press-2019"
status = 410

[[site.redirect]]
from = "/help"
match = "exact"
to = "/support?tab=faq#contact"
status = 302

[[site.redirect]]
from = "/old/"
to = "/"
status = 301
cache = "30d"

[[site.redirect]]
from = "/private"
to = "/elsewhere"
status = 301

[[site.redirect]]
from = "/area"
to = "/zone"
status = 301

[[site]]
server_name = ["m1.wild.test"]
listen = ["127.0.0.1:8475"]
http = { listen = ["127.0.0.1:8476"] }
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }

[[site.redirect]]
from = "/"
to = "https://shop.example.com"
status = 301
REDIR
cpost /v1/reload '{"confirm":true,"reason":"redir"}' > /dev/null
rh() { hop https 8473 "$1" r.wild.test; }
check "redirect rules: a section with its rest and query, a near name untouched, case-sensitive, exact with and without its query parameters, a section to one page, another host, a 410, a target's own query and fragment, one slash at the join with its own lifetime" \
  "301 /news/2024/post?x=1 max-age=86400 - | 404 | 404 | 301 /about?ref=mail max-age=86400 - | 404 | 301 /contact max-age=86400 - | 404 | 301 /shop max-age=86400 - | 301 https://docs.example.com/install?v=2 max-age=86400 - | 410 - - - | 302 /support?tab=faq&lang=el#contact - - | 301 /x max-age=2592000 -" \
  "$(rh '/blog/2024/post?x=1') | $(rh /blogger | cut -d' ' -f1) | $(rh /Blog/x | cut -d' ' -f1) | $(rh '/about-us?ref=mail') | $(rh /about-us/team | cut -d' ' -f1) | $(rh '/index.php?lang=el&page=contact') | $(rh '/index.php?page=other' | cut -d' ' -f1) | $(rh '/catalog/item/77?utm_source=x') | $(rh '/docs/install?v=2') | $(rh /press-2019/photos) | $(rh '/help?lang=el') | $(rh /old/x)"
check "redirect rules: a POST to a 308 is resent as a POST; the rest of the path is encoded again; an encoded separator is not redirected by a prefix; a refused path is a 404, never redirected; a rule answers before an access rule" \
  "308 /api/contact | 301 /news/a%20b%3Fc | 404 | 404 | 301 /elsewhere/a" \
  "$(curl -sk -X POST -d a=b -D - -o /dev/null --resolve r.wild.test:8473:127.0.0.1 https://r.wild.test:8473/contact/send | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} END{print c, l}') | $(rh '/blog/a%20b%3Fc' | cut -d' ' -f1,2) | $(rh '/blog/x%2Fy' | cut -d' ' -f1) | $(rh /area/hidden/y | cut -d' ' -f1) | $(rh /private/a | cut -d' ' -f1,2)"
check "redirect rules over plain HTTP: scheme, host and rule in one hop with the rule's status; a domain that moved goes to its new host in one hop from either scheme; certificate validation is not redirected" \
  "301 https://r.wild.test:8473/news/x max-age=86400 - | 301 https://shop.example.com/item/7?c=2 max-age=86400 - | 301 https://shop.example.com/item/7?c=2 max-age=86400 - | 404" \
  "$(hop http 8474 /blog/x r2.wild.test) | $(hop http 8476 '/item/7?c=2' m1.wild.test) | $(hop https 8475 '/item/7?c=2' m1.wild.test) | $(code -H 'Host: m1.wild.test' http://127.0.0.1:8476/.well-known/acme-challenge/x)"
# A trusted proxy that sends no X-Forwarded-Proto (alpha.86, docs/redirects.md 2.4): the suite's
# 127.0.0.1 is one, and the plain requests above are its requests; the site redirects them, so health
# and, once a minute, the error log name the proxy. One that says https is served.
check "proxy_scheme_missing: a trusted proxy sending no X-Forwarded-Proto to a site that redirects plain HTTP is named by health and the error log; one marked https is served" \
  "yes yes 200" \
  "$(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print("yes" if [f for f in d["findings"] if f["code"] == "proxy_scheme_missing" and f.get("site") == "r.wild.test" and "127.0.0.1" in f["message"] and "X-Forwarded-Proto" in f.get("fix", "")] else [f["code"] for f in d["findings"]])') $(grep -q 'proxy 127.0.0.1 sends no X-Forwarded-Proto to r.wild.test' bench/tmp/error.log && echo yes || echo no) $(code -H 'Host: r.wild.test' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8474/)"
rm -f bench/tmp/sites.d/redir.toml
cpost /v1/reload '{"confirm":true,"reason":"redir"}' > /dev/null
rt() {  # what -t says about one site's rules: rt RULES
  printf '[[site]]\nserver_name = ["t.test"]\nlisten = ["127.0.0.1:18099"]\nroot = "%s/bench/www"\n%s' "$ROOT" "$1" > bench/tmp/redir-t.toml
  "$BIN" -t -c bench/tmp/redir-t.toml 2>&1 | tr '\n' ' '
}
rtq() {  # yes when -t's answer for the rules holds the text (matched in the shell: no pipe for pipefail to see break)
  case "$(rt "$1")" in *"$2"*) echo yes ;; *) echo no ;; esac
}
check "redirect rules at load: a rule under its own target loops, two rules in a circle, the same from twice, the old string key: each refused, naming why; a chain is noted" \
  "yes yes yes yes yes" \
  "$(rtq "$(printf '[[site.redirect]]\nfrom = "/a"\nto = "/a/b"\nstatus = 301\n')" 'redirect in a circle') $(rtq "$(printf '[[site.redirect]]\nfrom = "/x"\nmatch = "exact"\nto = "/y"\nstatus = 301\n[[site.redirect]]\nfrom = "/y"\nmatch = "exact"\nto = "/x"\nstatus = 301\n')" 'redirect in a circle') $(rtq "$(printf '[[site.redirect]]\nfrom = "/x"\nto = "/y"\nstatus = 301\n[[site.redirect]]\nfrom = "/x"\nto = "/z"\nstatus = 302\n')" 'two [[site.redirect]] rules') $(rtq 'redirect = "https://new.test"' 'is gone (alpha.82)') $(rtq "$(printf '[[site.redirect]]\nfrom = "/x"\nmatch = "exact"\nto = "/y"\nstatus = 301\n[[site.redirect]]\nfrom = "/y"\nmatch = "exact"\nto = "/z"\nstatus = 301\n')" 'redirects again')"
# A directory asked for without its slash (the review of 2026-10-14, D5): the 301 is written as every
# other redirect is (core/redirect.hpp): the decoded path encoded again, so a space, '#', '?', a
# backslash or a Greek name reach the Location as escapes (nginx's fix of 1.21.0), the query kept
# (nginx, Apache, Caddy and h2o keep it), and a day's lifetime, so a directory that later becomes a
# page stops redirecting (Chromium keeps a 301 without one forever); also through try_files' $uri/.
# The names live under bench/tmp only: '#', '?' and '\' do not belong in the repository.
SL=bench/tmp/slash-www
rm -rf "$SL"; mkdir -p "$SL/docs" "$SL/My Files" "$SL/a#b" "$SL/x?y" "$SL/Φωτογραφίες" "$SL/\\evil.example" "$SL/tf/My Files"
cat > bench/tmp/sites.d/slash.toml <<SLASH
[[site]]
server_name = ["slash.test"]
listen = ["127.0.0.1:8106"]
root = "$ROOT/$SL"
encoded_slashes = "allow"

[[site.location]]
path = "/tf/"
try_files = ["\$uri", "\$uri/", "=404"]
SLASH
cpost /v1/reload '{"confirm":true,"reason":"slash"}' > /dev/null
dl() {  # status, Location and Cache-Control of a raw target on slash.test
  curl -sS --path-as-is -D - -o /dev/null -H 'Host: slash.test' "http://127.0.0.1:8106$1" | tr -d '\r' |
    awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} tolower($1)=="cache-control:"{h=$2} END{print c, l, h}'
}
check "directory redirect: the path encoded again, the query kept, a day's lifetime" \
  "301 /docs/ max-age=86400 ; 301 /docs/?a=1&b=%20 max-age=86400 ; 301 /My%20Files/?page=2 max-age=86400 ; 301 /a%23b/ max-age=86400 ; 301 /x%3Fy/?q=1 max-age=86400 ; 301 /%CE%A6%CF%89%CF%84%CE%BF%CE%B3%CF%81%CE%B1%CF%86%CE%AF%CE%B5%CF%82/ max-age=86400" \
  "$(dl /docs) ; $(dl '/docs?a=1&b=%20') ; $(dl '/My%20Files?page=2') ; $(dl /a%23b) ; $(dl '/x%3Fy?q=1') ; $(dl /%CE%A6%CF%89%CF%84%CE%BF%CE%B3%CF%81%CE%B1%CF%86%CE%AF%CE%B5%CF%82)"
check "directory redirect: a directory named with a leading backslash never gives a Location another host's (/\\ is // to a browser): asked for as %5C, where the site takes that, the escape stays, and the byte itself is 400; try_files \$uri/ the same" \
  "301 /%5Cevil.example/ max-age=86400 ; 400 ; 301 /tf/My%20Files/?x=1 max-age=86400" \
  "$(dl /%5Cevil.example) ; $(printf 'GET /\\evil.example HTTP/1.1\r\nHost: slash.test\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8106 | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} END{print c (l ? " " l : "")}') ; $(dl '/tf/My%20Files?x=1')"
rm -f bench/tmp/sites.d/slash.toml
cpost /v1/reload '{"confirm":true,"reason":"slash"}' > /dev/null
# Content types (0.1.0-alpha.100, docs/configuration.md 6c): the site's mime_types over root's
# [mime_types] over the built-in table; by ending (the longest first) or exact path, a directory's
# index by its own name; a file stored compressed with its coding; HTTP/2 the same; path_check
# names the layer; a type browsers run scripts in refused for a site; the managed way through ctl.
MW=bench/tmp/mime-www
rm -rf "$MW"; mkdir -p "$MW/.well-known" "$MW/docs" "$MW/other"
echo 'echo hi' > "$MW/run.sh"; echo t > "$MW/x.agensio-test"; echo '{}' > "$MW/.well-known/apple-app-site-association"; echo '<p>docs</p>' > "$MW/docs/index.html"
printf 'console.log(1);\n' | gzip -9 -n > "$MW/app.js.gzip"; echo 'echo other' > "$MW/other/run.sh"
cat > bench/tmp/sites.d/mime.toml <<MIME
[[site]]
server_name = ["mime.test"]
listen = ["127.0.0.1:8107"]
root = "$ROOT/$MW"

[site.mime_types]
"sh" = "text/plain; charset=utf-8"
"js.gzip" = { type = "text/javascript; charset=utf-8", encoding = "gzip" }
"/.well-known/apple-app-site-association" = "application/json"
"/docs/index.html" = "text/plain"

[[site]]
server_name = ["plain-mime.test"]
listen = ["127.0.0.1:8107"]
root = "$ROOT/$MW"
MIME
cpost /v1/reload '{"confirm":true,"reason":"mime"}' > /dev/null
ct() {  # host path [curl options]: Content-Type and Content-Encoding of a file, "type|coding"
  curl -sS -D - -o /dev/null -H "Host: $1" "${@:3}" "http://127.0.0.1:8107$2" | tr -d '\r' |
    awk -F': ' 'tolower($1)=="content-type"{t=$2} tolower($1)=="content-encoding"{e=$2} END{print t "|" e}'
}
check "mime_types: the site's over root's over the built-in table, by ending (the longest first) and exact path, a directory's index by its name, a coding sent" \
  "text/plain; charset=utf-8| ; application/x-sh| ; text/x-agensio-test; charset=utf-8| ; text/javascript; charset=utf-8|gzip ; application/json| ; text/plain| ; text/html; charset=utf-8| ; yes" \
  "$(ct mime.test /run.sh) ; $(ct plain-mime.test /run.sh) ; $(ct mime.test /x.agensio-test) ; $(ct mime.test /app.js.gzip) ; $(ct mime.test /.well-known/apple-app-site-association) ; $(ct mime.test /docs/) ; $(ct plain-mime.test /docs/) ; $(curl -sS --compressed -H 'Host: mime.test' http://127.0.0.1:8107/app.js.gzip | grep -q 'console.log' && echo yes || echo no)"
check "mime_types over HTTP/2 (h2c): the coding and the site's type" "text/javascript; charset=utf-8|gzip ; text/plain; charset=utf-8|" \
  "$(ct mime.test /app.js.gzip --http2-prior-knowledge) ; $(ct mime.test /run.sh --http2-prior-knowledge)"
check "mime_types: path_check names the type and the table it came from" "text/plain; charset=utf-8|the site's mime_types ; application/x-sh|[mime_types] in the main file ; text/javascript; charset=utf-8|gzip" \
  "$(curl -sS --unix-socket $CS -G http://control/v1/sites/mime.test/path --data-urlencode path=/run.sh | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["content_type"] + "|" + d["content_type_from"])') ; $(curl -sS --unix-socket $CS -G http://control/v1/sites/plain-mime.test/path --data-urlencode path=/run.sh | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["content_type"] + "|" + d["content_type_from"])') ; $(curl -sS --unix-socket $CS -G http://control/v1/sites/mime.test/path --data-urlencode path=/app.js.gzip | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["content_type"] + "|" + d.get("content_encoding", ""))')"
rm -f bench/tmp/sites.d/mime.toml
cpost /v1/reload '{"confirm":true,"reason":"mime"}' > /dev/null
mt() {  # yes when -t's answer for a site with these keys holds the text: mt KEYS TEXT
  printf '[[site]]\nserver_name = ["t.test"]\nlisten = ["127.0.0.1:18099"]\nroot = "%s/bench/www"\n%s\n' "$ROOT" "$1" > bench/tmp/mime-t.toml
  case "$("$BIN" -t -c bench/tmp/mime-t.toml 2>&1 | tr '\n' ' ')" in *"$2"*) echo yes ;; *) echo no ;; esac
}
check "mime_types at load: a type browsers run scripts in refused for a site's .txt, a coding on .gz, a bare dotted ending; root's .txt to HTML noted by -t" \
  "yes yes yes yes" \
  "$(mt 'mime_types = { "txt" = "text/html" }' 'run the scripts') $(mt 'mime_types = { "gz" = { type = "application/gzip", encoding = "gzip" } }' 'unpack the download') $(mt 'mime_types = { js.gzip = "text/javascript" }' 'written quoted') $(printf '[mime_types]\n"txt" = "text/html"\n\n[[site]]\nlisten = ["127.0.0.1:18099"]\nroot = "%s/bench/www"\n' "$ROOT" > bench/tmp/mime-t.toml; case "$("$BIN" -t -c bench/tmp/mime-t.toml 2>&1 | tr '\n' ' ')" in *"warning: [mime_types] gives txt the type text/html"*"is OK"*) echo yes ;; *) echo no ;; esac)"
# The managed way: agensio ctl's --mime-type writes the site's table, which the site then serves.
cpost /v1/sites "{\"domain\":\"mm.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/$MW\",\"listen_plain\":\"127.0.0.1:8108\",\"confirm\":true,\"reason\":\"mime\"}" > /dev/null
check "mime_types on a managed site: ctl --mime-type writes the table (a coding after '; encoding='), site_show lists it, the site serves it; a script type refused; --no-mime-types clears" \
  "0 1 text/plain; charset=utf-8 gzip 1 application/x-sh" \
  "$(ctl site-update mm.test --mime-type 'sh=text/plain; charset=utf-8' --mime-type 'js.gzip=text/javascript; charset=utf-8; encoding=gzip' --yes --reason mime --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -c '^mime_types = { "js.gzip" = { type = "text/javascript; charset=utf-8", encoding = "gzip" }, "sh" = "text/plain; charset=utf-8" }' bench/tmp/sites.d/mm.test.toml) $(curl -sS -D - -o /dev/null -H 'Host: mm.test' http://127.0.0.1:8108/run.sh | tr -d '\r' | sed -n 's/^Content-Type: //p') $(curl -sS --unix-socket $CS http://control/v1/sites/mm.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["mime_types"]["js.gzip"]["encoding"])') $(ctl site-update mm.test --mime-type 'txt=text/html' --yes --reason mime --socket $CS 2>&1 | grep -c 'run the scripts') $(ctl site-update mm.test --no-mime-types --yes --reason mime --socket $CS > /dev/null 2>&1; curl -sS -D - -o /dev/null -H 'Host: mm.test' http://127.0.0.1:8108/run.sh | tr -d '\r' | sed -n 's/^Content-Type: //p')"
cpost /v1/sites/mm.test/delete '{"confirm":true,"reason":"mime"}' > /dev/null
# A managed file in a form this version refuses (alpha.78): set aside like any file that does not
# load, and site-update reaches it by its domain, renders it again from its first line and serves the
# site; health names the command. Before, site-update answered 404 (no such site) and root edited
# the file by hand (alpha.75's hsts, alpha.76's plain block, the alpha.76 report's note).
cpost /v1/sites "{\"domain\":\"old.wild.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8459\",\"dry_run\":true,\"confirm\":true,\"reason\":\"old\"}" > /dev/null
python3 - "$ROOT" <<'PYT'
import json, sys
root = sys.argv[1]
first = json.load(open(f"{root}/bench/tmp/ctl-reply.json"))["would_write"].splitlines()[0]
open(f"{root}/bench/tmp/sites.d/old.wild.test.toml", "w").write(first + """

[[site]]
server_name = ["old.wild.test"]
listen = ["127.0.0.1:8460"]
redirect = "https"   # an HTTPS site's plain block as alpha.75 wrote it, refused since alpha.76
""")
PYT
cpost /v1/reload '{"confirm":true,"reason":"old"}' > /dev/null
check "site-update: a managed file in a form this version refuses is set aside; health names site-update, which renders it again from its first line and serves the site" \
  "000 yes 200 200 no" \
  "$(code -H 'Host: old.wild.test' http://127.0.0.1:8459/ 2>/dev/null) $(curl -sS --unix-socket $CS http://control/v1/health | grep -q 'agensio ctl site-update old.wild.test --yes' && echo yes || echo no) $(cpost /v1/sites/old.wild.test '{"confirm":true,"reason":"old"}') $(code -H 'Host: old.wild.test' http://127.0.0.1:8459/) $(grep -q 'redirect = ' bench/tmp/sites.d/old.wild.test.toml && echo yes || echo no)"
# The same for a file whose rules hold a key this version does not take (rules.private, until alpha.165):
# a bare site-update would leave those paths open, so it is refused; ctl writes the rules whole with
# --no-rules and the flags. Before, ctl asked for the site's current rules first and stopped at the 404
# of a site that is set aside. The site is deleted first, so that none of its versions serves, as after
# the restart of an upgrade.
python3 - "$ROOT" <<'PYT'
import json, sys
p = f"{sys.argv[1]}/bench/tmp/sites.d/old.wild.test.toml"
first, rest = open(p).read().split("\n", 1)
mark, spec = first.split("{", 1)
spec = json.loads("{" + spec)
spec["rules"] = {"private": ["/app.html"]}
open(f"{sys.argv[1]}/bench/tmp/old-private.toml", "w").write(mark + json.dumps(spec) + "\n" + rest + "\n[[site.location]]\npath = \"/app.html\"\nfinal = true\n")
PYT
cpost /v1/sites/old.wild.test/delete '{"confirm":true,"reason":"old"}' > /dev/null
mv bench/tmp/old-private.toml bench/tmp/sites.d/old.wild.test.toml
cpost /v1/reload '{"confirm":true,"reason":"old"}' > /dev/null
check "site-update: a managed file whose rules this version does not take is refused bare, the rules asked for whole; ctl --no-rules with --refuse writes them" \
  "400 yes 1 yes|0 404 200" \
  "$(cpost /v1/sites/old.wild.test '{"confirm":true,"reason":"old"}') $(grep -q "unknown key 'private'.*send the site's rules whole" bench/tmp/ctl-reply.json && echo yes || echo no) $(ctl site-update old.wild.test --refuse /app.html --yes --reason old --socket $CS > bench/tmp/ctl.err 2>&1; echo $?) $(grep -q 'with --no-rules' bench/tmp/ctl.err && echo yes || echo no)|$(ctl site-update old.wild.test --no-rules --refuse /app.html --yes --reason old --socket $CS > bench/tmp/ctl.err 2>&1; echo $?) $(code -H 'Host: old.wild.test' http://127.0.0.1:8459/app.html) $(code -H 'Host: old.wild.test' http://127.0.0.1:8459/)"
cpost /v1/sites/old.wild.test/delete '{"confirm":true,"reason":"old"}' > /dev/null
rm -f bench/tmp/sites.d/old.wild.test.toml bench/tmp/sites.d/old.wild.test.toml.bak
# A managed file as alpha.99 wrote it, with hsts = true (the alpha.101 and .102 reports): set aside,
# and a bare site-update is refused until the change names a lifetime, so health's fix names the
# one that keeps what browsers were told, --hsts 1y, which serves the site again.
cpost /v1/sites "{\"domain\":\"oldhsts.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"1y\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8498\",\"listen_tls\":\"127.0.0.1:8497\",\"dry_run\":true,\"confirm\":true,\"reason\":\"old\"}" > /dev/null
python3 - "$ROOT" <<'PYT'
import json, re, sys
root = sys.argv[1]
text = json.load(open(f"{root}/bench/tmp/ctl-reply.json"))["would_write"]
first, rest = text.split("\n", 1)
first = re.sub(r',"hsts_(since|held_until)":[0-9.e+]+', "", first.replace('"hsts":"1y"', '"hsts":true'))
rest = re.sub(r'(?m)^hsts = "1y".*$', "hsts = true   # Strict-Transport-Security on every HTTPS answer, a year (docs/redirects.md 4)", rest)
open(f"{root}/bench/tmp/sites.d/oldhsts.wild.test.toml", "w").write(first + "\n" + rest)
PYT
cpost /v1/reload '{"confirm":true,"reason":"old"}' > /dev/null
ohs() { curl -sk -o /dev/null -w '%{http_code}' --resolve oldhsts.wild.test:8497:127.0.0.1 https://oldhsts.wild.test:8497/ 2>/dev/null; }
check "site-update: a managed file written with hsts = true is set aside; health names --hsts 1y, the change a bare site-update asks for, which serves the site with the year it meant" \
  "000 yes 400 200 200 max-age=31536000 1" \
  "$(ohs) $(curl -sS --unix-socket $CS http://control/v1/health | grep -q 'agensio ctl site-update oldhsts.wild.test --hsts 1y --yes' && echo yes || echo no) $(cpost /v1/sites/oldhsts.wild.test '{"confirm":true,"reason":"old"}') $(cpost /v1/sites/oldhsts.wild.test '{"hsts":"1y","confirm":true,"reason":"old"}') $(ohs) $(curl -sk -D - -o /dev/null --resolve oldhsts.wild.test:8497:127.0.0.1 https://oldhsts.wild.test:8497/ | tr -d '\r' | sed -n 's/^[Ss]trict-[Tt]ransport-[Ss]ecurity: //p') $(grep -c '^hsts = "1y"' bench/tmp/sites.d/oldhsts.wild.test.toml)"
cpost /v1/sites/oldhsts.wild.test/delete '{"confirm":true,"reason":"old"}' > /dev/null
rm -f bench/tmp/sites.d/oldhsts.wild.test.toml bench/tmp/sites.d/oldhsts.wild.test.toml.bak
# A hand-written file set aside (alpha.80, the alpha.78 report's note): site-update says why it
# cannot help, naming the file and the loader's error, where it answered "no such site".
printf '[[site]]\nserver_name = ["hand.wild.test"]\nlisten = ["127.0.0.1:8464"]\nredirect = "https"\n' > bench/tmp/sites.d/hand.wild.test.toml
cpost /v1/reload '{"confirm":true,"reason":"old"}' > /dev/null
check "site-update: a hand-written file set aside is named, not managed, with the loader's error" "409 yes yes" \
  "$(cpost /v1/sites/hand.wild.test '{"confirm":true,"reason":"hand"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print("yes" if "not managed" in d.get("error", "") and d.get("file", "").endswith("hand.wild.test.toml") else d)') $(grep -q 'is gone' bench/tmp/ctl-reply.json && echo yes || echo no)"
rm -f bench/tmp/sites.d/hand.wild.test.toml
cpost /v1/reload '{"confirm":true,"reason":"old"}' > /dev/null
# The way back (docs/redirects.md 4.5, RFC 6797 6.1.1): false on a site that sends HSTS sends
# max-age=0 first, until the last lifetime it sent has ended; a second false before then is refused
# naming the date, health says clearing and then cleared, and false then turns HSTS off. A five-second
# lifetime keeps the wait short.
cpost /v1/sites "{\"domain\":\"clear.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"5s\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8493\",\"listen_tls\":\"127.0.0.1:8494\",\"confirm\":true,\"reason\":\"clear\"}" > /dev/null
cst() { v=$(curl -sk -D - -o /dev/null --resolve clear.wild.test:8494:127.0.0.1 https://clear.wild.test:8494/ | tr -d '\r' | sed -n 's/^[Ss]trict-[Tt]ransport-[Ss]ecurity: //p'); echo "${v:-none}"; }
chealth() { curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print("+".join(sorted(f["code"] for f in d["findings"] if f.get("site") == "clear.wild.test" and f["code"].startswith("hsts_"))) or "none")'; }
check "hsts: the way back: none sends max-age=0 first and names the date, a second none before it is refused naming it, health says clearing then cleared, and none then turns HSTS off" \
  "max-age=5 1 max-age=0 yes 400 yes hsts_clearing hsts_cleared 1 none" \
  "$(cst) $(ctl site-update clear.wild.test --no-hsts --yes --reason clear --socket $CS > bench/tmp/clear-reply.txt 2>&1; grep -c '^hsts = 0   # Strict-Transport-Security: max-age=0 on every HTTPS answer: browsers that visit forget' bench/tmp/sites.d/clear.wild.test.toml) $(cst) $(grep -q 'max-age=0, so each browser that visits forgets' bench/tmp/clear-reply.txt && echo yes || echo no) $(cpost /v1/sites/clear.wild.test '{"hsts":"none","confirm":true,"reason":"clear"}') $(grep -q 'may hold it until 20' bench/tmp/ctl-reply.json && echo yes || echo no) $(chealth) $(sleep 6; chealth) $(cpost /v1/sites/clear.wild.test '{"hsts":"none","confirm":true,"reason":"clear"}' > /dev/null; grep -c '^hsts = "none"' bench/tmp/sites.d/clear.wild.test.toml) $(cst)"
cpost /v1/sites/clear.wild.test/delete '{"confirm":true,"reason":"clear"}' > /dev/null
# The ramp of includeSubDomains (alpha.102, docs/redirects.md 4.4) and site_show's hsts (the alpha.101
# and .102 reports): the date a lifetime began is recorded and shown, and health names the next stage
# once the stage has run its whole lifetime (one second here: then five minutes).
cpost /v1/sites "{\"domain\":\"ramp.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":{\"max_age\":\"1s\",\"subdomains\":true},\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/www\",\"listen_plain\":\"127.0.0.1:8499\",\"listen_tls\":\"127.0.0.1:8492\",\"confirm\":true,\"reason\":\"ramp\"}" > /dev/null
rshow() { curl -sS --unix-socket $CS http://control/v1/sites/ramp.wild.test | python3 -c 'import json,sys; h=json.load(sys.stdin).get("hsts", {}); print(h.get("state"), h.get("field"), h.get("lifetime"), "since" if h.get("since", "").endswith(" UTC") else "nosince")'; }
rhealth() { curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["findings"] if x.get("site") == "ramp.wild.test" and x["code"] == "hsts_ramp"]; print("ramp:" + ("yes" if f and "max-age=300" in f[0]["message"] and "--hsts 5m --hsts-subdomains" in f[0]["fix"] else "no") if f else "none")'; }
check "hsts: site_show shows the lifetime sent, as written, and since when; health's hsts_ramp names the next stage once the stage has run its lifetime" \
  "on max-age=1; includeSubDomains 1s since ramp:yes" \
  "$(rshow) $(sleep 2; rhealth)"
# ctl sends --hsts's value as text (the alpha.104 and .105 reports): --hsts false gets the answer the
# boolean gets; "application" on a static site, which has no application, is refused naming "none".
check "hsts: ctl --hsts false is told it is gone and what replaces it; --hsts application is refused on a static site" "yes yes" \
  "$(ctl site-update ramp.wild.test --hsts false --yes --reason ramp --socket $CS > bench/tmp/hsts-word.txt 2>&1; grep -q 'false is gone' bench/tmp/hsts-word.txt && echo yes || echo no) $(ctl site-update ramp.wild.test --hsts application --yes --reason ramp --socket $CS > bench/tmp/hsts-static.txt 2>&1; grep -q 'a static site has no application' bench/tmp/hsts-static.txt && echo yes || echo no)"
cpost /v1/sites/ramp.wild.test/delete '{"confirm":true,"reason":"ramp"}' > /dev/null
# rules.admin on a managed WordPress site (2026-10-07): the admin paths in one field, the
# login page only on request, what the public site needs below /wp-admin kept open.
if [ -n "$PHPFPM" ]; then
  wpm() { code -H 'Host: wpm.test' "http://127.0.0.1:8096$1"; }
  cpost /v1/sites "{\"domain\":\"wpm.test\",\"https\":\"none\",\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/wordpress\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"adm\"}" > /dev/null
  check "access: rules.admin on a managed WordPress site refuses the admin, keeps admin-ajax.php, the login page and its files open" "200 1 403 200 200 200 200" "$(cpost /v1/sites/wpm.test '{"rules":{"admin":{"allow":["10.0.0.0/8"]}},"confirm":true,"reason":"adm"}') $(grep -c '^\[\[site.access\]\]   # rules: admin' bench/tmp/sites.d/wpm.test.toml) $(wpm /wp-admin/) $(wpm /wp-admin/admin-ajax.php) $(wpm /wp-login.php) $(wpm /wp-admin/css/login.css) $(wpm /wp-admin/load-styles.php)"
  check "access: rules.admin with login: true refuses the login page too; access-check names the admin rule; cleared, the admin answers again" "200 403 refused 200 200" "$(cpost /v1/sites/wpm.test '{"rules":{"admin":{"allow":["10.0.0.0/8"],"login":true}},"confirm":true,"reason":"adm"}') $(wpm /wp-login.php) $(ctl access-check wpm.test /wp-login.php 127.0.0.1 --socket $CS | grep -o '^refused') $(cpost /v1/sites/wpm.test '{"rules":{},"confirm":true,"reason":"adm"}') $(wpm /wp-admin/)"
  cpost /v1/sites/wpm.test/delete '{"confirm":true,"reason":"adm"}' > /dev/null
  # HSTS on every HTTPS answer of a managed site (docs/redirects.md 13.1, headers.md 12.1): before
  # alpha.75 `hsts: true` was rendered as a / location with add_headers, which reached neither the PHP
  # pages (another location) nor any error answer. One field each, an application's own replaced
  # (hsts-own.php sends max-age=5), none over plain HTTP (the site's plain block redirects).
  cpost /v1/sites "{\"domain\":\"hsts.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"1y\",\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/wordpress\",\"listen_plain\":\"127.0.0.1:8452\",\"listen_tls\":\"127.0.0.1:8451\",\"confirm\":true,\"reason\":\"hsts\"}" > /dev/null
  sts() { curl -sk ${2:-} -D - -o /dev/null --resolve hsts.wild.test:8451:127.0.0.1 "https://hsts.wild.test:8451$1" | tr -d '\r' | grep -i '^strict-transport-security:' | sed 's/^[^:]*: //' | paste -sd'|'; }
  check "hsts: one Strict-Transport-Security on a managed site's PHP page, login page, static file, 404 and over an application's own; none over plain HTTP; HTTP/2 too" \
    "max-age=31536000 max-age=31536000 max-age=31536000 max-age=31536000 max-age=31536000 0 max-age=31536000" \
    "$(sts /) $(sts /wp-login.php) $(sts /wp-includes/wp.js) $(sts /wp-includes/nope.js) $(sts /hsts-own.php) $(curl -s -D - -o /dev/null -H 'Host: hsts.wild.test' http://127.0.0.1:8452/ | tr -d '\r' | grep -ci '^strict-transport-security:') $(sts /wp-includes/nope.js --http2)"
  if [ "$H3" = 1 ] && curl -V 2>/dev/null | grep -q HTTP3; then
    check "hsts: over HTTP/3 too (QPACK's static entry for the default value)" "max-age=31536000 max-age=31536000" "$(sts /wp-includes/nope.js --http3-only) $(sts / --http3-only)"
  fi
  # An application's HSTS stronger than the site's (alpha.86, docs/redirects.md 4.1): replaced, and
  # health names it with the value, so nobody weakens it unknowingly; a weaker one (hsts-own.php,
  # max-age=5) is not named.
  hfind() { curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[f for f in d["findings"] if f["code"] == "hsts_narrows_application" and f.get("site") == "hsts.wild.test"]; print("none" if not f else ("yes" if "max-age=63072000; includeSubDomains" in f[0]["message"] else f[0]["message"]))'; }
  check "hsts_narrows_application: a weaker application value is not named; a stronger one is replaced and named by health with its value, and in the error log" \
    "none max-age=31536000 yes yes" \
    "$(hfind) $(sts /hsts-strong.php) $(hfind) $(grep -q 'hsts.wild.test: the application sent Strict-Transport-Security: max-age=63072000; includeSubDomains' bench/tmp/error.log && echo yes || echo no)"
  # The lifetime named (0.1.0-alpha.101, RFC 6797 11.2): ctl --hsts LIFETIME and --hsts-subdomains
  # write it and the site sends it at once; true (which named none) and more than two years are refused.
  check "hsts: ctl --hsts 1w --hsts-subdomains writes the lifetime with includeSubDomains, served at once; hsts true and 3y refused over the socket" \
    "1 max-age=604800; includeSubDomains 400 400 1 max-age=31536000" \
    "$(ctl site-update hsts.wild.test --hsts 1w --hsts-subdomains --yes --reason hsts --socket $CS > /dev/null; grep -c '^hsts = { max_age = "1w", subdomains = true }' bench/tmp/sites.d/hsts.wild.test.toml) $(sts /) $(cpost /v1/sites/hsts.wild.test '{"hsts":true,"confirm":true,"reason":"hsts"}') $(cpost /v1/sites/hsts.wild.test '{"hsts":"3y","confirm":true,"reason":"hsts"}') $(ctl site-update hsts.wild.test --hsts 1y --yes --reason hsts --socket $CS > /dev/null; grep -c '^hsts = "1y"' bench/tmp/sites.d/hsts.wild.test.toml) $(sts /)"
  # The application decides (0.1.0-alpha.104, docs/redirects.md 4.2): hsts = "application" in the file
  # records the decision; agensio's field goes, the application's goes out as it sent it, and the
  # answer says so. false then means none on any answer: the application's field is known, so what
  # browsers hold is cleared first, max-age=0 replacing the application's too (4.5).
  check "hsts: ctl --hsts application hands over at once: the decision in the managed file, the pages lose agensio's field, the application's goes out, health no longer names it; --no-hsts then clears the application's too" \
    "1 yes none max-age=63072000; includeSubDomains none 1 max-age=0" \
    "$(ctl site-update hsts.wild.test --hsts application --yes --reason hsts --socket $CS > bench/tmp/hsts-off.txt 2>&1; grep -c '^hsts = "application"' bench/tmp/sites.d/hsts.wild.test.toml) $(grep -q "the application's own Strict-Transport-Security: max-age=63072000; includeSubDomains now goes out unchanged" bench/tmp/hsts-off.txt && echo yes || echo no) $(v=$(sts /); echo "${v:-none}") $(sts /hsts-strong.php) $(hfind) $(ctl site-update hsts.wild.test --no-hsts --yes --reason hsts --socket $CS > /dev/null 2>&1; grep -c '^hsts = 0' bench/tmp/sites.d/hsts.wild.test.toml) $(sts /hsts-strong.php)"
  cpost /v1/sites/hsts.wild.test/delete '{"confirm":true,"reason":"hsts"}' > /dev/null
  # The validation prefixes over plain HTTP on a PHP site (alpha.77, the alpha.76 report): a token
  # file is served, anything else there is a 404 with nothing run, where before the front
  # controller answered a missing path (Kanboard set a session cookie over plain HTTP) and a .php
  # file there ran. Over HTTPS the application still decides.
  mkdir -p bench/tmp/certwp/.well-known/acme-challenge
  printf '<?php echo "front-ran";' > bench/tmp/certwp/index.php
  printf '<?php echo "php-ran";' > bench/tmp/certwp/.well-known/acme-challenge/x.php
  printf 'tok2-body' > bench/tmp/certwp/.well-known/acme-challenge/tok2
  cpost /v1/sites "{\"domain\":\"certwp.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/certwp\",\"listen_plain\":\"127.0.0.1:8458\",\"listen_tls\":\"127.0.0.1:8457\",\"confirm\":true,\"reason\":\"certs\"}" > /dev/null
  wp80() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: certwp.wild.test' "http://127.0.0.1:8458$1"; }
  check "http: over plain HTTP the validation prefixes of a PHP site are its files only: the token served; a missing path, the directory and a .php file there 404 with nothing run; over HTTPS the front controller still answers" \
    "tok2-body 404 404 404 no front-ran" \
    "$(curl -s -H 'Host: certwp.wild.test' http://127.0.0.1:8458/.well-known/acme-challenge/tok2) $(wp80 /.well-known/acme-challenge/nope) $(wp80 /.well-known/acme-challenge/) $(wp80 /.well-known/acme-challenge/x.php) $(curl -s -H 'Host: certwp.wild.test' http://127.0.0.1:8458/.well-known/pki-validation/nope | grep -q ran && echo yes || echo no) $(curl -sk --resolve certwp.wild.test:8457:127.0.0.1 https://certwp.wild.test:8457/.well-known/acme-challenge/nope)"
  # An application's own http:// Location for the site's name goes out as https:// on the TLS port
  # (docs/redirects.md 2.5, alpha.79): without it every such redirect took a hop through the plain
  # port. Built from the Host the application was given (with the port), without a port, or another
  # host, which passes as sent.
  printf '<?php header("Location: http://" . $_SERVER["HTTP_HOST"] . "/login?x=1", true, 302);' > bench/tmp/certwp/own.php
  printf '<?php header("Location: http://certwp.wild.test/bare", true, 302);' > bench/tmp/certwp/bare.php
  printf '<?php header("Location: http://other.example/x", true, 302);' > bench/tmp/certwp/far.php
  loc443() { curl -sk -D - -o /dev/null --resolve certwp.wild.test:8457:127.0.0.1 "https://certwp.wild.test:8457$1" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}'; }
  check "http: a PHP application's own http:// Location for the site's name is sent as https:// on the TLS port; another host's passes" \
    "https://certwp.wild.test:8457/login?x=1 https://certwp.wild.test:8457/bare http://other.example/x" \
    "$(loc443 /own.php) $(loc443 /bare.php) $(loc443 /far.php)"
  cpost /v1/sites/certwp.wild.test/delete '{"confirm":true,"reason":"certs"}' > /dev/null
  # app_redirects_elsewhere (alpha.84, docs/redirects.md 3.4): health asks a canonical site's home
  # page over loopback, off the worker's loop. An application whose own address is the other name
  # (WordPress's home) redirects there, and the site sends it back: a loop health names, with the
  # setting to change.
  mkdir -p bench/tmp/canonwp
  printf '<?php header("Location: https://cw2.wild.test:8479/", true, 301);' > bench/tmp/canonwp/index.php
  cpost /v1/sites "{\"domain\":\"cw.wild.test\",\"aliases\":[\"cw2.wild.test\"],\"canonical\":\"cw.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/canonwp\",\"listen_plain\":\"127.0.0.1:8480\",\"listen_tls\":\"127.0.0.1:8479\",\"confirm\":true,\"reason\":\"canon\"}" > /dev/null
  check "health: a canonical site whose application redirects to its other name is named, with the application's setting" "yes" \
    "$(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print("yes" if [f for f in d["findings"] if f["code"] == "app_redirects_elsewhere" and f.get("site") == "cw.wild.test" and "wp option update home https://cw.wild.test" in f.get("fix", "")] else [f["code"] for f in d["findings"]])')"
  cpost /v1/sites/cw.wild.test/delete '{"confirm":true,"reason":"canon"}' > /dev/null
  # An application's own HSTS on a site with no hsts line (alpha.87, docs/redirects.md 4.2, the
  # alpha.86 report): health reads it from its own request for / (0.1.0-alpha.104: no answer is watched
  # for it any more), so a field the application sends on another path only is not seen, and health
  # goes on suggesting. The certificate is dated a month back, so the suggestion's week is up: signed
  # by itself through `openssl ca -startdate`, since `req -not_before` is OpenSSL 3.4's and Ubuntu
  # 24.04's 3.0 (the CI runner) made no certificate, which failed the four rows that use it.
  mkdir -p bench/tmp/certs-old/ca; : > bench/tmp/certs-old/ca/index.txt
  printf '[ca]\ndefault_ca = c\n[c]\ndatabase = %s/index.txt\nnew_certs_dir = %s\nrand_serial = yes\ndefault_md = sha256\npolicy = p\ncopy_extensions = copy\nunique_subject = no\n[p]\ncommonName = supplied\n' \
    bench/tmp/certs-old/ca bench/tmp/certs-old/ca > bench/tmp/certs-old/ca.cnf
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout bench/tmp/certs-old/key.pem -out bench/tmp/certs-old/req.pem \
    -subj "/CN=*.old.test" -addext "subjectAltName=DNS:*.old.test" >/dev/null 2>&1
  openssl ca -batch -config bench/tmp/certs-old/ca.cnf -selfsign -keyfile bench/tmp/certs-old/key.pem -in bench/tmp/certs-old/req.pem -out bench/tmp/certs-old/cert.pem -notext \
    -startdate "$(date -u -d '30 days ago' +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d '60 days' +%Y%m%d%H%M%SZ)" >/dev/null 2>&1
  cpost /v1/sites "{\"domain\":\"ah.old.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-old/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-old/key.pem\"},\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/wordpress\",\"listen_plain\":\"127.0.0.1:8482\",\"listen_tls\":\"127.0.0.1:8481\",\"confirm\":true,\"reason\":\"apphsts\"}" > /dev/null
  hcodes() { curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(",".join(sorted(f["code"] for f in d["findings"] if f.get("site") == "ah.old.test" and f["code"].startswith("hsts_"))) or "none")'; }
  check "hsts_suggested: health reads the application's HSTS from its own request for /, so a field the application sends on another path only leaves the suggestion standing" \
    "hsts_suggested max-age=63072000; includeSubDomains hsts_suggested" \
    "$(hcodes) $(curl -sk -D - -o /dev/null --resolve ah.old.test:8481:127.0.0.1 https://ah.old.test:8481/hsts-strong.php | tr -d '\r' | grep -i '^strict-transport-security:' | sed 's/^[^:]*: //') $(hcodes)"
  cpost /v1/sites/ah.old.test/delete '{"confirm":true,"reason":"apphsts"}' > /dev/null
  # Before any visitor (alpha.91, the alpha.87/88 report's note): until an application's own HSTS had
  # gone out once since the start, health suggested the site's over it; now health asks such a site
  # once for / (off the workers), so the first health call already knows.
  cpost /v1/sites "{\"domain\":\"ap.old.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-old/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-old/key.pem\"},\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/hstsapp\",\"listen_plain\":\"127.0.0.1:8486\",\"listen_tls\":\"127.0.0.1:8485\",\"confirm\":true,\"reason\":\"probe\"}" > /dev/null
  check "hsts_from_application before any visitor: health's own request for / finds the application's field, so the first health call does not suggest the site's; it names the value and the table that matches it" \
    "hsts_from_application yes" \
    "$(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[f for f in d["findings"] if f.get("site") == "ap.old.test" and f["code"].startswith("hsts_")]; print(",".join(sorted(x["code"] for x in f)) or "none", "yes" if f and "max-age=63072000; includeSubDomains" in f[0]["message"] and "hsts = { max_age = 63072000, subdomains = true }" in f[0]["fix"] else f)')"
  cpost /v1/sites/ap.old.test/delete '{"confirm":true,"reason":"probe"}' > /dev/null
  # Handing over to an application that sends its own HSTS, before any visitor (the alpha.102 report:
  # after a restart nothing was noted): the control plane asks the application for / first, off the
  # workers, and "application" says what it sends.
  cpost /v1/sites "{\"domain\":\"hstsoff.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"1w\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/hstsapp\",\"listen_plain\":\"127.0.0.1:8495\",\"listen_tls\":\"127.0.0.1:8496\",\"confirm\":true,\"reason\":\"handover\"}" > /dev/null
  check "hsts: application on a site whose application sends its own, before any visitor: the application is asked first and handed over to" \
    "1 yes max-age=63072000; includeSubDomains" \
    "$(ctl site-update hstsoff.wild.test --hsts application --yes --reason handover --socket $CS > bench/tmp/hstsoff.txt 2>&1; grep -c '^hsts = "application"' bench/tmp/sites.d/hstsoff.wild.test.toml) $(grep -q "the application's own Strict-Transport-Security: max-age=63072000; includeSubDomains now goes out unchanged" bench/tmp/hstsoff.txt && echo yes || echo no) $(curl -sk -D - -o /dev/null --resolve hstsoff.wild.test:8496:127.0.0.1 https://hstsoff.wild.test:8496/ | tr -d '\r' | sed -n 's/^[Ss]trict-[Tt]ransport-[Ss]ecurity: //p')"
  cpost /v1/sites/hstsoff.wild.test/delete '{"confirm":true,"reason":"handover"}' > /dev/null
  # What a clearing waits for is what browsers received (RFC 6797 8.1; the alpha.104 report): behind the
  # site's own two seconds the application's two years never went out, so --no-hsts clears for two
  # seconds, the application having been asked for / first (its field noted on the way), and then
  # writes none.
  cpost /v1/sites "{\"domain\":\"held.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"2s\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/hstsapp\",\"listen_plain\":\"127.0.0.1:8504\",\"listen_tls\":\"127.0.0.1:8505\",\"confirm\":true,\"reason\":\"held\"}" > /dev/null
  check "hsts: a clearing behind the site's own lifetime waits for that lifetime, not the application's, which no browser received" \
    "1 soon 1" \
    "$(ctl site-update held.wild.test --no-hsts --yes --reason held --socket $CS > /dev/null 2>&1; grep -c '^hsts = 0' bench/tmp/sites.d/held.wild.test.toml) $(curl -sS --unix-socket $CS http://control/v1/sites/held.wild.test | python3 -c 'import json,sys,time,calendar; u=json.load(sys.stdin)["hsts"].get("until", ""); print("soon" if not u or calendar.timegm(time.strptime(u, "%Y-%m-%d %H:%M UTC")) < time.time() + 3600 else u)') $(sleep 3; ctl site-update held.wild.test --no-hsts --yes --reason held --socket $CS > /dev/null 2>&1; grep -c '^hsts = "none"' bench/tmp/sites.d/held.wild.test.toml)"
  cpost /v1/sites/held.wild.test/delete '{"confirm":true,"reason":"held"}' > /dev/null
  # The other side of it (the alpha.105 report): at "application" the application's two years went out,
  # and nothing watches them there, so the change to a lifetime asks the application for / first and
  # records them; the clearing after it waits the two years, not agensio's week.
  cpost /v1/sites "{\"domain\":\"app2y.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":\"application\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/hstsapp\",\"listen_plain\":\"127.0.0.1:8506\",\"listen_tls\":\"127.0.0.1:8507\",\"confirm\":true,\"reason\":\"app2y\"}" > /dev/null
  check "hsts: application then a lifetime keeps the application's two years for a later clearing, the application asked when the lifetime replaces it" \
    "1 1 years" \
    "$(ctl site-update app2y.wild.test --hsts 1w --yes --reason app2y --socket $CS > /dev/null 2>&1; grep -c '^hsts = "1w"' bench/tmp/sites.d/app2y.wild.test.toml) $(ctl site-update app2y.wild.test --no-hsts --yes --reason app2y --socket $CS > /dev/null 2>&1; grep -c '^hsts = 0' bench/tmp/sites.d/app2y.wild.test.toml) $(curl -sS --unix-socket $CS http://control/v1/sites/app2y.wild.test | python3 -c 'import json,sys,time,calendar; u=json.load(sys.stdin)["hsts"].get("until", ""); print("years" if u and calendar.timegm(time.strptime(u, "%Y-%m-%d %H:%M UTC")) > time.time() + 365 * 86400 else u or "none")')"
  cpost /v1/sites/app2y.wild.test/delete '{"confirm":true,"reason":"app2y"}' > /dev/null
  # "none" and "application" on the request path (0.1.0-alpha.104, docs/redirects.md 4.2): none on any
  # answer, the application's own removed, over HTTP/1 and HTTP/2; or the application's as it sent it.
  # A new site has nothing for browsers to forget, so "none" applies at once.
  for d in strip:none:8500:8501 pass:application:8502:8503; do
    IFS=: read -r n v pl pt <<< "$d"
    hv="\"$v\""
    cpost /v1/sites "{\"domain\":\"$n.wild.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-wild/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-wild/key.pem\"},\"hsts\":$hv,\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/hstsapp\",\"listen_plain\":\"127.0.0.1:$pl\",\"listen_tls\":\"127.0.0.1:$pt\",\"confirm\":true,\"reason\":\"strip\"}" > /dev/null
  done
  hs2() { v=$(curl -sk ${3:-} -D - -o /dev/null --resolve $1.wild.test:$2:127.0.0.1 https://$1.wild.test:$2/ | tr -d '\r' | grep -i '^strict-transport-security:' | sed 's/^[^:]*: //'); echo "${v:-none}"; }
  check "hsts: none removes the application's own field on every answer, HTTP/1 and HTTP/2; application passes it as sent; site_show says which; false is refused naming application" \
    "1 none none 1 max-age=63072000; includeSubDomains none application 400 yes" \
    "$(grep -c '^hsts = "none"   # no Strict-Transport-Security on any answer' bench/tmp/sites.d/strip.wild.test.toml) $(hs2 strip 8501) $(hs2 strip 8501 --http2) $(grep -c '^hsts = "application"' bench/tmp/sites.d/pass.wild.test.toml) $(hs2 pass 8503) $(for n in strip pass; do curl -sS --unix-socket $CS http://control/v1/sites/$n.wild.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["hsts"]["state"])'; done | paste -sd' ') $(cpost /v1/sites/pass.wild.test '{"hsts":false,"confirm":true,"reason":"strip"}') $(grep -q 'which is now hsts: \\"application\\"' bench/tmp/ctl-reply.json && echo yes || echo no)"
  for n in strip pass; do cpost /v1/sites/$n.wild.test/delete '{"confirm":true,"reason":"strip"}' > /dev/null; done
  # response_headers_suggested (alpha.94, docs/headers.md 7): health asks a live HTTPS site's home page
  # (a certificate a month old) and names the offered fields it goes without; a rule that sends one
  # takes it off, response_headers_offer_declined records a no, which path_check's offer honours too;
  # ctl's flags do the same.
  cpost /v1/sites "{\"domain\":\"rh.old.test\",\"https\":{\"cert\":\"$ROOT/bench/tmp/certs-old/cert.pem\",\"key\":\"$ROOT/bench/tmp/certs-old/key.pem\"},\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/headers\",\"listen_plain\":\"127.0.0.1:8490\",\"listen_tls\":\"127.0.0.1:8491\",\"confirm\":true,\"reason\":\"suggest\"}" > /dev/null
  rhs() {  # the fields health says rh.old.test's home page goes without, or none
    curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["findings"] if x.get("site") == "rh.old.test" and x["code"] == "response_headers_suggested"]; print(f[0]["message"].split(" goes without ")[1].split(":")[0] if f else "none")'
  }
  check "response_headers_suggested: the home page goes without the offered fields; a rule that sends two leaves one; declined, none; path_check's offer leaves it out" \
    "X-Frame-Options, Content-Security-Policy, Permissions-Policy ; 200 Content-Security-Policy ; 200 none ; X-Frame-Options Permissions-Policy|Content-Security-Policy Strict-Transport-Security" \
    "$(rhs) ; $(cpost /v1/sites/rh.old.test '{"response_headers":[{"path":"/","set":{"X-Frame-Options":"SAMEORIGIN","Permissions-Policy":"camera=()"}}],"confirm":true,"reason":"suggest"}') $(rhs) ; $(cpost /v1/sites/rh.old.test '{"response_headers_offer_declined":["content-security-policy"],"confirm":true,"reason":"suggest"}') $(rhs) ; $(cpost /v1/sites/rh.old.test '{"response_headers":[],"response_headers_offer_declined":["X-Frame-Options","Permissions-Policy"],"confirm":true,"reason":"suggest"}' > /dev/null; curl -sS --unix-socket $CS -G http://control/v1/sites/rh.old.test/path --data-urlencode path=/ | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(d.get("response_headers_offer_declined", [])) + "|" + " ".join(x["field"] for x in d.get("response_headers_offer", [])))')"
  check "ctl site-update --decline-response-header replaces the declined list; --no-declined-response-headers clears it" \
    "0 Content-Security-Policy, Permissions-Policy ; 0 X-Frame-Options, Content-Security-Policy, Permissions-Policy" \
    "$(ctl site-update rh.old.test --decline-response-header X-Frame-Options --yes --reason suggest --socket $CS > /dev/null 2>&1; echo -n "$? "; rhs) ; $(ctl site-update rh.old.test --no-declined-response-headers --yes --reason suggest --socket $CS > /dev/null 2>&1; echo -n "$? "; rhs)"
  cpost /v1/sites/rh.old.test/delete '{"confirm":true,"reason":"suggest"}' > /dev/null
  # TYPO3 without a preset (2026-10-08, the alpha.53 report's third finding): app = "php" and the
  # rules an agent translates from TYPO3 13.4's documented nginx configuration, through the MCP
  # bridge as an agent does it: path_check before, site_update as a dry run, then applied,
  # path_check after; then real requests. tests/typo3 is a classic install with a canary in every
  # file the documentation denies and PHP of an extension that must never run.
  cpost /v1/sites "{\"domain\":\"typo3.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/typo3\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"typo3\"}" > /dev/null
  check "typo3: configured from its documentation through MCP: path_check shows the denied files served before, site_update (dry run, then applied) renders the rules, path_check names the deciding pattern after; no canary leaks, no extension PHP runs, the deprecated typo3/index.php neither runs nor answers, /typo3/ reaches the front controller as TYPO3 13 documents, the install tool and public assets still work" \
    "ro static static applied refused:12 runs:3 static:4 404:14 leaks:0 front backend route install css" "$(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys, urllib.request, urllib.error
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
seq = [0]
def rpc(method, params):
    seq[0] += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": seq[0], "method": method, "params": params}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
def call(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})["result"]
    return r.get("structuredContent") or {}, r.get("isError", False)
def check(path):
    return call("path_check", {"name": "typo3.test", "path": path})[0]
def get(path):
    req = urllib.request.Request("http://127.0.0.1:8096" + path, headers={"Host": "typo3.test"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
tools = {t["name"]: t for t in rpc("tools/list", {})["result"]["tools"]}
out = ["ro" if tools["path_check"]["annotations"]["readOnlyHint"] else "rw"]
probe = "/typo3conf/ext/news/Configuration/TypoScript/setup.typoscript"
out.append(check(probe).get("decision", "-"))
# TYPO3 13.4, system requirements, NGINX: its deny locations, translated one by one.
refuse = ["composer.json", "composer.lock", "flexform*.xml", "locallang*.xml", "locallang*.xlf", "ext_conf_template.txt",
          "ext_typoscript_*.txt", "*.bak", "*.conf", "*.cnf", "*.cfg", "*.yaml", "*.yml", "*.ts", "*.typoscript", "*.tsconfig",
          "*.dist", "*.fla", "*.inc", "*.ini", "*.log", "*.sh", "*.sql", "*.sqlite", "_recycler_/", "_temp_/",
          "/fileadmin/templates/**/*.txt", "/fileadmin/templates/**/*.ts", "/fileadmin/templates/**/*.typoscript",
          "/vendor/", "/typo3_src/", "/typo3temp/var/"]
for root in ("/typo3conf/ext", "/typo3/sysext", "/typo3/ext"):
    for d in ("Configuration", "Resources/Private", "Tests", "Test", "docs", "doc"):
        refuse.append(root + "/*/" + d + "/")
# TYPO3 13 sends the backend through /index.php (Deprecation #87889): typo3/index.php is not an
# entry point, so /typo3/ passes over it as a refused index and reaches the front controller.
rules = {"entry_points": ["/index.php", "/typo3/install.php"], "front_controller": "/index.php", "refuse": refuse}
_, dry_error = call("site_update", {"name": "typo3.test", "rules": rules, "dry_run": True, "confirm": True, "reason": "typo3 dry"})
out.append(check(probe).get("decision", "-") if not dry_error else "dry-error")
applied, error = call("site_update", {"name": "typo3.test", "rules": rules, "confirm": True, "reason": "typo3 rules"})
if applied.get("pending"):  # entry points and the front controller change what runs: a person's code (tests/approve-code.py)
    a = subprocess.run([sys.executable, "tests/approve-code.py", sys.argv[2], "bench/tmp/agensio-test.toml", sys.argv[1], applied["id"]], capture_output=True, text=True).stdout
    a = json.loads(a) if a.strip() else {}
    applied, error = (a.get("results") or [{}])[0].get("result", a), not a.get("ok")
out.append("applied" if not error else "error:" + json.dumps(applied)[:300])
refused = ["/typo3conf/ext/news/Configuration/TypoScript/setup.typoscript", "/typo3conf/ext/news/Configuration/FlexForms/flexform_news.xml",
           "/typo3conf/ext/news/Resources/Private/Templates/List.html", "/typo3conf/ext/news/ext_typoscript_setup.txt",
           "/typo3conf/ext/news/ext_conf_template.txt", "/typo3/sysext/core/Resources/Private/Language/locallang.xlf",
           "/typo3/sysext/core/Configuration/TCA/pages.php", "/typo3temp/var/log/typo3_0123.log", "/fileadmin/_recycler_/old.jpg",
           "/fileadmin/_temp_/upload.tmp", "/composer.json", "/config/sites/main/config.yaml"]
decided = [check(x) for x in refused]
ok = sum(1 for d in decided if d.get("decision") == "refused" and d.get("refused_by"))
out.append("refused:%d" % ok if ok == len(refused) else "refused:%d %s" % (ok, [(x, d.get("summary")) for x, d in zip(refused, decided) if d.get("decision") != "refused"]))
runs = [check(x) for x in ("/", "/typo3/", "/typo3/module/web/layout")]
out.append("runs:%d" % sum(1 for d in runs if d.get("decision") == "runs"))
static = [check(x) for x in ("/typo3conf/ext/news/Resources/Public/Css/news.css", "/typo3/sysext/core/Resources/Public/Icons/x.svg",
                              "/fileadmin/user_upload/photo.jpg", "/typo3temp/assets/css/x.css")]
out.append("static:%d" % sum(1 for d in static if d.get("decision") == "static"))
denied = refused + ["/typo3conf/ext/news/Classes/Controller/NewsController.php", "/typo3/index.php"]
answers = [get(x) for x in denied]
out.append("404:%d" % sum(1 for c, _ in answers if c == 404))
out.append("leaks:%d" % sum(1 for _, b in answers if "TYPO3-CANARY" in b or "typo3 backend" in b))
words = {"/": "typo3 front /", "/typo3/": "typo3 front /typo3/", "/typo3/module/web/layout": "typo3 front /typo3/module/web/layout", "/typo3/install.php": "typo3 install tool"}
names = {"/": "front", "/typo3/": "backend", "/typo3/module/web/layout": "route", "/typo3/install.php": "install"}
for path, want in words.items():
    code, body = get(path)
    out.append(names[path] if code == 200 and body.startswith(want) else "%s:%d:%s" % (names[path], code, body[:60]))
code, body = get("/typo3conf/ext/news/Resources/Public/Css/news.css")
out.append("css" if code == 200 and ".news" in body else "css:%d" % code)
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
)"
  cpost /v1/sites/typo3.test/delete '{"confirm":true,"reason":"typo3"}' > /dev/null
  # served_dir (2026-10-22): a plain PHP project whose public/ is served while the src/ beside it is
  # what index.php requires; nothing outside public/ has a URL. A second project, created before its
  # public/ exists (the install brings it), loads, answers 404 and is named by health.
  rm -rf bench/tmp/served bench/tmp/served-later
  mkdir -p bench/tmp/served/public bench/tmp/served/src bench/tmp/served-later
  printf '<?php require __DIR__ . "/../src/lib.php"; echo greet(), " ", basename($_SERVER["DOCUMENT_ROOT"]), "\\n";\n' > bench/tmp/served/public/index.php
  printf '<?php function greet() { return "served-dir-ok"; }\n' > bench/tmp/served/src/lib.php
  printf 'SECRET=served-dir-canary\n' > bench/tmp/served/.env
  chmod 600 bench/tmp/served/.env
  mkdir -p bench/tmp/served/public/sub bench/tmp/served/public/plain
  printf '<?php echo "sub-index ", $_SERVER["REQUEST_METHOD"], " ", file_get_contents("php://input"), "\\n";\n' > bench/tmp/served/public/sub/index.php
  printf 'plain index\n' > bench/tmp/served/public/plain/index.html
  sd_create() { cpost /v1/sites "{\"domain\":\"$1\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/$2\",\"served_dir\":\"public\",\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"served\"}"; }
  sd_get() { curl -sS -H "Host: $1" "http://127.0.0.1:8096$2"; }
  sd_code() { code -H "Host: $1" "http://127.0.0.1:8096$2"; }
  check "served_dir: public/ is served and requires the src/ beside it; src/, .env and the project's other files have no URL (a path climbing out of the root is 400); site_show names both directories; a project without public/ yet is created, answers 404 and health names it" \
    "201 served-dir-ok public 404 404 400 404 public:served 201 404 served_dir_missing" \
    "$(sd_create served.test served) $(sd_get served.test /) $(sd_code served.test /src/lib.php) $(sd_code served.test /.env) $(code --path-as-is -H "Host: served.test" "http://127.0.0.1:8096/../src/lib.php") $(sd_code served.test /public/index.php) $(curl -sS --unix-socket $CS http://control/v1/sites/served.test | python3 -c 'import json,sys,os; d=json.load(sys.stdin); print(d.get("served_dir") + ":" + os.path.basename(d.get("project_directory", "")))') $(sd_create later.test served-later) $(sd_code later.test /) $(curl -sS --unix-socket $CS http://control/v1/health | python3 -c 'import json,sys; print(" ".join(x["code"] for x in json.load(sys.stdin)["findings"] if x.get("site") == "later.test" and x["code"] == "served_dir_missing") or "none")')"
  # A form posted to a directory's index on app = "php" without try_files (the alpha.129 report, S4): the
  # index runs, as with nginx's index and Apache's mod_dir; a directory whose index is static still
  # answers 405 with its Allow, and a static file too.
  check "POST to a directory runs its index.php (app = php, no try_files), the body reaching PHP; a static index and a static file still answer 405" \
    "sub-index POST k=v 200 405 GET 405" \
    "$(curl -sS -X POST --data 'k=v' -H 'Host: served.test' http://127.0.0.1:8096/sub/) $(code -X POST --data 'k=v' -H 'Host: served.test' http://127.0.0.1:8096/) $(code -X POST -H 'Host: served.test' http://127.0.0.1:8096/plain/) $(curl -sS -o /dev/null -D - -X POST -H 'Host: served.test' http://127.0.0.1:8096/plain/ | tr -d '\r' | sed -n 's/^Allow: \([A-Z]*\).*/\1/p') $(code -X POST -H 'Host: served.test' http://127.0.0.1:8096/plain/index.html)"
  # A change of app empties served_dir, which ctl can say (the alpha.132 report, S1: the refusal said to send
  # served_dir: "", and --served-dir "" is a flag without its value); dry runs, so the site stays as it is.
  check "served_dir: a change of app without emptying it is refused naming ctl --no-served-dir; with --no-served-dir the dry run passes; the file keeps it" "refused yes 0 yes" \
    "$(ctl site-update served.test --app static --dry-run --yes --reason s1 --socket $CS > bench/tmp/s1.out 2>&1 && echo -n "passed " || echo -n "refused "; grep -q 'ctl --no-served-dir' bench/tmp/s1.out && echo -n "yes " || echo -n "no "; ctl site-update served.test --app static --no-served-dir --dry-run --yes --reason s1 --socket $CS > /dev/null 2>&1; echo -n "$? "; grep -q '^served_dir = "public"' bench/tmp/sites.d/served.test.toml && echo yes || echo no)"
  # Emptied, the reason names the project directory now served in place of public/ (the alpha.133 report, S2:
  # nothing followed the colon).
  check "served_dir emptied: the dry run's needs_approval names the project directory itself in place of its public/; nothing written" "200 yes yes" \
    "$(cpost /v1/sites/served.test '{"app":"static","served_dir":"","dry_run":true,"confirm":true,"reason":"s2"}') $(python3 -c 'import json,sys; d=json.load(open("bench/tmp/ctl-reply.json")); n=" ".join(d.get("needs_approval", [])); p=sys.argv[1] + "/bench/tmp/served"; print("yes" if "files from another directory of the project: the project directory " + p + " itself, in place of " + p + "/public" in n else n or d)' "$ROOT") $(grep -q '^served_dir = "public"' bench/tmp/sites.d/served.test.toml && echo yes || echo no)"
  cpost /v1/sites/served.test/delete '{"confirm":true,"reason":"served"}' > /dev/null
  cpost /v1/sites/later.test/delete '{"confirm":true,"reason":"served"}' > /dev/null
  # rules.refuse on a .php file holds for its path-info form too (2026-10-22): before, /install.php/x
  # reached the .php suffix location and ran the script the rule refuses.
  rm -rf bench/tmp/private-php; mkdir -p bench/tmp/private-php
  printf '<?php echo "install-ran";' > bench/tmp/private-php/install.php
  printf '<?php echo "index ", $_SERVER["PATH_INFO"] ?? "-";' > bench/tmp/private-php/index.php
  check "rules.refuse on a .php file: the file and its path-info forms are 404 and never run; another script with path info runs with its PATH_INFO" \
    "201 404 404 404 no-run index /x" \
    "$(cpost /v1/sites "{\"domain\":\"private.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/private-php\",\"rules\":{\"refuse\":[\"/install.php\"]},\"listen_plain\":\"127.0.0.1:8096\",\"confirm\":true,\"reason\":\"private\"}") $(sd_code private.test /install.php) $(sd_code private.test /install.php/x) $(sd_code private.test /install.php/a/b) $(sd_get private.test /install.php/x | grep -q install-ran && echo RAN || echo no-run) $(sd_get private.test /index.php/x)"
  cpost /v1/sites/private.test/delete '{"confirm":true,"reason":"private"}' > /dev/null
  # [[site.response_headers]] (alpha.89, docs/headers.md 2): per field the most specific rule naming
  # it decides; set replaces every copy (the application's too), default only fills a gap, remove
  # deletes; on every answer, static, PHP and agensio's own 404 and 403 alike, over HTTP/1, HTTP/2 and
  # HTTP/3; a success-only rule never on a 404, agensio's no-store on its 403 kept.
  cat > bench/tmp/sites.d/hdr.toml <<HDR
[[site]]
server_name = ["h.wild.test"]
listen = ["127.0.0.1:8484"]
http = { listen = ["127.0.0.1:8483"], mode = "serve" }
root = "$ROOT/tests/headers"
app = "php"
php = { socket = "unix:$ROOT/bench/tmp/php/fpm.sock" }
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }

[[site.response_headers]]
path = "/"
set = { "Referrer-Policy" = "strict-origin-when-cross-origin", "X-Content-Type-Options" = "nosniff" }
default = { "X-Frame-Options" = "SAMEORIGIN" }
remove = ["X-Powered-By"]

[[site.response_headers]]
path = "/embed/"
remove = ["X-Frame-Options"]

[[site.response_headers]]
path = "/embed/"
when = "success"
set = { "Cache-Control" = "public, max-age=3600" }

[[site.response_headers]]
path = "/cache/"
when = "success"
set = { "Cache-Control" = "public, max-age=3600" }

[[site.response_headers]]
path = "/cache/bare/"
remove = ["Cache-Control"]

[[site.response_headers]]
path = "/cache/exp/"
remove = ["Cache-Control"]

[[site.response_headers]]
path = "/cache/exp/"
when = "success"
set = { "Expires" = "Thu, 01 Jan 2099 00:00:00 GMT", "Surrogate-Control" = "max-age=600" }

[[site.response_headers]]
path = "/"
endings = ["svg"]
set = { "Content-Security-Policy" = "script-src 'none'" }

[[site.response_headers]]
path = "/"
endings = [".html"]
set = { "Cache-Control" = "no-cache" }

[[site.response_headers]]
path = "/build/"
when = "success"
set = { "Cache-Control" = "public, max-age=300", "X-Build" = "1" }

[[site.response_headers]]
path = '^/build/assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$'
match = "regex"
when = "success"
set = { "Cache-Control" = "public, max-age=31536000, immutable" }

[[site.response_headers]]
path = '^/cache/pattern/.+\.php$'
match = "regex"
when = "success"
set = { "Cache-Control" = "public, max-age=60" }

[[site.access]]
path = "/private"
allow = ["10.0.0.0/8"]
HDR
  cpost /v1/reload '{"confirm":true,"reason":"headers"}' > /dev/null
  hd() {  # the fields the rules decide, every copy, "name=value" sorted and joined: hd URL [curl options]
    curl -sk -D - -o /dev/null --resolve h.wild.test:8484:127.0.0.1 "${@:2}" "$1" | tr -d '\r' | awk -F': ' 'tolower($1) ~ /^(referrer-policy|x-content-type-options|x-frame-options|x-powered-by|cache-control|content-security-policy)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
  }
  RP='referrer-policy=strict-origin-when-cross-origin'; NS='x-content-type-options=nosniff'
  check "response_headers over HTTP/1: a static page gets set and default; a PHP answer has its Referrer-Policy replaced, its X-Frame-Options kept (default), X-Powered-By removed" \
    "cache-control=no-cache|$RP|$NS|x-frame-options=SAMEORIGIN ; $RP|$NS|x-frame-options=DENY" \
    "$(hd http://h.wild.test:8483/ -H 'Host: h.wild.test' --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/app.php --resolve h.wild.test:8483:127.0.0.1)"
  check "response_headers: a deeper rule changes only the fields it names; a success-only rule on the found page, not on a 404; agensio's 403 keeps its no-store and gets the site's fields" \
    "cache-control=public, max-age=3600|$RP|$NS ; $RP|$NS ; cache-control=no-store|$RP|$NS|x-frame-options=SAMEORIGIN" \
    "$(hd http://h.wild.test:8483/embed/w.html --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/embed/gone --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/private/x --resolve h.wild.test:8483:127.0.0.1)"
  check "response_headers over HTTP/2: the same fields on a static page, a PHP answer and the embed page" \
    "cache-control=no-cache|$RP|$NS|x-frame-options=SAMEORIGIN ; $RP|$NS|x-frame-options=DENY ; cache-control=public, max-age=3600|$RP|$NS" \
    "$(hd https://h.wild.test:8484/ --http2) ; $(hd https://h.wild.test:8484/app.php --http2) ; $(hd https://h.wild.test:8484/embed/w.html --http2)"
  [ $H3 = 1 ] && check "response_headers over HTTP/3: the same fields on a static page and a PHP answer" \
    "cache-control=no-cache|$RP|$NS|x-frame-options=SAMEORIGIN ; $RP|$NS|x-frame-options=DENY" \
    "$(hd https://h.wild.test:8484/ --http3-only) ; $(hd https://h.wild.test:8484/app.php --http3-only)"
  # A form POST over HTTP/3 (the alpha.115 report): curl's nghttp3, as browsers do, sends a value that
  # matches the QPACK static table exactly as its index, and until alpha.116 the table held
  # "application/x-www- form-urlencoded" and five more values with a space RFC 9204 does not have, so
  # PHP parsed no field and every form and login over HTTP/3 failed.
  fp() { curl -sk --resolve h.wild.test:8484:127.0.0.1 "$@" https://h.wild.test:8484/form.php; }
  [ $H3 = 1 ] && check "a form POST and a fetch() text body reach PHP as sent, over HTTP/2 and HTTP/3 alike (QPACK static entries 47, 54, 30)" \
    "application/x-www-form-urlencoded|2|*/* ; application/x-www-form-urlencoded|2|*/* ; text/plain;charset=utf-8|0|application/dns-message ; text/plain;charset=utf-8|0|application/dns-message" \
    "$(fp --http2 --data 'a=1&b=2') ; $(fp --http3-only --data 'a=1&b=2') ; $(fp --http2 -H 'content-type: text/plain;charset=utf-8' -H 'accept: application/dns-message' --data x) ; $(fp --http3-only -H 'content-type: text/plain;charset=utf-8' -H 'accept: application/dns-message' --data x)"
  # A rule's lifetime and what the application says to caches (docs/headers.md 2.4, the review's D4):
  # PHP's session no-store stands; an answer with a cookie, or to a request with Authorization, gets
  # the lifetime private (RFC 9111 7.3, 3.5); one with a lifetime of its own gets the rule's.
  XF='x-frame-options=SAMEORIGIN'
  check "response_headers and caches: the application's no-store stands over a rule's lifetime; a cookie's answer and one to a request with Authorization go private; a page with its own lifetime gets the rule's" \
    "cache-control=no-store, no-cache, must-revalidate|$RP|$NS|$XF ; cache-control=private, max-age=3600|$RP|$NS|$XF ; cache-control=private, max-age=3600|$RP|$NS|$XF ; cache-control=public, max-age=3600|$RP|$NS|$XF" \
    "$(hd http://h.wild.test:8483/cache/session.php --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/cache/cookie.php --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/cache/open.php -H 'Authorization: Bearer fixture' --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/cache/open.php --resolve h.wild.test:8483:127.0.0.1)"
  check "response_headers and caches over HTTP/2: the session's no-store stands, the cookie's answer goes private" \
    "cache-control=no-store, no-cache, must-revalidate|$RP|$NS|$XF ; cache-control=private, max-age=3600|$RP|$NS|$XF" \
    "$(hd https://h.wild.test:8484/cache/session.php --http2) ; $(hd https://h.wild.test:8484/cache/cookie.php --http2)"
  # The alpha.99 report (docs/headers.md 2.4): an answer that varies on Cookie, or is Vary: *, is one
  # user's like a cookie's; a cookie's answer a rule leaves without Cache-Control says private; a
  # rule's Expires and CDN lifetime stay out where the application restricts in Cache-Control or in
  # any CDN field (Fastly and Varnish read Surrogate-Control, not CDN-Cache-Control).
  hc() {  # every cache field of one answer, "name=value" sorted and joined: hc URL [curl options]
    curl -sk -D - -o /dev/null --resolve h.wild.test:8483:127.0.0.1 "${@:2}" "$1" | tr -d '\r' | awk -F': ' 'tolower($1) ~ /^(cache-control|cdn-cache-control|surrogate-control|expires)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
  }
  check "response_headers and caches: Vary: Cookie and Vary: * go private like a cookie's answer; a cookie's answer under a remove of Cache-Control says private" \
    "cache-control=private, max-age=3600 ; cache-control=private, max-age=3600 ; cache-control=private" \
    "$(hc http://h.wild.test:8483/cache/vary.php) ; $(hc http://h.wild.test:8483/cache/varystar.php) ; $(hc http://h.wild.test:8483/cache/bare/cookie.php)"
  check "response_headers and caches: a rule's Expires and Surrogate-Control stay out over the application's private and over its CDN-Cache-Control: no-store" \
    "cache-control=private ; cdn-cache-control=no-store" \
    "$(hc http://h.wild.test:8483/cache/exp/private.php) ; $(hc http://h.wild.test:8483/cache/exp/cdn.php)"
  # endings (alpha.90, docs/headers.md 2.1): the file agensio serves, a directory's index included;
  # at one path the endings rule decides, a deeper path's rule still wins; never an application's
  # answer or a missing file's 404.
  check "response_headers endings: an svg gets its CSP, an html file and a directory's index the html rule; a deeper path's rule wins; not a PHP answer, not a 404" \
    "content-security-policy=script-src 'none'|$RP|$NS|x-frame-options=SAMEORIGIN ; cache-control=no-cache|$RP|$NS|x-frame-options=SAMEORIGIN ; cache-control=public, max-age=3600|$RP|$NS ; $RP|$NS|x-frame-options=DENY ; $RP|$NS|x-frame-options=SAMEORIGIN" \
    "$(hd http://h.wild.test:8483/logo.svg --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/about/ --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/embed/w.html --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/app.php --resolve h.wild.test:8483:127.0.0.1) ; $(hd http://h.wild.test:8483/nope.svg --resolve h.wild.test:8483:127.0.0.1)"
  check "response_headers endings over HTTP/2: the svg's CSP" "content-security-policy=script-src 'none'|$RP|$NS|x-frame-options=SAMEORIGIN" "$(hd https://h.wild.test:8484/logo.svg --http2)"
  # match = "regex" (alpha.161, docs/headers.md 2.1 and 2.2): a pattern of the path asked for, decoded,
  # decides before the prefix rules for the fields it names, the others staying; never on a 404 here
  # (success only), never the query; the guards of a cache field stand over it on PHP's answers.
  pt() {  # the fields of one answer, over HTTP/1 or, with curl options, over TLS: pt PATH [curl options]
    local url=http://h.wild.test:8483$1; [ $# -gt 1 ] && url=https://h.wild.test:8484$1
    curl -sk -D - -o /dev/null --path-as-is --resolve h.wild.test:8483:127.0.0.1 --resolve h.wild.test:8484:127.0.0.1 "${@:2}" "$url" | tr -d '\r' | awk -F': ' '/^HTTP/ {split($0, a, " "); print a[2]} tolower($1) ~ /^(cache-control|x-build|referrer-policy)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
  }
  YEAR='cache-control=public, max-age=31536000, immutable'
  check "response_headers match = regex: a hashed name gets its year and keeps the directory's other field, a plain name beside it five minutes, a missing hashed name's 404 neither, the query is no part of it, an escaped name is read decoded" \
    "200|$YEAR|$RP|x-build=1 ; 200|cache-control=public, max-age=300|$RP|x-build=1 ; 404|$RP ; 200|$YEAR|$RP|x-build=1 ; 200|cache-control=public, max-age=300|$RP|x-build=1 ; 200|$YEAR|$RP|x-build=1" \
    "$(pt /build/assets/app-B-Oa6b95.css) ; $(pt /build/manifest.json) ; $(pt /build/assets/app-ZZZZZZZZ.css) ; $(pt '/build/assets/app-B-Oa6b95.css?v=1') ; $(pt '/build/manifest.json?x-B-Oa6b95.css') ; $(pt '/build/assets/app%2DB%2DOa6b95.css')"
  check "response_headers match = regex over HTTP/2: the same on both names" "200|$YEAR|$RP|x-build=1 ; 200|cache-control=public, max-age=300|$RP|x-build=1" \
    "$(pt /build/assets/app-B-Oa6b95.css --http2) ; $(pt /build/manifest.json --http2)"
  [ $H3 = 1 ] && check "response_headers match = regex over HTTP/3: the same on both names" "200|$YEAR|$RP|x-build=1 ; 200|cache-control=public, max-age=300|$RP|x-build=1" \
    "$(pt /build/assets/app-B-Oa6b95.css --http3-only) ; $(pt /build/manifest.json --http3-only)"
  check "response_headers match = regex on PHP's answers: the pattern decides before the directory's prefix rule, and the session's no-store stands over it" \
    "200|cache-control=public, max-age=60|$RP ; 200|cache-control=no-store, no-cache, must-revalidate|$RP" \
    "$(pt /cache/pattern/open.php) ; $(pt /cache/pattern/session.php)"
  # path_check names each field's decision (alpha.92, docs/headers.md 7): the found page with its
  # deeper rule and its ending, a PHP answer (the application's own fields, then these), a 404; with
  # proposed rules it answers as if they applied and changes nothing.
  pc() { curl -sS --unix-socket $CS -G "http://control/v1/sites/h.wild.test/path" --data-urlencode "path=$1" ${2:+--data-urlencode "response_headers=$2"}; }
  check "path_check names each field's decision: the embed page (a deeper rule, its success-only lifetime), a PHP answer, a 404; a preview of proposed rules changes nothing" \
    "static | referrer-policy: strict-origin-when-cross-origin (rule /) | x-content-type-options: nosniff (rule /) | x-frame-options: removed (rule /embed) | x-powered-by: removed (rule /) | cache-control: public, max-age=3600 (rule /embed, success only) ; runs x-frame-options: SAMEORIGIN unless the answer has its own (rule /) x-powered-by: removed (rule /) no-error-list ; not_found cache-control-none ; True x-new: 1 (rule /x) ; absent" \
    "$(pc /embed/w.html | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" | ".join([d["decision"]] + [f["text"] for f in d["response_headers"]]))') ; $(pc /app.php | python3 -c 'import json,sys; d=json.load(sys.stdin); t=[f["text"] for f in d["response_headers"]]; print(d["decision"], " ".join(x for x in t if x.startswith(("x-powered-by", "x-frame-options"))), "no-error-list" if "response_headers_on_error" not in d else "error-list")') ; $(pc /embed/gone | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["decision"], "cache-control-none" if not [f for f in d["response_headers"] if f["field"] == "Cache-Control"] else "cache-control")') ; $(pc /x '[{"path": "/x", "set": {"X-New": "1"}}]' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("preview"), " ".join(f["text"] for f in d["response_headers"] if f["field"] == "X-New"))') ; $(pc /x | python3 -c 'import json,sys; d=json.load(sys.stdin); print("present" if [f for f in d.get("response_headers", []) if f["field"] == "X-New"] else "absent")')"
  check "path_check names a pattern rule, and a preview of one is judged as the load judges it" \
    "cache-control: public, max-age=31536000, immutable (rule ^/build/assets/.+-[A-Za-z0-9_-]{8}\\.[a-z0-9]+\$ regex, success only) regex ; 400 yes" \
    "$(pc /build/assets/app-B-Oa6b95.css | python3 -c 'import json,sys; d=json.load(sys.stdin); print(*[f["text"] + " " + f["rule"]["match"] for f in d["response_headers"] if f["field"] == "Cache-Control"])') ; $(curl -sS -o bench/tmp/pc-reply.json -w '%{http_code}' --unix-socket $CS -G "http://control/v1/sites/h.wild.test/path" --data-urlencode "path=/" --data-urlencode 'response_headers=[{"path": "^build/.+$", "match": "regex", "set": {"X-A": "1"}}]') $(grep -q 'begin' bench/tmp/pc-reply.json && echo yes || echo no)"
  check "path_check's preview refuses proposed rules as the load does, and an MCP path_check carries response_headers" \
    "400 yes ; x-frame-options: removed (rule /embed)" \
    "$(curl -sS -o bench/tmp/pc-reply.json -w '%{http_code}' --unix-socket $CS -G "http://control/v1/sites/h.wild.test/path" --data-urlencode "path=/" --data-urlencode 'response_headers=[{"path": "/", "set": {"Location": "/y"}}]') $(grep -q 'site.redirect' bench/tmp/pc-reply.json && echo yes || echo no) ; $(python3 - "$BIN" "$CS" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
r = rpc(1, "tools/call", {"name": "path_check", "arguments": {"name": "h.wild.test", "path": "/embed/w.html"}})["result"]
d = r.get("structuredContent") or {}
print(" ".join(f["text"] for f in d.get("response_headers", []) if f["field"] == "X-Frame-Options"))
p.stdin.close(); p.wait()
PYT
)"
  # .svgz beside a site's own svg rule (D6): the rule decides .svg, the baseline .svgz.
  check ".svgz on a site whose own rule names svg: the rule's CSP on .svg, the baseline's on .svgz" \
    "content-security-policy=script-src 'none'|content-type=image/svg+xml ; content-encoding=gzip|content-security-policy=script-src 'none'|content-type=image/svg+xml" \
    "$(curl -s -D - -o /dev/null --resolve h.wild.test:8483:127.0.0.1 http://h.wild.test:8483/logo.svg | tr -d '\r' | awk -F': ' 'tolower($1) ~ /^(content-type|content-encoding|content-security-policy|vary)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|') ; $(curl -s -D - -o /dev/null --resolve h.wild.test:8483:127.0.0.1 http://h.wild.test:8483/logo.svgz | tr -d '\r' | awk -F': ' 'tolower($1) ~ /^(content-type|content-encoding|content-security-policy|vary)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|')"
  rm -f bench/tmp/sites.d/hdr.toml
  cpost /v1/reload '{"confirm":true,"reason":"headers"}' > /dev/null
fi
# A head larger than one HTTP/2 frame (alpha.93, RFC 9113 4.2, 6.10): the rules' 16 KB of values on a
# static answer go out as HEADERS and CONTINUATION frames, each within the client's
# SETTINGS_MAX_FRAME_SIZE; before, one HEADERS frame over 16,384 bytes was a FRAME_SIZE_ERROR that
# closed the client's connection (an application's large head too). '{' has a long Huffman code, so
# the encoder sends the values raw.
BIGV=$(head -c 4096 /dev/zero | tr '\0' '{')
cat > bench/tmp/sites.d/hbig.toml <<HBIG
[[site]]
server_name = ["hb.wild.test"]
listen = ["127.0.0.1:8487"]
http = "off"
root = "$ROOT/bench/www"
tls = { cert = "$ROOT/bench/tmp/certs-wild/cert.pem", key = "$ROOT/bench/tmp/certs-wild/key.pem" }

[[site.response_headers]]
path = "/"
set = { "X-Big-1" = "$BIGV", "X-Big-2" = "$BIGV", "X-Big-3" = "$BIGV", "X-Big-4" = "$BIGV" }
HBIG
cpost /v1/reload '{"confirm":true,"reason":"bighead"}' > /dev/null
big() {  # "status protocol fields" of one answer: the X-Big fields that arrived whole
  command curl -sk -D bench/tmp/big-head.txt -o /dev/null -w '%{http_code} %{http_version}' --resolve hb.wild.test:8487:127.0.0.1 "$@" https://hb.wild.test:8487/
  echo " $(tr -d '\r' < bench/tmp/big-head.txt | grep -ic "^x-big-[1-4]: {\{4096\}$")"
}
check "a head over one HTTP/2 frame: 16 KB of rule fields arrive whole over HTTP/1 and HTTP/2 (HEADERS then CONTINUATION)" \
  "200 1.1 4 ; 200 2 4" "$(big --http1.1) ; $(big --http2)"
[ $H3 = 1 ] && check "a head of 16 KB of rule fields arrives whole over HTTP/3 too (one HEADERS frame, its length a varint)" "200 3 4" "$(big --http3-only)"
rm -f bench/tmp/sites.d/hbig.toml
cpost /v1/reload '{"confirm":true,"reason":"bighead"}' > /dev/null
# The security baseline (alpha.94, docs/headers.md 4): a site with app gets Referrer-Policy where the
# answer has none, nosniff on the files and error pages agensio serves (never on an application's
# answer), X-Powered-By removed, and on app = "static" no-cache on its HTML; response_headers_baseline = false
# turns it off; a site without app gets none. The same fields over HTTP/1, HTTP/2 and HTTP/3.
{
  printf '[[site]]\nserver_name = ["bs.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\nroot = "%s/bench/www"\napp = "static"\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n' "$ROOT" "$ROOT" "$ROOT"
  printf '[[site]]\nserver_name = ["bo.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\nroot = "%s/bench/www"\napp = "static"\nresponse_headers_baseline = false\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n' "$ROOT" "$ROOT" "$ROOT"
  printf '[[site]]\nserver_name = ["bn.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n' "$ROOT" "$ROOT" "$ROOT"
  [ -n "$PHPFPM" ] && printf '[[site]]\nserver_name = ["bp.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\nroot = "%s/tests/headers"\napp = "php"\nphp = { socket = "unix:%s/bench/tmp/php/fpm.sock" }\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n' "$ROOT" "$ROOT" "$ROOT" "$ROOT"
  [ -n "$UP_PID" ] && printf '[[site]]\nserver_name = ["bx.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\napp = "proxy"\nupstream = "http://127.0.0.1:9107"\nproxy = { idle_timeout = 1 }\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n' "$ROOT" "$ROOT"
  # A field the proxy hides is not the application's copy: a rule's default fills its place.
  [ -n "$UP_PID" ] && printf '[[site]]\nserver_name = ["bh.wild.test"]\nlisten = ["127.0.0.1:8488"]\nhttp = { listen = ["127.0.0.1:8489"], mode = "serve" }\napp = "proxy"\nupstream = "http://127.0.0.1:9107"\nproxy = { idle_timeout = 1, hide = ["X-Upstream-Port"] }\ntls = { cert = "%s/bench/tmp/certs-wild/cert.pem", key = "%s/bench/tmp/certs-wild/key.pem" }\n\n[[site.response_headers]]\npath = "/"\ndefault = { "X-Upstream-Port" = "hidden" }\n' "$ROOT" "$ROOT"
} > bench/tmp/sites.d/base.toml
cpost /v1/reload '{"confirm":true,"reason":"baseline"}' > /dev/null
bh() {  # host path [curl options]: the baseline's fields of one answer over plain HTTP, every copy, "name=value" sorted
  curl -sk -D - -o /dev/null --resolve "$1:8489:127.0.0.1" --resolve "$1:8488:127.0.0.1" "${@:3}" "http://$1:8489$2" | tr -d '\r' |
    awk -F': ' 'tolower($1) ~ /^(referrer-policy|x-content-type-options|x-powered-by|cache-control|x-frame-options)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
}
bht() {  # host path curl-protocol-option: the same over TLS
  curl -sk -D - -o /dev/null --resolve "$1:8488:127.0.0.1" "$3" "https://$1:8488$2" | tr -d '\r' |
    awk -F': ' 'tolower($1) ~ /^(referrer-policy|x-content-type-options|x-powered-by|cache-control|x-frame-options)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
}
BRP='referrer-policy=strict-origin-when-cross-origin'; BNS='x-content-type-options=nosniff'
check "security baseline, app = static: the HTML gets no-cache, a stylesheet and a 404 the two fields; off with response_headers_baseline = false; none without app" \
  "cache-control=no-cache|$BRP|$BNS ; $BRP|$BNS ; $BRP|$BNS ;  ; " \
  "$(bh bs.wild.test /) ; $(bh bs.wild.test /style.css) ; $(bh bs.wild.test /nope) ; $(bh bo.wild.test /) ; $(bh bn.wild.test /)"
check "security baseline over HTTP/2: the same fields on the static site's page and stylesheet" \
  "cache-control=no-cache|$BRP|$BNS ; $BRP|$BNS" "$(bht bs.wild.test / --http2) ; $(bht bs.wild.test /style.css --http2)"
[ $H3 = 1 ] && check "security baseline over HTTP/3: the same fields on the static site's page" "cache-control=no-cache|$BRP|$BNS" "$(bht bs.wild.test / --http3-only)"
[ -n "$PHPFPM" ] && check "security baseline, app = php: the application's own Referrer-Policy wins and its X-Powered-By goes, no nosniff on PHP's answers; a PHP answer without one gets the default; its files and 404s get nosniff" \
  "referrer-policy=unsafe-url|x-frame-options=DENY ; $BRP ; $BRP|$BNS ; $BRP|$BNS" \
  "$(bh bp.wild.test /app.php) ; $(bh bp.wild.test /plain.php) ; $(bh bp.wild.test /logo.svg) ; $(bh bp.wild.test /nope.svg)"
[ -n "$UP_PID" ] && check "security baseline, app = proxy: the default on a proxied answer, the origin's X-Powered-By removed, no nosniff" \
  "$BRP ; $BRP" "$(bh bx.wild.test /json) ; $(bh bx.wild.test /redirect)"
# .svgz (the review of 2026-10-14, D6): gzip-compressed SVG (SVG 1.1 1.2), so it carries
# Content-Encoding: gzip (RFC 9110 8.4; a viewer must not render it without, SVG 1.1 G.8), with no
# Vary and no pre-compressed twin; and the baseline's script-src 'none' on the .svg and .svgz files
# agensio serves on a site with app, so an SVG opened alone runs no script (a site's own rule decides
# first: h.wild.test's svg rule, which leaves .svgz to the baseline).
sv() {  # host path [curl options]: the type, coding, CSP and Vary of a file over plain HTTP, sorted
  curl -sk -D - -o /dev/null --resolve "$1:8489:127.0.0.1" "${@:3}" "http://$1:8489$2" | tr -d '\r' |
    awk -F': ' 'tolower($1) ~ /^(content-type|content-encoding|content-security-policy|vary)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
}
svt() {  # the same over TLS with a curl protocol option
  curl -sk -D - -o /dev/null --resolve "$1:8488:127.0.0.1" "$3" "https://$1:8488$2" | tr -d '\r' |
    awk -F': ' 'tolower($1) ~ /^(content-type|content-encoding|content-security-policy|vary)$/ {print tolower($1) "=" $2}' | sort | paste -sd'|'
}
SVGCSP="content-security-policy=script-src 'none'"
[ -n "$PHPFPM" ] && check ".svgz: Content-Encoding gzip, no Vary, the baseline's script-src 'none' on it and on .svg, the body decoding to the SVG; over HTTP/2 the same" \
  "content-encoding=gzip|$SVGCSP|content-type=image/svg+xml ; $SVGCSP|content-type=image/svg+xml ; yes ; content-encoding=gzip|$SVGCSP|content-type=image/svg+xml" \
  "$(sv bp.wild.test /logo.svgz) ; $(sv bp.wild.test /logo.svg) ; $(cmp -s <(curl -s --compressed --resolve bp.wild.test:8489:127.0.0.1 http://bp.wild.test:8489/logo.svgz) tests/headers/logo.svg && echo yes || echo no) ; $(svt bp.wild.test /logo.svgz --http2)"
# proxy.hide before the rules (the review after D4): a hidden field never answered a default, so with
# both on one field neither went out (a hidden X-Frame-Options and a default SAMEORIGIN: none at all).
up_port() {  # every copy of X-Upstream-Port on host's /json, over HTTP/1 or (with --http2) TLS
  if [ "${2:-}" = --http2 ]; then
    curl -sk -D - -o /dev/null --http2 --resolve "$1:8488:127.0.0.1" "https://$1:8488/json"
  else
    curl -s -D - -o /dev/null --resolve "$1:8489:127.0.0.1" "http://$1:8489/json"
  fi | tr -d '\r' | awk -F': ' 'tolower($1) == "x-upstream-port" {print $2}' | paste -sd'|'
}
[ -n "$UP_PID" ] && check "response_headers and proxy.hide: the origin's hidden field gives way to the rule's default, once, over HTTP/1 and HTTP/2; the origin's own where nothing hides it" \
  "hidden ; hidden ; 9107" "$(up_port bh.wild.test) ; $(up_port bh.wild.test --http2) ; $(up_port bx.wild.test)"
check "security baseline: path_check names it as the source; -t --explain says it in a comment" \
  "referrer-policy: strict-origin-when-cross-origin unless the answer has its own (baseline static) ; yes" \
  "$(curl -sS --unix-socket $CS -G "http://control/v1/sites/bs.wild.test/path" --data-urlencode "path=/style.css" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(f["text"] for f in d["response_headers"] if f["field"] == "Referrer-Policy"))') ; $(t=$("$BIN" -t --explain -c bench/tmp/agensio-test.toml 2>/dev/null); grep -q '# security baseline (app = "static"; response_headers_baseline = false turns it off)' <<< "$t" && echo yes || echo no)"
rm -f bench/tmp/sites.d/base.toml
cpost /v1/reload '{"confirm":true,"reason":"baseline"}' > /dev/null
# [[site.response_headers]] at load (alpha.89, docs/headers.md 2.5, 2.6, 7): what is set elsewhere is
# refused naming the setting, a value with a variable or a line break, a lifetime without when =
# "success", a frame field browsers ignore, the same field twice at one path or in two verbs of one
# rule; a CSP set over an application's own and X-XSS-Protection turned on are noted.
hq() {  # yes when -t's answer for one site's response_headers holds the text: hq RULES TEXT [SITE KEYS]
  printf '[[site]]\nserver_name = ["t.test"]\nlisten = ["127.0.0.1:18099"]\nroot = "%s/bench/www"\n%s\n%s' "$ROOT" "${3:-}" "$1" > bench/tmp/hdr-t.toml
  case "$("$BIN" -t -c bench/tmp/hdr-t.toml 2>&1 | tr '\n' ' ')" in *"$2"*) echo yes ;; *) echo no ;; esac
}
check "response_headers at load: Location, Set-Cookie, Content-Type and HSTS are refused with the setting to use; a \$ value; a lifetime without when = success; ALLOW-FROM; a field twice at one path; a field in two verbs" \
  "yes yes yes yes yes yes yes yes yes" \
  "$(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "Location" = "/x" }\n')" '[[site.redirect]]') $(hq "$(printf '[[site.response_headers]]\npath = "/"\ndefault = { "Set-Cookie" = "a=b" }\n')" "the application's") $(hq "$(printf '[[site.response_headers]]\npath = "/"\nremove = ["Content-Type"]\n')" 'type table') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "Strict-Transport-Security" = "max-age=1" }\n')" 'hsts') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "X-Who" = "$remote_addr" }\n')" 'request_headers') $(hq "$(printf '[[site.response_headers]]\npath = "/assets/"\nset = { "Cache-Control" = "public, max-age=31536000, immutable" }\n')" 'when = "success"') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "X-Frame-Options" = "ALLOW-FROM https://a.test" }\n')" 'DENY or SAMEORIGIN') $(hq "$(printf '[[site.response_headers]]\npath = "/a"\nset = { "X-A" = "1" }\n[[site.response_headers]]\npath = "/a/"\nremove = ["x-a"]\n')" 'a second rule') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "X-A" = "1" }\nremove = ["X-A"]\n')" 'in two of')"
check "response_headers endings at load: php on a PHP site (PHP runs it) and an ending the preset refuses are refused; two rules whose endings meet; a leading dot is accepted" \
  "yes yes yes yes" \
  "$(hq "$(printf '[[site.response_headers]]\npath = "/"\nendings = ["php"]\nset = { "X-A" = "1" }\n')" 'PHP runs them' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nendings = ["inc"]\nset = { "X-A" = "1" }\n')" 'answers 404' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nendings = ["svg"]\nset = { "X-A" = "1" }\n[[site.response_headers]]\npath = "/"\nendings = ["pdf", "svg"]\nset = { "X-A" = "2" }\n')" 'a second rule') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nendings = [".SVG"]\nset = { "X-A" = "1" }\n')" 'is OK')"
check "hsts at load: true, which named no lifetime, is refused naming the form; false is refused naming application, what it did; a duration, seconds, application and none load" "yes yes yes yes yes yes" \
  "$(hq '' 'hsts = true named no lifetime' 'hsts = true') $(hq '' 'which is now hsts = "application"' 'hsts = false') $(hq '' 'is OK' 'http = "redirect"
hsts = "1w"') $(hq '' 'is OK' 'http = "redirect"
hsts = 604800') $(hq '' 'is OK' 'hsts = "application"') $(hq '' 'is OK' 'hsts = "none"')"
check "response_headers at load: a year on a path a single-page fallback answers is noted (the shell kept under the asked address), not with the directory's own try_files" \
  "yes no yes" \
  "$(hq "$(printf '[[site.response_headers]]\npath = "/assets/"\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=31536000, immutable" }\n')" 'answered with /index.html (try_files)' 'try_files = ["$uri", "$uri/", "/index.html"]') $(hq "$(printf '[[site.response_headers]]\npath = "/assets/"\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=31536000, immutable" }\n\n[[site.location]]\npath = "/assets/"\ntry_files = ["$uri", "=404"]\n')" 'answered with /index.html' 'try_files = ["$uri", "$uri/", "/index.html"]') $(hq "$(printf '[[site.response_headers]]\npath = "/assets/"\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=31536000, immutable" }\n')" 'is OK' 'try_files = ["$uri", "$uri/", "/index.html"]')"
check "response_headers at load: a CSP set on an application site, a lifetime set over one (not a default, not by endings) and X-XSS-Protection other than 0 are noted, and the site loads" \
  "no yes yes no yes yes" \
  "$(hq "$(printf '[[site.response_headers]]\npath = "/"\nendings = ["css"]\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=600" }\n')" 'also on the php application' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "Content-Security-Policy" = "default-src '"'"'self'"'"'" }\n')" 'use default' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nwhen = "success"\nset = { "Cache-Control" = "public, max-age=600" }\n')" 'also on the php application' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nwhen = "success"\ndefault = { "Cache-Control" = "public, max-age=600" }\n')" 'also on the php application' 'app = "php"
php = { socket = "unix:/run/php/x.sock" }') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "X-XSS-Protection" = "1; mode=block" }\n')" 'X-XSS-Protection') $(hq "$(printf '[[site.response_headers]]\npath = "/"\nset = { "X-XSS-Protection" = "1; mode=block" }\n')" 'is OK')"
# rules.refuse on a managed site (2026-10-08): rendered as the site's refuse; a bad pattern is
# answered with what to write instead; one that would refuse the site's index is refused by
# the validation and the site keeps the rules it had.
rfm() { code -H 'Host: rfm.test' "http://127.0.0.1:8105$1"; }
cpost /v1/sites "{\"domain\":\"rfm.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/tests/refuse\",\"listen_plain\":\"127.0.0.1:8105\",\"confirm\":true,\"reason\":\"rf\"}" > /dev/null
check "refuse: rules.refuse on a managed site renders its refuse, answers 404 there and serves the rest; site-show lists the patterns" "200 1 404 404 200 yes" "$(cpost /v1/sites/rfm.test '{"rules":{"refuse":["/vendor/","*.yaml"]},"confirm":true,"reason":"rf"}') $(grep -c '^refuse = \["/vendor/", "\*.yaml"\]   # rules' bench/tmp/sites.d/rfm.test.toml) $(rfm /vendor/autoload.php) $(rfm /config/sites/main/config.yaml) $(rfm /docs/index.html) $(curl -sS --unix-socket $CS http://control/v1/sites/rfm.test | grep -q '"refuse":\["/vendor/","\*.yaml"\]' && echo yes)"
check "refuse: a pattern with a '/' inside but none in front is refused with the anchored spelling to use" "400 yes" "$(cpost /v1/sites/rfm.test '{"rules":{"refuse":["vendor/x"]},"confirm":true,"reason":"rf"}') $(grep -q "anchor it at the site's root with a leading '/' ('/vendor/x')" bench/tmp/ctl-reply.json && echo yes)"
check "refuse: a pattern that refuses the site's index is refused when the change is validated; the site keeps its rules" "yes 404" "$(cpost /v1/sites/rfm.test '{"rules":{"refuse":["*.html"]},"confirm":true,"reason":"rf"}' > /dev/null; grep -q "refuses /index.html" bench/tmp/ctl-reply.json && echo yes) $(rfm /vendor/autoload.php)"
# One refused name of an index list is passed over and the next answers, at / and below; the site loads while one is left (alpha.167).
RFI=$ROOT/bench/tmp/refidx; mkdir -p "$RFI/sub"; rm -f "$RFI/index.php"; for f in index.html sub/index.html; do echo "$f" > "$RFI/$f"; done
cpost /v1/sites "{\"domain\":\"refidx.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:/nonexistent/fpm.sock\",\"root\":\"$RFI\",\"listen_plain\":\"127.0.0.1:8105\",\"confirm\":true,\"reason\":\"idx\"}" > /dev/null
rfi() { curl -sS -H 'Host: refidx.test' "http://127.0.0.1:8105$1"; }; rfic() { code -H 'Host: refidx.test' "http://127.0.0.1:8105$1"; }
check "refuse: *.html on a site with index.php and index.html as its index loads: / and a directory with index.html alone are 404, / is index.php once there is one (502: no PHP runs here)" \
  "index.html 200 404 404 404 502" \
  "$(rfi /) $(cpost /v1/sites/refidx.test '{"rules":{"refuse":["*.html"]},"confirm":true,"reason":"idx"}') $(rfic /) $(rfic /index.html) $(rfic /sub/) $(echo '<?php' > "$RFI/index.php"; rfic /)"
cpost /v1/sites/refidx.test/delete '{"confirm":true,"reason":"idx"}' > /dev/null
check "refuse: ctl --refuse replaces the list (/vendor/ is served again, /docs/ refused); --no-refuse clears it" "404 200 200" "$(ctl site-update rfm.test --refuse '/docs/' --yes --reason rf --socket $CS > /dev/null 2>&1; rfm /docs/guide.html) $(rfm /vendor/autoload.php) $(ctl site-update rfm.test --no-refuse --yes --reason rf --socket $CS > /dev/null 2>&1; rfm /docs/guide.html)"
cpost /v1/sites/rfm.test/delete '{"confirm":true,"reason":"rf"}' > /dev/null
# A site's own copy of a preset (from_preset, docs/design-refusals.md 10): WordPress's readme.html published by
# a site whose other refusals stay. The copy changes nothing by itself; the pattern taken out waits for approval.
wpc() { code -H 'Host: wpcopy.test' "http://127.0.0.1:8109$1"; }
WPC=$ROOT/bench/tmp/wpcopy; mkdir -p "$WPC/wp-admin"
for f in index.php wp-login.php wp-config.php readme.html license.txt wp-admin/index.php dump.sql; do echo "$f" > "$WPC/$f"; done
cpost /v1/sites "{\"domain\":\"wpcopy.test\",\"https\":\"none\",\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:/nonexistent/fpm.sock\",\"root\":\"$WPC\",\"listen_plain\":\"127.0.0.1:8109\",\"confirm\":true,\"reason\":\"copy\"}" > /dev/null
wpcs() { curl -sS --unix-socket $CS http://control/v1/sites/wpcopy.test | python3 -c 'import json,sys
d=json.load(sys.stdin); r=d.get("rules", {}).get("refuse", []); print(d["app"], d.get("copied_from"), "/readme.html" in r, "/license.txt" in r)'; }
# Without --yes (on the socket: without confirm) it is a check: what the copy would do, in words, and nothing changed.
wpsum() { sha256sum < "$WPCF" | cut -c1-16; }
WPCF=$ROOT/bench/tmp/sites.d/wpcopy.test.toml; WPC0=$(wpsum)
check "from_preset: without --yes the site is checked: it keeps working, nothing new to look at, status 0, the file as it was; the same words without confirm on the socket; dry_run false without confirm is 428" \
  "0 yes yes 200 True True yes 428 same" \
  "$("$BIN" ctl site-update wpcopy.test --from-preset wordpress --socket $CS > bench/tmp/wpc.txt 2>&1; echo $?) $(grep -q '^The site keeps working\. ' bench/tmp/wpc.txt && echo yes) $(grep -q '^The copy brings nothing new to look at\.' bench/tmp/wpc.txt && echo yes) $(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress"}') $(python3 -c 'import json; d=json.load(open("bench/tmp/ctl-reply.json")); print(d["ok"], d["dry_run"], "yes" if d["summary"] == open("bench/tmp/wpc.txt").read() else "no")') $(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress","dry_run":false}') $([ "$WPC0" = "$(wpsum)" ] && echo same)"
check "from_preset: the check names the site's own lines that the preset's say otherwise of, with what to write, and repairs none" "0 yes yes same" \
  "$(ctl site-update wpcopy.test --refuse /wp-includes/ --yes --reason inc --socket $CS > /dev/null 2>&1; wpsum > bench/tmp/wpc.sum; "$BIN" ctl site-update wpcopy.test --from-preset wordpress --socket $CS > bench/tmp/wpc.txt 2>&1; echo $?) $(grep -q "^  - wpcopy.test: .*/wp-includes/.*refuse" bench/tmp/wpc.txt && echo yes) $(grep -q '^    Suggestion: ' bench/tmp/wpc.txt && echo yes) $([ "$(cat bench/tmp/wpc.sum)" = "$(wpsum)" ] && echo same)"
check "from_preset: a copy that cannot be made says why and that the site keeps working, status 1; the site is as it was" "1 yes yes 400 same" \
  "$(cpost /v1/sites/wpcopy.test "{\"rules\":{\"refuse\":[\"/wp-includes/\",$(seq -s, -f '"/p%g/"' 1 110)]},\"confirm\":true,\"reason\":\"many\"}" > /dev/null; wpsum > bench/tmp/wpc.sum; "$BIN" ctl site-update wpcopy.test --from-preset wordpress --socket $CS > bench/tmp/wpc.txt 2>&1; echo $?) $(grep -q '^The copy of the wordpress preset cannot be made\. Nothing was changed and the site keeps working as it is now\.' bench/tmp/wpc.txt && echo yes) $(grep -q 'at most 128' bench/tmp/wpc.txt && echo yes) $(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress"}') $([ "$(cat bench/tmp/wpc.sum)" = "$(wpsum)" ] && echo same)"
gated "$BIN" ctl site-update wpcopy.test --no-rules --yes --reason clear --socket $CS > /dev/null 2>&1
check "from_preset: the preset's rules become the site's own and answer the same: readme.html, license.txt, wp-config.php and a dump 404, a script still handed to PHP (502: none runs here)" \
  "404 200 404 404 404 404 502 php wordpress True True" \
  "$(wpc /readme.html) $(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress","confirm":true,"reason":"copy"}') $(wpc /readme.html) $(wpc /license.txt) $(wpc /wp-config.php) $(wpc /dump.sql) $(wpc /wp-login.php) $(wpcs)"
check "from_preset: the pattern taken out of the copy waits for a person's approval, and then that file alone is public" \
  "202 answers paths the site refused until now: /readme.html 0 200 404 404 404 php wordpress False True" \
  "$(curl -sS -o bench/tmp/wpc.json -w '%{http_code}' --unix-socket $CS -X POST -H 'Content-Type: application/json' -d "{\"rules\":$(curl -sS --unix-socket $CS http://control/v1/sites/wpcopy.test | python3 -c 'import json,sys; r=json.load(sys.stdin)["rules"]; r["refuse"].remove("/readme.html"); print(json.dumps(r))'),\"confirm\":true,\"reason\":\"publish\"}" http://control/v1/sites/wpcopy.test) $(python3 -c 'import json; d=json.load(open("bench/tmp/wpc.json")); print(d["needs_approval"][0])'; curl -sS -o /dev/null --unix-socket $CS -X POST -d '{}' "http://control/v1/approvals/$(python3 -c 'import json; print(json.load(open("bench/tmp/wpc.json"))["id"])')/reject") $(ctl site-update wpcopy.test --refuse-remove /readme.html --yes --reason publish --socket $CS > /dev/null 2>&1; echo $?) $(wpc /readme.html) $(wpc /license.txt) $(wpc /wp-config.php) $(wpc /dump.sql) $(wpcs)"
check "from_preset: ctl --refuse-remove of a pattern the site has not says so and changes nothing" "2 yes 200" \
  "$(ctl site-update wpcopy.test --refuse-remove /nothing/ --yes --reason x --socket $CS > /dev/null 2> bench/tmp/wpc.err; echo $?) $(grep -q "'/nothing/' is not one of the site's own patterns" bench/tmp/wpc.err && echo yes) $(wpc /readme.html)"
check "from_preset: refused beside app and beside rules, for php and for a preset that is more than its rules; the site is as it was" "400 400 400 400 yes 200" \
  "$(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress","app":"php","confirm":true,"reason":"x"}') $(cpost /v1/sites/wpcopy.test '{"from_preset":"wordpress","rules":{},"confirm":true,"reason":"x"}') $(cpost /v1/sites/wpcopy.test '{"from_preset":"php","confirm":true,"reason":"x"}') $(cpost /v1/sites/wpcopy.test '{"from_preset":"rails","confirm":true,"reason":"x"}') $(grep -q 'a copy would lose them' "$GATED_REPLY" && echo yes) $(wpc /readme.html)"
check "from_preset: back on the preset the file is refused again, by the preset" "200 404 wordpress None" \
  "$(cpost /v1/sites/wpcopy.test '{"app":"wordpress","rules":{},"confirm":true,"reason":"back"}') $(wpc /readme.html) $(wpcs | cut -d' ' -f1,2)"
# The scripts a directory runs, and a directory that serves some endings alone, as ctl writes them.
printf x > "$WPC/wp-admin/tool.php"; mkdir -p "$WPC/files/deep"; echo x > "$WPC/files/a.pdf"; echo x > "$WPC/files/a.yaml"; echo x > "$WPC/files/deep/x.php"
check "rules.script_dirs and only_endings from ctl: scripts directly in / and /wp-admin/ run, one below another directory is 404; /files/ serves its .pdf and no .yaml" "0 502 502 404 200 404" \
  "$(ctl site-update wpcopy.test --app php --script-dir / --script-dir /wp-admin/ --only-endings /files/=.pdf,.jpg --yes --reason dirs --socket $CS > /dev/null 2>&1; echo $?) $(wpc /index.php) $(wpc /wp-admin/tool.php) $(wpc /files/deep/x.php) $(wpc /files/a.pdf) $(wpc /files/a.yaml)"
cpost /v1/sites/wpcopy.test/delete '{"confirm":true,"reason":"copy"}' > /dev/null
check "access: the presets catalogue lists each preset's admin paths, the login one marked" "/wp-admin /wp-login.php|login /admin /user/login|login" "$(curl -sS --unix-socket $CS http://control/v1/presets | python3 -c 'import json,sys; p={x["app"]:x for x in json.load(sys.stdin)["presets"]}; f=lambda a: " ".join(x["path"]+("|login" if x.get("login") else "") for x in p[a]["admin_paths"] if x["path"] in ("/wp-admin","/wp-login.php","/admin","/user/login")); print(f("wordpress"), f("drupal"))')"

# Static rules of the control plane (F7): nothing there spawns a process or opens a port.
check "control: no process spawning anywhere under src/control" "0" "$(grep -E 'system\(|popen\(|execv|execl|fork\(|posix_spawn' src/control/*.cpp src/control/*.hpp | wc -l | tr -d ' ')"
check "control: no TCP listener in the control plane" "0" "$(grep -E 'ip::tcp::acceptor' src/control/*.cpp src/control/*.hpp | wc -l | tr -d ' ')"

# The MCP bridge (F5): JSON-RPC on stdin/stdout, tools gated by role, calls forwarded to the socket.
mcp=$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params=None):
    msg = {"jsonrpc": "2.0", "id": i, "method": method}
    if params is not None: msg["params"] = params
    p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
out = []
r = rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
out.append(r["result"]["serverInfo"]["name"])
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"); p.stdin.flush()
tools = rpc(2, "tools/list")["result"]["tools"]
out.append(str(len(tools)))
out.append(str([t["annotations"]["readOnlyHint"] for t in tools if t["name"] == "health_check"][0]))
r = rpc(3, "tools/call", {"name": "site_show", "arguments": {"name": "laravel.test"}})
out.append("laravel" if not r["result"]["isError"] and r["result"]["structuredContent"]["app"] == "laravel" else "bad")
r = rpc(4, "tools/call", {"name": "reload", "arguments": {"reason": "mcp"}})
out.append("428" if r["result"]["isError"] and "confirm required" in r["result"]["content"][0]["text"] else "bad")
r = rpc(5, "tools/call", {"name": "reload", "arguments": {"confirm": True, "reason": "mcp"}})
out.append("reloaded" if not r["result"]["isError"] else "bad")
r = rpc(6, "tools/call", {"name": "site_create", "arguments": {"domain": "mcp.test", "confirm": True, "reason": "mcp"}})
out.append(",".join(n["field"] for n in r["result"]["structuredContent"]["needs"]))
out.append(str(rpc(7, "nope")["error"]["code"]))
out.append(str(len(rpc(8, "prompts/list")["result"]["prompts"])))
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
)
# A bridge whose server runs another build says so in the structured answer too, since a
# host that shows structuredContent never shows the text (2026-09-27 report).
MCPN=$(python3 - "$BIN" <<'PYT'
import json, os, socket, subprocess, sys, threading, tempfile
path = os.path.join(tempfile.mkdtemp(), "fake.sock")
srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(8)
def serve():
    while True:
        c, _ = srv.accept(); data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk: break
            data += chunk
        body = json.dumps({"version": "0.0.1-other", "peer": {"role": "admin"}, "sites": []}).encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Agensio-Version: 0.0.1-other\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        c.close()
threading.Thread(target=serve, daemon=True).start()
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "server_status", "arguments": {}}}) + "\n"); p.stdin.flush()
r = json.loads(p.stdout.readline())["result"]
p.stdin.close(); p.wait()
b = r["structuredContent"].get("bridge", {})
print(b.get("server"), "0.0.1-other" in b.get("note", ""), r["content"][0]["text"].startswith("NOTE: this MCP bridge"))
PYT
)
check "mcp: a server of another build: the note leads the text and sits in structuredContent.bridge" "0.0.1-other True True" "$MCPN"
check "mcp: initialize, tool list with annotations, calls, confirm, decisions, prompts" "agensio 51 True laravel 428 reloaded https,root,app,user -32601 2" "$mcp"
check "mcp: site_install and the upload tools are exposed with their arguments" "file url,file,version,sha256 True" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = {t["name"]: t for t in json.loads(p.stdout.readline())["result"]["tools"]}
props = tools["site_install"]["inputSchema"]["properties"]
out = [",".join(tools["upload_delete"]["inputSchema"]["required"][:1]), ",".join(k for k in ["url", "file", "version", "sha256"] if k in props)]
out.append(str(tools["upload_delete"]["annotations"]["destructiveHint"]))
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
)"
check "mcp: the site_create app options are exactly the presets the server accepts" "same" "$(python3 - "$BIN" "$ROOT/bench/tmp/control.sock" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"); p.stdin.flush()
tools = json.loads(p.stdout.readline())["result"]["tools"]
enum = set(next(t for t in tools if t["name"] == "site_create")["inputSchema"]["properties"]["app"]["enum"])
p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "presets_list", "arguments": {}}}) + "\n"); p.stdin.flush()
names = set(x["app"] for x in json.loads(p.stdout.readline())["result"]["structuredContent"]["presets"])
p.stdin.close(); p.wait()
print("same" if enum == names else "differ %s %s" % (sorted(enum), sorted(names)))
PYT
)"
check "mcp: the reload through the bridge is in the audit log" "yes" "$(grep -q 'reload (mcp): ok' bench/tmp/audit.log && echo yes)"
if ssh -o BatchMode=yes -o ConnectTimeout=2 localhost true >/dev/null 2>&1; then
  check "mcp: over ssh localhost" "agensio" "$(printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n' | ssh -o BatchMode=yes localhost "$BIN" mcp --socket "$ROOT/bench/tmp/control.sock" | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["result"]["serverInfo"]["name"])')"
else
  echo "skip mcp: over ssh localhost (no sshd on this host)"
fi
check "ctl: --help on a change command prints usage, exit 0, no confirm needed" "0 yes" "$(ctl site-update --help > bench/tmp/ctl-help.out 2>&1; echo -n "$? "; grep -q '^usage: agensio ctl' bench/tmp/ctl-help.out && echo yes)"
# Captured, then grepped: under pipefail a writer's SIGPIPE after grep -q's early exit failed this row about once in 17.
check "ctl: bare ctl and ctl --help print the command list" "yes yes" "$(o=$(ctl 2>&1); grep -q 'site-create' <<< "$o" && echo yes) $(o=$(ctl --help 2>&1); grep -q 'site-create' <<< "$o" && echo yes)"
check "ctl: a change without --yes says how to confirm" "yes" "$({ ctl reload --socket $CS 2>&1 >/dev/null || true; } | grep -q 'add --yes' && echo yes)"
check "control: socket file mode and no access-log line for it" "666 no" "$(stat -c %a $CS 2>/dev/null || stat -f %Lp $CS) $(grep -q 'v1/status' bench/tmp/access.log && echo yes || echo no)"

# ---- presets: Drupal (many entry points) and WordPress, what executes and what is refused ----
if [ -n "$FPM_PID" ]; then
  D=http://127.0.0.1:8095
  mkdir -p tests/drupal/web/.git; printf '[core]\n' > tests/drupal/web/.git/config; printf 'SECRET=1\n' > tests/drupal/web/.env; printf 'sqlite db\n' > tests/drupal/web/sites/default/files/.ht.sqlite
  no_source() { curl -sS "$1" | grep -q '<?php\|hunter2\|s3cret' && echo LEAK || echo no-source; }
  check "drupal: front controller executes" "drupal front /" "$(curl -sS $D/)"
  check "drupal: a missing path goes to the front controller" "drupal front /node/1" "$(curl -sS $D/node/1)"
  check "drupal: a second .php entry point executes, no source, text/html" "drupal second entry point ok no-source text/html" "$(curl -sS $D/admin.php) $(no_source $D/admin.php) $(curl -sSI $D/admin.php | tr -d '\r' | awk 'tolower($1)=="content-type:"{print $2}' | cut -d';' -f1)"
  check "drupal: core/install.php is an entry point and executes" "drupal install entry point ok" "$(curl -sS $D/core/install.php)"
  check "drupal: library PHP under core/lib is refused" "404 no-source" "$(code $D/core/lib/Drupal.php) $(no_source $D/core/lib/Drupal.php)"
  check "drupal: settings.php is a 404, never executed or shown" "404 no-source" "$(code $D/sites/default/settings.php) $(no_source $D/sites/default/settings.php)"
  check "drupal: PHP under files/ is refused" "404" "$(code $D/sites/default/files/x.php)"
  # An image-style derivative or an aggregate that exists serves statically; once deleted, the
  # same URL, query string included, reaches index.php, which is what regenerates it
  # (2026-09-20 report: a deleted derivative was a 404 from us for ever). A missing PHP-like
  # file below files/ stays a 404 that never reaches PHP.
  DF=tests/drupal/web/sites/default/files
  check "drupal: an existing image-style derivative and aggregate serve statically" "200 image/jpeg JPEGDATA 200 text/css" "$(curl -sSi "$D/sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-type:"{t=$2} END{printf "%s %s ", c, t}'; curl -sS "$D/sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls"; echo -n " "; curl -sSi $D/sites/default/files/css/agg.css | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-type:"{t=$2} END{printf "%s %s", c, t}' | tr -d ';')"
  # Deleted on disk; the cache revalidates an entry at most once a second, so wait that out.
  mv $DF/styles/thumb/pic.jpg bench/tmp/pic.jpg.away; mv $DF/css/agg.css bench/tmp/agg.css.away; sleep 1.2
  check "drupal: a deleted derivative and aggregate reach the front controller with the query string (itok) intact" "drupal front /sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls | drupal front /sites/default/files/css/css_abc.css?delta=0" "$(curl -sS "$D/sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls"; echo -n " | "; curl -sS "$D/sites/default/files/css/css_abc.css?delta=0")"
  check "drupal: a missing PHP-like file below files/ is still a 404 that never reaches PHP" "404 404" "$(code $D/sites/default/files/styles/evil.php) $(code $D/sites/default/files/css/x.phtml)"
  # Uploaded PHP source in every spelling: refused whatever the case, a trailing dot, an
  # editor backup; a .php.jpg is a jpg (2026-09-20 report: .PHP, .PhP and .php. were served).
  shield_check "drupal files/" $D/sites/default/files $DF
  shield_check "drupal root" $D tests/drupal/web
  printf '<?php echo "LEAK";' > $DF/ag.php.jpg
  check "drupal: a .php.jpg below files/ is a jpg" "200 image/jpeg" "$(curl -sSi $D/sites/default/files/ag.php.jpg | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-type:"{t=$2} END{printf "%s %s", c, t}')"
  rm -f $DF/ag.php.jpg
  copies_check "drupal" $D/sites/default tests/drupal/web/sites/default settings.php
  copies_check "drupal" $D/sites/default tests/drupal/web/sites/default settings.local.php
  copies_check "drupal" $D/sites/default tests/drupal/web/sites/default services.yml
  check "drupal: a copy of settings.php in another directory is refused by its .bak ending" "404" "$(printf 'x' > $DF/settings.php.bak; code $D/sites/default/files/settings.php.bak; rm -f $DF/settings.php.bak)"
  mv bench/tmp/pic.jpg.away $DF/styles/thumb/pic.jpg; mv bench/tmp/agg.css.away $DF/css/agg.css
  check "drupal: restored, the derivative serves statically again" "200 JPEGDATA" "$(curl -sS -o /dev/null -w '%{http_code} ' "$D/sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls"; curl -sS "$D/sites/default/files/styles/thumb/pic.jpg?itok=S02fzuls")"
  check "drupal: the presets catalogue says which directory regenerates on a miss" "/sites/default/files/" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/presets | python3 -c 'import json,sys; p={x["app"]:x for x in json.load(sys.stdin)["presets"]}; print(p["drupal"]["missing_reaches_front_controller"][0], end=""); assert p["wordpress"]["missing_reaches_front_controller"] == []')"
  check "drupal: .ht.sqlite, .htaccess, .env, .git/config are 404" "404 404 404 404" "$(code $D/sites/default/files/.ht.sqlite) $(code $D/.htaccess) $(code $D/.env) $(code $D/.git/config)"
  check "drupal: a .sqlite dump and composer files are refused" "404 404" "$(code $D/data.sqlite) $(code $D/composer.json)"
  check "drupal: plain static files still serve" "public readme" "$(curl -sS $D/README.txt)"
  patterns_check drupal $D drupal.test
  check "drupal: a missing .php is a 404 before php-fpm" "404" "$(code $D/nothere.php)"
  # Drupal's own .htaccess (10.5 and 11, core/assets/scaffold/files/htaccess): PHP runs only
  # directly under the root (autoload.php excepted), directly under /core/, and in its named
  # front controllers; any other .php below a directory is refused, and its FilesMatch
  # protects .sh, package.json, package-lock.json and yarn.lock (2026-10-07).
  check "drupal: PHP below a module directory is refused and never runs; core's own entry points and statistics.php run; PATH_INFO after a root script still runs" "404 no-source drupal rebuild entry point ok drupal statistics front controller ok drupal front /index.php/extra" "$(code $D/modules/custom/demo/evil.php) $(no_source $D/modules/custom/demo/evil.php) $(curl -sS $D/core/rebuild.php) $(curl -sS $D/core/modules/statistics/statistics.php) $(curl -sS $D/index.php/extra)"
  docs_check drupal $D tests/drupal/web
  # vendor/ is never answered (alpha.163): Drupal's vendor/.htaccess denies it whole; it was served as a
  # directory of assets, composer/installed.json among them.
  mkdir -p tests/drupal/web/vendor/composer; printf '{"packages":["VENDOR-CANARY"]}' > tests/drupal/web/vendor/composer/installed.json; printf 'x' > tests/drupal/web/vendor/a.css
  check "drupal: vendor/ below the served root is 404 whole, the directory and its bare name too; nothing of it leaked" "404 404 404 404 0" \
    "$(code $D/vendor/composer/installed.json) $(code $D/vendor/a.css) $(code $D/vendor/) $(code $D/vendor) $(curl -sS $D/vendor/composer/installed.json | grep -c VENDOR-CANARY)"
  rm -rf tests/drupal/web/vendor
  check "drupal: autoload.php, package.json, yarn.lock and a .sh script are 404, as Drupal's .htaccess refuses them" "404 no-source 404 404 404" "$(code $D/autoload.php) $(no_source $D/autoload.php) $(code $D/package.json) $(code $D/yarn.lock) $(code $D/deploy.sh)"
  W=http://127.0.0.1:8096
  check "wordpress: front controller and pretty permalink" "wordpress front / wordpress front /hello-world/" "$(curl -sS $W/) $(curl -sS $W/hello-world/)"
  check "wordpress: wp-login.php executes, no source" "wp-login ok no-source" "$(curl -sS $W/wp-login.php) $(no_source $W/wp-login.php)"
  check "wordpress: every real entry point executes (xmlrpc, cron, admin-ajax, comments, signup, activate, trackback)" "7 0" "$(for f in xmlrpc.php wp-cron.php wp-admin/admin-ajax.php wp-comments-post.php wp-signup.php wp-activate.php wp-trackback.php; do curl -sS $W/$f; echo; done | grep -c 'entry ok') $(for f in xmlrpc.php wp-cron.php wp-admin/admin-ajax.php wp-comments-post.php wp-signup.php wp-activate.php wp-trackback.php; do curl -sS $W/$f; done | grep -c '<?php')"
  check "wordpress: wp-config.php is a 404, never shown" "404 no-source" "$(code $W/wp-config.php) $(no_source $W/wp-config.php)"
  # With path info too (2026-10-22): before, /wp-content/db.php/x missed the exact location that
  # refuses the drop-in and the .php suffix location ran it.
  check "wordpress: wp-config.php and a drop-in with path info are 404 and never run" "404 404 no-run" "$(code $W/wp-config.php/x) $(code $W/wp-content/db.php/x) $(curl -sS $W/wp-content/db.php/x | grep -q 'drop-in ran' && echo RAN || echo no-run)"
  check "wordpress: readme.html and license.txt (the version fingerprint) are 404 although present" "404 404 yes" "$(code $W/readme.html) $(code $W/license.txt) $([ -f tests/wordpress/readme.html ] && echo yes)"
  check "wordpress: the wp-content drop-ins (db.php, advanced-cache.php, object-cache.php) are 404, never executed; the SQLite file is hidden" "404 404 404 404 no" "$(code $W/wp-content/db.php) $(code $W/wp-content/advanced-cache.php) $(code $W/wp-content/object-cache.php) $(code $W/wp-content/database/.ht.sqlite) $(curl -sS $W/wp-content/db.php | grep -q 'drop-in ran' && echo yes || echo no)"
  check "wordpress: PHP under uploads and wp-includes refused, assets served" "404 404 200" "$(code $W/wp-content/uploads/shell.php) $(code $W/wp-includes/x.php) $(code $W/wp-includes/wp.js)"
  patterns_check wordpress $W wp.test
  mkdir -p tests/wordpress/docs; for f in dump.sql x.php.bak; do printf 'DOCS-CANARY' > tests/wordpress/docs/$f; done; printf 'doc' > tests/wordpress/docs/a.txt
  check "wordpress: below a location the site wrote the preset's refusals hold, its other files are served; an application behind the site gets no refused ending either (502: forwarded)" "404 404 200 404 502" \
    "$(code $W/docs/dump.sql) $(code $W/docs/x.php.bak) $(code $W/docs/a.txt) $(code $W/api/report.sql) $(code $W/api/report)"
  rm -rf tests/wordpress/docs
  # An ending names files: what follows a script that runs is the script's own (RFC 3875 4.1.5), Moodle's
  # /pluginfile.php/5/dump.sql say; a directory's pattern judges that part too.
  check "wordpress: a refused ending in a script's path info reaches the script, the site's own pattern as the preset's; the file of that name is 404, and /held/ after a script too" \
    "wordpress front /index.php/5/dump.sql wordpress front /index.php/x.yaml 404 404 404" \
    "$(curl -sS $W/index.php/5/dump.sql) $(curl -sS $W/index.php/x.yaml) $(code $W/dump.sql) $(code $W/x.yaml) $(code $W/index.php/held/x)"
  check "wordpress: path-check names the pattern and whose it is" "refused *.sql preset:wordpress refused *.yaml site" \
    "$(for p in /docs/dump.sql /x.yaml; do curl -sS --unix-socket bench/tmp/control.sock "http://control/v1/sites/wp.test/path?path=$p" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["decision"], d.get("refused_by"), d.get("refused_from"), end=" ")'; done | sed 's/ $//')"
  # The uploads shield holds below a location the site wrote there too (alpha.161, the alpha.160
  # report's F2): before, the .php location ran an uploaded script there.
  mkdir -p tests/wordpress/wp-content/uploads/pub
  printf '<?php echo "uploaded script ran";' > tests/wordpress/wp-content/uploads/pub/shell.php; printf 'img' > tests/wordpress/wp-content/uploads/pub/a.jpg
  check "wordpress: a location written below uploads/ runs no PHP; its files are served" "404 no-run 200 img" \
    "$(code $W/wp-content/uploads/pub/shell.php) $(curl -sS $W/wp-content/uploads/pub/shell.php | grep -q 'uploaded script ran' && echo RAN || echo no-run) $(code $W/wp-content/uploads/pub/a.jpg) $(curl -sS $W/wp-content/uploads/pub/a.jpg)"
  rm -rf tests/wordpress/wp-content/uploads/pub
  # A directory never served is a refuse pattern (a prefix location with handler = "deny" until
  # alpha.165, below which a script ran before alpha.161).
  mkdir -p tests/wordpress/wp-content/private
  printf '<?php echo "private script ran";' > tests/wordpress/wp-content/private/x.php; printf 'txt' > tests/wordpress/wp-content/private/a.txt
  check "wordpress: a refused directory answers 404 for a script below it too, which never runs" "404 no-run 404" \
    "$(code $W/wp-content/private/x.php) $(curl -sS $W/wp-content/private/x.php | grep -q 'private script ran' && echo RAN || echo no-run) $(code $W/wp-content/private/a.txt)"
  # Whatever the method (alpha.163): a refused path is 404 whatever exists, so a POST is a 404 as a GET
  # is (RFC 9110 15.5.5). It was a 405, which told a scanner the path is there and which the scan jail
  # does not count.
  check "wordpress: a POST or a DELETE to a refused path, a directory's or a file's, is 404 as a GET is" "404 404 404" \
    "$(code -X POST -d x=1 $W/wp-content/private/a.txt) $(code -X POST -d x=1 $W/wp-config.php) $(code -X DELETE $W/wp-config.php)"
  rm -rf tests/wordpress/wp-content/private
  # WordPress's hardening guide (developer.wordpress.org/advanced-administration/security/hardening):
  # wp-admin/includes/ and wp-includes/theme-compat/ are refused outright (2026-10-07).
  check "wordpress: wp-admin/includes/ and wp-includes/theme-compat/ are 404 and never run, as WordPress's hardening guide refuses them" "404 no-source 404 no-source" "$(code $W/wp-admin/includes/file.php) $(no_source $W/wp-admin/includes/file.php) $(code $W/wp-includes/theme-compat/header.php) $(no_source $W/wp-includes/theme-compat/header.php)"
  shield_check "wordpress uploads/" $W/wp-content/uploads tests/wordpress/wp-content/uploads
  shield_check "wordpress wp-includes/" $W/wp-includes tests/wordpress/wp-includes
  shield_check "wordpress root" $W tests/wordpress
  copies_check "wordpress" $W tests/wordpress wp-config.php
  check "wordpress: readme.html.bak and license.txt~ are refused; /readme and /license stay permalinks" "404 404 wordpress front /readme/ wordpress front /license-agreement/" "$(printf 'v' > tests/wordpress/readme.html.bak; printf 'v' > 'tests/wordpress/license.txt~'; code $W/readme.html.bak; echo -n ' '; code "$W/license.txt~"; rm -f tests/wordpress/readme.html.bak 'tests/wordpress/license.txt~'; echo -n ' '; curl -sS $W/readme/; echo -n ' '; curl -sS $W/license-agreement/)"
  check "wordpress: a refused ending is refused in any case" "404" "$(printf 'x' > tests/wordpress/WP-CONFIG.PHP.BAK; code $W/WP-CONFIG.PHP.BAK; rm -f tests/wordpress/WP-CONFIG.PHP.BAK)"
  check "wordpress: the presets catalogue names the copies of wp-config.php it never serves" "/wp-config.txt /wp-config.old /wp-config.php.txt /wp-config.php.old" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/presets | python3 -c 'import json,sys; p={x["app"]:x for x in json.load(sys.stdin)["presets"]}; print(" ".join(n for n in p["wordpress"]["refuse"] if n.startswith("/wp-config.") and n != "/wp-config.php"), end="")')"
  rm -rf tests/drupal/web/.git tests/drupal/web/.env tests/drupal/web/sites/default/files/.ht.sqlite
  check "wordpress: wp-content/debug.log and a dump at the root are 404 (.log and .sql are refused on every preset since alpha.20)" "404 404" "$(printf 'x' > tests/wordpress/wp-content/debug.log; printf 'x' > tests/wordpress/dump.sql; code $W/wp-content/debug.log; echo -n ' '; code $W/dump.sql; rm -f tests/wordpress/wp-content/debug.log tests/wordpress/dump.sql)"

  # ---- Grav through its preset (2026-09-23 live report: on the borrowed drupal preset, logs/grav.log
  # named the backup archive under backup/ and both were served, admin account and salt inside) ----
  G=http://127.0.0.1:8098; M=http://127.0.0.1:8093
  ctype() { curl -sSi "$1" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-type:"{t=$2} END{printf "%s %s", c, t}' | tr -d ';'; }
  check "grav: the front controller executes; a missing page reaches it" "grav front / grav front /blog/post" "$(curl -sS $G/) $(curl -sS $G/blog/post)"
  check "grav: only index.php runs; another .php is 404, never source" "404 no-source" "$(code $G/other.php) $(no_source $G/other.php)"
  docs_check grav $G tests/grav
  check "grav: logs/, backup/, cache/, bin/, tests/ and tmp/ are never answered, whatever they hold" "404 404 404 404 404 404" "$(code $G/logs/grav.log) $(code $G/backup/default_site_backup--20260923-101010.zip) $(code $G/cache/x.txt) $(code $G/bin/grav) $(code $G/tests/x.txt) $(code $G/tmp/x.txt)"
  check "grav: a jpg or css below those names is 404 too (a directory refusal, not an ending) and the directories themselves" "404 404 404 404" "$(printf 'x' > tests/grav/backup/pic.jpg; printf 'x' > tests/grav/logs/style.css; code $G/backup/pic.jpg; echo -n ' '; code $G/logs/style.css; rm -f tests/grav/backup/pic.jpg tests/grav/logs/style.css; echo -n ' '; code $G/backup/; echo -n ' '; code $G/logs)"
  check "grav: user/ serves images, css and js; pages, accounts and configuration are 404" "200 image/jpeg 200 text/css 404 404 404 404" "$(ctype $G/user/pages/01.home/pic.jpg) $(ctype $G/user/themes/quark/css/theme.css) $(code $G/user/pages/01.home/default.md) $(code $G/user/accounts/admin.yaml) $(code $G/user/config/system.yaml) $(code $G/user/config/security.yaml)"
  check "grav: none of the private files under user/ leaked a byte" "0" "$(curl -sS $G/user/accounts/admin.yaml $G/user/config/security.yaml $G/user/config/system.yaml $G/user/pages/01.home/default.md $G/user/env/example.com/config/system.yaml $G/user/data/flex/objects/x.json $G/user/accounts/admin/user.yaml | grep -c 'CANARY\|hashed_password\|Draft\|alias')"
  # Grav's user-folder-exposure guidance (learn.getgrav.org/2/security/user-folder-exposure): avatars alone under
  # user/accounts, public media alone under user/data, user/config whole, no scripts in the public caches.
  check "grav: user/accounts/ answers avatar images and nothing else; user/data/ public media and nothing else, directories included" "200 image/png 404 404 200 application/pdf 200 image/jpeg 404 404" "$(ctype $G/user/accounts/avatars/admin.png) $(code $G/user/accounts/avatars/admin.svg) $(code $G/user/accounts/admin/user.yaml) $(ctype $G/user/data/uploads/doc.pdf) $(ctype $G/user/data/uploads/photo.jpg) $(code $G/user/data/flex/objects/x.json) $(code $G/user/data/uploads/)"
  check "grav: user/config/ and webserver-configs/ are never answered whatever the ending; the root's other markdown files are 404" "404 404 404 404 404" "$(code $G/user/config/site.css) $(code $G/webserver-configs/nginx.conf) $(code $G/CONTRIBUTING.md) $(code $G/CODE_OF_CONDUCT.md) $(code $G/SECURITY.md)"
  # A site of a multisite (user/env/<host>/): its theme and page media are served as user/'s are; its config/, accounts/
  # and data/ are never answered. Until alpha.165 user/env/ was refused whole and such a site had no css and no images.
  GE=$G/user/env/example.com
  check "grav: a multisite's site below user/env/ gets its theme's css and its pages' images, never their source" "200 text/css 200 image/jpeg 404 404 no-source" \
    "$(ctype $GE/themes/quark/css/theme.css) $(ctype $GE/pages/01.home/pic.jpg) $(code $GE/pages/01.home/default.md) $(code $GE/themes/quark/quark.php) $(no_source $GE/themes/quark/quark.php)"
  check "grav: config/, accounts/ and data/ of such a site are 404 whatever they hold, in any case" "404 404 404 404 404" \
    "$(code $GE/config/system.yaml) $(code $GE/config/site.css) $(code $GE/accounts/admin.png) $(code $GE/data/uploads/doc.pdf) $(code $GE/DATA/uploads/token)"
  check "grav: images/ and assets/ serve their files, never scripts; a missing derivative reaches the front controller" "200 image/jpeg 404 200 text/css 404 grav front /images/missing.jpg" "$(ctype $G/images/pic.jpg) $(code $G/images/x.sh) $(ctype $G/assets/x.css) $(code $G/assets/x.py) $(curl -sS $G/images/missing.jpg)"
  shield_check "grav user/accounts/" $G/user/accounts/avatars tests/grav/user/accounts/avatars
  shield_check "grav user/data/" $G/user/data/uploads tests/grav/user/data/uploads
  check "grav: system/ and vendor/ serve assets only" "200 text/css 404 no-source 404 404 404" "$(ctype $G/system/assets/x.css) $(code $G/system/defines.php) $(no_source $G/system/defines.php) $(code $G/system/config/system.yaml) $(code $G/system/templates/x.html.twig) $(code $G/vendor/autoload.php)"
  check "grav: the version fingerprints and composer files are 404 although present" "404 404 404 404 yes" "$(code $G/LICENSE.txt) $(code $G/composer.json) $(code $G/README.md) $(code $G/CHANGELOG.md) $([ -f tests/grav/README.md ] && [ -f tests/grav/LICENSE.txt ] && echo yes)"
  shield_check "grav user/" $G/user/pages/01.home tests/grav/user/pages/01.home
  shield_check "grav system/" $G/system/assets tests/grav/system/assets
  shield_check "grav root" $G tests/grav
  # A location the site wrote below a shield (the fixture's /user/themes/, a cache rule's rendering) keeps the
  # shield's refusals (the alpha.119 report: a cache on Grav's user/themes/ served blueprints.yaml, README.md and
  # the twig templates with a week's public lifetime, since the longest prefix carried only the PHP endings).
  THEMED="blueprints.yaml quark.yml README.md composer.json build.sh templates/default.html.twig"
  mkdir -p tests/grav/user/themes/quark/templates; for f in $THEMED; do printf 'THEMESECRET' > "tests/grav/user/themes/quark/$f"; done
  check "grav: a location below user/ (a cache rule's rendering) keeps the shield's refusals: yaml, yml, md, json, sh and twig 404, css served with its header, nothing leaked" "404 404 404 404 404 404 200 public, max-age=604800 0" \
    "$(for f in $THEMED; do code $G/user/themes/quark/$f; echo -n ' '; done)$(curl -sS -D - -o /dev/null $G/user/themes/quark/css/theme.css | tr -d '\r' | sed -n 's/^HTTP\/1.1 \([0-9]*\).*/\1/p; s/^Cache-Control: //p' | tr '\n' ' ')$(for f in $THEMED; do curl -sS $G/user/themes/quark/$f; done | grep -c THEMESECRET)"
  for f in $THEMED; do rm -f "tests/grav/user/themes/quark/$f"; done; rmdir tests/grav/user/themes/quark/templates
  patterns_check grav $G grav.test
  check "drupal preset on grav files (the report): the backup archive is served, the log is not (an ending every preset refuses now), the accounts are (Drupal refuses .yaml)" "200 404 404" "$(code $M/backup/default_site_backup--20260923-101010.zip) $(code $M/logs/grav.log) $(code $M/user/accounts/admin.yaml)"
  check "health: preset_mismatch names the site whose files are another application's, with the marker and the app to set; sites on their own preset are not named" "gravmis.test yes yes" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/health | python3 -c '
import json,sys
f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="preset_mismatch"]
print(",".join(sorted(x["site"] for x in f)), "yes" if len(f)==1 and f[0]["severity"]=="warn" and "look like grav (bin/grav and system/defines.php), but app = \"drupal\"" in f[0]["message"] else f, "yes" if f and f[0]["fix"].startswith("set app = \"grav\" (site-update gravmis.test with app: grav") else "no")')"
  # drupal.test's tests/drupal/web/data.sqlite (the fixture of the check that the preset refuses it) is a
  # database file under the root: named too since the dump endings grew, as information since files are
  # judged by what a request gets (the preset refuses it); gravmis.test's backup is served, a warning.
  check "health: archives_in_root names the archive under a served tree with its size and its path as served, a database file too; a directory the preset never answers is not searched" "drupal.test,gravmis.test 1 yes yes yes" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/health | python3 -c '
import json,sys
f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="archives_in_root"]
g=[x for x in f if x["site"]=="gravmis.test"]; d=[x for x in f if x["site"]=="drupal.test"]
print(",".join(sorted(x["site"] for x in f)), g[0]["message"].split(" ")[0] if g else "-", "yes" if g and "tests/grav/backup/default_site_backup--20260923-101010.zip (served as /backup/default_site_backup--20260923-101010.zip, 0 KB)" in g[0]["message"] else g, "yes" if g and g[0]["fix"].startswith("ask the owner what each file is") and g[0]["severity"]=="warn" else "no", "yes" if d and "(served as /data.sqlite," in d[0]["message"] and d[0]["severity"]=="info" and "not served today" in d[0]["message"] else d)')"
  check "control: site-create on a directory holding another application warns, names the marker and the app to use" "yes" "$(cpost /v1/sites "{\"domain\":\"gravwarn.test\",\"https\":\"none\",\"user\":null,\"app\":\"wordpress\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/tests/grav\",\"listen_plain\":\"127.0.0.1:8093\",\"dry_run\":true,\"confirm\":true}" > /dev/null; grep -q '"warnings":\["the files under [^"]*tests/grav look like grav (bin/grav and system/defines.php), not wordpress: the wordpress preset.s refusals do not fit them (health reports it as preset_mismatch); use app: grav"' bench/tmp/ctl-reply.json && echo yes || cat bench/tmp/ctl-reply.json)"
  # The applications agensio runs too (0.1.0-alpha.156, the alpha.154 trial): a static site over a Django
  # project serves its source and settings as files; a PHP project served from its public/ that keeps a
  # package.json for its frontend is no Node application (the note said "use app: node" before).
  rm -rf bench/tmp/mismatch
  mkdir -p bench/tmp/mismatch/dj bench/tmp/mismatch/front/public
  printf '#!/usr/bin/env python\n' > bench/tmp/mismatch/dj/manage.py
  printf '{}\n' > bench/tmp/mismatch/front/package.json
  printf '<?php echo "front";\n' > bench/tmp/mismatch/front/public/index.php
  mismatch_note() { python3 -c 'import json,sys; w=[x for x in json.load(open("bench/tmp/ctl-reply.json")).get("warnings",[]) if " look like " in x]; print(w[0] if w else "none")'; }
  check "control: site-create of a static site over a Django project warns that its files are served as they stand; a PHP project served from public/ with a package.json gets no note" \
    "the files under $ROOT/bench/tmp/mismatch/dj look like django (manage.py), not static: the static preset does not run it, and serves the project's own files as they stand (its source, its settings, a database beside them), which the django preset keeps from visitors (health reports it as preset_mismatch); use app: django|none" \
    "$(cpost /v1/sites "{\"domain\":\"djwarn.test\",\"https\":\"none\",\"user\":null,\"app\":\"static\",\"root\":\"$ROOT/bench/tmp/mismatch/dj\",\"listen_plain\":\"127.0.0.1:8093\",\"dry_run\":true,\"confirm\":true}" > /dev/null; mismatch_note)|$(cpost /v1/sites "{\"domain\":\"frontwarn.test\",\"https\":\"none\",\"user\":null,\"app\":\"php\",\"php_socket\":\"unix:$ROOT/bench/tmp/php/fpm.sock\",\"root\":\"$ROOT/bench/tmp/mismatch/front\",\"served_dir\":\"public\",\"listen_plain\":\"127.0.0.1:8093\",\"dry_run\":true,\"confirm\":true}" > /dev/null; mismatch_note)"
  rm -rf bench/tmp/mismatch
  # A directory's index file is one the site would answer by name (alpha.53 report: on the drupal
  # preset /sub/ served sub/index.php as source while /sub/index.php was 404). Since alpha.55 an
  # index the site refuses by name is passed over as if it were missing, so try_files goes on to
  # the front controller, which answers the path (TYPO3's /typo3/ is its backend, alpha.54
  # report). Every preset with a script rule, twice so a cached answer is held too: the
  # application answers the directory, the refused file is 404 by name, never a byte of its
  # source, never run; on WordPress, where every .php runs, it runs.
  idx_check() {  # url-of-the-directory directory-on-disk
    mkdir -p "$2"; printf '<?php echo "INDEX-RAN"; $db_password = "SECRET-CANARY-7731";' > "$2/index.php"
    local bodies="$(curl -sS "$1/" "$1/index.php")"
    local out="$(code "$1/") $(code "$1/") $(code "$1/index.php") $(grep -q 'SECRET-CANARY' <<< "$bodies" && echo LEAK || echo no-source) $(grep -q 'INDEX-RAN' <<< "$bodies" && echo ran || echo not-run)"
    rm -f "$2/index.php"; rmdir "$2" 2>/dev/null
    echo "$out"
  }
  check "presets: a directory whose index.php the preset refuses by name is answered by the front controller, the file 404 by name, never shown, never run (drupal /sub/, /modules/m/, /core/x/; laravel; grav; grav files on drupal)" \
    "200 200 404 no-source not-run|200 200 404 no-source not-run|200 200 404 no-source not-run|200 200 404 no-source not-run|200 200 404 no-source not-run|200 200 404 no-source not-run" \
    "$(idx_check $D/sub tests/drupal/web/sub)|$(idx_check $D/modules/m tests/drupal/web/modules/m)|$(idx_check $D/core/x tests/drupal/web/core/x)|$(idx_check http://127.0.0.1:8090/sub tests/laravel/public/sub)|$(idx_check $G/sub tests/grav/sub)|$(idx_check $M/sub2 tests/grav/sub2)"
  check "presets: the front controller is what answers a directory whose index is refused, with the path asked for (drupal, laravel)" "drupal front /modules/m/|laravel /sub/ /index.php -" "$(mkdir -p tests/drupal/web/modules/m tests/laravel/public/sub; printf '<?php echo "INDEX-RAN";' | tee tests/drupal/web/modules/m/index.php > tests/laravel/public/sub/index.php; curl -sS $D/modules/m/; echo -n '|'; curl -sS http://127.0.0.1:8090/sub/; rm -rf tests/drupal/web/modules/m tests/laravel/public/sub)"
  check "presets: on wordpress, where every .php runs, a directory's index.php runs as the index and by name, never source" "200 200 200 no-source ran" "$(idx_check $W/sub tests/wordpress/sub)"
fi

# ---- kept origin connections are closed after idle_timeout (1 s on proxy.test) by the pool tick ----
if [ -n "$UP_PID" ] && [ -r /proc/net/tcp ]; then
est9107() {  # established connections of the server to 127.0.0.1:9107, from /proc
  python3 - "$PID" <<'PY'
import os, sys
pid = sys.argv[1]; inodes = set()
for fd in os.listdir(f"/proc/{pid}/fd"):
    try: l = os.readlink(f"/proc/{pid}/fd/{fd}")
    except OSError: continue
    if l.startswith("socket:["): inodes.add(l[8:-1])
n = 0
for line in open("/proc/net/tcp").read().splitlines()[1:]:
    f = line.split()
    if f[2].endswith(":2393") and f[3] == "01" and f[9] in inodes: n += 1
print(n)
PY
}
curl -sS -o /dev/null http://127.0.0.1:8091/api/json; c1=$(est9107); sleep 1.6; c2=$(est9107)
check "proxy: a kept origin connection is closed after idle_timeout (1 s) by the pool tick, none left open" "yes 0" "$([ "$c1" -ge 1 ] && echo yes || echo "$c1") $c2"
check "proxy: the next request opens a fresh one and is answered" "200" "$(code http://127.0.0.1:8091/api/json)"
fi

# ---- Pre-compressed twins (alpha.21, HttpArena): name.br / name.gz beside a file are served to a client that takes them ----
P=bench/www; printf 'x%.0s' $(seq 1 2000) > $P/comp.css; printf 'BR-TWIN-%.0s' $(seq 1 40) > $P/comp.css.br; printf 'GZ-TWIN-%.0s' $(seq 1 50) > $P/comp.css.gz
touch -d '-1 minute' $P/comp.css $P/comp.css.br $P/comp.css.gz  # a build done before it is served (a file still being written is not cached, alpha.110)
BRSUM=$(sum < $P/comp.css.br); GZSUM=$(sum < $P/comp.css.gz); IDSUM=$(sum < $P/comp.css)
hdrs() { curl -sS -D - -o /dev/null "$@" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-encoding:"{e=$2} tolower($1)=="vary:"{v=$2} tolower($1)=="content-length:"{l=$2} END{printf "%s %s %s %s", c, e?e:"-", v?v:"-", l}'; }
for base in http://127.0.0.1:8080 https://127.0.0.1:8443; do
  p="twins-${base%%:*}"; K=""; [ "${base%%:*}" = https ] && K="-k"
  check "$p: br wins over gzip by q; Content-Encoding, Vary and the twin's length and bytes" "200 br Accept-Encoding 320 $BRSUM" "$(hdrs $K -H 'Accept-Encoding: br;q=1, gzip;q=0.8' $base/comp.css) $(curl -sS $K -H 'Accept-Encoding: br;q=1, gzip;q=0.8' $base/comp.css | sum)"
  check "$p: gzip alone gets the .gz twin" "200 gzip Accept-Encoding 400 $GZSUM" "$(hdrs $K -H 'Accept-Encoding: gzip' $base/comp.css) $(curl -sS $K -H 'Accept-Encoding: gzip' $base/comp.css | sum)"
  check "$p: no Accept-Encoding gets the file, with Vary so caches keep the representations apart" "200 - Accept-Encoding 2000 $IDSUM" "$(hdrs $K $base/comp.css) $(curl -sS $K $base/comp.css | sum)"
  check "$p: q=0 refuses a twin; identity and unknown codings get the file" "gzip - -" "$(hdrs $K -H 'Accept-Encoding: br;q=0, gzip' $base/comp.css | cut -d' ' -f2) $(hdrs $K -H 'Accept-Encoding: identity' $base/comp.css | cut -d' ' -f2) $(hdrs $K -H 'Accept-Encoding: deflate, zstd' $base/comp.css | cut -d' ' -f2)"
  check "$p: HEAD declares the twin without a body" "200 br Accept-Encoding 320 0" "$(hdrs $K -I -H 'Accept-Encoding: br' $base/comp.css) $(curl -sS $K -I -H 'Accept-Encoding: br' -o /dev/null -w '%{size_download}' $base/comp.css)"
  BRET=$(curl -sS $K -I -H 'Accept-Encoding: br' $base/comp.css | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}'); IDET=$(curl -sS $K -I $base/comp.css | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')
  check "$p: each representation has its own ETag: 304 against the twin's, 200 against the file's" "yes 304 200" "$([ -n "$BRET" ] && [ "$BRET" != "$IDET" ] && echo yes) $(code $K -H 'Accept-Encoding: br' -H "If-None-Match: $BRET" $base/comp.css) $(code $K -H 'Accept-Encoding: br' -H "If-None-Match: $IDET" $base/comp.css)"
  check "$p: a Range on the twin is a slice of the compressed bytes and keeps Content-Encoding" "206 br 10 bytes 0-9/320 $(head -c 10 $P/comp.css.br | sum)" "$(curl -sS $K -D - -o /dev/null -r 0-9 -H 'Accept-Encoding: br' $base/comp.css | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-encoding:"{e=$2} tolower($1)=="content-length:"{l=$2} tolower($1)=="content-range:"{r=$2" "$3} END{printf "%s %s %s %s", c, e, l, r}') $(curl -sS $K -r 0-9 -H 'Accept-Encoding: br' $base/comp.css | sum)"
done
# The same twin over HTTP/3, while the files exist (the QPACK section carries content-encoding and vary).
if [ "$H3" = 1 ] && curl -V 2>/dev/null | grep -q HTTP3; then
  # vary's value is a field name, case-insensitive (RFC 9110 12.5.5): over h3 it is the QPACK static pair "vary: accept-encoding", one byte.
  check "h3 twins: the QPACK section carries content-encoding and vary; the body is the twin" "200 br accept-encoding 320 $BRSUM" "$(command curl -sSk --http3-only -D - -o /dev/null -H 'accept-encoding: br' https://127.0.0.1:8443/comp.css | tr -d '\r' | awk 'NR==1{c=$2} $1=="content-encoding:"{e=$2} $1=="vary:"{v=tolower($2)} $1=="content-length:"{l=$2} END{printf "%s %s %s %s", c, e, v, l}') $(command curl -sSk --http3-only -H 'accept-encoding: br' https://127.0.0.1:8443/comp.css | sum)"
fi
check "twins h2: the HPACK block carries content-encoding and vary; the body is the twin" "200 br Accept-Encoding 320 $BRSUM" "$(command curl -sSk --http2 -D - -o /dev/null -H 'accept-encoding: br' https://127.0.0.1:8443/comp.css | tr -d '\r' | awk 'NR==1{c=$2} $1=="content-encoding:"{e=$2} $1=="vary:"{v=$2} $1=="content-length:"{l=$2} END{printf "%s %s %s %s", c, e, v, l}') $(command curl -sSk --http2 -H 'accept-encoding: br' https://127.0.0.1:8443/comp.css | sum)"
printf 'BR-NEW-%.0s' $(seq 1 30) > $P/comp.css.br; sleep 2.2
check "twins: a replaced twin is served once it has settled (2 s), within the revalidation interval" "210 $(sum < $P/comp.css.br)" "$(curl -sS -H 'Accept-Encoding: br' -o /dev/null -w '%{size_download}' http://127.0.0.1:8080/comp.css) $(curl -sS -H 'Accept-Encoding: br' http://127.0.0.1:8080/comp.css | sum)"
touch -d '2020-01-01' $P/comp.css.br; sleep 1.2
check "twins: a twin older than the file is a build not redone and is ignored; the other twin still serves" "- gzip" "$(hdrs -H 'Accept-Encoding: br' http://127.0.0.1:8080/comp.css | cut -d' ' -f2) $(hdrs -H 'Accept-Encoding: br, gzip' http://127.0.0.1:8080/comp.css | cut -d' ' -f2)"
rm -f $P/comp.css.br $P/comp.css.gz; sleep 1.2
check "twins: with both twins gone the file is served without Vary" "200 - - 2000" "$(hdrs -H 'Accept-Encoding: br, gzip' http://127.0.0.1:8080/comp.css)"
rm -f $P/comp.css

# ---- Per-site protocols: a TLS listener kept at HTTP/1.1 while the server offers h2 ----
check "protocols: a site with protocols = [\"h1\"] offers no h2 through ALPN; curl --http2 gets HTTP/1.1" "1.1 200 http/1.1" "$(command curl -sSk --http2 -H 'Host: b.test' -o /dev/null -w '%{http_version} %{http_code}' https://127.0.0.1:8447/) $(echo | openssl s_client -connect 127.0.0.1:8447 -alpn h2,http/1.1 2>/dev/null | grep -m1 '^ALPN protocol:' | sed 's/.*: //')"
check "protocols: status names each listener's own protocols" "h1 | h2,h1$H3STATUS | h2c,h1" "$(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin); ls={l["address"]:",".join(l["protocols"]) for l in d["listeners"]}; print(ls["127.0.0.1:8447"], "|", ls["127.0.0.1:8443"], "|", ls["127.0.0.1:8080"])')"
check "protocols: -t refuses two sites on one address with different lists (on a plain address, h2c: a plain listener speaks nothing else)" "yes" "$(printf '[server]\nprotocols = ["h2c", "h1"]\n[[site]]\nlisten = ["127.0.0.1:18090"]\nroot = "%s/bench/www"\n[[site]]\nserver_name = ["b"]\nlisten = ["127.0.0.1:18090"]\nroot = "%s/bench/www"\nprotocols = ["h1"]\n' "$ROOT" "$ROOT" > bench/tmp/proto-bad.toml; out=$("$BIN" -t -c bench/tmp/proto-bad.toml 2>&1); echo "$out" | grep -q 'list different protocols' && echo yes || echo "$out" | head -c 300)"

# ---- The HttpArena benchmark handler (build option; the arena's validator is the full contract) ----
if [ "$ARENA" = 1 ]; then
  A=http://127.0.0.1:8083
  check "arena: baseline sums the query's values; POST adds the body, with Content-Length and chunked" "55 102 75 75 text/plain" "$(curl -sS "$A/baseline11?a=13&b=42") $(curl -sS "$A/baseline2?a=-5&b=7&c=100") $(curl -sS -X POST -d 20 "$A/baseline11?a=13&b=42") $(curl -sS -X POST -H 'Transfer-Encoding: chunked' -d 20 "$A/baseline11?a=13&b=42") $(curl -sSI "$A/baseline11?a=1&b=1" | tr -d '\r' | awk 'tolower($1)=="content-type:"{print $2}')"
  check "arena: a body split across writes and a lower-cased content-length still sum" "75 75" "$(printf 'POST /baseline11?a=13&b=42 HTTP/1.1\r\nHost: l\r\ncontent-length: 2\r\nConnection: close\r\n\r\n2' > bench/tmp/arena-post.txt; { cat bench/tmp/arena-post.txt; sleep 0.2; printf '0'; } | ncq 127.0.0.1 8083 | tail -c 2; echo -n ' '; printf 'POST /baseline11?a=13&b=42 HTTP/1.1\r\nHost: l\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n20\r\n0\r\n\r\n' | ncq 127.0.0.1 8083 | tail -c 2)"
  check "arena: /json/{count}?m= renders the first count items with total = price * quantity * m, and count" "2 True True application/json" "$(curl -sS "$A/json/2?m=3" | python3 -c '
import json,sys
src=json.load(open("bench/tmp/arena-dataset.json")); d=json.load(sys.stdin); items=d["items"]
ok=all(g["id"]==s["id"] and g["name"]==s["name"] and g["category"]==s["category"] and g["price"]==s["price"] and g["quantity"]==s["quantity"] and g["active"]==s["active"] and g["tags"]==s["tags"] and g["rating"]==s["rating"] and g["total"]==s["price"]*s["quantity"]*3 for g,s in zip(items,src[:2]))
print(d["count"], len(items)==2, ok, end="")') $(curl -sSI "$A/json/1" | tr -d '\r' | awk 'tolower($1)=="content-type:"{print $2}')"
  check "arena: m defaults to 1; count out of range, not a number, or zero is 400; an unknown path 404; PUT 405 with Allow" "10 400 400 400 404 405 GET, HEAD, POST" "$(curl -sS "$A/json/3" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][2]["total"], end="")') $(code "$A/json/4") $(code "$A/json/x") $(code "$A/json/0") $(code "$A/nope") $(code -X PUT "$A/baseline11") $(curl -sSI -X PUT "$A/baseline11" | tr -d '\r' | awk 'tolower($1)=="allow:"{sub(/^[^ ]+ /,""); print}')"
  check "arena: /pipeline answers ok; sixteen pipelined requests get sixteen answers on one connection" "ok 16" "$(curl -sS "$A/pipeline") $(for _ in $(seq 1 16); do printf 'GET /pipeline HTTP/1.1\r\nHost: l\r\n\r\n'; done | ncq 127.0.0.1 8083 | grep -o 'HTTP/1.1 200 OK' | wc -l | tr -d ' ')"
  check "arena: HEAD declares the answer without a body; the static location beside the handler serves files" "200 2 0 $IDX" "$(curl -sS -I -o /dev/null -w '%{http_code} %{size_header}' "$A/baseline11?a=1&b=1" | awk '{print $1, "2"}') $(curl -sS -I -o /dev/null -w '%{size_download}' "$A/baseline11?a=1&b=1") $(curl -sS "$A/static/index.html" | sum)"
  check "arena h2c: the same answers over HTTP/2 with prior knowledge" "3 2 55 75" "$(command curl -sS --http2-prior-knowledge "$A/baseline2?a=1&b=2") $(command curl -sS --http2-prior-knowledge "$A/json/2?m=1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"], end="")') $(command curl -sS --http2-prior-knowledge "$A/baseline11?a=13&b=42") $(command curl -sS --http2-prior-knowledge -X POST -d 20 "$A/baseline11?a=13&b=42")"
fi

# ---- HTTP/2 (phase G): prior knowledge on 8080 (h2c), ALPN on 8443; the same answers as HTTP/1 ----
H2C="--http2-prior-knowledge"; H2="--http2 -k"
for base in http://127.0.0.1:8080 https://127.0.0.1:8443; do
  p="h2-${base%%:*}"; if [ "$base" = http://127.0.0.1:8080 ]; then H=$H2C; else H=$H2; fi
  check "$p negotiated"            "2 200" "$(command curl -sS $H -o /dev/null -w '%{http_version} %{http_code}' $base/)"
  check "$p index body"            "$IDX" "$(command curl -sS $H $base/ | sum)"
  check "$p cached 100KB body"     "$CSS" "$(command curl -sS $H $base/style.css | sum)"
  check "$p streamed 10MB body"    "$BIG" "$(command curl -sS $H $base/big.bin | sum)"
  check "$p head fields"           "text/html; charset=utf-8 $IDXLEN yes" "$(command curl -sS $H -D - -o /dev/null $base/ | tr -d '\r' | awk 'tolower($1)=="content-type:"{sub(/^[^ ]+ /,""); t=$0} tolower($1)=="content-length:"{l=$2} tolower($1)=="etag:"{e=1} tolower($1)=="date:"{d=1} tolower($1)=="server:"{s=$2} END{print t, l, (e&&d&&s=="agensio")?"yes":"no"}')"
  check "$p HEAD has no body"      "200 0" "$(command curl -sS $H -I -o /dev/null -w '%{http_code} %{size_download}' $base/)"
  check "$p 404 page"              "404 150" "$(command curl -sS $H -o /dev/null -w '%{http_code} %{size_download}' $base/nope)"
  check "$p 405 POST with a body, then the next request" "405 200" "$(command curl -sS $H -o /dev/null -w '%{http_code} ' -d 'a=1' $base/; command curl -sS $H -o /dev/null -w '%{http_code}' $base/)"
  check "$p dir redirect"          "301 /sub/" "$(command curl -sS $H -D - -o /dev/null $base/sub | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} END{print c, l}')"
  ET=$(command curl -sS $H -I $base/ | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')
  check "$p 304 etag"              "304 0" "$(command curl -sS $H -o /dev/null -w '%{http_code} %{size_download}' -H "If-None-Match: $ET" $base/)"
  check "$p 206 range"             "206 100 bytes 100-199/102430" "$(command curl -sS $H -D - -o /dev/null -r 100-199 $base/style.css | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-length:"{l=$2} tolower($1)=="content-range:"{r=$2" "$3} END{print c, l, r}')"
  check "$p one connection for three requests" "1 0 0" "$(command curl -sS $H -o /dev/null -o /dev/null -o /dev/null -w '%{num_connects} ' $base/ $base/style.css $base/app.html | sed 's/ $//')"
  check "$p parallel streams on one connection" "200 200 200 200 1 0" "$(command curl -sS $H --parallel --parallel-max 8 -o /dev/null -o /dev/null -o /dev/null -o /dev/null -w '%{http_code} ' $base/ $base/style.css $base/big.bin $base/app.html; command curl -sS $H --parallel -o /dev/null -o /dev/null -w '%{num_connects} ' $base/ $base/style.css | sed 's/ $//')"
  check "$p traversal refused"     "400" "$(command curl -sS $H -o /dev/null -w '%{http_code}' --path-as-is $base/../etc/passwd)"
done
check "h2: the access log names the protocol" "yes" "$(sleep 1.1; grep -q '"GET / HTTP/2.0" 200' bench/tmp/access.log && echo yes)"
# A file emptied on disk while it is sent, as the HTTP/3 row further down: HTTP/1 over plain HTTP
# (sendfile) and over TLS (pread) closes the connection, HTTP/2 resets the stream, and the error log
# says so at warn, naming the request, the byte and the cause. Before 0.1.0-alpha.163 HTTP/1 wrote
# no line and HTTP/2 an info line without the byte or the cause (the alpha.162 report's F7). 40 MB
# of holes, so that what the sockets buffer cannot hold the whole file at the cut.
for c in h1-plain h1-tls h2; do truncate -s 40M bench/www/cut-$c.bin; touch -d '1 minute ago' bench/www/cut-$c.bin; done
curl -sS --limit-rate 1M -m 30 -o /dev/null http://127.0.0.1:8080/cut-h1-plain.bin 2> bench/tmp/cut-h1-plain.err & CUT1=$!
curl -sS -k --limit-rate 1M -m 30 -o /dev/null https://127.0.0.1:8443/cut-h1-tls.bin 2> bench/tmp/cut-h1-tls.err & CUT2=$!
command curl -sS --http2 -k --limit-rate 1M -m 30 -o /dev/null https://127.0.0.1:8443/cut-h2.bin 2> bench/tmp/cut-h2.err & CUT3=$!
sleep 1.5; for c in h1-plain h1-tls h2; do : > bench/www/cut-$c.bin; done
wait $CUT1; CUT1_RC=$?; wait $CUT2; CUT2_RC=$?; wait $CUT3; CUT3_RC=$?
CUT_LINE='the answer was cut at byte [0-9]* of 41943040: the file ended there (it shrank on disk)'
check "http1 plain (sendfile): a file emptied while it is sent closes the connection (curl 18) and the error log names the request, the byte and the cause at warn" "18 yes" \
  "$CUT1_RC $(grep -q "\[warn\] http1 .*GET /cut-h1-plain.bin): $CUT_LINE; the connection was closed" bench/tmp/error.log && echo yes)"
check "http1 TLS (pread): the same" "18 yes" \
  "$CUT2_RC $(grep -q "\[warn\] http1 .*GET /cut-h1-tls.bin): $CUT_LINE; the connection was closed" bench/tmp/error.log && echo yes)"
check "h2: a file emptied while it is sent resets the stream (curl 92, INTERNAL_ERROR) and the error log names the request, the byte and the cause at warn" "92 yes yes" \
  "$CUT3_RC $(grep -q 'INTERNAL_ERROR' bench/tmp/cut-h2.err && echo yes) $(grep -q "\[warn\] http2 .*GET /cut-h2.bin): $CUT_LINE; the stream was reset (INTERNAL_ERROR)" bench/tmp/error.log && echo yes)"
rm -f bench/www/cut-h1-plain.bin bench/www/cut-h1-tls.bin bench/www/cut-h2.bin
# The dynamic-table head (design 6.2.1): on one connection the second answer's HPACK block
# is a fraction of the first (server, date and content-type as one index byte each), the
# fields decode the same, and nghttp2's decoder, the strictest one around, accepts it.
if command -v nghttp >/dev/null; then
  check "h2 head: the second answer on a connection is indexed: a smaller block, the same fields, no compression error" "yes yes 200 200 text/html; charset=utf-8 agensio" "$(nghttp -v http://127.0.0.1:8080/ 'http://127.0.0.1:8080/?again=1' 2>&1 | grep -a -E 'recv .*HEADERS frame|:status|server:|content-type:' | sed 's/^\[[^]]*\] //' | python3 -c '
import re,sys
lines=sys.stdin.read().splitlines()
lens=[int(m.group(1)) for l in lines for m in [re.search(r"HEADERS frame <length=(\d+)", l)] if m]
st=[l.split(":status: ")[1] for l in lines if ":status: " in l]
ct=[l.split("content-type: ")[1] for l in lines if "content-type: " in l]
sv=[l.split("server: ")[1] for l in lines if "server: " in l]
print("yes" if len(lens)==2 and lens[1] < lens[0] and lens[1] <= 60 else lens, "yes" if lens and lens[0] > lens[1] + 20 else lens, st[0] if st else "-", st[1] if len(st)>1 else "-", ct[-1] if ct else "-", sv[-1] if sv else "-")')"
  if [ "$ARENA" = 1 ]; then
    check "h2 head (handler): the second answer's block is at most 12 bytes" "yes" "$(nghttp -v 'http://127.0.0.1:8083/baseline2?a=1&b=2' 'http://127.0.0.1:8083/baseline2?a=3&b=4' 2>&1 | grep -a -E 'recv .*HEADERS frame' | sed 's/.*<length=\([0-9]*\).*/\1/' | python3 -c 'import sys; l=[int(x) for x in sys.stdin.read().split()]; print("yes" if len(l)==2 and l[1] <= 12 and l[0] > 30 else l, end="")')"
  fi
fi
check "h2: a plain HTTP/1.1 client on the same port is untouched" "1.1 200" "$(curl -sS -o /dev/null -w '%{http_version} %{http_code}' http://127.0.0.1:8080/)"
check "h2: ALPN offers h2 then h1; a client offering only http/1.1 gets it" "1.1 200" "$(command curl -sSk --http1.1 -o /dev/null -w '%{http_version} %{http_code}' https://127.0.0.1:8443/)"
check "h2: explain and status name the protocols" "yes yes" "$(grep -q "protocols = \[\"h2c\", \"h2\", \"h1\"$H3LIST\]" bench/tmp/explain.out && echo yes) $(curl -sS --unix-socket bench/tmp/control.sock http://control/v1/status | python3 -c 'import json,sys,os; d=json.load(sys.stdin); ls={l["address"]:l["protocols"] for l in d["listeners"]}; print("yes" if ls["127.0.0.1:8080"]==["h2c","h1"] and ls["127.0.0.1:8443"]==["h2","h1"]+(["h3"] if os.environ.get("H3")=="1" else []) else ls)')"
if [ -n "$FPM_PID" ]; then
  check "h2 php: GET runs through FastCGI with SERVER_PROTOCOL HTTP/2.0" "HTTP/2.0 GET" "$(command curl -sS $H2C http://127.0.0.1:8080/php/params.php | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("SERVER_PROTOCOL"), d.get("REQUEST_METHOD"))')"
  printf 'hello h2 %.0s' $(seq 1 3000) > bench/tmp/h2post.bin
  check "h2 php: a 27 KB POST body reaches PHP intact (DATA frames to the request body)" "27000 $(md5sum bench/tmp/h2post.bin | cut -d' ' -f1)" "$(command curl -sS $H2C -H 'Content-Type: application/octet-stream' --data-binary @bench/tmp/h2post.bin http://127.0.0.1:8080/php/post.php | sed 's/ *$//')"
  check "h2 php: a 1.5 MB POST over the 1 MB limit is 413 up front, the connection survives" "413 200" "$(command curl -sS $H2C -o /dev/null -w '%{http_code} ' --data-binary @bench/tmp/inst/1.5mb.bin http://127.0.0.1:8080/php/post.php; command curl -sS $H2C -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)"
  check "h2 php: streamed PHP output over h2" "$(curl -sS http://127.0.0.1:8080/php/stream.php | sum)" "$(command curl -sS $H2C http://127.0.0.1:8080/php/stream.php | sum)"
  check "h2 laravel: the front controller answers over h2" "laravel /some/route?x=1 /index.php -" "$(command curl -sS $H2C -H 'Host: laravel.test' 'http://127.0.0.1:8090/some/route?x=1')"
  check "h2 wordpress: uploads shield holds over h2 too" "404 200" "$(command curl -sS $H2C -o /dev/null -w '%{http_code} ' -H 'Host: wp.test' http://127.0.0.1:8096/wp-content/uploads/shell.php; command curl -sS $H2C -o /dev/null -w '%{http_code}' -H 'Host: wp.test' http://127.0.0.1:8096/wp-includes/wp.js)"
fi
if [ -n "$UP_PID" ]; then
  check "h2 proxy: a proxied JSON answer and a streamed one" "200 200" "$(command curl -sS $H2C -o /dev/null -w '%{http_code} ' http://127.0.0.1:8091/api/json; command curl -sS $H2C -o /dev/null -w '%{http_code}' http://127.0.0.1:8091/stream/big)"
fi
# The authority rule of H2h on the protocol it was written for: one TLS connection to a.test
# (its SAN certificate covers b.test, not c.test) carries requests for all three.
if python3 -c 'import h2' 2>/dev/null; then
  check "h2 authority: coalesced requests on one connection: a.test and b.test served, c.test 421" "200 200 421" "$(python3 tests/h2/h2client.py --tls --sni a.test 127.0.0.1 8446 / a.test / b.test / c.test | awk '{printf "%s ", $1}' | sed 's/ $//')"
  check "h2 wildcard: x.wild.test and y.wild.test on one connection, a name outside the wildcard 421" "200 200 421" "$(python3 tests/h2/h2client.py --tls --sni x.wild.test 127.0.0.1 8449 / x.wild.test / y.wild.test / a.b.wild.test | awk '{printf "%s ", $1}' | sed 's/ $//')"
else
  echo "skip h2 authority checks (python3-h2 not installed)"
fi
# A connection idle for longer than the shed point (2 s) has given its buffers up and waits
# for readiness; the next request on it must be served as before, over every protocol.
idle_h1() {  # port [tls]
  python3 - "$1" "${2:-}" <<'PY'
import socket, ssl, sys, time
port, tls = int(sys.argv[1]), sys.argv[2] == "tls"
s = socket.create_connection(("127.0.0.1", port)); s.settimeout(5)
if tls:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols(["http/1.1"]); s = c.wrap_socket(s, server_hostname="localhost")
def get():
    s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    d = b""
    while b"\r\n\r\n" not in d: d += s.recv(65536)
    head, body = d.split(b"\r\n\r\n", 1)
    n = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1])
    while len(body) < n: body += s.recv(65536)
    return head.split(b" ")[1].decode()
a = get(); time.sleep(2.6); b = get()
print(a, b)
PY
}
check "idle 2.6 s then a request on the same connection: HTTP/1 plain" "200 200" "$(idle_h1 8080)"
check "idle 2.6 s then a request on the same connection: HTTP/1 over TLS" "200 200" "$(idle_h1 8443 tls)"
if python3 -c 'import h2' 2>/dev/null; then
  check "idle 2.6 s then a request on the same connection: HTTP/2 h2c" "1 1 none open" "$(python3 tests/h2/reload_client.py 8080 / -- sleep 2.6 | awk -F' [|] ' '{print (length($1)>100), (length($2)>100), $3, $4}')"
  check "idle 2.6 s then a request on the same connection: HTTP/2 over TLS" "1 1 none open" "$(python3 tests/h2/reload_client.py --tls 8443 / -- sleep 2.6 | awk -F' [|] ' '{print (length($1)>100), (length($2)>100), $3, $4}')"
fi
# Over TLS the idle connection also gives back the stream's buffers (the staging buffer, OpenSSL's
# read and write buffers; 0.1.0-alpha.147): a 100 KB answer after the idle spell is whole, and a TLS
# record of which only the first bytes arrived before the spell is read whole once its rest comes
# (nothing is freed under it; the client is an SSL on memory BIOs, so it decides which bytes go).
idle_tls() {
  python3 - "$ROOT/bench/www/style.css" <<'PY'
import hashlib, socket, ssl, sys, time
want = hashlib.md5(open(sys.argv[1], "rb").read()).hexdigest()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
sock = socket.create_connection(("127.0.0.1", 8443)); sock.settimeout(5)
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(inc, out, server_hostname="localhost")
def flush():
    data = out.read()
    if data: sock.sendall(data)
    return data
def call(f, *a):
    while True:
        try:
            return f(*a)
        except ssl.SSLWantReadError:
            flush(); inc.write(sock.recv(65536))
call(tls.do_handshake); flush()
def answer():
    d = b""
    while b"\r\n\r\n" not in d: d += call(tls.read, 65536)
    head, body = d.split(b"\r\n\r\n", 1)
    n = int([l for l in head.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1])
    while len(body) < n: body += call(tls.read, 65536)
    return head.split(b" ")[1].decode(), body
def get(path, split=False):
    tls.write(("GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n" % path).encode())
    record = out.read()
    if split:  # nine bytes of the record, the idle spell, then the rest
        sock.sendall(record[:9]); time.sleep(2.6); sock.sendall(record[9:])
    else:
        sock.sendall(record)
    return answer()
r = [get("/")[0]]
time.sleep(2.6)
status, body = get("/style.css")
r.append(status + ("=same" if hashlib.md5(body).hexdigest() == want else "=differs"))
r.append(get("/", split=True)[0])
time.sleep(2.6)
r.append(get("/")[0])
print(" ".join(r))
PY
}
check "idle over TLS: a 100 KB answer after the spell is whole; half a record before the spell and its rest after are one request; idle again, served again" \
  "200 200=same 200 200" "$(idle_tls)"

# Audit 2.1/2.2/2.3: private single-worker instances, including the old timeout-loop hang; and the
# memory-safety review's M23 (trailers on a stream the idle check cut while its bytes were in flight).
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  timeout_rows=h2-stalled,h1-sendfile,cached-tls,h2-idle,h2-header-block,h2-stalled-silent,h2-stalled-chatty,h2-goaway-stalled,h2-trailers-after-cut
  # The rows with php-fpm run beside the others: each row has a server of its own.
  timeout_php='' timeout_php_result=0
  if [ -n "$PHPFPM" ]; then
    python3 tests/timeout-regressions.py "$BIN" --rows fastcgi,quiet-then-burst,slow-then-whole > bench/tmp/timeout-regressions-php.log 2>&1 & timeout_php=$!
  else
    echo "skip timeout regressions fastcgi, quiet-then-burst, slow-then-whole (php-fpm not installed)"
  fi
  python3 tests/timeout-regressions.py "$BIN" --rows fast-then-slow > bench/tmp/timeout-regressions-slow.log 2>&1 & timeout_slow=$!
  python3 tests/timeout-regressions.py "$BIN" --rows h2-window-held > bench/tmp/timeout-regressions-held.log 2>&1 & timeout_held=$!
  python3 tests/timeout-regressions.py "$BIN" --rows last-request > bench/tmp/timeout-regressions-last.log 2>&1 & timeout_last=$!
  python3 tests/timeout-regressions.py "$BIN" --rows tunnel-slow,tunnel-stalled > bench/tmp/timeout-regressions-tunnel.log 2>&1 & timeout_tunnel=$!
  python3 tests/timeout-regressions.py "$BIN" --rows "$timeout_rows" > bench/tmp/timeout-regressions.log 2>&1
  timeout_result=$?
  cat bench/tmp/timeout-regressions.log
  if [ -n "$timeout_php" ]; then
    wait "$timeout_php"; timeout_php_result=$?
    cat bench/tmp/timeout-regressions-php.log
  fi
  wait "$timeout_slow"; timeout_slow_result=$?
  wait "$timeout_held"; timeout_held_result=$?
  wait "$timeout_last"; timeout_last_result=$?
  wait "$timeout_tunnel"; timeout_tunnel_result=$?
  cat bench/tmp/timeout-regressions-slow.log bench/tmp/timeout-regressions-held.log bench/tmp/timeout-regressions-last.log bench/tmp/timeout-regressions-tunnel.log
  check "a download that starts fast and goes on slowly is whole, over HTTP/1.1 and HTTP/2: its bytes arrive, whatever the server's own writes wait for" "0" "$timeout_slow_result"
  check "the last answer before max_requests_per_connection's GOAWAY reaches a client that takes it slowly and sends on meanwhile" "0" "$timeout_last_result"
  check "a tunnel whose client or application takes its bytes slowly stays open past proxy.send_timeout, and one that takes nothing ends after it, tunnel_timeout set or not" "0" "$timeout_tunnel_result"
  check "an HTTP/2 stream whose window the client holds closed ends after idle_timeout, though the client goes on with another" "0" "$timeout_held_result"
  check "audit 2.1/2.2/2.3: stalled writers, slow cached TLS, HTTP/2 connections fed bytes of frames past the idle timeout, and trailers on a stream cut meanwhile (M23)" "0" "$timeout_result"
  [ -z "$timeout_php" ] || check "a script silent past idle_timeout: its answer, streamed or whole, reaches a client that takes 2.5 s to read on, over HTTP/1.1 and HTTP/2" "0" "$timeout_php_result"
else
  echo "skip timeout regressions (Linux and python3-h2 required; run in the devbox)"
fi

# Requests the client abandons (alpha.118 VPS report): one access line each on h1, h2 and h3,
# 499 / 408 / the status sent, bytes no more than the body; the h3 rows need aioquic.
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/abandoned-requests.py "$BIN" > bench/tmp/abandoned-requests.log 2>&1
  abandoned_result=$?
  cat bench/tmp/abandoned-requests.log
  check "abandoned requests: one access-log line each over HTTP/1.1, HTTP/2 and HTTP/3, 499 before the answer, 408 for a body that stops, the bytes that left" "0" "$abandoned_result"
else
  echo "skip abandoned requests (Linux and python3-h2 required; run in the devbox)"
fi

# Answers pulled from a source over HTTP/2 (the alpha.138 VPS report, F1): compressed in pieces over
# h2c and TLS they decode to the same bytes, and a WINDOW_UPDATE while a pull waits starts no second read.
# A client that leaves a streamed answer (fuzz_h2_bodies, alpha.140) gives back the location's slot;
# over HTTP/1 also from a quiet stream, which waits past idle_timeout (alpha.141). Over HTTP/3 the same
# streamed answers, where aioquic is installed (alpha.142: before, each was reset). Every streamed answer
# of a connection is read (alpha.151, docs/design-streamed-reads.md): a hundred quiet ones on one HTTP/2
# connection and ninety on one HTTP/3 connection each deliver, where eight and sixty-four did and the
# rest were reset; the rows written for the list those waited in (the review's M21) stay.
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/h2-streamed-bodies.py "$BIN" > bench/tmp/h2-streamed-bodies.log 2>&1
  h2_streamed_result=$?
  cat bench/tmp/h2-streamed-bodies.log
  check "HTTP/2 answers pulled from a source: compressed in pieces over h2c and TLS each decodes to what was sent, ten streamed answers on one connection with a WINDOW_UPDATE in every pause each whole, a client leaving an event stream (reset, closed, HTTP/1, HTTP/1 while the origin is quiet) gives back the slot and the origin's connection, an HTTP/1 stream quiet past idle_timeout goes on, a client leaving a CGI answer whose script runs on leaves the server up, a stream its origin or script leaves quiet past read_timeout is cut with an error-log line naming the key over HTTP/1 and HTTP/2; over HTTP/3 streamed answers whole with their length, a quiet event stream kept past the idle timeout, a client reading nothing holding the server's memory flat, the client's STOP_SENDING or close giving the slot back, the cut reset with H3_REQUEST_CANCELLED and logged, answers compressed in pieces decoding to what was sent; twelve streamed answers reset together leave the connection's later answers whole, also after the idle shed, 300,000 WINDOW_UPDATE frames with a hundred answers quiet leave the server's memory flat, a hundred quiet answers on one connection each deliver and none is reset (ninety over HTTP/3), and the answers that stay end whole after others are reset" "0" "$h2_streamed_result"
else
  echo "skip HTTP/2 streamed bodies (Linux and python3-h2 required; run in the devbox)"
fi
# Request DATA that reaches the server after its answer and its RST_STREAM (RFC 9113 5.1: minimally
# processed and discarded): before alpha.158 each frame drew a RST_STREAM(STREAM_CLOSED) and a glitch,
# and uploads refused in 1 KB frames brought the connection's GOAWAY within one or two retries; a body
# without a length refused at the limit lost its 413 to the next frame; bodies that ended unread kept
# their share of the connection's window, and after 1 MB of them no upload went through; trailers
# after the reset of a released stream closed the connection.
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/h2-after-reset.py "$BIN" > bench/tmp/h2-after-reset.log 2>&1
  h2_after_reset_result=$?
  cat bench/tmp/h2-after-reset.log
  check "HTTP/2 DATA in flight after the server's answer and reset: five uploads refused at their HEADERS (413), five refused by an address rule (403) and five without a length refused when they cross the limit (413) on one connection, in 16 KB and 1 KB frames, each with one answer, one RST_STREAM(NO_ERROR) and nothing for the frames that follow, no GOAWAY, the connection served after; 128 small bodies refused unread leave the connection's window whole and an upload after them is answered, an upload's trailers after its reset are decoded and discarded and the next request uses the field they indexed" "0" "$h2_after_reset_result"
else
  echo "skip HTTP/2 DATA after reset (Linux and python3-h2 required; run in the devbox)"
fi
# The streams a client opens once an HTTP/2 connection is ending (RFC 9113 6.8, the memory-safety
# review's M22): before alpha.158 the request cap's GOAWAY waited for the streams in flight and every
# stream opened meanwhile, and after any GOAWAY, drew a RST_STREAM(REFUSED_STREAM): a browser retried
# those on the same connection and failed them, a client reading nothing made the server queue a reset
# for each stream without bound. bench/results/h2-goaway-refusals-20261206-170115.md has nginx and Apache.
# And past 64 KB of control frames queued behind a write the client does not take the connection closes
# at once (alpha.158; before, after four idle timeouts).
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/h2-goaway.py "$BIN" > bench/tmp/h2-goaway.log 2>&1
  h2_goaway_result=$?
  cat bench/tmp/h2-goaway.log
  check "HTTP/2 streams after the connection's end: a burst at the request cap gets the GOAWAY (NO_ERROR, naming the cap's stream) before the slow answer and no reset, requests sent one after the other get it after the last answer, streams past the cap and after the glitch budget's GOAWAY or the client's own are ignored (2,000 streams, their bodies' credit given back, their header blocks decoded, their RST_STREAM and WINDOW_UPDATE frames dropped), one GOAWAY and no reset, the answers in flight whole; 78 KB of window updates behind a write the client does not take close the connection at once with an info line" "0 h2 goaway: 6/6 passed" "$h2_goaway_result $(tail -1 bench/tmp/h2-goaway.log)"
else
  echo "skip HTTP/2 streams after GOAWAY (Linux and python3-h2 required; run in the devbox)"
fi
# The bytes of :method, :path and :authority (RFC 9113 8.2.1 and 10.3, RFC 9114 4.2 and 10.3): an
# HPACK or QPACK string holds any byte, the request line agensio writes to an origin holds no space
# and no control character. Before alpha.146 the pseudo-headers were stored unchecked and a line
# break in a query or in :authority reached a proxied origin as a line of its own. Every other
# field's value by HTTP/1's rule (RFC 9110 5.5): before alpha.147 a control character other than
# NUL, CR and LF reached the origin over HTTP/2 and HTTP/3, where HTTP/1 answers 400.
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/pseudo-header-bytes.py "$BIN" > bench/tmp/pseudo-header-bytes.log 2>&1
  pseudo_result=$?
  cat bench/tmp/pseudo-header-bytes.log
  check "pseudo-header bytes: a space, a control character or a line break in :method, :path or :authority, a '#' in :path or a backslash before its query, an :authority that is not a host and a port, and a control character in any field's value, is a stream error over h2c, HTTP/2 and HTTP/3 with a line in both logs, and nothing of it reaches the origin" "0 all rows passed" "$pseudo_result $(tail -1 bench/tmp/pseudo-header-bytes.log)"
else
  echo "skip pseudo-header bytes (Linux and python3-h2 required; run in the devbox)"
fi
# The access-log line of a request refused before it was routed (400, 413, 431): its own client, never
# the one a trusted proxy named for the request before it on the connection, and its own site's log.
if [ "$(uname -s)" = Linux ] && python3 -c 'import h2' 2>/dev/null; then
  python3 tests/refused-request-log.py "$BIN" > bench/tmp/refused-request-log.log 2>&1
  refused_result=$?
  cat bench/tmp/refused-request-log.log
  check "refused before routing: the access-log line has the right client behind a trusted proxy and goes to the log of the site the request names, over HTTP/1.1, HTTP/2 and HTTP/3" "0 all rows passed" "$refused_result $(tail -1 bench/tmp/refused-request-log.log)"
else
  echo "skip refused-request log (Linux and python3-h2 required; run in the devbox)"
fi
# A body in very small TLS records, all of them at once (the memory-safety review of 2026-11-19, M16):
# every read of a record already there completed inside the one before, so a request body or an
# origin's answer in one-byte records ran the worker's stack out and ended the server. And an origin's
# TLS connection dropped with a step in flight (M20: a tunnel ended by its timer, an exchange whose
# client left) is freed behind that step's completion; the sanitizer build tells. And the loops M16's fix
# left out: a request head, the bytes behind a GOAWAY, a tunnel, TLS key updates (core/inline_steps.hpp).
if [ "$(uname -s)" = Linux ]; then
  python3 tests/tls-small-records.py "$BIN" > bench/tmp/tls-small-records.log 2>&1
  cat bench/tmp/tls-small-records.log
  check "a request body (drained, or read by a script) and an origin's answer (buffered, streamed) of 200,000 one-byte TLS records arrive whole, a tunnel to a TLS origin ended by tunnel_timeout, a client leaving a TLS origin's slow answer, a request head and a tunnel's bytes in one-byte records, bytes behind a GOAWAY, 1 GB through a plain tunnel each way and a flood of TLS key updates leave the server up (tests/tls-small-records.py)" "all rows passed" "$(tail -1 bench/tmp/tls-small-records.log)"
else
  echo "skip small TLS records (Linux required; run in the devbox)"
fi

# An upload that ends while it is being sent to the application: over the limit, reset, the client gone. The
# connection to the application was freed under a write between two of its steps, which ended the server.
if [ "$(uname -s)" = Linux ] && python3 -c "import h2" 2>/dev/null; then
  python3 tests/upload-cut.py "$BIN" > bench/tmp/upload-cut.log 2>&1
  cat bench/tmp/upload-cut.log
  check "uploads cut while they go to the application (over max_body_size, reset by the client, the client gone; request_buffering = false and PHP with its defaults), 160 of them, leave the server up and each connection's place given back (tests/upload-cut.py)" "all rows passed" "$(tail -1 bench/tmp/upload-cut.log)"
else
  echo "skip uploads cut on their way (Linux and python3-h2 required; run in the devbox)"
fi

# An upload without a length that passes max_body_size while the application is given it: 413 over every
# protocol, and never the application's fault. Before 0.1.0-alpha.174 HTTP/2 answered 502, or the
# application's 200 to the part it had, and three of them marked a healthy member of a list down.
if [ "$(uname -s)" = Linux ] && [ $H3 = 1 ] && python3 -c "import h2, aioquic" 2>/dev/null; then
  python3 tests/upload-over-limit.py "$BIN" > bench/tmp/upload-over-limit.log 2>&1
  check "uploads that pass max_body_size on their way to the application (HTTP/1.1, HTTP/2 and HTTP/3; proxied and FastCGI; behind a download, and while a password is verified): 413 to the client and in the access log, no whole body at the application, no error line, no member marked down (tests/upload-over-limit.py)" "all rows passed" "$(tail -1 bench/tmp/upload-over-limit.log)"
  grep FAIL bench/tmp/upload-over-limit.log || true
else
  echo "skip uploads over the limit on their way (Linux, HTTP/3 in this binary, python3-h2 and aioquic required; run in the devbox)"
fi

# The site's files (F12): list, read, write, edit, mkdir, move, delete, history, restore on a private
# server without the helper, every change approved with a code (tests/site-files.py).
if [ "$(uname -s)" = Linux ]; then
  python3 tests/site-files.py "$BIN" > bench/tmp/site-files.log 2>&1
  files_result=$?
  cat bench/tmp/site-files.log
  check "the site's files: every operation as the site's account below its tree, each change approved with a code, a stale file refused, a secret handed out once, the history" "0" "$files_result"
fi

# Conformance: h2spec against both listeners. Every case must pass.
if command -v h2spec >/dev/null; then
  h2spec -h 127.0.0.1 -p 8080 -o 5 > bench/tmp/h2spec-h2c.txt 2>&1 || true
  h2spec -h 127.0.0.1 -p 8443 -t -k -o 5 > bench/tmp/h2spec-h2.txt 2>&1 || true
  # On a plain listener an invalid preface is a malformed HTTP/1 request and gets a 400 in
  # HTTP/1 form, which h2spec's 3.5/2 cannot read as a frame: that case, and only it, fails.
  check "h2spec h2c: every case passes except 3.5/2 (invalid preface: an HTTP/1 400 on a plain listener)" "1 yes" "$(grep -E '^[0-9]+ tests, ' bench/tmp/h2spec-h2c.txt | sed -E 's/.* ([0-9]+) failed.*/\1/' | tail -1) $(grep -q '× 2: Sends invalid connection preface' bench/tmp/h2spec-h2c.txt && echo yes)"
  check "h2spec h2 (TLS): every case passes" "0" "$(grep -E '^[0-9]+ tests, ' bench/tmp/h2spec-h2.txt | sed -E 's/.* ([0-9]+) failed.*/\1/' | tail -1)"
  grep -E '^[0-9]+ tests, ' bench/tmp/h2spec-h2c.txt | tail -1 | sed 's/^/  h2spec h2c: /'
else
  echo "skip h2spec (not installed)"
fi


# ---- HTTP/3 (phase I): QUIC on 8443 (udp) when the binary and curl have it; the same answers as HTTP/1 and HTTP/2 ----
if [ "$H3" = 1 ] && curl -V 2>/dev/null | grep -q HTTP3; then
  H3C="--http3-only -k"; base=https://127.0.0.1:8443; p=h3
  check "$p negotiated"            "3 200" "$(command curl -sS $H3C -o /dev/null -w '%{http_version} %{http_code}' $base/)"
  [ -n "$FPM_PID" ] && check "$p cookie fields reach PHP joined, in order (RFC 9114 4.2.1)" '"HTTP_COOKIE":"a=1; b=2"' "$(command curl -sS $H3C -H 'cookie: a=1' -H 'cookie: b=2' $base/php/params.php | grep -o '"HTTP_COOKIE":"[^"]*"')"
  check "$p index body"            "$IDX" "$(command curl -sS $H3C $base/ | sum)"
  check "$p cached 100KB body"     "$CSS" "$(command curl -sS $H3C $base/style.css | sum)"
  check "$p streamed 10MB body"    "$BIG" "$(command curl -sS $H3C $base/big.bin | sum)"
  check "$p head fields"           "text/html; charset=utf-8 $IDXLEN yes" "$(command curl -sS $H3C -D - -o /dev/null $base/ | tr -d '\r' | awk 'tolower($1)=="content-type:"{sub(/^[^ ]+ /,""); t=$0} tolower($1)=="content-length:"{l=$2} tolower($1)=="etag:"{e=1} tolower($1)=="date:"{d=1} tolower($1)=="server:"{s=$2} END{print t, l, (e&&d&&s=="agensio")?"yes":"no"}')"
  check "$p HEAD has no body"      "200 0" "$(command curl -sS $H3C -I -o /dev/null -w '%{http_code} %{size_download}' $base/)"
  check "$p 404 page"              "404 150" "$(command curl -sS $H3C -o /dev/null -w '%{http_code} %{size_download}' $base/nope)"
  check "$p 405 POST with a body, then the next request" "405 200" "$(command curl -sS $H3C -o /dev/null -w '%{http_code} ' -d 'a=1' $base/; command curl -sS $H3C -o /dev/null -w '%{http_code}' $base/)"
  check "$p dir redirect"          "301 /sub/" "$(command curl -sS $H3C -D - -o /dev/null $base/sub | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} END{print c, l}')"
  ET=$(command curl -sS $H3C -I $base/ | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')
  check "$p 304 etag"              "304 0" "$(command curl -sS $H3C -o /dev/null -w '%{http_code} %{size_download}' -H "If-None-Match: $ET" $base/)"
  check "$p 206 range"             "206 100 bytes 100-199/102430" "$(command curl -sS $H3C -D - -o /dev/null -r 100-199 $base/style.css | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-length:"{l=$2} tolower($1)=="content-range:"{r=$2" "$3} END{print c, l, r}')"
  check "$p one connection for three requests" "1 0 0" "$(command curl -sS $H3C -o /dev/null -o /dev/null -o /dev/null -w '%{num_connects} ' $base/ $base/style.css $base/app.html | sed 's/ $//')"
  check "$p access log names the protocol" "yes" "$(sleep 1.2; grep -q '"GET / HTTP/3.0" 200' bench/tmp/access.log && echo yes)"
  check "$p a site kept at h1 offers no h3 on its port" "no" "$(command curl -sS --http3-only -k -m 3 -o /dev/null -w '%{http_version}' https://127.0.0.1:8447/ 2>/dev/null | grep -q 3 && echo yes || echo no)"
  # alt-svc (design 7.4): every HTTP/1 and HTTP/2 answer of a TLS listener that also speaks h3
  # carries the field naming the port; a listener without h3 does not; http3.alt_svc = false switches it off.
  check "$p alt-svc on the h1 answer of the h3 listener" 'h3=":8443"; ma=86400' "$(command curl -sSk --http1.1 -I https://127.0.0.1:8443/ | tr -d '\r' | awk 'tolower($1)=="alt-svc:"{sub(/^[^ ]+ /,""); print}')"
  check "$p alt-svc on the h2 answer too" 'h3=":8443"; ma=86400' "$(command curl -sSk --http2 -I https://127.0.0.1:8443/ | tr -d '\r' | awk 'tolower($1)=="alt-svc:"{sub(/^[^ ]+ /,""); print}')"
  check "$p no alt-svc on a listener kept at h1" "" "$(command curl -sSk -I https://127.0.0.1:8447/ | tr -d '\r' | awk 'tolower($1)=="alt-svc:"{print}')"
  # Address validation with Retry (RFC 9000 8.1.2): a second instance that always sends it;
  # curl answers the token and gets its page, and the explain output names the key.
  sed 's/^protocols = .*/&\nhttp3 = { retry = "always", alt_svc = false }/' bench/tmp/h3-probe.toml > bench/tmp/h3-retry.toml
  "$BIN" -t --explain -c bench/tmp/h3-retry.toml > bench/tmp/h3-retry-explain.out 2>/dev/null
  check "$p retry = always: explain names it" "yes" "$(grep -q 'http3 = { retry = "always", alt_svc = false }' bench/tmp/h3-retry-explain.out && echo yes)"
  "$BIN" -c bench/tmp/h3-retry.toml > bench/tmp/h3-retry.err 2>&1 & RETRY_PID=$!
  for _ in $(seq 1 30); do nc -z 127.0.0.1 18443 2>/dev/null && break; sleep 0.1; done
  check "$p retry = always: a client that answers the Retry gets its page" "3 200 $IDX" "$(command curl -sS --http3-only -k -o /dev/null -w '%{http_version} %{http_code} ' https://127.0.0.1:18443/; command curl -sS --http3-only -k https://127.0.0.1:18443/ | sum)"
  check "$p alt_svc = false: no field" "" "$(command curl -sSk -I https://127.0.0.1:18443/ | tr -d '\r' | awk 'tolower($1)=="alt-svc:"{print}')"
  kill -INT $RETRY_PID 2>/dev/null; wait $RETRY_PID 2>/dev/null
  # A reload that adds h3 on a udp port another process holds (the alpha.112 report): a start that
  # cannot bind it fails whole, so nothing names a restart; the reload's next steps, status, health
  # and the error log say what holds it and to reload once it is free, and that reload binds it.
  mkdir -p bench/tmp/h3busy
  BCS=bench/tmp/h3busy/control.sock
  h3busy_conf() { printf '[server]\nworkers = 2\nprotocols = [%s]\n[log]\naccess = "off"\nerror = "%s/bench/tmp/h3busy/error.log"\n[control]\nsocket = "%s/%s"\naudit = "%s/bench/tmp/h3busy/audit.log"\n[[site]]\nlisten = ["127.0.0.1:18445"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$1" "$ROOT" "$ROOT" "$BCS" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/h3busy/agensio.toml; }
  h3busy_conf '"h2", "h1"'
  rm -f bench/tmp/h3busy/error.log $BCS
  "$BIN" -c bench/tmp/h3busy/agensio.toml > bench/tmp/h3busy/server.out 2>&1 & BUSY_PID=$!
  for _ in $(seq 1 50); do nc -z 127.0.0.1 18445 2>/dev/null && [ -S $BCS ] && break; sleep 0.1; done
  python3 -c 'import socket, time; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 18445)); time.sleep(120)' & HOLD_PID=$!
  sleep 0.3
  h3busy_conf '"h2", "h1", "h3"'
  ctl reload --yes --reason h3busy --socket $BCS > bench/tmp/h3busy/reload.json 2>&1
  ctl status --socket $BCS > bench/tmp/h3busy/status.json 2>&1
  ctl health --socket $BCS > bench/tmp/h3busy/health.json 2>&1
  check "$p a reload adding h3 on a udp port another process holds: no restart named (a start would fail whole); next_steps name what holds it and the reload after; status marks the listener; health h3_not_bound with that fix; the error log says so, never 'privileged'" \
    "none yes|Address already in use|none|warn:h3_not_bound yes|yes" \
    "$(python3 -c 'import json; d=json.load(open("bench/tmp/h3busy/reload.json")); print(",".join(d.get("restart_needed", [])) or "none", "yes" if any("another process holds udp 18445" in x and "then reload" in x for x in d.get("next_steps", [])) else d.get("next_steps"))')|$(python3 -c 'import json; d=json.load(open("bench/tmp/h3busy/status.json")); l=[x for x in d["listeners"] if x["address"]=="127.0.0.1:18445"][0]; print(l.get("h3_waiting", "-").split(": ")[-1] + "|" + (",".join(d.get("restart_needed", [])) or "none"))')|$(python3 -c 'import json; f=[x for x in json.load(open("bench/tmp/h3busy/health.json"))["findings"] if x["code"].startswith("h3_")]; print(" ".join(x["severity"] + ":" + x["code"] for x in f), "yes" if f and "then reload" in f[0].get("fix", "") and "restart the service" not in f[0].get("fix", "") else [x.get("fix") for x in f])')|$(grep -q 'another process holds udp 18445' bench/tmp/h3busy/error.log && ! grep -q privileged bench/tmp/h3busy/error.log && echo yes)"
  kill $HOLD_PID 2>/dev/null; wait $HOLD_PID 2>/dev/null
  ctl reload --yes --reason h3busy --socket $BCS > bench/tmp/h3busy/reload2.json 2>&1
  ctl status --socket $BCS > bench/tmp/h3busy/status2.json 2>&1
  check "$p the port freed, a reload with nothing changed binds h3: the listener speaks it, nothing waits, health says nothing of it, an h3 request is answered" "h2,h1,h3 - none 0 3 200" \
    "$(python3 -c 'import json; d=json.load(open("bench/tmp/h3busy/status2.json")); l=[x for x in d["listeners"] if x["address"]=="127.0.0.1:18445"][0]; print(",".join(l["protocols"]), l.get("h3_waiting", "-"), ",".join(d.get("restart_needed", [])) or "none")') $(ctl health --socket $BCS | python3 -c 'import json,sys; print(len([x for x in json.load(sys.stdin)["findings"] if x["code"].startswith("h3_")]))') $(command curl -sS --http3-only -k -m 5 -o /dev/null -w '%{http_version} %{http_code}' https://127.0.0.1:18445/)"
  kill -INT $BUSY_PID 2>/dev/null; wait $BUSY_PID 2>/dev/null
  # The loss proxy (design 9.2): 3 % of the datagrams dropped and 5 % delayed up to 3 ms in
  # both directions; the handshake, a 1 KB page and the 10 MB file must still complete. A failed
  # download says how long it took, how much arrived and what the error log got meanwhile. A
  # "reset by server" from agensio is the no-progress cancel after idle_timeout (65 s here), or a
  # failed read of the file at once, which the error log names. A timeout with nothing received,
  # seen on a loaded machine, is curl 8.14.1's (Debian 13): its OpenSSL QUIC client never writes
  # its control and QPACK streams again once a first write came before the handshake ended (curl
  # -v: "send N bytes to QUIC blocked" for streams 2, 6 and 10), and a request it sends after our
  # SETTINGS then names QPACK table entries the server never receives (2026-12-21).
  python3 tests/quic-lossy.py 18444 8443 --loss 0.03 --reorder 0.05 --delay-ms 3 & LOSSY_PID=$!
  sleep 0.3
  check "$p through 3 % loss: index" "3 200" "$(command curl -sS --http3-only -k -m 30 -o /dev/null -w '%{http_version} %{http_code}' https://127.0.0.1:18444/)"
  LOSS_LOG_AT=$(wc -l < bench/tmp/error.log); : > bench/tmp/h3-loss.body
  LOSS_TOOK=$(command curl -sS --http3-only -k -m 120 -o bench/tmp/h3-loss.body -w '%{time_total} s, %{size_download} bytes received' https://127.0.0.1:18444/big.bin)
  LOSS_SUM=$(sum < bench/tmp/h3-loss.body)
  check "$p through 3 % loss: the 10 MB file" "$BIG" "$LOSS_SUM"
  if [ "$LOSS_SUM" != "$BIG" ]; then
    echo "     after $LOSS_TOOK; the error log meanwhile:"
    tail -n +$((LOSS_LOG_AT + 1)) bench/tmp/error.log | head -20 | sed 's/^/       /'
  fi
  rm -f bench/tmp/h3-loss.body
  kill $LOSSY_PID 2>/dev/null; wait $LOSSY_PID 2>/dev/null  # SIGTERM: a background job of a script has SIGINT ignored, and Python keeps that
  # A file emptied on disk while HTTP/3 sends it: the stream is reset with H3_INTERNAL_ERROR and the
  # error log says so at warn, naming the request and where the answer was cut. Before
  # 0.1.0-alpha.161 the client's "reset by server" was all there was.
  cp -p bench/www/big.bin bench/www/h3-shrink.bin
  command curl -sS --http3-only -k --limit-rate 1M -m 30 -o /dev/null https://127.0.0.1:8443/h3-shrink.bin 2> bench/tmp/h3-shrink.err & SHRINK_PID=$!
  sleep 1.5; : > bench/www/h3-shrink.bin
  wait $SHRINK_PID; SHRINK_RC=$?
  check "$p a file emptied while it is sent: the stream reset (curl 18, reset by server) and the error log names the request, the byte and the cause at warn" "18 yes yes" \
    "$SHRINK_RC $(grep -q 'reset by server' bench/tmp/h3-shrink.err && echo yes) $(grep -q '\[warn\] http3 .*GET /h3-shrink.bin): the answer was cut at byte [0-9]* of 10485760: the file ended \(there\|at byte [0-9]*\) (it shrank on disk); the stream was reset (H3_INTERNAL_ERROR)' bench/tmp/error.log && echo yes)"
  # The byte the line names is the access log's count, what went into packets, as over HTTP/1 and HTTP/2; a
  # packet's bytes are read whole before it goes, so the read that found the file's end may lie further on,
  # and the line names that byte apart (the alpha.163 report's F10: "cut at byte 6866083", 6865980 logged).
  sleep 1.2
  SHRINK_CUT=$(sed -n 's/.*GET \/h3-shrink.bin): the answer was cut at byte \([0-9]*\) of .*/\1/p' bench/tmp/error.log | tail -1)
  SHRINK_LOGGED=$(sed -n 's/.*"GET \/h3-shrink.bin HTTP\/3.0" [0-9]* \([0-9]*\) .*/\1/p' bench/tmp/access.log | tail -1)
  check "$p a file emptied while it is sent: the error line's byte is the access log's" "yes" \
    "$([ -n "$SHRINK_CUT" ] && [ "$SHRINK_CUT" = "$SHRINK_LOGGED" ] && echo yes || echo "no: the line says $SHRINK_CUT, the access log $SHRINK_LOGGED")"
  rm -f bench/www/h3-shrink.bin
  # The attack suite (docs/design-http3.md 9.1) where aioquic is installed (the devbox image).
  if python3 -c 'import aioquic' 2>/dev/null; then
    # A row that fails is named with its reason.
    check "$p attack suite, retry auto"   "all rows passed" "$(python3 tests/h3-attacks.py "$BIN" --retry auto 2>&1 | grep -E '^FAIL |^all rows passed$|Error|did not come up')"
    check "$p attack suite, retry always" "all rows passed" "$(python3 tests/h3-attacks.py "$BIN" --retry always --rows retry,invalid-token,handshake-flood 2>&1 | grep -E '^FAIL |^all rows passed$|Error|did not come up')"
    # Request bodies the server never reads still count against the connection's window at the
    # client (RFC 9000 3.5, 4.5): refused and cancelled uploads must give that credit back. So with the
    # streams (4.6): before 0.1.0-alpha.174 a form refused by its password kept its stream, and the
    # connection's 129th request was never sent.
    python3 tests/h3-body-credit.py "$BIN" > bench/tmp/h3-body-credit.log 2>&1
    check "$p unread request bodies give the connection's credit back: refused (403, 413) and cancelled uploads, small forms, then a 512 KB upload on the same connection; and its streams: 140 forms with a wrong password, an application down, forms cancelled while their password is verified" \
      "all rows passed" "$(tail -1 bench/tmp/h3-body-credit.log)"
    grep FAIL bench/tmp/h3-body-credit.log || true
    # A request whose content-length differs from the sum of its DATA frames is malformed, and is not
    # forwarded (RFC 9114 4.1.2): before 0.1.0-alpha.158 an origin behind a streamed request body read
    # the bytes past the declared length as a request of its own.
    python3 tests/h3-content-length.py "$BIN" > bench/tmp/h3-content-length.log 2>&1
    check "$p content-length against the DATA frames: more or fewer bytes than declared reset with H3_MESSAGE_ERROR and nothing of them parsed by the origin, buffered or streamed, nor of one found so, or cancelled, while its password is verified; the declared length in two frames, and a body without one, answered" \
      "all rows passed" "$(tail -1 bench/tmp/h3-content-length.log)"
    grep FAIL bench/tmp/h3-content-length.log || true
    # Trailers that come after the answer are as valid as any (RFC 9114 4.1): before 0.1.0-alpha.174 they
    # were decoded with what the answer had left in their memory, and ended the connection.
    python3 tests/h3-field-sections.py "$BIN" > bench/tmp/h3-field-sections.log 2>&1
    check "$p field sections: trailers after the answer, right behind the body, or waiting for the encoder stream while the answer is made, decoded and acknowledged; a Stream Cancellation for each request read no further, none for one read whole; the connection serves on" \
      "all rows passed" "$(tail -1 bench/tmp/h3-field-sections.log)"
    grep FAIL bench/tmp/h3-field-sections.log || true
    # The trailers end a request (RFC 9114 4.1, RFC 9113 8.1): before 0.1.0-alpha.174 a DATA frame after them
    # reached the application over HTTP/3 as more of the body, and any line or field passed for a trailer.
    python3 tests/trailers.py "$BIN" > bench/tmp/trailers.log 2>&1
    check "trailers over HTTP/1.1, HTTP/2 and HTTP/3: valid ones read, nothing accepted behind them, and a request with a pseudo-header, a bad name or value or no name among them refused and never whole at the application" \
      "all cases passed" "$(tail -1 bench/tmp/trailers.log)"
    grep FAIL bench/tmp/trailers.log || true
    # An upload that stops arriving is answered 408 after body_timeout (RFC 9114 4.1.1), as HTTP/1.1
    # closes and HTTP/2 cancels: before 0.1.0-alpha.173 it was held for as long as its connection lived.
    python3 tests/h3-body-timeout.py "$BIN" > bench/tmp/h3-body-timeout.log 2>&1
    check "$p body_timeout: uploads that stop, buffered or streamed to the origin, answered 408 and logged so, their connection's other requests answered; slow ones and slow applications not cut" \
      "all rows passed" "$(tail -1 bench/tmp/h3-body-timeout.log)"
    grep FAIL bench/tmp/h3-body-timeout.log || true
  fi
fi

# ---- request bodies (A3): decoded, limited, drained after the response ----
check "body on GET: served, drained, pipelined request answered" "2" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 5\r\n\r\nhelloGET /sub/ HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c 'HTTP/1.1 200')"
check "POST with body: 405, then keep-alive" "405 200" "$(printf 'POST / HTTP/1.1\r\nHost: l\r\nContent-Length: 3\r\n\r\nx=1GET / HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | awk '/^HTTP\/1.1/{printf "%s ", $2}' | sed 's/ $//')"
check "chunked body on GET: drained, pipelined request answered" "2" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /sub/ HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c 'HTTP/1.1 200')"
check "malformed chunked body: response, then close" "1" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nGET /sub/ HTTP/1.1\r\nHost: l\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c '^HTTP/1.1')"
check "Content-Length above max_body_size: 413" "HTTP/1.1 413 Content Too Large" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 999999999\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "413 closes the connection" "1" "$(printf 'GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 999999999\r\n\r\nGET / HTTP/1.1\r\nHost: l\r\n\r\n' | ncq 127.0.0.1 8080 | grep -c '^HTTP/1.1')"
check "Expect: 100-continue not read by handler: final answer, no 100, close" "405 close" "$(printf 'POST / HTTP/1.1\r\nHost: l\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n' | ncq 127.0.0.1 8080 | tr -d '\r' | awk '/^HTTP\/1.1/{s=$2} /^Connection:/{c=$2} END{print s, c}')"
check "unknown transfer coding: 501" "HTTP/1.1 501 Not Implemented" "$(printf 'POST / HTTP/1.1\r\nHost: l\r\nTransfer-Encoding: gzip\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "Expect other than 100-continue: 417" "HTTP/1.1 417 Expectation Failed" "$(printf 'POST / HTTP/1.1\r\nHost: l\r\nContent-Length: 1\r\nExpect: x\r\n\r\n' | ncq 127.0.0.1 8080 | head -1 | tr -d '\r')"
check "curl POST 405 keeps the connection for the next request" "0" "$(curl -sS -o /dev/null -o /dev/null -w '%{num_connects}\n' -d 'a=b' http://127.0.0.1:8080/ http://127.0.0.1:8080/ | tail -1)"
# ---- access log (A5): vhost_combined format (host:port in front, the default since alpha.120), buffered per worker, flushed each second ----
curl -sS -o /dev/null -A 'agensio-test/1.0' -e 'http://ref.example/' http://127.0.0.1:8080/
curl -sS -o /dev/null -I http://127.0.0.1:8080/
curl -sS -o /dev/null http://127.0.0.1:8080/nope
sleep 1.2
IDXLEN=$(wc -c < bench/www/index.html | tr -d ' ')
check "access log: GET line with status, size, referer, agent" "1" "$(grep -c "^127.0.0.1:8080 127.0.0.1 - - \[.*\] \"GET / HTTP/1.1\" 200 $IDXLEN \"http://ref.example/\" \"agensio-test/1.0\"$" bench/tmp/access.log)"
check "access log: HEAD counts no body bytes" "yes" "$(grep -q '"HEAD / HTTP/1.1" 200 0 ' bench/tmp/access.log && echo yes)"
check "access log: 404 logged" "yes" "$(grep -q '"GET /nope HTTP/1.1" 404 ' bench/tmp/access.log && echo yes)"
check "access log: 405 POST logged" "yes" "$(grep -q '"POST / HTTP/1.1" 405 ' bench/tmp/access.log && echo yes)"
check "access log: streamed 10MB logs its size" "yes" "$(grep -q '"GET /big.bin HTTP/1.1" 200 10485760 ' bench/tmp/access.log && echo yes)"
check "access log: unparsable request logged as 400" "yes" "$(grep -q '"-" 400 ' bench/tmp/access.log && echo yes)"
check "access log: 501 logged with its request line" "yes" "$(grep -q '"POST / HTTP/1.1" 501 ' bench/tmp/access.log && echo yes)"
mv bench/tmp/access.log bench/tmp/access.log.1
kill -USR1 $PID; sleep 0.3
curl -sS -o /dev/null http://127.0.0.1:8080/style.css; sleep 1.2
check "access log: SIGUSR1 reopens the file" "yes" "$([ -s bench/tmp/access.log ] && grep -q '"GET /style.css HTTP/1.1" 200 ' bench/tmp/access.log && echo yes)"
curl -sS -o /dev/null -H 'X-Forwarded-For: 198.51.100.7' http://127.0.0.1:8080/style.css; sleep 1.2
check "access log: client address from a trusted proxy" "yes" "$(grep -q '^127.0.0.1:8080 198.51.100.7 - - .*"GET /style.css' bench/tmp/access.log && echo yes)"
# An X-Forwarded-For entry with a port, as some load balancers write it (alpha.52 report,
# finding 3): the address without the port, for IPv4 and for a bracketed IPv6.
curl -sS -o /dev/null -H 'X-Forwarded-For: 198.51.100.9:1234' 'http://127.0.0.1:8080/style.css?xff-port4'
curl -sS -o /dev/null -H 'X-Forwarded-For: [2001:db8::9]:443' 'http://127.0.0.1:8080/style.css?xff-port6'
curl -sS -o /dev/null -H 'X-Forwarded-For: 198.51.100.9:99999' 'http://127.0.0.1:8080/style.css?xff-portbad'; sleep 1.2
check "access log: an X-Forwarded-For entry with a port is the address without it (IPv4, [IPv6]); a port above 65535 is garbage, so the client is the proxy" "198.51.100.9 2001:db8::9 127.0.0.1" "$(grep -F 'xff-port4' bench/tmp/access.log | tail -1 | cut -d' ' -f2) $(grep -F 'xff-port6' bench/tmp/access.log | tail -1 | cut -d' ' -f2) $(grep -F 'xff-portbad' bench/tmp/access.log | tail -1 | cut -d' ' -f2)"
# A dual-stack listener records an IPv4 client as IPv4, never as ::ffff:127.0.0.1 (2026-10-07),
# and an IPv6 client as itself; a mapped X-Forwarded-For entry is unmapped too.
# A server of its own, because a listener on [::] is public and the main configuration's
# protection checks hold it to loopback.
mkdir -p bench/tmp/dual; rm -f bench/tmp/dual/access.log bench/tmp/dual/error.log
# It trusts no proxy, as most hosts do, so nothing asks for a client's address before the log
# line; the TLS listener is for the aborts below.
printf '[server]\nworkers = 1\n[log]\naccess = "%s/bench/tmp/dual/access.log"\nerror = "%s/bench/tmp/dual/error.log"\n[[site]]\nlisten = ["[::]:8101"]\nroot = "%s/bench/www"\n[[site]]\nlisten = ["127.0.0.1:18921"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/dual/agensio.toml
"$BIN" -c bench/tmp/dual/agensio.toml > bench/tmp/dual/server.out 2>&1 & DUALPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8101 2>/dev/null && nc -z 127.0.0.1 18921 2>/dev/null && break; sleep 0.1; done
curl -sS -o /dev/null 'http://127.0.0.1:8101/style.css?dual-v4'
curl -sS -o /dev/null -g 'http://[::1]:8101/style.css?dual-v6'
curl -sS -o /dev/null -H 'X-Forwarded-For: ::ffff:198.51.100.8' 'http://127.0.0.1:8080/style.css?dual-xff'
curl -sS -o /dev/null -X FROB 'http://127.0.0.1:8101/dual-frob'
# A client that goes away mid-response (alpha.57 report, finding 2): it reads the start of a large
# file and resets the connection. Its line names it, as a complete request's does; until
# alpha.58 the address was asked of the socket when the line was written, after the reset, and
# the line said "-", so fail2ban could not attribute it.
python3 - <<'PYABORT'
import socket, ssl, struct
def cut(family, host, port, agent, tls):
    s = socket.create_connection((host, port))
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname="localhost")
    s.sendall(("GET /big.bin HTTP/1.1\r\nHost: localhost\r\nUser-Agent: %s\r\n\r\n" % agent).encode())
    got = 0
    while got < 65536:
        b = s.recv(16384)
        if not b:
            break
        got += len(b)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with a reset
    s.close()
cut(socket.AF_INET, "127.0.0.1", 8101, "agensio-abort-plain", False)
cut(socket.AF_INET, "127.0.0.1", 18921, "agensio-abort-tls", True)
cut(socket.AF_INET6, "::1", 8101, "agensio-abort-v6", False)
PYABORT
sleep 1.2
kill $DUALPID 2>/dev/null; wait $DUALPID 2>/dev/null
check "access log: a client that resets mid-response is named in its line, over plain HTTP, TLS and IPv6 (alpha.57 report: \"-\")" "127.0.0.1 127.0.0.1 ::1" \
  "$(for a in plain tls v6; do grep -F "agensio-abort-$a" bench/tmp/dual/access.log | tail -1 | cut -d' ' -f2; done | tr '\n' ' ' | sed 's/ $//')"
check "access log: a dual-stack listener records an IPv4 client as IPv4, an IPv6 one as IPv6; a mapped X-Forwarded-For entry unmapped" "127.0.0.1 ::1 198.51.100.8" "$(grep -F 'dual-v4' bench/tmp/dual/access.log | tail -1 | cut -d' ' -f2) $(grep -F 'dual-v6' bench/tmp/dual/access.log | tail -1 | cut -d' ' -f2) $(grep -F 'dual-xff' bench/tmp/access.log | tail -1 | cut -d' ' -f2)"
check "an unknown method's error-log line names the client on a server that trusts no proxy (before, \"from  (405)\": the address was filled only on need)" "1" "$(grep -c "unrecognised method 'FROB' for /dual-frob from 127.0.0.1 (405)" bench/tmp/dual/error.log)"
# Fewer records (0.1.0-alpha.128, docs/configuration.md 8b): a site's excluded paths write no access-log
# line, on any method and over HTTP/1.1 and HTTP/2, and the error log's lines about them name no client;
# a path that leaves the prefix once cleaned is logged; the site's rotated files past its days go
# (AGENSIO_LOG_EXPIRE_SECONDS=1: the first run a second after the start), the newer one stays.
LX=bench/tmp/logex
rm -rf $LX; mkdir -p $LX/logs/sites $LX/www
printf 'x\n' > $LX/www/index.html
for d in 5 1; do
  printf 'ex.test:18931 203.0.113.7 - - [%s] "GET /api/notices/1.json HTTP/1.1" 200 5 "-" "planted"\n' \
    "$(python3 -c "import time; print(time.strftime('%d/%b/%Y:%H:%M:%S %z', time.localtime(time.time() - $d * 86400)))")" > $LX/logs/sites/ex.test.log.$((d == 5 ? 2 : 1))
done
printf '[server]\nworkers = 1\nprotocols = ["h2c", "h1"]\n[log]\naccess = "%s/%s/logs/access.log"\nerror = "%s/%s/logs/error.log"\nlevel = "info"\n[[site]]\nserver_name = ["ex.test"]\nlisten = ["127.0.0.1:18931"]\nroot = "%s/%s/www"\nmax_body_size = "1KB"\naccess_log = "logs/sites/ex.test.log"\naccess_log_exclude_paths = ["/api/notices/", "/healthz"]\naccess_log_keep_days = 3\n' \
  "$ROOT" $LX "$ROOT" $LX "$ROOT" $LX > $LX/agensio.toml
AGENSIO_LOG_EXPIRE_SECONDS=1 "$BIN" -c $LX/agensio.toml > $LX/server.out 2>&1 & LXPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18931 2>/dev/null && break; sleep 0.1; done
LXS=http://127.0.0.1:18931
lx() { command curl -sS -o /dev/null -H 'Host: ex.test' "$@"; }
lx "$LXS/api/notices/1.json?lx-h1"
lx -X POST -d a=1 "$LXS/api/notices/1.json?lx-post"
lx -I "$LXS/healthz?lx-head"
lx --http2-prior-knowledge "$LXS/api/notices/2.json?lx-h2"
lx -X FROB "$LXS/api/notices/m?lx-frob"
head -c 2048 /dev/zero | lx -H 'Content-Type: application/octet-stream' --data-binary @- "$LXS/api/notices/up?lx-413"
lx --path-as-is "$LXS/api/notices/../../index.html?lx-climb"
lx "$LXS/index.html?lx-kept"
lx "$LXS/healthzx?lx-near"
lx --http2-prior-knowledge "$LXS/index.html?lx-h2-kept"
lx -X FROB "$LXS/m?lx-frob-kept"
head -c 2048 /dev/zero | lx -H 'Content-Type: application/octet-stream' --data-binary @- "$LXS/up?lx-413-kept"
sleep 2.2  # the access log's flush (a second) and the expiry's first run
kill $LXPID 2>/dev/null; wait $LXPID 2>/dev/null
check "access_log_exclude_paths: no line for an excluded path on any method or protocol, in the site's log or the server's; a path that leaves the prefix once cleaned, one beside it and the rest are logged" "0 6" \
  "$(cat $LX/logs/access.log $LX/logs/sites/ex.test.log 2>/dev/null | grep -cE 'lx-(h1|post|head|h2|frob|413) HTTP') $(grep -cE 'lx-(climb|kept|near|h2-kept|frob-kept|413-kept) HTTP' $LX/logs/sites/ex.test.log)"
check "access_log_exclude_paths: the error log's lines about an excluded request name no client (a 413, an unknown method), the same lines elsewhere do" "1 1 1 1" \
  "$(grep -c 'site ex.test: a request body of 2 KB from - refused with 413' $LX/logs/error.log) $(grep -c 'site ex.test: a request body of 2 KB from 127.0.0.1 refused with 413' $LX/logs/error.log) $(grep -cF "for /api/notices/m?lx-frob from - (405)" $LX/logs/error.log) $(grep -cF "for /m?lx-frob-kept from 127.0.0.1 (405)" $LX/logs/error.log)"
check "access_log_keep_days: the rotated file holding a line older than the site's days is deleted and said so, the newer one kept" "gone kept 1" \
  "$([ -e $LX/logs/sites/ex.test.log.2 ] && echo there || echo gone) $(grep -q planted $LX/logs/sites/ex.test.log.1 && echo kept) $(grep -c 'access_log_keep_days: 1 rotated access log file(s) past their site.s days removed: .*/ex.test.log.2$' $LX/logs/error.log)"
# ---- The server's addresses (docs/configuration.md 1c, 2026-11-03): named in the main file they are
# open at start with no site on them, a site created without an address attaches by a reload, a site
# with 0.0.0.0:P of its own beside the server's [::]:P is named, and without the keys a site on the
# defaults is refused with the way rather than promised a restart the reload cannot keep.
# The root is filled after its site is created: a static site over files waits for approval (alpha.136).
rm -rf bench/tmp/lsrv/www; mkdir -p bench/tmp/lsrv/sites.d bench/tmp/lsrv/www; rm -f bench/tmp/lsrv/sites.d/*.toml bench/tmp/lsrv/control.sock
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\nlisten_plain = ["[::]:18102"]\nlisten_tls = ["127.0.0.1:18447"]\n[log]\naccess = "%s/bench/tmp/lsrv/access.log"\nerror = "%s/bench/tmp/lsrv/error.log"\n[control]\nsocket = "%s/bench/tmp/lsrv/control.sock"\naudit = "%s/bench/tmp/lsrv/audit.log"\n[[site]]\nserver_name = ["other.test"]\nlisten = ["127.0.0.1:18103"]\nroot = "%s/bench/tmp/lsrv/www"\n' "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/lsrv/agensio.toml
"$BIN" -c bench/tmp/lsrv/agensio.toml > bench/tmp/lsrv/server.out 2>&1 & LSRVPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18102 2>/dev/null && nc -z 127.0.0.1 18103 2>/dev/null && break; sleep 0.1; done  # not 18447: a probe there counts as a refused handshake
LCS=bench/tmp/lsrv/control.sock
check "1c: the server's addresses are open at start with no site on them: 421 there, status lists the listener with no site, the TLS one closes a connection before any handshake and counts it" "421 [::]:18102 0 closed 1" \
  "$(code http://127.0.0.1:18102/) $(curl -sS --unix-socket $LCS http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin); l=[x for x in d["listeners"] if x["address"]=="[::]:18102"][0]; print(l["address"], int(l["sites"]))') $(python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",18447), timeout=3); s.sendall(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"); print("closed" if s.recv(1)==b"" else "answered")' 2>/dev/null || echo closed) $(sleep 0.3; curl -sS --unix-socket $LCS http://control/v1/status | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["tls_handshakes_refused"]))')"
"$BIN" ctl site-create --domain lsrv.test --app static --no-user --https none --root "$ROOT/bench/tmp/lsrv/www" --yes --reason 1c --socket $LCS > bench/tmp/lsrv/create.json 2>&1
echo lsrv > bench/tmp/lsrv/www/index.html
check "1c: a site created without an address takes the server's and attaches by a reload: no listen line in its file, site_show says listen_default, it answers on the server's address" "yes True 200 lsrv" \
  "$(grep -q "server's addresses" bench/tmp/lsrv/sites.d/lsrv.test.toml && ! grep -q '^listen = ' bench/tmp/lsrv/sites.d/lsrv.test.toml && echo yes) $(curl -sS --unix-socket $LCS http://control/v1/sites/lsrv.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["listen_default"])') $(code -H 'Host: lsrv.test' http://127.0.0.1:18102/) $(curl -sS -H 'Host: lsrv.test' http://127.0.0.1:18102/)"
"$BIN" ctl site-update lsrv.test --listen-plain 0.0.0.0:18102 --yes --reason 1c --socket $LCS > bench/tmp/lsrv/split.json 2>&1
check "1c: a site's own 0.0.0.0:P beside the server's [::]:P is written with the warning that it takes every IPv4 connection of the port (listen_family_split), and health says so" "0 listen_family_split yes listen_family_split" \
  "$(echo $?) $(python3 -c 'import json; d=json.load(open("bench/tmp/lsrv/split.json")); print("listen_family_split" if any("takes every IPv4 connection" in str(w) for w in d.get("warnings", [])) else "none")' 2>/dev/null) $(grep -q '^listen = \["0.0.0.0:18102"\]' bench/tmp/lsrv/sites.d/lsrv.test.toml && echo yes) $(curl -sS --unix-socket $LCS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(",".join(sorted({f["code"] for f in d["findings"] if f["code"].startswith("listen_")})))' | sed 's/.*listen_family_split.*/listen_family_split/')"
"$BIN" ctl site-update lsrv.test --listen-default --yes --reason 1c --socket $LCS > bench/tmp/lsrv/back.json 2>&1
check "1c: --listen-default hands the site back to the server's addresses: no listen line, no warning, served on the server's address" "yes none 200" \
  "$(! grep -q '^listen = ' bench/tmp/lsrv/sites.d/lsrv.test.toml && echo yes) $(curl -sS --unix-socket $LCS http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(",".join(sorted({f["code"] for f in d["findings"] if f["code"].startswith("listen_")})) or "none")') $(code -H 'Host: lsrv.test' http://127.0.0.1:18102/)"
"$BIN" ctl site-update lsrv.test --listen-plain '[::]:18102,192.0.2.10:18102' --dry-run --socket $LCS > bench/tmp/lsrv/garbled.json 2>&1
check "ctl: a listen address that is not one IP host:port is refused by the dry run as by the real call, with the form, nothing written (the alpha.123 report)" "1 yes yes" \
  "$(echo $?) $(grep -q 'one address, host:port with an IP host' bench/tmp/lsrv/garbled.json && echo yes) $(! grep -q '^listen = ' bench/tmp/lsrv/sites.d/lsrv.test.toml && echo yes)"
"$BIN" ctl site-update lsrv.test --listen-plain 0.0.0.0:18102 --dry-run --socket $LCS > bench/tmp/lsrv/dry.json 2>&1
check "ctl: a dry run needs no --yes, it changes nothing (the alpha.122 report): the answer says dry_run, carries the split warning, the file is untouched" "0 True yes yes" \
  "$(echo $?) $(python3 -c 'import json; d=json.load(open("bench/tmp/lsrv/dry.json")); print(d.get("dry_run"))' 2>/dev/null) $(grep -q 'takes every IPv4 connection' bench/tmp/lsrv/dry.json && echo yes) $(! grep -q '^listen = ' bench/tmp/lsrv/sites.d/lsrv.test.toml && echo yes)"
kill $LSRVPID 2>/dev/null; wait $LSRVPID 2>/dev/null
# Only listen_plain named (the alpha.120 report, problem B): the TLS default is a site's when one uses
# it and is never opened at start on its own; before, [::]:443 was opened beside it and an unprivileged
# start died binding it.
rm -f bench/tmp/lsrv/control.sock
printf '[server]\nworkers = 1\nlisten_plain = ["[::]:18104"]\n[log]\naccess = "%s/bench/tmp/lsrv/access.log"\nerror = "%s/bench/tmp/lsrv/error.log"\n[control]\nsocket = "%s/bench/tmp/lsrv/control.sock"\naudit = "%s/bench/tmp/lsrv/audit.log"\n[[site]]\nserver_name = ["lonely.test"]\nroot = "%s/bench/tmp/lsrv/www"\n' "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/lsrv/plain.toml
"$BIN" -c bench/tmp/lsrv/plain.toml > bench/tmp/lsrv/plain.out 2>&1 & LSRVPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18104 2>/dev/null && [ -S $LCS ] && break; sleep 0.1; done
check "1c: with listen_plain alone named the server opens only it, no [::]:443 for a TLS default no site uses: one listener, the site answers, the start line says so" "[::]:18104 200 0" \
  "$(curl -sS --unix-socket $LCS http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print(",".join(x["address"] for x in d["listeners"]))' 2>/dev/null || echo "$(tail -1 bench/tmp/lsrv/plain.out)") $(code -H 'Host: lonely.test' http://127.0.0.1:18104/) $(grep -c ':443' bench/tmp/lsrv/plain.out)"
kill $LSRVPID 2>/dev/null; wait $LSRVPID 2>/dev/null
# The main server names no listen keys and no site is on the defaults, which are below 1024 and the
# server runs unprivileged: a site without an address is refused up front with the way.
"$BIN" ctl site-create --domain nokeys.test --app static --no-user --https none --root "$ROOT/bench/tmp/lsrv/www" --yes --reason 1c --socket bench/tmp/control.sock > bench/tmp/lsrv/nokeys.json 2>&1
check "1c: on a server whose main file names no addresses, a site without one is refused with listen_unbound and the two lines plus the restart, no file written" "listen_unbound True yes none" \
  "$(python3 -c 'import json; d=json.load(open("bench/tmp/lsrv/nokeys.json")); p=[x for x in d.get("problems", []) if x["code"]=="listen_unbound"]; print(p[0]["code"] if p else d, bool(p and p[0].get("blocks", True)))') $(grep -q 'listen_tls = \[' bench/tmp/lsrv/nokeys.json && grep -q 'systemctl restart agensio' bench/tmp/lsrv/nokeys.json && echo yes) $(ls bench/tmp/sites.d/nokeys.test.toml 2>/dev/null || echo none)"
printf '<html><body>changed</body></html>\n' > bench/www/sub/index.html; sleep 1.2
check "revalidation picks up change" "changed" "$(curl -sS http://127.0.0.1:8080/alias/ | sed 's/<[^>]*>//g')"
printf '<html><body>sub index</body></html>\n' > bench/www/sub/index.html
# Streamed files (above cache.max_file_size = 4MB) keep a cached descriptor; a replaced file
# with a different size must be picked up after the revalidate interval.
head -c 5242880 /dev/urandom > bench/www/stream.bin
S1=$(sum < bench/www/stream.bin)
check "streamed file body" "$S1" "$(curl -sS http://127.0.0.1:8080/stream.bin | sum)"
check "streamed file body again (cached descriptor)" "$S1" "$(curl -sSk https://127.0.0.1:8443/stream.bin | sum)"
head -c 6291456 /dev/urandom > bench/www/stream.bin.new && mv -f bench/www/stream.bin.new bench/www/stream.bin; sleep 1.2
S2=$(sum < bench/www/stream.bin)
check "streamed file replaced: new body" "$S2" "$(curl -sS http://127.0.0.1:8080/stream.bin | sum)"
check "streamed file replaced: new length" "6291456" "$(curl -sSI http://127.0.0.1:8080/stream.bin | tr -d '\r' | awk '/^Content-Length/{print $2}')"
rm -f bench/www/stream.bin

# A clean stop: exit 0, and a sanitizer build reports nothing on the way out (2026-10-14: the
# certificate watch's timer outlived worker 0's context at every exit of a server with TLS).
kill $PID; wait $PID 2>/dev/null; rc=$?
check "SIGTERM stops the server with exit 0; no sanitizer report in its stderr" "0 0" "$rc $(grep -c 'ERROR: AddressSanitizer\|runtime error:' bench/tmp/server.err)"

# Second instance with symlinks = "deny", hidden_files = true and a 2-request keep-alive cap.
# One worker here: the FastCGI pool limits are per worker, so the 503 check needs both
# requests on the same worker.
sed 's/^workers = .*/workers = 1/; s/^default = true/default = true\nsymlinks = "deny"\nhidden_files = true/; s/^max_requests_per_connection = .*/max_requests_per_connection = 2\nbody_timeout = 1/; s/^access = \(.*\)/access = \1\nformat = "json"/' bench/tmp/agensio-test.toml > bench/tmp/agensio-test2.toml
# A ".php" suffix location on the plain site: it takes a .php below a static prefix (/app/x.php),
# like an nginx regex location, and none below a FastCGI prefix (/php/), which takes its own subtree
# (docs/design-refusals.md 7.2; before 0.1.0-alpha.164 the suffix location took /php/params.php too).
python3 - bench/tmp/agensio-test2.toml <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
i = text.find("[[site]]", text.find("[[site]]") + 1)  # before the second site: the block joins the first
text = text[:i] + '[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\n\n' + text[i:]
# Pool bounds are per upstream: set them once on the site so every location agrees.
text = text.replace('php = { socket = ', 'php = { max_connections = 1, queue_depth = 0, socket = ')
open(path, "w").write(text)
PY
"$BIN" -c bench/tmp/agensio-test2.toml >/dev/null 2>&1 &
PID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8080 2>/dev/null && break; sleep 0.1; done
check "symlink outside root refused with symlinks=deny" "404" "$(code http://127.0.0.1:8080/outside.txt)"
check "regular file still served with symlinks=deny" "200" "$(code http://127.0.0.1:8080/)"
check "dotfile served with hidden_files=true" "200" "$(code http://127.0.0.1:8080/.env)"
three=$(printf 'GET / HTTP/1.1\r\nHost: l\r\n\r\nGET / HTTP/1.1\r\nHost: l\r\n\r\nGET / HTTP/1.1\r\nHost: l\r\n\r\n' | ncq 127.0.0.1 8080)
check "request cap: 2 responses then close" "2" "$(echo "$three" | grep -c '^HTTP/1.1 200')"
check "request cap: Connection: close on last" "1" "$(echo "$three" | grep -c '^Connection: close')"
sleep 1.2
check "access log: json format" "yes" "$(grep -q '^{"time":"[0-9T:+-]*","remote":"127.0.0.1","host":"127.0.0.1:8080","method":"GET","target":"/","proto":"HTTP/1.1","status":200,"bytes":[0-9]*,"referer":"","user_agent":"curl/[^"]*"}$' bench/tmp/access.log && echo yes)"
# The .php location takes its ending in any case and with trailing dots, as refuse does, and runs only the
# spelling it names (docs/design-refusals.md 7.2, 2026-12-22): before, these went past it, and this site,
# which refuses no ending on /, sent them as files, the PHP source with them.
printf '<?php echo 1;' > bench/www/Spell.PHP
printf '<?php echo 1;' > 'bench/www/spell.php.'
check "php: a script spelled otherwise than its location's ending (Spell.PHP, spell.php.) is 404, never sent as a file" "404 404 no-source" \
  "$(code http://127.0.0.1:8080/Spell.PHP) $(code 'http://127.0.0.1:8080/spell.php.') $(curl -sS http://127.0.0.1:8080/Spell.PHP 'http://127.0.0.1:8080/spell.php.' | grep -q '<?php' && echo LEAK || echo no-source)"
rm -f bench/www/Spell.PHP 'bench/www/spell.php.'
if [ -n "$FPM_PID" ]; then
  check "php: suffix location under the site root" "hello GET 5" "$(curl -sS 'http://127.0.0.1:8080/hello.php?x=5')"
  check "php: the executed script never shows its source" "no-source" "$(curl -sS http://127.0.0.1:8080/hello.php | grep -q '<?php' && echo LEAK || echo no-source)"
  check "php: suffix location with PATH_INFO" "hello GET 6" "$(curl -sS 'http://127.0.0.1:8080/hello.php/more/path?x=6')"
  check "php: suffix beats a static prefix (documented, like nginx regex)" "yes" "$(curl -sS 'http://127.0.0.1:8080/app/x.php' | grep -q '404 Not Found' && echo yes)"
  check "php: a FastCGI prefix takes a .php below it (its alias's script), never the suffix location (the alpha.163 report's F4)" "yes" \
    "$(curl -sS 'http://127.0.0.1:8080/php/params.php?f4=1' | grep -q '"QUERY_STRING":"f4=1"' && echo yes)"
  cp tests/php/slow.php bench/www/slow.php
  curl -sS -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/slow.php?s=1' > bench/tmp/q1.txt &
  QPID=$!
  sleep 0.3
  curl -sSi 'http://127.0.0.1:8080/slow.php?s=1' | tr -d '\r' > bench/tmp/q2.txt
  wait $QPID
  check "php: pool of 1 with no queue: second request gets 503 at once" "200 503" "$(cat bench/tmp/q1.txt) $(awk '/^HTTP/{print $2}' bench/tmp/q2.txt)"
  check "php: 503 carries Retry-After" "yes" "$(grep -q '^Retry-After: ' bench/tmp/q2.txt && echo yes)"
  check "php: pool_saturated reason logged, naming php.queue_depth and php.max_connections (the alpha.143 report, N2: bare keys before)" "yes" "$(grep -q 'pool_saturated for .*slow.php: the queue was full (php.queue_depth = 0) behind the connections to php-fpm busy on this worker (php.max_connections = 1)' bench/tmp/error.log && echo yes)"
  curl -sS -o /dev/null http://127.0.0.1:8080/php/; sleep 1.2
  check "access log: upstream field for php" "yes" "$(grep -q '"target":"/php/".*"upstream":"ok"}$' bench/tmp/access.log && echo yes)"
  kill $FPM_PID; wait $FPM_PID 2>/dev/null; FPM_PID=""; sleep 0.3
  check "php: fpm gone gives 502" "502" "$(code http://127.0.0.1:8080/php/)"
  check "-t warns about the unreachable upstream" "yes" "$(t=$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 >/dev/null); grep -q 'warning: fastcgi upstream' <<< "$t" && echo yes)"
  check "php: 502 reason names the socket" "yes" "$(grep -q -E 'socket_missing|connect_refused' bench/tmp/error.log && echo yes)"
fi
# Range requests (E1) on a cached file (1 KB index, served from memory), a cached file above
# the sendfile threshold (100 KB css, sent by the kernel from the entry's descriptor) and a
# streamed file (10 MB): the slice bytes, Content-Range, 416, If-Range, suffix and open ranges.
for f in index.html:/ style.css:/style.css big.bin:/big.bin; do
  name=${f%%:*}; url=http://127.0.0.1:8080${f#*:}; size=$(stat -c %s bench/www/$name)
  check "range: $name bytes 10-19" "206 bytes 10-19/$size $(dd if=bench/www/$name bs=1 skip=10 count=10 2>/dev/null | sum)" "$(curl -sS -r 10-19 -o bench/tmp/range.bin -w '%{http_code} ' $url)$(curl -sS -r 10-19 -D - -o /dev/null $url | tr -d '\r' | awk '/^Content-Range:/{print $2" "$3}') $(sum < bench/tmp/range.bin)"
  check "range: $name last 7 bytes" "$(tail -c 7 bench/www/$name | sum)" "$(curl -sS -H 'Range: bytes=-7' $url | sum)"
  check "range: $name open-ended from the middle" "$(tail -c +$((size/2 + 1)) bench/www/$name | sum)" "$(curl -sS -H "Range: bytes=$((size/2))-" $url | sum)"
  check "range: $name past the end is 416 with the size" "416 bytes */$size" "$(curl -sS -H "Range: bytes=$size-" -D - -o /dev/null $url | tr -d '\r' | awk '/^HTTP/{c=$2} /^Content-Range:/{r=$2" "$3} END{print c, r}')"
done
check "range: 200 advertises Accept-Ranges" "Accept-Ranges: bytes" "$(curl -sSI http://127.0.0.1:8080/ | tr -d '\r' | grep '^Accept-Ranges')"
check "range: If-Range with the current ETag gives the slice" "206" "$(ET=$(curl -sSI http://127.0.0.1:8080/ | tr -d '\r' | awk '/^ETag/{print $2}'); code -r 0-9 -H "If-Range: $ET" http://127.0.0.1:8080/)"
check "range: If-Range with another ETag gives the whole body" "200" "$(code -r 0-9 -H 'If-Range: "nope"' http://127.0.0.1:8080/)"
check "range: several ranges give the whole body" "200" "$(code -H 'Range: bytes=0-1,5-6' http://127.0.0.1:8080/)"
check "range: HEAD with a range has the headers and no body" "206 0" "$(curl -sS -I -r 0-9 -o /dev/null -w '%{http_code} %{size_download}' http://127.0.0.1:8080/)"
check "range: slice over TLS" "$(dd if=bench/www/big.bin bs=1 skip=5000000 count=100 2>/dev/null | sum)" "$(curl -sSk -r 5000000-5000099 https://127.0.0.1:8443/big.bin | sum)"
check "range: keep-alive after a partial answer" "1 0" "$(curl -sS -r 0-9 -o /dev/null -o /dev/null -w '%{num_connects} ' http://127.0.0.1:8080/ http://127.0.0.1:8080/style.css | sed 's/ $//')"
# Reverse proxy (D1) against the benchmark upstream: bodies of every framing, streaming,
# forwarded request bodies (memory, spilled, chunked, streamed), errors, keep-alive reuse.
if [ -n "$UP_PID" ]; then
  P=http://127.0.0.1:8091
  UPS=http://127.0.0.1:9107
  check "proxy: json passthrough" '{"ok":true,"service":"upstream"}' "$(curl -sS $P/json)"
  check "proxy: status and length of a 100 KB body" "200 102399" "$(curl -sS -o /dev/null -w '%{http_code} %{size_download}' $P/big)"
  check "proxy: chunked upstream body re-framed with Content-Length" "Content-Length: 32" "$(curl -sSi $P/chunked | tr -d '\r' | grep '^Content-Length')"
  check "proxy: chunked body content" '{"ok":true,"service":"upstream"}' "$(curl -sS $P/chunked)"
  check "proxy: streaming location, a chunked answer that arrived whole goes out with the length counted, as from a buffering one" "Content-Length: 32" "$(curl -sSi $P/stream/chunked | tr -d '\r' | grep -iE '^(Transfer-Encoding|Content-Length)')"
  check "proxy: streaming body content" '{"ok":true,"service":"upstream"}' "$(curl -sS $P/stream/chunked)"
  check "proxy: streamed 100 KB body" "102399" "$(curl -sS $P/stream/big | wc -c | tr -d ' ')"
  check "proxy: upstream Connection: close answered, client kept" "200 1 200 0" "$(curl -sS -o /dev/null -o /dev/null -w '%{http_code} %{num_connects} ' $P/close $P/json | sed 's/ $//')"
  check "proxy: location prefix replaced by the upstream URI" "200" "$(code "$P/api/json")"
  # Until 0.1.0-alpha.168 path = "/head" took every path beginning with those letters, and the origin was
  # asked for "/ers" here; and below it for "//headers", the upstream's slash and the rest's.
  check "proxy: a location's path without its last slash is that folder: not /headers beside it, and /head/headers asks the origin with one slash" \
    "GET /headers?q=1 HTTP/1.1|GET /headers?q=2 HTTP/1.1|GET /headers?q=3 HTTP/1.1|" \
    "$(for p in '/headers?q=1' '/head/headers?q=2' '/%68ead/headers?q=3'; do curl -sS "$P$p" | tr -d '\r' | head -1 | tr '\n' '|'; done)"
  # The same location asked with its prefix spelled another way (an escape, a dot segment): the rest
  # of the path comes from the normalised path, which is decoded, and is escaped again (RFC 3986
  # 2.2, 2.4; RFC 9112 3). Until 0.1.0-alpha.159 it went out as decoded: "%3F" became the "?" of the
  # origin's request line and "%20" a space in it, so the origin was asked for /headers and /json
  # (200) where the client had named another path (404), and a rule on that path was stepped around.
  check "proxy: a path's escaped '?' or space stays data when the location's prefix is spelled another way" "404 404 404 404" \
    "$(code "$P/api/headers%3Fzz") $(code "$P/%61pi/headers%3Fzz") $(code "$P/%61pi/json%20x") $(code --path-as-is "$P/./api/json%23")"
  check "proxy: an address rule on a path below such a location holds for every spelling of the prefix" "403 403 403 404 404" \
    "$(code $P/guarded/headers) $(code $P/%67uarded/headers) $(code --path-as-is $P/./guarded/headers) $(code "$P/%67uarded/headers%3Fz") $(code --path-as-is "$P/./guarded/headers%23")"
  # Until 0.1.0-alpha.169 a ".." after the prefix went on as sent and the origin resolved it, past the upstream's
  # path: "/api/../api/x" asked for "/../api/x" here. It is asked for the path the rules judged; a "%2F" with no
  # such segment, and dots in the query, stay as sent (RFC 3986 6.2.2.3).
  check "proxy: a '.' or '..' segment never reaches the origin: it is asked for the cleaned path, over HTTP/1.1 and HTTP/2" \
    "GET /headers HTTP/1.1|GET /headers?q=/../b HTTP/1.1|GET /headers HTTP/1.1|GET /headers HTTP/1.1|GET /headers HTTP/1.1|GET /headers HTTP/1.1|" \
    "$(for p in /api/../api/headers '/api/%2e%2E/api/headers?q=/../b' /api/..%2fapi/headers /api/a%2Fb/../../headers /api/./headers; do curl -sS --path-as-is "$P$p" | tr -d '\r' | head -1 | tr '\n' '|'; done; command curl -sS --http2-prior-knowledge --path-as-is $P/api/x/../headers | tr -d '\r' | head -1 | tr '\n' '|')"
  check "proxy: the query of such a request reaches the origin as sent" "GET /headers?q=a%20b&r=%3F HTTP/1.1" "$(curl -sS "$P/%61pi/headers?q=a%20b&r=%3F" | tr -d '\r' | head -1)"
  check "proxy: HEAD has no body" "200 0" "$(curl -sS -I $P/json -o /dev/null -w '%{http_code} %{size_download}')"
  # The origin's HEAD answer names the GET's length; it is passed through (RFC 9110 8.6), not
  # replaced by the empty body's 0 as until 2026-10-30.
  check "proxy: a HEAD carries the origin's Content-Length" "32" "$(curl -sS -I $P/json | cl)"
  check "proxy: upstream 404 passed through" "404" "$(code $P/nope)"
  check "proxy: upstream Server and Date replaced by ours" "1 1" "$(curl -sSi $P/json | tr -d '\r' | awk '/^Server:/{s++} /^Date:/{d++} END{print s, d}')"
  check "proxy: POST body forwarded (memory)" "hello proxy" "$(printf 'hello proxy' | curl -sS --data-binary @- $P/echo)"
  # Each answer in its own site's access log, whatever the worker served while it waited on
  # its origin (2026-09-27: HTTP/1 logged it under the worker's last routed site), and a 413
  # for a declared body too, over HTTP/1.1 and HTTP/2 (it was in no access log at all).
  curl -s -o /dev/null -H 'Host: loga.test' 'http://127.0.0.1:8086/api/slow?ms=400' & LA=$!
  sleep 0.1; for i in 1 2 3; do curl -s -o /dev/null -H 'Host: logb.test' http://127.0.0.1:8086/; done; wait $LA
  head -c 2000000 /dev/zero > bench/tmp/two-mb
  curl -s -o /dev/null -H 'Host: loga.test' --data-binary @bench/tmp/two-mb http://127.0.0.1:8086/api/echo
  command curl -s --http2-prior-knowledge -o /dev/null -H 'Host: loga.test' --data-binary @bench/tmp/two-mb http://127.0.0.1:8086/api/echo
  curl -s -o /dev/null -H 'Host: loga.test' -H 'Transfer-Encoding: chunked' --data-binary @bench/tmp/two-mb http://127.0.0.1:8086/api/echo
  sleep 1.5   # the access logs flush once a second
  check "access log: a proxied answer that waited on its origin is in its own site's log, not another's; 413s (declared h1 and h2, chunked h1) are logged there too" "1 0 3 2 1" "$(python3 -c '
import json
a = [json.loads(l) for l in open("bench/tmp/loga.log")]; b = [json.loads(l) for l in open("bench/tmp/logb.log")]
n = lambda rows, **k: sum(all(r.get(x) == y for x, y in k.items()) for r in rows)
print(n(a, target="/api/slow?ms=400"), n(b, target="/api/slow?ms=400"), n(b, target="/", status=200), n(a, target="/api/echo", proto="HTTP/1.1", status=413), n(a, target="/api/echo", proto="HTTP/2.0", status=413))')"
  # A browser's cookie fields over HTTP/2 (one per pair, RFC 9113 8.2.3) reach the origin as
  # ONE Cookie line in the order sent; a second HTTP/1.1 Cookie line is folded the same way
  # (2026-09-27 report: Rack read the first cookie only, and no browser stayed signed in).
  check "proxy: HTTP/2 cookie fields reach the origin as one Cookie line, in order" "1 cookie: _app_session=S; session_token=T" "$(command curl -sS --http2-prior-knowledge -H 'cookie: _app_session=S' -H 'cookie: session_token=T' $P/api/headers | tr -d '\r' > bench/tmp/cookie.h; grep -ci '^cookie:' bench/tmp/cookie.h) $(grep -i '^cookie:' bench/tmp/cookie.h)"
  check "proxy: two HTTP/1.1 Cookie lines reach the origin as one" "1 Cookie: a=1; b=2" "$(curl -sS -H 'Cookie: a=1' -H 'X-Between: x' -H 'Cookie: b=2' $P/api/headers | tr -d '\r' > bench/tmp/cookie.h; grep -ci '^cookie:' bench/tmp/cookie.h) $(grep -i '^cookie:' bench/tmp/cookie.h)"
  head -c 300000 /dev/urandom > bench/tmp/proxy-blob
  check "proxy: POST 300 KB forwarded (spilled)" "same" "$(curl -sS --data-binary @bench/tmp/proxy-blob $P/echo | cmp -s - bench/tmp/proxy-blob && echo same)"
  check "proxy: chunked request body forwarded with a length" "same" "$(curl -sS -H 'Transfer-Encoding: chunked' --data-binary @bench/tmp/proxy-blob $P/echo | cmp -s - bench/tmp/proxy-blob && echo same)"
  check "proxy: streamed request body (request_buffering off)" "same" "$(curl -sS --data-binary @bench/tmp/proxy-blob $P/stream/echo | cmp -s - bench/tmp/proxy-blob && echo same)"
  check "proxy: streamed chunked request body goes out chunked" "same" "$(curl -sS -H 'Transfer-Encoding: chunked' --data-binary @bench/tmp/proxy-blob $P/stream/echo | cmp -s - bench/tmp/proxy-blob && echo same)"
  check "proxy: slow upstream within the timeout" "200" "$(code "$P/slow?ms=100")"
  check "proxy: read timeout gives 504" "504" "$(code "$P/api/slow?ms=1500")"
  # An answer slower than idle_timeout: the handler is still working, so the connection is
  # not idle (before 2026-09-26 it was closed at idle_timeout with an empty reply; the
  # suite's own idle_timeout is 65 s, so a separate instance with 1 s shows it).
  printf '[server]\nworkers = 1\nidle_timeout = 1\n[log]\naccess = "off"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:18089"]\napp = "proxy"\nupstream = "http://127.0.0.1:9107"\n' > bench/tmp/idle.toml
  "$BIN" -c bench/tmp/idle.toml >/dev/null 2>&1 &
  IDLE_PID=$!
  for _ in $(seq 1 50); do nc -z 127.0.0.1 18089 2>/dev/null && break; sleep 0.1; done
  check "proxy: an answer slower than idle_timeout (1 s) still arrives, and an idle connection is still closed" "200 closed" "$(code 'http://127.0.0.1:18089/slow?ms=2500') $(python3 -c '
import socket, time
s = socket.create_connection(("127.0.0.1", 18089)); s.sendall(b"GET /json HTTP/1.1\r\nHost: x\r\n\r\n"); s.settimeout(3)
d = s.recv(65536); time.sleep(2.5)
try:
    print("closed" if s.recv(1) == b"" else "open")
except OSError:
    print("closed")')"
  # An upstream without a path is sent the client's own spelling, but for a "." or ".." segment: an application that
  # reads "a%2Fb" as one name came out at another path than the one the site's rules judged (until 0.1.0-alpha.169).
  check "proxy: an upstream without a path is sent the cleaned address when it holds a '.' or '..' segment, else the client's own" \
    "GET /headers?q=/../b HTTP/1.1|GET /headers HTTP/1.1|GET /headers HTTP/1.1|404 404 " \
    "$(for p in '/x/../headers?q=/../b' /a%2Fb/../../headers /x/%2e%2E/headers; do curl -sS --path-as-is "http://127.0.0.1:18089$p" | tr -d '\r' | head -1 | tr '\n' '|'; done; for p in /%68eaders //headers; do code --path-as-is "http://127.0.0.1:18089$p"; echo -n ' '; done)"
  # A "#" in the request line is a 400 (RFC 9112 3.2: no target has a fragment; until 0.1.0-alpha.169 the rules judged
  # what is before it and the application was sent the whole). "%23" is data and goes on.
  # So is a backslash in the path (RFC 3986 3.3), which an application that reads an address as a browser does takes for
  # a "/"; in the query a browser sends it as it is. Slashes at the start are a valid path and go on as sent.
  check "a '#' in the request line, in the path or after the query, and a backslash in the path are 400; '%23' and a query's backslash go on to the application as sent" "400 400 400 400 GET /headers?q=%23a\\b HTTP/1.1" \
    "$(for p in '/x#/../headers' '/headers?q#f' 'http://127.0.0.1:18089/headers#f' '/x\..\headers'; do code --request-target "$p" http://127.0.0.1:18089/; echo -n ' '; done; curl -sS --request-target '/headers?q=%23a\b' http://127.0.0.1:18089/ | tr -d '\r' | head -1)"
  kill $IDLE_PID 2>/dev/null; wait $IDLE_PID 2>/dev/null
  check "proxy: origin down gives 502" "502" "$(code $P/down/json)"
  check "proxy: 502 reason in the error log" "yes" "$(grep -q 'proxy 127.0.0.1:9199 connect_refused' bench/tmp/error.log && echo yes)"
  # A lone origin is never marked down: there is no other member to go to, every request tries it, so
  # "marked down for 10 s" in the error log was false (the alpha.143 report, N4: seen with one origin).
  check "proxy: a lone origin that fails is not marked down (nothing is skipped there)" "502 502 502 502 no" "$(curl -sS -o /dev/null -o /dev/null -o /dev/null -o /dev/null -w '%{http_code} ' $P/down/json $P/down/json $P/down/json $P/down/json | sed 's/ $//') $(grep -q '127.0.0.1:9199 marked down for 10 s' bench/tmp/error.log && echo yes || echo no)"
  before=$(curl -sS $UPS/stats | sed 's/.*"connections":\([0-9]*\).*/\1/')
  for _ in 1 2 3 4 5 6 7 8 9 10; do curl -sS -o /dev/null $P/json; done
  after=$(curl -sS $UPS/stats | sed 's/.*"connections":\([0-9]*\).*/\1/')
  check "proxy: 10 client connections open at most one upstream connection" "yes" "$([ $((after - before - 1)) -le 1 ] && echo yes)"
  # Header policy (D2). 127.0.0.1 is a trusted proxy in this configuration, so a client's
  # X-Forwarded-For is appended to; the origin echoes the head it received.
  H=$(curl -sS -H 'X-Forwarded-For: 10.0.0.1' -H 'Accept: text/x' -H 'X-Forwarded-Proto: https' $P/headers | tr -d '\r')
  check "proxy: Host passed through" "Host: 127.0.0.1:8091" "$(echo "$H" | grep '^Host:')"
  check "proxy: X-Forwarded-For appended behind a trusted proxy" "X-Forwarded-For: 10.0.0.1, 127.0.0.1" "$(echo "$H" | grep '^X-Forwarded-For:')"
  check "proxy: every X-Forwarded-For line of a trusted proxy kept, in order, then ours" "X-Forwarded-For: 10.0.0.1, 10.0.0.2, 127.0.0.1" "$(curl -sS -H 'X-Forwarded-For: 10.0.0.1' -H 'X-Forwarded-For: 10.0.0.2' $P/headers | tr -d '\r' | grep '^X-Forwarded-For:')"
  check "proxy: X-Forwarded-Proto believed from a trusted proxy" "X-Forwarded-Proto: https" "$(echo "$H" | grep '^X-Forwarded-Proto:')"
  check "proxy: X-Forwarded-Proto is ours when the client sends none" "X-Forwarded-Proto: http" "$(curl -sS $P/headers | tr -d '\r' | grep '^X-Forwarded-Proto:')"
  check "proxy: no X-Forwarded-Host while Host passes through" "0" "$(echo "$H" | grep -c '^X-Forwarded-Host:')"
  check "proxy: no Forwarded by default, client fields kept" "0 Accept: text/x" "$(echo "$H" | grep -c '^Forwarded:') $(echo "$H" | grep '^Accept:')"
  check "proxy: no Connection field toward the origin (HTTP/1.1 persistent by default), no hop-by-hop leak" "0" "$(echo "$H" | grep -c '^Connection:')"
  # A field the configuration sets that agensio also writes goes once, the configured value
  # (before alpha.71 both lines went, two Host fields among them, which RFC 9112 makes a 400).
  H=$(curl -sS $P/dup/headers | tr -d '\r')
  check "proxy: a configured X-Forwarded-Proto, Host and Forwarded each go once, the configured value" "1 X-Forwarded-Proto: https 1 Host: configured.test 1 Forwarded: for=192.0.2.9" \
    "$(echo "$H" | grep -ci '^X-Forwarded-Proto:') $(echo "$H" | grep -i '^X-Forwarded-Proto:') $(echo "$H" | grep -ci '^Host:') $(echo "$H" | grep -i '^Host:') $(echo "$H" | grep -ci '^Forwarded:') $(echo "$H" | grep -i '^Forwarded:')"
  H=$(curl -sS -H 'Accept: text/x' $P/policy/headers | tr -d '\r')
  check "proxy: host rewritten" "Host: app.internal" "$(echo "$H" | grep '^Host:')"
  # The origin builds its redirect from the Host agensio gave it (host = "app.internal"): that name is
  # the origin too, so the Location comes back to this site, either scheme (alpha.71; before, the
  # client was sent to app.internal, which it cannot reach). A longer name is left alone.
  check "proxy: a redirect to the name given as host is rewritten to the site (http and https)" \
    "http://127.0.0.1:8091/policy/json http://127.0.0.1:8091/policy/json" \
    "$(curl -sS -i $P/policy/host-redirect | tr -d '\r' | awk '/^Location:/{print $2}') $(curl -sS -i "$P/policy/host-redirect?https" | tr -d '\r' | awk '/^Location:/{print $2}')"
  check "proxy: X-Forwarded-Host carries the original when Host is rewritten" "X-Forwarded-Host: 127.0.0.1:8091" "$(echo "$H" | grep '^X-Forwarded-Host:')"
  check "proxy: RFC 7239 Forwarded added" "Forwarded: for=127.0.0.1;proto=http;host=127.0.0.1:8091" "$(echo "$H" | grep '^Forwarded:')"
  check "proxy: configured fields with variables" "X-Real-IP: 127.0.0.1 X-Site: http://127.0.0.1:8091" "$(echo "$H" | grep -E '^X-(Real-IP|Site):' | paste -sd' ')"
  check "proxy: configured empty value removes the client's field" "0" "$(echo "$H" | grep -c '^Accept:')"
  # A client naming its own address (2026-10-13): the origin, which sees agensio's loopback address,
  # gets agensio's X-Real-IP and none of the client's address fields; before, a client chose the
  # address Vaultwarden, Grafana or Umami believed. 127.0.0.2 is a peer the server does not trust;
  # from the trusted 127.0.0.1 the client is the one X-Forwarded-For names and a CDN's field passes.
  H=$(curl -sS --interface 127.0.0.2 -H 'X-Real-IP: 6.6.6.6' -H 'CF-Connecting-IP: 6.6.6.6' -H 'True-Client-IP: 6.6.6.6' -H 'Client-IP: 6.6.6.6' $P/api/headers | tr -d '\r')
  check "proxy: an untrusted client's X-Real-IP and CDN address fields never reach the origin; agensio's X-Real-IP does" "X-Real-IP: 127.0.0.2 0" \
    "$(echo "$H" | grep -i '^X-Real-IP:') $(echo "$H" | grep -c '6\.6\.6\.6')"
  H=$(curl -sS -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Real-IP: 6.6.6.6' -H 'CF-Connecting-IP: 203.0.113.9' $P/api/headers | tr -d '\r')
  check "proxy: behind a trusted proxy X-Real-IP is the client it names, and its CDN field passes" "X-Real-IP: 203.0.113.9 CF-Connecting-IP: 203.0.113.9 0" \
    "$(echo "$H" | grep -i '^X-Real-IP:') $(echo "$H" | grep -i '^CF-Connecting-IP:') $(echo "$H" | grep -c '6\.6\.6\.6')"
  # A field with '_' in its name never reaches the origin (alpha.73 report): Rack and Puma read
  # Client_IP as HTTP_CLIENT_IP, which Rails checks against X-Forwarded-For (a 500 on every page).
  H=$(curl -sS --interface 127.0.0.2 -H 'X_Real_IP: 13.13.13.13' -H 'Client_IP: 14.14.14.14' -H 'X_Remote_User: admin' -H 'X-Custom: kept' $P/api/headers | tr -d '\r')
  check "proxy: fields with an underscore in the name (X_Real_IP, Client_IP, X_Remote_User) never reach the origin; a dashed field does" "0 X-Custom: kept" \
    "$(echo "$H" | grep -c -E '13\.13\.13\.13|14\.14\.14\.14|admin') $(echo "$H" | grep -i '^X-Custom:')"
  # Nor one with a '.' (0.1.0-alpha.173): PHP reads Client.IP as HTTP_CLIENT_IP, the field agensio drops as Client-IP.
  for v in --http1.1 --http2-prior-knowledge; do
    H=$(command curl -sS $v --interface 127.0.0.2 -H 'Client.IP: 14.14.14.14' -H 'X.Remote.User: admin' -H 'X-Custom: kept' $P/api/headers | tr -d '\r')
    check "proxy: fields with a dot in the name (Client.IP, X.Remote.User) never reach the origin (curl $v)" "0 kept" \
      "$(echo "$H" | grep -c -E '14\.14\.14\.14|admin') $(echo "$H" | awk 'tolower($1) == "x-custom:" {print $2}')"
  done
  # A site's own trusted_proxies (2026-10-13, docs/redirects.md 2.4): tp.test believes no proxy, so a
  # request through the server's trusted 127.0.0.1 is 127.0.0.1's own (its X-Forwarded-For and the CDN
  # field are not believed); proxy.test, without the key, believes it (the check above).
  H=$(curl -sS -H 'Host: tp.test' -H 'X-Forwarded-For: 203.0.113.9' -H 'CF-Connecting-IP: 203.0.113.9' $P/api/headers | tr -d '\r')
  check "trusted_proxies on a site: a proxy the server trusts and the site does not speaks for nobody there; the origin sees the peer" "X-Real-IP: 127.0.0.1 X-Forwarded-For: 127.0.0.1 0" \
    "$(echo "$H" | grep -i '^X-Real-IP:') $(echo "$H" | grep -i '^X-Forwarded-For:') $(echo "$H" | grep -c '203\.0\.113\.9')"
  R=$(curl -sS -i $P/api/redirect | tr -d '\r')
  check "proxy: Location pointing at the origin rewritten to this site" "Location: http://127.0.0.1:8091/api/json" "$(echo "$R" | grep '^Location:')"
  check "proxy: origin header visible without hide" "1" "$(echo "$R" | grep -c '^X-Powered-By:')"
  R=$(curl -sS -i $P/policy/redirect | tr -d '\r')
  check "proxy: hidden field dropped" "0" "$(echo "$R" | grep -c '^X-Powered-By:')"
  # A location without a URI part passes the path untouched, so the origin's root is the site's
  # root: its Location keeps the prefix it was asked (alpha.61 report, finding 1: /whole/whole/).
  check "proxy: a location without a URI part maps the origin's root to the site's, plain and TLS origins, and at / too" \
    "http://127.0.0.1:8091/whole/landing http://127.0.0.1:8091/tlswhole/landing http://127.0.0.1:8091/deep/landing" \
    "$(curl -sSi $P/whole/to-landing | tr -d '\r' | sed -n 's/^[Ll]ocation: //p') $(curl -sSi $P/tlswhole/go/x | tr -d '\r' | sed -n 's/^[Ll]ocation: //p') $(curl -sSi $P/deep/to-landing | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')"
  check "proxy: redirects = pass leaves Location alone" "Location: http://127.0.0.1:9107/json" "$(curl -sS -i $P/raw/redirect | tr -d '\r' | grep '^Location:')"
  # CGI (D5): the script's output, environment, PATH_INFO, body on stdin, status and
  # Location handling, stderr in the log, an exit without output, a timeout, the cap.
  check "cgi: environment and PATH_INFO" "method=GET path_info=/extra/bit query=a=1 script=/cgi-bin/env.cgi x_test=yes" "$(curl -sS -H 'X-Test: yes' "$P/cgi-bin/env.cgi/extra/bit?a=1" | tr '\n' ' ' | sed 's/ cwd=.*//')"
  check "cgi: runs in the script's directory" "yes" "$(curl -sS $P/cgi-bin/env.cgi | grep -q 'cwd=.*/tests/cgi$' && echo yes)"
  check "cgi: directory index" "index cgi" "$(curl -sS $P/cgi-bin/)"
  check "cgi: a location without an index of its own runs index.cgi, not the site's index.html" "index cgi" "$(curl -sS $P/cgi-noindex/)"
  check "cgi: POST body on stdin, echoed" "same" "$(curl -sS --data-binary @bench/tmp/proxy-blob $P/cgi-bin/echo.cgi | cmp -s - bench/tmp/proxy-blob && echo same)"
  # RFC 3875 4.2: a script is not obliged to read its body. One that exits with the body unread resets the
  # socket it shares with the server, which until 0.1.0-alpha.159 read the reset as an output cut short: a
  # buffered answer was a 502, a streamed one cut before its end (curl's exit 18).
  check "cgi: a POST to a script that answers without reading its body: its answer whole, buffered and streamed" "answered unread 0|answered unread 0" \
    "$(curl -sS -d x $P/cgi-bin/noread.cgi 2>/dev/null | tr -d '\n'; echo " ${PIPESTATUS[0]}")|$(curl -sS -d x $P/cgi-stream/noread.cgi 2>/dev/null | tr -d '\n'; echo " ${PIPESTATUS[0]}")"
  # A body larger than the socket pair holds (300 KB): the server's write meets the exited script, a broken pipe,
  # which in 0.1.0-alpha.159 and before was a 502 logged as "exited without printing a header block". The body
  # ends there and the output is read, as Apache's mod_cgi and lighttpd do. /cgi-bin/ sends it from memory and a
  # temp file, /cgi-stream/ from the client as it arrives.
  check "cgi: the same with a body larger than the socket holds, buffered and streamed: its answer, no error line" "answered unread 0|answered unread 0|0" \
    "$(curl -sS --data-binary @bench/tmp/proxy-blob $P/cgi-bin/noread.cgi 2>/dev/null | tr -d '\n'; echo " ${PIPESTATUS[0]}")|$(curl -sS --data-binary @bench/tmp/proxy-blob $P/cgi-stream/noread.cgi 2>/dev/null | tr -d '\n'; echo " ${PIPESTATUS[0]}")|$(grep -c 'noread.cgi closed_early' bench/tmp/error.log)"
  check "cgi: 3 MB output spilled and intact" "3000000" "$(curl -sS $P/cgi-bin/big.cgi | wc -c | tr -d ' ')"
  check "cgi: Status from the script" "404" "$(code $P/cgi-bin/status.cgi)"
  check "cgi: the script's own Content-Length holds: shorter is a 502, longer is cut to it (0.1.0-alpha.149)" "502 xxxxx yes" \
    "$(code $P/cgi-bin/wronglen.cgi) $(curl -sS "$P/cgi-bin/wronglen.cgi?long") $(grep -q 'cgi .*wronglen.cgi short_body: the script declared Content-Length 100 and sent 5 bytes' bench/tmp/error.log && echo yes)"
  # Streamed, a script that sends more than it declared: the client gets what was declared, the error log
  # says so as it does for a whole answer, and the surplus is read and dropped to the script's end, so the
  # slot comes back; a HEAD's answer the same with all of its body. Until 0.1.0-alpha.150 the surplus filled
  # the read-ahead, the exchange stopped reading and was freed with its slot still taken: the next request
  # was a 503 (found with the alpha.149 report's note on the missing warning).
  check "cgi: streamed, a script's surplus past its Content-Length is dropped and logged, and its slot comes back (GET and HEAD)" "xxxxx 200 200 xxxxx yes" \
    "$(curl -sS "$P/cgi-stream/wronglen.cgi?huge") $(sleep 0.5; curl -sS -I -o /dev/null -w '%{http_code}' "$P/cgi-stream/wronglen.cgi?huge") $(sleep 0.5; code "$P/cgi-stream/wronglen.cgi?long") $(sleep 0.5; curl -sS "$P/cgi-stream/wronglen.cgi?long") $(sleep 0.3; grep -q 'cgi .*wronglen.cgi: the script declared Content-Length 5 and sent 600000 bytes; the answer was cut to 5' bench/tmp/error.log && echo yes)"
  check "cgi: Location alone is a 302" "302 /moved" "$(curl -sSi $P/cgi-bin/redirect.cgi | tr -d '\r' | awk '/^HTTP/{c=$2} /^Location:/{l=$2} END{print c, l}')"
  check "cgi: stderr logged, output still served" "ok despite stderr yes" "$(curl -sS $P/cgi-bin/stderr.cgi | tr -d '\n') $(for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q 'stderr.cgi stderr: something went sideways' bench/tmp/error.log && break; sleep 0.2; done; grep -q 'stderr.cgi stderr: something went sideways' bench/tmp/error.log && echo yes)"
  check "cgi: exit without a header block is a 502" "502" "$(code $P/cgi-bin/crash.cgi)"
  check "cgi: the crash's stderr and reason logged" "yes" "$(grep -q 'crash.cgi stderr: boom' bench/tmp/error.log && grep -q 'crash.cgi closed_early' bench/tmp/error.log && echo yes)"
  check "cgi: missing script is 404" "404" "$(code $P/cgi-bin/nope.cgi)"
  check "cgi: timeout kills the script, 504" "504" "$(code $P/cgi-slow/slow.cgi)"
  check "cgi: process cap with no queue: 503 at once" "503" "$( (curl -sS -o /dev/null $P/cgi-slow/slow.cgi &) ; sleep 0.3; code $P/cgi-slow/slow.cgi)"
  # Retry-After on a queue's 503 is the location's queue_wait, 5 s by default (the alpha.143 report, N3: a
  # CGI location said 1 whatever its queue_wait).
  check "cgi: the queue's 503 carries Retry-After, the location's queue_wait" "503 5" "$( (curl -sS -o /dev/null $P/cgi-slow/slow.cgi &) ; sleep 0.3; curl -sS -o /dev/null -D - $P/cgi-slow/slow.cgi | tr -d '\r' | awk '/^HTTP/{c=$2} tolower($1)=="retry-after:"{r=$2} END{print c, r}')"
  # The refusals name the key that decided them (the alpha.142 report, F4: the full queue's line named
  # cgi.max_connections, the queue's timeout and the head limit no key).
  check "cgi: the full queue's refusal names cgi.queue_depth" "yes" "$(grep -q 'slow.cgi pool_saturated: the queue was full (cgi.queue_depth = 0) behind the processes of this location busy on this worker (cgi.max_connections = 1)' bench/tmp/error.log && echo yes)"
  check "cgi: a wait past queue_wait is a 503 naming cgi.queue_wait" "503 yes" "$( (curl -sS -o /dev/null $P/cgi-queue/slow.cgi &) ; sleep 0.3; code $P/cgi-queue/slow.cgi) $(grep -q 'slow.cgi queue_timeout: waited cgi.queue_wait (1 s) behind the processes of this location busy' bench/tmp/error.log && echo yes)"
  sleep 2  # the queued request's script (3 s) ends before the next one
  check "cgi: a head past head_max is a 502 naming cgi.head_max" "502 yes" "$(code $P/cgi-queue/bighead.cgi) $(grep -q 'bighead.cgi head_too_large: the head is larger than cgi.head_max (1024 bytes)' bench/tmp/error.log && echo yes)"
  # TLS to the origin (D4b): the suite's HTTPS site is the origin; the body is the docroot's index.
  check "proxy: https origin, verification off" "$IDX" "$(curl -sS $P/tls/ | sum)"
  check "proxy: https origin verified against the configured CA and name" "$IDX" "$(curl -sS $P/tlsverify/ | sum)"
  check "proxy: https origin failing verification is a 502" "502" "$(code $P/tlsbad/)"
  check "proxy: tls_error logged with the hint" "yes" "$(grep -q 'https://127.0.0.1:8443 tls_error .*proxy.tls' bench/tmp/error.log && echo yes)"
  # The origin's name and the kept connections' policy (2026-10-09, the cookbook's findings):
  # without server_name the upstream's address is the name the certificate must carry, and a
  # connection kept under one TLS policy is never lent to a location with another.
  check "proxy: https origin whose certificate names another host, no server_name: 502, the address is the name checked" "502" "$(code $P/tlsname/)"
  check "proxy: that error line says the certificate must name the address and to set server_name" "yes" "$(grep -q 'https://127.0.0.1:9131 tls_error .*must name 127.0.0.1' bench/tmp/error.log && echo yes)"
  check "proxy: the same origin verified with the name its certificate carries" "200" "$(code $P/tlsnamed/)"
  check "proxy: a connection kept for one TLS policy is not lent to another (verify off, then the system store, on one client connection)" "200 502" \
    "$(curl -sS -o /dev/null -o /dev/null -w '%{http_code} ' $P/tls/ $P/tlsbad/ | sed 's/ $//')"
  check "proxy: host = \"upstream\" over TLS sends the origin's address without the scheme; its absolute redirect is rewritten to the site" \
    "127.0.0.1:9131 http://127.0.0.1:8091/tlshost/landing" \
    "$(curl -sSi $P/tlshost/ | tr -d '\r' | sed -n 's/^[Xx]-[Ss]een-[Hh]ost: //p') $(curl -sSi $P/tlshost/go/x | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')"
  # The name asked for in the handshake (the alpha.145 report, O1): a host name is sent as SNI, an
  # address never, written as server_name in either family or left to the upstream's own.
  seen_sni() { curl -sSi "$1" | tr -d '\r' | sed -n 's/^[Xx]-[Ss]een-[Ss][Nn][Ii]: //p'; }
  check "proxy: server_name is the SNI the origin is asked for; an address written as server_name, or no server_name, sends none" \
    "x.wild.test - - -" "$(seen_sni $P/tlsnamed/) $(seen_sni $P/tlsip/) $(seen_sni $P/tlsip6/) $(seen_sni $P/tlshost/)"
  check "proxy: https origin keeps its connection (one handshake for three requests)" "$IDX $IDX $IDX" "$(curl -sS $P/tls/ $P/tls/ $P/tls/ | (a=$(head -c $IDXLEN | sum); b=$(head -c $IDXLEN | sum); c=$(sum); echo "$a $b $c"))"
  # Groups (D4): one keep-alive client connection stays on one worker, whose rotation
  # alternates the members; the dead member of the failover group is tried, marked down
  # after max_fails, and then skipped; a POST is retried too (a connect failure sent nothing).
  check "proxy: group round-robin alternates the members" "yes" "$(curl -sS -i $P/group/json $P/group/json $P/group/json $P/group/json | tr -d '\r' | awk '/^X-Upstream-Port:/{print $2}' | paste -sd' ' | grep -Eq '^(9107 9108 9107 9108|9108 9107 9108 9107)$' && echo yes)"
  # A head over head_max is agensio's verdict on one answer, not the origin's failure (the alpha.143
  # report, N4): six of them in a row, three a member, took both members out of rotation for
  # fail_timeout, and the four requests after them all went to one.
  check "proxy: answers over head_max do not count against their origins: the members still take turns" "502 502 502 502 502 502 200 200 200 200 | yes" \
    "$(curl -sS -i $P/group-head/bighead $P/group-head/bighead $P/group-head/bighead $P/group-head/bighead $P/group-head/bighead $P/group-head/bighead $P/group-head/json $P/group-head/json $P/group-head/json $P/group-head/json | tr -d '\r' > bench/tmp/ghead.txt; grep -o 'HTTP/1.1 [0-9][0-9][0-9]' bench/tmp/ghead.txt | awk '{printf "%s ", $2}' | sed 's/ $//') | $(awk '/^X-Upstream-Port:/{print $2}' bench/tmp/ghead.txt | paste -sd' ' | grep -Eq '^(9107 9108 9107 9108|9108 9107 9108 9107)$' && echo yes)"
  check "proxy: failover group answers from the live member" "200 200 200 | 3" "$(curl -sS -o /dev/null -o /dev/null -o /dev/null -w '%{http_code} ' $P/failover/json $P/failover/json $P/failover/json | sed 's/ $//') | $(curl -sS -i $P/failover/json $P/failover/json $P/failover/json | tr -d '\r' | grep -c '^X-Upstream-Port: 9108')"
  check "proxy: dead member marked down after max_fails" "yes" "$(grep -q '127.0.0.1:9199 marked down for 30 s after 2 failure' bench/tmp/error.log && echo yes)"
  check "proxy: POST retried on the next member after a connect failure" "abc 9108" "$(printf abc | curl -sS -i --data-binary @- $P/failover/echo | tr -d '\r' | awk '/^X-Upstream-Port:/{p=$2} END{print $0, p}')"
  check "proxy: -t warns about every dead member" "yes" "$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 >/dev/null | grep -c 'proxy upstream 127.0.0.1:9199' | grep -Eq '^[1-9]' && echo yes)"
  # Client abort (E9): a client that leaves while its request waits on the origin gives the
  # pool slot back within a tick; the next client gets it instead of a 503. Without the
  # watch the slot stays held until the origin answers 1.5 s later.
  abort=$(python3 - <<'PYT'
import socket, time, subprocess
s = socket.create_connection(("127.0.0.1", 8091))
s.sendall(b"GET /abort/slow?ms=1500 HTTP/1.1\r\nHost: a\r\n\r\n")
time.sleep(0.1)
s.close()  # the client gives up
time.sleep(0.5)  # a tick (250 ms) plus margin for the watch to notice the EOF
t0 = time.time()
out = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8091/abort/slow?ms=100"], capture_output=True, text=True).stdout
print(out, "fast" if time.time() - t0 < 1.0 else "slow")
PYT
)
  check "proxy: an abandoned request frees its pool slot within a tick" "200 fast" "$abort"
  check "proxy: the abandoned request was cancelled, not answered" "yes" "$(grep -q '"target":"/abort/slow?ms=1500".*"status":0' bench/tmp/access.log 2>/dev/null && echo yes || { sleep 1.2; grep -q '"target":"/abort/slow?ms=1500"' bench/tmp/access.log && echo yes; })"
  check "proxy: the full queue's refusal names proxy.queue_depth" "503 yes" "$( (curl -sS -o /dev/null "$P/abort/slow?ms=800" &) ; sleep 0.3; code "$P/abort/slow?ms=801") $(grep -q 'pool_saturated for GET /abort/slow?ms=801: the queue was full (proxy.queue_depth = 0) behind the connections to this origin busy on this worker (proxy.max_connections = 1)' bench/tmp/error.log && echo yes)"
  sleep 0.8
  # Upgrade tunnelling (D3): 101 passed through with Upgrade/Connection, bytes flow both
  # ways (including the ones sent right behind the request head), the origin's close ends it.
  tunnel=$(python3 - <<'PYT'
import socket
s = socket.create_connection(("127.0.0.1", 8091)); s.settimeout(5)
s.sendall(b"GET /tunnel HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nearly")
data = b""
while b"\r\n\r\n" not in data: data += s.recv(4096)
head, rest = data.split(b"\r\n\r\n", 1)
lines = head.decode().split("\r\n")
status = lines[0]; fields = {l.split(":")[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:]}
while len(rest) < 5: rest += s.recv(4096)
s.sendall(b"ping-" * 20000)  # 100 KB through the tunnel
got = rest[5:]
while len(got) < 100000: got += s.recv(65536)
s.shutdown(socket.SHUT_WR)
tail = b""
try:
    while True:
        c = s.recv(4096)
        if not c: break
        tail += c
    closed = "closed"
except socket.timeout:
    closed = "open"
print(status, fields.get("upgrade"), fields.get("connection"), "content-length" in fields, rest[:5].decode(), got == b"ping-" * 20000, closed)
PYT
)
  check "proxy: Upgrade tunnel: 101, fields, early bytes, 100 KB both ways, close follows" "HTTP/1.1 101 Switching Protocols echo upgrade False early True closed" "$tunnel"
  # The same tunnel begun late: the origin answers 101 after 600 ms, so the client watch of a slow
  # exchange is out when the tunnel starts with bytes to forward. One read from the client and one
  # write to the origin at a time (M3 of the memory-safety review): before 0.1.0-alpha.151 the write's
  # completion armed a second read beside the watch's, the two shared one offset, and the origin was
  # sent other bytes of the buffer than the client's (and could be sent bytes beyond it).
  tunnel_late=$(python3 - <<'PYT'
import socket
s = socket.create_connection(("127.0.0.1", 8091)); s.settimeout(5)
s.sendall(b"GET /tunnel?ms=600 HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nearly")
data = b""
while b"\r\n\r\n" not in data: data += s.recv(4096)
head, rest = data.split(b"\r\n\r\n", 1)
while len(rest) < 5: rest += s.recv(4096)
want = b"ping-" * 20000
s.sendall(want)
got = rest[5:]
try:
    while len(got) < len(want):
        d = s.recv(65536)
        if not d: break
        got += d
except socket.timeout:
    pass
diff = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
print(head.split(b"\r\n")[0].decode(), rest[:5].decode(), "whole" if got == want else "wrong: %d bytes back, the first difference at %d" % (len(got), diff))
PYT
)
  check "proxy: an Upgrade tunnel whose 101 comes after the client watch was armed: the early bytes once, then 100 KB both ways whole" "HTTP/1.1 101 Switching Protocols early whole" "$tunnel_late"
  check "proxy: Upgrade to an origin path that ignores it is a normal answer" "200" "$(code -H 'Connection: Upgrade' -H 'Upgrade: websocket' $P/json)"
  sleep 1.2
  check "access log: the 101 logged with upstream=upgrade" "yes" "$(grep -q '"target":"/tunnel".*"status":101.*"upstream":"upgrade"' bench/tmp/access.log && echo yes)"
  check "proxy: -t warns about the unreachable origin" "yes" "$(t=$("$BIN" -t -c bench/tmp/agensio-test.toml 2>&1 >/dev/null); grep -q 'warning: proxy upstream 127.0.0.1:9199' <<< "$t" && echo yes)"
  sleep 1.2
  check "access log: upstream field for the proxy" "yes" "$(grep -q '"target":"/json".*"upstream":"ok"}$' bench/tmp/access.log && echo yes)"
fi
# Body timeout (1 s here): the response is served, then the missing body bytes never come
# and the server closes the connection instead of waiting for the idle timeout (65 s).
# (nc cannot be used here: it stays up while its stdin is open even after the peer closes.)
slow=$(python3 - <<'PY'
import socket, time
s = socket.create_connection(("127.0.0.1", 8080)); s.settimeout(5)
s.sendall(b"GET / HTTP/1.1\r\nHost: l\r\nContent-Length: 10\r\n\r\nabc")
t0 = time.time(); data = b""
try:
    while True:
        chunk = s.recv(65536)
        if not chunk: break
        data += chunk
    closed = "closed"
except socket.timeout:
    closed = "still open"
print(data.split(b"\r\n")[0].decode(), closed, "within 4s" if time.time() - t0 <= 4 else "late")
PY
)
check "body timeout: response served, then the server closes" "HTTP/1.1 200 OK closed within 4s" "$slow"
# Response compression, step 2 (docs/design-compression.md 5): a site with compression enabled gets
# copies of its compressible cached files made once in memory, brotli 11 and gzip 9, served as twins
# are, each with its own strong ETag, counted in cache.max_size; a disk twin is kept over a copy, an
# image, a small file and a site with compression off get none. A private instance that starts with
# compression off everywhere and turns it on by a reload: the main file's [response_compression]
# enabled reaches the sites that say nothing, a site's own false keeps it off, a site's codings of
# gzip alone get a gzip copy and no brotli (before 2026-10-31 the copies were brotli and gzip whatever
# the codings, and a server that booted with no site compressing never made a copy until a restart).
# Files under one of the site's exclude_paths (written in capitals here: the list ignores case) get no
# copy and their twins are left unused; before 0.1.0-alpha.170 the list was asked for an application's
# answers alone.
mkdir -p bench/tmp/comp/www/plain bench/tmp/comp/off bench/tmp/comp/gz
python3 - <<'PY'
import os, random
random.seed(7)
words = ["the", "server", "answers", "compressed", "bytes", "static", "copy", "brotli", "gzip", "zstd", "vary", "etag"]
text = "\n".join(" ".join(random.choice(words) for _ in range(12)) for _ in range(900)) + "\n"
open("bench/tmp/comp/www/page.html", "w").write("<html><body>" + text + "</body></html>")
open("bench/tmp/comp/www/style.css", "w").write("body{margin:0}\n" * 3000)
open("bench/tmp/comp/www/small.css", "w").write("a{color:red}\n")
open("bench/tmp/comp/www/photo.jpg", "wb").write(bytes(random.getrandbits(8) for _ in range(40000)))
open("bench/tmp/comp/www/built.js", "w").write("console.log('built');\n" * 2000)
open("bench/tmp/comp/www/built.js.gz", "wb").write(b"GZ-TWIN-" * 60)
open("bench/tmp/comp/www/plain/style.css", "w").write("i{margin:2px}\n" * 400)
open("bench/tmp/comp/www/plain/built.js", "w").write("console.log('plain');\n" * 2000)
open("bench/tmp/comp/www/plain/built.js.gz", "wb").write(b"GZ-TWIN-" * 60)
open("bench/tmp/comp/off/page.html", "w").write("<html><body>" + text + "</body></html>")
open("bench/tmp/comp/gz/style.css", "w").write("p{margin:1px}\n" * 400)
open("bench/tmp/comp/gz/style.css.br", "wb").write(b"BR-TWIN-" * 30)
PY
touch -d '-1 minute' bench/tmp/comp/www/* bench/tmp/comp/www/plain/* bench/tmp/comp/off/* bench/tmp/comp/gz/*
# The cache holds every file with room to spare: the page cached before the reload keeps its share
# of the budget under its old location until evicted, and an eviction among entries touched in the
# same second would drop a copy at random.
comp_conf() {  # $1: the main file's [response_compression] and the sites' keys, or nothing at all
  printf '[server]\nworkers = 1\n[cache]\nmax_size = "1MB"\n[log]\naccess = "off"\nerror = "%s/bench/tmp/comp/error.log"\n[control]\nsocket = "%s/bench/tmp/comp/control.sock"\naudit = "%s/bench/tmp/comp/audit.log"\n' "$ROOT" "$ROOT" "$ROOT"
  [ "${1:-}" = on ] && printf '[response_compression]\nenabled = true\n'
  printf '[[site]]\nserver_name = ["on.test"]\nlisten = ["127.0.0.1:8064"]\nroot = "%s/bench/tmp/comp/www"\n' "$ROOT"
  printf '[[site.rewrite]]\nfrom = "/moved.css"\nto = "/plain/style.css"\nmatch = "exact"\n[[site.rewrite]]\nfrom = "/plain/shared.css"\nto = "/style.css"\nmatch = "exact"\n'
  [ "${1:-}" = on ] && printf '[site.response_compression]\nexclude_paths = ["/PLAIN/"]\n'
  printf '[[site]]\nserver_name = ["off.test"]\nlisten = ["127.0.0.1:8064"]\nroot = "%s/bench/tmp/comp/off"\n' "$ROOT"
  [ "${1:-}" = on ] && printf 'response_compression = false\n'
  printf '[[site]]\nserver_name = ["gz.test"]\nlisten = ["127.0.0.1:8064"]\nroot = "%s/bench/tmp/comp/gz"\n' "$ROOT"
  [ "${1:-}" = on ] && printf '[site.response_compression]\ncodings = ["gzip"]\n'
  return 0
}
comp_conf > bench/tmp/comp/agensio.toml
rm -f bench/tmp/comp/error.log bench/tmp/comp/control.sock
"$BIN" -c bench/tmp/comp/agensio.toml > bench/tmp/comp/server.out 2>&1 & CPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8064 2>/dev/null && [ -S bench/tmp/comp/control.sock ] && break; sleep 0.1; done
ch() { curl -sS -D - -o /dev/null -H "Host: $1" "${@:3}" "http://127.0.0.1:8064$2" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-encoding:"{e=$2} tolower($1)=="vary:"{v=$2} tolower($1)=="etag:"{t=$2} tolower($1)=="content-length:"{l=$2} END{printf "%s %s %s %s %s", c, e?e:"-", v?v:"-", t, l}'; }
cb() { curl -sS -o "$3" -H "Host: $1" "${@:4}" "http://127.0.0.1:8064$2"; }
# Off unless asked: the page cached before the reload goes as it is, with no Vary.
check "compression: off by default, a cached page goes uncompressed and without Vary until the configuration asks" "200 - -" \
  "$(ch on.test /page.html -H 'Accept-Encoding: br' | cut -d' ' -f1-3)"
comp_conf on > bench/tmp/comp/agensio.toml; kill -HUP $CPID
for _ in $(seq 1 50); do grep -qE 'reloaded|reload refused' bench/tmp/comp/error.log 2>/dev/null && break; sleep 0.1; done
# The first request fills the cache and asks for the copies, made on the maker's thread: the
# second, a moment later, gets one.
curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/page.html; curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/style.css
curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/small.css; curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/photo.jpg
curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/built.js; curl -sS -o /dev/null -H 'Host: off.test' http://127.0.0.1:8064/page.html
curl -sS -o /dev/null -H 'Host: on.test' http://127.0.0.1:8064/plain/style.css
curl -sS -o /dev/null -H 'Host: gz.test' http://127.0.0.1:8064/style.css
for _ in $(seq 1 50); do [ "$(curl -sS --unix-socket bench/tmp/comp/control.sock http://control/v1/status | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["compression"]["copies_made"]))')" -ge 5 ] && break; sleep 0.1; done
IDTAG=$(ch on.test /page.html | awk '{print $4}')
cb on.test /page.html bench/tmp/comp/got.br -H 'Accept-Encoding: br'; cb on.test /page.html bench/tmp/comp/got.gz -H 'Accept-Encoding: gzip'
check "compression copies: after the reload that enabled compression, a page is served brotli to a browser that takes it, with Content-Encoding, Vary, its own strong ETag (the file's with -br), and decodes to the file" \
  "200 br Accept-Encoding ${IDTAG%\"}-br\" yes" \
  "$(ch on.test /page.html -H 'Accept-Encoding: br' | cut -d' ' -f1-4) $(cmp -s <(brotli -dc bench/tmp/comp/got.br) bench/tmp/comp/www/page.html && echo yes || echo no)"
check "compression copies: gzip likewise, and the file itself carries Vary with no coding" \
  "200 gzip Accept-Encoding ${IDTAG%\"}-gzip\" yes ; 200 - Accept-Encoding $IDTAG" \
  "$(ch on.test /page.html -H 'Accept-Encoding: gzip' | cut -d' ' -f1-4) $(cmp -s <(gzip -dc bench/tmp/comp/got.gz) bench/tmp/comp/www/page.html && echo yes || echo no) ; $(ch on.test /page.html | cut -d' ' -f1-4)"
check "compression copies: a copy answers 304 to its own tag and a Range over its bytes; the copies are smaller than the file" "304 206 yes" \
  "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: on.test' -H 'Accept-Encoding: br' -H "If-None-Match: ${IDTAG%\"}-br\"" http://127.0.0.1:8064/page.html) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: on.test' -H 'Accept-Encoding: br' -H 'Range: bytes=0-9' http://127.0.0.1:8064/page.html) $([ "$(stat -c %s bench/tmp/comp/got.br)" -lt "$(stat -c %s bench/tmp/comp/www/page.html)" ] && [ "$(stat -c %s bench/tmp/comp/got.gz)" -lt "$(stat -c %s bench/tmp/comp/www/page.html)" ] && echo yes)"
check "compression copies: a twin the build left on disk is kept over a copy; an image, a file under min_size and a site whose response_compression is false get none" \
  "480 GZ ; - - -" \
  "$(ch on.test /built.js -H 'Accept-Encoding: gzip' | awk '{print $5}') $(curl -sS -H 'Host: on.test' -H 'Accept-Encoding: gzip' http://127.0.0.1:8064/built.js | head -c 2) ; $(ch on.test /photo.jpg -H 'Accept-Encoding: br, gzip' | awk '{print $2}') $(ch on.test /small.css -H 'Accept-Encoding: br, gzip' | awk '{print $2}') $(ch off.test /page.html -H 'Accept-Encoding: br, gzip' | awk '{print $2}')"
check "compression copies: a site whose codings are gzip alone gets a gzip copy and no brotli, its brotli twin on disk passed over, so a browser taking both gets gzip and one taking brotli alone the file" \
  "gzip - -" \
  "$(ch gz.test /style.css -H 'Accept-Encoding: br, gzip' | awk '{print $2}') $(ch gz.test /style.css -H 'Accept-Encoding: br' | awk '{print $2}') $(curl -sS -H 'Host: gz.test' -H 'Accept-Encoding: br' http://127.0.0.1:8064/style.css | grep -c BR-TWIN | sed 's/^0$/-/')"
coding() { ch on.test "$1" -H 'Accept-Encoding: br, gzip' | awk '{print $2}'; }
check "compression copies: a file under one of the site's exclude_paths is sent as it is, in any capitalisation of the list, and so is one with a gzip twin on disk and one a rewrite rule leads there or away from there; the same file at its own address gets its copy" \
  "- - - - br" \
  "$(coding /plain/style.css) $(coding /plain/built.js) $(coding /moved.css) $(coding /plain/shared.css) $(coding /style.css)"
check "compression copies: status counts the copies and their bytes, which fit the cache's budget, and names the codings this build has" "5 yes br,gzip,zstd" \
  "$(curl -sS --unix-socket bench/tmp/comp/control.sock http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin)["compression"]; print(int(d["copies_made"]), "yes" if 0 < d["copies_bytes"] < 1024*1024 else d["copies_bytes"], ",".join(sorted(d["codings_built"])))')"
kill $CPID; wait $CPID 2>/dev/null
# Response compression, steps 3 and 4 (docs/design-compression.md 6, 7, 8): a PHP site with compression
# enabled, on a private instance over a php-fpm of its own (the suite's was stopped above, for the 502
# check): a buffered answer compressed whole with the client's coding (zstd, brotli or gzip), its
# ETag weakened and answering 304, Vary on it and on what could have been compressed, a HEAD with
# the GET's negotiation, no-transform honoured both ways, an answer the application compressed
# passed through with Vary merged, Content-Encoding: identity dropped, an excluded path, a 206, an image,
# a small body and one above 256 KB left alone while a page of a CMS home page's size (112 KB) is
# compressed whole, a client sending no Accept-Encoding given identity with Vary, the compressed
# page over h2c, every compressed answer padded; the guard (design 7) on agensio's own credentials:
# a Basic Authorization, a path the site's password protects (skip_for lets loopback in), an address
# rule's admission, each identity; a Bearer token, a subtree reopened with "any", a report-mode rule
# (it refuses nobody) and an application's cookie compressed; a second site with compress_signed_in = true compressing the Basic case too.
if [ -n "$PHPFPM" ]; then
  mkdir -p bench/tmp/comp3
  cat > bench/tmp/comp3/fpm.conf <<FPMCONF
[global]
pid = $ROOT/bench/tmp/comp3/fpm.pid
error_log = $ROOT/bench/tmp/comp3/fpm.log
daemonize = no
[www]
listen = $ROOT/bench/tmp/comp3/fpm.sock
listen.mode = 0666
pm = static
pm.max_children = 2
php_admin_flag[display_errors] = off
FPMCONF
  "$PHPFPM" -y bench/tmp/comp3/fpm.conf -F -p "$ROOT/bench/tmp/comp3" >/dev/null 2>&1 & C3FPM=$!
  # The password rule only where the build has authentication (libxcrypt): its users file from `agensio passwd`.
  C3AUTH=""
  if printf 'x\n' | "$BIN" passwd probe > /dev/null 2>&1; then
    printf 'secret\n' | "$BIN" passwd anna > bench/tmp/comp3/users; chmod 640 bench/tmp/comp3/users
    C3AUTH=$(printf '[[site.auth]]\npath = "/priv/"\nusers = "%s/bench/tmp/comp3/users"\nskip_for = ["127.0.0.1"]\n' "$ROOT")
  fi
  printf '[server]\nworkers = 1\nprotocols = ["h1", "h2c"]\n[log]\naccess = "off"\nerror = "%s/bench/tmp/comp3/error.log"\n[control]\nsocket = "%s/bench/tmp/comp3/control.sock"\naudit = "%s/bench/tmp/comp3/audit.log"\n[[site]]\nserver_name = ["c3.test"]\nlisten = ["127.0.0.1:8065"]\nroot = "%s/tests/compress"\napp = "php"\nphp = { socket = "unix:%s/bench/tmp/comp3/fpm.sock" }\nresponse_compression = { enabled = true, exclude_paths = ["/off/"] }\n[[site.access]]\npath = "/adm/"\nallow = ["127.0.0.1"]\n[[site.access]]\npath = "/adm/open/"\nallow = ["any"]\n[[site.access]]\npath = "/rep/"\nallow = ["127.0.0.1"]\nmode = "report"\n[[site.rewrite]]\nfrom = "/kasse"\nto = "/off/page.php"\nmatch = "exact"\n[[site.rewrite]]\nfrom = "/kasse-nf"\nto = "/off/page.php"\nmatch = "exact"\nwhen = "no_file"\n%s\n[[site]]\nserver_name = ["c4.test"]\nlisten = ["127.0.0.1:8065"]\nroot = "%s/tests/compress"\napp = "php"\nphp = { socket = "unix:%s/bench/tmp/comp3/fpm.sock" }\nresponse_compression = { enabled = true, compress_signed_in = true }\n[[site]]\nserver_name = ["c5.test"]\nlisten = ["127.0.0.1:8065"]\nroot = "%s/tests/compress"\napp = "php"\nphp = { socket = "unix:%s/bench/tmp/comp3/fpm.sock", buffering = false }\nresponse_compression = { enabled = true, compress_event_streams = true, offload = true }\n[[site]]\nserver_name = ["c6.test"]\nlisten = ["127.0.0.1:8065"]\napp = "proxy"\nupstream = "http://127.0.0.1:8065"\nproxy = { host = "c4.test" }\nresponse_compression = { enabled = true, offload = true, exclude_paths = ["/Off"] }\n' "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$C3AUTH" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/comp3/agensio.toml
  mkdir -p tests/compress/off tests/compress/adm/open tests/compress/priv tests/compress/rep
  for d in off adm adm/open priv rep; do cp tests/compress/page.php tests/compress/$d/page.php; done
  rm -f bench/tmp/comp3/error.log
  "$BIN" -c bench/tmp/comp3/agensio.toml > bench/tmp/comp3/server.out 2>&1 & C3PID=$!
  for _ in $(seq 1 50); do nc -z 127.0.0.1 8065 2>/dev/null && break; sleep 0.1; done
  # php-fpm's socket exists before it listens: wait for the page itself, not for the socket file.
  for _ in $(seq 1 50); do [ "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: c3.test' http://127.0.0.1:8065/small.php 2>/dev/null)" = 200 ] && break; sleep 0.1; done
  # The fields joined by "|": a Vary value holds a comma and a space.
  # A Content-Length of 0 is a value, not an absence: awk's "0" is false, so the test is on the string.
  c3fmt() { tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="content-encoding:"{e=$2} tolower($1)=="vary:"{v=$0; sub(/^[^:]*: /, "", v)} tolower($1)=="etag:"{t=$2} tolower($1)=="content-length:"{l=$2} END{printf "%s|%s|%s|%s|%s", c, e?e:"-", v?v:"-", t?t:"-", (l=="")?"-":l}'; }
  c3() { curl -sS -D - -o /dev/null -H 'Host: c3.test' "${@:2}" "http://127.0.0.1:8065$1" | c3fmt; }
  c3h() { curl -sS -I -H 'Host: c3.test' "${@:2}" "http://127.0.0.1:8065$1" | c3fmt; }  # a HEAD: curl knows no body follows
  f() { cut -d'|' -f"$1"; }
  c3b() { curl -sS -o "$2" -H 'Host: c3.test' "${@:3}" "http://127.0.0.1:8065$1"; }
  IDLEN=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/page.php | wc -c)
  IDSUM=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/page.php | md5sum | cut -c1-32)
  c3b /page.php bench/tmp/comp3/page.zst -H 'Accept-Encoding: gzip, deflate, br, zstd'
  c3b /page.php bench/tmp/comp3/page.br -H 'Accept-Encoding: gzip, deflate, br'
  c3b /page.php bench/tmp/comp3/page.gz -H 'Accept-Encoding: gzip'
  smaller() { for p in "$@"; do [ "$(stat -c %s "$p")" -lt "$IDLEN" ] || return 1; done; echo yes; }
  check "compression of a PHP answer: zstd for a browser taking every coding, brotli for one without zstd, gzip for a tool, each with Vary and the application's ETag weakened, each shorter than the page and decoding to it with the reference tool" \
    "200|zstd|Accept-Encoding|W/\"page-v1\" 200|br|Accept-Encoding|W/\"page-v1\" 200|gzip|Accept-Encoding|W/\"page-v1\" yes yes yes yes" \
    "$(c3 /page.php -H 'Accept-Encoding: gzip, deflate, br, zstd' | f 1-4) $(c3 /page.php -H 'Accept-Encoding: gzip, deflate, br' | f 1-4) $(c3 /page.php -H 'Accept-Encoding: gzip' | f 1-4) $([ "$(zstd -dc bench/tmp/comp3/page.zst | wc -c)" = "$IDLEN" ] && echo yes) $([ "$(brotli -dc bench/tmp/comp3/page.br | wc -c)" = "$IDLEN" ] && echo yes) $([ "$(gzip -dc bench/tmp/comp3/page.gz | wc -c)" = "$IDLEN" ] && echo yes) $(smaller bench/tmp/comp3/page.zst bench/tmp/comp3/page.br bench/tmp/comp3/page.gz)"
  check "compression: the weak tag gets a 304 from the application; a HEAD carries the GET's negotiation (the coding the GET would get, Vary, the weak tag) and no Content-Length, nor one without Accept-Encoding; a client sending no Accept-Encoding gets identity with Vary" \
    "304|- ; 200|br|Accept-Encoding|W/\"page-v1\"|- ; 200|-|- ; 200|-|Accept-Encoding|$IDLEN" \
    "$(c3 /page.php -H 'Accept-Encoding: gzip' -H 'If-None-Match: W/"page-v1"' | f 1,2) ; $(c3h /page.php -H 'Accept-Encoding: gzip, br' | f 1-5) ; $(c3h /page.php | f 1,2,5) ; $(c3 /page.php | f 1,2,3,5)"
  # Every compressed answer is padded (docs/design-compression.md 7, decision 9: the Heal the Breach
  # mitigation, as Thruster and Django pad by default) by a length drawn per answer, where the
  # coding's decoders skip it; six zstd fetches show at least two lengths and each decodes to the
  # page, padded brotli and gzip decode with their tools, and curl's own decoders (libzstd,
  # libbrotli, zlib: the browsers' three) take all of them. Before step 5 the padding was only for
  # the signed-in visitors' answers, and that binary answers six equal lengths here.
  c3l() { curl -sS -o "$2" -D - -H 'Host: c3.test' "${@:3}" "http://127.0.0.1:8065$1" | tr -d '\r' | awk 'tolower($1)=="content-length:"{print $2}'; }
  lens=""; n=0
  for i in 1 2 3 4 5 6; do lens="$lens $(c3l /page.php bench/tmp/comp3/pad$i.zst -H 'Accept-Encoding: zstd')"; [ "$(zstd -dc bench/tmp/comp3/pad$i.zst 2>/dev/null | wc -c)" = "$IDLEN" ] && n=$((n+1)); done
  m=0
  for i in 1 2 3; do c3l /page.php bench/tmp/comp3/pad.br -H 'Accept-Encoding: br' >/dev/null; [ "$(brotli -dc bench/tmp/comp3/pad.br 2>/dev/null | wc -c)" = "$IDLEN" ] && m=$((m+1)); c3l /page.php bench/tmp/comp3/pad.gz -H 'Accept-Encoding: gzip' >/dev/null; [ "$(gzip -dc bench/tmp/comp3/pad.gz 2>/dev/null | wc -c)" = "$IDLEN" ] && m=$((m+1)); done
  k=0
  for e in zstd br gzip; do [ "$(curl -sS --compressed -H 'Host: c3.test' -H "Accept-Encoding: $e" http://127.0.0.1:8065/page.php | wc -c)" = "$IDLEN" ] && k=$((k+1)); done
  check "compression: every compressed answer is padded: six zstd answers of one page carry at least two lengths and all decode to the page; padded brotli and gzip decode with their tools, three times each; curl's own decoders take the three padded codings" "yes 6 6 3" \
    "$([ "$(echo "$lens" | tr ' ' '\n' | grep -c .)" = 6 ] && [ "$(echo "$lens" | tr ' ' '\n' | grep . | sort -u | wc -l)" -ge 2 ] && echo yes) $n $m $k"
  # The guard (design 7): what agensio itself knows marks the visitor signed in; an application's
  # cookie does not (no server reads one; decision 9).
  BASIC='Authorization: Basic YW5uYTpzZWNyZXQ='
  check "compression guard: a Basic credential gets identity without Vary, a Bearer token and an application's login cookie are compressed; a path an address rule admits is identity, a subtree it reopens with any and a report-mode rule's path compressed; compress_signed_in = true compresses the Basic case" \
    "200|-|- zstd zstd 200|- zstd zstd zstd" \
    "$(c3 /page.php -H 'Accept-Encoding: zstd' -H "$BASIC" | f 1-3) $(c3 /page.php -H 'Accept-Encoding: zstd' -H 'Authorization: Bearer abc.def' | f 2) $(c3 /page.php -H 'Accept-Encoding: zstd' -H 'Cookie: wordpress_logged_in_x=1; laravel_session=y' | f 2) $(c3 /adm/page.php -H 'Accept-Encoding: zstd' | f 1,2) $(c3 /adm/open/page.php -H 'Accept-Encoding: zstd' | f 2) $(c3 /rep/page.php -H 'Accept-Encoding: zstd' | f 2) $(curl -sS -D - -o /dev/null -H 'Host: c4.test' -H 'Accept-Encoding: zstd' -H "$BASIC" http://127.0.0.1:8065/page.php | c3fmt | f 2)"
  [ -n "$C3AUTH" ] && check "compression guard: a path the site's own password protects, entered through skip_for, is identity" "200|-|-" "$(c3 /priv/page.php -H 'Accept-Encoding: zstd' | f 1-3)"
  check "compression: no-transform in the answer and in the request is honoured; the application's own gzip passes through with Vary merged; Content-Encoding: identity is dropped and the body left alone" \
    "200|- ; 200|- ; 200|gzip|Cookie, Accept-Encoding ; 200|-|Accept-Encoding" \
    "$(c3 /nt.php -H 'Accept-Encoding: gzip' | f 1,2) ; $(c3 /page.php -H 'Accept-Encoding: gzip' -H 'Cache-Control: no-transform' | f 1,2) ; $(c3 /gz.php -H 'Accept-Encoding: gzip' | f 1-3) ; $(c3 /ident.php -H 'Accept-Encoding: gzip' | f 1-3)"
  check "compression: an excluded path, a 206, an image and a body under min_size are left alone" "- - - -" \
    "$(c3 /off/page.php -H 'Accept-Encoding: gzip' | f 2) $(c3 /range.php -H 'Accept-Encoding: gzip' | f 2) $(c3 /img.php -H 'Accept-Encoding: gzip' | f 2) $(c3 /small.php -H 'Accept-Encoding: gzip' | f 2)"
  # exclude_paths judges the path as refuse and the address and password rules do, the cleaned one in
  # every reading and any capitalisation, and what a rewrite rule makes of it. Until 0.1.0-alpha.170
  # the address as sent was compared: an application reads /%6fff/ and //off/ as /off/, and an attacker
  # chooses the spelling. c6.test proxies to c4.test, which gets the address as sent.
  c6() { curl -sS --path-as-is -D - -o /dev/null -H 'Host: c6.test' -H 'Accept-Encoding: zstd' "http://127.0.0.1:8065$1" | c3fmt | f 1,2; }
  check "compression: an excluded path stays excluded percent-encoded, with a doubled slash, through a '..' segment, as a script's path info and behind a rewrite rule of either kind (PHP); a path beside it is compressed" \
    "200|- 200|- 200|- 200|- 200|- 200|- 200|zstd" \
    "$(for p in /%6fff/page.php //off/page.php /x/../off/page.php /page.php/off/x /kasse /kasse-nf /page.php/offer; do c3 $p --path-as-is -H 'Accept-Encoding: zstd' | f 1,2; done | paste -sd' ')"
  check "compression: the same for a proxied application, whose origin gets the address as sent; the rest of the site is compressed" \
    "200|- 200|- 200|- 200|- 200|zstd" \
    "$(for p in /off/page.php /%6fff/page.php //off/page.php /x/../off/page.php /page.php; do c6 $p; done | paste -sd' ')"
  # The whole-answer limit is 256 KB (compress_answer::kWholeMax; 64 KB until the measurement of
  # bench/results/compression-levels-20261030.md): a page of a CMS home page's size is compressed whole.
  LGLEN=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/large.php | wc -c)
  c3b /large.php bench/tmp/comp3/large.zst -H 'Accept-Encoding: zstd'
  check "compression: a 112 KB page, a CMS home page's size, is compressed whole and decodes to itself" "200|zstd|Accept-Encoding between yes" \
    "$(c3 /large.php -H 'Accept-Encoding: zstd' | f 1-3) $([ "$LGLEN" -gt 65536 ] && [ "$LGLEN" -lt 262144 ] && echo between) $([ "$(zstd -dc bench/tmp/comp3/large.zst 2>/dev/null | wc -c)" = "$LGLEN" ] && echo yes)"
  check "compression: over HTTP/2 (h2c) the compressed page carries its coding and decodes to the same bytes" "2 zstd $IDSUM" \
    "$(curl -sS --http2-prior-knowledge -D - -o /dev/null -H 'Host: c3.test' -H 'Accept-Encoding: zstd' http://127.0.0.1:8065/page.php | tr -d '\r' | awk 'NR==1{v=$1} tolower($1)=="content-encoding:"{e=$2} END{sub(/HTTP\//, "", v); printf "%s %s", v, e}') $(curl -sS --http2-prior-knowledge --compressed -H 'Host: c3.test' http://127.0.0.1:8065/page.php | md5sum | cut -c1-32)"
  # Step 6 (docs/design-compression.md 6, 0.1.0-alpha.137): answers above 256 KB, spilled ones and
  # streamed ones are compressed as they are sent, chunked on HTTP/1.1 (no Content-Length), DATA frames
  # on HTTP/2; an HTTP/1.0 client gets them as they came, with Vary. c5.test streams (buffering = false)
  # with compress_event_streams and offload: each event reaches the client decoded while the stream
  # goes on (the flush at the application's pause), and PHP never sees the browser's Accept-Encoding.
  HULEN=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/huge.php | wc -c)
  HUSUM=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/huge.php | md5sum | cut -c1-32)
  c3te() { curl -sS -D - -o "$2" -H 'Host: c3.test' "${@:3}" "http://127.0.0.1:8065$1" | tr -d '\r' | awk 'tolower($1)=="transfer-encoding:"{t=$2} tolower($1)=="content-length:"{l=$2} END{printf "%s/%s", t?t:"-", (l=="")?"-":l}'; }
  pieces="" dec=0
  for e in zstd br gzip; do pieces="$pieces $(c3 /huge.php -H "Accept-Encoding: $e" | f 2,3) $(c3te /huge.php bench/tmp/comp3/huge.$e -H "Accept-Encoding: $e")"; done
  [ "$(zstd -dc bench/tmp/comp3/huge.zstd 2>/dev/null | wc -c)" = "$HULEN" ] && dec=$((dec+1))
  [ "$(brotli -dc bench/tmp/comp3/huge.br 2>/dev/null | wc -c)" = "$HULEN" ] && dec=$((dec+1))
  [ "$(gzip -dc bench/tmp/comp3/huge.gzip 2>/dev/null | wc -c)" = "$HULEN" ] && dec=$((dec+1))
  check "compression in pieces: a PHP answer above 256 KB goes zstd, brotli and gzip, chunked with no Content-Length and Vary, each decoding to the page with its tool" \
    " zstd|Accept-Encoding chunked/- br|Accept-Encoding chunked/- gzip|Accept-Encoding chunked/- 3 yes" "$pieces $dec $([ "$HULEN" -gt 262144 ] && echo yes)"
  check "compression in pieces: an HTTP/1.0 client gets the answer as it came, with Vary and its length; over h2c it goes zstd and decodes to the same bytes" \
    "200|-|Accept-Encoding|$HULEN 2 zstd $HUSUM" \
    "$(c3 /huge.php --http1.0 -H 'Accept-Encoding: zstd' | f 1,2,3,5) $(curl -sS --http2-prior-knowledge -D - -o /dev/null -H 'Host: c3.test' -H 'Accept-Encoding: zstd' http://127.0.0.1:8065/huge.php | tr -d '\r' | awk 'NR==1{v=$1} tolower($1)=="content-encoding:"{e=$2} END{sub(/HTTP\//, "", v); printf "%s %s", v, e}') $(curl -sS --http2-prior-knowledge --compressed -H 'Host: c3.test' http://127.0.0.1:8065/huge.php | md5sum | cut -c1-32)"
  SPLEN=$(curl -sS -H 'Host: c3.test' http://127.0.0.1:8065/spill.php | wc -c)
  check "compression in pieces: an answer past the FastCGI buffer's 1 MB, spilled to a temp file, goes zstd from the file and decodes whole; so does a streamed one (buffering = false)" \
    "yes zstd $SPLEN zstd $HULEN" \
    "$([ "$SPLEN" -gt 1048576 ] && echo yes) $(c3 /spill.php -H 'Accept-Encoding: zstd' | f 2) $(curl -sS --compressed -H 'Host: c3.test' -H 'Accept-Encoding: zstd' http://127.0.0.1:8065/spill.php | wc -c) $(curl -sS -D - -o /dev/null -H 'Host: c5.test' -H 'Accept-Encoding: zstd' http://127.0.0.1:8065/huge.php | tr -d '\r' | awk 'tolower($1)=="content-encoding:"{print $2}') $(curl -sS --compressed -H 'Host: c5.test' -H 'Accept-Encoding: zstd' http://127.0.0.1:8065/huge.php | wc -c)"
  cat > bench/tmp/comp3/events.py <<'EVPY'
import http.client, time, zlib
def read(host, enc):
    c = http.client.HTTPConnection("127.0.0.1", 8065, timeout=10)
    t0 = time.time()
    c.request("GET", "/events.php", headers={"Host": host, "Accept-Encoding": enc})
    r = c.getresponse()
    coding = r.getheader("Content-Encoding") or "-"
    d = zlib.decompressobj(16 + zlib.MAX_WBITS) if coding == "gzip" else None
    out, first = b"", None
    while True:
        chunk = r.read1(65536)
        if not chunk:
            break
        out += d.decompress(chunk) if d else chunk
        if first is None and b"data:" in out:
            first = time.time() - t0
    total = time.time() - t0
    return coding, ("early" if first is not None and first < total - 0.6 else "late %s %.2f" % (first, total)), out.count(b"data:")
c5 = read("c5.test", "gzip")
c3 = read("c3.test", "gzip")
print(c5[0], c5[1], c5[2], c3[0], c3[2])
EVPY
  check "compression of an event stream (compress_event_streams): gzip, each event decoded while the stream goes on (the first one long before its end), all five at the end; a site without the key sends it as it came" \
    "gzip early 5 - 5" "$(python3 bench/tmp/comp3/events.py)"
  # The offload site streams, and a stream that declares no length is compressed whatever its size
  # (nginx's gzip_min_length reads Content-Length alone): its four bytes come back brotli, decoded here.
  check "compression offload: PHP on the offload site never sees the browser's Accept-Encoding; on the other site it does" "none gzip, br" \
    "$(curl -sS --compressed -H 'Host: c5.test' -H 'Accept-Encoding: gzip, br' http://127.0.0.1:8065/ae.php) $(curl -sS --compressed -H 'Host: c3.test' -H 'Accept-Encoding: gzip, br' http://127.0.0.1:8065/ae.php)"
  check "compression status: the answers compressed in pieces counted, none in progress, none over the budget" "yes 0 0" \
    "$(curl -sS --unix-socket bench/tmp/comp3/control.sock http://control/v1/status | python3 -c 'import json,sys; c=json.load(sys.stdin)["compression"]; print("yes" if c["streams_started"] >= 8 else c["streams_started"], int(c["streams_active"]), int(c["streams_over_budget"]))')"
  kill $C3PID; wait $C3PID 2>/dev/null
  kill $C3FPM 2>/dev/null; wait $C3FPM 2>/dev/null
  rm -rf tests/compress/off tests/compress/adm tests/compress/priv tests/compress/rep
fi
# The connection ceiling (2026-10-02, hardening item 5): a second instance on ports of its own
# (with reuse_port two agensio processes of one account can share a port, and the kernel would
# spread the connections over both) with
# max_connections = 3 and one worker; the fourth plain connection gets 503 and is closed, the
# fourth over TLS is closed before the handshake, a freed slot serves again; status, health
# and the error log say what happened.
mkdir -p bench/tmp/limit
LIMIT_PROTOCOLS=; [ $H3 = 1 ] && LIMIT_PROTOCOLS=$'protocols = ["h2", "h1", "h3"]\n'  # h3 on 8461 for the refusal count below
printf '[server]\nworkers = 1\nmax_connections = 3\n%sserver_header = "web"\n[log]\naccess = "off"\nerror = "%s/bench/tmp/limit/error.log"\nlevel = "info"\n[control]\nsocket = "%s/bench/tmp/limit/control.sock"\naudit = "%s/bench/tmp/limit/audit.log"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:8061"]\nroot = "%s/bench/www"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:8461"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$LIMIT_PROTOCOLS" "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" "$ROOT" > bench/tmp/limit/agensio.toml
rm -f bench/tmp/limit/error.log bench/tmp/limit/control.sock
"$BIN" -c bench/tmp/limit/agensio.toml > bench/tmp/limit/server.out 2>&1 & LPID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8061 2>/dev/null && [ -S bench/tmp/limit/control.sock ] && break; sleep 0.1; done
check "connection ceiling: the fourth plain connection is answered 503 with Retry-After and the configured Server field (alpha.110: it said agensio whatever server_header said) and closed, the fourth TLS connection is closed before the handshake, a freed slot serves again" "HTTP/1.1 503 Service Unavailable retry web eof closed HTTP/1.1 200 OK" "$(python3 - <<'PY'
import socket, ssl, time
held = [socket.create_connection(("127.0.0.1", 8061)) for _ in range(3)]
time.sleep(0.3)
s = socket.create_connection(("127.0.0.1", 8061)); s.settimeout(3)
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk: break
    data += chunk
first = data.split(b"\r\n")[0].decode()
retry = "retry" if b"Retry-After: 2" in data and b"Connection: close" in data else "no-retry"
server = next((l.split(b": ", 1)[1].decode() for l in data.split(b"\r\n") if l.lower().startswith(b"server: ")), "-")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
t = socket.create_connection(("127.0.0.1", 8461)); t.settimeout(3)
try:
    ctx.wrap_socket(t); tls = "handshake"
except (ssl.SSLError, ConnectionError, OSError, TimeoutError):
    tls = "closed"
held[0].close(); time.sleep(0.4)
s2 = socket.create_connection(("127.0.0.1", 8061)); s2.settimeout(3)
s2.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
ok = s2.recv(4096).split(b"\r\n")[0].decode()
print(first, retry, server, "eof", tls, ok)
PY
)"
check "connection ceiling: status shows the ceiling, the two refusals and per worker who was refused where; health names the address and sends it to the firewall; the error log line carries the same context, once" "3 2 127.0.0.1 2 8061,8461 warn yes 1" "$(curl -sS --unix-socket bench/tmp/limit/control.sock http://control/v1/status | python3 -c 'import json,sys; d=json.load(sys.stdin); w=d["workers_detail"][0]; print(int(d["max_connections"]), int(d["connections_refused"]), w["refused_addresses"][0]["address"], int(w["refused_addresses"][0]["count"]), ",".join(sorted(l["address"].split(":")[1] for l in w["refused_listeners"])))') $(curl -sS --unix-socket bench/tmp/limit/control.sock http://control/v1/health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["findings"] if x["code"] == "connections_refused"]; print(f[0]["severity"] if f else "none", "yes" if f and f[0]["fix"].startswith("most refusals came from 127.0.0.1") and "firewall" in f[0]["fix"] and "2 connection(s) refused at the ceiling since start" in f[0]["message"] and "from 127.0.0.1 x2" in f[0]["message"] else f)') $(grep -c 'at its connection ceiling: 3 of 3 connections open, 0 idle 2 s or more; the first refusal, 1 since start, from 127.0.0.1 x1, on 127.0.0.1:8061 (' bench/tmp/limit/error.log)"
check "connection ceiling: connections idle for 2 s or more are counted (HTTP/1), for the diagnosis of a full worker" "2 2 0" "$(python3 - <<'PY'
import socket, time, json, subprocess
held = [socket.create_connection(("127.0.0.1", 8061)) for _ in range(2)]
time.sleep(2.6)
d = json.loads(subprocess.run(["curl", "-sS", "--unix-socket", "bench/tmp/limit/control.sock", "http://control/v1/status"], capture_output=True, text=True).stdout)
idle = int(d["connections_idle"]), int(d["workers_detail"][0]["idle"])
held[0].sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"); held[0].settimeout(3); held[0].recv(4096); time.sleep(0.3)
d = json.loads(subprocess.run(["curl", "-sS", "--unix-socket", "bench/tmp/limit/control.sock", "http://control/v1/status"], capture_output=True, text=True).stdout)
print(idle[0], idle[1], int(d["connections_idle"]) - 1)  # the one that spoke is busy again; the other still idle
PY
)"
check "connection ceiling: the derived default is logged at start with the open-file limit" "yes" "$(grep -q 'connection ceiling 3 per worker (1 worker(s), open-file limit [0-9]*, server.max_connections)' bench/tmp/limit/error.log && echo yes)"
# What status and health count (the alpha.116 report): the control connection asking is not one of
# the worker's connections, so an idle instance holds none and a full one "3 of 3" (it said 1, and
# "4 of 3"); and an HTTP/3 attempt refused at the ceiling counts once, though its ClientHello (a
# post-quantum key share, curl's and browsers' alike) spans two Initial packets, each answered with
# CONNECTION_REFUSED (it counted two).
lcount() { H3=$H3 python3 - <<'PY'
import json, os, socket, subprocess, time
def get(p):
    return json.loads(subprocess.run(["curl", "-sS", "--unix-socket", "bench/tmp/limit/control.sock", "http://control/v1/" + p], capture_output=True, text=True).stdout)
time.sleep(0.5)  # the earlier checks' connections are gone
idle = int(get("status")["connections"])
held = [socket.create_connection(("127.0.0.1", 8061)) for _ in range(3)]
time.sleep(0.3)
before = int(get("status")["connections_refused"])
h3 = "-"
if os.environ.get("H3") == "1":
    subprocess.run(["curl", "-sS", "--http3-only", "-k", "-m", "5", "-o", "/dev/null", "https://127.0.0.1:8461/"], capture_output=True)
    time.sleep(0.3)
    h3 = int(get("status")["connections_refused"]) - before
f = [x for x in get("health")["findings"] if x["code"] == "connections_refused"]
holds = "3-of-3" if f and "the workers hold 3 of 3 connections" in f[0]["message"] else (f[0]["message"] if f else "none")
print(idle, holds, h3)
PY
}
LC=$(lcount)
check "connection ceiling: the control request is not one of the worker's connections: an idle instance holds none, health says 3 of 3 while three are held" "0 3-of-3" "${LC% *}"
[ $H3 = 1 ] && check "connection ceiling: one HTTP/3 attempt refused counts once, its two Initial packets one refusal" "1" "${LC##* }"
kill $LPID; wait $LPID 2>/dev/null
# IPv4 and IPv6 on one port (the cookbook report of 2026-10-09): sites on 0.0.0.0:P and on [::]:P
# started only with SO_REUSEPORT; with reuse_port = "off" (macOS's way, one shared acceptor) the
# second bind failed, "cannot bind :::P: Address already in use", though -t said OK. The [::]
# listener is IPv6-only next to an IPv4 one there, so each family reaches its own site, as the
# kernel routes them with SO_REUSEPORT; -t says a site on [::]:P alone is reachable over IPv6
# only; a reload says what it cannot change without a restart.
if python3 -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1", 0))' 2>/dev/null; then
  mkdir -p bench/tmp/dual/v4 bench/tmp/dual/v6
  echo v4-site > bench/tmp/dual/v4/index.html; echo v6-site > bench/tmp/dual/v6/index.html
  dual_conf() {  # the sites to write, in order: v4 (on 0.0.0.0:$DUAL_PORT), v6 (on [::]:$DUAL_PORT)
    printf '[server]\nworkers = 2\nreuse_port = "off"\n[log]\naccess = "off"\nerror = "%s/bench/tmp/dual/error.log"\nlevel = "info"\n' "$ROOT"
    for s in "$@"; do
      if [ "$s" = v4 ]; then printf '[[site]]\nserver_name = ["*"]\nlisten = ["0.0.0.0:%s"]\nroot = "%s/bench/tmp/dual/v4"\n' "$DUAL_PORT" "$ROOT"; fi
      if [ "$s" = v6 ]; then printf '[[site]]\nserver_name = ["*"]\nlisten = ["[::]:%s"]\nroot = "%s/bench/tmp/dual/v6"\n' "$DUAL_PORT" "$ROOT"; fi
    done
  }
  dual_wait_log() { for _ in $(seq 1 50); do grep -qE "$1" bench/tmp/dual/error.log 2>/dev/null && return; sleep 0.1; done; }
  DUAL_PORT=8062; dual_conf v4 v6 > bench/tmp/dual/agensio.toml; rm -f bench/tmp/dual/error.log
  "$BIN" -c bench/tmp/dual/agensio.toml > bench/tmp/dual/server.out 2>&1 & DPID=$!
  for _ in $(seq 1 30); do nc -z 127.0.0.1 8062 2>/dev/null && break; sleep 0.1; done
  check "IPv4 and IPv6 on one port without SO_REUSEPORT: both bound, each family served by its own site" "v4-site v6-site" "$(curl -s -4 http://127.0.0.1:8062/) $(curl -s -6 'http://[::1]:8062/')"
  # grep -c, not -q: under pipefail a grep that exits at its first match can fail the pipe (SIGPIPE).
  check "a site on [::]:P alone next to a site on 0.0.0.0:P: -t says it is reachable over IPv6 only, on the site cut off (listen_ipv6_only) and on the one with 0.0.0.0:P that cut it off (listen_family_split, 1c)" "2 1" "$("$BIN" -t -c bench/tmp/dual/agensio.toml 2>&1 | grep -c 'reachable over IPv6 only') $("$BIN" -t -c bench/tmp/dual/agensio.toml 2>&1 | grep -c 'takes every IPv4 connection')"
  # A reload that drops 0.0.0.0:P leaves [::]:P IPv6-only until a restart, and says so.
  dual_conf v6 > bench/tmp/dual/agensio.toml; kill -HUP $DPID; dual_wait_log 'reloaded|reload refused'
  check "reload without SO_REUSEPORT: dropping 0.0.0.0:P leaves [::]:P IPv6-only until a restart, in a warning" "yes" "$(grep -q '\[::\]:8062 stays IPv6-only until a restart' bench/tmp/dual/error.log && echo yes)"
  kill $DPID 2>/dev/null; wait $DPID 2>/dev/null
  # [::]:P opened alone takes IPv4 too: a reload cannot add 0.0.0.0:P beside it, and says why.
  DUAL_PORT=8063; dual_conf v6 > bench/tmp/dual/agensio.toml; rm -f bench/tmp/dual/error.log
  "$BIN" -c bench/tmp/dual/agensio.toml > bench/tmp/dual/server.out 2>&1 & DPID=$!
  for _ in $(seq 1 30); do nc -z 127.0.0.1 8063 2>/dev/null && break; sleep 0.1; done
  dual_conf v4 v6 > bench/tmp/dual/agensio.toml; kill -HUP $DPID; dual_wait_log 'reloaded|reload refused'
  check "reload without SO_REUSEPORT: 0.0.0.0:P cannot join a [::]:P opened alone; refused, naming the restart, still serving IPv4" "yes v6-site" "$(grep -q 'reload refused: cannot add 0.0.0.0:8063 by a reload: \[::\]:8063.*restart' bench/tmp/dual/error.log && echo yes) $(curl -s -4 http://127.0.0.1:8063/)"
  kill $DPID 2>/dev/null; wait $DPID 2>/dev/null
else
  echo "skip IPv4 and IPv6 on one port (no IPv6 here)"
fi
# ---- A FIFO where a file is expected (the memory-safety review of 2026-11-19, N5) ----
# A site's account can make a FIFO in its document root. A plain open(2) of one waits for a writer,
# and the static handler tested for a regular file only after the open, so one request for it
# stopped the worker: with one worker, the server. Three places open a path the request did not
# even name as a FIFO's: the file itself, a directory's index, and the pre-compressed twin beside a
# file. Each must answer at once, and the next request must be served. One worker, so a stopped
# worker shows as a request not answered; after each row a writer is opened on the FIFO for a
# moment, which lets a worker stuck in open(2) go on (the code before) and is refused otherwise.
rm -rf bench/tmp/fifo; mkdir -p bench/tmp/fifo/www/dir
printf 'home\n' > bench/tmp/fifo/www/index.html; printf 'body { color: red }\n' > bench/tmp/fifo/www/page.css
touch -d '-1 hour' bench/tmp/fifo/www/index.html bench/tmp/fifo/www/page.css
mkfifo bench/tmp/fifo/www/pipe.txt bench/tmp/fifo/www/dir/index.html bench/tmp/fifo/www/page.css.br
printf '[server]\nworkers = 1\n[log]\naccess = "off"\nerror = "%s/bench/tmp/fifo/error.log"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:8066"]\nroot = "%s/bench/tmp/fifo/www"\n' "$ROOT" "$ROOT" > bench/tmp/fifo/agensio.toml
"$BIN" -c bench/tmp/fifo/agensio.toml > bench/tmp/fifo/server.out 2>&1 & FIFO_PID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 8066 2>/dev/null && break; sleep 0.1; done
fifo_release() { python3 -c 'import os, sys
try: os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_NONBLOCK))
except OSError: pass' "$1"; }
fifo_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$@"; true; }
check "a FIFO in a document root: requested by name it is 404 at once, and the next request is served" "404 200" "$(fifo_code http://127.0.0.1:8066/pipe.txt) $(fifo_code http://127.0.0.1:8066/)"
fifo_release bench/tmp/fifo/www/pipe.txt
check "a FIFO as a directory's index: passed over like any file that is not one (403: the directory has no index), and the next request is served" "403 200" "$(fifo_code http://127.0.0.1:8066/dir/) $(fifo_code http://127.0.0.1:8066/)"
fifo_release bench/tmp/fifo/www/dir/index.html
check "a FIFO as a file's pre-compressed twin: the file is served without it, and the next request is served" "200 identity same 200" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -D bench/tmp/fifo/h.txt -H 'Accept-Encoding: br' http://127.0.0.1:8066/page.css; true) $(grep -qi '^content-encoding' bench/tmp/fifo/h.txt 2>/dev/null && echo encoded || echo identity) $(curl -s --max-time 3 -H 'Accept-Encoding: br' http://127.0.0.1:8066/page.css | cmp -s - bench/tmp/fifo/www/page.css && echo same || echo differs) $(fifo_code http://127.0.0.1:8066/)"
fifo_release bench/tmp/fifo/www/page.css.br
kill $FIFO_PID 2>/dev/null; wait $FIFO_PID 2>/dev/null
rm -rf bench/tmp/fifo/www
kill $PID; wait $PID 2>/dev/null
[ $fails -eq 0 ] && echo "integration: all passed" || { echo "integration: $fails failure(s):$failed_names"; exit 1; }
