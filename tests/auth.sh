#!/usr/bin/env bash
# Passwords ([[site.auth]], 2026-10-08, docs/configuration.md 19b, design section 25), end to end
# against a one-worker server, so the verification counter in `status` is exact:
#   - one slow hash per login, none per request after it (the cache), every failure verified
#     again (never cached), an unknown user verified too (no timing tells who exists);
#   - the challenge (realm, charset, no-store), one answer for a wrong password and an unknown
#     user, expiry, open paths below a protected one, skip_for, the bypass spellings;
#   - no password asked over plain HTTP from another host (403), unless plain_http = "allow";
#     loopback and TLS asked as usual;
#   - Cache-Control: private on what a password protects, the verified user in the access log,
#     one `auth failed` line per failure and none for the challenge;
#   - a reload keeps the cache, a changed password refuses the old one at once;
#   - a request on the same worker answered while a slow verification runs;
#   - a managed site's users through the control socket and MCP, without the helper (step 4b).
# usage: tests/auth.sh build/agensio   (a build with authentication: libxcrypt and OpenSSL; unprivileged,
#        in agensio-devbox:php for the PHP rows; as root the pool below runs as www-data, since php-fpm
#        started by root refuses a pool without a user, and the PHP rows answered 502 on 2026-11-02)
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
T=$ROOT/bench/tmp/authsuite; rm -rf "$T"; mkdir -p "$T/logs" "$T/sites.d" "$T/www/users.test"  # not bench/tmp/auth: the integration suite's users directory, which a run as another account would leave that account's
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
if ! printf 'x\n' | "$BIN" passwd probe > /dev/null 2>&1; then echo "skip auth suite: this build has no authentication"; exit 0; fi
# Users: yescrypt (the default), a bcrypt one, an expired one, a slow one for the worker check.
{ printf 'secret\n' | "$BIN" passwd anna; echo ":note=Anna, Acme"; } | tr -d '\n' > "$T/users"; echo >> "$T/users"
printf 'p\xc3\xa4ssw\xc3\xb6rd\n' | "$BIN" passwd --method bcrypt --cost 4 jose >> "$T/users"
{ printf 'secret\n' | "$BIN" passwd old; echo ":expires=2020-01-01"; } | tr -d '\n' >> "$T/users"; echo >> "$T/users"
printf 'slow\n' | "$BIN" passwd --method bcrypt --cost 15 slow >> "$T/users"
chmod 640 "$T/users"
# Two more user files, for the site whose request meets two password rules (below): carl, dora and
# erin are in the first; bob, dora and erin in the second, dora with another password there.
mkdir -p "$T/two/front" "$T/two/vault" "$T/two/hall" "$T/two/solo"
echo "vault page" > "$T/two/vault/index.html"; echo "desk page" > "$T/two/hall/index.html"; echo "solo page" > "$T/two/solo/index.html"
for u in carl dora erin; do printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 $u >> "$T/users-front"; done
printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 bob >> "$T/users-vault"
printf 'other\n' | "$BIN" passwd --method bcrypt --cost 4 dora >> "$T/users-vault"
printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 erin >> "$T/users-vault"
chmod 640 "$T/users-front" "$T/users-vault"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
# An application and a CGI script that let shared caches keep their answers (a page-cache plugin's
# headers), for the check that a password-protected answer is never one a shared cache may keep.
mkdir -p "$T/cgi"
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\nCache-Control: public, max-age=3600, s-maxage=600\\r\\nCDN-Cache-Control: max-age=600\\r\\n\\r\\ncgi\\n"\n' > "$T/cgi/cache.cgi"
chmod 755 "$T/cgi/cache.cgi"
mkdir -p "$T/cgi/tools"
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\nreport %%s\\n" "$PATH_INFO"\n' > "$T/cgi/report"
cp "$T/cgi/report" "$T/cgi/tools/run.cgi"; chmod 755 "$T/cgi/report" "$T/cgi/tools/run.cgi"
cat > "$T/app.py" <<'PYAPP'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        last = self.path.rsplit("/", 1)[-1]
        fields = {"public": [("Cache-Control", "public, max-age=3600"), ("CDN-Cache-Control", "max-age=600"), ("Surrogate-Control", "max-age=600"),
                             ("Cloudflare-CDN-Cache-Control", "max-age=600")],
                  "nostore": [("Cache-Control", "no-store")],
                  "quoted": [("Cache-Control", 'private="Set-Cookie, X-Token", max-age=60'), ("Cache-Control", "s-maxage=600, proxy-revalidate")],
                  "plain": []}.get(last, [])
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        for n, v in fields: self.send_header(n, v)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"app")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PYAPP
python3 -I "$T/app.py" 18139 & APP=$!
# php-fpm for the PHP site below (its checks are skipped when php-fpm is not installed): what a
# script receives as a user, verified or not.
mkdir -p "$T/php"
printf '<?php header("Content-Type: text/plain"); foreach (["REMOTE_USER", "PHP_AUTH_USER", "PHP_AUTH_PW", "HTTP_AUTHORIZATION"] as $k) echo $k, "=", $_SERVER[$k] ?? "", " ";\n' > "$T/php/who.php"
PHPFPM=$(command -v php-fpm8.4 || command -v php-fpm8.3 || command -v php-fpm || true); FPM=""
if [ -n "$PHPFPM" ]; then
  printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ndaemonize = no\n[www]\nlisten = %s/fpm.sock\nlisten.mode = 0666\npm = static\npm.max_children = 2\n' "$T" "$T" "$T" > "$T/fpm.conf"
  [ "$(id -u)" = 0 ] && printf 'user = www-data\ngroup = www-data\n' >> "$T/fpm.conf"   # root's php-fpm refuses a pool without one
  "$PHPFPM" -y "$T/fpm.conf" -F -p "$T" >/dev/null 2>&1 & FPM=$!
  for _ in $(seq 1 50); do [ -S "$T/fpm.sock" ] && break; sleep 0.1; done
  check "php-fpm listens for the PHP site (else its rows would blame the server)" "yes" "$([ -S "$T/fpm.sock" ] && echo yes || cat "$T/fpm.log")"
fi
cat > "$T/agensio.toml" <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
pid_file = "$T/agensio.pid"
trusted_proxies = ["127.0.0.3"]   # a TLS terminator or tunnel on this host, for the plain-HTTP checks
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
[control]
socket = "$T/control.sock"
sites_root = "$T/www"
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:18130"]
root = "$ROOT/tests/authsite"

[[site.auth]]
path = "/private"
users = "$T/users"
realm = "Private"

[[site.auth]]
path = "/private/health"
match = "exact"
open = true

# The fields another origin's page needs to call /private with its password (the CORS protocol): a
# preflight, which never carries credentials (Fetch 3.3.5), must get them with an ok status (4.8).
[[site.response_headers]]
path = "/private"
set = { "Access-Control-Allow-Origin" = "https://app.example", "Access-Control-Allow-Headers" = "Authorization", "Access-Control-Allow-Methods" = "GET" }

[[site.auth]]
path = "/office"
users = "$T/users"
skip_for = ["127.0.0.1"]

[[site.auth]]
path = "/lan"
users = "$T/users"
plain_http = "allow"

[[site.location]]
path = "/private/app/"
upstream = "http://127.0.0.1:18139"

[[site.location]]
path = "/office/app/"
upstream = "http://127.0.0.1:18139"

[[site.location]]
path = "/app/"
upstream = "http://127.0.0.1:18139"

[[site.location]]
path = "/private/cgi/"
alias = "$T/cgi"
handler = "cgi"

# Exact rules on CGI scripts (the alpha.58 report, finding 1): the CGI handler runs the longest
# leading part of the path that names a file, so an exact rule covers that script with path info,
# extension or not; a directory above a script is never the script.
[[site.location]]
path = "/run/"
alias = "$T/cgi"
handler = "cgi"

[[site.auth]]
path = "/run/cache.cgi"
match = "exact"
users = "$T/users"

[[site.auth]]
path = "/run/report"
match = "exact"
users = "$T/users"

[[site.auth]]
path = "/run/tools"
match = "exact"
users = "$T/users"

[[site]]
server_name = ["*"]
listen = ["0.0.0.0:18131"]
root = "$ROOT/tests/authsite"
tls = { cert = "$ROOT/bench/certs/cert.pem", key = "$ROOT/bench/certs/key.pem" }

[[site.auth]]
path = "/private"
users = "$T/users"
realm = "Private"

# A PHP site whose password lets one address in without asking (skip_for): what reaches PHP from
# that client is nothing verified (the alpha.58 report, finding 3).
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18141"]
root = "$T/php"
app = "php"
php = { socket = "unix:$T/fpm.sock" }

[[site.auth]]
path = "/"
users = "$T/users"
skip_for = ["127.0.0.2"]

# A request that meets a password rule twice, or two of them: /front/ falls back to a page under
# /vault, which has another user file (both pass the login on, as a PHP site does by default); the
# directory /hall/ has its index under another rule than itself (an exact one), and /solo/ falls
# back to a page under its own rule (these strip the login, the default where no PHP runs).
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18142"]
root = "$T/two"

[[site.auth]]
path = "/front"
users = "$T/users-front"
realm = "Front"
credentials = "pass"

[[site.auth]]
path = "/vault"
users = "$T/users-vault"
realm = "Vault"
credentials = "pass"

[[site.auth]]
path = "/solo"
users = "$T/users-front"
realm = "Solo"

[[site.auth]]
path = "/hall"
users = "$T/users-front"
realm = "Hall"

[[site.auth]]
path = "/hall/index.html"
match = "exact"
users = "$T/users-vault"
realm = "Desk"

[[site.location]]
path = "/front/"
try_files = ["\$uri", "/vault/index.html"]

[[site.location]]
path = "/solo/"
try_files = ["\$uri", "/solo/index.html"]
EOF
"$BIN" -c "$T/agensio.toml" > "$T/server.out" 2>&1 & SRV=$!
trap 'kill $SRV 2>/dev/null; kill -TERM $APP 2>/dev/null; [ -n "$FPM" ] && kill $FPM 2>/dev/null; wait $SRV 2>/dev/null' EXIT
for _ in $(seq 1 50); do nc -z 127.0.0.1 18130 2>/dev/null && break; sleep 0.1; done
B=http://127.0.0.1:18130
verifications() { curl -sS --unix-socket "$T/control.sock" http://control/v1/status | python3 -c 'import json,sys; print(json.load(sys.stdin).get("auth_verifications", "none"))'; }

# The challenge.
curl -sS -D "$T/h401" -o "$T/b401" $B/private/doc.html
check "no credentials: 401 with a Basic challenge naming the realm, charset UTF-8, not stored" "401|Basic realm=\"Private\", charset=\"UTF-8\"|no-store" \
  "$(head -1 "$T/h401" | cut -d' ' -f2)|$(grep -i '^www-authenticate:' "$T/h401" | tr -d '\r' | cut -d' ' -f2-)|$(grep -i '^cache-control:' "$T/h401" | tr -d '\r' | cut -d' ' -f2)"
# A CORS preflight (OPTIONS with Origin and Access-Control-Request-Method, Fetch 4.8) never carries
# credentials (3.3.5): on a path agensio serves itself it is answered 204 with Allow and the site's
# CORS fields before the password (the review of 2026-10-14, D7), so another origin's page can then
# send its request with the password; that request, a plain OPTIONS and a preflight on an
# application's path behind the password (which an application could answer with the page) are asked.
pf() {  # path [extra curl options]: status, Access-Control-Allow-Origin, Allow, and whether a challenge came
  curl -sS -D - -o /dev/null -X OPTIONS -H 'Origin: https://app.example' -H 'Access-Control-Request-Method: GET' -H 'Access-Control-Request-Headers: authorization' "${@:2}" "$B$1" |
    tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="access-control-allow-origin:"{o=$2} tolower($1)=="allow:"{sub(/^[^ ]* /,""); a=$0} tolower($1)=="www-authenticate:"{w="challenge"} END{print c, o, a, w}'
}
check "a CORS preflight on a password-protected file: 204 with Allow and the site's CORS fields, no challenge; on a path without a file the same" \
  "204 https://app.example GET, HEAD, OPTIONS  ; 204 https://app.example GET, HEAD, OPTIONS " "$(pf /private/doc.html) ; $(pf /private/nothing-here.json)"
check "still asked: a plain OPTIONS, one with Origin only, a GET from that origin, a preflight to the proxied application behind the password" \
  "401 401 401 401" \
  "$(code -X OPTIONS $B/private/doc.html) $(code -X OPTIONS -H 'Origin: https://app.example' $B/private/doc.html) $(code -H 'Origin: https://app.example' $B/private/doc.html) $(code -X OPTIONS -H 'Origin: https://app.example' -H 'Access-Control-Request-Method: GET' $B/private/app/x)"
check "the right password: 200 and the page; a wrong one and an unknown user: 401, the same page" "200 private doc|401 401 same" \
  "$(curl -sS -u anna:secret -w '%{http_code}' -o "$T/ok" $B/private/doc.html) $(cat "$T/ok")|$(code -u anna:wrong $B/private/doc.html) $(code -u nobody:secret $B/private/doc.html) $(cmp -s <(curl -sS -u anna:wrong $B/private/doc.html) <(curl -sS -u nobody:secret $B/private/doc.html) && echo same || echo differ)"

# A request that meets two password rules (a try_files fallback into another rule's path, a
# directory whose index lies under another rule) is verified against each rule's own user file.
# Until 0.1.0-alpha.159 the first rule's verification counted for the second where the login is
# passed on: a user of the first file alone was served the second's page, and the connection then
# remembered the login as the second file's. Where the login is stripped, the second rule (or the
# same rule met again) found none and answered 401 whatever the login.
B2=http://127.0.0.1:18142
realm() { curl -sS -D - -o "$T/two.body" "$@" | tr -d '\r' | awk 'NR==1{c=$2} tolower($1)=="www-authenticate:"{r=$3} END{print c, r}'; }
check "a login of the first rule's file alone, falling back into the second rule's path: asked for the second's password, never its page" \
  '401 realm="Vault", no' "$(realm -u carl:secret $B2/front/missing) $(grep -q 'vault page' "$T/two.body" && echo page || echo no)"
check "and on one connection the fallback, then the second rule's own page: 401 both times (the login was not remembered as the second file's)" "401 401" \
  "$(curl -sS -u carl:secret -w '%{http_code} ' -o /dev/null $B2/front/missing -o /dev/null $B2/vault/index.html | sed 's/ $//')"
check "a login of the second file alone: asked for the first rule's password, the rule of the path it asked for" '401 realm="Front",' "$(realm -u bob:secret $B2/front/missing)"
check "a name in both files with another password in the second: asked for the second's" '401 realm="Vault",' "$(realm -u dora:secret $B2/front/missing)"
n0=$(verifications)
erin1="$(curl -sS -u erin:secret -w '%{http_code} ' -o "$T/two.body" $B2/front/missing)$(cat "$T/two.body")"; n1=$(verifications)
erin2=$(code -u erin:secret $B2/front/missing); n2=$(verifications)
check "a login good in both files: the fallback's page, each file verified once, and nothing verified again on the next request" "200 vault page 2 200 0" \
  "$erin1 $((n1 - n0)) $erin2 $((n2 - n1))"
check "a directory whose index lies under another rule: the first file's login is asked for the second's, a login of both gets the page" \
  '401 realm="Desk", 200' "$(realm -u carl:secret $B2/hall/) $(code -u erin:secret $B2/hall/)"
check "a fallback under the rule of the path asked for, the login stripped: the page, with the right login only" "200 solo page 401 401" \
  "$(curl -sS -u carl:secret -w '%{http_code} ' -o "$T/two.body" $B2/solo/route)$(cat "$T/two.body") $(code -u carl:wrong $B2/solo/route) $(code $B2/solo/route)"

# The slow hash once per login, never per request.
n0=$(verifications)   # jose has not logged in yet: his first request is the one verification
urls=""; for i in $(seq 1 50); do urls="$urls $B/private/doc.html"; done
ok_keepalive=$(curl -sS -u 'jose:pässwörd' -o /dev/null -w '%{http_code}\n' $urls | grep -c '^200$')
ok_fresh=0; for i in 1 2 3 4 5; do [ "$(code -u 'jose:pässwörd' $B/private/)" = 200 ] && ok_fresh=$((ok_fresh+1)); done
n1=$(verifications)
check "one login then 50 requests on one connection and 5 new connections: all 200, one verification (the cache, not a hash per request)" "50 5 1" "$ok_keepalive $ok_fresh $((n1 - n0))"
for i in 1 2 3 4 5; do code -u anna:wrong$i $B/private/doc.html > /dev/null; done
n2=$(verifications)
check "five wrong passwords: five verifications (a failure is never remembered)" "5" "$((n2 - n1))"
code -u someone:secret $B/private/doc.html > /dev/null
n3=$(verifications)
check "an unknown user is verified too, against a real entry (timing does not tell who exists)" "1" "$((n3 - n2))"

# The rules.
check "expired, locked out even with the right password; a UTF-8 password works" "401 200" "$(code -u old:secret $B/private/doc.html) $(code -u 'jose:pässwörd' $B/private/doc.html)"
check "open below a protected path; skip_for lets 127.0.0.1 in without a password; the public part needs none" "200 200 200" "$(code $B/private/health) $(code $B/office/) $(code $B/)"
check "every spelling of a protected path asks: case, no slash, its index, dot segments, an encoded name" "401 401 401 401 401" \
  "$(code $B/PRIVATE/doc.html) $(code $B/private) $(code $B/private/) $(code --path-as-is $B/office/../private/doc.html) $(code $B/%70rivate/doc.html)"

# Plain HTTP from another host: never asked; from loopback and over TLS: asked.
# Behind a trusted proxy on this host (cloudflared, HAProxy at 127.0.0.3) the proxy's report
# decides, not its loopback address (2026-10-09, the alpha.58 report's finding 2: a remote
# client's plain-HTTP request relayed by it was asked, the password crossing the network in clear).
check "behind a trusted proxy on this host: a remote client over plain HTTP is 403 (also with X-Forwarded-Proto: http); forwarded as https, or a client on this host, is asked" "403 403 401 401" \
  "$(code --interface 127.0.0.3 -H 'X-Forwarded-For: 203.0.113.9' $B/private/doc.html) $(code --interface 127.0.0.3 -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Forwarded-Proto: http' $B/private/doc.html) $(code --interface 127.0.0.3 -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Forwarded-Proto: https' $B/private/doc.html) $(code --interface 127.0.0.3 -H 'X-Forwarded-For: 127.0.0.1' $B/private/doc.html)"
if [ -n "$IP" ]; then
  curl -sS -D "$T/hplain" -o "$T/bplain" "http://$IP:18130/private/doc.html"
  check "plain HTTP from another host: 403 with no challenge and a page saying to use HTTPS; plain_http = \"allow\" asks anyway" "403 no-challenge yes 401" \
    "$(head -1 "$T/hplain" | cut -d' ' -f2) $(grep -qi '^www-authenticate:' "$T/hplain" && echo challenge || echo no-challenge) $(grep -qi 'https' "$T/bplain" && echo yes) $(code "http://$IP:18130/lan/")"
  check "over TLS from another host: asked, and the right password served" "401 200" "$(code -k --resolve localhost:18131:$IP https://localhost:18131/private/doc.html) $(code -k --resolve localhost:18131:$IP -u anna:secret https://localhost:18131/private/doc.html)"
else
  echo "skip plain-HTTP checks: no address but loopback"
fi

# A client let in by skip_for was never asked, so nothing it sends as Authorization reaches PHP as
# a user (2026-10-09, the alpha.58 report's finding 3: PHP_AUTH_USER carried any name such a client
# chose, on a site that passes credentials, and PHP cannot tell it from a verified one). A client
# that was asked and verified keeps PHP_AUTH_USER, PHP_AUTH_PW and the header (WordPress's loopback).
if [ -n "$FPM" ]; then
  check "skip_for client sending credentials: PHP gets no user, password or Authorization; REMOTE_USER empty" \
    "REMOTE_USER= PHP_AUTH_USER= PHP_AUTH_PW= HTTP_AUTHORIZATION=" \
    "$(curl -sS --interface 127.0.0.2 -u admin:x http://127.0.0.1:18141/who.php | sed 's/ $//')"
  check "a verified client still gets REMOTE_USER, PHP_AUTH_USER and the header" "anna anna yes" \
    "$(curl -sS -u anna:secret http://127.0.0.1:18141/who.php | tr ' ' '\n' | sed -n 's/^REMOTE_USER=//p; s/^PHP_AUTH_USER=//p' | tr '\n' ' ')$(curl -sS -u anna:secret http://127.0.0.1:18141/who.php | grep -q 'HTTP_AUTHORIZATION=Basic ' && echo yes)"
else
  echo "skip the skip_for PHP checks: php-fpm not installed"
fi

# What caches and logs see.
check "a protected answer is Cache-Control: private; a public one carries none" "private|" \
  "$(curl -sS -u anna:secret -D - -o /dev/null $B/private/doc.html | tr -d '\r' | grep -i '^cache-control:' | cut -d' ' -f2)|$(curl -sS -D - -o /dev/null $B/ | tr -d '\r' | grep -i '^cache-control:' | cut -d' ' -f2)"
sleep 1.2
check "the access log names the verified user, never the one a refused request claimed" "anna -" \
  "$(grep '/private/doc.html' "$T/logs/access.log" | grep '" 200 ' | tail -1 | cut -d' ' -f4) $(grep '/private/doc.html' "$T/logs/access.log" | grep '" 401 ' | tail -1 | cut -d' ' -f4)"
check "one auth failed line per failure, with the user, the client and the reason; none for the challenge; never the password" "yes yes 0" \
  "$(grep -q 'auth failed: client 127.0.0.1 site .* realm "Private" user "anna" (wrong password)' "$T/logs/error.log" && echo yes) $(grep -q 'auth failed: .*user "old" .*expired' "$T/logs/error.log" && echo yes) $(grep -c 'secret\|wrong1' "$T/logs/error.log")"
check "a failure on the path a try_files fallback led to names the address asked for too; one on the path asked for names it once" "yes no" \
  "$(grep -q 'auth failed: client 127.0.0.1 site .* realm "Vault" user "carl" (.*) GET /vault/index.html (the answer for /front/missing)$' "$T/logs/error.log" && echo yes || echo no) $(grep 'realm "Front" user "bob"' "$T/logs/error.log" | grep -q 'the answer for' && echo yes || echo no)"

# Shared caches (2026-10-09): an answer from a password-protected path is never one a shared cache may
# keep, whatever the application says. A shared cache (a CDN, Varnish, a caching proxy) may store a
# response to a request with Authorization when it says public or s-maxage (RFC 9111 3.5), and a CDN
# follows CDN-Cache-Control and its vendor forms (RFC 9213) or Surrogate-Control over Cache-Control;
# a client let in by skip_for sends no Authorization at all. So the protected answers of PHP, CGI and a
# proxied application carry Cache-Control: private, with the shared-cache directives and the targeted
# fields dropped; an unprotected path keeps what the application sent.
cc() { curl -sS -D - -o /dev/null "$@" | tr -d '\r' | sed -n 's/^[Cc]ache-[Cc]ontrol: //p' | paste -sd'|'; }
targeted() { curl -sS -D - -o /dev/null "$@" | tr -d '\r' | grep -ciE '^([a-z-]*cdn-cache-control|surrogate-control|edge-control):'; }
for _ in $(seq 1 50); do nc -z 127.0.0.1 18139 2>/dev/null && break; sleep 0.1; done
check "a proxied application's public answer behind a password: Cache-Control private, its max-age kept, public dropped, no targeted CDN field" "private, max-age=3600 0" \
  "$(cc -u anna:secret $B/private/app/public) $(targeted -u anna:secret $B/private/app/public)"
check "the same for a client let in by skip_for, whose request has no Authorization" "private, max-age=3600 0" \
  "$(cc $B/office/app/public) $(targeted $B/office/app/public)"
check "a CGI script's public answer with s-maxage behind a password: private, max-age kept" "private, max-age=3600 0" \
  "$(cc -u anna:secret $B/private/cgi/cache.cgi) $(targeted -u anna:secret $B/private/cgi/cache.cgi)"
check "no-store is kept; an answer with no Cache-Control gets private; private=\"fields\", s-maxage and proxy-revalidate over two fields become one private" \
  "private, no-store|private|private, max-age=60" \
  "$(cc -u anna:secret $B/private/app/nostore)|$(cc -u anna:secret $B/private/app/plain)|$(cc -u anna:secret $B/private/app/quoted)"
check "an unprotected path keeps what the application sent, the targeted fields too" "public, max-age=3600 3" \
  "$(cc $B/app/public) $(targeted $B/app/public)"

# Exact rules and the script that runs (the alpha.58 report, finding 1).
check "an exact rule on a CGI script covers it run with path info, with or without an extension; an exact rule on a directory above a script does not cover that script" \
  "401 401 401 401 200" \
  "$(for u in /run/cache.cgi /run/cache.cgi/extra /run/report /run/report/2026 /run/tools/run.cgi/x; do code $B$u; printf ' '; done | sed 's/ $//')"

# A slow verification runs off the worker's loop.
( curl -sS -o /dev/null -u slow:slow $B/private/doc.html & )
sleep 0.2
t0=$(date +%s%N); r=$(code $B/); t1=$(date +%s%N)
check "while a slow verification runs, the same worker answers another request at once" "200 fast" "$r $( [ $(( (t1 - t0) / 1000000 )) -lt 150 ] && echo fast || echo slow)"
sleep 2

# A reload keeps what was verified; a changed password refuses the old one at once.
code -u anna:secret $B/private/doc.html > /dev/null
n4=$(verifications)
kill -HUP $SRV; sleep 0.5
check "after a reload the remembered login needs no new verification" "200 0" "$(code -u anna:secret $B/private/doc.html) $(( $(verifications) - n4 ))"
{ printf 'changed\n' | "$BIN" passwd anna; } > "$T/users.new"; grep -v '^anna:' "$T/users" >> "$T/users.new"; chmod 640 "$T/users.new"; mv "$T/users.new" "$T/users"
kill -HUP $SRV; sleep 0.5
check "a changed password: the old one refused at once, the new one served" "401 200" "$(code -u anna:secret $B/private/doc.html) $(code -u anna:changed $B/private/doc.html)"

# A managed site's users through the control socket (2026-10-09, design section 25, step 4b),
# without the helper: the server's own account writes <config dir>/auth/<site>.users, 0640 in a
# 0750 directory; a generated password is answered once and logged nowhere; --prompt hashes on
# this side, so only a hash crosses the socket; the listing never shows a hash; MCP generates and
# never relays a hash or a password.
CS="$T/control.sock"
source "$(dirname "$0")/approve-lib.sh"; GATED_REPLY="$T/out"; gated_setup "$BIN" "$T/agensio.toml" "$CS"
ctl() { gated "$BIN" ctl "$@" --socket "$CS"; }
jv() { python3 -c "import json; d=json.load(open('$T/out')); print($1)"; }
# cpost: tests/approve-lib.sh's, the body in $T/out
ctl site-create --domain users.test --app static --no-user --https none --root "$T/www/users.test" --listen-plain 127.0.0.1:18132 --yes --reason auth > "$T/out"
check "a managed static site to hold the users" "True" "$(jv 'd.get("ok")')"
ctl site-auth-user-set users.test anna --generate --expires 2099-01-01 --note 'Anna, Acme' --yes --reason staging > "$T/out"; PW=$(jv 'd.get("password", "")')
check "--generate: created; the password answered once, four groups of four; the file this account's 0640 in a 0750 directory, one line with expiry and note" \
  "True created yes 640 750 yes" \
  "$(jv 'd.get("ok"), d.get("action")') $(echo "$PW" | grep -qE '^[a-km-np-z2-9]{4}(-[a-km-np-z2-9]{4}){3}$' && echo yes) $(stat -c %a "$T/auth/users.test.users") $(stat -c %a "$T/auth") $(grep -qE '^anna:\$y\$[^:]+:expires=2099-01-01:note=Anna, Acme$' "$T/auth/users.test.users" && echo yes)"
printf 'typed-pass\n' | ctl site-auth-user-set users.test bob --prompt --yes --reason staging > "$T/out"
check "--prompt: the password read and hashed here (yescrypt); the answer carries none" "True created None yes" \
  "$(jv 'd.get("ok"), d.get("action"), d.get("password")') $(grep -q '^bob:\$y\$' "$T/auth/users.test.users" && echo yes)"
ctl site-auth-users users.test > "$T/out"
check "site-auth-users: names, methods, expiry, notes, locks; never a hash" "anna,bob yescrypt,yescrypt 2099-01-01 Anna, Acme False no" \
  "$(jv '",".join(u["name"] for u in d["users"]), ",".join(u["method"] for u in d["users"]), d["users"][0]["expires"], d["users"][0]["note"], d["users"][1]["locked"]') $(grep -q '\$y\$' "$T/out" && echo yes || echo no)"
check "refused: a password as a field, a name with a colon, a weak hash, a hand-written site, an unknown site" "400 400 400 409 404" \
  "$(cpost /v1/sites/users.test/auth-users '{"confirm":true,"user":"eve","password":"x"}') $(cpost /v1/sites/users.test/auth-users '{"confirm":true,"user":"e:ve","generate":true}') $(cpost /v1/sites/users.test/auth-users '{"confirm":true,"user":"eve","hash":"$apr1$abc$def"}') $(cpost '/v1/sites/*/auth-users' '{"confirm":true,"user":"eve","generate":true}') $(cpost /v1/sites/none.test/auth-users '{"confirm":true,"user":"eve","generate":true}')"
# A rule that uses the file (a hand-written site here; rules.auth on managed sites is the next step):
# the generated password logs in, a change through the tool applies at once (the server reloads),
# and the last user of a file a rule uses is kept.
cat >> "$T/agensio.toml" <<EOF

[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18133"]
root = "$ROOT/tests/authsite"

[[site.auth]]
path = "/private"
users = "$T/auth/users.test.users"
EOF
kill -HUP $SRV; sleep 0.5
U=http://127.0.0.1:18133
check "where a rule uses the file: the generated password and the typed one log in, a wrong one does not" "200 200 401" \
  "$(code -u "anna:$PW" $U/private/doc.html) $(code -u bob:typed-pass $U/private/doc.html) $(code -u anna:wrong $U/private/doc.html)"
ctl site-auth-user-set users.test bob --lock --yes --reason leave > "$T/out"
check "--lock applies at once, the answer saying the server reloaded; --unlock gives the same password back" "401 yes 200" \
  "$(code -u bob:typed-pass $U/private/doc.html) $(jv '"yes" if any("reloaded" in x for x in d.get("done", [])) else d') $(ctl site-auth-user-set users.test bob --unlock --yes --reason back > /dev/null; code -u bob:typed-pass $U/private/doc.html)"
ctl site-auth-user-set users.test anna --generate --yes --reason rotate > "$T/out"; PW2=$(jv 'd.get("password", "")')
check "a new generated password: changed, the old one refused at once, the new one served" "changed 401 200" \
  "$(jv 'd.get("action")') $(code -u "anna:$PW" $U/private/doc.html) $(code -u "anna:$PW2" $U/private/doc.html)"
ctl site-auth-user-delete users.test bob --yes --reason gone > "$T/out"
ctl site-auth-user-delete users.test anna --yes --reason gone > "$T/out.last"
check "deleting a user: refused at once; the last user of a file a rule uses stays (lock it, or remove the rule first)" "deleted 401 False yes 200" \
  "$(jv 'd.get("action")') $(code -u bob:typed-pass $U/private/doc.html) $(python3 -c "import json; d=json.load(open('$T/out.last')); print(d.get('ok'), 'yes' if 'the last user' in d.get('error', '') else d)") $(code -u "anna:$PW2" $U/private/doc.html)"
# MCP: the three tools (admin), a generated password answered, a hash from the agent refused (it
# was dropped before 0.1.0-alpha.99, whose bridge refuses an argument the schema does not list).
python3 - "$BIN" "$CS" "$T/agensio.toml" "$(dirname "$0")" > "$T/mcp.out" <<'PYT'
import json, subprocess, sys
p = subprocess.Popen([sys.argv[1], "mcp", "--socket", sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params=None):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())["result"]
tools = {t["name"]: t for t in rpc(1, "tools/list")["tools"]}
out = [str(tools["site_auth_users"]["annotations"]["readOnlyHint"]), str(tools["site_auth_user_delete"]["annotations"]["destructiveHint"]),
       "hash" if "hash" in tools["site_auth_user_set"]["inputSchema"]["properties"] else "nohash"]
r = rpc(2, "tools/call", {"name": "site_auth_user_set", "arguments": {"name": "users.test", "user": "carol", "generate": True, "confirm": True, "reason": "mcp"}})
# The change waits for a person's code (docs/approvals.md); approved, the generated password is handed out once, by id.
pending = r["structuredContent"].get("pending") and r["structuredContent"].get("password") is None
ap = json.loads(subprocess.run([sys.executable, sys.argv[4] + "/approve-code.py", sys.argv[2], sys.argv[3], sys.argv[1], r["structuredContent"].get("id", "")], capture_output=True, text=True).stdout)
pw = ap.get("results", [{}])[0].get("result", {}).get("password", "")
out.append("pw" if pending and len(pw) == 19 else repr(r) + repr(ap))
h = open(sys.argv[2].replace("control.sock", "auth/users.test.users")).read().split("anna:")[1].split(":")[0].split("\n")[0]
r = rpc(3, "tools/call", {"name": "site_auth_user_set", "arguments": {"name": "users.test", "user": "dave", "hash": h, "confirm": True, "reason": "mcp"}})
out.append("refused" if r["isError"] and "never through the agent" in r["content"][-1]["text"] else repr(r))
r = rpc(4, "tools/call", {"name": "site_auth_users", "arguments": {"name": "users.test"}})
out.append(",".join(u["name"] for u in r["structuredContent"]["users"]))
p.stdin.close(); p.wait()
print(" ".join(out))
PYT
check "mcp: site_auth_users read-only, site_auth_user_delete destructive, no hash argument; a generated password waits for the code and is handed out once by id; a hash the agent sends is refused, no user made" \
  "True True nohash pw refused anna,carol" "$(cat "$T/mcp.out")"
# rules.auth on a managed site (2026-10-09, step 4c): refused until the site has a user and on a new
# site; then the site asks where the rule says, an open rule frees one file, site_show and path_check
# name the rule, health reads the users file the way the next load will, --no-auth removes it.
acodes() { ctl health | python3 -c "import json,sys; d=json.load(sys.stdin); print(' '.join(f['severity'] + ':' + f['code'] for f in d['findings'] if f['code'].startswith('auth_') and f.get('site', '') in ('$1', '')))"; }
echo users-home > "$T/www/users.test/index.html"; echo ok > "$T/www/users.test/health.html"; mkdir -p "$T/www/empty.test"
ctl site-create --domain empty.test --app static --no-user --https none --root "$T/www/empty.test" --listen-plain 127.0.0.1:18134 --yes --reason auth > /dev/null
ctl site-update empty.test --auth / --yes --reason staging > "$T/out"
check "rules.auth on a site without users: refused, naming the command for the first user; the site file untouched" "False yes no" \
  "$(jv 'd.get("ok")') $(grep -q 'site-auth-user-set empty.test' "$T/out" && echo yes) $(grep -q 'site.auth' "$T/sites.d/empty.test.toml" && echo yes || echo no)"
check "site-create with rules.auth: refused (a new site gets its first user, then its rule)" "400 yes" \
  "$(cpost /v1/sites '{"domain":"new.test","https":"none","user":null,"app":"static","root":"'"$T"'/www/empty.test","rules":{"auth":[{"path":"/"}]},"confirm":true}') $(grep -q 'first user' "$T/out" && echo yes)"
ctl site-update users.test --auth / --auth-realm 'Users staging' --auth-open /health.html --yes --reason staging > "$T/out"
P=http://users.test:18132; R="--resolve users.test:18132:127.0.0.1"   # the managed site answers its own name only (421 otherwise)
check "rules.auth with users: the site asks with its realm, a user's password is served, the open file needs none" "True 401 yes 200 200" \
  "$(jv 'd.get("ok")') $(code $R $P/) $(curl -sS $R -D - -o /dev/null $P/ | tr -d '\r' | grep -qi '^www-authenticate: Basic realm="Users staging"' && echo yes) $(code $R -u "anna:$PW2" $P/) $(code $R $P/health.html)"
ctl site users.test > "$T/out"
check "site_show: each rule with where it comes from, its realm, its users and how many can log in" "rules Users staging 2 2 True" \
  "$(jv '[(r["from"], r["realm"], r["users_count"], r["usable"]) for r in d["auth"] if r["path"] == "/"][0][0], [r for r in d["auth"] if r["path"] == "/"][0]["realm"], [r for r in d["auth"] if r["path"] == "/"][0]["users_count"], [r for r in d["auth"] if r["path"] == "/"][0]["usable"], [r for r in d["auth"] if r["path"] == "/health.html"][0]["open"]')"
check "path_check names the password rule, and the open one" "/ True" \
  "$(ctl path-check users.test /index.html | tail -1 > "$T/out"; jv 'd["auth"]["path"]') $(ctl path-check users.test /health.html | tail -1 > "$T/out"; jv 'd["auth"]["open"]')"
ctl site-auth-user-set users.test anna --lock --yes --reason h > /dev/null; ctl site-auth-user-set users.test carol --lock --yes --reason h > /dev/null
check "health: every user of a rule locked: auth_no_valid_user, a warning" "warn:auth_no_valid_user" "$(acodes users.test)"
ctl site-auth-user-set users.test anna --unlock --yes --reason h > /dev/null; ctl site-auth-user-set users.test carol --unlock --expires 2020-01-01 --yes --reason h > /dev/null
check "health: one user past its expiry: auth_users_expired, information" "info:auth_users_expired" "$(acodes users.test)"
mv "$T/auth/users.test.users" "$T/auth/users.test.away"
check "health: the users file gone: the next load would refuse it (an error), while the running server still asks and serves" "error:auth_users_unloadable 401 200" \
  "$(acodes users.test) $(code $R $P/) $(code $R -u "anna:$PW2" $P/)"
mv "$T/auth/users.test.away" "$T/auth/users.test.users"; cp -p "$T/auth/users.test.users" "$T/auth/gone.test.users"
check "health: a users file no site owns: auth_users_orphan (a site created again under that name would inherit its users)" "yes" \
  "$(ctl health | grep -q '"code":"auth_users_orphan".*gone.test.users' && echo yes)"
rm -f "${T:?}/auth/gone.test.users"
# Another rule flag alone keeps the password rule (2026-10-09, the cookbook's finding: --cache alone
# sent a rules object without auth, which the server replaces whole, and the site answered openly).
ctl site-update users.test --cache /assets/=60 --yes --reason cache > "$T/out"
check "a rule flag given alone (--cache) keeps the site's password rule: still in the file, the site still asks" "True yes 401" \
  "$(jv 'd.get("ok")') $(grep -q 'site.auth' "$T/sites.d/users.test.toml" && echo yes || echo no) $(code $R $P/)"
ctl site-update users.test --no-auth --yes --reason public > "$T/out"
check "--no-auth: the rule is gone from the site file and the site answers without a password" "True no 200" \
  "$(jv 'd.get("ok")') $(grep -q 'site.auth' "$T/sites.d/users.test.toml" && echo yes || echo no) $(code $R $P/)"
sleep 1.2
check "the audit log names each change by user and never holds a password or a hash; no other log does either" "yes 0" \
  "$(grep -q 'auth-users.*anna: created with a generated password' "$T/logs/audit.log" && echo yes) $(cat "$T/logs/"*.log | grep -c -F -e "${PW:-no password}" -e "${PW2:-no password}" -e 'typed-pass' -e '$y$')"

# A users file mixing hash methods (alpha.58 report, finding 6) read by a domain's plain and TLS
# sites: -t notes it once, and the error log at level info once (alpha.61 report, finding 2: twice
# at -t and in health, never in the error log). A server of its own, logs apart from the checks above.
M=$T/mixed; mkdir -p "$M/www"
{ printf 'a\n' | "$BIN" passwd anna; printf 'b\n' | "$BIN" passwd --method sha512 bob; } > "$M/users"; chmod 640 "$M/users"
cat > "$M/agensio.toml" <<EOF
[server]
workers = 1
pid_file = "$M/agensio.pid"
[log]
access = "off"
error = "$M/error.log"
level = "info"
[[site]]
server_name = ["mixed.test"]
listen = ["127.0.0.1:18151"]
root = "$M/www"
[[site.auth]]
path = "/"
users = "$M/users"
[[site]]
server_name = ["mixed.test"]
listen = ["127.0.0.1:18152"]
root = "$M/www"
tls = { cert = "$ROOT/bench/certs/cert.pem", key = "$ROOT/bench/certs/key.pem" }
[[site.auth]]
path = "/"
users = "$M/users"
EOF
"$BIN" -t -c "$M/agensio.toml" > "$M/t.out" 2>&1
"$BIN" -c "$M/agensio.toml" > /dev/null 2>&1 & MS=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18152 2>/dev/null && break; sleep 0.1; done
kill $MS; wait $MS 2>/dev/null
check "a users file mixing methods, read by a plain and a TLS site: -t notes it once, the error log at level info once" "1 1" \
  "$(grep -c 'mixes hash methods' "$M/t.out") $(grep -c 'mixes hash methods' "$M/error.log")"

echo "auth: $pass passed, $fail failed"
[ $fail -eq 0 ]
