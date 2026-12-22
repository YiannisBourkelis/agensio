#!/usr/bin/env bash
# [[site.rewrite]] on the request path (docs/design-rewrite.md, the table of its section 13): a
# path answered as another path, and what every handler is told of it. A private server with one
# worker in front of tests/rewrite-origin.py (an application that answers the target it was
# sent), CGI scripts and, where php-fpm is installed, PHP. One site holds PrestaShop's rules of
# the design's section 10 beside the rules each row needs, once plain and once over TLS; a second
# has a rule that takes every path; a third is the one a reload changes.
# usage: tests/rewrite.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
T=$ROOT/bench/tmp/rewrite; rm -rf "$T"; mkdir -p "$T/certs" "$T/php"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
OP=19161; CS="$T/control.sock"; LIMIT=40960
M=http://127.0.0.1:18511; MT=https://127.0.0.1:18512; C=http://127.0.0.1:18513; R=http://127.0.0.1:18514
rep() { head -c "$2" /dev/zero | tr '\0' "$1"; }                       # rep a 100: a hundred a's
L200=$(rep x 200); K100=$(rep k 100); B200=$(rep b 200)

# The files. A rule's result is a path of the site like any other.
W=$T/www
mkdir -p "$W/img/p/2" "$W/img/p/1/2/3/4/5/6/7/8" "$W/img/c" "$W/downloads" "$W/manual/intro" "$W/pub" "$W/hidden" "$W/staff" \
         "$W/vault" "$W/cgi" "$W/webservice" "$W/.well-known/acme-challenge" "$W/limit" "$W/assets"
printf 'img-2\n'            > "$W/img/p/2/2-small_default.jpg"
printf 'img-8\n'            > "$W/img/p/1/2/3/4/5/6/7/8/12345678-large.avif"
printf 'img-8-plain\n'      > "$W/img/p/1/2/3/4/5/6/7/8/12345678.jpg"
printf 'cat-7\n'            > "$W/img/c/7-category_default.png"
printf 'file b\n' > "$W/b"; printf 'file c\n' > "$W/c"; printf 'home\n' > "$W/home.html"; printf 'index\n' > "$W/index.html"
printf 'downloads index\n'  > "$W/downloads/index.html"
printf 'manual index\n'     > "$W/manual/index.html"; printf 'manual page\n' > "$W/manual/page.txt"; printf 'intro index\n' > "$W/manual/intro/index.html"
printf 'public a\n'         > "$W/pub/a.txt"; printf 'hidden a\n' > "$W/hidden/a.txt"; printf 'staff list\n' > "$W/staff/list.txt"
printf 'vault secret\n'     > "$W/vault/secret.txt"; printf 'challenge\n' > "$W/.well-known/acme-challenge/tok"
printf 'limit file\n'       > "$W/limit/$L200.txt"; printf 'css\n' > "$W/assets/site.css"
cat > "$W/cgi/vals.cgi" <<'CGI'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
printf 'qlen=%s\nscript=%s\npath_info=%s\nquery=%s\n' "${#QUERY_STRING}" "$SCRIPT_NAME" "$PATH_INFO" "$QUERY_STRING"
[ "${CONTENT_LENGTH:-0}" -gt 0 ] && printf 'body=%s\n' "$(head -c "$CONTENT_LENGTH")"
printf 'uri=%s\n' "$REQUEST_URI"
CGI
chmod 755 "$W/cgi/vals.cgi"
cat > "$W/webservice/dispatcher.php" <<'PHP'
<?php
header('Content-Type: text/plain');
printf("script=%s\nfile=%s\nurl=%s\nquery=%s\nbody=%s\nuri=%s\n", $_SERVER['SCRIPT_NAME'], basename($_SERVER['SCRIPT_FILENAME']),
       $_GET['url'] ?? '-', $_SERVER['QUERY_STRING'], file_get_contents('php://input'), $_SERVER['REQUEST_URI']);
PHP
# when = "no_file" (design 5.4): a file, a directory with an index and one without, under no try_files
# (the site's own "/"), ["$uri", fallback] (/nf/u/), ["$uri", "$uri/", fallback] (/nf/ud/) and ["$uri",
# "$uri/"] (/nf/us/). The rule that takes them answers with rule.cgi, which shows what it was given.
for d in p u ud us; do
  mkdir -p "$W/nf/$d/d" "$W/nf/$d/e"; printf '%s file\n' "$d" > "$W/nf/$d/f.txt"; printf '%s index\n' "$d" > "$W/nf/$d/d/index.html"
done
mkdir -p "$W/nf/cgi" "$W/stage" "$W/documents/manual"
printf 'nf fallback\n' > "$W/nf-fallback.txt"; printf 'documents manual\n' > "$W/documents/manual/index.html"
printf 'nobody reads this\n' > "$W/nf/u/locked.txt"; chmod 000 "$W/nf/u/locked.txt"
mkfifo "$W/nf/p/pipe" "$W/nf/u/pipe"
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\nrule:%%s\\n" "$QUERY_STRING"\n' > "$W/cgi/rule.cgi"
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\nthere:%%s\\n" "$PATH_INFO"\n' > "$W/nf/cgi/there.cgi"
chmod 755 "$W/cgi/rule.cgi" "$W/nf/cgi/there.cgi"
printf '<?php\nheader("Content-Type: text/plain");\necho "there:", $_SERVER["PATH_INFO"] ?? "-", "\\n";\n' > "$W/nf/there.php"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/certs/key.pem" -out "$T/certs/cert.pem" -days 2 -subj "/CN=shop.test" -addext "subjectAltName=IP:127.0.0.1,DNS:shop.test" >/dev/null 2>&1

# php-fpm (rows skipped when not installed) and a password user (rows skipped in a build without authentication).
PHPFPM=$(command -v php-fpm8.4 || command -v php-fpm8.3 || command -v php-fpm || true); FPM_PID=""; PHP=no
if [ -n "$PHPFPM" ]; then
  printf '[global]\npid = %s/php/fpm.pid\nerror_log = %s/php/fpm.log\ndaemonize = no\n[www]\nlisten = %s/php/fpm.sock\nlisten.mode = 0666\npm = static\npm.max_children = 2\n' "$T" "$T" "$T" > "$T/php/fpm.conf"
  "$PHPFPM" -y "$T/php/fpm.conf" -F -p "$T/php" >/dev/null 2>&1 & FPM_PID=$!
  for _ in $(seq 1 50); do [ -S "$T/php/fpm.sock" ] && break; sleep 0.1; done
  [ -S "$T/php/fpm.sock" ] && PHP=yes
fi
AUTH=no
if printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 anna > "$T/users" 2>/dev/null; then AUTH=yes; chmod 640 "$T/users"; fi

# The configuration; `second` is what the reload row loads: the third site's rule changed and
# forty patterns added to it, more than any site had, so the worker's scratch must grow at the switch.
config() {  # first|second
  python3 - "$T" "$OP" "$PHP" "$AUTH" "$1" "$L200" "$K100" "$B200" <<'PY' > "$T/agensio.toml"
import sys
T, OP, php, auth, variant, L200, K100, B200 = sys.argv[1], sys.argv[2], sys.argv[3] == "yes", sys.argv[4] == "yes", sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8]

def rule(frm, to, match=None, **more):
    quote = "'" if match == "regex" else '"'
    lines = ["", "[[site.rewrite]]"]
    if match:
        lines.append(f'match = "{match}"')
    lines += [f"from = {quote}{frm}{quote}", f'to = "{to}"'] + [f'{k} = "{v}"' for k, v in more.items()]
    return "\n".join(lines) + "\n"

def shop(port, tls):
    s = f'\n[[site]]\nserver_name = ["shop.test", "*"]\nlisten = ["127.0.0.1:{port}"]\nroot = "{T}/www"\nrefuse = ["/hidden/", "/app/**/*.sqlite3"]\n'
    if tls:
        s += f'tls = {{ cert = "{T}/certs/cert.pem", key = "{T}/certs/key.pem" }}\n'
    if php:
        s += f'php = {{ socket = "unix:{T}/php/fpm.sock" }}\n'
    # PrestaShop (design section 10): an image rule for each count of digits, the category images, the webservice.
    for n in range(1, 9):
        digits = "(\\d)" * n
        dirs = "".join(f"${i}/" for i in range(2, n + 2))
        ending = f"${n + 2}" if n + 2 < 10 else f"${{{n + 2}}}"
        s += rule(f"^/({digits}(?:-[\\w-]*)?)/.+\\.(jpe?g|png|webp|avif)$", f"/img/p/{dirs}$1.{ending}", "regex")
    s += rule("^/c/([\\w.-]+)/.+\\.(jpe?g|png|webp|avif)$", "/img/c/$1.$2", "regex")
    s += rule("^/api(?:/(.*))?$", "/webservice/dispatcher.php?url=$1", "regex")
    # One rule's result is never asked again.
    s += rule("/a", "/b", "exact") + rule("/b", "/c", "exact") + rule("/", "/home.html", "exact")
    # Directories.
    s += rule("/dl", "/downloads", "exact") + rule("/guide", "/manual") + rule("/docs/", "/manual", "exact")
    s += rule("^/book/([a-z]+)$", "/manual/$1", "regex") + rule("/dir-any", "/manual", remainder="drop")
    # The query, and an application.
    s += rule("/article", "/app/show?id=7", "exact") + rule("/article-k", "/app/show", "exact") + rule("/article-d", "/app/show", "exact", query="drop")
    s += rule("/app/plain", "unchanged", "exact") + rule("/go", "/app/loc", "exact")
    s += rule("^/px/(.*)$", "/app/$1", "regex") + rule("^/sp/(.*)$", "/esc/$1", "regex") + rule("/dead", "/deadapp/x", "exact")
    # Scripts.
    s += rule("/run", "/cgi/vals.cgi?mode=run", "exact") + rule("^/item/(\\d+)/(.*)$", "/cgi/vals.cgi/extra/$2?id=$1", "regex")
    s += rule("/submit", "/cgi/vals.cgi?source=catalog&lang=en", "exact") + rule("/submit-app", "/app/post?source=catalog&lang=en", "exact")
    s += rule("/submit-php", "/webservice/dispatcher.php?source=catalog&lang=en", "exact") + rule("/other", "/cgi/vals.cgi?other=1", "exact")
    # The site's own protections, on the path asked for and on the result.
    s += rule("/door", "/hidden/a.txt", "exact") + rule("^/hidden/(.*)$", "/pub/$1", "regex")
    s += rule("/team", "/staff/list.txt", "exact") + rule("/staff/out", "/pub/a.txt", "exact")
    if auth:
        s += rule("/peek", "/vault/secret.txt", "exact") + rule("/vault/out", "/pub/a.txt", "exact")
    # The limits.
    s += rule("/q", f"/limit/{L200}.txt?k={K100}", "exact") + rule("^/g/(.*)$", "/cgi/vals.cgi?p=$1", "regex")
    s += rule("/fx", "/home.html", remainder="drop") + rule("^/fp/.*$", "/home.html", "regex")
    # when = "no_file" (design 5.4): asked where a lookup comes to its fallback or its 404, once.
    s += rule("/nf/door", "/hidden/b.txt", "exact", when="no_file") + rule("/nf/team", "/staff/list.txt", "exact", when="no_file")
    if auth:
        s += rule("/nf/peek", "/vault/secret.txt", "exact", when="no_file")
    s += rule("/nf/db", "/app/x.sqlite3", "exact", when="no_file") + rule("/nf/cgi/opt.cgi", "/pub/a.txt", "exact", when="no_file")
    s += rule("/moved/x", "/cgi/rule.cgi?moved=1", "exact", when="no_file") + rule("/to-moved", "/moved/x", "exact")
    s += rule("^/nf/g/(.*)$", "/cgi/rule.cgi?g=$1", "regex", when="no_file") + rule("^/nf/j/x(.)(.)$", "/y/$1$2/z", "regex", when="no_file")
    s += rule("^/nf/u/keep/.*$", "unchanged", "regex", when="no_file") + rule("^/nf/akeep/.*$", "unchanged", "regex")
    s += rule("^/nf/twice/(.*)$", "/nf/again/$1", "regex", when="no_file")
    s += rule("^/nf/(.*)$", "/cgi/rule.cgi?nf=$1", "regex", when="no_file")
    # Both kinds: an always rule's result looked up, then a no_file rule's.
    s += rule("^/en/(.*)$", "/catalog/$1?lang=en", "regex") + rule("^/de/(.*)$", "/catalog/$1?lang=de", "regex", query="drop")
    s += rule("^/catalog/(manual/?)$", "/documents/$1", "regex", when="no_file") + rule("^/catalog/(.*)$", "/cgi/vals.cgi?item=$1", "regex", when="no_file")
    s += rule("/post-in", "/stage/in?lang=en", "exact") + rule("/post-app", "/stage/app?lang=en", "exact")
    s += rule("/stage/in", "/cgi/vals.cgi?source=catalog", "exact", when="no_file") + rule("/stage/app", "/app/post?source=catalog", "exact", when="no_file")
    s += '\n[[site.redirect]]\nfrom = "/moved"\nto = "/elsewhere"\nstatus = 301\n'
    s += '\n[[site.access]]\npath = "/staff"\nallow = ["10.0.0.0/8"]\n'
    if auth:
        s += f'\n[[site.auth]]\npath = "/vault"\nusers = "{T}/users"\n'
    s += f'\n[[site.location]]\npath = "/app/"\nupstream = "http://127.0.0.1:{OP}/base/"\n'
    s += f'\n[[site.location]]\npath = "/esc/"\nupstream = "http://127.0.0.1:{OP}/{B200}/"\n'
    s += '\n[[site.location]]\npath = "/deadapp/"\nupstream = "http://127.0.0.1:1/"\n'
    s += '\n[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n'
    s += '\n[[site.location]]\npath = "/nf/cgi/"\nhandler = "cgi"\n'
    s += '\n[[site.location]]\npath = "/nf/u/"\ntry_files = ["$uri", "/nf-fallback.txt"]\n'
    s += '\n[[site.location]]\npath = "/nf/ud/"\ntry_files = ["$uri", "$uri/", "/nf-fallback.txt"]\n'
    s += '\n[[site.location]]\npath = "/nf/us/"\ntry_files = ["$uri", "$uri/"]\n'
    s += '\n[[site.location]]\npath = "/stage/"\ntry_files = ["$uri", "/nf-fallback.txt"]\n'
    if php:
        s += '\n[[site.location]]\npath = ".php"\nmatch = "suffix"\nhandler = "fastcgi"\n'
    return s

out = f'''[server]
workers = 1
protocols = ["h1", "h2", "h2c", "h3"]
max_header_size = "40KB"
pid_file = "{T}/agensio.pid"
[log]
access = "off"
error = "{T}/error.log"
level = "info"
[control]
socket = "{T}/control.sock"
'''
out += shop(18511, False) + shop(18512, True)
# A rule that takes every path, behind a pattern that leaves a directory as it is (a pattern is asked
# before a prefix rule, so it is a pattern written first that holds against one).
out += f'\n[[site]]\nserver_name = ["catch.test", "*"]\nlisten = ["127.0.0.1:18513"]\nroot = "{T}/www"\n'
out += rule("^/assets/.*$", "unchanged", "regex") + rule("^/(.*)$", "/cgi/vals.cgi?route=$1", "regex")
out += '\n[[site.location]]\npath = "/cgi/"\nhandler = "cgi"\n'
# A redirect on the path a rule answers with: the redirect is asked for the path asked for alone.
out += f'\n[[site]]\nserver_name = ["redir.test", "*"]\nlisten = ["127.0.0.1:18514"]\nroot = "{T}/www"\n'
out += rule("/a", "/b" if variant == "first" else "/c", "exact")
if variant == "second":
    for i in range(40):
        out += rule(f"^/n{i}/([a-z]+)\\.txt$", "/pub/$1.txt", "regex")
out += '\n[[site.redirect]]\nfrom = "/b"\nmatch = "exact"\nto = "/elsewhere"\nstatus = 301\n'
sys.stdout.write(out)
PY
}
config first
check "the configuration loads, and -t says what a rule's fixed answer meets (once for each of the two sites that hold it)" "2" "$("$BIN" -t -c "$T/agensio.toml" 2>&1 | grep -c 'answers every path it takes as /hidden/a.txt')"

python3 -I tests/rewrite-origin.py serve $OP > "$T/origin.log" 2>&1 & OPID=$!
"$BIN" -c "$T/agensio.toml" > "$T/server.log" 2>&1 & SPID=$!
trap 'kill $SPID $OPID $FPM_PID 2>/dev/null; wait $SPID $OPID $FPM_PID 2>/dev/null' EXIT
for _ in $(seq 1 50); do nc -z 127.0.0.1 18514 2>/dev/null && nc -z 127.0.0.1 $OP 2>/dev/null && break; sleep 0.1; done
H3=no; curl -sk --http3-only --max-time 5 -o /dev/null "$MT/b" 2>/dev/null && H3=yes

body() { curl -sk --max-time 10 "$@"; }
code() { curl -sk --max-time 10 -o /dev/null -w '%{http_code}' "$@"; }
loc()  { curl -sk --max-time 10 -o /dev/null -w '%{http_code} %header{location}' "$@"; }
val()  { grep -a "^$1=" | head -1 | cut -d= -f2-; }
as_sent() { body --request-target "$1" "$M/" | val target; }            # what the application was asked for; the target sent as written here

# --- PrestaShop's rules -----------------------------------------------------------------------------
check "PrestaShop: a one-digit image is its file below img/p" "img-2" "$(body "$M/2-small_default/shirt.jpg")"
check "PrestaShop: eight digits, a suffix, .avif: eight directories, the name and the ending (ten references)" "img-8" "$(body "$M/12345678-large/running-shoes.avif")"
check "PrestaShop: eight digits without a suffix" "img-8-plain" "$(body "$M/12345678/running-shoes.jpg")"
check "PrestaShop: a category image" "cat-7" "$(body "$M/c/7-category_default/shoes.png")"
check "PrestaShop: an image that is not there is 404, and an ending no rule names is no rule's" "404 404" "$(code "$M/3-small_default/shirt.jpg") $(code "$M/2-small_default/shirt.gif")"
if [ $PHP = yes ]; then
  check "the webservice: /api, /api/ and /api/products are its, each with its own url" "url= url= url=products" \
    "url=$(body "$M/api" | val url) url=$(body "$M/api/" | val url) url=$(body "$M/api/products" | val url)"
  check "the webservice: /apiculture is not" "404" "$(code "$M/apiculture")"
  check "PHP is told the script the rule named, the new query with the request's own behind it, and the address as it was asked for" \
    "/webservice/dispatcher.php dispatcher.php url=products/12&display=full /api/products/12?display=full" \
    "$(body "$M/api/products/12?display=full" | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val file) $(echo "$o" | val query) $(echo "$o" | val uri)"; })"
else
  echo "skip PHP rows: php-fpm is not installed"
fi

# --- once ---------------------------------------------------------------------------------------------
check "exact /a to /b and /b to /c: /a is answered by the file /b, /b by the file /c" "file b|file c" "$(body "$M/a")|$(body "$M/b")"
check "a redirect on the path a rule answers with: /a is the file /b still, /b asked for is the redirect" "file b|301 /elsewhere" "$(body "$R/a")|$(loc "$R/b")"
check "an exact rule on /: GET / and the absolute form of it are the same answer" "home|home" "$(body "$M/")|$(body --request-target "http://shop.test/" -H 'Host: shop.test' "$M/")"

# --- directories ----------------------------------------------------------------------------------------
check "a directory behind an exact rule: the redirect adds the slash to the address asked for; the request that follows is no rule's" "301 /dl/|404" "$(loc "$M/dl")|$(code "$M/dl/")"
check "a directory behind a prefix rule: the redirect, then the directory's index; a file below it" "301 /guide/|manual index|manual page" "$(loc "$M/guide")|$(body "$M/guide/")|$(body "$M/guide/page.txt")"
check "the redirect keeps the query as it was sent" "301 /guide/?page=2&x=%20" "$(loc "$M/guide?page=2&x=%20")"
check "a directory behind a pattern rule: the redirect; the request that follows is not the pattern's" "301 /book/intro/|404" "$(loc "$M/book/intro")|$(code "$M/book/intro/")"
check "an address ending in / mapped to a directory without its slash: the index, no redirect" "200 |manual index" "$(loc "$M/docs/")|$(body "$M/docs/")"

# --- "unchanged", and a rule that takes every path -----------------------------------------------------
check "an \"unchanged\" rule before a catch-all: the path is left, the file answers" "css" "$(body "$C/assets/site.css")"
check "the catch-all takes the rest: its group in the query, the request's query behind it" "route=shop/shoes&size=42 /cgi/vals.cgi" "$(body "$C/shop/shoes?size=42" | { o=$(cat); echo "$(echo "$o" | val query) $(echo "$o" | val script)"; })"
check "OPTIONS * is asked of no rule" "204" "$(code -X OPTIONS --request-target '*' "$C/")"
check "a certificate validation path is never rewritten: the site's own file" "challenge" "$(body "$C/.well-known/acme-challenge/tok")"
check "a path with an encoded separator is never rewritten: 404 as without rules" "404" "$(code "$C/assets%2Fsite.css")"

# --- the query --------------------------------------------------------------------------------------------
check "/article and /article? through a rule with a query of its own: no '?' more, the request's query behind an '&'" \
  "/base/show?id=7 /base/show?id=7 /base/show?id=7&x=1" "$(as_sent /article) $(as_sent '/article?') $(as_sent '/article?x=1')"
check "a rule without a query, the request's kept: a '?' only before a query that is not empty" \
  "/base/show /base/show /base/show?x=1" "$(as_sent /article-k) $(as_sent '/article-k?') $(as_sent '/article-k?x=1')"
check "query = \"drop\": the request's query is gone" "/base/show" "$(as_sent '/article-d?x=1')"
check "an \"unchanged\" rule: the request goes on as one no rule took" "$(as_sent '/app/free?' | sed 's/free/plain/')|$(as_sent '/app/free?x=1' | sed 's/free/plain/')" "$(as_sent '/app/plain?')|$(as_sent '/app/plain?x=1')"

# --- what an application is sent ----------------------------------------------------------------------------
check "sent on to an application: ';' as it is, '?', '#', a space and a byte beyond ASCII as escapes; the upstream's path in place of the location's" \
  "/base/a;b%3Fc%23d%20e%C3%A9?k=v" "$(as_sent '/px/a%3Bb%3Fc%23d%20e%C3%A9?k=v')"
check "an application's own Location is passed on as sent" "302 /app/next?z=1" "$(loc "$M/go")"
check "an application that cannot be reached: 502" "502" "$(code "$M/dead")"

# --- what a script is told ------------------------------------------------------------------------------------
check "CGI: the script the rule named, the new query, the address as it was asked for" "/cgi/vals.cgi mode=run&z=9 /run?z=9" \
  "$(body "$M/run?z=9" | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val query) $(echo "$o" | val uri)"; })"
check "CGI: a result with a path after the script" "/cgi/vals.cgi /extra/red/large id=42&c=1" \
  "$(body "$M/item/42/red/large?c=1" | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val path_info) $(echo "$o" | val query)"; })"

# --- a POST whose body comes after another request was routed (one worker) ---------------------------------------
between() { python3 -I tests/rewrite-origin.py between 18511 "$1" '/other?zz=1' hello; }
check "a POST to a script through a rule, another rewritten request routed between its head and its body: its own script and query" \
  "/cgi/vals.cgi source=catalog&lang=en&page=2 hello /submit?page=2" \
  "$(between '/submit?page=2' | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val query) $(echo "$o" | val body) $(echo "$o" | val uri)"; })"
check "the same to a proxied application: its own target" "POST /base/post?source=catalog&lang=en&page=2 hello" \
  "$(between '/submit-app?page=2' | { o=$(cat); echo "$(echo "$o" | val method) $(echo "$o" | val target) $(echo "$o" | val body)"; })"
[ $PHP = yes ] && check "the same to PHP" "/webservice/dispatcher.php source=catalog&lang=en&page=2 hello /submit-php?page=2" \
  "$(between '/submit-php?page=2' | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val query) $(echo "$o" | val body) $(echo "$o" | val uri)"; })"

# --- the site's protections hold on both paths ----------------------------------------------------------------------
check "refuse: a result the site refuses is 404; a refused path is 404 before any rule, whatever a rule would make of it" "404 404 public a" \
  "$(code "$M/door") $(code "$M/hidden/a.txt") $(body "$M/pub/a.txt")"
check "an address rule: a result it covers is 403, and a covered path asked for is 403 whatever its rule answers" "403 403" "$(code "$M/team") $(code "$M/staff/out")"
if [ $AUTH = yes ]; then
  check "a password rule on the result: 401 without, the file with; on the path asked for: 401 without, the rule's answer with" \
    "401 vault secret 401 public a" "$(code "$M/peek") $(body -u anna:secret "$M/peek") $(code "$M/vault/out") $(body -u anna:secret "$M/vault/out")"
  check "a wrong password is refused" "401" "$(code -u anna:wrong "$M/peek")"
else
  echo "skip password rows: this build has no authentication"
fi
sleep 1.3   # the error log's held lines
check "the error log's refusal names the result and the address asked for" "1" "$(grep -c "/staff/list.txt.*a rewrite rule's answer for /team" "$T/error.log")"
[ $AUTH = yes ] && check "the failed password's line names the address asked for, behind what the jail reads" "1" "$(grep -c "^.*auth failed: client 127.0.0.1.*(a rewrite rule's answer for /peek)" "$T/error.log")"
check "the application's failure line names the target it was sent on as" "1" "$(grep -c 'a rewrite rule sent it on as /x' "$T/error.log")"

# --- the limits ---------------------------------------------------------------------------------------------------------
# The result's path, '?' and query together: the rule's own 211 + 1 + 102, an '&' and the request's query.
Q0=$((LIMIT - 315))
check "a result of exactly max_header_size is answered; one byte more is 414, never a part of it" "limit file|414" \
  "$(body "$M/q?$(rep z $Q0)")|$(code "$M/q?$(rep z $((Q0 + 1)))")"
# The target sent on: the upstream's 202 bytes, three for a space. 13,500 spaces and 258 letters make 40,960.
SP=$(for _ in $(seq 1 135); do printf '%s' '%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20'; done)
check "the target sent on to an application, its spaces as escapes: exactly max_header_size goes on whole; one byte more is 414" "40960|414" \
  "$(body "$M/sp/$SP$(rep a 258)" | val len)|$(code "$M/sp/$SP$(rep a 259)")"
check "a rule that places a group: a path of 16,383 and of 16,384 bytes is answered, one of 16,385 is 414" "16382 16383 414" \
  "$(body "$M/g/$(rep a 16380)" | val qlen) $(body "$M/g/$(rep a 16381)" | val qlen) $(code "$M/g/$(rep a 16382)")"
check "a rule with a fixed result answers at every length: a prefix rule and a pattern" "home home home home" \
  "$(body "$M/fx/$(rep a 16381)") $(body "$M/fx/$(rep a 30000)") $(body "$M/fp/$(rep a 16381)") $(body "$M/fp/$(rep a 30000)")"
LONG="/dir-any/$(rep d 39000)"
check "the slash redirect behind a rule, the address near max_header_size: whole over HTTP/1.1 and HTTP/2" \
  "$(printf '301 %s/?p=1' "$LONG" | sha256sum | cut -c1-16) $(printf '301 %s/?p=1' "$LONG" | sha256sum | cut -c1-16)" \
  "$(loc --http1.1 "$MT$LONG?p=1" | sha256sum | cut -c1-16) $(loc --http2 "$MT$LONG?p=1" | sha256sum | cut -c1-16)"

# --- when = "no_file" (design 5.4): asked where the lookup comes to its fallback or its 404, and nowhere else ----------------
nfa() {  # what a path is answered by: the first line of a 200's body, else the status and the Location
  local c; c=$(curl -sk --max-time 10 -o "$T/nf.out" -w '%{http_code} %header{location}' "$@")
  case $c in 200*) head -1 "$T/nf.out";; *) printf '%s' "${c% }";; esac
}
check "no try_files: a file, a directory's index and its slash redirect, the 403 of one without an index answer; nothing at the path asks the rule" \
  "p file|p index|301 /nf/p/d/|403|301 /nf/p/e/|rule:nf=p/n|rule:nf=p/n/" \
  "$(nfa "$M/nf/p/f.txt")|$(nfa "$M/nf/p/d/")|$(nfa "$M/nf/p/d")|$(nfa "$M/nf/p/e/")|$(nfa "$M/nf/p/e")|$(nfa "$M/nf/p/n")|$(nfa "$M/nf/p/n/")"
check "[\"\$uri\", fallback]: the file answers; a directory, with an index or without, and nothing at the path ask the rule before the fallback" \
  "u file|rule:nf=u/d|rule:nf=u/d/|rule:nf=u/e|rule:nf=u/e/|rule:nf=u/n" \
  "$(nfa "$M/nf/u/f.txt")|$(nfa "$M/nf/u/d")|$(nfa "$M/nf/u/d/")|$(nfa "$M/nf/u/e")|$(nfa "$M/nf/u/e/")|$(nfa "$M/nf/u/n")"
check "[\"\$uri\", \"\$uri/\", fallback]: the file, the index, both slash redirects answer; a directory without an index and nothing ask the rule" \
  "ud file|301 /nf/ud/d/|ud index|301 /nf/ud/e/|rule:nf=ud/e/|rule:nf=ud/n" \
  "$(nfa "$M/nf/ud/f.txt")|$(nfa "$M/nf/ud/d")|$(nfa "$M/nf/ud/d/")|$(nfa "$M/nf/ud/e")|$(nfa "$M/nf/ud/e/")|$(nfa "$M/nf/ud/n")"
check "something that is no regular file asks the rule, and the worker never waits on a FIFO" "rule:nf=p/pipe|rule:nf=u/pipe" "$(nfa "$M/nf/p/pipe")|$(nfa "$M/nf/u/pipe")"
if [ "$(id -u)" != 0 ]; then
  check "a file the server cannot open asks the rule, where the fallback goes today" "rule:nf=u/locked.txt" "$(nfa "$M/nf/u/locked.txt")"
fi
check "a CGI script that is not there: the rule is given the whole path; one that is there runs with its path info" "rule:nf=cgi/none.cgi/x/y|there:/x/y" \
  "$(nfa "$M/nf/cgi/none.cgi/x/y")|$(nfa "$M/nf/cgi/there.cgi/x/y")"
if [ $PHP = yes ]; then
  check "PHP: /there.php/articles/42 with the script there runs it, asking no rule; without it the rule is given the whole path" \
    "there:/articles/42|rule:nf=gone.php/articles/42" "$(nfa "$M/nf/there.php/articles/42")|$(nfa "$M/nf/gone.php/articles/42")"
fi
check "an \"unchanged\" rule of each kind: the path is left, and the fallback, or the other kind, goes on" "nf fallback|rule:nf=akeep/x" \
  "$(nfa "$M/nf/u/keep/x")|$(nfa "$M/nf/akeep/x")"
check "once: a no_file rule's result that is not there either is its location's 404; the catch-all is not asked again" "404" "$(nfa "$M/nf/twice/x")"
check "an always rule adds a query, a no_file rule keeps: both, and the request's own, in the order of 6.1" "/cgi/vals.cgi item=chair&lang=en&page=2 /en/chair?page=2" \
  "$(body "$M/en/chair?page=2" | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val query) $(echo "$o" | val uri)"; })"
check "an always rule drops the query: the no_file rule does not bring it back" "item=chair&lang=de" "$(body "$M/de/chair?page=2" | val query)"
check "both kinds, then a directory without its slash: the redirect to the address asked for, and the request that follows is answered" \
  "301 /en/manual/?page=2|documents manual" "$(loc "$M/en/manual?page=2")|$(body "$M/en/manual/?page=2")"
check "a no_file rule a redirect covers: the path asked for is the redirect's; reached through an always rule, the rule answers" "301 /elsewhere/x|rule:moved=1" \
  "$(loc "$M/moved/x")|$(nfa "$M/to-moved")"
check "the protections judge a no_file rule's result: refuse 404, an address rule 403" "404 403" "$(code "$M/nf/door") $(code "$M/nf/team")"
[ $AUTH = yes ] && check "a password rule on a no_file rule's result: 401 without, the file with" "401 vault secret" "$(code "$M/nf/peek") $(body -u anna:secret "$M/nf/peek")"
check "a result into a proxied location is refused by the site's pattern below it" "404" "$(code "$M/nf/db")"
check "OPTIONS to a script that is not there, a rule to a file: the static location's answer, 204 with Allow" "204 GET, HEAD, OPTIONS" \
  "$(curl -sk --max-time 10 -X OPTIONS -o /dev/null -w '%{http_code} %header{allow}' "$M/nf/cgi/opt.cgi")"
check "at the no_file step: a path of 16,384 bytes the rule places a group of is answered, one of 16,385 is 414; a '..' the groups build is 404" \
  "16378 414 404" "$(body "$M/nf/g/$(rep a 16378)" | sed 's/^rule:g=//' | tr -d '\n' | wc -c) $(code "$M/nf/g/$(rep a 16379)") $(code "$M/nf/j/x..")"
check "a POST to a missing path of a static location with a fallback, both kinds, another request routed before its body: its own script and query" \
  "/cgi/vals.cgi source=catalog&lang=en&page=2 hello /post-in?page=2" \
  "$(between '/post-in?page=2' | { o=$(cat); echo "$(echo "$o" | val script) $(echo "$o" | val query) $(echo "$o" | val body) $(echo "$o" | val uri)"; })"
check "the same to a proxied application: its own target" "POST /base/post?source=catalog&lang=en&page=2 hello" \
  "$(between '/post-app?page=2' | { o=$(cat); echo "$(echo "$o" | val method) $(echo "$o" | val target) $(echo "$o" | val body)"; })"
check "POST, PUT, PATCH, DELETE where no try_files has a fallback: nothing at the path asks the rule (a body the script never reads); a file, a directory and a path no rule takes are 405 as before" \
  "rule:nf=p/n|rule:nf=p/m|405 GET, HEAD, OPTIONS|405|405|405" \
  "$(nfa -d x "$M/nf/p/n")|$(nfa -X DELETE "$M/nf/p/m")|$(curl -sk --max-time 10 -d x -o /dev/null -w '%{http_code} %header{allow}' "$M/nf/p/f.txt")|$(nfa -X PUT -d x "$M/nf/p/e")|$(nfa -X PATCH "$M/nf/p/d")|$(nfa -d x "$M/zz-none")"
# A directory's address with its slash is looked up as for a GET whatever the method, so that a form posted
# to a directory reaches its index (alpha.129): where try_files finds nothing there the rule is asked as for
# a GET. With an index, or without the slash, the location does not serve the method (the alpha.159 report, F2).
check "a POST to a directory's address with its slash, try_files without a fallback: a directory without an index asks the rule as a GET does; a static index, or no slash, is 405" \
  "rule:nf=us/e/|rule:nf=us/e/|405|405" "$(nfa "$M/nf/us/e/")|$(nfa -d x "$M/nf/us/e/")|$(nfa -d x "$M/nf/us/d/")|$(nfa -d x "$M/nf/us/e")"
check "-t notes the no_file rule a redirect covers (once for each of the two sites that hold it)" "2" "$("$BIN" -t -c "$T/agensio.toml" 2>&1 | grep -c '(exact, no_file) is not asked for the paths it names')"

# --- every protocol decides alike ---------------------------------------------------------------------------------------------
PATHS=("/2-small_default/shirt.jpg" "/12345678-large/x.avif" "/a" "/" "/dl" "/guide?page=2" "/guide/" "/docs/" "/book/intro" "/article?x=1" "/article-d?x=1"
       "/px/a%3Bb%3Fc%23d%20e%C3%A9?k=v" "/go" "/run?z=9" "/item/42/red/large?c=1" "/door" "/team" "/staff/out" "/g/$(rep a 16382)" "/fx/$(rep a 20000)" "/q?$(rep z 1000)")
[ $PHP = yes ] && PATHS+=("/api" "/api/products/12?display=full" "/apiculture")
[ $AUTH = yes ] && PATHS+=("/peek")
PATHS+=("/nf/u/d" "/nf/ud/e/" "/nf/p/f.txt" "/nf/cgi/none.cgi/x" "/en/chair?page=2" "/en/manual?page=2" "/nf/door" "/nf/twice/x" "/nf/g/$(rep a 16379)")  # when = "no_file"
answers() {  # file base curl-options...: a line for each path, its status, Location and body
  local out=$1 base=$2 p i=0; shift 2
  for p in "${PATHS[@]}"; do i=$((i+1)); printf '%s %s\n' "$i" "$(curl -sk --max-time 10 "$@" -w '|%{http_code}|%header{location}' "$base$p" | sha256sum | cut -c1-16)"; done > "$out"
}
answers "$T/h1.txt" "$MT" --http1.1; answers "$T/h2.txt" "$MT" --http2
answers "$T/plain.txt" "$M" --http1.1; answers "$T/h2c.txt" "$M" --http2-prior-knowledge
check "HTTP/1.1 answers what the rows above saw (a rewritten image, a 414)" "$(printf 'img-2\n|200|' | sha256sum | cut -c1-16) $(curl -sk "$MT/g/$(rep a 16382)" -w '|%{http_code}|' | sha256sum | cut -c1-16)" \
  "$(sed -n 1p "$T/h1.txt" | cut -d' ' -f2) $(sed -n 19p "$T/h1.txt" | cut -d' ' -f2)"
check "HTTP/2 gives the same answers as HTTP/1.1, path by path" "0" "$(diff "$T/h1.txt" "$T/h2.txt" | grep -c '^[<>]')"
check "HTTP/2 without TLS the same as plain HTTP/1.1" "0" "$(diff "$T/plain.txt" "$T/h2c.txt" | grep -c '^[<>]')"
if [ $H3 = yes ]; then
  answers "$T/h3.txt" "$MT" --http3-only
  check "HTTP/3 the same" "0" "$(diff "$T/h1.txt" "$T/h3.txt" | grep -c '^[<>]')"
else
  echo "skip HTTP/3 row: this curl does not speak it"
fi

# --- path_check says what the request met ------------------------------------------------------------------------------------------
pc() { curl -sS --unix-socket "$CS" "http://control/v1/sites/shop.test/path?path=$1" | python3 -c "$2"; }
check "path_check: the rule, the result's path and query, and the file that answers" "static /img/p/2/2-small_default.jpg $W/img/p/2/2-small_default.jpg regex" \
  "$(pc '/2-small_default/shirt.jpg' 'import json,sys; d=json.load(sys.stdin); print(d["decision"], d["rewrite"]["path"], d.get("file", "-"), d["rewrite"]["match"])')"
check "path_check: a proxied result's target as the application gets it" "/base/show?id=7" \
  "$(pc '/article' 'import json,sys; d=json.load(sys.stdin); print(d.get("upstream_target", "-"))')"
check "path_check: the slash redirect from the address asked for, and the request that follows" "301 /guide/ static" \
  "$(pc '/guide' 'import json,sys; d=json.load(sys.stdin); print(d["status"], d.get("redirect_location", "-"), d.get("after_redirect", {}).get("decision", "-"))')"
check "path_check: a refused result is 404 with the rule named" "404 /door" \
  "$(pc '/door' 'import json,sys; d=json.load(sys.stdin); print(d["status"], d["rewrite"]["from"])')"
check "path_check: a no_file rule, the lookup that came to its fallback, and what the request became" "runs ^/nf/(.*)$ /cgi/rule.cgi nf=u/d try_files" \
  "$(pc '/nf/u/d' 'import json,sys; d=json.load(sys.stdin); r=d["rewrite_no_file"]; print(d["decision"], r["from"], r["path"], r["query"], r["lookup"].split()[0])')"
check "path_check: both kinds, and the query the script is told" "/catalog/chair /cgi/vals.cgi item=chair&lang=en&page=2" \
  "$(pc '/en/chair?page=2' 'import json,sys; d=json.load(sys.stdin); print(d["rewrite"]["path"], d["rewrite_no_file"]["path"], d.get("query_string"))')"

# --- a reload ---------------------------------------------------------------------------------------------------------------------------
python3 -I tests/rewrite-origin.py loop 18514 /a 3 > "$T/loop.out" & LPID=$!
sleep 1; config second; kill -HUP $SPID; wait $LPID
check "rewritten requests around a reload: every one answered, by the old rule's file or the new one's" "1 0 file b|file c" "$(cat "$T/loop.out")"
check "after the reload: the changed rule, the last of forty patterns the reload added, and the other sites' rules as before" "file c|public a|img-8|route=x" \
  "$(body "$R/a")|$(body "$R/n37/a.txt")|$(body "$M/12345678-large/y.avif")|$(body "$C/x" | val query)"
config first; kill -HUP $SPID; sleep 0.5
check "a reload back to the smaller set: the rule as it was, the added pattern gone" "file b|404" "$(body "$R/a")|$(code "$R/n37/a.txt")"
check "the server is still up, and no sanitizer report or crash is in its output" "0" "$(kill -0 $SPID 2>/dev/null || echo down; grep -c 'ERROR: \|runtime error\|Segmentation' "$T/server.log")"

echo; echo "rewrite suite: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
