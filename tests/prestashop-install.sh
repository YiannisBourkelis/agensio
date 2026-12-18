#!/usr/bin/env bash
# PrestaShop with its nginx page's rewrites written as rewrite rules (docs/design-rewrite.md, section 10 and
# step 5) and the addresses of that section asked. As root in agensio-devbox:apps
# (bench/docker/Dockerfile.devbox-apps), which has MariaDB: the test starts its own server; a site with
# app = "php" and its own account gets PrestaShop's release (site-install, pinned by its checksum), whose
# own unpacker (index.php) is run over HTTP the way its page in a browser runs it, then its installer from
# the command line as the site's account, with the demo shop. site-update sets the rules (one approval):
# the front controller, the private directories and refused endings of that nginx page, ten rewrite rules.
# The shop answers on 443 inside the container (the server's listen_tls, bound at start). Skipped without
# MariaDB, php-fpm or the network.
#   docker run --rm --init --user root --dns-option single-request-reopen --cpuset-cpus=0-3 \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox:apps tests/prestashop-install.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
VERSION=${PRESTASHOP_VERSION:-9.2.2}
# The release as PrestaShop's own download page and docker image fetch it (GitHub's releases carry no files).
URL=${PRESTASHOP_URL:-https://api.prestashop-project.org/assets/prestashop-classic/$VERSION-7.0/prestashop.zip}
SHA256=${PRESTASHOP_SHA256:-05bc1506ff79b280ee25c4f30e995521354d865042054ebb64235b916fc9ba6b}
[ "$(id -u)" = 0 ] || { echo "prestashop: needs root; skipped"; exit 0; }
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1)
[ -n "$FPM" ] || { echo "prestashop: no php-fpm; skipped"; exit 0; }
command -v mariadbd > /dev/null && php -m | grep -qx pdo_mysql && php -m | grep -qx intl || { echo "prestashop: no MariaDB, pdo_mysql or intl (agensio-devbox:apps); skipped"; exit 0; }
curl -4 -sSfI -o /dev/null --max-time 60 "$URL" || { echo "prestashop: $URL unreachable; skipped"; exit 0; }
PHPV=$(basename "$FPM" | sed 's/php-fpm//'); POOLD=/etc/php/$PHPV/fpm/pool.d
T=$(mktemp -d /tmp/agensio-ps.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; pkill -f "php-fpm: master process ($T" 2>/dev/null; /etc/init.d/mariadb stop > /dev/null 2>&1; sleep 0.3; rm -f $POOLD/agensio-ps-*.conf; pkill -9 -u ps 2>/dev/null; userdel ps 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

/etc/init.d/mariadb start > $T/mariadb.out 2>&1
for _ in $(seq 1 100); do [ -S /run/mysqld/mysqld.sock ] && break; sleep 0.1; done
DBPW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
mariadb -e "CREATE DATABASE ps; CREATE USER 'ps'@'localhost' IDENTIFIED BY '$DBPW'; GRANT ALL ON ps.* TO 'ps'@'localhost';"
check "MariaDB answers with the shop's database" "ps" "$(mariadb -N -e "SHOW DATABASES LIKE 'ps'")"

id -u agensio > /dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/certs; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=shop.test -addext subjectAltName=DNS:shop.test -keyout $T/certs/key.pem -out $T/certs/cert.pem 2> /dev/null
chown agensio:agensio $T/certs/key.pem; chmod 640 $T/certs/key.pem; chmod 644 $T/certs/cert.pem
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
pid_file = "$T/agensio.pid"
state_dir = "$T/state"
pools_run = "$T/run"
listen_tls = ["127.0.0.1:443"]   # bound at start as root: a reload after the drop binds no port below 1024
listen_plain = ["127.0.0.1:80"]
max_body_size = "16MB"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
sites_root = "$T/www"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18797"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
APP=$T/www/shop.test/web
B=https://shop.test
H="--resolve shop.test:443:127.0.0.1 -k"
code() { curl -sS $H -o /dev/null -w '%{http_code}' "$B$1"; }
loc() { curl -sS $H -o /dev/null -w '%{http_code} %{redirect_url}' "$B$1" | sed 's#https://shop.test##'; }
page() { local p=$1; shift; curl -sS $H -o $T/page.html "$B$p"; grep -q "$@" $T/page.html && echo yes; }  # yes when the page holds the text (grep's options before it)

ctl site-create --domain shop.test --app php --root $APP --user ps --cert $T/certs/cert.pem --key $T/certs/key.pem --yes --reason live > $T/out
check "site-create: app = php with its own account and a generated php-fpm pool" "True ps yes" "$(j 'd["ok"]') $(stat -c %U $APP) $([ -f $POOLD/agensio-ps-*.conf ] && echo yes)"
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/agensio-ps-*.conf\n' $T $T $POOLD > $T/fpm.conf
$FPM -y $T/fpm.conf -D
for _ in $(seq 1 50); do [ -S $T/run/agensio-ps-*.sock ] && break; sleep 0.1; done
ctl site-install shop.test --url "$URL" --sha256 $SHA256 --yes --reason live > $T/out
check "site-install of PrestaShop $VERSION, its checksum pinned: the release's archive and its unpacker, as ps" "True ps ps" \
  "$(j 'd["ok"]') $(stat -c %U $APP/prestashop.zip 2>/dev/null) $(stat -c %U $APP/index.php 2>/dev/null)"

# The unpacker, as its page's script runs it: a POST a batch of 500 files until the last; it then puts the
# shop's own index.php in its place and removes itself and the archive.
start=0; n=0; batches=0
while :; do
  curl -sS $H --max-time 300 -d extract=1 -d startId=$start "$B/index.php" > $T/unzip.json
  read -r err n last < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("error"), d.get("numFiles", 0), d.get("lastId", 0))' $T/unzip.json 2>/dev/null || echo "bad 0 0")
  batches=$((batches+1))
  [ "$err" = False ] || break
  [ "$last" -ge "$n" ] && break
  start=$last; [ $batches -lt 400 ] || break
done
check "PrestaShop's unpacker, a POST to /index.php a batch: every file out, the unpacker and the archive gone" "False yes no" \
  "$err $([ -f $APP/install/index_cli.php ] && [ -f $APP/classes/Tools.php ] && echo yes) $([ -f $APP/prestashop.zip ] && echo yes || echo no)"

# The installer as the site's account (the shop on https://shop.test, its demo products and categories).
PW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Aa1!
runuser -u ps -- env HOME=$T php -d memory_limit=1G $APP/install/index_cli.php --domain=shop.test --db_server=localhost \
  --db_name=ps --db_user=ps --db_password=$DBPW --prefix=ps_ --email=admin@example.com --password="$PW" --language=en \
  --country=gb --name=Shop --ssl=1 --rewrite=1 --newsletter=0 --send_email=0 > $T/install.out 2>&1
check "the installer, as ps: the shop and its demo products" "0 1" "$? $(mariadb -N -e 'SELECT COUNT(*) > 0 FROM ps.ps_product')"
# The installer removes install/ and gives the administration's folder a name of its own (adminNNN...).
ADMIN=$(cd $APP && ls -d admin*/ | grep -v '^admin-api/' | head -1 | tr -d /)
check "the installer removed install/ and renamed the administration's folder" "no yes" \
  "$([ -e $APP/install ] && echo yes || echo no) $([ -f "$APP/$ADMIN/index.php" ] && [ "$ADMIN" != admin ] && echo yes)"

# The rules: the private directories and refused endings of the nginx page, and its rewrites: the section's
# (the images in one rule a count of digits, the categories, the webservice) and its two try_files as
# no_file rules, the shop's /index.php for any path and the administration's index.php below its folder
# (rules.front_controller would have to be one of rules.entry_points, and PrestaShop runs more scripts
# than a list should name: its administration, modules, the webservice).
ADMIN=$ADMIN python3 - > $T/rewrites.json <<'PY'
import json, os
rules = []
for n in range(1, 9):
    digits = "".join("(\\d)" for _ in range(n))
    to = "/img/p/" + "".join("$%d/" % (i + 2) if i + 2 < 10 else "${%d}/" % (i + 2) for i in range(n))
    ext = n + 2
    to += "$1." + ("$%d" % ext if ext < 10 else "${%d}" % ext)
    rules.append({"from": "^/(" + digits + "(?:-[\\w-]*)?)/.+\\.(jpe?g|png|webp|avif)$", "match": "regex", "to": to})
rules.append({"from": "^/c/([\\w.-]+)/.+\\.(jpe?g|png|webp|avif)$", "match": "regex", "to": "/img/c/$1.$2"})
rules.append({"from": "^/api(?:/(.*))?$", "match": "regex", "to": "/webservice/dispatcher.php?url=$1"})
admin = "/" + os.environ["ADMIN"] + "/"
rules.append({"from": admin, "when": "no_file", "to": admin + "index.php", "remainder": "drop"})
rules.append({"from": "/", "when": "no_file", "to": "/index.php", "remainder": "drop"})
print(json.dumps(rules, indent=1))
PY
PRIVATE=""; for d in app bin cache classes config controllers docs localization override src tests tools translations var vendor; do PRIVATE="$PRIVATE --private /$d/"; done
REFUSE="--refuse /modules/**/vendor/ --refuse *.tpl --refuse *.twig --refuse *.sass --refuse *.yml --refuse /img/**/*.php --refuse /upload/**/*.php"
ctl site-update shop.test $PRIVATE $REFUSE --rewrites-file $T/rewrites.json --yes --reason live > $T/out
check "site-update with the private paths, the refused endings and twelve rewrite rules: ok, the site file has twelve rewrite tables" \
  "True 12" "$(j 'd["ok"]') $(grep -c '^\[\[site.rewrite\]\]' $T/sites.d/shop.test.toml)"
sleep 2.1  # files written just now are served uncached for two seconds (file_settled)

# The addresses of the section.
curl -sS $H -o $T/home.html "$B/"
check "the home page" "200 yes" "$(code /) $(grep -q 'id="index"' $T/home.html && echo yes)"
IMG=$(grep -oE 'https://shop\.test/[0-9]+-[a-z_]+/[a-z0-9-]+\.(jpg|png|webp|avif)' $T/home.html | head -1 | sed 's#https://shop.test##')
read -r IMGFILE < <(python3 -c 'import re,sys; m=re.match(r"^/((\d+)(-[\w-]*)?)/.+\.(\w+)$", sys.argv[1]); print("/img/p/" + "/".join(m.group(2)) + "/" + m.group(1) + "." + m.group(4) if m else "none")' "$IMG")
check "a product image as the shop's pages name it ($IMG): the file of $IMGFILE, byte for byte" "200 same" \
  "$(code "$IMG") $(curl -sS $H "$B$IMG" | cmp -s - "$APP$IMGFILE" && echo same)"
check "the same image named with any other words, and a stem of eight digits no product has: the file, then 404" "same 404" \
  "$(curl -sS $H "$B${IMG%/*}/other-words.${IMG##*.}" | cmp -s - "$APP$IMGFILE" && echo same) $(code /12345678-home_default/x.jpg)"
PROD=$(grep -oE 'https://shop\.test/[a-z0-9/-]*[0-9]+-[0-9]+-[a-z0-9-]+\.html' $T/home.html | head -1 | sed 's#https://shop.test##')
check "a product page's friendly address ($PROD): the front controller, the product's page" "200 yes" \
  "$(code "$PROD") $(page "$PROD" 'id="product"')"
CAT=$(grep -oE 'https://shop\.test/[0-9]+-[a-z0-9-]+' $T/home.html | head -1 | sed 's#https://shop.test##')
curl -sS $H -o $T/cat.html "$B$CAT"
CIMG=$(grep -oE 'https://shop\.test/c/[0-9]+-[a-z_]+/[a-z0-9-]+\.(jpg|png|webp|avif)' $T/cat.html $T/home.html | head -1 | sed 's#^[^:]*:https://shop.test##')
check "a category image ($CIMG): the file below /img/c/, byte for byte" "200 same" \
  "$(code "$CIMG") $(curl -sS $H "$B$CIMG" | cmp -s - "$APP/img/c/$(echo "$CIMG" | cut -d/ -f3).${CIMG##*.}" && echo same)"
# Without a key the dispatcher answers 401 with its own challenge (classes/webservice/WebserviceRequest.php).
ws() { case "$(curl -sS $H -o /dev/null -w '%{http_code} %header{www-authenticate}' "$B$1")" in "401 "*"PrestaShop Webservice"*) echo yes ;; *) echo no ;; esac; }
check "/api and /api/products reach the webservice's dispatcher (its 401 and challenge); /apiculture is a page of the shop" "yes yes no 404" \
  "$(ws /api) $(ws /api/products) $(ws /apiculture) $(code /apiculture)"
TPL=$(cd $APP && find themes -name '*.tpl' | head -1); YML=$(cd $APP && find themes -name '*.yml' | head -1)
check "the private directories and the refused endings ($TPL, $YML): 404" "404 404 404 404 404 404" \
  "$(code /app/config/parameters.php) $(code /config/defines.inc.php) $(code /vendor/autoload.php) $(code /var/cache/) $([ -f "$APP/$TPL" ] && code "/$TPL") $([ -f "$APP/$YML" ] && code "/$YML")"
runuser -u ps -- sh -c "echo '<?php echo \"ran\";' > $APP/img/p/x.php; echo '<?php echo \"ran\";' > $APP/upload/x.php; mkdir -p $APP/modules/ps_x/vendor; echo x > $APP/modules/ps_x/vendor/a.txt"
check "a script put below /img/ or /upload/ is not run, a module's vendor/ not served: 404" "404 404 404" "$(code /img/p/x.php) $(code /upload/x.php) $(code /modules/ps_x/vendor/a.txt)"
check "the administration (renamed): its login page through its index.php" "200 yes" \
  "$(curl -sSL $H -o $T/admin.html -w '%{http_code}' "$B/$ADMIN/") $(grep -qi 'passwd\|password' $T/admin.html && echo yes)"
check "the site's access log (logs/sites/shop.test.log) shows the addresses as asked for" "yes" "$(grep -qE "\"GET $IMG HTTP/[0-9.]+\" 200" $T/logs/sites/shop.test.log && echo yes)"
"$BIN" ctl path-check shop.test "$IMG" --socket $CS | sed -n '/^{/,$p' > $T/out
check "path-check names the rewrite rule and the file the image is" "static $IMGFILE" "$(j 'd["decision"]') $(j 'd["rewrite"]["path"]')"
ctl health > $T/out
check "health has nothing to say about the site but notes" "none" "$(j '" ".join(f["code"] for f in d.get("findings", []) if f.get("severity") != "info" and "shop.test" in json.dumps(f)) or "none"')"

echo "prestashop: $pass passed, $fail failed"
[ $fail = 0 ] || { tail -20 $T/install.out; tail -20 $T/logs/error.log; }
[ $fail = 0 ]
