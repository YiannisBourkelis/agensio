#!/usr/bin/env bash
# Magento Open Source with its nginx.conf.sample written as a managed site's rules (docs/design-rewrite.md,
# section 10 and step 5): served from pub/, the seven scripts that file runs as the entry points, its
# private and refused paths, and three rewrite rules (the static files' version segment, static.php for a
# file not made yet, get.php for media that is not there). As root in agensio-devbox:apps
# (bench/docker/Dockerfile.devbox-apps), which has MariaDB and Composer: the test starts its own server; a
# site with app = "php" and its own account gets Magento's release from GitHub (site-install, pinned by its
# checksum), Composer's dependencies and the installer as the site's account, without a search engine (its
# modules disabled: the test asks no catalogue page), in developer mode, where static.php makes the static
# files a page asks for. The shop answers on 443 inside the container. Skipped without MariaDB, Composer,
# php-fpm or the network. About 1 GB downloaded, ten minutes and more.
#   docker run --rm --init --user root --dns-option single-request-reopen --cpuset-cpus=0-3 \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox:apps tests/magento-install.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
VERSION=${MAGENTO_VERSION:-2.4.9}
URL=https://github.com/magento/magento2/archive/refs/tags/$VERSION.tar.gz
SHA256=${MAGENTO_SHA256:-d0d6538a27ab4c5cbe547827c417ba88b1dce0713730d23c3a58063ae540a6da}  # GitHub's archive of the tag
[ "$(id -u)" = 0 ] || { echo "magento: needs root; skipped"; exit 0; }
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1)
[ -n "$FPM" ] || { echo "magento: no php-fpm; skipped"; exit 0; }
command -v mariadbd > /dev/null && command -v composer > /dev/null && php -m | grep -qx pdo_mysql || { echo "magento: no MariaDB, Composer or pdo_mysql (agensio-devbox:apps); skipped"; exit 0; }
curl -4 -sSfIL -o /dev/null --max-time 60 "$URL" || { echo "magento: $URL unreachable; skipped"; exit 0; }
PHPV=$(basename "$FPM" | sed 's/php-fpm//'); POOLD=/etc/php/$PHPV/fpm/pool.d
T=$(mktemp -d /tmp/agensio-mg.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; pkill -f "php-fpm: master process ($T" 2>/dev/null; /etc/init.d/mariadb stop > /dev/null 2>&1; sleep 0.3; rm -f $POOLD/agensio-mg-*.conf; pkill -9 -u mg 2>/dev/null; userdel mg 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

/etc/init.d/mariadb start > $T/mariadb.out 2>&1
for _ in $(seq 1 100); do [ -S /run/mysqld/mysqld.sock ] && break; sleep 0.1; done
DBPW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
mariadb -e "CREATE DATABASE mg; CREATE USER 'mg'@'localhost' IDENTIFIED BY '$DBPW'; GRANT ALL ON mg.* TO 'mg'@'localhost';"
check "MariaDB answers with the shop's database" "mg" "$(mariadb -N -e "SHOW DATABASES LIKE 'mg'")"

id -u agensio > /dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/certs; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=mag.test -addext subjectAltName=DNS:mag.test -keyout $T/certs/key.pem -out $T/certs/cert.pem 2> /dev/null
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
listen = ["127.0.0.1:18796"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
APP=$T/www/mag.test/web
PUB=$APP/pub
B=https://mag.test
H="--resolve mag.test:443:127.0.0.1 -k"
code() { curl -sS $H -o /dev/null -w '%{http_code}' "$B$1"; }
as_mg() { runuser -u mg -- env HOME=$T/mghome COMPOSER_HOME=$T/mghome/composer "$@"; }

# The project is the site's directory, pub/ the served one; Magento asks for more memory than the default.
ctl site-create --domain mag.test --app php --root $APP --served-dir pub --user mg --set memory_limit=512M --cert $T/certs/cert.pem --key $T/certs/key.pem --yes --reason live > $T/out
check "site-create: app = php served from pub/, its own account and a generated php-fpm pool with 512M" "True mg yes" \
  "$(j 'd["ok"]') $(stat -c %U $APP) $(grep -qs 'memory_limit\] = 512M' $POOLD/agensio-mg-*.conf && echo yes)"
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/agensio-mg-*.conf\n' $T $T $POOLD > $T/fpm.conf
$FPM -y $T/fpm.conf -D
for _ in $(seq 1 50); do [ -S $T/run/agensio-mg-*.sock ] && break; sleep 0.1; done
ctl site-install mag.test --url "$URL" --sha256 $SHA256 --yes --reason live > $T/out
check "site-install of Magento $VERSION from its GitHub tag, its checksum pinned: unpacked as mg" "True mg" "$(j 'd["ok"]') $(stat -c %U $APP/bin/magento 2>/dev/null)"

# Composer's dependencies and the installer, as the site's account.
mkdir -p $T/mghome; chown mg $T/mghome
as_mg composer --working-dir=$APP install --no-dev --no-interaction --no-progress > $T/composer.out 2>&1
check "composer install, as mg" "0 yes" "$? $([ -f $APP/vendor/autoload.php ] && echo yes)"
PW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Aa1
as_mg php -d memory_limit=4G $APP/bin/magento setup:install --base-url=$B/ --base-url-secure=$B/ --use-secure=1 \
  --use-secure-admin=1 --use-rewrites=1 --db-host=localhost --db-name=mg --db-user=mg --db-password=$DBPW \
  --admin-firstname=Shop --admin-lastname=Admin --admin-email=admin@example.com --admin-user=admin --admin-password=$PW \
  --language=en_US --currency=USD --timezone=UTC --backend-frontname=admin \
  --disable-modules=Magento_Elasticsearch,Magento_Elasticsearch8,Magento_OpenSearch > $T/install.out 2>&1
check "setup:install, as mg, without a search engine" "0 yes" "$? $([ -f $APP/app/etc/env.php ] && echo yes)"
as_mg php -d memory_limit=4G $APP/bin/magento deploy:mode:set developer >> $T/install.out 2>&1
check "developer mode: static files made when a page asks for them" "0" "$?"

# The rules of nginx.conf.sample.
cat > $T/rewrites.json <<'RULES'
[
  {"from": "^/static/version\\d*/(.*)$", "match": "regex", "to": "/static/$1"},
  {"from": "^/static/(.*)$", "match": "regex", "when": "no_file", "to": "/static.php?resource=$1"},
  {"from": "/media/", "when": "no_file", "to": "/get.php", "remainder": "drop"}
]
RULES
ENTRIES=""; for e in index get static errors/report errors/404 errors/503 health_check; do ENTRIES="$ENTRIES --entry-point /$e.php"; done
ctl site-update mag.test $ENTRIES --front-controller /index.php --private /media/customer/ --private /media/downloadable/ \
  --private /media/import/ --private /media/custom_options/ --refuse '/media/theme_customization/**/*.xml' --refuse '/errors/**/*.xml' \
  --refuse '*.phtml' --rewrites-file $T/rewrites.json --yes --reason live > $T/out
check "site-update with the entry points, the front controller, the private and refused paths and three rewrite rules: ok" \
  "True 3" "$(j 'd["ok"]') $(grep -c '^\[\[site.rewrite\]\]' $T/sites.d/mag.test.toml)"
sleep 2.1  # files written just now are served uncached for two seconds (file_settled)

# The addresses.
curl -sS $H -o $T/home.html "$B/"
check "the home page, through the front controller" "200 yes" "$(code /) $(grep -q 'cms-index-index' $T/home.html && echo yes)"
CSS=$(grep -oE "$B/static/version[0-9]+/frontend/[^\"']+/styles-m\.css" $T/home.html | head -1 | sed "s#$B##")
FILE=$PUB/static/${CSS#/static/version*/}
check "a stylesheet the page names ($CSS) is not made yet" "no" "$([ -e "$FILE" ] && echo yes || echo no)"
check "asked for, the version segment's rule and then static.php make it: 200, a stylesheet, the file now there" "200 text/css yes" \
  "$(curl -sS $H -o $T/first.css -w '%{http_code} %{content_type}' "$B$CSS" | sed 's/;.*//') $([ -s "$FILE" ] && echo yes)"
check "asked for again under another version: the file itself, byte for byte" "200 same" \
  "$(code "/static/version1/${CSS#/static/version*/}") $(curl -sS $H "$B/static/version1/${CSS#/static/version*/}" | cmp -s - "$FILE" && echo same)"
"$BIN" ctl path-check mag.test "$CSS" --socket $CS | sed -n '/^{/,$p' > $T/out
check "path-check names the version rule and the file that answers" "${CSS#/static/version*/}" "$(j 'd["rewrite"]["path"]' | sed 's#^/static/##')"
as_mg sh -c "mkdir -p $PUB/media/wysiwyg $PUB/media/customer $PUB/media/import && printf png > $PUB/media/wysiwyg/a.png && printf x > $PUB/media/customer/a.txt && printf x > $PUB/media/import/a.csv && printf '<?php echo 1;' > $PUB/x.php"
check "a media file that is there: served; one that is not: get.php answers (path-check names the rule)" "200 png runs /get.php" \
  "$(code /media/wysiwyg/a.png) $(curl -sS $H "$B/media/wysiwyg/a.png") $("$BIN" ctl path-check mag.test /media/wysiwyg/none.png --socket $CS | sed -n '/^{/,$p' > $T/out; j 'd["decision"] + " " + d["rewrite_no_file"]["path"]')"
check "the private media directories, the errors' XML files, a script not among the entry points, the project outside pub/: 404" \
  "404 404 404 404 404 404" "$(code /media/customer/a.txt) $(code /media/import/a.csv) $(code /errors/design.xml) $(code /x.php) $(code /app/etc/env.php) $(code /setup/index.php)"
check "the administration's login page (the front controller)" "200 yes" \
  "$(curl -sSL $H -o $T/admin.html -w '%{http_code}' "$B/admin"; grep -q 'login-form' $T/admin.html && echo ' yes')"
check "the site's access log (logs/sites/mag.test.log) shows the addresses as asked for" "yes" "$(grep -qE "\"GET $CSS HTTP/[0-9.]+\" 200" $T/logs/sites/mag.test.log && echo yes)"
ctl health > $T/out
check "health has nothing to say about the site but notes" "none" "$(j '" ".join(f["code"] for f in d.get("findings", []) if f.get("severity") != "info" and "mag.test" in json.dumps(f)) or "none"')"

echo "magento: $pass passed, $fail failed"
[ $fail = 0 ] || { tail -20 $T/composer.out; tail -30 $T/install.out; tail -20 $T/logs/error.log; }
[ $fail = 0 ]
