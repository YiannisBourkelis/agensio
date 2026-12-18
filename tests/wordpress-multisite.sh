#!/usr/bin/env bash
# A WordPress network in subdirectories with its .htaccess's rules written as two when = "no_file"
# rewrite rules (docs/design-rewrite.md, section 10 and step 5), and the addresses of that section's list
# asked. As root in agensio-devbox:apps (bench/docker/Dockerfile.devbox-apps), which has MariaDB: the
# test starts its own server; a site with app = "wordpress" and its own account gets WordPress's release
# (site-install, pinned by its checksum); WP-CLI (pinned by its checksum, run as the site's account) writes
# wp-config.php and makes the network with a sub-site; site-update sets the two rules (one approval). A
# second site of the account holds a network installed below /network/: the rules with that prefix, and a
# location of its root additions for the network's own front controller. The
# network answers on 443 inside the container (the server's listen_tls, bound at start): WordPress makes no
# network on another port. Skipped without MariaDB, php-fpm or the network.
#   docker run --rm --init --user root --dns-option single-request-reopen --cpuset-cpus=0-3 \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox:apps tests/wordpress-multisite.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
VERSION=${WORDPRESS_VERSION:-7.2}
SHA256=${WORDPRESS_SHA256:-acacf7a3a824549863e0815ad0f6b2733af8e57483957d44144bf1ba0fa8fc40}  # sha1 as wordpress.org publishes it: c637150b...
WPCLI=3.0.1
WPCLI_SHA256=9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161  # the release's own .sha256
[ "$(id -u)" = 0 ] || { echo "wordpress-multisite: needs root; skipped"; exit 0; }
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1)
[ -n "$FPM" ] || { echo "wordpress-multisite: no php-fpm; skipped"; exit 0; }
command -v mariadbd > /dev/null && php -m | grep -qx mysqli || { echo "wordpress-multisite: no MariaDB or mysqli (agensio-devbox:apps); skipped"; exit 0; }
URL=https://wordpress.org/wordpress-$VERSION.tar.gz
curl -4 -sSfI -o /dev/null --max-time 60 "$URL" || { echo "wordpress-multisite: wordpress.org unreachable; skipped"; exit 0; }
PHPV=$(basename "$FPM" | sed 's/php-fpm//'); POOLD=/etc/php/$PHPV/fpm/pool.d
T=$(mktemp -d /tmp/agensio-wpms.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; pkill -f "php-fpm: master process ($T" 2>/dev/null; /etc/init.d/mariadb stop > /dev/null 2>&1; sleep 0.3; rm -f $POOLD/agensio-wpms-*.conf; pkill -9 -u wpms 2>/dev/null; userdel wpms 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# MariaDB, with the network's database and user.
/etc/init.d/mariadb start > $T/mariadb.out 2>&1
for _ in $(seq 1 100); do [ -S /run/mysqld/mysqld.sock ] && break; sleep 0.1; done
DBPW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
mariadb -e "CREATE DATABASE wp; CREATE DATABASE wp2; CREATE USER 'wp'@'localhost' IDENTIFIED BY '$DBPW'; GRANT ALL ON wp.* TO 'wp'@'localhost'; GRANT ALL ON wp2.* TO 'wp'@'localhost';"
check "MariaDB answers with the network's database" "wp" "$(mariadb -N -e "SHOW DATABASES LIKE 'wp'")"

id -u agensio > /dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/certs; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=net.test -addext subjectAltName=DNS:net.test,DNS:sub.test -keyout $T/certs/key.pem -out $T/certs/cert.pem 2> /dev/null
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
listen = ["127.0.0.1:18799"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
APP=$T/www/net.test/web
B=https://net.test
H="--resolve net.test:443:127.0.0.1 -k"
JAR="-c $T/jar -b $T/jar"
code() { curl -sS $H -o /dev/null -w '%{http_code}' "$B$1"; }
loc() { curl -sS $H -o /dev/null -w '%{http_code} %{redirect_url}' "$B$1" | sed 's#https://net.test##'; }
title() { curl -sS $H $JAR "$B$1" | python3 -c 'import re,sys,html; m=re.search(r"<title>(.*?)</title>", sys.stdin.read(), re.S); print(html.unescape(m.group(1)).strip() if m else "no-title")'; }
wp() { runuser -u wpms -- env HOME=$T/wphome WP_CLI_CACHE_DIR=$T/wphome/cache php $T/wp-cli.phar --path=$APP "$@"; }
APP2=$T/www/sub.test/web   # the second network's site: WordPress in its directory network/
wp2() { runuser -u wpms -- env HOME=$T/wphome WP_CLI_CACHE_DIR=$T/wphome/cache php $T/wp-cli.phar --path=$APP2/network "$@"; }

ctl site-create --domain net.test --app wordpress --root $APP --user wpms --cert $T/certs/cert.pem --key $T/certs/key.pem --yes --reason live > $T/out
check "site-create: app = wordpress with its own account and a generated php-fpm pool" "True wpms yes" "$(j 'd["ok"]') $(stat -c %U $APP) $([ -f $POOLD/agensio-wpms-*.conf ] && echo yes)"
ctl site-create --domain sub.test --app wordpress --root $APP2 --user wpms --cert $T/certs/cert.pem --key $T/certs/key.pem --yes --reason live > $T/out
check "site-create: a second site of the account for a network below /network/, its own pool" "True 2" "$(j 'd["ok"]') $(ls $POOLD/agensio-wpms-*.conf | wc -l)"
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/agensio-wpms-*.conf\n' $T $T $POOLD > $T/fpm.conf
$FPM -y $T/fpm.conf -D
for _ in $(seq 1 50); do [ -S $T/run/agensio-wpms-*.sock ] && break; sleep 0.1; done
ctl site-install net.test --url "$URL" --sha256 $SHA256 --yes --reason live > $T/out
ctl site-install sub.test --url "$URL" --sha256 $SHA256 --path network --create-path --yes --reason live > $T/out2
check "site-install of WordPress $VERSION, its checksum pinned: unpacked as wpms, at the root of one site and in network/ of the other" "True wpms wpms" "$(j 'd["ok"]') $(stat -c %U $APP/wp-login.php 2>/dev/null) $(stat -c %U $APP2/network/wp-login.php 2>/dev/null)"

# WP-CLI as the site's account: wp-config.php, the network in subdirectories, a sub-site with a page.
curl -4 -sSfL -o $T/wp-cli.phar --max-time 120 https://github.com/wp-cli/wp-cli/releases/download/v$WPCLI/wp-cli-$WPCLI.phar
check "WP-CLI $WPCLI, its checksum pinned" "$WPCLI_SHA256" "$(sha256sum $T/wp-cli.phar | cut -d' ' -f1)"
chmod 644 $T/wp-cli.phar; mkdir -p $T/wphome; chown wpms $T/wphome
PW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
wp config create --dbname=wp --dbuser=wp --dbpass=$DBPW --dbhost=localhost > $T/wp.out 2>&1
wp core multisite-install --url=net.test --title=Network --admin_user=admin --admin_password=$PW --admin_email=admin@example.com --skip-email >> $T/wp.out 2>&1
wp option update home https://net.test >> $T/wp.out 2>&1; wp option update siteurl https://net.test >> $T/wp.out 2>&1
wp site create --slug=shop2 --title="Shop Two" >> $T/wp.out 2>&1
SUB=https://net.test/shop2/
wp --url=$SUB option update home $SUB >> $T/wp.out 2>&1; wp --url=$SUB option update siteurl $SUB >> $T/wp.out 2>&1
wp --url=$SUB rewrite structure '/%postname%/' >> $T/wp.out 2>&1
PAGE=$(wp --url=$SUB post create --post_type=page --post_title=Catalog --post_name=catalog --post_status=publish --porcelain 2>> $T/wp.out)
check "WP-CLI made the network in subdirectories and the sub-site shop2 with a page" "1 Shop Two yes" \
  "$(wp eval 'echo (int) is_multisite();' 2>/dev/null)$( [ "$(wp eval 'echo (int) SUBDOMAIN_INSTALL;' 2>/dev/null)" = 0 ] || echo ' subdomains') $(wp --url=$SUB option get blogname 2>/dev/null) $([ -n "$PAGE" ] && echo yes)"

check "without rules the sub-site's assets and its admin are not found (WordPress's own 404 page or the server's)" "404 404" "$(code /shop2/wp-includes/js/jquery/jquery.min.js) $(code /shop2/wp-login.php)"

# The rules: WordPress's multisite .htaccess (subdirectories, 3.5 or later), section 10's translation.
cat > $T/rewrites.json <<'RULES'
[
  {"from": "^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$", "match": "regex", "when": "no_file", "to": "/$1"},
  {"from": "^/[_0-9a-zA-Z-]+/(.*\\.php)$", "match": "regex", "when": "no_file", "to": "/$1"}
]
RULES
"$BIN" ctl site-update net.test --rewrites-file $T/rewrites.json --yes --reason live --socket $CS < /dev/null > $T/out
check "the rewrite rules wait for a person's code" "True" "$(j 'd["pending"]')"
python3 "$(dirname "$0")/approve-code.py" $CS $T/agensio.toml "$BIN" "$(j 'd["id"]')" > /dev/null
ctl site-update net.test --rewrites-file $T/rewrites.json --yes --reason live > $T/out
check "the same list again: no approval, no note; the site file has two rewrite tables" "True none 2" "$(j 'd["ok"]') $(j '" ".join(n["code"] for n in d.get("rewrite_notes", [])) or "none"') $(grep -c '^\[\[site.rewrite\]\]' $T/sites.d/net.test.toml)"
sleep 2.1  # files written just now are served uncached for two seconds (file_settled)

# The list of section 10.
check "/wp-admin: the server's slash redirect; /wp-admin/: WordPress sends a visitor to the main site's login" \
  "301 /wp-admin/|302 /wp-login.php" "$(loc /wp-admin)|$(loc /wp-admin/ | sed 's/?.*//')"
check "/shop2/wp-admin: the redirect keeps the sub-site; /shop2/wp-admin/ is the sub-site's admin, whose login is the sub-site's" \
  "301 /shop2/wp-admin/|302 /shop2/wp-login.php" "$(loc /shop2/wp-admin)|$(loc /shop2/wp-admin/ | sed 's/?.*//')"
curl -sS $H $JAR -o $T/login.html "$B/shop2/wp-login.php"
check "/shop2/wp-login.php runs wp-login.php for the sub-site: its form posts back to the sub-site's address" "yes" \
  "$(grep -q 'action="https://net.test/shop2/wp-login.php"' $T/login.html && echo yes)"
check "the login, posted to /shop2/wp-login.php, sends the admin to the sub-site's dashboard" "302 /shop2/wp-admin/" \
  "$(curl -sS $H $JAR -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode log=admin --data-urlencode "pwd=$PW" -d 'wp-submit=Log+In&testcookie=1' --data-urlencode "redirect_to=$B/shop2/wp-admin/" "$B/shop2/wp-login.php" | sed 's#https://net.test##')"
check "the dashboard and an admin script of the sub-site, logged in: the sub-site's (its name in the title)" "yes yes" \
  "$(title /shop2/wp-admin/ | grep -q 'Shop Two' && echo yes) $(title "/shop2/wp-admin/post.php?post=$PAGE&action=edit" | grep -q 'Shop Two' && echo yes)"
check "an asset below /shop2/wp-includes/ and one below /shop2/wp-content/ are WordPress's files, byte for byte" "same same" \
  "$(curl -sS $H "$B/shop2/wp-includes/js/jquery/jquery.min.js" | cmp -s - $APP/wp-includes/js/jquery/jquery.min.js && echo same) $(THEME=$(ls $APP/wp-content/themes | grep -v index | head -1); curl -sS $H "$B/shop2/wp-content/themes/$THEME/style.css" | cmp -s - $APP/wp-content/themes/$THEME/style.css && echo same)"
check "a page of the sub-site that is no file: WordPress's front controller answers it as the sub-site's" "200 yes" \
  "$(code /shop2/catalog/) $(title /shop2/catalog/ | grep -q 'Catalog.*Shop Two' && echo yes)"
check "the sub-site's home and the main site's" "yes yes" "$(title /shop2/ | grep -q 'Shop Two' && echo yes) $(title / | grep -q 'Network' && echo yes)"
ctl site-dir-create net.test shop2 --yes --reason live > /dev/null
check "a directory named as the sub-site, without an index: the sub-site's home all the same (Apache's file would answer 403)" "200 yes" \
  "$(code /shop2/) $(title /shop2/ | grep -q 'Shop Two' && echo yes)"
check "a path no rule takes below the sub-site and no page of it: WordPress's own 404" "404" "$(code /shop2/no-such-page/)"
check "the site's access log (logs/sites/net.test.log) shows the addresses as asked for" "yes" "$(grep -qE '"POST /shop2/wp-login.php HTTP/[0-9.]+" 302' $T/logs/sites/net.test.log && echo yes)"
"$BIN" ctl path-check net.test /shop2/wp-admin/post.php --socket $CS | sed -n '/^{/,$p' > $T/out
check "path-check names the no_file rule, the script the path runs and the lookup that came to it" "runs /wp-admin/post.php no script" \
  "$(j 'd["decision"]') $(j 'd["rewrite_no_file"]["path"]') $(j '" ".join(d["rewrite_no_file"]["lookup"].split()[:2])')"
# A network installed below /network/ (section 10's last line of its table): the preset's fallback is the
# site's /index.php, so a location of the site's root additions (root's file) falls back to the network's; the
# rules carry the prefix in each from and each to.
wp2 config create --dbname=wp2 --dbuser=wp --dbpass=$DBPW --dbhost=localhost > $T/wp2.out 2>&1
wp2 core multisite-install --url=sub.test/network --base=/network/ --title=Network2 --admin_user=admin --admin_password=$PW --admin_email=admin@example.com --skip-email >> $T/wp2.out 2>&1
wp2 option update home https://sub.test/network >> $T/wp2.out 2>&1; wp2 option update siteurl https://sub.test/network >> $T/wp2.out 2>&1
wp2 site create --slug=shop3 --title="Shop Three" >> $T/wp2.out 2>&1
SUB3=https://sub.test/network/shop3/
wp2 --url=$SUB3 option update home $SUB3 >> $T/wp2.out 2>&1; wp2 --url=$SUB3 option update siteurl $SUB3 >> $T/wp2.out 2>&1
check "WP-CLI made the second network below /network/ with the sub-site shop3" "/network/ Shop Three" \
  "$(wp2 eval 'echo PATH_CURRENT_SITE;' 2>/dev/null) $(wp2 --url=$SUB3 option get blogname 2>/dev/null)"
printf 'site = "sub.test"\n\n[[location]]\npath = "/network/"\ntry_files = ["$uri", "$uri/", "/network/index.php?$query_string"]\n' > $T/sites.d/sub.test.root.toml
chmod 644 $T/sites.d/sub.test.root.toml
cat > $T/rewrites2.json <<'RULES'
[
  {"from": "^/network/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$", "match": "regex", "when": "no_file", "to": "/network/$1"},
  {"from": "^/network/[_0-9a-zA-Z-]+/(.*\\.php)$", "match": "regex", "when": "no_file", "to": "/network/$1"}
]
RULES
ctl site-update sub.test --rewrites-file $T/rewrites2.json --yes --reason live > $T/out
check "the second network's rules (approved) with its root additions' location: ok, two rewrite tables" "True 2" "$(j 'd["ok"]') $(grep -c '^\[\[site.rewrite\]\]' $T/sites.d/sub.test.toml)"
sleep 2.1
S2=https://sub.test; H2="--resolve sub.test:443:127.0.0.1 -k"
loc2() { curl -sS $H2 -o /dev/null -w '%{http_code} %{redirect_url}' "$S2$1" | sed 's#https://sub.test##; s/?.*//'; }
check "/network/shop3/wp-admin/: the sub-site's admin, whose login is the sub-site's; /network/wp-admin/ the main site's" \
  "302 /network/shop3/wp-login.php|302 /network/wp-login.php" "$(loc2 /network/shop3/wp-admin/)|$(loc2 /network/wp-admin/)"
check "an asset below /network/shop3/wp-includes/: WordPress's file, byte for byte" "same" \
  "$(curl -sS $H2 "$S2/network/shop3/wp-includes/js/jquery/jquery.min.js" | cmp -s - $APP2/network/wp-includes/js/jquery/jquery.min.js && echo same)"
check "the sub-site's home and a page of it that is no file, through the network's own front controller" "yes 404" \
  "$(curl -sS $H2 -o $T/shop3.html "$S2/network/shop3/"; grep -q 'Shop Three' $T/shop3.html && echo yes) $(curl -sS $H2 -o /dev/null -w '%{http_code}' "$S2/network/shop3/no-such-page/")"
ctl health > $T/out
check "health has nothing to say about the site but notes" "none" "$(j '" ".join(f["code"] for f in d.get("findings", []) if f.get("severity") != "info" and ("net.test" in json.dumps(f) or "sub.test" in json.dumps(f))) or "none"')"

echo "wordpress-multisite: $pass passed, $fail failed"
[ $fail = 0 ] || { tail -20 $T/wp.out; tail -20 $T/logs/error.log; }
[ $fail = 0 ]
