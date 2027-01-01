#!/usr/bin/env bash
# site-install through the provisioning helper (F9): as root in the devbox, a site with its
# own account gets an application's files written by that account, from an upload the
# account itself could never read (root opens it, the child drops to the account before
# it reads a byte) and from an https download fenced and verified. Refusals: a root-owned
# target, a symlink inside the archive, a wrong sha256, a private address without
# install_private, a plain http URL. Nothing is left behind after a refusal.
#   docker run --rm --init --user root -v "$PWD:$PWD" -w "$PWD" agensio-devbox tests/install.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
[ "$(id -u)" = 0 ] || { echo "install: needs root; skipped"; exit 0; }
T=$(mktemp -d /tmp/agensio-install.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; for u in t7 t6 t8; do pkill -9 -u $u 2>/dev/null; userdel $u 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/pub $T/certs; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
cp $ROOT/bench/certs/cert.pem $ROOT/bench/certs/key.pem $T/certs/; chown agensio:agensio $T/certs/key.pem; chmod 640 $T/certs/key.pem; chmod 644 $T/certs/cert.pem
tar czf $T/pub/wp.tgz -C $ROOT/tests wordpress
tar czf $T/pub/dot.tgz -C $ROOT/tests/wordpress .
( cd $T && ln -s /etc/passwd leak && tar czf $T/pub/evil.tgz leak && rm leak )
SHA=$(sha256sum $T/pub/wp.tgz | cut -c1-64)
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
pid_file = "$T/agensio.pid"
pools_run = "$T/run"
state_dir = "$T/state"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
sites_root = "$T/www"
install_ca = "$T/certs/cert.pem"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18297"]
root = "$T/www"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18298"]
root = "$T/pub"
tls = { cert = "$T/certs/cert.pem", key = "$T/certs/key.pem" }
CFG
start() { rm -f $T/run/control.sock; "$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 & for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2; }   # $T/run is root's here, so the account leaves its socket there at a stop
stop() { kill "$(cat $T/agensio.pid)" 2>/dev/null; sleep 0.3; }
start
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
check "the uploads directory belongs to the server, 0700, under the state directory" "agensio 700" "$(stat -c '%U %a' $T/state/uploads)"

# A site with its own account, made by the helper; then its files, written as that account.
out=$(ctl site-create --domain t7.test --app wordpress --root "$T/www/t7.test" --user t7 --https none --php-children 2 --listen-plain 127.0.0.1:18299 --yes --reason install)
check "site-create with a user: account and layout done by the helper" "yes t7 agensio 2750" "$(echo "$out" | grep -q '"ok":true' && echo yes) $(stat -c '%U %G %a' $T/www/t7.test)"
check "upload as root: stored, and unreadable by the site account" "0 no" "$(ctl upload wp.tgz $T/pub/wp.tgz > /dev/null; echo -n "$? "; su -s /bin/sh t7 -c "cat $T/state/uploads/wp.tgz" >/dev/null 2>&1 && echo yes || echo no)"
out=$(ctl site-install t7.test --file wp.tgz --yes --reason install); rc=$?
check "site-install from the upload succeeds through the helper" "0 wordpress" "$rc $(echo "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("unwrapped"))')"
check "every file belongs to t7 with the server's group and the layout's modes (0640 / 2750)" "t7 agensio 640 | t7 agensio 2750" "$(stat -c '%U %G %a' $T/www/t7.test/index.php) | $(stat -c '%U %G %a' $T/www/t7.test/wp-admin)"
check "wp-config.php from the archive is t7's alone (0600) and agensio -t agrees" "t7 agensio 600 yes true" "$(stat -c '%U %G %a' $T/www/t7.test/wp-config.php | tr -d '\n'; echo -n " "; grep -q "\"secured\":\[\"$T/www/t7.test/wp-config.php\"\]" <<< "$out" && echo -n yes; echo " $(ctl validate | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["ok"]).lower())')")"
check "site-copy onto wp-config.php keeps it 0600 and the configuration valid (the report's step 5)" "0 0600 t7 agensio 600 true" "$(ctl site-copy t7.test --from index.php --to wp-config.php --overwrite --yes --reason step5 > $T/out; echo -n "$? "; python3 -c 'import json; print(json.load(open("'$T'/out"))["mode"])' | tr -d '\n'; echo -n " "; stat -c '%U %G %a' $T/www/t7.test/wp-config.php | tr -d '\n'; echo " $(ctl validate | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["ok"]).lower())')")"
check "settings: site-update rewrites the pool through the helper; the pool file carries the limits; done says so" "0 512MB 64M 64M 120 yes yes" "$(ctl site-update t7.test --set memory_limit=512M --set max_body_size=64MB --set max_execution_time=120 --yes --reason limits > $T/out; echo -n "$? "; grep -o 'memory_limit\] = [^ ]*' /etc/php/*/fpm/pool.d/agensio-t7-*.conf | head -1 | cut -d' ' -f3 | tr -d '\n'; echo -n " $(grep -o 'upload_max_filesize\] = [^ ]*' /etc/php/*/fpm/pool.d/agensio-t7-*.conf | head -1 | cut -d' ' -f3) $(grep -o 'post_max_size\] = [^ ]*' /etc/php/*/fpm/pool.d/agensio-t7-*.conf | head -1 | cut -d' ' -f3) $(grep -o 'max_execution_time\] = [^ ]*' /etc/php/*/fpm/pool.d/agensio-t7-*.conf | head -1 | cut -d' ' -f3) "; grep -q '"done":\["site file .*written, agensio reloaded","php-fpm pool agensio-t7-[0-9a-f]\{8\} (PHP [0-9.]*) up before agensio switched ([0-9.]* s): ' $T/out && echo -n yes; echo " $(ctl settings t7.test | python3 -c 'import json,sys; d={x["key"]:x for x in json.load(sys.stdin)["settings"]}; print("yes" if d["memory_limit"]["current"]=="512MB" and d["memory_limit"]["source"]=="site" and d["children"]["source"]=="site" else d["memory_limit"])')")"
check "the server's account can read the installed files through the group" "yes" "$(su -s /bin/sh agensio -c "cat $T/www/t7.test/index.php" >/dev/null 2>&1 && echo yes)"
check "the audit log names the install with the sha256" "yes" "$(grep -q "sites/t7.test/install (install): installed .* (sha256 $SHA)" $T/logs/audit.log && echo yes)"
check "a plugin: create_path makes the missing directories as t7 with the layout's pattern, files inside" "0 t7 agensio 2750 t7 agensio 640" "$(ctl site-install t7.test --file wp.tgz --path wp-content/plugins/demo --create-path --yes --reason plugin > $T/out; echo -n "$? "; stat -c '%U %G %a' $T/www/t7.test/wp-content/plugins/demo | tr -d '\n'; echo -n " "; stat -c '%U %G %a' $T/www/t7.test/wp-content/plugins/demo/index.php)"
check "site-copy: the plugin's drop-in lands in wp-content as t7 with the layout's pattern" "0 t7 agensio 640 yes" "$(ctl site-copy t7.test --from wp-content/plugins/demo/index.php --to wp-content/dropin.php --yes --reason dropin > $T/out; echo -n "$? "; stat -c '%U %G %a' $T/www/t7.test/wp-content/dropin.php | tr -d '\n'; echo " $(cmp -s $T/www/t7.test/wp-content/plugins/demo/index.php $T/www/t7.test/wp-content/dropin.php && echo yes)")"
mkdir -p $T/www/t7.test/wp-content/other; chown agensio:agensio $T/www/t7.test/wp-content/other
check "site-copy: a destination directory owned by another account is refused, nothing written" "1 yes no" "$(ctl site-copy t7.test --from wp-content/dropin.php --to wp-content/other/db.php --yes --reason dropin > $T/out; echo -n "$? "; grep -q 'another account' $T/out && echo -n yes; echo " $([ -e $T/www/t7.test/wp-content/other/db.php ] && echo yes || echo no)")"
check "a component owned by another account is refused, nothing created below it" "1 yes no" "$(ctl site-install t7.test --file wp.tgz --path wp-content/other/x --create-path --yes --reason plugin > $T/out; echo -n "$? "; grep -q 'another account' $T/out && echo -n yes; echo " $([ -e $T/www/t7.test/wp-content/other/x ] && echo yes || echo no)")"
rm -rf $T/www/t7.test/*
check "an archive with a symlink is refused, the directory stays empty" "1 yes 0" "$(ctl upload evil.tgz $T/pub/evil.tgz > /dev/null; ctl site-install t7.test --file evil.tgz --yes --reason evil > $T/out; echo -n "$? "; grep -q 'symbolic link' $T/out && echo -n yes; echo " $(ls -A $T/www/t7.test | wc -l | tr -d ' ')")"
check "a tarball made with 'tar -C dir .' installs (its ./ root entry is nothing to create)" "0 $(find $ROOT/tests/wordpress -type f | wc -l | tr -d ' ')" "$(ctl upload dot.tgz $T/pub/dot.tgz > /dev/null; ctl site-install t7.test --file dot.tgz --yes --reason dot > /dev/null; echo -n "$? "; find $T/www/t7.test -type f | wc -l | tr -d ' ')"
rm -rf $T/www/t7.test/*

# Downloads: fenced by address unless install_private, verified by sha256, https only.
check "a download from a private address is fenced (install_private is off)" "1 yes 0" "$(ctl site-install t7.test --url https://127.0.0.1:18298/wp.tgz --yes --reason dl > $T/out; echo -n "$? "; grep -q 'private or local address' $T/out && echo -n yes; echo " $(ls -A $T/www/t7.test | wc -l | tr -d ' ')")"
check "a plain http URL is refused" "1" "$(ctl site-install t7.test --url http://127.0.0.1:18297/wp.tgz --yes --reason dl > /dev/null; echo $?)"
stop
sed -i 's#^install_ca = #install_private = true\ninstall_ca = #' $T/agensio.toml
start
check "with install_private and install_ca the site's account downloads over https and installs" "0 yes yes" "$(ctl site-install t7.test --url https://127.0.0.1:18298/wp.tgz --sha256 $SHA --yes --reason dl > $T/out; echo -n "$? "; grep -q "\"sha256\":\"$SHA\"" $T/out && echo -n yes; echo " $([ "$(stat -c %U $T/www/t7.test/index.php)" = t7 ] && echo yes)")"
check "the download was fetched by the site account (access log shows it, temp file gone)" "yes 0" "$(sleep 1.2; grep -q 'GET /wp.tgz' $T/logs/access.log && echo yes) $(ls -A $T/www/t7.test | grep -c agensio-download)"
rm -rf $T/www/t7.test/*
check "a wrong sha256 on a download is refused and leaves nothing" "1 yes 0" "$(ctl site-install t7.test --url https://127.0.0.1:18298/wp.tgz --sha256 $(printf 'a%.0s' $(seq 1 64)) --yes --reason dl > $T/out; echo -n "$? "; grep -q 'sha256 mismatch' $T/out && echo -n yes; echo " $(ls -A $T/www/t7.test | wc -l | tr -d ' ')")"
check "a URL that answers 404 is reported, nothing installed" "1 yes" "$(ctl site-install t7.test --url https://127.0.0.1:18298/nope.tgz --yes --reason dl > $T/out; echo -n "$? "; grep -q 'HTTP 404' $T/out && echo yes)"

# The account rule: a target owned by root is refused; one owned by the server's account runs as it.
mkdir -p $T/www/t6.test/web
ctl site-create --domain t6.test --app static --root "$T/www/t6.test/web" --no-user --https none --listen-plain 127.0.0.1:18299 --yes --reason t6 > /dev/null
check "a root-owned site directory is refused with the fix" "1 yes 0" "$(ctl site-install t6.test --file wp.tgz --yes --reason t6 > $T/out; echo -n "$? "; grep -q 'belongs to root' $T/out && echo -n yes; echo " $(ls -A $T/www/t6.test/web | wc -l | tr -d ' ')")"
chown agensio:agensio $T/www/t6.test/web
check "a target owned by the server's account installs as that account" "0 agensio" "$(ctl site-install t6.test --file wp.tgz --yes --reason t6 > /dev/null; echo -n "$? "; stat -c %U $T/www/t6.test/web/index.php)"
useradd -M -s /bin/sh t6login 2>/dev/null; mkdir -p $T/www/t5.test/web; chown t6login $T/www/t5.test/web
ctl site-create --domain t5.test --app static --root "$T/www/t5.test/web" --no-user --https none --listen-plain 127.0.0.1:18299 --yes --reason t5 > /dev/null
check "a target owned by a login account is refused (only site accounts and the server's)" "1 yes" "$(ctl site-install t5.test --file wp.tgz --yes --reason t5 > $T/out; echo -n "$? "; grep -q 'login shell' $T/out && echo yes)"
userdel t6login 2>/dev/null
# A Laravel Go release (docs/design-site-operations.md 28.6): its binary found, checked and hashed as the site's account,
# recorded as approved with the install, APP_KEY generated in Laravel's form; a release for another machine refused.
LGR=$T/pub/lg-release; mkdir -p $LGR/public/build; cp /bin/echo $LGR/app; chmod 755 $LGR/app; echo '{}' > $LGR/public/build/manifest.json
tar -C $LGR -czf $T/pub/lg.tgz .
ctl site-create --domain t8.test --app laravel-go --root $T/www/t8.test/app --user t8 --upstream http://127.0.0.1:18296 --https none --listen-plain 127.0.0.1:18299 --yes --reason lg > /dev/null
ctl upload lg.tgz $T/pub/lg.tgz > /dev/null
# What the person approving reads (the alpha.154 trial, F3): the install also makes the release's program the site's
# approved binary, which no line of the approval said.
OUT=$(curl -sS -o $T/out -w '%{http_code}' --unix-socket $CS -X POST -H 'Content-Type: application/json' -d '{"file":"lg.tgz","confirm":true,"reason":"lg"}' http://control/v1/sites/t8.test/install)
check "a release's install waits saying its program becomes the site's approved binary, run by tasks and units without another code; the preview says it too" "202 yes yes" \
  "$OUT $(python3 -c "import json; d = json.load(open('$T/out')); print('yes' if any('approved binary' in r and \"app, else the release's only program\" in r and 'with several and no app, none' in r and 'without another code' in r for r in d['needs_approval']) else d['needs_approval'])") $(python3 -c "import json; d = json.load(open('$T/out')); print('yes' if 'becomes the site\'s approved binary' in d['preview'] and 'names its SHA-256' in d['preview'] else d['preview'])")"
"$BIN" ctl approve --reject "$(python3 -c "import json; print(json.load(open('$T/out'))['id'])")" --socket $CS > /dev/null
ctl site-install t8.test --file lg.tgz --yes --reason lg > $T/out; rc=$?
LGSHA=$(sha256sum /bin/echo | cut -d' ' -f1)
check "a Laravel Go release: installed as t8, its binary found (app), hashed, made the site's approved one; storage/ made; APP_KEY generated" "0 app $LGSHA True True yes yes" \
  "$rc $(python3 -c "import json; d = json.load(open('$T/out')); f = d['facts']; print(f['entry_guess'], f['binary']['sha256'], f['frontend_built'], f['storage_created'])") $(python3 -c "import json; print('yes' if json.load(open('$T/state/.server/approved-binaries'))['t8.test']['sha256'] == '$LGSHA' else 'no')") $(grep -qE '^APP_KEY="?base64:[A-Za-z0-9+/]{43}="?$' $T/env/t8.test.env 2>/dev/null && echo yes || echo no)"
ctl site-update t8.test --entry app --yes --reason lg > /dev/null
OUT=$(curl -sS -o $T/out -w '%{http_code}' --unix-socket $CS -X POST -H 'Content-Type: application/json' -d '{"task":"migrate_status","confirm":true,"reason":"lg"}' http://control/v1/sites/t8.test/task)
check "its first task runs at once: the install's approval covers the binary it put there" "200 migrate:status --no-interaction" "$OUT $(python3 -c "import json; print(json.load(open('$T/out'))['output'].strip())")"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' > $LGR/app; head -c 2000 /dev/zero >> $LGR/app; chmod 755 $LGR/app
[ "$(uname -m)" = aarch64 ] && printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' | dd of=$LGR/app conv=notrunc 2>/dev/null
tar -C $LGR -czf $T/pub/lg-arm.tgz .; ctl upload lg-arm.tgz $T/pub/lg-arm.tgz > /dev/null
rm -rf $T/www/t8.test/app; mkdir -p $T/www/t8.test/app; chown t8:agensio $T/www/t8.test/app; chmod 2750 $T/www/t8.test/app
check "a release built for another machine is refused with the build line, nothing installed" "1 yes yes 0" "$(ctl site-install t8.test --file lg-arm.tgz --yes --reason lg > $T/out; echo -n "$? "; grep -q 'built for ' $T/out && echo -n yes; echo -n ' '; grep -q 'GOARCH=' $T/out && echo -n yes; echo " $(ls -A $T/www/t8.test/app | wc -l | tr -d ' ')")"
# uploads/ stands in the server's own account's folder, and root opens an upload there (docs/security-findings.md L6):
# with a link in its place that account could have an archive only root may read unpacked into a site.
mkdir $T/private; cp $T/pub/wp.tgz $T/private/secret.tgz; chmod 600 $T/private/secret.tgz
su -s /bin/sh agensio -c "mv $T/state/uploads $T/state/uploads.real && ln -s $T/private $T/state/uploads"
check "a link in place of uploads/: an archive behind it is not opened as root, nothing installed" "1 yes no" "$(ctl site-install t7.test --file secret.tgz --path wp-content/plugins/secret --create-path --yes --reason link > $T/out; echo -n "$? "; grep -q "state/uploads: a symbolic link or not a directory" $T/out && echo -n yes; echo " $([ -e $T/www/t7.test/wp-content/plugins/secret/wordpress ] || [ -e $T/www/t7.test/wp-content/plugins/secret/index.php ] && echo yes || echo no)")"
su -s /bin/sh agensio -c "rm $T/state/uploads && mv $T/state/uploads.real $T/state/uploads"
check "uploads-delete works and every upload action is audited" "0 yes yes" "$(ctl uploads-delete wp.tgz --yes --reason done > /dev/null; echo -n "$? "; grep -q 'uploads/wp.tgz: stored' $T/logs/audit.log && echo -n yes; echo " $(grep -q 'uploads/wp.tgz/delete (done): deleted' $T/logs/audit.log && echo yes)")"
check "the helper process is still a single root child holding one socket" "root 1" "$(HP=$(pgrep -P $(cat $T/agensio.pid) | head -1); ps -o user= -p $HP | tr -d ' ') $(ls -l /proc/$(pgrep -P $(cat $T/agensio.pid) | head -1)/fd | grep -c 'socket:')"
echo "install: $pass passed, $fail failed"
[ $fail = 0 ] || { echo "--- error.log"; cat $T/logs/error.log; echo "--- audit"; cat $T/logs/audit.log; echo "--- last out"; cat $T/out 2>/dev/null; }
[ $fail = 0 ]
