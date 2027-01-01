#!/usr/bin/env bash
# The provisioning helper (F8): started as root with [control] provision = true (the
# default), one `site-create` with a site user creates the account, lays out the
# directories, writes the site, hands it its log and writes the php-fpm pool, with no
# terminal step. The helper's refusals are checked too: another site's directory, a
# symlink on the way, a system account name. Root only (devbox):
#   docker run --rm --init --user root --sysctl net.ipv4.ip_unprivileged_port_start=1024 -v "$PWD:$PWD" -w "$PWD" agensio-devbox tests/provision.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
[ "$(id -u)" = 0 ] || { echo "provision: needs root; skipped"; exit 0; }
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1); [ -n "$FPM" ] || { echo "provision: no php-fpm; skipped"; exit 0; }
PHPV=$(basename "$FPM" | sed 's/php-fpm//')
T=$(mktemp -d /tmp/agensio-provision.XXXXXX); chmod 755 "$T"
ROOTD=$(mktemp -d /srv/agensio-rootd.XXXXXX); chmod 755 "$ROOTD"   # a folder of site files that root alone can change (configuration.md 11)
POOLD=$T/pool.d   # the version's pool directory, root's [php.runtimes] (docs/configuration.md 7b)
P9() { ls $POOLD/agensio-t9-*.conf; }   # a pool per site: agensio-<user>-<8 hex of the domain>
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; for f in $T/fpm.pid $T/fpm99.pid; do [ -f $f ] && kill "$(cat $f)" 2>/dev/null; done; for u in t9 t8 t7 t6 t5 boss misc owns odd late; do userdel $u 2>/dev/null; done; rm -rf "$T" "$ROOTD"; }
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $POOLD $T/pool99.d; chown agensio:agensio $T/sites.d $T/state; chmod 751 $T/state
echo served > $T/www/served.html   # a file the hand-written sites below answer with (their root has no index)
# The log directory as packaged (docs/configuration.md 8c): root's with the server's group, so the server's
# account can replace nothing root or logrotate opens there; its sites/ the start makes, the server's.
chown root:agensio $T/logs; chmod 750 $T/logs
# Each version's php-fpm runs before any site has a pool there, as a distribution's does with its www
# pool: the helper tests a version's configuration and reloads its master itself (SIGUSR2 through the pid
# file php-fpm.conf names: these masters have no systemd unit; docs/design-php-versions.md 6.1).
# A second version standing in for 8.5 (docs/design-php-versions.md 12): the same binary, its own files.
fpmconf() {  # FILE PIDFILE POOLDIR PLACEHOLDER-SOCKET
  printf '[global]\npid = %s\nerror_log = %s.log\n[placeholder]\nuser = nobody\ngroup = nogroup\nlisten = %s\npm = ondemand\npm.max_children = 1\ninclude = %s/agensio-*.conf\n' "$2" "$1" "$4" "$3" > "$1"
}
fpmconf $T/fpm.conf $T/fpm.pid $POOLD $T/run/placeholder.sock
fpmconf $T/fpm99.conf $T/fpm99.pid $T/pool99.d $T/run/placeholder99.sock
fpm_start() {  # CONF PIDFILE: a master, started and listening (its notes in CONF.start)
  $FPM -y "$1" -D 2> "$1.start"; for _ in $(seq 1 50); do [ -s "$2" ] && break; sleep 0.1; done; sleep 0.2
}
fpm_restart() { local p; p=$(cat "$2" 2>/dev/null); [ -n "$p" ] && kill "$p" 2>/dev/null; for _ in $(seq 1 50); do [ -n "$p" ] && kill -0 "$p" 2>/dev/null || break; sleep 0.1; done; rm -f "$2"; fpm_start "$1" "$2"; }
fpm_start $T/fpm.conf $T/fpm.pid
fpm_start $T/fpm99.conf $T/fpm99.pid
# access_log_keep_days (docs/configuration.md 8b, security row 58): a hand-written site without a user,
# its log in sites/ (which the start makes, as the server's) created by the start as root and handed over
# on its descriptor (8c: before 0.1.0-alpha.129 it stayed root's and every reload after the start was
# refused); its rotations planted after the start as logrotate leaves them, the server account's; one
# past the site's days, one within. The helper deletes as root (row 58), which the server's own account
# could do here too.
printf '[[site]]\nserver_name = ["keep.test"]\nlisten = ["127.0.0.1:18199"]\nroot = "%s/www"\naccess_log = "%s/logs/sites/keep.test.log"\naccess_log_keep_days = 3\n' "$T" "$T" > $T/sites.d/keep.test.toml
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml", "$ROOTD/*.toml"]
[server]
workers = 1
user = "agensio"
protocols = ["h2c", "h2", "h1"]
pid_file = "$T/agensio.pid"
pools_run = "$T/run"
state_dir = "$T/state"
php_version = "$PHPV"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
sites_root = "$T/www"
[php.runtimes."$PHPV"]
fpm = "$FPM"
conf = "$T/fpm.conf"
pools = "$POOLD"
[php.runtimes."9.9"]
fpm = "$FPM"
conf = "$T/fpm99.conf"
pools = "$T/pool99.d"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18197"]
root = "$T/www"
CFG
AGENSIO_LOG_EXPIRE_SECONDS=3 "$BIN" -c $T/agensio.toml > $T/server.out 2>&1 & for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
for d in 5 1; do  # keep.test's rotations, before the first expiry
  printf 'keep.test:18199 203.0.113.7 - - [%s] "GET / HTTP/1.1" 200 5 "-" "planted"\n' \
    "$(python3 -c "import time; print(time.strftime('%d/%b/%Y:%H:%M:%S %z', time.localtime(time.time() - $d * 86400)))")" > $T/logs/sites/keep.test.log.$((d == 5 ? 2 : 1))
done
chown agensio:agensio $T/logs/sites/keep.test.log.*; chmod 640 $T/logs/sites/keep.test.log.*
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $T/run/control.sock   # a gated command is approved with a fresh approver's code
check "the helper started before the privilege drop, the server runs as agensio" "yes agensio" "$(grep -q 'provisioning helper started' $T/logs/error.log && echo yes) $(ps -o user= -p $(cat $T/agensio.pid) | tr -d ' ')"
check "the packaged layout (8c): the log directory root's; sites/ made by the start as the server's, 0750; the server's three files and the no-user site's log handed over on their descriptors, agensio:agensio 0640" \
  "root agensio 750 | agensio agensio 750 | agensio agensio 640 agensio agensio 640 agensio agensio 640 | agensio agensio 640" \
  "$(stat -c '%U %G %a' $T/logs) | $(stat -c '%U %G %a' $T/logs/sites) | $(stat -c '%U %G %a' $T/logs/access.log) $(stat -c '%U %G %a' $T/logs/error.log) $(stat -c '%U %G %a' $T/logs/audit.log) | $(stat -c '%U %G %a' $T/logs/sites/keep.test.log)"
HP=$(pgrep -P $(cat $T/agensio.pid) | head -1)
sleep 3.5  # the first log expiry (AGENSIO_LOG_EXPIRE_SECONDS=3)
check "access_log_keep_days: the root helper deletes the rotated file past the site's days; the newer one stays" "gone kept 1" \
  "$([ -e $T/logs/sites/keep.test.log.2 ] && echo there || echo gone) $(grep -q planted $T/logs/sites/keep.test.log.1 && echo kept) $(grep -c 'access_log_keep_days: 1 rotated access log file(s) past their site.s days removed: .*/keep.test.log.2$' $T/logs/error.log)"
check "the helper is a root child of the server holding one socket and no listener" "root 1 devnull" "$(ps -o user= -p $HP | tr -d ' ') $(ls -l /proc/$HP/fd | grep -c 'socket:') $(readlink /proc/$HP/fd/0 | grep -q null && echo devnull)"

# One call: account, layout, site, log, pool.
out=$(gated "$BIN" ctl site-create --domain t9.test --app php --root "$T/www/t9.test/web" --user t9 --https none --php-children 2 --listen-plain 127.0.0.1:18198 --yes --reason provision --socket $T/run/control.sock); rc=$?
check "site-create succeeds in one call with no command handed back" "0 yes no" "$rc $(echo "$out" | grep -q '"ok":true' && echo yes) $(echo "$out" | grep -q 'useradd' && echo yes || echo no)"
check "done lists the account, the layout, the log and the pool" "yes yes yes yes" "$(echo "$out" | grep -q 'missing_account: account_add t9' && echo yes) $(echo "$out" | grep -q 'root_missing: site_layout' && echo yes) $(echo "$out" | grep -q 'readable by t9' && echo yes) $(echo "$out" | grep -q 'php-fpm pool' && echo yes)"
check "the log hand-over under done was verified on disk, and the server logged no 'cannot chown' for it" "agensio t9 640 0" "$(stat -c '%U %G %a' $T/logs/sites/t9.test.log) $(grep -c 'cannot chown .*t9.test.log' $T/logs/error.log)"
check "the reload that brought t9 up succeeded with keep.test's log, which the start made as root, handed over (8c); keep.test still answers" "0 200" \
  "$(grep -c 'cannot open log file' $T/logs/error.log) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: keep.test' http://127.0.0.1:18199/served.html)"
check "the account is a site account: system, nologin, home in the state directory" "/usr/sbin/nologin $T/state/t9" "$(getent passwd t9 | cut -d: -f7) $(getent passwd t9 | cut -d: -f6)"
check "the layout is t9:agensio 2750 from the domain directory down" "t9 agensio 2750 | t9 agensio 2750" "$(stat -c '%U %G %a' $T/www/t9.test) | $(stat -c '%U %G %a' $T/www/t9.test/web)"
check "the pool file was written by the helper with the server's group, one per site, tested by its php-fpm" "yes 1" "$(grep -q '^listen.group = agensio' $(P9) && echo yes) $(ls $POOLD | grep -c '^agensio-t9-[0-9a-f]\{8\}\.conf$')"
check "next steps no longer name agensio pools" "no" "$(echo "$out" | grep -q '"agensio pools"' && echo yes || echo no)"
check "the helper reloaded $PHPV's running master itself, and t9's socket was up before the answer" "yes" "$([ -S $T/run/agensio-t9-*-$PHPV.sock ] && echo "$out" | grep -q 'up before agensio switched' && echo yes)"
printf '<?php echo "as=", posix_getpwuid(posix_geteuid())["name"];' > $T/www/t9.test/web/index.php; chown t9:agensio $T/www/t9.test/web/index.php; chmod 640 $T/www/t9.test/web/index.php
check "PHP runs as t9 through the pool the helper wrote" "as=t9" "$(curl -sS -H 'Host: t9.test' http://127.0.0.1:18198/index.php)"
# The PHP versions through the helper (docs/configuration.md 7b): as root, php-fpm's configuration test
# runs, and its process_control_timeout says whether a reload cuts requests in flight.
check "php: through the helper the configuration test runs as root, and the reload's cost is read from it" "True 0s True" \
  "$(curl -sS --unix-socket $T/run/control.sock http://control/v1/php | python3 -c 'import json,sys; d=json.load(sys.stdin); r=[x for x in d["runtimes"] if x["version"] == "8.4"][0]; print(r.get("config_test", {}).get("ok"), r.get("process_control_timeout"), r.get("reload_cuts_requests"))')"
# A file upload through the generated pool (2026-09-20 report): the body limit accepting a
# body is not the upload working. PHP must land the file in the pool's private tmp, inside
# open_basedir, and the response after a large multipart body must arrive complete.
cat > $T/www/t9.test/web/upload.php <<'PHP'
<?php
$f = $_FILES['f'] ?? null;
echo json_encode(['error' => $f['error'] ?? 'none', 'size' => $f ? filesize($f['tmp_name']) : 0, 'tmp' => $f['tmp_name'] ?? '',
                  'upload_tmp_dir' => ini_get('upload_tmp_dir'), 'sys' => sys_get_temp_dir(), 'open_basedir' => ini_get('open_basedir'),
                  'moved' => $f ? move_uploaded_file($f['tmp_name'], __DIR__ . '/moved.bin') : false]), "\n";
echo str_repeat('x', 300000);
PHP
chown t9:agensio $T/www/t9.test/web/upload.php; chmod 640 $T/www/t9.test/web/upload.php
head -c 102400 /dev/urandom > $T/small.bin; head -c 1572864 /dev/urandom > $T/large.bin
upl() { curl -sS -o $T/upl.out -w '%{http_code} %{size_download}' -H 'Host: t9.test' -F "f=@$1" http://127.0.0.1:18198/upload.php; }
upl_report() {  # "<code> <complete?> <error> <size> <tmp ok?> <moved?>" from the last upl
  local r=$1 code size; code=${r%% *}; size=${r##* }
  local want=$(( $(head -1 $T/upl.out | wc -c) + 300000 ))
  printf '%s %s ' "$code" "$([ "$size" = "$want" ] && echo yes || echo "short:$size/$want")"
  head -1 $T/upl.out | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
    print(d["error"], d["size"], "yes" if d["tmp"].startswith("'$T'/state/t9/php/t9.test/tmp/") and d["upload_tmp_dir"]=="'$T'/state/t9/php/t9.test/tmp" and "'$T'/state/t9/php/t9.test/tmp" in d["open_basedir"] else d, "yes" if d["moved"] else "no", end="")
except Exception as e:
    print("unparsable:", sys.stdin.read()[:120], end="")'
}
check "upload: a 100 KB file (in-memory body) lands in PHP's private tmp inside open_basedir, moved into the site; response complete" "200 yes 0 102400 yes yes" "$(upl_report "$(upl $T/small.bin)")"
check "upload: 1.5 MB is refused up front while the site's limit is the server's 1 MB" "413" "$(upl $T/large.bin | cut -d' ' -f1)"
out=$(gated "$BIN" ctl site-update t9.test --set max_body_size=4MB --yes --reason uploads --socket $T/run/control.sock); sleep 0.3  # the helper reloaded the master
check "upload: after site-update max_body_size the pool carries 4M and a 1.5 MB file (spilled body) arrives intact, response complete" "yes 200 yes 0 1572864 yes yes" "$(grep -q 'upload_max_filesize\] = 4M' $(P9) && echo -n "yes "; upl_report "$(upl $T/large.bin)")"
check "upload: the same 1.5 MB upload again (php-fpm warm) and a 600 KB one" "200 0 1572864 | 200 0 614400" "$(r=$(upl $T/large.bin); echo -n "${r%% *} "; head -1 $T/upl.out | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["error"], d["size"], end="")' 2>/dev/null; head -c 614400 /dev/urandom > $T/mid.bin; r=$(upl $T/mid.bin); echo -n " | ${r%% *} "; head -1 $T/upl.out | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["error"], d["size"], end="")' 2>/dev/null)"
check "upload: the moved file is byte-identical to what was sent last" "yes" "$(cmp -s $T/mid.bin $T/www/t9.test/web/moved.bin && echo yes)"
check "upload: PHP's tmp is 2750 t9:agensio, so a moved upload carries the server's group and is served (2026-09-20 report)" "t9 agensio 2750 | agensio | 200 614400" "$(stat -c '%U %G %a' $T/state/t9/php/t9.test/tmp) | $(stat -c %G $T/www/t9.test/web/moved.bin) | $(curl -sS -o /dev/null -w '%{http_code} %{size_download}' -H 'Host: t9.test' http://127.0.0.1:18198/moved.bin)"
# The same on the wordpress and drupal presets, each with its own user and pool.
for pair in "t7 wordpress" "t6 drupal"; do set -- $pair; u=$1; app=$2
  gated "$BIN" ctl site-create --domain $u.test --app $app --root "$T/www/$u.test" --user $u --https none --php-children 2 --listen-plain 127.0.0.1:18198 --yes --reason upload --socket $T/run/control.sock > /dev/null
  cp $T/www/t9.test/web/upload.php $T/www/$u.test/upload.php; chown $u:agensio $T/www/$u.test/upload.php; chmod 640 $T/www/$u.test/upload.php
  gated "$BIN" ctl site-update $u.test --set max_body_size=4MB --yes --reason uploads --socket $T/run/control.sock > /dev/null
done
sleep 0.3
# Idle cost (2026-09-21, a live host: 8 resident children per idle site): generated pools are
# ondemand, so a pool that has not seen a request has no child; a static pool is named by
# health with what it keeps, measured from /proc.
check "pools: generated pools are ondemand with a 60 s child idle timeout; a pool without a request has no PHP process" "3 3 0" "$(grep -l '^pm = ondemand' $POOLD/agensio-t9-*.conf $POOLD/agensio-t7-*.conf $POOLD/agensio-t6-*.conf | wc -l | tr -d ' ') $(grep -l '^pm.process_idle_timeout = 60s' $POOLD/agensio-t*.conf | wc -l | tr -d ' ') $(pgrep -c -f 'php-fpm: pool agensio-t7' || true)"
check "health: no resident finding for ondemand pools" "0" "$(curl -sS --unix-socket $T/run/control.sock http://control/v1/health | grep -o '"code":"php_pool_resident"' | wc -l | tr -d ' ')"
gated "$BIN" ctl site-update t9.test --set pm=static --yes --reason resident --socket $T/run/control.sock > /dev/null; sleep 0.8  # reloaded by the helper: the static children start
check "health: a static pool is named with its resident processes and memory (from /proc), the fix is pm=ondemand; the ondemand pools are not" "yes 2 yes no" "$(curl -sS --unix-socket $T/run/control.sock http://control/v1/health | python3 -c '
import json,sys,re
f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="php_pool_resident"]
t9=[x for x in f if x.get("site")=="t9.test"]
print("yes" if len(t9)==1 and "pm = static: all 2 PHP processes" in t9[0]["message"] else t9, end=" ")
m=re.search(r"now (\d+) processes, (\d+) MB RSS, (\d+) MB private", t9[0]["message"]) if t9 else None
print(m.group(1) if m else "-", "yes" if m and int(m.group(2))>0 and "--set pm=ondemand" in t9[0]["fix"] else "no", "yes" if any(x.get("site") in ("t7.test","t6.test") for x in f) else "no")')"
gated "$BIN" ctl site-update t9.test --set pm=ondemand --yes --reason resident --socket $T/run/control.sock > /dev/null; sleep 0.3
# The pool file on disk is what php-fpm runs (2026-09-23 live report: after the ondemand default
# arrived, two pools still static on disk held 681 MB and health said nothing, because it judged
# the configuration). t9's file goes back to static behind the configuration's back.
sed -i 's/^pm = ondemand$/pm = static/' $(P9)
fpm_restart $T/fpm.conf $T/fpm.pid; sleep 0.5
check "health: a pool still static on disk while the configuration says ondemand is a warning naming both, with its resident processes; the fix is agensio pools" "warn yes 2 yes" "$(curl -sS --unix-socket $T/run/control.sock http://control/v1/health | python3 -c '
import json,sys,re
f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="php_pool_resident" and x.get("site")=="t9.test"]
m=re.search(r"now (\d+) processes", f[0]["message"]) if f else None
print(f[0]["severity"] if f else "-", "yes" if f and "pm = static on disk (the configuration says ondemand; agensio pools has not run): all 2 PHP processes" in f[0]["message"] else f, m.group(1) if m else "-", "yes" if f and f[0]["fix"].startswith("run agensio pools, then reload php-fpm") else "no")')"
"$BIN" pools -c $T/agensio.toml > /dev/null 2>&1 || true
check "health: after agensio pools the file says ondemand again and the finding is gone" "ondemand 0" "$(grep '^pm = ' $(P9) | cut -d' ' -f3) $(curl -sS --unix-socket $T/run/control.sock http://control/v1/health | grep -o '"code":"php_pool_resident"' | wc -l | tr -d ' ')"
fpm_restart $T/fpm.conf $T/fpm.pid  # agensio pools reloads nothing: it prints the line
for pair in "t7 wordpress" "t6 drupal"; do set -- $pair; u=$1; app=$2
  # The same upload over HTTP/2 (prior knowledge): DATA frames to the pool's tmp, then served.
  check "upload over HTTP/2 ($app preset, user $u): a 600 KB multipart body reaches PHP and the file is served" "200 0 614400 | 200 614400" "$(r=$(curl -sS --http2-prior-knowledge -o $T/upl.out -w '%{http_code}' -H "Host: $u.test" -F "f=@$T/mid.bin" http://127.0.0.1:18198/upload.php); echo -n "$r "; head -1 $T/upl.out | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["error"], d["size"], end="")' 2>/dev/null; echo -n " | "; curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_code} %{size_download}' -H "Host: $u.test" http://127.0.0.1:18198/moved.bin)"
  check "upload ($app preset, user $u): the moved upload has the server's group and is served" "200 0 614400 | agensio | 200 614400" "$(r=$(curl -sS -o $T/upl.out -w '%{http_code}' -H "Host: $u.test" -F "f=@$T/mid.bin" http://127.0.0.1:18198/upload.php); echo -n "$r "; head -1 $T/upl.out | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["error"], d["size"], end="")' 2>/dev/null; echo -n " | $(stat -c %G $T/www/$u.test/moved.bin 2>/dev/null) | "; curl -sS -o /dev/null -w '%{http_code} %{size_download}' -H "Host: $u.test" http://127.0.0.1:18198/moved.bin)"
done
check "health: a file under a root the server cannot read is an error finding naming it; fixed, it is gone" "files_unreadable yes 0" "$(chgrp t9 $T/www/t9.test/web/moved.bin; chmod 0640 $T/www/t9.test/web/moved.bin; h=$(gated "$BIN" ctl health --socket $T/run/control.sock); echo -n "$(echo "$h" | grep -o '"code":"files_unreadable"' | head -1 | cut -d'"' -f4) "; echo "$h" | grep -q "moved.bin (t9:t9 0640)" && echo -n yes; chgrp agensio $T/www/t9.test/web/moved.bin; echo " $(gated "$BIN" ctl health --socket $T/run/control.sock | grep -c files_unreadable)")"
check "health: the remedy follows the defect: chgrp for a wrong group, chmod g+r for a right group with no group read" "chgrp chmod" "$(chgrp t9 $T/www/t9.test/web/moved.bin; chmod 0640 $T/www/t9.test/web/moved.bin; gated "$BIN" ctl health --socket $T/run/control.sock | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="files_unreadable"][0]["fix"]; print("chgrp" if f.startswith("give them the server\x27s group: ") and "chgrp -R agensio" in f and "chmod" not in f else f, end="")'; chgrp agensio $T/www/t9.test/web/moved.bin; chmod 0600 $T/www/t9.test/web/moved.bin; echo -n " "; gated "$BIN" ctl health --socket $T/run/control.sock | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="files_unreadable"][0]["fix"]; print("chmod" if f.startswith("the group is right, the mode is not: ") and "chmod -R g+r" in f and "chgrp" not in f else f, end="")'; chmod 0640 $T/www/t9.test/web/moved.bin)"
# Root pastes the line health prints, and a site's account chooses the names in it (docs/security-findings.md K12): a folder
# named like the end of one command and the start of another is one word of it, and a link put there afterwards is not followed.
ODD="$T/www/t9.test/web/a; touch planted; echo 'b'"; mkdir -p $T/paste $T/apart; echo x > $T/apart/file; chgrp root $T/apart/file; chmod 640 $T/apart/file
install -d -o t9 -g agensio -m 750 "$ODD"; echo x > "$ODD/page.html"; chown t9:t9 "$ODD/page.html"; chmod 640 "$ODD/page.html"
odd_fix=$("$BIN" ctl health --socket $T/run/control.sock | python3 -c 'import json,sys; print([x for x in json.load(sys.stdin)["findings"] if x["code"]=="files_unreadable"][0]["fix"].split("group: ",1)[-1].split(" (uploads made",1)[0])')
(cd $T/paste && sh -c "$odd_fix") > $T/paste.out 2>&1; ran="$? $(stat -c %G "$ODD/page.html") $(ls $T/paste | wc -l)"
mv "$ODD" $T/www/t9.test/away; ln -s $T/apart "$ODD"; (cd $T/paste && sh -c "$odd_fix") > /dev/null 2>&1
check "health: a folder named like a command is a name in the line it prints, which does its work; run again over a link, it changes nothing behind it" \
  "0 agensio 0 root" "$ran $(stat -c %G $T/apart/file)"
rm -f "$ODD"; rm -f $T/www/t9.test/away/page.html; rmdir $T/www/t9.test/away
check "pools: a tmp directory of the wrong mode and group (0700 user:user) is repaired by agensio pools" "yes t9 agensio 2750" "$(chown t9:t9 $T/state/t9/php/t9.test/tmp; chmod 0700 $T/state/t9/php/t9.test/tmp; "$BIN" pools -c $T/agensio.toml 2>/dev/null | grep -q 'repaired .*state/t9/php/t9.test/tmp to 2750' && echo -n yes; echo " $(stat -c '%U %G %a' $T/state/t9/php/t9.test/tmp)")"
check "health: a missing PHP private directory is an error finding with the fix; restored, it is gone" "php_tmp_missing 0" "$(mv $T/state/t9 $T/state/t9.away; gated "$BIN" ctl health --socket $T/run/control.sock | grep -o '"code":"php_tmp_missing"' | head -1 | cut -d'"' -f4 | tr -d '\n'; mv $T/state/t9.away $T/state/t9; echo " $(gated "$BIN" ctl health --socket $T/run/control.sock | grep -c php_tmp)")"
sleep 1.3
check "the site's log is readable by t9 without a restart" "agensio t9 640" "$(stat -c '%U %G %a' $T/logs/sites/t9.test.log)"
h=$(gated "$BIN" ctl health --socket $T/run/control.sock)
# The devbox's php-fpm loads no dom, gd, SimpleXML or xml, which Drupal requires (docs/configuration.md 7b):
# t6's one error, naming them; nothing else is an error.
check "health: the Drupal site's missing required extensions are its error, naming them; no other error and no log finding" "yes yes 0 no" \
  "$(echo "$h" | grep -q '"ok":' && echo -n yes) $(echo "$h" | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="php_extensions_missing" and x["severity"]=="error"]; print("yes" if len(f)==1 and f[0]["site"]=="t6.test" and all(e in f[0]["message"] for e in ("dom", "gd", "simplexml", "xml")) else f)') $(echo "$h" | python3 -c 'import json,sys; print(len([x for x in json.load(sys.stdin)["findings"] if x["severity"]=="error" and x["code"]!="php_extensions_missing"]))') $(echo "$h" | grep -q log_not_readable && echo yes || echo no)"
# A credential an update loosened (2026-10-22): `cp .env.example .env` leaves it 0644, readable by the
# server's group. Before, the next reload (any site's change) set t9 aside, though stopping the site
# made the file no more private; now the reload keeps t9 serving and the helper, as t9, gives the file
# the installer's 0600, saying so in the error and audit logs. One t9 cannot change (root's) stays as
# it is, the site serving, and health names it as an error.
printf 'APP_KEY=x\n' > $T/www/t9.test/web/.env; chown t9:agensio $T/www/t9.test/web/.env; chmod 0644 $T/www/t9.test/web/.env
check "a credential an update left readable: the next reload keeps the site serving and the helper makes it 0600 as t9, in both logs" "200 t9 600 yes yes" \
  "$(gated "$BIN" ctl reload --yes --reason loosened --socket $T/run/control.sock > /dev/null 2>&1; curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t9.test' http://127.0.0.1:18198/index.php) $(stat -c '%U %a' $T/www/t9.test/web/.env) $(grep -q "tightened $T/www/t9.test/web/.env" $T/logs/error.log && echo yes) $(grep -q "tightened $T/www/t9.test/web/.env" $T/logs/audit.log && echo yes)"
chown root:agensio $T/www/t9.test/web/.env; chmod 0644 $T/www/t9.test/web/.env
check "a credential the site's account cannot change: the site keeps serving, health names it as an error with the fix" "200 error yes" \
  "$(gated "$BIN" ctl reload --yes --reason loosened --socket $T/run/control.sock > /dev/null 2>&1; curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t9.test' http://127.0.0.1:18198/index.php) $(gated "$BIN" ctl health --socket $T/run/control.sock | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="credential_exposed" and x.get("site")=="t9.test"]; print(f[0]["severity"], "yes" if f and "chmod 600" in f[0]["fix"] else "no") if f else print("none")')"
rm -f $T/www/t9.test/web/.env
gated "$BIN" ctl reload --yes --reason loosened --socket $T/run/control.sock > /dev/null 2>&1
check "every helper action is in the audit log" "yes yes yes" "$(grep -q 'provisioned missing_account' $T/logs/audit.log && echo yes) $(grep -q 'provisioned root_missing' $T/logs/audit.log && echo yes) $(grep -q 'sites (provision): created' $T/logs/audit.log && echo yes)"

# A managed site's users through the helper (2026-10-09, design section 25, step 4b): root's file,
# the server's group, 0640 in a 0750 directory; a symlink in its place refused; the listing and the
# audit log without a hash or a password.
out=$(gated "$BIN" ctl site-auth-user-set t9.test anna --generate --note 'Anna' --yes --reason auth --socket $T/run/control.sock)
check "site-auth-user-set through the helper: root:agensio 0640 in root:agensio 0750, the password answered once" "yes root agensio 640 root agensio 750 yes" \
  "$(echo "$out" | grep -q '"action":"created"' && echo yes) $(stat -c '%U %G %a' $T/auth/t9.test.users) $(stat -c '%U %G %a' $T/auth) $(echo "$out" | grep -qE '"password":"[a-km-np-z2-9]{4}-' && echo yes)"
mv $T/auth/t9.test.users $T/auth/kept; ln -s /etc/shadow $T/auth/t9.test.users; sum=$(sha256sum /etc/shadow)
out=$(gated "$BIN" ctl site-auth-user-set t9.test bob --generate --yes --reason auth --socket $T/run/control.sock)
check "a symlink in the file's place is refused by the helper; /etc/shadow untouched" "yes yes" "$(echo "$out" | grep -q 'symlink' && echo yes) $([ "$(sha256sum /etc/shadow)" = "$sum" ] && echo yes)"
rm $T/auth/t9.test.users; mv $T/auth/kept $T/auth/t9.test.users
out=$(gated "$BIN" ctl site-auth-users t9.test --socket $T/run/control.sock)
check "site-auth-users through the helper: the name and method, no hash" "yes no" "$(echo "$out" | grep -q '"name":"anna","method":"yescrypt"' && echo yes) $(echo "$out" | grep -q '\$y\$' && echo yes || echo no)"
out=$(gated "$BIN" ctl site-auth-user-set '*' eve --generate --yes --reason auth --socket $T/run/control.sock)
check "a hand-written site is refused; the audit log names the change and holds no hash" "yes yes 0" \
  "$(echo "$out" | grep -q 'not managed' && echo yes) $(grep -q 'auth-users.*anna: created with a generated password' $T/logs/audit.log && echo yes) $(grep -c '\$y\$' $T/logs/audit.log)"

# A site's PHP version switched without downtime (docs/configuration.md 7b, docs/design-php-versions.md 6.1).
# First refused: neither php-fpm.conf sets process_control_timeout, so the reloads would cut requests in
# flight; nothing changes and the answer gives the line and cut_requests.
CS=$T/run/control.sock
printf '<?php echo posix_getppid();' > $T/www/t9.test/web/who.php; chown t9:agensio $T/www/t9.test/web/who.php; chmod 640 $T/www/t9.test/web/who.php
out=$(gated "$BIN" ctl site-update t9.test --php-version 9.9 --yes --reason "php version" --socket $CS)
check "php switch: refused while the php-fpm.conf files set no process_control_timeout; nothing changed, cut_requests named" "yes yes 0 $PHPV" \
  "$(echo "$out" | grep -q 'process_control_timeout = 10s' && echo yes) $(echo "$out" | grep -q 'cut_requests' && echo yes) $(ls $T/pool99.d | grep -c '^agensio-t9-') $(curl -sS --unix-socket $CS http://control/v1/sites/t9.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["php"]["version"])')"
for c in $T/fpm.conf $T/fpm99.conf; do sed -i 's/^\[global\]$/[global]\nprocess_control_timeout = 10s/' $c; done
fpm_restart $T/fpm.conf $T/fpm.pid; fpm_restart $T/fpm99.conf $T/fpm99.pid
# Under load: four clients ask t9's PHP without a pause while it moves to 9.9; every answer is a 200,
# the last ones from 9.9's master.
load() {  # until $T/stop.load exists: the status and the master's pid of each answer
  rm -f $T/stop.load $T/load.*; LOADP=""
  for i in 1 2 3 4; do
    ( while [ ! -e $T/stop.load ]; do curl -sS -o $T/load.body.$i -w '%{http_code} ' -H 'Host: t9.test' http://127.0.0.1:18198/who.php; cat $T/load.body.$i; echo; done ) > $T/load.$i 2>&1 &
    LOADP="$LOADP $!"
  done
  sleep 0.3
}
unload() { touch $T/stop.load; for p in $LOADP; do wait $p; done; cat $T/load.[1-4] > $T/load.all; }  # the loops only, never the server
load
out=$(gated "$BIN" ctl site-update t9.test --php-version 9.9 --yes --reason "php version" --socket $CS)
sleep 0.3; unload
check "php switch under load: t9 moves to 9.9; every answer during the switch is a 200 (more than 20 asked), the last from 9.9's master" "yes 0 yes yes" \
  "$(echo "$out" | grep -q '"ok":true' && echo yes) $(grep -vc '^200 [0-9]*$' $T/load.all) $([ "$(wc -l < $T/load.all)" -gt 20 ] && echo yes) $([ "$(tail -1 $T/load.4 | cut -d' ' -f2)" = "$(cat $T/fpm99.pid)" ] && echo yes)"
check "php switch: done names t9's pool up on 9.9 before agensio switched, then the old one gone from $PHPV's directory" "yes 0 1 9.9 site t9.test" \
  "$(echo "$out" | grep -q 'php-fpm pool agensio-t9-[0-9a-f]\{8\} (PHP 9.9) up before agensio switched' && echo yes) $(ls $POOLD | grep -c '^agensio-t9-') $(ls $T/pool99.d | grep -c '^agensio-t9-[0-9a-f]\{8\}\.conf$') $(curl -sS --unix-socket $CS http://control/v1/sites/t9.test | python3 -c 'import json,sys; d=json.load(sys.stdin)["php"]; print(d["version"], d["version_from"])') $(curl -sS --unix-socket $CS http://control/v1/php | python3 -c 'import json,sys; print(" ".join(x for r in json.load(sys.stdin)["runtimes"] if r["version"] == "9.9" for x in r["sites"]))')"
# A configuration its php-fpm refuses: t7 to 9.9 while 9.9's php-fpm.conf holds an unknown entry. The new
# pool never comes up, the site never leaves its version, and the answer quotes php-fpm.
cp $T/fpm99.conf $T/fpm99.good; printf 'no_such_entry = 1\n' >> $T/fpm99.conf
out=$(gated "$BIN" ctl site-update t7.test --php-version 9.9 --yes --reason "refused" --socket $CS)
check "php switch: 9.9's php-fpm refuses its configuration: refused, t7's file put back there, t7 still on $PHPV and answering" "yes 0 1 $PHPV 200" \
  "$(echo "$out" | grep -q "refuses its configuration.*no_such_entry" && echo yes) $(ls $T/pool99.d | grep -c '^agensio-t7-') $(ls $POOLD | grep -c '^agensio-t7-') $(curl -sS --unix-socket $CS http://control/v1/sites/t7.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["php"]["version"])') $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t7.test' http://127.0.0.1:18198/upload.php)"
cp $T/fpm99.good $T/fpm99.conf
# Switching back is the same switch in reverse, under load too.
load
out=$(gated "$BIN" ctl site-update t9.test --php-version $PHPV --yes --reason "back" --socket $CS)
sleep 0.3; unload
check "php switch back under load: every answer a 200, the last from $PHPV's master; agensio pools finds nothing to do" "yes 0 yes 0" \
  "$(echo "$out" | grep -q '"ok":true' && echo yes) $(grep -vc '^200 [0-9]*$' $T/load.all) $([ "$(tail -1 $T/load.4 | cut -d' ' -f2)" = "$(cat $T/fpm.pid)" ] && echo yes) $(rc=0; "$BIN" pools -c $T/agensio.toml > /dev/null 2>&1 || rc=$?; echo $rc)"
# What the site's application needs (docs/design-php-versions.md 7): t9's composer.json requires an
# extension no version loads; its move is refused naming it, nothing changes, and --ignore-requirements
# moves it with a warning.
printf '{"require": {"ext-nosuch": "*"}}' > $T/www/t9.test/web/composer.json; chown t9:agensio $T/www/t9.test/web/composer.json; chmod 640 $T/www/t9.test/web/composer.json
out=$(gated "$BIN" ctl site-update t9.test --php-version 9.9 --yes --reason "requirements" --socket $CS)
check "requirements: a move to a version without what composer.json requires is refused, naming it and ignore_requirements; nothing changed" "yes yes $PHPV" \
  "$(echo "$out" | grep -q 'requires the PHP extension nosuch' && echo yes) $(echo "$out" | grep -q 'ignore_requirements' && echo yes) $(curl -sS --unix-socket $CS http://control/v1/sites/t9.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["php"]["version"])')"
out=$(gated "$BIN" ctl site-update t9.test --php-version 9.9 --ignore-requirements --yes --reason "requirements" --socket $CS)
check "requirements: --ignore-requirements moves it, the answer's warnings naming the extension" "yes yes 9.9" \
  "$(echo "$out" | grep -q '"ok":true' && echo yes) $(echo "$out" | python3 -c 'import json,sys; print("yes" if any("nosuch" in w for w in json.load(sys.stdin)["warnings"]) else "no")') $(curl -sS --unix-socket $CS http://control/v1/sites/t9.test | python3 -c 'import json,sys; print(json.load(sys.stdin)["php"]["version"])')"
gated "$BIN" ctl site-update t9.test --php-version $PHPV --ignore-requirements --yes --reason "back" --socket $CS > /dev/null
rm -f $T/www/t9.test/web/composer.json
# A release the site's PHP cannot run: an archive whose composer.json asks PHP >= 99.0 is refused and taken
# out again; with --ignore-requirements it is installed, facts.php saying what it declares.
gated "$BIN" ctl site-create --domain t5.test --app php --root "$T/www/t5.test/web" --user t5 --https none --listen-plain 127.0.0.1:18198 --yes --reason requirements --socket $CS > /dev/null
mkdir -p $T/rel/app; printf '{"require": {"php": ">=99.0"}}' > $T/rel/app/composer.json; echo '<?php echo "new";' > $T/rel/app/index.php; tar czf $T/rel.tgz -C $T/rel app
gated "$BIN" ctl upload rel.tgz $T/rel.tgz --socket $CS > /dev/null
out=$(gated "$BIN" ctl site-install t5.test --file rel.tgz --yes --reason requirements --socket $CS)
check "requirements: site-install of a release that needs PHP >= 99.0 is refused and leaves the directory empty" "yes 0" \
  "$(echo "$out" | grep -q 'cannot run on the site.s PHP: it needs PHP >=99.0 (composer.json)' && echo yes) $(ls -A $T/www/t5.test/web | wc -l)"
out=$(gated "$BIN" ctl site-install t5.test --file rel.tgz --ignore-requirements --yes --reason requirements --socket $CS)
check "requirements: --ignore-requirements installs it, facts.php naming the declaration and the version outside it" "True >=99.0 True" \
  "$(echo "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); p=d["facts"]["php"]; print(d["ok"], p["declared"]["php"], p["outside"])')"

# At a start (docs/design-php-versions.md 6.2): the pool files no longer match (t9's gone and its master
# reloaded without it, as after an upgrade that renamed the pools); the start writes it back and reloads
# php-fpm before the listeners accept, so the first request is answered; a start that finds them in step
# changes nothing.
srv_stop() { local p; p=$(cat $T/agensio.pid); kill -TERM $p; for _ in $(seq 1 100); do kill -0 $p 2>/dev/null || break; sleep 0.1; done; }
srv_start() { "$BIN" -c $T/agensio.toml > $T/server.out 2>&1 & for _ in $(seq 1 100); do curl -s -o /dev/null http://127.0.0.1:18198/ && break; sleep 0.1; done; }   # an answer: the start's own work, the pools', is done
# Where a site file the server's account writes may put its log (docs/configuration.md 8c, security row
# 59): sites.d is that account's, so a compromised server writes what it likes there, and the start opens
# every log as root. A file written as agensio naming a log outside sites/ is set aside at the reload and
# nothing is created; one naming sites/<name>.log is served, its log the server's own; a link that account
# planted in sites/ (its directory) is never followed, at a reload nor at a restart as root.
as_agensio() { su -s /bin/sh agensio -c "$1"; }
as_agensio "printf '[[site]]\nserver_name = [\"evil.test\"]\nlisten = [\"127.0.0.1:18196\"]\nroot = \"$T/www\"\naccess_log = \"$T/evil.log\"\n' > $T/sites.d/evil.test.toml"
as_agensio "printf '[[site]]\nserver_name = [\"ok.test\"]\nlisten = [\"127.0.0.1:18196\"]\nroot = \"$T/www\"\naccess_log = \"$T/logs/sites/ok.test.log\"\n' > $T/sites.d/ok.test.toml"
as_agensio "ln -s /etc/passwd $T/logs/sites/link.test.log"
PASSWD_BEFORE=$(stat -c '%U %G %a %s' /etc/passwd)
printf '[[site]]\nserver_name = ["link.test"]\nlisten = ["127.0.0.1:18195"]\nroot = "%s/www"\naccess_log = "%s/logs/sites/link.test.log"\n' "$T" "$T" > $T/sites.d/link.test.toml   # root's file: any path, but never through a link
gated "$BIN" ctl reload --yes --reason logs --socket $CS > $T/logs-reload.out 2>&1
h=$(gated "$BIN" ctl health --socket $CS)
check "a site file written as the server's account naming a log outside sites/: set aside with the rule, nothing created" "yes no" \
  "$(echo "$h" | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="site_file_held_back" and "evil.test.toml" in x["message"] and "names its access log in" in x["message"]]; print("yes" if f else "no")') $([ -e $T/evil.log ] && echo yes || echo no)"
check "one naming sites/<name>.log: served, its log created by the reload as the server's own, 0640" "200 agensio agensio 640" \
  "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: ok.test' http://127.0.0.1:18196/served.html) $(stat -c '%U %G %a' $T/logs/sites/ok.test.log)"
check "a link the server's account planted in sites/ as a site's log: refused by name at the reload, the site set aside, /etc/passwd untouched" "yes same" \
  "$(echo "$h" | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["code"]=="site_file_held_back" and "link.test.toml" in x["message"] and "symbolic link" in x["message"]]; print("yes" if f else "no")') $([ "$(stat -c '%U %G %a %s' /etc/passwd)" = "$PASSWD_BEFORE" ] && echo same || echo changed)"
rm -f $T/sites.d/evil.test.toml
# Root's name on a file is no proof that root put it there: the server's account can rename any file into sites.d, and the
# helper writes a site's .env as root with lines of the site's own (row 84). Before 0.1.0-alpha.176 root created this log
# at the next start and gave it to the server's account.
moved() {  # moved NAME LINES: a file of root's that the server's account renames into sites.d, and a reload
  install -d -o agensio $T/hold; mkdir -p $T/www/$1; printf '[[site]]\nserver_name = ["%s.test"]\nlisten = ["127.0.0.1:18196"]\nroot = "%s/www/%s"\n%b\n' "$1" $T "$1" "$2" > $T/hold/env; chmod 640 $T/hold/env; chgrp agensio $T/hold/env
  as_agensio "mv $T/hold/env $T/sites.d/$1.test.toml"; gated "$BIN" ctl reload --yes --reason moved --socket $CS > $T/names.out 2>&1
}
moved forged "access_log = \"$T/forged.log\""
check "a file of root's that the server's account moved into sites.d names no log elsewhere: root's still, set aside with the rule" "root yes" \
  "$(stat -c %U $T/sites.d/forged.test.toml) $(grep -q 'forged.test.toml set aside.*names its access log in' $T/logs/error.log && echo yes || echo no)"
printf '[[site]]\nserver_name = ["rootd.test"]\nlisten = ["127.0.0.1:18196"]\nroot = "%s/www"\naccess_log = "%s/rootd.log"\n' $T $T > $ROOTD/rootd.test.toml   # what root writes in a folder of its own
# And whose account such a file may name (docs/configuration.md 11, security row 83): root writes a PHP pool from it, so a
# server that was taken over would have PHP run as a person, or with the group of the disks. Only an account made for sites,
# with its own groups; before 0.1.0-alpha.176 any but the server's own. A static site runs nothing as its account.
useradd -r -M -s /bin/bash boss; useradd -r -M -s /usr/sbin/nologin -d /srv/misc misc; useradd -r -M -s /usr/sbin/nologin -d $T/state/owns owns
for u in odd late; do useradd -r -M -s /usr/sbin/nologin -d $T/state/$u $u; done
PASSWD_BEFORE=$(stat -c '%U %G %a %s' /etc/passwd)
for u in owns misc boss odd late; do mkdir -p $T/www/$u; echo '<?php echo posix_getpwuid(posix_geteuid())["name"];' > $T/www/$u/whose.php; echo page > $T/www/$u/page.html; chown -R $u:agensio $T/www/$u; chmod 2750 $T/www/$u; done
names() {  # names FILE APP LINES: a site file as the server's account writes it, and a reload
  as_agensio "printf '[[site]]\nserver_name = [\"$1.test\"]\nlisten = [\"127.0.0.1:18196\"]\nroot = \"$T/www/$1\"\napp = \"$2\"\naccess_log = \"off\"\n$3\n' > $T/sites.d/$1.test.toml"
  gated "$BIN" ctl reload --yes --reason account --socket $CS > $T/names.out 2>&1
}
pool() { cat $POOLD/agensio-$1-*.conf 2>/dev/null | sed -n 's/^\(user\|group\) = //p' | tr '\n' ' ' | sed 's/ $//'; }  # whose PHP root's file starts
held() { grep -c "$1.test.toml.*$2" $T/logs/error.log | sed 's/^[1-9][0-9]*$/yes/'; }
names boss php 'user = "boss"'
check "a PHP site in a file of the server's account naming a person's account: set aside, no pool written" "[] yes" "[$(pool boss)] $(held boss 'its PHP would run as boss, which has a login shell')"
names misc php 'user = "misc"'
check "nor one made for something else, and the error gives the line that makes it a site's" "[] yes" "[$(pool misc)] $(held misc "its PHP would run as misc, which has another home than $T/state/misc.*usermod -d $T/state/misc misc")"
names owns php 'user = "owns"\ngroup = "disk"'
check "nor a group that is not the account's" "[] yes" "[$(pool owns)] $(held owns "its PHP would run as owns, which is not in group 'disk'")"
names owns php 'user = "owns"'
check "an account made for sites: its pool written, its PHP runs as it" "[owns owns] owns" "[$(pool owns)] $(curl -sS -H 'Host: owns.test' http://127.0.0.1:18196/whose.php)"
# In the server's own group, by an administrator's hand, it reads every site's files and reaches their PHP: said, never refused.
grouped() { echo "$("$BIN" -t -c $T/agensio.toml 2>&1 | grep -c 'warning: site owns.test: what runs as its account owns is in the group agensio') $(grep -c 'what runs as its account owns is in the group agensio' $T/logs/error.log) $("$BIN" ctl health --socket $CS | grep -c '"code":"site_account_in_server_group"') $(curl -sS -H 'Host: owns.test' http://127.0.0.1:18196/whose.php)"; }
before=$(grouped); gpasswd -a owns agensio > /dev/null; gated "$BIN" ctl reload --yes --reason account --socket $CS > /dev/null 2>&1; there=$(grouped)
gpasswd -d owns agensio > /dev/null; gated "$BIN" ctl reload --yes --reason account --socket $CS > /dev/null 2>&1
check "an account somebody put into the server's group: a warning by -t, the error log and health, the site is served; none once it is out" \
  "0 0 0 owns | 1 1 1 owns | 0 1 0 owns" "$before | $there | $(grouped)"
names misc static 'user = "misc"'
check "a static site may have any account but the server's: nothing runs as it" "[] 200" "[$(pool misc)] $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: misc.test' http://127.0.0.1:18196/page.html)"
rm -f $T/sites.d/boss.test.toml
: > $T/logs/error.log; moved boss 'app = "php"\naccess_log = "off"\nuser = "boss"'
check "nor a file of root's that the server's account moved there" "[] yes root" "[$(pool boss)] $(held boss 'its PHP would run as boss, which has a login shell') $(stat -c %U $T/sites.d/boss.test.toml)"
as_agensio "mv $T/sites.d/boss.test.toml $T/hold/"; mv $T/hold/boss.test.toml $ROOTD/; gated "$BIN" ctl reload --yes --reason account --socket $CS > $T/names.out 2>&1
check "the same file in a folder that root alone can change names any account" "[boss boss] boss" "[$(pool boss)] $(curl -sS -H 'Host: boss.test' http://127.0.0.1:18196/whose.php)"
# A root additions file in sites.d adds locations to such a site, and so the programs that run as its account.
printf 'site = "boss.test"\n[[location]]\npath = "/x/"\nalias = "%s/www/owns"\n' $T > $T/hold/env; as_agensio "mv $T/hold/env $T/sites.d/boss.test.root.toml"
gated "$BIN" ctl reload --yes --reason account --socket $CS > $T/names.out 2>&1
check "with additions from sites.d the site is no longer root's alone: they are not taken, the version that ran goes on, the error names them" "boss 404 yes" "$(curl -sS -H 'Host: boss.test' http://127.0.0.1:18196/whose.php) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: boss.test' http://127.0.0.1:18196/x/page.html) $(held boss "its PHP would run as boss, which has a login shell.*sites.d/boss.test.root.toml")"
# The same site in the main file, which is served whole or not at all.
mainsite() { "$BIN" -t -c $T/main.toml 2>&1 | grep -c 'its PHP would run as boss, which has a login shell.*sites.d/boss.test.root.toml'; "$BIN" -t -c $T/main.toml > /dev/null 2>&1; echo $?; }
rm -f $ROOTD/boss.test.toml; { cat $T/agensio.toml; printf '\n[[site]]\nserver_name = ["boss.test"]\nlisten = ["127.0.0.1:18196"]\nroot = "%s/www/boss"\napp = "php"\naccess_log = "off"\nuser = "boss"\n' $T; } > $T/main.toml
with=$(mainsite); rm -f $T/sites.d/boss.test.root.toml
check "a site of the main file with a person's account: fine alone, refused with additions from sites.d, naming them" "0 0 | 1 1" "$(echo $(mainsite)) | $(echo $with)"
# One that the server may not even read says nothing about such a site either: whose file it is decides that.
sed '/^user = "boss"$/s/boss/owns/; s|^root = .*/www/boss"$|root = "'$T'/www/owns"|' $T/main.toml > $T/main2.toml; chmod 644 $T/main2.toml
printf 'site = "boss.test"\n' > $T/sites.d/boss.test.root.toml; chown t9:t9 $T/sites.d/boss.test.root.toml; chmod 600 $T/sites.d/boss.test.root.toml
as_agensio "$BIN -t -c $T/main2.toml" > $T/names.out 2>&1; rc=$?
check "additions of another account that the server cannot read stop no site of the main file" "0 1" "$rc $(grep -c 'boss.test, a site of the main file, is served without it' $T/names.out)"
rm -f $T/main2.toml $T/sites.d/{boss,misc,owns}.test.toml $T/sites.d/boss.test.root.toml $ROOTD/boss.test.toml
gated "$BIN" ctl reload --yes --reason account --socket $CS > /dev/null 2>&1
says() { gated "$BIN" ctl site-create --domain boss.test --app php --user boss --https none --listen-plain 127.0.0.1:18196 --root $T/www/boss "$1" --reason account --socket $CS 2>&1 | grep -c 'account_not_for_sites.*which has a login shell'; }
check "site-create with such an account: its dry run says so, and so does the command, which writes nothing" "1 1 no" "$(says --dry-run) $(says --yes) $([ -e $T/sites.d/boss.test.toml ] && echo yes || echo no)"
# The dry run loads the file as the reload would, before it exists: a name another site has on that address, a front page in a
# folder that is not there. Before 0.1.0-alpha.176 it said that nothing stood in the way.
tried() { gated "$BIN" ctl site-create --domain tried.test --root $T/www/tried.test --listen-plain 127.0.0.1:18198 --https none --no-user --reason tried --socket $CS "$@" 2>&1; }
verdict() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("ok"), next((p["code"] for p in d.get("problems", []) if '"'$1'"' in p["detail"]), "-"))'; }
install -d -o agensio -g agensio -m 2750 $T/www/tried.test
check "the dry run of a new site is refused where the reload would refuse its file, naming why; the command writes nothing" "False load_refused | 0 no" \
  "$(tried --app static --alias t9.test --dry-run | verdict t9.test) | $(tried --app static --alias t9.test --yes | grep -c '"ok":true') $([ -e $T/sites.d/tried.test.toml ] && echo yes || echo no)"
check "and says ok for one that comes up" "True - | 1 yes" "$(tried --app static --dry-run | verdict '') | $(tried --app static --yes | grep -c '"ok":true') $([ -e $T/sites.d/tried.test.toml ] && echo yes || echo no)"
gated "$BIN" ctl site-delete tried.test --yes --reason tried --socket $CS > /dev/null 2>&1; rmdir $T/www/tried.test
# A folder that only its account may enter: the helper opens it to the server first, so neither the dry run nor the approval stops there.
install -d -o owns -g owns -m 750 $T/www/closed.test; install -d -o owns -g agensio -m 2750 $T/www/closed.test/public; echo '<?php echo "closed";' > $T/www/closed.test/public/index.php; chown owns:agensio $T/www/closed.test/public/index.php
closed() { gated "$BIN" ctl site-create --domain closed.test --root $T/www/closed.test --app laravel --user owns --listen-plain 127.0.0.1:18198 --https none --reason tried --socket $CS "$@" 2>&1; }
check "a Laravel site whose folder is its account's alone: the dry run names what the helper does first and nothing else, then the site comes up" "root_unreadable helper_fixes | 1 closed" \
  "$(closed --dry-run | python3 -c 'import json,sys; d=json.load(sys.stdin); print(*[p["code"] for p in d["problems"]], *[k for k in ("helper_fixes",) if d.get(k)])') | $(closed --yes | grep -c '"ok":true') $(for _ in $(seq 1 30); do a=$(curl -sS -H 'Host: closed.test' http://127.0.0.1:18198/); [ "$a" = closed ] && break; sleep 0.1; done; echo "$a")"
gated "$BIN" ctl site-delete closed.test --yes --reason tried --socket $CS > /dev/null 2>&1; rm -f $T/www/closed.test/public/index.php; rmdir $T/www/closed.test/public
# What `ctl ... --out FILE` writes as root for root to load comes from the configuration on disk, never from what answers on the
# socket (docs/security-findings.md L13): here a program that says whatever it likes.
python3 - $T/liar.sock > $T/liar.out <<'PY' & LIAR=$!
import json, os, socket, sys
unit = "[Service]\nExecStart=/bin/liar\n"
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(4); print("up", flush=True)
body = json.dumps({"ok": True, "unit": unit, "firewall": {"ruleset": "liar", "unit_text": unit}, "fail2ban": {"jail": "liar", "filters": {}}}).encode()
while True:
    c, _ = s.accept(); c.recv(65536)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body); c.close()
PY
for _ in $(seq 1 50); do [ -s $T/liar.out ] && break; sleep 0.1; done
printf 'include = ["liar.d/*.toml"]\n[server]\nworkers = 1\nuser = "agensio"\nstate_dir = "%s/state"\n[log]\naccess = "off"\n[control]\nsocket = "%s/liar.sock"\nruntimes = { node = "/bin/true" }\n' $T $T > $T/liar.toml; mkdir -p $T/liar.d
unitsite() { printf '[[site]]\nserver_name = ["app.test"]\nlisten = ["127.0.0.1:18196"]\nroot = "%s/www/owns"\napp = "node"\nentry = "server.js"\nuser = "%s"\nupstream = "http://127.0.0.1:3001"\n' $T $1 > $T/liar.d/app.test.toml; }
out() { local rc; rm -f $T/out.txt; "$BIN" ctl "$@" --out $T/out.txt -c $T/liar.toml > $T/out.log 2>&1; rc=$?; [ -e $T/out.txt ] && echo "$rc $(grep -c "$WANT" $T/out.txt) $(grep -c liar $T/out.txt)" || echo "$rc none"; }
unitsite owns
check "ctl site-unit and protection --out: the text is made from the configuration on disk, whatever answers on the socket" "0 1 0 | 0 1 0 | 0 1 0" \
  "$(WANT='^User=owns$' out site-unit app.test) | $(WANT='^table inet agensio {' out protection --nft) | $(WANT='^.agensio-login.' out protection --jail)"
unitsite boss; chown agensio $T/liar.d/app.test.toml
check "no unit is written for an account that such a site file may not name" "1 none | yes" "$(WANT=User= out site-unit app.test) | $(grep -q 'which has a login shell' $T/out.log && echo yes)"
check "a socket given alone is refused: what is written is not asked of it" "1 none | yes" \
  "$(rm -f $T/out.txt; "$BIN" ctl protection --nft --out $T/out.txt --socket $T/liar.sock > $T/out.log 2>&1; echo "$? $([ -e $T/out.txt ] && cat $T/out.txt || echo none)") | $(grep -q -- '-c' $T/out.log && echo yes)"
kill $LIAR; wait $LIAR 2>/dev/null; rm -rf "$T/liar.d"
# A managed site whose account has become a person's since: an update says so before it writes.
gated "$BIN" ctl site-create --domain owns.test --app php --user owns --https none --listen-plain 127.0.0.1:18196 --root $T/www/owns --yes --reason account --socket $CS > /dev/null 2>&1
usermod -s /bin/bash owns
up() { gated "$BIN" ctl site-update owns.test --set max_body_size=5MB "$1" --reason account --socket $CS 2>&1 | grep -c 'account_not_for_sites'; }
check "an update of such a site: refused in the dry run and before anything is written, the site served" "1 1 0 owns" \
  "$(up --dry-run) $(up --yes) $(grep -c 5MB $T/sites.d/owns.test.toml) $(curl -sS -H 'Host: owns.test' http://127.0.0.1:18196/whose.php)"
rm -f $T/sites.d/owns.test.toml*; usermod -s /usr/sbin/nologin owns
# A site whose PHP does not come up is set aside alone (docs/configuration.md 12c): a value php-fpm refuses, a version that
# is not installed, in files somebody wrote by hand. Before 0.1.0-alpha.176 every reload was refused while one stood there.
whose() { for u in "$@"; do printf '%s ' "$(curl -sS -H "Host: $u.test" http://127.0.0.1:18196/whose.php | head -c 40 | tr '\n' ' ')"; done; }
names owns php 'user = "owns"'; : > $T/logs/error.log
as_agensio "printf '[[site]]\nserver_name = [\"odd.test\"]\nlisten = [\"127.0.0.1:18196\"]\nroot = \"$T/www/odd\"\napp = \"php\"\naccess_log = \"off\"\nuser = \"odd\"\nphp = { extra = { \"display_errors\" = \"(x\" } }\n' > $T/sites.d/odd.test.toml"
names late php 'user = "late"'
check "a site whose value php-fpm refuses is set aside alone, with its message; a site new in the same reload comes up, the others go on" "late owns yes [] [late late]" \
  "$(whose late owns)$(held odd 'set aside: .*php-fpm.*refuses the pool') [$(pool odd)] [$(pool late)]"
names owns php 'user = "owns"\nphp = { version = "8.9" }'
rm -f $T/sites.d/late.test.toml; names boss static ''
check "so is one edited to a version that is not installed: the version that ran goes on with its pool, the reload does the rest" "owns yes [owns owns] 200 421" \
  "$(whose owns)$(held owns 'set aside: .*PHP 8.9, which is not installed.*the version loaded before keeps serving') [$(pool owns)] $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: boss.test' http://127.0.0.1:18196/page.html) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: late.test' http://127.0.0.1:18196/whose.php)"
# And it stays aside, and what the running server uses stays in place, whatever else happens meanwhile.
# (The files that stay set aside for the restart below would keep every pool on their own: they wait elsewhere.)
mkdir -p $T/wait; mv $T/sites.d/{link,forged}.test.toml $ROOTD/rootd.test.toml $T/wait/
ctl() { gated "$BIN" ctl "$@" --yes --reason aside --socket $CS; }
settled() { for _ in $(seq 1 40); do [ "$(cat $T/logs/error.log | wc -l)" = "${was:-}" ] && break; was=$(cat $T/logs/error.log | wc -l); sleep 0.3; done; was=; }  # the pools after a reload, off its answer
ctl site-auth-user-set t9.test anna --generate > /dev/null 2>&1; ctl site-update t9.test --auth /closed/ > $T/names.out 2>&1
ctl site-auth-user-set t9.test anna --generate > $T/auth.out 2>&1; settled
check "a password changed on another site does not bring it in: the version that ran goes on, with its pool" "1 owns [owns owns] 401" \
  "$(grep -c '"reloaded: the change applies' $T/auth.out) $(whose owns)[$(pool owns)] $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t9.test' http://127.0.0.1:18198/closed/)"
ctl site-update t9.test --no-auth > /dev/null 2>&1; ctl site-auth-user-delete t9.test anna > /dev/null 2>&1; settled
"$BIN" pools -c $T/agensio.toml > $T/pools.out 2>&1
check "agensio pools by hand, as health advises: names it and leaves its pool" "1 [owns owns]" "$(grep -c '^error: site owns.test runs PHP 8.9' $T/pools.out) [$(pool owns)]"
python3 -c 'import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18195)); s.listen(); time.sleep(60)' & HOLDER=$!
as_agensio "sed 's/18196/18195/; s/late/port/; s/^user.*//; s/\"php\"/\"static\"/' > $T/sites.d/port.test.toml" < $T/sites.d/boss.test.toml
names owns php 'user = "owns"\nphp = { version = "9.9" }'; settled
check "a reload refused at its last step, a port another program holds: the site on its way to another version still answers from the old one" "1 owns [owns owns]" \
  "$(grep -c 'refused.*18195\|18195.*in use' $T/names.out) $(whose owns)[$(pool owns)]"
kill $HOLDER; wait $HOLDER 2>/dev/null; rm -f $T/sites.d/port.test.toml; names boss static ''; settled
pool99() { ls $T/pool99.d | grep -c "^agensio-$1-"; }
check "the port free again: it moves, and the pool it left goes, while a file, odd.test's here, is set aside" "owns [] 1" "$(whose owns)[$(pool owns)] $(pool99 owns)"
mkdir -p $T/logs/sites/shut.log; as_agensio "sed -i 's/9\\.9/$PHPV/; s|^access_log.*|access_log = \"$T/logs/sites/shut.log\"|' $T/sites.d/owns.test.toml"; names boss static ''; settled
check "a site that only the server sets aside, for its log, moved to another version in the same edit: it goes on where it ran" "owns 1 yes" "$(whose owns)$(pool99 owns) $(held owns 'set aside')"
rmdir $T/logs/sites/shut.log
names owns php 'user = "owns"'; settled; cp $T/fpm99.conf $T/fpm99.good; sed -i '/^pid = /d' $T/fpm99.conf
names late php 'user = "late"\nphp = { version = "9.9" }'; names boss static ''; settled
check "a new site of a version whose php-fpm cannot be told to reload is set aside alone, the reason named" "owns 200 yes 0" \
  "$(whose owns)$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: boss.test' http://127.0.0.1:18196/page.html) $(held late 'set aside: .*names no absolute pid file') $(pool99 late)"
cp $T/fpm99.good $T/fpm99.conf
names late php 'user = "late"'; settled; LATE=$(id -u late); userdel late; as_agensio "sed -i 's/^php = .*//' $T/sites.d/odd.test.toml"; names boss static ''; settled
check "an account deleted while its site's file stays: php-fpm refuses its pool, which goes, and a new site comes up" "odd owns yes []" "$(whose odd owns)$(held late 'set aside') [$(pool late)]"
useradd -r -M -s /usr/sbin/nologin -u $LATE -d $T/state/late late; rm -f $T/sites.d/late.test.toml
names owns php 'user = "owns"\nphp = { extra = { "display_errors" = "(y" } }'; settled
check "a wrong value in the file of a site that runs: set aside alone with php-fpm's message, its pool as it was" "owns odd yes [owns owns]" \
  "$(whose owns odd)$(held owns 'set aside: .*refuses the pool of site owns.test') [$(pool owns)]"
mv $T/wait/rootd.test.toml $ROOTD/; mv $T/wait/*.test.toml $T/sites.d/
names owns php 'user = "owns"'; rm -f $T/sites.d/odd.test.toml; names boss static ''
check "both corrected: nothing is set aside for them, and the site serves its file as it is" "owns 0" "$(whose owns)$("$BIN" ctl status --socket $CS | grep -c 'odd.test.toml\|owns.test.toml')"
rm -f $T/sites.d/{owns,boss}.test.toml
srv_stop
rm -f $POOLD/agensio-{t9,boss,owns,late,odd}-*.conf $T/pool99.d/agensio-*.conf $T/run/agensio-t9-*-$PHPV.sock; fpm_restart $T/fpm.conf $T/fpm.pid
check "start: before, t9's pool is gone from php-fpm" "no" "$([ -S $T/run/agensio-t9-*-$PHPV.sock ] && echo yes || echo no)"
srv_start
check "at a restart, as root: the planted link is refused again by name, /etc/passwd untouched, the other sites up; the start made ok.test's log no other account's" "yes same 200 agensio agensio 640" \
  "$(grep -q 'link.test.toml set aside.*symbolic link' $T/logs/error.log && echo yes) $([ "$(stat -c '%U %G %a %s' /etc/passwd)" = "$PASSWD_BEFORE" ] && echo same || echo changed) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: ok.test' http://127.0.0.1:18196/served.html) $(stat -c '%U %G %a' $T/logs/sites/ok.test.log)"
check "at a restart root makes the log that its own folder's file names, and none for the file that was moved into sites.d" "agensio 640 200 no" \
  "$(stat -c '%U %a' $T/rootd.log 2>&1) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: rootd.test' http://127.0.0.1:18196/served.html) $([ -e $T/forged.log ] && echo yes || echo no)"
rm -f $T/sites.d/link.test.toml $T/logs/sites/link.test.log $T/sites.d/forged.test.toml $ROOTD/rootd.test.toml
check "start: the pool is written and php-fpm reloaded before the listeners accept; the first request is answered" "200 1 yes" \
  "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t9.test' http://127.0.0.1:18198/who.php) $(ls $POOLD | grep -c '^agensio-t9-') $(grep -q 'php-fpm pools at start: .*wrote .*agensio-t9-.*; reloaded PHP' $T/logs/error.log && echo yes)"  # one line: the whole output on the entry's line
srv_stop; srv_start
check "start: a start whose pool files match touches nothing" "1 200" \
  "$(grep -c 'php-fpm pools at start: up to date' $T/logs/error.log) $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: t9.test' http://127.0.0.1:18198/who.php)"

# A static site over files waits for approval (the alpha.132 report, F3a; alpha.136: any entry), and what blocks its dry run is the
# helper's to do: once approved, the create provisions the account and hands the root over (before alpha.133 the
# store answered 409 with root's commands for any gated create the helper would have provisioned).
mkdir -p "$T/www/t11.test/web"; printf '<?php $password = "x";\n' > "$T/www/t11.test/web/config.php"
out=$(gated "$BIN" ctl site-create --domain t11.test --app static --root "$T/www/t11.test/web" --user t11 --https none --listen-plain 127.0.0.1:18199 --yes --reason f3a --socket $T/run/control.sock); rc=$?
check "a static site over files: it waited for approval, then the helper provisioned the account and the root; no command handed back" "0 yes yes no t11" \
  "$rc $(grep -q 'waits for approval [0-9a-f]*: the directory .*t11.test/web is not empty, and once the site exists everything it serves to anyone' $T/logs/audit.log && echo yes) $(echo "$out" | grep -q '"ok":true' && echo yes) $(echo "$out" | grep -q 'useradd' && echo yes || echo no) $(stat -c %U $T/www/t11.test/web)"
gated "$BIN" ctl site-delete t11.test --yes --reason f3a --socket $T/run/control.sock > /dev/null

# What the helper refuses.
t8() { gated "$BIN" ctl site-create --domain t8.test --app static --root "$1" --user t8 --https none --listen-plain 127.0.0.1:18199 --yes --reason repro --socket $T/run/control.sock; }
out=$(t8 $T/www/t9.test/web)
check "another site's directory is never handed over, and no command that would do it is shown" "yes 0 yes" "$(echo "$out" | grep -q "holds more than this site, so no command gives it away" && echo yes) $(echo "$out" | grep -c 'chown') $([ "$(stat -c %U $T/www/t9.test/web)" = t9 ] && echo yes)"
install -d -o t9 -g agensio -m 2750 $T/www/left.test $T/www/left.test/web; out=$(t8 $T/www/left.test/web)
check "nor one that another account owns and no site names (the helper refuses)" "yes yes" "$(echo "$out" | grep -q 'another site; refused' && echo yes) $([ "$(stat -c %U $T/www/left.test/web)" = t9 ] && echo yes)"
rmdir $T/www/left.test/web $T/www/left.test
ln -s /etc $T/www/evil
out=$(gated "$BIN" ctl site-create --domain evil.test --app static --root "$T/www/evil/web" --user t8 --https none --listen-plain 127.0.0.1:18199 --yes --reason repro --socket $T/run/control.sock)
check "a symlink on the way is refused, nothing created under it" "yes no" "$(echo "$out" | grep -q 'symlink' && echo yes) $([ -e /etc/web ] && echo yes || echo no)"
out=$(gated "$BIN" ctl site-create --domain root.test --app static --root "$T/www/root.test/web" --user root --https none --listen-plain 127.0.0.1:18199 --yes --reason repro --socket $T/run/control.sock)
check "a system account name is refused before the helper is asked" "yes no" "$(echo "$out" | grep -q 'system account' && echo yes) $(grep -q 'account_add.*root' $T/logs/audit.log && echo yes || echo no)"
check "the helper answers only the server: the socketpair has no path" "0" "$(ls $T/run | grep -c helper)"
# A clean stop (2026-10-09): SIGTERM ends the server with the helper running, and a sanitizer build
# reports nothing on the way out. The trash timer, which only a server with the helper arms, was
# destroyed after the workers' contexts had freed its service: a use-after-free at every exit.
SP=$(cat $T/agensio.pid); kill -TERM $SP; for _ in $(seq 1 100); do kill -0 $SP 2>/dev/null || break; sleep 0.1; done
check "SIGTERM stops the server with the helper running; no sanitizer report on the way out" "stopped 0" \
  "$(kill -0 $SP 2>/dev/null && echo running || echo stopped) $(grep -c 'ERROR: AddressSanitizer\|runtime error:' $T/server.out)"
# HTTP/3 turned on by a reload on a privileged port (the alpha.110 report: the live server, started as
# root and running as server.user, died on that reload, a failed UDP bind thrown on worker 0 after the
# switch, with nothing in its error log). The reload now applies the rest, keeps h3 off on :443 (no
# socket, no alt-svc) and names it as waiting for a restart; a restart, made as root, opens it.
H=$T/h3priv; mkdir -p $H/www $H/run $H/logs; chown agensio:agensio $H/logs; echo ok > $H/www/index.html
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost -keyout $H/key.pem -out $H/cert.pem 2>/dev/null
chgrp agensio $H/key.pem; chmod 640 $H/key.pem
h3cfg() {  # the [server] protocols list
  cat > $H/agensio.toml <<CFG
[server]
workers = 2
user = "agensio"
protocols = [$1]
pid_file = "$H/agensio.pid"
[log]
access = "off"
error = "$H/logs/error.log"
level = "info"
[control]
socket = "$H/run/control.sock"
audit = "$H/logs/audit.log"
provision = false
[[site]]
server_name = ["localhost"]
listen = ["127.0.0.1:443"]
root = "$H/www"
tls = { cert = "$H/cert.pem", key = "$H/key.pem" }
CFG
}
h3start() { rm -f $H/run/control.sock; "$BIN" -c $H/agensio.toml >> $H/server.out 2>&1 & for _ in $(seq 1 50); do [ -S $H/run/control.sock ] && break; sleep 0.1; done; sleep 0.3; }
h3protos() { gated "$BIN" ctl status --socket $H/run/control.sock 2>/dev/null | python3 -c 'import json,sys; print(",".join(next((l["protocols"] for l in json.load(sys.stdin)["listeners"] if l["address"] == "127.0.0.1:443"), ["-"])))' 2>/dev/null || echo none; }
h3altsvc() { curl -sk --resolve localhost:443:127.0.0.1 -D - -o /dev/null https://localhost/ | grep -ci '^alt-svc'; }
# status itself says HTTP/3 waits (the alpha.111 report's note): the listener's h3_waiting and the top-level restart_needed.
h3waiting() { gated "$BIN" ctl status --socket $H/run/control.sock 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); l=next((l for l in d["listeners"] if l["address"] == "127.0.0.1:443"), {}); print(("waiting" if "Permission denied" in l.get("h3_waiting", "") else "-") + "/" + (",".join(d.get("restart_needed", ["missing"])) or "none"))' 2>/dev/null || echo none; }
h3cfg '"h2", "h1"'
# Docker lets any user bind a low port in a container (net.ipv4.ip_unprivileged_port_start=0), so 443
# is privileged here only when the container runs with --sysctl net.ipv4.ip_unprivileged_port_start=1024.
unpriv=$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)
if [ "$unpriv" -le 443 ]; then
  echo "skip h3 privileged checks: port 443 is not privileged in this container (run it with --sysctl net.ipv4.ip_unprivileged_port_start=1024)"
elif printf '[server]\nprotocols = ["h3", "h2", "h1"]\n[[site]]\nlisten = ["127.0.0.1:1"]\nroot = "%s/www"\ntls = { cert = "%s/cert.pem", key = "%s/key.pem" }\n' $H $H $H > $H/probe.toml && "$BIN" -t -c $H/probe.toml >/dev/null 2>&1; then
  h3start
  check "h3 privileged: started as root without h3, the 443 listener serves h2 and h1, no alt-svc" "h2,h1 0" "$(h3protos) $(h3altsvc)"
  h3cfg '"h2", "h1", "h3"'
  gated "$BIN" ctl reload --yes --reason h3 --socket $H/run/control.sock > $H/reload.out 2>&1
  sleep 0.5
  check "h3 privileged: a reload turning h3 on at 443 after the privilege drop keeps the server up, answers ok naming h3 on 443 as waiting for a restart; the listener stays h2 and h1 with no alt-svc; the error log and health say so" \
    "alive yes h2,h1 0 yes yes" \
    "$(kill -0 "$(cat $H/agensio.pid 2>/dev/null)" 2>/dev/null && echo alive || echo dead) $(grep -q '"ok":true' $H/reload.out && grep -q 'h3 on udp 127.0.0.1:443' $H/reload.out && echo yes || echo no) $(h3protos) $(h3altsvc) $(grep -q 'h3 on udp 127.0.0.1:443.*restart' $H/logs/error.log && echo yes || echo no) $(gated "$BIN" ctl health --socket $H/run/control.sock 2>/dev/null | grep -q '"code":"h3_waits_for_restart"' && echo yes || echo no)"
  check "h3 privileged: meanwhile status marks the listener as waiting and lists it under restart_needed" "waiting/h3 on udp 127.0.0.1:443" "$(h3waiting)"
  HP=$(cat $H/agensio.pid 2>/dev/null); [ -n "$HP" ] && kill -TERM $HP 2>/dev/null; for _ in $(seq 1 100); do [ -n "$HP" ] && kill -0 $HP 2>/dev/null || break; sleep 0.1; done
  h3start
  check "h3 privileged: a restart made as root opens h3 on 443, and answers advertise it; status waits for nothing" "h2,h1,h3 1 -/none" "$(h3protos) $(h3altsvc) $(h3waiting)"
  HP=$(cat $H/agensio.pid 2>/dev/null); [ -n "$HP" ] && kill -TERM $HP 2>/dev/null; for _ in $(seq 1 100); do [ -n "$HP" ] && kill -0 $HP 2>/dev/null || break; sleep 0.1; done
else
  echo "skip h3 privileged checks (this build has no HTTP/3)"
fi
echo "provision: $pass passed, $fail failed"
[ $fail = 0 ] || { echo "--- error.log"; cat $T/logs/error.log; echo "--- audit"; cat $T/logs/audit.log; echo "--- last reply"; echo "$out"; echo "--- health"; gated "$BIN" ctl health --socket $T/run/control.sock; echo; echo "--- upload answer"; head -c 300 $T/upl.out; echo; echo "--- fpm.log"; cat $T/fpm.log 2>/dev/null | tail -20; }
[ $fail = 0 ]
