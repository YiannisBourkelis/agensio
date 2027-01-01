#!/usr/bin/env bash
# C3b integration test, Linux only, needs root (run it in the devbox as root:
#   docker run --rm --user root -v "$PWD:$PWD" -w "$PWD" agensio-devbox tests/pools.sh build/agensio).
# Two sites, two users: agensio generates their php-fpm pools, the distro's php-fpm runs
# them, agensio starts as root, binds, owns the logs and drops to user `agensio`. Checks:
# each site's PHP runs as its own user, open_basedir keeps it out of the other site,
# sessions land in the private directory, the access log is agensio:<site group> 0640,
# and `-t` refuses a world-readable .env, a socket with the wrong group and a run as a
# user that cannot switch.
set -euo pipefail
BIN=${1:-build/agensio}
[ "$(id -u)" = 0 ] || { echo "pools.sh: must run as root"; exit 1; }
[ -x "$BIN" ] || { echo "pools.sh: $BIN missing"; exit 1; }
FPM=$(ls /usr/sbin/php-fpm* | head -1)
PHPV=$(basename "$FPM" | sed 's/php-fpm//')
T=$(mktemp -d /tmp/agensio-pools.XXXXXX); chmod 755 "$T"  # mktemp gives 0700: nobody could traverse it
POOLD=$T/pool.d   # the version's pool directory, root's [php.runtimes] (docs/configuration.md 7b): nothing goes into /etc
# A pool per site: agensio-<user>-<8 hex of the domain>, its socket with the version (FNV-1a of "one", "two").
S1=$T/run/agensio-web1-ba2719ef-$PHPV.sock; S2=$T/run/agensio-web2-be248829-$PHPV.sock
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$3] got [$2]"; fail=$((fail+1)); fi; }
cleanup() { [ -e /usr/bin/systemctl.agensio-orig ] && mv -f /usr/bin/systemctl.agensio-orig /usr/bin/systemctl; pkill -f "^$BIN -c $T/" 2>/dev/null || true; pkill -f "php-fpm: master process ($T" 2>/dev/null || true; rm -rf "$T" ${K:+"$K"}; }
trap cleanup EXIT

for u in web1 web2 agensio; do id -u $u >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin $u; done
mkdir -p $T/run $T/state $T/logs $T/pool.d
chown agensio:agensio $T/logs; chmod 750 $T/logs
for u in web1 web2; do
  mkdir -p $T/$u/site/public
  printf '<?php session_start(); echo json_encode(["user" => posix_getpwuid(posix_geteuid())["name"], "other" => @file_get_contents("%s/%s/site/public/.env") === false ? "denied" : "READ", "session" => ini_get("session.save_path"), "memory" => ini_get("memory_limit")], JSON_UNESCAPED_SLASHES);' \
    $T "$([ $u = web1 ] && echo web2 || echo web1)" > $T/$u/site/public/index.php
  echo "SECRET=$u" > $T/$u/site/public/.env   # inside the docroot: hidden by agensio, a secret for the rules
  # The layout the rules require: the site user owns it, the server's group reads it (2750).
  chown -R $u:agensio $T/$u; chmod 2750 $T/$u $T/$u/site $T/$u/site/public; chmod 644 $T/$u/site/public/index.php
  chown $u:$u $T/$u/site/public/.env; chmod 640 $T/$u/site/public/.env   # a secret keeps the user's own group
done

cat > $T/agensio.toml <<EOF
[server]
workers = 1
user = "agensio"
pools_run = "$T/run"
state_dir = "$T/state"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
[php.runtimes."$PHPV"]
fpm = "$FPM"
conf = "$T/fpm.conf"
pools = "$POOLD"
[[site]]
server_name = ["one"]
listen = ["127.0.0.1:18095"]
root = "$T/web1/site/public"
user = "web1"
app = "php"
php = { children = 2 }
access_log = "$T/logs/one.log"
[[site]]
server_name = ["two"]
listen = ["127.0.0.1:18095"]
root = "$T/web2/site/public"
user = "web2"
app = "php"
php = { children = 2, memory_limit = "512MB" }
access_log = "$T/logs/two.log"
EOF

# Pools: written into the version's pool directory and tested there by its own php-fpm (as root),
# php-fpm started with that private config (so the test does not depend on the system's service).
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/agensio-*.conf\n' $T $T $POOLD > $T/fpm.conf
rc=0; "$BIN" pools -c $T/agensio.toml > $T/pools.out || rc=$?
check "agensio pools writes two files, one per site (exit 3), and tests them" "$rc $(ls $POOLD | grep -c '^agensio-web') $(grep -c 'error' $T/pools.out)" "3 2 0"
# The site's group too: the group looked up for them and the server's, looked up after it for tmp/, were
# one static record of getgrnam's, so every one but tmp/ took the server's group (the memory-safety review
# of 2026-11-19, M17).
check "state directories owned by the user and the site's group, the site's own below the account's" \
  "$(stat -c '%U %G %a' $T/state/web1/php/one/sessions $T/state/web1/php/one $T/state/web1/php $T/state/web1 | tr '\n' ' ')" \
  "web1 web1 700 web1 web1 700 web1 web1 700 web1 web1 700 "
rc=0; "$BIN" pools -c $T/agensio.toml > /dev/null || rc=$?; check "second run changes nothing (exit 0)" "$rc" "0"
# The state directories are the account's own, so what stands in them is the account's choice, and
# root must not be led anywhere by it (the memory-safety review of 2026-11-19, N3). web1 puts a link to
# a directory of root's in place of its tmp/, then in place of its php/. Until 0.1.0-alpha.152 the
# first had root give that directory to web1 (chown and chmod by path, to repair "tmp"), the second had
# root create the site's directories inside it.
mkdir -p $T/victim; chmod 755 $T/victim
su -s /bin/sh web1 -c "rm -rf $T/state/web1/php/one/tmp && ln -s $T/victim $T/state/web1/php/one/tmp"
rc=0; "$BIN" pools -c $T/agensio.toml > $T/pools-link.out 2>&1 || rc=$?
check "a link in place of a site's tmp/: the directory behind it keeps its owner and mode, the run names the link and refuses that site's pool alone" \
  "$(stat -c '%U %G %a' $T/victim) $rc $(grep -c 'php/one/tmp is a symbolic link or not a directory.*site one.s pool is not written' $T/pools-link.out) $(grep -c 'site two' $T/pools-link.out)" "root root 755 1 1 0"
su -s /bin/sh web1 -c "rm $T/state/web1/php/one/tmp && mv $T/state/web1/php $T/state/web1/php.real && ln -s $T/victim $T/state/web1/php"
rc=0; "$BIN" pools -c $T/agensio.toml > $T/pools-link.out 2>&1 || rc=$?
check "a link in place of the account's php/: nothing is created behind it" \
  "$(ls -A $T/victim | wc -l) $(stat -c '%U %G %a' $T/victim) $rc $(grep -c 'web1/php is a symbolic link or not a directory' $T/pools-link.out)" "0 root root 755 1 1"
su -s /bin/sh web1 -c "rm $T/state/web1/php && mv $T/state/web1/php.real $T/state/web1/php"
rc=0; "$BIN" pools -c $T/agensio.toml > $T/pools-link.out 2>&1 || rc=$?
check "the links gone: tmp/ is made again as the account's, with the server's group and the set-gid bit" \
  "$(stat -c '%U %G %a' $T/state/web1/php/one/tmp) $rc $(grep -c "created $T/state/web1/php/one/tmp" $T/pools-link.out)" "web1 agensio 2750 0 1"
# The folder above is the server's own account's (the packages' layout), so what stands there is that account's
# choice (docs/security-findings.md L6). Before 0.1.0-alpha.174 a link in place of web1/ had root make php/ and
# the site's directories in the folder it names.
chown agensio:agensio $T/state; chmod 751 $T/state
su -s /bin/sh agensio -c "mv $T/state/web1 $T/state/web1.real && ln -s $T/victim $T/state/web1"
rc=0; "$BIN" pools -c $T/agensio.toml > $T/pools-link.out 2>&1 || rc=$?
check "a link in place of the account's own folder, put there by the server's account: nothing is created behind it, that site's pool alone is refused" \
  "$(ls -A $T/victim | wc -l) $(stat -c '%U %G %a' $T/victim) $rc $(grep -c 'state/web1 is a symbolic link or not a directory.*site one.s pool is not written' $T/pools-link.out) $(grep -c 'site two' $T/pools-link.out)" "0 root root 755 1 1 0"
su -s /bin/sh agensio -c "rm $T/state/web1 && mv $T/state/web1.real $T/state/web1"
$FPM -y $T/fpm.conf -D
for i in $(seq 1 50); do [ -S $S1 ] && [ -S $S2 ] && break; sleep 0.1; done
check "sockets owned by the user, group agensio, 0660" "$(stat -c '%U %G %a' $S1)" "web1 agensio 660"

# The rules: a clean layout passes, each violation is named.
rc=0; "$BIN" -t -c $T/agensio.toml > $T/t.out 2>&1 || rc=$?; check "-t passes on the clean layout" "$rc" "0"
chmod 644 $T/web1/site/public/.env
rc=0; "$BIN" -t -c $T/agensio.toml > $T/t.out 2>&1 || rc=$?
# Named as a warning and the site served (2026-10-22): a site set aside makes the file no more private;
# a start or reload made as root has the helper tighten it (tests/provision.sh).
check "-t names a world-readable .env as a warning and passes" "$rc $(grep -c 'warning: site one: .*/.env is readable by other users' $T/t.out)" "0 1"
chmod 640 $T/web1/site/public/.env
chgrp web2 $S2
"$BIN" -t -c $T/agensio.toml > $T/t.out 2>&1 || true
check "-t refuses a socket with the wrong group" "$(grep -c 'site two: socket .* expected group agensio' $T/t.out)" "1"
chgrp agensio $S2
rc=0; "$BIN" -t -c $T/agensio.toml > $T/t2.out 2>&1 || rc=$?; check "-t passes again" "$rc $(grep -c 'configuration error' $T/t2.out || true)" "0 0"
chown web1:web1 $T/web1/site/public
"$BIN" -t -c $T/agensio.toml > $T/t.out 2>&1 || true
check "-t refuses a root the server cannot read, names the fix" "$(grep -c 'site one: root .* cannot read it.*chown -h web1:agensio' $T/t.out)" "1"
bash -c "$(sed -n "s/.*site one: root .* cannot read it.*server's group: //p" $T/t.out | head -n 1)"
check "and the line puts it right" "web1 agensio 2750" "$(stat -c '%U %G %a' $T/web1/site/public)"

# Start as root, drop to agensio, serve both sites through their own pools.
"$BIN" -c $T/agensio.toml > $T/server.out 2>&1 &
SRV=$!
for i in $(seq 1 50); do nc -z 127.0.0.1 18095 2>/dev/null && break; sleep 0.1; done
check "server process runs as agensio" "$(ps -o user= -p $SRV | tr -d ' ')" "agensio"
one=$(curl -s -H 'Host: one' http://127.0.0.1:18095/)
two=$(curl -s -H 'Host: two' http://127.0.0.1:18095/)
check "site one answers 200" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: one' http://127.0.0.1:18095/)" "200"
check "site one runs PHP as web1" "$(echo "$one" | grep -o '"user":"[^"]*"')" '"user":"web1"'
check "site two runs PHP as web2" "$(echo "$two" | grep -o '"user":"[^"]*"')" '"user":"web2"'
# A size of the configuration, "512MB", is none of PHP's forms: before 0.1.0-alpha.176 the pool file held it as written
# and PHP fell back to its own 128 MB.
check "memory_limit reaches PHP as PHP reads it: 512MB is 512M, the default 256M" \
  "$(echo "$two" | grep -o '"memory":"[^"]*"') $(echo "$one" | grep -o '"memory":"[^"]*"')" '"memory":"512M" "memory":"256M"'
check "open_basedir keeps web1 out of web2's .env" "$(echo "$one" | grep -o '"other":"[^"]*"')" '"other":"denied"'
check "sessions in the site's private directory" "$(echo "$one" | grep -o "\"session\":\"[^\"]*\"")" "\"session\":\"$T/state/web1/php/one/sessions\""
check "session files written there as web1" "$([ "$(ls -l $T/state/web1/php/one/sessions | grep -c ' web1 ')" -ge 1 ] && echo yes)" "yes"
sleep 1.2  # access log flush timer
check "site log owned by agensio, group web1, 0640" "$(stat -c '%U %G %a' $T/logs/one.log)" "agensio web1 640"
check "site log has the requests" "$(grep -c 'GET / ' $T/logs/one.log)" "2"
kill $SRV; wait $SRV 2>/dev/null || true

# Started as the target user itself (systemd style) is fine; as another non-root user
# it cannot switch and says so (or cannot even open the logs, which is the same refusal).
su -s /bin/bash web1 -c "$BIN -c $T/agensio.toml" > $T/nonroot.out 2>&1 || true
check "start as a different non-root user is refused" "$(grep -c 'not root and cannot switch\|fatal:\|configuration error' $T/nonroot.out | sed 's/^[1-9][0-9]*$/1/')" "1"

# A key the server's account cannot read (the certificate work, step T1): with server.user the
# server reads the certificates as root at start and as agensio on every reload after that, so a
# root-only key works at boot and no renewal is ever loaded. -t names it with the fix, a reload
# after the start says the same and keeps the certificate; the fix applied, both are quiet. The files lie where every
# folder is root's: what a file names that another account may change is read as agensio at the start too (tests/start-links.sh).
K=$(mktemp -d /srv/agensio-tls.XXXXXX); mkdir -p $K/private $K/www $K/sites.d; echo "tls site" > $K/www/index.html; chmod 755 $K $K/www $K/sites.d
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $K/private/key.pem -out $K/cert.pem \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 2 > /dev/null 2>&1
chmod 700 $K/private; chmod 600 $K/private/key.pem; chmod 644 $K/cert.pem
cat > $K/agensio.toml <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
pid_file = "$K/agensio.pid"
[log]
access = "off"
error = "$K/error.log"
EOF
cat > $K/sites.d/tls.toml <<EOF
[[site]]
server_name = ["localhost"]
listen = ["127.0.0.1:18461"]
root = "$K/www"
tls = { cert = "$K/cert.pem", key = "$K/private/key.pem" }
EOF
touch $K/error.log; chown agensio $K/error.log
"$BIN" -t -c $K/agensio.toml > $K/t.out 2>&1 || true
check "-t: a key only root can read under server.user is named, with the fix for its directory and itself" \
  "$(grep 'cannot read the key' $K/t.out | grep -c "chgrp agensio $K/private && chmod g+x $K/private.*chgrp agensio $K/private/key.pem && chmod 640 $K/private/key.pem")" "1"
"$BIN" -c $K/agensio.toml > $K/server.out 2>&1 & KS=$!
for i in $(seq 1 50); do nc -z 127.0.0.1 18461 2>/dev/null && break; sleep 0.1; done
kill -HUP $KS; sleep 0.8
check "a reload after the drop keeps the certificate and names the fix" \
  "$(curl -sk --max-time 3 --resolve localhost:18461:127.0.0.1 https://localhost:18461/) $(grep 'the certificate loaded before keeps serving' $K/error.log | grep -c "chgrp agensio $K/private/key.pem")" "tls site 1"
chgrp agensio $K/private $K/private/key.pem; chmod 750 $K/private; chmod 640 $K/private/key.pem
"$BIN" -t -c $K/agensio.toml > $K/t2.out 2>&1 || true
kill -HUP $KS; sleep 0.8
check "the key given the server's group: -t is quiet, the next reload loads it" \
  "$(grep -c 'cannot read the key' $K/t2.out) $(grep -c 'the certificate loaded before keeps serving' $K/error.log) $(curl -sk --max-time 3 --resolve localhost:18461:127.0.0.1 https://localhost:18461/)" "0 1 tls site"
kill $KS; wait $KS 2>/dev/null || true

# A burst on cold generated pools (the alpha.66 report): php-fpm's ondemand forks one child per
# event on its socket, and a child on a kept connection never accepts again while it stays open,
# so FastCGI connections opened together waited in the backlog until read_timeout (504). 120
# requests of a 150 ms script over 30 connections, read_timeout 5 s: every one answered, on an
# ondemand pool and a dynamic one.
B=$T/burst; mkdir -p $B/run $B/state $B/pool.d
for u in web3 web4; do
  id -u $u >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin $u
  mkdir -p $B/$u/public; echo '<?php usleep(150000); echo "slow\n";' > $B/$u/public/slow.php
  chown -R $u:agensio $B/$u; chmod 2750 $B/$u $B/$u/public; chmod 644 $B/$u/public/slow.php
done
cat > $B/agensio.toml <<EOF
[server]
workers = 1
user = "agensio"
pools_run = "$B/run"
state_dir = "$B/state"
[log]
access = "off"
error = "$T/logs/burst-error.log"
[php.runtimes."$PHPV"]
fpm = "$FPM"
conf = "$B/fpm.conf"
pools = "$B/pool.d"
[[site]]
server_name = ["ondemand.test"]
listen = ["127.0.0.1:18097"]
root = "$B/web3/public"
user = "web3"
app = "php"
php = { pm = "ondemand", read_timeout = 5 }
[[site]]
server_name = ["dynamic.test"]
listen = ["127.0.0.1:18097"]
root = "$B/web4/public"
user = "web4"
app = "php"
php = { pm = "dynamic", read_timeout = 5 }
EOF
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/pool.d/*.conf\n' $B $B $B > $B/fpm.conf
"$BIN" pools -c $B/agensio.toml > /dev/null || true
$FPM -y $B/fpm.conf -D
for i in $(seq 1 50); do [ -S $B/run/agensio-web3-*.sock ] && [ -S $B/run/agensio-web4-*.sock ] && break; sleep 0.1; done
"$BIN" -c $B/agensio.toml > $B/server.out 2>&1 & BS=$!
for i in $(seq 1 50); do nc -z 127.0.0.1 18097 2>/dev/null && break; sleep 0.1; done
cat > $B/burst.py <<'EOF'
import http.client, sys, threading, time
host, codes, lock, t0 = sys.argv[1], [], threading.Lock(), time.time()
def run():
    c = http.client.HTTPConnection("127.0.0.1", 18097, timeout=30)
    for _ in range(4):
        try:
            c.request("GET", "/slow.php", headers={"Host": host}); r = c.getresponse(); r.read(); s = r.status
        except Exception:
            s = 0; c = http.client.HTTPConnection("127.0.0.1", 18097, timeout=30)
        with lock: codes.append(s)
ts = [threading.Thread(target=run) for _ in range(30)]
for t in ts: t.start()
for t in ts: t.join()
print(codes.count(200), codes.count(504), "%.2f" % (time.time() - t0))
EOF
for h in ondemand.test dynamic.test; do curl -s -o /dev/null -H "Host: $h" http://127.0.0.1:18097/slow.php; done   # one request each first
read -r od_ok od_504 od_s < <(python3 $B/burst.py ondemand.test)
read -r dy_ok dy_504 dy_s < <(python3 $B/burst.py dynamic.test)
echo "     burst: ondemand $od_ok answered, $od_504 x 504, ${od_s} s; dynamic $dy_ok, $dy_504 x 504, ${dy_s} s"
check "a burst on a cold ondemand pool: all 120 answered, none waits for read_timeout" "$od_ok $od_504" "120 0"
check "the same burst on a dynamic pool" "$dy_ok $dy_504" "120 0"
kill $BS; wait $BS 2>/dev/null || true
kill "$(cat $B/fpm.pid)" 2>/dev/null || true

# More workers than children: each worker kept a connection to a static or dynamic pool
# (max_connections = children / workers, at least 1), so 4 workers held 4 connections to 2
# children, and a request on a connection no child would take waited until read_timeout. 8
# connections x 2 requests of the 150 ms script, read_timeout 5 s: every one answered.
W=$T/wide; mkdir -p $W/run $W/state $W/pool.d
for u in web5 web6; do
  id -u $u >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin $u
  mkdir -p $W/$u/public; echo '<?php usleep(150000); echo "slow\n";' > $W/$u/public/slow.php
  chown -R $u:agensio $W/$u; chmod 2750 $W/$u $W/$u/public; chmod 644 $W/$u/public/slow.php
done
cat > $W/agensio.toml <<EOF
[server]
workers = 4
user = "agensio"
pools_run = "$W/run"
state_dir = "$W/state"
[log]
access = "off"
error = "$T/logs/wide-error.log"
[php.runtimes."$PHPV"]
fpm = "$FPM"
conf = "$W/fpm.conf"
pools = "$W/pool.d"
[[site]]
server_name = ["static.test"]
listen = ["127.0.0.1:18098"]
root = "$W/web5/public"
user = "web5"
app = "php"
php = { pm = "static", children = 2, read_timeout = 5 }
[[site]]
server_name = ["dynamic.test"]
listen = ["127.0.0.1:18098"]
root = "$W/web6/public"
user = "web6"
app = "php"
php = { pm = "dynamic", children = 2, read_timeout = 5 }
EOF
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/pool.d/*.conf\n' $W $W $W > $W/fpm.conf
"$BIN" pools -c $W/agensio.toml > /dev/null || true
$FPM -y $W/fpm.conf -D
for i in $(seq 1 50); do [ -S $W/run/agensio-web5-*.sock ] && [ -S $W/run/agensio-web6-*.sock ] && break; sleep 0.1; done
"$BIN" -c $W/agensio.toml > $W/server.out 2>&1 & WS=$!
for i in $(seq 1 50); do nc -z 127.0.0.1 18098 2>/dev/null && break; sleep 0.1; done
cat > $W/burst.py <<'EOF'
import http.client, sys, threading, time
host, codes, lock, t0 = sys.argv[1], [], threading.Lock(), time.time()
def run():
    c = http.client.HTTPConnection("127.0.0.1", 18098, timeout=30)
    for _ in range(2):
        try:
            c.request("GET", "/slow.php", headers={"Host": host}); r = c.getresponse(); r.read(); s = r.status
        except Exception:
            s = 0; c = http.client.HTTPConnection("127.0.0.1", 18098, timeout=30)
        with lock: codes.append(s)
ts = [threading.Thread(target=run) for _ in range(8)]
for t in ts: t.start()
for t in ts: t.join()
print(codes.count(200), codes.count(504), "%.2f" % (time.time() - t0))
EOF
read -r st_ok st_504 st_s < <(python3 $W/burst.py static.test)
read -r dw_ok dw_504 dw_s < <(python3 $W/burst.py dynamic.test)
echo "     4 workers, 2 children: static $st_ok answered, $st_504 x 504, ${st_s} s; dynamic $dw_ok, $dw_504 x 504, ${dw_s} s"
check "4 workers before a static pool of 2 children: all 16 answered, none waits for read_timeout" "$st_ok $st_504" "16 0"
check "the same before a dynamic pool of 2 children" "$dw_ok $dw_504" "16 0"
kill $WS; wait $WS 2>/dev/null || true
kill "$(cat $W/fpm.pid)" 2>/dev/null || true

# An account deleted while its site's file stays (the alpha.176 report, F1). php-fpm stops at a pool whose account is gone,
# and then no site of that version has PHP. agensio repairs nothing there: it says which account, what follows and what to do,
# in `agensio pools`, in `-t`, at the start and in health, and the steps it names are walked here. php-fpm's service is the
# one this test starts, so a stand-in for systemctl says that it is not running.
G=$T/gone; mkdir -p $G/sites.d $G/run $G/state $G/logs $G/pool.d /run/systemd/system
chown agensio:agensio $G/sites.d $G/run $G/state $G/logs
for u in stays gone1; do
  id -u $u > /dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -d $G/state/$u $u
  mkdir -p $G/$u; echo '<?php echo "ok";' > $G/$u/index.php; chown -R $u:agensio $G/$u; chmod 2750 $G/$u
  printf '[[site]]\nserver_name = ["%s.test"]\nlisten = ["127.0.0.1:18096"]\nroot = "%s"\nuser = "%s"\napp = "php"\n' $u $G/$u $u > $G/sites.d/$u.test.toml
  printf 'access_log = "off"\n' >> $G/sites.d/$u.test.toml
done
chown agensio:agensio $G/sites.d/*.toml
cat > $G/agensio.toml <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
pools_run = "$G/run"
state_dir = "$G/state"
pid_file = "$G/agensio.pid"
[log]
access = "off"
error = "$G/logs/error.log"
[control]
socket = "$G/control.sock"
[php.runtimes."$PHPV"]
fpm = "$FPM"
conf = "$G/fpm.conf"
pools = "$G/pool.d"
unit = "php-test-fpm"
EOF
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/pool.d/*.conf\n' $G $G $G > $G/fpm.conf
"$BIN" pools -c $G/agensio.toml > /dev/null || true
mv /usr/bin/systemctl /usr/bin/systemctl.agensio-orig
printf '#!/bin/sh\n[ "$1" = show ] && echo ActiveState=inactive\nexit 0\n' > /usr/bin/systemctl; chmod 755 /usr/bin/systemctl
userdel gone1 2> /dev/null
names() { grep -c "account 'gone1' does not exist.*php-fpm $PHPV does not start while .*no PHP site on $PHPV answers" "$1"; }
rc=0; "$BIN" pools -c $G/agensio.toml > $G/pools.out 2>&1 || rc=$?
check "an account deleted, its site's file left: agensio pools names it, its pool file and what follows" "$rc $(names $G/pools.out) $(grep -c "agensio-gone1-.*\.conf" $G/pools.out)" "0 1 1"
check "-t says the same of the site" "$("$BIN" -t -c $G/agensio.toml > $G/t.out 2>&1; names $G/t.out) $(grep -c 'site gone1.test: ' $G/t.out)" "1 1"
check "php-fpm does not start" "$($FPM -y $G/fpm.conf > $G/fpm.out 2>&1 && echo started || grep -c "cannot get uid for user 'gone1'" $G/fpm.out)" "1"
"$BIN" -c $G/agensio.toml > $G/server.out 2>&1 & GS=$!
for i in $(seq 1 50); do [ -S $G/control.sock ] && nc -z 127.0.0.1 18096 2>/dev/null && break; sleep 0.1; done
check "the start's error log too" "$(names $G/logs/error.log)" "1"
"$BIN" ctl health --socket $G/control.sock > $G/health.json || true
finding() { python3 -c 'import json,sys; f=[x for x in json.load(open(sys.argv[1]))["findings"] if x["code"]==sys.argv[2]]; print(len(f), f[0]["message"], "|", f[0]["fix"]) if f else print("none")' $G/health.json $1 > $G/$1; }
finding hosting_rule; finding php_fpm_inactive
check "health: the rule's finding says it and no longer that the other sites are not affected" "$(names $G/hosting_rule) $(grep -c 'other sites are not affected' $G/hosting_rule)" "1 0"
check "health: the stopped php-fpm's fix settles the account first, then starts it" \
  "$(grep -c "| $G/pool.d/agensio-gone1-.*account 'gone1'.*create the account, or delete the site.*then agensio reload, then systemctl enable --now php-test-fpm" $G/php_fpm_inactive)" "1"
code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1.test" http://127.0.0.1:18096/; }
before=$(code stays); rm $G/sites.d/gone1.test.toml; "$BIN" reload -c $G/agensio.toml > /dev/null 2>&1
for i in $(seq 1 50); do [ ! -e $G/pool.d/agensio-gone1-*.conf ] && break; sleep 0.1; done
$FPM -y $G/fpm.conf > $G/fpm.out 2>&1 || true
for i in $(seq 1 50); do [ "$(code stays)" = 200 ] && break; sleep 0.1; done
check "those steps, the site deleted: the other site's PHP is back" "$before $(code stays) $("$BIN" pools -c $G/agensio.toml 2>&1)" "502 200 pools up to date (1)"
kill $GS; wait $GS 2>/dev/null || true; kill "$(cat $G/fpm.pid)" 2>/dev/null || true

echo "pools: $pass passed, $fail failed"
if [ $fail != 0 ]; then echo "--- server.out"; cat $T/server.out; echo "--- error.log"; cat $T/logs/error.log 2>/dev/null; echo "--- fpm.log"; cat $T/fpm.log 2>/dev/null | tail -5; echo "--- nonroot.out"; cat $T/nonroot.out; fi
[ $fail = 0 ]
