#!/usr/bin/env bash
# Laravel Rust and Laravel Go behind agensio, as their deployment guides describe it (docs/design-site-operations.md 28):
# the bed's two real applications (bench/laravel-compiled/setup.sh makes them, with the routes /api/bed/*) each made into
# the release the guide puts on a server (the binary, public/, storage/ and for Rust resources/views/), installed through
# the control plane alone, as root in a container whose PID 1 is systemd, and then held to what the guides promise behind
# a proxy that ends TLS: /up and the pages over HTTP/1.1, HTTP/2 and HTTP/3; the built frontend from disk; the client's
# own address and https as the application sees them (it trusts 127.0.0.1, the guides' "trust your load balancer"), a
# forged X-Forwarded-For ignored; server-sent events passed as they are written; a form with a 10 MB file reaching the
# application and a 17 MB one refused by agensio; a restart (SIGTERM) letting a slow request finish; the queue worker and the scheduler;
# a new binary waiting for a person's approval before it starts; the application's port closed to the host's other
# accounts; the site deleted with its units. Skipped when setup.sh has not made the applications.
#   (agensio-devbox:systemd as in tests/services.sh)
#   docker run -d --name agensio-lc --privileged --tmpfs /run --tmpfs /run/lock -v "$PWD:$PWD" -w "$PWD" agensio-devbox:systemd
#   docker exec -w "$PWD" agensio-lc tests/laravel-compiled.sh build/agensio; docker stop agensio-lc; docker container rm agensio-lc
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "laravel-compiled: needs root; skipped"; exit 0; }
[ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] || { echo "laravel-compiled: needs systemd as PID 1 (agensio-devbox:systemd); skipped"; exit 0; }
BED=$(cd "$(dirname "$0")/../bench/laravel-compiled" && pwd)/apps
[ -x "$BED/rust/target/release/rust" ] && [ -x "$BED/go/app" ] || { echo "laravel-compiled: bench/laravel-compiled/setup.sh has not made the applications; skipped"; exit 0; }
grep -q '/bed/events' "$BED/go/routes/api.go" || { echo "laravel-compiled: the bed's applications predate the /api/bed routes: bench/laravel-compiled/setup.sh adds them; skipped"; exit 0; }
# From where a package puts it: the scheduler's unit runs this binary, with ProtectHome.
install -m 755 "$(readlink -f "${1:-build/agensio}")" /usr/local/sbin/agensio-lc-test; BIN=/usr/local/sbin/agensio-lc-test
T=$(mktemp -d /srv/agensio-lc.XXXXXX); chmod 755 "$T"
IP=$(hostname -I | awk '{print $1}')   # a client that is not loopback, so the address the application sees is the client's
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() {
  for f in /etc/systemd/system/agensio-app-lr1.service /etc/systemd/system/agensio-queue-lr1.service /etc/systemd/system/agensio-app-lg1.service \
           /etc/systemd/system/agensio-queue-lg1.service /etc/systemd/system/agensio-schedule-lr.test.* /etc/systemd/system/agensio-schedule-lg.test.*; do
    [ -e "$f" ] && { systemctl disable --now "$(basename "$f")" > /dev/null 2>&1; rm -f "$f"; }
  done
  systemctl daemon-reload; nft delete table inet agensio 2>/dev/null
  [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; sleep 0.3
  for u in lr1 lg1; do pkill -9 -u $u 2>/dev/null; userdel $u 2>/dev/null; done
  rm -rf "$T" /usr/local/sbin/agensio-lc-test
}
[ -n "${LC_KEEP:-}" ] || trap cleanup EXIT   # LC_KEEP=1 leaves everything running, for a look by hand
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/certs $T/rel; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
for d in lr lg; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=$d.test -addext subjectAltName=DNS:$d.test -keyout $T/certs/$d.key -out $T/certs/$d.pem 2>/dev/null
  chown agensio:agensio $T/certs/$d.key; chmod 640 $T/certs/$d.key; chmod 644 $T/certs/$d.pem
done
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
protocols = ["h2", "h1", "h3"]   # the order is ALPN preference: h2 first, as the default
pid_file = "$T/agensio.pid"
state_dir = "$T/state"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
sites_root = "$T/www"
app_ports = "18601-18609"
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:18680"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
# A request over TLS to the site from the client address $IP: curl's own options after the path.
req() { local d=$1 path=$2; shift 2; curl -sk --resolve $d.test:18643:$IP "$@" "https://$d.test:18643$path"; }
# The answer's head, one field a line without its CR, in $T/head; grep reads the file (with pipefail, grep -q ending
# early fails the writer's side of a pipe, and the check with it).
head_of() { local d=$1 path=$2; shift 2; req $d "$path" "$@" -D $T/head.raw -o /dev/null > /dev/null; tr -d '\r' < $T/head.raw > $T/head; }

lc() {  # lc KIND DOMAIN ACCOUNT BINARY-IN-THE-BED DATABASE_URL
  local kind=$1 d=$2 acct=$3 bedbin=$4 db=$5 bin
  bin=$(basename "$bedbin")
  local R=$T/rel/$kind APP=$T/www/$d.test/app
  # The release, as the guide lists what goes on the server; no .env (the production settings are the site's environment).
  mkdir -p $R/storage/app; cp "$BED/$kind/$bedbin" $R/$bin; cp -r "$BED/$kind/public" $R/public
  [ $kind = rust ] && mkdir -p $R/resources && cp -r "$BED/$kind/resources/views" $R/resources/views
  tar -C $R -czf $T/rel/$kind.tgz .
  ctl site-create --domain $d.test --app laravel-$kind --root $APP --user $acct --cert $T/certs/$d.pem --key $T/certs/$d.key \
    --listen-tls 0.0.0.0:18643 --listen-plain 0.0.0.0:18680 --queue-worker --scheduler --yes --reason lc > $T/out
  local port; port=$(j 'd["spec"]["upstream"].rsplit(":", 1)[1]')
  check "$kind: site-create gave the application a port of app_ports" "yes" "$([ "$port" -ge 18601 ] && [ "$port" -le 18609 ] && echo yes || echo "$port")"
  ctl upload $kind.tgz $T/rel/$kind.tgz > /dev/null
  ctl site-install $d.test --file $kind.tgz --yes --reason lc > $T/out
  check "$kind: the release installed as $acct: the binary found and approved, the frontend built$([ $kind = rust ] && echo ', the views there'), APP_KEY generated" "$bin True True True yes" \
    "$(j 'd["facts"]["entry_guess"], d["facts"]["frontend_built"], d["facts"].get("views", True), "APP_KEY generated" in " ".join(d.get("done", []))') $([ "$(stat -c %U $APP/$bin)" = $acct ] && echo yes)"
  ctl site-update $d.test --entry $bin --yes --reason lc > /dev/null
  ctl site-env-set $d.test --set "DATABASE_URL=$db" --set SESSION_DRIVER=cookie --set LOG_LEVEL=warning --yes --reason lc > /dev/null
  ctl site-task $d.test migrate_force --yes --reason lc > $T/out
  check "$kind: migrate_force ran the binary's migrations at once (the install approved the binary)" "True" "$(j 'd["ok"]')"
  ctl site-service $d.test install --yes --reason lc > $T/out
  check "$kind: the units installed and running: the server, the queue worker, the scheduler's timer" "active active active" \
    "$(systemctl is-active agensio-app-$acct.service agensio-queue-$acct.service agensio-schedule-$d.test.timer | tr '\n' ' ' | sed 's/ $//')"
  for _ in $(seq 1 50); do [ "$(req $d /up -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.2; done
  check "$kind: /up, the guides' health check, over HTTP/1.1, HTTP/2 and HTTP/3" "200:1.1 200:2 200:3" \
    "$(req $d /up --http1.1 -o /dev/null -w '%{http_code}:%{http_version}') $(req $d /up --http2 -o /dev/null -w '%{http_code}:%{http_version}') $(req $d /up --http3-only -o /dev/null -w '%{http_code}:%{http_version}')"
  check "$kind: the welcome page from the application, its own X-Frame-Options with it" "200 yes yes" \
    "$(req $d / -o $T/page -w '%{http_code}') $(grep -qi laravel $T/page && echo yes) $(head_of $d /; grep -qi '^x-frame-options: SAMEORIGIN' $T/head && echo yes)"
  local asset; asset=$(cd $APP/public && ls build/assets/*.js | head -1)
  # A file written in this second or the one before is served uncached with no-store (file_settled, handlers/static.hpp):
  # the install has just written these, so the check waits until they are two seconds old.
  sleep 2
  check "$kind: /$asset from disk: a year, immutable, never the application's (no X-Frame-Options)" "200 yes no" \
    "$(req $d /$asset -o /dev/null -w '%{http_code}') $(head_of $d /$asset; grep -qi '^cache-control: public, max-age=31536000, immutable$' $T/head && echo yes) $(grep -qi '^x-frame-options' $T/head && echo yes || echo no)"
  req $d /api/bed/ip -H 'X-Forwarded-For: 6.6.6.6' -H 'X-Forwarded-Proto: http' > $T/out
  check "$kind: the application sees the client's own address and https, never what the client claimed" "$IP True yes" "$(j 'd["ip"], d["secure"], "yes" if d["origin"].startswith("https://'$d'.test") else d["origin"]')"
  check "$kind: the project's .env, its other .env files (alpha.156) and .git are 404 from agensio, never forwarded" "404 404 404 404" "$(req $d /.env -o /dev/null -w '%{http_code}') $(req $d /.env.production -o /dev/null -w '%{http_code}') $(req $d /.env.backup -o /dev/null -w '%{http_code}') $(req $d /.git/config -o /dev/null -w '%{http_code}')"
  # Server-sent events: three ticks a second apart, each passed on as written.
  python3 - "$IP" $d.test > $T/events <<'PY'
import http.client, socket, ssl, sys, time
ip, host = sys.argv[1], sys.argv[2]
# To the client address, with the site's name in the handshake (SNI), as a browser sends it.
class Conn(http.client.HTTPSConnection):
    def connect(self):
        raw = socket.create_connection((ip, 18643), timeout=10)
        self.sock = ssl._create_unverified_context().wrap_socket(raw, server_hostname=host)
c = Conn(host, 18643, timeout=10)
c.request("GET", "/api/bed/events", headers={"Accept": "text/event-stream"})
r = c.getresponse()
start, seen = time.time(), []
while len(seen) < 3:
    line = r.fp.readline()
    if not line: break
    if b"tick" in line: seen.append(round(time.time() - start, 2))
print(r.status, r.getheader("content-type"), "first-early" if seen and seen[0] < 0.8 else "first-late", "spread" if len(seen) == 3 and seen[2] - seen[0] >= 1.5 else "bunched", len(seen))
PY
  check "$kind: an event stream passes each event as it is written" "200 text/event-stream first-early spread 3" "$(cat $T/events)"
  # Uploads: a form with a 10 MB file reaches the application whole (agensio's limit is the framework's 16 MB for a form
  # with files, against agensio's 1 MB default); a 17 MB one is refused by agensio itself, before the application.
  head -c 10000000 /dev/zero > $T/ten; head -c 17000000 /dev/zero > $T/seventeen
  check "$kind: a form with a 10 MB file reaches the application whole; 17 MB is agensio's 413" "200 10000000 413 yes" \
    "$(req $d /api/bed/upload -F file=@$T/ten -H 'Accept: application/json' -o $T/out -w '%{http_code}') $(j 'd["bytes"]') $(req $d /api/bed/upload -F file=@$T/seventeen -o $T/body -w '%{http_code}') $(grep -q 'agensio</center>' $T/body && echo yes)"
  check "$kind: compression stays off unless asked" "none" "$(head_of $d /$asset -H 'Accept-Encoding: br, gzip'; grep -i '^content-encoding' $T/head || echo none)"
  # SIGTERM lets a request in flight finish (SERVER_SHUTDOWN_TIMEOUT, 20 s, below the unit's TimeoutStopSec).
  req $d /api/bed/slow -o $T/slow -w '%{http_code}' > $T/slowcode & local slow=$!
  sleep 0.8; ctl site-service $d.test restart --yes --reason lc > /dev/null; wait $slow
  check "$kind: a restart lets a slow request finish" "200 slow done" "$(cat $T/slowcode) $(cat $T/slow)"
  for _ in $(seq 1 50); do [ "$(req $d /up -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.2; done
  check "$kind: the tasks of a deploy: queue_restart, schedule_interrupt" "True True" "$(ctl site-task $d.test queue_restart --yes --reason lc | python3 -c 'import json,sys; print(json.load(sys.stdin)["ok"])') $(ctl site-task $d.test schedule_interrupt --yes --reason lc | python3 -c 'import json,sys; print(json.load(sys.stdin)["ok"])')"
  systemctl start agensio-schedule-$d.test.service
  check "$kind: the scheduler's minute: schedule_run through agensio as $acct" "success" "$(systemctl show -p Result --value agensio-schedule-$d.test.service)"
  # A new release's binary (here the same program with a byte more, so another checksum): its restart waits for a person.
  cp $APP/$bin $T/rel/new-$kind && printf '\n' >> $T/rel/new-$kind && install -o $acct -g $acct -m 750 $T/rel/new-$kind $APP/$bin.new && mv -f $APP/$bin.new $APP/$bin
  ctl health > $T/out
  check "$kind: health names the binary that is not the approved one" "yes" "$(j '"yes" if any(f["code"] == "site_binary_unapproved" and f.get("site") == "'$d'.test" for f in d["findings"]) else "no"')"
  ctl site-service $d.test restart --yes --reason lc > $T/out
  for _ in $(seq 1 50); do [ "$(req $d /up -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.2; done
  check "$kind: the restart of the new binary waited for approval, then ran it" "yes 200" \
    "$(grep -q "sites/$d.test/service (lc): waits for approval [0-9a-f]*: starts the site's binary $APP/$bin, which changed since a person approved it" $T/logs/audit.log && echo yes) $(req $d /up -o /dev/null -w '%{http_code}')"
  # The application's port, from this host: agensio's account and root only, once the rendered ruleset is loaded.
  "$BIN" protection -c $T/agensio.toml --nft --out $T/fw.nft > /dev/null && nft -f $T/fw.nft
  check "$kind: the port $port: refused to $acct, open to agensio; the site through agensio still served" "000 200 200" \
    "$(su -s /bin/sh $acct -c "curl -s -o /dev/null -w %{http_code} --max-time 3 -H 'Host: $d.test' http://127.0.0.1:$port/up") $(su -s /bin/sh agensio -c "curl -s -o /dev/null -w %{http_code} --max-time 3 -H 'Host: $d.test' http://127.0.0.1:$port/up") $(req $d /up -o /dev/null -w '%{http_code}')"
  nft delete table inet agensio
}

[ -z "${LC_ONLY:-}" ] || [ "$LC_ONLY" = rust ] && lc rust lr lr1 target/release/rust 'sqlite://storage/app/database.sqlite?mode=rwc'
[ -z "${LC_ONLY:-}" ] || [ "$LC_ONLY" = go ] && lc go lg lg1 app 'sqlite:storage/database.sqlite'
[ -n "${LC_KEEP:-}" ] && { echo "kept: $T"; exit 0; }

ctl site-delete lr.test --files --yes --reason lc > $T/out
check "deleted with its files: the units stopped and removed, the other site still served" "no no 200" \
  "$([ -e /etc/systemd/system/agensio-app-lr1.service ] && echo yes || echo no) $(systemctl is-active -q agensio-queue-lr1.service && echo yes || echo no) $(req lg /up -o /dev/null -w '%{http_code}')"
echo "laravel-compiled: $pass passed, $fail failed"
[ $fail = 0 ] || { echo "--- error.log"; tail -30 $T/logs/error.log; echo "--- audit"; tail -20 $T/logs/audit.log; echo "--- last out"; cat $T/out 2>/dev/null | head -c 2000; }
[ $fail = 0 ]
