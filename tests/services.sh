#!/usr/bin/env bash
# F14 for the units agensio renders (docs/design-site-operations.md 28.9): a site's units put in place, started,
# restarted, stopped and removed through the control plane, by the root helper, with systemd itself as PID 1. The
# site is a Laravel Go one whose binary is a small C program built here (it serves HTTP on SERVER_HOST:SERVER_PORT
# and answers with the variables it was given; with a subcommand it prints it, and queue:work waits for SIGTERM),
# so the checksum approval of 28.10 is exercised on the units too: an install waits for one code that covers the
# binary, a restart of another binary waits again. A unit file root wrote by hand is refused, never replaced; the
# scheduler's timer runs the schedule_run task; a site deleted with its files loses its units.
#   printf 'FROM agensio-devbox\nUSER root\nRUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv nftables dbus && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' \
#     | docker build -t agensio-devbox:systemd -
#   docker run -d --name agensio-services --privileged --tmpfs /run --tmpfs /run/lock -v "$PWD:$PWD" -w "$PWD" agensio-devbox:systemd
#   docker exec -w "$PWD" agensio-services tests/services.sh build/agensio; docker rm -f agensio-services
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "services: needs root; skipped"; exit 0; }
[ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] || { echo "services: needs systemd as PID 1 (agensio-devbox:systemd); skipped"; exit 0; }
# Run from where a package puts it: the scheduler's unit runs the agensio binary that runs now, with ProtectHome, which
# hides a build tree under /home.
install -m 755 "$(readlink -f "${1:-build/agensio}")" /usr/local/sbin/agensio-services-test; BIN=/usr/local/sbin/agensio-services-test
# Not below /tmp: the units run with PrivateTmp and ProtectHome, so a site there would be out of their sight.
T=$(mktemp -d /srv/agensio-services.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() {
  for u in agensio-app-s1 agensio-queue-s1 agensio-schedule-sv1.test agensio-app-s2; do
    systemctl disable --now $u.service $u.timer > /dev/null 2>&1; rm -f /etc/systemd/system/$u.service /etc/systemd/system/$u.timer
  done
  systemctl daemon-reload; nft delete table inet agensio 2>/dev/null
  [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; sleep 0.3
  for u in s1 s2; do pkill -9 -u $u 2>/dev/null; userdel $u 2>/dev/null; done; rm -rf "$T" /usr/local/sbin/agensio-services-test
}
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/src; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state

# The site's binary: a plain HTTP server on SERVER_HOST:SERVER_PORT that answers with what it was given.
cat > $T/src/app.c <<'C'
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static const char* env(const char* n) { const char* v = getenv(n); return v ? v : "-"; }
int main(int argc, char** argv) {
    if (argc > 1 && strcmp(argv[1], "queue:work") == 0) { pause(); return 0; }
    if (argc > 1) { printf("%s", argv[1]); for (int i = 2; i < argc; ++i) printf(" %s", argv[i]); printf("\n"); return 0; }
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(env("SERVER_PORT")));
    inet_pton(AF_INET, env("SERVER_HOST"), &a.sin_addr);
    if (bind(s, (struct sockaddr*)&a, sizeof a) != 0 || listen(s, 64) != 0) { perror("bind"); return 1; }
    for (;;) {
        int c = accept(s, 0, 0);
        if (c < 0) continue;
        char req[4096]; size_t got = 0; ssize_t n;
        while (got < sizeof req - 1 && (n = read(c, req + got, sizeof req - 1 - got)) > 0) { got += (size_t)n; req[got] = 0; if (strstr(req, "\r\n\r\n")) break; }
        char body[1024];
        int len = snprintf(body, sizeof body, "version=%s env=%s debug=%s url=%s db=%s\n", VERSION, env("APP_ENV"), env("APP_DEBUG"), env("APP_URL"), env("DATABASE_URL"));
        char head[256];
        int hl = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len);
        (void)!write(c, head, (size_t)hl); (void)!write(c, body, (size_t)len); close(c);
    }
}
C
cc -O1 -DVERSION='"1"' -o $T/src/app1 $T/src/app.c && cc -O1 -DVERSION='"2"' -o $T/src/app2 $T/src/app.c || { echo "services: no compiler; skipped"; exit 0; }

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
app_ports = "18501-18509"
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:18599"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
approve() { python3 "$(dirname "$0")/approve-code.py" $CS $T/agensio.toml "$BIN" "$@"; }
service() { curl -sS -o $T/out -w '%{http_code}' --unix-socket $CS -X POST -H 'Content-Type: application/json' -d "{\"action\":\"$2\",\"confirm\":true,\"reason\":\"svc\"${3:-}}" http://control/v1/sites/$1/service; }
active() { systemctl is-active "$@" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }

APP=$T/www/sv1.test/app
ctl site-create --domain sv1.test --app laravel-go --root $APP --user s1 --https none --listen-plain 127.0.0.1:18500 --queue-worker --scheduler --yes --reason svc > $T/out
check "site-create without an upstream: the first free port of [control] app_ports, said in the answer" "http://127.0.0.1:18501 yes" "$(j 'd["spec"]["upstream"]') $(j '"yes" if any("18501 assigned from [control] app_ports" in x for x in d["done"]) else d["done"]')"
install -o s1 -g s1 -m 750 $T/src/app1 $APP/app
ctl site-update sv1.test --entry app --yes --reason svc > /dev/null
ctl site-env-set sv1.test --set DATABASE_URL=sqlite:storage/app.sqlite --yes --reason svc > /dev/null
check "dry run: three units absent, the binary not approved" "200 absent absent absent absent False" "$(service sv1.test install ',"dry_run":true') $(j '" ".join(u["state"] for u in d["units"])') $(j 'd["binary_approved"]')"
# What the person approving an install reads, and the agent's dry run says (the alpha.153 trial, F4: the request's raw JSON): each
# unit's file, what it runs and as whom, and the systemctl commands the helper runs.
check "dry run: each unit's program and account, and the systemctl commands an install runs" \
  "$APP/app s1 $APP/app queue:work s1 agensio systemctl daemon-reload|systemctl enable --now agensio-app-s1.service agensio-queue-s1.service agensio-schedule-sv1.test.timer" \
  "$(service sv1.test install ',"dry_run":true' > /dev/null; j 'd["units"][0]["runs"], d["units"][0]["as"], d["units"][1]["runs"], d["units"][1]["as"], d["units"][2]["as"], "|".join(d["would_run"])' | tr -d "(),'")"
check "install: one approval for the units and the binary, naming its SHA-256" "202 2 yes" "$(service sv1.test install) $(j 'len(d["needs_approval"])') $(j '"yes" if "'$(sha256sum $T/src/app1 | cut -d" " -f1)'" in d["needs_approval"][1] else d["needs_approval"]')"
check "install: the preview names each unit's file, what it runs as whom, and root's commands, not the request" "yes yes yes yes no" \
  "$(for want in 'writes /etc/systemd/system/agensio-app-s1.service (new)' "runs $APP/app as s1" 'starts agensio-schedule-sv1.test.service on the calendar *-*-* *:*:00' 'systemctl enable --now agensio-app-s1.service'; do
       W="$want" python3 -c "import json,os; print('yes' if os.environ['W'] in json.load(open('$T/out'))['preview'] else json.load(open('$T/out'))['preview'])"; done | tr '\n' ' ')$(j '"yes" if d["preview"].startswith("POST ") else "no"')"
ID=$(j 'd["id"]'); approve "$ID" > $T/approved
check "approved: the units written by agensio, enabled and started; the binary is the site's approved one" "True yes active active active yes" \
  "$(python3 -c "import json; print(json.load(open('$T/approved'))['results'][0]['result']['ok'])") $(head -1 /etc/systemd/system/agensio-app-s1.service | grep -q '^# agensio: the application service of sv1.test' && echo yes) $(active agensio-app-s1.service agensio-queue-s1.service agensio-schedule-sv1.test.timer) $(python3 -c "import json; print('yes' if json.load(open('$T/state/.server/approved-binaries'))['sv1.test']['how'] == 'service' else 'no')")"
for _ in $(seq 1 30); do curl -sf -o /dev/null -H 'Host: sv1.test' http://127.0.0.1:18500/ && break; sleep 0.2; done
curl -sf -o /dev/null -H 'Host: sv1.test' http://127.0.0.1:18500/ || journalctl -u agensio-app-s1.service -n 15 --no-pager
check "through agensio: the binary runs as the unit says (production, no debug, the site's URL, the environment file's DATABASE_URL)" "version=1 env=production debug=false url=http://sv1.test db=sqlite:storage/app.sqlite" "$(curl -s -H 'Host: sv1.test' http://127.0.0.1:18500/)"
check "the binary runs as s1, the queue worker too" "s1 s1" "$(ps -o user= -p $(systemctl show -p MainPID --value agensio-app-s1.service) | tr -d ' ') $(ps -o user= -p $(systemctl show -p MainPID --value agensio-queue-s1.service) | tr -d ' ')"
check "restart: at once, the operator's" "200 active" "$(service sv1.test restart) $(active agensio-app-s1.service)"
for _ in $(seq 1 30); do curl -sf -o /dev/null -H 'Host: sv1.test' http://127.0.0.1:18500/ && break; sleep 0.2; done  # the restarted process binds its port
check "install again, nothing changed: no approval of the binary needed, every unit current" "200 current current current current" "$(service sv1.test install ',"dry_run":true') $(j '" ".join(u["state"] for u in d["units"])')"
# Another binary in its place: a restart waits for its approval, then runs it.
install -o s1 -g s1 -m 750 $T/src/app2 $APP/app.new && mv -f $APP/app.new $APP/app
check "another binary: the restart waits for a person's code, the old process still serving" "202 yes version=1" "$(service sv1.test restart) $(j '"yes" if any("changed since a person approved it" in r for r in d["needs_approval"]) else d["needs_approval"]') $(curl -s -H 'Host: sv1.test' http://127.0.0.1:18500/ | cut -d' ' -f1)"
check "another binary: the restart's preview names the units and the command" "yes" \
  "$(j '"yes" if d["preview"].startswith("restart the units of sv1.test") and "systemctl restart agensio-app-s1.service agensio-queue-s1.service" in d["preview"] else d["preview"]')"
approve "$(j 'd["id"]')" > /dev/null
for _ in $(seq 1 30); do [ "$(curl -s -H 'Host: sv1.test' http://127.0.0.1:18500/ | cut -d' ' -f1)" = version=2 ] && break; sleep 0.2; done
check "approved: restarted on the new binary" "version=2" "$(curl -s -H 'Host: sv1.test' http://127.0.0.1:18500/ | cut -d' ' -f1)"
check "stop, then start" "200 inactive 200 active" "$(service sv1.test stop) $(active agensio-app-s1.service) $(service sv1.test start) $(active agensio-app-s1.service)"
# The scheduler's timer: its service asks agensio, which runs the binary's schedule:run as s1.
systemctl start agensio-schedule-sv1.test.service; sleep 0.5
[ "$(systemctl show -p Result --value agensio-schedule-sv1.test.service)" = success ] || journalctl -u agensio-schedule-sv1.test.service -n 15 --no-pager
check "the scheduler's service ran the schedule_run task through agensio" "inactive success" "$(active agensio-schedule-sv1.test.service) $(systemctl show -p Result --value agensio-schedule-sv1.test.service)"
check "status: the server, its queue worker and the scheduler" "yes yes" "$(ctl site-service sv1.test > $T/out; j '"yes" if "queue worker agensio-queue-s1.service is active" in d["summary"] else d["summary"]') $(j '"yes" if "scheduler agensio-schedule-sv1.test.timer is on" in d["summary"] else d["summary"]')"

# The applications' ports kept to agensio's account and root (28.11): health says so until the rendered ruleset is loaded, then the site's
# own account and any other are refused at the port, while agensio (its account) and root reach it.
ctl health > $T/out
check "health: firewall_app_ports_open while no rule keeps the range" "yes" "$(j '"yes" if any(f["code"] == "firewall_app_ports_open" and "sv1.test" in f["message"] for f in d["findings"]) else [f["code"] for f in d["findings"]]')"
"$BIN" protection -c $T/agensio.toml --nft --out $T/fw.nft > /dev/null && nft -f $T/fw.nft
id -u nobody > /dev/null || useradd -r -M nobody
check "the ruleset loaded: s1 and nobody refused at 18501, agensio and root served, the site through agensio served" "000 000 200 200 200" \
  "$(su -s /bin/sh s1 -c 'curl -s -o /dev/null -w %{http_code} --max-time 3 http://127.0.0.1:18501/') $(su -s /bin/sh nobody -c 'curl -s -o /dev/null -w %{http_code} --max-time 3 http://127.0.0.1:18501/') $(su -s /bin/sh agensio -c 'curl -s -o /dev/null -w %{http_code} --max-time 3 http://127.0.0.1:18501/') $(curl -s -o /dev/null -w %{http_code} --max-time 3 http://127.0.0.1:18501/) $(curl -s -o /dev/null -w %{http_code} -H 'Host: sv1.test' http://127.0.0.1:18500/)"
ctl health > $T/out
check "health: no firewall_app_ports_open once the rule is loaded" "no" "$(j '"yes" if any(f["code"] == "firewall_app_ports_open" for f in d["findings"]) else "no"')"

# A unit file root wrote by hand at the account's path: refused, never replaced.
ctl site-create --domain sv2.test --app laravel-go --root $T/www/sv2.test/app --user s2 --upstream http://127.0.0.1:18502 --https none --listen-plain 127.0.0.1:18500 --yes --reason svc > /dev/null
install -o s2 -g s2 -m 750 $T/src/app1 $T/www/sv2.test/app/app; ctl site-update sv2.test --entry app --yes --reason svc > /dev/null
printf '[Unit]\nDescription=root s own\n[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/agensio-app-s2.service
check "a unit root wrote is root's own: the dry run says so, the install is refused at once (nothing waits for a person), the file stays" "409 root's own 409 yes Description=root s own" \
  "$(service sv2.test install ',"dry_run":true') $(j 'd["units"][0]["state"]') $(service sv2.test install) $(j '"yes" if "not a unit agensio rendered" in d.get("error", "") and "id" not in d else d') $(sed -n 2p /etc/systemd/system/agensio-app-s2.service)"
check "start with no unit of agensio's in place: refused, its dry run too, which says no call would do it" "409 no 409 yes" \
  "$(service sv2.test start ',"dry_run":true') $(j '"yes" if "hint" in d else "no"') $(service sv2.test start) $(j '"yes" if "units is installed" in d.get("error", "") else d')"

# Whose account and group a unit has (security row 83): the site's file is the server's account's to write, the unit root's.
F=$T/sites.d/sv1.test.toml; cp -p $F $T/sv1.keep; su -s /bin/sh agensio -c "sed -i 's/^user = \"s1\"/&\ngroup = \"disk\"/' $F"
check "a group that is not the account's, in a file of the server's account: no unit is installed with it" "409 yes no" \
  "$(service sv1.test install) $(j '"yes" if "its application would run as s1, which is not in group" in d.get("error", "") else d') $(grep -q '^Group=disk' /etc/systemd/system/agensio-app-s1.service && echo yes || echo no)"
su -s /bin/sh agensio -c "sed -i 's/^group = \"disk\"/group = \"docker\"/' $F"; getent group docker > /dev/null && echo "FAIL this image has the group docker"
check "nor with a group that does not exist yet: the unit would have it on the day somebody makes it" "409 yes no" \
  "$(service sv1.test install) $(j '"yes" if "which is not in group" in d.get("error", "") else d') $(grep -q '^Group=docker' /etc/systemd/system/agensio-app-s1.service && echo yes || echo no)"
check "stopping what is installed still works" "200" "$(service sv1.test stop)"
cp -p $T/sv1.keep $F; service sv1.test start > /dev/null

# Deleted with its files: its units are stopped and removed first.
ctl site-delete sv1.test --files --yes --reason svc > $T/out; RC=$?
check "site-delete --files: the units stopped and removed, then the files into the trash" "0 yes no no no" "$RC $(j '"yes" if any("units were stopped and removed" in x for x in d.get("done", [])) else d') $([ -e /etc/systemd/system/agensio-app-s1.service ] && echo yes || echo no) $([ -e /etc/systemd/system/agensio-schedule-sv1.test.timer ] && echo yes || echo no) $(systemctl is-active -q agensio-queue-s1.service && echo yes || echo no)"
check "every action is audited, with its approver" "yes yes" "$(grep -q 'sites/sv1.test/service (svc): install of the site.s units, approved by suite-' $T/logs/audit.log && echo yes) $(grep -q 'sites/sv1.test/service (svc): restart: systemctl restart' $T/logs/audit.log && echo yes)"
echo "services: $pass passed, $fail failed"
[ $fail = 0 ] || { echo "--- error.log"; tail -20 $T/logs/error.log; echo "--- audit"; tail -20 $T/logs/audit.log; echo "--- last out"; cat $T/out 2>/dev/null; }
[ $fail = 0 ]
