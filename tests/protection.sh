#!/usr/bin/env bash
# Host protection (2026-10-02, docs/configuration.md 18) against the real nft and fail2ban: as
# root in a devbox with both installed (agensio-devbox:host) and CAP_NET_ADMIN, so nft loads
# rules into the container's own network namespace. The server runs as root with the helper
# and a site on 0.0.0.0 (public-shaped); health reports both pieces missing with root's
# commands; the rendered ruleset loads (twice: idempotent) and health sees it covering the
# port, whether it survives a reboot unknown (no systemd here); the shipped filters and the
# rendered jail start a fail2ban that reads the site's access log and bans an address after
# ten POSTs to a login path, which health and protection report; a site added later makes the
# loaded table and the installed jail stale, rendering again heals both; host_protection =
# "external" turns the findings informational, "off" removes them. Skipped without root, nft
# or fail2ban (the plain devbox has neither).
#   docker run --rm --init --user root --cap-add NET_ADMIN -v "$PWD:$PWD" -w "$PWD" agensio-devbox:host tests/protection.sh build/agensio
# agensio-devbox:host is agensio-devbox plus nftables, fail2ban and iproute2:
#   printf 'FROM agensio-devbox\nUSER root\nRUN apt-get update && apt-get install -y --no-install-recommends nftables fail2ban iproute2 && rm -rf /var/lib/apt/lists/*\nUSER dev\n' \
#     | docker build -t agensio-devbox:host -
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
[ "$(id -u)" = 0 ] || { echo "protection: needs root; skipped"; exit 0; }
command -v nft >/dev/null || { echo "protection: no nft; skipped"; exit 0; }
command -v fail2ban-client >/dev/null || { echo "protection: no fail2ban; skipped"; exit 0; }
nft list ruleset >/dev/null 2>&1 || { echo "protection: nft cannot list the ruleset (run with --cap-add NET_ADMIN); skipped"; exit 0; }
T=$(mktemp -d /tmp/agensio-prot.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() {
  [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null
  fail2ban-client stop >/dev/null 2>&1
  nft delete table inet agensio 2>/dev/null; nft delete table inet f2b-table 2>/dev/null
  rm -f /etc/fail2ban/jail.d/agensio.conf /etc/fail2ban/jail.d/zz-agensio-test.conf /etc/fail2ban/filter.d/wordpress-soft.conf /etc/fail2ban/filter.d/wordpress-hard.conf /run/rsyslogd.pid /run/agensio-firewall-trial.nft
  sleep 0.3; rm -rf "$T"
}
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/www2; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
echo hi > $T/www/index.html  # $T/www2 is filled after its site is created: a static site over files waits for approval (alpha.136)
write_config() {
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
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
$1
[[site]]
server_name = ["*"]
listen = ["0.0.0.0:18880"]
root = "$T/www"
app = "php"
php = { socket = "unix:$T/run/none.sock" }
login_paths = ["/login", "/?controller=AuthController&action=check"]
[[site.auth]]
path = "/private"
users = "$T/users"
realm = "Private"
[[site.access]]
path = "/office"
allow = ["192.0.2.0/24"]
CFG
}
# The password file of /private: anna, and old, whose password is right but whose access ended.
printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 anna > $T/users
printf 'secret\n' | "$BIN" passwd --method bcrypt --cost 4 old | sed 's/$/:expires=2020-01-01/' >> $T/users
chown root:agensio $T/users; chmod 640 $T/users
write_config ""
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
ctl() { "$BIN" ctl "$@" --socket $CS; }
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS   # what waits for a person's code
codes() { ctl health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(f["severity"] + ":" + f["code"] for f in d["findings"] if f["code"].startswith(("firewall_", "fail2ban_", "protection_"))))'; }
prot() { ctl protection > $T/prot.json; python3 -c "import json; d=json.load(open('$T/prot.json')); print($1)"; }

# 1. Nothing in place: both missing, with root's commands.
check "health: a public listener without firewall limits or a fail2ban jail: both missing (fail2ban installed but not running), the fixes are root's trial (nothing kept yet: its timer removes the table) and install commands" "warn:firewall_limits_missing warn:fail2ban_missing yes yes" "$(codes) $(ctl health | grep -q "nft -f /run/agensio-firewall-trial.nft && systemd-run --on-active=10min --collect --unit agensio-firewall-trial /usr/sbin/nft delete table inet agensio" && echo yes) $(ctl health | grep -q 'fail2ban is installed but not running' && echo yes)"
check "protection: checked through the helper; nft present, no table, port 18880 uncovered; fail2ban present; the rendered files name the host's port, log and login path; the trial writes a file of its own, keep the config directory's firewall.nft and the unit for that path" "True True False False [18880] True no-limit yes yes yes 6 yes" "$(prot 'd["firewall"]["detected"]["checked"], d["firewall"]["detected"]["nft_available"], d["firewall"]["detected"]["table_loaded"], d["firewall"]["detected"]["covered"], d["firewall"]["detected"]["uncovered_tcp_ports"], d["fail2ban"]["detected"]["fail2ban_available"], "no-limit" if d["summary"].startswith("no per-address limit on TCP 18880;") else d["summary"]') $(grep -q 'tcp dport { 18880 }' <(ctl protection --nft) && echo yes) $(ctl protection --jail | grep -q "^logpath   = $T/logs/access.log" && ctl protection --jail | grep -qF 'agensio-login[paths="' && ctl protection --jail | grep -qF '(?:l|\x25[46]C)(?:o|\x25[46]F)(?:g|\x25[46]7)(?:i|\x25[46]9)(?:n|\x25[46]E)' && echo yes) $(ctl protection --unit | grep -q "ConditionPathExists=$T/firewall.nft" && echo yes) $(prot 'len(d["firewall"]["keep"])') $(prot '"yes" if d["firewall"]["trial"][0] == "agensio ctl protection --nft --out /run/agensio-firewall-trial.nft" and d["firewall"]["keep"][1] == "agensio ctl protection --nft --out " + d["firewall"]["file"] and d["firewall"]["file"].endswith("/firewall.nft") and d["firewall"]["keep"][-1] == "systemctl reload-or-restart agensio-firewall.service" else d["firewall"]["keep"]')"

# 2. The ruleset loaded (twice: the file is idempotent): covered; a reboot's fate unknown here.
ctl protection --nft -c $T/agensio.toml --out $T/firewall.nft
check "the rendered ruleset loads, and loads again over itself; the table carries its four counted limits and the two rules of [control] app_ports" "0 0 6" "$(nft -f $T/firewall.nft; echo -n "$? "; nft -f $T/firewall.nft; echo -n "$? "; nft list table inet agensio | grep -c 'comment "agensio:')"
check "health: the limits are loaded and cover the port; whether they survive a reboot could not be told (no systemd here), so the keep commands are the fix; the file on disk is current" "info:firewall_limits_unsaved warn:fail2ban_missing True True [18880] 6 True same yes" "$(codes) $(prot 'd["firewall"]["detected"]["table_loaded"], d["firewall"]["detected"]["covered"], d["firewall"]["detected"]["limited_tcp_ports"], len(d["firewall"]["detected"]["rules"]), d["firewall"]["file_present"], d["firewall"]["file_state"]') $(ctl health | grep -q 'could not be told' && echo yes)"

# 3. fail2ban with the shipped filters and the rendered jail, reading the site's access log.
install -m 644 $ROOT/packaging/fail2ban/filter.d/agensio-*.conf /etc/fail2ban/filter.d/
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf
printf '[DEFAULT]\nignoreip =\nignoreself = false\nbackend = polling\n[sshd]\nenabled = false\n' > /etc/fail2ban/jail.d/zz-agensio-test.conf   # loopback bannable here (ignoreself is on by default), no inotify, no sshd log
mkdir -p /run/fail2ban
fail2ban-client -x start > $T/f2b-start.out 2>&1
for _ in $(seq 1 50); do fail2ban-client status >/dev/null 2>&1 && break; sleep 0.2; done
check "fail2ban runs the five agensio jails, four over the site's access log and agensio-auth over the error log" "agensio-auth, agensio-denied, agensio-login, agensio-post, agensio-scan yes yes" "$(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p') $(fail2ban-client status agensio-login | grep -q "File list:.*$T/logs/access.log" && echo yes) $(fail2ban-client status agensio-auth | grep -q "File list:.*$T/logs/error.log" && echo yes)"
check "health: fail2ban covers the logs now; protection names the jails that read the access logs, the installed jail file matches the rendering, and the site's failed passwords are counted" "info:firewall_limits_unsaved True same 4 reads True" "$(codes) $(prot 'd["fail2ban"]["detected"]["covered"], d["fail2ban"]["installed_jail"], len([j for j in d["fail2ban"]["detected"]["jails"] if j["reads_agensio_logs"]]), "reads" if "fail2ban reads the access logs" in d["summary"] else d["summary"], d["auth"]["counted"]')"

# 4. Ten POSTs to the login path from one address: banned through nftables, seen by protection.
for _ in $(seq 1 11); do curl -sS -o /dev/null -X POST --max-time 3 http://127.0.0.1:18880/login; done
for _ in $(seq 1 60); do [ "$(fail2ban-client status agensio-login | sed -n 's/.*Currently banned:[[:space:]]*//p')" = 1 ] && break; sleep 0.25; done
check "eleven POSTs to /login from 127.0.0.1 ban it: fail2ban counts one, the site no longer answers that address, protection reports the ban" "1 refused 1 1" "$(fail2ban-client status agensio-login | sed -n 's/.*Currently banned:[[:space:]]*//p') $(curl -sS -o /dev/null --max-time 3 http://127.0.0.1:18880/ 2>/dev/null && echo answered || echo refused) $(prot 'd["fail2ban"]["detected"]["banned"], d["fail2ban"]["detected"]["total_banned"]')"
fail2ban-client set agensio-login unbanip 127.0.0.1 > /dev/null
check "unbanned: the site answers again" "200" "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:18880/)"

# 4b. Passwords ([[site.auth]], 2026-10-08): the challenge every browser meets first is no failure, nor
# is an expired user's right password; a wrong password is one, counted by agensio-auth from the error
# log's "auth failed" lines (until alpha.58 the jail counted every 401 in the access log, so a protected
# site banned the people who had its password). A 403 (an address outside a site's access rule) is
# agensio-denied's, over the access log.
banned() { fail2ban-client status "$1" 2>/dev/null | sed -n 's/.*Currently banned:[[:space:]]*//p'; }
failed() { fail2ban-client status "$1" 2>/dev/null | sed -n 's/.*Total failed:[[:space:]]*//p'; }
refused_soon() { for _ in $(seq 1 20); do curl -sS -o /dev/null --max-time 1 http://127.0.0.1:18880/ 2>/dev/null || return 0; sleep 0.25; done; }
for _ in $(seq 1 12); do curl -sS -o /dev/null --max-time 3 http://127.0.0.1:18880/private/; done
for _ in $(seq 1 12); do curl -sS -o /dev/null --max-time 3 -u old:secret http://127.0.0.1:18880/private/; done
sleep 2.5   # the polling backend reads once a second
check "twelve challenges (no credentials) and twelve right passwords of an expired user: nothing counted, no address banned, the site still asks" "0 0 401" "$(failed agensio-auth) $(banned agensio-auth) $(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:18880/private/)"
for i in $(seq 1 11); do curl -sS -o /dev/null --max-time 3 -u "anna:wrong$i" http://127.0.0.1:18880/private/; done
for _ in $(seq 1 60); do [ "$(banned agensio-auth)" = 1 ] && break; sleep 0.25; done
refused_soon   # fail2ban counts the ban before its nft action has run
check "eleven wrong passwords from 127.0.0.1: agensio-auth counts them from the error log and bans the address; the site no longer answers it" "1 refused" "$(banned agensio-auth) $(curl -sS -o /dev/null --max-time 3 http://127.0.0.1:18880/ 2>/dev/null && echo answered || echo refused)"
fail2ban-client unban --all > /dev/null
for _ in $(seq 1 11); do curl -sS -o /dev/null --max-time 3 http://127.0.0.1:18880/office/; done
for _ in $(seq 1 60); do [ "$(banned agensio-denied)" = 1 ] && break; sleep 0.25; done
refused_soon
check "eleven requests to a path closed to 127.0.0.1 (403): agensio-denied bans the address" "1 refused" "$(banned agensio-denied) $(curl -sS -o /dev/null --max-time 3 http://127.0.0.1:18880/ 2>/dev/null && echo answered || echo refused)"
fail2ban-client unban --all > /dev/null
check "unbanned: the site answers again" "200" "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:18880/)"

# 5. A site added later: the loaded table misses its port and the installed jail is stale; rendering again heals both.
ctl site-create --domain lp.test --app static --no-user --https none --root $T/www2 --listen-plain 0.0.0.0:18881 --login-path /signin --login-path '/?controller=AuthController&action=check' --yes --reason prot > $T/create.json
echo hi2 > $T/www2/index.html
check "a second site on another port with its own login paths (one through the query string) is created; its answer's next_steps carry root's re-render lines for the jail and the ruleset (a trial back to the kept file); health: the loaded table covers no limit on 18881 and the jail file is stale" "True jail+nft warn:firewall_limits_missing info:fail2ban_jail_stale yes yes" "$(python3 -c "import json; d=json.load(open('$T/create.json')); print(d['ok']); ns=' '.join(d['next_steps']); print(('jail' if 'fail2ban jail on disk differs' in ns and 'agensio ctl protection --jail --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload' in ns else 'nojail') + '+' + ('nft' if 'firewall ruleset on disk differs' in ns and 'systemd-run --on-active=10min --collect --unit agensio-firewall-trial /usr/sbin/nft -f $T/firewall.nft' in ns else 'nonft'))" | tr '\n' ' ' | sed 's/ $//') $(codes) $(ctl health | grep -q 'covers no limit on TCP 18881:' && echo yes) $(ctl protection --jail | grep -c '^filter    = agensio-login\[paths="' | sed 's/^1$/yes/')"
# The alpha.44 report's spellings: the log holds the request as the client sent it, so the
# rendered filter must match every spelling the server and the applications accept.
: > $T/spell.log; i=0
for p in '/?controller=AuthController&action=check' '/index.php?controller=AuthController&action=check' '/?controller=Auth%43ontroller&action=check' '/?action=check&controller=AuthController' \
         '/?controller=AuthController&action=check&csrf=1' '/?controller=%61uthController&action=%43HECK' '/LOGIN' '//login' '/./login' '/x/../login' '/x/%2e%2e/login' '/%4Cogin' '/%2Flogin' \
         '/login?next=/' '/index.php/login' '/signin/' '/%73ignin' '/index.php/x?controller=AuthController&action=check' '/index.php/?controller=AuthController&action=check' \
         '/index.php/api/notices/?action=check&controller=AuthController'; do
  i=$((i+1)); printf '203.0.113.9 - - [02/Oct/2026:10:00:%02d +0000] "POST %s HTTP/1.1" 302 0 "-" "x"\n' $i "$p" >> $T/spell.log; done
for p in '/login.html' '/login/x' '/signinx' '/?controller=TaskController&action=save' '/signin/reset' '/index.php' '/index.php?option=com_content&task=article.save' '/index.php?controller=BoardAjaxController&action=save'; do
  i=$((i+1)); printf '203.0.113.9 - - [02/Oct/2026:10:00:%02d +0000] "POST %s HTTP/1.1" 302 0 "-" "x"\n' $i "$p" >> $T/spell.log; done
printf '203.0.113.9 - - [02/Oct/2026:10:00:40 +0000] "GET /login HTTP/1.1" 200 0 "-" "x"\n' >> $T/spell.log
# The vhost_combined form (the default since alpha.120, host:port in front): the same filter reads both.
printf 'one.test:18880 203.0.113.9 - - [02/Oct/2026:10:00:41 +0000] "POST /login HTTP/1.1" 302 0 "-" "x"\n' >> $T/spell.log
printf '[2001:db8::1]:443 2001:db8::9 - - [02/Oct/2026:10:00:42 +0000] "POST /signin HTTP/1.1" 302 0 "-" "x"\n' >> $T/spell.log
printf -- '-:80 198.51.100.4 - - [02/Oct/2026:10:00:43 +0000] "GET /login HTTP/1.0" 421 0 "-" "x"\n' >> $T/spell.log  # printf -- : a line starting with - is no option
PATHS=$(ctl protection --jail | sed -n 's/^filter    = agensio-login\[paths="\(.*\)"\]$/\1/p' | head -1)
check "the rendered login filter matches all twenty spellings of the sites' logins (percent-encoding in either case, encoded slashes and dots, repeated slashes, dot segments, case, trailing slash, the PHP front controller before the path, the front controller with path info before a query login (the alpha.130 report, F1), query order and extra parameters), and two vhost_combined lines (a name, an IPv6 literal, in front), and none of the ten that are not logins (a format suffix or path info on a plain path, index.php alone or with another query, a GET with the prefix)" "22 matched, 10 missed" "$(fail2ban-regex $T/spell.log "agensio-login[paths=\"$PATHS\"]" 2>&1 | sed -n 's/^Lines: [0-9]* lines, [0-9]* ignored, \([0-9]* matched, [0-9]* missed\)$/\1/p')"
# The alpha.45 report's pathological lines: "./" repeated to 4, 8 and 16 KB and "a/../" to 16 KB before
# the login path; the grammar is unambiguous, so all four match within the time limit (2.3 s and worse before).
python3 - "$T/slow.log" <<'PYT'
import sys
lines = ["/" + "./" * 2048 + "login", "/" + "./" * 4096 + "login", "/" + "./" * 8192 + "login", "/" + "a/../" * 3277 + "login",
         # the alpha.46 report: the query login's root run against a line of slashes, with and without a query
         "/" + "%2F" * 3200 + "x", "/" * 3200 + "x", "/" + "./" * 8000 + "x", "/" + "%2F" * 1600 + "?controller=AuthController&action=check",
         "/" * 3200 + "?action=check&controller=AuthController&x=1", "/" + "./" * 8000 + "?controller=AuthController&action=check&" + "a=b&" * 2000,
         # the alpha.130 report, F1: path info after the front controller, against 16 KB of slashes and segments
         "/index.php" + "/" * 16000 + "?controller=AuthController&action=nope", "/index.php/" + "a/" * 8000 + "?controller=AuthController&action=check"]
with open(sys.argv[1], "w") as f:
    for i, p in enumerate(lines): f.write('203.0.113.9 - - [02/Oct/2026:10:01:%02d +0000] "POST %s HTTP/1.1" 302 0 "-" "x"\n' % (i, p))
PYT
check "twelve request lines of up to 16 KB of slashes and dot segments, with and without the query login's parameters, the front controller's path info among them, are decided within 5 s, linear time (the alpha.45 grammar took seconds, the alpha.46 one minutes for the query login)" "8 matched, 4 missed" "$(timeout 5 fail2ban-regex $T/slow.log "agensio-login[paths=\"$PATHS\"]" 2>&1 | sed -n 's/^Lines: [0-9]* lines, [0-9]* ignored, \([0-9]* matched, [0-9]* missed\)$/\1/p')"
# The alpha.111 report: a trial over a kept ruleset (the file covers 18880, the rendering 18880 and
# 18881) loads a file of its own, and the undo its timer runs, the trial's last command after
# systemd-run's options, puts the kept table back, never no table; the kept file is not touched.
prot 'd["firewall"]["trial"][0].split("--out ")[1]' > $T/trial.file
prot 'd["firewall"]["trial"][2].split(" --unit agensio-firewall-trial ")[1]' > $T/trial.undo
kept_sum=$(sha256sum < $T/firewall.nft)
ctl protection --nft -c $T/agensio.toml --out "$(cat $T/trial.file)" > /dev/null && nft -f "$(cat $T/trial.file)"
on_trial=$(prot 'd["firewall"]["detected"]["limited_tcp_ports"]')
$(cat $T/trial.undo)
check "a trial over a kept ruleset: loaded from its own file, both ports covered; its timer's undo goes back to the kept table (18880), the kept file untouched" "/run/agensio-firewall-trial.nft [18880, 18881] True [18880] untouched" "$(cat $T/trial.file) $on_trial $(prot 'd["firewall"]["detected"]["table_loaded"], d["firewall"]["detected"]["limited_tcp_ports"]') $([ "$(sha256sum < $T/firewall.nft)" = "$kept_sum" ] && echo untouched || echo changed)"
ctl protection --nft -c $T/agensio.toml --out $T/firewall.nft && nft -f $T/firewall.nft
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null
sleep 0.5
check "rendered and loaded again: both ports covered, the jail current" "info:firewall_limits_unsaved [18880, 18881] same" "$(codes) $(prot 'd["firewall"]["detected"]["limited_tcp_ports"], d["fail2ban"]["installed_jail"]')"

# 5b. An upgrade changed a shipped filter (the alpha.44 report): the installed copy is stale, health
# and protection say which, and every re-render line starts with the install line.
cp /etc/fail2ban/filter.d/agensio-auth.conf $T/auth.bak; printf '[Definition]\nfailregex = ^<HOST> old\n' > /etc/fail2ban/filter.d/agensio-auth.conf
ctl site-update lp.test --login-path /other --yes --reason prot > $T/update.json
check "an installed filter of an older build: health warns naming it (and the jail is stale from the new login path), protection reports it stale, and the site change's re-render step starts with the install line" "info:firewall_limits_unsaved warn:fail2ban_filter_stale info:fail2ban_jail_stale stale agensio-auth yes" "$(codes) $(prot 'd["fail2ban"]["installed_filters"]["state"], ",".join(d["fail2ban"]["installed_filters"]["stale"])') $(python3 -c "import json; ns=[x for x in json.load(open('$T/update.json'))['next_steps'] if 'fail2ban jail on disk' in x]; print('yes' if ns and 'as root: install -m 644 /usr/share/agensio/fail2ban/filter.d/agensio-login.conf' in ns[0] and ns[0].find('install -m 644') < ns[0].find('agensio ctl protection --jail') else ns)")"
# The agensio-auth filter of alpha.57 and before counted every 401 and 403 in the access log: on a
# host with a password-protected site health names the consequence, not only the stale file.
printf '[INCLUDES]\nbefore = common.conf\n\n[Definition]\nfailregex = ^<HOST> \\S+ \\S+ \\[\\] "\\S+ \\S+ HTTP/\\S+" (?:401|403) \nignoreregex =\ndatepattern = ^[^\\[]*\\[({DATE})\n' > /etc/fail2ban/filter.d/agensio-auth.conf
check "the alpha.57 agensio-auth filter installed: health warns that it counts each browser's first request to /private, besides the stale file" "info:firewall_limits_unsaved warn:fail2ban_filter_stale info:fail2ban_jail_stale warn:fail2ban_auth_challenges yes" "$(codes) $(ctl health | grep -q 'bans the people who have the password' && echo yes)"
cp $T/auth.bak /etc/fail2ban/filter.d/agensio-auth.conf; ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "filters and jail reinstalled: back to the one informational finding" "info:firewall_limits_unsaved same same" "$(codes) $(prot 'd["fail2ban"]["installed_filters"]["state"], d["fail2ban"]["installed_jail"]')"

# 5c. The failure tier (2026-10-03): a WordPress site brings the WP fail2ban plugin's two jails and a
# Drupal site fail2ban's drupal-auth, each disabled with the user's steps until the filter and the log
# exist; agensio installs nothing. The plugin's filters are stood in for by two minimal files here;
# the Drupal filter is fail2ban's own, run on a line in the Syslog module's format. The two sites
# have accounts of their own (the helper makes them), since a journal jail reads a site's lines by
# its account's uid (alpha.49 report); a third Drupal site without one is listed as not read.
mkdir -p $T/www5
ctl site-create --domain wp.test --app wordpress --user wpu --php-children 2 --https none --root $T/www/wp.test --listen-plain 0.0.0.0:18883 --yes --reason prot > $T/wp.json
ctl site-create --domain dr.test --app drupal --user dru --php-children 2 --https none --root $T/www/dr.test --listen-plain 0.0.0.0:18884 --yes --reason prot > $T/dr.json
gated "$BIN" ctl site-create --domain dr2.test --app drupal --php-socket unix:$T/run/none.sock --no-user --https none --root $T/www5 --listen-plain 0.0.0.0:18885 --yes --reason prot --socket $CS > $T/dr2.json
WPU=$(id -u wpu); DRU=$(id -u dru)
check "the two sites with accounts were created through the helper" "yes yes" "$(grep -q '"ok":true' $T/wp.json && echo yes || head -c 700 $T/wp.json) $(grep -q '"ok":true' $T/dr.json && echo yes || head -c 700 $T/dr.json)"
rm -f /var/log/auth.log /var/log/syslog /run/rsyslogd.pid
# No syslog daemon writes files in this container (the alpha.47 report's journald-only host): the
# failure jails read the journal under each site account's uid, drupal-auth enabled at once since
# fail2ban ships its filter, the WordPress jails waiting for the plugin's filters, which root takes
# from the plugin's release; the site without an account is named as not read.
# The jail is rendered once into a file and searched there. `ctl protection --jail | grep -q` under
# pipefail fails whenever grep leaves at its first match while the writer still holds output: the
# writer is ended by SIGPIPE and the pipeline's status is its 141. A jail past one stdio buffer has its
# rest written at exit; measured on one of 10.8 KB: 1 run in 40 on the release build, every run on the
# sanitizer build, whose processes take longer to exit, and there this row failed every time
# (scripts/asan-root-check.sh, 2026-12-03).
ctl protection --jail > $T/jail.txt
check "a journald-only host: the failure jails read the journal under each site account's _UID (with Drupal's identity, with the php-fpm unit), never the identity alone; drupal-auth is enabled at once, the WordPress ones wait for the plugin's filters taken from its release; the Drupal site without an account is listed as not read" "3 yes yes no True False yes 1 yes" "$(grep -c '^backend   = systemd' $T/jail.txt) $(grep -q "^journalmatch = SYSLOG_IDENTIFIER=drupal _UID=$DRU\$" $T/jail.txt && echo yes) $(grep -q "^journalmatch = \(_SYSTEMD_UNIT=php.*-fpm.service \)\?_UID=$WPU\$" $T/jail.txt && echo yes) $(grep -q 'SYSLOG_IDENTIFIER=wordpress' $T/jail.txt && echo yes || echo no) $(prot '[f["enabled"] for f in d["failure_jails"] if f["app"] == "drupal"][0], [f["enabled"] for f in d["failure_jails"] if f["app"] == "wordpress"][0]') $(grep -q 'https://downloads.wordpress.org/plugin/wp-fail2ban.latest-stable.zip' $T/jail.txt && echo yes) $(prot 'len([f["unidentified"] for f in d["failure_jails"] if f["app"] == "drupal"][0])') $(grep -q "^# Not read, no trusted field tells their lines apart: dr2.test (no account of its own: the site's user is not set).\$" $T/jail.txt && echo yes)"
# The journal itself (alpha.48 report): drupal-auth is enabled before the Syslog module is, so
# health asks the journal through the helper for one line of the application; none here (the
# container has no journal), so the finding stays with the module's step; a journalctl that
# answers a line (a script standing in for it) ends it.
drupal_unseen() { ctl health | python3 -c 'import json,sys; d=json.load(sys.stdin); f=[x for x in d["findings"] if x["code"] == "fail2ban_failures_unseen" and "(drupal)" in x["message"]]; m=f[0]["message"] if f else ""; x=f[0]["fix"] if f else ""; print(len(f), "journal" if "read the journal and it holds no line matching SYSLOG_IDENTIFIER=drupal _UID=" in m and "from the last 30 days, so Drupal" in m else "-", "unread" if "read no line of dr2.test (no account of its own: the site'"'"'s user is not set), which no trusted journal field tells" in m else "-", "module" if x.startswith("enable Drupal") and "render the jail again" not in x else "account" if x.startswith("give dr2.test") else "-")'; }
check "journald-only host, nothing from Drupal in the journal: the enabled drupal-auth jail keeps the finding, which also names the site it cannot read, with the Syslog module as the fix; protection says journal_seen false; two findings, one per application" "1 journal unread module False 2" "$(drupal_unseen) $(prot '[f["journal_seen"] for f in d["failure_jails"] if f["app"] == "drupal"][0]') $(codes | tr ' ' '\n' | grep -c fail2ban_failures_unseen)"
ctl site-delete dr2.test --yes --reason prot > /dev/null
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "the site without an account deleted: the finding keeps only the journal's silence" "1 journal - module" "$(drupal_unseen)"
mv /usr/bin/journalctl /usr/bin/journalctl.real
printf '#!/bin/sh\ncase "$*" in *SYSLOG_IDENTIFIER=drupal*) echo "https://dr.test|1696327202|user|203.0.113.9|https://dr.test/user/login|https://dr.test/user/login|0||Login attempt failed for admin.";; esac\n' > /usr/bin/journalctl; chmod 755 /usr/bin/journalctl
check "a journal with one Drupal line under the account's uid: the finding is gone and journal_seen is true; the WordPress jails still wait for their filters" "0 - - - True 1" "$(drupal_unseen) $(prot '[f["journal_seen"] for f in d["failure_jails"] if f["app"] == "drupal"][0]') $(codes | tr ' ' '\n' | grep -c fail2ban_failures_unseen)"
mv /usr/bin/journalctl.real /usr/bin/journalctl
# With a syslog daemon present (its pid file here), the jails read the files, absent for now.
touch /run/rsyslogd.pid
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "a WordPress and a Drupal site with a syslog daemon but no log files: three failure jails render disabled with the needs (the plugin from the admin panel, root's filter copy from the release, the Syslog module, the daemon's file), fail2ban accepts the file, health says the failed logins are counted only as attempts" "True True 3 3 yes yes yes 2" "$(python3 -c "import json; print(json.load(open('$T/wp.json'))['ok'], json.load(open('$T/dr.json'))['ok'])") $(grep -c -E '^\[agensio-(wordpress-soft|wordpress-hard|drupal-auth)\]' /etc/fail2ban/jail.d/agensio.conf) $(grep -A12 '^\[agensio-' /etc/fail2ban/jail.d/agensio.conf | grep -c '^# Disabled: the filter\|^# Disabled: the log') $(grep -q '^#   install and activate the WP fail2ban plugin from the WordPress admin panel' /etc/fail2ban/jail.d/agensio.conf && echo yes) $(grep -q "or read $T/www/wp.test/wp-content/plugins/wp-fail2ban/filters.d/wordpress-hard.conf" /etc/fail2ban/jail.d/agensio.conf && echo yes) $(grep -q '^#   enable Drupal.s Syslog module' /etc/fail2ban/jail.d/agensio.conf && echo yes) $(codes | tr ' ' '\n' | grep -c fail2ban_failures_unseen)"
check "protection lists the failure jails with their state and needs (fail2ban ships drupal-auth, so that filter is installed; the plugin's are not)" "agensio-wordpress-soft:False:False agensio-wordpress-hard:False:False agensio-drupal-auth:False:True" "$(prot '" ".join(f["name"] + ":" + str(f["enabled"]) + ":" + str(f["filter_installed"]) for f in d["failure_jails"])')"
printf '[Definition]\nfailregex = ^.*wordpress\\(\\S+\\)\\[\\d+\\]: Authentication failure for \\S+ from <HOST>$\nignoreregex =\n' > /etc/fail2ban/filter.d/wordpress-soft.conf
printf '[Definition]\nfailregex = ^.*wordpress\\(\\S+\\)\\[\\d+\\]: Blocked user enumeration attempt from <HOST>$\nignoreregex =\n' > /etc/fail2ban/filter.d/wordpress-hard.conf
printf 'Oct  3 10:00:01 host wordpress(wp.test)[123]: Authentication failure for admin from 203.0.113.9\n' > /var/log/auth.log
printf 'Oct  3 10:00:02 host drupal: https://dr.test|1696327202|user|203.0.113.9|https://dr.test/user/login|https://dr.test/user/login|0||Login attempt failed for admin.\n' > /var/log/syslog
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "with the filters and the logs in place: the three jails render enabled, fail2ban runs them, the plugin's line and Drupal's Syslog line match (fail2ban's own drupal-auth filter), the finding is gone" "3 3 yes 1 1 0" "$(grep -A4 -E '^\[agensio-(wordpress-soft|wordpress-hard|drupal-auth)\]' /etc/fail2ban/jail.d/agensio.conf | grep -c '^enabled   = true') $(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' '\n' | grep -c -E 'agensio-(wordpress-soft|wordpress-hard|drupal-auth)') $(prot '"yes" if all(f["enabled"] for f in d["failure_jails"]) else d["failure_jails"]') $(fail2ban-regex /var/log/auth.log wordpress-soft 2>&1 | sed -n 's/^Lines: [0-9]* lines, [0-9]* ignored, \([0-9]*\) matched, .*/\1/p') $(fail2ban-regex /var/log/syslog drupal-auth 2>&1 | sed -n 's/^Lines: [0-9]* lines, [0-9]* ignored, \([0-9]*\) matched, .*/\1/p') $(codes | tr ' ' '\n' | grep -c fail2ban_failures_unseen)"
rm -f /etc/fail2ban/filter.d/wordpress-soft.conf /etc/fail2ban/filter.d/wordpress-hard.conf /run/rsyslogd.pid
ctl site-delete wp.test --yes --reason prot > /dev/null; ctl site-delete dr.test --yes --reason prot > /dev/null
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "the two sites deleted and the jail rendered again: no failure jail, no finding about them" "0 0" "$(grep -c -E '^\[agensio-(wordpress|drupal)' /etc/fail2ban/jail.d/agensio.conf) $(codes | tr ' ' '\n' | grep -c fail2ban_failures_unseen)"

# A trusted proxy is never banned (2026-10-13, docs/redirects.md 2.4): with [server] trusted_proxies every
# jail carries them and loopback in ignoreip (replacing [DEFAULT]'s; interpolating it stops fail2ban 1.1
# where [DEFAULT] has none), and fail2ban loads the file. Rendered offline from a copy of the
# configuration, then the server's own rendering is put back.
sed 's/^\[server\]$/[server]\ntrusted_proxies = ["198.51.100.0\/24", "2001:db8:5::\/48"]/' $T/agensio.toml > $T/tp.toml
"$BIN" protection -c $T/tp.toml --jail --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5
check "with trusted proxies every jail ignores them and loopback, and fail2ban runs the file" "yes yes yes" \
  "$(fail2ban-client get agensio-login ignoreip | grep -q '198.51.100.0/24' && fail2ban-client get agensio-login ignoreip | grep -q '2001:db8:5::/48' && echo yes) $(fail2ban-client get agensio-scan ignoreip | grep -qE '127\.0\.0\.[01]/8' && echo yes) $(fail2ban-client status | grep -q 'agensio-login' && fail2ban-client status | grep -q 'agensio-scan' && echo yes)"
ctl protection --jail -c $T/agensio.toml --out /etc/fail2ban/jail.d/agensio.conf && fail2ban-client reload > /dev/null; sleep 0.5

# 6. host_protection = "external" and "off".
nft delete table inet agensio
write_config 'host_protection = "external"'; ctl reload --yes --reason prot > /dev/null
check "external: the missing firewall limits are informational and say so" "info:firewall_limits_missing yes" "$(codes) $(ctl health | grep -q 'managed outside agensio' && echo yes)"
write_config 'host_protection = "off"'; ctl reload --yes --reason prot > /dev/null
check "off: no protection finding; the files are still rendered" "- off yes" "$(c=$(codes); echo "${c:--}") $(prot 'd["host_protection"]') $(ctl protection --nft | grep -q 'tcp dport { 18880, 18881 }' && echo yes)"
check "audit: the helper's host_protection runs are read-only and the health calls left no mutation line for them" "0" "$(grep -c 'host_protection' $T/logs/audit.log)"

echo "protection: $pass passed, $fail failed"
if [ "$fail" != 0 ]; then echo "--- error.log"; tail -20 $T/logs/error.log; echo "--- fail2ban"; tail -20 $T/f2b-start.out; fail2ban-client status 2>&1 | tail -5; fi
[ "$fail" = 0 ]
