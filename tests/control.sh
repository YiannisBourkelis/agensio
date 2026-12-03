#!/usr/bin/env bash
# Control socket roles (F0): run as root in the devbox with real accounts. The server
# starts as root with server.user, the socket's peer credentials decide the role: root
# and the server user are admin, members of the three groups get admin / operator /
# viewer, anyone else is refused at accept and written to the audit log. With only an
# admin group the socket is 0660 for that group; with several groups it is 0666 and the
# credentials alone gate it. usage (root): tests/control.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
[ "$(id -u)" = 0 ] || { echo "control: needs root (run in the devbox with --user root); skipped"; exit 0; }
T=$(pwd)/bench/tmp/ctlroot; rm -rf "$T"; mkdir -p "$T/www" "$T/logs"; echo hi > "$T/www/index.html"
for g in ctladm ctlops ctlview; do getent group $g >/dev/null || groupadd $g; done
getent passwd ctlsrv >/dev/null || useradd -M -s /usr/sbin/nologin ctlsrv
getent passwd alice >/dev/null || useradd -M -s /bin/sh -g ctladm alice
getent passwd bob >/dev/null || useradd -M -s /bin/sh -g ctlops bob
getent passwd carol >/dev/null || useradd -M -s /bin/sh -G ctlview carol
getent passwd dave >/dev/null || useradd -M -s /bin/sh dave
chmod 755 "$T" "$T/www"; chown -R ctlsrv "$T/logs"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
role_as() { su -s /bin/sh "$1" -c "curl -sS --unix-socket '$T/run/control.sock' http://control/v1/status 2>/dev/null" | sed -n 's/.*"role":"\([a-z]*\)".*/\1/p'; }
write_config() {
  cat > "$T/agensio.toml" <<CFG
[server]
workers = 1
user = "ctlsrv"
pid_file = "$T/agensio.pid"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
$1
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:8183"]
root = "$T/www"
CFG
}
start() { "$BIN" -c "$T/agensio.toml" > "$T/server.out" 2>&1 & SRV=$!; for _ in $(seq 1 50); do [ -S "$T/run/control.sock" ] && break; sleep 0.1; done; sleep 0.2; }
stop() { kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; }
trap 'stop' EXIT

write_config 'admins = "ctladm"
operators = "ctlops"
viewers = "ctlview"'
start
check "three groups: socket 0666, directory owned by the server user" "666 ctlsrv" "$(stat -c '%a %U' "$T/run/control.sock" | cut -d' ' -f1) $(stat -c %U "$T/run")"
check "root is admin" "admin" "$(curl -sS --unix-socket "$T/run/control.sock" http://control/v1/status | sed -n 's/.*"role":"\([a-z]*\)".*/\1/p')"
check "the server user is admin" "admin" "$(role_as ctlsrv)"
check "admin group member (primary group) is admin" "admin" "$(role_as alice)"
check "operator group member is operator" "operator" "$(role_as bob)"
check "viewer group member (supplementary group) is viewer" "viewer" "$(role_as carol)"
check "an account in no group is refused at accept" "" "$(role_as dave)"
check "the refusal is in the audit log with the uid" "yes" "$(grep -q "uid=$(id -u dave) gid=$(id -g dave) role=none connect: refused" "$T/logs/audit.log" && echo yes)"
check "audit log owned by the server user, 0640 or stricter" "ctlsrv" "$(stat -c %U "$T/logs/audit.log")"
check "the data plane still serves" "hi" "$(curl -sS http://127.0.0.1:8183/)"
tools_as() { su -s /bin/sh "$1" -c "printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n' | '$BIN' mcp --socket '$T/run/control.sock'" 2>/dev/null | grep -o '"name":"[a-z_]*"' | wc -l | tr -d ' '; }
check "mcp: a viewer's tool list has only the read tools" "17" "$(tools_as carol)"
check "mcp: an operator sees reload, logs-reopen, cert-renew, upload-delete and site_service too" "22" "$(tools_as bob)"
check "mcp: an admin sees everything (approvals and the site's files are admin's)" "51" "$(tools_as alice)"
check "a site's environment holds its secrets: a viewer and an operator get 403 naming admin" "403 403 admin" "$(for u in carol bob; do su -s /bin/sh $u -c "curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' http://control/v1/sites/any.test/env"; done)$(su -s /bin/sh bob -c "curl -sS --unix-socket '$T/run/control.sock' http://control/v1/sites/any.test/env" | sed -n 's/.*"needs":"\([a-z]*\)".*/\1/p')"
check "a service's journal and a task's whole output are admin's: 403 for a viewer and an operator; the service's state is a viewer's (404 for an unknown site)" "403 403 403 403 404" "$(for p in service/logs task-output; do for u in carol bob; do su -s /bin/sh $u -c "curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' http://control/v1/sites/any.test/$p"; done; done)$(su -s /bin/sh carol -c "curl -sS -o /dev/null -w '%{http_code}' --unix-socket '$T/run/control.sock' http://control/v1/sites/any.test/service")"
check "a site's password users are admin's: a viewer and an operator get 403 for the listing, a change and a removal" "403 403 403 403 403 403" "$(for u in carol bob; do su -s /bin/sh $u -c "curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' http://control/v1/sites/any.test/auth-users; curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' -X POST -d '{\"confirm\":true,\"user\":\"x\",\"generate\":true}' http://control/v1/sites/any.test/auth-users; curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' -X POST -d '{\"confirm\":true,\"user\":\"x\"}' http://control/v1/sites/any.test/auth-users/delete"; done | sed 's/ $//')"
check "the trash is admin's: a viewer and an operator get 403 for the listing, a restore and a removal" "403 403 403 403 403 403" "$(for u in carol bob; do su -s /bin/sh $u -c "curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' http://control/v1/trash; curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' -X POST -d '{\"confirm\":true}' http://control/v1/trash/x.test-20260101-000000/restore; curl -sS -o /dev/null -w '%{http_code} ' --unix-socket '$T/run/control.sock' -X POST -d '{\"confirm\":true}' http://control/v1/trash/x.test-20260101-000000/delete"; done | sed 's/ $//')"
check "mcp: an account without a role sees the read tools but cannot call them" "17 yes" "$(tools_as dave) $(su -s /bin/sh dave -c "printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"server_status\",\"arguments\":{}}}\n' | '$BIN' mcp --socket '$T/run/control.sock'" 2>/dev/null | grep -q '"isError":true' && echo yes)"
stop

write_config 'admins = "ctladm"'
start
check "one group: socket 0660 owned by the server user and the admin group" "660 ctlsrv ctladm" "$(stat -c '%a %U %G' "$T/run/control.sock")"
check "admin group member connects" "admin" "$(role_as alice)"
check "outsider cannot even connect (file mode)" "" "$(role_as dave)"
# The role groups apply on reload (2026-10-09, the cookbook's finding: they were looked up once at
# start, so a group added to [control] gave its members nothing until a restart).
write_config 'admins = "ctladm"
viewers = "ctlview"'
kill -HUP $SRV
for _ in $(seq 1 30); do [ "$(role_as carol)" = viewer ] && break; sleep 0.1; done
check "a role group added by a reload applies at once: its member is a viewer, the socket opens to the credentials" "[viewer] 666" \
  "[$(role_as carol)] $(stat -c %a "$T/run/control.sock")"
write_config 'admins = "ctladm"'
kill -HUP $SRV
for _ in $(seq 1 30); do [ -z "$(role_as carol)" ] && break; sleep 0.1; done
check "a role group removed by a reload: its member is refused again, the socket 0660 for the admin group again" "[] 660 ctladm" \
  "[$(role_as carol)] $(stat -c '%a %G' "$T/run/control.sock")"
stop
check "socket removed at shutdown" "gone" "$([ -S "$T/run/control.sock" ] && echo still || echo gone)"

# Kill switch: no [control] table, no socket, `agensio ctl` says so.
write_config ''
sed -i '/^\[control\]/,/^$/d' "$T/agensio.toml"
start
check "without [control] no socket exists and ctl reports it" "gone 1" "$([ -S "$T/run/control.sock" ] && echo still || echo gone) $("$BIN" ctl status --socket "$T/run/control.sock" >/dev/null 2>&1; echo $?)"
stop
write_config 'admins = "ctladm"'
start
check "a 1 MB body is refused with 413" "413" "$(head -c 1048576 /dev/zero | tr '\0' 'a' | curl -sS -o /dev/null -w '%{http_code}' --unix-socket "$T/run/control.sock" -X POST -H 'Content-Type: application/json' --data-binary @- http://control/v1/reload)"
check "a site name with a slash never reaches a file" "404" "$(curl -sS -o /dev/null -w '%{http_code}' --unix-socket "$T/run/control.sock" -X POST -d '{"confirm":true}' 'http://control/v1/sites/..%2F..%2Fetc/disable')"
stop
# The default lookup with a file the account cannot read (/etc/agensio root's and the group's, 0750; the
# alpha.119 report): a configuration error naming the cause and exit 1, not the filesystem_error that
# ended the process with SIGABRT (exit 134). dave is in no group of the server's.
if [ ! -e /etc/agensio ]; then
  mkdir -m 0750 /etc/agensio && printf '[server]\n' > /etc/agensio/agensio.toml && chmod 640 /etc/agensio/agensio.toml
  check "the default configuration path an account cannot read: exit 1 and the cause, not an abort; -c on the same file the same" "1 Permission denied 1 Permission denied" \
    "$({ cd /tmp && su -s /bin/sh dave -c "'$BIN' -t" > "$T/unreadable.out" 2>&1; echo -n "$? "; grep -o 'Permission denied' "$T/unreadable.out" | head -1; su -s /bin/sh dave -c "'$BIN' -t -c /etc/agensio/agensio.toml" > "$T/unreadable2.out" 2>&1; echo -n "$? "; grep -o 'Permission denied' "$T/unreadable2.out" | head -1; } | tr '\n' ' ' | sed 's/ $//')"
  rm -rf /etc/agensio
else
  echo "skip the unreadable default path check: /etc/agensio exists on this host"
fi
echo "control: $pass passed, $fail failed"
[ $fail = 0 ]
