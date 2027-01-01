#!/usr/bin/env bash
# Control socket roles (F0): run as root in the devbox with real accounts. The server
# starts as root with server.user, the socket's peer credentials decide the role: root
# and the server user are admin, members of the three groups get admin / operator /
# viewer, anyone else is refused at accept and written to the audit log. With only an
# admin group the socket is 0660 for that group; with several groups it is 0666 and the
# credentials alone gate it. agensio's own process is refused whatever its account: a site whose application
# leads to this socket gives its visitors nothing. usage (root): tests/control.sh build/agensio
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
[[site]]
server_name = ["wrong.test"]
listen = ["127.0.0.1:8183"]
app = "proxy"
upstream = "unix:$T/run/control.sock"
[[site]]
server_name = ["app.test"]
listen = ["127.0.0.1:8183"]
app = "proxy"
upstream = "unix:$T/app/app.sock"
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
# A site that leads to this socket (docs/security-findings.md N2): by a wrong upstream, or by a link that an application
# taken over puts in place of its own socket while the server runs. Before 0.1.0-alpha.176 its visitors were admins here.
ask() { curl -sS -m 5 -H "Host: $1" -w ' %{http_code}' "http://127.0.0.1:8183$2" "${@:3}" 2>&1 | tr -d '\r\n' | sed 's/<!doctype.*<\/html>//'; }
visitor() { ask "$1" /v1/status; ask "$1" /v1/sites; ask "$1" /v1/reload -X POST -d '{"confirm":true,"reason":"a visitor"}'; }
mkdir -p "$T/app"; chown dave "$T/app"; chmod 755 "$T/app"
su -s /bin/sh dave -c "exec python3 -c 'import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.send_header(\"Content-Length\", \"8\"); self.end_headers(); self.wfile.write(b\"the app\\n\")
    def address_string(self): return \"x\"
    def log_message(self, *a): pass
import os; os.umask(0); socketserver.UnixStreamServer(\"$T/app/app.sock\", H).serve_forever()'" & APP=$!
for _ in $(seq 50); do [ -S "$T/app/app.sock" ] && break; sleep 0.1; done; sleep 0.1
check "a site whose upstream is the control socket: 502 for the status, the sites and a reload" " 502 502 502" "$(visitor wrong.test)"
check "an application on a socket of its own is served" "the app 200" "$(ask app.test /)"
pkill -u dave python3; wait $APP 2>/dev/null; su -s /bin/sh dave -c "ln -sfn '$T/run/control.sock' '$T/app/app.sock'"
check "the application puts a link to the control socket there: 502 for each" " 502 502 502" "$(visitor app.test)"
sleep 1.2
check "the audit log says that agensio itself was refused, and nothing a visitor asked for was done" "6 0" \
  "$(grep -c "uid=$(id -u ctlsrv) .*role=none connect: refused: agensio itself" "$T/logs/audit.log") $(grep -c 'a visitor' "$T/logs/audit.log")"
check "root and the server user administer it as before, by agensio ctl too" "admin admin admin" \
  "$("$BIN" ctl status --socket "$T/run/control.sock" 2>/dev/null | grep -o '"role": *"[a-z]*"' | cut -d'"' -f4) $(role_as ctlsrv) $(su -s /bin/sh ctlsrv -c "'$BIN' ctl status --socket '$T/run/control.sock'" 2>/dev/null | grep -o '"role": *"[a-z]*"' | cut -d'"' -f4)"
# An audit line is one line whatever a request's reason holds (the memory-safety review of 2026-11-19,
# N8): before 0.1.0-alpha.158 a line break in it began a line of the client's choosing, a forged entry.
curl -sS -o /dev/null --unix-socket "$T/run/control.sock" -X POST \
  -d '{"confirm":true,"reason":"rotate\n2020/01/01 00:00:00 uid=0 gid=0 role=admin sites/x.test/delete (forged): ok"}' http://control/v1/logs/reopen
sleep 1.5
check "an audit line is one line whatever the request's reason holds: its line break written escaped, no line of the log the client's" "0 1" \
  "$(grep -c '^2020/01/01' "$T/logs/audit.log") $(grep -c 'logs/reopen (rotate\\x0a2020/01/01 00:00:00 uid=0' "$T/logs/audit.log")"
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
# Every command of an admin asked by a viewer and an operator, each in some sixty spellings of its address
# (docs/known-vulnerabilities.md: Caddy's CVE-2026-45692 and GHSA-gx7w-56w6-g48x), on a server of its own.
python3 tests/control-spellings.py "$BIN" roles > "$T/roles.out" 2>&1
check "11,000 requests of a viewer and an operator for what is an admin's, however the address is spelled, whatever a field claims: none answered, no file changed (tests/control-spellings.py, row roles)" \
  "0 " "$? $(grep -v '^ok ' "$T/roles.out" | grep -v '^      ' | cut -c1-900)"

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

# The control plane's threads (the memory-safety review of 2026-11-19, M19). A read a viewer asks (logs,
# health's probes, php, the helper's reads) runs on a thread of its own: at most eight at once, a 503 with
# Retry-After past them, and a 503 too when no thread can be made, which threw on worker 0 and ended the
# server. The server runs as ctlthr, uid 4242, which no other process has, so RLIMIT_NPROC counts its own
# threads alone: the limit is its threads at rest, counted in the first row, and two or none; the requests
# come from one process of root's.
getent passwd ctlthr >/dev/null || useradd -M -u 4242 -s /usr/sbin/nologin ctlthr
TH=$T/thr; rm -rf "$TH"; mkdir -p "$TH/www" "$TH/logs"; echo hi > "$TH/www/index.html"; chmod 755 "$TH" "$TH/www"
# The access log and four rotated files of 2 MB, every line of the last minutes and answered 200, so a
# query for 5xx reads all 10 MB: a read that lasts while the others come.
python3 - "$TH/logs" <<'PY'
import sys, time
stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(time.time() - 120))
line = f'a.test:8184 127.0.0.1 - - [{stamp}] "GET /page HTTP/1.1" 200 5120 "-" "curl/8.14"\n'
text = line * (2 * 1024 * 1024 // len(line))
for name in ["access.log"] + [f"access.log.{i}" for i in range(1, 5)]:
    open(f"{sys.argv[1]}/{name}", "w").write(text)
PY
chown -R ctlthr "$TH/logs"
cat > "$TH/agensio.toml" <<CFG
[server]
workers = 1
user = "ctlthr"
pid_file = "$TH/agensio.pid"
[log]
access = "$TH/logs/access.log"
error = "$TH/logs/error.log"
[control]
socket = "$TH/run/control.sock"
audit = "$TH/logs/audit.log"
[[site]]
server_name = ["a.test", "www.a.test"]
canonical = "a.test"
listen = ["127.0.0.1:8184"]
root = "$TH/www"
[[site]]
server_name = ["b.test", "www.b.test"]
canonical = "b.test"
listen = ["127.0.0.1:8184"]
root = "$TH/www"
CFG
# $1: the most threads the server's account may have (prlimit execs the server, which starts as root,
# whose uid the limit spares, and counts from the privilege drop on); none without it.
start_thr() { ${1:+prlimit --nproc=$1:$1} "$BIN" -c "$TH/agensio.toml" > "$TH/server.out" 2>&1 & SRV=$!; for _ in $(seq 1 50); do [ -S "$TH/run/control.sock" ] && break; sleep 0.1; done; sleep 0.3; }
threads() { ls /proc/$SRV/task 2>/dev/null | wc -l; }
alive() { kill -0 $SRV 2>/dev/null && [ "$(curl -sS -m 5 -H 'Host: a.test' http://127.0.0.1:8184/ 2>/dev/null)" = hi ] && echo alive || echo gone; }
burst() { python3 tests/control-burst.py "$TH/run/control.sock" "$1" "$2" > "$TH/burst.out" 2>&1; }
LOGS='/v1/logs?since=1h&status=5xx'
start_thr
T0=$(threads)
burst "$LOGS" 24
check "24 reads of the logs at once: the server answers 200 or a 503 with Retry-After: 1 naming the most it runs at once, and serves on" \
  "yes yes yes alive" \
  "$(awk '$1!="200" && $1!="503"{bad=1} END{print bad?"no":"yes"}' "$TH/burst.out") $(grep -q '^503 1 .*the most it runs at once' "$TH/burst.out" && echo yes || echo no) $(awk '$1=="503" && $2!="1"{bad=1} END{print bad?"no":"yes"}' "$TH/burst.out") $(alive)"
stop
start_thr $((T0 + 2))
burst "$LOGS" 24
check "24 reads of the logs with room for two more threads: those without one get a 503 naming it, the server serves on and logs it" \
  "yes alive yes" \
  "$(grep -q '^503 1 .*no thread could be started' "$TH/burst.out" && echo yes || echo no) $(alive) $(grep -q 'no thread could be started' "$TH/logs/error.log" && echo yes || echo no)"
stop
# The 503 is the refused read's alone: with no room for a thread, a read of the logs and a status read
# pipelined behind it on one connection. The status is answered inline from the 503's write, and took
# its status too while the 503 was every reply's under it.
start_thr "$T0"
python3 tests/control-burst.py --pipeline "$TH/run/control.sock" "$LOGS" /v1/status > "$TH/burst.out" 2>&1
check "a logs read with no thread for it, a status read pipelined behind: 503 for the first, 200 for the second" "503 200" \
  "$(awk '{printf "%s%s", (NR>1?" ":""), $1}' "$TH/burst.out")"
stop
# health asks each site with a canonical name on threads of its own: with room for the health thread and
# one more, the second site's probe has no thread. A thread vector that threw part-way ended the process
# (a joinable std::thread destroyed); the probe without a thread is asked from the health thread instead.
start_thr $((T0 + 2))
check "health with two canonical sites and room for two threads: answered, and the server serves on" "200 alive" \
  "$(curl -sS -o /dev/null -w '%{http_code}' -m 30 --unix-socket "$TH/run/control.sock" http://control/v1/health 2>/dev/null) $(alive)"
stop
# A certificate put in place before its first day and a restart (docs/tls.md 3.1): the server, by then its own account,
# leaves a copy of the one it serves at its stop, and the next start, which is root, serves it. The directory is that
# account's, so root takes from it only what the account itself wrote: no link to a key of root's, no file of another owner.
W=$T/waits; mkdir -p "$W/ca" "$W/logs" "$W/www"; echo waits > "$W/www/index.html"; chmod 755 "$W" "$W/www"; chown ctlsrv "$W/logs"; : > "$W/ca/index.txt"
printf '[ca]\ndefault_ca = c\n[c]\ndatabase = %s/index.txt\nnew_certs_dir = %s\nrand_serial = yes\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n' "$W/ca" "$W/ca" > "$W/ca/ca.cnf"
dated() {  # NAME FROM UNTIL
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/$1.key" -out "$W/ca/csr" -subj /CN=w.test > /dev/null 2>&1
  openssl ca -batch -config "$W/ca/ca.cnf" -selfsign -keyfile "$W/$1.key" -in "$W/ca/csr" -out "$W/$1.pem" -notext -startdate "$(date -u -d "$2" +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d "$3" +%Y%m%d%H%M%SZ)" > /dev/null 2>&1
}
place() { cp "$W/$1.pem" "$W/cert.pem"; cp "$W/$1.key" "$W/key.pem"; chmod 644 "$W/cert.pem"; chmod 600 "$W/key.pem"; }  # the key root's alone
fp() { openssl x509 -noout -fingerprint -sha256 2>/dev/null; }
shown() { local got; got=$(echo | openssl s_client -connect 127.0.0.1:8185 -servername w.test 2>/dev/null | fp); for n in good early roots; do [ -n "$got" ] && [ "$got" = "$(fp < "$W/$n.pem")" ] && echo $n; done; }
dated good '10 days ago' '30 days'; dated early '5 days' '90 days'; dated roots '10 days ago' '30 days'; cat "$W/roots.pem" "$W/roots.key" > "$W/roots-both.pem"; chmod 600 "$W/roots-both.pem"
cat > "$W/agensio.toml" <<CFG
[server]
workers = 1
user = "ctlsrv"
state_dir = "$W/state"
pid_file = "$W/agensio.pid"
[log]
access = "off"
error = "$W/logs/error.log"
[[site]]
server_name = ["w.test"]
listen = ["127.0.0.1:8185"]
http = "off"
root = "$W/www"
tls = { cert = "$W/cert.pem", key = "$W/key.pem" }
CFG
start_w() { "$BIN" -c "$W/agensio.toml" > "$W/server.out" 2>&1 & SRV=$!; for _ in $(seq 1 50); do curl -sk -o /dev/null https://127.0.0.1:8185/ && break; sleep 0.1; done; }
copy() { ls "$W"/state/.server/certificate-*.pem 2>/dev/null; }
place good; start_w; place early; stop; LEFT=$(stat -c '%U %a' "$(copy)" 2>/dev/null); start_w
check "a new certificate not valid yet, its key root's alone, and a restart: the one served before is served, from the copy the server's account left at the stop" "good ctlsrv 600" "$(shown) $LEFT"
stop; C=$(copy); cp -p "$C" "$W/copy" 2>/dev/null
ln -sf "$W/roots-both.pem" "$C" 2>/dev/null; start_w; LINK=$(shown); stop
C=${C:-$W/state/.server/certificate-0.pem}; rm -f "$C"; cp "$W/roots-both.pem" "$C"; start_w; FOREIGN=$(shown); stop
check "in the copy's place a link to a certificate and key of root's, then a file of root's: neither is read, the files on disk are served" "early early" "$LINK $FOREIGN"
# Which changes of a site wait for a person's code (docs/approvals.md, docs/security-findings.md M15 and M16): the site as it
# would be is compared with the site as it is, whatever the request looks like. Each of these ran at once before
# 0.1.0-alpha.176. 202: it waits, and the site's file is untouched; 200 and 201: it ran.
G=$T/gate; mkdir -p "$G/sites.d" "$G/logs" "$G/run" "$G/state" "$G/www" "$G/default"; echo ok > "$G/default/index.html"; chmod 755 "$G" "$G/www" "$G/default"
chown ctlsrv "$G/sites.d" "$G/logs" "$G/state"; chmod 751 "$G/state"
cat > "$G/agensio.toml" <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "ctlsrv"
pid_file = "$G/agensio.pid"
state_dir = "$G/state"
[log]
access = "$G/logs/access.log"
error = "$G/logs/error.log"
[control]
socket = "$G/run/control.sock"
audit = "$G/logs/audit.log"
sites_root = "$G/www"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:8184"]
root = "$G/default"
CFG
"$BIN" -c "$G/agensio.toml" > "$G/server.out" 2>&1 & SRV=$!; for _ in $(seq 1 50); do [ -S "$G/run/control.sock" ] && break; sleep 0.1; done; sleep 0.2
"$BIN" approver-add suite -c "$G/agensio.toml" > /dev/null
export GATED_REPLY=$G/reply; source tests/approve-lib.sh; gated_setup "$BIN" "$G/agensio.toml" "$G/run/control.sock"
sure() { python3 -c 'import json,sys; b=json.loads(sys.argv[1]); b.update(confirm=True, reason="t"); print(json.dumps(b))' "$1"; }
set_up() { local got; got=$(cpost "/v1/$1" "$(sure "$2")"); case $got in 2*) ;; *) check "the setup of $1" 2xx "$got $(head -c 300 "$G/reply")";; esac; }
sums() { cat "$G"/sites.d/* | sha256sum; }
asked() {  # WHAT EXPECTED PATH BODY: 202 also says whether a file changed
  local was got; was=$(sums)
  got=$(curl -sS -o "$G/out" -w '%{http_code}' --unix-socket "$G/run/control.sock" -X POST -d "$(sure "$4")" "http://control/v1/$3")
  [ "$got" = 202 ] && [ "$was" != "$(sums)" ] && got="202 and the file changed"
  check "$1" "$2" "$got"
  [ "$2" = 202 ] && [ "$3" = "$P" ] && [ "$got" = 200 ] && set_up "$P" "$(rules "$A" "$W")"  # it ran all the same: the next one asks of the same site
}
P=sites/p.example.com; L='"https":"none","listen_plain":"127.0.0.1:8184"'
A='{"path":"/admin","allow":["203.0.113.7"]}'; W='{"path":"/team"}'
rules() { printf '{"rules":{"refuse":["/private/"],"restricted":[%s],"auth":[%s]}}' "$1" "$2"; }
set_up sites '{"domain":"p.example.com","app":"proxy","no_user":true,"upstream":"http://127.0.0.1:9",'$L'}'
set_up $P/auth-users '{"user":"anna","generate":true}'
set_up $P "$(rules "$A" "$W")"
set_up sites '{"domain":"w.example.com","app":"php","root":"'$G'/www/w/web","user":"ctlweb1",'$L'}'
asked "waits: the address rule on /admin made that page alone, what is below it open" 202 $P "$(rules '{"path":"/admin","match":"exact","allow":["203.0.113.7"]}' "$W")"
asked "waits: a new address rule that opens /admin/x to everybody" 202 $P "$(rules "$A"',{"path":"/admin/x","allow":["any"]}' "$W")"
asked "waits: the password rule on /team made that page alone" 202 $P "$(rules "$A" '{"path":"/team","match":"exact"}')"
asked "waits: a new password rule that lets half the internet into /team/x" 202 $P "$(rules "$A" "$W"',{"path":"/team/x","skip_for":["0.0.0.0/1"]}')"
asked "waits: the password of /team over plain HTTP" 202 $P "$(rules "$A" '{"path":"/team","plain_http":true}')"
asked "waits: a site's account changed" 202 sites/w.example.com '{"user":"ctlweb2"}'
asked "waits: a PHP site's requests sent to a PHP service on another machine" 202 sites/w.example.com '{"php_socket":"203.0.113.5:9000","no_user":true}'
asked "waits: a new site that names its application's address" 202 sites '{"domain":"q.example.com","app":"proxy","no_user":true,"upstream":"http://127.0.0.1:9",'$L'}'
asked "waits: %2F in an address, which the site refused" 202 $P '{"encoded_slashes":"allow"}'
asked "runs at once: an address rule that narrows what a rule leaves open" 200 $P "$(rules "$A"',{"path":"/admin/y","allow":["203.0.113.8"],"mode":"enforce"}' "$W" | sed 's/203.0.113.8/203.0.113.7/')"
asked "runs at once: a path refused and a new protected path" 200 $P '{"rules":{"refuse":["/private/","/more/"],"restricted":['$A',{"path":"/ops","allow":["203.0.113.7"]}],"auth":['$W',{"path":"/office"}]}}'
asked "runs at once: a name of the site's own domain and a redirect to it" 200 $P '{"aliases":["www.p.example.com"],"canonical":"p.example.com"}'
asked "waits: another domain's name on a site that redirects" 202 $P '{"aliases":["www.p.example.com","other.example.org"]}'
asked "waits: the same as a text, not a list" 202 $P '{"aliases":"other.example.org"}'
asked "refused: a value of the wrong kind, which was taken for an empty one" 400 sites/w.example.com '{"php_version":8.4}'
# The scripts that run named for the first time: fewer run than before (the alpha.176 report, R1). Not with root's additions to
# the site, whose locations may have kept a script from running.
V=sites/w.example.com
asked "runs at once: the scripts that run named, where every one did" 200 $V '{"rules":{"entry_points":["/index.php"]}}'
asked "waits: one script more" 202 $V '{"rules":{"entry_points":["/index.php","/more.php"]}}'
asked "waits: every script again" 202 $V '{"rules":{}}'
set_up $V '{"rules":{}}'
printf 'site = "w.example.com"\n[[location]]\npath = "/files/"\n' > "$G/sites.d/w.example.com.root.toml"; set_up reload '{}'
asked "waits: the scripts that run named on a site that root added to" 202 $V '{"rules":{"entry_points":["/index.php"]}}'
rm "$G/sites.d/w.example.com.root.toml"; set_up reload '{}'
# What a person approved is what runs: a protection added after the question was asked is not taken away with the answer.
asked "waits: the rule on /office taken away" 202 $P '{"rules":{"refuse":["/private/","/more/"],"restricted":['$A',{"path":"/ops","allow":["203.0.113.7"]}],"auth":['$W']}}'
ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$G/out" 2>/dev/null)
set_up $P '{"rules":{"refuse":["/private/","/more/","/later/"],"restricted":['$A',{"path":"/ops","allow":["203.0.113.7"]}],"auth":['$W',{"path":"/office"}]}}'
WAS=$(sums); python3 tests/approve-code.py "$G/run/control.sock" "$G/agensio.toml" "$BIN" "$ID" > "$G/late" 2>&1
check "the site gained a refused path before the person answered: the approved change is refused, nothing of it done, and the answer says why" "409 same yes" \
  "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["results"][0]["status"])' "$G/late" 2>/dev/null) $([ "$WAS" = "$(sums)" ] && echo same) $(grep '/later/' "$G/late" > /dev/null && echo yes)"
asked "runs at once: the site deleted, its files left" 200 $P/delete '{}'
asked "waits: the site made again, without its rules" 202 sites '{"domain":"p.example.com","app":"proxy","no_user":true,"upstream":"http://127.0.0.1:9",'$L'}'
# One writer for the site files (src/control/site_files.*): no change writes over another site's file, and what root or an
# administrator wrote into a site's file by hand is not lost without a word.
S=$G/sites.d; Q=sites/w.example.com
says() { grep -F "$1" "$G/out" > /dev/null && echo yes || head -c 300 "$G/out"; }
printf '\n[[site.access]]\npath = "/reports"\nallow = ["203.0.113.8"]\n' >> "$S/w.example.com.toml"
asked "waits: any change of a site whose file somebody changed by hand" 202 $Q '{"login_paths":["/login"]}'
check "and the reason and the difference say what is lost" "yes yes" "$(says 'changed in it by hand since is gone') $(says '/reports')"
check "site_show says so too" yes "$(curl -sS --unix-socket "$G/run/control.sock" http://control/v1/$Q > "$G/out"; says '"changed_by_hand":true')"
set_up $Q '{"login_paths":["/login"]}'
asked "once it is written again, the next change runs at once" 200 $Q '{"login_paths":["/login","/signin"]}'
asked "disabled" 200 $Q/disable '{}'; WAS=$(sums)
asked "a new site cannot take a disabled one's name" 409 sites '{"domain":"w.example.com","app":"static","no_user":true,"root":"'$G'/www/x/web",'$L'}'
check "the answer names the file, and nothing was written" "yes same" "$(says w.example.com.toml.disabled) $([ "$WAS" = "$(sums)" ] && echo same)"
printf '[[site]]\nserver_name = ["other.example.com"]\nlisten = ["127.0.0.1:8184"]\nroot = "%s"\n' "$G/default" > "$S/w.example.com.toml"; WAS=$(sums)
asked "a disabled site is not enabled over a file that took its name" 409 $Q/enable '{}'
check "both files are as they were" same "$([ "$WAS" = "$(sums)" ] && echo same)"
rm "$S/w.example.com.toml"; asked "it is enabled when the name is free" 200 $Q/enable '{}'
asked "disabled again" 200 $Q/disable '{}'; cp "$S/w.example.com.toml.disabled" "$G/kept"
asked "deleted while it is disabled" 200 $Q/delete '{}'
check "its text stays beside, as FILE.bak" same "$(cmp "$G/kept" "$S/w.example.com.toml.bak" && [ ! -e "$S/w.example.com.toml.disabled" ] && echo same)"
# While one change is put in force another is not begun: root's helper, stopped here for a moment, is what the first waits for.
set_up sites '{"domain":"v.example.com","app":"php","root":"'$G'/www/v/web","user":"ctlweb1",'$L'}'
HELPER=$(pgrep -P "$SRV" -u 0 | tr '\n' ' '); kill -STOP $HELPER
curl -sS -o "$G/first" -w '%{http_code}' --unix-socket "$G/run/control.sock" -X POST -d "$(sure '{"login_paths":["/login"]}')" http://control/v1/sites/v.example.com > "$G/first.code" 2>&1 & FIRST=$!
sleep 0.4; WAS=$(sums)
asked "a change while another is put in force is refused" 409 sites/v.example.com/disable '{}'
check "nothing of it is done, and it may be sent again" "same yes" "$([ "$WAS" = "$(sums)" ] && echo same) $(says 'try again in a moment')"
kill -CONT $HELPER; wait $FIRST
check "the first one goes through" 200 "$(cat "$G/first.code")"
stop
echo "control: $pass passed, $fail failed"
[ $fail = 0 ]
