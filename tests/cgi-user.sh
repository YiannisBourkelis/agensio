#!/usr/bin/env bash
# A CGI script runs as its site's account (docs/design-cgi.md, RFC 3875 9.5), as root in the devbox: agensio starts as
# root, becomes `agensio`, and a small root process starts each script as the site's `user`. What a taken-over script can
# reach (the control socket, sites.d, the other sites), that a script ends with everything it started when its visitor or
# its server has gone, what a reload and a server without its helper do, and who is refused.
#   docker run --rm --init --user root -v "$PWD:$PWD" -w "$PWD" agensio-devbox tests/cgi-user.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
[ "$(id -u)" = 0 ] || { echo "cgi-user: needs root; skipped"; exit 0; }
T=$(mktemp -d /tmp/agensio-cgi-user.XXXXXX); chmod 755 "$T"
R=$(mktemp -d /srv/agensio-cgi-user.XXXXXX); chmod 755 "$R"   # root's own site files: a folder that root alone can change
pass=0; fail=0; pid=
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; pkill -9 -f 'sleep 7[0-9]\.5' 2>/dev/null; rm -rf "$T" "$R"; }
trap cleanup EXIT
for u in agensio tools shop nag zoe; do id -u $u >/dev/null 2>&1 || useradd -r -M -U -s /usr/sbin/nologin $u; done
getent group reports >/dev/null || groupadd -r reports
usermod -a -G reports tools
id -u person >/dev/null 2>&1 || useradd -r -M -U -s /bin/bash person  # not made for sites: it has a login
P=19480 B=http://127.0.0.1:19480

# ---- the sites: tools (its scripts), shop (what they must not reach), nag (added by a reload)
C=$T/tools/cgi-bin
mkdir -p "$C" "$T/tools/web" "$T/shop/web" "$T/nag/web" "$T/nag/cgi" "$T/zoe/web" "$T/zoe/cgi" "$T/etc/sites.d" "$T/etc/auth" "$T/state" "$T/logs" "$T/run" "$T/own/web"
put() { cat > "$1"; chmod "${2:-755}" "$1"; }
put "$C/who.cgi" <<'S'
#!/bin/sh
echo "Content-Type: text/plain"; echo
echo "$(id -un) $(id -gn) $(id -Gn | tr ' ' '\n' | sort | paste -sd,) $(umask)"
S
put "$C/reach.cgi" <<S
#!/bin/sh
echo "Content-Type: text/plain"; echo
yes() { "\$@" > /dev/null 2>&1 && printf 'yes ' || printf 'no '; }
yes sh -c '"$BIN" ctl status --socket "$T/run/c/control.sock" | grep "role.*admin"'
yes touch "$T/etc/sites.d/evil.toml"
yes cat "$T/shop/web/page.html"
yes cat "$T/etc/auth/shop.users"
yes test -w "$T/run/shop-php.sock"
yes sh -c 'echo x >> "$T/logs/access.log"'
yes kill -0 \$PPID
S
put "$C/echo.cgi" <<'S'
#!/bin/sh
body=$(cat)
printf 'Status: 201 Created\r\nContent-Type: text/plain\r\nX-Cwd: %s\r\n\r\n' "$(pwd)"
echo "$REQUEST_METHOD $SCRIPT_NAME path=$PATH_INFO query=$QUERY_STRING body=$body mode=$MODE"
for f in /proc/$$/fd/*; do [ -e "$f" ] && printf '%s ' "${f##*/}"; done; echo  # 10: the shell's own, this file
echo "a note of the script" >&2
S
cp "$C/echo.cgi" "$C/index.cgi"
put "$C/noread.cgi" <<'S'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'; echo "answered without reading"
S
put "$C/count.cgi" <<'S'
#!/bin/sh
n=$(wc -c); printf 'Content-Type: text/plain\r\n\r\n'; echo "$n"; head -c 3000000 /dev/zero
S
put "$C/env.cgi" <<'S'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'; printf %s "$HTTP_X_LONG" | wc -c
S
put "$C/silent.cgi" <<'S'
#!/bin/sh
sleep 70.5 &
sleep 71.5
S
put "$C/job.cgi" <<'S'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\nstarted'
sleep 72.5 &
S
put "$C/closes.cgi" <<S
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\nclosed'
exec >&- 2>&-
sleep 0.7
touch "$T/tools/went-on"
S
put "$C/last.cgi" <<'S'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\nanswered'; echo "its last words" >&2
S
put "$C/loud.cgi" <<'S'
#!/bin/sh
head -c 300000 /dev/zero | tr '\0' e >&2; printf 'Content-Type: text/plain\r\n\r\nanswered'
S
put "$C/slow.cgi" <<'S'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'; echo begun; sleep 1.2; echo "ended as $(id -un)"
S
put "$C/plain.cgi" 644 <<'S'
#!/bin/sh
echo; echo "should not run"
S
put "$T/tools/hello.txt" 644 <<'S'
printf 'Content-Type: text/plain\r\n\r\n'; echo "through sh as $(id -un)"
S
mkdir -p "$T/tools/scripts"; mv "$T/tools/hello.txt" "$T/tools/scripts/hello"
cp "$C/who.cgi" "$T/nag/cgi/who.cgi"; cp "$C/who.cgi" "$T/zoe/cgi/who.cgi"; cp "$C/who.cgi" "$T/own/who.cgi"
echo front > "$T/tools/web/index.html"; echo front > "$T/nag/web/index.html"; echo front > "$T/zoe/web/index.html"; echo front > "$T/own/web/index.html"
echo "the page of shop" > "$T/shop/web/page.html"; echo 'anna:hash' > "$T/etc/auth/shop.users"
chown -R tools:agensio "$T/tools"; chown -R shop:agensio "$T/shop"; chown -R nag:agensio "$T/nag"; chown -R zoe:agensio "$T/zoe"; chown root:agensio "$T/etc/auth/shop.users"
find "$T/tools" "$T/shop" "$T/nag" "$T/zoe" -type d -exec chmod 2750 {} +; chmod 640 "$T/shop/web/page.html" "$T/etc/auth/shop.users"
chown agensio:agensio "$T/etc/sites.d" "$T/state" "$T/logs"; chmod 750 "$T/etc/sites.d"; chmod 751 "$T/state"
python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$T/run/shop-php.sock"
chown shop:agensio "$T/run/shop-php.sock"; chmod 660 "$T/run/shop-php.sock"

main() {  # main [LINE...]: the main file, LINEs in [control]
  { printf 'include = ["%s/*.toml", "sites.d/*.toml"]\n[server]\nworkers = 2\nmax_body_size = "16MB"\nuser = "agensio"\nstate_dir = "%s/state"\npid_file = "%s/run/agensio.pid"\n' "$R" "$T" "$T"
    printf '[log]\naccess = "%s/logs/access.log"\nerror = "%s/logs/error.log"\nlevel = "info"\n' "$T" "$T"
    printf '[control]\nsocket = "%s/run/c/control.sock"\nsites_root = "%s"\n' "$T" "$T"; printf '%s\n' "$@"
    printf '[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:%s"]\nroot = "%s/own/web"\n' "$P" "$T"; } > "$T/etc/agensio.toml"
}
site() {  # site NAME USER_LINE ROOT ALIAS
  { printf '[[site]]\nserver_name = ["%s.example.com"]\nlisten = ["127.0.0.1:%s"]\naccess_log = "%s/logs/%s.log"\n%s\nroot = "%s"\n' "$1" "$P" "$T" "$1" "$2" "$3"
    printf '[[site.location]]\npath = "/cgi-bin/"\nalias = "%s"\ncgi = { read_timeout = 2, max_connections = 64, env = { "MODE" = "live" } }\n' "$4"; } > "$R/$1.example.com.toml"
}
tools() {
  site tools 'user = "tools"' "$T/tools/web" "$C"
  printf '[[site.location]]\npath = "/scripts/"\nalias = "%s/tools/scripts"\ncgi = { interpreter = "/bin/sh" }\n' "$T" >> "$R/tools.example.com.toml"
}
start() {  # not in a subshell: it sets pid, and `up` to what became of it
  : > "$T/logs/error.log"; chown agensio "$T/logs/error.log"
  "$BIN" -c "$T/etc/agensio.toml" > "$T/log" 2>&1 & pid=$!; up="no answer"
  for _ in $(seq 1 200); do
    kill -0 "$pid" 2>/dev/null || { up=ended; return; }
    [ "$(curl -s -o /dev/null -w '%{http_code}' $B/)" = 200 ] && { up=up; return; }
    sleep 0.05
  done
}
stop() { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=; }
get() { local h=$1 u=$2; shift 2; curl -s --max-time 8 -H "Host: $h.example.com" "$@" "$B$u"; }
code() { local h=$1 u=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' --max-time 8 -H "Host: $h.example.com" "$@" "$B$u"; }
left() { pgrep -c -f "sleep 7[0-9]\\.5"; }
gone() { for _ in $(seq 1 40); do [ "$(left)" = 0 ] && break; sleep 0.05; done; left; }
until_() { for _ in $(seq 1 60); do eval "$1" && { echo yes; return; }; sleep 0.05; done; echo no; }
says() { until_ "cat '$T/log' '$T/logs/error.log' | grep -aqF -- '$1'"; }
reload() { kill -HUP "$pid"; }
starters() { pgrep -c -f 'agensio cgi-starter'; }

# ---- a script and what it can reach
main; tools
start; check "the server starts" up "$up"
check "a script runs as its site's account, with that account's groups" "tools tools reports,tools 0022" "$(get tools /cgi-bin/who.cgi)"
check "a script reaches nothing of the server's or of another site: the control socket as admin, sites.d, a page, the passwords, the PHP socket, the log, the server's process" \
  "no no no no no no no " "$(get tools /cgi-bin/reach.cgi)"
check "the path after the script, the query, the body, the location's env, the status; no descriptor but its three" \
  "POST /cgi-bin/echo.cgi path=/2026/may query=a=1 body=hello mode=live 0 1 10 2  201" "$(get tools '/cgi-bin/echo.cgi/2026/may?a=1' -d hello -w ' %{http_code}' | tr '\n' ' ' | sed 's/  *$//;s/2   *201/2  201/')"
check "it runs in its own folder" "$C" "$(get tools /cgi-bin/echo.cgi -D - -o /dev/null | tr -d '\r' | sed -n 's/^X-Cwd: //p')"
check "a folder runs its index" "GET /cgi-bin/index.cgi" "$(get tools /cgi-bin/ | head -1 | cut -d' ' -f1,2)"
check "what it writes to its error output is in the log" yes "$(says 'a note of the script')"
seq 60 | xargs -P 30 -I{} curl -s -o /dev/null -H 'Host: tools.example.com' $B/cgi-bin/last.cgi
check "to the last word, of sixty at once" 60 "$(until_ "[ \"\$(grep -c 'its last words' '$T/logs/error.log')\" = 60 ]" > /dev/null; grep -c 'its last words' "$T/logs/error.log")"
check "300 KB of errors do not hold its answer back" answered "$(get tools /cgi-bin/loud.cgi)"
check "an interpreter runs as the account too" "through sh as tools" "$(get tools /scripts/hello)"
check "a script that answers without reading 5 MB is answered" "answered without reading" "$(head -c 5000000 /dev/zero | get tools /cgi-bin/noread.cgi --data-binary @- -H 'Expect:' -H 'Content-Type: a/b' -H 'X: 1')"
check "a body of 900 KB in and 3 MB out" "900000 3000007" "$(head -c 900000 /dev/zero > "$T/big"; get tools /cgi-bin/count.cgi --data-binary @"$T/big" -o "$T/out"; echo "$(head -1 "$T/out" | tr -d '\0') $(stat -c %s "$T/out")")"
check "a request with 14 KB of header fields" 14000 "$(get tools /cgi-bin/env.cgi -H "X-Long: $(head -c 14000 /dev/zero | tr '\0' a)")"
check "a file that may not run is 502 with the system's reason" "502 yes" "$(code tools /cgi-bin/plain.cgi) $(says 'plain.cgi connect_error (Permission denied)')"
check "sixty at once are all answered" 60 "$(for _ in $(seq 1 60); do get tools /cgi-bin/who.cgi & done | grep -c '^tools tools')"

# ---- who may ask for a script
S=$(find "$T/state" -name 'tools.sock')
ask() { setpriv --reuid "$1" --regid "$1" --init-groups python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX)
try: s.connect(sys.argv[1]); print("connected")
except OSError as e: print(e.strerror)' "$S"; }
check "nobody but the server can ask for one" "Permission denied, Permission denied" "$(ask shop), $(ask tools)"
check "the socket is root's in a folder of root's, below one that the server's account alone may enter" "root agensio 660 root agensio 750 agensio 700" \
  "$(stat -c '%U %G %a' "$S" "$(dirname "$S")" | paste -sd' ') $(stat -c '%U %a' "$(dirname "$S")/..")"
# As the server's account, past agensio: the process that reads what is asked for is the site's already, before the first
# byte, and what is no request for a script ends that process alone.
hostile() { setpriv --reuid agensio --regid agensio --init-groups python3 - "$S" "$(pgrep -f 'agensio cgi-starter')" <<'PY'
import os, socket, struct, sys, time
path, starter = sys.argv[1:]
def ask():
    s = socket.socket(socket.AF_UNIX); s.connect(path); s.settimeout(3); return s
def children(): return open(f"/proc/{starter}/task/{starter}/children").read().split()
def said(s):
    try: return s.recv(4)
    except OSError: return b""
s = ask(); time.sleep(0.2)
status = dict(l.rstrip("\n").split(":\t", 1) for l in open(f"/proc/{children()[0]}/status") if ":\t" in l)
import pwd
print({pwd.getpwuid(int(u)).pw_name for u in status["Uid"].split()}, "groups", len(status["Groups"].split()), "capabilities", int(status["CapPrm"], 16) + int(status["CapEff"], 16))
s.close()
def script(text, fds=2, size=None):  # what it says, 0 for a script that ran
    s = ask(); a, b = socket.socketpair()
    socket.send_fds(s, [b"\0"], [b.fileno()] * fds) if fds else s.send(b"\0")
    b.close()
    try: a.sendall(struct.pack("I", len(text) if size is None else size) + text); a.shutdown(1)
    except OSError: pass
    e = said(s); return os.strerror(struct.unpack("i", e)[0]) if e else 0
print([script(b"/\0/bin/true\0\0A=1\0"), script(b"", 0), script(b"", 1), script(b"", 3), script(b"x" * 9, size=2**32 - 1), script(b""),
       script(b"\0"), script(b"/\0\0"), script(b"/\0/bin/true\0A=1\0"), script(b"no end"), script(b"short", size=4096)])
for _ in range(300): ask().close()
for _ in range(100):  # each is a copy of the process that has to end: 0.7 s for all of them with the sanitizers
    if not children(): break
    time.sleep(0.05)
print("left", len(children()))
PY
}
check "what a request says is read by the site's account, never by root, and what is no request ends there" \
  "{'tools'} groups 2 capabilities 0 [0, 'Protocol error', 'Protocol error', 'Protocol error', 'Argument list too long', 'Protocol error', 'Protocol error', 'Protocol error', 'Protocol error', 'Protocol error', 'Connection reset by peer'] left 0" \
  "$(hostile 2>&1 | paste -sd' ')"
check "and the process goes on" "tools tools" "$(get tools /cgi-bin/who.cgi | cut -d' ' -f1,2)"

# ---- the end of a script
check "a silent script is 504, and nothing it started goes on" "504 0" "$(code tools /cgi-bin/silent.cgi) $(gone)"
curl -s --max-time 0.6 -H 'Host: tools.example.com' $B/cgi-bin/silent.cgi > /dev/null
check "a visitor who leaves ends the script and what it started" 0 "$(gone)"
t0=$(date +%s%N); a=$(get tools /cgi-bin/job.cgi); ms=$(( ($(date +%s%N) - t0) / 1000000 ))
check "a script that leaves a job behind is answered when it ends, and the job goes on" "started yes 1" "$a $([ $ms -lt 1000 ] && echo yes || echo "after $ms ms") $(left)"
pkill -f 'sleep 72\.5'
check "a script that closes its output and goes on is let go on" "closed yes" "$(get tools /cgi-bin/closes.cgi) $(until_ "[ -e '$T/tools/went-on' ]")"
check "no script and no dead process is left" "0 0" "$(pgrep -c -u tools) $(ps -eo stat,args | grep -c '^Z.*cgi')"

# ---- a reload: another account while a script runs, then without it
get tools /cgi-bin/slow.cgi > "$T/slow" & slow=$!
sleep 0.3; site nag 'user = "nag"' "$T/nag/web" "$T/nag/cgi"; reload
check "a reload adds an account" "nag nag nag 0022" "$(until_ "[ \"\$(code nag /cgi-bin/who.cgi)\" = 200 ]" > /dev/null; get nag /cgi-bin/who.cgi)"
wait $slow; check "the script that ran meanwhile ended well" "begun ended as tools" "$(paste -sd' ' "$T/slow")"
check "one process starts them" 1 "$(until_ '[ "$(starters)" = 1 ]' > /dev/null; starters)"
rm "$R/nag.example.com.toml"; reload
check "a reload takes an account away" "no nag.sock, tools tools" "$(until_ "[ -z \"\$(find '$T/state' -name nag.sock)\" ]" | sed 's/yes/no nag.sock/'), $(get tools /cgi-bin/who.cgi | cut -d' ' -f1,2)"
pkill -9 -f 'agensio cgi-starter'; sleep 0.1
check "without its process a script is 502 and the log names the fix" "502 yes" "$(code tools /cgi-bin/who.cgi) $(says 'reload agensio')"
reload; check "a reload brings it back" yes "$(until_ '[ "$(code tools /cgi-bin/who.cgi)" = 200 ]')"
mkdir "$(dirname "$S")/zoe.sock.new"; site zoe 'user = "zoe"' "$T/zoe/web" "$T/zoe/cgi"; reload  # it cannot open this socket
check "one that cannot start for a new account leaves the others their scripts" "yes tools" "$(says 'zoe.sock') $(get tools /cgi-bin/who.cgi | cut -d' ' -f1)"
rmdir "$(dirname "$S")/zoe.sock.new"; reload
check "and the next reload starts it" yes "$(until_ '[ "$(code zoe /cgi-bin/who.cgi)" = 200 ]')"
cp "$R/tools.example.com.toml" "$T/tools.toml"; echo 'refsue = 1' >> "$R/tools.example.com.toml"; reload; says 'tools.example.com.toml set aside' > /dev/null; sleep 0.4
check "a site whose file has an error since goes on in the version that ran, its scripts too" "tools tools" "$(get tools /cgi-bin/who.cgi | cut -d' ' -f1,2)"
cp "$T/tools.toml" "$R/tools.example.com.toml"; reload; sleep 0.3

# ---- which account a file may name: sites.d is the server's to write, so a server that was taken over could name any
# there, in a file of root's too: whoever can write a folder can rename such a file into it.
theirs() {  # theirs USER_LINE [OWNER]: the site zoe in sites.d, in a file of the server's account or of OWNER
  : > "$T/logs/error.log"; site zoe "$1" "$T/zoe/web" "$T/zoe/cgi"; rm -f "$T/etc/sites.d/zoe.example.com.toml"
  sed "s|logs/zoe.log|logs/sites/zoe.log|" "$R/zoe.example.com.toml" > "$T/etc/sites.d/zoe.example.com.toml"; rm "$R/zoe.example.com.toml"
  chown "${2:-agensio}" "$T/etc/sites.d/zoe.example.com.toml"; reload
}
theirs 'user = "person"'
check "a file of the server's own account gives no site a person's account" yes "$(says "person, which has a login shell")"
theirs 'user = "zoe"'; check "nor one made for something else" yes "$(says "zoe, which has another home than $T/state/zoe")"
usermod -d "$T/state/zoe" zoe
theirs $'user = "zoe"\ngroup = "reports"'; check "nor a group that is not the account's" yes "$(says "zoe, which is not in group ")"
theirs 'user = "zoe"'; check "an account made for sites it does" yes "$(until_ '[ "$(code zoe /cgi-bin/who.cgi)" = 200 ]')"
chown -R person "$T/zoe"; theirs 'user = "person"' root
check "a file of root's in the server's folder is no better" yes "$(says "person, which has a login shell")"
rm "$T/etc/sites.d/zoe.example.com.toml"; site zoe 'user = "person"' "$T/zoe/web" "$T/zoe/cgi"; reload
check "one in a folder that root alone can change names any account" "person person person 0022" "$(until_ '[ "$(code zoe /cgi-bin/who.cgi)" = 200 ]' > /dev/null; get zoe /cgi-bin/who.cgi)"
rm "$R/zoe.example.com.toml"; reload

# ---- a managed site: its CGI location is root's to write, its account the control plane's to give
source tests/approve-lib.sh; gated_setup "$BIN" "$T/etc/agensio.toml" "$T/run/c/control.sock"
change() {  # change COMMAND...: a change waits for a reload that is still under way, as the answer asks, and a site's account for a person's code
  for _ in $(seq 1 60); do
    gated "$BIN" ctl --socket "$T/run/c/control.sock" "$@" --yes --reason test > "$T/m.out" 2>&1
    grep -F 'try again in a moment' "$T/m.out" > /dev/null || return 0; sleep 0.1
  done
}
mkdir -p "$T/m/web" "$T/m/cgi"; cp "$C/who.cgi" "$T/m/cgi/"; chown -R agensio:agensio "$T/m"; chmod 2750 "$T/m" "$T/m/web"
change site-create --domain m.example.com --https none --no-user --app static --root "$T/m/web" --listen-plain "127.0.0.1:$P"
printf 'site = "m.example.com"\n[[location]]\npath = "/cgi-bin/"\nalias = "%s/m/cgi"\ncgi = {}\n' "$T" > "$T/etc/sites.d/m.example.com.root.toml"; chown -R root "$T/m/cgi"
reload
check "a managed site without an account is refused with the command that gives it one" yes "$(says 'agensio ctl site-update m.example.com --user NAME --yes')"
change site-update m.example.com --user msite
check "which makes the account, and the script runs as it" "msite msite msite 0022" "$(until_ "[ \"\$(code m /cgi-bin/who.cgi)\" = 200 ]" > /dev/null; get m /cgi-bin/who.cgi)"
change site-delete m.example.com; rm -f "$T"/etc/sites.d/m.example.com*

# ---- the end of the server
curl -s -H 'Host: tools.example.com' $B/cgi-bin/silent.cgi > /dev/null & sleep 0.5
check "a script runs" 2 "$(left)"
stop; check "a stop ends it, and the process that started it" "0 0" "$(gone) $(until_ '[ "$(starters)" = 0 ]' > /dev/null; starters)"
start; check "it starts again over the sockets left" "up tools" "$up $(get tools /cgi-bin/who.cgi | cut -d' ' -f1)"
curl -s -H 'Host: tools.example.com' $B/cgi-bin/silent.cgi > /dev/null & sleep 0.5
kill -9 "$pid"; wait "$pid" 2>/dev/null; pid=
check "a server that is killed leaves no script" "0 0" "$(gone) $(until_ '[ "$(starters)" = 0 ]' > /dev/null; starters)"

# ---- without the helper
main 'provision = false'
start; check "without the helper scripts run as their account too" "up tools" "$up $(get tools /cgi-bin/who.cgi | cut -d' ' -f1)"
site nag 'user = "nag"' "$T/nag/web" "$T/nag/cgi"; reload
check "a new account then waits for a restart, and the reload says so" "yes 502 tools" "$(says 'restart') $(code nag /cgi-bin/who.cgi) $(get tools /cgi-bin/who.cgi | cut -d' ' -f1)"
stop; start; check "and has it after one" "up nag" "$up $(get nag /cgi-bin/who.cgi | cut -d' ' -f1)"
stop; rm "$R/nag.example.com.toml"; main

# ---- who is refused
site nag '' "$T/nag/web" "$T/nag/cgi"
start; check "a CGI site without an account is set aside with the line to write, and the others go on" "up yes tools 200 front" \
  "$up $(says 'user = "NAME"') $(get tools /cgi-bin/who.cgi | cut -d' ' -f1) $(code nag /) $(get nag /)"
stop
check "agensio -t --strict says it" "yes 1" "$("$BIN" -t --strict -c "$T/etc/agensio.toml" > "$T/t" 2>&1; r=$?; grep -qF 'user = "NAME"' "$T/t" && echo "yes $r" || cat "$T/t")"
chown -R root:root "$T/nag"; chmod -R go+rX "$T/nag"; site nag 'user = "root"' "$T/nag/web" "$T/nag/cgi"
start; check "root is no site's account" "up yes" "$up $(says 'would run as root')"; stop
chown -R nag:agensio "$T/nag/web"; chown -R shop:agensio "$T/nag/cgi"; site nag 'user = "nag"' "$T/nag/web" "$T/nag/cgi"
start; check "scripts in a folder of another account are refused" "up yes" "$up $(says 'expected owner nag')"; stop
rm "$R/nag.example.com.toml"
printf '[[site.location]]\npath = "/cgi-bin/"\nalias = "%s/own"\ncgi = {}\n' "$T" >> "$T/etc/agensio.toml"
start; check "in the main file it refuses the start" ended "$up"; pid=

# ---- a server that is not started as root has one account for everything
chown -R shop "$T/own"; mkdir -p "$T/plain"; chown shop "$T/plain"
plain() {  # plain [CGI]: with the CGI location or without
  { printf '[server]\nworkers = 1\nstate_dir = "%s/plain"\npid_file = "%s/plain/pid"\n[log]\naccess = "off"\nlevel = "info"\n[[site]]\nserver_name = ["*"]\nlisten = ["127.0.0.1:%s"]\nroot = "%s/own/web"\n' "$T" "$T" "$P" "$T"
    [ -z "${1:-}" ] || printf '[[site.location]]\npath = "/cgi-bin/"\nalias = "%s/own"\ncgi = {}\n' "$T"; } > "$T/plain.toml"
}
plain cgi
as() { setpriv --reuid shop --regid shop --init-groups "$@"; }
check "agensio -t says whose account it is" yes "$(as "$BIN" -t -c "$T/plain.toml" 2>&1 | grep 'CGI scripts run as shop' > /dev/null && echo yes || echo no)"
setpriv --reuid shop --regid shop --init-groups "$BIN" -c "$T/plain.toml" > "$T/log" 2>&1 & pid=$!  # no function: pid is the server
until_ "[ \"\$(curl -s -o /dev/null -w '%{http_code}' $B/)\" = 200 ]" > /dev/null
check "started as an ordinary account, a script runs as that one" "shop shop shop 0022" "$(curl -s $B/cgi-bin/who.cgi)"
D=$(find /tmp -maxdepth 1 -name 'agensio-cgi-*' -user shop -type d); check "its sockets are in a folder of its own" "shop 700" "$(stat -c '%U %a' "$D")"
plain; reload; until_ "[ ! -e '$D' ]" > /dev/null
setpriv --reuid nag --regid nag --clear-groups mkdir -m 2777 "$D"; plain cgi; reload  # another account knows the name by now
check "it takes no folder that another account made" "yes 502 0" "$(says "not a folder of this account") $(curl -s -o /dev/null -w '%{http_code}' $B/cgi-bin/who.cgi) $(find "$D" -type s | wc -l)"
rmdir "$D"; reload; check "and has its own again with the next reload" yes "$(until_ "[ \"\$(curl -s $B/cgi-bin/who.cgi)\" = 'shop shop shop 0022' ]")"
stop

echo "cgi-user: $pass passed, $fail failed"
[ "$fail" = 0 ]
