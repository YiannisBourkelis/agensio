#!/usr/bin/env bash
# One broken site never stops the others (design section 26, 2026-10-10). Site files under
# sites.d/ are loaded each on its own: a file with an error is set aside and the other sites
# serve; on reload a file set aside keeps its last good version; a file claiming a running
# site's name on its address is set aside, the running one keeping its place; a site whose root
# additions file cannot be loaded is set aside whole, and so is a site that breaks a hosting rule
# or whose certificate cannot be loaded;
# -t exits 0 with a warning, --strict 1;
# health names each file; the control plane never reports a change it set aside as done.
# usage: tests/isolation.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
ROOT=$(pwd)
T=$ROOT/bench/tmp/isolation; rm -rf "$T"; mkdir -p "$T/sites.d" "$T/logs" "$T/www/a" "$T/www/a2" "$T/www/b" "$T/www/c" "$T/www/d" "$T/www/e"
for s in a a2 b c d; do echo "site $s" > "$T/www/$s/index.html"; done  # e is filled after its sites are created: a static site over files waits for approval (alpha.136)
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
body() {  # host port: the site's answer for that name, or "none"
  local out code
  out=$(curl -sS --max-time 3 -w '\n%{http_code}' -H "Host: $1" "http://127.0.0.1:$2/" 2>/dev/null) || { echo "none"; return; }
  code=${out##*$'\n'}
  [ "$code" = 200 ] && echo "${out%$'\n'*}" || echo "none"
}
CS="$T/control.sock"
cat > "$T/agensio.toml" <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
pid_file = "$T/agensio.pid"
[log]
access = "$T/logs/access.log"   # the log directory: what the no-link walk of 8c protects
error = "$T/logs/error.log"
[control]
socket = "$CS"
sites_root = "$T/www"
provision = false
EOF
site() {  # file name root [extra lines]
  printf '[[site]]\nserver_name = ["%s"]\nlisten = ["127.0.0.1:%s"]\nroot = "%s"\n%s\n' "$1" "$2" "$3" "${4:-}"
}
site a.test 18301 "$T/www/a" > "$T/sites.d/a.toml"
site b.test 18302 "$T/www/b" 'refsue = ["/x/"]' > "$T/sites.d/b.toml"   # a misspelt key: the file has an error
health() { "$BIN" ctl health --socket "$CS" 2>/dev/null; }
held() {  # file: the health finding's message for that file, or "none"
  health | python3 -c "
import json, sys
try: d = json.load(sys.stdin)
except ValueError: d = {'findings': []}
m = [f['message'] for f in d.get('findings', []) if f['code'] in ('site_file_held_back', 'hosting_rule') and sys.argv[1] in f['message']]
print(m[0] if m else 'none')" "$1"
}
reload() { kill -HUP "$SRV"; sleep 0.6; }

# At start: the broken file is set aside, the other site serves.
"$BIN" -t -c "$T/agensio.toml" > "$T/t.out" 2>&1; T_EXIT=$?
"$BIN" -t --strict -c "$T/agensio.toml" > "$T/strict.out" 2>&1; STRICT_EXIT=$?
check "-t exits 0 with a warning naming the file set aside; -t --strict exits 1" "0 yes 1" \
  "$T_EXIT $(grep -q 'b.toml' "$T/t.out" && grep -qi 'set aside' "$T/t.out" && echo yes) $STRICT_EXIT"
"$BIN" -c "$T/agensio.toml" > "$T/server.out" 2>&1 & SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT
for _ in $(seq 1 50); do [ -S "$CS" ] && nc -z 127.0.0.1 18301 2>/dev/null && break; sleep 0.1; done
check "a broken site file at start: the other site serves, the broken one is not served" "site a none" \
  "$(body a.test 18301) $(body b.test 18302)"
check "health names the file, the loader's error and that its sites are not served" "yes yes yes" \
  "$(held b.toml | grep -q 'b.toml' && echo yes) $(held b.toml | grep -q "refsue" && echo yes) $(held b.toml | grep -q 'not served' && echo yes)"
check "the error log says it at start" "yes" "$(grep -q 'b.toml' "$T/logs/error.log" && grep -qi 'set aside' "$T/logs/error.log" && echo yes)"

# Fixed and reloaded: it serves.
site b.test 18302 "$T/www/b" > "$T/sites.d/b.toml"
reload
check "fixed and reloaded, the site serves; health is clear of it" "site b none" "$(body b.test 18302) $(held b.toml)"

# Broken again in the same reload as another site's change: the last good version of the broken
# file keeps serving, the other change applies.
site b.test 18302 "$T/www/b" 'refsue = ["/x/"]' > "$T/sites.d/b.toml"
site a.test 18301 "$T/www/a2" > "$T/sites.d/a.toml"
reload
check "a running site's file broken on reload: its last good version keeps serving; another site's change applies" "site b site a2" \
  "$(body b.test 18302) $(body a.test 18301)"
check "health says the version loaded before keeps serving" "yes" "$(held b.toml | grep -q 'keeps serving' && echo yes)"
site b.test 18302 "$T/www/b" > "$T/sites.d/b.toml"

# A newcomer claiming a running site's name on its address: set aside, though it loads first.
site a.test 18301 "$T/www/c" > "$T/sites.d/0c.toml"
reload
check "a file claiming a running site's name on its address is set aside; the running site keeps its place" "site a2 yes" \
  "$(body a.test 18301) $(held 0c.toml | grep -q 'a.test' && echo yes)"
rm -f "$T/sites.d/0c.toml"

# A site whose root additions file cannot be loaded is set aside whole, never served without it.
site d.test 18304 "$T/www/d" > "$T/sites.d/d.toml"
printf 'site = "d.test"\n[[location]]\npath = "/files/"\ntry_files = ["$uri", "=404"]\n' > "$T/sites.d/d.test.root.toml"
chmod 666 "$T/sites.d/d.test.root.toml"   # writable by others: the loader refuses it
reload
check "a site whose root additions file is refused is not served, and health says why" "none yes" \
  "$(body d.test 18304) $(held d.toml | grep -q 'd.test.root.toml' && echo yes)"
rm -f "$T/sites.d/d.test.root.toml" "$T/sites.d/d.toml"
reload

# Where a log may be (docs/configuration.md 8c, security row 59). A link planted as a site's log in
# sites/ of the log directory is never followed: the site is set aside, the file it points to untouched,
# the others served; the link gone, the site serves and its log is a regular file.
echo secret > "$T/victim"; mkdir -p "$T/logs/sites"; ln -s "$T/victim" "$T/logs/sites/l.test.log"
site l.test 18307 "$T/www/c" "access_log = \"$T/logs/sites/l.test.log\"" > "$T/sites.d/l.toml"
reload
check "a link planted as a site's log below the log directory: refused by name, the site set aside, the victim untouched, the other site served" "none yes secret site a2" \
  "$(body l.test 18307) $(held l.toml | grep -q 'symbolic link' && echo yes) $(cat "$T/victim") $(body a.test 18301)"
rm -f "$T/logs/sites/l.test.log"; reload
check "the link gone: the site serves and its log is a regular file in sites/" "site c yes" "$(body l.test 18307) $([ -f "$T/logs/sites/l.test.log" ] && [ ! -L "$T/logs/sites/l.test.log" ] && echo yes)"
rm -f "$T/sites.d/l.toml"; reload
# Under server.user (a boundary between root's main file and the server's account) a site file that is
# not the owner's word, here in a folder its group can write, names its log in sites/ alone; the main file
# names any path (and so does a file in a folder of the owner's alone: tests/provision.sh). -t says it.
R=$T/rule; mkdir -p "$R/sites.d" "$R/logs"; chmod 775 "$R/sites.d"
cat > "$R/agensio.toml" <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "$(id -un)"
[log]
access = "$R/logs/access.log"
error = "$R/logs/error.log"
EOF
site r.test 18308 "$T/www/c" "access_log = \"$R/elsewhere.log\"" > "$R/sites.d/r.toml"; chmod 644 "$R/sites.d/r.toml"
site s.test 18309 "$T/www/c" > "$R/sites.d/s.toml"   # a second site, so the configuration keeps a site when r.toml is set aside
"$BIN" -t -c "$R/agensio.toml" > "$R/t1.out" 2>&1; R1=$?
cat "$R/agensio.toml" "$R/sites.d/r.toml" > "$R/main.toml"; rm "$R/sites.d/r.toml"
"$BIN" -t -c "$R/main.toml" > "$R/t2.out" 2>&1; R2=$?
check "a site file in a folder that others can write naming a log outside sites/ is set aside with the rule; the same site in the main file loads" "0 yes 0 no" \
  "$R1 $(grep -q 'r.toml' "$R/t1.out" && grep -q 'names its access log in' "$R/t1.out" && echo yes) $R2 $(grep -q 'set aside' "$R/t2.out" && echo yes || echo no)"
# A sites/ that is a link (the alpha.128 addendum, S3): -t walks the logs as the start does (the alpha.129
# report, P2), so the site file behind it is set aside there with the link named and its fix; --strict
# fails on it. A main-file site whose log is a FIFO fails -t, as it fails the start.
mkdir -p "$T/elsewhere"; ln -s "$T/elsewhere" "$R/logs/sites"
site k.test 18310 "$T/www/c" "access_log = \"$R/logs/sites/k.test.log\"" > "$R/sites.d/k.toml"
"$BIN" -t -c "$R/agensio.toml" > "$R/t3.out" 2>&1; R3=$?
"$BIN" -t --strict -c "$R/agensio.toml" > "$R/t4.out" 2>&1; R4=$?
check "-t sets aside the site file whose log lies behind a linked sites/, naming the link and the fix; --strict fails on it" "0 yes yes 1" \
  "$R3 $(grep -q "warning: $R/sites.d/k.toml set aside, its sites not loaded: cannot open the access log of k.test: $R/logs/sites: a symbolic link or not a directory" "$R/t3.out" && echo yes) $(grep -q 'make it a directory again' "$R/t3.out" && echo yes) $R4"
rm -f "$R/logs/sites" "$R/sites.d/k.toml"
mkdir -p "$R/logs/sites"; mkfifo "$R/logs/sites/m.test.log"
cp "$R/agensio.toml" "$R/agensio.toml.keep"
site m.test 18311 "$T/www/c" "access_log = \"$R/logs/sites/m.test.log\"" >> "$R/agensio.toml"
"$BIN" -t -c "$R/agensio.toml" > "$R/t5.out" 2>&1; R5=$?
"$BIN" -t --strict -c "$R/agensio.toml" > "$R/t6.out" 2>&1; R6=$?
check "-t sets aside a main-file site whose log is a FIFO alone, naming the kind and the fix, the other sites loading; --strict fails" "0 yes yes 1" \
  "$R5 $(grep -q "warning: site m.test of $R/agensio.toml set aside, not loaded (the file's other sites are): cannot open the access log of m.test: $R/logs/sites/m.test.log: a FIFO, not a regular file.*move it aside" "$R/t5.out" && echo yes) $(grep -q 'is OK (1 site(s), 1 site file(s) set aside)' "$R/t5.out" && echo yes) $R6"
mv "$R/agensio.toml.keep" "$R/agensio.toml"; rm -f "$R/logs/sites/m.test.log"

# A reopen that cannot open a log again (the alpha.129 report, P3): logrotate's rename, then a FIFO at the
# path. The answer names it (exit 1), the error log says who writes it, health says log_reopen_failed, and
# the lines go on into the rotated file; the FIFO gone, the next reopen opens the log and the finding goes.
site o.test 18312 "$T/www/c" "access_log = \"$T/logs/sites/o.test.log\"" > "$T/sites.d/o.toml"; reload
curl -sS -o /dev/null -H 'Host: o.test' http://127.0.0.1:18312/; sleep 1.2
mv "$T/logs/sites/o.test.log" "$T/logs/sites/o.test.log.1"; mkfifo "$T/logs/sites/o.test.log"
"$BIN" ctl logs-reopen --yes --reason rotation --socket "$CS" > "$T/reopen.out" 2>&1; RO=$?
curl -sS -o /dev/null -H 'Host: o.test' "http://127.0.0.1:18312/?after"; sleep 1.2
check "a reopen that meets a FIFO: answered under failed (exit 1), the error log names o.test, health log_reopen_failed, the lines go on into the rotated file" "1 yes yes yes 1" \
  "$RO $(grep -q '"failed"' "$T/reopen.out" && grep -q 'o.test.log' "$T/reopen.out" && echo yes) $(grep -q 'cannot reopen log file (logs_reopen) for o.test: .*FIFO' "$T/logs/error.log" && echo yes) $(health | grep -q '"code":"log_reopen_failed"' && echo yes) $(grep -c '?after' "$T/logs/sites/o.test.log.1")"
# validate judges the logs as the reload does (the alpha.130 report, F2: it walked none): o.test's log is open,
# so the FIFO at its path waits for the next start; a new site file whose log is a FIFO is held back, as the
# reload then holds it back, and health says nothing in the file is wrong (F3c) and names o.test (F3b).
mkfifo "$T/logs/sites/v.test.log"
site v.test 18313 "$T/www/c" "access_log = \"$T/logs/sites/v.test.log\"" > "$T/sites.d/v.toml"
VAL=$("$BIN" ctl validate --socket "$CS" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted(h["file"].rsplit("/",1)[1] + ("+fifo" if "a FIFO, not a regular file" in h["error"] else "") for h in d["held_back"])) or "none")')
reload
check "validate holds back the new site file whose log is a FIFO, not o.test's open one; the reload holds it back too; health: nothing in v.toml is wrong, the reopen failure is o.test's" "v.toml+fifo none yes yes" \
  "$VAL $(body v.test 18313) $(health | python3 -c 'import json,sys; d=json.load(sys.stdin)["findings"]; print("yes" if [f for f in d if f["code"]=="site_file_held_back" and "v.toml" in f["message"] and "nothing in v.toml is wrong" in f["fix"]] else "no")') $(health | python3 -c 'import json,sys; d=json.load(sys.stdin)["findings"]; print("yes" if [f for f in d if f["code"]=="log_reopen_failed" and f.get("site")=="o.test"] else "no")')"
rm -f "$T/sites.d/v.toml" "$T/logs/sites/v.test.log"
rm -f "$T/logs/sites/o.test.log"
"$BIN" ctl logs-reopen --yes --reason rotation --socket "$CS" > /dev/null 2>&1; RO2=$?
check "the FIFO gone: the reopen opens the log, health is clear of it" "0 yes no" \
  "$RO2 $([ -f "$T/logs/sites/o.test.log" ] && [ ! -p "$T/logs/sites/o.test.log" ] && echo yes) $(health | grep -q '"code":"log_reopen_failed"' && echo yes || echo no)"
rm -f "$T/sites.d/o.toml"; reload

# The control plane: a site-create whose file would be set aside (its alias claims a running
# site's name on the same address) is refused and its file removed, never reported as done.
"$BIN" ctl site-create --domain e.test --alias a.test --app static --no-user --https none --root "$T/www/e" \
  --listen-plain 127.0.0.1:18301 --yes --reason isolation --socket "$CS" > "$T/create.out" 2>&1; CREATE_EXIT=$?
check "site-create whose file would be set aside: refused, the file removed, the running site unchanged" "1 no site a2" \
  "$([ $CREATE_EXIT -ne 0 ] && echo 1 || echo 0) $([ -f "$T/sites.d/e.test.toml" ] && echo yes || echo no) $(body a.test 18301)"

# site-update and site-enable the same way (the alpha.62 report: not covered): an update adding an
# alias another file serves on the address is refused and the previous file put back; enabling a
# site whose name another file serves meanwhile is refused and the file disabled again.
"$BIN" ctl site-create --domain f.test --app static --no-user --https none --root "$T/www/e" \
  --listen-plain 127.0.0.1:18301 --yes --reason isolation --socket "$CS" > "$T/f.out" 2>&1
echo "site e" > "$T/www/e/index.html"
"$BIN" ctl site-update f.test --alias a.test --yes --reason isolation --socket "$CS" > "$T/fu.out" 2>&1; UPDATE_EXIT=$?
check "site-update adding an alias another file serves: refused, the previous file back, both sites serving" "1 no site e site a2" \
  "$([ $UPDATE_EXIT -ne 0 ] && echo 1 || echo 0) $(grep -q 'a\.test' "$T/sites.d/f.test.toml" && echo yes || echo no) $(body f.test 18301) $(body a.test 18301)"
"$BIN" ctl site-disable f.test --yes --reason isolation --socket "$CS" > /dev/null 2>&1
site f.test 18301 "$T/www/b" > "$T/sites.d/f-hand.toml"; reload   # another file serves f.test meanwhile
"$BIN" ctl site-enable f.test --yes --reason isolation --socket "$CS" > "$T/fe.out" 2>&1; ENABLE_EXIT=$?
check "site-enable of a site whose name another file serves meanwhile: refused, the file disabled again, the other one serving" "1 yes site b" \
  "$([ $ENABLE_EXIT -ne 0 ] && echo 1 || echo 0) $([ -f "$T/sites.d/f.test.toml.disabled" ] && [ ! -f "$T/sites.d/f.test.toml" ] && echo yes || echo no) $(body f.test 18301)"
rm -f "$T/sites.d/f-hand.toml" "$T/sites.d/f.test.toml.disabled"; reload

# A new file with an error of its own claiming a served name: set aside, the served site keeps it
# (its claim never outranks a site the server serves).
site a.test 18301 "$T/www/c" 'refsue = 1' > "$T/sites.d/0n.toml"; reload
check "a new broken file claiming a served name: set aside, the served site keeps the name" "site a2 yes" \
  "$(body a.test 18301) $(held 0n.toml | grep -q 'refsue' && echo yes)"
rm -f "$T/sites.d/0n.toml"; reload

# At start (the alpha.62 report, finding 1): a file set aside for its own error keeps a claim on its
# names, so a later file that conflicted with it does not take them over without its rules (its
# access rule here): the name answers 421 on that address until the broken file loads. Also when
# the broken file is not TOML at all: its names are read from its server_name and listen lines.
S2=$T/start; mkdir -p "$S2/sites.d" "$S2/logs"
cat > "$S2/agensio.toml" <<EOF
include = ["sites.d/*.toml"]
[server]
workers = 1
pid_file = "$S2/agensio.pid"
[log]
access = "off"
error = "$S2/logs/error.log"
EOF
{ site a.test 18311 "$T/www/a" 'refsue = 1'; printf '[[site.access]]\npath = "/"\nallow = ["127.0.0.1"]\n'; } > "$S2/sites.d/a.toml"
site a.test 18311 "$T/www/c" > "$S2/sites.d/z-dup.toml"
site o.test 18311 "$T/www/b" > "$S2/sites.d/o.toml"
"$BIN" -t -c "$S2/agensio.toml" > "$S2/t.out" 2>&1
"$BIN" -c "$S2/agensio.toml" > "$S2/server.out" 2>&1 & S2PID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18311 2>/dev/null && break; sleep 0.1; done
check "at start, a duplicate of a broken file's name is set aside with it: the name answers 421, the other site serves, -t says why" "421 site b yes" \
  "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 -H 'Host: a.test' http://127.0.0.1:18311/) $(body o.test 18311) $(grep -q 'z-dup.toml set aside.*a.test on 127.0.0.1:18311 is claimed by a.toml, which is set aside' "$S2/t.out" && echo yes)"
kill $S2PID; wait $S2PID 2>/dev/null
{ site a.test 18311 "$T/www/a"; printf '[[site.access]\npath = "/"\n'; } > "$S2/sites.d/a.toml"   # not TOML: a broken header
"$BIN" -t -c "$S2/agensio.toml" > "$S2/t2.out" 2>&1
check "a broken file that is not TOML keeps its names too, read from its lines" "yes" \
  "$(grep -q 'z-dup.toml set aside.*a.test on 127.0.0.1:18311 is claimed by a.toml, which is set aside' "$S2/t2.out" && echo yes)"

# A restart decides what the last reload decided (the alpha.63 report, finding 1): the server keeps
# a record of the site files it serves (<state_dir>/.server/served), and at start a file listed there
# keeps its names as on a reload. T4: a new 0dup.toml claiming a.test, set aside on reload, does not
# take it over at the restart (a.toml's access rule still answers 403 from 127.0.0.2), and -t says
# the same; T3: a new broken 0bad.toml claiming b.test does not take it down at the restart.
S5=$T/restart; mkdir -p "$S5/sites.d" "$S5/logs" "$S5/state"
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\npid_file = "%s/agensio.pid"\nstate_dir = "%s/state"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n' "$S5" "$S5" "$S5" > "$S5/agensio.toml"
{ site a.test 18316 "$T/www/a"; printf '[[site.access]]\npath = "/"\nallow = ["127.0.0.1"]\n'; } > "$S5/sites.d/a.toml"
site b.test 18317 "$T/www/b" > "$S5/sites.d/b.toml"
s5_start() { "$BIN" -c "$S5/agensio.toml" > "$S5/server.out" 2>&1 & S5PID=$!; for _ in $(seq 1 50); do nc -z 127.0.0.1 18317 2>/dev/null && break; sleep 0.1; done; }
s5_stop() { kill $S5PID 2>/dev/null; wait $S5PID 2>/dev/null; }
from2() { curl -sS --max-time 3 -o /dev/null -w '%{http_code}' --interface 127.0.0.2 -H "Host: $1" "http://127.0.0.1:$2/" 2>/dev/null || echo "none"; }
s5_start
site a.test 18316 "$T/www/c" > "$S5/sites.d/0dup.toml"
site b.test 18317 "$T/www/c" 'refsue = 1' > "$S5/sites.d/0bad.toml"
kill -HUP $S5PID; sleep 0.6
check "on reload: 0dup.toml yields to the served a.toml (403 from 127.0.0.2), the broken 0bad.toml does not take b.test down" "403 site b" \
  "$(from2 a.test 18316) $(body b.test 18317)"
"$BIN" -t -c "$S5/agensio.toml" > "$S5/t.out" 2>&1
s5_stop; s5_start
check "after a restart the same: a.toml keeps a.test with its access rule, b.toml keeps b.test; -t predicted it" "403 site b yes" \
  "$(from2 a.test 18316) $(body b.test 18317) $(grep -q '0dup.toml set aside' "$S5/t.out" && ! grep -q 'a.toml set aside' "$S5/t.out" && echo yes)"
s5_stop
# Without the record (lost with the state directory) load order decides, as before it existed, and
# the error log says so at its default level, warn, naming each name it decided (the alpha.64
# report, finding 2: one line at info, whether a conflict was decided or not); -t the same.
rm -f "$S5/state/.server/served"; : > "$S5/logs/error.log"
"$BIN" -t -c "$S5/agensio.toml" > "$S5/t2.out" 2>&1
s5_start
check "no record: load order decides (0dup.toml takes a.test, b.test down); the error log at warn and -t name a.test and b.test" "site c none yes yes" \
  "$(body a.test 18316) $(body b.test 18317) $(grep 'no record of the site files served before' "$S5/logs/error.log" | grep -q 'load order decided: a.test on' &&
    grep 'no record of the site files served before' "$S5/logs/error.log" | grep -q 'load order decided: b.test on' && echo yes) $(grep -q 'warning: no record.*load order decided: a.test on' "$S5/t2.out" && grep -q 'warning: no record.*load order decided: b.test on' "$S5/t2.out" && echo yes)"
s5_stop

# The hosting rules (design section 26, step C2) for a site with an account (the one running this
# test): a site whose root others can write into is set aside and the others serve; a site is served
# only by a version that passes every rule now, so a served one whose root is opened to others goes
# down at the next reload, while an edit pointing it at such a root keeps the version that passes.
ME=$(id -un 2>/dev/null || true)
if [ -n "$ME" ]; then
  mkdir -p "$T/www/h" "$T/www/h2"; echo "site h" > "$T/www/h/index.html"; echo "site h2" > "$T/www/h2/index.html"
  chmod 757 "$T/www/h"
  site h.test 18305 "$T/www/h" "user = \"$ME\"" > "$T/sites.d/h.toml"
  reload
  check "a site whose root others can write into is set aside, the other sites serve; health names the rule" "none site a2 yes" \
    "$(body h.test 18305) $(body a.test 18301) $(held h.toml | grep -q 'writable by other users' && echo yes)"
  check "health reports it as hosting_rule (an owner or a mode to fix); validate marks it, which the writers count as refused" "hosting_rule True" \
    "$(health | python3 -c 'import json,sys; print(" ".join(f["code"] for f in json.load(sys.stdin)["findings"] if f["code"] in ("site_file_held_back", "hosting_rule") and "h.toml" in f["message"]) or "none")') $("$BIN" ctl validate --socket "$CS" 2>/dev/null | python3 -c 'import json,sys; print([h.get("hosting_rule") for h in json.load(sys.stdin).get("held_back", []) if h["file"].endswith("h.toml")])' | tr -d "[]'")"
  chmod 755 "$T/www/h"; reload
  check "the root fixed and reloaded: it serves, health is clear of it" "site h none" "$(body h.test 18305) $(held h.toml)"
  chmod 757 "$T/www/h"; reload
  check "its root opened to others while it serves: the next reload takes it down, the version running breaks the rule too" "none yes" \
    "$(body h.test 18305) $(held h.toml | grep -q 'not served' && echo yes)"
  check "health names that problem once, not again as what the next reload would do (alpha.63 report, finding 2)" "1" \
    "$(health | python3 -c 'import json,sys; print(len([f for f in json.load(sys.stdin)["findings"] if f["code"] in ("site_file_held_back", "hosting_rule") and "sites.d/h.toml" in f["message"]]))')"
  chmod 755 "$T/www/h"; reload
  chmod 757 "$T/www/h2"; site h.test 18305 "$T/www/h2" "user = \"$ME\"" > "$T/sites.d/h.toml"; reload
  check "an edit pointing it at a root others can write into: the version that passes keeps serving" "site h yes" \
    "$(body h.test 18305) $(held h.toml | grep -q 'keeps serving' && echo yes)"
  rm -f "$T/sites.d/h.toml"; reload
else
  echo "skip the hosting rules: no account name for uid $(id -u)"
fi

# Certificates (design section 26, step C3): a site whose certificate or key cannot be loaded is set
# aside with its file and the others serve; a served site whose files can no longer be loaded (a key
# the server cannot read, as a root-only key after the privilege drop; a broken renewal) keeps the
# certificate it loaded before, while another site's change applies in the same reload.
CT=$T/certs; mkdir -p "$CT/t" "$CT/bad" "$T/www/t"; echo "site t" > "$T/www/t/index.html"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$CT/t/key.pem" -out "$CT/t/cert.pem" \
  -subj /CN=t.test -addext subjectAltName=DNS:t.test -days 2 > /dev/null 2>&1
cp "$CT/t/cert.pem" "$CT/bad/cert.pem"; echo "not a key" > "$CT/bad/key.pem"
tls_site() { site t.test "$2" "$T/www/t" "tls = { cert = \"$1/cert.pem\", key = \"$1/key.pem\" }"; }
tbody() { curl -sk --max-time 3 --resolve "t.test:$1:127.0.0.1" "https://t.test:$1/" 2>/dev/null || echo "none"; }
S3=$T/start-tls; mkdir -p "$S3/sites.d" "$S3/logs"
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\npid_file = "%s/agensio.pid"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n' "$S3" "$S3" > "$S3/agensio.toml"
tls_site "$CT/bad" 18313 > "$S3/sites.d/t.toml"
site o.test 18314 "$T/www/b" > "$S3/sites.d/o.toml"
"$BIN" -c "$S3/agensio.toml" > "$S3/server.out" 2>&1 & S3PID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18314 2>/dev/null && break; sleep 0.1; done
check "at start, a site whose key cannot be loaded is set aside, the other site serves, the error log says why" "site b none yes" \
  "$(body o.test 18314) $(tbody 18313) $(grep -q 't.toml set aside.*could not be loaded' "$S3/logs/error.log" && echo yes)"
kill $S3PID 2>/dev/null; wait $S3PID 2>/dev/null
# -t loads each pair as the start does (the alpha.64 report, finding 1): a key that is not a key, a
# key that is not the certificate's and a key this account cannot read set their files aside, so -t
# warns and --strict fails, while an automatic certificate not issued yet (the start writes a
# placeholder) is not one of them; with server.user naming another account the start reads the
# files as root, so a -t that is not root says it cannot judge the unreadable key instead.
S6=$T/check-tls; mkdir -p "$S6/sites.d" "$S6/state" "$CT/other" "$CT/mix" "$CT/locked"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$CT/other/key.pem" -out "$CT/other/cert.pem" \
  -subj /CN=other.test -days 2 > /dev/null 2>&1
cp "$CT/t/cert.pem" "$CT/mix/cert.pem"; cp "$CT/other/key.pem" "$CT/mix/key.pem"
cp "$CT/t/cert.pem" "$CT/t/key.pem" "$CT/locked/"; chmod 000 "$CT/locked/key.pem"
s6_main() { printf 'include = ["sites.d/*.toml"]\n[server]\nstate_dir = "%s/state"\nacme = { email = "a@example.com" }\n%s' "$S6" "${1:-}" > "$S6/agensio.toml"; }
s6_main
tls_site "$CT/bad" 18320 > "$S6/sites.d/t.toml"
site m.test 18321 "$T/www/a" "tls = { cert = \"$CT/mix/cert.pem\", key = \"$CT/mix/key.pem\" }" > "$S6/sites.d/m.toml"
site l.test 18322 "$T/www/a" "tls = { cert = \"$CT/locked/cert.pem\", key = \"$CT/locked/key.pem\" }" > "$S6/sites.d/l.toml"
site u.test 18323 "$T/www/a" 'tls = "auto"' > "$S6/sites.d/u.toml"
site o.test 18324 "$T/www/b" > "$S6/sites.d/o.toml"
"$BIN" -t -c "$S6/agensio.toml" > "$S6/t.out" 2>&1; S6_T=$?
"$BIN" -t --strict -c "$S6/agensio.toml" > "$S6/strict.out" 2>&1; S6_STRICT=$?
check "-t sets aside a key that is not a key, a key not the certificate's, a key it cannot read; not an automatic one to come; --strict fails" "0 yes yes 1" \
  "$S6_T $(grep -q 't.toml set aside.*could not be loaded' "$S6/t.out" && grep -q 'm.toml set aside.*could not be loaded' "$S6/t.out" &&
          grep -q 'l.toml set aside.*could not be loaded' "$S6/t.out" && echo yes) $(! grep -q -e 'u.toml set aside' -e 'o.toml set aside' "$S6/t.out" && echo yes) $S6_STRICT"
s6_main $'user = "nobody"\n'
"$BIN" -t -c "$S6/agensio.toml" > "$S6/user.out" 2>&1
check "-t not as root with server.user another account: the unreadable key is not judged, -t says so; the broken ones are set aside" "yes yes" \
  "$(! grep -q 'l.toml set aside' "$S6/user.out" && grep -q "note: .*locked/key.pem.*agensio -t as root" "$S6/user.out" && echo yes) $(grep -q 'm.toml set aside' "$S6/user.out" && echo yes)"
chmod 600 "$CT/locked/key.pem"
# The control plane's view of the next reload loads the certificates as the reload does: a new site
# file whose key does not load is in validate's held_back (certificate) and in health before any
# reload; a site-create that waits for a restart (a port the server, not root, cannot bind) and whose
# key does not load is refused, its file removed, where it used to be reported as written and valid.
vheld() {  # file: "certificate keeps_running_version" of validate's held_back entry for it, or "none"
  "$BIN" ctl validate --socket "$CS" 2>/dev/null | python3 -c "
import json, sys
try: d = json.load(sys.stdin)
except ValueError: d = {}
m = [h for h in d.get('held_back', []) if h['file'].endswith('/' + sys.argv[1])]
print('%s %s' % (m[0].get('certificate'), m[0]['keeps_running_version']) if m else 'none')" "$1"
}
site v.test 18325 "$T/www/a" "tls = { cert = \"$CT/bad/cert.pem\", key = \"$CT/bad/key.pem\" }" > "$T/sites.d/v.toml"
check "a new site file whose key does not load, before any reload: validate's held_back has it (certificate), health names it" "True False yes" \
  "$(vheld v.toml) $(held sites.d/v.toml | grep -q 'certificate could not be loaded' && echo yes)"
rm -f "$T/sites.d/v.toml"
"$BIN" ctl site-create --domain g.test --app static --no-user --cert "$CT/bad/cert.pem" --key "$CT/bad/key.pem" --no-redirect --root "$T/www/e" \
  --listen-tls 127.0.0.1:443 --yes --reason isolation --socket "$CS" > "$T/g.out" 2>&1; G_EXIT=$?
check "site-create on a privileged port the server does not hold: refused up front with the way (listen_unbound: the main file's key and a restart), no file written, the key never looked at (before alpha.120 the file was written for a restart the reload could not keep)" "1 no listen_unbound yes" \
  "$([ $G_EXIT -ne 0 ] && echo 1 || echo 0) $([ -f "$T/sites.d/g.test.toml" ] && echo yes || echo no) $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p=[x for x in d.get("problems", []) if x["code"]=="listen_unbound"]; print(p[0]["code"] if p else d.get("error"))' "$T/g.out" 2>/dev/null) $(grep -q 'systemctl restart agensio' "$T/g.out" && grep -q 'listen_tls or listen_plain' "$T/g.out" && echo yes)"
rm -f "$T/sites.d/g.test.toml"
tls_site "$CT/t" 18306 > "$T/sites.d/t.toml"; reload
check "a TLS site with its own certificate serves" "site t" "$(tbody 18306)"
chmod 000 "$CT/t/key.pem"; site a.test 18301 "$T/www/a" > "$T/sites.d/a.toml"; reload
check "its key made unreadable, then a reload with another site's change: it keeps the certificate loaded before, the change applies, health says so" "site t site a yes" \
  "$(tbody 18306) $(body a.test 18301) $(held sites.d/t.toml | grep -q 'could not be loaded' && held sites.d/t.toml | grep -q 'keeps serving' && echo yes)"
chmod 600 "$CT/t/key.pem"
tls_site "$CT/bad" 18306 > "$T/sites.d/t.toml"; site a.test 18301 "$T/www/c" > "$T/sites.d/a.toml"
check "the edit on disk, before the reload: validate's held_back has it, its running version kept (certificate)" "True True" "$(vheld t.toml)"
reload
check "an edit pointing it at a key that cannot be loaded: its running version keeps serving, another site's change applies" "site t site c" \
  "$(tbody 18306) $(body a.test 18301)"
rm -f "$T/sites.d/t.toml"; site a.test 18301 "$T/www/a2" > "$T/sites.d/a.toml"; reload

# Health judges the certificate served (the certificate work, step T2), not the file on disk: a
# short-lived certificate served while a longer one waits on disk is still named as expiring, and
# the one on disk as not loaded; a reload clears both; a newer one whose key the server cannot read
# is not loaded either, and health says why.
mkcert() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1/key.pem" -out "$1/cert.pem" \
  -subj /CN=t.test -addext subjectAltName=DNS:t.test -days "$2" > /dev/null 2>&1; }
tcodes() { health | python3 -c 'import json,sys; print(" ".join(sorted(f["code"] for f in json.load(sys.stdin)["findings"] if f.get("site") == "t.test" and f["code"].startswith("certificate"))) or "none")'; }
tmsg() { health | python3 -c 'import json,sys; m=[f["message"] for f in json.load(sys.stdin)["findings"] if f.get("site") == "t.test" and f["code"] == sys.argv[1]]; print(m[0] if m else "none")' "$1"; }
mkdir -p "$CT/u" "$CT/next"; mkcert "$CT/u" 2
tls_site "$CT/u" 18306 > "$T/sites.d/t.toml"; reload
check "a certificate served with a day left: certificate_expiring" "certificate_expiring" "$(tcodes)"
mkcert "$CT/next" 90; cp "$CT/next/cert.pem" "$CT/next/key.pem" "$CT/u/"
check "a longer one written to disk, no reload: the served one is still expiring, the one on disk not loaded (the hourly check or cert-renew loads it)" \
  "certificate_expiring certificate_not_loaded yes" "$(tcodes) $(tmsg certificate_not_loaded | grep -q 'next hourly check of the files, or now with cert-renew' && echo yes)"
reload
check "reloaded: the one on disk is served, nothing to say; site_show's tls.served is it" "none True" \
  "$(tcodes) $("$BIN" ctl site t.test --socket "$CS" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["tls"]["served"]["same_as_disk"])')"
mkcert "$CT/next" 120; cp "$CT/next/cert.pem" "$CT/next/key.pem" "$CT/u/"; chmod 000 "$CT/u/key.pem"
check "a newer one whose key the server cannot read, before a reload: not loaded, health says why once (not again as the next reload's set-aside)" \
  "certificate_not_loaded yes none" "$(tcodes) $(tmsg certificate_not_loaded | grep -q 'could not load it' && echo yes) $(held sites.d/t.toml)"
reload
check "a newer one whose key the server cannot read: not loaded, and health says why" "certificate_not_loaded yes" \
  "$(tcodes) $(tmsg certificate_not_loaded | grep -q 'could not load it' && echo yes)"
chmod 600 "$CT/u/key.pem"; rm -f "$T/sites.d/t.toml"; reload

# The certificate refresh (step T3): the running configuration's certificates loaded again from
# their files, no configuration file read, so a broken main file (reloads refused) never keeps a
# renewed certificate waiting. cert-renew on a site with its own files loads them now; with nothing
# new it says so; one that cannot be loaded keeps the certificate served, and health says why.
served_fp() { echo | openssl s_client -connect "127.0.0.1:$1" -servername t.test 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null; }
disk_fp() { openssl x509 -in "$1/cert.pem" -noout -fingerprint -sha256 2>/dev/null; }
renew() { "$BIN" ctl cert-renew t.test --yes --reason refresh --socket "$CS" > "$T/renew.out" 2>&1; echo $?; }
mkdir -p "$CT/w"; mkcert "$CT/w" 30; tls_site "$CT/w" 18306 > "$T/sites.d/t.toml"; reload
cp "$T/agensio.toml" "$T/agensio.toml.good"; printf 'workres = 2\n' >> "$T/agensio.toml"
mkcert "$CT/next" 60; cp "$CT/next/cert.pem" "$CT/next/key.pem" "$CT/w/"; reload
check "the main file broken: a reload is refused; cert-renew on the site loads its new certificate anyway" "0 yes yes" \
  "$(renew) $(grep -q 'valid until' "$T/renew.out" && echo yes) $([ -n "$(disk_fp "$CT/w")" ] && [ "$(served_fp 18306)" = "$(disk_fp "$CT/w")" ] && echo yes)"
check "cert-renew with nothing new: it says the certificate served is the file's" "0 yes" "$(renew) $(grep -q 'unchanged' "$T/renew.out" && echo yes)"
before=$(served_fp 18306)
mkcert "$CT/next" 90; cp "$CT/next/cert.pem" "$CT/next/key.pem" "$CT/w/"; chmod 000 "$CT/w/key.pem"
check "a new certificate whose key cannot be read: cert-renew refuses with why, the one served stays, health says why" "1 yes yes yes" \
  "$(renew) $(grep -q 'could not be loaded' "$T/renew.out" && echo yes) $([ "$(served_fp 18306)" = "$before" ] && echo yes) $(tmsg certificate_not_loaded | grep -q 'could not load it' && echo yes)"
chmod 600 "$CT/w/key.pem"; mv "$T/agensio.toml.good" "$T/agensio.toml"; rm -f "$T/sites.d/t.toml"; reload

# The hourly watch (here every second, AGENSIO_CERT_WATCH_SECONDS): a certificate renewed on disk
# by another tool (certbot) is loaded by itself, no reload, no cert-renew.
S4=$T/watch; mkdir -p "$S4/sites.d" "$S4/logs" "$CT/s4"; mkcert "$CT/s4" 30
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\npid_file = "%s/agensio.pid"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n[control]\nsocket = "%s/control.sock"\nsites_root = "%s/www"\nprovision = false\n' "$S4" "$S4" "$S4" "$T" > "$S4/agensio.toml"
tls_site "$CT/s4" 18315 > "$S4/sites.d/t.toml"
AGENSIO_CERT_WATCH_SECONDS=1 "$BIN" -c "$S4/agensio.toml" > "$S4/server.out" 2>&1 & S4PID=$!
for _ in $(seq 1 50); do nc -z 127.0.0.1 18315 2>/dev/null && break; sleep 0.1; done
mkcert "$CT/next" 60; cp "$CT/next/cert.pem" "$CT/next/key.pem" "$CT/s4/"
for _ in $(seq 1 50); do [ "$(served_fp 18315)" = "$(disk_fp "$CT/s4")" ] && break; sleep 0.1; done
check "the watch loads a certificate renewed on disk by itself, and logs it" "yes yes" \
  "$([ -n "$(disk_fp "$CT/s4")" ] && [ "$(served_fp 18315)" = "$(disk_fp "$CT/s4")" ] && echo yes) $(grep -q 'certificates refreshed' "$S4/logs/error.log" && echo yes)"
# Status shows the watch at work (its interval, the pairs, its runs, what it loaded) and health has
# nothing to say about it; the main server's, an hour apart, has not run yet.
watch_status() {  # socket: interval, pairs, ran or never, the last run recent or not, loaded and failed since the start
  "$BIN" ctl status --socket "$1" 2>/dev/null | python3 -c 'import json,sys
w = json.load(sys.stdin)["certificate_watch"]
ago = w["last_run_s_ago"]
print(w["interval_s"], w["pairs"], "ran" if w["runs"] >= 1 else "never", "none" if ago is None else "recent" if ago < 3 else "old",
      "next" if 0 <= w["next_run_in_s"] <= w["interval_s"] else "bad", w["loaded"], w["failed"])'
}
check "status: the watch runs every second over the one pair, loaded the renewal, nothing failed; health quiet about it" "1 1 ran recent next 1 0 no" \
  "$(watch_status "$S4/control.sock") $(h=$("$BIN" ctl health --socket "$S4/control.sock" 2>/dev/null); grep -q '"certificate_watch_stalled"' <<< "$h" && echo stalled || echo no)"
check "status: the main server's watch, hourly, has not run yet" "3600 never none next" "$(watch_status "$CS" | cut -d' ' -f1,3-5)"
kill $S4PID 2>/dev/null; wait $S4PID 2>/dev/null

# A certificate put in place before its first day (docs/tls.md 3.1; until 0.1.0-alpha.170 the check, a reload or a restart
# loaded it, and every visitor got a certificate error until that day). The good one is served through all three, the new
# one loaded on its day by itself, however far the next hourly check is, and the copy kept for the restart is gone then.
S7=$T/early; mkdir -p "$S7/sites.d" "$S7/logs" "$CT/s7" "$CT/ca7"; : > "$CT/ca7/index.txt"
printf '[ca]\ndefault_ca = c\n[c]\ndatabase = %s/index.txt\nnew_certs_dir = %s\nrand_serial = yes\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n' "$CT/ca7" "$CT/ca7" > "$CT/ca7/ca.cnf"
dated() {  # DIR FROM UNTIL: `openssl ca` for the dates, `x509 -not_before` is not in OpenSSL 3.0
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$CT/next/key.pem" -out "$CT/ca7/csr" -subj /CN=t.test > /dev/null 2>&1
  openssl ca -batch -config "$CT/ca7/ca.cnf" -selfsign -keyfile "$CT/next/key.pem" -in "$CT/ca7/csr" -out "$CT/next/cert.pem" -notext \
    -startdate "$(date -u -d "$2" +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d "$3" +%Y%m%d%H%M%SZ)" > /dev/null 2>&1
  cp "$CT/next/cert.pem" "$CT/next/key.pem" "$1/"
}
printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\nstate_dir = "%s/state"\npid_file = "%s/agensio.pid"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n[control]\nsocket = "%s/control.sock"\nsites_root = "%s/www"\nprovision = false\n' "$S7" "$S7" "$S7" "$S7" "$T" > "$S7/agensio.toml"
tls_site "$CT/s7" 18316 > "$S7/sites.d/t.toml"
start7() { env "$@" "$BIN" -c "$S7/agensio.toml" >> "$S7/server.out" 2>&1 & S7PID=$!; for _ in $(seq 1 50); do nc -z 127.0.0.1 18316 2>/dev/null && break; sleep 0.1; done; }
stop7() { kill $S7PID 2>/dev/null; wait $S7PID 2>/dev/null; }
which7() { case "$(served_fp 18316)" in "") echo none ;; "$GOOD") echo good ;; "$(disk_fp "$CT/s7")") echo new ;; *) echo other ;; esac; }
copies7() { find "$S7/state/.server" -name 'certificate-*' -printf '%m ' 2>/dev/null; }
health7() { "$BIN" ctl health --socket "$S7/control.sock" 2>/dev/null | python3 -c 'import json,sys; print(" ".join(f["severity"] + ":" + f["code"] for f in json.load(sys.stdin)["findings"] if f["code"].startswith("certificate")) or "none")'; }
dated "$CT/s7" '10 days ago' '30 days'; GOOD=$(disk_fp "$CT/s7")
start7 AGENSIO_CERT_WATCH_SECONDS=1
DAY=$(($(date +%s) + 15)); dated "$CT/s7" "@$DAY" '90 days'
for _ in $(seq 1 40); do grep -q 'site t.test: the certificate on disk is not valid before' "$S7/logs/error.log" && break; sleep 0.1; done; sleep 1.2
check "a certificate put in place before its first day: the check keeps the good one, the log and health say what waits, and a copy only the server reads is kept" \
  "good yes info:certificate_waiting 600 " \
  "$(which7) $(grep -q 'site t.test: the certificate on disk is not valid before' "$S7/logs/error.log" && echo yes) $(health7) $(copies7)"
kill -HUP $S7PID; for _ in $(seq 1 30); do grep -q 'reloaded ' "$S7/logs/error.log" && break; sleep 0.1; done
RELOADED=$(which7); stop7; start7 A=1  # the check every hour from here on
check "a reload keeps the good one, and so does a restart" "good good info:certificate_waiting" "$RELOADED $(which7) $(health7)"
while [ "$(date +%s)" -le "$DAY" ]; do sleep 0.3; done
for _ in $(seq 1 30); do [ "$(which7)" = new ] && break; sleep 0.1; done
check "its first day comes: loaded by itself, not at the next hourly check; the copy is gone, health has nothing to say" "new none " "$(which7) $(health7) $(copies7)"
# The files replaced and the server stopped before any check has seen them; then cert-renew, which loads what it is told to.
GOOD=$(disk_fp "$CT/s7"); dated "$CT/s7" '1 day' '90 days'; stop7; start7 A=1
RESTARTED="$(which7) $(copies7)"
"$BIN" ctl cert-renew t.test --yes --reason early --socket "$S7/control.sock" > "$S7/renew.out" 2>&1
check "replaced and restarted before any check saw it: the good one again; cert-renew loads the new one as told and says it is not valid yet" \
  "good 600  new yes error:certificate_not_yet_valid " \
  "$RESTARTED $(which7) $(grep -q 'not valid before' "$S7/renew.out" && echo yes) $(health7) $(copies7)"
stop7
# A renewed certificate and then a reload that is refused, here for a port another program holds: the reload had read the
# files and noted them as seen before it was refused, so until 0.1.0-alpha.170 the hourly check found nothing new, and the
# certificate served ran out beside its renewal.
dated "$CT/s7" '10 days ago' '30 days'; GOOD=$(disk_fp "$CT/s7"); start7 AGENSIO_CERT_WATCH_SECONDS=3
python3 -c 'import socket, time; s = socket.socket(); s.bind(("127.0.0.1", 18317)); s.listen(); time.sleep(60)' & HOLDER=$!
site p.test 18317 "$T/www/a" > "$S7/sites.d/p.toml"; sleep 0.3
dated "$CT/s7" '1 day ago' '90 days'; kill -HUP $S7PID
for _ in $(seq 1 20); do grep -q 'reload refused' "$S7/logs/error.log" && break; sleep 0.1; done
REFUSED="$(grep -q 'reload refused: .*18317' "$S7/logs/error.log" && echo refused) $(which7)"
for _ in $(seq 1 60); do [ "$(which7)" = new ] && break; sleep 0.1; done
check "a certificate renewed on disk, then a reload that is refused: the next check loads it all the same" "refused good new" "$REFUSED $(which7)"
kill $HOLDER 2>/dev/null; wait $HOLDER 2>/dev/null; stop7

# One odd file reaches no other site (0.1.0-alpha.176): each of these stopped the start, `-t` (which the unit runs before
# it) or every later reload. Beside a good site each, side by side: a reload brings it in, then another file; then -t; then
# a start. A line says: -t's exit within five seconds, whether it names the file, and whether the good site answers after
# the start, after the reload, and the other file's site after its own.
O=$T/odd; mkdir -p "$O"
odd() {  # name port "what puts it there", with $D for the folder and $P for the port
  local d=$O/$1 P=$2 D=$O/$1/sites.d s t e
  mkdir -p "$D" "$d/logs" "$d/state"
  printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\npid_file = "%s/pid"\nstate_dir = "%s/state"\n[log]\naccess = "off"\nerror = "%s/logs/error.log"\n' "$d" "$d" "$d" > "$d/a.toml"
  site main.test "$P" "$T/www/a" >> "$d/a.toml"; site good.test "$P" "$T/www/b" > "$D/good.toml"
  up() { for _ in $(seq 1 40); do [ "$(body good.test "$P")" = "site b" ] && { echo good; return; }; kill -0 "$1" 2>/dev/null || break; sleep 0.1; done; echo down; }
  "$BIN" -c "$d/a.toml" > "$d/out" 2>&1 < /dev/null & s=$!
  up $s > /dev/null; eval "$3"; kill -HUP $s; sleep 0.7
  site other.test "$P" "$T/www/c" > "$D/other.toml"; kill -HUP $s; sleep 0.7
  local after; after="$(body good.test "$P") $(body other.test "$P")"
  kill -9 $s; wait $s 2>/dev/null; eval "$3"
  timeout -k 1 5 script -qec "$BIN -t -c $d/a.toml" /dev/null < /dev/null > "$d/t" 2>&1; e=$?
  "$BIN" -c "$d/a.toml" >> "$d/out" 2>&1 < /dev/null & s=$!
  t=$(up $s); kill -9 $s 2>/dev/null; wait $s 2>/dev/null
  echo "$e $(grep -q "${4:-odd.toml}" "$d/t" && echo named) $t $after" > "$d/line"
}
mkdir -p "$O/shut"; echo x > "$O/shut/x"; chmod 0 "$O/shut"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$O/k.pem" -out "$O/c.pem" -days 30 -subj /CN=odd.test -passout pass:abcdef 2>/dev/null
mkfifo "$O/pipe"; chmod 640 "$O/pipe"
(  # in a shell of its own: its `wait` is for these alone, not for the server above
  odd loop 18330 'ln -sf odd.toml "$D/odd.toml"' &
  odd closed 18331 'ln -sf "$O/shut/x" "$D/odd.toml"' &
  odd additions 18332 'echo "site = \"main.test\"" > "$O/add.toml"; ln -sf "$O/add.toml" "$D/odd.toml"' &
  odd users 18333 'site odd.test $P "$T/www/a2" "[[site.auth]]
path = \"/\"
users = \"$O/pipe\"" > "$D/odd.toml"' &
  odd address 18334 'site odd.test $P "$T/www/a2" | sed "s/127.0.0.1:$P/203.0.113.1:$P/" > "$D/odd.toml"' 203.0.113.1 &
  odd password 18335 'site odd.test 18336 "$T/www/a2" "tls = { cert = \"$O/c.pem\", key = \"$O/k.pem\" }" > "$D/odd.toml"' 'has a password' &
  odd deep 18338 '{ site odd.test $P "$T/www/a2"; printf "x"; head -c 4000000 /dev/zero | sed "s/\\x00/.x/g"; echo " = 1"; } > "$D/odd.toml"' &
  odd record 18337 'mkdir -p "$O/record/state/.server"; rm -f "$O/record/state/.server/served"; mkfifo "$O/record/state/.server/served"' 'is OK' &
  wait
)
chmod 700 "$O/shut"
for c in "loop:a link to itself" "closed:a link into a folder the account cannot enter" "additions:root additions that are a link, for a site of the main file" \
         "users:a password file that is a pipe" "address:an address the machine does not have" "password:a key with a password, -t at a terminal" \
         "deep:tables inside tables without end" "record:a pipe in place of the record of served files"; do
  check "one odd file reaches no other site: ${c#*:}" "0 named good site b site c" "$(cat "$O/${c%%:*}/line" 2>/dev/null)"
done
# The folder of the site files itself: not there is no fault, one the server may not read is, or a reload went on without its sites.
D=$O/closeddir/sites.d; mkdir -p "$D" "$O/closeddir/state"; site good.test 18339 "$T/www/b" > "$D/good.toml"
{ printf 'include = ["sites.d/*.toml"]\n[server]\nstate_dir = "%s/state"\n[log]\naccess = "off"\nerror = "%s/error.log"\n' "$O/closeddir" "$O/closeddir"; site main.test 18339 "$T/www/a"; } > "$O/closeddir/a.toml"
"$BIN" -c "$O/closeddir/a.toml" > /dev/null 2>&1 < /dev/null & S=$!
for _ in $(seq 1 150); do [ "$(body good.test 18339)" = "site b" ] && break; sleep 0.1; done
chmod 0 "$D"; kill -HUP $S; for _ in $(seq 1 50); do grep -qs 'reload refused' "$O/closeddir/error.log" && break; sleep 0.1; done
"$BIN" -t -c "$O/closeddir/a.toml" > "$O/closeddir/t" 2>&1; E=$?
check "a folder of site files that the server may not read refuses the reload: every site goes on, and -t names it" "site b 1 1 1" \
  "$(body good.test 18339) $(grep -c 'reload refused: .*cannot read .*sites.d: Permission denied' "$O/closeddir/error.log") $E $(grep -c 'cannot read .*sites.d: Permission denied' "$O/closeddir/t")"
chmod 700 "$D"; kill $S; wait $S 2>/dev/null
# Applications that never answer are asked together, not one after another (a second each): the unit's -t has 90 seconds.
python3 - <<'PY' & SILENT=$!
import socket, time
kept = []
for p in range(18340, 18346):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", p)); s.listen(0); kept.append(s)
    for _ in range(4):
        c = socket.socket(); c.setblocking(False); c.connect_ex(("127.0.0.1", p)); kept.append(c)
time.sleep(30)
PY
mkdir -p "$O/silent"; { printf '[log]\naccess = "off"\nerror = "stderr"\n'
  for p in 0 1 2 3 4 5; do printf '[[site]]\nserver_name = "p%s.test"\nlisten = ["127.0.0.1:18346"]\napp = "proxy"\nupstream = "http://127.0.0.1:1834%s"\n' $p $p; done; } > "$O/silent/a.toml"
sleep 0.5; B=$(date +%s%N); "$BIN" -t -c "$O/silent/a.toml" > "$O/silent/t" 2>&1; MS=$((($(date +%s%N) - B) / 1000000)); kill $SILENT 2>/dev/null; wait $SILENT 2>/dev/null
check "six applications that never answer: -t names each and is done in two seconds" "6 yes" "$(grep -c 'upstream 127.0.0.1:1834[0-5]' "$O/silent/t") $([ $MS -lt 2000 ] && echo yes || echo "$MS ms")"

# A broken main file still refuses the reload, as before: the main file is all or nothing.
cp "$T/agensio.toml" "$T/agensio.toml.good"
printf 'workres = 2\n' >> "$T/agensio.toml"
reload
check "a broken main file refuses the reload; every site keeps serving" "site a2 site b" "$(body a.test 18301) $(body b.test 18302)"
mv "$T/agensio.toml.good" "$T/agensio.toml"

echo "isolation: $pass passed, $fail failed"
[ $fail -eq 0 ]
