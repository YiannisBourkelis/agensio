#!/usr/bin/env bash
# What root does at a start in folders the server's own account can change (docs/security-findings.md L6), as root in
# the devbox: agensio starts as root and prepares uploads/, .server/, the certificates and the control socket's folder
# for its account, below <state_dir>, which is that account's. Whoever holds the account can put a link there, and
# root must not follow it: what the link names keeps its owner, its mode and its bytes. A link in a folder that only
# root can change is the administrator's and is followed. A folder that was there before is not given to the account:
# the control socket's may be one of the system's.
#   docker run --rm --init --user root -v "$PWD:$PWD" -w "$PWD" agensio-devbox tests/start-links.sh build/agensio
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
[ "$(id -u)" = 0 ] || { echo "start-links: needs root; skipped"; exit 0; }
B=$(mktemp -d /srv/agensio-start-links.XXXXXX); chmod 755 "$B"   # not /tmp: the main file stands where root alone can write
pass=0; fail=0; pid=
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$B"; }
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
as() { setpriv --reuid=agensio --regid=agensio --clear-groups "$@"; }

# A tree of its own for each row: the packages' layout (state/ the account's, 0751), and the files a link will name.
fresh() {
  T=$B/$1; mkdir -p "$T/www" "$T/state" "$T/victim"; echo hi > "$T/www/index.html"
  chown agensio:agensio "$T/state"; chmod 751 "$T/state"
  echo "root's" > "$T/victim/file"; chmod 600 "$T/victim/file"
  SITE=$T/state/acme/a.example.com
}
conf() {  # conf [LINE...]: more lines of [server]; STATE, SOCKET and STORAGE replace the usual places
  { echo '[server]'; echo 'workers = 1'; echo 'user = "agensio"'; echo "state_dir = \"${STATE:-$T/state}\""
    echo "acme = { email = \"a@example.com\", directory = \"https://127.0.0.1:1/dir\"${STORAGE:+, storage = \"$STORAGE\"} }"
    printf '%s\n' "$@"
    printf '[log]\naccess = "off"\n[control]\nsocket = "%s"\nprovision = false\n' "${SOCKET:-$T/run/control.sock}"
    printf '[[site]]\nserver_name = ["a.example.com"]\nlisten = ["127.0.0.1:18443"]\nroot = "%s/www"\ntls = "auto"\n' "$T"; } > "$T/agensio.toml"
}
# Starts it, asks one page and stops it: the answer's status, or "ended" when the start was refused.
run() {
  "$BIN" -c "$T/agensio.toml" > "$T/log" 2>&1 & pid=$!
  local code=000
  for _ in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || { code=ended; break; }
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 --resolve a.example.com:18443:127.0.0.1 https://a.example.com:18443/); [ "$code" = 000 ] || break
    sleep 0.05
  done
  SOCKET_IS=$(stat -c '%U %a' "${SOCKET:-$T/run/control.sock}" 2>/dev/null)
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=
  echo "$code"
}
own() { stat -c '%U %a' "$@" 2>&1 | paste -sd'|'; }
victim() { own "$T/victim" "$T/victim/file"; echo "$(cat "$T/victim/file") $(ls "$T/victim" | paste -sd' ')"; }
same="$(printf "root 755|root 600\nroot's file")"
says() { grep -qF -- "$1" "$T/log" && echo said || echo "not said: $(tail -3 "$T/log" | tr '\n' ' ')"; }
link="a symbolic link or not a directory"

fresh plain; conf "pid_file = \"$T/agensio.pid\""
run > "$T/code"
check "a first start: every folder and file the account's own, as private as before" \
  "200 agensio 700|agensio 700|agensio 700|agensio 700|agensio 600|agensio 644|agensio 755 agensio 666" \
  "$(cat "$T/code") $(own "$T/state/uploads" "$T/state/.server" "$T/state/acme" "$SITE" "$SITE/key.pem" "$SITE/fullchain.pem" "$T/run") $SOCKET_IS"

fresh leftovers; conf; mkdir -p "$T/state/uploads" "$T/state/.server"; run > /dev/null
chown -R root:root "$T/state/acme" "$T/state/uploads" "$T/state/.server"; chmod 755 "$T/state/uploads"
check "what an earlier run as root left there is given to the account, as before" "200 agensio 700|agensio 700|agensio 700|agensio 700|agensio 600|agensio 644" \
  "$(run) $(own "$T/state/uploads" "$T/state/.server" "$T/state/acme" "$SITE" "$SITE/key.pem" "$SITE/fullchain.pem")"

fresh adminlink; mv "$T/state" "$T/disk"; ln -s "$T/disk" "$T/state"; mkdir "$T/certs-disk"; ln -s "$T/certs-disk" "$T/certs"
STORAGE=$T/certs conf
check "a link in a folder only root can change is the administrator's: followed" "200 agensio 700|agensio 700|agensio 600" \
  "$(run) $(own "$T/disk/uploads" "$T/certs-disk" "$T/certs-disk/a.example.com/key.pem")"

for d in uploads .server; do
  fresh "link$d"; conf; as ln -s "$T/victim" "$T/state/$d"; code=$(run)
  check "a link in place of $d/: what it names keeps its owner and mode, the server says so and serves" "200 $same said" \
    "$code $(victim) $(says "$T/state/$d: $link")"
done

fresh linkacme; conf; as ln -s "$T/victim" "$T/state/acme"; code=$(run)
check "a link in place of the certificates' folder: refused, nothing changed behind it" "ended $same said" "$code $(victim) $(says "$T/state/acme: $link")"

fresh linksite; conf; as mkdir "$T/state/acme"; as ln -s "$T/victim" "$SITE"; code=$(run)
check "a link in place of a site's certificate folder: refused, nothing changed behind it" "ended $same said" "$code $(victim) $(says "$SITE: $link")"

for f in key.pem fullchain.pem; do
  fresh "link$f"; conf; run > /dev/null; as ln -sf "$T/victim/file" "$SITE/$f"; code=$(run)
  check "a link in place of $f: refused, the file it names unchanged" "ended $same said" "$code $(victim) $(says "$SITE/$f: ")"
  fresh "hard$f"; conf; run > /dev/null; ln -f "$T/victim/file" "$SITE/$f"; code=$(run)
  check "a second name of a file of root's in place of $f: refused, the file unchanged" "ended $same said" "$code $(victim) $(says "$SITE/$f: ")"
done

fresh linkt; conf; run > /dev/null; as mv "$SITE/key.pem" "$T/state/key"; as ln -s "$T/state/key" "$SITE/key.pem"
check "and -t reads no automatic certificate through a link either" "1" "$("$BIN" -t -c "$T/agensio.toml" 2>&1 | grep -c "key $SITE/key.pem: a symbolic link")"

fresh linktmp; conf; as mkdir -p "$SITE"; as ln -s "$T/victim/file" "$SITE/key.pem.tmp"; as ln -s "$T/victim/file" "$SITE/fullchain.pem.tmp"; code=$(run)
check "links where the first certificate's temporary files were written: nothing written through them" "200 $same" "$code $(victim)"

fresh linkkey; conf; run > /dev/null; as ln -sf "$T/victim/file" "$T/state/acme/account.key"; code=$(run)
check "a link in place of the ACME account's key: refused, the file it names unchanged" "ended $same said" "$code $(victim) $(says "$T/state/acme/account.key: ")"

fresh linkrun; SOCKET=$T/state/run/control.sock; conf; as ln -s "$T/victim" "$T/state/run"; code=$(run); SOCKET=
check "a link in place of the control socket's folder: refused, nothing changed behind it" "ended $same said" "$code $(victim) $(says "$T/state/run: $link")"

# A folder of the system for the socket: started twice, since the account cannot remove the socket there at a stop.
for kept in "root 755" "root 1777" "daemon 755"; do
  fresh "sys${kept/ /}"; mkdir "$T/run"; chown "${kept% *}" "$T/run"; chmod "${kept#* }" "$T/run"
  SOCKET=$T/run/agensio.sock; conf; run > /dev/null; run > "$T/code"; SOCKET=
  check "the control socket directly in a folder that was there ($kept): it stays so, and the server says when others can change it" \
    "200 $kept, agensio 666, $([ "$kept" = "root 755" ] && echo 0 || echo 1)" "$(cat "$T/code") $(own "$T/run"), $SOCKET_IS, $(grep -c 'an account other than' "$T/log")"
done

fresh linkpid; conf "pid_file = \"$T/state/agensio.pid\""; as ln -s "$T/victim/file" "$T/state/agensio.pid"; code=$(run)
check "a link in place of a pid file in the account's folder: nothing written through it, the server says so and serves" "200 $same said" \
  "$code $(victim) $(says "cannot write pid file $T/state/agensio.pid")"

fresh pid; conf "pid_file = \"$T/state/agensio.pid\""
"$BIN" -c "$T/agensio.toml" > "$T/log" 2>&1 & pid=$!
for _ in $(seq 1 100); do [ -s "$T/state/agensio.pid" ] && break; sleep 0.05; done
check "a pid file in the account's folder is written as before" "$pid 644" "$(cat "$T/state/agensio.pid") $(stat -c %a "$T/state/agensio.pid")"
kill "$pid"; wait "$pid" 2>/dev/null; pid=

# The main file is root's word, so it and every folder on its way are root's alone; said where they are not, never refused.
fresh main; mkdir "$T/etc"; conf; mv "$T/agensio.toml" "$T/etc/"; chown root:agensio "$T/etc" "$T/etc/agensio.toml"; chmod 750 "$T/etc"; chmod 640 "$T/etc/agensio.toml"
M=$T/etc/agensio.toml
said() { grep -c "the main configuration file $M is not root's alone" "$@"; }
main() {  # times -t, the start's log and health say it, and the page's status
  local t h code=000
  t=$("$BIN" -t -c "$M" 2>&1 | tee "$T/t" | said)
  "$BIN" -c "$M" > "$T/log" 2>&1 & pid=$!
  for _ in $(seq 1 100); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 --resolve a.example.com:18443:127.0.0.1 https://a.example.com:18443/); [ "$code" = 000 ] || break; sleep 0.05
  done
  h=$("$BIN" ctl health --socket "$T/run/control.sock" | grep root_file_writable | said)
  kill "$pid"; wait "$pid" 2>/dev/null; pid=
  echo "$t $(said "$T/log") $h $code"
}
check "the main file as the packages have it: nothing said" "0 0 0 200" "$(main)"
chown -R agensio "$T/etc"
check "the main file and its folder given to the server's account: a warning by -t, the start's log and health, the site is served" "1 1 1 200" "$(main)"
fix=$(sed -n 's/.*; fix: as root: \(.*\), and the same for.*/\1/p' "$T/t")
check "its fix names both" "chown root $T/etc $M" "$fix"
bash -c "$fix"; check "and puts it right" "0 0 0 200" "$(main)"
chmod 777 "$T/etc"; main > /dev/null
check "a folder everybody can write to is said too, with its own line" "$T/etc can be written by everybody: chmod go-w $T/etc" \
  "$(sed -n "s/.*alone: \(.* everybody\)\..*as root: \(.*\), and the same for.*/\1: \2/p" "$T/t")"
chmod 750 "$T/etc"; chmod 1777 "$B"; main > /dev/null
check "a shared folder further up is not to be changed: the advice is another place" "0 1" "$(grep -c "chmod go-w $B" "$T/t") $(grep -c 'fix: keep it in a folder that root alone can change' "$T/t")"
chmod 755 "$B"

# A start reads certificates as root, but not for a site file that the server's account can write: it may name what that
# account can read and no more, or whoever has the account would have root load any key of the machine. The main file's
# sites are root's word. Two sites name one key that only root can read, a third one of its own that the account can.
fresh keys; K=$T/keys; mkdir -p "$T/sites.d" "$K"; chmod 755 "$K"
for n in root own; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$K/$n.key" -out "$K/$n.pem" -days 30 -subj "/CN=$n" -addext "subjectAltName=DNS:*.example.com" > /dev/null 2>&1
done
chmod 600 "$K/root.key"; chgrp agensio "$K/own.key"; chmod 640 "$K/own.key"; chmod 644 "$K"/*.pem
tls() { printf '[[site]]\nserver_name = ["%s.example.com"]\nlisten = ["127.0.0.1:18443"]\nroot = "%s/www"\ntls = { cert = "%s/%s.pem", key = "%s/%s.key" }\n' "$1" "$T" "$K" "$2" "$K" "$2"; }
{ printf 'include = ["sites.d/*.toml"]\n[server]\nworkers = 1\nuser = "agensio"\nstate_dir = "%s/state"\n[log]\naccess = "off"\n' "$T"; tls main root; } > "$T/agensio.toml"
tls theirs root > "$T/sites.d/theirs.toml"; tls own own > "$T/sites.d/own.toml"; chown -R agensio "$T/sites.d"
keys() {  # the answer of each site, the start's log and -t: which one is set aside
  "$BIN" -t -c "$T/agensio.toml" > "$T/t" 2>&1
  "$BIN" -c "$T/agensio.toml" > "$T/log" 2>&1 & pid=$!
  local n got=
  for _ in $(seq 1 100); do curl -sk -o /dev/null --max-time 2 --resolve own.example.com:18443:127.0.0.1 https://own.example.com:18443/ && break; sleep 0.05; done
  for n in main own theirs; do got+="$n $(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 --resolve $n.example.com:18443:127.0.0.1 https://$n.example.com:18443/) "; done
  kill "$pid"; wait "$pid" 2>/dev/null; pid=
  echo "$got$(grep -c "theirs.toml.* set aside.*root.key" "$T/log") $(grep -c "theirs.toml.*root.key.*chmod 640 $K/root.key" "$T/t")"
}
check "a key only root can read: the main file's site has it, a site file of the server's account is set aside, by the start and by -t" \
  "main 200 own 200 theirs 000 1 1" "$(keys)"
chgrp agensio "$K/root.key"; chmod 640 "$K/root.key"
check "readable to the account as the line says: served" "main 200 own 200 theirs 200 0 0" "$(keys)"
mkdir "$T/shut"; mv "$K/root.key" "$T/shut/"; chmod 700 "$T/shut"; su -s /bin/sh agensio -c "ln -s $T/shut/root.key $T/state/link.key"
sed -i "s|$K/root.key|$T/state/link.key|" "$T/sites.d/theirs.toml"; sed -i "s|$K/root.key|$T/shut/root.key|" "$T/agensio.toml"
check "nor through a link of the account's own into a folder that is root's alone" "main 200 own 200 theirs 000 0 0" "$(keys)"
check "and the log says which file, never what it holds" "1 0" "$(grep -c "theirs.toml set aside.*link.key" "$T/log") $(grep -c BEGIN "$T/log")"

# certbot's folders, live/ and archive/ root's alone and the key behind a link from one into the other: -t names all that is in
# the way at once, and the lines it gives are enough.
C=$T/certbot; mkdir -p "$C/live/x" "$C/archive/x"; cp "$K/root.pem" "$C/archive/x/cert1.pem"; mv "$T/shut/root.key" "$C/archive/x/key1.pem"
ln -s ../../archive/x/cert1.pem "$C/live/x/cert.pem"; ln -s ../../archive/x/key1.pem "$C/live/x/key.pem"
chmod 700 "$C/live" "$C/archive"; chown root:root "$C/archive/x/key1.pem"; chmod 600 "$C/archive/x/key1.pem"
sed -i "s|cert = .*|cert = \"$C/live/x/cert.pem\", key = \"$C/live/x/key.pem\" }|" "$T/sites.d/theirs.toml"; sed -i "s|$T/shut/root.key|$C/live/x/key.pem|" "$T/agensio.toml"
before=$(keys); grep -a "theirs.toml set aside" "$T/t" | grep -o 'fix: [^)]*' | sed 's/^fix: //' > "$T/lines"; sh "$T/lines"
check "certbot's folders: set aside, and root's lines from -t are all it takes" "main 200 own 200 theirs 000 0 0, main 200 own 200 theirs 200 0 0" "$before, $(keys)"

# Without -c the configuration is the system's, whatever folder root happens to stand in: a site's account may have put
# one of its own there, and what a configuration says to run, root runs.
if [ ! -e /etc/agensio ]; then
  fresh here; mkdir -p "$T/shop/config" "$T/pools"; touch "$T/shop/php-fpm.conf"
  printf '#!/bin/sh\nid -un >> "%s"\n' "$T/ran" > "$T/shop/prog"; chmod 755 "$T/shop/prog"; touch "$T/ran"; chmod 666 "$T/ran"
  site() { printf '[log]\naccess = "off"\n[[site]]\nserver_name = "%s"\nlisten = ["127.0.0.1:18080"]\n' "$1"; }
  { printf '[server]\nuser = "agensio"\n[php.runtimes."8.9"]\nfpm = "%s"\nconf = "%s"\npools = "%s"\n' "$T/shop/prog" "$T/shop/php-fpm.conf" "$T/pools"
    site planted.example.com; printf 'root = "%s"\nuser = "daemon"\napp = "php"\nphp = { version = "8.9" }\n' "$T/shop"; } > "$T/shop/agensio.toml"
  cp "$T/shop/agensio.toml" "$T/shop/config/"; chown -R daemon "$T/shop"
  mkdir /etc/agensio; { printf '[server]\nuser = "agensio"\n'; site real.example.com; printf 'root = "%s/www"\n' "$T"; } > /etc/agensio/agensio.toml
  cd "$T/shop"; "$BIN" -t > "$T/t" 2>&1; "$BIN" pools > "$T/p" 2>&1; "$BIN" protection > "$T/h" 2>&1; cd - > /dev/null
  check "root's command in a site's folder reads /etc/agensio/agensio.toml: nothing of the folder is read or run" "1 0, ran: , pools: " \
    "$(grep -c 'configuration /etc/agensio/agensio.toml is OK' "$T/t") $(cat "$T/t" "$T/p" "$T/h" | grep -c -e planted -e "$T/shop"), ran: $(cat "$T/ran"), pools: $(ls "$T/pools")"
  rm -r /etc/agensio
else
  echo "skip the configuration in a site's folder: /etc/agensio exists on this host"
fi

echo "start-links: $pass passed, $fail failed"
[ "$fail" = 0 ]
