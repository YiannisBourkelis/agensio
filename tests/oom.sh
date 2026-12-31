#!/usr/bin/env bash
# The packaged unit (packaging/agensio.service) when the memory is used up: a CGI script takes more than the unit may
# have, the kernel ends it, and agensio goes on (OOMPolicy=continue; with systemd's default the whole unit was stopped
# and started again, and half of the 200 pages asked for meanwhile failed). By hand, a few seconds, in the image of
# tests/services.sh, whose head says how to build it:
#   docker run -d --name agensio-oom --privileged --tmpfs /run --tmpfs /run/lock -v "$PWD:$PWD" -w "$PWD" agensio-devbox:systemd
#   docker exec -w "$PWD" agensio-oom tests/oom.sh build/agensio; docker rm -f agensio-oom
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "oom: needs root; skipped"; exit 0; }
[ "$(cat /proc/1/comm 2> /dev/null)" = systemd ] && [ -f /.dockerenv ] || { echo "oom: needs agensio-devbox:systemd, a container with systemd as PID 1; skipped"; exit 0; }
cd "$(dirname "$(readlink -f "$0")")/.."
T=/srv/oom; pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
code() { curl -s -o /dev/null -m "${2:-2}" -w '%{http_code}' "http://127.0.0.1:9600$1"; }
unit() { systemctl show -p "$1" --value agensio; }
systemctl stop agensio 2> /dev/null
install -m 755 "$(readlink -f "${1:-build/agensio}")" /usr/sbin/agensio
mkdir -p $T/{www,cgi,logs} /etc/agensio /var/lib/agensio; chmod 755 /srv $T
for u in agensio:/var/lib/agensio hog:/var/lib/agensio/hog; do
  getent passwd "${u%%:*}" > /dev/null || useradd -r -M -d "${u#*:}" -s /usr/sbin/nologin "${u%%:*}"
done
echo page > $T/www/index.html
printf '#!/usr/bin/python3\nb = bytearray(700 << 20)\nfor i in range(0, len(b), 4096): b[i] = 1\nprint("Content-Type: text/plain\\n\\nnever")\n' > $T/cgi/hog
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\n\\nok"\n' > $T/cgi/ok
chown -R hog:agensio $T/www $T/cgi; chmod 2750 $T/www $T/cgi; chmod 755 $T/cgi/*; chown agensio /var/lib/agensio $T/logs
cat > /etc/agensio/agensio.toml <<C
[server]
user = "agensio"
workers = 2
pid_file = "/run/agensio.pid"
[log]
access = "off"
error = "$T/logs/error.log"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:9600"]
root = "$T/www"
user = "hog"
[[site.location]]
path = "/cgi/"
alias = "$T/cgi"
cgi = {}
C
cp packaging/agensio.service /etc/systemd/system/agensio.service
mkdir -p /etc/systemd/system/agensio.service.d
printf '[Service]\nMemoryMax=300M\nMemorySwapMax=0\n' > /etc/systemd/system/agensio.service.d/limit.conf
systemctl daemon-reload; systemctl start agensio
for _ in $(seq 50); do [ "$(code /)" = 200 ] && break; sleep .1; done
check "the packaged unit starts it, a page and a script are answered" "200 200" "$(code /) $(code /cgi/ok)"
before=$(unit MainPID)
( for _ in $(seq 200); do code /; echo; sleep .02; done > /tmp/pages ) &
sleep .3
check "a script that takes more than there is: 502" "502" "$(code /cgi/hog 20)"
wait
check "the kernel ended it" "yes" "$(journalctl -u agensio --no-pager | grep -i 'oom' > /dev/null && echo yes)"
check "each of the 200 pages asked for meanwhile is answered" "200 200" "$(LC_ALL=C sort /tmp/pages | uniq -c | awk '{ print $1, $2 }')"
check "by the same process, nothing started again" "$before 0 active" "$(unit MainPID) $(unit NRestarts) $(systemctl is-active agensio)"
check "the next script runs" "200" "$(code /cgi/ok)"
systemctl stop agensio
echo "oom: $pass passed, $fail failed"; [ $fail = 0 ]
