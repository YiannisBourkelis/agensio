#!/usr/bin/env bash
# The outside checks: tools written by others, each run against a local agensio (docs/known-vulnerabilities.md).
#
#   tests/outside/run.sh http11probe|http-garden|testssl|h3spec|slowhttptest [BINARY]     (build/agensio)
#   VERSION=0.1.0-alpha.173 tests/outside/run.sh ...    names a build made before that version's release
#
# Everything runs in containers that have no network but each other: the server (server.sh, php-fpm behind it)
# in agensio-devbox:latest, the tool in an image of its own (Dockerfile, each tool at a fixed version). The
# output goes to tests/outside/results/VERSION-DATE-TOOL.txt; what it means is judged by a person and added to
# the page's history with scripts/known-vulnerabilities.py check tool:NAME RESULT test "...".
set -euo pipefail
cd "$(dirname "$0")/../.."
TOOL=${1:?usage: tests/outside/run.sh TOOL [BINARY]}
BIN=$(realpath "${2:-build/agensio}")
VERSION=${VERSION:-$("$BIN" --version | awk 'NR == 1 { print $2 }')}
OUT=tests/outside/results/$VERSION-$(date +%Y%m%d)-$TOOL.txt
SERVER=agensio-outside-$TOOL
docker image inspect "agensio-outside:$TOOL" >/dev/null 2>&1 || docker build -q --target "$TOOL" -t "agensio-outside:$TOOL" tests/outside

# HTTP Garden compares agensio with servers it builds itself: 2 GB each, about five minutes the first time.
OTHERS=(nginx apache_httpd lighttpd h2o)
NET=none
cleanup() {
  docker rm -f "$SERVER" "${OTHERS[@]/#/agensio-outside-}" >/dev/null 2>&1 || true
  docker network rm agensio-outside >/dev/null 2>&1 || true
}
trap cleanup EXIT
if [ "$TOOL" = http-garden ]; then
  NET=agensio-outside
  docker network create --internal $NET >/dev/null
  for s in "${OTHERS[@]}"; do
    if ! docker image inspect "http-garden-$s" >/dev/null 2>&1; then
      G=bench/tmp/outside/http-garden
      [ -d $G ] || { git clone -q https://github.com/narfindustries/http-garden $G && git -C $G checkout -q b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e; }
      docker image inspect http-garden-soil >/dev/null 2>&1 || docker build -q $G/images/http-garden-soil -t http-garden-soil >/dev/null
      docker compose --project-directory $G -f $G/docker-compose.yml build -q "$s"
    fi
    docker run -d --name "agensio-outside-$s" --network $NET -m 4g "http-garden-$s" >/dev/null
  done
fi
docker run -d --name "$SERVER" --network $NET --user 1000:1000 -m 4g --ulimit nofile=65536:65536 -e HOME=/tmp \
  -v "$BIN:/agensio:ro" -v "$PWD/tests/outside:/outside:ro" agensio-devbox:latest bash /outside/server.sh >/dev/null
for _ in $(seq 100); do
  docker exec "$SERVER" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8443 && test -S /tmp/outside/fpm.sock' 2>/dev/null && break
  sleep 0.1
done
tool() { docker run --rm --init --network "container:$SERVER" -m 2g --ulimit nofile=65536:65536 "agensio-outside:$TOOL" "$@"; }

{
  echo "agensio $VERSION, the tree at $(git rev-parse --short HEAD), $TOOL $(tool cat /version), $(date '+%Y-%m-%d %H:%M')"
  case $TOOL in
    http11probe) tool dotnet /probe/Http11Probe.Cli.dll --host localhost --port 8080 || true ;;
    testssl) tool /testssl/testssl.sh --quiet --color 0 --warnings off --protocols --server-defaults --std --fs \
               --server-preference --headers --vulnerable localhost:8443 || true ;;
    h3spec) tool h3spec -n -t 3000 localhost 8443 || true ;;
    slowhttptest)
      # One minute each, 1,000 connections: heads (-H), bodies (-B) and answers (-X) a few bytes at a time; -p is
      # how long another client may wait for its answer before the server counts as unavailable.
      tool sh -c 'cd /tmp
        slowhttptest -H -c 1000 -r 200 -i 10 -x 24 -l 60 -p 3 -u http://localhost:8080/ > h 2>&1 &
        slowhttptest -B -c 1000 -r 200 -i 10 -x 24 -s 8192 -l 60 -p 3 -u http://localhost:8080/ > b 2>&1 &
        slowhttptest -X -c 1000 -r 200 -w 512 -y 1024 -n 5 -z 32 -k 3 -l 60 -p 3 -u http://localhost:8080/big.txt > x 2>&1 &
        wait; for f in h b x; do echo "== -$f"; tail -c 1500 $f; done' || true ;;
    http-garden)
      at() { docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$1"; }
      targets=("agensio=$(at "$SERVER"):8081")
      for s in "${OTHERS[@]}"; do targets+=("$s=$(at "agensio-outside-$s"):$([ "$s" = h2o ] && echo 443 || echo 80)"); done
      docker run --rm --init --network $NET -m 2g -v "$PWD/tests/outside/garden.py:/garden.py:ro" "agensio-outside:$TOOL" bash -c \
        'for p in 0 1 2 3; do python3 /garden.py "$@" > /tmp/$p 2>&1 & set -- "$1" "$2" $((p + 1)) "${@:4}"; done; wait; cat /tmp/[0-3]' \
        - agensio "${GARDEN_REQUESTS:-200}" 0 "${targets[@]}" || true ;;
    *) echo "no tool of that name"; exit 2 ;;
  esac
  echo "== the server afterwards"
  docker exec "$SERVER" bash -c 'curl -s -o /dev/null -w "answers %{http_code}\n" http://127.0.0.1:8080/; grep -ciE "sanitizer|runtime error" /tmp/outside/error.log || true'
} > "$OUT" 2>&1
docker logs "$SERVER" 2>&1 | grep -iE "sanitizer|runtime error|abort" | head -20 >> "$OUT" || true
sed -i 's/\x1b\[[0-9;]*[A-Za-z]//g' "$OUT"
echo "$OUT"
