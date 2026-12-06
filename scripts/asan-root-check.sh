#!/usr/bin/env bash
# The root suites against the sanitizer build, run by hand: the suites that need root (the
# provisioning helper, the pool writer, the installer, the trash, the site's files, the control
# socket's roles, host protection) against an AddressSanitizer and UndefinedBehaviorSanitizer build
# of the working tree, every report collected and counted.
#
# Not a step of scripts/release-check.sh or scripts/release.sh, and not in the list before every tag
# (the owner's decision of 2026-12-03, as for scripts/tsan-check.sh). Run it before a tag when the
# change touched what runs as root (src/services/provision.*, pools.*, install.*, files.*, tasks.*,
# the trash, src/control/), and now and then anyway. Why it exists: the list before a tag runs the
# sanitizer build on the unit tests and the unprivileged suites, and the root suites on the release
# build only. The helper is a root child whose error output is /dev/null, so a sanitizer's report in
# it showed as a failed row and "helper gone", never as a report; the first run of these suites on
# the sanitizer build with the reports in files (2026-12-02) found a use-after-free in site-install
# that the release build hid (docs/security-control-plane.md, row 63).
#
# How it runs. Everything in the devbox image (bench/docker/Dockerfile.devbox):
#   1. the build, as the calling user: build-asan (-DAGENSIO_SANITIZE=address,undefined,
#      RelWithDebInfo), configured here when missing, alone, with every core the free memory allows
#      (a job is counted at 1 GB);
#   2. the suites, all at once, each as root in a container of its own on its own copy of the tree
#      (root's files never land in the working tree; the copy is given back to the caller's uid when
#      the suite ends), build-asan mounted read-only as that copy's build/.
# The sanitizers write each report to a file (log_path): a process whose error output is closed
# reports all the same. An AddressSanitizer report ends its process, so the row that ran it fails
# too; an undefined-behaviour report does not. A process that has changed its uid (the server after
# its privilege drop, a child run as a site's account) cannot be checked for leaks, and
# LeakSanitizer says so in the same files ("has encountered a fatal error"): counted apart, never a
# finding.
#
# Output in bench/tmp/asan-root-check/: build.log, <suite>.log, reports/<suite>.<pid>, summary.txt.
#
# usage: scripts/asan-root-check.sh [-j JOBS] [-i IMAGE] [-k] [suite ...]
#   -j  build jobs (default: the cores, or the free memory in GB when that is less)
#   -i  the image (default agensio-devbox:latest; protection runs in agensio-devbox:host)
#   -k  keep the copies of the tree (bench/tmp/asan-root-check/tree-<suite>/); removed otherwise
#   suites: pools provision tasks control install trash files site-user protection (default: all;
#           protection is skipped where the agensio-devbox:host image is not built)
# Exit 0 when every suite passed and no sanitizer reported; 1 otherwise; 2 for a run that could not
# start.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
ROOT=$(pwd)
JOBS=""; IMAGE=agensio-devbox:latest; HOST_IMAGE=agensio-devbox:host; KEEP=0
ALL=(pools provision tasks control install trash files site-user protection)
while getopts "j:i:k" opt; do
  case $opt in j) JOBS=$OPTARG ;; i) IMAGE=$OPTARG ;; k) KEEP=1 ;; *) sed -n '33,40p' "$0"; exit 2 ;; esac
done
shift $((OPTIND - 1))
SUITES=("$@"); [ ${#SUITES[@]} -gt 0 ] || SUITES=("${ALL[@]}")
for s in "${SUITES[@]}"; do
  case " ${ALL[*]} " in *" $s "*) ;; *) echo "asan-root-check: no suite named $s (${ALL[*]})"; exit 2 ;; esac
done
command -v docker > /dev/null || { echo "asan-root-check: needs docker"; exit 2; }
docker image inspect "$IMAGE" > /dev/null 2>&1 || {
  echo "asan-root-check: the image $IMAGE is not here; build it with"
  echo "  docker build -t agensio-devbox --build-arg UID=$(id -u) --build-arg GID=$(id -g) -f bench/docker/Dockerfile.devbox bench/docker"
  exit 2
}
if [ -z "$JOBS" ]; then
  JOBS=$(nproc)
  avail_gb=$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo 2>/dev/null)
  [ -n "$avail_gb" ] && [ "$avail_gb" -lt "$JOBS" ] && JOBS=$avail_gb
  [ "$JOBS" -ge 1 ] || JOBS=1
fi

OUT=$ROOT/bench/tmp/asan-root-check
OWNER=$(id -u):$(id -g)
rm -rf "$OUT" 2> /dev/null
if [ -e "$OUT" ]; then  # a run that was stopped left root's files in its copies
  docker run --rm --user root -v "$OUT:/out" "$IMAGE" find /out -mindepth 1 -delete > /dev/null 2>&1
  rm -rf "$OUT" || { echo "asan-root-check: could not remove $OUT"; exit 2; }
fi
mkdir -p "$OUT/reports"
chmod 1777 "$OUT/reports"  # the server's account and each site's account write their reports there too
BUILD=build-asan
start=$SECONDS
echo "asan-root-check: $(git rev-parse --short HEAD)$(git diff --quiet HEAD 2>/dev/null || echo ' with changes not committed'), $JOBS build job(s), output in bench/tmp/asan-root-check/"

# The tree at its own path in the container: the build directory records it.
docker run --rm --init --user "$OWNER" -e HOME=/home/dev -w "$ROOT" -v "$ROOT:$ROOT" "$IMAGE" sh -c "
  { [ -f $BUILD/CMakeCache.txt ] || cmake -S . -B $BUILD -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DAGENSIO_SANITIZE=address,undefined; } &&
  cmake --build $BUILD -j $JOBS" > "$OUT/build.log" 2>&1
rc=$?
if [ $rc != 0 ]; then
  echo "FAIL the sanitizer build (build.log)"
  grep ' error: ' "$OUT/build.log" | awk '!seen[$0]++' | head -5 | cut -c1-240 | sed 's/^/     /'
  exit 1
fi
echo "ok   the sanitizer build ($((SECONDS - start)) s; build.log)"

# A suite's copy of the tree: what git tracks and what it does not ignore, as the working tree has
# it now, without the benchmark results (large, read by no suite). The test certificate is ignored
# by git, so the copy has none: the container makes it before the suite (tests/install.sh reads it).
copy_tree() {
  mkdir -p "$1"
  git ls-files -co --exclude-standard -z -- . ':!bench/results' \
    | while IFS= read -r -d '' f; do { [ -e "$f" ] || [ -L "$f" ]; } && printf '%s\0' "$f"; done \
    | tar --null -T - -cf - | tar -xf - -C "$1"
}
# What a suite's container needs beyond root: its image, and the options its own header asks for.
suite_image() { case $1 in protection) echo "$HOST_IMAGE" ;; *) echo "$IMAGE" ;; esac; }
suite_options() {
  case $1 in
    provision) echo "--sysctl net.ipv4.ip_unprivileged_port_start=1024" ;;  # so that port 443 is privileged after the drop
    protection) echo "--cap-add NET_ADMIN" ;;                               # nft loads rules into the container's own namespace
    trash) echo "--security-opt apparmor=unconfined" ;;                      # a tree 50,000 levels deep: no 4,096-byte path limit
  esac
}
pids=(); ran=()
for s in "${SUITES[@]}"; do
  image=$(suite_image "$s")
  if ! docker image inspect "$image" > /dev/null 2>&1; then
    echo "skip $s: the image $image is not here (see the head of tests/$s.sh)" > "$OUT/$s.skip"
    continue
  fi
  tree=$OUT/tree-$s
  copy_tree "$tree" || { echo "asan-root-check: could not copy the tree for $s"; exit 2; }
  mkdir -p "$tree/build" "$tree/bench/tmp"
  ran+=("$s")
  (
    t0=$SECONDS
    # shellcheck disable=SC2046  # the options are words
    docker run --rm --init --user root -e HOME=/root -w "$ROOT" $(suite_options "$s") \
      -v "$tree:$ROOT" -v "$ROOT/$BUILD:$ROOT/build:ro" -v "$OUT/reports:/reports" \
      -e "ASAN_OPTIONS=log_path=/reports/$s" -e "UBSAN_OPTIONS=log_path=/reports/$s:print_stacktrace=1" \
      -e "OWNER=$OWNER" "$image" \
      sh -c '[ -f bench/certs/cert.pem ] || bench/certs/gen-cert.sh > /dev/null 2>&1
             "$@"; rc=$?; chown -R "$OWNER" "$PWD" /reports 2> /dev/null; exit $rc' sh "tests/$s.sh" build/agensio > "$OUT/$s.log" 2>&1
    echo "$? $((SECONDS - t0))" > "$OUT/$s.exit"
  ) &
  pids+=($!)
done
[ ${#pids[@]} -gt 0 ] && wait "${pids[@]}"

# A report's place: for AddressSanitizer and LeakSanitizer the first frame in this tree of the report's
# first stack; an undefined-behaviour report names its own line.
places() {
  awk -v root="$ROOT/" '
    function flush() { if (kind != "") count[kind ": " (place != "" ? place : "?")]++; kind = "" }
    /ERROR: (Address|Leak)Sanitizer: / {
      flush(); kind = $0; sub(/^.*ERROR: /, "", kind); sub(/ on (unknown address|address|0x).*$/, "", kind); place = ""; next
    }
    / runtime error: / {
      flush(); loc = $1; sub(/:$/, "", loc); if (index(loc, root) == 1) loc = substr(loc, length(root) + 1)
      msg = $0; sub(/^.* runtime error: /, "", msg); count["undefined behaviour: " loc ": " substr(msg, 1, 90)]++; next
    }
    /^    #[0-9]+ / && kind != "" && place == "" {
      for (i = 1; i <= NF; i++) if (index($i, root) == 1) { place = substr($i, length(root) + 1); break }
    }
    END { flush(); for (k in count) printf "%6d  %s\n", count[k], k }' "$@" | sort -rn
}
FOUND='ERROR: (Address|Leak)Sanitizer: | runtime error: '
{
  for s in "${SUITES[@]}"; do
    if [ -f "$OUT/$s.skip" ]; then cat "$OUT/$s.skip"; continue; fi
    read -r rc secs < "$OUT/$s.exit"
    last=$(grep -E '[0-9]+ passed, [0-9]+ failed' "$OUT/$s.log" | tail -1 | cut -c1-120)  # a failed suite prints its logs after its count
    [ -n "$last" ] || last=$(grep -v '^$' "$OUT/$s.log" | tail -1 | cut -c1-120)
    if [ "$rc" != 0 ]; then echo "FAIL $s ($secs s; $s.log): $last"
    elif [[ $last == *skipped* ]]; then echo "skip $s: $last"
    else echo "ok   $s ($secs s): $last"; fi
    n=$(grep -lE "$FOUND" "$OUT"/reports/"$s".* 2>/dev/null | wc -l)
    [ "$n" = 0 ] || echo "     $n process(es) of $s with reports (reports/$s.<pid>)"
  done
  reports=$(cat "$OUT"/reports/* 2>/dev/null | grep -cE "$FOUND")
  if [ "$reports" = 0 ]; then echo "ok   the sanitizers reported nothing"
  else
    echo "FAIL the sanitizers: $reports report(s); by place, the most frequent first:"
    places "$OUT"/reports/* | head -20 | sed 's/^/     /'
  fi
  unchecked=$(grep -l 'LeakSanitizer has encountered a fatal error' "$OUT"/reports/* 2>/dev/null | wc -l)
  [ "$unchecked" = 0 ] || echo "     ($unchecked process(es) not checked for leaks: they had changed their uid; not a finding)"
} > "$OUT/summary.txt"
failed=0; grep -q '^FAIL' "$OUT/summary.txt" && failed=1
echo "asan-root-check: $([ $failed = 0 ] && echo passed || echo FAILED) in $((SECONDS - start)) s" >> "$OUT/summary.txt"
cat "$OUT/summary.txt"
[ $KEEP = 1 ] || for s in "${ran[@]}"; do rm -rf "$OUT/tree-$s" 2> /dev/null; done
exit $failed
