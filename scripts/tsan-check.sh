#!/usr/bin/env bash
# The ThreadSanitizer check, run by hand: the unit tests, tests/integration.sh and tests/reload.sh
# against a ThreadSanitizer build of the working tree, every report collected and counted.
#
# Not a step of scripts/release-check.sh or scripts/release.sh, and not in the list before every tag:
# it takes about ten minutes and the alpha tags are frequent (the owner's decision of 2026-12-02).
# Run it before a tag when the change touched what two threads share (the reload, the cache, the
# logs, the copy maker, the shared pool, a counter another thread reads), and now and then anyway.
# The memory-safety review of 2026-11-19 is why it exists: until then ThreadSanitizer had run the
# unit tests alone, and the suites under it found two data races within ten minutes (the review's
# M11, the acceptor table, and M13, a cached file's copies).
#
# How it runs. Everything in the devbox image (bench/docker/Dockerfile.devbox), as the calling user:
#   1. the build: build-tsan (-DAGENSIO_SANITIZE=thread, RelWithDebInfo), configured here when
#      missing, alone, with every core the free memory allows (a job is counted at 1 GB);
#   2. the suites, all at once, each in a container of its own on its own copy of the tree (they
#      share bench/www and bench/tmp, so two on one tree disturb each other), build-tsan mounted
#      read-only as that copy's build/.
# ThreadSanitizer writes each report to a file (log_path) and the processes exit as they would
# without it (exitcode=0): a report then never fails the row that happened to run, so a suite's own
# verdict and the reports are told apart. Docker's default seccomp profile stops ThreadSanitizer at
# its start, so the containers run with seccomp unconfined.
# Two kinds of report are listed as a note and fail nothing. Both are inside the system's libraries, which are not
# built with ThreadSanitizer: it sees some of their memory and not what orders it.
#   - OpenSSL's own lookup table, written under a lock and read without one (RCU, OpenSSL 3.5's hash table): both
#     accesses made by libcrypto itself, the write under its locks, to memory it allocated;
#   - memory that the C library itself allocates and frees, under a lock of its own (the time zone's name of mktime,
#     which glibc's manual calls MT-Safe): both accesses are a malloc or a free that it made.
# Anything else that names OpenSSL or the C library counts. And the rows that hold the server to an amount of memory
# do not judge it here (TSAN_OPTIONS is set): ThreadSanitizer keeps several bytes for each of the server's.
#
# Output in bench/tmp/tsan-check/: build.log, <suite>.log, reports/<suite>.<pid>, summary.txt.
#
# usage: scripts/tsan-check.sh [-j JOBS] [-i IMAGE] [-k] [suite ...]
#   -j  build jobs (default: scripts/build-jobs.sh's, the cores or the free memory in GB when that is less)
#   -i  the image (default agensio-devbox:latest)
#   -k  keep the copies of the tree (bench/tmp/tsan-check/tree-<suite>/); removed otherwise
#   suites: unit integration reload (default: the three)
# Exit 0 when every suite passed and ThreadSanitizer reported nothing but that; 1 otherwise; 2 for a run that
# could not start.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
ROOT=$(pwd)
JOBS=""; IMAGE=agensio-devbox:latest; KEEP=0
while getopts "j:i:k" opt; do
  case $opt in j) JOBS=$OPTARG ;; i) IMAGE=$OPTARG ;; k) KEEP=1 ;; *) sed -n '34,40p' "$0"; exit 2 ;; esac
done
shift $((OPTIND - 1))
SUITES=("$@"); [ ${#SUITES[@]} -gt 0 ] || SUITES=(unit integration reload)
for s in "${SUITES[@]}"; do
  case $s in unit|integration|reload) ;; *) echo "tsan-check: no suite named $s (unit, integration, reload)"; exit 2 ;; esac
done
command -v docker > /dev/null || { echo "tsan-check: needs docker"; exit 2; }
docker image inspect "$IMAGE" > /dev/null 2>&1 || {
  echo "tsan-check: the image $IMAGE is not here; build it with"
  echo "  docker build -t agensio-devbox --build-arg UID=$(id -u) --build-arg GID=$(id -g) -f bench/docker/Dockerfile.devbox bench/docker"
  exit 2
}
[ -n "$JOBS" ] || JOBS=$(scripts/build-jobs.sh)

OUT=$ROOT/bench/tmp/tsan-check
rm -rf "$OUT"; mkdir -p "$OUT/reports"
BUILD=build-tsan
# The tree at its own path in the container: the build directory records it.
run=(docker run --rm --init --security-opt seccomp=unconfined --user "$(id -u):$(id -g)" -e HOME=/home/dev -w "$ROOT")
start=$SECONDS
echo "tsan-check: $(git rev-parse --short HEAD)$(git diff --quiet HEAD 2>/dev/null || echo ' with changes not committed'), $JOBS build job(s), output in bench/tmp/tsan-check/"

"${run[@]}" -v "$ROOT:$ROOT" "$IMAGE" sh -c "
  { [ -f $BUILD/CMakeCache.txt ] || cmake -S . -B $BUILD -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DAGENSIO_SANITIZE=thread; } &&
  cmake --build $BUILD -j $JOBS" > "$OUT/build.log" 2>&1
rc=$?
if [ $rc != 0 ]; then
  echo "FAIL the ThreadSanitizer build (build.log)"
  grep ' error: ' "$OUT/build.log" | awk '!seen[$0]++' | head -5 | cut -c1-240 | sed 's/^/     /'
  exit 1
fi
echo "ok   the ThreadSanitizer build ($((SECONDS - start)) s; build.log)"

# A suite's copy of the tree: what git tracks and what it does not ignore, as the working tree has
# it now, without the benchmark results (large, read by no suite).
copy_tree() {
  mkdir -p "$1"
  git ls-files -co --exclude-standard -z -- . ':!bench/results' \
    | while IFS= read -r -d '' f; do { [ -e "$f" ] || [ -L "$f" ]; } && printf '%s\0' "$f"; done \
    | tar --null -T - -cf - | tar -xf - -C "$1"
}
suite_command() {
  case $1 in
    unit) echo "build/agensio_tests" ;;
    integration) echo "tests/integration.sh build/agensio" ;;
    reload) echo "tests/reload.sh build/agensio" ;;
  esac
}
pids=()
for s in "${SUITES[@]}"; do
  tree=$OUT/tree-$s
  copy_tree "$tree" || { echo "tsan-check: could not copy the tree for $s"; exit 2; }
  mkdir -p "$tree/build" "$tree/bench/tmp"
  (
    t0=$SECONDS
    "${run[@]}" -v "$tree:$ROOT" -v "$ROOT/$BUILD:$ROOT/build:ro" -v "$OUT/reports:/reports" \
      -e "TSAN_OPTIONS=log_path=/reports/$s exitcode=0 halt_on_error=0 second_deadlock_stack=1 history_size=5" \
      "$IMAGE" sh -c "$(suite_command "$s")" > "$OUT/$s.log" 2>&1
    echo "$? $((SECONDS - t0))" > "$OUT/$s.exit"
  ) &
  pids+=($!)
done
wait "${pids[@]}"

# A report's place: the first frame in this tree of each of its first two stacks (for a data race, the
# two accesses), which says more than the summary line's own frame, often one of the standard library.
# places ours|theirs FILE...: the reports that count, or those of the libraries' own memory (see the top).
places() {
  local which=$1; shift
  awk -v root="$ROOT/" -v which="$which" '
    function flush(   own) {
      if (kind == "") return
      own = kind == "data race" && ((locked && crypto[1] && crypto[2] && crypto[3]) || (libc[1] && libc[2]))
      if (own == (which == "theirs")) count[kind ": " (a != "" ? a : "?") (b != "" ? " / " b : "")]++
    }
    /^WARNING: ThreadSanitizer/ { flush(); kind = $0; sub(/^WARNING: ThreadSanitizer: /, "", kind); sub(/ \(pid=[0-9]+\)$/, "", kind); a = b = ""; stacks = 0; taken = 1; locked = 0; split("", crypto); split("", libc); next }
    /^  [A-Z]/ { stacks++; taken = top = 0; if (stacks <= 2 && /[Ww]rite of size/ && /mutexes: write/) locked = 1; next }
    # Who made the access, or the allocation: the first frame that is not the tool standing in for memcpy or malloc.
    /^    #0 / { heap = /^    #0 (malloc|free) / }
    /^    #[0-9]+ / && !top && stacks <= 3 && !/libtsan\.so/ { top = 1; crypto[stacks] = /libcrypto\.so/; libc[stacks] = heap && /libc\.so\.6/ }
    /^    #[0-9]+ / && !taken && stacks <= 2 {
      for (i = 1; i <= NF; i++) if (index($i, root) == 1) { loc = substr($i, length(root) + 1); if (stacks == 1) a = loc; else b = loc; taken = 1; break }
    }
    END { flush(); for (k in count) printf "%6d  %s\n", count[k], k }' "$@" | sort -rn
}
{
  for s in "${SUITES[@]}"; do
    read -r rc secs < "$OUT/$s.exit"
    last=$(grep -v '^$' "$OUT/$s.log" | tail -1 | cut -c1-120)
    if [ "$rc" = 0 ]; then echo "ok   $s ($secs s): $last"
    else echo "FAIL $s ($secs s; $s.log): $last"; fi
    n=$(grep -l '^WARNING: ThreadSanitizer' "$OUT"/reports/"$s".* 2>/dev/null | wc -l)
    [ "$n" = 0 ] || echo "     $n process(es) of $s with reports (reports/$s.<pid>)"
  done
  own=$(places theirs "$OUT"/reports/* 2>/dev/null | awk '{ n += $1 } END { print n + 0 }')
  reports=$(($(cat "$OUT"/reports/* 2>/dev/null | grep -c '^WARNING: ThreadSanitizer') - own))
  if [ "$reports" = 0 ]; then echo "ok   ThreadSanitizer reported nothing$([ "$own" = 0 ] || echo " of agensio's")"
  else
    echo "FAIL ThreadSanitizer: $reports report(s); by place, the most frequent first:"
    places ours "$OUT"/reports/* | head -20 | sed 's/^/     /'
  fi
  [ "$own" = 0 ] || echo "     $own report(s) of memory that OpenSSL or the C library keeps to itself (the top of this script): no finding"
} > "$OUT/summary.txt"
failed=0; grep -q '^FAIL' "$OUT/summary.txt" && failed=1
echo "tsan-check: $([ $failed = 0 ] && echo passed || echo FAILED) in $((SECONDS - start)) s" >> "$OUT/summary.txt"
cat "$OUT/summary.txt"
[ $KEEP = 1 ] || for s in "${SUITES[@]}"; do rm -rf "$OUT/tree-$s"; done
exit $failed
