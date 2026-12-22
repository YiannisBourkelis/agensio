#!/usr/bin/env bash
# How many build jobs the scripts here start: one a core, or one a gigabyte of available memory when
# that is less, since a compiler of this tree holds about half of one. scripts/release-check.sh builds
# three times at once and gave each every core until 2026-12-22: 72 compilers, and the kernel ended the
# editor that release.sh ran in, on a machine of 30 GB, halfway through a release.
#
# usage: scripts/build-jobs.sh [BUILDS]     the jobs of each of BUILDS builds side by side (default 1)
builds=${1:-1}
jobs=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
free_gb=$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo 2>/dev/null)
[ -n "$free_gb" ] && [ "$free_gb" -lt "$jobs" ] && jobs=$free_gb
jobs=$((jobs / builds))
[ "$jobs" -ge 1 ] || jobs=1
echo "$jobs"
