#!/usr/bin/env bash
# measure.sh: build/agensio against build-pgo/agensio through the gate's rows (in the devbox).
set -uo pipefail
cd /home/yiannis/projects/agensio
export AB_BASE_BIN=build/agensio AB_NEW_BIN=build-pgo/agensio
uptime
bench/ab.sh HEAD -2 -P -A -C -r 3 2>&1 | tail -2
uptime
bench/ab.sh HEAD -3 -r 6 2>&1 | tail -2
uptime
