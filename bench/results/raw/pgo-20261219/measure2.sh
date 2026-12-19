#!/usr/bin/env bash
# measure2.sh: the pinned layout check (perf devbox, root), then the default and proxy rows again.
cd /home/yiannis/projects/agensio
uptime
docker run --rm --init --cap-add SYS_ADMIN --cap-add PERFMON --user root --ulimit nofile=65536:65536 \
  -v $PWD:$PWD -w $PWD agensio-devbox-perf bench/layout.sh build/agensio -n build-pgo/agensio 2>&1 | tail -8
uptime
/tmp/claude-1000/s/758274014318/scratchpad/dbx.sh env AB_BASE_BIN=build/agensio AB_NEW_BIN=build-pgo/agensio \
  bench/ab.sh HEAD -P -r 5 2>&1 | tail -2
uptime
