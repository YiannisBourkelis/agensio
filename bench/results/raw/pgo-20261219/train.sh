#!/usr/bin/env bash
# train.sh: the profile of build-pgo/agensio from the gate's own rows, the proxy rows held out.
set -euo pipefail
cd /home/yiannis/projects/agensio
find build-pgo -name '*.gcda' -delete
export AB_BASE_BIN=build-pgo/agensio AB_NEW_BIN=build-pgo/agensio
for opts in "-2 -A -C" "-3"; do
  bench/ab.sh HEAD $opts -r 1 -d 2s > bench/tmp/pgo/train-${opts// /}.log 2>&1 || { echo "training $opts failed"; tail -20 bench/tmp/pgo/train-${opts// /}.log; exit 1; }
  out=$(grep -o 'bench/results/ab-[0-9-]*\.md' bench/tmp/pgo/train-${opts// /}.log | tail -1)
  stamp=$(basename "$out" .md)
  mkdir -p bench/tmp/pgo/training
  mv "bench/results/$stamp.md" bench/tmp/pgo/training/ && mv "bench/results/raw/$stamp" bench/tmp/pgo/training/
  echo "training $opts: $stamp"
done
find build-pgo -name '*.gcda' | wc -l
mkdir -p bench/tmp/pgo/gcda && (cd build-pgo && find . -name '*.gcda' -exec cp --parents {} ../bench/tmp/pgo/gcda/ \;)
