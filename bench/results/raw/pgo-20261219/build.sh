#!/usr/bin/env bash
# build.sh generate|use: build-pgo/agensio with build/'s options, instrumented or from the profile.
set -euo pipefail
ROOT=/home/yiannis/projects/agensio
cd $ROOT
OPTS=()
while IFS= read -r line; do
  case "$line" in
    AGENSIO_TESTS:*|AGENSIO_FUZZ:*|AGENSIO_DEB_SUFFIX:*|CMAKE_CXX_FLAGS:*) ;;
    AGENSIO_*:BOOL=*|AGENSIO_*:STRING=*|CMAKE_BUILD_TYPE:*|CMAKE_CXX_COMPILER:*|XCRYPT_LIBRARY:*) OPTS+=("-D${line%%:*}=${line#*=}") ;;
  esac
done < build/CMakeCache.txt
case $1 in
  generate) FLAGS="-fprofile-generate -fprofile-update=atomic" ;;
  use) FLAGS="-fprofile-use -fprofile-partial-training -Wno-missing-profile" ;;
  *) exit 2 ;;
esac
echo "options: ${OPTS[*]} CMAKE_CXX_FLAGS=$FLAGS"
cmake -S . -B build-pgo -G Ninja -DAGENSIO_TESTS=OFF "${OPTS[@]}" "-DCMAKE_CXX_FLAGS=$FLAGS" \
  -DFETCHCONTENT_SOURCE_DIR_ASIO=$ROOT/build/_deps/asio-src >/dev/null
time cmake --build build-pgo -j 24 --target agensio 2>&1 | tail -3
ls -l build-pgo/agensio
