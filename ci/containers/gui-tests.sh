#!/bin/bash
# Builds and runs the GUI tests (src/qt/test/test_yacoin-qt) in the Ubuntu
# 26.04 yacoin-build image, in the build directory its unit-tests-gcc15 mode
# left in the YaCoin tree at /src. Needs no display.
#
# Usage (the CI job's step; locally after ./dev.sh container unit-tests-gcc15):
#   docker run -v <yacoin>:/src [-v <cache>:/cache] --entrypoint /src/ci/containers/gui-tests.sh IMAGE [SELECTOR...]
#
# Runs every test suite, or those named (run-unit-suites.sh, logs in
# /src/build/docker-<image>/unit-tests-gcc15/gui-test-logs, recreated on every
# run). A failed build or suite, or a program without a suite, stops the
# script with a non-zero exit status.
#
# Environment: JOBS (default: number of CPUs). With a cache dir at /cache,
# ccache keeps its data in /cache/<image>/ccache, as in the entrypoint.
set -euo pipefail

SRC="${SRC_DIR:-/src}"
IMAGE="${YACOIN_BUILD_IMAGE:-unknown}"
JOBS="${JOBS:-$(nproc)}"
die() { echo "error: $*" >&2; exit 1; }
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"

builddir="$SRC/build/docker-$IMAGE/unit-tests-gcc15"
[[ -f "$builddir/src/Makefile" ]] || die "no build in $builddir; run the unit-tests-gcc15 mode first"
# make reads the version from git on the mounted tree.
git config --global --add safe.directory "$SRC"
[[ ! -d /cache ]] || export CCACHE_DIR="/cache/$IMAGE/ccache"
export CCACHE_BASEDIR="$SRC"

make -C "$builddir/src" -j"$JOBS" qt/test/test_yacoin-qt
# The shared libraries of depends the program needs (libfreetype).
export LD_LIBRARY_PATH="$SRC/build/docker-$IMAGE/depends-unit-tests-gcc15/lib"
"$SRC/contrib/devtools/run-unit-suites.sh" "$builddir/src/qt/test/test_yacoin-qt" "$builddir/gui-test-logs" "$JOBS" "$@"
echo "== Done (gui-tests) =="
