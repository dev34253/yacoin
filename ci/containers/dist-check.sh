#!/bin/bash
# Checks of configure's option forms and of the source tarball, run in a Linux
# yacoin-build image with the YaCoin tree at /src after a test mode of that
# image (warnings, unit-tests, ...), whose depends prefix
# (/src/build/docker-<image>/depends) and generated build system it uses.
#
# Usage (the CI job's step; locally after ./dev.sh container <image> warnings):
#   docker run -v <yacoin>:/src [-v <cache>:/cache] --entrypoint /src/ci/containers/dist-check.sh IMAGE
#
#   1. configure, in parallel: --disable-lcov and --enable-lcov=no configure
#      without coverage, --enable-lcov with it (USE_LCOV in config.status);
#      with a db_cxx.h of Berkeley DB 5.3 first on the include path,
#      configure without an option and with --without-incompatible-bdb stops
#      with the Berkeley DB error, with --with-incompatible-bdb it warns and
#      completes;
#   2. make dist in an out-of-tree build: one tarball, whose
#      src/clientversion.cpp is the one of git archive, which holds every
#      doc/*.md of the tree, README.md, the licence files of the project
#      and of the vendored code and the GUI test program's main source;
#   3. the tarball unpacked where git finds no repository, configured with
#      the depends prefix and with warnings as errors, yacoind, yacoin-cli
#      and test_bitcoin built, and every unit test suite run
#      (run-unit-suites.sh of the tarball).
# Everything goes to /src/build/docker-<image>/dist, recreated on every run.
# A failed check stops the script with a non-zero exit status.
#
# Environment: JOBS (default: number of CPUs). With a cache dir at /cache,
# ccache keeps its data in /cache/<image>/ccache, as in the entrypoint.
set -euo pipefail

SRC="${SRC_DIR:-/src}"
IMAGE="${YACOIN_BUILD_IMAGE:-unknown}"
JOBS="${JOBS:-$(nproc)}"
die() { echo "error: $*" >&2; exit 1; }
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"

prefix="$SRC/build/docker-$IMAGE/depends"
site="$prefix/share/config.site"
[[ -f "$site" ]] || die "no depends prefix in $prefix; run a test mode of the $IMAGE image first"
[[ -x "$SRC/configure" ]] || die "no $SRC/configure; run a test mode of the $IMAGE image first"
# make dist runs git archive on the mounted tree.
safe_dirs=$(git config --global --get-all safe.directory 2>/dev/null) || safe_dirs=""
grep -qx "$SRC" <<< "$safe_dirs" || git config --global --add safe.directory "$SRC"
[[ ! -d /cache ]] || export CCACHE_DIR="/cache/$IMAGE/ccache"
export CCACHE_BASEDIR="$SRC"

work="$SRC/build/docker-$IMAGE/dist"
rm -rf "$work"; mkdir -p "$work"

echo "== configure: the lcov and Berkeley DB option forms and the tree for make dist =="
# A site file that reads depends' and puts the planted header first.
plant="$work/bdb-5.3"
mkdir -p "$plant/include"
printf '#define DB_VERSION_MAJOR 5\n#define DB_VERSION_MINOR 3\n' > "$plant/include/db_cxx.h"
printf '%s\n' "ac_site_file='$site'" '. "$ac_site_file"' "CPPFLAGS=\"-I$plant/include \$CPPFLAGS\"" \
    > "$plant/config.site"
# run_configure <dir> <site file> <options...>: configure in <dir>, its
# output in <dir>/configure.out and its exit status in <dir>/status.
run_configure() {
    local dir="$work/$1" site_file="$2" status=0
    shift 2
    mkdir -p "$dir"
    (cd "$dir" && CONFIG_SITE="$site_file" "$SRC/configure" --without-gui --enable-ccache "$@") \
        > "$dir/configure.out" 2>&1 || status=$?
    echo "$status" > "$dir/status"
}
run_configure tree "$site" &
run_configure lcov-disable "$site" --disable-lcov &
run_configure lcov-no "$site" --enable-lcov=no &
run_configure lcov-enable "$site" --enable-lcov &
run_configure bdb-none "$plant/config.site" &
run_configure bdb-without "$plant/config.site" --without-incompatible-bdb &
run_configure bdb-with "$plant/config.site" --with-incompatible-bdb &
wait
failed=0
check() { if "${@:2}"; then echo "ok    $1"; else echo "FAIL  $1"; failed=1; fi; }
completed() { [[ "$(cat "$work/$1/status")" == 0 ]]; }
coverage() { completed "$1" && grep -qx 'S\["USE_LCOV_TRUE"\]=""' "$work/$1/config.status"; }
no_coverage() { completed "$1" && grep -qx 'S\["USE_LCOV_TRUE"\]="#"' "$work/$1/config.status"; }
bdb_error() { ! completed "$1" && grep -q 'error: Found Berkeley DB other than 4\.8' "$work/$1/configure.out"; }
bdb_warning() { completed "$1" && grep -q 'WARNING: Found Berkeley DB other than 4\.8' "$work/$1/configure.out"; }
check "configure for make dist completes" completed tree
check "--disable-lcov: no coverage" no_coverage lcov-disable
check "--enable-lcov=no: no coverage" no_coverage lcov-no
check "--enable-lcov: coverage" coverage lcov-enable
check "Berkeley DB 5.3 without an option: stops" bdb_error bdb-none
check "Berkeley DB 5.3 with --without-incompatible-bdb: stops" bdb_error bdb-without
check "Berkeley DB 5.3 with --with-incompatible-bdb: warns and completes" bdb_warning bdb-with
(( ! failed )) || die "configure answered an option form wrongly (output in ${work#"$SRC/"}/*/configure.out)"

echo "== make dist =="
make -C "$work/tree" dist > "$work/dist.log" 2>&1 || { tail -n 20 "$work/dist.log"; die "make dist failed"; }
shopt -s nullglob
tarballs=("$work"/tree/*.tar.gz)
shopt -u nullglob
(( ${#tarballs[@]} == 1 )) || die "make dist made ${#tarballs[@]} tarballs, not one"
unpacked="$work/unpacked"
mkdir -p "$unpacked"
tar -C "$unpacked" -xzf "${tarballs[0]}"
tree="$unpacked/$(basename "${tarballs[0]}" .tar.gz)"
[[ -d "$tree" ]] || die "${tarballs[0]##*/} does not unpack to ${tree##*/}"
echo "${tarballs[0]##*/}: $(find "$tree" -type f | wc -l) files"
check "src/clientversion.cpp is the one of git archive" grep -qx '#define GIT_ARCHIVE 1' "$tree/src/clientversion.cpp"
docs=$(git -C "$SRC" ls-files ':(glob)doc/*.md' ':(glob)doc/release-notes/*.md') || die "git ls-files failed in $SRC"
[[ -n "$docs" ]] || die "git ls-files names no doc/*.md in $SRC"
while IFS= read -r doc; do check "the tarball holds $doc" test -f "$tree/$doc"; done <<< "$docs"
for file in README.md COPYING src/crypto/ctaes/COPYING src/leveldb/LICENSE src/secp256k1/COPYING src/univalue/COPYING \
            src/qt/test/test_yacoin-qt.cpp; do
    check "the tarball holds $file" test -f "$tree/$file"
done
(( ! failed )) || die "the tarball misses files"

echo "== The tarball: configure, build and unit tests =="
# genbuild.sh then finds no git repository, as in a tarball unpacked anywhere.
export GIT_CEILING_DIRECTORIES="$unpacked"
(cd "$tree" && CONFIG_SITE="$site" ./configure --without-gui --enable-ccache --enable-werror \
    "CPPFLAGS=-isystem$prefix/share/../include") > "$work/configure.out" 2>&1 ||
    { tail -n 20 "$work/configure.out"; die "configure of the tarball failed"; }
sed -n '/^  werror /p' "$work/configure.out"
make -C "$tree/src" -j"$JOBS" yacoind yacoin-cli test/test_bitcoin > "$work/make.log" 2>&1 ||
    { grep -m 20 -E 'error|No rule' "$work/make.log" || tail -n 20 "$work/make.log"; die "the build of the tarball failed"; }
version=$("$tree/src/yacoind" -version) || die "yacoind -version of the tarball's build failed"
echo "${version%%$'\n'*}"
"$tree/contrib/devtools/run-unit-suites.sh" "$tree/src/test/test_bitcoin" "$work/unit-test-logs" "$JOBS"
echo "== Done (dist-check) =="
