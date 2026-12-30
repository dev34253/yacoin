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
#   2. make dist in an out-of-tree build: one tarball, which holds every file
#      git tracks with the content and executable bit of the work tree
#      (src/clientversion.cpp as git archive writes it) and else only the
#      list of these files, MANIFEST, and files autotools generates; src/ and
#      src/clientversion.cpp have the modes 755 and 644;
#   3. the tarball unpacked where git finds no repository, configured with
#      the depends prefix, warnings as errors and the release build's
#      --enable-reduce-exports and LDFLAGS; yacoind, yacoin-cli and
#      test_bitcoin built, yacoind -version shows the commit's date, make
#      check-security and, in the ubuntu.22.04 image, check-symbols on the
#      programs, and every unit test suite run (run-unit-suites.sh of the
#      tarball);
#   4. make dist in the unpacked tarball, inside the repository at /src: a
#      tarball with the same list of files.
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
# make dist runs git on the mounted tree.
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
git -C "$SRC" ls-files | LC_ALL=C sort > "$work/tracked" || die "git ls-files failed in $SRC"
[[ -s "$work/tracked" ]] || die "git tracks no file in $SRC"
mkdir "$work/archive"
git -C "$SRC" archive HEAD -- src/clientversion.cpp | tar -C "$work/archive" -xf - || die "git archive failed in $SRC"
bad=0
differs() { echo "FAIL  $1: $2"; bad=$((bad + 1)); }
while IFS= read -r file; do
    from="$SRC"
    [[ "$file" != src/clientversion.cpp ]] || from="$work/archive"
    if [[ ! -f "$tree/$file" ]]; then differs "not in the tarball" "$file"
    elif ! cmp -s "$from/$file" "$tree/$file"; then differs "other content in the tarball" "$file"
    elif [[ -x "$SRC/$file" && ! -x "$tree/$file" || ! -x "$SRC/$file" && -x "$tree/$file" ]]; then
        differs "other executable bit in the tarball" "$file"
    fi
done < "$work/tracked"
check "$(wc -l < "$work/tracked") tracked files, $bad missing from the tarball or different" test "$bad" = 0
generated='MANIFEST|((src|src/secp256k1|src/univalue)/)?(configure|aclocal\.m4|Makefile\.in|build-aux/(compile|config\.guess|config\.sub|depcomp|install-sh|ltmain\.sh|missing|test-driver|m4/(libtool|lt[a-z~]+)\.m4))|src/config/yacoin-config\.h\.in|src/secp256k1/src/libsecp256k1-config\.h\.in|src/univalue/univalue-config\.h\.in'
(cd "$tree" && find . ! -type d -printf '%P\n') | LC_ALL=C sort > "$work/files"
LC_ALL=C comm -13 "$work/tracked" "$work/files" > "$work/untracked"
extra=$(grep -vxE "$generated" "$work/untracked") || (( $? == 1 )) || die "grep failed"
check "every other file is generated${extra:+, but not: ${extra//$'\n'/ }}" test -z "$extra"
modes=$(tar -tvzf "${tarballs[0]}" | awk '$NF ~ /^[^\/]*\/src\/(clientversion\.cpp)?$/ { print $1 }')
check "src/ and src/clientversion.cpp have the modes 755 and 644: ${modes//$'\n'/ }" test "$modes" = $'drwxr-xr-x\n-rw-r--r--'
(( ! failed )) || die "the tarball's files are not the tracked and the generated ones"

echo "== The tarball: configure, build and unit tests =="
# genbuild.sh then finds no git repository, as in a tarball unpacked anywhere.
export GIT_CEILING_DIRECTORIES="$unpacked"
(cd "$tree" && CONFIG_SITE="$site" ./configure --without-gui --enable-ccache --enable-werror --enable-reduce-exports \
    LDFLAGS=-static-libstdc++ "CPPFLAGS=-isystem$prefix/share/../include") > "$work/configure.out" 2>&1 ||
    { tail -n 20 "$work/configure.out"; die "configure of the tarball failed"; }
sed -n '/^  werror /p' "$work/configure.out"
make -C "$tree/src" -j"$JOBS" yacoind yacoin-cli test/test_bitcoin > "$work/make.log" 2>&1 ||
    { grep -m 20 -E 'error|No rule' "$work/make.log" || tail -n 20 "$work/make.log"; die "the build of the tarball failed"; }
version=$("$tree/src/yacoind" -version) || die "yacoind -version of the tarball's build failed"
echo "${version%%$'\n'*}"
date=$(git -C "$SRC" log -1 --format=%cD) || die "git log failed in $SRC"
[[ "$version" == *" $date"* ]] || die "yacoind -version does not show the commit's date, $date"
make -C "$tree/src" check-security || die "check-security of the tarball's programs failed"
if [[ "$IMAGE" == ubuntu.22.04 ]]; then
    make -C "$tree/src" check-symbols || die "check-symbols of the tarball's programs failed"
else
    echo "check-symbols: skipped, it is for programs built in the ubuntu.22.04 image"
fi
"$tree/contrib/devtools/run-unit-suites.sh" "$tree/src/test/test_bitcoin" "$work/unit-test-logs" "$JOBS"

echo "== make dist in the unpacked tarball =="
env -u GIT_CEILING_DIRECTORIES make -C "$tree" dist > "$work/redist.log" 2>&1 ||
    { tail -n 20 "$work/redist.log"; die "make dist in the unpacked tarball failed"; }
names() { tar -tzf "$1" | LC_ALL=C sort; }
diff <(names "${tarballs[0]}") <(names "$tree/${tarballs[0]##*/}") || die "its tarball does not have the same list of files"
echo "ok    its tarball has the same list of files"
echo "== Done (dist-check) =="
