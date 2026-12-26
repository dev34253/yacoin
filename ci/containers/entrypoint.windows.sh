#!/bin/bash
# Entrypoint of the Windows yacoin-build image (cross-compiles with mingw-w64).
#
# Usage (the YaCoin source tree is mounted at /src):
#   docker run -v <yacoin>:/src [-v <cache>:/cache] [-e JOBS=n] IMAGE
#
# Release build: depends, configure, make, the PE cases of the security check's
# tests (contrib/devtools/test/test_security_check.py PeTests, which fail
# without their tools), the security check of the programs (make -C src
# check-security), make install into /src/release-root. A failing test or
# check stops the build.
# If a cache dir is mounted at /cache, depends packages, depends sources and
# ccache data are kept there between runs (only one container should use the
# cache at a time).
#
# Environment: JOBS (default 4), BUILDVERSION (passed through to the version
# string). SRC_DIR and CACHE_DIR override /src and /cache.
set -euo pipefail

SRC="${SRC_DIR:-/src}"
CACHE="${CACHE_DIR:-/cache}"
IMAGE="${YACOIN_BUILD_IMAGE:-windows}"
HOST_TRIPLET=x86_64-w64-mingw32
DEPENDS_PREFIX="$SRC/depends/$HOST_TRIPLET"
JOBS="${JOBS:-4}"

[[ $# -eq 0 ]] || { echo "this image takes no arguments" >&2; exit 2; }
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "error: JOBS must be a positive integer" >&2; exit 1; }

echo "== Building yacoin for Windows in $SRC with $JOBS jobs =="
cd "$SRC"

# For genbuild.sh, which runs git on the mounted tree. The list is captured
# first, as grep -q at the end of a pipe under pipefail can read as no match.
safe_dirs=$(git config --global --get-all safe.directory 2>/dev/null) || safe_dirs=""
grep -qx "$SRC" <<< "$safe_dirs" ||
    git config --global --add safe.directory "$SRC"

# Before the depends build, as depends package ids include the compiler's
# version string: select the posix-thread compilers, the only variant the
# image installs; this fails if they are missing.
update-alternatives --set x86_64-w64-mingw32-g++ /usr/bin/x86_64-w64-mingw32-g++-posix
update-alternatives --set x86_64-w64-mingw32-gcc /usr/bin/x86_64-w64-mingw32-gcc-posix

# The compiler and MinGW-w64 versions of the image. The version output is
# captured first, as head at the end of a pipe under pipefail can fail it.
echo "== Compiler and MinGW-w64 versions =="
for tool in x86_64-w64-mingw32-g++ x86_64-w64-mingw32-ld; do
    version=$("$tool" --version)
    echo "${version%%$'\n'*}"
done
dpkg-query -W -f='${Package} ${Version}\n' g++-mingw-w64-x86-64-posix binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev

depends_args=(-C depends -j"$JOBS" HOST="$HOST_TRIPLET")
if [[ -d "$CACHE" ]]; then
    echo "== Using cache in $CACHE/$IMAGE =="
    mkdir -p "$CACHE/$IMAGE/depends-built" "$CACHE/depends-sources" "$CACHE/$IMAGE/ccache"
    depends_args+=(BASE_CACHE="$CACHE/$IMAGE/depends-built" SOURCES_PATH="$CACHE/depends-sources")
    export CCACHE_DIR="$CACHE/$IMAGE/ccache"
fi
# configure uses the image's ccache (/usr/bin/ccache), which it finds on PATH.
export CCACHE_BASEDIR="$SRC" CCACHE_MAXSIZE="${CCACHE_MAXSIZE:-5G}"

# An empty ccache config file (the defaults) before anything runs ccache. Some
# ccache 3 releases create the file on first use, and the compilers make
# starts in parallel on an empty cache race for it: one fails to open the
# file, another creates it, and the first then stops with "ccache: error:
# <dir>/ccache.conf: No such file or directory". The image's ccache 4 creates
# none and reads the file.
ccache_conf="${CCACHE_CONFIGPATH:-${CCACHE_DIR:-$HOME/.ccache}/ccache.conf}"
mkdir -p "$(dirname "$ccache_conf")"
[[ -e "$ccache_conf" ]] || : > "$ccache_conf"

# ccache's hit and miss counters (running totals of the cache) and its size on
# every exit, including failed runs, to show whether a slow run used the cache.
print_cache_stats() {
    local status=$?
    if [[ -n "${CCACHE_DIR:-}" ]] && command -v ccache > /dev/null; then
        ccache --print-stats | grep -E '^(direct_cache_hit|preprocessed_cache_hit|cache_miss|cache_size_kibibyte)[[:space:]]' || true
    fi
    (( status == 0 )) || echo "== Failed (exit status $status) ==" >&2
}
trap print_cache_stats EXIT

echo "== Building dependencies =="
# The depends packages run their own configure scripts; they must not read
# the config.site meant for yacoind.
env -u CONFIG_SITE make "${depends_args[@]}"

echo "== Building yacoin =="
./autogen.sh
# Exported so that configure re-runs started by make also find the depends.
export CONFIG_SITE="$DEPENDS_PREFIX/share/config.site"
# depends' include directories as system headers, with their paths kept as
# given, as in entrypoint.sh.
system_headers=$(shopt -s nullglob; printf -- '-isystem%s ' "$DEPENDS_PREFIX"/share/../include "$DEPENDS_PREFIX"/share/../include/Qt*)
./configure --enable-werror "CPPFLAGS=$system_headers" CXXFLAGS=-fno-canonical-system-headers \
    LDFLAGS=-static-libstdc++ --prefix=/
make -j"$JOBS"
echo "== Testing the security check (PE) =="
SECURITY_CHECK_TESTS_REQUIRE=PE python3 -I -B contrib/devtools/test/test_security_check.py -v PeTests
make -C src check-security
make install DESTDIR="$SRC/release-root"

echo "== Done (Windows build) =="
