#!/bin/bash
# Entrypoint of the macOS yacoin-build image (cross-compiles with clang and lld).
#
# Usage (the YaCoin source tree is mounted at /src):
#   docker run -v <yacoin>:/src [-v <cache>:/cache] [-e JOBS=n] IMAGE [MODE]
#
# Modes:
#   build         release build for x86_64 (x86_64-apple-darwin15; default) of
#                 yacoind, yacoin-cli, yacoin-qt and test_bitcoin: depends,
#                 configure, make, the Mach-O cases of the security check's
#                 tests (contrib/devtools/test/test_security_check.py
#                 MachoTests, which fail without their tools or the SDK),
#                 the security check of the programs (make -C src
#                 check-security OTOOL=llvm-otool), make install into
#                 /src/release-root; a failing test or check stops the mode
#   build-arm64   the same for arm64 (aarch64-apple-darwin) without the GUI
#                 (depends with NO_QT=1, configure --without-gui): yacoind,
#                 yacoin-cli and test_bitcoin
# If a cache dir is mounted at /cache, depends packages, depends sources, the
# macOS SDK file and ccache data are kept there between runs (only one
# container should use the cache at a time).
#
# The macOS SDK: the entrypoint takes SDK_FILE from
# /cache/depends-sources/sdks/<SDK_SHA256>/, or downloads it from SDK_URL when
# the cache does not hold it (without a cache, on every run), checks its
# SHA-256 before unpacking it, unpacks it to SDK_PATH and passes SDK_PATH to
# depends. XCODE_VERSION and XCODE_BUILD_ID in depends/hosts/darwin.mk name
# the same SDK. After the install it prints, for each program of the mode,
# its file type (file, without the flags), its architectures (llvm-lipo
# -archs) and its version load command (LC_BUILD_VERSION). The build-arm64
# mode then checks that each program carries an ad-hoc code signature whose
# page hashes match its contents (contrib/devtools/adhoc-signature-check.py):
# one line per program, "<program>: Signature=adhoc" or "<program>: no
# ad-hoc signature", and after the lines of all programs the mode stops if
# one of them has no ad-hoc signature.
#
# Environment: JOBS (default 4), BUILDVERSION (passed through to the version
# string). SRC_DIR and CACHE_DIR override /src and /cache.
set -euo pipefail

SRC="${SRC_DIR:-/src}"
CACHE="${CACHE_DIR:-/cache}"
IMAGE="${YACOIN_BUILD_IMAGE:-macos}"
JOBS="${JOBS:-4}"
SDK_NAME=Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers
SDK_FILE="$SDK_NAME.tar.gz"
SDK_URL="https://bitcoincore.org/depends-sources/sdks/$SDK_FILE"
SDK_SHA256=c0c2e7bb92c1fee0c4e9f3a485e4530786732d6c6dd9e9f418c282aa6892f55d
SDK_PATH=/opt/macos-sdk

[[ $# -le 1 ]] || { echo "this image takes one mode at most" >&2; exit 2; }
MODE="${1:-build}"
case "$MODE" in
    build) HOST_TRIPLET=x86_64-apple-darwin15 depends_mode=() configure_mode=() programs=(yacoind yacoin-cli yacoin-qt test_bitcoin) signed=0 ;;
    build-arm64) HOST_TRIPLET=aarch64-apple-darwin depends_mode=(NO_QT=1) configure_mode=(--without-gui) programs=(yacoind yacoin-cli test_bitcoin) signed=1 ;;
    *) echo "unknown mode '$MODE' (build, build-arm64)" >&2; exit 2 ;;
esac
DEPENDS_PREFIX="$SRC/depends/$HOST_TRIPLET"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "error: JOBS must be a positive integer" >&2; exit 1; }

echo "== Building yacoin for macOS in $SRC with $JOBS jobs =="
cd "$SRC"

# For genbuild.sh, which runs git on the mounted tree. The list is captured
# first, as grep -q at the end of a pipe under pipefail can read as no match.
safe_dirs=$(git config --global --get-all safe.directory 2>/dev/null) || safe_dirs=""
grep -qx "$SRC" <<< "$safe_dirs" ||
    git config --global --add safe.directory "$SRC"

# The compiler and linker versions of the image. The version output is
# captured first, as head at the end of a pipe under pipefail can fail it.
echo "== Compiler and linker versions =="
for tool in clang ld64.lld; do
    version=$("$tool" --version)
    echo "${version%%$'\n'*}"
done
dpkg-query -W -f='${Package} ${Version}\n' clang-18 lld-18 llvm-18

depends_args=(-C depends -j"$JOBS" HOST="$HOST_TRIPLET" ${depends_mode[@]+"${depends_mode[@]}"})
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

echo "== macOS SDK =="
if [[ -d "$CACHE" ]]; then
    sdk_dir="$CACHE/depends-sources/sdks/$SDK_SHA256"
else
    sdk_dir=/tmp/macos-sdk-download
fi
mkdir -p "$sdk_dir"
if [[ -f "$sdk_dir/$SDK_FILE" ]]; then
    echo "$SDK_FILE from the cache"
else
    echo "Downloading $SDK_URL"
    # The .part name keeps an interrupted download from being taken for the
    # file. Timeouts as depends' downloads (depends/Makefile).
    curl --location --fail --connect-timeout 10 --speed-limit 1024 --speed-time 30 \
        --retry 3 --retry-all-errors --silent --show-error -o "$sdk_dir/$SDK_FILE.part" "$SDK_URL"
    mv "$sdk_dir/$SDK_FILE.part" "$sdk_dir/$SDK_FILE"
fi
# Checks the SDK file's SHA-256 before unpacking it.
(cd "$sdk_dir" && echo "$SDK_SHA256  $SDK_FILE" | sha256sum -c) ||
    { echo "error: the SHA-256 of $sdk_dir/$SDK_FILE is not $SDK_SHA256" >&2; exit 1; }
mkdir -p "$SDK_PATH"
tar -C "$SDK_PATH" -xf "$sdk_dir/$SDK_FILE"
[[ -d "$SDK_PATH/$SDK_NAME" ]] || { echo "error: $SDK_FILE holds no directory $SDK_NAME" >&2; exit 1; }
[[ -d "$CACHE" ]] || rm "$sdk_dir/$SDK_FILE"
depends_args+=(SDK_PATH="$SDK_PATH")

echo "== Building dependencies for macOS =="
# The depends packages run their own configure scripts; they must not read
# the config.site meant for yacoind.
env -u CONFIG_SITE make "${depends_args[@]}"

echo "== Building yacoin for macOS =="
./autogen.sh
# Exported so that configure re-runs started by make also find the depends.
export CONFIG_SITE="$DEPENDS_PREFIX/share/config.site"
# depends' include directories as system headers, as in entrypoint.sh.
system_headers=$(shopt -s nullglob; printf -- '-isystem%s ' "$DEPENDS_PREFIX"/share/../include "$DEPENDS_PREFIX"/include/Qt*)
# These classes stay warnings: deprecated-declarations (src/uint256.h,
# src/yacoind.cpp; for x86_64 also src/qt/notificator.cpp) and
# unused-command-line-argument (printed at the link of each program).
./configure --enable-werror "CPPFLAGS=$system_headers" --prefix=/ \
    CXXFLAGS="-Wno-error=deprecated-declarations -Wno-error=unused-command-line-argument" \
    ${configure_mode[@]+"${configure_mode[@]}"}
make -j"$JOBS"
echo "== Testing the security check (Mach-O) =="
MACOS_SDK="$SDK_PATH/$SDK_NAME" SECURITY_CHECK_TESTS_REQUIRE=MACHO python3 -I -B contrib/devtools/test/test_security_check.py -v MachoTests
make -C src check-security OTOOL=llvm-otool
make install DESTDIR="$SRC/release-root"

# Of each program: its file type without the flags, its architectures, and
# of its LC_BUILD_VERSION load command its platform, minimum macOS version and
# SDK version.
echo "== Architectures and version load commands =="
for bin in "${programs[@]}"; do
    path="$SRC/release-root/bin/$bin"
    echo "$bin:"
    desc=$(file -b "$path")
    archs=$(llvm-lipo -archs "$path")
    echo "  file: ${desc%%, flags:*}"
    echo "  archs: ${archs% }"
    llvm-otool -l "$path" |
        awk '$1 == "cmd" { show = ($2 == "LC_BUILD_VERSION") }
             show && ($1 == "cmd" || $1 == "platform" || $1 == "minos" || $1 == "sdk")'
done

# The arm64 programs are linked with an ad-hoc code signature; the check
# prints a line for every program, then a program without one, or whose page
# hashes do not match, stops the mode.
if (( signed )); then
    echo "== Ad-hoc signatures =="
    paths=()
    for bin in "${programs[@]}"; do paths+=("$SRC/release-root/bin/$bin"); done
    python3 -I "$SRC/contrib/devtools/adhoc-signature-check.py" "${paths[@]}"
fi

echo "== Build completed. Executables are in release-root/bin directory =="
