#!/usr/bin/env bash
# Parity test: an image built from the Dockerfiles in this directory must
# provide the same build environment as the image CI uses for the same image
# definition, and its modes must pass on a clean checkout.
#
# Usage: ci/containers/parity.sh [options] <image>...
#
# For each image:
#   1. takes the reference image: the tag image-tag.sh gives this image
#      definition, in REFERENCE_REPO (default ghcr.io/dev34253/yacoin-build),
#      as a local image or pulled. CI publishes that tag from master once the
#      image definition is merged there; a tag that is not published stops
#      the image here, with an error naming the tag;
#   2. builds this clone's local image of it from this directory (run.sh;
#      its tag: run.sh --print-tag <image>, LOCAL_REPO);
#   3. compares the two: image config (entrypoint, env, workdir, user), OS
#      release, compilers and build tools, the installed package list, and
#      the entrypoint file;
#   4. runs the modes, each on its own clean clone of HEAD, with one cache
#      directory that starts empty.
#
# CI does not run the mode of the ubuntu.22.04.cross-arm64 image and does not
# publish it, so there is no reference image for it: parity.sh refuses it
# before anything runs.
#
# Exit status 0 only if every image matches and every mode passes. Package
# names, every tool version and the entrypoint must match exactly. Package
# versions may differ (the Ubuntu archives keep publishing updates); they are
# listed, and --strict-versions makes a difference fail.
#
# Options:
#   --modes LIST       comma-separated modes, or "none" (default: build,
#                      unit-tests, functional-tests and build-low-difficulty
#                      on ubuntu.22.04, unit-tests and functional-tests on
#                      debian.13, unit-tests-gcc15 on ubuntu.26.04,
#                      build-arm64 on ubuntu.22.04.arm64, build and
#                      build-arm64 on macos, build on the others)
#   --workdir DIR      where clones, caches and logs go (default: a new
#                      directory under ${TMPDIR:-/tmp}); kept if a mode fails
#   --keep             keep the workdir also when everything passes
#   --strict-versions  fail on package version differences
#   --no-image-build   compare the existing local image
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=run.sh
source "$HERE/run.sh"
# sort and join must agree on the order.
export LC_ALL=C
REFERENCE_REPO="${REFERENCE_REPO:-ghcr.io/dev34253/yacoin-build}"
# The images CI does not publish.
UNPUBLISHED_IMAGES=(ubuntu.22.04.cross-arm64)

modes_opt="" workdir="" keep=0 strict=0 image_build=1
while [[ $# -gt 0 ]]; do
    case "$1" in
        --modes) modes_opt="$2"; shift 2 ;;
        --workdir) workdir="$2"; shift 2 ;;
        --keep) keep=1; shift ;;
        --strict-versions) strict=1; shift ;;
        --no-image-build) image_build=0; shift ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        -*) echo "unknown option '$1'" >&2; exit 2 ;;
        *) break ;;
    esac
done
[[ $# -ge 1 ]] || { echo "usage: $0 [options] <image>..." >&2; exit 2; }

default_modes() {
    case "$1" in
        ubuntu.22.04) echo build,unit-tests,functional-tests,build-low-difficulty ;;
        debian.13) echo unit-tests,functional-tests ;;
        ubuntu.26.04) echo unit-tests-gcc15 ;;
        ubuntu.22.04.arm64) echo build-arm64 ;;
        macos) echo build,build-arm64 ;;
        *) echo build ;;
    esac
}

# Everything in one bash call, so the image needs nothing but bash. Each line
# is "<item>: <value>"; tools that are not installed say "absent".
# shellcheck disable=SC2016 # expanded inside the container
PROBE='
. /etc/os-release; echo "os: $PRETTY_NAME"
v() { local name=$1; shift
      if command -v "$1" >/dev/null 2>&1; then echo "$name: $("$@" 2>&1 | head -n1)"; else echo "$name: absent"; fi; }
for t in gcc g++ cc c++ cpp gcov; do v "$t" "$t" --version; done
v python3 python3 --version
v autoconf autoconf --version
v automake automake --version
v libtoolize libtoolize --version
v pkg-config pkg-config --version
v make make --version
v bison bison --version
v ccache ccache --version
v lcov lcov --version
v git git --version
v curl curl --version
v cmake cmake --version
v clang clang --version
for t in gcc g++; do
    v "mingw-$t-posix" "x86_64-w64-mingw32-$t-posix" --version
    command -v "x86_64-w64-mingw32-$t" >/dev/null &&
        echo "mingw-$t default: $(readlink -f "$(command -v "x86_64-w64-mingw32-$t")")"
done
v ld64.lld ld64.lld --version
'

probe() { docker run --rm --entrypoint bash "$1" -c "$PROBE"; }
packages() {
    docker run --rm --entrypoint dpkg-query "$1" -W -f '${binary:Package} ${Version}\n' | sort
}
config() {
    docker image inspect "$1" --format \
        'entrypoint={{json .Config.Entrypoint}}
cmd={{json .Config.Cmd}}
env={{json .Config.Env}}
workdir={{.Config.WorkingDir}}
user={{.Config.User}}'
}

# inspect_into <image> <dir> <suffix>: config, tools and packages into <dir>/*.<suffix>.
inspect_into() {
    config "$1" > "$2/config.$3" && probe "$1" > "$2/tools.$3" && packages "$1" > "$2/packages.$3" ||
        { echo "  ERROR: inspecting $1 failed"; return 1; }
}

# compare <what> <reference file> <local file>: prints the result, returns 1 on a difference.
compare() {
    if diff -u --label "reference $1" --label "local $1" "$2" "$3" > "$2.diff"; then
        echo "  $1: same ($(wc -l < "$2") lines)"
    else
        echo "  $1: DIFFERENT"; sed 's/^/    /' "$2.diff"; return 1
    fi
}

# reference_image <image> <ref>: <ref> as a local image or pulled.
reference_image() {
    echo "== $1: reference $2 =="
    if docker image inspect "$2" >/dev/null 2>&1 || docker pull -q "$2" >/dev/null; then return 0; fi
    echo "  ERROR: cannot pull the reference image $2 (if it is not published: CI publishes it from master once this image definition is merged there)"
    return 1
}

# compare_image <image> <dir> <ref>
compare_image() {
    local image="$1" d="$2" ref="$3" loc="$LOCAL_REPO:$1" ok=0
    echo "== $image: $loc against $ref =="
    # Callers run this inside "if", where set -e is off, so check each step:
    # a failed probe must not show up as a difference.
    docker image inspect "$loc" >/dev/null 2>&1 || { echo "  ERROR: no local image $loc"; return 1; }
    inspect_into "$ref" "$d" ref && inspect_into "$loc" "$d" local || return 1
    compare config "$d/config.ref" "$d/config.local" || ok=1
    compare tools "$d/tools.ref" "$d/tools.local" || ok=1
    cut -d' ' -f1 "$d/packages.ref" > "$d/names.ref"; cut -d' ' -f1 "$d/packages.local" > "$d/names.local"
    compare "package names" "$d/names.ref" "$d/names.local" || ok=1
    # Versions of the packages both images have.
    join "$d/packages.ref" "$d/packages.local" | awk '$2 != $3 {print "    " $1 ": " $2 " -> " $3}' > "$d/versions.diff"
    if [[ -s "$d/versions.diff" ]]; then
        echo "  package versions: $(wc -l < "$d/versions.diff") differ (reference -> local)"
        cat "$d/versions.diff"
        (( strict == 0 )) || ok=1
    else
        echo "  package versions: same"
    fi
    # The entrypoint file is one of the inputs of the tag.
    local e hr hl
    e=$(docker image inspect "$loc" --format '{{index .Config.Entrypoint 0}}')
    hr=$(docker run --rm --entrypoint sha256sum "$ref" "$e" | cut -d' ' -f1) || hr=""
    hl=$(docker run --rm --entrypoint sha256sum "$loc" "$e" | cut -d' ' -f1) || hl=""
    if [[ -n "$hr" && "$hr" == "$hl" ]]; then
        echo "  $e: same as the reference"
    else
        echo "  $e: DIFFERENT (reference ${hr:-unreadable}, local ${hl:-unreadable})"; ok=1
    fi
    return "$ok"
}

# check_mode <image> <mode> <src> <log>: checks what the mode must leave behind.
check_mode() {
    local image="$1" mode="$2" src="$3" log="$4" b ext=""
    case "$mode" in
        build)
            [[ "$image" != windows ]] || ext=.exe
            local bins=(yacoind yacoin-cli yacoin-qt)
            for b in "${bins[@]}"; do
                [[ -s "$src/release-root/bin/$b$ext" ]] || { echo "    missing release-root/bin/$b$ext"; return 1; }
            done
            echo "    release-root/bin:$(printf ' %s' "${bins[@]/%/$ext}")" ;;
        build-arm64)
            for b in yacoind yacoin-cli; do
                [[ -s "$src/release-root/bin/$b" ]] || { echo "    missing release-root/bin/$b"; return 1; }
            done
            [[ ! -e "$src/release-root/bin/yacoin-qt" ]] || { echo "    release-root/bin/yacoin-qt exists"; return 1; }
            echo "    release-root/bin: yacoind yacoin-cli" ;;
        unit-tests|unit-tests-gcc15|unit-tests-clang19)
            grep -E '^[0-9]+ passed, 0 failed' "$log" | sed 's/^/    unit test suites: /' | grep . ||
                { echo "    no '<n> passed, 0 failed' line"; return 1; } ;;
        functional-tests|build-low-difficulty)
            local n
            n=$(grep -cE '^[A-Za-z0-9_.-]+\.py[^|]*\|.*Passed' "$log" || true)
            grep -qE '^ALL +\|.*Passed' "$log" || { echo "    the runner did not report ALL passed"; return 1; }
            echo "    functional tests: $n passed" ;;
        cov-unit)
            [[ -f "$src/build/docker-$image/cov-unit/test_bitcoin.coverage/index.html" ]] ||
                { echo "    no coverage report"; return 1; } ;;
    esac
}

run_modes() {
    local image="$1" d="$2" mode status=0 start rc list
    IFS=, read -ra list <<< "$3"
    for mode in "${list[@]}"; do
        local src="$d/src-$mode" log="$d/$mode.log"
        rm -rf "$src"
        git clone -q --no-local "$ROOT" "$src"
        git -C "$src" checkout -q --detach "$(git -C "$ROOT" rev-parse HEAD)"
        echo "== $image: $mode on a clean clone of $(git -C "$src" rev-parse --short HEAD) (log: $log) =="
        start=$SECONDS rc=0
        "$HERE/run.sh" --no-image-build --src "$src" --cache "$d/cache" \
            --name "yacoin-parity-$image-$mode" "$image" "$mode" > "$log" 2>&1 || rc=$?
        echo "  $mode: exit status $rc after $(( (SECONDS - start) / 60 )) min $(( (SECONDS - start) % 60 )) s"
        if (( rc != 0 )); then
            tail -n 30 "$log" | sed 's/^/    | /'; status=1
        elif ! check_mode "$image" "$mode" "$src" "$log"; then
            status=1
        fi
        grep -E '^(direct_cache_hit|preprocessed_cache_hit|cache_miss)[[:space:]]' "$log" | sed 's/^/    ccache /' || true
    done
    return "$status"
}

# Every image is known, published and runs on this Docker (one named *.arm64
# only on an arm64 one) before anything runs.
for image in "$@"; do
    [[ -f "$HERE/Dockerfile.$image" ]] || { echo "unknown image '$image'" >&2; exit 2; }
    [[ " ${UNPUBLISHED_IMAGES[*]} " != *" $image "* ]] ||
        { echo "the $image image is not published, so parity.sh has no reference image for it" >&2; exit 2; }
    check_image_arch "$image" || exit 2
done
[[ -n "$workdir" ]] || workdir="$(mktemp -d "${TMPDIR:-/tmp}/yacoin-parity.XXXXXX")"
mkdir -p "$workdir"; workdir="$(cd "$workdir" && pwd)"
overall=0 summary=()
for image in "$@"; do
    d="$workdir/$image"; mkdir -p "$d"
    ref=$("$HERE/image-tag.sh" --repo "$REFERENCE_REPO" "$image")
    reference_image "$image" "$ref" || { overall=1; summary+=("FAIL  $image: no reference image $ref"); continue; }
    (( image_build == 0 )) || build_image "$image" > "$d/image-build.log" 2>&1 ||
        { echo "== $image: docker build failed (log: $d/image-build.log) =="; tail -n 20 "$d/image-build.log"
          overall=1; summary+=("FAIL  $image: docker build"); continue; }
    if compare_image "$image" "$d" "$ref"; then summary+=("PASS  $image: image parity"); else summary+=("FAIL  $image: image parity"); overall=1; fi
    modes="${modes_opt:-$(default_modes "$image")}"
    if [[ "$modes" != none ]]; then
        if run_modes "$image" "$d" "$modes"; then summary+=("PASS  $image: modes $modes"); else summary+=("FAIL  $image: modes $modes"); overall=1; fi
    fi
done
echo "== Summary =="
printf '  %s\n' "${summary[@]}"
if (( overall == 0 && keep == 0 )); then rm -rf "$workdir"; else echo "Work directory: $workdir"; fi
exit "$overall"
