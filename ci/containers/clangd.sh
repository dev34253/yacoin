#!/usr/bin/env bash
# Runs clangd 19 of this clone's debian.13 image on this tree as a language
# server on stdin and stdout: the tree read-only at /src, the compile commands
# that "./dev.sh container compdb" writes to /src/compile_commands.json, and a
# path mapping between the tree's path on this host and /src. See
# ci/containers/README.md ("Code intelligence").
#
# Usage: ci/containers/clangd.sh [--no-image-build] [--host-path=DIR] [clangd option...]
#
#   --no-image-build  run the existing local image instead of building it first
#   --host-path=DIR   the tree's path as the editor names it (default: the path
#                     this script was called by; a relative path resolves
#                     against the working directory)
#
# The other arguments go to clangd. Only clangd writes to stdout; the image
# build and the lines of this script go to stderr. clangd keeps its index in
# .cache/clangd/ of the tree, the only directory of the tree it can write to.
set -euo pipefail

self="${BASH_SOURCE[0]}"
# Called through a symlink to this file: the directory of the file itself.
[[ ! -L "$self" ]] || self="$(readlink -f -- "$self")"
HERE="$(cd "$(dirname "$self")" && pwd)"
# LOCAL_REPO, ROOT (the tree's path as this script was called), build_image
# and container_root_is_caller.
# shellcheck source=run.sh
source "$HERE/run.sh"
IMAGE=debian.13

die() { echo "clangd.sh: $*" >&2; exit 2; }

image_build=1 host="$ROOT"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-image-build) image_build=0; shift ;;
        --host-path=*)
            host="$(cd "${1#*=}" 2> /dev/null && pwd)" || die "--host-path ${1#*=} is not a directory"
            shift ;;
        *) break ;;
    esac
done
tree="$(cd "$ROOT" && pwd -P)"
[[ "$(cd "$host" && pwd -P)" == "$tree" ]] || die "--host-path $host is not this tree ($tree)"
# clangd reads --path-mappings as <host path>=<container path>[,...].
[[ "$host" != *[,=]* ]] || die "the host path $host holds ',' or '=', which --path-mappings cannot name"

command -v docker > /dev/null 2>&1 ||
    { echo "docker is not installed or not on PATH; see doc/developer-build.md" >&2; exit 1; }
tag="$LOCAL_REPO:$IMAGE"
if (( image_build )); then
    build_image "$IMAGE" >&2
elif ! docker image inspect "$tag" > /dev/null 2>&1; then
    echo "There is no local image $tag; run without --no-image-build to build it." >&2
    exit 1
fi

# The database clangd reads; one written outside the container names paths
# clangd cannot find in it.
if [[ ! -f "$tree/compile_commands.json" ]]; then
    echo "clangd.sh: $host/compile_commands.json is missing; ./dev.sh container compdb writes it. clangd runs without it." >&2
else
    start=$(head -c 4096 "$tree/compile_commands.json") || start=""
    if [[ "$start" =~ \"directory\":[[:space:]]*\"([^\"]*)\" ]] &&
       [[ "${BASH_REMATCH[1]}" != /src && "${BASH_REMATCH[1]}" != /src/* ]]; then
        echo "clangd.sh: $host/compile_commands.json names paths outside /src; clangd.sh needs the one ./dev.sh container compdb writes." >&2
    fi
fi

# As the caller, so that the index belongs to the caller; HOME for a user
# the image does not know. clangd ends at the end of its input, and docker
# passes signals on to it (--init).
user=()
container_root_is_caller || user=(--user "$(id -u):$(id -g)")
mkdir -p "$tree/.cache/clangd"
name="yacoin-clangd-$(printf '%s' "$tree" | cksum | cut -d' ' -f1)-$$"
echo "clangd.sh: container $name" >&2
exec docker run --rm -i --init --name "$name" --network none ${user[@]+"${user[@]}"} -e HOME=/tmp \
    -v "$tree:/src:ro" -v "$tree/.cache/clangd:/src/.cache/clangd" -w /src --entrypoint /usr/bin/clangd-19 \
    "$tag" "--path-mappings=$host=/src" --compile-commands-dir=/src "$@"
