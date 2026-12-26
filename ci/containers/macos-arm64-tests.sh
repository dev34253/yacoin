#!/usr/bin/env bash
# Runs the cross-built arm64 macOS programs: yacoind -version, yacoin-cli
# -version and all unit test suites of test_bitcoin
# (contrib/devtools/run-unit-suites.sh). The job unit-tests-macos-arm64 of
# the workflow macos-arm64-tests.yml runs it on an arm64 macOS runner with
# macOS's /bin/bash (3.2).
#
# Usage: ci/containers/macos-arm64-tests.sh BINDIR LOGDIR JOBS
#
# BINDIR holds yacoind, yacoin-cli and test_bitcoin; when one of them is not
# an executable file there, the script names it and exits 1 before anything
# runs. Each -version run prints its output and "<program> -version: exit
# status <n>", also into LOGDIR/version.txt. Then run-unit-suites.sh, with the
# bash that runs this script, runs every suite of test_bitcoin, JOBS at a
# time, with its logs in LOGDIR/suites. Every part runs even when an earlier
# one failed; the exit status is 1 when any failed, 2 for a wrong number of
# arguments. Runs under bash 3.2.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "Usage: $0 BINDIR LOGDIR JOBS" >&2
    exit 2
fi
bindir=$1 logdir=$2 jobs=$3
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

missing=0
for p in yacoind yacoin-cli test_bitcoin; do
    if [[ ! -f "$bindir/$p" || ! -x "$bindir/$p" ]]; then
        echo "$bindir/$p: missing or not executable" >&2
        missing=1
    fi
done
[[ $missing -eq 0 ]] || exit 1

mkdir -p "$logdir"
echo "bash $BASH_VERSION, $(uname -sm)"
status=0
: > "$logdir/version.txt"
for p in yacoind yacoin-cli; do
    rc=0
    out=$("$bindir/$p" -version 2>&1) || rc=$?
    printf '%s\n%s -version: exit status %s\n' "$out" "$p" "$rc" | tee -a "$logdir/version.txt"
    [[ $rc -eq 0 ]] || status=1
done
"$BASH" "$here/../../contrib/devtools/run-unit-suites.sh" "$bindir/test_bitcoin" "$logdir/suites" "$jobs" || status=1
exit "$status"
