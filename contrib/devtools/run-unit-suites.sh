#!/usr/bin/env bash
# Runs Boost unit test suites of test_bitcoin or test_yacoin-qt as separate
# parallel processes. Used by dev.sh (unit, asan), the unit test modes of the
# CI images (ci/containers/entrypoint.sh), "make cov-unit",
# ci/containers/macos-arm64-tests.sh and ci/containers/gui-tests.sh.
#
# Usage: run-unit-suites.sh [--exclude-cases LIST] BIN LOGDIR JOBS [SELECTOR...]
#
# A selector passes only if BIN exits with status 0 and its log has Boost.Test's
# summary of a completed run without errors ("*** No errors detected").
# BIN is started without any BOOST_TEST_* variable from the environment, so
# Boost.Test's settings come only from the options passed below. Its
# environment has TEST_BITCOIN_PROGRAM=BIN, for a test that starts the test
# program: BIN can be a script that starts it, for example under qemu.
#
# Without selectors, the suites that are on by default are listed from BIN and
# run. A line of the listing that cannot be read stops the run before any
# suite, and so does a unit (suite or case) that is off by default, unless its
# suite is in STARTED_SUITES below; as a selector, it runs. Each process gets
# its own TMPDIR below $TMPDIR (default /tmp), because the test fixtures create
# their datadirs in the temp dir. Writes LOGDIR/<n>-<name>.log per selector and
# LOGDIR/summary.txt; exits non-zero if any selector fails or none are found.
#
# --exclude-cases LIST leaves the test cases named in the file LIST out of
# every selector, so the other cases of their suites still run (Boost.Test's
# disabling filter --run_test=!<case path> next to each selector; it applies
# after the selector and disables nothing outside it). One test case path per
# line (suite/case, suite/inner_suite/case); "#" starts a comment, blank lines
# are ignored. Every entry must name a test case of BIN (--list_content):
# otherwise the run fails before any selector runs, so an entry cannot outlive
# its test case unnoticed. A case of a suite that is off by default cannot be
# listed; list the case that starts it. A selector that is a test unit path
# (suite, suite/case) and of whose test cases the list leaves none, or without
# selectors such a suite, fails the run the same way, with a message naming
# it and the cases. A selector that runs no test case at all (Boost.Test's
# setup error, e.g. a filter such as suite/* of whose cases the list leaves
# none) fails with that reason on its FAIL line.
#
# Runs under bash 3.2 (macOS's /bin/bash), except --exclude-cases, which
# needs bash 4 or newer and refuses to start under an older bash.
set -euo pipefail

exclude_list=""
if [[ "${1:-}" == --exclude-cases ]]; then
    [[ $# -ge 2 && -n "$2" ]] || { echo "$0: --exclude-cases needs a file" >&2; exit 2; }
    (( BASH_VERSINFO[0] >= 4 )) || { echo "$0: --exclude-cases needs bash 4 or newer" >&2; exit 2; }
    exclude_list="$2"
    shift 2
fi
bin="${1:?test binary required}" logdir="${2:?log dir required}" jobs="${3:?job count required}"
shift 3
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || { echo "$0: job count must be a positive integer" >&2; exit 2; }
excluded=()
if [[ -n "$exclude_list" ]]; then
    [[ -f "$exclude_list" && -r "$exclude_list" ]] ||
        { echo "$0: cannot read the list of test cases to leave out: $exclude_list" >&2; exit 2; }
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -n "$line" ]] || continue
        # Names only: no Boost filter syntax (wildcards, lists, labels).
        if [[ ! "$line" =~ ^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)+$ ]]; then
            echo "$exclude_list: '$line' is not a test case path (suite/case)" >&2
            exit 1
        fi
        excluded+=("$line")
    done < "$exclude_list"
fi
# Boost.Test reads its settings from BOOST_TEST_* variables too, and some of
# them override the options (BOOST_TEST_OUTPUT_FORMAT overrides
# --report_format in Boost 1.92), so none of them may reach BIN.
while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^BOOST_TEST_' || true)
export TEST_BITCOIN_PROGRAM="$bin"
if [[ $# -eq 0 || ${#excluded[@]} -gt 0 ]]; then
    # A failed or empty listing must never be reported as a pass, since suites
    # would be silently skipped.
    if ! content=$("$bin" --list_content 2>&1); then
        echo "'$bin --list_content' failed:" >&2
        echo "$content" >&2
        exit 1
    fi
fi
disablers=""
if [[ ${#excluded[@]} -gt 0 ]]; then
    # The test case paths of the listing: four spaces of indentation per
    # level, then the name, "*" if enabled by default and the description,
    # if any. A unit is a test case when the next unit is not inside it.
    declare -A is_case=() is_off=()
    re='^(( {4})*)([A-Za-z0-9_]+)([* ]?)(: .*)?$'
    path=() prev="" prev_depth=-1
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        depth=$(( ${#BASH_REMATCH[1]} / 4 ))
        if (( depth <= prev_depth )); then is_case[$prev]=1; fi
        path[depth]="${BASH_REMATCH[3]}"
        prev="${path[0]}"
        for (( i = 1; i <= depth; i++ )); do prev+="/${path[i]}"; done
        [[ "${BASH_REMATCH[4]}" == "*" ]] || is_off[$prev]=1
        prev_depth=$depth
    done <<< "$content"
    if (( prev_depth >= 0 )); then is_case[$prev]=1; fi
    missing=0
    for case in "${excluded[@]}"; do
        if [[ -z "${is_case[$case]:-}" ]]; then
            echo "$exclude_list: '$case' is not a test case of $bin" >&2
            missing=1
        fi
        disablers+=" --run_test=!$case"
    done
    [[ $missing -eq 0 ]] || exit 1
    for case in "${excluded[@]}"; do
        if [[ -n "${is_off[${case%/*}]:-}" ]]; then
            echo "$exclude_list: '$case' cannot be listed: the suite '${case%/*}' is off by default; list the case that starts it" >&2
            missing=1
        fi
    done
    [[ $missing -eq 0 ]] || exit 1
    echo "Left out of every selector ($exclude_list): ${excluded[*]}"
    # Per test unit (every prefix of a test case path): its test cases, and
    # how many of them the list leaves out.
    declare -A total=() left=() is_excluded=()
    for case in "${excluded[@]}"; do is_excluded[$case]=1; done
    for case in "${!is_case[@]}"; do
        unit=""
        IFS=/ read -ra parts <<< "$case"
        for part in "${parts[@]}"; do
            unit+="${unit:+/}$part"
            total[$unit]=$(( ${total[$unit]:-0} + 1 ))
            [[ -z "${is_excluded[$case]:-}" ]] || left[$unit]=$(( ${left[$unit]:-0} + 1 ))
        done
    done
fi
if [[ $# -gt 0 ]]; then
    suites=("$@")
else
    # Suites that are off by default because a case of another suite starts
    # them: "<suite> <the suite that starts it>".
    STARTED_SUITES=("initial_download_cases initial_download_tests")
    # A line of the listing: four spaces per level, the name, "*" if the unit
    # is on by default or a space, and ": " with the description, if any.
    re='^(( {4})*)([A-Za-z0-9_]+(<.*>)?)([* ])(: .*)?$'
    listing="'$bin --list_content'"
    listed=() started=() bad=0 off_depth=-1
    while IFS= read -r line; do
        if [[ ! "$line" =~ $re ]]; then
            echo "$0: cannot read this line of $listing: '$line'" >&2
            bad=1
            continue
        fi
        depth=$(( ${#BASH_REMATCH[1]} / 4 )) name="${BASH_REMATCH[3]}" flag="${BASH_REMATCH[5]}"
        # The units inside one that is off are off too.
        if (( off_depth >= 0 && depth > off_depth )); then continue; fi
        off_depth=-1
        if [[ "$flag" == "*" ]]; then
            if (( depth == 0 )); then listed+=("$name"); fi
            continue
        fi
        off_depth=$depth
        for s in "${STARTED_SUITES[@]}"; do
            if (( depth == 0 )) && [[ "$name" == "${s% *}" ]]; then started+=("$s"); continue 2; fi
        done
        echo "$0: off by default in $listing, so it would not run; see src/test/README.md: '$line'" >&2
        bad=1
    done <<< "$content"
    for s in ${started[@]+"${started[@]}"}; do
        [[ " ${listed[*]-} " != *" ${s#* } "* ]] || continue
        echo "$0: '${s% *}' is off by default in $listing, and '${s#* }', which starts it, is not on" >&2
        bad=1
    done
    if [[ ${#listed[@]} -eq 0 ]]; then
        echo "No unit test suites found; $listing failed?" >&2
        bad=1
    fi
    [[ $bad -eq 0 ]] || exit 1
    # Start the slowest suites first, so they don't finish last on their own.
    slow=(transaction_tests coins_tests)
    suites=()
    for s in "${slow[@]}"; do
        for t in "${listed[@]}"; do if [[ $t == "$s" ]]; then suites+=("$t"); fi; done
    done
    for t in "${listed[@]}"; do
        if [[ " ${slow[*]} " != *" $t "* ]]; then suites+=("$t"); fi
    done
fi

# A selector that is a test unit path, of whose test cases the list leaves
# none, would only fail with Boost.Test's setup error: say why before any
# selector runs.
if [[ ${#excluded[@]} -gt 0 ]]; then
    bad=0
    for s in "${suites[@]}"; do
        [[ "$s" =~ ^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$ && ${total[$s]:-0} -gt 0 &&
           ${left[$s]:-0} -eq ${total[$s]} ]] || continue
        names=""
        for case in "${excluded[@]}"; do [[ "$case" != "$s" && "$case" != "$s"/* ]] || names+=" $case"; done
        echo "$exclude_list: leaves no test case of '$s' to run (left out:$names)" >&2
        bad=1
    done
    [[ $bad -eq 0 ]] || exit 1
fi

tmproot="${TMPDIR:-/tmp}/unit-suites.$$"
rm -rf "$logdir"; mkdir -p "$logdir" "$tmproot"
trap 'rm -rf "$tmproot"' EXIT
export bin logdir tmproot disablers
# Each selector is passed to bash as "$2", never pasted into the script, so
# Boost filters such as suite/case, suite/* or !suite reach --run_test as is.
# Log and temp dir names are the selector's index plus its characters that
# are safe in file names, so different selectors never share them. The
# disabling filters follow the selector; they are names only, so splitting
# them on spaces is safe.
for i in "${!suites[@]}"; do printf '%s\0%s\0' "$i" "${suites[$i]}"; done |
    xargs -0 -P "$jobs" -n 2 bash -c '
        name="$1-$(printf "%s" "$2" | tr -c "A-Za-z0-9_.-" "_")"
        dir="$tmproot/$name"; mkdir -p "$dir"
        log="$logdir/$name.log"
        read -ra skip <<< "$disablers"
        # The report and colour options fix the form of the summary checked
        # below: one plain-text line in the log.
        if ! TMPDIR="$dir" "$bin" --run_test="$2" "${skip[@]}" --log_level=test_suite \
                --report_level=confirm --report_format=HRF --report_sink=stderr \
                --color_output=no >"$log" 2>&1; then
            # Boost.Test found no test case to run in the selection.
            if grep -q "^Test setup error: no test cases matching filter" "$log"; then
                echo "FAIL $2 (no test case to run${disablers:+ once the list is applied})"
            else
                echo "FAIL $2"
            fi
        elif grep -qx "\*\*\* No errors detected" "$log"; then
            echo "PASS $2"
        else
            # Exit status 0 without the summary: the process ended before
            # Boost.Test finished, so not every test case ran.
            echo "FAIL $2 (no test report)"
        fi
        rm -rf "$dir"' _ | sort -k2 | tee "$logdir/summary.txt"
failed=$(grep -c '^FAIL' "$logdir/summary.txt" || true)
echo "$(grep -c '^PASS' "$logdir/summary.txt") passed, $failed failed (logs: $logdir)"
[[ "$failed" -eq 0 ]]
