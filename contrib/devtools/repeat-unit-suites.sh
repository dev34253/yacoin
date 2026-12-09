#!/usr/bin/env bash
# Repeats unit test suites of ThreadSanitizer builds of test_bitcoin; of the
# test runs it prints only counts and the names of failing suites; used by
# .github/workflows/tsan-repeat.yml. Test output goes to /dev/null or stays in
# files that are not printed.
#
# Usage:
#   repeat-unit-suites.sh cpu
#       Prints the CPU and kernel of this machine, one "cpu: <field>: <value>"
#       line each.
#   repeat-unit-suites.sh mode-summary OUTPUT STATUS [FAILED]
#       OUTPUT holds the output of the unit-tests-tsan mode of the
#       yacoin-build image (ci/containers/entrypoint.sh), which exited with
#       STATUS. Prints "unit-tests-tsan: <n> passed, <m> failed", one
#       "unit-tests-tsan: FAIL <suite>" line per failing suite and the mode's
#       check of configure's answers as "unit-tests-tsan: guard: ok",
#       "unit-tests-tsan: guard: <log> '<check>' <answer>" (<answer> is
#       "missing" for a missing log) or "unit-tests-tsan: guard: none" (no
#       such line in OUTPUT), and writes the failing suites' names to the
#       file FAILED; failing suites are no error. Without the mode's summary
#       line (it stopped before or while starting the suites), prints the
#       guard line and the end of the output after it and before the suites,
#       and fails.
#   repeat-unit-suites.sh build-summary LABEL OUTPUT STATUS
#       Prints "build LABEL: done" for STATUS 0; otherwise the end of OUTPUT,
#       and fails.
#   repeat-unit-suites.sh build
#       In a yacoin-build image (as its entrypoint, with the tree at /src):
#       builds test_bitcoin as the unit-tests-tsan mode does, with the
#       image's compiler: depends without Qt into the mode's prefix, the
#       mode's configure arguments in /src/build/docker-<image>/unit-tests-tsan
#       with address randomisation off (setarch -R; the container needs
#       --security-opt seccomp=unconfined), make -C src test/test_bitcoin.
#   repeat-unit-suites.sh repeat LABEL BIN RUNS STATUS_DIR SUITE...
#       In a yacoin-build image with the tree at /src: runs each SUITE of BIN
#       RUNS times, one run after the other, as the unit-tests-tsan mode runs
#       a suite (run-unit-suites.sh's options, the mode's TSAN_OPTIONS, a
#       TMPDIR of its own, address randomisation off with setarch -R, which
#       is checked in every run). Prints
#       "repeat LABEL <suite> runs=<RUNS> failed=<runs with a non-zero exit status>"
#       per suite and writes the exit statuses, one per line, to
#       STATUS_DIR/exit-status-LABEL-<suite>.txt. Without BIN, prints
#       "repeat LABEL <suite> no binary" per suite.
set -euo pipefail

SRC="${SRC_DIR:-/src}"

die() { echo "error: $*" >&2; exit 1; }

cpu() {
    local out key value line
    out=$(LC_ALL=C lscpu 2>/dev/null) || out=""
    for key in "Model name" "CPU family" "Model" "Stepping" "CPU(s)" "Hypervisor vendor" "Flags"; do
        value=$(awk -v key="$key" '{
                    i = index($0, ":"); if (i == 0) next
                    name = substr($0, 1, i - 1); sub(/^[ \t]+/, "", name); sub(/[ \t]+$/, "", name)
                    if (name != key) next
                    value = substr($0, i + 1); sub(/^[ \t]+/, "", value); sub(/[ \t]+$/, "", value)
                    print value; exit
                }' <<< "$out")
        echo "cpu: $key: ${value:-none}"
    done
    line=$(grep -m1 '^microcode' /proc/cpuinfo 2>/dev/null) || line=""
    value="${line#*:}"
    value="${value#"${value%%[![:space:]]*}"}"
    echo "cpu: microcode: ${value:-none}"
    echo "cpu: kernel: $(uname -r)"
}

# tail_before_suites <file>: the last 40 lines of <file> before the first line
# run-unit-suites.sh prints once it starts on the suites, and after the
# mode's line on configure's answers, if any.
tail_before_suites() {
    awk '/^(PASS|FAIL) |^No unit test suites found|^Left out of every selector|^'"'"'.*'"'"' failed:$/ { exit }
         /^== configure answers: ok ==$|^error: configure answered |^error: .* is missing$/ { n = 0; next }
         { buf[n % 40] = $0; n++ }
         END { for (i = (n > 40 ? n - 40 : 0); i < n; i++) print buf[i % 40] }' "$1"
}

# guard_line <file>: the mode's check of configure's answers, from its line
# in <file>.
guard_line() {
    local line
    line=$(awk '/^== configure answers: ok ==$|^error: configure answered |^error: .* is missing$/ { l = $0 } END { print l }' "$1")
    if [[ "$line" == "== configure answers: ok ==" ]]; then
        echo "unit-tests-tsan: guard: ok"
    elif [[ "$line" =~ ^error:\ configure\ answered\ \'(.*)\'\ with\ \'(.*)\'\ in\ (.*)\ \(want\ \'.*\'\)$ ]]; then
        echo "unit-tests-tsan: guard: ${BASH_REMATCH[3]} '${BASH_REMATCH[1]}' ${BASH_REMATCH[2]}"
    elif [[ "$line" =~ ^error:\ (.*)\ is\ missing$ ]]; then
        echo "unit-tests-tsan: guard: ${BASH_REMATCH[1]} missing"
    else
        echo "unit-tests-tsan: guard: none"
    fi
}

mode_summary() {
    local file="$1" status="$2" failed_file="${3:-}" summary fails failed line
    [[ -f "$file" ]] || die "no output file $file"
    [[ "$status" =~ ^[0-9]+$ ]] || die "exit status must be a number, not '$status'"
    summary=$(awk '/^[0-9]+ passed, [0-9]+ failed \(logs: [^)]*\)$/ { s = $0 } END { print s }' "$file")
    if [[ -z "$summary" ]]; then
        guard_line "$file"
        echo "unit-tests-tsan: no summary line (exit status $status); the end of the output before the suites:"
        tail_before_suites "$file"
        return 1
    fi
    echo "unit-tests-tsan: ${summary% (logs: *}"
    guard_line "$file"
    fails=$(awk '/^FAIL [A-Za-z0-9_]+( \(.*\))?$/' "$file")
    [[ -z "$failed_file" ]] || : > "$failed_file"
    if [[ -n "$fails" ]]; then
        while IFS= read -r line; do
            echo "unit-tests-tsan: $line"
            line="${line#FAIL }"
            [[ -z "$failed_file" ]] || echo "${line%% *}" >> "$failed_file"
        done <<< "$fails"
    fi
    failed="${summary#* passed, }"
    failed="${failed%% failed*}"
    # The mode fails exactly when a suite fails.
    if { (( status == 0 )) && (( failed != 0 )); } || { (( status != 0 )) && (( failed == 0 )); }; then
        echo "unit-tests-tsan: exit status $status"
        return 1
    fi
    return 0
}

build_summary() {
    local label="$1" file="$2" status="$3"
    [[ -f "$file" ]] || die "no output file $file"
    if [[ "$status" == 0 ]]; then
        echo "build $label: done"
        return 0
    fi
    echo "build $label: exit status $status; the end of the output:"
    tail -n 40 "$file"
    return 1
}

# The build of the unit-tests-tsan mode of ci/containers/entrypoint.sh, with
# the compiler of the image this runs in.
build() {
    local image="${YACOIN_BUILD_IMAGE:?not in a yacoin-build image}" host=x86_64-pc-linux-gnu jobs prefix salt
    local builddir san safe_dirs version
    jobs="${JOBS:-$(nproc)}"
    cd "$SRC"
    echo "== $image: test_bitcoin under ThreadSanitizer with $jobs jobs =="
    version=$(g++ --version)
    echo "${version%%$'\n'*}"
    [[ ! -f "$SRC/config.status" ]] || die "$SRC was configured in place"
    # For genbuild.sh, which runs git on the mounted tree.
    safe_dirs=$(git config --global --get-all safe.directory 2>/dev/null) || safe_dirs=""
    grep -qx "$SRC" <<< "$safe_dirs" || git config --global --add safe.directory "$SRC"
    prefix="$SRC/build/docker-$image/depends"
    salt="prefix:$prefix"
    env -u CONFIG_SITE make -C depends -j"$jobs" HOST="$host" BASE_CACHE="$SRC/build/docker-$image/depends-built" \
        NO_QT=1 x86_64_linux_prefix="$prefix" HOST_ID_SALT="$salt" BUILD_ID_SALT="$salt"
    ./autogen.sh
    export CONFIG_SITE="$prefix/share/config.site"
    builddir="$SRC/build/docker-$image/unit-tests-tsan"
    rm -rf "$builddir"; mkdir -p "$builddir"
    san="-fsanitize=thread -fno-omit-frame-pointer"
    (cd "$builddir" && setarch "$(uname -m)" -R "$SRC/configure" --without-gui --disable-man --enable-ccache \
        "CXXFLAGS=-O1 -g $san" "CFLAGS=-O1 -g $san" "LDFLAGS=-fsanitize=thread")
    make -C "$builddir/src" -j"$jobs" test/test_bitcoin
    [[ -x "$builddir/src/test/test_bitcoin" ]] || die "the build made no $builddir/src/test/test_bitcoin"
}

repeat() {
    local label="$1" bin="$2" runs="$3" statusdir="$4" suite i status failed dir tmproot personality statuses
    shift 4
    (( $# > 0 )) || die "repeat needs at least one suite"
    [[ "$runs" =~ ^[1-9][0-9]*$ ]] || die "RUNS must be a positive integer, not '$runs'"
    [[ "$label" =~ ^[A-Za-z0-9_.-]+$ ]] || die "LABEL must be a plain name, not '$label'"
    if [[ ! -f "$bin" ]]; then
        for suite in "$@"; do echo "repeat $label $suite no binary"; done
        return 0
    fi
    [[ -x "$bin" ]] || die "$bin is not executable"
    local suppressions="$SRC/test/sanitizer_suppressions/tsan"
    [[ -f "$suppressions" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/tsan"
    export TSAN_OPTIONS="suppressions=$suppressions:halt_on_error=0:second_deadlock_stack=1"
    # As run-unit-suites.sh: Boost.Test's settings come only from the options.
    while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^BOOST_TEST_' || true)
    mkdir -p "$statusdir"
    tmproot="$SRC/build/repeat-tmp.$$"
    for suite in "$@"; do
        [[ "$suite" =~ ^[A-Za-z0-9_]+$ ]] || die "a suite is a plain name, not '$suite'"
        failed=0 statuses=()
        for (( i = 1; i <= runs; i++ )); do
            dir="$tmproot/$label-$suite"
            rm -rf "$tmproot"; mkdir -p "$dir"
            status=0
            # The run's own personality, read by the process that then
            # becomes test_bitcoin. The group's redirection also takes the
            # shell's own message about a run that a signal ended.
            # shellcheck disable=SC2016 # expanded by the inner bash
            {
                TMPDIR="$dir" setarch "$(uname -m)" -R bash -c \
                    'read -r p < /proc/self/personality && printf "%s\n" "$p" > "$1" && shift && exec "$@"' _ \
                    "$tmproot/personality" "$bin" --run_test="$suite" --log_level=test_suite \
                    --report_level=confirm --report_format=HRF --report_sink=stderr --color_output=no
            } > /dev/null 2>&1 || status=$?
            personality=$(cat "$tmproot/personality" 2>/dev/null) || personality=""
            if ! [[ "$personality" =~ ^[0-9a-f]+$ ]] || (( (16#$personality & 16#0040000) == 0 )); then
                rm -rf "$tmproot"
                die "run $i of $label $suite: address randomisation was not off (personality '${personality:-unread}'); the container needs --security-opt seccomp=unconfined"
            fi
            statuses+=("$status")
            (( status == 0 )) || failed=$(( failed + 1 ))
        done
        rm -rf "$tmproot"
        printf '%s\n' "${statuses[@]}" > "$statusdir/exit-status-$label-$suite.txt"
        echo "repeat $label $suite runs=$runs failed=$failed"
    done
}

command="${1:-}"
(( $# == 0 )) || shift
case "$command" in
    cpu) (( $# == 0 )) || die "usage: $0 cpu"; cpu ;;
    mode-summary) (( $# == 2 || $# == 3 )) || die "usage: $0 mode-summary OUTPUT STATUS [FAILED]"; mode_summary "$@" ;;
    build-summary) (( $# == 3 )) || die "usage: $0 build-summary LABEL OUTPUT STATUS"; build_summary "$@" ;;
    build) (( $# == 0 )) || die "usage: $0 build"; build ;;
    repeat) (( $# >= 5 )) || die "usage: $0 repeat LABEL BIN RUNS STATUS_DIR SUITE..."; repeat "$@" ;;
    *) die "usage: $0 cpu|mode-summary|build-summary|build|repeat ..." ;;
esac
