#!/bin/bash
# Entrypoint of the Linux yacoin-build images.
#
# Usage (the YaCoin source tree is mounted at /src):
#   docker run -v <yacoin>:/src [-v <cache>:/cache] [-e JOBS=n] IMAGE [MODE]
#
# Modes:
#   build             release build (default): depends, configure, make, the
#                     symbol and security checks of the programs (make -C src
#                     check-symbols, make -C src check-security; a failure
#                     stops the mode), make install into /src/release-root.
#                     Ubuntu 22.04 image only
#   build-low-difficulty
#                     the release build with --enable-low-difficulty-for-development,
#                     then all unit test suites of its test_bitcoin in parallel
#                     (logs in /src/build/docker-<image>/build-low-difficulty/
#                     unit-test-logs, recreated on every run), then the
#                     functional test scripts listed in
#                     test/functional/regtest-excluded-scripts on that build,
#                     FTEST_JOBS in parallel (test_runner.py --include-file;
#                     data and logs in /src/build/docker-<image>/
#                     build-low-difficulty/test/tmp, recreated on every run).
#                     Ubuntu 22.04 image only
#   build-arm64       the release build for arm64 (aarch64-linux-gnu) without
#                     the GUI (depends with NO_QT=1, configure --without-gui),
#                     then the file type of yacoind and yacoin-cli in
#                     /src/release-root/bin (the mode stops unless both are
#                     arm64 programs), then all unit test suites of its
#                     test_bitcoin in parallel (logs in /src/build/docker-<image>/
#                     build-arm64/unit-test-logs, recreated on every run).
#                     Ubuntu 22.04 arm64 image only, on an arm64 machine; that
#                     image runs no other mode
#   build-arm64-cross build-arm64 on an x86_64 machine: depends, configure and
#                     make with the image's cross compiler for
#                     aarch64-linux-gnu, the checks, make install and the file
#                     types as there, then all unit test suites of its
#                     test_bitcoin in parallel under
#                     qemu-aarch64 -L /usr/aarch64-linux-gnu, through the
#                     script
#                     /src/build/docker-<image>/build-arm64-cross/test_bitcoin-qemu
#                     (logs in
#                     /src/build/docker-<image>/build-arm64-cross/unit-test-logs,
#                     recreated on every run). Stops before depends without
#                     aarch64-linux-gnu-gcc, aarch64-linux-gnu-g++ or
#                     qemu-aarch64. Ubuntu 22.04 cross-arm64 image only, on an
#                     x86_64 machine; that image runs no other mode
#   unit-tests        build test_bitcoin and bench_yacoin (mainnet consensus,
#                     --enable-bench), run all unit test suites in parallel,
#                     then print the CPU model and run every benchmark once in
#                     its short mode (bench_yacoin -time=0.01)
#   no-wallet         unit-tests with --disable-wallet, also building yacoind
#                     and yacoin-cli; then prints the -version line and the
#                     option groups of -help and runs the functional test
#                     scripts feature_help.py and rpc_help.py on this build
#                     (test_runner.py --chain=regtest)
#   unit-tests-asan   unit-tests under AddressSanitizer, LeakSanitizer and
#                     UBSan (the sanitizer flags of dev.sh's asan variant,
#                     with -g1 instead of -g), with the LeakSanitizer
#                     suppressions of test/sanitizer_suppressions/lsan; any
#                     report fails its suite. SANITIZE=address builds with
#                     AddressSanitizer and LeakSanitizer only,
#                     SANITIZE=undefined with UBSan only; unset, with both.
#                     The test cases listed in
#                     test/sanitizer_suppressions/asan-excluded-cases are
#                     left out, with each choice. Debian 13 image only
#   unit-tests-tsan   unit-tests under ThreadSanitizer, with the suppressions
#                     of test/sanitizer_suppressions/tsan; any report fails
#                     its suite. configure and the suites run with address
#                     randomisation off (setarch -R), which needs the
#                     container started with --security-opt
#                     seccomp=unconfined (run.sh and the CI job do); the mode
#                     stops after configure when the config.log of the build
#                     or of a sub-configure (src/secp256k1, src/univalue)
#                     does not hold a native build's answers on cross
#                     compiling, byte order or the native compiler. Debian 13
#                     image only
#   fuzz-corpus       build the libFuzzer binary src/test/fuzz/fuzz with clang
#                     (--enable-fuzz) under AddressSanitizer, LeakSanitizer
#                     and UBSan, then run every input of the corpus in
#                     test/fuzz/corpus/<target>/ once through its target
#                     (contrib/devtools/run-fuzz-corpus.py, logs in
#                     /src/build/docker-<image>/fuzz-corpus/fuzz-corpus-logs);
#                     any report fails the mode. Debian 13 image only
#   functional-tests  mainnet consensus build, then the functional test
#                     scripts, the extended ones too, FTEST_JOBS in parallel,
#                     on regtest (test_runner.py --chain=regtest) but those
#                     listed in test/functional/regtest-excluded-scripts
#                     (build-low-difficulty runs them); with FTEST_SHARD=K/N
#                     only shard K of N of them (test_runner.py --shard)
#   functional-tests-asan
#                     functional-tests under AddressSanitizer, LeakSanitizer
#                     and UBSan (the flags and runtime options of
#                     unit-tests-asan with both sanitizers; FTEST_SHARD as in
#                     functional-tests); every process a script starts writes
#                     its reports to <builddir>/sanitizer-logs/<script's test
#                     directory>.<executable>.<pid>. A script with a report
#                     fails, and any report fails the mode, whatever the
#                     scripts' outcome; the reports are printed at the end.
#                     The scripts listed in
#                     test/sanitizer_suppressions/asan-excluded-scripts are
#                     left out, as well as those functional-tests leaves out.
#                     Debian 13 image only
#   cov-unit          coverage build (--enable-lcov, -O0) and "make cov-unit";
#                     needs lcov 2.6 or newer (the Debian 13 and Ubuntu 22.04
#                     images have it)
#   cov-functional    the same coverage build and "make cov-functional"
#                     (the scripts of functional-tests but the extended ones,
#                     FTEST_JOBS in parallel; with FTEST_SHARD=K/N only shard
#                     K of N of them); needs lcov 2.6 or newer
#   warnings          build the default targets with -O1 -g and configure's
#                     warning flags (C files are compiled without configure's
#                     warning flags), the output in <builddir>/build.log (make
#                     --output-sync), then contrib/devtools/warning-count.py
#                     on it with contrib/devtools/warning-counts.json: fails
#                     when a class of warnings has more unique locations than
#                     recorded, or none recorded (Markdown tables in
#                     <builddir>/warning-count.md). It stops before the build
#                     when make's compile line of src/init.cpp lacks -Wall or
#                     -Wextra. Ubuntu 22.04 image only
#   unit-tests-gcc15  depends with Qt, built with the image's gcc 15 into
#                     /src/build/docker-<image>/depends-unit-tests-gcc15,
#                     configure with the release build's configure options
#                     (--enable-reduce-exports LDFLAGS=-static-libstdc++),
#                     --enable-ccache and --with-gui=qt5; prints the first
#                     --version line of the C and C++ compiler of depends and
#                     of configure and stops unless each is gcc 15; builds
#                     yacoind, yacoin-cli, test_bitcoin and yacoin-qt, then
#                     runs all unit test suites in parallel. Ubuntu 26.04
#                     image only, which runs no other mode
#   unit-tests-clang19
#                     unit-tests-gcc15 with the image's clang 19 (depends
#                     with NO_QT=1, configure with --without-gui, no
#                     yacoin-qt); stops unless each compiler is clang 19.
#                     Debian 13 image only
#   compdb            configure as unit-tests does (no --enable-werror), then
#                     build the default targets under bear, which records each
#                     compile command of that make (not of depends, configure) in
#                     <builddir>/compile_commands.json; after make succeeded
#                     that file replaces /src/compile_commands.json, and the
#                     number of its entries is printed. A failed make fails
#                     the mode and a make that compiled nothing stops it;
#                     either leaves /src/compile_commands.json as it was.
#                     Debian 13 image only
#   static-analysis   configure as unit-tests does, build the default targets
#                     under bear (bounded to 1800 s) into
#                     <builddir>/compile_commands.json (not
#                     /src/compile_commands.json), write the databases of
#                     contrib/devtools/static-analysis.py (the files under
#                     src/ but the vendored ones) and print their number of
#                     entries, then run clang-tidy-19 with .clang-tidy and
#                     cppcheck with the script's options over them, the
#                     reports and exit statuses in <builddir>/reports; of the
#                     reports it prints only the script's count lines (one
#                     per check, a "failed" line per tool that failed, a
#                     total). The two tools share one bound,
#                     STATIC_ANALYSIS_TIMEOUT seconds (at most 9 digits,
#                     default 2400); a tool that reaches it, or that has no
#                     time left to start, counts as failed. The mode exits 0
#                     whatever the tools find or do; a failed build fails it.
#                     Debian 13 image only
#
# Every mode but compdb and warnings configures with --enable-werror (compiler
# warnings are errors), and every mode but compdb passes depends' include
# directories as system headers.
#
# The host is the machine's: an x86_64 machine builds for
# x86_64-pc-linux-gnu, an aarch64 machine for aarch64-linux-gnu, and any other
# machine is refused; build-arm64-cross builds for aarch64-linux-gnu on an
# x86_64 machine.
#
# The test modes build out of tree in /src/build/docker-<image>/<mode>, which
# is recreated on every run. If a cache dir is mounted at /cache, depends
# packages, depends sources and ccache data are kept there between runs, per
# image (only one container per image should use the cache at a time).
#
# Environment: JOBS (default: number of CPUs), BUILDVERSION (passed through
# to the version string), FTEST_JOBS (functional-tests, functional-tests-asan,
# cov-functional, build-low-difficulty: functional test scripts in parallel,
# default 4: the CI runners' vCPUs and the number the run times were measured
# with; a fixed default, so a local run schedules the scripts as CI does
# whatever its CPU count), FTEST_SHARD (functional-tests,
# functional-tests-asan, cov-functional: K/N runs shard K of N of the scripts;
# unset: all), SANITIZE (unit-tests-asan: address or undefined; unset: both),
# STATIC_ANALYSIS_TIMEOUT (static-analysis: the bound of its two tools in
# seconds, at most 9 digits, default 2400).
# SRC_DIR and CACHE_DIR override /src and /cache.
set -euo pipefail

MODE="${1:-build}"
SRC="${SRC_DIR:-/src}"
CACHE="${CACHE_DIR:-/cache}"
IMAGE="${YACOIN_BUILD_IMAGE:-unknown}"
# unit-tests: the time per benchmark of its short run, in seconds; runs
# each benchmark once or a few times
BENCH_TIME=0.01

die() { echo "error: $*" >&2; exit 1; }

# check_configure_answers <build dir>: stops the mode unless the config.log
# of the build and of its two sub-configures hold the answers of a native
# build: not cross compiling, not big-endian, and a working native compiler
# for src/secp256k1 (when it checks for one). Each answer is the first
# "configure:<n>: result: " line after the check's "configure:<n>: checking"
# line. configure's test programs are linked with the build's sanitizer; when
# they fail to start, configure's answers can differ from run to run.
check_configure_answers() {
    local dir="$1" log check want required got
    while IFS='|' read -r log check want required; do
        [[ -f "$dir/$log" ]] || die "${dir#"$SRC/"}/$log is missing"
        got=$(awk -v check="$check" '
            !found && /^configure:[0-9]+: checking / {
                line = $0; sub(/^configure:[0-9]+: checking /, "", line)
                if (index(line, check) == 1) found = 1
                next
            }
            found && /^configure:[0-9]+: result: / { sub(/^configure:[0-9]+: result: /, ""); print; exit }' "$dir/$log")
        [[ -n "$got" || "$required" == required ]] || continue
        [[ "$got" == "$want" ]] ||
            die "configure answered '$check' with '${got:-none}' in ${dir#"$SRC/"}/$log (want '$want')"
    done <<'EOF'
config.log|whether we are cross compiling|no|required
config.log|whether byte ordering is bigendian|no|required
src/secp256k1/config.log|whether we are cross compiling|no|required
src/secp256k1/config.log|native compiler|ok|optional
src/secp256k1/config.log|whether byte ordering is bigendian|no|required
src/univalue/config.log|whether we are cross compiling|no|required
EOF
    echo "== configure answers: ok =="
}

# CPUs available to this container: nproc, limited by a cgroup v2 CPU quota
# (docker run --cpus), which nproc doesn't see.
available_cpus() {
    local n quota="" period="" cpus
    n=$(nproc)
    if [[ -r /sys/fs/cgroup/cpu.max ]]; then                      # cgroup v2
        read -r quota period < /sys/fs/cgroup/cpu.max
        [[ "$quota" == max ]] && quota=""
    elif [[ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]]; then       # cgroup v1
        quota=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)
        period=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)
        (( quota > 0 )) || quota=""
    fi
    if [[ -n "$quota" && "$period" -gt 0 ]]; then
        cpus=$(( (quota + period - 1) / period ))
        if (( cpus >= 1 && cpus < n )); then n=$cpus; fi
    fi
    echo "$n"
}
JOBS="${JOBS:-$(available_cpus)}"

case "$MODE" in
    build|build-low-difficulty|unit-tests|no-wallet|unit-tests-asan|unit-tests-tsan|fuzz-corpus|functional-tests|functional-tests-asan|cov-unit|cov-functional|warnings|unit-tests-gcc15|unit-tests-clang19|compdb|static-analysis|build-arm64|build-arm64-cross) ;;
    *) echo "unknown mode '$MODE' (build, build-low-difficulty, unit-tests, no-wallet, unit-tests-asan, unit-tests-tsan, fuzz-corpus, functional-tests, functional-tests-asan, cov-unit, cov-functional, warnings, unit-tests-gcc15, unit-tests-clang19, compdb, static-analysis, build-arm64, build-arm64-cross)" >&2; exit 2 ;;
esac
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"
[[ "${FTEST_JOBS:-4}" =~ ^[1-9][0-9]*$ ]] || die "FTEST_JOBS must be a positive integer"
if [[ -n "${FTEST_SHARD:-}" ]]; then
    [[ "$FTEST_SHARD" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] && (( BASH_REMATCH[1] <= BASH_REMATCH[2] )) ||
        die "FTEST_SHARD must be K/N with 1 <= K <= N, not '$FTEST_SHARD'"
fi
# The host is the machine's; host_var is the start of depends' make variables
# for it (<host_var>_prefix).
machine=$(uname -m)
case "$machine" in
    x86_64) HOST_TRIPLET=x86_64-pc-linux-gnu host_var=x86_64_linux ;;
    aarch64) HOST_TRIPLET=aarch64-linux-gnu host_var=aarch64_linux ;;
    *) die "this machine ($machine) is neither x86_64 nor aarch64" ;;
esac
# build-arm64-cross builds for aarch64-linux-gnu on an x86_64 machine.
[[ "$MODE" != build-arm64-cross ]] || HOST_TRIPLET=aarch64-linux-gnu host_var=aarch64_linux

cd "$SRC"
echo "== yacoin-build ($IMAGE): $MODE in $SRC with $JOBS jobs =="

# The release build modes configure in the source tree and install into
# /src/release-root; the others build out of tree.
release=0
[[ "$MODE" != build && "$MODE" != build-low-difficulty && "$MODE" != build-arm64 && "$MODE" != build-arm64-cross ]] ||
    release=1
# The release builds for arm64 Linux (aarch64-linux-gnu), without the GUI.
arm64_release=0
[[ "$MODE" != build-arm64 && "$MODE" != build-arm64-cross ]] || arm64_release=1

# Checks before the long depends build.
# The release build modes run only in the Ubuntu 22.04 image, build-arm64
# only in the Ubuntu 22.04 arm64 image on an arm64 machine, build-arm64-cross
# only in the Ubuntu 22.04 cross-arm64 image on an x86_64 machine, with the
# cross compiler and qemu-aarch64 of that image.
if [[ "$MODE" == build-arm64 ]]; then
    [[ "$IMAGE" == ubuntu.22.04.arm64 ]] || die "build-arm64 runs only in the Ubuntu 22.04 arm64 image (this is $IMAGE)"
    [[ "$HOST_TRIPLET" == aarch64-linux-gnu ]] || die "build-arm64 runs only on an arm64 machine (this is $machine)"
elif [[ "$MODE" == build-arm64-cross ]]; then
    [[ "$IMAGE" == ubuntu.22.04.cross-arm64 ]] ||
        die "build-arm64-cross runs only in the Ubuntu 22.04 cross-arm64 image (this is $IMAGE)"
    [[ "$machine" == x86_64 ]] || die "build-arm64-cross runs only on an x86_64 machine (this is $machine)"
    for tool in aarch64-linux-gnu-gcc aarch64-linux-gnu-g++ qemu-aarch64; do
        command -v "$tool" > /dev/null || die "this image has no $tool"
    done
elif (( release )); then
    [[ "$IMAGE" == ubuntu.22.04 ]] ||
        die "$MODE runs only in the Ubuntu 22.04 image (this is $IMAGE): the release programs keep its glibc 2.35 floor"
fi
[[ "$IMAGE" != ubuntu.26.04 || "$MODE" == unit-tests-gcc15 ]] ||
    die "the Ubuntu 26.04 image runs only unit-tests-gcc15 (not $MODE)"
[[ "$IMAGE" != ubuntu.22.04.arm64 || "$MODE" == build-arm64 ]] ||
    die "the Ubuntu 22.04 arm64 image runs only build-arm64 (not $MODE)"
[[ "$IMAGE" != ubuntu.22.04.cross-arm64 || "$MODE" == build-arm64-cross ]] ||
    die "the Ubuntu 22.04 cross-arm64 image runs only build-arm64-cross (not $MODE)"
if (( ! release )); then
    # Out-of-tree configure refuses a source tree that was configured in place.
    [[ ! -f "$SRC/config.status" ]] ||
        die "$SRC was configured in place (e.g. by the build mode); run 'make distclean' in it first"
fi
compiler_mode=0
[[ "$MODE" != unit-tests-gcc15 && "$MODE" != unit-tests-clang19 ]] || compiler_mode=1
if [[ "$MODE" == unit-tests || "$MODE" == no-wallet || "$MODE" == unit-tests-asan || "$MODE" == unit-tests-tsan || "$MODE" == build-low-difficulty ]] ||
   (( arm64_release )) || (( compiler_mode )); then
    [[ -x contrib/devtools/run-unit-suites.sh ]] ||
        die "this YaCoin tree has no contrib/devtools/run-unit-suites.sh (needs master after PR #114)"
fi
# LeakSanitizer fails every run when its suppression file can't be read, and
# run-unit-suites.sh when its list of test cases to leave out can't.
lsan_suppressions="$SRC/test/sanitizer_suppressions/lsan"
asan_excluded_cases="$SRC/test/sanitizer_suppressions/asan-excluded-cases"
if [[ "$MODE" == unit-tests-asan ]]; then
    # The mode, its runtime options and the tests are verified with this
    # image's compiler (gcc 14) only.
    [[ "$IMAGE" == debian.13 ]] || die "unit-tests-asan runs only in the Debian 13 image (this is $IMAGE)"
    [[ -f "$lsan_suppressions" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/lsan"
    [[ -f "$asan_excluded_cases" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/asan-excluded-cases"
    [[ "${SANITIZE:-}" =~ ^(|address|undefined)$ ]] ||
        die "SANITIZE must be address, undefined or unset (both), not '$SANITIZE'"
fi
# test_runner.py fails after the build when it can't read its lists of
# scripts to leave out or to run; the modes check for them first. Without
# the options the runner would pass them on to every script, which would all
# fail on them after the build.
asan_excluded_scripts="$SRC/test/sanitizer_suppressions/asan-excluded-scripts"
regtest_excluded_scripts="$SRC/test/functional/regtest-excluded-scripts"
runner_options=()
case "$MODE" in
    functional-tests) runner_options=(--chain --exclude-file) ;;
    functional-tests-asan) runner_options=(--chain --exclude-file --sanitizer-logs) ;;
    build-low-difficulty) runner_options=(--include-file) ;;
    no-wallet) runner_options=(--chain) ;;
esac
if [[ "$MODE" == functional-tests-asan ]]; then
    [[ "$IMAGE" == debian.13 ]] || die "functional-tests-asan runs only in the Debian 13 image (this is $IMAGE)"
    [[ -f "$lsan_suppressions" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/lsan"
    [[ -f "$asan_excluded_scripts" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/asan-excluded-scripts"
fi
if (( ${#runner_options[@]} )); then
    [[ -f "$regtest_excluded_scripts" ]] || die "this YaCoin tree has no test/functional/regtest-excluded-scripts"
    runner_src=$(cat test/functional/test_runner.py 2>/dev/null) || runner_src=""
    for option in "${runner_options[@]}"; do
        grep -q -- "$option" <<< "$runner_src" ||
            die "this YaCoin tree's test/functional/test_runner.py has no $option option"
    done
fi
if [[ "$MODE" == cov-functional ]]; then
    [[ -f "$regtest_excluded_scripts" ]] || die "this YaCoin tree has no test/functional/regtest-excluded-scripts"
fi
# Without them the runner would pass --shard on to every script, and make
# would run every script in each shard.
if [[ -n "${FTEST_SHARD:-}" ]]; then
    case "$MODE" in
        functional-tests|functional-tests-asan)
            runner_src=$(cat test/functional/test_runner.py 2>/dev/null) || runner_src=""
            grep -q -- --shard <<< "$runner_src" ||
                die "this YaCoin tree's test/functional/test_runner.py has no --shard option (FTEST_SHARD)" ;;
        cov-functional)
            grep -q FTEST_SHARD Makefile.am ||
                die "this YaCoin tree's cov-functional target takes no FTEST_SHARD" ;;
    esac
fi
# ThreadSanitizer fails every run when its suppression file can't be read.
tsan_suppressions="$SRC/test/sanitizer_suppressions/tsan"
# The command prefix that turns address randomisation off (unit-tests-tsan).
aslr_off=()
if [[ "$MODE" == unit-tests-tsan ]]; then
    # The mode, its runtime options and the tests are verified with this
    # image's compiler (gcc 14) only.
    [[ "$IMAGE" == debian.13 ]] || die "unit-tests-tsan runs only in the Debian 13 image (this is $IMAGE)"
    [[ -f "$tsan_suppressions" ]] || die "this YaCoin tree has no test/sanitizer_suppressions/tsan"
    # gcc 14's ThreadSanitizer runtime stops at start under the address
    # randomisation of current kernels, so configure (whose test programs
    # are linked with it) and the suites run with it turned off for their
    # processes. Docker's default
    # seccomp filter refuses that. The personality is read back, since an
    # older setarch (util-linux 2.27) ignores the refusal.
    personality=$(setarch "$(uname -m)" -R cat /proc/self/personality 2>/dev/null) || personality=""
    [[ "$personality" =~ ^[0-9a-f]+$ ]] && (( (16#$personality & 16#0040000) != 0 )) ||
        die "unit-tests-tsan cannot turn address randomisation off (setarch -R); start the container with --security-opt seccomp=unconfined"
    aslr_off=(setarch "$(uname -m)" -R)
fi
# The fuzz binary is built with this image's clang 19 (its libFuzzer and
# sanitizer runtimes; llvm-symbolizer for the stack traces).
fuzz_corpus="$SRC/test/fuzz/corpus"
llvm_bin=/usr/lib/llvm-19/bin
if [[ "$MODE" == fuzz-corpus ]]; then
    [[ "$IMAGE" == debian.13 ]] || die "fuzz-corpus runs only in the Debian 13 image (this is $IMAGE)"
    [[ -x contrib/devtools/run-fuzz-corpus.py ]] || die "this YaCoin tree has no contrib/devtools/run-fuzz-corpus.py"
    [[ -d "$fuzz_corpus" ]] || die "this YaCoin tree has no fuzz corpus in test/fuzz/corpus"
    [[ -x "$llvm_bin/clang++" ]] || die "this image has no clang in $llvm_bin"
fi
# The compiler modes build depends and the programs with one compiler of the
# image: the C and C++ compiler depends gets, and the first line of --version
# each of them and of configure's CC and CXX must match.
if [[ "$MODE" == unit-tests-gcc15 ]]; then
    [[ "$IMAGE" == ubuntu.26.04 ]] || die "unit-tests-gcc15 runs only in the Ubuntu 26.04 image (this is $IMAGE)"
    compiler_name="gcc 15" compiler_re='^g(cc|\+\+) .* 15\.[0-9]+\.[0-9]+$'
    depends_cc="gcc -m64" depends_cxx="g++ -m64"
elif [[ "$MODE" == unit-tests-clang19 ]]; then
    [[ "$IMAGE" == debian.13 ]] || die "unit-tests-clang19 runs only in the Debian 13 image (this is $IMAGE)"
    [[ "$HOST_TRIPLET" == x86_64-pc-linux-gnu ]] ||
        die "unit-tests-clang19 builds only for x86_64-pc-linux-gnu (not $HOST_TRIPLET)"
    [[ -x "$llvm_bin/clang++" ]] || die "this image has no clang in $llvm_bin"
    # clang and clang++ for depends, configure and make.
    export PATH="$llvm_bin:$PATH"
    compiler_name="clang 19" compiler_re='^(Debian )?clang version 19\.'
    depends_cc="clang -m64" depends_cxx="clang++ -m64"
fi
# check_compiler <what> <command>: prints the first line of the command's
# --version and stops unless it is the mode's compiler.
check_compiler() {
    local what="$1" out line
    local -a cmd
    read -r -a cmd <<< "$2"
    out=$("${cmd[@]}" --version 2>&1) || die "$2 --version failed: ${out%%$'\n'*}"
    line=${out%%$'\n'*}
    echo "== $what ($2): $line =="
    [[ "$line" =~ $compiler_re ]] || die "the $what is not $compiler_name: $line"
}
if (( compiler_mode )); then
    check_compiler "depends C compiler" "$depends_cc"
    check_compiler "depends C++ compiler" "$depends_cxx"
fi
if [[ "$MODE" == cov-unit || "$MODE" == cov-functional ]]; then
    grep -q "^$MODE:" Makefile.am ||
        die "this YaCoin tree has no $MODE target"
    lcov_version=$(lcov --version 2>/dev/null) || lcov_version=""
    grep -Eq 'version (2\.([6-9]|[1-9][0-9])|[3-9]|[1-9][0-9])' <<< "$lcov_version" ||
        die "$MODE needs lcov 2.6 or newer; use the Debian 13 image"
fi
# The recorded warning counts are this image's compiler's (gcc 11). A
# malformed values file stops the mode before the build.
warning_counter=contrib/devtools/warning-count.py
warning_values=contrib/devtools/warning-counts.json
if [[ "$MODE" == warnings ]]; then
    [[ "$IMAGE" == ubuntu.22.04 ]] || die "warnings runs only in the Ubuntu 22.04 image (this is $IMAGE)"
    [[ -f "$warning_counter" ]] || die "this YaCoin tree has no $warning_counter"
    [[ -f "$warning_values" ]] || die "this YaCoin tree has no $warning_values"
    python3 -I -B "$warning_counter" --values "$warning_values" --check-values ||
        die "$warning_values is not a valid file of recorded warning counts"
fi

# compdb records the compile commands of its make with bear.
if [[ "$MODE" == compdb ]]; then
    [[ "$IMAGE" == debian.13 ]] || die "compdb runs only in the Debian 13 image (this is $IMAGE)"
    [[ -f autogen.sh ]] || die "this YaCoin tree has no autogen.sh"
    command -v bear > /dev/null || die "this image has no bear"
fi
# static-analysis runs clang-tidy and cppcheck over the compile commands of
# its make, with the tree's .clang-tidy, count script and cppcheck macro
# definitions. Its build has a bound of its own; the tools share
# STATIC_ANALYSIS_TIMEOUT seconds.
analysis_script=contrib/devtools/static-analysis.py
analysis_build_bound=1800
analysis_bound="${STATIC_ANALYSIS_TIMEOUT:-2400}"
if [[ "$MODE" == static-analysis ]]; then
    [[ "$IMAGE" == debian.13 ]] || die "static-analysis runs only in the Debian 13 image (this is $IMAGE)"
    [[ "$analysis_bound" =~ ^[0-9]{1,9}$ ]] ||
        die "STATIC_ANALYSIS_TIMEOUT must be a number of seconds of at most 9 digits, not '$analysis_bound'"
    for file in autogen.sh .clang-tidy "$analysis_script" contrib/devtools/cppcheck-boost.cfg; do
        [[ -f "$file" ]] || die "this YaCoin tree has no $file"
    done
    for tool in bear run-clang-tidy-19 clang-tidy-19 cppcheck; do
        command -v "$tool" > /dev/null || die "this image has no $tool"
    done
fi

# For genbuild.sh, which runs git on the mounted tree. The list is captured
# first, as grep -q at the end of a pipe under pipefail can read as no match.
safe_dirs=$(git config --global --get-all safe.directory 2>/dev/null) || safe_dirs=""
grep -qx "$SRC" <<< "$safe_dirs" ||
    git config --global --add safe.directory "$SRC"

# The release builds install depends into the tree's usual prefix. The test
# modes install a no-Qt depends into a prefix of their own, per image, so they
# never replace the release builds' depends in the tree, and the compiler
# modes into a prefix of their own per mode. (<host_var>_prefix, for example
# x86_64_linux_prefix, is the depends make variable for this host's install
# prefix; x86_64_linux_CC and x86_64_linux_CXX are those for the compilers of
# the compiler modes, which build for x86_64 only.)
depends_args=(-C depends -j"$JOBS" HOST="$HOST_TRIPLET")
# depends keeps one cached tarball per package and deletes the others when it
# caches a new one, so the release and test builds get separate cache dirs.
if (( release )); then
    DEPENDS_PREFIX="$SRC/depends/$HOST_TRIPLET"
    cache_kind=depends-built
    (( ! arm64_release )) || depends_args+=(NO_QT=1)
elif (( compiler_mode )); then
    # A prefix, salt and cache dir of the mode's own, and the mode's
    # compilers; unit-tests-clang19 without Qt.
    cache_kind="depends-built-$MODE"
    [[ -d "$CACHE" ]] || depends_args+=(BASE_CACHE="$SRC/build/docker-$IMAGE/$cache_kind")
    DEPENDS_PREFIX="$SRC/build/docker-$IMAGE/depends-$MODE"
    salt="prefix:$DEPENDS_PREFIX"
    depends_args+=(x86_64_linux_prefix="$DEPENDS_PREFIX" HOST_ID_SALT="$salt" BUILD_ID_SALT="$salt"
                   x86_64_linux_CC="$depends_cc" x86_64_linux_CXX="$depends_cxx")
    [[ "$MODE" != unit-tests-clang19 ]] || depends_args+=(NO_QT=1)
else
    cache_kind=depends-built-tests
    [[ -d "$CACHE" ]] || depends_args+=(BASE_CACHE="$SRC/build/docker-$IMAGE/depends-built")
    # A path component named "depends", so the coverage filter "*/depends/*"
    # removes these headers from reports.
    DEPENDS_PREFIX="$SRC/build/docker-$IMAGE/depends"
    # Built packages contain their install prefix (.la and .pc files), but
    # depends' package ids don't include it. A separate salt gives these
    # packages their own ids, and so their own cache entries and work dirs.
    salt="prefix:$DEPENDS_PREFIX"
    depends_args+=(NO_QT=1 "${host_var}_prefix=$DEPENDS_PREFIX"
                   HOST_ID_SALT="$salt" BUILD_ID_SALT="$salt")
fi

# Optional caches, namespaced per image: depends packages are only keyed by
# compiler version strings, and ccache entries can't be shared across
# compilers anyway. Source tarballs are hash-checked, so they are shared.
if [[ -d "$CACHE" ]]; then
    echo "== Using cache in $CACHE/$IMAGE =="
    mkdir -p "$CACHE/$IMAGE/$cache_kind" "$CACHE/depends-sources" "$CACHE/$IMAGE/ccache"
    depends_args+=(BASE_CACHE="$CACHE/$IMAGE/$cache_kind" SOURCES_PATH="$CACHE/depends-sources")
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
# every exit, including failed runs, to show whether a slow run used the
# cache. With CCACHE_DISABLE set they would only show the restored cache's old
# counters, so they are left out.
print_cache_stats() {
    local status=$?
    if [[ -n "${CCACHE_DIR:-}" && -z "${CCACHE_DISABLE:-}" ]] && command -v ccache > /dev/null; then
        ccache --print-stats | grep -E '^(direct_cache_hit|preprocessed_cache_hit|cache_miss|cache_size_kibibyte)[[:space:]]' || true
    fi
    (( status == 0 )) || echo "== Failed ($MODE, exit status $status) ==" >&2
}
trap print_cache_stats EXIT

echo "== Building dependencies =="
# The depends packages run their own configure scripts; they must not read
# the config.site meant for yacoind.
env -u CONFIG_SITE make "${depends_args[@]}"

echo "== Generating the build system =="
./autogen.sh

# Exported so that configure re-runs started by make also find the depends.
export CONFIG_SITE="$DEPENDS_PREFIX/share/config.site"

# depends' include directories, Qt's module directories too, are passed with
# -isystem: the compiler treats the headers there as system headers and
# leaves out most warnings located in them.
system_headers=$(shopt -s nullglob; printf -- '-isystem%s ' "$DEPENDS_PREFIX"/share/../include "$DEPENDS_PREFIX"/include/Qt*)

if (( release )); then
    echo "== Building yacoin =="
    # -fno-canonical-system-headers: gcc keeps the paths of these headers as
    # given, as it does without -isystem (__FILE__).
    flags=(--enable-reduce-exports --enable-werror "CPPFLAGS=$system_headers" CXXFLAGS=-fno-canonical-system-headers
           LDFLAGS=-static-libstdc++ --prefix=/)
    [[ "$MODE" != build-low-difficulty ]] || flags+=(--enable-low-difficulty-for-development)
    (( ! arm64_release )) || flags+=(--without-gui)
    ./configure "${flags[@]}"
    make -j"$JOBS"
    # contrib/devtools/symbol-check.py and security-check.py on every
    # program; they print their own headings.
    make -C src check-symbols
    make -C src check-security
    make install DESTDIR="$SRC/release-root"
    if (( arm64_release )); then
        # The installed programs must be arm64 programs; then the unit tests,
        # as in build-low-difficulty.
        echo "== File types of the programs =="
        for program in yacoind yacoin-cli; do
            type=$(file -b "$SRC/release-root/bin/$program") || die "file cannot read release-root/bin/$program"
            echo "$program: $type"
            [[ "$type" == *"ARM aarch64"* ]] || die "release-root/bin/$program is not an arm64 program"
        done
        echo "== Running the unit tests =="
        [[ -x src/test/test_bitcoin ]] || die "the build made no src/test/test_bitcoin (configured without tests?)"
        test_bin="$SRC/src/test/test_bitcoin"
        if [[ "$MODE" == build-arm64-cross ]]; then
            # The tests run under qemu-aarch64, which finds the arm64 loader
            # and libraries under the cross compiler's root (-L), through a
            # script that run-unit-suites.sh starts as the test program.
            test_bin="$SRC/build/docker-$IMAGE/$MODE/test_bitcoin-qemu"
            mkdir -p "${test_bin%/*}"
            # shellcheck disable=SC2016 # "$@" is the script's own
            printf '#!/bin/bash\nexec qemu-aarch64 -L /usr/aarch64-linux-gnu %q "$@"\n' "$SRC/src/test/test_bitcoin" \
                > "$test_bin"
            chmod +x "$test_bin"
        fi
        contrib/devtools/run-unit-suites.sh "$test_bin" "$SRC/build/docker-$IMAGE/$MODE/unit-test-logs" "$JOBS"
    fi
    if [[ "$MODE" == build-low-difficulty ]]; then
        # The unit tests also have to pass with the low-difficulty
        # parameters; the release make builds test_bitcoin in the tree.
        echo "== Running the unit tests =="
        [[ -x src/test/test_bitcoin ]] || die "the build made no src/test/test_bitcoin (configured without tests?)"
        contrib/devtools/run-unit-suites.sh "$SRC/src/test/test_bitcoin" \
            "$SRC/build/docker-$IMAGE/$MODE/unit-test-logs" "$JOBS"
        # The functional test scripts the mainnet build's runs leave out,
        # on this build (the runner reads the in-tree test/config.ini). A
        # listed name that is not a script of the runner, or a list without
        # one, fails the run.
        echo "== Running the functional tests listed in test/functional/regtest-excluded-scripts =="
        ftest_tmp="$SRC/build/docker-$IMAGE/$MODE/test/tmp"
        rm -rf "$ftest_tmp"; mkdir -p "$ftest_tmp"
        TMPDIR="$ftest_tmp" test/functional/test_runner.py -j "${FTEST_JOBS:-4}" --tmpdirprefix="$ftest_tmp" \
            --include-file="$regtest_excluded_scripts"
    fi
else
    builddir="$SRC/build/docker-$IMAGE/$MODE"
    echo "== Configuring in $builddir =="
    rm -rf "$builddir"; mkdir -p "$builddir"
    flags=(--without-gui --enable-ccache)
    case "$MODE" in
        unit-tests|compdb|static-analysis) flags+=(--enable-bench "CXXFLAGS=-O1 -g" "CFLAGS=-O1 -g") ;;
        no-wallet) flags+=(--disable-wallet --enable-bench "CXXFLAGS=-O1 -g" "CFLAGS=-O1 -g") ;;
        unit-tests-asan|functional-tests-asan)
            # The sanitizer flags of dev.sh's asan variant. secp256k1's
            # x86_64 field assembly needs more registers than are left under
            # ASan, so it is built in plain C, with either sanitizer. -g1
            # keeps symbolized stack traces with file and line; the generated
            # code is the same as with -g (objects compared after objcopy
            # --strip-debug).
            case "$MODE:${SANITIZE:-}" in
                unit-tests-asan:address) san="-fsanitize=address -fno-omit-frame-pointer" ;;
                unit-tests-asan:undefined) san="-fsanitize=undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined" ;;
                *) san="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined" ;;
            esac
            ldflags="$san"
            if [[ "$MODE" == functional-tests-asan ]]; then
                # The per-script report files (see below) need every kind of
                # report in them. gcc links the AddressSanitizer and UBSan
                # runtimes as two shared libraries, and then UBSan's reports
                # ignore log_path and go to stderr. Linked into the
                # binaries, the two runtimes share one report file.
                ldflags+=" -static-libasan -static-libubsan"
            fi
            # Under AddressSanitizer -Wmaybe-uninitialized stays a warning:
            # libstdc++'s <regex>, included by src/tokens/tokens.cpp.
            nowerror=""
            [[ "$san" != *address* ]] || nowerror=" -Wno-error=maybe-uninitialized"
            flags+=(--with-asm=no "CXXFLAGS=-O1 -g1 $san$nowerror" "CFLAGS=-O1 -g1 $san" "LDFLAGS=$ldflags") ;;
        unit-tests-tsan)
            san="-fsanitize=thread -fno-omit-frame-pointer"
            flags+=("CXXFLAGS=-O1 -g $san" "CFLAGS=-O1 -g $san" "LDFLAGS=-fsanitize=thread") ;;
        fuzz-corpus)
            # The sanitizer flags of unit-tests-asan, with clang. The depends
            # config.site sets the compilers, so a site file that reads it
            # and then names clang takes its place. (The depends file finds
            # its prefix from its own path, ac_site_file.)
            san="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
            flags+=(--enable-fuzz --with-asm=no "CXXFLAGS=-O1 -g $san" "CFLAGS=-O1 -g $san" "LDFLAGS=$san")
            export PATH="$llvm_bin:$PATH"
            printf '%s\n' "ac_site_file='$CONFIG_SITE'" '. "$ac_site_file"' 'CC=clang' 'CXX=clang++' \
                > "$builddir/config.site"
            export CONFIG_SITE="$builddir/config.site" ;;
        functional-tests) flags+=("CXXFLAGS=-O1 -g" "CFLAGS=-O1 -g") ;;
        cov-unit|cov-functional) flags+=(--enable-lcov "CXXFLAGS=-O0 -g" "CFLAGS=-O0 -g") ;;
        warnings) flags+=("CXXFLAGS=-O1 -g" "CFLAGS=-O1 -g") ;;
        # The release build's configure options, with the tests.
        unit-tests-gcc15) flags=(--enable-reduce-exports LDFLAGS=-static-libstdc++ --enable-ccache --with-gui=qt5) ;;
        unit-tests-clang19) flags=(--enable-reduce-exports LDFLAGS=-static-libstdc++ --enable-ccache --without-gui) ;;
    esac
    # The warnings mode counts the warnings: with -Werror, a file with a
    # warning fails the build and no count is printed.
    [[ "$MODE" == warnings || "$MODE" == compdb ]] || flags+=(--enable-werror)
    [[ "$MODE" == compdb ]] || flags+=("CPPFLAGS=$system_headers")
    # ${aslr_off[@]+...}: an empty array is "unbound" under set -u in
    # bash < 4.4.
    (cd "$builddir" && ${aslr_off[@]+"${aslr_off[@]}"} "$SRC/configure" "${flags[@]}")
    [[ "$MODE" != unit-tests-tsan ]] || check_configure_answers "$builddir"
    export TMPDIR="$builddir/test/tmp"; mkdir -p "$TMPDIR"
    case "$MODE" in
        unit-tests|no-wallet|unit-tests-asan|unit-tests-tsan)
            targets=(test/test_bitcoin)
            [[ "$MODE" != unit-tests && "$MODE" != no-wallet ]] || targets+=(bench/bench_yacoin)
            [[ "$MODE" != no-wallet ]] || targets+=(yacoind yacoin-cli)
            make -C "$builddir/src" -j"$JOBS" "${targets[@]}"
            for target in "${targets[@]}"; do
                [[ -x "$builddir/src/$target" ]] || die "the build made no $builddir/src/$target"
            done
            runner=() suites_opts=()
            if [[ "$MODE" == unit-tests-asan ]]; then
                # Leak checks at exit, the tree's suppressions, and a stack
                # trace with every UBSan report (it stops the process, as
                # built with -fno-sanitize-recover). The listed test cases
                # are left out, as by dev.sh asan.
                export ASAN_OPTIONS=detect_leaks=1
                export LSAN_OPTIONS="suppressions=$lsan_suppressions"
                export UBSAN_OPTIONS=print_stacktrace=1
                suites_opts=(--exclude-cases "$asan_excluded_cases")
            elif [[ "$MODE" == unit-tests-tsan ]]; then
                # The tree's suppressions; every report of a run is printed
                # (the process goes on and exits with a failure status at
                # the end), and lock-order reports show both stacks.
                export TSAN_OPTIONS="suppressions=$tsan_suppressions:halt_on_error=0:second_deadlock_stack=1"
                runner=("${aslr_off[@]}")
            fi
            # ${runner[@]+...}: an empty array is "unbound" under set -u in
            # bash < 4.4.
            ${runner[@]+"${runner[@]}"} contrib/devtools/run-unit-suites.sh ${suites_opts[@]+"${suites_opts[@]}"} \
                "$builddir/src/test/test_bitcoin" "$builddir/unit-test-logs" "$JOBS"
            if [[ "$MODE" == unit-tests || "$MODE" == no-wallet ]]; then
                # Keeps the benchmarks compiling and their result checks
                # passing; a failed benchmark fails the mode.
                echo "== Running the benchmarks (bench_yacoin -time=$BENCH_TIME) =="
                cpu=$(grep -m1 '^model name' /proc/cpuinfo || true)
                echo "CPU: ${cpu#*: }"
                "$builddir/src/bench/bench_yacoin" -time="$BENCH_TIME"
            fi
            if [[ "$MODE" == no-wallet ]]; then
                echo "== yacoind -version and the option groups of yacoind -help =="
                out=$("$builddir/src/yacoind" -version) || die "yacoind -version failed"
                echo "${out%%$'\n'*}"
                out=$("$builddir/src/yacoind" -help) || die "yacoind -help failed"
                grep -E '^[A-Z].*:$' <<< "$out" || true
                # The scripts' expectations follow the build (test/config.ini);
                # the runner reads ../config.ini relative to its own path.
                echo "== Running feature_help.py and rpc_help.py on this build =="
                mkdir -p "$builddir/test/functional"
                ln -sf "$SRC/test/functional/test_runner.py" "$builddir/test/functional/test_runner.py"
                "$builddir/test/functional/test_runner.py" --chain=regtest --tmpdirprefix="$TMPDIR" feature_help.py rpc_help.py
            fi
            ;;
        fuzz-corpus)
            make -C "$builddir/src" -j"$JOBS" test/fuzz/fuzz
            [[ -x "$builddir/src/test/fuzz/fuzz" ]] || die "the build made no $builddir/src/test/fuzz/fuzz"
            # Leak checks at exit, and a stack trace with every UBSan report
            # (it stops the process, as built with -fno-sanitize-recover).
            export ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1
            contrib/devtools/run-fuzz-corpus.py --jobs "$JOBS" "$builddir/src/test/fuzz/fuzz" "$fuzz_corpus" \
                "$builddir/fuzz-corpus-logs"
            ;;
        functional-tests|functional-tests-asan)
            # The functional tests only run yacoind and yacoin-cli.
            make -C "$builddir/src" -j"$JOBS" yacoind yacoin-cli
            # The runner reads ../config.ini relative to its own path.
            mkdir -p "$builddir/test/functional"
            ln -sf "$SRC/test/functional/test_runner.py" "$builddir/test/functional/test_runner.py"
            # The scripts on regtest, but the listed ones; a listed name that
            # is not a script of the runner fails the run.
            runner_opts=(--chain=regtest --exclude-file="$regtest_excluded_scripts")
            if [[ "$MODE" == functional-tests-asan ]]; then
                # The runtime options of unit-tests-asan. The runner adds a
                # log_path per script, so the reports of every process go to
                # a file named after its script, also those of a process
                # whose stderr or exit status a test expects to differ from
                # a clean run's. A leak report that is suppressed in full
                # would still write the suppression counts there
                # (print_suppressions=0). A segmentation fault ends the
                # process with the signal, as in the other functional runs
                # (handle_segv=0). The scripts of the sanitizers' list are
                # left out as well.
                export ASAN_OPTIONS=detect_leaks=1:handle_segv=0
                export LSAN_OPTIONS="suppressions=$lsan_suppressions:print_suppressions=0"
                export UBSAN_OPTIONS=print_stacktrace=1
                sanitizer_logs="$builddir/sanitizer-logs"
                runner_opts+=(--sanitizer-logs="$sanitizer_logs" --exclude-file="$asan_excluded_scripts")
            fi
            [[ -z "${FTEST_SHARD:-}" ]] || runner_opts+=(--shard="$FTEST_SHARD")
            status=0
            "$builddir/test/functional/test_runner.py" -j "${FTEST_JOBS:-4}" --extended --tmpdirprefix="$TMPDIR" \
                ${runner_opts[@]+"${runner_opts[@]}"} || status=$?
            if [[ "$MODE" == functional-tests-asan ]]; then
                # Every report fails the mode, also one the runner did not
                # see (a runner that stopped early).
                mapfile -t reports < <(find "$sanitizer_logs" -type f 2>/dev/null | LC_ALL=C sort)
                if (( ${#reports[@]} )); then
                    echo "== Sanitizer reports (${#reports[@]}) in $sanitizer_logs =="
                    for report in "${reports[@]}"; do
                        echo "-- ${report##*/} --"
                        cat "$report"
                    done
                    (( status != 0 )) || status=1
                fi
            fi
            (( status == 0 )) || exit "$status"
            ;;
        unit-tests-gcc15|unit-tests-clang19)
            # The compilers configure took from depends' config.site, as the
            # build's Makefile names them (after ccache).
            for var in CC CXX; do
                line=$(sed -n "s/^$var = //p" "$builddir/Makefile")
                read -r -a words <<< "$line"
                [[ "${words[0]:-}" != ccache && "${words[0]:-}" != */ccache ]] || words=("${words[@]:1}")
                (( ${#words[@]} )) || die "the build's Makefile names no $var"
                if [[ $var == CC ]]; then check_compiler "C compiler" "${words[*]}"; else check_compiler "C++ compiler" "${words[*]}"; fi
            done
            targets=(yacoind yacoin-cli test/test_bitcoin)
            [[ "$MODE" != unit-tests-gcc15 ]] || targets+=(qt/yacoin-qt)
            make -C "$builddir/src" -j"$JOBS" "${targets[@]}"
            for target in "${targets[@]}"; do
                [[ -x "$builddir/src/$target" ]] || die "the build made no $builddir/src/$target"
            done
            contrib/devtools/run-unit-suites.sh "$builddir/src/test/test_bitcoin" "$builddir/unit-test-logs" "$JOBS"
            ;;
        cov-unit)
            make -C "$builddir" -j"$JOBS" COV_JOBS="$JOBS" cov-unit
            echo "== Coverage report: $builddir/test_bitcoin.coverage/index.html =="
            ;;
        cov-functional)
            make -C "$builddir" -j"$JOBS" COV_JOBS="$JOBS" FTEST_JOBS="${FTEST_JOBS:-4}" FTEST_SHARD="${FTEST_SHARD:-}" \
                cov-functional
            echo "== Coverage report: $builddir/functional_test.coverage/index.html =="
            ;;
        compdb)
            # bear records the compile commands of this make only. Its file
            # replaces /src/compile_commands.json in one rename, and only
            # after make succeeded with at least one entry.
            echo "== Building the default targets under bear =="
            bear --output "$builddir/compile_commands.json" -- make -C "$builddir" -j"$JOBS"
            entries=$(python3 -I -B -c 'import json, sys; print(len(json.load(open(sys.argv[1]))))' \
                "$builddir/compile_commands.json") || die "bear wrote no readable $builddir/compile_commands.json"
            (( entries > 0 )) || die "the build compiled nothing; $SRC/compile_commands.json is not replaced"
            mv -f "$builddir/compile_commands.json" "$SRC/compile_commands.json"
            echo "== Wrote $SRC/compile_commands.json (entries: $entries) =="
            ;;
        static-analysis)
            # The compile commands of this make (bear), the two tools'
            # reports and exit statuses in <builddir>/reports, and the count
            # lines of the script, which print nothing of the reports.
            report_dir="$builddir/reports"
            mkdir -p "$report_dir"
            echo "== Building the default targets under bear =="
            status=0
            timeout -k 30 "$analysis_build_bound" bear --output "$builddir/compile_commands.json" -- \
                make -C "$builddir" -j"$JOBS" || status=$?
            if (( status == 124 || status == 137 )); then
                die "the build for the compilation database exceeded its bound of $analysis_build_bound s"
            fi
            (( status == 0 )) || exit "$status"
            entries=$(python3 -I -B "$analysis_script" database --root "$SRC" --depends-prefix "$DEPENDS_PREFIX" \
                "$builddir/compile_commands.json" "$builddir/analysis") ||
                die "bear wrote no readable $builddir/compile_commands.json"
            read -r kept total <<< "$entries"
            (( kept > 0 )) || die "the build compiled nothing under src/ to analyse"
            echo "== Compilation database: $kept of its $total entries analysed =="
            exclude=$(python3 -I -B "$analysis_script" header-filter --root "$SRC")
            option_lines=$(python3 -I -B "$analysis_script" cppcheck-options --root "$SRC")
            mapfile -t cppcheck_options <<< "$option_lines"
            # run_bounded <name> <command...>: runs the command in the time
            # left of the bound and writes its exit status to
            # <report_dir>/<name>.status; 124 when it reached the bound or had
            # no time left to start.
            deadline=$((SECONDS + 10#$analysis_bound))
            run_bounded() {
                local name="$1" left status=0
                shift
                left=$((deadline - SECONDS))
                if (( left <= 0 )); then
                    echo 124 > "$report_dir/$name.status"
                    return 0
                fi
                timeout -k 30 "$left" "$@" || status=$?
                (( status != 137 )) || status=124
                echo "$status" > "$report_dir/$name.status"
            }
            echo "== Running clang-tidy and cppcheck (bound: $analysis_bound s); the reports go to $report_dir =="
            run_bounded clang-tidy run-clang-tidy-19 -clang-tidy-binary clang-tidy-19 -p "$builddir/analysis/clang-tidy" \
                -j "$JOBS" -quiet -config-file="$SRC/.clang-tidy" -header-filter="^$SRC/src/" \
                -exclude-header-filter="$exclude" > "$report_dir/clang-tidy.txt" 2> "$report_dir/clang-tidy.err"
            run_bounded cppcheck cppcheck --project="$builddir/analysis/cppcheck/compile_commands.json" -j "$JOBS" \
                "${cppcheck_options[@]}" --output-file="$report_dir/cppcheck.txt" \
                > "$report_dir/cppcheck.out" 2> "$report_dir/cppcheck.err"
            echo "== Static analysis: counts per check (full reports in $report_dir) =="
            python3 -I -B "$analysis_script" count --root "$SRC" --reports "$report_dir" | tee "$report_dir/counts.txt"
            ;;
        warnings)
            compiler=$(g++ --version 2>&1) || compiler="(g++ --version failed)"
            echo "== Compiler: ${compiler%%$'\n'*} =="
            # --output-sync: a compile's diagnostics, also those ccache
            # replays, reach the log as one block, never split by the lines
            # of a compile running in parallel.
            log="$builddir/build.log"
            # A log without warnings says something only when the compiles get
            # configure's warning flags, which one compile line shows. The
            # line itself is not printed.
            object=libyacoin_server_a-init.o
            line=$(make -C "$builddir/src" -n V=1 "$object" 2>&1) && line=$(grep -m1 -- ' -c ' <<< "$line") ||
                die "make names no compile line for src/$object"
            [[ " $line " == *" -Wall "* && " $line " == *" -Wextra "* ]] || die "src/$object is compiled without -Wall or -Wextra"
            echo "== Building the default targets; the output goes to $log =="
            status=0
            make -C "$builddir" -j"$JOBS" --output-sync=target > "$log" 2>&1 || status=$?
            if (( status != 0 )); then
                echo "== The build failed (exit status $status); its errors and the end of $log =="
                grep -m 50 -E 'error: |\*\*\*' "$log" || true
                echo "-- last 50 lines --"
                tail -n 50 "$log"
                exit "$status"
            fi
            for target in yacoind yacoin-cli test/test_bitcoin; do
                [[ -x "$builddir/src/$target" ]] || die "the build made no $builddir/src/$target"
            done
            python3 -I -B "$warning_counter" --values "$warning_values" --markdown "$builddir/warning-count.md" "$log"
            ;;
    esac
fi

echo "== Done ($MODE) =="
