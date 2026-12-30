#!/usr/bin/env bash
# Image checks, run locally; CI runs the lint and format steps.
#
# Usage: ci/containers/check.sh [--steps LIST] [image...]
#
# Steps (default: lint,format,tag,static,depends,openssl,devsh,build,smoke,ccache;
# all images by default; elsewhere than on an arm64 Docker, build, smoke,
# ccache and cache leave an image named *.arm64 out with a SKIP line, and on
# a Docker that reports an architecture other than amd64 an image named
# *.cross-arm64; ccache and cache leave the arm64 image out on an arm64 Docker
# too, and cache the cross-arm64 image on an amd64 one; an empty LIST and a
# name in it that is no step are refused):
#   lint    bash -n and shellcheck --severity=warning on the scripts of
#           LINT_SCRIPTS (here, dev.sh, contrib/devtools/run-unit-suites.sh
#           and coverage-capture.sh, ci/depends-sources.sh, the image
#           action's registry-state.sh), no grep -q at the end of a pipe in
#           them (pipefail and SIGPIPE), no other shell script under ci/,
#           .github/ and contrib/devtools/ (lint-tree.py), actionlint on
#           .github/workflows/*.yml and *.yaml (its shellcheck on the run:
#           scripts at the same severity) and, with the pipe check, on the
#           steps of the composite actions, whose shell is bash, the
#           versions of both tools, and every uses: under .github/ names a
#           local action or a published action by full commit SHA with its
#           version in a comment (first on planted copies, each with its
#           expected result: an archive with another SHA-256 refused; a
#           warning of shellcheck, workflow errors and a grep -q in dev.sh
#           and run-unit-suites.sh and in an action reported; notes passed); lint-tree.py after
#           its tests (in src/: include guards and using namespace in headers
#           less lint-allow.txt, Boost includes; doc/assets-attribution.txt:
#           paths, license files; contrib/debian/: options, paths and
#           packages), ruff on the Python files of
#           test/functional/ and contrib/ less lint-allow.txt (planted first)
#   format  the C and C++ lines a change adds or modifies, against
#           .clang-format, with the clang-format-19 (19.1.7) of the debian.13
#           image built from ci/containers/Dockerfile.debian.13 (FORMAT_IMAGE
#           names another existing image; it stops when the image has no
#           clang-format-19, first planted with FORMAT_TOOL, a test hook that
#           names another program); the change is the diff from the merge
#           base of HEAD and origin/master (FORMAT_BASE names another commit)
#           to the work tree, untracked files included; fails when
#           clang-format would change an added or modified line, or the
#           indentation or empty lines in front of it, and prints the rest as
#           a note (ci/containers/README.md, "Format"); first the tests of
#           contrib/devtools/format-changed-lines.py and planted cases, each
#           with its expected result
#   tag     test-image-tag.sh: the image tags (image-tag.sh), the CI
#           workflow's use of them, its jobs and caches, all-jobs-passed.sh,
#           macos-arm64-choose-run.sh and macos-arm64-watch-runner.sh
#           (against a local server) and
#           macos-arm64-tests.sh (on fake programs); needs curl, jq and
#           python3
#   static  every Dockerfile pins its base image by digest and sets
#           YACOIN_BUILD_IMAGE to its own name; each of SNAPSHOT_IMAGES has a
#           Dockerfile naming one snapshot (first on a planted copy of the
#           arm64 image's Dockerfile with a line naming a second date)
#   depends depends' prefix stamp, with the host's make, curl, tar and
#           sha256sum (no Docker), on a copy of depends/ that builds only two
#           small test recipes (their sources from file:// URLs): the first
#           run builds both and writes the stamp, a second run unpacks
#           nothing and changes no file of the prefix, a package built again
#           (its cached files removed) makes the next run unpack again, and
#           an unpack that fails makes make fail without writing the stamp
#   openssl depends' OpenSSL for x86_64 Linux, with the host's make, curl,
#           perl, gcc and nm (no Docker; make downloads the source, so this
#           step needs the network), on a copy of depends/: configured from
#           its recipe and patches, crypto/ui/ui_openssl.c compiles with
#           OpenSSL's own rule and flags and a termio.h that is an #error
#           first on the include path, and its object calls tcgetattr and
#           tcsetattr
#   devsh   dev.sh's shared cache, on copies of dev.sh and depends/ (no
#           Docker, a stub make): the default path (XDG_CACHE_HOME, HOME),
#           DEV_CACHE, the help, one depends prefix for two copies, a new one
#           after a recipe change (untracked recipe files too) but not for
#           ignored files under depends/,
#           the arguments depends gets, ccache.conf created, ccache-stats
#           running "ccache -s" from PATH on the cache, two depends runs
#           one after the other, a repeated run skipping make unless its
#           inputs (Qt) changed, a build directory of another prefix refused
#           (one whose config.status splits the prefix over lines, with the
#           prefix whole in its Makefile, built),
#           container passing the mode to run.sh with the image of the mode
#           (ubuntu.22.04 for build, build-low-difficulty, warnings and no
#           mode, ubuntu.26.04 for unit-tests-gcc15, debian.13 for the
#           others, compdb and static-analysis among them;
#           ubuntu.22.04.arm64 for build-arm64, its default and only mode,
#           run on an arm64 Docker and refused before any docker build or run
#           on another, as by build_image and by parity.sh, also for a list
#           with another image first; check.sh with that image alone skipping
#           it without docker build or run;
#           ubuntu.22.04.cross-arm64 for build-arm64-cross, its default and
#           only mode, run on an amd64 Docker and on one that reports no
#           architecture, refused before any docker build or run on an arm64
#           one, as by build_image, while the arm64 image stays refused on a
#           Docker that reports no architecture; parity.sh refusing the
#           cross-arm64 image, which is not published, before anything runs,
#           also after another image; check.sh with that image alone skipping
#           it without docker build or run; the help naming build-arm64-cross);
#           options before the mode change
#           nothing, an image given wins, a first argument that is neither a
#           mode nor an image refused before any docker command), and run.sh
#           adding the
#           seccomp option for unit-tests-tsan only and CCACHE_DISABLE=1 for
#           the sanitizer modes (unit-tests-asan, unit-tests-tsan,
#           fuzz-corpus, functional-tests-asan) only and passing SANITIZE,
#           FTEST_SHARD, FTEST_TIMEOUT_FACTOR and
#           STATIC_ANALYSIS_TIMEOUT on when set (stub docker), run.sh passing the
#           macOS image's build-arm64 mode on, no mode for its build mode,
#           and refusing build-arm64 for the Windows image (first on
#           planted copies of run.sh, each failing its named check), cov
#           running both coverage targets in one build and every functional
#           test script whatever FTEST_SHARD says, ftest running the scripts
#           on regtest with the regtest list left out, the variants func and
#           cov-func refused, build passing its target to make in src/
#           (src/<path> as <path>, with one line on stderr; other targets
#           unchanged; none for the whole build directory) and make's error
#           and exit status for an unknown target, the help saying the target
#           is relative to src/, asan's
#           sanitizer options (the suppression file, the caller's own options
#           kept) and its list of test cases left out, which unit does not
#           pass; depends skipping make unless its stamp's inputs changed
#           (every line of the compilers' versions, ar, ranlib, strip, the
#           tools of another host, the make arguments, and DEBUG,
#           HOST_ID_SALT, BUILD_ID_SALT, NO_WALLET and NO_QT from
#           the environment; not JOBS or the copy's path),
#           one set of paths for every spelling of DEV_CACHE (trailing slash,
#           symlink, .., not yet created), a refused build directory naming
#           the untracked files under depends/; container and run.sh (stub
#           docker): a tag and label of each copy's own (also for one
#           directory name at two paths; the same through a symlink;
#           LOCAL_REPO wins), --print-tag, one container cache per set of
#           depends inputs under DEV_CACHE for two copies (an ignored file
#           keeps it; an untracked file, a recipe change and a tree outside
#           git change it), the same for run.sh alone and dev.sh cache,
#           --cache, --no-cache, --cpus, --no-image-build without the image,
#           the cache lock (depends phases one after the other; released at
#           the image's line after its depends build, which each entrypoint
#           prints once, or held to the end without it), and docker run's
#           output and exit status passed on; ci/containers/clangd.sh on a
#           copy (stub docker): the image build's output on stderr and the
#           container's alone on stdout, its docker run (stdin attached
#           without a TTY, removed, named, no network, the caller's user, the
#           tree read-only at /src with .cache/clangd writable, clangd-19
#           with the path mapping and the database directory, then the
#           caller's arguments), its lines about a missing database or one
#           naming paths outside /src, --no-image-build, and the host path
#           of the mapping: the path the script was called by (an absolute
#           one as spelled, a relative one against the working directory,
#           whatever PWD and the working directory are otherwise),
#           --host-path (normalised; refused for another directory), and
#           one holding "," or "=" refused
#   build   docker build of each image (tagged with this clone's tag,
#           run.sh --print-tag <image>)
#   smoke   tools present (bison in the Ubuntu 22.04 and gperf in the 26.04
#           image, then each removed in the container; ccache as /usr/bin/ccache with the system config
#           /etc/ccache.conf; bear, clangd-19, clang-format-19, clang-tidy-19,
#           run-clang-tidy-19 and cppcheck in the Debian 13 image (their
#           version lines printed), and file, llvm-lipo, llvm-otool, clang, ld64.lld
#           and python3 in the macOS image, each checked on its own, first
#           with a name that is no tool),
#           unknown modes and arguments rejected, the Windows image's build
#           on a stub tree running make, the PE cases of the security
#           check's tests (SECURITY_CHECK_TESTS_REQUIRE=PE), "make -C src
#           check-security" and make install in that order and stopping
#           when the tests or the check fail, the macOS image's modes on
#           a stub tree (it downloads the SDK file, so this step needs the
#           network for the macOS image) whose programs are linked with the
#           link flags the tree's depends/ gives each host: an unknown mode
#           refused before anything runs, two modes refused, build-arm64
#           passing HOST=aarch64-apple-darwin and NO_QT=1 to depends,
#           --without-gui and that host's depends config.site to configure,
#           printing the file type, architectures and version load command
#           of yacoind, yacoin-cli and test_bitcoin and nothing for
#           yacoin-qt, and after them exactly "<program>: Signature=adhoc"
#           for each of the three, running make, the Mach-O cases of the
#           security check's tests (SECURITY_CHECK_TESTS_REQUIRE=MACHO,
#           MACOS_SDK the unpacked SDK), "make -C src check-security
#           OTOOL=llvm-otool" and make install in that order and stopping
#           when the tests or the check fail, the build mode (no argument)
#           the same for
#           x86_64-apple-darwin15 with yacoin-qt and without NO_QT and
#           --without-gui, and no ad-hoc signature section (then an
#           unchanged copy of entrypoint.macos.sh run in the image in place
#           of its entrypoint and an unchanged copy of depends/ passing
#           every check, and planted copies of the entrypoint and of
#           darwin.mk and one byte of yacoin-cli changed after the link,
#           each failing its named check), the Windows, macOS
#           Debian 13, Ubuntu 26.04, Ubuntu 22.04 arm64 and Ubuntu 22.04
#           cross-arm64 images' apt sources (at least one deb or deb-src
#           line, each naming the Ubuntu or Debian snapshot of its
#           Dockerfile, no other line and no .sources file; first on an
#           image built from it with a line naming another date), the arm64
#           image's own set (file present, every mode but build-arm64
#           refused, build-arm64 stopping without run-unit-suites.sh), the
#           cross-arm64 image's own set (qemu-aarch64, aarch64-linux-gnu-gcc,
#           aarch64-linux-gnu-g++ and file present, each checked on its own,
#           first with a name that is no tool; a C++ program built with
#           aarch64-linux-gnu-g++ is an ARM aarch64 program and runs under
#           qemu-aarch64; every mode but build-arm64-cross refused,
#           build-arm64-cross stopping without run-unit-suites.sh), every
#           Linux image's mode list naming build-arm64-cross and
#           static-analysis, the modes that run tests, compdb and
#           static-analysis stop early on a tree without the
#           scripts, targets and files they need, the Linux release build modes
#           (build, build-low-difficulty; 22.04 image, refused by the Debian
#           13 image; they run "make -C src check-symbols" and "make -C
#           src check-security" after make and before make install and fail
#           when one fails), the sanitizer modes
#           (unit-tests-asan, unit-tests-tsan, functional-tests-asan) and the
#           coverage modes (cov-unit, cov-functional; the Debian 13 and Ubuntu
#           22.04 images) configure
#           with their flags (unit-tests-asan also with SANITIZE=address and
#           undefined, and rejects other values; -g1 in unit-tests-asan and
#           functional-tests-asan), the functional modes and cov-functional
#           configure without the low-difficulty parameters,
#           build-low-difficulty, unit-tests, no-wallet and the unit
#           sanitizer modes run the unit test suites of their build with JOBS
#           (the sanitizer modes with their runtime options and nothing else
#           does, unit-tests-tsan with address randomisation off) and fail when
#           one fails or the build made no test_bitcoin, unit-tests-asan
#           leaves the test cases of its list out (the other modes do not;
#           with SANITIZE=address and undefined the same suites, list and
#           options),
#           unit-tests configures with --enable-bench (unit-tests-asan and
#           unit-tests-tsan without it) and then runs bench_yacoin
#           -time=0.01 (the others do not)
#           and fails when it fails or the build made no bench_yacoin (no-wallet
#           as unit-tests, with --disable-wallet, then runs test_runner.py on
#           two scripts and fails when it fails or made no yacoind or yacoin-cli),
#           the sanitizer modes stop on a tree without their suppression
#           file (unit-tests-asan and functional-tests-asan also without
#           their lists, functional-tests-asan with a runner without
#           --sanitizer-logs or --exclude-file) and are refused by the
#           images other than Debian 13, unit-tests-tsan stops when it
#           cannot turn address randomisation off (this case assumes the
#           engine's default seccomp profile), unit-tests-tsan runs
#           configure with address randomisation off (the other unit test
#           modes with it on, make with it on in every mode) and prints
#           "== configure answers: ok ==" when the config.log of the build
#           and of its two sub-configures hold a native build's answers; it
#           stops after configure, before make and the suites, when one answers
#           "cross compiling", "big-endian" or no working native compiler,
#           lacks an answer or is missing, with a message naming the log and
#           the check, or the missing log (planted on a stub configure;
#           unit-tests does not read them), fuzz-corpus (Debian 13 image,
#           refused by the others) configures with clang, --enable-fuzz and
#           its sanitizer flags (and no -no-pie: a planted copy of its
#           arguments with -no-pie fails the check), runs the corpus replay with JOBS and its
#           runtime options, fails when the replay fails or the build made no
#           fuzz binary and stops on a tree without a corpus, the functional
#           modes build yacoind and yacoin-cli only (in either order) and run
#           the test runner
#           with --extended and FTEST_JOBS (with FTEST_SHARD also --shard;
#           a malformed FTEST_SHARD or a runner without --shard stops them
#           before the build; cov-functional passes FTEST_SHARD to make and
#           stops on a target without it or a tree without the regtest list)
#           and fail when it fails, and
#           functional-tests-asan runs it with the sanitizers' options, a
#           directory for their reports and its list of scripts left out and
#           fails on a report there even when every script passed; the
#           functional modes run it with --chain=regtest and the regtest list
#           left out, and stop before the build on a tree without that list
#           or with a runner without --chain or --exclude-file;
#           build-low-difficulty then runs the scripts of the regtest list
#           with FTEST_JOBS (test_runner.py --include-file), fails when the
#           runner fails and stops before the build on a tree without the
#           list or with a runner without --include-file; warnings (22.04
#           image, refused by the others) configures with -O1 -g (configure
#           adds its warning flags), builds with JOBS and make's -Otarget,
#           prints the compiler and the counter's tables and passes with the
#           counts of the values file, fails naming the class and location
#           when a class is above its value, fails when the build fails, made
#           no yacoind, yacoin-cli or test_bitcoin or printed no warning, and
#           stops before the build on a malformed values file or when the
#           compile line of src/init.cpp lacks -Wall or -Wextra; depends gets
#           exactly its arguments (make's -j and every command-line
#           variable) in unit-tests, compdb and static-analysis (Debian 13
#           image; with
#           /cache and without) and build (22.04 image; with /cache); with a
#           uname that names the machine, unit-tests' depends HOST and prefix
#           variable are x86_64's on x86_64 and aarch64's on aarch64, and it
#           stops on another machine; build-arm64 (in the 22.04 image as the
#           arm64 image, on aarch64) configures with the release options and
#           --without-gui, gives depends HOST=aarch64-linux-gnu and NO_QT=1,
#           runs make, the checks and make install, prints the file type of
#           yacoind and yacoin-cli (ELF headers) and stops unless both are
#           arm64 programs, then runs every suite with JOBS, and fails when a
#           check or suite fails or test_bitcoin is missing; it is refused in
#           another image or on another machine; build-arm64-cross (in the
#           cross-arm64 image, on x86_64) does the same, with depends' cache
#           in the image's own /cache directory, and runs the suites through
#           build/docker-<image>/build-arm64-cross/test_bitcoin-qemu, which
#           starts qemu-aarch64 -L /usr/aarch64-linux-gnu with the tree's
#           test_bitcoin (a stub qemu-aarch64 records its arguments, also
#           for a tree at /src/a b); it is refused in the other Linux images,
#           on an aarch64 machine, and in an image without qemu-aarch64,
#           aarch64-linux-gnu-gcc or aarch64-linux-gnu-g++ (each removed in
#           the container), each before depends; the
#           compiler modes, unit-tests-gcc15 (the only mode of the Ubuntu 26.04 image,
#           which refuses every other mode; refused by the other images)
#           and unit-tests-clang19 (Debian 13 image, refused by the others;
#           it stops for a host other than x86_64-pc-linux-gnu, on an aarch64
#           machine), exit 0,
#           configure with the release build's options and the tests, give
#           depends exactly their arguments (their prefix, salts, cache
#           dir, compilers; NO_QT=1 for unit-tests-clang19 only; with /cache
#           and without), print the first --version line of the C and C++
#           compiler of depends and of configure, each the image's gcc 15 or
#           clang 19, build yacoind, yacoin-cli and test_bitcoin (and
#           yacoin-qt in unit-tests-gcc15 only), run every suite with JOBS,
#           fail when a suite fails and stop when a program is missing, when
#           configure's C or C++ compiler is another one, or on a tree
#           without run-unit-suites.sh; for both of them and for the
#           depends arguments, an unchanged copy of entrypoint.sh run in
#           place of the image's passes every check and planted copies, one
#           change each, fail their named check; compdb (Debian 13 image,
#           refused by the others) configures with the flags of unit-tests,
#           writes the compile commands of its make, and not those of
#           depends or configure, to /src/compile_commands.json and prints
#           their number, takes the compile from ccache when run again on
#           its cache, fails with make's status when make fails and stops
#           when make compiled nothing, leaving the earlier file as it was;
#           static-analysis (Debian 13 image, refused by the others) on a stub
#           tree with the tree's .clang-tidy, count script and cppcheck macro
#           definitions configures with the flags of unit-tests, prints the
#           number of entries it analyses, leaves the vendored file out of
#           both databases and keeps the assembly file, prints exactly the
#           count block of the stub's findings and no text of its reports (a
#           nonsense name the clang-tidy report holds, no file:line:column
#           line) and exits 0; it prints "clang-tidy failed" for a
#           .clang-tidy that is not YAML, counts the report of a cppcheck that
#           exits 1 and prints "cppcheck failed", prints "cppcheck failed"
#           and no line about the signal for a cppcheck that dies by SIGSEGV,
#           prints both failed lines when two stub tools reach
#           STATIC_ANALYSIS_TIMEOUT=5 (124 in both status files, the second
#           not started), each with exit 0; it stops before depends on a
#           malformed bound or one of more than 9 digits and fails with
#           make's status, without counts, when make fails;
#           ci/containers/clangd.sh with the Debian 13 image prints clangd
#           19's version and ends at the end of its input, leaving no
#           container
#           every mode but compdb and warnings, also of the Windows and
#           macOS images, configures with --enable-werror, depends' include
#           directory with -isystem and only its own -Wno-error classes; a
#           planted entrypoint.sh or entrypoint.macos.sh without
#           --enable-werror fails
#   ccache  the entrypoint creates the ccache config before anything runs
#           ccache, with an empty /cache and with none (the Debian 13 image in
#           its unit-tests mode, the Ubuntu 26.04 image in unit-tests-gcc15,
#           the cross-arm64 image in build-arm64-cross, the others in their
#           default mode), and the
#           ccache on PATH is the image's /usr/bin/ccache and reads that file (a stub
#           source tree makes this quick; the macOS image downloads its SDK
#           file in both cases, so this step needs the network)
#   cache   slow (two release builds per image with a release build mode;
#           skipped for the Debian 13, Ubuntu 26.04, arm64 and cross-arm64
#           images): build a clean
#           clone of HEAD twice with one cache dir and CI's CCACHE_COMPRESS=1
#           CCACHE_MAXSIZE=1G, cleaning the tree in between. The first starts
#           on an empty cache; the second must report the cache, take every
#           depends package from it, compile src/ through the image's ccache
#           (CC and CXX in src/Makefile) with at least 90% hits counted from
#           the ccache statistics both runs print, and take at most half the
#           time; on the
#           macOS image the first downloads the SDK file and the second takes
#           it from the cache without a download
#
# The lint tools come from the release archives of shellcheck, actionlint and
# ruff (SHELLCHECK_URL, ACTIONLINT_URL, RUFF_URL), kept in $DEV_CACHE/lint
# (DEV_CACHE as for dev.sh). The tools run in the pinned Ubuntu 22.04 base,
# so local and CI runs use the same versions; the archives are checked
# against pinned SHA-256 hashes before use. CHECK_WORKDIR keeps the work files.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=run.sh
source "$HERE/run.sh"

STEPS=(lint format tag static depends openssl devsh build smoke ccache cache)
steps=lint,format,tag,static,depends,openssl,devsh,build,smoke,ccache
while [[ $# -gt 0 ]]; do
    case "$1" in
        --steps)
            [[ -n "${2:-}" ]] || { echo "--steps needs a comma-separated list of steps" >&2; exit 2; }
            steps="$2"; shift 2 ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        -*) echo "unknown option '$1'" >&2; exit 2 ;;
        *) break ;;
    esac
done
[[ ",$steps," != *,,* ]] || { echo "empty step name in '--steps $steps'" >&2; exit 2; }
mapfile -t -d , step_names < <(printf '%s' "$steps")
for s in "${step_names[@]}"; do
    [[ " ${STEPS[*]} " == *" $s "* && "$s" != *" "* ]] ||
        { known="${STEPS[*]}"; echo "unknown step '$s' (known: ${known// /, })" >&2; exit 2; }
done
if [[ $# -gt 0 ]]; then
    images=("$@")
else
    mapfile -t images < <(cd "$HERE" && ls Dockerfile.* | sed 's/^Dockerfile\.//')
fi
for image in "${images[@]}"; do
    [[ -f "$HERE/Dockerfile.$image" ]] || { echo "unknown image '$image'" >&2; exit 2; }
done
has_step() { [[ ",$steps," == *",$1,"* ]]; }
is_cross() { [[ "$1" == windows || "$1" == macos ]]; }
# The image of the sanitizer modes and unit-tests-clang19 (ubuntu.22.04 has
# the release build modes and warnings, ubuntu.26.04 unit-tests-gcc15 only).
TEST_IMAGE=debian.13
GCC15_IMAGE=ubuntu.26.04
# The image of build-arm64, its only mode; it builds and runs only on an arm64
# Docker.
ARM64_IMAGE=ubuntu.22.04.arm64
# The image of build-arm64-cross, its only mode; it builds and runs only on an
# amd64 Docker.
CROSS_IMAGE=ubuntu.22.04.cross-arm64
# The images whose apt packages come from a snapshot.
SNAPSHOT_IMAGES=(windows macos debian.13 "$GCC15_IMAGE" "$ARM64_IMAGE" "$CROSS_IMAGE")

# runs_here <step> <image>: true unless the image cannot build or run on this
# Docker (run.sh's arch_refusal); then prints a SKIP line for the step.
runs_here() {
    local why
    why=$(arch_refusal "$2") || return 0
    echo "SKIP  $1: $2: $why"
    return 1
}

work="${CHECK_WORKDIR:-$(mktemp -d "${TMPDIR:-/tmp}/yacoin-check.XXXXXX")}"
mkdir -p "$work"; work="$(cd "$work" && pwd -P)"
failures=()
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures+=("$*"); }

# The lint tools: release archives of shellcheck, actionlint and ruff,
# checked against these SHA-256 hashes before use.
SHELLCHECK_VERSION=0.11.0
SHELLCHECK_ARCHIVE=shellcheck-v$SHELLCHECK_VERSION.linux.x86_64.tar.gz
SHELLCHECK_URL=https://github.com/koalaman/shellcheck/releases/download/v$SHELLCHECK_VERSION/$SHELLCHECK_ARCHIVE
SHELLCHECK_SHA256=b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6
ACTIONLINT_VERSION=1.7.12
ACTIONLINT_ARCHIVE=actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz
ACTIONLINT_URL=https://github.com/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/$ACTIONLINT_ARCHIVE
ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
RUFF_VERSION=0.17.5
RUFF_ARCHIVE=ruff-x86_64-unknown-linux-musl.tar.gz
RUFF_URL=https://github.com/astral-sh/ruff/releases/download/$RUFF_VERSION/$RUFF_ARCHIVE
RUFF_SHA256=dc94b7e225b8910fb6f55298ada32d00e356dbd195a5ffb647847f388cb54f84
# The source checks and ruff's rule set (contrib/devtools/).
LINT_TREE=(python3 -I -B "$ROOT/contrib/devtools/lint-tree.py")
LINT_RUFF=(ruff check --no-cache --config contrib/devtools/lint-ruff.toml --output-format concise -q)
# The scripts the lint step checks, relative to the repository root.
LINT_SCRIPTS=(ci/containers/entrypoint.sh ci/containers/entrypoint.windows.sh ci/containers/entrypoint.macos.sh
              ci/containers/run.sh ci/containers/clangd.sh ci/containers/parity.sh ci/containers/check.sh
              ci/containers/image-tag.sh ci/containers/test-image-tag.sh ci/containers/all-jobs-passed.sh
              ci/containers/macos-arm64-tests.sh ci/containers/macos-arm64-choose-run.sh
              ci/containers/macos-arm64-watch-runner.sh ci/containers/dist-check.sh ci/containers/gui-tests.sh dev.sh contrib/devtools/run-unit-suites.sh
              .github/actions/yacoin-build-image/registry-state.sh ci/depends-sources.sh
              contrib/devtools/coverage-capture.sh)
# The commands of the lint step; actionlint runs shellcheck over the run:
# scripts at the same severity.
LINT_SHELLCHECK=(shellcheck -x -P SCRIPTDIR --severity=warning -f gcc)
LINT_ACTIONLINT=(env SHELLCHECK_OPTS=--severity=warning actionlint -no-color -oneline -pyflakes=)

# archive_ok <file> <sha256>: succeeds when the file's SHA-256 is <sha256>;
# otherwise prints "<file>: SHA-256 <hash>, want <sha256>" and fails.
archive_ok() {
    local got=""
    [[ -f "$1" ]] && got=$(sha256sum "$1") && got=${got%% *}
    [[ "$got" == "$2" ]] && return 0
    echo "$1: SHA-256 ${got:-none (no such file)}, want $2"
    return 1
}

# The archives are kept between runs in lint/ of dev.sh's cache.
lint_cache_dir() { echo "${DEV_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/yacoin-dev}/lint"; }

# lint_fetch <dir>: copies the three archives from the cache into <dir>, each
# downloaded into the cache first when the cache has no copy with its pinned
# SHA-256 (a download with another hash is removed). A download gets two
# tries of at most 40 s each, so all three fit in the CI step's timeout.
# Prints a line for each archive it could not provide and then fails.
lint_fetch() {
    local dir="$1" cache name url sha tmp out status=0
    cache=$(lint_cache_dir)
    mkdir -p "$dir" "$cache"
    while read -r name url sha; do
        if ! archive_ok "$cache/$name" "$sha" > /dev/null; then
            tmp=$(mktemp "$cache/.$name.XXXXXX")
            if ! curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 40 --retry 1 \
                    -o "$tmp" "$url"; then
                rm -f "$tmp"; echo "cannot download $url (or put $name into $cache)"; status=1; continue
            fi
            if ! out=$(archive_ok "$tmp" "$sha"); then
                rm -f "$tmp"; echo "$url: ${out#"$tmp: "}; not kept"; status=1; continue
            fi
            mv -f "$tmp" "$cache/$name"
        fi
        cp "$cache/$name" "$dir/$name"
    done <<EOF
$SHELLCHECK_ARCHIVE $SHELLCHECK_URL $SHELLCHECK_SHA256
$ACTIONLINT_ARCHIVE $ACTIONLINT_URL $ACTIONLINT_SHA256
$RUFF_ARCHIVE $RUFF_URL $RUFF_SHA256
EOF
    return "$status"
}

# The pinned base of the 22.04 image, pulled if missing (up to three tries).
lint_base() {
    local base i
    base=$(sed -n 's/^FROM //p' "$HERE/Dockerfile.ubuntu.22.04")
    for i in 1 2 3; do
        if docker image inspect "$base" > /dev/null 2>&1 || docker pull -q --platform linux/amd64 "$base" > /dev/null; then
            echo "$base"; return 0
        fi
        (( i == 3 )) || sleep 5
    done
    echo "cannot pull $base" >&2
    return 1
}

# lint_tools <archive dir> <tree> <command> [arg...]: runs the command in the
# pinned Ubuntu 22.04 base with the shellcheck and actionlint of the archives
# in <archive dir> on PATH (and ruff, for a ruff command), without network,
# <tree> mounted read-only as the working directory. The archives are checked
# against their pinned SHA-256 first; when one differs, nothing runs and it
# returns 2.
lint_tools() {
    local archives="$1" tree="$2" base
    shift 2
    if ! archive_ok "$archives/$SHELLCHECK_ARCHIVE" "$SHELLCHECK_SHA256" ||
       ! archive_ok "$archives/$ACTIONLINT_ARCHIVE" "$ACTIONLINT_SHA256" ||
       ! archive_ok "$archives/$RUFF_ARCHIVE" "$RUFF_SHA256"; then
        return 2
    fi
    base=$(lint_base) || return 2
    # shellcheck disable=SC2016 # expanded inside the container
    docker run --rm --network none --platform linux/amd64 -v "$archives:/archives:ro" -v "$tree:/w:ro" -w /w "$base" \
        bash -c 'mkdir /tmp/sc /tmp/al /tmp/rf && tar -xzf "/archives/$1" -C /tmp/sc && tar -xzf "/archives/$2" -C /tmp/al &&
                 { [ "$5" != ruff ] || tar -xzf "/archives/$4" -C /tmp/rf --strip-components=1; } &&
                 PATH="/tmp/sc/shellcheck-v$3:/tmp/al:/tmp/rf:$PATH" && shift 4 && exec "$@"' \
        _ "$SHELLCHECK_ARCHIVE" "$ACTIONLINT_ARCHIVE" "$SHELLCHECK_VERSION" "$RUFF_ARCHIVE" "$@"
}

# lint_pipes <root> <file>...: prints "<file>:<line>: <text>" for each grep -q
# at the end of a pipe in the files under <root>. Under pipefail,
# grep -q may exit on the first match, the command before it gets SIGPIPE and
# the pipe reads as no match. A pipe continued on the next line counts too;
# comments and YAML's "<key>: |" do not. Without a file it prints that it has
# none.
lint_pipes() {
    (( $# > 1 )) || { echo "no files to check"; return 1; }
    (cd "$1" && awk '
        FNR == 1 { prev = "" }
        { line = $0; if (prev ~ /(^|[^|])\|[[:space:]]*$/ && prev !~ /^[- ]*[a-z]+: *\|$/) line = "|" line; prev = $0 }
        $0 !~ /^[[:space:]]*#/ &&
        line ~ /(^|[^|])\|[[:space:]]*grep[[:space:]]+(-[A-Za-z]+[[:space:]]+)*(-[A-Za-z]*q|--quiet|--silent)/ {
            print FILENAME ":" FNR ": " $0
        }' "${@:2}")
}

# lint_archive_plant <archive>: a copy of the archives with <archive>
# replaced by another tar.gz of that name; lint_tools must refuse it with a
# message naming it, before any docker command (a stub docker logs each call).
lint_archive_plant() {
    local name="$1" dir="$work/lint-plant/archives" bin="$work/lint-plant/bin" log="$work/lint-plant/docker.log" out st
    rm -rf "$dir" "$bin"; mkdir -p "$dir/content" "$bin"; : > "$log"
    cp "$work/lint-tools/"*.tar.gz "$dir/" 2>/dev/null || true
    printf '#!/bin/sh\nexit 0\n' > "$dir/content/tool"
    tar -czf "$dir/$name" -C "$dir/content" tool
    printf '#!/bin/sh\necho "$*" >> "%s"\n' "$log" > "$bin/docker"; chmod +x "$bin/docker"
    out=$(PATH="$bin:$PATH" lint_tools "$dir" "$dir/content" tool 2>&1) && st=0 || st=$?
    if [[ "$st" == 2 && "$out" == "$dir/$name: SHA-256 "*", want "* && ! -s "$log" ]]; then
        pass "lint: a planted $name with another SHA-256 is refused before any docker command: ${out#"$dir/"}"
    else
        fail "lint: a planted $name gives status $st, '$out', docker calls: '$(cat "$log")'"
    fi
}

# lint_shellcheck_plant <code> <line>: a script of a shebang and <line>
# through the step's shellcheck; <code> is the warning it must report on
# line 2, or "" for none.
lint_shellcheck_plant() {
    local want="$1" dir="$work/lint-plant/shellcheck" out st
    rm -rf "$dir"; mkdir -p "$dir"
    printf '%s\n' '#!/usr/bin/env bash' "$2" > "$dir/planted.sh"
    out=$(lint_tools "$work/lint-tools" "$dir" "${LINT_SHELLCHECK[@]}" planted.sh 2>&1) && st=0 || st=$?
    if [[ -n "$want" ]]; then
        [[ "$st" == 1 && "$out" == "planted.sh:2:"*": warning: "*"[$want]" && "$(wc -l <<< "$out")" == 1 ]] &&
            pass "lint: shellcheck: a planted warning fails: $out" ||
            fail "lint: shellcheck: planted '$2' gives status $st, '$out', want one $want warning on line 2"
        return
    fi
    # The plant is a note: shellcheck reports it at its default severity.
    local note=""
    if [[ "$st" == 0 && -z "$out" ]]; then
        note=$(lint_tools "$work/lint-tools" "$dir" shellcheck -f gcc planted.sh 2>&1) || true
    fi
    if [[ "$note" == "planted.sh:2:"*": note: "*"[SC2086]" ]]; then
        pass "lint: shellcheck: a note-level finding (SC2086) passes at --severity=warning"
    else
        fail "lint: shellcheck: planted '$2' gives status $st, '$out' at --severity=warning, '$note' without; want nothing, then an SC2086 note"
    fi
}

# lint_actionlint_plant <line> <want> <file> <line>...: a workflow <file>
# whose job's steps are the lines (later lines may add a job), through the
# step's actionlint; it must report one finding on line <line> holding
# <want>. For line 0 it must report nothing, and with a <want>, actionlint
# without SHELLCHECK_OPTS must report a finding holding <want> (a note).
lint_actionlint_plant() {
    local n="$1" want="$2" file="$3" dir="$work/lint-plant/actionlint" out st
    shift 3
    rm -rf "$dir"; mkdir -p "$dir/.github/workflows"
    printf '%s\n' 'on: push' 'jobs:' '  build:' '    runs-on: ubuntu-latest' '    steps:' "$@" > "$dir/.github/workflows/$file"
    out=$(lint_tools "$work/lint-tools" "$dir" "${LINT_ACTIONLINT[@]}" ".github/workflows/$file" 2>&1) && st=0 || st=$?
    if (( n == 0 )); then
        local note=""
        if [[ "$st" == 0 && -z "$out" && -n "$want" ]]; then
            note=$(lint_tools "$work/lint-tools" "$dir" "${LINT_ACTIONLINT[@]:2}" ".github/workflows/$file" 2>&1) || true
        fi
        if [[ "$st" != 0 || -n "$out" ]]; then
            fail "lint: actionlint: planted $file gives status $st, '$out', want nothing"
        elif [[ -z "$want" ]]; then
            pass "lint: actionlint: planted $file passes"
        elif [[ "$note" == *"$want"* ]]; then
            pass "lint: actionlint: planted $file passes at --severity=warning and reports $want without it"
        else
            fail "lint: actionlint: planted $file gives '$note' without --severity=warning, want '$want'"
        fi
    elif [[ "$st" == 1 && "$out" == ".github/workflows/$file:$n:"*"$want"* && "$(wc -l <<< "$out")" == 1 ]]; then
        pass "lint: actionlint: planted $file fails: $out"
    else
        fail "lint: actionlint: planted $file gives status $st, '$out', want one finding on line $n with '$want'"
    fi
}

# lint_pipe_plant <script>: a copy of the listed scripts with a grep -q at
# the end of a pipe added to <script>; the pipe check must report that line
# by its path from the repository root, and nothing else.
lint_pipe_plant() {
    local dir="$work/lint-plant/pipe" bar='|' line out want
    rm -rf "$dir"; mkdir -p "$dir"
    if ! (cd "$ROOT" && tar -c "${LINT_SCRIPTS[@]}") | tar -x -C "$dir"; then
        fail "lint: the pipe check on a planted grep -q in $1: cannot copy the listed scripts"
        return
    fi
    line="printf 'x\\n' $bar grep -q x"
    echo "$line" >> "$dir/$1"
    want="$1:$(wc -l < "$dir/$1"): $line"
    out=$(lint_pipes "$dir" "${LINT_SCRIPTS[@]}" 2>&1) || true
    [[ "$out" == "$want" ]] && pass "lint: the pipe check reports a planted grep -q in $1: $out" ||
        fail "lint: the pipe check on a planted grep -q in $1 gives '$out', want '$want'"
}

step_lint() {
    local f out archives="$work/lint-tools" missing=0 tools=1
    for f in "${LINT_SCRIPTS[@]}"; do
        [[ -f "$ROOT/$f" ]] || { fail "lint: $f of LINT_SCRIPTS is missing"; missing=1; }
    done
    (( missing )) || pass "lint: the ${#LINT_SCRIPTS[@]} scripts of LINT_SCRIPTS exist"
    out=$("${LINT_TREE[@]}" --root "$ROOT" shell-scripts "${LINT_SCRIPTS[@]}" 2>&1) && missing=0 || missing=$?
    lint_report "$missing" "$out"
    if ! docker info > /dev/null 2>&1; then
        fail "lint: docker info fails; shellcheck, actionlint and ruff run in a container"
        tools=0
    fi
    rm -rf "$archives"
    if out=$(lint_fetch "$archives"); then
        for f in "$SHELLCHECK_ARCHIVE $SHELLCHECK_SHA256" "$ACTIONLINT_ARCHIVE $ACTIONLINT_SHA256" "$RUFF_ARCHIVE $RUFF_SHA256"; do
            out=$(archive_ok "$archives/${f% *}" "${f#* }") && pass "lint: ${f% *} has its pinned SHA-256" || fail "lint: $out"
        done
    else
        while IFS= read -r f; do fail "lint: $f"; done <<< "$out"
    fi
    lint_archive_plant "$SHELLCHECK_ARCHIVE"
    lint_archive_plant "$ACTIONLINT_ARCHIVE"
    lint_archive_plant "$RUFF_ARCHIVE"
    if (( tools )); then
        lint_tool_cases "$archives"
    fi
    lint_pipe_plant dev.sh
    lint_pipe_plant contrib/devtools/run-unit-suites.sh
    out=$(lint_pipes "$ROOT" < /dev/null 2>&1) || true
    [[ "$out" == "no files to check" ]] && pass "lint: the pipe check reports a call without files" ||
        fail "lint: the pipe check without files gives '$out'"
    out=$(lint_report 0 "neither")
    [[ "$out" == "FAIL  lint: "*": neither" ]] && pass "lint: an output without a PASS or FAIL line fails" ||
        fail "lint: an output without a PASS or FAIL line gives '$out'"

    for f in "${LINT_SCRIPTS[@]}"; do
        bash -n "$ROOT/$f" && pass "lint: bash -n $f" || fail "lint: bash -n $f"
    done
    lint_source "$archives" "$tools"
    out=$(lint_pipes "$ROOT" "${LINT_SCRIPTS[@]}" 2>&1) || true
    if [[ -z "$out" ]]; then
        pass "lint: no grep -q at the end of a pipe in ${#LINT_SCRIPTS[@]} scripts"
    else
        while IFS= read -r f; do fail "lint: grep -q at the end of a pipe (capture the output first): $f"; done <<< "$out"
    fi
    lint_uses
}

# lint_tool_cases <archive dir>: the versions of the tools and the planted
# cases that run them.
lint_tool_cases() {
    local out
    out=$(lint_tools "$1" "$ROOT" shellcheck --version 2>&1) || true
    [[ "$out" == *"version: $SHELLCHECK_VERSION"* ]] && pass "lint: shellcheck version $SHELLCHECK_VERSION" ||
        fail "lint: shellcheck --version gives '$out', want $SHELLCHECK_VERSION"
    out=$(lint_tools "$1" "$ROOT" actionlint -version 2>&1) || true
    [[ "${out%%$'\n'*}" == "$ACTIONLINT_VERSION" ]] && pass "lint: actionlint version $ACTIONLINT_VERSION" ||
        fail "lint: actionlint -version gives '$out', want $ACTIONLINT_VERSION"
    lint_shellcheck_plant SC2034 'x=1'
    lint_shellcheck_plant '' "printf '%s\n' \$1"
    lint_actionlint_plant 6 '[expression]' step-id.yml '      - run: echo "${{ steps.no-such-step.outputs.value }}"'
    lint_actionlint_plant 7 '[job-needs]' needs.yml '      - run: echo' '  second:' '    needs: [no-such-job]' \
        '    runs-on: ubuntu-latest' '    steps:' '      - run: echo'
    lint_actionlint_plant 6 'SC2034:warning' run-unused-variable.yml '      - run: x=1'
    lint_actionlint_plant 0 'SC2086:info' run-note.yml '      - run: printf "%s\n" $HOME'
    lint_actionlint_plant 0 '' plain.yml '      - run: echo'
    out=$(lint_tools "$1" "$ROOT" ruff --version 2>&1) || true
    [[ "$out" == "ruff $RUFF_VERSION" ]] && pass "lint: ruff version $RUFF_VERSION" ||
        fail "lint: ruff --version gives '$out', want ruff $RUFF_VERSION"
    lint_ruff_plant "$1"
    lint_yaml_plant "$1"
}

# lint_tools_on_tree <archive dir>: shellcheck on the scripts of LINT_SCRIPTS
# and actionlint on the workflows and actions, one FAIL line per finding.
lint_tools_on_tree() {
    local archives="$1" f out st
    out=$(lint_tools "$archives" "$ROOT" "${LINT_SHELLCHECK[@]}" "${LINT_SCRIPTS[@]}" 2>&1) && st=0 || st=$?
    if [[ "$st" == 0 && -z "$out" ]]; then
        pass "lint: shellcheck --severity=warning ${LINT_SCRIPTS[*]}"
    else
        while IFS= read -r f; do fail "lint: shellcheck (status $st): $f"; done <<< "$out"
    fi
    for f in lint_workflows lint_actions; do
        out=$("$f" "$archives" "$ROOT" 2>&1) && st=0 || st=$?
        lint_report "$st" "$out"
    done
}

# lint_actionlint <archive dir> <tree> <file>...: actionlint on the files,
# relative to <tree>; prints a PASS line or one FAIL line per finding.
lint_actionlint() {
    local out st=0
    out=$(lint_tools "$1" "$2" "${LINT_ACTIONLINT[@]}" "${@:3}" 2>&1) || st=$?
    [[ "$st" != 0 || -n "$out" ]] || { echo "PASS actionlint ${*:3}"; return; }
    sed "s/^/FAIL actionlint (status $st): /" <<< "$out"
    return 1
}

# lint_workflows <archive dir> <tree>: actionlint on .github/workflows/*.yml
# and *.yaml of <tree>.
lint_workflows() {
    local list paths=()
    list=$(cd "$2" && find .github/workflows -maxdepth 1 \( -name '*.yml' -o -name '*.yaml' \) | LC_ALL=C sort)
    [[ -n "$list" ]] || { echo "FAIL no workflows under .github/workflows/"; return 1; }
    mapfile -t paths <<< "$list"
    lint_actionlint "$1" "$2" "${paths[@]}"
}

# lint_actions <archive dir> <tree>: actionlint and the pipe check on the
# steps of the composite actions of the git work tree <tree>. actionlint reads
# workflows only, so lint-tree.py action-workflows writes each action as one,
# with every step on its line of the action file.
lint_actions() {
    local dir="$work/lint-actions" list paths=() out st=0
    rm -rf "$dir"; mkdir -p "$dir/.github"
    "${LINT_TREE[@]}" --root "$2" action-workflows "$dir" || st=1
    list=$(cd "$dir" && find .github -type f | LC_ALL=C sort)
    [[ -n "$list" ]] || return 1
    mapfile -t paths <<< "$list"
    lint_actionlint "$1" "$dir" "${paths[@]}" || st=1
    out=$(lint_pipes "$2" "${paths[@]}" 2>&1) || true
    [[ -n "$out" ]] || { echo "PASS no grep -q at the end of a pipe in ${paths[*]}"; return "$st"; }
    sed 's/^/FAIL grep -q at the end of a pipe (capture the output first): /' <<< "$out"
    return 1
}

# lint_yaml_plant <archive dir>: lint_workflows and lint_actions on a git work
# tree with a planted .yaml workflow and contrib/devtools/test/data/
# planted-action.yml; they must report exactly the errors, each on its line.
lint_yaml_plant() {
    local dir="$work/lint-plant/yaml" action=.github/actions/planted/action.yml bar='|' out want unused
    unused="shellcheck reported issue in this script: SC2034:warning:1:1: x appears unused. Verify use (or export if used externally) [shellcheck]"
    rm -rf "$dir"; mkdir -p "$dir/.github/workflows" "$dir/${action%/*}"
    printf '%s\n' 'on: push' 'jobs:' '  build:' '    runs-on: ubuntu-latest' '    steps:' '      - run: echo' |
        tee "$dir/.github/workflows/plain.yml" > "$dir/.github/workflows/planted.yaml"
    echo '      - run: x=1' >> "$dir/.github/workflows/planted.yaml"
    cp "$ROOT/contrib/devtools/test/data/planted-action.yml" "$dir/$action"
    git -C "$dir" init -q && git -C "$dir" add -A || { fail "lint: actionlint: cannot make the plant tree"; return; }
    want=$(printf 'FAIL actionlint (status 1): %s\n' ".github/workflows/planted.yaml:7:9: $unused" \
        "$action:10:7: $unused" "$action:13:7: $unused" "$action:16:7: $unused" "$action:17:22: $unused" \
        "$action:22:22: property \"wrod\" is not defined in object type {word: string} [expression]"
        echo "FAIL grep -q at the end of a pipe (capture the output first): $action:20:         printf 'x\n' $bar grep -q x")
    out=$({ lint_workflows "$1" "$dir"; lint_actions "$1" "$dir"; } 2>&1 | grep -v '^PASS ') || true
    [[ "$out" == "$want" ]] && pass "lint: actionlint: the planted errors in a .yaml workflow and in an action fail, on their lines" ||
        fail "lint: actionlint: the planted workflow and action give '$out', want '$want'"
}

# lint_report <status> <output>: one PASS or FAIL line per line of
# lint-tree.py's output; a failure without a FAIL line, and an output with
# neither, fail with the output.
lint_report() {
    local line
    [[ $'\n'"$2" == *$'\n'"FAIL "* || ( "$1" == 0 && $'\n'"$2" == *$'\n'"PASS "* ) ]] ||
        fail "lint: lint-tree.py (status $1): ${2//$'\n'/ | }"
    while IFS= read -r line; do
        case "$line" in
            "PASS "*) pass "lint: ${line#PASS }" ;;
            "FAIL "*) fail "lint: ${line#FAIL }" ;;
        esac
    done <<< "$2"
}

# lint_python <archive dir> <tree>: ruff on the Python files of the git work
# tree <tree> (lint-tree.py python-files), its output and status filtered by
# lint-tree.py ruff-output; prints their PASS and FAIL lines.
lint_python() {
    local archives="$1" tree="$2" dir="$work/lint-python" pyfiles=() f st=0
    rm -rf "$dir"; mkdir -p "$dir"
    "${LINT_TREE[@]}" --root "$tree" python-files "$dir/files" || return 1
    while IFS= read -r -d '' f; do pyfiles+=("$f"); done < "$dir/files"
    (( ${#pyfiles[@]} > 0 )) || { echo "FAIL no Python files to check"; return 1; }
    lint_tools "$archives" "$tree" "${LINT_RUFF[@]}" "${pyfiles[@]}" > "$dir/ruff" 2>&1 || st=$?
    "${LINT_TREE[@]}" --root "$tree" ruff-output "$dir/ruff" "$st"
}

# lint_ruff_plant <archive dir>: lint_python on a git work tree of planted
# files; it must report exactly the findings in the files without an allow
# entry, in a script without .py too, and nothing for the clean file.
lint_ruff_plant() {
    local dir="$work/lint-plant/ruff" out st=0 want
    rm -rf "$dir"; mkdir -p "$dir/contrib/devtools" "$dir/test/functional"
    cp "$ROOT/contrib/devtools/lint-ruff.toml" "$dir/contrib/devtools/"
    echo 'contrib/allowed.py F401' > "$dir/contrib/devtools/lint-allow.txt"
    printf 'import os\n' | tee "$dir/contrib/allowed.py" > "$dir/test/functional/unused.py"
    printf 'import os\n\nprint(os.sep)\n' > "$dir/contrib/clean.py"
    printf '#!/usr/bin/env python3\nprint(undefined_name)\n' > "$dir/contrib/example-tool"
    printf 'print(undefined_name)\n' > "$dir/test/functional/undefined.py"
    printf 'def f(:\n    pass\n' > "$dir/test/functional/syntax.py"
    git -C "$dir" init -q && git -C "$dir" add -A || { fail "lint: ruff: cannot make the plant tree"; return; }
    out=$(lint_python "$1" "$dir" 2>&1) || st=$?
    want=$(printf 'FAIL ruff: %s\n' 'contrib/example-tool:2:7: F821 Undefined name `undefined_name`' \
        'test/functional/syntax.py:1:7: invalid-syntax: Expected a parameter or the end of the parameter list' \
        'test/functional/syntax.py:1:8: invalid-syntax: Expected `)`, found newline' \
        'test/functional/undefined.py:1:7: F821 Undefined name `undefined_name`' \
        'test/functional/unused.py:1:8: F401 [*] `os` imported but unused')
    [[ "$st" == 1 && "$out" == "PASS 6 Python files under test/functional/ and contrib/"$'\n'"$want" ]] && pass "lint: ruff: the planted findings fail, the allowed and the clean file pass: ${out//$'\n'/ | }" ||
        fail "lint: ruff: the plants give status $st, '${out//$'\n'/ | }'"
}

# lint_source <archive dir> <tools>: the tests of lint-tree.py, its checks
# of this tree and, when <tools> is 1, ruff on its Python files.
lint_source() {
    local out st=0
    out=$(cd "$ROOT" && python3 -I -B -m unittest discover -s contrib/devtools/test -p test_lint_tree.py 2>&1) || st=$?
    [[ "$st" == 0 ]] && pass "lint: the tests of lint-tree.py: $(grep '^Ran ' <<< "$out")" ||
        { echo "$out"; fail "lint: the tests of lint-tree.py fail (status $st)"; }
    out=$("${LINT_TREE[@]}" --root "$ROOT" check 2>&1) && st=0 || st=$?
    lint_report "$st" "$out"
    if (( $2 )); then
        lint_tools_on_tree "$1"
        out=$(lint_python "$1" "$ROOT" 2>&1) && st=0 || st=$?
        lint_report "$st" "$out"
    fi
}

# unpinned_uses <dir>: prints every line of the *.yml and *.yaml files under
# <dir> that holds uses: as a key and names neither a local action
# (uses: ./<path>) nor a published action by full commit with its version in
# a comment (uses: <owner>/<repo>[/<path>]@<40 hex>  # v<version>, with an
# optional "- " before it), as "<file>:<line>: <rule>: <line>", the file
# relative to the parent of <dir>. Comment lines are skipped; any other form
# (quoted, flow) is reported. A <dir> without such files is reported too.
UNPINNED_USES="uses: must be a local action (./...) or owner/repo[/path]@<40-hex commit>  # <version>"
unpinned_uses() {
    local base name f n line files=0
    local comment='^[[:space:]]*#'
    local key="(^|[^A-Za-z0-9_-])[\"']?uses[\"']?[[:space:]]*:"
    local item='^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]+'
    local local_action="$item"'\./[^[:space:]#]+[[:space:]]*$'
    local pinned="$item"'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}[[:space:]]+# v[0-9][0-9A-Za-z.+-]*[[:space:]]*$'
    base=$(dirname "$1") name=$(basename "$1")
    while IFS= read -r -d '' f; do
        files=$((files + 1)) n=0
        while IFS= read -r line || [[ -n "$line" ]]; do
            n=$((n + 1))
            [[ ! "$line" =~ $comment && "$line" =~ $key ]] || continue
            [[ "$line" =~ $local_action || "$line" =~ $pinned ]] ||
                echo "$f:$n: $UNPINNED_USES: ${line#"${line%%[![:space:]]*}"}"
        done < "$base/$f"
    done < <(cd "$base" && find "$name" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | LC_ALL=C sort -z)
    (( files > 0 )) || echo "$name: no *.yml or *.yaml files"
}

# lint_uses_plant <want> <file> <line>...: a copy of .github in $work with one
# workflow <file> whose steps are the lines; the rule must report line <want>
# of it (0: nothing).
lint_uses_plant() {
    local want="$1" file="$2" dir="$work/uses-plant/.github" out expect=""
    shift 2
    rm -rf "$dir"; mkdir -p "$dir/workflows"
    printf '%s\n' 'on: push' 'jobs:' '  build:' '    runs-on: ubuntu-latest' '    steps:' "$@" > "$dir/workflows/$file"
    out=$(unpinned_uses "$dir")
    local label line
    for line in "$@"; do [[ -n "${label:-}" || "$line" != *uses* ]] || label="${line#"${line%%[![:space:]]*}"}"; done
    if (( want > 0 )); then
        expect=$(sed -n "${want}p" "$dir/workflows/$file")
        expect=".github/workflows/$file:$want: $UNPINNED_USES: ${expect#"${expect%%[![:space:]]*}"}"
    fi
    if [[ "$out" != "$expect" ]]; then
        fail "lint: uses: planted '$label' in $file gives '$out', want '${expect:-nothing}'"
    elif (( want > 0 )); then
        pass "lint: uses: planted '$label' in $file fails: $out"
    else
        pass "lint: uses: planted '$label' in $file passes"
    fi
}

lint_uses() {
    local sha=d23441a48e516b6c34aea4fa41551a30e30af803 out f
    lint_uses_plant 6 unpinned.yml '      - uses: actions/checkout@v6'
    lint_uses_plant 6 short.yml '      - uses: actions/checkout@d23441a  # v6.1.0'
    lint_uses_plant 6 no-version.yml "      - uses: actions/checkout@$sha"
    lint_uses_plant 6 branch-comment.yml "      - uses: actions/checkout@$sha  # main"
    lint_uses_plant 0 pinned.yml "      - uses: actions/checkout@$sha  # v6.1.0"
    lint_uses_plant 0 pinned-key.yml '      - name: checkout' "        uses: actions/checkout@$sha  # v6.1.0"
    lint_uses_plant 0 pinned-path.yml '      - uses: actions/cache/save@caa296126883cff596d87d8935842f9db880ef25  # v5.1.0'
    lint_uses_plant 0 local.yml '      - uses: ./.github/actions/yacoin-build-image'
    lint_uses_plant 0 comment.yml '      # uses: actions/checkout@v6' '      - run: echo'
    lint_uses_plant 6 flow.yml '      - { uses: actions/checkout@v6 }'
    lint_uses_plant 6 quoted.yml "      - uses: \"actions/checkout@$sha\"  # v6.1.0"
    lint_uses_plant 7 unpinned-key.yaml '      - name: checkout' '        uses: actions/checkout@v6'
    rm -rf "$work/uses-plant"; mkdir -p "$work/uses-plant/.github"
    out=$(unpinned_uses "$work/uses-plant/.github")
    [[ "$out" == ".github: no *.yml or *.yaml files" ]] && pass "lint: uses: a directory without workflows is reported" ||
        fail "lint: uses: a directory without workflows gives '$out'"
    out=$(unpinned_uses "$ROOT/.github")
    if [[ -z "$out" ]]; then
        pass "lint: every uses: under .github/ names a local action or a published action by full commit SHA with its version in a comment"
    else
        while IFS= read -r f; do fail "lint: $f"; done <<< "$out"
    fi
}

# The format step's tool: the test image's clang-format-19 (FORMAT_TOOL, a
# test hook, names another program), with its clang-format-diff-19.
FORMAT_TOOL="${FORMAT_TOOL:-clang-format-19}"
# The files the format step checks: C and C++ files outside the vendored code.
FORMAT_PATHSPEC=('*.h' '*.hpp' '*.c' '*.cc' '*.cpp' ':(exclude)src/leveldb/' ':(exclude)src/secp256k1/'
                 ':(exclude)src/univalue/' ':(exclude)src/crypto/ctaes/' ':(exclude)src/scrypt-jane/' ':(exclude)src/tinyformat.h')
# The diff of the changed lines, with the context, hunk merging, algorithm,
# rename detection, path quoting, prefixes, colour, external diff and text
# conversion given, which git's configuration could otherwise change.
FORMAT_DIFF=(-c core.quotePath=false --no-optional-locks diff -U0 --inter-hunk-context=0 -M --diff-algorithm=myers
             --indent-heuristic --no-textconv --no-color --no-ext-diff --no-relative --src-prefix=a/ --dst-prefix=b/)
FORMAT_HELPER=contrib/devtools/format-changed-lines.py

# format_image: the image the format step runs in: FORMAT_IMAGE, which must
# exist (it is not pulled or built), or else the debian.13 image built from
# ci/containers/Dockerfile.debian.13 (run.sh's build_image).
format_image() {
    if [[ -n "${FORMAT_IMAGE:-}" ]]; then
        docker image inspect "$FORMAT_IMAGE" > /dev/null 2>&1 || { echo "there is no image $FORMAT_IMAGE (FORMAT_IMAGE)"; return 1; }
        echo "$FORMAT_IMAGE"
        return 0
    fi
    if ! (build_image "$TEST_IMAGE") > "$work/format-image.log" 2>&1; then
        tail -n 20 "$work/format-image.log"; echo "cannot build the $TEST_IMAGE image (log: $work/format-image.log)"
        return 1
    fi
    echo "$LOCAL_REPO:$TEST_IMAGE"
}


# format_tools <tree> <input dir> <command> [arg...]: runs the command in
# the step's image (format_img) without network, with contrib/devtools/ at
# /tools, <tree> as the working directory /w and <input dir> at /in, all
# read-only; the command reads /in/diff on stdin when it exists.
format_tools() {
    local tree="$1" input="$2"
    shift 2
    # shellcheck disable=SC2016 # expanded inside the container
    docker run --rm --network none --platform linux/amd64 -v "$ROOT/contrib/devtools:/tools:ro" \
        -v "$input:/in:ro" -v "$tree:/w:ro" -w /w --entrypoint bash "${format_img:-}" \
        -c 'if [ -f /in/diff ]; then exec "$@" < /in/diff; fi
            exec "$@"' _ "$@"
}

# format_diff <tree> <base> <out>: the diff of the checked files from <base>
# to the work tree of <tree>, and each untracked file among them as wholly
# added, into <out>; the untracked files' names go into <out>.untracked.
format_diff() {
    local tree="$1" base="$2" out="$3" f st
    git -C "$tree" "${FORMAT_DIFF[@]}" "$base" -- "${FORMAT_PATHSPEC[@]}" > "$out" || return 1
    git -C "$tree" ls-files -z --others --exclude-standard -- "${FORMAT_PATHSPEC[@]}" > "$out.untracked" || return 1
    while IFS= read -r -d '' f; do
        st=0
        git -C "$tree" -c core.quotePath=false diff --no-index -U0 --no-textconv --no-color --no-ext-diff \
            --src-prefix=a/ --dst-prefix=b/ -- /dev/null "$f" >> "$out" || st=$?
        (( st == 1 )) || return 1
    done < "$out.untracked"
}

# format_check <tree> [base]: the format check of the lines the
# work tree of <tree> adds or modifies from <base> (default: the merge base
# of HEAD and origin/master). Prints the range, what it found and a last
# line "PASS  format: ..." or "FAIL  format: ..."; returns 0 (pass), 1 (a
# line to format) or 2 (an error).
format_check() {
    local tree="$1" base="${2:-}" dir="$work/format-run" range head files out note st n
    rm -rf "$dir"; mkdir -p "$dir"
    if [[ -z "$base" ]]; then
        if ! base=$(git -C "$tree" merge-base HEAD refs/remotes/origin/master 2> /dev/null); then
            echo "FAIL  format: no merge base of HEAD and origin/master in $tree; set FORMAT_BASE to the commit to compare with"
            return 2
        fi
    fi
    if ! base=$(git -C "$tree" rev-parse --verify -q "$base^{commit}"); then
        echo "FAIL  format: the base '$base' is no commit in $tree"
        return 2
    fi
    head=$(git -C "$tree" rev-parse HEAD) range="$base..$head"
    if ! format_diff "$tree" "$base" "$dir/diff"; then
        echo "FAIL  format: $range: git diff fails"
        return 2
    fi
    if [[ -s "$dir/diff.untracked" ]] || ! git -C "$tree" --no-optional-locks diff --quiet HEAD -- "${FORMAT_PATHSPEC[@]}"; then
        echo "format: range $range and the uncommitted changes"
    else
        echo "format: range $range"
    fi
    if ! files=$(python3 -I -B "$ROOT/$FORMAT_HELPER" -files < "$dir/diff" 2>&1); then
        echo "$files"; echo "FAIL  format: $range: $FORMAT_HELPER cannot read the diff"
        return 2
    fi
    if [[ -z "$files" ]]; then
        echo "PASS  format: $range: no added or modified C++ lines"
        return 0
    fi
    out=$(format_tools "$tree" "$dir" python3 -I -B "/tools/${FORMAT_HELPER##*/}" -binary "$FORMAT_TOOL" \
            -style-file /w/.clang-format -note-heading "NOTE  format: $range: not required:" 2>&1) && st=0 || st=$?
    if (( st == 1 )); then
        # The "<file>:<line>: <text>" lines (the diffs' lines start with
        # "-", "+", " ", "@" or a backslash).
        n=$(awk '/^NOTE  format: / { exit } /^[^-+ @\\]/ && /:[0-9]+: / { n++ } END { print n + 0 }' <<< "$out")
        echo "$out"; echo "FAIL  format: $range: $n added or modified line(s) need the formatting marked (required) above"
        return 1
    elif (( st != 0 )); then
        echo "$out"; echo "FAIL  format: $range: ${FORMAT_HELPER##*/} exits with status $st"
        return 2
    fi
    note=$(format_tools "$tree" "$dir" clang-format-diff-19 -binary "$FORMAT_TOOL" -p1 -style file:/w/.clang-format 2>&1) &&
        st=0 || st=$?
    if (( st == 1 )) && [[ "$note" == "--- "* ]]; then
        echo "NOTE  format: $range: not required: the expected formatting of other lines clang-format formats with them," \
            "and the expected order of #include lines and using declarations:"
        echo "$note"
    elif (( st != 0 )) || [[ -n "$note" ]]; then
        echo "$note"; echo "FAIL  format: $range: clang-format-diff-19 exits with status $st"
        return 2
    fi
    echo "PASS  format: $range: the added or modified C++ lines of $(wc -l <<< "$files") file(s) are formatted"
}

# format_style_check <tree>: the version of clang-format and whether it
# reads <tree>'s .clang-format; prints a line and fails on an error.
# format_style_files <tree>: prints each tracked .clang-format other than the
# root one and each .clang-format-ignore.
format_style_check() {
    local out
    # shellcheck disable=SC2016 # expanded inside the container
    out=$(format_tools "$1" "$work/format-empty" bash -c \
        '"$0" --version && "$0" -style=file:/w/.clang-format --dump-config > /dev/null' "$FORMAT_TOOL" 2>&1) || {
        echo "$out"; return 1; }
    [[ "$out" == *"clang-format version 19.1.7 "* ]] || { echo "$out (want 19.1.7)"; return 1; }
    echo "${out%%$'\n'*}"
}
format_style_files() {
    local f
    [[ -f "$1/.clang-format" ]] || echo ".clang-format (missing at the root)"
    while IFS= read -r -d '' f; do
        [[ "$f" == .clang-format ]] || echo "$f"
    done < <(git -C "$1" -c core.quotePath=false ls-files -z -- ':(glob)**/.clang-format' ':(glob)**/.clang-format-ignore')
}

# For the format step's plant scripts: put <file> <line>... writes the lines
# into <file>; plant_git is git with a fixed identity and no signing or
# hooks of the caller's configuration.
put() { local f="$1"; shift; mkdir -p "$(dirname "$f")"; printf '%s\n' "$@" > "$f"; }
plant_git() {
    git -c user.name=plant -c user.email=plant@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}

# format_expect <output> <expectation>...: prints the first expectation the
# output does not meet and fails. "<line": a line before the note heading,
# ">line": a line after it, "*text": a line holds the text, "^text": no line
# holds it.
format_expect() {
    local out="$1" req note e
    shift
    req=${out%%$'\n'NOTE  format:*} note=${out#"$req"}
    for e in "$@"; do
        case "$e" in
            '<'*) grep -Fxq -- "${e:1}" <<< "$req" || { echo "no line '${e:1}' before the note"; return 1; } ;;
            '>'*) grep -Fxq -- "${e:1}" <<< "$note" || { echo "no line '${e:1}' in the note"; return 1; } ;;
            '*'*) grep -Fq -- "${e:1}" <<< "$out" || { echo "no line holds '${e:1}'"; return 1; } ;;
            '^'*) ! grep -Fq -- "${e:1}" <<< "$out" || { echo "a line holds '${e:1}'"; return 1; } ;;
            *) echo "unknown expectation '$e'"; return 1 ;;
        esac
    done
}

# format_case <name> <status> <base script> <change script> [expectation...]:
# a throw-away git repository with the tree's .clang-format and the files of
# <base script> as its first commit, which refs/remotes/origin/master names;
# <change script> then changes it (commits, work tree, refs). format_check
# (with the base plant_base names, if set) must return <status>, name the
# range with HEAD's full id, leave git ls-files -s and git status
# --porcelain as they were, and meet each expectation (format_expect).
format_case() {
    local name="$1" want="$2" r="$work/format-plant/$1" out st before after why="" base=""
    rm -rf "$r"; mkdir -p "$r"
    if ! (cd "$r" && plant_git init -q && cp "$ROOT/.clang-format" . && eval "$3" && plant_git add -A &&
          plant_git commit -qm base && plant_git update-ref refs/remotes/origin/master HEAD && eval "$4") > "$r.log" 2>&1; then
        fail "format: plant $name: cannot make the repository: $(tail -n 1 "$r.log")"
        return
    fi
    shift 4
    [[ -z "${plant_base:-}" ]] || base=$(git -C "$r" rev-parse "$plant_base")
    before=$(git -C "$r" ls-files -s; git -C "$r" status --porcelain)
    out=$(format_check "$r" "$base" 2>&1) && st=0 || st=$?
    after=$(git -C "$r" ls-files -s; git -C "$r" status --porcelain)
    if [[ "$st" != "$want" ]]; then
        why="status $st, want $want"
    elif (( st != 2 )) && [[ "$out" != "format: range "[0-9a-f]*"..$(git -C "$r" rev-parse HEAD)"* ]]; then
        why="no range line with HEAD's id first"
    elif [[ "$before" != "$after" ]]; then
        why="git ls-files -s or git status --porcelain changed"
    else
        why=$(format_expect "$out" "$@") || true
    fi
    if [[ -z "$why" ]]; then
        pass "format: plant $name: status $st as expected"
    else
        printf '%s\n' "$out" | sed 's/^/    /'
        fail "format: plant $name: $why"
    fi
}

# format_style_plants: a .clang-format with an unknown key fails the style
# check; a tracked .clang-format below the root and a .clang-format-ignore
# are listed.
format_style_plants() {
    local dir="$work/format-plant/style" out st
    rm -rf "$dir"; mkdir -p "$dir/src"
    printf 'Language: Cpp\nNoSuchKey: 1\n' > "$dir/.clang-format"
    out=$(format_style_check "$dir" 2>&1) && st=0 || st=$?
    [[ "$st" == 1 && "$out" == *"unknown key 'NoSuchKey'"* ]] &&
        pass "format: a .clang-format with an unknown key fails: $(grep -m 1 'unknown key' <<< "$out")" ||
        fail "format: a .clang-format with an unknown key gives status $st, '${out//$'\n'/ | }'"
    cp "$ROOT/.clang-format" "$dir/.clang-format"; cp "$ROOT/.clang-format" "$dir/src/.clang-format"
    : > "$dir/.clang-format-ignore"
    out=$( (cd "$dir" && plant_git init -q && plant_git add -A) && format_style_files "$dir" 2>&1) || true
    [[ "$out" == ".clang-format-ignore"$'\n'"src/.clang-format" ]] &&
        pass "format: a tracked src/.clang-format and .clang-format-ignore are reported: ${out//$'\n'/, }" ||
        fail "format: the style-file plant gives '${out//$'\n'/ | }'"
}

format_plants() {
    format_style_plants
    local inc="put i.cpp '#include <b.h>' '#include <c.h>' '' 'int e = 1;'"
    local body2="put f.cpp 'int f()' '{' '  int a = 1;' '  return a;' '}'"
    local none='*no added or modified C++ lines'
    # A changed line, an added line and a new file, badly formatted.
    format_case changed-line 1 "put a.cpp 'int a = 1;' 'int b = 2;'" "put a.cpp 'int a = 1;' 'int b=2;'" \
        '<a.cpp:2: int b=2;' '<+int b = 2;'
    format_case added-line-header 1 "put a.h 'int a = 1;'" "put a.h 'int a = 1;' 'int  c=3;'" '<a.h:2: int  c=3;' '<+int c = 3;'
    format_case new-file 1 "put a.cpp 'int a = 1;'" "put n.cpp 'int  n=1;'; plant_git add n.cpp; plant_git commit -qm n" \
        '<n.cpp:1: int  n=1;'
    # Untouched badly formatted lines.
    format_case untouched-line 0 "put c.cpp 'int  c=3;' 'int d = 4;'" "put c.cpp 'int  c=3;' 'int d = 5;'" \
        '^(required)' '^NOTE' '*the added or modified C++ lines of 1 file(s) are formatted'
    format_case untouched-line-next-to-a-changed-one 1 "put c.cpp 'int  c=3;' 'int d = 4;'" \
        "put c.cpp 'int  c=3;' 'int d=5;'" '<c.cpp:2: int d=5;' '^c.cpp:1:' '^+int c = 3;'
    # Units clang-format formats as one.
    format_case call-well-formatted-change 0 "put g.cpp 'int f(int a, int b, int c);' 'int g = f(1,' '    2 ,' '    3);'" \
        "put g.cpp 'int f(int a, int b, int c);' 'int g = f(4,' '    2 ,' '    3);'" '^(required)' '>+    2,'
    format_case call-badly-formatted-change 1 "put g.cpp 'int f(int a, int b, int c);' 'int g = f(1,' '    2 ,' '    3);'" \
        "put g.cpp 'int f(int a, int b, int c);' 'int g = f(4 ,' '    2 ,' '    3);'" \
        '<g.cpp:2: int g = f(4 ,' '<+int g = f(4,' '^g.cpp:3:' '>+    2,'
    format_case define-well-formatted-change 0 "put m.cpp '#define SUM(a, b) \\' '    ((a)+(b))' 'int s = SUM(1, 2);'" \
        "put m.cpp '#define ADD(a, b) \\' '    ((a)+(b))' 'int s = ADD(1, 2);'" '^(required)' '>+    ((a) + (b))'
    format_case define-badly-formatted-change 1 "put m.cpp '#define SUM(a, b) \\' '    ((a)+(b))' 'int s = SUM(1, 2);'" \
        "put m.cpp '#define ADD(a,b) \\' '    ((a)+(b))' 'int s = ADD(1, 2);'" \
        '<m.cpp:1: #define ADD(a,b) \' '<+#define ADD(a, b) \' '^m.cpp:2:' '>+    ((a) + (b))'
    format_case include-added-at-the-top 0 "$inc" "put i.cpp '#include <d.h>' '#include <b.h>' '#include <c.h>' '' 'int e = 1;'" \
        '^(required)' '>-#include <d.h>' '>+#include <d.h>'
    format_case include-added-at-the-end 0 "$inc" "put i.cpp '#include <b.h>' '#include <c.h>' '#include <a.h>' '' 'int e = 1;'" \
        '^(required)' '>+#include <a.h>' '>-#include <a.h>'
    format_case include-with-bad-spacing 1 "$inc" "put i.cpp '#include <b.h>' '#include <c.h>' '#include  <d.h>' '' 'int e = 1;'" \
        '<i.cpp:3: #include  <d.h>' '<+#include <d.h>'
    format_case using-added-to-an-unsorted-block 0 \
        "put u.cpp '#include <string>' '#include <vector>' 'using std::vector;' 'using std::string;' '' 'int u = 1;'" \
        "put u.cpp '#include <string>' '#include <vector>' 'using std::vector;' 'using std::string;' 'using std::size_t;' '' 'int u = 1;'" \
        '^(required)' '>+using std::size_t;'
    format_case macro-lines-joined 1 "put j.cpp '#define SUM(a, b) \\' '    ((a) + (b))'" \
        "put j.cpp '#define SUM(a, b) \\' '    ((a) + (b)) \\' '    + 1'" '<j.cpp:2:     ((a) + (b)) \' '<j.cpp:3:     + 1'
    # Whitespace in front of an added line.
    format_case access-label-without-empty-line 1 "put c.h 'class C' '{' 'public:' '    int a;' '};'" \
        "put c.h 'class C' '{' 'public:' '    int a;' 'private:' '    int b;' '};'" '<c.h:5: private:' '^c.h:6:'
    format_case added-line-indented-wrongly 1 "put f.cpp 'int f()' '{' '    return 1;' '}'" \
        "put f.cpp 'int f()' '{' '    int a = 1;' '  return a;' '}'" '<f.cpp:4:   return a;' '<+    return a;' '^f.cpp:3:'
    format_case added-line-with-the-style-indentation-in-a-2-space-body 1 "$body2" \
        "put f.cpp 'int f()' '{' '  int a = 1;' '    int b = 2;' '  return a;' '}'" '<f.cpp:4:     int b = 2;' '<+  int b = 2;'
    format_case added-line-with-the-indentation-of-a-2-space-body 0 "$body2" \
        "put f.cpp 'int f()' '{' '  int a = 1;' '  int b = 2;' '  return a;' '}'" '^(required)'
    format_case first-line-of-a-2-space-body-with-2-spaces 1 "put f.cpp 'int f()' '{' '  return 1;' '}'" \
        "put f.cpp 'int f()' '{' '  int a = 1;' '  return 1;' '}'" '<f.cpp:3:   int a = 1;' '<+    int a = 1;'
    format_case first-line-of-a-2-space-body-with-4-spaces 0 "put f.cpp 'int f()' '{' '  return 1;' '}'" \
        "put f.cpp 'int f()' '{' '    int a = 1;' '  return 1;' '}'" '^(required)'
    format_case three-added-empty-lines 1 "put e.cpp 'int a = 1;' 'int b = 2;'" "put e.cpp 'int a = 1;' '' '' '' 'int b = 2;'" \
        '*e.cpp:4: '
    format_case added-whitespace-only-line 1 "put w.cpp 'void f()' '{' '    a();' '    b();' '}'" \
        "put w.cpp 'void f()' '{' '    a();' '    ' '    b();' '}'" '<w.cpp:4:     '
    format_case added-line-before-three-empty-lines 0 "put w.cpp 'void f()' '{' '    x();' '' '' '' '    y();' '}'" \
        "put w.cpp 'void f()' '{' '    x();' '    int a = 1;' '' '' '' '    y();' '}'" '^(required)' '*NOTE  format:'
    format_case modified-last-line-before-empty-lines 0 "put z.cpp 'int a = 1;' 'int z = 1;' '' ''" \
        "put z.cpp 'int a = 1;' 'int z = 2;' '' ''" '^(required)' '*NOTE  format:'
    format_case added-line-after-trailing-whitespace 0 "put t.cpp 'int a = 1;   ' 'int c = 3;'" \
        "put t.cpp 'int a = 1;   ' 'int b = 2;' 'int c = 3;'" '^(required)' '>-int a = 1;   ' '>+int a = 1;'
    format_case added-line-with-trailing-whitespace 1 "put t.cpp 'int a = 1;' 'int c = 3;'" \
        "put t.cpp 'int a = 1;' 'int b = 2;   ' 'int c = 3;'" '<t.cpp:2: int b = 2;   ' '<+int b = 2;'
    format_case added-first-line-of-a-file-indented 1 "put n.cpp 'int m = 2;'" "put n.cpp '  int n = 1;' 'int m = 2;'" \
        '<n.cpp:1:   int n = 1;' '<+int n = 1;' '*1 added or modified line(s)'
    format_case hunks-close-together 1 "put h.cpp 'int a = 1;' 'int b = 2;' 'int c = 3;' 'int d = 4;'" \
        "plant_git config diff.interHunkContext 5; put h.cpp 'int a=1;' 'int b = 2;' 'int c = 3;' 'int d=4;'" \
        '<h.cpp:1: int a=1;' '<h.cpp:4: int d=4;' '*2 added or modified line(s)'
    format_case added-line-without-spaces 1 "put x.cpp 'int a = 1;'" "put x.cpp 'int a = 1;' 'int x=1;'" \
        '<x.cpp:2: int x=1;' '<+int x = 1;'
    format_case added-if-without-space 1 "put x.cpp 'void f(int x)' '{' '}'" \
        "put x.cpp 'void f(int x)' '{' '    if(x) return;' '}'" '<x.cpp:3:     if(x) return;' '<+    if (x) return;'
    format_case deletion-only 0 "put d.cpp 'int  f=1;' 'int g = 2;' 'int h = 3;'" "put d.cpp 'int  f=1;' 'int h = 3;'" "$none"
    # Lines moved unchanged count as existing code; a single short line does not.
    format_case block-moved-within-a-file 0 "put v.cpp 'int  first_value=1;' 'int  second_value=2;' 'int c = 3;' 'int d = 4;'" \
        "put v.cpp 'int c = 3;' 'int d = 4;' 'int  first_value=1;' 'int  second_value=2;'" '^(required)' '>+int first_value = 1;'
    format_case block-moved-between-files 0 "put v.cpp 'int  first_value=1;' 'int  second_value=2;' 'int c = 3;'; put w.cpp 'int d = 4;'" \
        "put v.cpp 'int c = 3;'; put w.cpp 'int d = 4;' 'int  first_value=1;' 'int  second_value=2;'" '^(required)'
    format_case short-line-equal-to-a-deleted-one 1 \
        "put n.cpp 'struct S' '{' '    struct T' '    {' '        void f()' '        {' '            g();' '        }' '    };' '};' 'void h()' '{' '}'" \
        "put n.cpp 'struct S' '{' '    struct T' '    {' '    };' '};' 'void h()' '{' '    while (k()) {' '        m();' '        }' '}'" \
        '<n.cpp:11:         }' '<+    }'
    format_case empty-lines-equal-to-a-deleted-one 1 "put e.cpp 'int a = 1;' '' 'int b = 2;' 'int c = 3;'" \
        "put e.cpp 'int a = 1;' 'int b = 2;' '' '' '' 'int c = 3;'" '*e.cpp:5: '
    format_case file-name-with-a-space 1 "put a.cpp 'int a = 1;'" "put 's p.cpp' 'int a=1;'" '<s p.cpp:1: int a=1;'
    # Vendored code and files that are not C or C++.
    format_case vendored-code 0 "put src/tinyformat.h 'int a = 1;'" \
        "for d in leveldb secp256k1 univalue crypto/ctaes scrypt-jane; do put src/\$d/plant.c 'int  a=1;'; done;
         put src/tinyformat.h 'int  a=1;'; plant_git add -A; plant_git commit -qm vendored" "$none"
    format_case not-c-or-cpp 0 "put a.py 'x = 1'" \
        "put a.py 'x=1'; put a.md 'text'; put a.sh 'x=1'; put a.mm 'int  a=1;'; plant_git add -A; plant_git commit -qm other" "$none"
    # Deleted and renamed files, the work tree and the base.
    format_case deleted-file 0 "put r.cpp 'int  r=1;'" "plant_git rm -q r.cpp; plant_git commit -qm rm" "$none"
    format_case renamed-file 0 "put r.cpp 'int  r=1;'" "plant_git mv r.cpp s.cpp; plant_git commit -qm mv" "$none"
    format_case uncommitted-change 1 "put a.cpp 'int a = 1;'" "put a.cpp 'int a=1;'" \
        '*and the uncommitted changes' '<a.cpp:1: int a=1;'
    format_case untracked-file 1 "put a.cpp 'int a = 1;'" "put n.cpp 'int  n=1;'" \
        '*and the uncommitted changes' '<n.cpp:1: int  n=1;'
    format_case base-is-the-merge-base 1 "put a.cpp 'int a = 1;'; put b.cpp 'int b = 1;'; put x.cpp 'int  x=1;' 'int y = 2;'" \
        "put a.cpp 'int a=2;'; plant_git commit -qam one; put b.cpp 'int b=2;'; plant_git commit -qam two
         plant_git checkout -q -b upstream HEAD~2; put x.cpp 'int y = 2;'; put m.cpp 'int  m=1;'; plant_git add -A
         plant_git commit -qm upstream; plant_git update-ref refs/remotes/origin/master HEAD; plant_git checkout -q -" \
        '<a.cpp:1: int a=2;' '<b.cpp:1: int b=2;' '^x.cpp' '^m.cpp'
    plant_base=HEAD^1 format_case base-is-the-first-parent 1 "put a.cpp 'int a = 1;'" \
        "plant_git checkout -q -b topic; put a.cpp 'int a = 1;' 'int b=2;'; plant_git commit -qam topic; plant_git checkout -q -
         put a.cpp 'int z = 0;' 'int a = 1;'; plant_git commit -qam upstream; plant_git merge -q --no-ff --no-edit topic" \
        '<a.cpp:3: int b=2;'
    format_case no-origin-master 2 "put a.cpp 'int a = 1;'" "plant_git update-ref -d refs/remotes/origin/master" \
        '*set FORMAT_BASE'
}

# format_stop_plants: the step stops after its image line when the image's
# clang-format cannot run (FORMAT_TOOL=nosuchtool) or prints no 19.1.7
# version line (FORMAT_TOOL=true): the step, run in a subshell with a work
# directory of its own, prints the image line and one FAIL line naming the
# program, and nothing else.
format_stop_plants() {
    local tool out
    for tool in nosuchtool true; do
        out=$(work="$work/format-stop-$tool"; rm -rf "$work"; mkdir -p "$work"; failures=()
              FORMAT_TOOL="$tool" FORMAT_STOP_PLANT=1 step_format 2>&1) || true
        if [[ "$out" == "PASS  format: image "*$'\n'"FAIL  format: stops: $tool "* && "${out#*$'\n'}" != *$'\n'* ]]; then
            pass "format: the step stops when the image's $tool is not clang-format 19.1.7: ${out#*$'\n'}"
        else
            out=$(head -n 3 <<< "$out")
            fail "format: the step with FORMAT_TOOL=$tool prints (first lines): ${out//$'\n'/ | }"
        fi
    done
}

step_format() {
    local out st f before after
    rm -rf "$work/format-plant" "$work/format-empty"; mkdir -p "$work/format-plant" "$work/format-empty"
    if ! docker info > /dev/null 2>&1; then
        fail "format: docker info fails; clang-format runs in a container"
        return
    fi
    if ! format_img=$(format_image); then
        while IFS= read -r f; do fail "format: $f"; done <<< "$format_img"
        return
    fi
    pass "format: image $format_img"
    [[ -n "${FORMAT_STOP_PLANT:-}" ]] || format_stop_plants
    # Without the image's clang-format 19.1.7 every later check would fail.
    if ! out=$(format_style_check "$ROOT" 2>&1); then
        fail "format: stops: $FORMAT_TOOL in the image is not clang-format 19.1.7 or cannot read .clang-format: ${out//$'\n'/ | }"
        return
    fi
    pass "format: $out reads .clang-format"
    st=0
    out=$(cd "$ROOT" && python3 -I -B -m unittest discover -s contrib/devtools/test -p test_format_changed_lines.py 2>&1) || st=$?
    [[ "$st" == 0 ]] && pass "format: the tests of ${FORMAT_HELPER##*/}: $(grep '^Ran ' <<< "$out")" ||
        { echo "$out"; fail "format: the tests of ${FORMAT_HELPER##*/} fail (status $st)"; }
    format_plants
    out=$(format_style_files "$ROOT" 2>&1) || out="format_style_files fails: $out"
    if [[ -z "$out" ]]; then
        pass "format: .clang-format at the root is the only style file"
    else
        while IFS= read -r f; do fail "format: $f: only the root .clang-format applies"; done <<< "$out"
    fi
    before=$(git -C "$ROOT" ls-files -s; git -C "$ROOT" status --porcelain)
    out=$(format_check "$ROOT" "${FORMAT_BASE:-}" 2>&1) && st=0 || st=$?
    after=$(git -C "$ROOT" ls-files -s; git -C "$ROOT" status --porcelain)
    [[ "$out" != *$'\n'* ]] || printf '%s\n' "${out%$'\n'*}"
    f=${out##*$'\n'}
    if (( st == 0 )); then pass "${f#PASS  }"; else fail "${f#FAIL  }"; fi
    [[ "$before" == "$after" ]] && pass "format: git ls-files -s and git status --porcelain are as before" ||
        fail "format: the check changed git ls-files -s or git status --porcelain"
}

step_tag() {
    "$HERE/test-image-tag.sh" > "$work/tag.log" 2>&1 && pass "tag: test-image-tag.sh" ||
        { grep '^FAIL' "$work/tag.log"; fail "tag: test-image-tag.sh (log: $work/tag.log)"; }
}

step_static() {
    local image df from env
    for image in "${images[@]}"; do
        df="$HERE/Dockerfile.$image"
        # Every FROM line, so a later multi-stage build is checked too.
        while read -r from; do
            [[ "$from" =~ ^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}( |$) ]] &&
                pass "static: $image: FROM $from" ||
                fail "static: $image: base image not pinned by digest (FROM $from)"
        done < <(sed -n 's/^FROM[[:space:]]\{1,\}//p' "$df")
        env=$(sed -n 's/^ENV YACOIN_BUILD_IMAGE=//p' "$df")
        [[ "$env" == "$image" ]] && pass "static: $image: YACOIN_BUILD_IMAGE=$env" ||
            fail "static: $image: YACOIN_BUILD_IMAGE is '$env'"
    done
    # The images whose apt packages come from a snapshot: each has a
    # Dockerfile, and it names one snapshot (first on a planted copy of the
    # arm64 image's Dockerfile with a line naming a second date).
    local copy="$work/static-plant/Dockerfile.$ARM64_IMAGE" out
    mkdir -p "${copy%/*}"
    { cat "$HERE/Dockerfile.$ARM64_IMAGE" 2>/dev/null || true
      echo 'RUN echo "deb https://snapshot.ubuntu.com/ubuntu/20260101T000000Z jammy main" >> /etc/apt/sources.list'; } > "$copy"
    out=$(snapshot_case "$ARM64_IMAGE" "$copy") || true
    grep -q "^FAIL  static: $ARM64_IMAGE: Dockerfile.$ARM64_IMAGE names more than one Ubuntu snapshot: " <<< "$out" &&
        pass "static: a planted Dockerfile.$ARM64_IMAGE naming a second snapshot date fails" ||
        fail "static: a planted Dockerfile.$ARM64_IMAGE naming a second snapshot date fails"
    for image in "${SNAPSHOT_IMAGES[@]}"; do
        if [[ ! -f "$HERE/Dockerfile.$image" ]]; then fail "static: $image: there is no Dockerfile.$image"; continue; fi
        [[ " ${images[*]} " == *" $image "* ]] || continue
        snapshot_case "$image" "$HERE/Dockerfile.$image"
    done
}

# snapshot_case <image> <Dockerfile>: the Dockerfile names exactly one
# snapshot: one Ubuntu snapshot URI, or one Debian snapshot date.
snapshot_case() {
    local image="$1" df="$2" kind=Ubuntu found
    if grep -q 'snapshot\.debian\.org' "$df"; then
        kind=Debian
        found=$(grep -o '[0-9]\{8\}T[0-9]\{6\}Z' "$df" | sort -u) || found=""
    else
        found=$(grep -o 'https://snapshot\.ubuntu\.com/ubuntu/[0-9]\{8\}T[0-9]\{6\}Z' "$df" | sort -u) || found=""
    fi
    if [[ -z "$found" ]]; then
        fail "static: $image: ${df##*/} names no $kind snapshot"
    elif [[ "$found" == *$'\n'* ]]; then
        fail "static: $image: ${df##*/} names more than one $kind snapshot: ${found//$'\n'/ }"
    else
        pass "static: $image: ${df##*/} names one $kind snapshot: $found"
    fi
}

# A copy of dev.sh and the tracked files of depends/ in its own git index.
make_devsh_copy() {
    rm -rf "$1"; mkdir -p "$1"
    (cd "$ROOT" && git ls-files -z -- dev.sh depends | tar --null -T - -c) | tar -x -C "$1"
    git -C "$1" init -q && git -C "$1" add -A
}

# dev_cache <copy> [env...]: the cache paths of dev.sh in <copy> (dev.sh cache).
dev_cache() {
    local d="$1"; shift
    env -u DEV_CACHE -u XDG_CACHE_HOME "$@" "$d/dev.sh" cache 2>&1 || echo "dev.sh cache failed"
}
# depends_prefix <copy> <cache>: the depends prefix of dev.sh in <copy>.
depends_prefix() { dev_cache "$1" DEV_CACHE="$2" | sed -n 's/^DEPENDS_PREFIX=//p'; }

# The stub docker of the devsh cases: records "build" and "run" in
# $STUB_DOCKER, prints STUB_BUILD_OUTPUT for "build" and STUB_RUN_OUTPUT for
# "run" (when set), prints STUB_DOCKER_ARCH (default amd64) for "version"
# (the server architecture; with STUB_VERSION_FAIL set it prints nothing and
# fails), fails "image inspect" when STUB_NO_IMAGE is set, and runs
# $STUB_RUN as the container of a run with a container id file (not of the
# chown after it).
write_stub_docker() {
    cat > "$1" <<'EOF'
#!/bin/bash
case "${1:-}" in
    build)
        echo "$*" >> "${STUB_DOCKER:-/dev/null}"
        [[ -z "${STUB_BUILD_OUTPUT:-}" ]] || echo "$STUB_BUILD_OUTPUT" ;;
    image) [[ -z "${STUB_NO_IMAGE:-}" ]] || exit 1 ;;
    version) [[ -z "${STUB_VERSION_FAIL:-}" ]] || exit 1; echo "${STUB_DOCKER_ARCH:-amd64}" ;;
    run)
        echo "$*" >> "${STUB_DOCKER:-/dev/null}"
        [[ -z "${STUB_RUN_OUTPUT:-}" ]] || echo "$STUB_RUN_OUTPUT"
        if [[ -n "${STUB_RUN:-}" && " $* " == *" --cidfile "* ]]; then exec "$STUB_RUN"; fi ;;
esac
EOF
    chmod +x "$1"
}

# The container of the lock cases (STUB_RUN): prints STUB_START_LINE, logs
# "dstart <STUB_ID>" and "dend <STUB_ID>" to STUB_EVENTS around a depends
# phase of STUB_DEPENDS_TIME seconds, prints STUB_MARKER, logs "rest <id>";
# with STUB_WAIT_FOR it then waits up to STUB_WAIT_TENTHS tenths of a second
# for "dstart <STUB_WAIT_FOR>" and logs "met <id>" if it comes. Then it logs
# "end <id>", prints the bytes of STUB_TAIL_FILE and exits STUB_STATUS.
write_stub_container() {
    cat > "$1" <<'EOF'
#!/bin/bash
ev() { echo "$1 ${STUB_ID:-}" >> "${STUB_EVENTS:-/dev/null}"; }
[[ -z "${STUB_START_LINE:-}" ]] || echo "$STUB_START_LINE"
ev dstart; sleep "${STUB_DEPENDS_TIME:-0}"; ev dend
[[ -z "${STUB_MARKER:-}" ]] || echo "$STUB_MARKER"
ev rest
if [[ -n "${STUB_WAIT_FOR:-}" ]]; then
    for (( i = 0; i < ${STUB_WAIT_TENTHS:-0}; i++ )); do
        if grep -qx "dstart $STUB_WAIT_FOR" "$STUB_EVENTS"; then ev met; break; fi
        sleep 0.1
    done
fi
ev end
[[ -z "${STUB_TAIL_FILE:-}" ]] || cat "$STUB_TAIL_FILE"
exit "${STUB_STATUS:-0}"
EOF
    chmod +x "$1"
}

# wait_for <line> <file>: waits up to 20 s for the line in the file.
wait_for() {
    local i
    for (( i = 0; i < 200; i++ )); do
        if grep -qx -- "$1" "$2" 2>/dev/null; then return 0; fi
        sleep 0.1
    done
    return 1
}

# make_container_copy <dir>: a copy as make_devsh_copy, with run.sh and empty
# Dockerfiles of four images.
make_container_copy() {
    make_devsh_copy "$1"
    mkdir -p "$1/ci/containers"
    cp "$HERE/run.sh" "$1/ci/containers/"
    : > "$1/ci/containers/Dockerfile.ubuntu.22.04"; : > "$1/ci/containers/Dockerfile.macos"
    : > "$1/ci/containers/Dockerfile.debian.13"; : > "$1/ci/containers/Dockerfile.ubuntu.26.04"
}

# devsh_depends_ran <tree> <depends argument> [NAME=VALUE...]: "yes" if
# dev.sh depends in <tree> ran make, "no" if it skipped it (stub tools in
# $tools, the stub make, the cache $cs, the make log $slog of devsh_stamp).
devsh_depends_ran() {
    local tree="$1" arg="$2" before; shift 2
    before=$(grep -c '^start' "$slog" 2>/dev/null) || before=0
    env -u DEBUG -u HOST_ID_SALT -u BUILD_ID_SALT -u NO_WALLET -u NO_QT -u DEV_HOST \
        PATH="$tools:$bin:$PATH" STUB_LOG="$slog" STUB_MAKE_SLEEP=0 DEV_CACHE="$cs" "$@" \
        "$tree/dev.sh" depends ${arg:+"$arg"} > "$work/devsh/s/out.txt" 2>&1 || { echo "failed"; return; }
    if [[ "$(grep -c '^start' "$slog")" != "$before" ]]; then echo yes; else echo no; fi
}

# The depends stamp, the spellings of DEV_CACHE and the refusal of a build
# directory (a copy with stub tools printing the versions in $tools/v).
devsh_stamp() {
    local bin="$1" s="$work/devsh/s/s" s2="$work/devsh/s/other/s" cs="$work/devsh/s/cache"
    local tools="$work/devsh/s/tools" slog="$work/devsh/s/make.log" t v got want spelling out
    rm -rf "$work/devsh/s"; make_devsh_copy "$s"; make_devsh_copy "$s2"; mkdir -p "$tools/v"
    for t in gcc g++ ar ranlib strip x86_64-w64-mingw32-{gcc,g++,ar,ranlib,strip}; do
        # shellcheck disable=SC2016 # expanded by the stub
        printf '%s\n' '#!/bin/bash' 'cat "${0%/*}/v/${0##*/}"' > "$tools/$t"; chmod +x "$tools/$t"
        printf '%s (stub) 1.0\nCopyright line 1\n' "$t" > "$tools/v/$t"
    done
    got=$(devsh_depends_ran "$s" "")
    [[ "$got" == yes ]] || fail "devsh: the first depends run in s: $got"
    # Nothing that changes the packages changed: make is skipped.
    got="$(devsh_depends_ran "$s" "") $(devsh_depends_ran "$s" "" JOBS=3) $(devsh_depends_ran "$s2" "")"
    [[ "$got" == "no no no" ]] && pass "devsh: depends skips make when nothing changed, with another JOBS and in another copy" ||
        fail "devsh: depends ran make (again, with another JOBS, in another copy): $got"
    got="$(devsh_depends_ran "$s" qt) $(devsh_depends_ran "$s" "")"
    [[ "$got" == "yes yes" ]] && pass "devsh: depends runs make after another Qt choice" ||
        fail "devsh: depends with Qt and then without ran make: $got"
    # Every line of a compiler's version counts; the binutils too.
    for t in gcc g++ ar ranlib strip; do
        if [[ $t == g* ]]; then
            printf '%s (stub) 1.0\nCopyright line 2\n' "$t" > "$tools/v/$t"
        else
            printf '%s (stub) 2.0\nCopyright line 1\n' "$t" > "$tools/v/$t"
        fi
        got=$(devsh_depends_ran "$s" "")
        [[ "$got" == yes ]] && pass "devsh: depends runs make after a new $t version" ||
            fail "devsh: depends after a new $t version ran make: $got"
    done
    # The tools of another host.
    got="$(devsh_depends_ran "$s" "" DEV_HOST=x86_64-w64-mingw32) $(devsh_depends_ran "$s" "" DEV_HOST=x86_64-w64-mingw32)"
    printf '%s (stub) 2.0\n' x86_64-w64-mingw32-ar > "$tools/v/x86_64-w64-mingw32-ar"
    got+=" $(devsh_depends_ran "$s" "" DEV_HOST=x86_64-w64-mingw32)"
    [[ "$got" == "yes no yes" ]] && pass "devsh: depends for another host runs make after a new version of its ar" ||
        fail "devsh: depends for another host ran make (first, again, after a new ar): $got"
    # DEBUG, HOST_ID_SALT, BUILD_ID_SALT, NO_WALLET and NO_QT from
    # the environment, set, set empty and unset again.
    for v in DEBUG HOST_ID_SALT BUILD_ID_SALT NO_WALLET NO_QT; do
        got="$(devsh_depends_ran "$s" "" "$v=1") $(devsh_depends_ran "$s" "" "$v=") $(devsh_depends_ran "$s" "")"
        [[ "$got" == "yes yes yes" ]] && pass "devsh: depends runs make when $v is set, set empty and unset" ||
            fail "devsh: depends with $v set, set empty and unset ran make: $got"
    done
    # A make argument added to dev.sh's list.
    sed -i 's|base_download_dir="\$w/download")|base_download_dir="$w/download" V=1)|' "$s/dev.sh"
    if grep -qF 'base_download_dir="$w/download" V=1)' "$s/dev.sh"; then
        got=$(devsh_depends_ran "$s" "")
        [[ "$got" == yes ]] && pass "devsh: depends runs make after a new make argument" ||
            fail "devsh: depends after a new make argument ran make: $got"
    else
        fail "devsh: no make argument list to add to in dev.sh"
    fi
    cp "$ROOT/dev.sh" "$s/dev.sh"
    # Spellings of one cache give the same paths.
    local link="$work/devsh/s/cache-link" new="$work/devsh/s/new/cache"
    ln -s "$cs" "$link"
    want=$(dev_cache "$s" DEV_CACHE="$cs")
    for spelling in "$cs/" "$cs//" "$link" "$link/" "$cs/x/.."; do
        got=$(dev_cache "$s" DEV_CACHE="$spelling")
        [[ "$got" == "$want" ]] && pass "devsh: DEV_CACHE=$spelling gives the paths of DEV_CACHE=$cs" ||
            fail "devsh: DEV_CACHE=$spelling gives: $got (want: $want)"
    done
    want=$(dev_cache "$s" DEV_CACHE="$new"); got=$(dev_cache "$s" DEV_CACHE="$new/")
    [[ "$got" == "$want" && "$want" == *"DEV_CACHE=$new"* && ! -e "$new" ]] &&
        pass "devsh: DEV_CACHE=$new/ (not yet created) gives the paths of DEV_CACHE=$new" ||
        fail "devsh: DEV_CACHE=$new/ gives: $got (want: $want)"
    # A build directory configured against DEV_CACHE=<c> builds with <c>/.
    local p; p=$(depends_prefix "$s" "$cs")
    mkdir -p "$s/build/dev"; : > "$s/build/dev/Makefile"; echo "CPPFLAGS=-I$p/include" > "$s/build/dev/config.status"
    rm -f "$slog"
    if PATH="$bin:$PATH" STUB_LOG="$slog" STUB_MAKE_SLEEP=0 DEV_CACHE="$cs/" "$s/dev.sh" build dev > "$work/devsh/s/out.txt" 2>&1 &&
            grep -q "^start -C $s/build/dev " "$slog"; then
        pass "devsh: a build directory configured with DEV_CACHE=<c> builds with DEV_CACHE=<c>/"
    else
        fail "devsh: a build directory configured with DEV_CACHE=<c> with DEV_CACHE=<c>/: $(cat "$work/devsh/s/out.txt")"
    fi
    # config.status splits long values over lines (as with a long DEV_CACHE),
    # so the prefix may be whole only in the Makefile it wrote.
    printf 'S["CPPFLAGS"]="-I%s"\\\n"%s/share/../include/"\n' "${p:0:20}" "${p:20}" > "$s/build/dev/config.status"
    echo "CPPFLAGS = -I$p/share/../include/" > "$s/build/dev/Makefile"
    rm -f "$slog"
    if PATH="$bin:$PATH" STUB_LOG="$slog" STUB_MAKE_SLEEP=0 DEV_CACHE="$cs" "$s/dev.sh" build dev > "$work/devsh/s/out.txt" 2>&1 &&
            grep -q "^start -C $s/build/dev " "$slog"; then
        pass "devsh: a build directory whose config.status splits the prefix builds (prefix in its Makefile)"
    else
        fail "devsh: a build directory whose config.status splits the prefix: $(cat "$work/devsh/s/out.txt")"
    fi
    : > "$s/build/dev/Makefile"
    # The refusal names the files under depends/ that git does not track,
    # but not the ignored ones.
    echo "CPPFLAGS=-I$cs/depends/0000000000000000/x86_64-pc-linux-gnu/include" > "$s/build/dev/config.status"
    : > "$s/depends/untracked-example.txt"; mkdir -p "$s/depends/work"; : > "$s/depends/work/ignored-example.txt"
    expect_status 1 "devsh: a build directory of other dependencies is refused" env DEV_CACHE="$cs" "$s/dev.sh" build dev
    out=$(cat "$work/out.txt")
    [[ "$out" == *"depends/untracked-example.txt"* && "$out" != *ignored-example* ]] &&
        pass "devsh: the refusal names the untracked file under depends/ and not the ignored one" ||
        fail "devsh: the refusal says: $out"
}

# devsh_container_run <LOCAL_REPO or ""> <tree> [args...]: dev.sh container
# <args> in <tree> with the stub docker; sets ct_build (the tag docker build
# got), ct_line (the docker run), ct_run (its image, the word before the
# mode unit-tests) and ct_mount (the host directory at /cache).
devsh_container_run() {
    local repo_env=(-u LOCAL_REPO) tree="$2"
    [[ -z "$1" ]] || repo_env=("LOCAL_REPO=$1")
    shift 2
    rm -f "$dlog"
    env "${repo_env[@]}" PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$cache" "$tree/dev.sh" container "$@" \
        > "$work/devsh/c/out.txt" 2>&1 || true
    ct_build=$(sed -n 's/^build .* -t \([^ ]*\) .*/\1/p' "$dlog" 2>/dev/null) || ct_build=""
    ct_line=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null) || ct_line="no docker run"
    ct_run=""
    if [[ "$ct_line" =~ \ ([^ ]+)\ unit-tests$ ]]; then ct_run="${BASH_REMATCH[1]}"; fi
    ct_mount=$(sed -n 's/.* -v \([^ ]*\):\/cache .*/\1/p' <<< "$ct_line")
}

# devsh_lock_run <tree> <id> <image> [NAME=VALUE...]: dev.sh container
# --no-image-build <image> in <tree>, with the stub container.
devsh_lock_run() {
    local tree="$1" id="$2" image="$3"; shift 3
    env -u LOCAL_REPO PATH="$bin:$PATH" STUB_RUN="$stubc" STUB_EVENTS="$ev" STUB_ID="$id" DEV_CACHE="$cache" "$@" \
        "$tree/dev.sh" container --no-image-build "$image"
}

# The image tags, the container cache and its lock, --cpus, --print-tag and
# --no-image-build (copies of dev.sh, depends/ and run.sh; a stub docker).
devsh_container() {
    local bin="$1" d="$work/devsh/c" dlog="$work/devsh/c/docker.log" cache="$work/devsh/c/cache"
    local x="$work/devsh/c/x/clone" y="$work/devsh/c/y/clone" link="$work/devsh/c/link" z="$work/devsh/c/z"
    local re='^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*:debian\.13$' got want bx rx by ry bline mx out
    local ct_build ct_line ct_run ct_mount
    rm -rf "$d"; make_container_copy "$x"; make_container_copy "$y"; ln -s "$x" "$link"
    # Each copy builds and runs a tag of its own, also when the two have
    # one directory name; the same copy, also through a symlink, keeps it.
    devsh_container_run "" "$x" unit-tests; bx="$ct_build" rx="$ct_run" mx="$ct_mount"
    bline=$(grep -m1 '^build ' "$dlog" 2>/dev/null) || bline="no docker build"
    devsh_container_run "" "$y" unit-tests; by="$ct_build" ry="$ct_run"
    if [[ "$bx" == "$rx" && "$by" == "$ry" && "$bx" =~ $re && "$by" =~ $re && "$bx" != "$by" &&
          "${bx%-*}" == "${by%-*}" ]]; then
        pass "devsh: two copies with one directory name build and run tags of their own ($bx, $by)"
    else
        fail "devsh: x built $bx and ran $rx, y built $by and ran $ry"
    fi
    [[ " $bline " == *" --label org.yacoin.build-local=1 "* &&
       " $bline " == *" --label org.yacoin.build-local.tree=$x "* ]] &&
        pass "devsh: the image is labelled with its copy" || fail "devsh: the image is built with: $bline"
    got=$(env -u LOCAL_REPO "$x/ci/containers/run.sh" --print-tag debian.13 2>&1) || true
    [[ "$got" == "$bx" ]] && pass "devsh: run.sh --print-tag prints the copy's tag" ||
        fail "devsh: run.sh --print-tag prints: $got (built: $bx)"
    devsh_container_run "" "$x" unit-tests; got="$ct_build $ct_run"
    devsh_container_run "" "$link" unit-tests; got+=" $ct_build $ct_run"
    [[ "$got" == "$bx $bx $bx $bx" ]] && pass "devsh: a copy keeps its tag, also through a symlink" ||
        fail "devsh: the copy again and through a symlink built and ran: $got (first: $bx)"
    devsh_container_run my-images "$x" unit-tests
    [[ "$ct_build $ct_run" == "my-images:debian.13 my-images:debian.13" ]] &&
        pass "devsh: LOCAL_REPO set by the caller names the image" ||
        fail "devsh: with LOCAL_REPO=my-images the image built and run: $ct_build $ct_run"
    # One cache per set of depends inputs under DEV_CACHE, the same for
    # two copies; another one after a change of the inputs.
    devsh_container_run "" "$y" unit-tests
    want=$(env DEV_CACHE="$cache" "$x/dev.sh" cache 2>&1 | sed -n 's/^CONTAINER_CACHE=//p')
    [[ "$mx" =~ ^$cache/container/[0-9a-f]{16}$ && "$ct_mount" == "$mx" && "$want" == "$mx" ]] &&
        pass "devsh: two copies with one DEV_CACHE mount one container cache, dev.sh cache's CONTAINER_CACHE ($mx)" ||
        fail "devsh: the copies mount $mx and $ct_mount, dev.sh cache says CONTAINER_CACHE=$want"
    local m0
    make_container_copy "$z"
    devsh_container_run "" "$z" unit-tests; m0="$ct_mount"
    mkdir -p "$z/depends/work"; : > "$z/depends/work/ignored-example.txt"
    devsh_container_run "" "$z" unit-tests
    [[ "$ct_mount" == "$m0" && "$m0" == "$mx" ]] && pass "devsh: an ignored file under depends/ keeps the container cache" ||
        fail "devsh: an ignored file under depends/ changed the container cache from $m0 to $ct_mount (x: $mx)"
    : > "$z/depends/untracked-example.txt"
    devsh_container_run "" "$z" unit-tests
    [[ "$ct_mount" != "$m0" && "$ct_mount" =~ ^$cache/container/[0-9a-f]{16}$ ]] &&
        pass "devsh: an untracked file under depends/ gives another container cache" ||
        fail "devsh: with an untracked file under depends/ the container cache is $ct_mount (before: $m0)"
    rm "$z/depends/untracked-example.txt"; echo "# changed" >> "$z/depends/packages/zlib.mk"
    devsh_container_run "" "$z" unit-tests
    [[ "$ct_mount" != "$m0" && "$ct_mount" =~ ^$cache/container/[0-9a-f]{16}$ ]] &&
        pass "devsh: a recipe change gives another container cache" ||
        fail "devsh: after a recipe change the container cache is $ct_mount (before: $m0)"
    rm -rf "$z/.git"
    devsh_container_run "" "$z" unit-tests
    [[ "$ct_mount" != "$m0" && "$ct_mount" =~ ^$cache/container/[0-9a-f]{16}$ ]] &&
        pass "devsh: a tree that is not a git checkout gets a container cache of its own" ||
        fail "devsh: a tree that is not a git checkout mounts $ct_mount"
    # run.sh alone mounts the cache dev.sh names, under DEV_CACHE or its
    # default.
    rm -f "$dlog"
    env -u LOCAL_REPO -u DEV_CACHE PATH="$bin:$PATH" STUB_DOCKER="$dlog" XDG_CACHE_HOME="$d/xdg" \
        "$x/ci/containers/run.sh" --no-image-build ubuntu.22.04 unit-tests > "$d/out.txt" 2>&1 || true
    got=$(sed -n 's/.* -v \([^ ]*\):\/cache .*/\1/p' "$dlog" 2>/dev/null | head -n 1)
    want=$(env -u DEV_CACHE XDG_CACHE_HOME="$d/xdg" "$x/dev.sh" cache 2>&1 | sed -n 's/^CONTAINER_CACHE=//p')
    [[ -n "$want" && "$got" == "$want" && "$want" == "$d/xdg/yacoin-dev/container/"* ]] &&
        pass "devsh: run.sh alone mounts dev.sh's container cache ($got)" ||
        fail "devsh: run.sh alone mounts $got, dev.sh cache says CONTAINER_CACHE=$want"
    devsh_container_run "" "$x" --cache "$d/own" unit-tests; got="$ct_mount"
    devsh_container_run "" "$x" --no-cache unit-tests
    [[ "$got" == "$d/own" && "$ct_run" == "$bx" && "$ct_line" != *":/cache"* ]] &&
        pass "devsh: --cache DIR mounts DIR, --no-cache no cache" ||
        fail "devsh: --cache mounts $got; --no-cache runs: $ct_line"
    # --cpus reaches docker run.
    devsh_container_run "" "$x" --cpus 4 unit-tests; got="$ct_line"
    devsh_container_run "" "$x" unit-tests
    [[ " $got " == *" --cpus 4 "* && "$got" == *" $bx unit-tests" && "$ct_line" != *--cpus* ]] &&
        pass "devsh: container --cpus 4 runs: $got" || fail "devsh: container --cpus 4 runs: $got; without: $ct_line"
    expect_status 2 "devsh: run.sh --cpus without a value exits 2" env -u LOCAL_REPO "$x/ci/containers/run.sh" --cpus
    grep -q -- "--cpus needs a value" "$work/out.txt" || fail "devsh: run.sh --cpus says: $(cat "$work/out.txt")"
    expect_status 2 "devsh: run.sh --cpus with an empty value exits 2" \
        env -u LOCAL_REPO "$x/ci/containers/run.sh" --cpus "" ubuntu.22.04
    grep -q -- "--cpus needs a value" "$work/out.txt" || fail "devsh: run.sh --cpus \"\" says: $(cat "$work/out.txt")"
    expect_status 2 "devsh: run.sh --print-tag of an unknown image exits 2" \
        env -u LOCAL_REPO "$x/ci/containers/run.sh" --print-tag no-such-image
    grep -q "unknown image 'no-such-image'" "$work/out.txt" ||
        fail "devsh: run.sh --print-tag no-such-image says: $(cat "$work/out.txt")"
    rm -f "$dlog"
    expect_status 1 "devsh: container --no-image-build without the image fails" \
        env -u LOCAL_REPO PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_NO_IMAGE=1 DEV_CACHE="$cache" \
        "$x/dev.sh" container --no-image-build unit-tests
    out=$(cat "$work/out.txt")
    [[ "$out" == *"$bx"*"without --no-image-build"* ]] && ! grep -q -- '--cidfile' "$dlog" 2>/dev/null &&
        pass "devsh: container --no-image-build without the image names it and starts nothing" ||
        fail "devsh: container --no-image-build without the image says: $out"
    devsh_lock "$bin"
}

# The lock of a container cache: held for the depends phase of a run (until
# the image's line after its depends build), or for the whole run without
# that line; docker run's output and exit status come through.
devsh_lock() {
    local bin="$1" ev="$work/devsh/c/events" stubc="$work/devsh/c/container" px status got
    local gen="== Generating the build system ==" mac="== Building yacoin for macOS =="
    write_stub_container "$stubc"
    # Two copies with one depends key: the second waits for the first's
    # depends phase.
    rm -f "$ev"
    devsh_lock_run "$x" x unit-tests STUB_DEPENDS_TIME=2 STUB_MARKER="$gen" > "$d/x.out" 2>&1 & px=$!
    wait_for "dstart x" "$ev" || fail "devsh: the first locked run did not start"
    devsh_lock_run "$y" y unit-tests STUB_MARKER="$gen" > "$d/y.out" 2>&1 || fail "devsh: the second locked run failed"
    wait "$px" || fail "devsh: the first locked run failed"
    got=$(tr '\n' ' ' < "$ev")
    [[ "$got" == "dstart x dend x "*"dstart y"* ]] && grep -q "Waiting" "$d/y.out" &&
        pass "devsh: two runs on one container cache run their depends phases one after the other: $got" ||
        fail "devsh: two runs on one container cache: $got"
    # After the line, the next run starts its depends phase while the first
    # still runs.
    rm -f "$ev"
    devsh_lock_run "$x" x unit-tests STUB_MARKER="$gen" STUB_WAIT_FOR=y STUB_WAIT_TENTHS=200 > "$d/x.out" 2>&1 & px=$!
    wait_for "rest x" "$ev" || fail "devsh: the first run did not get past its depends phase"
    devsh_lock_run "$y" y unit-tests STUB_MARKER="$gen" > "$d/y.out" 2>&1 || fail "devsh: the second run failed"
    wait "$px" || fail "devsh: the first run failed"
    got=$(tr '\n' ' ' < "$ev")
    [[ " $got " == *" met x "* ]] && pass "devsh: after its depends phase a run lets the next one start: $got" ||
        fail "devsh: after the depends phase of the first run: $got"
    # Without the line the lock is held until the run ends.
    rm -f "$ev"
    devsh_lock_run "$x" x unit-tests STUB_WAIT_FOR=y STUB_WAIT_TENTHS=25 > "$d/x.out" 2>&1 & px=$!
    wait_for "rest x" "$ev" || fail "devsh: the first run without the line did not get past its depends phase"
    devsh_lock_run "$y" y unit-tests > "$d/y.out" 2>&1 || fail "devsh: the second run failed"
    wait "$px" || fail "devsh: the first run failed"
    got=$(tr '\n' ' ' < "$ev")
    [[ "$got" == *"end x dstart y"* && " $got " != *" met x "* ]] &&
        pass "devsh: a run without the line after its depends build holds the lock to its end: $got" ||
        fail "devsh: a run without the line after its depends build: $got"
    # macOS: its start line is not the line after the depends build.
    rm -f "$ev"
    devsh_lock_run "$x" x macos STUB_START_LINE="== Building yacoin for macOS in /src with 4 jobs ==" \
        STUB_DEPENDS_TIME=2 STUB_MARKER="$mac" > "$d/x.out" 2>&1 & px=$!
    wait_for "dstart x" "$ev" || fail "devsh: the first macos run did not start"
    devsh_lock_run "$y" y macos STUB_MARKER="$mac" > "$d/y.out" 2>&1 || fail "devsh: the second macos run failed"
    wait "$px" || fail "devsh: the first macos run failed"
    got=$(tr '\n' ' ' < "$ev")
    [[ "$got" == "dstart x dend x "*"dstart y"* ]] &&
        pass "devsh: the macos start line keeps the lock: $got" || fail "devsh: two macos runs: $got"
    # The output, byte for byte, and the exit status of docker run.
    printf 'after \\ -e %%s \r\n\0last line without a newline' > "$d/tail"
    { printf '%s\n' "== start ==" "$gen"; cat "$d/tail"; } > "$d/want.out"
    status=0
    env -u LOCAL_REPO PATH="$bin:$PATH" STUB_RUN="$stubc" STUB_START_LINE="== start ==" STUB_MARKER="$gen" \
        STUB_TAIL_FILE="$d/tail" STUB_STATUS=3 DEV_CACHE="$cache" \
        "$x/ci/containers/run.sh" --no-image-build ubuntu.22.04 unit-tests > "$d/run.out" 2> "$d/run.err" || status=$?
    [[ "$status" == 3 ]] && cmp -s "$d/want.out" "$d/run.out" &&
        pass "devsh: run.sh passes the output and exit status 3 of docker run on" ||
        fail "devsh: run.sh exits $status with the output: $(od -c "$d/run.out" | head -n 5)"
    printf 'after \\ -e %%s \r\nlast line without a newline' > "$d/tail"
    { printf '%s\n' "== start =="; cat "$d/tail"; } > "$d/want.out"
    status=0
    env -u LOCAL_REPO PATH="$bin:$PATH" STUB_RUN="$stubc" STUB_START_LINE="== start ==" STUB_TAIL_FILE="$d/tail" \
        DEV_CACHE="$cache" "$x/ci/containers/run.sh" --no-image-build ubuntu.22.04 unit-tests \
        > "$d/run.out" 2> "$d/run.err" || status=$?
    [[ "$status" == 0 ]] && cmp -s "$d/want.out" "$d/run.out" &&
        pass "devsh: run.sh passes the output of docker run on without the line after the depends build" ||
        fail "devsh: run.sh without the line exits $status with the output: $(od -c "$d/run.out" | head -n 5)"
    # Each entrypoint prints that line once, after its depends build.
    local f m mk n
    for f in "entrypoint.sh:$gen" "entrypoint.windows.sh:== Building yacoin ==" "entrypoint.macos.sh:$mac"; do
        mk=$(grep -n -m1 'make "${depends_args\[@\]}"' "$HERE/${f%%:*}" | cut -d: -f1)
        m=$(grep -n -- "^ *echo \"${f#*:}\"\$" "$HERE/${f%%:*}" | cut -d: -f1 | tr '\n' ' ')
        n=$(wc -w <<< "$m")
        [[ -n "$mk" && "$n" == 1 && "${m% }" -gt "$mk" ]] &&
            pass "devsh: ${f%%:*} prints '${f#*:}' once, after its depends build" ||
            fail "devsh: ${f%%:*}: depends build at line ${mk:-none}, '${f#*:}' at line(s) ${m:-none}"
    done
}

# depends' prefix stamp with the host's make, curl, tar and sha256sum (no
# Docker), on a copy of depends/ that builds only two small test recipes,
# stampa and stampb: make downloads each one's source from a file:// URL,
# builds it, caches it and unpacks the prefix. The first run builds both and
# writes the stamp; a second run with the same arguments unpacks nothing and
# changes no file of the prefix; with stampa's cached files removed, the next
# run builds it again and unpacks the prefix again; an unpack that fails (a
# tar first on PATH that fails to extract stampa's cached archive) makes make
# fail and write no stamp.
step_depends() {
    local d="$work/depends-stamp" c="$work/depends-stamp/built" p status newer stamp tar_bin
    rm -rf "$d"; mkdir -p "$d/upstream" "$d/bin"
    (cd "$ROOT" && git ls-files -co --exclude-standard -- depends) | tar -C "$ROOT" -cf - -T - | tar -C "$d" -xf -
    for p in stampa stampb; do
        mkdir -p "$d/src/$p-1"; echo "$p" > "$d/src/$p-1/$p.txt"
        tar -C "$d/src" -czf "$d/upstream/$p-1.tar.gz" "$p-1"
        # shellcheck disable=SC2016 # expanded by make
        printf '%s\n' "package=$p" '$(package)_version=1' "\$(package)_download_path=file://$d/upstream" \
            '$(package)_file_name=$(package)-$($(package)_version).tar.gz' \
            "\$(package)_sha256_hash=$(sha256sum < "$d/upstream/$p-1.tar.gz" | cut -d' ' -f1)" \
            'define $(package)_stage_cmds' \
            '  mkdir -p $($(package)_staging_prefix_dir)/share && cp $(package).txt $($(package)_staging_prefix_dir)/share/' \
            'endef' > "$d/depends/packages/$p.mk"
    done
    local margs=(-C "$d/depends" NO_QT=1 "packages=stampa stampb" native_packages= BASE_CACHE="$c" SOURCES_PATH="$d/sources")
    # shellcheck disable=SC2016 # expanded by make
    stamp=$(make -s --no-print-directory "${margs[@]}" --eval='stamp-path: ; @echo $(host_prefix)/.stamp_$(final_build_id)' stamp-path) || stamp=""
    local prefix=${stamp%/*}
    # depends_run <n>: make with the same arguments; its output in
    # depends-<n>.log, its exit status in status.
    depends_run() { status=0; make "${margs[@]}" > "$work/depends-$1.log" 2>&1 || status=$?; }
    depends_run 1
    if [[ $status == 0 && "$stamp" == */.stamp_* && -f "$stamp" && -f "$prefix/share/stampa.txt" && -f "$prefix/share/stampb.txt" ]] &&
            grep -q '^Fetching stampa-1.tar.gz from file://' "$work/depends-1.log" &&
            grep -q '^Building stampb\.\.\.' "$work/depends-1.log" &&
            grep -qx 'copying packages: stampa stampb' "$work/depends-1.log"; then
        pass "depends: the first run downloads and builds stampa and stampb, unpacks the prefix and writes the stamp"
    else
        tail -n 5 "$work/depends-1.log"; fail "depends: first run (exit status $status, stamp ${stamp:-not named by make})"; return
    fi
    : > "$d/marker"
    depends_run 2
    newer=$(find "$prefix" -newer "$d/marker")
    if [[ $status == 0 && -z "$newer" ]] && ! grep -q '^copying packages:' "$work/depends-2.log"; then
        pass "depends: a second run with the same arguments unpacks nothing and changes no file of the prefix"
    else
        fail "depends: second run (exit status $status): $(grep -c '^copying packages:' "$work/depends-2.log") 'copying packages:' line(s), $(grep -c . <<< "$newer" || true) path(s) of the prefix newer"
    fi
    find "$c" -name 'stampa-*' -type f -delete
    depends_run 3
    if [[ $status == 0 && -f "$stamp" ]] && grep -q '^Building stampa\.\.\.' "$work/depends-3.log" &&
            ! grep -q '^Building stampb' "$work/depends-3.log" && grep -q '^copying packages:' "$work/depends-3.log"; then
        pass "depends: with stampa's cached files removed, the next run builds stampa again and unpacks the prefix again"
    else
        fail "depends: with stampa's cached files removed (exit status $status): no new build of stampa alone, or no unpack"
    fi
    # An unpack that fails: a tar first on PATH fails to extract stampa's
    # cached archive and runs the system's tar otherwise.
    tar_bin=$(command -v tar)
    printf '%s\n' '#!/bin/bash' "if [[ \$1 == xf && \$2 == $c/*/stampa/* ]]; then exit 1; fi" "exec $tar_bin \"\$@\"" > "$d/bin/tar"
    chmod +x "$d/bin/tar"; rm -rf "$prefix"
    status=0; PATH="$d/bin:$PATH" make "${margs[@]}" > "$work/depends-4.log" 2>&1 || status=$?
    if [[ $status != 0 && ! -e "$stamp" ]] && grep -q '^copying packages:' "$work/depends-4.log"; then
        pass "depends: an unpack that fails makes make fail and write no stamp"
    else
        fail "depends: an unpack that fails: exit status $status, stamp $([[ -e "$stamp" ]] && echo written || echo absent)"
    fi
}

# depends' OpenSSL for x86_64 Linux, with the host's make, curl, perl, gcc
# and nm (no Docker), on a copy of depends/: make downloads the source into a
# sources directory of the step's own and configures the package from its
# recipe and patches. crypto/ui/ui_openssl.c then compiles with OpenSSL's own
# rule, compiler and flags and a directory first on the include path whose
# termio.h is an #error, and the object calls tcgetattr and tcsetattr.
step_openssl() {
    local d="$work/openssl" cfg="" b cc="" cflag="" includes="" undef="" status=0
    rm -rf "$d"; mkdir -p "$d/include"
    (cd "$ROOT" && git ls-files -co --exclude-standard -- depends) | tar -C "$ROOT" -cf - -T - | tar -C "$d" -xf -
    local margs=(-C "$d/depends" HOST=x86_64-pc-linux-gnu NO_QT=1 BASE_CACHE="$d/built" SOURCES_PATH="$d/sources")
    # shellcheck disable=SC2016 # expanded by make
    cfg=$(make -s --no-print-directory "${margs[@]}" --eval='configured-path: ; @echo $(openssl_configured)' configured-path) || cfg=""
    if [[ "$cfg" != */.stamp_configured ]]; then
        fail "openssl: make names no configure stamp of openssl ('$cfg')"; return
    fi
    make "${margs[@]}" "$cfg" > "$work/openssl-configure.log" 2>&1 || status=$?
    if [[ $status != 0 ]]; then
        tail -n 5 "$work/openssl-configure.log"
        fail "openssl: configuring depends' openssl for x86_64-pc-linux-gnu (exit status $status)"; return
    fi
    b=${cfg%/.stamp_configured}
    # The compiler and flags OpenSSL's Makefile passes to its subdirectories,
    # and the include directories crypto/Makefile passes to its own.
    # shellcheck disable=SC2016 # expanded by make
    cc=$(make -s --no-print-directory -C "$b" --eval='print-cc: ; @echo $(CC)' print-cc) || cc=""
    # shellcheck disable=SC2016 # expanded by make
    cflag=$(make -s --no-print-directory -C "$b" --eval='print-cflag: ; @echo $(CFLAG)' print-cflag) || cflag=""
    # shellcheck disable=SC2016 # expanded by make
    includes=$(make -s --no-print-directory -C "$b/crypto" --eval='print-includes: ; @echo $(INCLUDES)' print-includes) || includes=""
    if [[ -z "$cc" || -z "$cflag" || -z "$includes" ]]; then
        fail "openssl: no CC or CFLAG in OpenSSL's Makefile, or no INCLUDES in crypto/Makefile"; return
    fi
    echo '#error "termio.h is included"' > "$d/include/termio.h"
    rm -f "$b/crypto/ui/ui_openssl.o"
    make --no-print-directory -C "$b/crypto/ui" CC="$cc -I$d/include" CFLAG="$cflag" INCLUDES="$includes" ui_openssl.o \
        > "$work/openssl-ui.log" 2>&1 || status=$?
    if [[ $status != 0 ]]; then
        grep -m 1 'error' "$work/openssl-ui.log" || true
        fail "openssl: crypto/ui/ui_openssl.c for x86_64 Linux (exit status $status)"; return
    fi
    pass "openssl: crypto/ui/ui_openssl.c compiles for x86_64 Linux without termio.h"
    undef=$(nm -u "$b/crypto/ui/ui_openssl.o") || undef=""
    if grep -qx ' *U tcgetattr' <<< "$undef" && grep -qx ' *U tcsetattr' <<< "$undef"; then
        pass "openssl: ui_openssl.o calls tcgetattr and tcsetattr"
    else
        fail "openssl: ui_openssl.o does not call tcgetattr and tcsetattr"
    fi
}

# devsh_macos_modes <copy> <bin> <cache> <docker log> [<old> <new>]: run.sh
# (with <old> replaced by <new> when given) through dev.sh container with a
# stub docker: the macOS image's modes and build-arm64 for the Windows image.
devsh_macos_modes() {
    local a="$1" bin="$2" c="$3" dlog="$4" tag got st
    if [[ $# -ge 6 ]]; then
        local old="$5" new="$6"
        awk -v old="$old" -v new="$new" '{ i = index($0, old); if (i) $0 = substr($0, 1, i - 1) new substr($0, i + length(old)); print }' \
            "$HERE/run.sh" > "$a/ci/containers/run.sh"
        chmod +x "$a/ci/containers/run.sh"
        if cmp -s "$HERE/run.sh" "$a/ci/containers/run.sh"; then fail "devsh: planted run.sh ($old): the copy is unchanged"; fi
    else
        cp "$HERE/run.sh" "$a/ci/containers/"
    fi
    tag=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag macos 2>/dev/null) || tag="(no --print-tag)"
    rm -f "$dlog"
    PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" container --no-image-build \
        --no-cache macos build-arm64 > "$work/devsh/a.log" 2>&1 || true
    got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
    [[ "$got" == *" $tag build-arm64" ]] && pass "devsh: container macos build-arm64 runs the image with the mode build-arm64" ||
        { echo "  $got"; fail "devsh: container macos build-arm64 runs the image with the mode build-arm64"; }
    rm -f "$dlog"
    PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" container --no-image-build \
        --no-cache macos > "$work/devsh/a.log" 2>&1 || true
    got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
    [[ "$got" == *" $tag" ]] && pass "devsh: container macos runs the image without a mode" ||
        { echo "  $got"; fail "devsh: container macos runs the image without a mode"; }
    rm -f "$dlog"
    st=0
    PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" container --no-image-build \
        --no-cache windows build-arm64 > "$work/devsh/a.log" 2>&1 || st=$?
    [[ $st == 2 && ! -s "$dlog" ]] && grep -q 'only has the build mode' "$work/devsh/a.log" &&
        pass "devsh: container windows build-arm64 is refused" ||
        { echo "  exit status $st"; fail "devsh: container windows build-arm64 is refused"; }
}

# devsh_arch_cases <copy> <bin> <cache> <docker log> <image> <mode> <arch>
# <other arch> <own skips>: dev.sh container, run.sh and build_image with an
# image of one mode that builds and runs only on an <arch> Docker (stub
# docker): refused on an <other arch> Docker; on an <arch> one its mode, also
# as the default, and no other mode. This check.sh with that image only:
# build, smoke, ccache and cache skip it on an <other arch> Docker, the steps
# <own skips> on an <arch> one, and nothing runs docker build or run.
devsh_arch_cases() {
    local a="$1" bin="$2" c="$3" dlog="$4" image="$5" mode="$6" own="$7" other="$8" skips="$9" tag case args arch want got st
    tag=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag "$image" 2>/dev/null) || tag="(no --print-tag)"
    for case in "--no-cache $mode|$other|refused" "--no-image-build --no-cache $image $mode|$other|refused" \
                "--no-cache $mode|$own|$tag $mode" "--no-image-build --no-cache $mode|$own|$tag $mode" \
                "--no-image-build --no-cache $image|$own|$tag $mode" \
                "--no-image-build --no-cache $image unit-tests|$own|only $mode"; do
        IFS='|' read -r args arch want <<< "$case"
        rm -f "$dlog"; st=0
        # shellcheck disable=SC2086 # the arguments are split on purpose
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_DOCKER_ARCH="$arch" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" \
            container $args > "$work/devsh/a.log" 2>&1 || st=$?
        got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
        case "$want" in
            refused)
                [[ $st == 2 && ! -s "$dlog" ]] &&
                    grep -qxF "the $image image builds and runs only on an $own Docker (this one is $arch)" "$work/devsh/a.log" &&
                    pass "devsh: container $args on an $arch Docker is refused before any docker build or run" ||
                    { echo "  exit status $st, $got"; fail "devsh: container $args on an $arch Docker is refused before any docker build or run"; } ;;
            "only $mode")
                [[ $st == 2 && ! -s "$dlog" ]] && grep -qxF "the $image image only has the $mode mode" "$work/devsh/a.log" &&
                    pass "devsh: container $args is refused" ||
                    { echo "  exit status $st, $got"; fail "devsh: container $args is refused"; } ;;
            *)
                [[ "$got" == *" $want" ]] && pass "devsh: container $args on an $arch Docker runs $want" ||
                    { echo "  exit status $st, $got"; fail "devsh: container $args on an $arch Docker runs $want"; } ;;
        esac
    done
    local refusal="the $image image builds and runs only on an $own Docker (this one is $other)"
    for arch in "$other" "$own"; do
        rm -f "$dlog"; st=0
        # shellcheck disable=SC2016 # expanded by the inner bash
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_DOCKER_ARCH="$arch" env -u LOCAL_REPO \
            bash -c 'source "$1"; build_image "$2"' _ "$a/ci/containers/run.sh" "$image" > "$work/devsh/a.log" 2>&1 || st=$?
        if [[ $arch == "$other" ]]; then
            [[ $st == 2 && ! -s "$dlog" ]] && grep -qxF "$refusal" "$work/devsh/a.log" &&
                pass "devsh: build_image $image on an $other Docker is refused before docker build" ||
                { echo "  exit status $st"; fail "devsh: build_image $image on an $other Docker is refused before docker build"; }
        else
            [[ $st == 0 ]] && grep -q "^build .* -t [^ ]*:$image " "$dlog" 2>/dev/null &&
                pass "devsh: build_image $image on an $own Docker runs docker build" ||
                { echo "  exit status $st"; fail "devsh: build_image $image on an $own Docker runs docker build"; }
        fi
    done
    for case in "$other|build,smoke,ccache,cache|build smoke ccache cache" "$own|$skips|${skips//,/ }"; do
        IFS='|' read -r arch args want <<< "$case"
        rm -f "$dlog"; st=0
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_DOCKER_ARCH="$arch" CHECK_WORKDIR="$work/devsh/nested" \
            "$HERE/check.sh" --steps "$args" "$image" > "$work/devsh/a.log" 2>&1 || st=$?
        got=$(sed -n "s/^SKIP  \([a-z]*\): $image: .*/\1/p" "$work/devsh/a.log" | tr '\n' ' ')
        [[ $st == 0 && ! -s "$dlog" && "$got" == "$want " ]] && grep -qx '== 0 failure(s) ==' "$work/devsh/a.log" &&
            pass "devsh: check.sh --steps $args $image on an $arch Docker skips it in $want and runs no docker build or run" ||
            { echo "  exit status $st, skipped in: $got"; sed 's/^/  | /' "$work/devsh/a.log" | tail -n 5
              fail "devsh: check.sh --steps $args $image on an $arch Docker skips it in $want and runs no docker build or run"; }
    done
}

# devsh_parity_arm64_cases <copy> <bin> <docker log>: parity.sh refuses the
# arm64 image on an amd64 Docker before anything runs, also after another
# image (stub docker).
devsh_parity_arm64_cases() {
    local a="$1" bin="$2" dlog="$3" args st
    local refusal="the $ARM64_IMAGE image builds and runs only on an arm64 Docker (this one is amd64)"
    cp "$HERE/parity.sh" "$a/ci/containers/"
    for args in "$ARM64_IMAGE" "debian.13 $ARM64_IMAGE"; do
        rm -f "$dlog"; st=0
        # shellcheck disable=SC2086 # the arguments are split on purpose
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_DOCKER_ARCH=amd64 env -u LOCAL_REPO "$a/ci/containers/parity.sh" \
            --workdir "$work/devsh/parity" $args > "$work/devsh/a.log" 2>&1 || st=$?
        [[ $st == 2 && ! -s "$dlog" && ! -e "$work/devsh/parity/debian.13" ]] && grep -qxF "$refusal" "$work/devsh/a.log" &&
            pass "devsh: parity.sh $args on an amd64 Docker is refused before anything runs" ||
            { echo "  exit status $st"; fail "devsh: parity.sh $args on an amd64 Docker is refused before anything runs"; }
    done
}

# devsh_cross_cases <copy> <bin> <cache> <docker log>: with a Docker that
# reports no architecture (stub docker), dev.sh container runs the cross
# image's mode and still refuses the arm64 image; parity.sh refuses the cross
# image before anything runs, also after another image, as it is not
# published; dev.sh's help names the mode.
devsh_cross_cases() {
    local a="$1" bin="$2" c="$3" dlog="$4" tag got st args out
    local line="the $CROSS_IMAGE image is not published, so parity.sh has no reference image for it"
    tag=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag "$CROSS_IMAGE" 2>/dev/null) || tag="(no --print-tag)"
    rm -f "$dlog"; st=0
    PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_VERSION_FAIL=1 DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" \
        container --no-image-build --no-cache build-arm64-cross > "$work/devsh/a.log" 2>&1 || st=$?
    got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
    [[ "$got" == *" $tag build-arm64-cross" ]] &&
        pass "devsh: container --no-image-build --no-cache build-arm64-cross on a Docker that reports no architecture runs $tag build-arm64-cross" ||
        { echo "  exit status $st, $got"
          fail "devsh: container --no-image-build --no-cache build-arm64-cross on a Docker that reports no architecture runs $tag build-arm64-cross"; }
    rm -f "$dlog"; st=0
    PATH="$bin:$PATH" STUB_DOCKER="$dlog" STUB_VERSION_FAIL=1 DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" \
        container --no-image-build --no-cache "$ARM64_IMAGE" > "$work/devsh/a.log" 2>&1 || st=$?
    [[ $st == 2 && ! -s "$dlog" ]] &&
        grep -qxF "the $ARM64_IMAGE image builds and runs only on an arm64 Docker (this one is unknown)" "$work/devsh/a.log" &&
        pass "devsh: container --no-image-build --no-cache $ARM64_IMAGE on a Docker that reports no architecture is refused before any docker build or run" ||
        { echo "  exit status $st"
          fail "devsh: container --no-image-build --no-cache $ARM64_IMAGE on a Docker that reports no architecture is refused before any docker build or run"; }
    cp "$HERE/parity.sh" "$a/ci/containers/"
    for args in "$CROSS_IMAGE" "debian.13 $CROSS_IMAGE"; do
        rm -rf "$dlog" "$work/devsh/parity"; st=0
        # shellcheck disable=SC2086 # the arguments are split on purpose
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" env -u LOCAL_REPO "$a/ci/containers/parity.sh" \
            --workdir "$work/devsh/parity" $args > "$work/devsh/a.log" 2>&1 || st=$?
        [[ $st == 2 && ! -s "$dlog" && ! -e "$work/devsh/parity/debian.13" ]] && grep -qxF "$line" "$work/devsh/a.log" &&
            pass "devsh: parity.sh $args is refused before anything runs (not published)" ||
            { echo "  exit status $st"; fail "devsh: parity.sh $args is refused before anything runs (not published)"; }
    done
    out=$(env DEV_CACHE="$c" "$a/dev.sh" 2>&1) || true
    grep -qw 'build-arm64-cross' <<< "$out" && pass "devsh: the help names build-arm64-cross" ||
        fail "devsh: the help names build-arm64-cross"
}

step_devsh() {
    local a="$work/devsh/a" b="$work/devsh/other/b" c="$work/devsh/cache" out want got pa pb
    make_devsh_copy "$a"; make_devsh_copy "$b"
    got=$(dev_cache "$a" HOME="$work/home" XDG_CACHE_HOME="$work/xdg")
    [[ "$got" == *"DEV_CACHE=$work/xdg/yacoin-dev"* ]] && pass "devsh: default cache under XDG_CACHE_HOME" ||
        fail "devsh: default cache under XDG_CACHE_HOME: $got"
    got=$(dev_cache "$a" HOME="$work/home")
    [[ "$got" == *"DEV_CACHE=$work/home/.cache/yacoin-dev"* && "$got" == *"CCACHE_DIR=$work/home/.cache/yacoin-dev/ccache"* ]] &&
        pass "devsh: default cache under HOME" || fail "devsh: default cache under HOME: $got"
    out=$(env DEV_CACHE="$c" "$a/dev.sh" 2>&1) || true
    [[ "$out" == *"$c"* ]] && pass "devsh: the help shows the cache" || fail "devsh: the help does not show $c"
    pa=$(depends_prefix "$a" "$c")
    pb=$(depends_prefix "$b" "$c")
    want="^$c/depends/[0-9a-f]{16}/x86_64-pc-linux-gnu\$"
    [[ "$pa" =~ $want && "$pa" == "$pb" ]] && pass "devsh: DEV_CACHE, one depends prefix for two copies ($pa)" ||
        fail "devsh: depends prefixes: $pa and $pb"
    mkdir -p "$b/depends/work" "$b/depends/built"; : > "$b/depends/work/x"; : > "$b/depends/built/x"
    pb=$(depends_prefix "$b" "$c")
    [[ -n "$pb" && "$pa" == "$pb" ]] && pass "devsh: ignored files under depends/ keep the prefix" ||
        fail "devsh: ignored files under depends/ changed the prefix to $pb"
    # A recipe file not yet added to git counts, also when it changes.
    local pn
    mkdir -p "$b/depends/patches/example"; echo "a" > "$b/depends/patches/example/new.patch"
    pn=$(depends_prefix "$b" "$c")
    echo "b" > "$b/depends/patches/example/new.patch"
    pb=$(depends_prefix "$b" "$c")
    [[ "$pn" =~ $want && "$pb" =~ $want && "$pn" != "$pa" && "$pb" != "$pn" ]] &&
        pass "devsh: an untracked patch, and a change to it, give a new prefix" ||
        fail "devsh: an untracked patch gave the prefixes $pn and then $pb (tracked only: $pa)"
    echo "# changed" >> "$b/depends/packages/zlib.mk"
    pb=$(depends_prefix "$b" "$c")
    [[ "$pa" != "$pb" && "$pb" =~ $want ]] && pass "devsh: a recipe change gives a new prefix ($pb)" ||
        fail "devsh: a recipe change gave the prefix $pb"
    # A stub make records its arguments and the start and end of its run,
    # writes the config.site of the prefix it gets, and fails as make does
    # on the target named by STUB_NO_RULE. (b has other
    # recipes now, so both runs build.)
    local bin="$work/devsh/bin" log="$work/devsh/make.log"
    mkdir -p "$bin"; rm -f "$log"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s
' '#!/bin/bash' 'echo "start $*" >> "$STUB_LOG"; sleep "${STUB_MAKE_SLEEP:-1}"; echo "end" >> "$STUB_LOG"' \
        '[[ -z ${STUB_NO_RULE:-} || " $* " != *" $STUB_NO_RULE "* ]] ||' \
        '    { echo "make: *** No rule to make target '\''$STUB_NO_RULE'\''.  Stop." >&2; exit 2; }' \
        'for x in "$@"; do [[ $x != *_prefix=* ]] || { mkdir -p "${x#*=}/share"; : > "${x#*=}/share/config.site"; }; done' \
        > "$bin/make"
    chmod +x "$bin/make"
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$a/dev.sh" depends > "$work/devsh/a.log" 2>&1 & local pid=$!
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$b/dev.sh" depends > "$work/devsh/b.log" 2>&1 || fail "devsh: depends in b"
    wait "$pid" || fail "devsh: depends in a"
    got=$(sed 's/ .*//' "$log" 2>/dev/null | tr '\n' ' ')
    [[ "$got" == "start end start end " ]] && pass "devsh: two depends runs one after the other" ||
        fail "devsh: two depends runs overlap or did not run: $got"
    got=$(grep -m1 "^start -C $a/depends " "$log" || echo "no run in a")
    local arg ok=1
    for arg in "x86_64_linux_prefix=$pa" "BASE_CACHE=${pa%/*}/built" "SOURCES_PATH=$c/depends/sources" \
               "base_build_dir=${pa%/*}/work/build" NO_QT=1; do
        [[ " $got " == *" $arg "* ]] || { fail "devsh: depends gets no $arg: $got"; ok=0; }
    done
    (( ok == 0 )) || pass "devsh: depends builds into the cache: ${got#start }"
    [[ -f "$c/ccache/ccache.conf" ]] && pass "devsh: ccache.conf created" || fail "devsh: no $c/ccache/ccache.conf"
    # ccache-stats runs the ccache on PATH (a stub that records its
    # arguments and CCACHE_DIR) on the shared cache.
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/bash' 'echo "CCACHE_DIR=$CCACHE_DIR $*" > "$STUB_LOG.ccache"' > "$bin/ccache"
    chmod +x "$bin/ccache"; rm -f "$log.ccache"
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$a/dev.sh" ccache-stats > "$work/devsh/a.log" 2>&1 || true
    got=$(cat "$log.ccache" 2>/dev/null) || got="the ccache on PATH did not run"
    [[ "$got" == "CCACHE_DIR=$c/ccache -s" ]] && pass "devsh: ccache-stats runs ccache -s on the shared cache" ||
        fail "devsh: ccache-stats: $got"
    rm -f "$bin/ccache"
    # A run with the same inputs as the last successful one skips make
    # (depends would check every source and cached package again); another
    # Qt choice runs make.
    local runs
    runs=$(grep -c '^start' "$log")
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$a/dev.sh" depends > "$work/devsh/a.log" 2>&1 || fail "devsh: second depends in a"
    [[ "$(grep -c '^start' "$log")" == "$runs" ]] && pass "devsh: a second depends run with the same inputs skips make" ||
        fail "devsh: a second depends run with the same inputs ran make"
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$a/dev.sh" depends qt > "$work/devsh/a.log" 2>&1 || fail "devsh: depends qt in a"
    got=$(tail -n 2 "$log" | head -n 1)
    [[ "$(grep -c '^start' "$log")" == $((runs + 1)) && " $got " != *" NO_QT=1 "* ]] &&
        pass "devsh: depends qt after depends runs make" || fail "devsh: depends qt after depends did not run make: $got"
    # A build directory configured against another prefix is refused.
    mkdir -p "$a/build/dev"; : > "$a/build/dev/Makefile"; echo "CPPFLAGS=-I$a/depends/x86_64-pc-linux-gnu/include" > "$a/build/dev/config.status"
    expect_status 1 "devsh: a build directory of another prefix is refused" env DEV_CACHE="$c" "$a/dev.sh" build dev
    grep -q 'rm -rf build/dev' "$work/out.txt" || fail "devsh: the refusal does not say to remove build/dev"
    # container passes the mode to run.sh, and run.sh starts the container
    # with ccache disabled (as the CI jobs) for the sanitizer modes
    # (unit-tests-asan, unit-tests-tsan, fuzz-corpus, functional-tests-asan)
    # only, and
    # with Docker's seccomp filter off for unit-tests-tsan only (a stub docker
    # that records its arguments; run.sh and an image's Dockerfile copied
    # into a).
    mkdir -p "$a/ci/containers"
    cp "$HERE/run.sh" "$a/ci/containers/"; : > "$a/ci/containers/Dockerfile.ubuntu.22.04"
    : > "$a/ci/containers/Dockerfile.debian.13"; : > "$a/ci/containers/Dockerfile.ubuntu.26.04"
    write_stub_docker "$bin/docker"
    local dlog="$work/devsh/docker.log" mode tag tag22 tag13 tag26
    tag22=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag ubuntu.22.04 2>/dev/null) || tag22="(no --print-tag)"
    tag13=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag debian.13 2>/dev/null) || tag13="(no --print-tag)"
    tag26=$(env -u LOCAL_REPO "$a/ci/containers/run.sh" --print-tag ubuntu.26.04 2>/dev/null) || tag26="(no --print-tag)"
    # Without an image, the release modes and warnings run the 22.04 image,
    # unit-tests-gcc15 the 26.04 image, the other modes the Debian 13 image.
    for mode in unit-tests-tsan unit-tests-asan fuzz-corpus functional-tests-asan unit-tests no-wallet functional-tests build-low-difficulty warnings \
                unit-tests-gcc15 unit-tests-clang19 compdb static-analysis; do
        tag=$tag13
        [[ $mode != build-low-difficulty && $mode != warnings ]] || tag=$tag22
        [[ $mode != unit-tests-gcc15 ]] || tag=$tag26
        rm -f "$dlog"
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" container --no-image-build \
            --no-cache "$mode" > "$work/devsh/a.log" 2>&1 || fail "devsh: container $mode in a"
        got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
        if [[ "$got" != *" $tag $mode" ]]; then
            fail "devsh: container $mode runs: $got"
        elif [[ $mode == unit-tests-tsan && " $got " == *" --security-opt seccomp=unconfined "* &&
                " $got " == *" -e CCACHE_DISABLE=1 "* ]]; then
            pass "devsh: container $mode runs the image with the seccomp filter off and ccache disabled: $got"
        elif [[ $mode == *-asan || $mode == fuzz-corpus ]] && [[ "$got" != *seccomp* && " $got " == *" -e CCACHE_DISABLE=1 "* ]]; then
            pass "devsh: container $mode runs the image with the seccomp filter on and ccache disabled: $got"
        elif [[ $mode != *-[at]san && "$got" != *seccomp* && "$got" != *CCACHE_DISABLE* ]]; then
            pass "devsh: container $mode runs the image with the seccomp filter on and ccache enabled: $got"
        else
            fail "devsh: container $mode runs: $got"
        fi
    done
    # The image dev.sh picks: options before the mode do not change it, no
    # mode is the build mode, and an image given wins.
    local args want
    for args in "--no-image-build --no-cache|$tag22 build" "--no-image-build --no-cache build|$tag22 build" \
                "--no-image-build --no-cache --cpus 2 unit-tests|$tag13 unit-tests" \
                "--no-image-build --no-cache ubuntu.22.04 unit-tests|$tag22 unit-tests" \
                "--no-image-build --no-cache debian.13 warnings|$tag13 warnings" \
                "--no-image-build --no-cache --cpus 2 unit-tests-gcc15|$tag26 unit-tests-gcc15" \
                "--no-image-build --no-cache unit-tests-clang19|$tag13 unit-tests-clang19" \
                "--no-image-build --no-cache debian.13 unit-tests-gcc15|$tag13 unit-tests-gcc15" \
                "--no-image-build --no-cache --cpus 2 compdb|$tag13 compdb" \
                "--no-image-build --no-cache debian.13 compdb|$tag13 compdb" \
                "--no-image-build --no-cache --cpus 2 static-analysis|$tag13 static-analysis" \
                "--no-image-build --no-cache debian.13 static-analysis|$tag13 static-analysis"; do
        want=${args#*|} args=${args%%|*}
        rm -f "$dlog"
        # shellcheck disable=SC2086 # the options are split on purpose
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u LOCAL_REPO "$a/dev.sh" container $args \
            > "$work/devsh/a.log" 2>&1 || fail "devsh: container $args in a"
        got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
        [[ "$got" == *" $want" ]] && pass "devsh: container $args runs ${want% *} (${want##* })" ||
            fail "devsh: container $args runs: $got (want ... $want)"
    done
    # A first argument that is neither a mode nor an image is refused before
    # any container runs.
    rm -f "$dlog"
    expect_status 2 "devsh: container no-such-mode exits 2" env -u LOCAL_REPO PATH="$bin:$PATH" \
        STUB_DOCKER="$dlog" DEV_CACHE="$c" "$a/dev.sh" container --no-image-build --no-cache no-such-mode
    grep -qxF "unknown image 'no-such-mode'" "$work/out.txt" ||
        fail "devsh: container no-such-mode gave no line \"unknown image 'no-such-mode'\""
    [[ ! -s "$dlog" ]] && pass "devsh: container no-such-mode runs no docker command" ||
        fail "devsh: container no-such-mode ran docker: $(head -n 1 "$dlog")"
    # run.sh passes SANITIZE, FTEST_SHARD, FTEST_TIMEOUT_FACTOR and
    # STATIC_ANALYSIS_TIMEOUT on to the container when set.
    local v
    for v in SANITIZE FTEST_SHARD FTEST_TIMEOUT_FACTOR STATIC_ANALYSIS_TIMEOUT; do
        rm -f "$dlog"
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env -u SANITIZE -u FTEST_SHARD -u FTEST_TIMEOUT_FACTOR -u STATIC_ANALYSIS_TIMEOUT \
            "$a/dev.sh" container \
            --no-image-build --no-cache unit-tests-asan > "$work/devsh/a.log" 2>&1 || fail "devsh: container without $v"
        got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
        [[ " $got " != *" -e $v "* ]] || fail "devsh: container passes $v although it is not set: $got"
        rm -f "$dlog"
        PATH="$bin:$PATH" STUB_DOCKER="$dlog" DEV_CACHE="$c" env "$v=1/2" "$a/dev.sh" container \
            --no-image-build --no-cache unit-tests-asan > "$work/devsh/a.log" 2>&1 || fail "devsh: container with $v"
        got=$(grep -m1 -- '--cidfile' "$dlog" 2>/dev/null || echo "no docker run")
        [[ " $got " == *" -e $v "* ]] && pass "devsh: container passes $v when it is set: $got" ||
            fail "devsh: container does not pass $v: $got"
    done
    # run.sh passes the macOS image's build-arm64 mode on and none for its
    # build mode, and refuses build-arm64 for the Windows image (first on
    # planted copies of run.sh).
    : > "$a/ci/containers/Dockerfile.macos"; : > "$a/ci/containers/Dockerfile.windows"
    local plant want out
    local label old new
    for plant in "passes nothing for build-arm64|build-arm64) ;;" "passes build for build-arm64|build-arm64) args=(build) ;;"; do
        label=${plant%%|*} old='build-arm64) args=("$mode") ;;' new=${plant#*|}
        want="devsh: container macos build-arm64 runs the image with the mode build-arm64"
        out=$(devsh_macos_modes "$a" "$bin" "$c" "$dlog" "$old" "$new") || true
        grep -qxF "FAIL  $want" <<< "$out" && pass "devsh: planted run.sh ($label) fails: $want" ||
            fail "devsh: planted run.sh ($label) fails: $want"
    done
    devsh_macos_modes "$a" "$bin" "$c" "$dlog"
    cp "$HERE/run.sh" "$a/ci/containers/"
    : > "$a/ci/containers/Dockerfile.$ARM64_IMAGE"
    devsh_arch_cases "$a" "$bin" "$c" "$dlog" "$ARM64_IMAGE" build-arm64 arm64 amd64 ccache,cache
    devsh_parity_arm64_cases "$a" "$bin" "$dlog"
    : > "$a/ci/containers/Dockerfile.$CROSS_IMAGE"
    devsh_arch_cases "$a" "$bin" "$c" "$dlog" "$CROSS_IMAGE" build-arm64-cross amd64 arm64 cache
    devsh_cross_cases "$a" "$bin" "$c" "$dlog"
    # cov runs both coverage targets in one build, and every functional test
    # script, also with an FTEST_SHARD in the environment (the stub make
    # records the arguments; a configured build directory, so cov only runs
    # make).
    mkdir -p "$a/build/cov"; : > "$a/build/cov/Makefile"
    rm -f "$log"
    PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" FTEST_SHARD=1/2 "$a/dev.sh" cov > "$work/devsh/a.log" 2>&1 || true
    got=$(grep -m1 ' cov-functional$' "$log" || echo "no make cov-functional")
    [[ " $got " == *" FTEST_SHARD= "* ]] && pass "devsh: cov runs make cov-functional with FTEST_SHARD empty: ${got#start }" ||
        fail "devsh: cov with FTEST_SHARD=1/2 in the environment runs: $got"
    got=$(grep -E ' cov-(unit|functional)$' "$log" | sed 's/^start -C \([^ ]*\) .* \(cov-[a-z]*\)$/\1 \2/' | tr '\n' ' ')
    [[ "$got" == "$a/build/cov cov-unit $a/build/cov cov-functional " ]] &&
        pass "devsh: cov runs both coverage targets in build/cov" || fail "devsh: cov runs: $got"
    # ftest runs the scripts on regtest, but those of the regtest list, on
    # the dev build (a runner that records its arguments); dev.sh has no
    # variant with the low-difficulty parameters.
    mkdir -p "$a/build/dev/test/functional" "$a/test/functional"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/bash' 'echo "$*" > "$STUB_ENV.args"' > "$a/build/dev/test/functional/test_runner.py"
    chmod +x "$a/build/dev/test/functional/test_runner.py"
    rm -f "$a/build/dev/config.status"
    : > "$a/test/functional/wallet_x.py"
    local select="--chain=regtest --exclude-file=$a/test/functional/regtest-excluded-scripts" ftest_args
    # Without a named script the list is left out, also when an option's
    # separate value names a script or is no option; a named script (with or
    # without .py, or as a path) runs as given.
    for ftest_args in "--failfast -j 2" "--filter wallet" "--exclude wallet_x.py --shard 1/2" \
                      "--tmpdirprefix /tmp/x" "wallet_x.py" "wallet_x" "test/functional/wallet_x.py -j 2"; do
        rm -f "$work/devsh/ftest.args"
        # shellcheck disable=SC2086 # the arguments are split on purpose
        PATH="$bin:$PATH" STUB_LOG="$log" STUB_ENV="$work/devsh/ftest" DEV_CACHE="$c" "$a/dev.sh" ftest $ftest_args \
            > "$work/devsh/a.log" 2>&1 || fail "devsh: ftest $ftest_args in a"
        got=$(cat "$work/devsh/ftest.args" 2>/dev/null || echo "the runner did not run")
        want="$select $ftest_args"
        [[ $ftest_args != *wallet_x* || $ftest_args == --exclude* ]] || want="--chain=regtest $ftest_args"
        [[ "$got" == *" $want" ]] && pass "devsh: ftest $ftest_args runs: test_runner.py $got" ||
            fail "devsh: ftest $ftest_args runs: test_runner.py $got (want ... $want)"
    done
    for v in func cov-func; do
        expect_status 2 "devsh: the variant $v is refused" env DEV_CACHE="$c" "$a/dev.sh" build "$v"
    done
    # build passes a target to make in build/<variant>/src: a target given as
    # src/<path> is built as <path> with one line on stderr, every other one
    # goes to make unchanged, and make's error for an unknown target and its
    # exit status come through.
    local err="$work/devsh/err.log" tgt what
    for tgt in src/test/test_bitcoin test/test_bitcoin src/ ""; do
        rm -f "$log"; what="build dev${tgt:+ $tgt}"
        PATH="$bin:$PATH" STUB_LOG="$log" DEV_CACHE="$c" "$a/dev.sh" build dev ${tgt:+"$tgt"} > "$work/devsh/a.log" 2> "$err" ||
            fail "devsh: $what in a"
        got=$(grep "^start -C $a/build/dev[/ ]" "$log" || echo "no make run")
        out=$(cat "$work/devsh/a.log" "$err")
        case "$tgt" in
            src/?*) want="start -C $a/build/dev/src -j[0-9]+ ${tgt#src/}" ;;
            ?*) want="start -C $a/build/dev/src -j[0-9]+ $tgt" ;;
            *) want="start -C $a/build/dev -j[0-9]+" ;;
        esac
        if [[ ! "$got" =~ ^$want$ ]]; then
            fail "devsh: $what runs: $got (want $want)"
        elif [[ $tgt == src/?* ]]; then
            [[ "$(wc -l < "$err")" == 1 && "$(cat "$err")" == *"relative to src/"*" ${tgt#src/}" &&
                "$(grep -c -- "$tgt" "$log")" == 0 && "$(grep -c -- "${tgt#src/}" <<< "$out")" == 1 ]] &&
                pass "devsh: $what runs ${got#start } and says so: $(cat "$err")" ||
                fail "devsh: $what runs ${got#start }, with the output: $out"
        else
            [[ ! -s "$err" ]] && pass "devsh: $what runs ${got#start }" ||
                fail "devsh: $what runs ${got#start }, with on stderr: $(cat "$err")"
        fi
    done
    expect_status 2 "devsh: build dev with an unknown target fails as make does" \
        env PATH="$bin:$PATH" STUB_LOG="$log" STUB_NO_RULE=no/such/target DEV_CACHE="$c" "$a/dev.sh" build dev no/such/target
    grep -q "No rule to make target 'no/such/target'" "$work/out.txt" ||
        fail "devsh: build dev no/such/target does not name the target: $(cat "$work/out.txt")"
    out=$(env DEV_CACHE="$c" "$a/dev.sh" 2>&1) || true
    got=$(awk '/^  build /{p=1; print; next} p && /^      /{print; next} {p=0}' <<< "$out" | tr -s ' \n' '  ')
    [[ "$got" == *"relative to src/"*"test/test_bitcoin"* ]] && pass "devsh: the help says build's target is relative to src/" ||
        fail "devsh: the help's build entry: $got"
    # asan runs the suites with the tree's LeakSanitizer suppressions and its
    # default options, and keeps the caller's own (a configured build
    # directory, the stub make, and a runner that records its environment).
    mkdir -p "$a/build/asan" "$a/contrib/devtools"; : > "$a/build/asan/Makefile"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/bash' 'printf "%s\n" "$ASAN_OPTIONS" "$LSAN_OPTIONS" "$UBSAN_OPTIONS" > "$STUB_ENV"' \
        'echo "$*" > "$STUB_ENV.args"' > "$a/contrib/devtools/run-unit-suites.sh"
    chmod +x "$a/contrib/devtools/run-unit-suites.sh"
    local supp="suppressions=$a/test/sanitizer_suppressions/lsan" envlog="$work/devsh/asan-env"
    rm -f "$envlog"
    PATH="$bin:$PATH" STUB_LOG="$log" STUB_ENV="$envlog" DEV_CACHE="$c" \
        env -u ASAN_OPTIONS -u LSAN_OPTIONS -u UBSAN_OPTIONS "$a/dev.sh" asan > "$work/devsh/a.log" 2>&1 || fail "devsh: asan in a"
    got=$(tr '\n' ' ' < "$envlog" 2>/dev/null || echo "the runner did not run")
    [[ "$got" == "detect_leaks=1 $supp print_stacktrace=1 " ]] &&
        pass "devsh: asan runs the suites with the suppressions and the default options" ||
        fail "devsh: asan runs the suites with: $got"
    # asan leaves the test cases of the tree's list out (an option of the
    # runner, before the binary), also with selectors; unit does not.
    local excl="--exclude-cases $a/test/sanitizer_suppressions/asan-excluded-cases"
    got=$(cat "$envlog.args" 2>/dev/null || echo "the runner did not run")
    [[ "$got" == "$excl $a/build/asan/src/test/test_bitcoin "* ]] &&
        pass "devsh: asan runs: run-unit-suites.sh $got" || fail "devsh: asan runs: run-unit-suites.sh $got"
    rm -f "$envlog.args"
    PATH="$bin:$PATH" STUB_LOG="$log" STUB_ENV="$envlog" DEV_CACHE="$c" "$a/dev.sh" asan a_tests b_tests/b_case \
        > "$work/devsh/a.log" 2>&1 || fail "devsh: asan with selectors in a"
    got=$(cat "$envlog.args" 2>/dev/null || echo "the runner did not run")
    [[ "$got" == "$excl $a/build/asan/src/test/test_bitcoin "*" a_tests b_tests/b_case" ]] &&
        pass "devsh: asan with selectors runs: run-unit-suites.sh $got" ||
        fail "devsh: asan with selectors runs: run-unit-suites.sh $got"
    rm -f "$envlog.args" "$a/build/dev/config.status"
    PATH="$bin:$PATH" STUB_LOG="$log" STUB_ENV="$envlog" DEV_CACHE="$c" "$a/dev.sh" unit a_tests \
        > "$work/devsh/a.log" 2>&1 || fail "devsh: unit in a"
    got=$(cat "$envlog.args" 2>/dev/null || echo "the runner did not run")
    [[ "$got" == "$a/build/dev/src/test/test_bitcoin "*" a_tests" ]] &&
        pass "devsh: unit runs: run-unit-suites.sh $got" || fail "devsh: unit runs: run-unit-suites.sh $got"
    rm -f "$envlog"
    PATH="$bin:$PATH" STUB_LOG="$log" STUB_ENV="$envlog" DEV_CACHE="$c" ASAN_OPTIONS=detect_leaks=0 \
        LSAN_OPTIONS=verbosity=1 UBSAN_OPTIONS=halt_on_error=1 "$a/dev.sh" asan > "$work/devsh/a.log" 2>&1 ||
        fail "devsh: asan in a with the caller's options"
    got=$(tr '\n' ' ' < "$envlog" 2>/dev/null || echo "the runner did not run")
    [[ "$got" == "detect_leaks=1:detect_leaks=0 verbosity=1:$supp print_stacktrace=1:halt_on_error=1 " ]] &&
        pass "devsh: asan keeps the caller's options and adds the suppressions" ||
        fail "devsh: asan with the caller's options runs the suites with: $got"
    devsh_stamp "$bin"
    devsh_container "$bin"
    devsh_clangd
}

# clangd_run <dir> <PWD> <script> [arg...]: starts the script as an editor
# starts a server (execve with the path as given), with its working
# directory <dir>, PWD=<PWD> in its environment (a shell that finds it does
# not match the working directory takes the physical path) and the stub
# docker of devsh_clangd; stdout to $cw/out, stderr to $cw/err; prints the
# exit status.
clangd_run() {
    local dir="$1" pwd="$2" status=0
    shift 2
    rm -f "$cw/docker.log"
    (cd "$dir" && unset LOCAL_REPO && export PWD="$pwd" PATH="$cw/bin:$PATH" STUB_DOCKER="$cw/docker.log" \
        STUB_BUILD_OUTPUT="the image build" STUB_RUN_OUTPUT="the server" &&
        exec python3 -I -B -c 'import os, sys; os.execv(sys.argv[1], sys.argv[1:])' "$@") > "$cw/out" 2> "$cw/err" || status=$?
    echo "$status"
}

# clangd_mapping: the --path-mappings argument of the last run.
clangd_mapping() {
    local line word
    line=$(grep '^run ' "$cw/docker.log" 2>/dev/null) || { echo "no docker run"; return; }
    for word in $line; do [[ "$word" != --path-mappings=* ]] || { echo "${word#*=}"; return; }; done
    echo "no --path-mappings"
}

# ci/containers/clangd.sh with a stub docker, on a copy of run.sh and
# clangd.sh: the image build's output goes to stderr and stdout carries only
# the container's; the docker run line (stdin attached without a TTY, the
# container removed and named, no network, the caller's user, the tree
# read-only at /src with .cache/clangd writable, clangd-19 with the path
# mapping and the database directory, then the caller's arguments); the
# lines on stderr about the database; --no-image-build; the host path of
# the mapping: the path the script was called by (an absolute path keeps
# its spelling; a relative one resolves against the working directory, which
# a shell whose PWD does not match it takes physically; the working
# directory itself and PWD change nothing else), --host-path (normalised,
# refused when not this tree), and a path holding "," or "=" refused.
devsh_clangd() {
    local cw="$work/devsh/clangd" t link tag want got st phys
    rm -rf "$cw"; mkdir -p "$cw/bin" "$cw/tree/ci/containers" "$cw/elsewhere"
    t="$cw/tree" link="$cw/link"
    cp "$HERE/run.sh" "$HERE/clangd.sh" "$t/ci/containers/" 2>/dev/null ||
        { fail "devsh: clangd: no ci/containers/clangd.sh"; return; }
    : > "$t/ci/containers/Dockerfile.debian.13"
    ln -s "$t" "$link"; ln -s "$t" "$cw/a,b"; ln -s "$t" "$cw/a=b"
    write_stub_docker "$cw/bin/docker"
    tag=$(env -u LOCAL_REPO "$t/ci/containers/run.sh" --print-tag debian.13)
    phys="$t/ci/containers/clangd.sh"
    st=$(clangd_run "$t" "$t" "$phys" --log=error)
    got=$(grep '^run ' "$cw/docker.log" 2>/dev/null) || got="no docker run"
    want="run --rm -i --init --name yacoin-clangd-[0-9]*-[0-9]* --network none --user $(id -u):$(id -g) -e HOME=/tmp"
    want+=" -v $t:/src:ro -v $t/.cache/clangd:/src/.cache/clangd -w /src --entrypoint /usr/bin/clangd-19 $tag"
    want+=" --path-mappings=$t=/src --compile-commands-dir=/src --log=error"
    # shellcheck disable=SC2053 # want is a pattern
    [[ $st == 0 && "$got" == $want ]] && pass "devsh: clangd.sh runs: $got" ||
        fail "devsh: clangd.sh (exit status $st) runs: $got (want $want)"
    [[ "$(cat "$cw/out")" == "the server" ]] && grep -qx "the image build" "$cw/err" &&
        grep -q "^build .* -t $tag " "$cw/docker.log" &&
        pass "devsh: clangd.sh builds the image with its output on stderr; stdout is the container's" ||
        fail "devsh: clangd.sh stdout: '$(head -c 200 "$cw/out")', stderr: '$(head -c 300 "$cw/err")'"
    [[ -d "$t/.cache/clangd" ]] && pass "devsh: clangd.sh creates .cache/clangd" ||
        fail "devsh: clangd.sh does not create .cache/clangd"
    grep -qx "clangd.sh: container yacoin-clangd-[0-9]*-[0-9]*" "$cw/err" &&
        pass "devsh: clangd.sh prints the container name on stderr" ||
        fail "devsh: clangd.sh prints no container name: $(cat "$cw/err")"
    # The lines about the database.
    want="clangd.sh: $t/compile_commands.json is missing; ./dev.sh container compdb writes it. clangd runs without it."
    grep -qxF "$want" "$cw/err" && pass "devsh: clangd.sh without a database: $want" ||
        fail "devsh: clangd.sh without a database prints: $(cat "$cw/err")"
    echo '[{"directory": "/src/build/b", "file": "/src/a.cpp", "arguments": ["g++", "-c", "a.cpp"]}]' > "$t/compile_commands.json"
    st=$(clangd_run "$t" "$t" "$phys")
    got=$(grep -c compile_commands "$cw/err") || true
    [[ $st == 0 && $got == 0 ]] && pass "devsh: clangd.sh with a database under /src prints nothing about it" ||
        fail "devsh: clangd.sh with a database under /src (exit status $st) prints: $(cat "$cw/err")"
    echo '[{"directory": "/home/x/b", "file": "/home/x/a.cpp", "arguments": ["g++", "-c", "a.cpp"]}]' > "$t/compile_commands.json"
    st=$(clangd_run "$t" "$t" "$phys")
    want="clangd.sh: $t/compile_commands.json names paths outside /src; clangd.sh needs the one ./dev.sh container compdb writes."
    [[ $st == 0 ]] && grep -qxF "$want" "$cw/err" && pass "devsh: clangd.sh with a database outside /src: $want" ||
        fail "devsh: clangd.sh with a database outside /src (exit status $st) prints: $(cat "$cw/err")"
    echo '[]' > "$t/compile_commands.json"
    st=$(clangd_run "$t" "$t" "$phys")
    got=$(grep -c compile_commands "$cw/err") || true
    [[ $st == 0 && $got == 0 ]] && pass "devsh: clangd.sh with a database without a directory prints nothing about it" ||
        fail "devsh: clangd.sh with a database without a directory (exit status $st) prints: $(cat "$cw/err")"
    # --no-image-build: no build; without the image, run.sh's refusal.
    st=$(clangd_run "$t" "$t" "$phys" --no-image-build --log=error)
    got=$(grep -c '^build ' "$cw/docker.log") || true
    [[ $st == 0 && $got == 0 && "$(clangd_mapping)" == "$t=/src" ]] && grep -q -- ' --log=error$' "$cw/docker.log" &&
        pass "devsh: clangd.sh --no-image-build builds no image" ||
        fail "devsh: clangd.sh --no-image-build (exit status $st): $(cat "$cw/docker.log")"
    st=$(export STUB_NO_IMAGE=1; clangd_run "$t" "$t" "$phys" --no-image-build)
    [[ $st == 1 ]] && grep -qxF "There is no local image $tag; run without --no-image-build to build it." "$cw/err" &&
        ! grep -qs '^run ' "$cw/docker.log" &&
        pass "devsh: clangd.sh --no-image-build without the image is refused" ||
        fail "devsh: clangd.sh --no-image-build without the image (exit status $st): $(cat "$cw/err")"
    # The host path of the mapping, case by case: <name>|<dir>|<PWD>|<script>|<argument>|<mapping>.
    local case name dir pwd script arg
    mkdir -p "$t/src"
    for case in "absolute call, working directory in the tree|$t|$t|$phys||$t" \
                "absolute call through a symlink, the working directory there with a PWD that does not match|$link/src|/nowhere|$link/ci/containers/clangd.sh||$link" \
                "absolute physical call, the working directory through a symlink with a PWD that does not match|$link|/nowhere|$phys||$t" \
                "absolute call through a symlink from outside the tree|$cw/elsewhere|$cw/elsewhere|$link/ci/containers/clangd.sh||$link" \
                "relative call through a symlink with a matching PWD|$link|$link|ci/containers/clangd.sh||$link" \
                "relative call through a symlink with a PWD that does not match|$link|/nowhere|ci/containers/clangd.sh||$t" \
                "call through a symlink to the script|$cw/elsewhere|$cw/elsewhere|$cw/bin/clangd||$t" \
                "--host-path through a symlink|$t|$t|$phys|--host-path=$link|$link" \
                "--host-path with a trailing slash|$t|$t|$phys|--host-path=$link/|$link"; do
        IFS='|' read -r name dir pwd script arg want <<< "$case"
        [[ "$script" != "$cw/bin/clangd" ]] || ln -sf "$phys" "$cw/bin/clangd"
        st=$(clangd_run "$dir" "$pwd" "$script" ${arg:+"$arg"} --log=error)
        got=$(clangd_mapping)
        [[ $st == 0 && "$got" == "$want=/src" ]] && pass "devsh: clangd.sh maps $got ($name)" ||
            fail "devsh: clangd.sh ($name, exit status $st) maps $got (want $want=/src): $(cat "$cw/err")"
    done
    # Refused before any docker command: <name>|<script>|<argument>|<line on stderr>.
    for case in "--host-path of another directory|$phys|--host-path=$cw/elsewhere|clangd.sh: --host-path $cw/elsewhere is not this tree ($t)" \
                "--host-path holding a comma|$phys|--host-path=$cw/a,b|clangd.sh: the host path $cw/a,b holds ',' or '=', which --path-mappings cannot name" \
                "--host-path holding an equals sign|$phys|--host-path=$cw/a=b|clangd.sh: the host path $cw/a=b holds ',' or '=', which --path-mappings cannot name" \
                "a call path holding a comma|$cw/a,b/ci/containers/clangd.sh||clangd.sh: the host path $cw/a,b holds ',' or '=', which --path-mappings cannot name" \
                "a call path holding an equals sign|$cw/a=b/ci/containers/clangd.sh||clangd.sh: the host path $cw/a=b holds ',' or '=', which --path-mappings cannot name"; do
        IFS='|' read -r name script arg want <<< "$case"
        st=$(clangd_run "$cw/elsewhere" "$cw/elsewhere" "$script" ${arg:+"$arg"})
        [[ $st == 2 && ! -s "$cw/docker.log" ]] && grep -qxF -- "$want" "$cw/err" && pass "devsh: clangd.sh refuses $name: $want" ||
            fail "devsh: clangd.sh with $name (exit status $st): $(cat "$cw/err")"
    done
}

step_build() {
    local image
    for image in "${images[@]}"; do
        runs_here build "$image" || continue
        if build_image "$image" > "$work/build-$image.log" 2>&1; then
            pass "build: $image"
        else
            tail -n 20 "$work/build-$image.log"; fail "build: $image (log: $work/build-$image.log)"
        fi
    done
}

# aslr_state <personality>: "off" when the hexadecimal personality (as in
# /proc/self/personality) has ADDR_NO_RANDOMIZE (0x0040000) set, "on" when
# it has not, "unknown" for anything else.
aslr_state() {
    if [[ ! "$1" =~ ^[0-9a-f]+$ ]]; then echo unknown
    elif (( (16#$1 & 16#0040000) != 0 )); then echo off
    else echo on
    fi
}

# expect_status <want> <description> <command...>: also keeps the output in $work/out.txt.
expect_status() {
    local want="$1" what="$2" status=0; shift 2
    "$@" > "$work/out.txt" 2>&1 || status=$?
    if [[ "$status" == "$want" ]]; then pass "$what"; else cat "$work/out.txt"; fail "$what (exit status $status, want $want)"; fi
}

# check_snapshot_sources <image> <tag>: the image's apt sources have at
# least one deb or deb-src line, every line is one, each names the snapshot
# of Dockerfile.<image> (with or without a trailing slash), and there is no
# deb822 .sources file. An Ubuntu snapshot is one URI; a Debian snapshot is
# the date's URI of the debian and of the debian-security archive.
check_snapshot_sources() {
    local image="$1" tag="$2" want="" date="" kind=Ubuntu out line uri bad="" n=0 i
    local -a words uris
    if grep -q 'snapshot\.debian\.org' "$HERE/Dockerfile.$image"; then
        kind=Debian
        want=$(grep -o '[0-9]\{8\}T[0-9]\{6\}Z' "$HERE/Dockerfile.$image" | sort -u) || want=""
    else
        want=$(grep -o 'https://snapshot\.ubuntu\.com/ubuntu/[0-9]\{8\}T[0-9]\{6\}Z' "$HERE/Dockerfile.$image" | sort -u) || want=""
    fi
    if [[ -z "$want" ]]; then
        fail "smoke: $image: Dockerfile.$image names no $kind snapshot"; return
    elif [[ "$want" == *$'\n'* ]]; then
        fail "smoke: $image: Dockerfile.$image names more than one $kind snapshot: ${want//$'\n'/ }"; return
    fi
    date="${want##*/}"
    if [[ $kind == Debian ]]; then
        uris=("http://snapshot.debian.org/archive/debian/$date" "http://snapshot.debian.org/archive/debian-security/$date")
    else
        uris=("$want")
    fi
    # shellcheck disable=SC2016 # expanded inside the container
    if ! out=$(docker run --rm --entrypoint bash "$tag" -c '
            shopt -s nullglob
            for f in /etc/apt/sources.list.d/*.sources; do echo "deb822 file $f"; done
            for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
                # A newline after each file, so that a last line without one
                # is not joined to the first line of the next file.
                if [ -e "$f" ]; then cat "$f" || exit 1; echo; fi
            done' 2>&1); then
        echo "$out"
        fail "smoke: $image: the apt sources could not be read"
        return
    fi
    while IFS= read -r line; do
        read -r -a words <<< "${line%%#*}"
        (( ${#words[@]} > 0 )) || continue
        uri=""
        if [[ "${words[0]}" == deb || "${words[0]}" == deb-src ]]; then
            # Options in brackets come before the URI.
            i=1
            if [[ "${words[1]:-}" == '['* ]]; then
                while (( i < ${#words[@]} )) && [[ "${words[i]}" != *']' ]]; do i=$((i + 1)); done
                i=$((i + 1))
            fi
            uri="${words[i]:-}"
        fi
        if [[ " ${uris[*]} " == *" ${uri%/} "* && -n "$uri" ]]; then
            n=$((n + 1))
        else
            bad+="${bad:+; }$line"
        fi
    done <<< "$out"
    if [[ -n "$bad" ]]; then
        fail "smoke: $image: apt sources other than the snapshot $date: $bad"
    elif (( n == 0 )); then
        fail "smoke: $image: no apt source names the snapshot $date"
    else
        pass "smoke: $image: apt source lines: $n, all name the snapshot $date"
    fi
}

# snapshot_sources_plant <image> <tag>: <tag> with an apt source line naming
# another snapshot date must fail check_snapshot_sources.
snapshot_sources_plant() {
    local image="$1" tag="$2" planted="$LOCAL_REPO:$1-snapshot-plant" uri out
    uri=https://snapshot.ubuntu.com/ubuntu/20260101T000000Z
    ! grep -q 'snapshot\.debian\.org' "$HERE/Dockerfile.$image" || uri=http://snapshot.debian.org/archive/debian/20260101T000000Z
    if ! printf 'FROM %s\nRUN echo "deb %s plant main" >> /etc/apt/sources.list\n' "$tag" "$uri" |
            docker build -q -t "$planted" - > "$work/out.txt" 2>&1; then
        tail -n 5 "$work/out.txt"; fail "smoke: $image: a planted image with another snapshot date fails the apt sources check"
        return
    fi
    out=$(check_snapshot_sources "$image" "$planted") || true
    grep -q "^FAIL  smoke: $image: apt sources other than the snapshot [0-9T]*Z: deb $uri plant main$" <<< "$out" &&
        pass "smoke: $image: a planted image with another snapshot date fails the apt sources check" ||
        { sed 's/^/  /' <<< "$out"; fail "smoke: $image: a planted image with another snapshot date fails the apt sources check"; }
    docker rmi "$planted" > /dev/null 2>&1 || true
}

step_smoke() {
    local image tag mode status tool tools_check fake="$work/fake-src"
    rm -rf "$fake"; mkdir -p "$fake"; printf 'all:\n' > "$fake/Makefile.am"
    for image in "${images[@]}"; do
        runs_here smoke "$image" || continue
        tag="$LOCAL_REPO:$image"
        # shellcheck disable=SC2016 # expanded inside the container
        tools_check='
            set -e
            test "$YACOIN_BUILD_IMAGE" = "$WANT"
            if [ "$YACOIN_BUILD_IMAGE" = ubuntu.22.04 ]; then bison --version > /tmp/tool; head -n 1 /tmp/tool; fi
            if [ "$YACOIN_BUILD_IMAGE" = ubuntu.26.04 ]; then gperf --version > /tmp/tool; head -n 1 /tmp/tool; fi
            test "$(command -v ccache)" = /usr/bin/ccache
            ccache --version > /tmp/ccache-version; head -n 1 /tmp/ccache-version
            CCACHE_DIR=/tmp/ccache ccache -sv > /tmp/ccache-sv
            grep -E "^ *(Secondary config|System config file): +/etc/ccache.conf\$" /tmp/ccache-sv
            bash -n "$(ls /entrypoint*.sh)"
            case "$YACOIN_BUILD_IMAGE" in ubuntu.22.04|debian.13) lcov --version ;; esac
            if [ "$YACOIN_BUILD_IMAGE" = debian.13 ]; then
                bear --version; clangd-19 --version | head -n 1; clang-format-19 --version
                clang-tidy-19 --version | head -n 1; cppcheck --version
            fi'
        expect_status 0 "smoke: $image: environment and tools" \
            docker run --rm -e WANT="$image" --entrypoint bash "$tag" -c "$tools_check"
        case "$image" in ubuntu.22.04) tool=bison ;; ubuntu.26.04) tool=gperf ;; *) tool="" ;; esac
        if [[ -n "$tool" ]]; then
            expect_status 127 "smoke: $image: the tools check fails without $tool" docker run --rm -e WANT="$image" \
                --entrypoint bash "$tag" -c "rm \"\$(command -v $tool)\"; $tools_check"
            grep -q "$tool: command not found" "$work/out.txt" || fail "smoke: $image: the tools check without $tool does not name it"
        fi
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            # The tools of the compdb mode, clangd.sh, the format step and
            # the static-analysis mode, each on its own (first with a name
            # that is no tool).
            status=0; image_tools "$tag" bear nosuchtool > "$work/out.txt" 2>&1 || status=$?
            [[ $status != 0 ]] && pass "smoke: $image: the tools check fails for a missing tool (nosuchtool)" ||
                fail "smoke: $image: the tools check fails for a missing tool (nosuchtool)"
            expect_status 0 "smoke: $image: bear, clangd-19, clang-format-19, clang-tidy-19, run-clang-tidy-19 and cppcheck present" \
                image_tools "$tag" bear clangd-19 clang-format-19 clang-tidy-19 run-clang-tidy-19 cppcheck
        fi
        if [[ " ${SNAPSHOT_IMAGES[*]} " == *" $image "* ]]; then
            check_snapshot_sources "$image" "$tag"
            snapshot_sources_plant "$image" "$tag"
        fi
        if [[ "$image" == macos ]]; then
            # The tools the entrypoint prints each program's lines with, each
            # on its own (first with a name that is no tool).
            status=0; image_tools "$tag" file nosuchtool > "$work/out.txt" 2>&1 || status=$?
            [[ $status != 0 ]] && pass "smoke: macos: the tools check fails for a missing tool (nosuchtool)" ||
                fail "smoke: macos: the tools check fails for a missing tool (nosuchtool)"
            expect_status 0 "smoke: macos: file, llvm-lipo, llvm-otool, clang, ld64.lld and python3 present" \
                image_tools "$tag" file llvm-lipo llvm-otool clang ld64.lld python3
            macos_depends_copy "$work/macos-depends"
            macos_mode_checks "$tag"
            macos_plants "$tag"
            docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf /w/macos-stub /w/macos-stub-cache
            continue
        elif is_cross "$image"; then
            expect_status 2 "smoke: $image: an argument is rejected" docker run --rm "$tag" build
            [[ "$image" != windows ]] || windows_mode_checks "$tag"
            continue
        fi
        # An unknown mode must be rejected before anything is built, with
        # the list of the modes.
        expect_status 2 "smoke: $image: unknown mode rejected" docker run --rm "$tag" no-such-mode
        grep -q 'unit-tests-asan' "$work/out.txt" || fail "smoke: $image: the mode list does not name unit-tests-asan"
        grep -q 'unit-tests-tsan' "$work/out.txt" || fail "smoke: $image: the mode list does not name unit-tests-tsan"
        grep -q 'fuzz-corpus' "$work/out.txt" || fail "smoke: $image: the mode list does not name fuzz-corpus"
        grep -q 'functional-tests-asan' "$work/out.txt" || fail "smoke: $image: the mode list does not name functional-tests-asan"
        grep -q 'warnings' "$work/out.txt" || fail "smoke: $image: the mode list does not name warnings"
        grep -q 'no-wallet' "$work/out.txt" || fail "smoke: $image: the mode list does not name no-wallet"
        grep -q 'unit-tests-gcc15' "$work/out.txt" || fail "smoke: $image: the mode list does not name unit-tests-gcc15"
        grep -q 'unit-tests-clang19' "$work/out.txt" || fail "smoke: $image: the mode list does not name unit-tests-clang19"
        grep -q 'compdb' "$work/out.txt" || fail "smoke: $image: the mode list does not name compdb"
        grep -qE 'static-analysis([,)]|$)' "$work/out.txt" || fail "smoke: $image: the mode list does not name static-analysis"
        grep -qE 'build-arm64([,)]|$)' "$work/out.txt" || fail "smoke: $image: the mode list does not name build-arm64"
        grep -qw 'build-arm64-cross' "$work/out.txt" || fail "smoke: $image: the mode list does not name build-arm64-cross"
        if [[ "$image" == "$ARM64_IMAGE" ]]; then
            expect_status 0 "smoke: $image: file present" image_tools "$tag" file
            smoke_one_mode_image "$image" "$tag" build-arm64 "Ubuntu 22.04 arm64" \
                "build-arm64-cross|error: build-arm64-cross runs only in the Ubuntu 22.04 cross-arm64 image (this is $image)"
            continue
        fi
        if [[ "$image" == "$CROSS_IMAGE" ]]; then
            smoke_cross_image "$image" "$tag"
            continue
        fi
        if [[ "$image" == "$GCC15_IMAGE" ]]; then
            smoke_gcc15_image "$image" "$tag"
            continue
        fi
        # The modes that run tests, compdb and static-analysis must stop
        # early, with a clear message, on a tree without the scripts and
        # targets they need.
        for mode in unit-tests no-wallet unit-tests-asan unit-tests-tsan fuzz-corpus functional-tests functional-tests-asan build-low-difficulty \
                    cov-unit cov-functional warnings unit-tests-gcc15 unit-tests-clang19 compdb static-analysis; do
            expect_status 1 "smoke: $image: $mode stops on a tree without its scripts" \
                docker run --rm -v "$fake:/src" "$tag" "$mode"
            grep -q 'error: ' "$work/out.txt" || fail "smoke: $image: $mode gave no 'error: ' message"
        done
        local args stub="$work/configure-stub" want_low has_low
        if [[ "$image" != ubuntu.22.04 ]]; then
            # The release build modes run only in the 22.04 image; this one
            # refuses them before the depends build.
            for mode in build build-low-difficulty; do
                make_configure_stub "$stub" "$tag"
                expect_status 1 "smoke: $image: $mode is refused (22.04 image only)" \
                    docker run --rm -v "$stub:/src" "$tag" "$mode"
                grep -qF "error: $mode runs only in the Ubuntu 22.04 image (this is $image): the release programs keep its glibc 2.35 floor" \
                    "$work/out.txt" || fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming the 22.04 image"
                [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: $mode configured in this image"
            done
        else
            # The release build modes configure in place with these flags (a
            # stub tree whose configure records its arguments and stops).
            for mode in build build-low-difficulty; do
                make_configure_stub "$stub" "$tag"
                docker run --rm -v "$stub:/src" "$tag" "$mode" > "$work/out.txt" 2>&1 || true
                args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
                want_low=0 has_low=0
                [[ $mode != build-low-difficulty ]] || want_low=1
                [[ " $args " != *" --enable-low-difficulty-for-development "* ]] || has_low=1
                if [[ " $args " == *" --enable-reduce-exports "* &&
                      " $args " == *" LDFLAGS=-static-libstdc++ "* && " $args " == *" --prefix=/ "* &&
                      $want_low == "$has_low" ]]; then
                    pass "smoke: $image: $mode configures with: $args"
                else
                    tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode configure arguments: $args"
                fi
            done
            # The release build modes run make, then "make -C src check-symbols",
            # then "make -C src check-security", then make install, and fail
            # when a check fails, before make install and the tests.
            local steps
            for mode in build build-low-difficulty; do
                make_unit_stub "$stub" "$tag" 0
                docker run --rm -v "$stub:/src" "$tag" "$mode" > "$work/out.txt" 2>&1 && status=0 || status=$?
                steps=$(stub_steps "$stub")
                if [[ $status == 0 && "$steps" == "all check-symbols check-security install" ]]; then
                    pass "smoke: $image: $mode runs: $steps"
                else
                    tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode (exit status $status) runs: $steps"
                fi
                make_unit_stub "$stub" "$tag" 0 0 5
                expect_status 2 "smoke: $image: $mode fails when the symbol check fails" \
                    docker run --rm -v "$stub:/src" "$tag" "$mode"
                steps=$(stub_steps "$stub")
                [[ "$steps" == "all check-symbols" ]] ||
                    fail "smoke: $image: $mode with a failing symbol check runs: $steps"
                [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: $mode ran the unit tests after a failing symbol check"
                make_unit_stub "$stub" "$tag" 0 0 0 5
                expect_status 2 "smoke: $image: $mode fails when the security check fails" \
                    docker run --rm -v "$stub:/src" "$tag" "$mode"
                steps=$(stub_steps "$stub")
                [[ "$steps" == "all check-symbols check-security" ]] ||
                    fail "smoke: $image: $mode with a failing security check runs: $steps"
                [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: $mode ran the unit tests after a failing security check"
            done
            # build-low-difficulty runs every unit test suite of the test_bitcoin
            # it built in the tree, JOBS at a time, logs to its own directory,
            # and fails when a suite fails or the build made no test_bitcoin.
            # Then it runs the scripts of the regtest list in the tree,
            # FTEST_JOBS at a time, and fails when the runner fails.
            local want_args="/src/src/test/test_bitcoin /src/build/docker-$image/build-low-difficulty/unit-test-logs 3"
            local want_runner ftest_jobs
            for ftest_jobs in "" 2; do
                want_runner="-j ${ftest_jobs:-4} --tmpdirprefix=/src/build/docker-$image/build-low-difficulty/test/tmp"
                want_runner+=" --include-file=/src/test/functional/regtest-excluded-scripts"
                make_unit_stub "$stub" "$tag" 0
                docker run --rm -v "$stub:/src" -e JOBS=3 ${ftest_jobs:+-e FTEST_JOBS="$ftest_jobs"} "$tag" build-low-difficulty \
                    > "$work/out.txt" 2>&1 && status=0 || status=$?
                args=$(cat "$stub/suites-args" 2>/dev/null || echo "run-unit-suites.sh did not run")
                if [[ $status == 0 && "$args" == "$want_args" ]]; then
                    pass "smoke: $image: build-low-difficulty runs: run-unit-suites.sh $args"
                else
                    tail -n 5 "$work/out.txt"
                    fail "smoke: $image: build-low-difficulty (exit status $status) runs: run-unit-suites.sh $args"
                fi
                args=$(cat "$stub/runner-args" 2>/dev/null || echo "test_runner.py did not run")
                [[ "$args" == "$want_runner" ]] &&
                    pass "smoke: $image: build-low-difficulty (FTEST_JOBS=${ftest_jobs:-unset}) runs: test_runner.py $args" ||
                    fail "smoke: $image: build-low-difficulty (FTEST_JOBS=${ftest_jobs:-unset}) runs: test_runner.py $args (want $want_runner)"
            done
            make_unit_stub "$stub" "$tag" 0 4
            expect_status 4 "smoke: $image: build-low-difficulty fails when a functional test fails" \
                docker run --rm -v "$stub:/src" "$tag" build-low-difficulty
            make_unit_stub "$stub" "$tag" 0
            rm "$stub/test/functional/regtest-excluded-scripts"
            expect_status 1 "smoke: $image: build-low-difficulty stops on a tree without its list of scripts" \
                docker run --rm -v "$stub:/src" "$tag" build-low-difficulty
            grep -q 'error: .*test/functional/regtest-excluded-scripts' "$work/out.txt" ||
                fail "smoke: $image: build-low-difficulty without its list gave no 'error: ' message"
            [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: build-low-difficulty configured without its list"
            make_unit_stub "$stub" "$tag" 0
            printf '#!/bin/sh\n# --chain --exclude-file\nexit 0\n' > "$stub/test/functional/test_runner.py"
            expect_status 1 "smoke: $image: build-low-difficulty stops on a runner without --include-file" \
                docker run --rm -v "$stub:/src" "$tag" build-low-difficulty
            grep -q -- "error: .*--include-file" "$work/out.txt" ||
                fail "smoke: $image: build-low-difficulty with a runner without --include-file gave no 'error: ' message naming it"
            [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: build-low-difficulty configured with a runner without --include-file"
            make_unit_stub "$stub" "$tag" 3
            expect_status 3 "smoke: $image: build-low-difficulty fails when a unit test suite fails" \
                docker run --rm -v "$stub:/src" "$tag" build-low-difficulty
            [[ -f "$stub/suites-args" ]] || fail "smoke: $image: the failing run did not reach run-unit-suites.sh"
            make_unit_stub "$stub" "$tag" 0
            rm "$stub/src/test/test_bitcoin"
            expect_status 1 "smoke: $image: build-low-difficulty stops when the build made no test_bitcoin" \
                docker run --rm -v "$stub:/src" "$tag" build-low-difficulty
            grep -q 'error: the build made no src/test/test_bitcoin' "$work/out.txt" ||
                fail "smoke: $image: a build without test_bitcoin gave no 'error: ' message"
            [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: run-unit-suites.sh ran without test_bitcoin"
            arm64_mode_checks "$image" "$tag" build-arm64 "$ARM64_IMAGE" aarch64 /src/src/test/test_bitcoin \
                "build-arm64|$image|aarch64|error: build-arm64 runs only in the Ubuntu 22.04 arm64 image (this is $image)" \
                "build-arm64|$ARM64_IMAGE|x86_64|error: build-arm64 runs only on an arm64 machine (this is x86_64)" \
                "build|$ARM64_IMAGE|aarch64|error: build runs only in the Ubuntu 22.04 image (this is $ARM64_IMAGE): the release programs keep its glibc 2.35 floor" \
                "unit-tests|$ARM64_IMAGE|aarch64|error: the Ubuntu 22.04 arm64 image runs only build-arm64 (not unit-tests)"
        fi
        # functional-tests configures out of tree with -O1, without the
        # low-difficulty parameters.
        make_configure_stub "$stub" "$tag"
        docker run --rm -v "$stub:/src" "$tag" functional-tests > "$work/out.txt" 2>&1 || true
        args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
        if [[ " $args " == *" CXXFLAGS=-O1 -g "* && " $args " == *" CFLAGS=-O1 -g "* &&
              " $args " == *" --without-gui --enable-ccache "* &&
              " $args " != *" --enable-low-difficulty-for-development "* && " $args " != *-fsanitize* ]]; then
            pass "smoke: $image: functional-tests configures with: $args"
        else
            tail -n 5 "$work/out.txt"; fail "smoke: $image: functional-tests configure arguments: $args"
        fi
        # Without the regtest list the runner would fail after the build, and
        # a runner without the options would pass them on to every script;
        # the functional modes stop before the build.
        local option other func_mode
        local list_modes=(functional-tests)
        [[ "$image" != "$TEST_IMAGE" ]] || list_modes+=(functional-tests-asan)
        for func_mode in "${list_modes[@]}"; do
            make_runner_stub "$stub" "$tag" 0
            rm "$stub/test/functional/regtest-excluded-scripts"
            expect_status 1 "smoke: $image: $func_mode stops on a tree without the regtest list" \
                docker run --rm -v "$stub:/src" "$tag" "$func_mode"
            grep -q 'error: .*test/functional/regtest-excluded-scripts' "$work/out.txt" ||
                fail "smoke: $image: $func_mode without the regtest list gave no 'error: ' message"
            [[ ! -f "$stub/make-goals" ]] || fail "smoke: $image: $func_mode built without the regtest list"
            for option in --chain --exclude-file; do
                other="--sanitizer-logs --exclude-file"
                [[ $option != --exclude-file ]] || other="--sanitizer-logs --chain"
                make_runner_stub "$stub" "$tag" 0
                printf '#!/bin/sh\n# %s\nexit 0\n' "$other" > "$stub/test/functional/test_runner.py"
                expect_status 1 "smoke: $image: $func_mode stops on a runner without $option" \
                    docker run --rm -v "$stub:/src" "$tag" "$func_mode"
                grep -q -- "error: .*$option" "$work/out.txt" ||
                    fail "smoke: $image: $func_mode with a runner without $option gave no 'error: ' message naming it"
                [[ ! -f "$stub/make-goals" ]] || fail "smoke: $image: $func_mode built with a runner without $option"
            done
        done
        # The sanitizer modes, compdb and static-analysis run in the Debian 13
        # image only; the others refuse them before the build.
        local unconfined=(--security-opt seccomp=unconfined) opts=()
        local unit_modes=(unit-tests no-wallet unit-tests-asan unit-tests-tsan)
        if [[ "$image" != "$TEST_IMAGE" ]]; then
            unit_modes=(unit-tests no-wallet)
            for mode in unit-tests-asan unit-tests-tsan fuzz-corpus functional-tests-asan compdb static-analysis; do
                opts=()
                [[ $mode != unit-tests-tsan ]] || opts=("${unconfined[@]}")
                if [[ $mode == functional-tests-asan ]]; then make_runner_stub "$stub" "$tag" 0; else make_tests_stub "$stub" "$tag" 0; fi
                expect_status 1 "smoke: $image: $mode is refused (Debian 13 image only)" \
                    docker run --rm ${opts[@]+"${opts[@]}"} -v "$stub:/src" "$tag" "$mode"
                grep -q "error: $mode runs only in the Debian 13 image (this is $image)" "$work/out.txt" ||
                    fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming the Debian 13 image"
                [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: $mode configured in this image"
            done
            compiler_mode_refused "$image" "$tag" unit-tests-clang19 "Debian 13"
        fi
        # unit-tests-gcc15 runs only in the Ubuntu 26.04 image.
        compiler_mode_refused "$image" "$tag" unit-tests-gcc15 "Ubuntu 26.04"
        # The depends arguments of unit-tests (Debian 13 image) and build
        # (Ubuntu 22.04 image), whole.
        depends_args_checks "$image" "$tag"
        depends_args_plants "$image" "$tag"
        werror_checks "$image" "$tag"
        werror_plant "$image" "$tag"
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            compiler_mode_checks "$image" "$tag" unit-tests-clang19
            compiler_mode_plants "$image" "$tag" unit-tests-clang19
            host_switch_checks "$image" "$tag"
            # unit-tests-clang19 builds for x86_64-pc-linux-gnu only (an
            # aarch64 machine, through a uname that says so).
            local -a machine
            machine_opts aarch64
            make_compiler_stub "$stub" "$tag" 0
            expect_status 1 "smoke: $image: unit-tests-clang19 stops for a host other than x86_64-pc-linux-gnu" \
                docker run --rm "${machine[@]}" -v "$stub:/src" "$tag" unit-tests-clang19
            grep -qxF "error: unit-tests-clang19 builds only for x86_64-pc-linux-gnu (not aarch64-linux-gnu)" "$work/out.txt" ||
                fail "smoke: $image: unit-tests-clang19 for another host gave no 'error: ' message naming the host"
            [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: unit-tests-clang19 ran depends for another host"
        fi
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            # unit-tests-asan configures out of tree with the sanitizer
            # flags of dev.sh's asan variant and -g1, secp256k1 without
            # assembly, mainnet consensus; SANITIZE=address or undefined
            # builds with that sanitizer only (unset: both).
            local san="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
            local leg legsan
            for leg in "" address undefined; do
                case $leg in
                    address) legsan="-fsanitize=address -fno-omit-frame-pointer" ;;
                    undefined) legsan="-fsanitize=undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined" ;;
                    *) legsan="$san" ;;
                esac
                make_configure_stub "$stub" "$tag"
                docker run --rm -v "$stub:/src" ${leg:+-e SANITIZE="$leg"} "$tag" unit-tests-asan > "$work/out.txt" 2>&1 || true
                args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
                if [[ " $args " == *" --with-asm=no "* && " $args " == *" CXXFLAGS=-O1 -g1 $legsan "* &&
                      " $args " == *" CFLAGS=-O1 -g1 $legsan "* && " $args " == *" LDFLAGS=$legsan "* &&
                      " $args " == *" --without-gui --enable-ccache "* &&
                      " $args " != *" --enable-low-difficulty-for-development "* ]]; then
                    pass "smoke: $image: unit-tests-asan (SANITIZE=${leg:-unset}) configures with: $args"
                else
                    tail -n 5 "$work/out.txt"; fail "smoke: $image: unit-tests-asan (SANITIZE=${leg:-unset}) configure arguments: $args"
                fi
            done
            # Any other value stops the mode before the build.
            for leg in thread address,undefined; do
                make_configure_stub "$stub" "$tag"
                expect_status 1 "smoke: $image: unit-tests-asan rejects SANITIZE=$leg" \
                    docker run --rm -v "$stub:/src" -e SANITIZE="$leg" "$tag" unit-tests-asan
                grep -q 'error: SANITIZE' "$work/out.txt" || fail "smoke: $image: SANITIZE=$leg gave no 'error: SANITIZE' message"
                [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: unit-tests-asan configured with SANITIZE=$leg"
            done
            # functional-tests-asan: the flags of unit-tests-asan (both
            # sanitizers; SANITIZE does not apply), mainnet consensus, with
            # both sanitizer runtimes linked into the binaries.
            make_configure_stub "$stub" "$tag"
            docker run --rm -v "$stub:/src" -e SANITIZE=address "$tag" functional-tests-asan > "$work/out.txt" 2>&1 || true
            args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
            if [[ " $args " == *" --with-asm=no "* && " $args " == *" CXXFLAGS=-O1 -g1 $san "* &&
                  " $args " == *" CFLAGS=-O1 -g1 $san "* && " $args " == *" LDFLAGS=$san -static-libasan -static-libubsan "* &&
                  " $args " == *" --without-gui --enable-ccache "* &&
                  " $args " != *" --enable-low-difficulty-for-development "* ]]; then
                pass "smoke: $image: functional-tests-asan configures with: $args"
            else
                tail -n 5 "$work/out.txt"; fail "smoke: $image: functional-tests-asan configure arguments: $args"
            fi
            # unit-tests-tsan configures out of tree with ThreadSanitizer and
            # mainnet consensus. Its test runs need the seccomp filter off
            # (see the entrypoint), as run.sh and the CI job start it.
            san="-fsanitize=thread -fno-omit-frame-pointer"
            make_configure_stub "$stub" "$tag"
            docker run --rm "${unconfined[@]}" -v "$stub:/src" "$tag" unit-tests-tsan > "$work/out.txt" 2>&1 || true
            args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
            if [[ " $args " == *" CXXFLAGS=-O1 -g $san "* && " $args " == *" CFLAGS=-O1 -g $san "* &&
                  " $args " == *" LDFLAGS=-fsanitize=thread "* &&
                  " $args " == *" --without-gui --enable-ccache "* &&
                  " $args " != *" --enable-low-difficulty-for-development "* ]]; then
                pass "smoke: $image: unit-tests-tsan configures with: $args"
            else
                tail -n 5 "$work/out.txt"; fail "smoke: $image: unit-tests-tsan configure arguments: $args"
            fi
            smoke_fuzz_corpus "$image" "$tag" "$stub"
            smoke_compdb "$image" "$tag" "$stub"
            smoke_static_analysis "$image" "$tag"
            smoke_clangd "$image"
        fi
        # The out-of-tree unit test modes run every suite of the test_bitcoin
        # they built, JOBS at a time, logs in their build directory, and fail
        # when a suite fails or the build made no test_bitcoin. The sanitizer
        # modes set their sanitizers' runtime options (the tree's
        # suppressions), and only they do; unit-tests-tsan runs the suites
        # with address randomisation off.
        local env_got pers_got want_env bench_got configure_got runner_got goals_got
        for mode in "${unit_modes[@]}"; do
            opts=()
            [[ $mode != unit-tests-tsan ]] || opts=("${unconfined[@]}")
            case $mode in
                unit-tests-asan)
                    want_env="ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/lsan"
                    want_env+=" UBSAN_OPTIONS=print_stacktrace=1 TSAN_OPTIONS=" ;;
                unit-tests-tsan)
                    want_env="ASAN_OPTIONS= LSAN_OPTIONS= UBSAN_OPTIONS= TSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/tsan"
                    want_env+=":halt_on_error=0:second_deadlock_stack=1" ;;
                *) want_env="ASAN_OPTIONS= LSAN_OPTIONS= UBSAN_OPTIONS= TSAN_OPTIONS=" ;;
            esac
            want_args="/src/build/docker-$image/$mode/src/test/test_bitcoin /src/build/docker-$image/$mode/unit-test-logs 3"
            # unit-tests-asan, and only it, leaves the test cases of the
            # tree's list out.
            [[ $mode != unit-tests-asan ]] ||
                want_args="--exclude-cases /src/test/sanitizer_suppressions/asan-excluded-cases $want_args"
            make_tests_stub "$stub" "$tag" 0
            docker run --rm ${opts[@]+"${opts[@]}"} -v "$stub:/src" -e JOBS=3 "$tag" "$mode" > "$work/out.txt" 2>&1 &&
                status=0 || status=$?
            args=$(cat "$stub/suites-args" 2>/dev/null || echo "run-unit-suites.sh did not run")
            env_got=$(cat "$stub/suites-env" 2>/dev/null || echo "run-unit-suites.sh did not run")
            [[ "$env_got" == "$want_env" ]] && pass "smoke: $image: $mode runs the suites with: $env_got" ||
                fail "smoke: $image: $mode runs the suites with: $env_got (want $want_env)"
            # unit-tests and no-wallet, and only they, configure with --enable-bench.
            configure_got=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
            runner_got=$(cat "$stub/runner-args" 2>/dev/null || echo "test_runner.py did not run")
            grep -q '^Yacoin version stub$' "$work/out.txt" || runner_got+=" (and printed no version line)"
            [[ $mode != no-wallet || " $configure_got " == *" --disable-wallet "* ]] ||
                fail "smoke: $image: $mode configures without --disable-wallet: $configure_got"
            if [[ $mode == unit-tests || $mode == no-wallet ]]; then
                [[ " $configure_got " == *" --enable-bench "* ]] &&
                    pass "smoke: $image: $mode configures with --enable-bench" ||
                    fail "smoke: $image: $mode configures without --enable-bench: $configure_got"
            elif [[ "$configure_got" != "configure did not run" && " $configure_got " != *" --enable-bench "* ]]; then
                pass "smoke: $image: $mode configures without --enable-bench"
            else
                fail "smoke: $image: $mode configures with: $configure_got (want no --enable-bench)"
            fi
            if [[ $mode == unit-tests-tsan ]]; then
                # ADDR_NO_RANDOMIZE (0x0040000) in the runner's personality.
                pers_got=$(cat "$stub/suites-personality" 2>/dev/null || echo "run-unit-suites.sh did not run")
                [[ $(aslr_state "$pers_got") == off ]] &&
                    pass "smoke: $image: $mode runs the suites with address randomisation off (personality $pers_got)" ||
                    fail "smoke: $image: $mode runs the suites with the personality: $pers_got"
            fi
            # unit-tests-tsan, and only it, runs configure with address
            # randomisation off and then prints that configure's answers are
            # those of a native build; make runs with it on in every mode.
            pers_got=$(cat "$stub/configure-personality" 2>/dev/null || echo "configure did not run")
            if [[ $mode == unit-tests-tsan ]]; then
                [[ $(aslr_state "$pers_got") == off ]] &&
                    pass "smoke: $image: $mode runs configure with address randomisation off (personality $pers_got)" ||
                    fail "smoke: $image: $mode runs configure with the personality: $pers_got"
                goals_got=$(cat "$stub/make-goals" 2>/dev/null || echo "make did not run")
                if grep -qx '== configure answers: ok ==' "$work/out.txt" && [[ "$goals_got" == test/test_bitcoin ]]; then
                    pass "smoke: $image: $mode prints '== configure answers: ok ==' and then makes: $goals_got"
                else
                    tail -n 5 "$work/out.txt"
                    fail "smoke: $image: $mode prints no '== configure answers: ok ==' line, or makes: $goals_got"
                fi
            else
                [[ $(aslr_state "$pers_got") == on ]] &&
                    pass "smoke: $image: $mode runs configure with address randomisation on (personality $pers_got)" ||
                    fail "smoke: $image: $mode runs configure with the personality: $pers_got"
            fi
            pers_got=$(cat "$stub/make-personality" 2>/dev/null || echo "make did not run")
            [[ $(aslr_state "$pers_got") == on ]] &&
                pass "smoke: $image: $mode runs make with address randomisation on (personality $pers_got)" ||
                fail "smoke: $image: $mode runs make with the personality: $pers_got"
            if [[ $status == 0 && "$args" == "$want_args" ]]; then
                pass "smoke: $image: $mode runs: run-unit-suites.sh $args"
            else
                tail -n 5 "$work/out.txt"
                fail "smoke: $image: $mode (exit status $status) runs: run-unit-suites.sh $args"
            fi
            # unit-tests, and only it, then runs the benchmarks once in their
            # short mode, after printing the CPU model.
            bench_got=$(cat "$stub/bench-args" 2>/dev/null || echo "bench_yacoin did not run")
            if [[ $mode == unit-tests || $mode == no-wallet ]]; then
                if [[ "$bench_got" == "-time=0.01" ]] && grep -q '^CPU: ' "$work/out.txt"; then
                    pass "smoke: $image: $mode prints the CPU model and runs: bench_yacoin $bench_got"
                else
                    tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode runs: bench_yacoin $bench_got"
                fi
                make_tests_stub "$stub" "$tag" 0
                expect_status 4 "smoke: $image: $mode fails when a benchmark fails" \
                    docker run --rm -v "$stub:/src" -e STUB_BENCH_STATUS=4 "$tag" "$mode"
                make_tests_stub "$stub" "$tag" 0 no-bench
                expect_status 1 "smoke: $image: $mode stops when the build made no bench_yacoin" \
                    docker run --rm -v "$stub:/src" "$tag" "$mode"
                grep -q 'error: the build made no .*src/bench/bench_yacoin' "$work/out.txt" ||
                    fail "smoke: $image: $mode without bench_yacoin gave no 'error: ' message"
                [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: $mode ran run-unit-suites.sh without bench_yacoin"
            else
                [[ "$bench_got" == "bench_yacoin did not run" ]] && pass "smoke: $image: $mode runs no benchmark" ||
                    fail "smoke: $image: $mode runs: bench_yacoin $bench_got"
            fi
            # no-wallet then prints the version line and runs the two scripts
            # on its build; it fails when the runner fails or a binary is missing.
            if [[ $mode == no-wallet ]]; then
                [[ "$runner_got" == "--chain=regtest --tmpdirprefix=/src/build/docker-$image/no-wallet/test/tmp feature_help.py rpc_help.py" ]] &&
                    pass "smoke: $image: $mode prints the version line and runs: test_runner.py $runner_got" ||
                    fail "smoke: $image: $mode runs: test_runner.py $runner_got"
                make_tests_stub "$stub" "$tag" 0
                expect_status 5 "smoke: $image: $mode fails when the functional test runner fails" \
                    docker run --rm -v "$stub:/src" -e STUB_RUNNER_STATUS=5 "$tag" "$mode"
                for bin in yacoind yacoin-cli; do
                    make_tests_stub "$stub" "$tag" 0 "no-$bin"
                    expect_status 1 "smoke: $image: $mode stops when the build made no $bin" docker run --rm -v "$stub:/src" "$tag" "$mode"
                    grep -q "error: the build made no .*src/$bin\$" "$work/out.txt" || fail "smoke: $image: $mode without $bin gave no 'error: ' message"
                done
            fi
            make_tests_stub "$stub" "$tag" 3
            expect_status 3 "smoke: $image: $mode fails when a unit test suite fails" \
                docker run --rm ${opts[@]+"${opts[@]}"} -v "$stub:/src" "$tag" "$mode"
            [[ -f "$stub/suites-args" ]] || fail "smoke: $image: the failing $mode run did not reach run-unit-suites.sh"
            make_tests_stub "$stub" "$tag" 0 no-binary
            expect_status 1 "smoke: $image: $mode stops when the build made no test_bitcoin" \
                docker run --rm ${opts[@]+"${opts[@]}"} -v "$stub:/src" "$tag" "$mode"
            grep -q 'error: the build made no .*src/test/test_bitcoin' "$work/out.txt" ||
                fail "smoke: $image: $mode without test_bitcoin gave no 'error: ' message"
            [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: $mode ran run-unit-suites.sh without test_bitcoin"
        done
        # Each sanitizer of unit-tests-asan alone runs the same suites with
        # the same list of test cases left out and the same runtime options.
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            want_args="--exclude-cases /src/test/sanitizer_suppressions/asan-excluded-cases"
            want_args+=" /src/build/docker-$image/unit-tests-asan/src/test/test_bitcoin /src/build/docker-$image/unit-tests-asan/unit-test-logs 3"
            want_env="ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/lsan"
            want_env+=" UBSAN_OPTIONS=print_stacktrace=1 TSAN_OPTIONS="
            for leg in address undefined; do
                make_tests_stub "$stub" "$tag" 0
                docker run --rm -v "$stub:/src" -e JOBS=3 -e SANITIZE="$leg" "$tag" unit-tests-asan > "$work/out.txt" 2>&1 &&
                    status=0 || status=$?
                args=$(cat "$stub/suites-args" 2>/dev/null || echo "run-unit-suites.sh did not run")
                env_got=$(cat "$stub/suites-env" 2>/dev/null || echo "run-unit-suites.sh did not run")
                if [[ $status == 0 && "$args" == "$want_args" && "$env_got" == "$want_env" ]]; then
                    pass "smoke: $image: unit-tests-asan (SANITIZE=$leg) runs: run-unit-suites.sh $args, with: $env_got"
                else
                    tail -n 5 "$work/out.txt"
                    fail "smoke: $image: unit-tests-asan (SANITIZE=$leg, exit status $status) runs: run-unit-suites.sh $args, with: $env_got"
                fi
            done
        fi
        # Without the suppression file every suite would fail on reading it;
        # the mode stops before the build instead.
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            for mode in unit-tests-asan unit-tests-tsan functional-tests-asan; do
                local supp=lsan
                opts=()
                [[ $mode != unit-tests-tsan ]] || { supp=tsan; opts=("${unconfined[@]}"); }
                if [[ $mode == functional-tests-asan ]]; then make_runner_stub "$stub" "$tag" 0; else make_tests_stub "$stub" "$tag" 0; fi
                rm "$stub/test/sanitizer_suppressions/$supp"
                expect_status 1 "smoke: $image: $mode stops on a tree without its suppression file" \
                    docker run --rm ${opts[@]+"${opts[@]}"} -v "$stub:/src" "$tag" "$mode"
                grep -q "error: .*test/sanitizer_suppressions/$supp" "$work/out.txt" ||
                    fail "smoke: $image: $mode without the suppression file gave no 'error: ' message"
                [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: $mode configured without the suppression file"
            done
            # Without its list the runner would fail after the build; the
            # mode stops before it.
            make_tests_stub "$stub" "$tag" 0
            rm "$stub/test/sanitizer_suppressions/asan-excluded-cases"
            expect_status 1 "smoke: $image: unit-tests-asan stops on a tree without its list of test cases left out" \
                docker run --rm -v "$stub:/src" "$tag" unit-tests-asan
            grep -q 'error: .*test/sanitizer_suppressions/asan-excluded-cases' "$work/out.txt" ||
                fail "smoke: $image: unit-tests-asan without its list gave no 'error: ' message"
            [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: unit-tests-asan configured without its list"
            # The same for functional-tests-asan and its list of scripts.
            make_runner_stub "$stub" "$tag" 0
            rm "$stub/test/sanitizer_suppressions/asan-excluded-scripts"
            expect_status 1 "smoke: $image: functional-tests-asan stops on a tree without its list of scripts left out" \
                docker run --rm -v "$stub:/src" "$tag" functional-tests-asan
            grep -q 'error: .*test/sanitizer_suppressions/asan-excluded-scripts' "$work/out.txt" ||
                fail "smoke: $image: functional-tests-asan without its list gave no 'error: ' message"
            [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: functional-tests-asan configured without its list"
            # A runner without the options for the sanitizer reports and the
            # list would pass them on to every script; the mode stops before
            # the build.
            for option in --sanitizer-logs --exclude-file; do
                other="--chain --exclude-file"
                [[ $option != --exclude-file ]] || other="--chain --sanitizer-logs"
                make_runner_stub "$stub" "$tag" 0
                printf '#!/bin/sh\n# %s\nexit 0\n' "$other" > "$stub/test/functional/test_runner.py"
                expect_status 1 "smoke: $image: functional-tests-asan stops on a runner without $option" \
                    docker run --rm -v "$stub:/src" "$tag" functional-tests-asan
                grep -q -- "error: .*$option" "$work/out.txt" ||
                    fail "smoke: $image: functional-tests-asan with a runner without $option gave no 'error: ' message naming it"
                [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: functional-tests-asan configured with a runner without $option"
            done
            # Docker's default seccomp filter refuses to turn address
            # randomisation off: the mode stops before the build with its own
            # message, not with ThreadSanitizer's at the first suite.
            make_tests_stub "$stub" "$tag" 0
            expect_status 1 "smoke: $image: unit-tests-tsan stops when it cannot turn address randomisation off" \
                docker run --rm -v "$stub:/src" "$tag" unit-tests-tsan
            grep -q 'error: .*seccomp=unconfined' "$work/out.txt" ||
                fail "smoke: $image: unit-tests-tsan under the seccomp filter gave no 'error: ' message naming the option"
            [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: unit-tests-tsan configured under the seccomp filter"
            # A configure answer of the build or of a sub-configure that is
            # not a native build's, a log without the answer and a missing
            # log stop unit-tests-tsan after configure, before make and the
            # suites, with a message naming the log and the check; unit-tests
            # does not read the answers.
            local plant kind plant_log plant_check plant_value want_line got_line
            local secp=src/secp256k1/config.log univalue=src/univalue/config.log
            local plants=(
                "answer	config.log	whether we are cross compiling	yes"
                "answer	$secp	whether we are cross compiling	yes"
                "answer	$univalue	whether we are cross compiling	yes"
                "answer	config.log	whether byte ordering is bigendian	yes"
                "answer	$secp	whether byte ordering is bigendian	yes"
                "answer	$secp	native compiler: gcc	gcc does not produce working binaries. Please set CC_FOR_BUILD"
                "missing-log	$secp"
                "missing-check	$secp	whether byte ordering is bigendian"
            )
            for plant in "${plants[@]}"; do
                IFS=$'\t' read -r kind plant_log plant_check plant_value <<< "$plant"
                plant_check=${plant_check%: gcc}
                case $kind in
                    answer) want_line="error: configure answered '$plant_check' with '$plant_value' in build/docker-$image/unit-tests-tsan/$plant_log" ;;
                    missing-check) want_line="error: configure answered '$plant_check' with 'none' in build/docker-$image/unit-tests-tsan/$plant_log" ;;
                    missing-log) want_line="error: build/docker-$image/unit-tests-tsan/$plant_log is missing" ;;
                esac
                make_tests_stub "$stub" "$tag" 0
                printf '%s\n' "$plant" > "$stub/stub-answers"
                docker run --rm "${unconfined[@]}" -v "$stub:/src" "$tag" unit-tests-tsan > "$work/out.txt" 2>&1 &&
                    status=0 || status=$?
                got_line=$(grep -F -- "$want_line" "$work/out.txt") || got_line=""
                if [[ $status == 1 && -n "$got_line" && ! -f "$stub/make-goals" && ! -f "$stub/suites-args" ]]; then
                    pass "smoke: $image: unit-tests-tsan with the planted '${plant//$'\t'/ | }' stops before make: $got_line"
                else
                    tail -n 5 "$work/out.txt"
                    fail "smoke: $image: unit-tests-tsan with the planted '${plant//$'\t'/ | }' (exit status $status, make $([[ -f "$stub/make-goals" ]] && echo ran || echo did not run), the suites $([[ -f "$stub/suites-args" ]] && echo ran || echo did not run)); want exit status 1, '$want_line', no make and no suites"
                fi
            done
            make_tests_stub "$stub" "$tag" 0
            printf '%s\n' "${plants[4]}" > "$stub/stub-answers"
            docker run --rm -v "$stub:/src" -e JOBS=3 "$tag" unit-tests > "$work/out.txt" 2>&1 && status=0 || status=$?
            if [[ $status == 0 && -f "$stub/suites-args" ]]; then
                pass "smoke: $image: unit-tests does not read configure's answers (the planted '${plants[4]//$'\t'/ | }' changes nothing)"
            else
                tail -n 5 "$work/out.txt"; fail "smoke: $image: unit-tests with the planted '${plants[4]//$'\t'/ | }' (exit status $status)"
            fi
        fi
        # The functional modes build only yacoind and yacoin-cli and run
        # the scripts on regtest, but those of the regtest list, the extended
        # ones too, FTEST_JOBS (default 4) at a time, and fail when the
        # runner fails. functional-tests-asan (Debian 13 image) runs them with
        # the sanitizers' runtime options, a directory for their reports and
        # its list of scripts left out, and only it does.
        local want ftest_jobs func_modes=(functional-tests) goals sorted_goals logs want_opts has_opts
        local excluded="/src/test/sanitizer_suppressions/asan-excluded-scripts"
        local regtest_excluded="/src/test/functional/regtest-excluded-scripts"
        [[ "$image" != "$TEST_IMAGE" ]] || func_modes+=(functional-tests-asan)
        for mode in "${func_modes[@]}"; do
            logs="/src/build/docker-$image/$mode/sanitizer-logs"
            for ftest_jobs in "" 2; do
                make_runner_stub "$stub" "$tag" 0
                want="${ftest_jobs:-4}"
                docker run --rm -v "$stub:/src" ${ftest_jobs:+-e FTEST_JOBS="$ftest_jobs"} "$tag" "$mode" \
                    > "$work/out.txt" 2>&1 && status=0 || status=$?
                args=$(cat "$stub/runner-args" 2>/dev/null || echo "test_runner.py did not run")
                goals=$(tr '\n' ' ' < "$stub/make-goals" 2>/dev/null || echo "make did not run")
                # make -j may build the two goals in either order.
                sorted_goals=$(LC_ALL=C sort "$stub/make-goals" 2>/dev/null | tr '\n' ' ') || sorted_goals="make did not run"
                # The regtest options (4 + 8) for both, the sanitizer options
                # (1 + 2) for functional-tests-asan only.
                want_opts=12 has_opts=0
                [[ $mode != functional-tests-asan ]] || want_opts=15
                [[ " $args " != *" --sanitizer-logs=$logs "* ]] || has_opts=$(( has_opts + 1 ))
                [[ " $args " != *" --exclude-file=$excluded "* ]] || has_opts=$(( has_opts + 2 ))
                [[ " $args " != *" --chain=regtest "* ]] || has_opts=$(( has_opts + 4 ))
                [[ " $args " != *" --exclude-file=$regtest_excluded "* ]] || has_opts=$(( has_opts + 8 ))
                if [[ $status == 0 && " $args " == *" -j $want "* && " $args " == *" --extended "* &&
                      " $args " != *" --shard"* && $sorted_goals == "yacoin-cli yacoind " && $want_opts == "$has_opts" ]]; then
                    pass "smoke: $image: $mode (FTEST_JOBS=${ftest_jobs:-unset}) builds $goals and runs: test_runner.py $args"
                else
                    tail -n 5 "$work/out.txt"
                    fail "smoke: $image: $mode (FTEST_JOBS=${ftest_jobs:-unset}, exit status $status) builds $goals and runs: test_runner.py $args"
                fi
            done
            if [[ $mode == functional-tests-asan ]]; then
                want_env="ASAN_OPTIONS=detect_leaks=1:handle_segv=0"
                want_env+=" LSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/lsan:print_suppressions=0"
                want_env+=" UBSAN_OPTIONS=print_stacktrace=1 TSAN_OPTIONS="
            else
                want_env="ASAN_OPTIONS= LSAN_OPTIONS= UBSAN_OPTIONS= TSAN_OPTIONS="
            fi
            env_got=$(cat "$stub/runner-env" 2>/dev/null || echo "test_runner.py did not run")
            [[ "$env_got" == "$want_env" ]] && pass "smoke: $image: $mode runs the scripts with: $env_got" ||
                fail "smoke: $image: $mode runs the scripts with: $env_got (want $want_env)"
            # FTEST_SHARD=K/N runs shard K of N of the scripts.
            make_runner_stub "$stub" "$tag" 0
            docker run --rm -v "$stub:/src" -e FTEST_SHARD=2/3 "$tag" "$mode" > "$work/out.txt" 2>&1 && status=0 || status=$?
            args=$(cat "$stub/runner-args" 2>/dev/null || echo "test_runner.py did not run")
            [[ $status == 0 && " $args " == *" --shard=2/3 "* && " $args " == *" --extended "* ]] &&
                pass "smoke: $image: $mode (FTEST_SHARD=2/3) runs: test_runner.py $args" ||
                { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode (FTEST_SHARD=2/3, exit status $status) runs: test_runner.py $args"; }
            # A runner without the option would pass it on to every script.
            make_runner_stub "$stub" "$tag" 0
            printf '#!/bin/sh\n# --sanitizer-logs --exclude-file --chain\nexit 0\n' > "$stub/test/functional/test_runner.py"
            expect_status 1 "smoke: $image: $mode with FTEST_SHARD stops on a runner without --shard" \
                docker run --rm -v "$stub:/src" -e FTEST_SHARD=1/2 "$tag" "$mode"
            grep -q -- 'error: .*--shard' "$work/out.txt" ||
                fail "smoke: $image: $mode with a runner without --shard gave no 'error: ' message naming it"
            [[ ! -f "$stub/make-goals" ]] || fail "smoke: $image: $mode built with a runner without --shard"
            # Exit status 3 is the runner's own; the entrypoint's errors exit 1.
            make_runner_stub "$stub" "$tag" 3
            expect_status 3 "smoke: $image: $mode fails when a script fails" \
                docker run --rm -v "$stub:/src" "$tag" "$mode"
            [[ -f "$stub/runner-args" ]] || fail "smoke: $image: the failing $mode run did not reach test_runner.py"
            expect_status 1 "smoke: $image: $mode rejects FTEST_JOBS=0" \
                docker run --rm -v "$stub:/src" -e FTEST_JOBS=0 "$tag" "$mode"
            grep -q 'error: FTEST_JOBS' "$work/out.txt" || fail "smoke: $image: FTEST_JOBS=0 gave no 'error: FTEST_JOBS' message"
            local shard
            for shard in 0/2 3/2 1/0 2 a/b 01/2; do
                make_runner_stub "$stub" "$tag" 0
                expect_status 1 "smoke: $image: $mode rejects FTEST_SHARD=$shard" \
                    docker run --rm -v "$stub:/src" -e FTEST_SHARD="$shard" "$tag" "$mode"
                grep -q 'error: FTEST_SHARD' "$work/out.txt" ||
                    fail "smoke: $image: FTEST_SHARD=$shard gave no 'error: FTEST_SHARD' message"
                [[ ! -f "$stub/make-goals" ]] || fail "smoke: $image: $mode built with FTEST_SHARD=$shard"
            done
        done
        if [[ "$image" == "$TEST_IMAGE" ]]; then
            # A sanitizer report fails functional-tests-asan although every
            # script passed (a runner that missed it), and is printed with its
            # file name; with a failed script the runner's status stays.
            local report="==42==ERROR: AddressSanitizer: a report from the stub"
            for status in 0 3; do
                make_runner_stub "$stub" "$tag" "$status" "$report"
                expect_status $(( status ? status : 1 )) \
                    "smoke: $image: functional-tests-asan fails on a sanitizer report (runner exit status $status)" \
                    docker run --rm -v "$stub:/src" "$tag" functional-tests-asan
                grep -q -- "-- a_script_1.yacoind.42 --" "$work/out.txt" && grep -qF "$report" "$work/out.txt" ||
                    fail "smoke: $image: functional-tests-asan did not print the report with its file name"
            done
            # functional-tests does not look for reports, also not for one
            # where functional-tests-asan would.
            make_runner_stub "$stub" "$tag" 0 "$report"
            expect_status 0 "smoke: $image: functional-tests does not look for sanitizer reports" \
                docker run --rm -v "$stub:/src" "$tag" functional-tests
            [[ -f "$stub/build/docker-$image/functional-tests/sanitizer-logs/a_script_1.yacoind.42" ]] ||
                fail "smoke: $image: the functional-tests run left no report in its build directory"
        fi
        smoke_warnings "$image" "$tag" "$stub"
        # The out-of-tree configure left root-owned build directories.
        docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
        # The coverage modes configure out of tree with lcov and -O0 (the
        # Debian 13 and Ubuntu 22.04 images have lcov 2.6, which they need).
        for mode in cov-unit cov-functional; do
            make_configure_stub "$stub" "$tag"
            printf 'cov-unit:\ncov-functional:\n' > "$stub/Makefile.am"
            docker run --rm -v "$stub:/src" "$tag" "$mode" > "$work/out.txt" 2>&1 || true
            args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
            if [[ " $args " == *" --enable-lcov "* && " $args " == *" CXXFLAGS=-O0 -g "* &&
                  " $args " != *" --enable-low-difficulty-for-development "* ]]; then
                pass "smoke: $image: $mode configures with: $args"
            else
                tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode configure arguments: $args"
            fi
        done
        # cov-functional passes FTEST_SHARD (empty when unset) and
        # FTEST_JOBS to "make cov-functional"; with FTEST_SHARD set it stops
        # before the build on a tree whose target does not take it.
        local shard got
        for shard in "" 2/3; do
            make_cov_stub "$stub" "$tag"
            docker run --rm -v "$stub:/src" ${shard:+-e FTEST_SHARD="$shard"} "$tag" cov-functional \
                > "$work/out.txt" 2>&1 && status=0 || status=$?
            got=$(cat "$stub/make-vars" 2>/dev/null || echo "make cov-functional did not run")
            [[ $status == 0 && "$got" == "FTEST_SHARD=$shard FTEST_JOBS=4" ]] &&
                pass "smoke: $image: cov-functional (FTEST_SHARD=${shard:-unset}) runs make cov-functional with: $got" ||
                { tail -n 5 "$work/out.txt"; fail "smoke: $image: cov-functional (FTEST_SHARD=${shard:-unset}, exit status $status) runs make with: $got"; }
        done
        make_cov_stub "$stub" "$tag"
        printf 'cov-functional:\n' > "$stub/Makefile.am"
        expect_status 1 "smoke: $image: cov-functional with FTEST_SHARD stops on a target without it" \
            docker run --rm -v "$stub:/src" -e FTEST_SHARD=1/2 "$tag" cov-functional
        grep -q 'error: .*FTEST_SHARD' "$work/out.txt" ||
            fail "smoke: $image: cov-functional with a target without FTEST_SHARD gave no 'error: ' message naming it"
        [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: cov-functional configured with a target without FTEST_SHARD"
        # Without the regtest list the target would fail after the build; the
        # mode stops before it.
        make_cov_stub "$stub" "$tag"
        rm "$stub/test/functional/regtest-excluded-scripts"
        expect_status 1 "smoke: $image: cov-functional stops on a tree without the regtest list" \
            docker run --rm -v "$stub:/src" "$tag" cov-functional
        grep -q 'error: .*test/functional/regtest-excluded-scripts' "$work/out.txt" ||
            fail "smoke: $image: cov-functional without the regtest list gave no 'error: ' message"
        [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: cov-functional configured without the regtest list"
        # The out-of-tree configure left root-owned build directories.
        docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
    done
}

# The fuzz-corpus mode (Debian 13 image): configures out of tree with clang,
# --enable-fuzz and the sanitizer flags of unit-tests-asan, the compiler's
# default (position-independent) programs, mainnet consensus; runs the corpus replay on the fuzz binary it built with JOBS and
# the sanitizers' runtime options; fails when the replay fails or the build
# made no fuzz binary, and stops before the build on a tree without a corpus.
# smoke_fuzz_corpus <image> <tag> <stub dir>
smoke_fuzz_corpus() {
    local image="$1" tag="$2" stub="$3" args site cxx env_got status want
    local san="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
    local build="/src/build/docker-$image/fuzz-corpus"
    # fuzz_args_ok <configure arguments>: the arguments of the mode.
    fuzz_args_ok() {
        [[ " $1 " == *" --enable-fuzz "* && " $1 " == *" --with-asm=no "* &&
           " $1 " == *" CXXFLAGS=-O1 -g $san "* && " $1 " == *" CFLAGS=-O1 -g $san "* &&
           " $1 " == *" LDFLAGS=$san "* && " $1 " != *"-no-pie"* &&
           " $1 " == *" --without-gui --enable-ccache "* &&
           " $1 " != *" --enable-low-difficulty-for-development "* ]]
    }
    make_fuzz_stub "$stub" "$tag" 0
    docker run --rm -v "$stub:/src" -e JOBS=3 "$tag" fuzz-corpus > "$work/out.txt" 2>&1 && status=0 || status=$?
    args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
    if fuzz_args_ok "$args"; then
        pass "smoke: $image: fuzz-corpus configures with: $args"
    else
        tail -n 5 "$work/out.txt"; fail "smoke: $image: fuzz-corpus configure arguments: $args"
    fi
    # The same arguments with -no-pie in LDFLAGS fail the check.
    if fuzz_args_ok "${args/LDFLAGS=$san/LDFLAGS=$san -no-pie}"; then
        fail "smoke: $image: the fuzz-corpus check passes arguments with -no-pie in LDFLAGS"
    else
        pass "smoke: $image: the fuzz-corpus check refuses arguments with -no-pie in LDFLAGS"
    fi
    # The depends config.site names the compilers; the mode's site file reads
    # it first and then names clang, which is the image's clang 19.
    site=$(tr '\n' ' ' < "$stub/configure-site" 2>/dev/null || echo "configure did not run")
    cxx=$(cat "$stub/configure-cxx" 2>/dev/null || echo "configure did not run")
    want="ac_site_file='/src/build/docker-$image/depends/share/config.site' . \"\$ac_site_file\" CC=clang CXX=clang++ "
    [[ "$site" == "$want" && "$cxx" == /usr/lib/llvm-19/bin/clang++ ]] &&
        pass "smoke: $image: fuzz-corpus configures with the site file: $site(clang++: $cxx)" ||
        fail "smoke: $image: fuzz-corpus configures with the site file: $site(clang++: $cxx; want $want)"
    args=$(cat "$stub/runner-args" 2>/dev/null || echo "run-fuzz-corpus.py did not run")
    want="--jobs 3 $build/src/test/fuzz/fuzz /src/test/fuzz/corpus $build/fuzz-corpus-logs"
    [[ $status == 0 && "$args" == "$want" ]] && pass "smoke: $image: fuzz-corpus runs: run-fuzz-corpus.py $args" ||
        { tail -n 5 "$work/out.txt"; fail "smoke: $image: fuzz-corpus (exit status $status) runs: run-fuzz-corpus.py $args"; }
    env_got=$(cat "$stub/runner-env" 2>/dev/null || echo "run-fuzz-corpus.py did not run")
    want="ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS= UBSAN_OPTIONS=print_stacktrace=1 TSAN_OPTIONS="
    [[ "$env_got" == "$want" ]] && pass "smoke: $image: fuzz-corpus runs the corpus with: $env_got" ||
        fail "smoke: $image: fuzz-corpus runs the corpus with: $env_got (want $want)"
    make_fuzz_stub "$stub" "$tag" 3
    expect_status 3 "smoke: $image: fuzz-corpus fails when the corpus replay fails" \
        docker run --rm -v "$stub:/src" "$tag" fuzz-corpus
    [[ -f "$stub/runner-args" ]] || fail "smoke: $image: the failing fuzz-corpus run did not reach run-fuzz-corpus.py"
    make_fuzz_stub "$stub" "$tag" 0 no-binary
    expect_status 1 "smoke: $image: fuzz-corpus stops when the build made no fuzz binary" \
        docker run --rm -v "$stub:/src" "$tag" fuzz-corpus
    grep -q 'error: the build made no .*src/test/fuzz/fuzz' "$work/out.txt" ||
        fail "smoke: $image: fuzz-corpus without a fuzz binary gave no 'error: ' message"
    [[ ! -f "$stub/runner-args" ]] || fail "smoke: $image: fuzz-corpus ran run-fuzz-corpus.py without a fuzz binary"
    make_fuzz_stub "$stub" "$tag" 0
    rm -r "$stub/test/fuzz/corpus"
    expect_status 1 "smoke: $image: fuzz-corpus stops on a tree without a corpus" \
        docker run --rm -v "$stub:/src" "$tag" fuzz-corpus
    grep -q 'error: .*test/fuzz/corpus' "$work/out.txt" ||
        fail "smoke: $image: fuzz-corpus without a corpus gave no 'error: ' message"
    [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: fuzz-corpus configured without a corpus"
}

# The compdb mode (Debian 13 image), on a stub tree (make_compdb_stub) with
# an earlier /src/compile_commands.json and a cache directory of its own,
# empty at the first run: configures out of tree with the flags of
# unit-tests, writes the compile commands of its make, and only those, to
# /src/compile_commands.json and prints their number; the same run again
# takes the compile from ccache. It fails with make's status when make
# fails and stops when make compiled nothing, and the earlier file stays
# as it was in both cases.
# smoke_compdb <image> <tag> <stub dir>
smoke_compdb() {
    local image="$1" tag="$2" stub="$3" cache="$work/compdb-cache" run status args dir got want counter
    local build="/src/build/docker-$1/compdb"
    local flags="--without-gui --enable-ccache --enable-bench CXXFLAGS=-O1 -g CFLAGS=-O1 -g"
    [[ ! -e "$cache" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"
    mkdir -p "$cache"
    for run in 1 2; do
        make_compdb_stub "$stub" "$tag" 0
        echo earlier > "$stub/compile_commands.json"
        docker run --rm -v "$stub:/src" -v "$cache:/cache" -e JOBS=3 "$tag" compdb > "$work/out.txt" 2>&1 && status=0 || status=$?
        args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
        dir=$(cat "$stub/configure-dir" 2>/dev/null || echo "configure did not run")
        if [[ $run == 1 ]]; then
            [[ "$args" == "$flags" && "$dir" == "$build" ]] &&
                pass "smoke: $image: compdb configures in $dir with: $args" ||
                fail "smoke: $image: compdb configures in $dir with: $args (want $build, $flags)"
        fi
        # shellcheck disable=SC2016 # a Python program
        got=$(python3 -I -B -c 'import json, sys
entries = json.load(open(sys.argv[1]))
print(len(entries))
for e in entries:
    print(e["directory"], e["file"], e["arguments"][0])' "$stub/compile_commands.json" 2>&1) || true
        want="1"$'\n'"$build /src/stub.cpp /usr/bin/g++"
        counter=cache_miss
        [[ $run == 1 ]] || counter=direct_cache_hit
        if [[ $status == 0 && "$got" == "$want" ]] && grep -qxF '== Wrote /src/compile_commands.json (entries: 1) ==' "$work/out.txt" &&
           grep -Eq "^${counter}[[:space:]]+1\$" "$work/out.txt"; then
            pass "smoke: $image: compdb run $run writes the compile commands of its make: ${got//$'\n'/ | } ($counter 1)"
        else
            tail -n 8 "$work/out.txt"
            fail "smoke: $image: compdb run $run (exit status $status) writes: ${got//$'\n'/ | } (want ${want//$'\n'/ | }, $counter 1)"
        fi
    done
    make_compdb_stub "$stub" "$tag" 3
    echo earlier > "$stub/compile_commands.json"
    expect_status 2 "smoke: $image: compdb fails with make's status when make fails" docker run --rm -v "$stub:/src" "$tag" compdb
    [[ -f "$stub/build/docker-$image/compdb/stub.o" ]] || fail "smoke: $image: compdb with a failing make did not run make"
    [[ "$(cat "$stub/compile_commands.json")" == earlier ]] ||
        fail "smoke: $image: compdb replaced /src/compile_commands.json after a failed make"
    make_compdb_stub "$stub" "$tag" 0 nothing
    echo earlier > "$stub/compile_commands.json"
    expect_status 1 "smoke: $image: compdb stops when make compiled nothing" docker run --rm -v "$stub:/src" "$tag" compdb
    grep -qxF 'error: the build compiled nothing; /src/compile_commands.json is not replaced' "$work/out.txt" ||
        fail "smoke: $image: compdb with nothing compiled gave no 'error: ' message"
    [[ "$(cat "$stub/compile_commands.json")" == earlier ]] ||
        fail "smoke: $image: compdb replaced /src/compile_commands.json when make compiled nothing"
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"
}

# The static-analysis mode (Debian 13 image) on a stub tree
# (make_analysis_stub) with the tree's .clang-tidy, count script and cppcheck
# macro definitions and the image's tools: configures out of tree with the
# flags of unit-tests; leaves the vendored file out of both databases and
# keeps the assembly file; prints the count block of the stub's findings and
# none of the reports' text (a nonsense variable name in the reports only),
# and exits 0; a .clang-tidy that is not YAML, a cppcheck that exits 1 after
# writing its report, a cppcheck that dies by a signal (no line about it in
# the output), and two tools that reach STATIC_ANALYSIS_TIMEOUT (the second
# not started) give the failed lines and exit 0; a malformed bound, or one of
# more than 9 digits, stops it before the build; a failing make fails it,
# without the count block.
# smoke_static_analysis <image> <tag>
smoke_static_analysis() {
    local image="$1" tag="$2" stub="$work/analysis-stub" status args dir got want block start
    local build="/src/build/docker-$1/static-analysis" path
    local flags="--without-gui --enable-ccache --enable-bench CXXFLAGS=-O1 -g CFLAGS=-O1 -g"
    flags+=" --enable-werror CPPFLAGS=-isystem/src/build/docker-$1/depends/share/../include "
    local marker="== Static analysis: counts per check (full reports in $build/reports) =="
    path=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$tag" | sed -n 's/^PATH=//p')
    # analysis_block <out file>: the lines from the count block's heading to
    # the mode's last line, without them.
    analysis_block() { awk -v m="$marker" '$0 == m { on = 1; next } /^== Done \(static-analysis\) ==$/ { on = 0 } on' "$1"; }
    want=$(printf '%s\n' "clang-tidy modernize-avoid-bind 0" "clang-tidy modernize-deprecated-headers 0" \
        "clang-tidy modernize-use-default-member-init 0" "clang-tidy modernize-use-emplace 0" \
        "clang-tidy modernize-use-equals-default 0" "clang-tidy modernize-use-nullptr 0" \
        "clang-tidy performance-for-range-copy 0" "clang-tidy performance-inefficient-vector-operation 0" \
        "clang-tidy performance-unnecessary-copy-initialization 0" "clang-tidy readability-avoid-const-params-in-decls 0" \
        "clang-tidy readability-const-return-type 0" "clang-tidy readability-redundant-string-init 1" \
        "cppcheck noExplicitConstructor 1" "cppcheck cstyleCast 0" "cppcheck passedByValue 0" \
        "cppcheck constParameterReference 0" "cppcheck useInitializationList 0" "cppcheck postfixOperator 0" \
        "cppcheck other-style 0" "cppcheck other-performance 0" "cppcheck other-portability 0" "total 2")
    make_analysis_stub "$stub" "$tag" 0
    echo earlier > "$stub/compile_commands.json"
    docker run --rm -v "$stub:/src" -e JOBS=2 "$tag" static-analysis > "$work/out.txt" 2>&1 && status=0 || status=$?
    args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
    dir=$(cat "$stub/configure-dir" 2>/dev/null || echo "configure did not run")
    [[ "$args" == "$flags" && "$dir" == "$build" ]] &&
        pass "smoke: $image: static-analysis configures in $dir with: $args" ||
        fail "smoke: $image: static-analysis configures in $dir with: $args (want $build, $flags)"
    block=$(analysis_block "$work/out.txt")
    [[ $status == 0 && "$block" == "$want" ]] &&
        pass "smoke: $image: static-analysis prints the count block of the stub's findings and exits 0" ||
        { tail -n 30 "$work/out.txt"; fail "smoke: $image: static-analysis (exit status $status) prints: ${block//$'\n'/ | }"; }
    grep -qxF '== Compilation database: 2 of its 3 entries analysed ==' "$work/out.txt" &&
        pass "smoke: $image: static-analysis prints the number of entries it analyses" ||
        fail "smoke: $image: static-analysis gave no line '== Compilation database: 2 of its 3 entries analysed =='"
    if grep -q zqxvwk "$stub/build/docker-$image/static-analysis/reports/clang-tidy.txt" 2>/dev/null &&
       ! grep -q zqxvwk "$work/out.txt" && ! grep -qE '^/src/src/[^:]+:[0-9]+:[0-9]+: ' "$work/out.txt"; then
        pass "smoke: $image: static-analysis prints no text of the reports, which hold the findings"
    else
        fail "smoke: $image: static-analysis prints text of its reports, or the reports lack the finding"
    fi
    # shellcheck disable=SC2016 # a Python program
    got=$(python3 -I -B -c 'import json, sys
for tool in ("clang-tidy", "cppcheck"):
    print(tool, " ".join(e["file"] for e in json.load(open(sys.argv[1] + "/" + tool + "/compile_commands.json"))))' \
        "$stub/build/docker-$image/static-analysis/analysis" 2>&1) || true
    [[ "$got" == $'clang-tidy /src/src/stub.cpp /src/src/stub.S\ncppcheck /src/src/stub.cpp /src/src/stub.S' ]] &&
        pass "smoke: $image: static-analysis leaves the vendored file out of both databases and keeps the others" ||
        fail "smoke: $image: static-analysis databases: ${got//$'\n'/ | }"
    [[ "$(cat "$stub/compile_commands.json")" == earlier ]] ||
        fail "smoke: $image: static-analysis replaced /src/compile_commands.json"
    # A .clang-tidy that is not YAML: clang-tidy fails, cppcheck counts.
    make_analysis_stub "$stub" "$tag" 0
    echo '{' > "$stub/.clang-tidy"
    docker run --rm -v "$stub:/src" -e JOBS=2 "$tag" static-analysis > "$work/out.txt" 2>&1 && status=0 || status=$?
    block=$(analysis_block "$work/out.txt")
    [[ $status == 0 && $'\n'"$block"$'\n' == *$'\ncppcheck noExplicitConstructor 1\n'*$'\nclang-tidy failed\ntotal 1\n' &&
       "$block" != *"cppcheck failed"* ]] &&
        pass "smoke: $image: static-analysis with a .clang-tidy that is not YAML prints 'clang-tidy failed' and exits 0" ||
        { tail -n 30 "$work/out.txt"; fail "smoke: $image: static-analysis with a .clang-tidy that is not YAML (exit status $status)"; }
    # A cppcheck that writes its report and exits 1.
    make_analysis_stub "$stub" "$tag" 0
    mkdir -p "$stub/stub-bin"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'for a in "$@"; do case "$a" in --output-file=*) out=${a#--output-file=} ;; esac; done' \
        "echo \"/src/src/sample_a.cpp:12:3: style: Class 'Sample' has a constructor with 1 argument that is not explicit. [noExplicitConstructor]\" > \"\$out\"" \
        'exit 1' > "$stub/stub-bin/cppcheck"
    chmod +x "$stub/stub-bin/cppcheck"
    docker run --rm -v "$stub:/src" -e JOBS=2 -e PATH="/src/stub-bin:$path" "$tag" static-analysis > "$work/out.txt" 2>&1 &&
        status=0 || status=$?
    block=$(analysis_block "$work/out.txt")
    [[ $status == 0 && $'\n'"$block"$'\n' == *$'\ncppcheck noExplicitConstructor 1\n'*$'\ncppcheck failed\ntotal 2\n' ]] &&
        pass "smoke: $image: static-analysis with a cppcheck that exits 1 after its report counts it, prints 'cppcheck failed' and exits 0" ||
        { tail -n 30 "$work/out.txt"; fail "smoke: $image: static-analysis with a cppcheck that exits 1 (exit status $status)"; }
    # Both tools reach the bound; the second is not started.
    make_analysis_stub "$stub" "$tag" 0
    mkdir -p "$stub/stub-bin"
    printf '%s\n' '#!/bin/sh' 'exec sleep 600' > "$stub/stub-bin/run-clang-tidy-19"
    printf '%s\n' '#!/bin/sh' ': > /src/cppcheck-started' 'exec sleep 600' > "$stub/stub-bin/cppcheck"
    chmod +x "$stub/stub-bin/run-clang-tidy-19" "$stub/stub-bin/cppcheck"
    start=$SECONDS
    docker run --rm -v "$stub:/src" -e JOBS=2 -e PATH="/src/stub-bin:$path" -e STATIC_ANALYSIS_TIMEOUT=5 "$tag" static-analysis \
        > "$work/out.txt" 2>&1 && status=0 || status=$?
    block=$(analysis_block "$work/out.txt")
    got=$(cat "$stub/build/docker-$image/static-analysis/reports/clang-tidy.status" \
        "$stub/build/docker-$image/static-analysis/reports/cppcheck.status" 2>&1 | tr '\n' ' ') || true
    [[ $status == 0 && $'\n'"$block"$'\n' == *$'\nclang-tidy failed\ncppcheck failed\ntotal 0\n' && "$got" == "124 124 " &&
       ! -e "$stub/cppcheck-started" ]] && (( SECONDS - start < 120 )) &&
        pass "smoke: $image: static-analysis with both tools at the bound prints both failed lines, starts no second tool and exits 0" ||
        { tail -n 30 "$work/out.txt"; fail "smoke: $image: static-analysis at the bound (exit status $status, statuses $got, $((SECONDS - start)) s)"; }
    # A tool that dies by a signal: the failed line, and the shell's and
    # timeout's lines about it stay out of the output.
    make_analysis_stub "$stub" "$tag" 0
    mkdir -p "$stub/stub-bin"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'kill -SEGV $$' > "$stub/stub-bin/cppcheck"
    chmod +x "$stub/stub-bin/cppcheck"
    docker run --rm -v "$stub:/src" -e JOBS=2 -e PATH="/src/stub-bin:$path" "$tag" static-analysis > "$work/out.txt" 2>&1 &&
        status=0 || status=$?
    block=$(analysis_block "$work/out.txt")
    [[ $status == 0 && $'\n'"$block"$'\n' == *$'\ncppcheck failed\ntotal 1\n' ]] &&
       ! grep -qiE 'segmentation|core|signal' "$work/out.txt" &&
        pass "smoke: $image: static-analysis with a cppcheck that dies by a signal prints 'cppcheck failed', no line about the signal, and exits 0" ||
        { tail -n 30 "$work/out.txt"; fail "smoke: $image: static-analysis with a cppcheck that dies by a signal (exit status $status)"; }
    # A malformed bound, or one of more than 9 digits, stops it before
    # depends.
    local bound
    for bound in x 1234567890; do
        make_analysis_stub "$stub" "$tag" 0
        expect_status 1 "smoke: $image: static-analysis stops on STATIC_ANALYSIS_TIMEOUT=$bound" \
            docker run --rm -v "$stub:/src" -e STATIC_ANALYSIS_TIMEOUT="$bound" "$tag" static-analysis
        grep -qxF "error: STATIC_ANALYSIS_TIMEOUT must be a number of seconds of at most 9 digits, not '$bound'" "$work/out.txt" ||
            fail "smoke: $image: static-analysis with STATIC_ANALYSIS_TIMEOUT=$bound gave no 'error: ' message"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: static-analysis with STATIC_ANALYSIS_TIMEOUT=$bound ran depends"
    done
    # A failing make fails it with make's status, before any count block.
    make_analysis_stub "$stub" "$tag" 3
    expect_status 2 "smoke: $image: static-analysis fails with make's status when make fails" \
        docker run --rm -v "$stub:/src" "$tag" static-analysis
    ! grep -qF "$marker" "$work/out.txt" || fail "smoke: $image: static-analysis printed counts after a failed make"
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
}

# ci/containers/clangd.sh on this tree with this clone's Debian 13 image
# (--no-image-build): --version prints clangd 19's version on stdout, and
# with its input at end of file clangd ends and no container of the name the
# script printed is left.
# smoke_clangd <image>
smoke_clangd() {
    local image="$1" st name out
    [[ -x "$HERE/clangd.sh" ]] || { fail "smoke: $image: no ci/containers/clangd.sh"; return; }
    st=0; out=$(LOCAL_REPO="$LOCAL_REPO" timeout 120 "$HERE/clangd.sh" --no-image-build --version 2> "$work/out.txt") || st=$?
    [[ $st == 0 && "${out%%$'\n'*}" == *"clangd version 19.1.7"* && "$out" != *clangd.sh:* ]] &&
        pass "smoke: $image: clangd.sh --version prints: ${out%%$'\n'*}" ||
        { cat "$work/out.txt"; fail "smoke: $image: clangd.sh --version (exit status $st) prints: ${out//$'\n'/ | }"; }
    st=0; LOCAL_REPO="$LOCAL_REPO" timeout 120 "$HERE/clangd.sh" --no-image-build < /dev/null > /dev/null 2> "$work/out.txt" || st=$?
    name=$(sed -n 's/^clangd.sh: container //p' "$work/out.txt")
    out=$(docker ps -aq --filter "name=^${name:-no-name}\$") || out="docker ps fails"
    [[ -n "$name" && $st != 124 && -z "$out" ]] &&
        pass "smoke: $image: clangd.sh ends at the end of its input (exit status $st) and leaves no container $name" ||
        { cat "$work/out.txt"; fail "smoke: $image: clangd.sh at the end of its input: exit status $st, container '${name:-none}': ${out:-gone}"; }
}

# The warnings mode (22.04 image; the others refuse it): configures out of
# tree with -O1 -g (configure adds its warning flags), builds with JOBS and
# make's -Otarget into a log and runs the tree's counter on it with the
# values file; fails naming the class and location when a class is above its
# value, fails when the build fails, made no yacoind, yacoin-cli or
# test_bitcoin or printed no warning, and stops before the build on a
# malformed values file.
# smoke_warnings <image> <tag> <stub dir>
smoke_warnings() {
    local image="$1" tag="$2" stub="$3" args flags status
    local want="--without-gui --enable-ccache CXXFLAGS=-O1 -g CFLAGS=-O1 -g CPPFLAGS=-isystem/src/build/docker-$1/depends/share/../include "
    if [[ "$image" != ubuntu.22.04 ]]; then
        make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}'
        expect_status 1 "smoke: $image: warnings is refused (22.04 image only)" \
            docker run --rm -v "$stub:/src" "$tag" warnings
        grep -q "error: warnings .*Ubuntu 22.04 image" "$work/out.txt" ||
            fail "smoke: $image: the refusal of warnings gave no 'error: ' message naming the 22.04 image"
        [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: warnings configured in this image"
        return
    fi
    make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}'
    docker run --rm -v "$stub:/src" -e JOBS=3 "$tag" warnings > "$work/out.txt" 2>&1 && status=0 || status=$?
    args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
    if [[ $status == 0 && "$args" == "$want" ]]; then
        pass "smoke: $image: warnings configures with: $args"
    else
        tail -n 5 "$work/out.txt"; fail "smoke: $image: warnings (exit status $status) configure arguments: $args"
    fi
    flags=$(cat "$stub/make-flags" 2>/dev/null || echo "make did not run")
    [[ " $flags " == *" -Otarget "* && " $flags " == *" -j3 "* ]] &&
        pass "smoke: $image: warnings builds with make's flags: $flags" ||
        fail "smoke: $image: warnings builds with make's flags: $flags (want -j3 and -Otarget)"
    if grep -q '^== Compiler: g++ ' "$work/out.txt" && grep -qxF 'warning count: 0 failure(s), 0 to lower' "$work/out.txt" &&
       grep -q '^-Wunused-variable  *1  *1  *1  ok$' "$work/out.txt" &&
       [[ -f "$stub/build/docker-$image/warnings/warning-count.md" ]]; then
        pass "smoke: $image: warnings prints the compiler and the counts and writes the Markdown table"
    else
        tail -n 20 "$work/out.txt"; fail "smoke: $image: warnings did not print the compiler and the counts or write the Markdown table"
    fi
    make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 0}'
    expect_status 1 "smoke: $image: warnings fails when a class is above its value" \
        docker run --rm -v "$stub:/src" "$tag" warnings
    grep -qxF 'FAIL  -Wunused-variable: 1 unique location, recorded 0' "$work/out.txt" &&
        grep -qxF '  src/example.cpp:10:5' "$work/out.txt" ||
        fail "smoke: $image: the failing warnings run did not name the class and the location"
    make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}' 2
    expect_status 2 "smoke: $image: warnings fails when the build fails" docker run --rm -v "$stub:/src" "$tag" warnings
    grep -q 'The build failed' "$work/out.txt" || fail "smoke: $image: the failed build gave no message"
    make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}' 0 no-binary
    expect_status 1 "smoke: $image: warnings stops when the build made no test_bitcoin" \
        docker run --rm -v "$stub:/src" "$tag" warnings
    grep -q 'error: the build made no .*src/test/test_bitcoin' "$work/out.txt" ||
        fail "smoke: $image: warnings without test_bitcoin gave no 'error: ' message"
    make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}' 0 no-warning
    expect_status 2 "smoke: $image: warnings fails when the build printed no warning" \
        docker run --rm -v "$stub:/src" "$tag" warnings
    grep -q 'error: .*no warnings in the log' "$work/out.txt" ||
        fail "smoke: $image: warnings without a warning gave no 'error: ' message"
    for flags in no-wall no-wextra; do
        make_warnings_stub "$stub" "$tag" '{"-Wunused-variable": 1}' 0 "$flags"
        expect_status 1 "smoke: $image: warnings stops when the compiles lack a warning flag ($flags)" \
            docker run --rm -v "$stub:/src" "$tag" warnings
        grep -qxF 'error: src/libyacoin_server_a-init.o is compiled without -Wall or -Wextra' "$work/out.txt" && [[ ! -f "$stub/make-flags" ]] ||
            fail "smoke: $image: warnings without a warning flag ($flags) gave no 'error: ' message or built"
    done
    make_warnings_stub "$stub" "$tag" '{'
    expect_status 1 "smoke: $image: warnings stops on a malformed values file" \
        docker run --rm -v "$stub:/src" "$tag" warnings
    grep -q 'error: .*warning-counts.json' "$work/out.txt" ||
        fail "smoke: $image: the malformed values file gave no 'error: ' message naming it"
    [[ ! -f "$stub/configure-args" ]] || fail "smoke: $image: warnings configured with a malformed values file"
}

# compiler_mode_refused <image> <tag> <mode> <image name>: the image refuses
# the compiler mode before depends, naming the image the mode runs in.
compiler_mode_refused() {
    local image="$1" tag="$2" mode="$3" stub="$work/configure-stub"
    make_compiler_stub "$stub" "$tag" 0
    expect_status 1 "smoke: $image: $mode is refused ($4 image only)" docker run --rm -v "$stub:/src" "$tag" "$mode"
    grep -qxF "error: $mode runs only in the $4 image (this is $image)" "$work/out.txt" ||
        fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming the $4 image"
    [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
}

# The Ubuntu 26.04 image runs unit-tests-gcc15 only: it refuses the release
# build modes (22.04 image only) and every other mode before depends, then
# the checks of unit-tests-gcc15 and its planted entrypoint copies.
# smoke_gcc15_image <image> <tag>
smoke_gcc15_image() {
    local image="$1" tag="$2" stub="$work/configure-stub" mode
    for mode in build build-low-difficulty; do
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: $mode is refused (22.04 image only)" docker run --rm -v "$stub:/src" "$tag" "$mode"
        grep -qF "error: $mode runs only in the Ubuntu 22.04 image (this is $image)" "$work/out.txt" ||
            fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming the 22.04 image"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
    done
    for mode in unit-tests no-wallet unit-tests-asan unit-tests-tsan fuzz-corpus functional-tests functional-tests-asan \
                cov-unit cov-functional warnings unit-tests-clang19 compdb static-analysis; do
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: $mode is refused (the image runs only unit-tests-gcc15)" \
            docker run --rm -v "$stub:/src" "$tag" "$mode"
        grep -qxF "error: the Ubuntu 26.04 image runs only unit-tests-gcc15 (not $mode)" "$work/out.txt" ||
            fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming unit-tests-gcc15"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
    done
    compiler_mode_checks "$image" "$tag" unit-tests-gcc15
    compiler_mode_plants "$image" "$tag" unit-tests-gcc15
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
}

# An image with one mode (on a Docker it runs on) refuses every other mode;
# its mode stops without run-unit-suites.sh. <name> is the image's name in
# the entrypoint's messages; the other arm64 mode is refused with <line>.
# smoke_one_mode_image <image> <tag> <mode> <name> <other arm64 mode>|<line>
smoke_one_mode_image() {
    local image="$1" tag="$2" only="$3" name="$4" stub="$work/configure-stub" mode line
    IFS='|' read -r mode line <<< "$5"
    make_configure_stub "$stub" "$tag"
    expect_status 1 "smoke: $image: $mode is refused (another image's mode)" docker run --rm -v "$stub:/src" "$tag" "$mode"
    grep -qxF "$line" "$work/out.txt" || fail "smoke: $image: the refusal of $mode gave no line: $line"
    [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
    for mode in build build-low-difficulty; do
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: $mode is refused (22.04 image only)" docker run --rm -v "$stub:/src" "$tag" "$mode"
        grep -qF "error: $mode runs only in the Ubuntu 22.04 image (this is $image)" "$work/out.txt" ||
            fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming the 22.04 image"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
    done
    for mode in unit-tests no-wallet unit-tests-asan unit-tests-tsan fuzz-corpus functional-tests functional-tests-asan \
                cov-unit cov-functional warnings unit-tests-gcc15 unit-tests-clang19 compdb static-analysis; do
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: $mode is refused (the image runs only $only)" \
            docker run --rm -v "$stub:/src" "$tag" "$mode"
        grep -qxF "error: the $name image runs only $only (not $mode)" "$work/out.txt" ||
            fail "smoke: $image: the refusal of $mode gave no 'error: ' message naming $only"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $mode ran depends in this image"
    done
    make_configure_stub "$stub" "$tag"
    rm "$stub/contrib/devtools/run-unit-suites.sh"
    expect_status 1 "smoke: $image: $only stops on a tree without contrib/devtools/run-unit-suites.sh" \
        docker run --rm -v "$stub:/src" "$tag" "$only"
    grep -q '^error: .*contrib/devtools/run-unit-suites.sh' "$work/out.txt" ||
        fail "smoke: $image: $only without run-unit-suites.sh gave no 'error: ' message naming it"
    [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $only ran depends without run-unit-suites.sh"
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
}

# fake_uname <dir>: a uname whose -m prints $FAKE_MACHINE. machine_opts
# <machine> sets machine to the docker run options that use it.
fake_uname() {
    mkdir -p "$1"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'if [ "$1" = -m ]; then echo "$FAKE_MACHINE"; else exec /bin/uname "$@"; fi' > "$1/uname"
    chmod +x "$1/uname"
}
machine_opts() {
    fake_uname "$work/fake-uname"
    machine=(-v "$work/fake-uname:/fake:ro" -e "PATH=/fake:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
             -e "FAKE_MACHINE=$1")
}

# elf_header <file> <e_machine, octal>: the 64-byte header of a little-endian
# 64-bit ELF executable for that machine (267: AArch64, 076: x86-64).
elf_header() {
    { printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000%b\000\001\000\000\000' "\\0$2"
      head -c 40 /dev/zero; } > "$1"
}

# The host follows the machine: x86_64's or aarch64's HOST and prefix
# variable for depends, a stop on another. host_switch_checks <image> <tag>
host_switch_checks() {
    local image="$1" tag="$2" d="$work/depends-stub" prefix="/src/build/docker-$1/depends" m host var got want
    local -a machine
    for m in x86_64 aarch64; do
        host=x86_64-pc-linux-gnu var=x86_64_linux
        [[ $m == x86_64 ]] || host=aarch64-linux-gnu var=aarch64_linux
        machine_opts "$m"
        make_configure_stub "$d" "$tag"
        docker run --rm "${machine[@]}" -v "$d:/src" -e JOBS=3 "$tag" unit-tests > "$work/out.txt" 2>&1 || true
        got=$(cat "$d/depends-args" 2>/dev/null) || got="depends did not run"
        want=$(printf '%s\n' -j3 "BASE_CACHE=/src/build/docker-$image/depends-built" "BUILD_ID_SALT=prefix:$prefix" \
            "HOST=$host" "HOST_ID_SALT=prefix:$prefix" NO_QT=1 "${var}_prefix=$prefix")
        [[ "$got" == "$want" ]] && pass "smoke: $image: on $m, unit-tests gives depends HOST=$host and ${var}_prefix" ||
            { echo "  got: ${got//$'\n'/ }"; echo "  want: ${want//$'\n'/ }"
              fail "smoke: $image: on $m, unit-tests gives depends HOST=$host and ${var}_prefix"; }
    done
    machine_opts nosuchmachine
    make_configure_stub "$d" "$tag"
    expect_status 1 "smoke: $image: unit-tests stops on a machine other than x86_64 and aarch64" \
        docker run --rm "${machine[@]}" -v "$d:/src" "$tag" unit-tests
    grep -qxF "error: this machine (nosuchmachine) is neither x86_64 nor aarch64" "$work/out.txt" ||
        fail "smoke: $image: the stop on another machine gave no 'error: ' message naming it"
    [[ ! -f "$d/depends-args" ]] || fail "smoke: $image: unit-tests ran depends on another machine"
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}"
}

# An arm64 release mode on stub trees, in the image <tag> as the image <mode
# image> on <machine>: it configures with the release options and
# --without-gui, gives depends its arguments, runs make, the checks and make
# install, prints the file types and stops unless yacoind and yacoin-cli are
# arm64 programs, then runs run-unit-suites.sh with <bin> and JOBS, and
# fails when a check or suite fails or test_bitcoin is missing. Then each
# refusal "<mode>|<image>|<machine>|<line>": the mode in that image on that
# machine stops with that line before depends.
# arm64_mode_checks <image> <tag> <mode> <mode image> <machine> <bin> <refusal>...
arm64_mode_checks() {
    local image="$1" tag="$2" mode="$3" mimage="$4" mmachine="$5" bin="$6" stub="$work/configure-stub" cache="$work/arm64-cache"
    local args got want status steps m
    shift 6
    local -a machine arm=(-e "YACOIN_BUILD_IMAGE=$mimage")
    machine_opts "$mmachine"
    make_configure_stub "$stub" "$tag"
    [[ ! -e "$cache" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"
    mkdir -p "$cache"
    docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" -v "$cache:/cache" -e JOBS=3 "$tag" "$mode" \
        > "$work/out.txt" 2>&1 || true
    args=$(cat "$stub/configure-args" 2>/dev/null || echo "configure did not run")
    want="--enable-reduce-exports --enable-werror CPPFLAGS=-isystem/src/depends/aarch64-linux-gnu/share/../include "
    want+=" CXXFLAGS=-fno-canonical-system-headers LDFLAGS=-static-libstdc++ --prefix=/ --without-gui"
    [[ "$args" == "$want" ]] &&
        pass "smoke: $image: $mode configures with: $args" ||
        { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode configure arguments: $args"; }
    got=$(cat "$stub/depends-args" 2>/dev/null) || got="depends did not run"
    want=$(printf '%s\n' -j3 "BASE_CACHE=/cache/$mimage/depends-built" HOST=aarch64-linux-gnu NO_QT=1 \
        SOURCES_PATH=/cache/depends-sources)
    [[ "$got" == "$want" ]] && pass "smoke: $image: $mode gives depends its arguments (with /cache)" ||
        { echo "  got: ${got//$'\n'/ }"; echo "  want: ${want//$'\n'/ }"
          fail "smoke: $image: $mode gives depends its arguments (with /cache)"; }
    arm64_stub() {
        make_unit_stub "$stub" "$tag" "$@"
        mkdir -p "$stub/release-root/bin"
        elf_header "$stub/release-root/bin/yacoind" 267; elf_header "$stub/release-root/bin/yacoin-cli" 267
    }
    arm64_stub 0
    docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" -e JOBS=3 "$tag" "$mode" > "$work/out.txt" 2>&1 &&
        status=0 || status=$?
    steps=$(stub_steps "$stub")
    args=$(cat "$stub/suites-args" 2>/dev/null || echo "run-unit-suites.sh did not run")
    want="$bin /src/build/docker-$mimage/$mode/unit-test-logs 3"
    if [[ $status == 0 && "$steps" == "all check-symbols check-security install" && "$args" == "$want" ]] &&
       grep -qx "yacoind: ELF 64-bit LSB executable, ARM aarch64, .*" "$work/out.txt" &&
       grep -qx "yacoin-cli: ELF 64-bit LSB executable, ARM aarch64, .*" "$work/out.txt"; then
        pass "smoke: $image: $mode runs: $steps, prints the file types, then run-unit-suites.sh $args"
    else
        tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode (exit status $status) runs: $steps, then run-unit-suites.sh $args"
    fi
    for got in yacoind yacoin-cli; do
        arm64_stub 0
        elf_header "$stub/release-root/bin/$got" 076
        expect_status 1 "smoke: $image: $mode stops when $got is not an arm64 program" \
            docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" "$tag" "$mode"
        grep -qxF "error: release-root/bin/$got is not an arm64 program" "$work/out.txt" ||
            fail "smoke: $image: $mode with an x86-64 $got gave no 'error: ' message naming it"
        [[ ! -f "$stub/suites-args" ]] || fail "smoke: $image: $mode ran the unit tests with an x86-64 $got"
    done
    arm64_stub 0 0 5
    expect_status 2 "smoke: $image: $mode fails when the symbol check fails" \
        docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" "$tag" "$mode"
    [[ "$(stub_steps "$stub")" == "all check-symbols" && ! -f "$stub/suites-args" ]] ||
        fail "smoke: $image: $mode with a failing symbol check runs: $(stub_steps "$stub")"
    arm64_stub 0 0 0 5
    expect_status 2 "smoke: $image: $mode fails when the security check fails" \
        docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" "$tag" "$mode"
    [[ "$(stub_steps "$stub")" == "all check-symbols check-security" && ! -f "$stub/suites-args" ]] ||
        fail "smoke: $image: $mode with a failing security check runs: $(stub_steps "$stub")"
    arm64_stub 3
    expect_status 3 "smoke: $image: $mode fails when a unit test suite fails" \
        docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" "$tag" "$mode"
    arm64_stub 0
    rm "$stub/src/test/test_bitcoin"
    expect_status 1 "smoke: $image: $mode stops when the build made no test_bitcoin" \
        docker run --rm "${machine[@]}" "${arm[@]}" -v "$stub:/src" "$tag" "$mode"
    grep -q 'error: the build made no src/test/test_bitcoin' "$work/out.txt" ||
        fail "smoke: $image: $mode without test_bitcoin gave no 'error: ' message"
    # The refusals, before depends.
    local refusal rmode
    for refusal; do
        IFS='|' read -r rmode got m want <<< "$refusal"
        machine_opts "$m"
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: $rmode is refused in the $got image on $m" \
            docker run --rm "${machine[@]}" -e "YACOIN_BUILD_IMAGE=$got" -v "$stub:/src" "$tag" "$rmode"
        grep -qxF "$want" "$work/out.txt" || fail "smoke: $image: the refusal of $rmode in the $got image on $m gave no line: $want"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: $rmode ran depends in the $got image on $m"
    done
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}" "/w/${cache##*/}"
}

# The cross image (on an amd64 Docker): its tools, an aarch64 program built
# and run under qemu-aarch64, every other mode refused, its mode on stub trees
# (arm64_mode_checks) with the unit tests run through the qemu wrapper (a stub
# qemu-aarch64 records its arguments under the tree, also for a tree at a
# path with a space), and its stops before depends: in another image, on
# another machine, and in an image without one of its tools.
# smoke_cross_image <image> <tag>
smoke_cross_image() {
    local image="$1" tag="$2" stub="$work/configure-stub" fq="$work/fake-qemu" status tool out src want got
    local wrapper="/build/docker-$1/build-arm64-cross/test_bitcoin-qemu"
    status=0; image_tools "$tag" qemu-aarch64 nosuchtool > "$work/out.txt" 2>&1 || status=$?
    [[ $status != 0 ]] && pass "smoke: $image: the tools check fails for a missing tool (nosuchtool)" ||
        fail "smoke: $image: the tools check fails for a missing tool (nosuchtool)"
    expect_status 0 "smoke: $image: qemu-aarch64, aarch64-linux-gnu-gcc, aarch64-linux-gnu-g++ and file present" \
        image_tools "$tag" qemu-aarch64 aarch64-linux-gnu-gcc aarch64-linux-gnu-g++ file
    # shellcheck disable=SC2016 # expanded inside the container
    out=$(docker run --rm --network none --entrypoint bash "$tag" -c 'set -e; cd /tmp
        printf "#include <cstdio>\nint main() { std::puts(\"aarch64 program ran\"); }\n" > p.cpp
        aarch64-linux-gnu-g++ -o p p.cpp; echo "file: $(file -b p)"; qemu-aarch64 -L /usr/aarch64-linux-gnu ./p' 2>&1) &&
        status=0 || status=$?
    if [[ $status == 0 ]] && grep -qx 'file: ELF 64-bit LSB .*, ARM aarch64, .*' <<< "$out" && grep -qx 'aarch64 program ran' <<< "$out"; then
        pass "smoke: $image: a C++ program built with aarch64-linux-gnu-g++ is an ARM aarch64 program and runs under qemu-aarch64"
    else
        sed 's/^/  /' <<< "$out"
        fail "smoke: $image: a C++ program built with aarch64-linux-gnu-g++ is an ARM aarch64 program and runs under qemu-aarch64"
    fi
    smoke_one_mode_image "$image" "$tag" build-arm64-cross "Ubuntu 22.04 cross-arm64" \
        "build-arm64|error: build-arm64 runs only in the Ubuntu 22.04 arm64 image (this is $image)"
    local -a refusals=()
    for got in debian.13 ubuntu.22.04 ubuntu.26.04 "$ARM64_IMAGE"; do
        refusals+=("build-arm64-cross|$got|x86_64|error: build-arm64-cross runs only in the Ubuntu 22.04 cross-arm64 image (this is $got)")
    done
    arm64_mode_checks "$image" "$tag" build-arm64-cross "$image" x86_64 "/src$wrapper" "${refusals[@]}" \
        "build-arm64-cross|$image|aarch64|error: build-arm64-cross runs only on an x86_64 machine (this is aarch64)"
    # The unit tests run through qemu-aarch64: the stub runner starts the
    # program it gets, and the stub qemu-aarch64 records its arguments, one
    # per line, in the tree.
    mkdir -p "$fq"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$@" > "${SRC_DIR:-/src}/qemu-args"' > "$fq/qemu-aarch64"
    chmod +x "$fq/qemu-aarch64"
    for src in /src "/src/a b"; do
        make_unit_stub "$stub" "$tag" 0
        mkdir -p "$stub/release-root/bin"
        elf_header "$stub/release-root/bin/yacoind" 267; elf_header "$stub/release-root/bin/yacoin-cli" 267
        # shellcheck disable=SC2016 # expanded by the stub
        printf '%s\n' '#!/bin/sh' '"$1" --list_content' > "$stub/contrib/devtools/run-unit-suites.sh"
        docker run --rm -v "$fq:/fakeq:ro" -e "PATH=/fakeq:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
            -e "SRC_DIR=$src" -v "$stub:$src" -e JOBS=3 "$tag" build-arm64-cross > "$work/out.txt" 2>&1 && status=0 || status=$?
        want=$(printf '%s\n' -L /usr/aarch64-linux-gnu "$src/src/test/test_bitcoin" --list_content)
        got=$(cat "$stub/qemu-args" 2>/dev/null) || got="qemu-aarch64 did not run"
        what="smoke: $image: build-arm64-cross"
        [[ $src == /src ]] || what+=" with the tree at $src"
        what+=" runs the unit tests through qemu-aarch64 -L /usr/aarch64-linux-gnu $src/src/test/test_bitcoin"
        [[ $status == 0 && "$got" == "$want" ]] && pass "$what" ||
            { tail -n 5 "$work/out.txt"; echo "  exit status $status, qemu-aarch64 got: ${got//$'\n'/ }"; fail "$what"; }
    done
    # Each tool the mode needs, removed in the container, stops it before
    # depends.
    for tool in qemu-aarch64 aarch64-linux-gnu-gcc aarch64-linux-gnu-g++; do
        make_configure_stub "$stub" "$tag"
        expect_status 1 "smoke: $image: build-arm64-cross stops in an image without $tool" \
            docker run --rm -v "$stub:/src" --entrypoint bash "$tag" -c 'rm -f "/usr/bin/$1" && exec /entrypoint.sh build-arm64-cross' _ "$tool"
        grep -qxF "error: this image has no $tool" "$work/out.txt" ||
            fail "smoke: $image: build-arm64-cross without $tool gave no line: error: this image has no $tool"
        [[ ! -f "$stub/depends-args" ]] || fail "smoke: $image: build-arm64-cross ran depends without $tool"
    done
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
}

# The compiler modes: unit-tests-gcc15 (Ubuntu 26.04 image) and
# unit-tests-clang19 (Debian 13 image). On a stub tree (make_compiler_stub),
# with /cache mounted and JOBS=3, each mode exits 0, configures with the
# release build's options and the tests, gives depends exactly its arguments
# (also without /cache), prints the first --version line of the compilers of
# depends and of configure (the image's gcc 15 or clang 19), builds its
# programs and runs every suite of its test_bitcoin; it fails when a suite
# fails and stops when a program is missing, when the C or the C++ compiler
# of configure is another one, and on a tree without run-unit-suites.sh.
# With <plant dir>, the entrypoint.sh in it runs in place of the image's.
# compiler_mode_checks <image> <tag> <mode> [<plant dir>]
compiler_mode_checks() {
    local image="$1" tag="$2" mode="$3" plant="${4:-}" d="$work/compiler-stub" cache="$work/compiler-cache"
    local prefix="/src/build/docker-$1/depends-$3" build="/src/build/docker-$1/$3"
    local name re cc cxx gui wrong_cc wrong_cxx st got want what line prog ok
    local -a opts=() progs noqt=()
    [[ -z "$plant" ]] || opts=(--entrypoint /plant/entrypoint.sh -v "$plant:/plant:ro")
    if [[ $mode == unit-tests-gcc15 ]]; then
        name="gcc 15" re='^g(cc|\+\+) .* 15\.[0-9]+\.[0-9]+$' cc="gcc -m64" cxx="g++ -m64" gui=--with-gui=qt5
        progs=(qt/yacoin-qt test/test_bitcoin yacoin-cli yacoind)
        wrong_cc=/src/stub-bin/gcc14 wrong_cxx=/src/stub-bin/g++14
    else
        name="clang 19" re='^(Debian )?clang version 19\.' cc="clang -m64" cxx="clang++ -m64" gui=--without-gui noqt=(NO_QT=1)
        progs=(test/test_bitcoin yacoin-cli yacoind)
        wrong_cc="gcc -m64" wrong_cxx="g++ -m64"
    fi
    # compiler_run <stub options...>: a fresh stub and cache, the mode run
    # with JOBS=3 and /cache; sets st.
    compiler_run() {
        make_compiler_stub "$d" "$tag" "$@"
        [[ ! -e "$cache" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"
        mkdir -p "$cache"
        st=0
        docker run --rm ${opts[@]+"${opts[@]}"} -v "$d:/src" -v "$cache:/cache" -e JOBS=3 "$tag" "$mode" > "$work/out.txt" 2>&1 || st=$?
    }
    # want_depends <BASE_CACHE> [<SOURCES_PATH>]: depends' arguments, one per
    # line, sorted as the stub writes them.
    want_depends() {
        printf '%s\n' -j3 "BASE_CACHE=$1" "BUILD_ID_SALT=prefix:$prefix" HOST=x86_64-pc-linux-gnu \
            "HOST_ID_SALT=prefix:$prefix" ${noqt[@]+"${noqt[@]}"} ${2:+"SOURCES_PATH=$2"} \
            "x86_64_linux_CC=$cc" "x86_64_linux_CXX=$cxx" "x86_64_linux_prefix=$prefix"
    }
    compiler_run 0
    [[ $st == 0 ]] && pass "smoke: $image: $mode exits 0" || { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode exits 0"; }
    got=$(cat "$d/configure-args" 2>/dev/null) || got="configure did not run"
    want="--enable-reduce-exports LDFLAGS=-static-libstdc++ --enable-ccache $gui --enable-werror"
    want+=" CPPFLAGS=-isystem$prefix/share/../include "
    [[ "$got" == "$want" ]] && pass "smoke: $image: $mode configures with the release options and tests" ||
        { echo "  got: $got"; echo "  want: $want"; fail "smoke: $image: $mode configures with the release options and tests"; }
    got=$(cat "$d/depends-args" 2>/dev/null) || got="depends did not run"
    want=$(want_depends "/cache/$image/depends-built-$mode" /cache/depends-sources)
    [[ "$got" == "$want" ]] && pass "smoke: $image: $mode gives depends its arguments (with /cache)" ||
        { echo "  got: ${got//$'\n'/ }"; echo "  want: ${want//$'\n'/ }"; fail "smoke: $image: $mode gives depends its arguments (with /cache)"; }
    ok=1
    for what in "depends C compiler ($cc)" "depends C++ compiler ($cxx)" "C compiler ($cc)" "C++ compiler ($cxx)"; do
        line=$(grep -m1 -F "== $what: " "$work/out.txt") || line=""
        line=${line#"== $what: "}; line=${line%" =="}
        [[ "$line" =~ $re ]] || { echo "  $what: ${line:-no line}"; ok=0; }
    done
    [[ $ok == 1 ]] && pass "smoke: $image: $mode prints the compilers of depends and configure, each $name" ||
        fail "smoke: $image: $mode prints the compilers of depends and configure, each $name"
    got=$(LC_ALL=C sort "$d/make-goals" 2>/dev/null | tr '\n' ' ') || got="make did not run"
    [[ "$got" == "${progs[*]} " ]] && pass "smoke: $image: $mode builds: ${progs[*]}" ||
        { echo "  got: $got"; fail "smoke: $image: $mode builds: ${progs[*]}"; }
    got=$(cat "$d/suites-args" 2>/dev/null) || got="run-unit-suites.sh did not run"
    want="$build/src/test/test_bitcoin $build/unit-test-logs 3"
    [[ "$got" == "$want" ]] && pass "smoke: $image: $mode runs: run-unit-suites.sh $want" ||
        { echo "  got: $got"; fail "smoke: $image: $mode runs: run-unit-suites.sh $want"; }
    # Without /cache, depends keeps its packages in a directory of the
    # mode's own.
    make_compiler_stub "$d" "$tag" 0
    docker run --rm ${opts[@]+"${opts[@]}"} -v "$d:/src" -e JOBS=3 "$tag" "$mode" > "$work/out.txt" 2>&1 || true
    got=$(cat "$d/depends-args" 2>/dev/null) || got="depends did not run"
    want=$(want_depends "/src/build/docker-$image/depends-built-$mode")
    [[ "$got" == "$want" ]] && pass "smoke: $image: $mode gives depends its arguments (without /cache)" ||
        { echo "  got: ${got//$'\n'/ }"; echo "  want: ${want//$'\n'/ }"; fail "smoke: $image: $mode gives depends its arguments (without /cache)"; }
    compiler_run 3
    [[ $st == 3 && -f "$d/suites-args" ]] && pass "smoke: $image: $mode fails when a unit test suite fails" ||
        { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode fails when a unit test suite fails"; }
    for prog in "${progs[@]}"; do
        compiler_run 0 "no-${prog##*/}"
        [[ $st == 1 && ! -f "$d/suites-args" ]] && grep -q "^error: the build made no .*src/$prog\$" "$work/out.txt" &&
            pass "smoke: $image: $mode stops when the build made no $prog" ||
            { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode stops when the build made no $prog"; }
    done
    for what in C C++; do
        if [[ $what == C ]]; then compiler_run 0 "site-cc=$wrong_cc"; else compiler_run 0 "site-cxx=$wrong_cxx"; fi
        [[ $st == 1 && ! -f "$d/make-goals" ]] && grep -q "^error: the $what compiler is not $name: " "$work/out.txt" &&
            pass "smoke: $image: $mode stops when the $what compiler is not $name" ||
            { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode stops when the $what compiler is not $name"; }
    done
    make_compiler_stub "$d" "$tag" 0
    rm "$d/contrib/devtools/run-unit-suites.sh"
    st=0; docker run --rm ${opts[@]+"${opts[@]}"} -v "$d:/src" "$tag" "$mode" > "$work/out.txt" 2>&1 || st=$?
    [[ $st == 1 && ! -f "$d/depends-args" ]] && grep -q '^error: .*contrib/devtools/run-unit-suites.sh' "$work/out.txt" &&
        pass "smoke: $image: $mode stops on a tree without contrib/devtools/run-unit-suites.sh" ||
        { tail -n 5 "$work/out.txt"; fail "smoke: $image: $mode stops on a tree without contrib/devtools/run-unit-suites.sh"; }
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}" "/w/${cache##*/}"
}

# plant_entrypoint <dir> <sed script>: a copy of entrypoint.sh in <dir> with
# the script applied; fails when the copy is unchanged.
plant_entrypoint() {
    rm -rf "$1"; mkdir -p "$1"
    sed -e "$2" "$HERE/entrypoint.sh" > "$1/entrypoint.sh"; chmod +x "$1/entrypoint.sh"
    ! cmp -s "$HERE/entrypoint.sh" "$1/entrypoint.sh"
}

# compiler_mode_plants <image> <tag> <mode>: an unchanged copy of
# entrypoint.sh in place of the image's passes every check of
# compiler_mode_checks; planted copies, one change each, fail their check.
compiler_mode_plants() {
    local image="$1" tag="$2" mode="$3" dir="$work/entrypoint-plant" out plant want script
    local -a plants
    plant_entrypoint "$dir" "" || true
    out=$(compiler_mode_checks "$image" "$tag" "$mode" "$dir") || true
    if [[ "$out" == *"PASS  "* ]] && ! grep -q '^FAIL' <<< "$out"; then
        pass "smoke: $image: an unchanged copy of entrypoint.sh passes every check of $mode"
    else
        sed -n 's/^FAIL  /  control run: /p' <<< "$out"
        fail "smoke: $image: an unchanged copy of entrypoint.sh passes every check of $mode"
    fi
    if [[ $mode == unit-tests-gcc15 ]]; then
        plants=("$mode configures with the release options and tests|/^ *unit-tests-gcc15) flags=/s/ --with-gui=qt5)/)/"
                "$mode gives depends its arguments (with /cache)|s/^\( *\[\[ \"\$MODE\" \)!=\( unit-tests-clang19 \]\] || depends_args+=(NO_QT=1)\)$/\1==\2/"
                "$mode builds: qt/yacoin-qt test/test_bitcoin yacoin-cli yacoind|/targets+=(qt\/yacoin-qt)/d"
                "$mode stops when the C compiler is not gcc 15|s/^\( *\)for var in CC CXX; do$/\1for var in CXX; do/")
    else
        plants=("$mode configures with the release options and tests|/^ *unit-tests-clang19) flags=/s/ --without-gui)/)/"
                "$mode gives depends its arguments (with /cache)|s/^\( *\[\[ \"\$MODE\" != unit-tests-clang19 \]\] || depends_args+=(\)NO_QT=1)$/\1)/"
                "$mode gives depends its arguments (without /cache)|s/BASE_CACHE=\"\$SRC\/build\/docker-\$IMAGE\/\$cache_kind\"/BASE_CACHE=\"\$SRC\/build\/docker-\$IMAGE\/depends-built\"/"
                "$mode stops when the C++ compiler is not clang 19|s/^\( *\)\[\[ \"\$line\" =~ \$compiler_re \]\] || /\1[[ \"\$what\" == *C++* ]] || [[ \"\$line\" =~ \$compiler_re ]] || /")
    fi
    for plant in "${plants[@]}"; do
        want="smoke: $image: ${plant%%|*}" script="${plant#*|}"
        if ! plant_entrypoint "$dir" "$script"; then fail "planted ($want): the copy is unchanged"; continue; fi
        out=$(compiler_mode_checks "$image" "$tag" "$mode" "$dir") || true
        grep -qxF "FAIL  $want" <<< "$out" && pass "smoke: planted entrypoint.sh fails: $want" ||
            fail "smoke: planted entrypoint.sh fails: $want"
    done
}

# The whole argument list of depends in the existing modes: unit-tests (the
# Debian 13 image) with and without /cache, build (the Ubuntu 22.04 image)
# with /cache; JOBS=3. With <plant dir>, the entrypoint.sh in it runs in
# place of the image's.
# depends_args_checks <image> <tag> [<plant dir>]
depends_args_checks() {
    local image="$1" tag="$2" plant="${3:-}" d="$work/depends-stub" cache="$work/depends-cache" mode with got want
    local prefix="/src/build/docker-$1/depends"
    local -a opts=() mounts
    [[ -z "$plant" ]] || opts=(--entrypoint /plant/entrypoint.sh -v "$plant:/plant:ro")
    for mode in unit-tests compdb static-analysis build; do
        [[ $mode == build || $image == "$TEST_IMAGE" ]] || continue
        [[ $mode != build || $image == ubuntu.22.04 ]] || continue
        for with in "with /cache" "without /cache"; do
            [[ $mode != build || $with == "with /cache" ]] || continue
            make_configure_stub "$d" "$tag"
            [[ ! -e "$cache" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"
            mounts=(-v "$d:/src")
            [[ $with != "with /cache" ]] || { mkdir -p "$cache"; mounts+=(-v "$cache:/cache"); }
            docker run --rm ${opts[@]+"${opts[@]}"} "${mounts[@]}" -e JOBS=3 "$tag" "$mode" > "$work/out.txt" 2>&1 || true
            got=$(cat "$d/depends-args" 2>/dev/null) || got="depends did not run"
            case "$mode:$with" in
                "build:with /cache")
                    want=$(printf '%s\n' -j3 "BASE_CACHE=/cache/$image/depends-built" HOST=x86_64-pc-linux-gnu \
                        SOURCES_PATH=/cache/depends-sources) ;;
                "unit-tests:with /cache"|"compdb:with /cache"|"static-analysis:with /cache")
                    want=$(printf '%s\n' -j3 "BASE_CACHE=/cache/$image/depends-built-tests" "BUILD_ID_SALT=prefix:$prefix" \
                        HOST=x86_64-pc-linux-gnu "HOST_ID_SALT=prefix:$prefix" NO_QT=1 SOURCES_PATH=/cache/depends-sources \
                        "x86_64_linux_prefix=$prefix") ;;
                *)
                    want=$(printf '%s\n' -j3 "BASE_CACHE=/src/build/docker-$image/depends-built" "BUILD_ID_SALT=prefix:$prefix" \
                        HOST=x86_64-pc-linux-gnu "HOST_ID_SALT=prefix:$prefix" NO_QT=1 "x86_64_linux_prefix=$prefix") ;;
            esac
            [[ "$got" == "$want" ]] && pass "smoke: $image: $mode gives depends its arguments ($with)" ||
                { echo "  got: ${got//$'\n'/ }"; echo "  want: ${want//$'\n'/ }"; fail "smoke: $image: $mode gives depends its arguments ($with)"; }
        done
    done
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}" "/w/${cache##*/}"
}

# depends_args_plants <image> <tag>: an unchanged copy of entrypoint.sh in
# place of the image's passes depends_args_checks; planted copies, one
# change each, fail their check.
depends_args_plants() {
    local image="$1" tag="$2" dir="$work/entrypoint-plant" out plant want script
    local -a plants
    plant_entrypoint "$dir" "" || true
    out=$(depends_args_checks "$image" "$tag" "$dir") || true
    if [[ "$out" == *"PASS  "* ]] && ! grep -q '^FAIL' <<< "$out"; then
        pass "smoke: $image: an unchanged copy of entrypoint.sh passes every depends argument check"
    else
        sed -n 's/^FAIL  /  control run: /p' <<< "$out"
        fail "smoke: $image: an unchanged copy of entrypoint.sh passes every depends argument check"
    fi
    if [[ $image == ubuntu.22.04 ]]; then
        plants=("build gives depends its arguments (with /cache)|s/^\( *cache_kind=depends-built\)$/\1-release/")
    else
        plants=("unit-tests gives depends its arguments (with /cache)|s/^\( *depends_args+=(\)NO_QT=1 \(\"\${host_var}_prefix=\)/\1\2/"
                "unit-tests gives depends its arguments (without /cache)|s/^\( *\[\[ -d \"\$CACHE\" \]\] || depends_args+=(BASE_CACHE=\"\$SRC\/build\/docker-\$IMAGE\/depends-built\)\")$/\1-tests\")/")
    fi
    for plant in "${plants[@]}"; do
        want="smoke: $image: ${plant%%|*}" script="${plant#*|}"
        if ! plant_entrypoint "$dir" "$script"; then fail "planted ($want): the copy is unchanged"; continue; fi
        out=$(depends_args_checks "$image" "$tag" "$dir") || true
        grep -qxF "FAIL  $want" <<< "$out" && pass "smoke: planted entrypoint.sh fails: $want" ||
            fail "smoke: planted entrypoint.sh fails: $want"
    done
}

# werror_args <arguments> <depends prefix, a pattern> [<option>...]: true when
# configure's arguments hold --enable-werror, the prefix's include directory
# with -isystem and exactly these -Wno-error options.
werror_args() {
    local args="$1" include=" CPPFLAGS=-isystem$2/share/../include " stays
    shift 2
    stays=$(grep -oE -- '-Wno-error[^ ]*' <<< "$args" | tr '\n' ' ') || stays=""
    [[ " $args " == *" --enable-werror "* && " $args " == *$include* && "${stays% }" == "$*" ]]
}

# On a stub tree (make_configure_stub), configure gets --enable-werror,
# depends' include directory with -isystem and no -Wno-error but the one of the
# AddressSanitizer builds in the image's modes below (<mode>[:<SANITIZE>]; the
# whole argument list of the other modes is checked elsewhere). With <plant
# dir>, the entrypoint.sh in it runs in place of the image's.
# werror_checks <image> <tag> [<plant dir>]
werror_checks() {
    local image="$1" tag="$2" plant="${3:-}" d="$work/werror-stub" mode leg args want what
    local -a opts=(--security-opt seccomp=unconfined) modes=(build build-low-difficulty)
    [[ -z "$plant" ]] || opts+=(--entrypoint /plant/entrypoint.sh -v "$plant:/plant:ro")
    [[ "$image" != "$TEST_IMAGE" ]] || modes=(unit-tests no-wallet unit-tests-asan unit-tests-asan:address
        unit-tests-asan:undefined unit-tests-tsan fuzz-corpus functional-tests functional-tests-asan cov-unit cov-functional)
    for mode in "${modes[@]}"; do
        make_configure_stub "$d" "$tag"
        printf 'cov-unit:\ncov-functional:\n' > "$d/Makefile.am"
        leg=""; [[ $mode != *:* ]] || leg=${mode#*:}
        docker run --rm "${opts[@]}" -e SANITIZE="$leg" -v "$d:/src" "$tag" "${mode%%:*}" > "$work/out.txt" 2>&1 || true
        args=$(cat "$d/configure-args" 2>/dev/null) || args="configure did not run"
        case "$mode" in *-asan|*-asan:address) want=-Wno-error=maybe-uninitialized ;; *) want="" ;; esac
        what="smoke: $image: $mode configures with --enable-werror, depends' system headers and ${want:-no -Wno-error}"
        werror_args "$args" "/src/*" ${want:+"$want"} && pass "$what" ||
            { echo "  got: $args"; fail "$what"; }
    done
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}"
}

# werror_plant <image> <tag>: a copy of entrypoint.sh without --enable-werror
# fails every check of werror_checks, each on the arguments configure got.
werror_plant() {
    local dir="$work/entrypoint-plant" out what="smoke: $1: planted entrypoint.sh without --enable-werror fails every check"
    plant_entrypoint "$dir" '/^ *#/!s/--enable-werror//' || { fail "planted (werror): the copy is unchanged"; return; }
    out=$(werror_checks "$1" "$2" "$dir") || true
    [[ "$out" == *"FAIL  "* && "$out" != *"PASS  "* && "$out" != *"configure did not run"* ]] && pass "$what" || fail "$what"
}

# A stub source tree for the compiler modes: depends records its arguments
# (DEPENDS_RECORD) and writes the config.site of its prefix with CC and CXX
# from x86_64_linux_CC and x86_64_linux_CXX, as depends does ("site-cc=<cmd>"
# and "site-cxx=<cmd>" name another); autogen.sh is a no-op; configure
# records its arguments in /src/configure-args and leaves a Makefile with
# CC and CXX after ccache, from that config.site, and a src/Makefile whose
# rules (yacoind, yacoin-cli, test/test_bitcoin, qt/yacoin-qt) append their
# target to /src/make-goals and create it, but the one of "no-<name>";
# contrib/devtools/run-unit-suites.sh records its arguments in
# /src/suites-args and exits with <status>. /src/stub-bin/gcc14 and g++14
# print a gcc 14 version line.
# make_compiler_stub <dir> <tag> <status> [no-<name>] [site-cc=<cmd>] [site-cxx=<cmd>]
make_compiler_stub() {
    local d="$1" tag="$2" status="$3" opt no="" target
    # shellcheck disable=SC2016 # expanded by make
    local cc='$(x86_64_linux_CC)' cxx='$(x86_64_linux_CXX)'
    shift 3
    for opt; do
        case $opt in no-*) no=${opt#no-} ;; site-cc=*) cc=${opt#*=} ;; site-cxx=*) cxx=${opt#*=} ;; esac
    done
    make_configure_stub "$d" "$tag"
    # shellcheck disable=SC2016 # expanded by make
    printf '%s\n' 'all:' "$DEPENDS_RECORD" $'\t@mkdir -p $(x86_64_linux_prefix)/share' \
        $'\t@printf \'CC="%s"\\nCXX="%s"\\n\' \''"$cc"$'\' \''"$cxx"$'\' > $(x86_64_linux_prefix)/share/config.site' \
        > "$d/depends/Makefile"
    mkdir -p "$d/stub-bin"
    printf '#!/bin/sh\necho "gcc (Debian 14.2.0-19) 14.2.0"\n' > "$d/stub-bin/gcc14"
    printf '#!/bin/sh\necho "g++ (Debian 14.2.0-19) 14.2.0"\n' > "$d/stub-bin/g++14"
    printf '#!/bin/sh\nexit 1\n' > "$d/stub-bin/program"
    : > "$d/stub-Makefile"
    for target in yacoind yacoin-cli test/test_bitcoin qt/yacoin-qt; do
        printf '%s:\n\t@echo $@ >> /src/make-goals\n' "$target" >> "$d/stub-Makefile"
        [[ ${target##*/} == "$no" ]] || printf '\t@cp /src/stub-bin/program $@\n' >> "$d/stub-Makefile"
    done
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' '. "$CONFIG_SITE"' \
        'printf "CC = /usr/bin/ccache %s\nCXX = /usr/bin/ccache %s\n" "$CC" "$CXX" > Makefile' \
        'mkdir -p src/test src/qt' 'cp /src/stub-Makefile src/Makefile' > "$d/configure"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/suites-args' "exit $status" > "$d/contrib/devtools/run-unit-suites.sh"
    chmod +x "$d/configure" "$d/contrib/devtools/run-unit-suites.sh" "$d/stub-bin/gcc14" "$d/stub-bin/g++14" "$d/stub-bin/program"
}

# A stub source tree for warnings: depends only records its arguments
# (make_configure_stub), autogen.sh is a no-op, the tree's counter is copied in with <values> as its values file, and
# configure records its arguments in /src/configure-args and leaves a
# Makefile whose build records make's flags in /src/make-flags, prints one
# warning line (with "no-warning" none), leaves src/yacoind, src/yacoin-cli
# and src/test/test_bitcoin (with "no-binary" no test_bitcoin) and exits
# with <make status> (default 0); its src/Makefile compiles
# libyacoin_server_a-init.o with -Wall and -Wextra (with "no-wall" or
# "no-wextra" without that one).
# make_warnings_stub <dir> <tag> <values> [make status] [no-warning|no-binary|no-wall|no-wextra]
make_warnings_stub() {
    local d="$1" tag="$2" bins="src/yacoind src/yacoin-cli src/test/test_bitcoin" line flags="-Wall -Wextra"
    line=$'\t@echo "../../../../src/example.cpp:10:5: warning: unused variable \'x\' [-Wunused-variable]"'
    [[ "${5:-}" != no-warning ]] || line=$'\t@echo "nothing to report"'
    [[ "${5:-}" != no-binary ]] || bins="src/yacoind src/yacoin-cli"
    case "${5:-}" in no-wall) flags="-Walloca -Wextra" ;; no-wextra) flags="-Wall -Wextra-semi" ;; esac
    make_configure_stub "$d" "$tag"
    cp "$ROOT/contrib/devtools/warning-count.py" "$d/contrib/devtools/"
    printf '%s\n' "$3" > "$d/contrib/devtools/warning-counts.json"
    # shellcheck disable=SC2016 # expanded by make
    printf '%s\n' 'all:' $'\t@echo "$(MAKEFLAGS)" > /src/make-flags' "$line" $'\t@mkdir -p src/test' \
        $'\t@for f in '"$bins"$'; do : > $$f; chmod +x $$f; done' $'\t@exit '"${4:-0}" > "$d/stub.mk"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' 'cp /src/stub.mk Makefile' \
        'mkdir -p src; cp /src/stub-src.mk src/Makefile' > "$d/configure"
    printf 'libyacoin_server_a-init.o:\n\t@g++ %s -c -o $@ init.cpp\n' "$flags" > "$d/stub-src.mk"
    chmod +x "$d/configure"
}

# stub_steps <dir>: the steps the stub tree in <dir> recorded, on one line.
stub_steps() {
    local steps
    steps=$(cat "$1/steps" 2>/dev/null) || steps=""
    echo "${steps//$'\n'/ }"
}

# security_tests_stub <dir>: contrib/devtools/test/test_security_check.py in
# the stub tree <dir> appends "security-tests" to /src/steps, writes
# SECURITY_CHECK_TESTS_REQUIRE and its arguments to /src/security-tests-args
# and, when MACOS_SDK is set, "MACOS_SDK=<dir> usr/include=<yes|no>" to
# /src/security-tests-sdk, and exits with STUB_TESTS_STATUS (default 0).
security_tests_stub() {
    mkdir -p "$1/contrib/devtools/test"
    cat > "$1/contrib/devtools/test/test_security_check.py" <<'EOF'
import os
import sys
with open("/src/steps", "a") as f:
    f.write("security-tests\n")
with open("/src/security-tests-args", "w") as f:
    f.write(" ".join([os.environ.get("SECURITY_CHECK_TESTS_REQUIRE", "")] + sys.argv[1:]) + "\n")
sdk = os.environ.get("MACOS_SDK")
if sdk is not None:
    with open("/src/security-tests-sdk", "w") as f:
        f.write("MACOS_SDK=%s usr/include=%s\n" % (sdk, "yes" if os.path.isdir(os.path.join(sdk, "usr", "include")) else "no"))
sys.exit(int(os.environ.get("STUB_TESTS_STATUS", "0")))
EOF
}

# windows_mode_checks <tag>: the Windows image's build on a stub tree
# (make_unit_stub) runs make, the PE cases of the security check's tests,
# "make -C src check-security" and make install, in that order, and stops
# when the tests or the check fail.
windows_mode_checks() {
    local tag="$1" stub="$work/windows-stub" status steps args
    make_unit_stub "$stub" "$tag" 0
    docker run --rm -v "$stub:/src" "$tag" > "$work/out.txt" 2>&1 && status=0 || status=$?
    steps=$(stub_steps "$stub")
    if [[ $status == 0 && "$steps" == "all security-tests check-security install" ]]; then
        pass "smoke: windows: runs: $steps"
    else
        tail -n 5 "$work/out.txt"; fail "smoke: windows: (exit status $status) runs: $steps"
    fi
    args=$(cat "$stub/configure-args" 2>/dev/null) || args="configure did not run"
    if werror_args "$args" /src/depends/x86_64-w64-mingw32; then pass "smoke: windows: configure gets the arguments of warnings as errors"
    else fail "smoke: windows: configure gets the arguments of warnings as errors: $args"; fi
    args=$(cat "$stub/security-tests-args" 2>/dev/null) || args="the tests did not run"
    if [[ "$args" == "PE -v PeTests" ]]; then pass "smoke: windows: runs the security check's tests: $args"
    else fail "smoke: windows: runs the security check's tests: $args (want PE -v PeTests)"; fi
    make_unit_stub "$stub" "$tag" 0
    expect_status 7 "smoke: windows: fails when the security check's tests fail" \
        docker run --rm -e STUB_TESTS_STATUS=7 -v "$stub:/src" "$tag"
    steps=$(stub_steps "$stub")
    [[ "$steps" == "all security-tests" ]] || fail "smoke: windows: with failing security check tests runs: $steps"
    make_unit_stub "$stub" "$tag" 0 0 0 5
    expect_status 2 "smoke: windows: fails when the security check fails" docker run --rm -v "$stub:/src" "$tag"
    steps=$(stub_steps "$stub")
    [[ "$steps" == "all security-tests check-security" ]] || fail "smoke: windows: with a failing security check runs: $steps"
    docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${stub##*/}"
}

# A stub source tree for the macOS modes: depends/Makefile records the HOST
# and NO_QT it gets in /src/depends-args and writes a config.site naming the
# host and the link flags given here into depends/<HOST>/share/; configure
# records its arguments in /src/configure-args and CONFIG_SITE in
# /src/configure-site and writes a Makefile whose install target links a
# one-line C program for that host against the SDK, with those flags, as
# each program the arguments ask for (yacoin-qt unless --without-gui) into
# $(DESTDIR)/bin. For aarch64-apple-darwin with STUB_CHANGE_BYTE=1 in the
# environment, the install then changes the byte at offset 8192 of
# yacoin-cli, a zero padding byte of its __TEXT segment, and fails when
# that byte is not zero or not below the offset of the signature
# (LC_CODE_SIGNATURE's dataoff, which the code limit equals). make and make
# install append "all" and "install" to /src/steps, "make -C src
# check-security" appends "check-security OTOOL=<OTOOL>" and exits with
# STUB_SECURITY_STATUS (default 0), and the security check's tests are the
# stub of security_tests_stub. The tree gets the tree's
# contrib/devtools/adhoc-signature-check.py when it has one.
# make_macos_stub <dir> <tag> [<link flags>]
make_macos_stub() {
    local d="$1" tag="$2" flags="${3:-}"
    # Written as root by the previous run.
    [[ ! -e "$d" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}"
    mkdir -p "$d/depends" "$d/contrib/devtools"
    [[ ! -f "$ROOT/contrib/devtools/adhoc-signature-check.py" ]] ||
        cp "$ROOT/contrib/devtools/adhoc-signature-check.py" "$d/contrib/devtools/"
    security_tests_stub "$d"
    # shellcheck disable=SC2016 # expanded by make
    printf '%s\n' 'all:' $'\t@echo "HOST=$(HOST) NO_QT=$(NO_QT)" > /src/depends-args' $'\t@mkdir -p $(HOST)/share' \
        $'\t@echo "stub_host=$(HOST)" > $(HOST)/share/config.site' \
        $'\t@echo "stub_ldflags=\''"$flags"$'\'" >> $(HOST)/share/config.site' > "$d/depends/Makefile"
    printf '#!/bin/sh\nexit 0\n' > "$d/autogen.sh"
    cat > "$d/configure" <<'EOF'
#!/bin/sh
echo "$@" > /src/configure-args
echo "$CONFIG_SITE" > /src/configure-site
. "$CONFIG_SITE"
bins="yacoind yacoin-cli test_bitcoin"
case " $* " in *" --without-gui "*) ;; *) bins="$bins yacoin-qt" ;; esac
sdk=$(echo /opt/macos-sdk/*/)
mkdir -p src
printf 'check-security:\n\t@echo "check-security OTOOL=$(OTOOL)" >> /src/steps\n\t@exit $${STUB_SECURITY_STATUS:-0}\n' > src/Makefile
{
    printf 'all:\n\t@echo all >> /src/steps\n\ninstall:\n\t@echo install >> /src/steps\n\tmkdir -p $(DESTDIR)/bin\n\techo "int main(void) { return 0; }" > stub.c\n'
    for b in $bins; do
        printf '\tclang --target=%s -mmacosx-version-min=11.0 -isysroot%s -nostdlibinc -iwithsysroot/usr/include -mlinker-version=711 %s stub.c -o $(DESTDIR)/bin/%s\n' \
            "$stub_host" "$sdk" "$stub_ldflags" "$b"
    done
    case "$stub_host" in
        aarch64-*)
            dataoff='$$(llvm-otool -l $$f | sed -n "/cmd LC_CODE_SIGNATURE/,/dataoff/s/^ *dataoff //p")'
            printf '\tset -e; f=$(DESTDIR)/bin/yacoin-cli; if [ "$$STUB_CHANGE_BYTE" = 1 ]; then \\\n'
            printf '\t  test "$$(od -An -tx1 -j 8192 -N 1 $$f)" = " 00" && test "%s" -gt 8192 || \\\n' "$dataoff"
            printf '\t    { echo "stub: no zero byte below the signature at offset 8192 of $$f" >&2; exit 1; }; \\\n'
            printf '\t  printf "\\132" | dd of=$$f bs=1 seek=8192 conv=notrunc status=none; fi\n' ;;
    esac
} > Makefile
EOF
    chmod +x "$d/autogen.sh" "$d/configure"
}

# macos_depends_copy <dir>: a copy of the tree's depends/ in <dir>/depends
# (the files git tracks or does not ignore, as step_depends copies them).
macos_depends_copy() {
    rm -rf "$1"; mkdir -p "$1"
    (cd "$ROOT" && git ls-files -co --exclude-standard -- depends) | tar -C "$ROOT" -cf - -T - | tar -C "$1" -xf -
}

# macos_stub_flags <tag> <depends dir> <host>: the link flags the depends
# tree in <depends dir> writes into the host's config.site (the LDFLAGS
# expression of depends/Makefile), evaluated in the image. NO_QT=1 leaves
# Qt's packages out of the evaluation; the flags do not depend on it.
macos_stub_flags() {
    # shellcheck disable=SC2016 # expanded by make
    docker run --rm --network none -u "$(id -u):$(id -g)" -v "$2:/d:ro" --entrypoint make "$1" \
        -s --no-print-directory -C /d HOST="$3" NO_QT=1 \
        --eval 'stub-flags: ; @echo $(strip $(host_LDFLAGS) $(host_$(release_type)_LDFLAGS))' stub-flags
}

# macos_block <log> <program>: the lines the macOS entrypoint prints for the
# program after the install, from its "<program>:" line to the next program
# or section.
macos_block() {
    awk -v head="$2:" '$0 == head { on = 1; next } on && (/^[A-Za-z0-9_-]+:$/ || /^== /) { exit } on' "$1"
}

# macos_signature_lines <log>: the lines after "== Ad-hoc signatures ==" up
# to the next section.
macos_signature_lines() {
    awk '$0 == "== Ad-hoc signatures ==" { on = 1; next } on && /^== / { exit } on' "$1"
}

# macos_mode_checks <tag> [<dir>] [<depends dir>]: the macOS image's modes on
# a stub tree, with the image's entrypoint or the entrypoint.macos.sh in
# <dir> in its place, and the stub's link flags from the depends tree in
# <depends dir> (default: the copy of the tree's depends/ that step_smoke
# makes). The containers also get the options of the array macos_env, when
# it is set. The SDK file is downloaded once into a cache of its own.
macos_mode_checks() {
    local tag="$1" plant="${2:-}" deps="${3:-$work/macos-depends/depends}" d="$work/macos-stub"
    local cache="$work/macos-stub-cache" st mode what host noqt gui arch b block ok args site list flags got
    local sig="yacoind: Signature=adhoc, yacoin-cli: Signature=adhoc, test_bitcoin: Signature=adhoc"
    local -a opts=() bins
    [[ -z "$plant" ]] || opts=(--entrypoint /plant/entrypoint.macos.sh -v "$plant:/plant:ro")
    opts+=(${macos_env[@]+"${macos_env[@]}"})
    mkdir -p "$cache"
    make_macos_stub "$d" "$tag"
    st=0
    docker run --rm "${opts[@]}" -v "$d:/src" -v "$cache:/cache" "$tag" nosucharch \
        > "$work/macos-out.txt" 2> "$work/macos-err.txt" || st=$?
    if [[ $st == 2 ]] && grep -qxF "unknown mode 'nosucharch' (build, build-arm64)" "$work/macos-err.txt" &&
        ! grep -qE '^(Downloading |== Building)' "$work/macos-out.txt" "$work/macos-err.txt"; then
        pass "smoke: macos: an unknown mode is refused before anything runs"
    else
        cat "$work/macos-out.txt" "$work/macos-err.txt" | tail -n 5
        fail "smoke: macos: an unknown mode is refused before anything runs"
    fi
    st=0
    docker run --rm "${opts[@]}" -v "$d:/src" -v "$cache:/cache" "$tag" build build-arm64 > "$work/macos-out.txt" 2>&1 || st=$?
    [[ $st == 2 ]] && pass "smoke: macos: two modes are refused" || { echo "  exit status $st"; fail "smoke: macos: two modes are refused"; }
    for mode in build-arm64 build; do
        if [[ $mode == build-arm64 ]]; then
            what=build-arm64 host=aarch64-apple-darwin noqt=1 gui=" --without-gui " arch=arm64 bins=(yacoind yacoin-cli test_bitcoin)
        else
            what="no mode" host=x86_64-apple-darwin15 noqt="" gui="" arch=x86_64 bins=(yacoind yacoin-cli yacoin-qt test_bitcoin)
        fi
        rm -f "$work/macos-$mode.log"
        flags=$(macos_stub_flags "$tag" "$deps" "$host" 2> "$work/macos-flags.err") || flags=""
        if [[ " $flags " == *" -fuse-ld=lld "* ]]; then
            pass "smoke: macos: $what: the stub's link flags come from depends"
        else
            tail -n 3 "$work/macos-flags.err"
            fail "smoke: macos: $what: the stub's link flags come from depends"
            continue
        fi
        make_macos_stub "$d" "$tag" "$flags"
        st=0
        # The build mode is run without an argument, as CI runs it.
        if [[ $mode == build ]]; then
            docker run --rm "${opts[@]}" -v "$d:/src" -v "$cache:/cache" "$tag" > "$work/macos-$mode.log" 2>&1 || st=$?
        else
            docker run --rm "${opts[@]}" -v "$d:/src" -v "$cache:/cache" "$tag" "$mode" > "$work/macos-$mode.log" 2>&1 || st=$?
        fi
        [[ $st == 0 ]] && pass "smoke: macos: $what: exits 0" ||
            { tail -n 5 "$work/macos-$mode.log"; echo "  exit status $st"; fail "smoke: macos: $what: exits 0"; }
        args=$(cat "$d/depends-args" 2>/dev/null) || args="depends did not run"
        [[ " $args " == *" HOST=$host "* ]] && pass "smoke: macos: $what: depends gets HOST=$host" ||
            { echo "  $args"; fail "smoke: macos: $what: depends gets HOST=$host"; }
        if [[ -n $noqt ]]; then
            [[ " $args " == *" NO_QT=1 "* ]] && pass "smoke: macos: $what: depends gets NO_QT=1" ||
                { echo "  $args"; fail "smoke: macos: $what: depends gets NO_QT=1"; }
        else
            [[ " $args " == *" NO_QT= "* ]] && pass "smoke: macos: $what: depends gets no NO_QT" ||
                { echo "  $args"; fail "smoke: macos: $what: depends gets no NO_QT"; }
        fi
        args=$(cat "$d/configure-args" 2>/dev/null) || args="configure did not run"
        werror_args "$args" "/src/depends/$host" -Wno-error=deprecated-declarations -Wno-error=unused-command-line-argument &&
            pass "smoke: macos: $what: configure gets the arguments of warnings as errors" ||
            { echo "  $args"; fail "smoke: macos: $what: configure gets the arguments of warnings as errors"; }
        if [[ -n $gui ]]; then
            [[ " $args " == *"$gui"* ]] && pass "smoke: macos: $what: configure gets --without-gui" ||
                { echo "  $args"; fail "smoke: macos: $what: configure gets --without-gui"; }
        else
            [[ " $args " != *" --without-gui "* && "$args" != "configure did not run" ]] &&
                pass "smoke: macos: $what: configure gets no --without-gui" ||
                { echo "  $args"; fail "smoke: macos: $what: configure gets no --without-gui"; }
        fi
        site=$(cat "$d/configure-site" 2>/dev/null) || site="configure did not run"
        [[ "$site" == "/src/depends/$host/share/config.site" ]] &&
            pass "smoke: macos: $what: configure reads the config.site of depends/$host" ||
            { echo "  $site"; fail "smoke: macos: $what: configure reads the config.site of depends/$host"; }
        got=$(stub_steps "$d")
        [[ "$got" == "all security-tests check-security OTOOL=llvm-otool install" ]] &&
            pass "smoke: macos: $what: runs make, the security check's tests, check-security with OTOOL=llvm-otool, make install" ||
            { echo "  $got"; fail "smoke: macos: $what: runs make, the security check's tests, check-security with OTOOL=llvm-otool, make install"; }
        args=$(cat "$d/security-tests-args" 2>/dev/null) || args="the tests did not run"
        got=$(cat "$d/security-tests-sdk" 2>/dev/null) || got="no MACOS_SDK"
        got="$args $got"
        [[ "$got" =~ ^"MACHO -v MachoTests MACOS_SDK=/opt/macos-sdk/"[^\ /]+" usr/include=yes"$ ]] &&
            pass "smoke: macos: $what: runs the Mach-O cases of the security check's tests with the SDK" ||
            { echo "  $got"; fail "smoke: macos: $what: runs the Mach-O cases of the security check's tests with the SDK"; }
        ok=1
        for b in "${bins[@]}"; do
            block=$(macos_block "$work/macos-$mode.log" "$b")
            grep -qxF "  file: Mach-O 64-bit $arch executable" <<< "$block" && grep -qxF "  archs: $arch" <<< "$block" &&
                grep -qE '^ *platform 1$' <<< "$block" && grep -qE '^ *minos 11\.0$' <<< "$block" &&
                grep -qE '^ *sdk 14\.0$' <<< "$block" || { echo "  $b: $block"; ok=0; }
        done
        list=$(IFS=,; echo "${bins[*]}")
        [[ $ok == 1 ]] && pass "smoke: macos: $what: prints $list as Mach-O 64-bit $arch executables for macOS 11.0, SDK 14.0" ||
            fail "smoke: macos: $what: prints $list as Mach-O 64-bit $arch executables for macOS 11.0, SDK 14.0"
        if [[ $mode == build-arm64 ]]; then
            grep -qx 'yacoin-qt:' "$work/macos-$mode.log" && fail "smoke: macos: build-arm64: prints no yacoin-qt" ||
                pass "smoke: macos: build-arm64: prints no yacoin-qt"
            # Exactly one line per program after the section line.
            got=$(macos_signature_lines "$work/macos-$mode.log")
            [[ "$got" == $'yacoind: Signature=adhoc\nyacoin-cli: Signature=adhoc\ntest_bitcoin: Signature=adhoc' ]] &&
                pass "smoke: macos: build-arm64: prints $sig" ||
                { sed 's/^/  /' <<< "$got"; fail "smoke: macos: build-arm64: prints $sig"; }
        elif grep -qxF '== Ad-hoc signatures ==' "$work/macos-$mode.log" ||
            grep -qE '^[A-Za-z0-9_-]+: (Signature=adhoc|no ad-hoc signature)$' "$work/macos-$mode.log"; then
            fail "smoke: macos: no mode: prints no ad-hoc signature section"
        else
            pass "smoke: macos: no mode: prints no ad-hoc signature section"
        fi
    done
}

# plant_macos <tag> <check> <sed script>: a copy of entrypoint.macos.sh with the
# script applied, run in the image in place of its entrypoint, must fail
# <check>.
plant_macos() {
    local tag="$1" want="$2" dir="$work/macos-plant" out
    rm -rf "$dir"; mkdir -p "$dir"
    sed -e "$3" "$HERE/entrypoint.macos.sh" > "$dir/entrypoint.macos.sh"
    chmod +x "$dir/entrypoint.macos.sh"
    if cmp -s "$HERE/entrypoint.macos.sh" "$dir/entrypoint.macos.sh"; then fail "planted ($want): the copy is unchanged"; return; fi
    out=$(macos_mode_checks "$tag" "$dir") || true
    if grep -qxF "FAIL  $want" <<< "$out"; then pass "smoke: planted entrypoint.macos.sh fails: $want"
    else fail "smoke: planted entrypoint.macos.sh fails: $want"; fi
}

# plant_macos_darwin_mk <tag> <check> <sed script> [<line>...]: with the
# stub's link flags taken from a copy of the tree's depends/ whose
# hosts/darwin.mk has the script applied, the macOS modes must fail <check>,
# and the build-arm64 log must hold each <line>.
plant_macos_darwin_mk() {
    local tag="$1" want="$2" script="$3" dir="$work/macos-plant-depends" out line ok=1
    shift 3
    macos_depends_copy "$dir"
    sed -i -e "$script" "$dir/depends/hosts/darwin.mk"
    if cmp -s "$ROOT/depends/hosts/darwin.mk" "$dir/depends/hosts/darwin.mk"; then
        fail "planted ($want): the darwin.mk copy is unchanged"; return
    fi
    out=$(macos_mode_checks "$tag" "" "$dir/depends") || true
    grep -qxF "FAIL  $want" <<< "$out" || ok=0
    for line; do grep -qxF "$line" "$work/macos-build-arm64.log" 2>/dev/null || { echo "  no line: $line"; ok=0; }; done
    [[ $ok == 1 ]] && pass "smoke: planted darwin.mk fails: $want" || fail "smoke: planted darwin.mk fails: $want"
}

# plant_macos_byte <tag> <check> [<line>...]: with one byte of the stub's
# arm64 yacoin-cli changed after the link (STUB_CHANGE_BYTE=1), the macOS
# modes must fail <check>, and the build-arm64 log must hold each <line>.
plant_macos_byte() {
    local tag="$1" want="$2" out line ok=1
    local -a macos_env=(-e STUB_CHANGE_BYTE=1)
    shift 2
    out=$(macos_mode_checks "$tag") || true
    grep -qxF "FAIL  $want" <<< "$out" || ok=0
    for line; do grep -qxF "$line" "$work/macos-build-arm64.log" 2>/dev/null || { echo "  no line: $line"; ok=0; }; done
    [[ $ok == 1 ]] && pass "smoke: one byte of yacoin-cli changed after the link fails: $want" ||
        fail "smoke: one byte of yacoin-cli changed after the link fails: $want"
}

# plant_macos_failure <tag> <check> <steps> <docker option>...: with the
# options (STUB_TESTS_STATUS or STUB_SECURITY_STATUS) the macOS modes must
# fail <check>, the build mode's stub must have run exactly <steps>, and its
# log must hold no line after them.
plant_macos_failure() {
    local tag="$1" want="$2" steps="$3" out got ok=1
    local -a macos_env=("${@:4}")
    out=$(macos_mode_checks "$tag") || true
    grep -qxF "FAIL  $want" <<< "$out" || ok=0
    got=$(stub_steps "$work/macos-stub")
    [[ "$got" == "$steps" ]] || { echo "  steps: $got"; ok=0; }
    if grep -qxF '== Architectures and version load commands ==' "$work/macos-build.log"; then
        echo "  the build mode went on after the failure"; ok=0
    fi
    [[ $ok == 1 ]] && pass "smoke: macos: ${macos_env[*]} fails: $want, after: $steps" ||
        fail "smoke: macos: ${macos_env[*]} fails: $want, after: $steps"
}

# image_tools <tag> <tool>...: each tool is a command in the image.
image_tools() {
    # shellcheck disable=SC2016 # expanded inside the container
    docker run --rm --entrypoint bash "$1" -c 'set -e; for t in "$@"; do command -v "$t"; done' tools "${@:2}"
}

# macos_plants <tag>: an unchanged copy of entrypoint.macos.sh, run in the
# image in place of its entrypoint, and an unchanged copy of depends/, which
# the stub's link flags are taken from, pass every check; then planted
# copies, one change each.
macos_plants() {
    local tag="$1" a="smoke: macos: build-arm64" dir="$work/macos-plant" out others
    local sig="yacoind: Signature=adhoc, yacoin-cli: Signature=adhoc, test_bitcoin: Signature=adhoc"
    local unsigned='/^ifeq (\$(host_arch),aarch64)$/,/^else$/s/-Wl,-adhoc_codesign/-Wl,-no_adhoc_codesign/'
    rm -rf "$dir"; mkdir -p "$dir"
    cp "$HERE/entrypoint.macos.sh" "$dir/"; chmod +x "$dir/entrypoint.macos.sh"
    out=$(macos_mode_checks "$tag" "$dir") || true
    if [[ "$out" == *"PASS  "* ]] && ! grep -q '^FAIL' <<< "$out"; then
        pass "smoke: an unchanged copy of entrypoint.macos.sh in place of the image's entrypoint passes every check"
    else
        sed -n 's/^FAIL  /  control run: /p' <<< "$out"
        fail "smoke: an unchanged copy of entrypoint.macos.sh in place of the image's entrypoint passes every check"
    fi
    macos_depends_copy "$work/macos-plant-depends"
    out=$(macos_mode_checks "$tag" "" "$work/macos-plant-depends/depends") || true
    if [[ "$out" == *"PASS  "* ]] && ! grep -q '^FAIL' <<< "$out"; then
        pass "smoke: an unchanged copy of depends/ for the stub's link flags passes every check"
    else
        sed -n 's/^FAIL  /  control run: /p' <<< "$out"
        fail "smoke: an unchanged copy of depends/ for the stub's link flags passes every check"
    fi
    plant_macos "$tag" "$a: depends gets NO_QT=1" 's/depends_mode=(NO_QT=1)/depends_mode=()/'
    plant_macos "$tag" "$a: configure gets the arguments of warnings as errors" 's/ --enable-werror//'
    plant_macos "$tag" "$a: configure gets --without-gui" 's/configure_mode=(--without-gui)/configure_mode=()/'
    plant_macos "$tag" "$a: depends gets HOST=aarch64-apple-darwin" \
        '/^ *build-arm64)/s/HOST_TRIPLET=aarch64-apple-darwin/HOST_TRIPLET=x86_64-apple-darwin15/'
    plant_macos "$tag" "$a: configure reads the config.site of depends/aarch64-apple-darwin" \
        '/^ *build-arm64)/s/HOST_TRIPLET=aarch64-apple-darwin/HOST_TRIPLET=x86_64-apple-darwin15/'
    plant_macos "$tag" "$a: prints no yacoin-qt" \
        '/^ *build-arm64)/s/programs=(yacoind yacoin-cli test_bitcoin)/programs=(yacoind yacoin-cli yacoin-qt test_bitcoin)/'
    plant_macos "$tag" "$a: prints yacoind,yacoin-cli,test_bitcoin as Mach-O 64-bit arm64 executables for macOS 11.0, SDK 14.0" \
        '/^ *echo "  \(file\|archs\): /d'
    plant_macos "$tag" "smoke: macos: an unknown mode is refused before anything runs" "/^ *\*) echo \"unknown mode /d"
    plant_macos "$tag" "$a: prints $sig" '/adhoc-signature-check\.py/d'
    plant_macos "$tag" "smoke: macos: no mode: prints no ad-hoc signature section" '/^ *build)/s/signed=0/signed=1/'
    plant_macos "$tag" "smoke: macos: no mode: exits 0" '/^ *build)/s/signed=0/signed=1/'
    local order="$a: runs make, the security check's tests, check-security with OTOOL=llvm-otool, make install"
    plant_macos "$tag" "$order" '/make -C src check-security/d'
    plant_macos "$tag" "$order" 's/ OTOOL=llvm-otool$//'
    plant_macos "$tag" "$order" '/test_security_check\.py/d'
    plant_macos "$tag" "$a: runs the Mach-O cases of the security check's tests with the SDK" 's/SECURITY_CHECK_TESTS_REQUIRE=MACHO/SECURITY_CHECK_TESTS_REQUIRE=/'
    plant_macos "$tag" "$a: runs the Mach-O cases of the security check's tests with the SDK" 's/MACOS_SDK="[^"]*"/MACOS_SDK=/'
    plant_macos_failure "$tag" "smoke: macos: no mode: exits 0" "all security-tests" -e STUB_TESTS_STATUS=7
    plant_macos_failure "$tag" "smoke: macos: no mode: exits 0" "all security-tests check-security OTOOL=llvm-otool" \
        -e STUB_SECURITY_STATUS=5
    plant_macos_darwin_mk "$tag" "$a: prints $sig" "$unsigned" "yacoind: no ad-hoc signature"
    plant_macos_darwin_mk "$tag" "$a: exits 0" "$unsigned" "yacoind: no ad-hoc signature"
    plant_macos_byte "$tag" "$a: prints $sig" "yacoin-cli: no ad-hoc signature" "yacoind: Signature=adhoc"
    plant_macos_byte "$tag" "$a: exits 0" "yacoin-cli: no ad-hoc signature" "yacoind: Signature=adhoc"
    # A darwin.mk the flags cannot be evaluated from fails the stub's own
    # check, and no check of the modes.
    macos_depends_copy "$work/macos-plant-depends"
    echo '$(error planted)' >> "$work/macos-plant-depends/depends/hosts/darwin.mk"
    out=$(macos_mode_checks "$tag" "" "$work/macos-plant-depends/depends") || true
    others=$(grep '^FAIL' <<< "$out" | grep -v ": the stub's link flags come from depends$") || others=""
    if grep -qxF "FAIL  $a: the stub's link flags come from depends" <<< "$out" && [[ -z "$others" ]]; then
        pass "smoke: planted darwin.mk fails only: $a: the stub's link flags come from depends"
    else
        sed 's/^/  /' <<< "$others"
        fail "smoke: planted darwin.mk fails only: $a: the stub's link flags come from depends"
    fi
}

# The recipe line of the stub depends/Makefile: writes make's -j option and
# every variable set on its command line, one "NAME=value" per line sorted by
# name, to /src/depends-args.
# shellcheck disable=SC2016 # expanded by make
DEPENDS_RECORD=$'\t@printf \'%s\\n\' $(filter -j%,$(MAKEFLAGS)) $(foreach v,$(sort $(.VARIABLES)),$(if $(filter command line,$(origin $(v))),\'$(v)=$(value $(v))\')) > /src/depends-args'

# A stub source tree for compdb: depends records its arguments
# (DEPENDS_RECORD) and compiles /src/dep.cpp, autogen.sh is a no-op,
# configure records its arguments in /src/configure-args and its directory
# in /src/configure-dir, compiles /src/conftest.cpp and leaves a Makefile
# whose default target compiles /src/stub.cpp with $(CXX), "ccache g++",
# and then exits with <make status>; with "nothing" it compiles nothing.
# make_compdb_stub <dir> <tag> <make status> [nothing]
make_compdb_stub() {
    local d="$1" tag="$2" recipe f
    make_configure_stub "$d" "$tag"
    for f in dep conftest stub; do printf 'int f() { return 1; }\n' > "$d/$f.cpp"; done
    printf 'all:\n%s\n\t@g++ -c -o /tmp/dep.o /src/dep.cpp\n' "$DEPENDS_RECORD" > "$d/depends/Makefile"
    # shellcheck disable=SC2016 # expanded by make
    recipe=$'\t$(CXX) -c -o stub.o /src/stub.cpp\n\t@exit '"$3"
    [[ "${4:-}" != nothing ]] || recipe=$'\t@true'
    printf 'CXX = ccache g++\nall:\n%s\n' "$recipe" > "$d/stub.mk"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' 'pwd > /src/configure-dir' \
        'g++ -c -o /tmp/conftest.o /src/conftest.cpp' 'cp /src/stub.mk Makefile' > "$d/configure"
    chmod +x "$d/configure"
}

# A stub source tree for static-analysis: make_configure_stub's, with the
# tree's .clang-tidy, contrib/devtools/static-analysis.py and
# contrib/devtools/cppcheck-boost.cfg; configure records its arguments and
# directory and leaves a Makefile whose default target compiles
# /src/src/stub.cpp (one finding of readability-redundant-string-init and
# one of noExplicitConstructor), the same file as /src/src/leveldb/stub.cpp
# and the assembly file /src/src/stub.S (its body preprocessed away), then
# exits with <make status>.
# make_analysis_stub <dir> <tag> <make status>
make_analysis_stub() {
    local d="$1" tag="$2"
    make_configure_stub "$d" "$tag"
    mkdir -p "$d/src/leveldb"
    cp "$ROOT/.clang-tidy" "$d/.clang-tidy"
    cp "$ROOT/contrib/devtools/static-analysis.py" "$ROOT/contrib/devtools/cppcheck-boost.cfg" "$d/contrib/devtools/"
    printf '%s\n' '#include <string>' '' 'struct Sample {' '    Sample(int value) : m_value(value) {}' \
        '    int Value() const { return m_value; }' '    int m_value;' '};' '' 'std::string Name()' '{' \
        '    std::string zqxvwk = "";' '    return zqxvwk;' '}' > "$d/src/stub.cpp"
    cp "$d/src/stub.cpp" "$d/src/leveldb/stub.cpp"
    printf '#ifdef SAMPLE_ASM\n\t.text\n#endif\n' > "$d/src/stub.S"
    # shellcheck disable=SC2016 # expanded by make
    printf '%s\n' 'CXX = ccache g++' 'CC = ccache gcc' 'all:' $'\t$(CXX) -c -o stub.o /src/src/stub.cpp' \
        $'\t$(CXX) -c -o vendored.o /src/src/leveldb/stub.cpp' $'\t$(CC) -c -o stub-asm.o /src/src/stub.S' \
        $'\t@exit '"$3" > "$d/stub.mk"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' 'pwd > /src/configure-dir' 'cp /src/stub.mk Makefile' \
        > "$d/configure"
    chmod +x "$d/configure"
}

# A stub source tree for the release build modes: depends records its
# arguments (DEPENDS_RECORD) and does nothing else, autogen.sh is a no-op,
# configure records its arguments in /src/configure-args and fails.
make_configure_stub() {
    local d="$1" tag="$2"
    # Written as root by the previous run.
    [[ ! -e "$d" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${d##*/}"
    mkdir -p "$d/depends"
    printf 'all:\n%s\n' "$DEPENDS_RECORD" > "$d/depends/Makefile"
    printf '#!/bin/sh\nexit 0\n' > "$d/autogen.sh"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' 'exit 1' > "$d/configure"
    # The early checks of the unit test modes need the unit test runner, the
    # sanitizer modes their suppression files, unit-tests-asan its list of
    # test cases left out, functional-tests-asan its list of scripts left
    # out and a functional test runner with the options for the sanitizer
    # reports and the lists, the functional modes and build-low-difficulty
    # the regtest list and a runner with --chain, --exclude-file and
    # --include-file.
    mkdir -p "$d/contrib/devtools" "$d/test/sanitizer_suppressions" "$d/test/functional"
    printf '#!/bin/sh\nexit 1\n' > "$d/contrib/devtools/run-unit-suites.sh"
    # fuzz-corpus: its replay script and corpus.
    printf '#!/bin/sh\nexit 1\n' > "$d/contrib/devtools/run-fuzz-corpus.py"
    mkdir -p "$d/test/fuzz/corpus"
    printf '#!/bin/sh\n# --sanitizer-logs --exclude-file --chain --include-file\nexit 1\n' > "$d/test/functional/test_runner.py"
    : > "$d/test/sanitizer_suppressions/lsan"
    : > "$d/test/sanitizer_suppressions/tsan"
    : > "$d/test/sanitizer_suppressions/asan-excluded-cases"
    : > "$d/test/sanitizer_suppressions/asan-excluded-scripts"
    : > "$d/test/functional/regtest-excluded-scripts"
    # static-analysis: the clang-tidy checks, its count script and cppcheck's
    # macro definitions.
    : > "$d/.clang-tidy"
    : > "$d/contrib/devtools/static-analysis.py"
    : > "$d/contrib/devtools/cppcheck-boost.cfg"
    chmod +x "$d/autogen.sh" "$d/configure" "$d/contrib/devtools/run-unit-suites.sh" "$d/contrib/devtools/run-fuzz-corpus.py"
}

# A stub source tree for fuzz-corpus: depends only records its arguments
# (make_configure_stub); autogen.sh, configure and make are no-ops; configure records its arguments in /src/configure-args, the
# site file it gets in /src/configure-site and the clang++ on its PATH in
# /src/configure-cxx, and leaves src/test/fuzz/fuzz in the build directory
# (not with "no-binary"); contrib/devtools/run-fuzz-corpus.py records its
# arguments in /src/runner-args and the sanitizer options it gets in
# /src/runner-env, then exits with <status>.
# make_fuzz_stub <dir> <tag> <status> [no-binary]
make_fuzz_stub() {
    local d="$1" tag="$2" bin=""
    make_configure_stub "$d" "$tag"
    [[ "${4:-}" == no-binary ]] ||
        bin='printf "#!/bin/sh\nexit 1\n" > src/test/fuzz/fuzz; chmod +x src/test/fuzz/fuzz'
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' 'cat "$CONFIG_SITE" > /src/configure-site' \
        'command -v clang++ > /src/configure-cxx' 'mkdir -p src/test/fuzz' \
        'printf "test/fuzz/fuzz:\n" > src/Makefile' "$bin" > "$d/configure"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/runner-args' \
        'echo "ASAN_OPTIONS=${ASAN_OPTIONS:-} LSAN_OPTIONS=${LSAN_OPTIONS:-} UBSAN_OPTIONS=${UBSAN_OPTIONS:-} TSAN_OPTIONS=${TSAN_OPTIONS:-}" > /src/runner-env' \
        "exit $3" > "$d/contrib/devtools/run-fuzz-corpus.py"
    chmod +x "$d/configure"
}

# A stub source tree for the out-of-tree unit test modes (unit-tests,
# no-wallet, unit-tests-asan, unit-tests-tsan): depends only records its
# arguments (make_configure_stub), autogen.sh is a no-op. configure records its arguments in /src/configure-args and its
# personality in /src/configure-personality, writes the config.log of the
# build and of its two sub-configures (src/secp256k1, src/univalue) in
# configure's format ("configure:<n>: checking <check>", then
# "configure:<n>: result: <answer>") with the answers of a native build, and
# leaves a src/Makefile in the build directory. Each line of
# /src/stub-answers, if present, changes one log (fields separated by a tab):
# "answer <log> <check> <answer>", "missing-check <log> <check>" or
# "missing-log <log>", <log> relative to the build directory. Each rule of
# the Makefile (test/test_bitcoin, bench/bench_yacoin, yacoind, yacoin-cli)
# appends its target to /src/make-goals and creates it in src/ of the build
# directory, but test/test_bitcoin with "no-binary", bench/bench_yacoin with
# "no-binary" or "no-bench" and yacoind or yacoin-cli with "no-<name>"; the
# rule of test/test_bitcoin records make's personality in
# /src/make-personality. contrib/devtools/run-unit-suites.sh records its
# arguments in /src/suites-args, the sanitizer options it gets in
# /src/suites-env and its personality in /src/suites-personality, then exits
# with <status>. bench_yacoin records its arguments in /src/bench-args and
# exits with STUB_BENCH_STATUS (default 0). yacoind and yacoin-cli print a
# version line and two option groups, and test/functional/test_runner.py
# records its arguments in /src/runner-args and exits with
# STUB_RUNNER_STATUS (default 0).
# make_tests_stub <dir> <tag> <status> [no-binary|no-bench|no-yacoind|no-yacoin-cli]
make_tests_stub() {
    local d="$1" tag="$2" target name
    make_configure_stub "$d" "$tag"
    mkdir -p "$d/stub-bin"
    printf '#!/bin/sh\nexit 1\n' > "$d/stub-bin/test_bitcoin"
    printf '#!/bin/sh\necho "$@" > /src/bench-args\nexit ${STUB_BENCH_STATUS:-0}\n' > "$d/stub-bin/bench_yacoin"
    printf '#!/bin/sh\necho "Yacoin version stub"\nprintf "Options:\\nConnection options:\\n"\n' > "$d/stub-bin/node"
    chmod +x "$d/stub-bin/test_bitcoin" "$d/stub-bin/bench_yacoin" "$d/stub-bin/node"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' '# --sanitizer-logs --exclude-file --chain --include-file' 'echo "$@" > /src/runner-args' 'exit ${STUB_RUNNER_STATUS:-0}' > "$d/test/functional/test_runner.py"
    chmod +x "$d/test/functional/test_runner.py"
    # The Makefile configure leaves; make runs its recipes in src/ of the
    # build directory.
    : > "$d/stub-Makefile"
    for target in test/test_bitcoin bench/bench_yacoin yacoind yacoin-cli; do
        name=${target#*/}
        [[ $name != yacoind && $name != yacoin-cli ]] || name=node
        printf '%s:\n\t@echo $@ >> /src/make-goals\n' "$target" >> "$d/stub-Makefile"
        [[ $target != test/test_bitcoin ]] || printf '\t@cat /proc/self/personality > /src/make-personality\n' >> "$d/stub-Makefile"
        case "${4:-}:$target" in
            no-binary:test/test_bitcoin|no-binary:bench/bench_yacoin|no-bench:bench/bench_yacoin|no-yacoind:yacoind|no-yacoin-cli:yacoin-cli) ;;
            *) printf '\t@cp /src/stub-bin/%s $@\n' "$name" >> "$d/stub-Makefile" ;;
        esac
    done
    cat > "$d/configure" <<'EOF'
#!/bin/bash
echo "$@" > /src/configure-args
cat /proc/self/personality > /src/configure-personality
mkdir -p src/test src/bench src/secp256k1 src/univalue
cp /src/stub-Makefile src/Makefile
# The checks of each log in configure's order, with a native build's answers.
logs=(config.log src/secp256k1/config.log src/univalue/config.log)
checks=("config.log	whether we are cross compiling	no"
        "config.log	whether byte ordering is bigendian	no"
        "src/secp256k1/config.log	whether we are cross compiling	no"
        "src/secp256k1/config.log	native compiler: gcc	ok"
        "src/secp256k1/config.log	whether byte ordering is bigendian	no"
        "src/univalue/config.log	whether we are cross compiling	no")
declare -A answer=() skip=()
for c in "${checks[@]}"; do IFS=$'\t' read -r log check value <<< "$c"; answer["$log	$check"]=$value; done
if [[ -f /src/stub-answers ]]; then
    while IFS=$'\t' read -r kind log check value; do
        case $kind in
            answer) answer["$log	$check"]=$value ;;
            missing-check) skip["$log	$check"]=1 ;;
            missing-log) skip["$log"]=1 ;;
        esac
    done < /src/stub-answers
fi
n=100
for log in "${logs[@]}"; do
    [[ -z "${skip[$log]:-}" ]] || continue
    for c in "${checks[@]}"; do
        IFS=$'\t' read -r l check value <<< "$c"
        [[ $l == "$log" && -z "${skip[$log	$check]:-}" ]] || continue
        printf 'configure:%d: checking %s\nconfigure:%d: $? = 0\nconfigure:%d: result: %s\n' \
            $n "$check" $((n + 1)) $((n + 2)) "${answer[$log	$check]}" >> "$log"
        n=$((n + 10))
    done
done
EOF
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/suites-args' \
        'echo "ASAN_OPTIONS=${ASAN_OPTIONS:-} LSAN_OPTIONS=${LSAN_OPTIONS:-} UBSAN_OPTIONS=${UBSAN_OPTIONS:-} TSAN_OPTIONS=${TSAN_OPTIONS:-}" > /src/suites-env' \
        'cat /proc/self/personality > /src/suites-personality' \
        "exit $3" > "$d/contrib/devtools/run-unit-suites.sh"
    chmod +x "$d/configure"
}

# A stub source tree for the release build modes (build,
# build-low-difficulty) and the Windows image's build: depends only records
# its arguments (make_configure_stub), autogen.sh is a no-op, configure
# records its arguments in /src/configure-args, make, "make -C src
# check-symbols", "make -C src check-security" and make install append "all",
# "check-symbols", "check-security" and "install" to /src/steps (the checks
# then exit with <symbols status> and <security status>, default 0), the
# security check's tests are the stub of security_tests_stub,
# src/test/test_bitcoin exists, contrib/devtools/run-unit-suites.sh records
# its arguments in /src/suites-args and exits with <status>, and
# test/functional/test_runner.py records its arguments in /src/runner-args
# and exits with <runner status> (default 0).
# make_unit_stub <dir> <tag> <status> [runner status] [symbols status] [security status]
make_unit_stub() {
    local d="$1" tag="$2"
    make_configure_stub "$d" "$tag"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' \
        'printf "all:\n\t@echo all >> /src/steps\ninstall:\n\t@echo install >> /src/steps\n" > Makefile' \
        'printf "check-symbols:\n\t@echo check-symbols >> /src/steps\n\t@exit '"${5:-0}"'\n" > src/Makefile' \
        'printf "check-security:\n\t@echo check-security >> /src/steps\n\t@exit '"${6:-0}"'\n" >> src/Makefile' \
        > "$d/configure"
    security_tests_stub "$d"
    mkdir -p "$d/src/test"
    printf '#!/bin/sh\nexit 1\n' > "$d/src/test/test_bitcoin"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/suites-args' "exit $3" > "$d/contrib/devtools/run-unit-suites.sh"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' '# Takes --include-file.' 'echo "$@" > /src/runner-args' "exit ${4:-0}" \
        > "$d/test/functional/test_runner.py"
    chmod +x "$d/configure" "$d/src/test/test_bitcoin" "$d/contrib/devtools/run-unit-suites.sh" \
        "$d/test/functional/test_runner.py"
}

# A stub source tree for the functional modes: depends only records its
# arguments (make_configure_stub), autogen.sh and configure are no-ops, the
# build records the targets it was asked for in
# /src/make-goals (any other target fails), and test/functional/test_runner.py
# records its arguments in /src/runner-args and the sanitizer options it gets
# in /src/runner-env, writes <report> (if given) to a file of the directory
# its --sanitizer-logs option names, as a sanitizer runtime would (without the
# option, of <build directory>/sanitizer-logs, where the entrypoint looks for
# reports in functional-tests-asan), and exits with <status>.
# make_runner_stub <dir> <tag> <status> [report]
make_runner_stub() {
    local d="$1" tag="$2"
    make_configure_stub "$d" "$tag"
    # configure runs in the build directory and leaves a src/Makefile there.
    # shellcheck disable=SC2016 # expanded by the stub and make
    printf '%s\n' '#!/bin/sh' 'mkdir -p src' \
        'printf "yacoind yacoin-cli:\n\t@echo \$@ >> /src/make-goals\n" > src/Makefile' > "$d/configure"
    mkdir -p "$d/test/functional"
    # shellcheck disable=SC2016 # expanded by the stub
    printf '%s\n' '#!/bin/sh' '# Takes --sanitizer-logs, --exclude-file, --chain, --include-file and --shard.' 'echo "$@" > /src/runner-args' \
        'echo "ASAN_OPTIONS=${ASAN_OPTIONS:-} LSAN_OPTIONS=${LSAN_OPTIONS:-} UBSAN_OPTIONS=${UBSAN_OPTIONS:-} TSAN_OPTIONS=${TSAN_OPTIONS:-}" > /src/runner-env' \
        "report='${4:-}'" \
        'for a in "$@"; do case "$a" in --sanitizer-logs=*) dir="${a#*=}" ;; --tmpdirprefix=*) tmp="${a#*=}" ;; esac; done' \
        '[ -n "${dir:-}" ] || dir="${tmp%/test/tmp}/sanitizer-logs"' \
        'if [ -n "$report" ]; then mkdir -p "$dir" && echo "$report" > "$dir/a_script_1.yacoind.42"; fi' \
        "exit $3" > "$d/test/functional/test_runner.py"
    chmod +x "$d/configure" "$d/test/functional/test_runner.py"
}

# A stub source tree for cov-functional: depends only records its arguments
# (make_configure_stub), autogen.sh and configure are no-ops, Makefile.am has the target with FTEST_SHARD, and the configured
# build's "make cov-functional" records FTEST_SHARD and FTEST_JOBS in
# /src/make-vars.
# make_cov_stub <dir> <tag>
make_cov_stub() {
    local d="$1" tag="$2"
    make_configure_stub "$d" "$tag"
    printf 'FTEST_SHARD ?=\ncov-functional:\n' > "$d/Makefile.am"
    # shellcheck disable=SC2016 # expanded by the stub and make
    printf '%s\n' '#!/bin/sh' 'echo "$@" > /src/configure-args' \
        'printf "cov-functional:\n\t@echo FTEST_SHARD=\$(FTEST_SHARD) FTEST_JOBS=\$(FTEST_JOBS) > /src/make-vars\n" > Makefile' \
        > "$d/configure"
}

# A stub source tree: depends is a no-op and autogen.sh, the step after it and
# before the first compile, records whether the ccache config exists, which
# ccache is on PATH and which config file that ccache reads, then stops the
# run.
make_ccache_stub() {
    local d="$1"
    rm -rf "$d"; mkdir -p "$d/depends" "$d/contrib/devtools"
    printf 'all:\n\t@true\n' > "$d/depends/Makefile"
    # The unit-tests mode (Debian 13 image) checks for it before it starts.
    printf '#!/bin/sh\nexit 0\n' > "$d/contrib/devtools/run-unit-suites.sh"
    chmod +x "$d/contrib/devtools/run-unit-suites.sh"
    # shellcheck disable=SC2016 # expanded inside the container
    printf '%s\n' '#!/bin/bash' \
        'f="${CCACHE_CONFIGPATH:-${CCACHE_DIR:-$HOME/.ccache}/ccache.conf}"' \
        'if [ -f "$f" ]; then echo "present $f"; else echo "missing $f"; fi > /src/ccache-conf-state' \
        'c=$(command -v ccache) || c=none' \
        'r=""; [ "$c" = none ] || r=$(ccache -sv | sed -n -E "s/^ *(Primary config|Config file): +//p")' \
        'echo "ccache $c, reads ${r:-no config}" >> /src/ccache-conf-state' \
        'exit 1' > "$d/autogen.sh"
    chmod +x "$d/autogen.sh"
}

# The entrypoint creates an empty ccache config (the defaults) before anything
# runs ccache: some ccache 3 releases create it on first use, and parallel
# first compiles on an empty cache race for it ("ccache.conf: No such file or
# directory"). The image's ccache is /usr/bin/ccache and reads that file. The
# images run their default mode, the Debian 13 image (no release build mode)
# unit-tests, the Ubuntu 26.04 image unit-tests-gcc15 (its only mode).
step_ccache() {
    local image tag with_cache stub="$work/ccache-stub" cache="$work/ccache-cache" state conf ran=""
    local -a mode
    for image in "${images[@]}"; do
        runs_here ccache "$image" || continue
        if [[ "$image" == "$ARM64_IMAGE" ]]; then
            echo "SKIP  ccache: $image: its only mode, build-arm64, is not run in this step"
            continue
        fi
        tag="$LOCAL_REPO:$image" mode=() ran=$image
        [[ "$image" != "$TEST_IMAGE" ]] || mode=(unit-tests)
        [[ "$image" != "$GCC15_IMAGE" ]] || mode=(unit-tests-gcc15)
        [[ "$image" != "$CROSS_IMAGE" ]] || mode=(build-arm64-cross)
        for with_cache in yes no; do
            make_ccache_stub "$stub"
            local mounts=(-v "$stub:/src")
            if [[ $with_cache == yes ]]; then
                docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf /w/ccache-cache
                mkdir -p "$cache"; mounts+=(-v "$cache:/cache")
            fi
            docker run --rm "${mounts[@]}" "$tag" ${mode[@]+"${mode[@]}"} > "$work/ccache-$image.log" 2>&1 || true
            state=$(cat "$stub/ccache-conf-state" 2>/dev/null || echo "autogen.sh did not run")
            state=${state//$'\n'/; }
            conf=${state%%; *}; conf=${conf#present }
            if [[ "$state" == "present $conf; ccache /usr/bin/ccache, reads $conf" ]]; then
                pass "ccache: $image: config created before the build, read by the image's ccache (/cache: $with_cache; $state)"
            else
                tail -n 5 "$work/ccache-$image.log"
                fail "ccache: $image: no ccache config before the build, or not the image's ccache reading it (/cache: $with_cache; $state)"
            fi
        done
    done
    # The container wrote as root.
    [[ -z "$ran" ]] || docker run --rm -v "$work:/w" --entrypoint rm "$LOCAL_REPO:$ran" -rf /w/ccache-stub /w/ccache-cache
}

# One release build (the default mode) with CI's ccache settings; prints how
# long it took. run_build <image> <src> <cache> <n>
run_build() {
    local start=$SECONDS
    echo "== cache: $1, build $4 =="
    CCACHE_COMPRESS=1 CCACHE_MAXSIZE=1G "$HERE/run.sh" --no-image-build --src "$2" --cache "$3" \
        --name "yacoin-check-$1-$4" "$1" > "$work/cache-$1-run$4.log" 2>&1 || return 1
    echo "$(( SECONDS - start ))" > "$work/cache-$1-run$4.seconds"
}

# Two release builds of a clean clone of HEAD with one cache dir, the tree
# cleaned in between (CI's master and pull request runs). The first starts on
# an empty cache. The second must report the cache, take every depends package
# from it, compile through the image's ccache with nearly only hits, and take
# at most half the time. The Debian 13 image has no release build mode.
step_cache() {
    local image src="$work/cache-src" cache b hits misses t1 t2 tag log log1 ok ext ccache_bin l v
    local -a bins
    for image in "${images[@]}"; do
        runs_here cache "$image" || continue
        if [[ "$image" == "$TEST_IMAGE" || "$image" == "$GCC15_IMAGE" ]]; then
            echo "SKIP  cache: $image: no release build mode"
            continue
        elif [[ "$image" == "$ARM64_IMAGE" ]]; then
            echo "SKIP  cache: $image: its only mode, build-arm64, also runs the unit tests"
            continue
        elif [[ "$image" == "$CROSS_IMAGE" ]]; then
            echo "SKIP  cache: $image: its only mode, build-arm64-cross, also runs the unit tests"
            continue
        fi
        cache="$work/cache-$image" tag="$LOCAL_REPO:$image"
        log1="$work/cache-$image-run1.log" log="$work/cache-$image-run2.log"
        if [[ -e "$cache" ]]; then docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf "/w/${cache##*/}"; fi
        if [[ -e "$src" ]]; then docker run --rm -v "$work:/w" --entrypoint rm "$tag" -rf /w/cache-src; fi
        git clone -q --no-local "$ROOT" "$src"
        git -C "$src" checkout -q --detach "$(git -C "$ROOT" rev-parse HEAD)"
        run_build "$image" "$src" "$cache" 1 || { tail -n 30 "$log1"; fail "cache: $image: first build (empty cache)"; continue; }
        pass "cache: $image: first build on an empty cache ($(cat "$work/cache-$image-run1.seconds") s)"
        git -C "$src" clean -xdfq
        [[ -z "$(git -C "$src" status --porcelain)" ]] || { fail "cache: $image: tree not clean"; continue; }
        run_build "$image" "$src" "$cache" 2 || { tail -n 30 "$log"; fail "cache: $image: second build"; continue; }
        t1=$(cat "$work/cache-$image-run1.seconds") t2=$(cat "$work/cache-$image-run2.seconds") ok=1 ext=""
        [[ "$image" != windows ]] || ext=.exe
        bins=(yacoind yacoin-cli yacoin-qt)
        for b in "${bins[@]}"; do
            [[ -s "$src/release-root/bin/$b$ext" ]] || { echo "  missing release-root/bin/$b$ext"; ok=0; }
        done
        grep -q "^== Using cache in /cache/$image ==" "$log" || { echo "  no 'Using cache in /cache/$image'"; ok=0; }
        # The macOS entrypoint keeps its SDK file in the cache.
        if [[ "$image" == macos ]]; then
            grep -q '^Downloading https://' "$log1" || { echo "  the first build downloaded no SDK file"; ok=0; }
            grep -qE '^[^ ]+\.tar\.gz from the cache$' "$log" ||
                { echo "  the second build did not take the SDK file from the cache"; ok=0; }
            if grep '^Downloading ' "$log"; then echo "  the second build downloaded the SDK file"; ok=0; fi
        fi
        # depends prints these only when it builds or downloads a package; a
        # run from the cache only copies the packages.
        if grep -E '^(Fetching|Extracting|Building) [A-Za-z0-9_+.-]+' "$log"; then echo "  depends rebuilt packages"; ok=0; fi
        grep -q '^copying packages:' "$log" || { echo "  depends copied no packages from the cache"; ok=0; }
        if grep -q 'Checksum mismatch' "$log"; then echo "  a cached depends package failed its checksum"; ok=0; fi
        [[ -n "$(ls -A "$cache/$image/depends-built" 2>/dev/null)" ]] || { echo "  no depends packages in /cache/$image/depends-built"; ok=0; }
        # src/ compiles through the image's ccache: configure puts it in front
        # of the compilers (CCACHE = names it also with --disable-ccache).
        for v in CC CXX; do
            grep -q "^$v = /usr/bin/ccache " "$src/src/Makefile" ||
                { echo "  src/ is not built with the image's ccache ($v = $(sed -n "s/^$v = //p" "$src/src/Makefile"))"; ok=0; }
        done
        # Both runs print ccache's counters at the end.
        for l in "$log1" "$log"; do
            grep -qE '^cache_miss[[:space:]]' "$l" || { echo "  no ccache statistics in ${l##*/}"; ok=0; }
        done
        ccache_bin=$(sed -n 's/^CCACHE = //p' "$src/src/Makefile")
        if [[ -n "$ccache_bin" ]]; then
            echo "  ccache -s after the second build (CCACHE_DIR=/cache/$image/ccache, CCACHE_MAXSIZE=1G):"
            docker run --rm -v "$src:/src" -v "$cache:/cache" -e CCACHE_DIR="/cache/$image/ccache" -e CCACHE_MAXSIZE=1G \
                --entrypoint "$ccache_bin" "$tag" -s | sed 's/^/    /' || true
        fi
        # ccache prints running totals (--print-stats: key, tab, value), so
        # compare the two runs.
        tot() { awk -v re="$1" '$1 ~ re {s += $2} END {print s + 0}' "$2"; }
        hits=$(( $(tot '^(direct|preprocessed)_cache_hit$' "$log") - $(tot '^(direct|preprocessed)_cache_hit$' "$log1") ))
        misses=$(( $(tot '^cache_miss$' "$log") - $(tot '^cache_miss$' "$log1") ))
        echo "  first build: $(tot '^(direct|preprocessed)_cache_hit$' "$log1") hits, $(tot '^cache_miss$' "$log1") misses, $t1 s"
        echo "  second build: $hits hits, $misses misses, $t2 s"
        # A few misses are expected (e.g. clientversion.cpp uses __DATE__).
        (( hits > 0 && hits * 10 >= (hits + misses) * 9 )) || { echo "  too few ccache hits"; ok=0; }
        (( t2 * 2 <= t1 )) || { echo "  the second build was not at least twice as fast"; ok=0; }
        if (( ok )); then pass "cache: $image: second build used the depends and ccache caches ($hits hits, $misses misses, $t1 s -> $t2 s)"
        else fail "cache: $image: second build did not use the cache as expected"; fi
    done
}

for s in "${STEPS[@]}"; do
    if has_step "$s"; then echo "== $s =="; "step_$s"; fi
done
echo "== ${#failures[@]} failure(s) =="
printf '  %s\n' "${failures[@]}"
if (( ${#failures[@]} == 0 )) && [[ -z "${CHECK_WORKDIR:-}" ]]; then rm -rf "$work"; fi
(( ${#failures[@]} == 0 ))
