# YaCoin Build Environment

This directory holds the definitions of the Docker build images. CI runs the images of its jobs under a tag computed from the files that go
into it, `ghcr.io/dev34253/yacoin-build:<image>-<hash>` (`image-tag.sh`; see [GitHub Actions](#github-actions)), so each image has a tag of
its own. The base images are pinned by digest, the Debian 13, Ubuntu 26.04, Ubuntu 22.04 arm64, Ubuntu 22.04 cross-arm64, Windows and macOS images' apt packages and the Ubuntu 22.04 image's ccache come from a dated snapshot, the lcov release of the Debian 13 and Ubuntu 22.04 images is pinned and checked, the macOS entrypoint checks the SHA-256 of
the macOS SDK file before unpacking it, and the entrypoints create the ccache config before the build. Each image has its distribution's ccache
(`/usr/bin/ccache`), which `configure` finds on `PATH`.

| File | What it is |
|---|---|
| `Dockerfile.<image>` | One image each: `debian.13`, `ubuntu.22.04`, `ubuntu.26.04`, `ubuntu.22.04.arm64`, `ubuntu.22.04.cross-arm64`, `windows`, `macos` |
| `entrypoint.sh`, `entrypoint.windows.sh`, `entrypoint.macos.sh` | What the images run: the Linux modes, the Windows release build, and the macOS release builds for x86_64 and arm64 |
| `image-tag.sh` | Prints an image's tag, or with `--inputs` the files its hash covers |
| `test-image-tag.sh` | Tests of `image-tag.sh`, of the main workflow's use of the tags, its jobs and its caches, of the workflow `macos-arm64-tests.yml`, and of `all-jobs-passed.sh`, `macos-arm64-choose-run.sh`, `macos-arm64-watch-runner.sh` and `macos-arm64-tests.sh` (needs curl, jq and python3) |
| `all-jobs-passed.sh` | The result of the CI job `all-jobs-passed`: passes only when every job it needs passed |
| `macos-arm64-choose-run.sh` | Chooses and checks the CI run whose arm64 macOS programs the workflow `macos-arm64-tests.yml` tests |
| `macos-arm64-watch-runner.sh` | Cancels a run of that workflow when no arm64 macOS runner takes its test job |
| `macos-arm64-tests.sh` | Runs `yacoind -version`, `yacoin-cli -version` and all unit test suites of `test_bitcoin` (`contrib/devtools/run-unit-suites.sh`) of the arm64 macOS programs on an arm64 Mac |
| `dist-check.sh` | Checks configure's lcov and Berkeley DB option forms, then makes the source tarball with `make dist`, checks its contents and builds and tests it, on the tree a test mode of a Linux image left (the `warnings` job runs it) |
| `gui-tests.sh` | Builds and runs the GUI tests (`src/qt/test/test_yacoin-qt`) in the build directory the `unit-tests-gcc15` mode left (the job of the same name runs it) |
| `run.sh` | Builds an image from these files and runs a mode on a source tree (`./dev.sh container` calls it) |
| `check.sh` | The image checks: lint of the CI and developer scripts, the workflows and the sources (see [Lint](#lint)), the format of the C and C++ lines a change adds or modifies (see [Format](#format)), image tags, digest pins, depends' prefix stamp, depends' OpenSSL for x86_64 Linux without `<termio.h>` and `dev.sh`'s shared cache (all three without Docker), `docker build`, smoke tests, ccache config, and an opt-in two-build cache test |
| `parity.sh` | Compares an image built from here with the image CI uses for the same image definition (`image-tag.sh`'s tag, published from `master`) and runs its modes on a clean clone; it refuses `ubuntu.22.04.cross-arm64`, which CI does not publish |

```bash
./dev.sh container unit-tests                  # debian.13 image, unit-tests mode, on this checkout
ci/containers/run.sh windows                    # the Windows release build
ci/containers/run.sh macos build-arm64          # yacoind and yacoin-cli for arm64 macOS
ci/containers/run.sh ubuntu.22.04.arm64         # yacoind and yacoin-cli for ARM64 Linux, then their unit tests (an arm64 Docker)
ci/containers/run.sh ubuntu.22.04.cross-arm64   # the same on an x86_64 machine, the unit tests under qemu-aarch64 (an amd64 Docker)
ci/containers/check.sh                          # all images (build, smoke and ccache leave an .arm64 one out on another Docker, a .cross-arm64 one on a Docker that reports another architecture): lint, format, tag, static, depends, openssl, devsh, build, smoke, ccache
ci/containers/check.sh --steps lint             # the lint of the scripts, workflows and sources, as CI runs it
ci/containers/check.sh --steps format           # the format of the C and C++ lines a change adds or modifies
ci/containers/image-tag.sh debian.13            # the tag CI runs the debian.13 image under
ci/containers/check.sh --steps cache windows    # slow: two builds with one cache
ci/containers/parity.sh ubuntu.22.04            # parity with the image CI uses, then build, unit-tests, functional-tests and build-low-difficulty
ci/containers/parity.sh debian.13               # the same for debian.13, then unit-tests and functional-tests
ci/containers/parity.sh ubuntu.26.04            # the same for ubuntu.26.04, then unit-tests-gcc15
```

`run.sh` tags the images with a name of the clone's own, `yacoin-build-local-<directory name>-<checksum of its physical path>:<image>`
(`run.sh --print-tag <image>` prints it; `LOCAL_REPO` sets another name), so clones never retag each other's images. It labels them
`org.yacoin.build-local=1` and `org.yacoin.build-local.tree=<the clone's physical path>` (`pwd -P` in the clone):

```bash
docker image ls --filter label=org.yacoin.build-local=1                                        # the local images of all clones
docker image rm -f $(docker image ls -q --filter label=org.yacoin.build-local.tree=/physical/path/of/clone) # those of one clone, e.g. a deleted one
docker image prune -a --filter label=org.yacoin.build-local=1                                  # all of them that no container uses
```

It mounts the source tree at `/src` and a cache directory at `/cache` (default: `$DEV_CACHE/container/<key>`, see
[below](#linux-image-modes-jobs-and-cache)), runs the container as root as CI does, and (except under rootless Docker or Podman) gives
the files it wrote back to the caller afterwards.

## Available Build Environments

### Linux Builds
- `Dockerfile.debian.13` - Debian 13 test environment: the test, sanitizer, coverage and fuzz modes and `unit-tests-clang19`, which CI runs here, with gcc
  and g++ 14.2 and gcc-multilib, clang 19.1.7 with libFuzzer, the sanitizer runtimes and LLVM 19 (`llvm-symbolizer`), Python 3.13,
  ccache 4.11, bear 3.1.6 (the `compdb` mode), clangd 19.1.7 (`clangd-19`, for `clangd.sh`), clang-format 19.1.7 (`clang-format-19`,
  for the format step), and clang-tidy 19.1.7 (`clang-tidy-19` and `run-clang-tidy-19`, package `clang-tidy-19` 1:19.1.7-3+b1) and
  cppcheck 2.17.1 (package `cppcheck` 2.17.1-2) for the `static-analysis` mode, all from the Debian snapshot the Dockerfile names (`check.sh`'s smoke step checks that the image's apt sources name
  only that snapshot), and lcov 2.6 for the coverage modes (from the release tarball of
  [linux-test-project/lcov](https://github.com/linux-test-project/lcov/releases), checked against its SHA-256; Debian 13 ships
  2.3.1). It has no release build mode: the release programs keep the glibc 2.35 floor of the Ubuntu 22.04 image
- `Dockerfile.ubuntu.22.04` - Ubuntu 22.04 build environment: the release builds and the `warnings` mode, with gcc 11.4; also
  lcov 2.6 (from the same release tarball; Ubuntu 22.04 ships 1.14), and clang 14 with libFuzzer and LLVM 14 from Ubuntu's archive
- `Dockerfile.ubuntu.26.04` - Ubuntu 26.04 environment of the `unit-tests-gcc15` mode, its only mode, with gcc and g++ 15.2 and
  ccache 4.12; its packages are `build-essential libtool autotools-dev automake pkg-config bsdextrautils gperf xz-utils bzip2 curl
  git python3 ccache` and `ca-certificates`, without recommended packages, all from the Ubuntu snapshot the Dockerfile names
  (`check.sh`'s smoke step checks that the image's apt sources name only that snapshot)
- `Dockerfile.ubuntu.22.04.arm64` - Ubuntu 22.04 arm64 environment of the `build-arm64` mode, its only mode, with gcc and g++ 11.4
  and ccache 4.5; its packages are `build-essential libtool autotools-dev automake pkg-config bsdmainutils curl git python3 file
  ccache` and `ca-certificates`, without recommended packages, all from the Ubuntu snapshot the Dockerfile names (`check.sh`'s smoke
  step checks that the image's apt sources name only that snapshot). It builds and runs only on an arm64 Docker (`docker version`
  reports the server architecture `arm64`): its build stops on another architecture, `run.sh`, `parity.sh` and `./dev.sh container`
  refuse it elsewhere before any docker build or run, and `check.sh` leaves it out of its `build`, `smoke`, `ccache` and `cache`
  steps there; `ccache` and `cache` leave it out on an arm64 Docker too, as they run no `build-arm64`
- `Dockerfile.ubuntu.22.04.cross-arm64` - Ubuntu 22.04 environment of the `build-arm64-cross` mode, its only mode, which builds the
  programs of `build-arm64` on an x86_64 machine: gcc and g++ 11.4 for `aarch64-linux-gnu` (Ubuntu 22.04's cross compiler) with
  binutils 2.38 and the arm64 C library, qemu-user 6.2 (`qemu-aarch64`) and ccache 4.5; its packages are those of the Ubuntu 22.04
  arm64 image plus `g++-aarch64-linux-gnu binutils-aarch64-linux-gnu qemu-user`, without recommended packages, all from the Ubuntu
  snapshot the Dockerfile names, installed with the method of the Ubuntu 22.04 arm64 image (`check.sh`'s smoke step checks that the
  image's apt sources name only that snapshot). It builds and runs only on an amd64 Docker: its build stops on another
  architecture, `run.sh` and `./dev.sh container` refuse it before any docker build or run on a Docker that reports another server
  architecture (one that reports none runs it), and `check.sh` leaves it out of its `build`, `smoke`, `ccache` and `cache` steps
  there; `cache` leaves it out on an amd64 Docker too, as its mode also runs the unit tests. CI does not run its mode and does not
  publish it, so `parity.sh` refuses it

### Cross-Platform Builds
- `Dockerfile.windows` - Windows cross-compilation environment on Ubuntu 22.04 with MinGW-w64 8.0.0, gcc 10.3 (posix threads) and
  binutils 2.38; its packages are `build-essential libtool autotools-dev automake pkg-config bsdmainutils curl git python3
  g++-mingw-w64-x86-64-posix mingw-w64-x86-64-dev` and `ca-certificates`, without recommended packages, all from the Ubuntu
  snapshot the Dockerfile names (`check.sh`'s smoke step checks that the image's apt sources name only that snapshot)
- `Dockerfile.macos` - macOS cross-compilation environment on Ubuntu 24.04 with clang 18.1.3, lld 18.1.3 and the LLVM 18 tools;
  its packages are `build-essential libtool autotools-dev automake pkg-config bsdmainutils curl git python3 python3-setuptools
  python-is-python3 cmake libbz2-dev libcap-dev zlib1g-dev clang-18 lld-18 llvm-18` and
  `ca-certificates`, without recommended packages, all from the Ubuntu snapshot the Dockerfile names (`check.sh`'s smoke step
  checks that the image's apt sources name only that snapshot); the image holds no macOS SDK (see
  [macOS Build Notes](#macos-build-notes))

## Usage

To build YaCoin for a specific platform, or to run a test mode, use `./dev.sh container` or `run.sh`:

```bash
./dev.sh container [options] [image] [mode]    # this checkout; mode build by default, image by mode (below)
ci/containers/run.sh [options] <image> [mode]  # mode build by default; --src <dir> for another tree
ci/containers/run.sh --help                    # the images, modes and options
ci/containers/run.sh --print-tag ubuntu.22.04  # this clone's tag of the image
```

Both build the image and run the mode in it; `--no-image-build` runs the existing local image without building it first.
Without an image, `./dev.sh container` runs `build`, `build-low-difficulty`, `warnings` and no mode (`build`) in `ubuntu.22.04`,
`unit-tests-gcc15` in `ubuntu.26.04`, `build-arm64` in `ubuntu.22.04.arm64`, `build-arm64-cross` in `ubuntu.22.04.cross-arm64` and
every other mode in `debian.13`.

## Linux image modes, jobs and cache

The Linux images (`Dockerfile.debian.13`, `Dockerfile.ubuntu.22.04`, `Dockerfile.ubuntu.26.04`, `Dockerfile.ubuntu.22.04.arm64`,
`Dockerfile.ubuntu.22.04.cross-arm64`) run `entrypoint.sh`. It builds for the machine it runs on (`uname -m`): `x86_64-pc-linux-gnu` on
x86_64, `aarch64-linux-gnu` on aarch64; it stops on any other machine. `build-arm64-cross` builds for `aarch64-linux-gnu` on an x86_64
machine. It takes an optional mode as its argument:

| Mode | What it does |
|---|---|
| `build` (default) | Release build: depends, configure (`--enable-reduce-exports --enable-werror CXXFLAGS=-fno-canonical-system-headers LDFLAGS=-static-libstdc++ --prefix=/` and depends' include directories, see [Warnings as errors](#warnings-as-errors)), make, the symbol check (`make -C src check-symbols`: `contrib/devtools/symbol-check.py` on every program) and the security check (`make -C src check-security`: `contrib/devtools/security-check.py` on every program and on the static libraries in `EXTRA_LIBRARIES` of `src/Makefile.am` that the programs link; a failure of either stops the mode), `make install` into `/src/release-root` |
| `build-low-difficulty` | The release build with `--enable-low-difficulty-for-development` (mainnet proof-of-work limits relaxed, for miner tests), then all unit test suites of its `src/test/test_bitcoin` in parallel (`contrib/devtools/run-unit-suites.sh`, logs in `/src/build/docker-<image>/build-low-difficulty/unit-test-logs`), then the functional test scripts listed in `/src/test/functional/regtest-excluded-scripts` on that build, `FTEST_JOBS` (default 4) in parallel (`test_runner.py --include-file`; data and logs in `/src/build/docker-<image>/build-low-difficulty/test/tmp`); a listed name that is not a script of the runner fails the mode |
| `build-arm64` | The release build for ARM64 Linux (`aarch64-linux-gnu`) without the GUI: depends with `NO_QT=1`, configure with the options of `build` and `--without-gui`, make, the symbol and security checks, `make install` into `/src/release-root`; then the file type of `yacoind` and `yacoin-cli` there (`file`; the mode stops unless both are arm64 programs), then all unit test suites of its `src/test/test_bitcoin` in parallel (`contrib/devtools/run-unit-suites.sh`, logs in `/src/build/docker-<image>/build-arm64/unit-test-logs`). Ubuntu 22.04 arm64 image only, on an arm64 machine; that image refuses every other mode |
| `build-arm64-cross` | `build-arm64` on an x86_64 machine: depends, configure and make with the image's cross compiler for `aarch64-linux-gnu` (`aarch64-linux-gnu-gcc` and `-g++`, gcc 11.4), the symbol and security checks, `make install` into `/src/release-root` and the file types as there, then all unit test suites of its `src/test/test_bitcoin` in parallel under `qemu-aarch64 -L /usr/aarch64-linux-gnu` (`contrib/devtools/run-unit-suites.sh` runs `/src/build/docker-<image>/build-arm64-cross/test_bitcoin-qemu`, a script that starts `qemu-aarch64` with the program; logs in `/src/build/docker-<image>/build-arm64-cross/unit-test-logs`). It stops before depends without `aarch64-linux-gnu-gcc`, `aarch64-linux-gnu-g++` or `qemu-aarch64`. The programs are cross-compiled with gcc 11.4 for `aarch64-linux-gnu`, and the unit tests run under `qemu-aarch64` on the x86_64 machine. The CI job `build-ubuntu-2204-arm64` builds and runs them on an arm64 machine. Ubuntu 22.04 cross-arm64 image only, on an x86_64 machine; that image refuses every other mode |
| `unit-tests` | Builds `test_bitcoin` and `bench_yacoin` (`--enable-bench`, mainnet consensus), runs all unit test suites in parallel (`contrib/devtools/run-unit-suites.sh`), then prints the CPU model and runs every benchmark once in a short mode (`bench_yacoin -time=0.01`); a failed benchmark fails the mode. See `doc/benchmarking.md` |
| `no-wallet` | `unit-tests` with `--disable-wallet`, also building `yacoind` and `yacoin-cli`; then prints the `-version` line and the option groups of `-help`, and runs `feature_help.py` and `rpc_help.py` on this build (`test_runner.py --chain=regtest`); a missing binary or a failed script fails the mode |
| `unit-tests-asan` | `unit-tests` under AddressSanitizer, LeakSanitizer and UBSan, with the sanitizer flags of `dev.sh`'s `asan` variant (`-fsanitize=address,undefined -fno-sanitize-recover=undefined`, `--with-asm=no`, mainnet consensus) and `-g1` instead of `-g`: `-g1` keeps symbolized stack traces with file and line; the generated code is the same as with `-g` (objects compared after `objcopy --strip-debug`). `SANITIZE=address` builds with AddressSanitizer and LeakSanitizer only, `SANITIZE=undefined` with UBSan only (`-fsanitize=undefined -fno-sanitize-recover=undefined`); unset, with both; any other value stops the mode before the build. The suites run with `ASAN_OPTIONS=detect_leaks=1`, `LSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/lsan` and `UBSAN_OPTIONS=print_stacktrace=1`, so any report that is not suppressed fails its suite and the mode. The test cases listed in `/src/test/sanitizer_suppressions/asan-excluded-cases` are left out of every suite (`run-unit-suites.sh --exclude-cases`), as by `./dev.sh asan`, whatever `SANITIZE` says. Debian 13 image only; the others refuse it |
| `unit-tests-tsan` | `unit-tests` under ThreadSanitizer (`-fsanitize=thread -fno-omit-frame-pointer`, mainnet consensus); configure and the suites run with address randomisation off (`setarch -R`), the suites with `TSAN_OPTIONS=suppressions=/src/test/sanitizer_suppressions/tsan:halt_on_error=0:second_deadlock_stack=1`, so any report that is not suppressed fails its suite and the mode; the mode stops after configure when configure's answers on cross compiling, byte order or the native compiler are not those of a native build (see below). Needs `docker run --security-opt seccomp=unconfined`, see below. Debian 13 image only; the others refuse it |
| `fuzz-corpus` | Builds the libFuzzer binary `src/test/fuzz/fuzz` with clang 19 (`--enable-fuzz --with-asm=no`, mainnet consensus) under AddressSanitizer, LeakSanitizer and UBSan (the sanitizer flags of `unit-tests-asan`), then runs every input of `/src/test/fuzz/corpus/<target>/` once through its target (`contrib/devtools/run-fuzz-corpus.py`, logs in `/src/build/docker-<image>/fuzz-corpus/fuzz-corpus-logs`) with `ASAN_OPTIONS=detect_leaks=1` and `UBSAN_OPTIONS=print_stacktrace=1`; any report fails the mode. It never fuzzes; see `doc/fuzzing.md`. Debian 13 image only; the others refuse it |
| `functional-tests` | Mainnet consensus build (`-O1`), then the functional test scripts, the extended ones too, `FTEST_JOBS` (default 4) in parallel, on regtest, but those listed in `/src/test/functional/regtest-excluded-scripts`, which `build-low-difficulty` runs (`test_runner.py -j "$FTEST_JOBS" --extended --chain=regtest --exclude-file`). With `FTEST_SHARD=K/N` only shard K of N of the scripts (`test_runner.py --shard K/N`: the scripts whose position in the runner's list, counted from 0, modulo N is K-1) |
| `functional-tests-asan` | `functional-tests` under AddressSanitizer, LeakSanitizer and UBSan (`FTEST_SHARD` as there): the mainnet consensus build with the flags of `unit-tests-asan` (both sanitizers; `SANITIZE` does not apply), and both sanitizer runtimes linked into `yacoind` and `yacoin-cli` (`-static-libasan -static-libubsan`; as two shared libraries, UBSan's reports would ignore `log_path`). The scripts run with the runtime options of `unit-tests-asan` plus `print_suppressions=0` and `handle_segv=0` (a segmentation fault ends the process with the signal, as in `functional-tests`), and the runner's `--sanitizer-logs`: every process a script starts writes its reports to `/src/build/docker-<image>/functional-tests-asan/sanitizer-logs/<script's test directory>.<executable>.<pid>` instead of its stderr. A script with a report fails and the runner prints the report with it, whatever the script's own outcome (also for a process whose stderr or exit status the script expects to differ, or that it kills); after the runner the mode prints every report file and fails if there is one. The scripts listed in `/src/test/sanitizer_suppressions/asan-excluded-scripts` are left out as well (a second `test_runner.py --exclude-file`). Debian 13 image only; the others refuse it |
| `cov-unit` | Coverage build (`--enable-lcov`, `-O0`) and `make cov-unit`. Needs lcov 2.6 or newer, which the Debian 13 and Ubuntu 22.04 images have |
| `cov-functional` | The coverage build of `cov-unit` and `make cov-functional`: the functional test scripts of `functional-tests` but the extended ones, `FTEST_JOBS` (default 4) in parallel, with `--timeout-factor` from `FTEST_TIMEOUT_FACTOR`. With `FTEST_SHARD=K/N` (passed to make) the run takes only shard K of N of the scripts. Needs lcov 2.6 or newer (the Debian 13 and Ubuntu 22.04 images) |
| `warnings` | Prints the first line of `g++ --version`, builds the default targets (`yacoind`, `yacoin-cli`, `test_bitcoin`; mainnet consensus) with `-O1 -g` and configure's warning flags (C files and LevelDB are compiled without configure's warning flags) into `/src/build/docker-<image>/warnings/build.log` (`make --output-sync=target`, so the diagnostics of one compile stay together, also those ccache replays), then runs `contrib/devtools/warning-count.py` on that log with the recorded values of `contrib/devtools/warning-counts.json`: it prints the number of emitted lines and of unique locations (a file, line, column and class) of every warning class and every component, and fails when a class has more unique locations than its recorded value or none recorded, listing that class's locations. The mode also fails when the build fails (printing its error lines and the end of the log), makes no `yacoind`, `yacoin-cli` or `test_bitcoin`, or prints no warning while the recorded values total more than 0; a malformed values file, or a compile line of `src/init.cpp` (`make -n`) without `-Wall` or `-Wextra`, stops it before the build. The tables in Markdown go to `/src/build/docker-<image>/warnings/warning-count.md`. Ubuntu 22.04 image only; the others refuse it |
| `unit-tests-gcc15` | Builds depends with Qt and the image's gcc 15 (`x86_64_linux_CC="gcc -m64"`, `x86_64_linux_CXX="g++ -m64"`) into its own prefix, `/src/build/docker-<image>/depends-unit-tests-gcc15` (packages cached in `/cache/<image>/depends-built-unit-tests-gcc15`), configures out of tree with the release build's configure options and the tests (`--enable-reduce-exports LDFLAGS=-static-libstdc++ --enable-ccache --with-gui=qt5`, warnings as errors), builds `yacoind`, `yacoin-cli`, `test_bitcoin` and `yacoin-qt`, then runs all unit test suites in parallel (`contrib/devtools/run-unit-suites.sh`, logs in `/src/build/docker-<image>/unit-tests-gcc15/unit-test-logs`). Before depends it prints the first line of `--version` of the C and C++ compiler depends gets, after configure that of configure's `CC` and `CXX` (as the build's Makefile names them), and it stops unless each of the four is gcc 15. A failed suite or a missing program fails the mode. Ubuntu 26.04 image only; that image refuses every other mode |
| `compdb` | Configures as `unit-tests` does, but without warnings as errors (no GUI; `yacoind`, `yacoin-cli`, `test_bitcoin`, `bench_yacoin`) and builds the default targets under `bear`, which records the compile command of each file that make compiles, and not those of depends or configure, in `/src/build/docker-<image>/compdb/compile_commands.json`. After make succeeded, that file replaces `/src/compile_commands.json` (ignored by git) and the mode prints the number of its entries. A failed make fails the mode, and a make that compiled nothing stops it; either leaves `/src/compile_commands.json` as it was. For `clangd.sh`, see [Code intelligence](#code-intelligence). Debian 13 image only; the others refuse it |
| `static-analysis` | Configures as `unit-tests` does and builds the default targets under `bear` (bounded to 1800 s) into `/src/build/docker-<image>/static-analysis/compile_commands.json` (it leaves `/src/compile_commands.json` as it is), prints how many of its entries the analysis reads, then runs clang-tidy and cppcheck over them and prints one count line per check and a total, and nothing else of their reports, which stay in `/src/build/docker-<image>/static-analysis/reports/`. It exits 0 whatever the tools find; a failed build fails it. See [Static analysis](#static-analysis). Debian 13 image only; the others refuse it |
| `unit-tests-clang19` | `unit-tests-gcc15` with the image's clang 19 (`/usr/lib/llvm-19/bin` first on `PATH`, `x86_64_linux_CC="clang -m64"`, `x86_64_linux_CXX="clang++ -m64"`): depends without Qt (`NO_QT=1`) into `/src/build/docker-<image>/depends-unit-tests-clang19`, configure with `--without-gui` instead of `--with-gui=qt5`, no `yacoin-qt`; it stops unless each compiler is clang 19, and for a host other than `x86_64-pc-linux-gnu`. Debian 13 image only; the others refuse it |

```bash
image=$(ci/containers/image-tag.sh debian.13)       # pullable once CI on master has published it
docker run -v /path/to/yacoin:/src "$image" unit-tests
docker run -v /path/to/yacoin:/src -v /path/to/cache:/cache "$image" cov-unit
docker run -v /path/to/yacoin:/src -v /path/to/cache:/cache "$image" cov-functional
docker run -v /path/to/yacoin:/src -e SANITIZE=undefined "$image" unit-tests-asan    # one leg of CI's unit-tests-asan
docker run -v /path/to/yacoin:/src -e FTEST_SHARD=2/2 "$image" functional-tests-asan  # one shard of CI's functional-tests-asan
```

`run.sh` and `./dev.sh container` pass `SANITIZE`, `FTEST_SHARD`, `FTEST_TIMEOUT_FACTOR` and `STATIC_ANALYSIS_TIMEOUT` on to the
container, e.g.
`FTEST_SHARD=1/2 ./dev.sh container functional-tests-asan`.

- The test modes, `compdb` and `static-analysis` build out of tree in
  `/src/build/docker-<image>/<mode>`, which is recreated on every run, and
  refuse a tree that was configured in place (run `make distclean` there).
- The test modes, `compdb` and `static-analysis` install depends without Qt into their own
  prefix, `/src/build/docker-<image>/depends`, apart from the release build modes
  (`build`, `build-low-difficulty`), which install into the usual
  `/src/depends/x86_64-pc-linux-gnu` and share their depends packages and
  ccache directory in `/cache`, `build-arm64`, which installs into
  `/src/depends/aarch64-linux-gnu` and keeps its depends packages and ccache
  in `/cache/ubuntu.22.04.arm64`, its own image's, `build-arm64-cross`,
  which installs into the same `/src/depends/aarch64-linux-gnu` and keeps
  its depends packages and ccache in `/cache/ubuntu.22.04.cross-arm64`, and
  the compiler modes (`unit-tests-gcc15`,
  `unit-tests-clang19`), which install into
  `/src/build/docker-<image>/depends-<mode>` and keep their depends packages
  in `/cache/<image>/depends-built-<mode>`.
- Run one container per source tree at a time: modes share the tree's
  `autogen.sh` output, and the release build modes configure it in place.
- `JOBS` sets the parallelism (default: the CPUs available to the container,
  including a `--cpus` limit), e.g. `-e JOBS=4`. On hosts with many cores but
  little memory, set `JOBS` to stay safe.
- The test modes give their depends packages separate ids (`HOST_ID_SALT`),
  because built packages contain their install prefix. So they never reuse
  cache entries or work dirs of the release build, and vice versa.
- If a directory is mounted at `/cache`, built depends packages, ccache data
  (per image; separate for the release build and the test modes) and depends
  source tarballs (shared) are kept there between
  runs. That saves rebuilding depends. ccache's hit and miss counters
  (`ccache --print-stats`, running totals of the cache) are printed at the
  end of every run, also when it fails.
- `run.sh`'s default cache is `$DEV_CACHE/container/<key>` (`DEV_CACHE` as for
  `dev.sh`, default `${XDG_CACHE_HOME:-$HOME/.cache}/yacoin-dev`; `<key>` a
  hash of the files under `depends/` of the source tree that git does not
  ignore, `CONTAINER_CACHE` in `./dev.sh cache`), so clones with the same
  recipes share it and other recipes get their own. `--cache DIR` mounts
  another, `--no-cache` none.
- One container at a time builds depends with a cache: `run.sh` holds a lock
  on it (`<cache>/run.lock`) from the start of a run until the container
  prints its first line after the depends build (or to its end), and a second
  run on that cache waits until then. After that the runs share the cache
  through ccache only, which handles parallel use itself.
- Files written to `/src` and `/cache` are owned by root.
- `run.sh` starts the sanitizer modes (`unit-tests-asan`, `unit-tests-tsan`,
  `fuzz-corpus`, `functional-tests-asan`) with `CCACHE_DISABLE=1`, as the CI
  jobs do: their objects never match the cached ones and would only evict
  them.
- gcc 14's ThreadSanitizer runtime stops at start under the address
  randomisation of current kernels, so `unit-tests-tsan` runs configure,
  whose test programs are linked with it, and the suites under `setarch -R`.
  Docker's default seccomp filter refuses that; start the container with
  `--security-opt seccomp=unconfined` (`run.sh` and the CI job do, for this
  mode only). Without it the mode stops before the build with a message.
- When configure's test programs fail to start, configure's answers vary
  between runs. After configure, `unit-tests-tsan` reads the `config.log` of
  the build and of its two sub-configures (`src/secp256k1`, `src/univalue`)
  and prints `== configure answers: ok ==` when they hold a native build's
  answers: not cross compiling, not big-endian, and a working native
  compiler for `src/secp256k1` when it checks for one. Otherwise it stops
  before make with a message naming the log and the check, or the missing
  log.

## Code intelligence

`./dev.sh container compdb` and `ci/containers/clangd.sh` give editors and other LSP clients the code intelligence of clangd (go to
definition, find references, diagnostics) with the compiler flags, system headers and depends headers of the Debian 13 image. Both need an
x86_64 host with Docker (the image is built for x86_64).

```bash
./dev.sh container compdb                                 # writes compile_commands.json at the root of the tree
ci/containers/clangd.sh --version                         # clangd of the image
/path/to/yacoin/ci/containers/clangd.sh                   # the command an editor starts as its clangd
ci/containers/clangd.sh --host-path=/path/to/yacoin       # when the editor names the tree by another path
```

- `compdb` (above) writes `compile_commands.json` with the paths inside the container (`/src/...`), so it serves clangd in the image only;
  a `compile_commands.json` written by a tool on the host does not work with `clangd.sh` (it says so on stderr). The mode recreates its
  build directory at its start, so from then until a run succeeds clangd misses the headers generated there (the config header and
  `obj/build.h`). Like every container mode it runs `autogen.sh` in the tree: run no host build of the same tree at the same time. Its ccache
  entries are its own: with `-g`, ccache keys an entry on the working directory.
- `ci/containers/clangd.sh [--no-image-build] [--host-path=DIR] [clangd option...]` builds this clone's `debian.13` image, as `run.sh`
  does (`--no-image-build` runs the existing image), and runs `clangd-19` in it as a language server on stdin and stdout. The tree is
  mounted read-only at `/src`, and `.cache/clangd/` of the tree, where clangd keeps its index (ignored by git), writable. clangd runs as the
  calling user, without network, reads `/src/compile_commands.json` (`--compile-commands-dir=/src`) and translates paths between the
  tree on the host and `/src` (`--path-mappings=<host path>=/src`). Its other arguments go to clangd (`clangd-19 --help` in the image).
  Only clangd writes to stdout; the image build and the script's lines (the container name, a missing `compile_commands.json`, one that
  names paths outside `/src`) go to stderr. The container is removed when clangd ends: at the end of its input or on a signal.
- The host path: clangd answers with the editor's paths only when the mapping names the tree as the editor does. By default it is the
  path the script was called by. Give the editor the script's absolute path in the editor's own spelling of the tree; a relative path
  resolves against the working directory, which a shell started by an editor may take as the physical path. Otherwise give
  `--host-path=<the tree as the editor names it>`. A path that holds `,` or `=` cannot be mapped and is refused.
- `HOME` is `/tmp` in the container, so the user's clangd configuration (`~/.config/clangd/config.yaml`) is not read; a `.clangd` file in
  the tree is.
- The first start indexes every file of `compile_commands.json` in the background, which keeps the CPUs busy for some minutes; later
  starts read the index from `.cache/clangd/`.

## Windows and macOS images, cache

The cross images (`Dockerfile.windows`, `Dockerfile.macos`) do the release
build (depends, configure, make, the security check's tests for their format, the
security check of the programs and of the static libraries in `EXTRA_LIBRARIES` of
`src/Makefile.am` that they link, `make install` into `/src/release-root`).
After make, the Windows image runs the PE cases of
`contrib/devtools/test/test_security_check.py` (`PeTests`) and the macOS
image the Mach-O cases (`MachoTests`, against the unpacked SDK), with
`SECURITY_CHECK_TESTS_REQUIRE` set so that a missing tool fails them, then
`make -C src check-security` (the macOS modes pass `OTOOL=llvm-otool`); a
failing test or check stops the build before `make install`.
The Windows image takes no mode argument. The macOS image has two modes:
`build` (the default, run without an argument) for x86_64
(`x86_64-apple-darwin15`) with the GUI, and `build-arm64` for arm64
(`aarch64-apple-darwin`) without the GUI (depends with `NO_QT=1`, configure
with `--without-gui`), which makes `yacoind`, `yacoin-cli` and
`test_bitcoin`; an unknown mode is refused with exit status 2. Like the
Ubuntu 22.04 image, they keep built depends packages, depends source
tarballs and ccache data in
`/cache` if a directory is mounted there (under `/cache/windows` or
`/cache/macos`), print ccache's counters at the end of every run, and stop
at the first failing step. The macOS image also keeps its SDK file there (see
[macOS Build Notes](#macos-build-notes)). `JOBS` sets the parallelism (default 4).

```bash
docker run -v /path/to/yacoin:/src -v /path/to/cache:/cache "$(ci/containers/image-tag.sh windows)"
```

## macOS Build Notes

The macOS image cross-compiles with clang 18.1.3, lld 18.1.3 and the LLVM 18 tools of Ubuntu 24.04, as Bitcoin Core's macOS
cross-compile CI job (v28.0 to v30.0), which uses Ubuntu 24.04's clang, lld and llvm packages. depends calls them directly
(`depends/hosts/darwin.mk`: `-fuse-ld=lld`, the LLVM `ar`, `ranlib`, `nm`, `strip`, `otool`, `install-name-tool` and
`libtool-darwin`); it builds no compiler or linker of its own.

The binaries are built against the macOS 14.0 SDK of Xcode 15.0 (build 15A240d; `OSX_SDK_VERSION`, `XCODE_VERSION` and
`XCODE_BUILD_ID` in `depends/hosts/darwin.mk`), and need macOS 11.0 or later (`OSX_MIN_VERSION`). The macOS image holds no SDK.
The macOS entrypoint takes `Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers.tar.gz` from the depends cache, or downloads it
from `https://bitcoincore.org/depends-sources/sdks/` when the cache does not hold it, and checks its SHA-256
(`c0c2e7bb92c1fee0c4e9f3a485e4530786732d6c6dd9e9f418c282aa6892f55d`) before unpacking it. With a cache mounted, the file is kept
in `/cache/depends-sources/sdks/<SHA-256>/`, inside the depends entry each macOS CI job saves; without one, every run downloads it. The
entrypoint unpacks it to `/opt/macos-sdk` (`SDK_PATH`). How the SDK file is made from Xcode is in `depends/README.md` (macOS
SDK). After the install the entrypoint prints, for each program of the mode, its file type (`file`, without the flags), its
architectures (`llvm-lipo -archs`) and its version load command (`LC_BUILD_VERSION`: platform, `minos`, `sdk`). The
`build-arm64` mode then checks with `contrib/devtools/adhoc-signature-check.py` that each program carries an ad-hoc code
signature whose page hashes match its contents. It prints one line per program, `<program>: Signature=adhoc` or
`<program>: no ad-hoc signature`, and after the lines of all programs the mode stops if one of them has no ad-hoc
signature.

The `build` mode makes `yacoind`, `yacoin-cli`, `yacoin-qt` and `test_bitcoin` for x86_64; depends builds Qt with clang 18
against the SDK. CI's `build-macos` job uploads `yacoind-macos`, `yacoin-qt-macos` and `yacoin-cli-macos`. The `build-arm64`
mode makes `yacoind`, `yacoin-cli` and `test_bitcoin` for arm64 (`aarch64-apple-darwin`), against depends built with
`NO_QT=1` and configured with `--without-gui`, linked with an ad-hoc code signature, which macOS on Apple silicon needs
to run arm64 code; CI's `build-macos-arm64` job uploads `yacoind-macos-arm64`, `yacoin-cli-macos-arm64` and
`test_bitcoin-macos-arm64`, and the workflow `macos-arm64-tests.yml` runs them on a GitHub-hosted arm64 macOS runner
(see [GitHub Actions](#github-actions)).

## Lint

`check.sh --steps lint` checks the shell scripts that build and test the tree, the workflows, the sources and the attribution list:

- the scripts of this directory, `dev.sh`, `contrib/devtools/run-unit-suites.sh`, `contrib/devtools/coverage-capture.sh`,
  `ci/depends-sources.sh` and the image action's `registry-state.sh` (`LINT_SCRIPTS` in `check.sh`): `bash -n`, shellcheck 0.11.0
  (`-x --severity=warning`), and no `grep -q` at the end of a pipe (under `pipefail` a match can read as no match). A shell script
  (`*.sh`, or a shell in its `#!` line) under `ci/`, `.github/` or `contrib/devtools/` that is not in the list fails the step;
- `.github/workflows/*.yml` and `*.yaml`: actionlint 1.7.12, which also runs shellcheck on the `run:` scripts at the same severity;
- the composite actions under `.github/`: actionlint on their steps (`lint-tree.py` writes each action as a workflow with the same
  line numbers, since actionlint reads workflows only) and no `grep -q` at the end of a pipe. The shell of every step is `bash`;
- every `uses:` under `.github/`: a local action or a published action by full commit SHA with its version in a comment (see
  [GitHub Actions](#github-actions));
- the headers under `src/` outside `src/leveldb/`, `src/secp256k1/`, `src/univalue/`, `src/crypto/ctaes/`, `src/scrypt-jane/` and
  `src/tinyformat.h` (`contrib/devtools/lint-tree.py`): an include guard in the path form, `#ifndef` and `#define` of
  `BITCOIN_<PATH>_H` or `YACOIN_<PATH>_H` (`<PATH>` the path below `src/` in upper case, every other character as `_`; a leading
  `#ifndef __cplusplus` block may come first), no guard in two headers, and no `using namespace`;
- the Boost includes (active `#include` lines naming `boost/`, in `<>` or `""`) of the C and C++ files under `src/` outside those
  directories: at most the value in `contrib/devtools/lint-counts.json`. The step prints the count and the value; when the count is
  lower, it says the value can be lowered, and a change that removes Boost includes lowers it to the count;
- `doc/assets-attribution.txt` (`lint-tree.py`): from its first field on, each line that is not blank is one of the fields
  `Files:`, `Copyright:`, `License:`, `License text:` and `Comment:` or an indented line continuing one, so a misspelled field
  such as `files:`, an `Icon:` line or a continuation line without indent fails; each path or glob of its `Files:` fields, and
  each `License text:` value that is a single word without `://`, matches at least one tracked file (git glob rules: `?` and
  `*` do not match `/`, `**` matches any depth, a path ending in `/` matches the files below it); every tracked file whose name
  starts with `LICENSE` or `COPYING` (in any case), other than the top-level `COPYING`, is matched by one of them; a missing
  list fails. A FAIL line names the line and its number, the path or glob with its line, or the license file;
- `contrib/debian/` (`lint-tree.py`): no page of `manpages/` has an option that `src/init.cpp` calls an unsupported argument, each
  pattern of a `Files:` field of `copyright` matches a tracked file (`debian/` stands for `contrib/debian/`; `?` and `*` also match `/`;
  the name of a directory matches no file), and `control` names no miniupnpc and no Qt 4 package;
- the Python files under `test/functional/` and `contrib/` (`.py`, and scripts without an extension whose `#!` line names
  `python`): ruff 0.17.5, from its release archive, checked against the SHA-256 in `check.sh` before use, like shellcheck and
  actionlint, with the rule set of `contrib/devtools/lint-ruff.toml`; syntax errors always fail.

Only files tracked by git are checked. `contrib/devtools/lint-allow.txt` holds the exceptions, one per line: a file and a rule
(`include-guard`, `using-namespace` or a code of the ruff rule set); `#` starts a comment. An entry whose file does not exist, an
unknown rule, a repeated entry and an entry the rule no longer needs (the rule reports nothing for the file) fail the step, naming the line.

The tools run in the pinned Ubuntu 22.04 base, so local and CI runs use the same versions; the archives are checked against pinned
SHA-256 hashes before use. They are the x86_64 release archives of shellcheck, actionlint and ruff (on another architecture Docker
needs x86_64 emulation), kept in `$DEV_CACHE/lint/` (`DEV_CACHE` as for `dev.sh`). `lint-tree.py` runs on the host. The step needs
Docker, curl, git and Python 3.10 or newer; the first run downloads the archives and the Ubuntu 22.04 base image. It prints the three
versions, and before the tree it checks planted cases, each with its expected result: an archive with another SHA-256, a shellcheck
warning and a note, workflow errors, a `grep -q` at the end of a pipe in copies of `dev.sh` and `run-unit-suites.sh`, errors in a
`.yaml` workflow and in an action, and Python files
with ruff findings, one allowed; it also runs the tests of `lint-tree.py` (`contrib/devtools/test/test_lint_tree.py`).

The lint runs right after the checkout in `unit-tests`, a job that runs on every pull request commit and push.

## Format

`check.sh --steps format` checks the format of the C and C++ lines a change adds or modifies, against the style of `.clang-format` at the
repository root. The check covers the lines a change adds or modifies: it fails when clang-format would change one of them, or the
indentation or empty lines in front of it. clang-format fits an added line to the unchanged code before it: in code indented otherwise than
the style, an added line is indented to match that code, not by the style's own indentation. clang-format formats such a line together with
the code that forms one unit with it, for example all lines of a call over several lines or of a `#define`; the step prints the expected
formatting of the other lines clang-format would change with them as a note, and, when the step passes, the expected order of `#include`
lines and of `using` declarations, and a change need not take it. Lines a change only deletes are not checked, a block of lines it moves
unchanged counts as existing code, and existing code is not reformatted.

- Files: the `.h`, `.hpp`, `.c`, `.cc` and `.cpp` files tracked by git, outside `src/leveldb/`, `src/secp256k1/`, `src/univalue/`,
  `src/crypto/ctaes/`, `src/scrypt-jane/` and `src/tinyformat.h`. The root `.clang-format` is the only style file: another tracked
  `.clang-format` or a `.clang-format-ignore` fails the step.
- Change: `git diff -U0` from the base to the work tree, so uncommitted changes count, and each untracked file of these types counts as
  wholly added. Locally the base is the merge base of `HEAD` and `origin/master`; `FORMAT_BASE` names another commit. CI sets it to the
  first parent of the checked-out commit (`HEAD^1`; the `unit-tests` checkout has `fetch-depth: 2`): for a pull request the target branch's
  tip, for a push the commit before it. The step prints the range it checks, `format: range <base>..<HEAD>` with full ids.
- Required lines: `contrib/devtools/format-changed-lines.py` runs clang-format with `--lines` of the added and modified lines, with the
  style of `.clang-format` and include and using-declaration sorting off, and maps each change clang-format would make to the lines it
  changes: text within a line and the whitespace at its end count against that line, the empty lines and indentation in front of a line
  against that line. A line of a block of at least 20 letters and digits that the change deletes and adds unchanged, in the same order,
  counts as existing code; lines that hold only whitespace never do. The step fails when an added or modified line is changed: it prints
  `<file>:<line>: <text>` for each, the diff of the file to the file with only those changes (`(required)`), and the rest under
  `NOTE  format: <range>: not required:`.
- Note: when the step passes, `clang-format-diff-19` on the same diff prints the expected formatting of the other lines that clang-format
  formats together with the added and modified lines, and the expected order of `#include` lines and `using` declarations, under a `NOTE`
  line. The step passes with `PASS  format: <range>: the added or modified C++ lines of <n> file(s) are formatted`, or
  `... no added or modified C++ lines` when the change adds or modifies none. The note leaves out files whose name holds a space, because
  `clang-format-diff-19` reads a file name only up to the first space; the check of the added and modified lines covers them. Nothing is
  rewritten.
- Tool: clang-format 19.1.7, the `clang-format-19` and `clang-format-diff-19` of the test image (Debian's `clang-format-19` package, which
  its Dockerfile installs from the image's snapshot). The step uses the image's clang-format-19 and downloads nothing; it stops when the
  image has no clang-format-19 (`FORMAT_TOOL`, a test hook, names another program).
- Where it runs: locally in the `debian.13` image built from `ci/containers/Dockerfile.debian.13` (`FORMAT_IMAGE` names another existing
  image), without network and with the tree read-only; in CI in the `debian.13` test image of the `unit-tests` job. It needs Docker, git
  and Python 3.10 or newer.
- Before the tree, the step runs the tests of `format-changed-lines.py` (`contrib/devtools/test/test_format_changed_lines.py`) and checks
  planted cases, each with its expected result: a clang-format that is missing or prints no 19.1.7 version (the step stops), a
  `.clang-format` with an unknown key, extra style files, and throw-away repositories whose changes it must pass or fail, with the range,
  the required lines and the note, and with `git ls-files -s` and `git status --porcelain` unchanged.

## Warnings as errors

Every mode of the images but `compdb` and `warnings` configures with `--enable-werror`, and so does the build of the tarball in
`dist-check.sh`: a warning of the compiler in the node's C++ code or in LevelDB's, or of the compiler driver at the link of a program
but `yacoin-qt`, fails the build; the linker's own warnings do not. The `warnings` mode counts the warnings instead: with `-Werror`,
a file with a warning fails the build and no count is printed.

Every mode but `compdb`, and the build of the tarball, passes depends' include directories, Qt's module directories too, with
`-isystem` in `CPPFLAGS`: the compiler treats the headers there as system headers and leaves out most warnings located in them. The
directory follows the option without a space, since `windres` gets `CPPFLAGS` too. The release builds with gcc add
`-fno-canonical-system-headers`, so that gcc keeps the paths of these headers as given (`__FILE__`). These classes stay warnings
(`-Wno-error=<class>`):

| Builds | Class | Where |
|---|---|---|
| macOS image, both modes | `deprecated-declarations` | `src/uint256.h`, `src/yacoind.cpp`; in `build` also `src/qt/notificator.cpp` |
| macOS image, both modes | `unused-command-line-argument` | printed at the link of each program |
| `unit-tests-asan` with AddressSanitizer, `functional-tests-asan` | `maybe-uninitialized` | libstdc++'s `<regex>`, included by `src/tokens/tokens.cpp` |

## Static analysis

`./dev.sh container static-analysis` runs clang-tidy and cppcheck over the compile commands of the Debian 13 image's build, configured as
`unit-tests` is (the daemon, `yacoin-cli`, the unit tests and the benchmarks; no GUI). Both tools come from the test image's Debian
snapshot, as its compilers do: `clang-tidy-19` 19.1.7 (through `run-clang-tidy-19`) and `cppcheck` 2.17.1.

```bash
./dev.sh container static-analysis                              # counts per check; full reports in build/docker-debian.13/static-analysis/reports/
STATIC_ANALYSIS_TIMEOUT=3600 ./dev.sh container static-analysis # a longer bound for both tools, in seconds (default 2400)
```

- Files: the entries of the build's compilation database for files under `src/`, outside `src/leveldb/`, `src/secp256k1/`,
  `src/univalue/`, `src/crypto/ctaes/` and `src/scrypt-jane/`; `contrib/devtools/static-analysis.py` writes the two databases the tools
  read into `build/docker-debian.13/static-analysis/analysis/` (cppcheck's without the include paths of depends). A finding counts only in
  those files and in headers under `src/` outside these directories and `src/tinyformat.h`, never in depends' headers or in headers the
  build generates.
- clang-tidy: the checks of `.clang-tidy` at the repository root, a subset of Bitcoin Core's `src/.clang-tidy` at v32.1:
  `modernize-avoid-bind`, `modernize-deprecated-headers`, `modernize-use-default-member-init`, `modernize-use-emplace`,
  `modernize-use-equals-default`, `modernize-use-nullptr`, `performance-for-range-copy`, `performance-inefficient-vector-operation`,
  `performance-unnecessary-copy-initialization`, `readability-avoid-const-params-in-decls`, `readability-const-return-type` and
  `readability-redundant-string-init`. clangd (`ci/containers/clangd.sh`) reads the same file and shows these checks in the editor.
- cppcheck: `--project` with the options `static-analysis.py cppcheck-options` prints: the style, performance and portability classes,
  the Boost macro definitions of `contrib/devtools/cppcheck-boost.cfg` and at most two valueflow iterations per file.
- Output: one line per clang-tidy check (`clang-tidy <check> <count>`), per cppcheck id with a line of its own (`noExplicitConstructor`,
  `cstyleCast`, `passedByValue`, `constParameterReference`, `useInitializationList`, `postfixOperator`) and for the other findings of
  each counted cppcheck class (`cppcheck other-style`, `other-performance`, `other-portability`), then `clang-tidy failed` or
  `cppcheck failed` for a tool that failed, then `total <count>`, the sum of the count lines. A finding that several files report through
  one header counts once. The mode prints no text of the reports.
- A tool failed when it exited with another status than 0, reached the bound, wrote no report, or reported a file it could not analyse
  (a compile error of clang-tidy, a file cppcheck could not parse); the mode still exits 0. `STATIC_ANALYSIS_TIMEOUT` (seconds, at most 9
  digits) bounds both tools together; a tool that reaches the bound, or has no time left to start, counts as failed. The build for the database has a bound of
  1800 s of its own; past it, the mode stops with an `error: ` line.
- Reports, in `build/docker-debian.13/static-analysis/reports/` (recreated with the build directory on every run): `clang-tidy.txt` and
  `cppcheck.txt` (the findings), the tools' other output in `clang-tidy.err`, `cppcheck.out` and `cppcheck.err`, their exit statuses in
  `clang-tidy.status` and `cppcheck.status`, and the count lines in `counts.txt`.

## GitHub Actions

Every job of `.github/workflows/yacoinbuildmultiplatform.yml` that runs docker runs an image built from this directory. The local action
`.github/actions/yacoin-build-image` provides it. The workflow runs on every pull request commit, and on pushes only to `master`,
to `scratch/` branches and to tags; `.github/workflows/depends-sources.yml` runs the same way, without tags, when the depends recipes
change, and on demand. A branch without a pull request therefore gets CI only as a `scratch/` branch.
`.github/workflows/macos-arm64-tests.yml` runs by a timer and when it is started by hand (below).

How a job gets its image:

1. `image-tag.sh` computes the tag `ghcr.io/<owner>/yacoin-build:<image>-<hash>` (`<owner>`: the repository owner, `dev34253`). `<hash>`
   is the first 12 hex digits of a SHA-256 over `Dockerfile.<image>` and every file it COPYs or ADDs (the entrypoint), their contents
   and their mode as git records it;
   `image-tag.sh --inputs <image>` lists them, and the job log shows them. Any change to these files gives a new tag; other files here
   (the scripts, this README) do not.
2. The job asks the GitHub Container Registry whether the tag exists (`registry-state.sh` in the action: the registry API, so "missing"
   and "error" are told apart) and pulls it if so. The job that publishes an image (`functional-tests` for `debian.13`,
   `build-ubuntu-2204`, `build-windows`, `build-macos`, `unit-tests-gcc15` for `ubuntu.26.04`, `build-ubuntu-2204-arm64` for
   `ubuntu.22.04.arm64`) logs in first with the job's token (`packages: write`); the other jobs, `build-macos-arm64` among them,
   ask anonymously, which needs the package to be public. `test-image-tag.sh` checks that exactly these six jobs publish.
3. If the tag is missing, the job builds the image with `docker buildx`. The layer cache is the tag `<image>-buildcache` in the same
   registry repository (`ghcr.io/<owner>/yacoin-build:<image>-buildcache`, `mode=max`); every build reads it, and a failed read (no cache
   yet, or an anonymous read of a private package) only means a build without cache. A pull request that changes an image therefore
   builds and tests that image.
4. On a push to `master`, the job that publishes an image then checks again that the tag is still missing and pushes it, and writes
   the layer cache. On `master` any registry error fails the job instead of leading to a build and a push over an existing tag. Other
   branches, tags and pull requests never write to the registry and fall back to a local build on a registry error (the log says why),
   so the registry only holds images and caches built from `master`.

The workflows and the action pin every published action they use (`actions/checkout`, `actions/cache`, `actions/upload-artifact`,
`actions/download-artifact`, `docker/setup-buildx-action`, `docker/build-push-action`) by commit, with its version in a comment;
`check.sh lint` checks that every `uses:` under `.github/` does. The registry login is `docker login`.

Nothing outside this repository changes what CI builds with: a tag names the files it was built from, and a new image definition is a
reviewed change here. `check.sh` (step `tag`, also `test-image-tag.sh` on its own, which `build-ubuntu-2204` runs first) checks the tags
and that every `docker run` in the workflow runs a tagged image of this directory.

The unit tests run in several jobs of `yacoinbuildmultiplatform.yml`. Six run the image mode of the same name: `unit-tests`,
`unit-tests-asan`, `unit-tests-tsan` and `unit-tests-clang19` in the Debian 13 image, `build-low-difficulty` in the Ubuntu 22.04
image, `unit-tests-gcc15` in the Ubuntu 26.04 image; `build-ubuntu-2204-arm64` runs the `build-arm64` mode of the Ubuntu 22.04
arm64 image (below). `unit-tests` runs them on the mainnet build, `build-low-difficulty` on the low-difficulty build, so a test
that only passes with the mainnet parameters fails in CI, and
`unit-tests-asan` and `unit-tests-tsan` on the mainnet build, under AddressSanitizer, LeakSanitizer and UBSan and under
ThreadSanitizer, `unit-tests-gcc15` and `unit-tests-clang19` on builds with gcc 15 (with `yacoin-qt`) and clang 19 (see the modes
above; each job log shows the first `--version` line of the compilers). `unit-tests-asan` runs as two legs of a matrix, one per sanitizer (`SANITIZE=address`:
AddressSanitizer with LeakSanitizer; `SANITIZE=undefined`: UBSan); each builds `test_bitcoin` with its sanitizer only and runs every
suite. Both legs read the same left-out lists. `unit-tests` then runs the `no-wallet` mode in a second step.
`unit-tests-gcc15` then runs the GUI tests in a second step (`ci/containers/gui-tests.sh`). Each job uploads its unit test logs when it fails (`unit-test-logs`, with the logs of the `no-wallet` step's functional test scripts,
`unit-test-logs-low-difficulty`, `unit-test-logs-asan-<sanitizer>`, `unit-test-logs-tsan`, `unit-test-logs-gcc15` (with the logs of the GUI tests),
`unit-test-logs-clang19`, `unit-test-logs-ubuntu-22.04-arm64-<run attempt>`, kept 14 days).

`build-ubuntu-2204-arm64` runs on a GitHub-hosted arm64 Linux runner (`ubuntu-24.04-arm`), in the Ubuntu 22.04 arm64 image, which it
builds there and publishes on `master`: the release build of `yacoind` and `yacoin-cli` for ARM64 Linux without the GUI, the symbol
and security checks, the file type of both programs, then all unit test suites of its `test_bitcoin`. It uploads
`yacoind-ubuntu-22.04-arm64` and `yacoin-cli-ubuntu-22.04-arm64`. Its image step has a timeout of 35 minutes (a build of the image
retries its package downloads for up to 30), its build step one of 50, the job one of 100, so the logs are still uploaded when the
build step runs out of time. `test-image-tag.sh` checks that it runs that mode on `ubuntu-24.04-arm`, that no job that runs another
image runs on an arm64 runner, and that the job uploads its unit test logs once, only when it fails, named per attempt.

`macos-arm64-tests.yml` starts by itself on `master`, by a timer set to 01:23, 07:23 and 13:23 UTC; GitHub can start it later or leave a
start out. A maintainer can start it by hand on a branch or tag that holds the workflow file: on the Actions page
("macOS arm64 tests", "Run workflow") or with
`gh workflow run macos-arm64-tests.yml -R dev34253/yacoin`, with `--ref <branch or tag> -f run_id=<run id>` for a given run. Its job
`choose-run` (`macos-arm64-choose-run.sh`) takes that run, which must be a run of `yacoinbuildmultiplatform.yml`, belong to this
repository and be of the branch or tag the workflow is started on, or
without an id the newest run of a push to `master` whose job `all-jobs-passed` succeeded, among the newest 20. It checks that the run
still holds the three arm64 macOS programs and prints which run it is. Then `unit-tests-macos-arm64` runs `macos-arm64-tests.sh` on them
on a GitHub-hosted arm64 macOS runner (`macos-26`), with macOS's `/bin/bash` (3.2): `yacoind -version`, `yacoin-cli -version` and all
unit test suites of `test_bitcoin`. It fails when one of them fails and uploads its logs only then
(`unit-test-logs-macos-arm64-<run attempt>`, kept 14 days). When all passed, it uploads the artifact
`macos-arm64-tests-passed-<run id of the tested run>` (the output of both `-version` runs, kept 90 days, as long as the programs). A
timer start that finds this artifact, uploaded by a run of `master`, for the run it would take says so and ends green without a Mac.
GitHub turns the timer off after 60 days without activity in the repository; it is turned on again on the Actions page.
The job `watch-runner` (`macos-arm64-watch-runner.sh`) cancels the run, which then shows as cancelled, when no runner has taken the test
job after 12 minutes. GitHub itself ends a macOS job that got no runner for 15 minutes, and the run then fails. A re-run of only the
test job has no `watch-runner`.
`test-image-tag.sh` checks that the workflow is written as the check expects and that `build-macos-arm64` uploads the three
programs; it tests the three scripts, `macos-arm64-tests.sh` on fake programs and the others against a local server.

The functional tests run in two jobs of the Debian 13 image on the mainnet build, on regtest: `functional-tests`, and `functional-tests-asan` (the mode of the
same name) under AddressSanitizer, LeakSanitizer and UBSan. The scripts listed in `test/functional/regtest-excluded-scripts` run in
`build-low-difficulty` instead, on its build, after its unit tests; it uploads the logs of its failed scripts when one
fails (`functional-test-logs-low-difficulty`, kept 14 days). `functional-tests-asan` runs as two legs of a matrix, each building `yacoind`
and `yacoin-cli` and running one shard of the scripts (`FTEST_SHARD=<leg>/<number of legs>`); a script's shard follows from its
position in the runner's list, so the legs together run every script once and a new script needs no workflow change. Each job uploads
the logs of its failed scripts when it fails (`functional-test-logs`, `functional-test-logs-asan-<shard>`; the latter also holds the
sanitizer report files, kept 14 days). `test-image-tag.sh` also checks that the sanitizer jobs (`unit-tests-asan`, `unit-tests-tsan`,
`functional-tests-asan`) run their modes with ccache off, the legs and shards above, that `functional-tests-asan` restores the
`functional-tests` depends entry and saves none, and that only the `unit-tests-tsan` container runs without the seccomp filter.

The `fuzz-corpus` job runs the mode of the same name of the Debian 13 image: every input of the fuzz corpus once through its target
under AddressSanitizer, LeakSanitizer and UBSan. It replays the committed corpus only and never fuzzes, and uploads its logs when it
fails (`fuzz-corpus-logs`, kept 14 days). `test-image-tag.sh` checks that it runs with ccache off, restores the `functional-tests`
depends entry and saves none.

The `static-analysis` job runs the mode of the same name of the Debian 13 image ([Static analysis](#static-analysis)): advisory static
analysis; counts per check in CI, full reports locally. Its log shows the count lines (one per clang-tidy check, per cppcheck id with a
line of its own, and for the other findings of each of the cppcheck classes style, performance and portability), the "failed" lines and
the total, and nothing else of the tools' reports; it uploads nothing. It runs on pushes to `master` and to `scratch/` branches only, not
on pull requests. Its analysis step cannot fail: its `run:` block turns off the shell's stop on errors and ends with a line that gives
the mode's exit status, whatever the tools find or do. The step's timeout (80 minutes) is above the mode's bounds (30 minutes for the
build, `STATIC_ANALYSIS_TIMEOUT`'s default of 40 minutes for the tools) and the job's (90 minutes) above the step's; an `always()` step
removes the container. It restores the `functional-tests` depends entry, saves none and builds with ccache off. `test-image-tag.sh`
checks the job's condition, its one docker run of the mode, its `run:` block as written, the timeouts against the bounds in
`entrypoint.sh`, the clean-up step, that it uploads nothing and that no upload path names it; planted copies must fail.

The `warnings` job runs the mode of the same name of the Ubuntu 22.04 image. Every CI build compiles with configure's warning flags, which
`src/Makefile.am` adds to `AM_CXXFLAGS` whether or not `CXXFLAGS` is set (depends' `config.site` sets it): the C++ compiles of the node's
sources get them, LevelDB's get the other flags of `AM_CXXFLAGS`; the UniValue and libsecp256k1 sub-builds keep their own flags;
C files and the macOS Objective-C++ files get
none of these flags. The warnings mode configures with `-O1 -g` and depends' headers as system headers. The job log shows the counter's tables and the
locations of every class above its value or without one, and the tables go to the job summary. A class with more unique locations than its
value in `contrib/devtools/warning-counts.json`, or with no value there, fails the job; a class with fewer gets a note, and the pull request
that lowers a count lowers its value in the same change. A value rises only in a pull request of its own for a toolchain change (a compiler
or library version, or the warning flags) that adds locations without a code change, with the old and the new count of each class in its
description. `test-image-tag.sh` checks that the job runs its mode with ccache on and its caches (below), and that the workflow has 22 jobs.

After the mode, the `warnings` job runs `ci/containers/dist-check.sh` in the same image, on the depends prefix and the generated build
system the mode left in the tree (`docker run ... --entrypoint /src/ci/containers/dist-check.sh`; locally the same after
`./dev.sh container warnings`). It configures, in parallel, with `--disable-lcov` and `--enable-lcov=no` (no coverage), with
`--enable-lcov` (coverage), and, with a `db_cxx.h` of Berkeley DB 5.3 first on the include path, without an option and with
`--without-incompatible-bdb` (configure stops) and with `--with-incompatible-bdb` (a warning). It then runs `make dist` out of tree and
checks that the tarball holds every file git tracks, with the content and executable bit of the work tree (`src/clientversion.cpp` as
`git archive` writes it), and else only `MANIFEST`, the list of these files, and files autotools generates;
`src/` and `src/clientversion.cpp` must have the modes 755 and 644. It unpacks the tarball where git
finds no repository, configures it with the depends prefix, `--enable-reduce-exports` and `LDFLAGS=-static-libstdc++`, and builds
`yacoind`, `yacoin-cli` and `test_bitcoin`. `yacoind -version` must show the commit's date. It runs `make check-security`, in the Ubuntu
22.04 image also `make check-symbols`, and every unit test suite. At the end, `make dist` in the unpacked tarball must make a tarball
with the same list of files.
Its files go to `/src/build/docker-<image>/dist`; the job uploads its logs only when it fails.

The jobs also keep the depends packages, depends sources and ccache in the GitHub Actions cache: a ccache entry per job kind and image, and
a depends entry per depends kind and image (the low-difficulty job shares the 22.04 release job's); the kinds are `release`,
`release-arm64` (`build-macos-arm64`, the macOS image's `build-arm64` mode), `functional-tests`, `warnings`, `unit-tests-gcc15`,
`unit-tests-clang19` and, with a ccache entry only, `low-difficulty` and `unit-tests` (`build-ubuntu-2204-arm64` keeps `release`
entries of its own image). The depends entry holds the depends packages and
sources, keyed `<kind>-depends-<image>-<tag hash>-<depends hash>` (the content hash in the image tag and a hash of the depends definitions,
`depends/packages/*.mk`, `patches/`, `Makefile`, `funcs.mk`, `hosts/*.mk` and `builders/*.mk`), and is restored by that exact key only.
The ccache entry is keyed `<kind>-ccache-<image>-<tag hash>-<commit>`; a restoring run takes the newest entry of its kind and image tag. The
ccache is limited to 250 MB in the build jobs and the compiler jobs (`unit-tests-gcc15`, `unit-tests-clang19`), to 1 GB in `unit-tests` (both its modes together) and `functional-tests` and to 500 MB in
`warnings` (`CCACHE_MAXSIZE`).
`build-low-difficulty` uses the `release` depends entry of `ubuntu.22.04` (the same packages) and a ccache entry of its own.
Only pushes to `master` save the entries, each one whose key is missing; after the saving jobs, `prune-caches` keeps the newest entry
per kind, image, entry type and cache version and deletes the others. On a push to `master` the build jobs (`build-ubuntu-2204`,
`build-low-difficulty`, `build-windows`, `build-macos`, `build-macos-arm64`, `build-ubuntu-2204-arm64`) and the compiler jobs (`unit-tests-gcc15`,
`unit-tests-clang19`) only look up their keys (`lookup-only`) and build without a restored cache; they save the entries pull
request runs restore. On a tag push they start without a cache. The compiler jobs' depends entries hold
`<image>/depends-built-<job>` and the depends sources. The other
jobs with a cache step restore on every run. The coverage jobs (`coverage-unit`, `coverage-functional-1`, `coverage-functional-2`) and
the sanitizer jobs (`unit-tests-asan`, `unit-tests-tsan`, `fuzz-corpus`, `functional-tests-asan`), every leg included, restore the
`functional-tests-depends-…` entry (the same image, packages and prefix) and never save one; they build with ccache off, since their
`-O0` or sanitizer objects never match the cached ones; `static-analysis` restores that entry too, saves none and builds with ccache off. `unit-tests` restores the newest ccache entry of its own kind on every run,
saves it only on a push to `master` when the key is missing, restores the `functional-tests` depends entry and saves none;
`warnings` (Ubuntu 22.04 image) keeps a depends and a ccache entry of its own as the other saving jobs do, and uploads only `dist-check.sh`'s logs, when it fails.
`test-image-tag.sh` checks these keys, paths and conditions, that only the build and compiler jobs' restores set `lookup-only`,
that each compiler job's first `docker run` is of its mode with ccache on, that `unit-tests-gcc15`
has one more, the step of the GUI tests, and `unit-tests-clang19` none, that both upload only when they fail, and that
`prune-caches` runs only on a push to `master`, runs no docker, needs every job that saves a cache and is the one job with
`actions: write`, and that every saved key, resolved (the image's tag id, 64 hex digits for the depends hash, 40 for the commit),
matches the pattern `prune-caches` groups the entries by; planted copies of the workflow, each with one change, must fail their named check. `coverage-functional-1` and `-2`
run shard 1/2 and 2/2 of the functional tests (`FTEST_SHARD`), each with its own artifact per attempt and its own outputs.
`coverage-report` downloads the artifact of the attempt each coverage job last ran in, merges the unit tracefile with both shards'
tracefiles, and runs `contrib/devtools/coverage-check.py` with every function extents file.

The last job, `all-jobs-passed`, needs every other job of the workflow and runs whatever their results are
(`if: ${{ always() }}`). It passes only when every needed job's result is `success`; `prune-caches` may also be `skipped` when the run is not a
push to `master`, and `static-analysis` when it is not a push to `master` or to a `scratch/` branch (`ANALYSIS_PUSH`, the
expression of the job's `if:`, which `test-image-tag.sh` compares). Any other result (`failure`, `cancelled`, `abandoned`,
`skipped` or any other value) fails it, so it is the one check that says whether the needed jobs passed. `all-jobs-passed.sh`
here gets the needed jobs' results (`toJSON(needs)`), whether the run is a push to `master` and whether it is a push to `master`
or to a `scratch/` branch through `env:`, prints each job's result and decides, using jq; it fails on empty or malformed input
too. `test-image-tag.sh` tests the script with planted results and checks that the workflow's jobs are plain keys at two spaces
with `jobs:` as the last top-level key, that the workflow uses no `continue-on-error`, that every job runs on an `ubuntu-`
runner, and that `all-jobs-passed` needs every other job, runs always and is written as the check expects; planted copies of the
workflow (a job left out of `needs`, a job added without an entry, a misspelt entry, another `if:`, a commented or quoted job
key, among others) must fail.
