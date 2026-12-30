# Local developer build

`dev.sh` in the repository root wraps a fast build and test loop for regular
development on Linux (tested on Ubuntu 22.04, 8 CPUs). It always builds
against the pinned libraries from `depends/`, never system libraries, so local
builds use the same dependency versions as the CI and release builds.

Builds, test data and logs stay inside the checkout and are ignored by git:

| Path | Contents |
|---|---|
| `build/<variant>/` | Out-of-tree build directories (`build/<host>/<variant>/` for a non-default `DEV_HOST`) |
| `.devbuild/tmp/` | Temporary data directories of unit and functional tests |
| `.devbuild/logs/` | Logs, including one log per unit test suite |

The compiler cache, the built dependencies, the caches of the container runs
and the archives of the lint tools are in one cache directory outside the
checkout, which all checkouts and worktrees of the repository share (see [Shared cache](#shared-cache)): `$DEV_CACHE`, by default
`${XDG_CACHE_HOME:-$HOME/.cache}/yacoin-dev`.

| Path in the cache | Contents |
|---|---|
| `ccache/` | Compiler cache (separate entries per variant) |
| `depends/sources/` | Downloaded source files of the dependencies |
| `depends/<key>/x86_64-pc-linux-gnu/` | Built dependencies (the install prefix; shared by all variants) |
| `depends/<key>/built/`, `depends/<key>/work/` | depends' package cache and work area |
| `container/<key>/` | The cache of `./dev.sh container` (depends packages, depends sources and ccache, per image), one per set of depends inputs |
| `lint/` | The release archives of shellcheck, actionlint and ruff that `ci/containers/check.sh --steps lint` uses |

## One-time setup

Install the host tools (needs sudo):

```sh
sudo apt install build-essential autoconf automake libtool bison bsdmainutils ccache pkg-config python3 gperf curl
```

`dev.sh` configures with `--enable-ccache`, so `configure` stops with "ccache not
found." when there is no `ccache` on `PATH`.

Build the dependencies once. Later runs, in this or any other checkout,
reuse the built packages unless a recipe changes.

```sh
./dev.sh depends        # without Qt, enough for yacoind and all tests
./dev.sh depends qt     # only needed for yacoin-qt
```

Some upstream download hosts accept the connection but never send data.
Depends gives up on a download that stays below
1 KiB/s for 30 s, retries it three times, and then fetches the file from the
depends mirror, so such a host costs about two minutes per file. To skip the
wait, download the file from the mirror into the sources directory of the
cache (`SOURCES_PATH` in the output of `./dev.sh cache`) yourself and run
`./dev.sh depends` again; depends checks the package hash either way. The
mirror is `FALLBACK_DOWNLOAD_PATH` in `depends/Makefile`; it stores every file
under the recipe's file name. For example:

```sh
curl -fL --create-dirs -o "$(./dev.sh cache | sed -n 's/^SOURCES_PATH=//p')/libevent-2.1.13-stable.tar.gz" \
    https://github.com/dev34253/yacoin-depends-sources/releases/download/sources/libevent-2.1.13-stable.tar.gz
```

## Building in the CI containers

On x86_64 Linux, `depends/` builds with gcc 14, gcc 15 and clang 19, and so do YACoin's own sources without the GUI; with the GUI,
depends and the sources build with gcc 15 (`unit-tests-gcc15` below).
The host build needs a C++17 compiler and is for gcc 15 or older; with another compiler, or to run what a CI job runs,
use the CI build images. They need only Docker; `./dev.sh container` builds the image from `ci/containers/` (Docker caches it after
the first time) and runs one mode of it with this checkout mounted:

```sh
./dev.sh container unit-tests                # debian.13 image: test_bitcoin, all suites in parallel, then bench_yacoin once (short)
./dev.sh container no-wallet                 # the build without the wallet: its unit tests, bench_yacoin, feature_help.py and rpc_help.py
./dev.sh container functional-tests          # debian.13 image: mainnet build, the functional tests on regtest, 4 in parallel
./dev.sh container unit-tests-asan           # all unit test suites under ASan/LSan/UBSan (see AddressSanitizer below)
./dev.sh container unit-tests-tsan           # all unit test suites under ThreadSanitizer (see ThreadSanitizer below)
./dev.sh container fuzz-corpus               # the fuzz binary (clang), every input of the fuzz corpus once (doc/fuzzing.md)
./dev.sh container functional-tests-asan     # the functional tests of functional-tests except those listed in test/sanitizer_suppressions/asan-excluded-scripts, under ASan/LSan/UBSan (see AddressSanitizer below)
SANITIZE=undefined ./dev.sh container unit-tests-asan     # one leg of CI's unit-tests-asan: UBSan only (address: ASan and LSan only)
FTEST_SHARD=2/2 ./dev.sh container functional-tests-asan  # one shard of CI's functional-tests-asan
./dev.sh container unit-tests-gcc15          # ubuntu.26.04 image: depends with Qt, yacoind, yacoin-cli, test_bitcoin and yacoin-qt with gcc 15, then all unit test suites (the GUI tests need a second command, see GUI tests below)
./dev.sh container unit-tests-clang19        # debian.13 image: depends without Qt, yacoind, yacoin-cli and test_bitcoin with clang 19, then all unit test suites
./dev.sh container compdb                    # debian.13 image: compile_commands.json for clangd (see Code intelligence below)
./dev.sh container static-analysis           # debian.13 image: clang-tidy and cppcheck, count lines per check; full reports in build/docker-debian.13/static-analysis/reports/
./dev.sh container warnings                  # ubuntu.22.04 image: build with configure's warning flags, its warnings counted per class against contrib/devtools/warning-counts.json
./dev.sh container build-low-difficulty      # ubuntu.22.04 image: low-difficulty release build, its unit tests and the functional tests that need it (see Functional tests below)
./dev.sh container build                     # ubuntu.22.04 image: release build, as the CI release jobs (see below)
./dev.sh container windows                   # Windows release build; macos for macOS
./dev.sh container macos build-arm64         # yacoind and yacoin-cli for arm64 macOS, without the GUI
./dev.sh container build-arm64               # ubuntu.22.04.arm64 image (an arm64 Docker only): yacoind and yacoin-cli for ARM64 Linux without the GUI, then all unit test suites, as the CI job build-ubuntu-2204-arm64
./dev.sh container build-arm64-cross         # ubuntu.22.04.cross-arm64 image (an amd64 Docker only): yacoind, yacoin-cli and test_bitcoin for ARM64 Linux on an x86_64 machine, then the symbol and security checks, then all unit test suites under qemu-aarch64
```

Images: `debian.13`, `ubuntu.22.04`, `ubuntu.26.04`, `ubuntu.22.04.arm64`, `ubuntu.22.04.cross-arm64`, `windows`, `macos`. Modes of the Debian 13 image (gcc 14.2, clang 19):
`unit-tests`, `no-wallet`, `functional-tests`, `unit-tests-asan`, `unit-tests-tsan`, `fuzz-corpus`, `functional-tests-asan`,
`cov-unit`, `cov-functional`, `unit-tests-clang19`, `compdb` and `static-analysis`; of the Ubuntu 22.04 image (gcc 11.4): `build` (its default),
`build-low-difficulty`, `unit-tests`, `no-wallet`, `functional-tests`, `cov-unit`, `cov-functional` and `warnings`; of the Ubuntu
26.04 image (gcc 15.2): `unit-tests-gcc15` only; of the Ubuntu 22.04 arm64 image (gcc 11.4; it builds and runs only on an arm64
Docker): `build-arm64` only, the release build of `yacoind` and `yacoin-cli` for ARM64 Linux without the GUI, then all unit test
suites; `windows` only builds; `macos` builds for x86_64 (`build`, the default) or, with
`build-arm64`, `yacoind`, `yacoin-cli` and `test_bitcoin` for arm64 without the GUI; of the Ubuntu 22.04 cross-arm64 image (gcc 11.4
for `aarch64-linux-gnu`, Ubuntu 22.04's cross compiler, and `qemu-aarch64`; it builds and runs only on an amd64 Docker):
`build-arm64-cross` only, which builds `yacoind`, `yacoin-cli` and `test_bitcoin` for ARM64 Linux on an x86_64 machine and runs
the symbol and security checks, then all unit test suites under `qemu-aarch64`. The programs are cross-compiled with gcc 11.4 for
`aarch64-linux-gnu`, and the unit tests run under `qemu-aarch64` on the x86_64 machine. The CI job `build-ubuntu-2204-arm64`
builds and runs them on an arm64 machine. Without an image, `build`,
`build-low-difficulty`, `warnings` and no mode (`build`) run in `ubuntu.22.04`, `unit-tests-gcc15` in `ubuntu.26.04`, `build-arm64`
in `ubuntu.22.04.arm64`, `build-arm64-cross` in `ubuntu.22.04.cross-arm64`, every other mode in `debian.13`. The release programs
are built in the Ubuntu 22.04 image only (they keep its glibc 2.35 floor), those for ARM64 Linux in the Ubuntu 22.04 arm64 image or,
on an x86_64 machine, the Ubuntu 22.04 cross-arm64 image; the Debian 13, Ubuntu 26.04, Ubuntu 22.04 arm64 and Ubuntu 22.04
cross-arm64 images refuse `build` and `build-low-difficulty`.

- The test modes build out of tree in `build/docker-<image>/<mode>/`, which is recreated on every run, against their own depends without Qt
  in `build/docker-<image>/depends/`; `unit-tests-gcc15` and `unit-tests-clang19` against depends built with their compiler in
  `build/docker-<image>/depends-<mode>/`, and they print the first `--version` line of each compiler they use. Unit test logs are in `build/docker-<image>/unit-tests/unit-test-logs/`, functional test data in
  `build/docker-<image>/functional-tests/test/tmp/`. `warnings` writes the build's output to `build/docker-ubuntu.22.04/warnings/build.log`
  and prints the counts of `contrib/devtools/warning-count.py` (see `ci/containers/README.md`).
- The `build` mode does what the CI release jobs do: depends with Qt into `depends/<host>/` in the checkout (not into the
  shared cache of `./dev.sh depends`), configure in the source tree, make, the symbol check of the programs and the
  security check of the programs and of the static libraries in `EXTRA_LIBRARIES` of `src/Makefile.am` that they link
  (`make -C src check-symbols` and `make -C src check-security`, see `doc/cross-compilation-with-depends-system.md`), and
  `make install` into `release-root/`. `build-low-difficulty` does the same with
  `--enable-low-difficulty-for-development` and then runs all unit test suites of that build's `src/test/test_bitcoin` and the
  functional test scripts listed in `test/functional/regtest-excluded-scripts`, as the CI job `build-low-difficulty` does;
  their logs are in `build/docker-<image>/build-low-difficulty/unit-test-logs/` and `.../build-low-difficulty/test/tmp/`. Because both
  configure in place, out-of-tree builds (`dev.sh` and the test modes) refuse the tree afterwards until `make distclean`. Run release
  builds in a separate clone, for example `git clone . ../yacoin-release && ../yacoin-release/dev.sh container build`.
- Each clone tags its images with a name of its own, `yacoin-build-local-<directory name>-<checksum of its path>:<image>`
  (`ci/containers/run.sh --print-tag <image>` prints it; `LOCAL_REPO` sets another name), so clones with different Dockerfiles never
  retag each other's images; Docker shares the layers of equal ones. `ci/containers/README.md` says how to remove old images.
- Depends packages, depends sources and ccache data are kept per image in `container/<key>/` of the shared cache (`CONTAINER_CACHE` in
  the output of `./dev.sh cache`): one directory per set of depends inputs, its key computed as for `depends/<key>/`, but without the host (see
  [Shared cache](#shared-cache)). All clones with the same recipes use it, so only the first run of an image with those recipes builds
  depends, also in a new clone. Measured on 8 CPUs and 23 GB RAM: the first `./dev.sh container unit-tests` takes about 15 minutes on an
  idle machine, the second 1-2 minutes (all compiles from ccache). `--cache <dir>` gives a run another cache,
  `--no-cache` none; a `.devbuild/container-cache/` in a checkout is used only when passed with `--cache` (moved to the checkout's
  `CONTAINER_CACHE`, it starts that cache warm).
- One container at a time builds depends with a cache: a run holds a lock on it (`run.lock`) until its depends build is done, and a
  second run on that cache waits until then ("Waiting for another container's depends build"); after that both run.
- Each directory holds up to `CCACHE_MAXSIZE` (default 5G) of ccache data per image, plus a few hundred MB of depends packages per
  image and the sources; after a macOS run also the macOS SDK file (about 80 MB), which the first macOS run on a directory
  downloads (it needs the network; see `ci/containers/README.md`, macOS Build Notes). Remove the ones of old recipes once no
  run uses them (`run.sh` gives the files back to you after each run), for example all but this checkout's:

  ```sh
  cache=$(./dev.sh cache | sed -n 's/^DEV_CACHE=//p'); keep=$(./dev.sh cache | sed -n 's/^CONTAINER_CACHE=//p')
  du -sh "$cache"/container/*/
  for d in "$cache"/container/*/; do [ "${d%/}" = "$keep" ] || rm -rf "$d"; done
  ```

- The container runs as root, as in CI; afterwards `ci/containers/run.sh` gives the files it wrote back to you (with rootless Docker or
  Podman they are yours already). Run one container per checkout at a time.
- `JOBS` sets the parallelism (default: all CPUs, 4 for `windows` and `macos`); `FTEST_JOBS` (the parallel scripts of
  `functional-tests`, `functional-tests-asan`, `cov-functional` and `build-low-difficulty`, default 4 as on the CI runners, whatever the
  host's CPU count), `FTEST_SHARD` (the first three: `K/N` runs only shard K of N of the scripts, as the sharded CI jobs do), `SANITIZE` (`unit-tests-asan`:
  `address` or `undefined` builds with that sanitizer only, as one CI leg; unset, both), `BUILDVERSION`,
  `CCACHE_MAXSIZE` (default 5G) and `CCACHE_COMPRESS` are passed on as well. Only values you set are passed on, not `dev.sh`'s own
  defaults for its host builds. Set `FTEST_SHARD` as a prefix of the one command, e.g.
  `FTEST_SHARD=1/2 ./dev.sh container functional-tests-asan`, not exported: `make cov-functional` reads it from the environment
  too. `./dev.sh cov` always runs every script.
- Options of `ci/containers/run.sh` (`--help`) go before the image, for example `./dev.sh container --no-cache unit-tests`,
  `--cpus 4` (a CPU limit for the container, as on a CI runner; in the Linux images the default `JOBS` follows it) or `--src <dir>` for another tree.
- CI runs the images of its jobs, built from `ci/containers/`, under tags that name the files they were built from:
  `ci/containers/image-tag.sh <image>` prints the tag (`ghcr.io/dev34253/yacoin-build:<image>-<hash>`). Images built on `master` are
  published under it, so `docker pull "$(ci/containers/image-tag.sh debian.13)"` gets the image CI uses for this checkout once
  `master` has it; `./dev.sh container` builds it locally instead.
- `ci/containers/README.md` describes the images, how CI builds and publishes them, the image checks (`check.sh`) and the comparison
  with the images CI uses (`parity.sh`).
- Lint: `ci/containers/check.sh --steps lint` checks the CI and developer shell scripts (`dev.sh` among them) with `bash -n`,
  shellcheck 0.11.0 at `--severity=warning` and the pipe check, the workflows with actionlint 1.7.12, the include guards, `using
  namespace` and Boost includes of `src/`, the paths and license files of `doc/assets-attribution.txt`, and the options, paths
  and packages of `contrib/debian/` with
  `contrib/devtools/lint-tree.py`, and the Python files of `test/functional/` and `contrib/` with ruff 0.17.5. The tools run in the
  pinned Ubuntu 22.04 base, so local and CI runs use the same versions; the archives are checked against pinned SHA-256 hashes
  before use. It needs Docker, curl, git and Python 3.10 or newer; the first run downloads the archives and the Ubuntu 22.04 base
  image. The lint runs right after the checkout in `unit-tests`, a job that runs on every pull request commit and push. The scripts
  and checks are listed in `ci/containers/README.md` (Lint), with the allow file and how to lower the recorded Boost value.
- Format: `ci/containers/check.sh --steps format` checks only the C and C++ lines a change adds or modifies, with clang-format 19.1.7 and
  the style of `.clang-format` at the repository root, from the merge base of `HEAD` and `origin/master` to the work tree (uncommitted
  changes and untracked files count; `FORMAT_BASE` names another base). It runs the `clang-format-19` of the `debian.13` image built from
  `ci/containers/Dockerfile.debian.13` and downloads nothing. It needs Docker, git and Python 3.10 or newer. In CI it runs in the
  `debian.13` test image of the `unit-tests` job. What it checks and prints is in `ci/containers/README.md` (Format).

### Code intelligence

clangd gives editors and other LSP clients go to definition, find references and diagnostics. To get them with the compiler flags,
system headers and depends headers of the Debian 13 image (on an x86_64 host with Docker):

```sh
./dev.sh container compdb               # compile_commands.json at the root of the tree (ignored by git); again after build changes
ci/containers/clangd.sh --version       # clangd 19 of the image; the editor starts this script as its clangd
```

- `./dev.sh container compdb` configures as `unit-tests` does (no warnings as errors) and builds under `bear`, which writes the compile commands of that
  build, with the paths inside the container (`/src/...`); a `compile_commands.json` written by a tool on the host does not work with
  `clangd.sh`. A failed run leaves the earlier file as it was, but from the start of a run until one succeeds the headers generated in
  its build directory are missing for clangd. Like every container mode it runs `autogen.sh` in the tree: run no host build of the same
  tree at the same time. Its ccache entries are its own (with `-g`, ccache keys an entry on the working directory).
- clangd reads `.clang-tidy` at the root of the tree and shows the findings of its checks in the editor (see Static analysis in
  `ci/containers/README.md`).
- `ci/containers/clangd.sh` builds this clone's `debian.13` image as `./dev.sh container` does (`--no-image-build` skips that) and
  runs clangd in it on stdin and stdout, with the tree read-only at `/src` and its index in `.cache/clangd/` (ignored by git); other
  arguments go to clangd. Set the editor's clangd command to the script's absolute path in the editor's own spelling of the tree, or add
  `--host-path=<the tree as the editor names it>`: clangd answers with the editor's paths only when they match. The user's clangd
  configuration (`~/.config/clangd/`) is not read; a `.clangd` file in the tree is. The first start indexes the tree in the background
  for some minutes. Details: `ci/containers/README.md` (Code intelligence).

## Build variants

| Variant | Purpose | Configuration |
|---|---|---|
| `dev` | Unit and functional tests, TDD loop | Mainnet consensus, no GUI, `-O1 -g` |
| `release` | Check before a PR | Mainnet, default optimisation |
| `asan` | Memory and UB checks | `dev` plus AddressSanitizer, LeakSanitizer and UBSan |
| `cov` | Coverage (`./dev.sh cov`) | Mainnet consensus, no GUI, `--enable-lcov`, `-O0 -g` |

The unit tests run on the mainnet build (`./dev.sh unit`) and must pass on the
low-difficulty build as well: CI runs them on both (the `unit-tests` job and
the `build-low-difficulty` job). A test that uses mainnet-only
data, such as checkpoints or the genesis block, needs its own part for that
build. The functional tests run on the mainnet build, on regtest, except
those listed in `test/functional/regtest-excluded-scripts`, which run on the
low-difficulty build (see [Functional tests](#functional-tests)).
`./dev.sh container build-low-difficulty` runs the unit tests
and the listed functional tests on the low-difficulty build locally, in the
image of that CI job.

All variants use one ccache directory. Because they're built with `-g`, ccache
keys entries on the build directory, so variants don't share cached objects.
The first build of each variant is therefore a cold build, unless another
checkout has built that variant already (see [Shared cache](#shared-cache)). The `asan` variant builds
secp256k1 without its x86_64 assembly, which doesn't compile under ASan.

## Commands

```sh
./dev.sh build dev                  # build everything in build/dev
./dev.sh build dev test/test_bitcoin  # build one make target, relative to src/
./dev.sh unit                       # all unit test suites, in parallel
./dev.sh unit pow_tests coins_tests # selected suites
./dev.sh check                      # upstream "make check" (serial)
./dev.sh ftest                      # the base functional tests, 4 in parallel
./dev.sh ftest --extended           # the base and the three slow extended scripts
./dev.sh ftest feature_tokens.py    # selected functional tests
./dev.sh asan                       # unit tests under ASan/LSan/UBSan (see AddressSanitizer below)
./dev.sh all                        # build dev, unit, ftest, build release
./dev.sh ccache-stats
./dev.sh cache                      # the paths of the shared cache
```

The target of `./dev.sh build` is a make target relative to `src/` of the
build directory, such as `test/test_bitcoin`. A target written as a path of
the source tree, `src/<path>` (e.g. `src/test/test_bitcoin`), is built as
`<path>`, with a line on stderr naming the target used.

A variant is configured automatically on first use; `./dev.sh configure
<variant>` reconfigures it. `./dev.sh all` runs every step even when one
fails, and ends with a PASS/FAIL summary.

Out-of-tree builds don't work if the source tree itself was configured in
place (`./configure` in the repository root). `dev.sh` stops with a message
in that case; run `make distclean` in the repository root once.

### Shared cache

All checkouts and worktrees of the repository on a machine share one cache
directory, so the first build in a new checkout takes its dependencies and
most of its compiles from the cache. `DEV_CACHE` sets the directory (default
`${XDG_CACHE_HOME:-$HOME/.cache}/yacoin-dev`); `./dev.sh cache` and the help
(`./dev.sh` without arguments) print it. `dev.sh` resolves the path
(symlinks, `..`, a trailing slash), so every spelling of one directory gives
the same paths. To clear the cache, remove the directory; the next
`./dev.sh depends` and builds start cold.

- The built dependencies contain their install prefix, so checkouts share a
  prefix only when their dependency recipes are the same: the directory
  `depends/<key>/` is named after a hash of the files under `depends/` that
  git does not ignore (tracked or not, so a new recipe or patch counts before
  it is added to git) and the host. A checkout with changed recipes gets a new
  directory and builds all packages again into it; the others are not
  touched. Each such directory is a few hundred MB; remove the ones of old
  recipes with the cache or by hand.
- `./dev.sh depends` in two checkouts at once runs one after the other: the
  second waits for a lock (`depends.lock` in the cache). With the same recipes
  it then finds the packages built; with other recipes it builds its own key.
  Builds take no lock.
- depends with nothing to build leaves the prefix as it is, but still checks
  the SHA-256 of every source file and cached package (about 2 s without Qt).
  So `./dev.sh depends` skips depends when the last successful run for these
  recipes had the same inputs, recorded in `depends/<key>/depends.stamp`:
  the make arguments (the Qt choice among them; not the checkout or `JOBS`),
  `DEBUG`, `HOST_ID_SALT`, `BUILD_ID_SALT`, `NO_WALLET` and `NO_QT` from
  the environment, and the full versions of the compilers,
  `ar`, `ranlib` and `strip`, for the build machine and the host. A skipped run does not recheck
  the cached packages; removing the stamp (or the cache) forces a full run.
  The last `./dev.sh depends` or `./dev.sh depends qt` decides
  whether the prefix holds Qt; switching, or a compiler update, replaces the
  prefix, so don't do it while another checkout with the same recipes builds.
- ccache handles parallel use itself. `dev.sh` creates `ccache.conf` before the
  first compile (some ccache 3 releases race for it otherwise) and sets
  `CCACHE_MAXSIZE` to 10G unless set; a `CCACHE_DIR` from the environment is
  ignored.
- Cached objects are shared between checkouts because `dev.sh` builds with
  `-fdebug-prefix-map=<checkout>=.` and `CCACHE_BASEDIR=<checkout>`: debug info
  holds paths relative to the checkout, and `__FILE__` holds paths relative
  to the build directory (ccache passes the compiler relative paths), so an
  object is the same in every checkout. gdb finds the sources when started in the checkout or
  in the build directory; started elsewhere, give it the checkout with
  `directory <checkout>`. Coverage builds keep their own entries per checkout,
  because ccache also keys them on the path of their `.gcda` files, so their
  `.gcno` files name the checkout they are built in.
- A build directory configured against another prefix (after a recipe change,
  or against a prefix inside the checkout, `depends/<host>/`) would mix two
  sets of libraries. `dev.sh` refuses it with a message, which also lists
  the files under `depends/` that git does not track (they count for the
  key); remove the build directory (`rm -rf build/<variant>`) and build
  again. The host builds of
  `dev.sh` do not use `depends/<host>/`, `depends/built/`, `depends/sources/`,
  `depends/work/` or `.devbuild/ccache/` in the checkout. The release modes of
  `./dev.sh container` (`build`, `build-low-difficulty`, `build-arm64`,
  `build-arm64-cross`, `windows`, `macos`, `macos build-arm64`) install
  their dependencies into
  `depends/<host>/`,
  and all container modes use `depends/work/`; with `--no-cache` they also
  use `depends/sources/`, and the release modes `depends/built/`. Remove
  these only when no container build needs them.
- `./dev.sh container` keeps its caches in `container/<key>/` of this cache
  (see [Building in the CI containers](#building-in-the-ci-containers)); the
  host builds do not use them.
- `ci/containers/check.sh --steps lint` keeps the archives of its lint tools
  in `lint/` of this cache and downloads them again when missing or changed.

### TDD loop

1. Write or change a test in `src/test/`.
2. `./dev.sh unit <suite>` rebuilds only `test_bitcoin` and runs that suite.
3. Change the code until it passes, then run `./dev.sh unit` for all suites.
4. Before a PR: `./dev.sh all` and `./dev.sh asan`.

### Unit tests in parallel

`./dev.sh unit` lists the Boost test suites that are on by default and runs each
in its own process (`contrib/devtools/run-unit-suites.sh`; `UNIT_JOBS`, default:
`JOBS`). A suite that is off by default runs when it or one of its cases is named
(`./dev.sh unit <suite>/<case>`). The runner sets `TEST_BITCOIN_PROGRAM` to the
path of the test program. The test fixtures create their data
directories under the temp directory, so every process gets its own `TMPDIR`.
The suites don't use network ports or other shared state. Results are the
same as a serial run. Per-suite logs and `summary.txt` are written to
`.devbuild/logs/unit-<variant>/` (`unit-dev` or `unit-asan`), so `unit` and
`asan` can run at the same time.

A suite passes only if `test_bitcoin` exits with status 0 and its log has
Boost.Test's summary `*** No errors detected`. A suite that exits with 0
without that summary ended before all its test cases ran and is shown as
`FAIL <suite> (no test report)`. The runner starts `test_bitcoin` without any
`BOOST_TEST_*` variable from the environment, so Boost.Test settings for
debugging, such as a log level, need `test_bitcoin` run directly with its
options (see `src/test/README.md`). In `test_bitcoin`, a node shutdown request
(`StartShutdown`, for example after a failed release-mode assertion) prints a
message to stderr and ends the process with a failure status.

### GUI tests

`src/qt/test/test_yacoin-qt` holds the tests that need Qt.
`make` builds it only when it is named, and `make install` does not
install it. It needs a build with the GUI, the wallet and the tests, and no display. These commands build and run it as CI's
`unit-tests-gcc15` job does:

```sh
./dev.sh container unit-tests-gcc15
docker run --rm --init -v "$PWD":/src --entrypoint /src/ci/containers/gui-tests.sh "$(ci/containers/run.sh --print-tag ubuntu.26.04)"
```

The second command can be repeated after a change, and takes suites to run as arguments (e.g. `editaddressdialog_tests`). The logs are in
`build/docker-ubuntu.26.04/unit-tests-gcc15/gui-test-logs/`. The files it writes belong to root until the next `./dev.sh container` run.

### AddressSanitizer, LeakSanitizer and UBSan

`./dev.sh asan [suite...]` builds `test_bitcoin` in `build/asan` with
`-fsanitize=address,undefined -fno-omit-frame-pointer
-fno-sanitize-recover=undefined` and runs the suites like `./dev.sh unit`,
with these runtime options:

- `ASAN_OPTIONS=detect_leaks=1`: LeakSanitizer checks for leaks at exit.
- `LSAN_OPTIONS=suppressions=<checkout>/test/sanitizer_suppressions/lsan`.
- `UBSAN_OPTIONS=print_stacktrace=1`: every UBSan report has its stack.

Options of your own in these variables are kept and come after the defaults,
so they win; the suppression file is always added last. A report that is not
suppressed fails its suite: AddressSanitizer and UBSan stop the process at
the first report, LeakSanitizer reports at exit and ends the process with a
failure status.

`test/sanitizer_suppressions/lsan` holds the LeakSanitizer suppressions of the
unit and the functional test runs. Each entry names a library or one of its
functions, or one function of the node, never a test or a suite, with a
one-line reason above it; a leak in a test is fixed in the test.

`test/sanitizer_suppressions/asan-excluded-cases` lists the unit test cases
these runs leave out: one test case path (`suite/case`) per line, with the
reason in a comment above it (`#` starts a comment). `run-unit-suites.sh
--exclude-cases <list>` leaves them out of every suite it runs, so the other
cases of their suites still run, and the other unit test runs (`./dev.sh unit`,
the `unit-tests`, `unit-tests-tsan` and coverage jobs) run them as usual. A
listed case that is not a test case of `test_bitcoin` fails the run before any
suite runs. A case of a suite that is off by default cannot be listed; list the
case that starts it. `run-unit-suites.sh` runs under bash 3.2 and newer; `--exclude-cases`
needs bash 4 or newer and is refused under an older bash.

CI runs the same sanitizers, runtime options and left-out list in the
`unit-tests-asan` job (the `unit-tests-asan` mode of the Debian 13 image;
the other images refuse it), like the other jobs on every pull request commit
and every push to `master`. The mode compiles with `-g1` instead of `-g`:
`-g1` keeps symbolized stack traces with file and line; the generated code is
the same as with `-g` (objects compared after `objcopy --strip-debug`). The job
runs as
two legs, `SANITIZE=address` (AddressSanitizer with LeakSanitizer) and
`SANITIZE=undefined` (UBSan), each building `test_bitcoin` with its sanitizer
only and running every suite; both legs read the same left-out lists.
`./dev.sh container unit-tests-asan` runs the mode locally with
both sanitizers in one build, `SANITIZE=address` or `SANITIZE=undefined` in
front runs one leg; ccache is off (`CCACHE_DISABLE=1`), as in CI. Its logs are
in `build/docker-debian.13/unit-tests-asan/unit-test-logs/`.

The functional tests run under the same sanitizers in the
`functional-tests-asan` job; `./dev.sh container functional-tests-asan` runs
it locally, with ccache off. The mode builds `yacoind` and `yacoin-cli` with
mainnet consensus, the same compiler flags and both sanitizer
runtimes linked in (`-static-libasan -static-libubsan`), and runs every
functional test script except those listed in
`test/sanitizer_suppressions/asan-excluded-scripts` (below) and those
`functional-tests` leaves out, the extended ones
too, `FTEST_JOBS` at a time, with
the runtime options above plus `print_suppressions=0` and `handle_segv=0` (a
segmentation fault ends the process with the signal, as in the other
functional runs). The runner's
`--sanitizer-logs <dir>` option (a relative `<dir>` is taken from the
runner's working directory) sets the sanitizers' `log_path` for each
script, so every process a script starts (nodes, `yacoin-cli`, processes the
script runs directly) writes its reports to
`<dir>/<script's test directory>.<executable>.<pid>` instead of its stderr. A
script with a report fails, whatever its own outcome, and the runner prints
the report with it; the mode prints every report file at the end and fails if
there is one. The files are in
`build/docker-debian.13/functional-tests-asan/sanitizer-logs/`, the data of
failed scripts in the mode's `test/tmp/`. In CI the job runs as two legs,
each building the same binaries (with `-g1`, as `unit-tests-asan`) and
running one shard of the scripts (`FTEST_SHARD=1/2` and `2/2`, below);
`FTEST_SHARD=1/2 ./dev.sh container functional-tests-asan` runs one shard
locally.

`test/sanitizer_suppressions/asan-excluded-scripts` lists the functional test
scripts the mode leaves out: one script name (with `.py`) per line, with the
reason in a comment above it (`#` starts a comment). The runner's
`--exclude-file <list>` leaves them out (the option can be given more than
once); the other functional test runs (`functional-tests`,
`coverage-functional-1` and `-2`) run them as usual. A listed name
that is not a test script of the runner fails the run.

### ThreadSanitizer

`./dev.sh container unit-tests-tsan` builds `test_bitcoin` in
`build/docker-debian.13/unit-tests-tsan/` with `-O1 -g -fsanitize=thread
-fno-omit-frame-pointer` (mainnet consensus) and runs every suite like
`unit-tests`, with
`TSAN_OPTIONS=suppressions=<checkout>/test/sanitizer_suppressions/tsan:halt_on_error=0:second_deadlock_stack=1`:
every report of a run is printed, the process goes on and ends with a failure
status, so the suite fails. Logs are in the mode's `unit-test-logs/`. The mode
runs only in the Debian 13 image (its gcc 14 is the setup it is verified
with); `run.sh` starts it with ccache off (`CCACHE_DISABLE=1`), as CI does.

gcc 14's ThreadSanitizer runtime stops at start under the address
randomisation of current kernels, so configure, whose test programs are
linked with it, and the suites run under `setarch -R`, which Docker's default
seccomp filter refuses: `run.sh` starts this mode with
`--security-opt seccomp=unconfined`, and the mode stops before the build with
a message when it cannot turn the randomisation off. After configure, the
mode stops with a message naming the `config.log` and the check, or the
missing `config.log`, unless the build and its two sub-configures answered as
a native build does (not cross compiling, not big-endian, a working native
compiler for `src/secp256k1` when it checks for one).

`test/sanitizer_suppressions/tsan` holds the ThreadSanitizer suppressions.
Each entry names a library or one of its functions, never a test or a suite,
with a one-line reason above it; a race in a test is fixed in the test.

CI runs the same mode in the `unit-tests-tsan` job, like the other jobs on
every pull request commit and every push to `master`.

### Fuzzing

`./dev.sh container fuzz-corpus` builds the libFuzzer binary
`src/test/fuzz/fuzz` with clang under ASan/LSan/UBSan and runs every input of
the corpus in `test/fuzz/corpus/` once through its target, as the CI job
`fuzz-corpus` does. [fuzzing.md](fuzzing.md) describes the targets, the build
(`configure --enable-fuzz`), how to fuzz locally and how inputs are added to
the corpus.

### Benchmarks

`configure --enable-bench` builds the benchmark binary `src/bench/bench_yacoin`
(make target `bench/bench_yacoin` in `src/`); `dev.sh`'s variants don't. The
`unit-tests` mode of `./dev.sh container` builds it and runs every benchmark
once in a short mode after the unit tests, as the CI job `unit-tests` does.
[benchmarking.md](benchmarking.md) describes the benchmarks, the options and
the output.

### Functional tests

The functional test framework is supported on Python 3.10 or later (CI runs
it with Python 3.13 in the Debian 13 image and 3.10 in the Ubuntu 22.04
image); older versions are not tested.

`./dev.sh ftest` runs the scripts on the `dev` build, on regtest, but those
listed in `test/functional/regtest-excluded-scripts` (scripts named on the
command line run as given), `FTEST_JOBS` in parallel (default 4;
`FTEST_JOBS=1` for a serial run). Each script gets its own data directory under
`.devbuild/tmp/` and its own ports, and the runner builds the shared chain cache
once before starting the scripts.

`test/functional/test_runner.py --shard K/N` runs shard K of N of the scripts
it selects: those whose position in the runner's list (counted from 0) modulo
N is K-1, applied after every other selection (`--extended`, `--exclude`,
`--exclude-file`, `--filter`, named scripts). So the N shards together run
each selected script once, a new script lands in a shard by itself, and a
script's shard does not depend on timing. A shard without scripts is no
error. The sharded CI jobs (`functional-tests-asan`, `coverage-functional-1`
and `-2`) use it through `FTEST_SHARD`. A selection that ends without a
script (for example `--include-file L --exclude-file L`, only names that are
no script of the runner, or a `--filter` that matches none) fails the run.
A Python file in `test/functional/` that is in none of the runner's lists
(`BASE_SCRIPTS`, `EXTENDED_SCRIPTS`, and `NON_SCRIPTS` for files that are no
test scripts) stops a run with an error before its first script. `--ci`
interrupts a script that runs longer than 40 minutes; without it a script has
no time limit.

A script fails when it exits with a code other than 0, when it exits with 0
but writes to stderr, or when it has a sanitizer report (see
"AddressSanitizer, LeakSanitizer and UBSan" above), whatever its exit code. A
script that skips itself (exit code 77) fails as well, unless it is in
`EXPECTED_SKIPS` of `test_runner.py`; for a build without an optional part,
`--allow-skips` lets every script skip itself (`./dev.sh ftest --allow-skips`).
A build without `yacoind` fails the run. The runner prints
the stdout and stderr of a failed script under a header with its exit code,
`<script> failed (exit code N), Duration: T s`; a script ended by a signal
shows the negative code and the signal's name (`exit code -15, signal
SIGTERM`). A failed script keeps its test directory (`test_framework.log` and
the nodes' data directories) under the run's `test_runner_<date>_<time>/`,
and the runner prints its path after the header. The runner starts every script
with `--nocleanup` and itself removes the test directory of a script that
passed or was skipped, and the run's directory when nothing is left in it. With
`--nocleanup`, `--noshutdown` or `--perf` passed on to the scripts, it adds
nothing and removes no test directory. With `--failfast`, the directories of
the scripts that are still running or not yet reported when the run stops
stay as well. The runner creates the run's directory after it has selected its
scripts; a run that stops earlier, for example on an include- or exclude-file
error, leaves none.

The nodes of a script run on regtest; a script that runs on main sets
`self.chain = 'main'` and says why in a comment, and goes into
`test/functional/regtest-excluded-scripts` (the runs on the mainnet build
select `--chain=regtest`; the list may name scripts on either chain, and the
low-difficulty run of the listed scripts runs them without `--chain`). On
regtest a node keeps its chain files (`debug.log`, `blocks/`, `chainstate/`,
wallets, `mempool.dat`) in `<datadir>/regtest`; `TestNode.chain_path(...)`
gives their paths on either chain. Every test node's `yacoin.conf` has
`connect=0` and `listen=1`, so test nodes connect only to the nodes of their
test (a node started with its own `-connect` gets only its own values), and on
regtest a `maxtipage` line, so regtest test nodes leave initial download
whatever the age of their tip. A regtest fork height above 1 also moves the
Heliopolis height to the fork height. A script that sets
`self.all_activation_heights_zero = True` starts its regtest nodes with every
activation height at 0, the token height included; it cannot be combined with a
`block_fork_1_0` other than 0 or with main.

`test_runner.py --chain <chain>` runs only the selected scripts whose nodes
run on that chain: those with a `self.chain = '<chain>'` line (a script
without one runs on `regtest`), applied before `--shard`; the block cache is then
built for that chain only (`create_cache.py --cachechain`). A selection without
such a script, or a script whose line names another chain than `main` or
`regtest`, fails the run. The functional test modes and jobs on the mainnet
build (`functional-tests`, `functional-tests-asan`, `cov-functional`) run
`test_runner.py --chain=regtest`, but the scripts listed in
`test/functional/regtest-excluded-scripts` (one script name per line, with
the reason in a comment above it; `--exclude-file`). The `build-low-difficulty`
mode, and with it the CI job `build-low-difficulty`, runs the
listed scripts on its build (`test_runner.py --include-file`: only the scripts
of a list, in its format). A script that is not listed also
runs directly against a `dev` build: `test/functional/<script> --configfile=build/dev/test/config.ini`.

Two runner invocations on the same build directory at the same time do
interfere: each run without `--keepcache` deletes `build/dev/test/cache`
while the other may be copying it, and both number their scripts' port seeds
from 0. For a second, concurrent run, set `TEST_RUNNER_PORT_MIN` to a range the
first doesn't use (the default base is 11000 and a run uses 10000 ports, so
e.g. `TEST_RUNNER_PORT_MIN=22000`) and pass `--keepcache`. A script run
directly (`test/functional/<script>.py --configfile=build/dev/test/config.ini`)
keeps its cache in `test/cache` and takes its port seed from its process id,
so it only needs `TEST_RUNNER_PORT_MIN` to stay clear of a runner's ports.

## Code coverage

Needs lcov 2.6 or newer, which configure checks for. Ubuntu 22.04 and 24.04
and Debian 13 ship older versions; the Debian 13 and Ubuntu 22.04 build
images have it (`./dev.sh container cov-unit`, `cov-functional`, in the
Debian 13 image as CI), or install a release from
<https://github.com/linux-test-project/lcov/releases> as
`ci/containers/Dockerfile.debian.13` does, with its Perl modules
(`libcapture-tiny-perl libdatetime-perl libdevel-stacktrace-perl
libjson-xs-perl libtimedate-perl` on Debian and Ubuntu). `gcov` must match the compiler
version.

```sh
./dev.sh cov
```

`./dev.sh cov` runs both targets on one coverage build with mainnet
consensus, `build/cov` (`--enable-lcov`, `-O0 -g`), as CI runs the tests:

| Make target | Runs |
|---|---|
| `make cov-unit` | `test_bitcoin` (all unit tests) |
| `make cov-functional` | The functional tests on regtest, but those listed in `test/functional/regtest-excluded-scripts`: `FTEST_JOBS` scripts in parallel (default 4), with `--timeout-factor=$(FTEST_TIMEOUT_FACTOR)` (default 4); `make cov-functional FTEST_SHARD=K/N` runs only shard K of N of them (`./dev.sh cov` runs all) |

Each target zeroes the counters, records a baseline (so files that are never
executed still count), runs the tests, and keeps the coverage even if tests
fail. It then removes vendored and test code (leveldb, secp256k1, univalue, ctaes,
`src/test`, `src/wallet/test`) and writes an HTML report. Each also writes
the extents of the functions of `src/` (first and last line, from gcov's JSON
output; `contrib/devtools/coverage-functions.py`) next to its tracefile.
`./dev.sh cov` then merges both results, writes line, function and branch
coverage to `.devbuild/coverage/` and runs the coverage check
(`./dev.sh cov-check`, below), whose result counts in its exit status:

- `unit/index.html`, `unit.info`, `unit_functions.json`
- `functional/index.html`, `functional.info`, `functional_functions.json`
- `total/index.html`, `total.info`, with both merged

Notes:

- The coverage counts the mainnet build only: lines inside
  `LOW_DIFFICULTY_FOR_DEVELOPMENT` blocks, and the functional test scripts
  listed in `test/functional/regtest-excluded-scripts`, are not measured.
- Every lcov, geninfo and genhtml call takes its settings from
  `contrib/devtools/coverage-lcovrc` (configure passes it with
  `--config-file`), and from no system or user lcovrc.
- In the build image (`./dev.sh container cov-unit`, `cov-functional`), with
  the depends packages cached and no ccache hits, `cov-unit` takes about 15
  minutes on 8 CPUs (build about 7, tests about 7, captures about 1) and
  `cov-functional` about 16 (build about 7, the scripts in parallel about 8,
  captures about 1). The unit test time is bounded by
  `transaction_tests/test_big_transaction` (about 7 minutes).
- To keep that time down, the captures run `geninfo --parallel`
  (`contrib/devtools/coverage-capture.sh`), the baseline is captured while
  the tests run, and the unit test suites run in parallel
  (`contrib/devtools/run-unit-suites.sh`, the runner `./dev.sh unit` uses).
  `COV_JOBS` sets the number of processes (default: all CPUs), e.g.
  `make cov-unit COV_JOBS=4`.
- Branch coverage counts the branches of decisions in the code (`if`,
  loops, `switch`, `?:`, `&&`, `||`), not the other branches gcc records at
  `-O0`. lcov's filters (`coverage-lcovrc`) remove a call's exception edge
  together with its normal return edge, a block left with one branch, the
  branches of lines without a conditional expression (lcov checks the source
  text; e.g. the cleanup at a closing brace, a catch clause), and the
  branches of lines with `LogPrintf`, `LogPrint`, `assert` or `Yassert`: the
  logging macros expand to a try/catch whose handler only runs for an invalid
  format string, and the failure path of an assert ends the process (that of
  `Yassert` requests a node shutdown). Line coverage is not filtered. What this
  costs: a decision on a log or assert line is not counted, and neither is
  a decision whose branches gcc puts on a line without a conditional
  operator (the continuation line of a condition over several lines, a
  `do {` line, a `BOOST_FOREACH` loop).
- The coverage build updates its counters atomically (`--enable-lcov` adds
  `-fprofile-update=atomic`), as several threads of one process update the
  same counters. A negative count is an lcov error: the capture fails, and
  the target makes its report from the baseline and then fails with
  "capturing the ... counters failed".
- Assembly (`scrypt-x86_64.S`) and the vendored libraries aren't measured.
- Nodes that the functional tests kill with SIGKILL don't write their
  counters, so code that only those nodes ran is under-reported.
- The targets also work without `dev.sh`: configure a build with
  `--enable-lcov` and run `make cov-unit` or `make cov-functional` in it.
  With depends, make re-runs configure by itself when `configure.ac` or a
  `Makefile.am` changed, and that re-run only finds the depends libraries if
  `CONFIG_SITE` is set for make too, or if the build was configured with
  `--prefix=$PWD/depends/<host>`. `dev.sh` exports `CONFIG_SITE` for this
  reason.

### Coverage targets

`contrib/devtools/coverage-targets.json` holds the coverage targets: a
tolerance, the recorded overall unit line coverage of `src/`, the tiers
(`tier-1`: 90 % of lines and 70 % of branches from unit tests; `tier-2`: 90 %
of lines from unit and functional tests together and 50 % from unit tests),
and one entry per file, or per named functions of a file, with a target and a
`met` flag, or with recorded values. Entries are grouped: `tier-1`, `tier-2`,
`guarded` (files already at the Tier 1 target; they must be recorded as met),
`prerequisite` (further files with their own targets) and `consensus` (the
recorded unit branch values of 18 consensus-critical files, each beside the
file's entry with a target). An entry whose code has no branches says so with
`"no_branches": true`. The file is strict JSON and holds nothing else.
`contrib/devtools/coverage-check.py` checks the tracefiles against it:

```sh
./dev.sh cov-check                                # the table, after ./dev.sh cov
./dev.sh cov-check --per-function src/init.cpp    # coverage per function of one file
```

The check prints unit and combined ("all") line and branch coverage of every
entry, its target and its status, and the overall unit line coverage of
`src/`. It **fails** when an entry with `"met": true` is below its target, or
when a recorded value (or the overall value) is more than the tolerance (0.1
percentage point) below the recorded value. It only reports entries below
their target, entries that meet their target but are not recorded as met
("record as met"), and recorded values that rose by at least the tolerance
("record the new value"). It also **fails** when the tracefiles have no data
for a metric an entry names or for the overall value, and when an entry marked
`"no_branches": true` has branches. Recording is manual: the change that meets
a target sets `"met": true`, and the one that raises a recorded value writes
the new value, in the same change.

A file's recorded unit branch value may be lowered only when tested dead code
is deleted, no branch outside the deleted code loses a hit, and the file stays
at its tier's target; the pull request's description gives the arithmetic
(covered and total branches, before and after). Any other fall needs a test,
not a lower number.

A function target, and `--per-function`, count the lines and branches inside
each function's extent as gcov reports it (`*_functions.json`), so a lambda's
lines count in the enclosing function and in its own row, and the lines
between functions count nowhere. Names in a target's `functions` list match
the demangled name without return type, parameter list, qualifiers and ABI
tags (`CScript::operator<<`; `HelpMessage` for
`HelpMessage[abi:cxx11](HelpMessageMode)`); a lambda keeps the enclosing
function, e.g. `ns::f(int)::{lambda(int)#1}::operator()`. A name that matches
nothing is an error. The script's own tests:
`python3 -I -B -m unittest discover -s contrib/devtools/test`.

CI measures the same in four jobs: `coverage-unit`, and `coverage-functional-1`
and `coverage-functional-2` (the `cov-unit` and `cov-functional` modes of the
Debian 13 image; the two functional jobs run shard 1/2 and 2/2 of the
scripts, `FTEST_SHARD`) upload their tracefiles, function extents and HTML
reports as artifacts; `coverage-report` merges the unit tracefile with both
shards', passes every function extents file to the check, uploads the
combined tracefile and report, and
runs the check (with `--root /src`, where the image mounts the tree), with
the table in the job summary.

## Reference timings

Ubuntu 22.04, 8 CPUs, 15 GB RAM.

| Step | Time |
|---|---|
| `depends` without Qt (first run, including downloads) | 6 min 9 s ¹ |
| Configure one variant | 48 s |
| Clean build of a variant, cold ccache | 6 min 52 s – 7 min 55 s |
| Rebuild of a variant after reconfiguring it, warm ccache | 67 s |
| `depends` in another checkout with the same recipes (shared cache) | 0 s |
| First build of a variant in another checkout, same variant built before (shared cache) | 46 – 64 s (most of it configure) |
| Rebuild `test_bitcoin` after changing one source file | 7 s |
| All unit tests, serial | 29 s |
| All unit tests, parallel (`./dev.sh unit`) | 15 s |
| All functional tests, serial (`FTEST_JOBS=1 ./dev.sh ftest`) | 4 min 20 s |
| All functional tests, 4 in parallel (`./dev.sh ftest`) | 73 s |

¹ Measured in the Ubuntu 22.04 CI image, on 8 CPUs and 23 GB RAM.

The parallel unit test time is bounded by `transaction_tests/test_big_transaction`
(about 17 s at `-O1`).

## Baseline test results

Each line says when and on which state of `master` it was measured.

- Unit tests (CI `unit-tests` job, 2026-11-24, `master` e7be4d31): 95 of 95
  suites pass.
- Unit tests on the low-difficulty build (CI, 2026-11-24, `master` e7be4d31):
  95 of 95 suites pass.
- Functional tests (CI `functional-tests` job, 2026-11-24, `master` e7be4d31):
  117 of 117 test runs pass, none skipped (a script run with arguments counts
  separately).
- Every unit test file in `src/test/` and `src/wallet/test/` is compiled.

## Notes

- `aclocal.m4` and the libtool and automake helper files under `build-aux/`
  are generated by `autogen.sh` with the local autotools versions and are not
  tracked by git.
- The ccache on `PATH` is used (`configure` finds it there), always with the
  cache in the `ccache/` directory of the shared cache (a `CCACHE_DIR` from
  the environment is ignored); `./dev.sh ccache-stats` queries it.
- Environment overrides:
  - `DEV_CACHE`: the shared cache directory, default
    `${XDG_CACHE_HOME:-$HOME/.cache}/yacoin-dev`.
  - `DEV_HOST`: depends target triplet, default `x86_64-pc-linux-gnu`. Other
    hosts build in `build/<host>/<variant>/`.
  - `JOBS`: make jobs, default the number of CPUs.
  - `UNIT_JOBS`: parallel unit test suites, default `JOBS`.
  - `FTEST_JOBS`: parallel functional test scripts, default 4 (`ftest` and
    `cov`).
  - `FTEST_TIMEOUT_FACTOR`: the `--timeout-factor` of the functional test
    scripts of `cov` and of the container mode `cov-functional`, default 4.
