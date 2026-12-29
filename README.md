<img src="src/qt/res/icons/yacoin-128.png" alt="YACoin logo" width="128">

# YACoin

[![Yacoin multi platform build](https://github.com/dev34253/yacoin/actions/workflows/yacoinbuildmultiplatform.yml/badge.svg?branch=master)](https://github.com/dev34253/yacoin/actions/workflows/yacoinbuildmultiplatform.yml)

YACoin (YAC) is a proof-of-work cryptocurrency. It started in 2013 as a rename of NovaCoin ([`COPYING`](COPYING)). This repository holds
the YACoin node: the daemon `yacoind`, the RPC client `yacoin-cli` and the GUI wallet `yacoin-qt` ([`src/Makefile.am`](src/Makefile.am),
[`src/Makefile.qt.include`](src/Makefile.qt.include)). The code base is C++17 ([`configure.ac`](configure.ac)) from the Bitcoin Core 0.15
era, built with autotools, with YACoin's own consensus rules.

## The chain

Since the Heliopolis hard fork at block 1890000 every block is a proof-of-work block
([`src/chainparams.cpp`](src/chainparams.cpp)). Proof of stake is historical: the node still validates the older proof-of-stake blocks below
that height ([`src/kernel.cpp`](src/kernel.cpp)), and it has no staking code.

| Item | Value | Defined in |
|---|---|---|
| Proof of work | scrypt-jane with Keccak-512 and ChaCha20/8; the scrypt hash of the block header is the block hash | [`src/Makefile.am`](src/Makefile.am), [`src/scrypt.cpp`](src/scrypt.cpp), [`src/primitives/block.h`](src/primitives/block.h) |
| N-factor | fixed at 21 for block version 7 and later, which every block from 1890000 must use: N = 2^22, 512 MiB of memory per hash | [`src/init.cpp`](src/init.cpp), [`src/primitives/block.h`](src/primitives/block.h), [`src/validation.cpp`](src/validation.cpp), [`src/scrypt-jane/scrypt-jane.c`](src/scrypt-jane/scrypt-jane.c) |
| Block target | 60 seconds | [`src/chainparams.cpp`](src/chainparams.cpp) |
| Block reward | about 2 % of the money supply a year: money supply before the epoch × 0.02 / 525960, the same for all 21000 blocks of an epoch | [`src/validation.cpp`](src/validation.cpp), [`src/validation.h`](src/validation.h), [`src/init.cpp`](src/init.cpp) |
| Difficulty | retargets once per 21000-block epoch | [`src/pow.cpp`](src/pow.cpp) |
| Tokens | token rules apply from block 1911211 | [`src/chainparams.cpp`](src/chainparams.cpp), [`src/validation.cpp`](src/validation.cpp), [`src/tokens/`](src/tokens/) |
| Networks | mainnet and regtest (`-regtest`); `-testnet` is not available | [`src/chainparams.cpp`](src/chainparams.cpp) |
| Ports | P2P 7688; RPC 7687 on mainnet, 17687 on regtest | [`src/protocol.h`](src/protocol.h), [`src/chainparamsbase.cpp`](src/chainparamsbase.cpp) |
| Version | 1.11.0 | [`configure.ac`](configure.ac) |

## Build

[`dev.sh`](dev.sh) builds against the pinned libraries in `depends/`, never against system libraries. On x86_64 Linux, `depends/` builds
with gcc 14, gcc 15 and clang 19, and so do YACoin's own sources without the GUI; with the GUI, depends and the sources build with
gcc 15 (see [`doc/developer-build.md`](doc/developer-build.md)). The host build below needs a C++17 compiler and is for gcc 15 or older; with another
compiler, build in the CI images.

### In the CI images (needs only Docker)

`./dev.sh container` builds an image from [`ci/containers/`](ci/containers/) and runs one of its modes on this checkout. The images are
`debian.13` (the test modes, by default), `ubuntu.22.04` (the release builds and `warnings`, by default for them), `ubuntu.26.04`
(`unit-tests-gcc15`, by default for it), `ubuntu.22.04.arm64` (`build-arm64`, by default for it: `yacoind` and `yacoin-cli` for ARM64
Linux without the GUI, then their unit tests; on an arm64 Docker only), `ubuntu.22.04.cross-arm64` (`build-arm64-cross`, by default
for it: `yacoind`, `yacoin-cli` and `test_bitcoin` for ARM64 Linux on an x86_64 machine, then the symbol and security checks, then all
unit test suites under `qemu-aarch64`; on an amd64 Docker only), `windows` and `macos`;
the `macos` image builds for x86_64 by default and, with the mode `build-arm64`, `yacoind` and `yacoin-cli` for arm64 without the GUI.

```sh
./dev.sh container unit-tests                # build test_bitcoin and run all unit test suites
./dev.sh container functional-tests          # mainnet build, then the functional tests on regtest, 4 in parallel
./dev.sh container build-low-difficulty      # low-difficulty build, its unit tests and the functional tests listed in test/functional/regtest-excluded-scripts
./dev.sh container unit-tests-asan           # all unit test suites under ASan, LSan and UBSan in one build (CI runs one leg per sanitizer)
./dev.sh container unit-tests-tsan           # all unit test suites under ThreadSanitizer, as CI's unit-tests-tsan job
./dev.sh container unit-tests-gcc15          # depends with Qt and the programs with gcc 15, yacoin-qt too, then all unit test suites, as CI's unit-tests-gcc15 job does before the GUI tests
./dev.sh container unit-tests-clang19        # depends without Qt and the programs with clang 19, then all unit test suites, as CI's unit-tests-clang19 job
./dev.sh container functional-tests-asan     # the functional tests of functional-tests except those listed in test/sanitizer_suppressions/asan-excluded-scripts, under ASan, LSan and UBSan, as CI's functional-tests-asan job
SANITIZE=address ./dev.sh container unit-tests-asan      # one leg of CI's unit-tests-asan (address: ASan and LSan; undefined: UBSan)
FTEST_SHARD=1/2 ./dev.sh container functional-tests-asan  # one shard of CI's functional-tests-asan (1/2 or 2/2)
./dev.sh container warnings                  # build with configure's warning flags, its warnings counted per class against contrib/devtools/warning-counts.json, as CI's warnings job
./dev.sh container compdb                    # compile_commands.json for clangd, which ci/containers/clangd.sh runs in the debian.13 image
./dev.sh container static-analysis           # clang-tidy and cppcheck counts per check; full reports in build/docker-debian.13/static-analysis/reports/
```

The build modes (`build`, `build-low-difficulty`, `build-arm64`, `build-arm64-cross`, `windows`, `macos`, `macos build-arm64`) configure the source tree in place
([`ci/containers/entrypoint.sh`](ci/containers/entrypoint.sh), [`entrypoint.windows.sh`](ci/containers/entrypoint.windows.sh),
[`entrypoint.macos.sh`](ci/containers/entrypoint.macos.sh)). Host builds and the test modes refuse such a tree; `make distclean` clears it. Run the release builds in separate clones, one per platform:

```sh
git clone . ../yacoin-linux && ../yacoin-linux/dev.sh container build         # yacoind, yacoin-cli, yacoin-qt in ../yacoin-linux/release-root/bin/
git clone . ../yacoin-windows && ../yacoin-windows/dev.sh container windows   # likewise
git clone . ../yacoin-macos && ../yacoin-macos/dev.sh container macos         # likewise
git clone . ../yacoin-macos-arm64 && ../yacoin-macos-arm64/dev.sh container macos build-arm64   # yacoind, yacoin-cli for arm64 macOS
git clone . ../yacoin-linux-arm64 && ../yacoin-linux-arm64/dev.sh container build-arm64   # yacoind, yacoin-cli for ARM64 Linux (an arm64 Docker)
git clone . ../yacoin-linux-arm64-cross && ../yacoin-linux-arm64-cross/dev.sh container build-arm64-cross   # yacoind, yacoin-cli for ARM64 Linux on an x86_64 machine (unit tests under qemu-aarch64)
```

`ci/containers/run.sh --help` lists the options.

### On the host (a C++17 compiler, gcc 15 or older)

Install the host tools listed in [`doc/developer-build.md`](doc/developer-build.md), then:

```sh
./dev.sh depends          # build the pinned dependencies once (without Qt)
./dev.sh build release    # yacoind and yacoin-cli in build/release/src/
./dev.sh build dev        # development build: mainnet consensus, -O1 -g
```

The host builds have no GUI; `yacoin-qt` comes from `./dev.sh container build`. `./dev.sh` without arguments lists all commands and build
variants.

## Test

```sh
./dev.sh unit                       # unit tests (test_bitcoin, build/dev), all suites in parallel
./dev.sh unit pow_tests             # selected suites
./dev.sh ftest                      # the base functional tests (test/functional/, build/dev, on regtest) but those listed in test/functional/regtest-excluded-scripts, 4 in parallel
./dev.sh ftest --extended           # the base and the three slow extended scripts
./dev.sh ftest feature_tokens.py    # selected functional tests
./dev.sh asan                       # unit tests under AddressSanitizer, LeakSanitizer and UBSan, both sanitizers in one build (CI's unit-tests-asan job runs one leg per sanitizer)
./dev.sh all                        # build dev, unit, ftest and build release, with a summary
```

Without a suitable host compiler, `./dev.sh container unit-tests` and `./dev.sh container functional-tests` run the unit and functional tests.

## Documentation

- [`doc/developer-build.md`](doc/developer-build.md): `dev.sh`, build variants, tests, coverage and the CI images.
- [`doc/cross-compilation-with-depends-system.md`](doc/cross-compilation-with-depends-system.md): release binaries for Linux, Windows and
  macOS with `depends/`.
- [`ci/containers/README.md`](ci/containers/README.md): the CI build images and how CI uses them.
- [`depends/README.md`](depends/README.md): the depends system.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): how to contribute.
- [`doc/cpp-coding-guide.md`](doc/cpp-coding-guide.md): how new and changed C++ code is written.
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability.

## License

YACoin is released under the MIT license, see [`COPYING`](COPYING). Code in this source tree whose header gives another license, or
that has its own LICENSE or COPYING file, keeps that license; [`doc/assets-attribution.txt`](doc/assets-attribution.txt) lists it with
its files, license and license text, and has entries for icons and images with their designers.
