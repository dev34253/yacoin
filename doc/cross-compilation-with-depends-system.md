CROSS COMPILATION BUILD NOTES
====================

Below are some notes on how to build Yacoin Core for Linux, Windows, and macOS using the depends system.

These notes use Ubuntu 22.04 Docker to build executables for Linux and Windows, and Ubuntu 24.04 Docker to build executables for macOS.

# Building for Linux

To ensure compatibility across different Linux distribution versions, determine the minimum glibc version that the build should support. Then, choose the Ubuntu version that corresponds to that minimum glibc version for building the executables.

For example, a minimum glibc version of 2.35 corresponds to Ubuntu 22.04. In this case, use Ubuntu 22.04 to build the executables. This approach ensures that the build also works on Linux distributions with higher glibc versions. In the example, the executables are supported on distributions with glibc 2.35 or later, such as Ubuntu 22.04 or later.

The following steps use Ubuntu 22.04 Docker and the depends system to build the executables for Linux. The resulting executables are supported on distributions with glibc 2.35 or later, such as Ubuntu 22.04 or later. yacoind and yacoin-cli need only libraries of glibc and gcc's runtime library `libgcc_s`; yacoin-qt also needs the X11, xcb, fontconfig and freetype libraries of the system.

After running Ubuntu 22.04 Docker, do following commands to install necessary package
```
apt update
apt install -y \
  build-essential libtool autotools-dev automake pkg-config bsdmainutils \
  curl git ca-certificates \
  python3 g++ gperf zip unzip \
  qtbase5-dev qttools5-dev-tools qttools5-dev \
  g++-multilib python3-setuptools
```

Build the dependencies using the depends system
```
cd depends
make -j 4 HOST=x86_64-pc-linux-gnu
```

Configure the source code to use the built dependencies
```
./autogen.sh
CONFIG_SITE=$PWD/depends/x86_64-pc-linux-gnu/share/config.site ./configure --enable-reduce-exports LDFLAGS=-static-libstdc++ --prefix=/
```

Build yacoind and yacoin-qt
```
make -j 4
```

Check the executables with `contrib/devtools/symbol-check.py`: every glibc symbol version they need is 2.35 or older, every gcc runtime library (`libgcc_s`) symbol version 4.3.0 or older, they need no libstdc++ symbols (libstdc++ is linked statically), only the allowed shared libraries, and the system's dynamic loader. The check prints a line `<file>: OK` for each executable that passes and fails otherwise:
```
make -C src check-symbols
```

Check the executables with `contrib/devtools/security-check.py`: PIE, NX (a non-executable stack and no writable and executable segment), RELRO (read-only relocations, bound at start-up) and Canary (the stack protector). The same command checks the static libraries in `EXTRA_LIBRARIES` of `src/Makefile.am` that the programs link, read with `nm`: Canary (an undefined `__stack_chk_fail` in every object that defines a C++ function). The check prints a line `<file>: OK` for each file that passes and fails otherwise; the release builds run it after the symbol check:
```
make -C src check-security
```

Install the executables
```
make install DESTDIR=`pwd`/release-root
```

After building, the executables are in release-root/bin directory 

# Building for Windows

The following steps use Ubuntu 22.04 Docker and the depends system to build the executables for 64-bit Windows

After running Ubuntu 22.04 Docker, do following commands to install necessary package
```
apt update
apt install -y --no-install-recommends \
  build-essential libtool autotools-dev automake pkg-config bsdmainutils \
  curl git ca-certificates python3 \
  g++-mingw-w64-x86-64-posix mingw-w64-x86-64-dev
```

`ci/containers/Dockerfile.windows` installs the same packages from a dated Ubuntu snapshot: MinGW-w64 8.0.0 with gcc 10.3 and
binutils 2.38.

Run below two commands to select the 'posix' variant for the toolchain, to work around issues with mingw-w64
```
update-alternatives --set x86_64-w64-mingw32-g++ /usr/bin/x86_64-w64-mingw32-g++-posix
update-alternatives --set x86_64-w64-mingw32-gcc /usr/bin/x86_64-w64-mingw32-gcc-posix
```

Build the dependencies using the depends system
```
cd depends
make -j 4 HOST=x86_64-w64-mingw32
```

Configure the source code to use the built dependencies
```
./autogen.sh
CONFIG_SITE=$PWD/depends/x86_64-w64-mingw32/share/config.site ./configure LDFLAGS=-static-libstdc++ --prefix=/
```

Build yacoind and yacoin-qt
```
make -j 4
```

Check the executables with `contrib/devtools/security-check.py`: DYNAMIC_BASE, HIGH_ENTROPY_VA and NX (address-space
randomisation and data execution prevention), RELOC_SECTION and Canary (the stack protector). The same command checks the
static libraries in `EXTRA_LIBRARIES` of `src/Makefile.am` that the programs link, read with `nm`: Canary (an undefined
`__stack_chk_fail` in every object that defines a C++ function). The check prints a line `<file>: OK` for each file that
passes and fails otherwise; the release build runs it before the install:
```
make -C src check-security
```

Install the executables
```
make install DESTDIR=`pwd`/release-root
```

After building, the executables are in release-root/bin directory 


# Building for MacOS

The following steps use Ubuntu 24.04 Docker and the depends system to build yacoind, yacoin-cli and yacoin-qt for MacOS with
clang 18, lld 18 and the LLVM 18 tools, against the macOS 14.0 SDK of Xcode 15.0. The binaries need macOS 11.0 or later
(`OSX_MIN_VERSION` in `depends/hosts/darwin.mk`).

After running Ubuntu 24.04 Docker, do following commands to install necessary package
```
apt update
apt install -y --no-install-recommends build-essential libtool autotools-dev automake pkg-config bsdmainutils ca-certificates curl git python3 python3-setuptools python-is-python3 cmake libbz2-dev libcap-dev zlib1g-dev clang-18 lld-18 llvm-18
```

Put the LLVM 18 tools (clang, clang++, ld64.lld, llvm-ar, ...) on the path under their unversioned names
```
export PATH=/usr/lib/llvm-18/bin:$PATH
```

Extract the macOS SDK from Xcode 15.0 (build 15A240d). Sign in with an Apple ID at developer.apple.com and download
[Xcode_15.xip](https://download.developer.apple.com/Developer_Tools/Xcode_15/Xcode_15.xip) (under *Downloads*, *More*, search
for "Xcode 15"); its SHA-256 is `4daaed2ef2253c9661779fa40bfff50655dc7ec45801aba5a39653e7bcdde48e`. Unpack `Xcode.app` from it
```
apt install -y cpio
git clone https://github.com/bitcoin-core/apple-sdk-tools.git
git -C apple-sdk-tools checkout 7c5444ceb541c4b75f90ad22dcc5ff4d3cf4bb2d
python3 apple-sdk-tools/extract_xcode.py -f Xcode_15.xip | cpio -d -i
```
(on macOS: `xip -x Xcode_15.xip`).

Write the SDK file with `contrib/macdeploy/gen-sdk` from the yacoin source code (Python 3.9 or later)
```
<yacoin_source_path>/contrib/macdeploy/gen-sdk /path/to/Xcode.app
```
It writes `Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers.tar.gz` into the current directory; its SHA-256 is
`c0c2e7bb92c1fee0c4e9f3a485e4530786732d6c6dd9e9f418c282aa6892f55d`. Where the hash of the gzip file differs, compare the hash
of its uncompressed tar stream (`zcat <file> | sha256sum`): `d91d39ca0dbff805677afc46abe0064056e7406728aa58e67ad98e147ef0e04c`.
Where CI takes the SDK file from is in `ci/containers/README.md` (macOS Build Notes).

Unpack the SDK file to `/opt/macos-sdk`
```
mkdir -p /opt/macos-sdk
tar -C /opt/macos-sdk -xf Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers.tar.gz
export SDK_PATH=/opt/macos-sdk
```

Go to yacoin source code and build the dependencies using the depends system and the macOS 14.0 SDK
```
cd <yacoin_source_path>
make -C depends -j 4 HOST=x86_64-apple-darwin15
```

Configure the yacoin source code to use the built dependencies
```
./autogen.sh
CONFIG_SITE=$PWD/depends/x86_64-apple-darwin15/share/config.site ./configure --prefix=/
```

Build yacoind, yacoin-cli and yacoin-qt
```
make -j 4
```

Check the executables with `contrib/devtools/security-check.py`: PIE, NOUNDEFS, NX (no executable stack), LAZY_BINDINGS,
Canary (the stack protector) and FIXUP_CHAINS (chained fixups). It reads them with `otool`; with the LLVM tools pass
`llvm-otool`. The same command checks the static libraries in `EXTRA_LIBRARIES` of `src/Makefile.am` that the programs link,
read with `nm`: Canary (an undefined `___stack_chk_fail` in every object that defines a C++ function). The check prints a line
`<file>: OK` for each file that passes and fails otherwise; the release builds run it before the install:
```
make -C src check-security OTOOL=llvm-otool
```

Install the executables
```
make install DESTDIR=`pwd`/release-root
```

After building, the executables are in release-root/bin directory

For arm64 macOS (Apple silicon) build `yacoind` and `yacoin-cli` without the GUI, in a separate clone of the source code (the
build configures the tree in place): depends with `NO_QT=1`, and `configure` with `--without-gui`
```
make -C depends -j 4 HOST=aarch64-apple-darwin NO_QT=1
./autogen.sh
CONFIG_SITE=$PWD/depends/aarch64-apple-darwin/share/config.site ./configure --prefix=/ --without-gui
make -j 4
make -C src check-security OTOOL=llvm-otool
make install DESTDIR=`pwd`/release-root
```
This makes `yacoind`, `yacoin-cli` and `test_bitcoin` for arm64 in release-root/bin, linked with an ad-hoc code signature,
which macOS on Apple silicon needs to run arm64 code. `contrib/devtools/adhoc-signature-check.py release-root/bin/*` checks
that each program carries one whose page hashes match its contents. `./dev.sh container macos build-arm64` runs these steps,
and the check, in the CI image. The workflow `macos-arm64-tests.yml`, started by a timer or by hand, runs `yacoind -version`,
`yacoin-cli -version` and all unit test suites of `test_bitcoin` of the arm64 macOS programs of a CI run on a GitHub-hosted
arm64 macOS runner (`macos-26`); with the programs copied to an arm64 Mac,
`ci/containers/macos-arm64-tests.sh <their directory> <log directory> <jobs>` does the same.
