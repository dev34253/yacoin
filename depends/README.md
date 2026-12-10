### Usage

To build dependencies for the current arch+OS:

    make

To build for another arch/OS:

    make HOST=host-platform-triplet

For example:

    make HOST=x86_64-w64-mingw32 -j4

A prefix will be generated that's suitable for plugging into Bitcoin's
configure. In the above example, a dir named x86_64-w64-mingw32 will be
created. To use it for Bitcoin:

    ./configure --prefix=`pwd`/depends/x86_64-w64-mingw32

Running make again with nothing changed leaves the prefix as it is. The prefix
is removed and unpacked again when a package is built again, or when the
packages, their build ids or `config.site.in` change; remove the prefix to have
it unpacked again.

Common `host-platform-triplets` for cross compilation are:

- `x86_64-w64-mingw32` for Win64
- `x86_64-apple-darwin15` for macOS
- `aarch64-apple-darwin` for macOS on arm64, which `config.sub` accepts; it is built with `NO_QT=1`, and programs
  linked with its flags carry an ad-hoc code signature
- `aarch64-linux-gnu` for Linux ARM 64 bit

No other options are needed (but `NO_QT=1` for `aarch64-apple-darwin`); the paths are automatically configured.

Dependency Options:
The following can be set when running make: make FOO=bar

    SOURCES_PATH: downloaded sources will be placed here
    BASE_CACHE: built packages will be placed here
    SDK_PATH: the directory that holds the unpacked macOS SDK (used for macOS, see below)
    FALLBACK_DOWNLOAD_PATH: If a source file can't be fetched, try here (by its file name) before giving up
    NO_QT: Don't download/build/cache qt and its dependencies
    NO_WALLET: Don't download/build/cache libs needed to enable the wallet
    DEBUG: disable some optimizations and enable more runtime checking
    HOST_ID_SALT: Optional salt to use when generating host package ids
    BUILD_ID_SALT: Optional salt to use when generating build package ids

If some packages are not built, for example `make NO_WALLET=1`, the appropriate
options will be passed to bitcoin's configure. In this case, `--disable-wallet`.

Additional targets:

    download: run 'make download' to fetch all sources without building them
    download-osx: run 'make download-osx' to fetch all sources needed for osx builds
    download-win: run 'make download-win' to fetch all sources needed for win builds
    download-linux: run 'make download-linux' to fetch all sources needed for linux builds

### macOS SDK

A macOS build needs the macOS 14.0 SDK of Xcode 15.0 (build 15A240d), unpacked into `SDK_PATH`
(`depends/hosts/darwin.mk`: `OSX_SDK_VERSION`, `XCODE_VERSION`, `XCODE_BUILD_ID`). The binaries need macOS 11.0 or later
(`OSX_MIN_VERSION`). To extract the SDK from Xcode:

1. Sign in with an Apple ID at developer.apple.com and download
   [Xcode_15.xip](https://download.developer.apple.com/Developer_Tools/Xcode_15/Xcode_15.xip) (under *Downloads*, *More*,
   search for "Xcode 15"). Its SHA-256 is `4daaed2ef2253c9661779fa40bfff50655dc7ec45801aba5a39653e7bcdde48e`.
2. Unpack `Xcode.app` from it into the current directory. On Linux:

       apt install cpio
       git clone https://github.com/bitcoin-core/apple-sdk-tools.git
       git -C apple-sdk-tools checkout 7c5444ceb541c4b75f90ad22dcc5ff4d3cf4bb2d
       python3 apple-sdk-tools/extract_xcode.py -f Xcode_15.xip | cpio -d -i

   On macOS:

       xip -x Xcode_15.xip

3. Write the SDK file with `contrib/macdeploy/gen-sdk` (Python 3.9 or later), from the root of the source tree:

       ./contrib/macdeploy/gen-sdk /path/to/Xcode.app

   It writes `Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers.tar.gz` into the current directory; its SHA-256 is
   `c0c2e7bb92c1fee0c4e9f3a485e4530786732d6c6dd9e9f418c282aa6892f55d`. Where the hash of the gzip file differs, compare
   the hash of its uncompressed tar stream (`zcat <file> | sha256sum`):
   `d91d39ca0dbff805677afc46abe0064056e7406728aa58e67ad98e147ef0e04c`.
4. Unpack the file into `SDK_PATH` and pass `SDK_PATH` to make:

       mkdir -p /opt/macos-sdk
       tar -C /opt/macos-sdk -xf Xcode-15.0-15A240d-extracted-SDK-with-libcxx-headers.tar.gz
       make -C depends HOST=x86_64-apple-darwin15 SDK_PATH=/opt/macos-sdk
       make -C depends HOST=aarch64-apple-darwin NO_QT=1 SDK_PATH=/opt/macos-sdk   # arm64, without the GUI packages

Where CI takes the SDK file from is in `ci/containers/README.md` (macOS Build Notes).

### Other documentation

- [description.md](description.md): General description of the depends system
- [packages.md](packages.md): Steps for adding packages

