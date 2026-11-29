CROSS COMPILATION BUILD NOTES
====================

Below are some notes on how to build Yacoin Core for Linux, Windows, and macOS using the depends system.

These notes use Ubuntu 16.04 Docker to build executables for Linux, Ubuntu 22.04 Docker to build executables for Windows, and Ubuntu 24.04 Docker to build executables for macOS.

# Building for Linux

To ensure compatibility across different Linux distribution versions, determine the minimum glibc version that the build should support. Then, choose the Ubuntu version that corresponds to that minimum glibc version for building the executables.

For example, if the build requires a minimum glibc version of 2.23, it corresponds to Ubuntu 16.04. In this case, use Ubuntu 16.04 to build the executables. This approach ensures that the build will also work properly on Linux distributions with higher glibc versions. In the example, the build will run correctly on Ubuntu 16.04 and later.

The following steps use Ubuntu 16.04 Docker and the depends system to build the executables for Linux. The resulting executables will run properly on Ubuntu 16.04 and later versions without requiring any additional dependencies.

After running Ubuntu 16.04 Docker, do following commands to install necessary package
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
CONFIG_SITE=$PWD/depends/x86_64-pc-linux-gnu/share/config.site ./configure --enable-glibc-back-compat --enable-reduce-exports LDFLAGS=-static-libstdc++ --prefix=/
```

Build yacoind and yacoin-qt
```
make -j 4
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
make install DESTDIR=`pwd`/release-root
```

After building, the executables are in release-root/bin directory 


# Building for MacOS

The following steps use Ubuntu 24.04 Docker and the depends system to build yacoind and yacoin-cli for MacOS with clang 18,
lld 18 and the LLVM 18 tools. The GUI is not built for MacOS: depends is built without Qt (`NO_QT=1`) and configure runs with
`--without-gui`, as Qt does not build with clang 18.

After running Ubuntu 24.04 Docker, do following commands to install necessary package
```
apt update
apt install -y --no-install-recommends build-essential libtool autotools-dev automake pkg-config bsdmainutils ca-certificates curl git python3 python3-setuptools python-is-python3 cmake xz-utils libbz2-dev libcap-dev zlib1g-dev clang-18 lld-18 llvm-18 libc++-18-dev
```

Put the LLVM 18 tools (clang, clang++, ld64.lld, llvm-ar, ...) on the path under their unversioned names
```
export PATH=/usr/lib/llvm-18/bin:$PATH
```

Get the MacOSX 10.11 SDK, check it against its SHA-256 and unpack it
```
mkdir -p /opt/macos-sdk && cd /opt/macos-sdk
curl --location --fail -o MacOSX10.11.sdk.tar.xz https://github.com/phracker/MacOSX-SDKs/releases/download/11.3/MacOSX10.11.sdk.tar.xz
echo "d080fc672d94f95eb54651c37ede80f61761ce4c91f87061e11a20222c8d00c8  MacOSX10.11.sdk.tar.xz" | sha256sum -c
tar -xf MacOSX10.11.sdk.tar.xz && rm MacOSX10.11.sdk.tar.xz
```

Copy the libc++ 18 headers into the SDK and turn on the macOS availability annotations of libc++ in their `__config_site`
```
cp -r /usr/lib/llvm-18/include/c++/v1 MacOSX10.11.sdk/usr/include/c++/v1
sed -i 's|^#define _LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS$|/* #undef _LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS */|' MacOSX10.11.sdk/usr/include/c++/v1/__config_site
export SDK_PATH=/opt/macos-sdk
```

Go to yacoin source code and build the dependencies using the depends system and the MacOSX 10.11 SDK
```
cd <yacoin_source_path>/depends
make -j 4 HOST=x86_64-apple-darwin15 NO_QT=1
```

Configure the yacoin source code to use the built dependencies
```
./autogen.sh
CONFIG_SITE=$PWD/depends/x86_64-apple-darwin15/share/config.site ./configure --without-gui --prefix=/
```

Build yacoind and yacoin-cli
```
make -j 4
make install DESTDIR=`pwd`/release-root
```

After building, the executables are in release-root/bin directory
