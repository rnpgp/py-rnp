#!/usr/bin/env bash
# Cross-compile librnp for a Linux target on either a zig or a conda-forge
# toolchain.
#
# zig (bundled clang + libc++/glibc) targets glibc 2.17 directly for
# x86_64, i686, aarch64, armv7l and s390x. Its bundled glibc starts at 2.19
# on powerpc64le, so that leg uses conda-forge's gcc cross-toolchain with
# the 2.17 sysroot instead.
#
# Botan, zlib and bzip2 are built as PIC static archives with the same
# toolchain and linked into librnp.so, leaving only the target's system libc
# as an external dependency.

set -euo pipefail

if [ "$#" -ne 7 ]; then
  echo "usage: $0 <zig|conda> <platform> <toolchain-target> <botan-cpu> <cmake-processor> <rnp-src> <out-tarball>" >&2
  exit 2
fi

builder="$1"
platform="$2"
toolchain_target="$3"
botan_cpu="$4"
cmake_processor="$5"
rnp_src="$6"
out_tarball="$7"
if [[ "$out_tarball" != /* ]]; then
  out_tarball="$PWD/$out_tarball"
fi

BOTAN_VERSION="3.14.1"
BOTAN_SHA256="5b85cba0f014d344eb8e9919aee0a3bdc31e16acb05816410025be9bee1e0930"
ZLIB_VERSION="1.3.1"
ZLIB_SHA256="9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"
BZIP2_VERSION="1.0.8"
BZIP2_SHA256="ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269"

unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS

: "${RUNNER_TEMP:=/tmp}"
work="$RUNNER_TEMP/rnp-cross-$platform"
deps="$work/deps"
botan_prefix="$work/botan-prefix"
rm -rf "$work"
mkdir -p "$work/wrappers" "$deps/include" "$deps/lib"

case "$builder" in
  zig)
    {
      echo '#!/bin/sh'
      echo "exec zig cc -target $toolchain_target \"\$@\""
    } > "$work/wrappers/cc"
    {
      echo '#!/bin/sh'
      echo "exec zig c++ -target $toolchain_target \"\$@\""
    } > "$work/wrappers/cxx"
    ar_cmd="ar"
    ranlib_cmd="ranlib"
    link_flags="-Wl,--no-undefined -Wl,-s"
    botan_cc="clang"
    ;;
  conda)
    : "${CONDA_PREFIX:?CONDA_PREFIX must point at the cross-toolchain env}"
    cross_prefix="$CONDA_PREFIX/bin/$toolchain_target"
    sysroot="$CONDA_PREFIX/$toolchain_target/sysroot"
    export PATH="$CONDA_PREFIX/bin:$PATH"
    {
      echo '#!/bin/sh'
      echo "exec \"${cross_prefix}-gcc\" --sysroot=\"$sysroot\" \"\$@\""
    } > "$work/wrappers/cc"
    {
      echo '#!/bin/sh'
      echo "exec \"${cross_prefix}-g++\" --sysroot=\"$sysroot\" \"\$@\""
    } > "$work/wrappers/cxx"
    ar_cmd="${cross_prefix}-ar"
    ranlib_cmd="${cross_prefix}-ranlib"
    link_flags="-Wl,--no-undefined -Wl,-s -static-libstdc++ -static-libgcc"
    botan_cc="gcc"
    # glibc 2.17 has the getrandom syscall (SYS_getrandom) but not the
    # <sys/random.h> wrapper header Botan includes unconditionally on Linux.
    mkdir -p "$deps/include/sys"
    cat > "$deps/include/sys/random.h" <<'HEADER'
#ifndef _SYS_RANDOM_H
#define _SYS_RANDOM_H
#include <sys/types.h>
#include <sys/syscall.h>
#endif
HEADER
    ;;
  *)
    echo "unknown builder: $builder" >&2
    exit 2
    ;;
esac
chmod +x "$work/wrappers/cc" "$work/wrappers/cxx"

curl -fsSL -o "$work/zlib.tar.gz" \
  "https://github.com/madler/zlib/releases/download/v$ZLIB_VERSION/zlib-$ZLIB_VERSION.tar.gz"
echo "$ZLIB_SHA256  $work/zlib.tar.gz" | sha256sum -c -
tar xzf "$work/zlib.tar.gz" -C "$work"
cd "$work/zlib-$ZLIB_VERSION"
CC="$work/wrappers/cc" CFLAGS="-fPIC -O2" ./configure --static --prefix="$deps"
make -j"$(nproc)" libz.a AR="$ar_cmd" ARFLAGS=rcs RANLIB="$ranlib_cmd"
make install AR="$ar_cmd" ARFLAGS=rcs RANLIB="$ranlib_cmd"

curl -fsSL -o "$work/bzip2.tar.gz" \
  "https://sourceware.org/pub/bzip2/bzip2-$BZIP2_VERSION.tar.gz"
echo "$BZIP2_SHA256  $work/bzip2.tar.gz" | sha256sum -c -
tar xzf "$work/bzip2.tar.gz" -C "$work"
cd "$work/bzip2-$BZIP2_VERSION"
make -j"$(nproc)" libbz2.a CC="$work/wrappers/cc" AR="$ar_cmd" RANLIB="$ranlib_cmd" \
  CFLAGS="-fPIC -O2 -Wall"
install -m 644 bzlib.h "$deps/include/bzlib.h"
install -m 644 libbz2.a "$deps/lib/libbz2.a"

curl -fsSL -o "$work/Botan-$BOTAN_VERSION.tar.xz" \
  "https://botan.randombit.net/releases/Botan-$BOTAN_VERSION.tar.xz"
echo "$BOTAN_SHA256  $work/Botan-$BOTAN_VERSION.tar.xz" | sha256sum -c -
tar xJf "$work/Botan-$BOTAN_VERSION.tar.xz" -C "$work"
cd "$work/Botan-$BOTAN_VERSION"
# glibc 2.17 predates explicit_bzero/getentropy; Botan's Linux feature list
# assumes them unconditionally.
python3 configure.py \
  --cc="$botan_cc" \
  --cc-bin="$work/wrappers/cxx" \
  --cpu="$botan_cpu" \
  --os=linux \
  --minimized-build \
  --enable-modules="$(tr '\n' ',' < "$rnp_src/ci/botan3-pqc-modules" | sed 's/,$//')" \
  --build-targets=static \
  --without-documentation \
  --without-os-features=explicit_bzero,getentropy \
  --with-zlib \
  --with-bzip2 \
  --with-external-includedir="$deps/include" \
  --with-external-libdir="$deps/lib" \
  --extra-cxxflags="-fPIC" \
  --prefix="$botan_prefix"
make -j"$(nproc)"
make install

cat > "$work/toolchain.cmake" <<TOOLCHAIN
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR $cmake_processor)
set(CMAKE_C_COMPILER $work/wrappers/cc)
set(CMAKE_CXX_COMPILER $work/wrappers/cxx)
set(CMAKE_FIND_ROOT_PATH $botan_prefix $deps)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
TOOLCHAIN

# glibc 2.17 keeps pthread/dl/rt in separate libraries (until 2.34).
cmake -S "$rnp_src" -B "$work/rnp-build" \
  -DCMAKE_TOOLCHAIN_FILE="$work/toolchain.cmake" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SHARED_LINKER_FLAGS_RELEASE="$link_flags" \
  -DCMAKE_CXX_STANDARD_LIBRARIES="-lpthread -ldl -lrt" \
  -DBUILD_TESTING=OFF \
  -DENABLE_DOC=OFF \
  -DBUILD_SHARED_LIBS=ON \
  -DCRYPTO_BACKEND=botan3 \
  -DBOTAN_ROOT_DIR="$botan_prefix" \
  -DZLIB_INCLUDE_DIR="$deps/include" \
  -DZLIB_LIBRARY="$deps/lib/libz.a" \
  -DBZIP2_INCLUDE_DIR="$deps/include" \
  -DBZIP2_LIBRARY_RELEASE="$deps/lib/libbz2.a"
cmake --build "$work/rnp-build" --target librnp --parallel "$(nproc)"

mkdir -p "$work/usr/local/lib"
cp -L "$work/rnp-build/src/lib/librnp.so" "$work/usr/local/lib/librnp.so"
if [ "$builder" = conda ]; then
  # conda-forge's gcc spec appends -rpath <conda prefix>/lib to every link;
  # strip the build-host path out of the wheel's library.
  command -v patchelf >/dev/null 2>&1 || {
    echo "error: patchelf is required to strip the conda toolchain rpath" >&2
    exit 1
  }
  patchelf --remove-rpath "$work/usr/local/lib/librnp.so"
fi
tar czf "$out_tarball" -C "$work" usr
echo "built librnp for $platform: $out_tarball"
