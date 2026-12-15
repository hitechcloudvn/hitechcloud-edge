#!/bin/sh
# Builds libmodsecurity as a static library with its minimal dependencies (PCRE2, YAJL) into PREFIX, for the
# portable release packages. Optional engines are left out: libxml2 (XML request bodies), curl
# (SecRemoteRules), LMDB (persistent collections), ssdeep, MaxMind/GeoIP operators, Lua.
# Usage: build-modsecurity-static.sh PREFIX
set -eu
PREFIX=$1
MODSECURITY_VERSION=${MODSECURITY_VERSION:-v3.0.17}
PCRE2_VERSION=${PCRE2_VERSION:-10.49}
YAJL_VERSION=${YAJL_VERSION:-2.1.0}
JOBS=${JOBS:-$(nproc)}
W=$(mktemp -d)
mkdir -p "$PREFIX"
cd "$W"

curl -fsSL "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${PCRE2_VERSION}/pcre2-${PCRE2_VERSION}.tar.gz" | tar xz
(cd "pcre2-${PCRE2_VERSION}" &&
  ./configure --prefix="$PREFIX" --disable-shared --enable-static --with-pic --enable-jit &&
  make -j"$JOBS" && make install)

curl -fsSL "https://github.com/lloyd/yajl/archive/refs/tags/${YAJL_VERSION}.tar.gz" | tar xz
(cd "yajl-${YAJL_VERSION}" && mkdir build && cd build &&
  cmake .. -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 &&
  make -j"$JOBS" yajl_s)
# only the static archive, under the name the linker and ModSecurity's configure look for
cp "yajl-${YAJL_VERSION}"/build/yajl-"${YAJL_VERSION}"/lib/libyajl_s.a "$PREFIX/lib/libyajl.a"
mkdir -p "$PREFIX/include/yajl"
cp "yajl-${YAJL_VERSION}"/build/yajl-"${YAJL_VERSION}"/include/yajl/*.h "$PREFIX/include/yajl/"
# ModSecurity's configure finds a static-only YAJL through pkg-config (its file scan only knows shared libraries)
mkdir -p "$PREFIX/lib/pkgconfig"
cat > "$PREFIX/lib/pkgconfig/yajl.pc" <<PC
prefix=$PREFIX
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: yajl
Description: Yet Another JSON Library (static)
Version: $YAJL_VERSION
Cflags: -I\${includedir}
Libs: -L\${libdir} -lyajl
PC


git clone -q --depth 1 --branch "$MODSECURITY_VERSION" --recurse-submodules --shallow-submodules \
  https://github.com/owasp-modsecurity/ModSecurity modsec
cd modsec
./build.sh
PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" CPPFLAGS="-I$PREFIX/include" LDFLAGS="-L$PREFIX/lib" \
  ./configure --prefix="$PREFIX" --disable-shared --enable-static --with-pic \
  --with-pcre2="$PREFIX" --with-yajl="$PREFIX" \
  --without-libxml --without-curl --without-lmdb --without-ssdeep --without-maxmind --without-geoip --without-lua \
  --disable-doxygen-doc --disable-examples --disable-dependency-tracking
make -j"$JOBS"
make install
rm -rf "$W"
ls -l "$PREFIX/lib"
