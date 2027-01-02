#!/usr/bin/env bash
# Linux packages (.tar.gz, .deb, .rpm) whose program needs nothing but the C library.
# Usage: VCPKG_ROOT=<vcpkg checkout> packaging/linux/build.sh [output directory]
# The C library of the build machine is the oldest one that can run the result.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(realpath -m "${1:-dist}")
build=$PWD/build/linux-package
deps=$build/deps
triplet=x64-linux
mkdir -p "$deps" "$out"
"$VCPKG_ROOT/vcpkg" install --triplet "$triplet" --x-install-root="$deps/vcpkg" sqlite3 openssl libpcap \
    'curl[core,ssl]'
libs=$deps/vcpkg/$triplet
[ -f "$deps/net-snmp/lib/libnetsnmp.a" ] || packaging/net-snmp/build.sh "$deps/net-snmp" "$libs"

mkdir -p "$build/licenses"
for name in sqlite3 openssl libpcap curl zlib; do cp "$libs/share/$name/copyright" "$build/licenses/$name.txt"; done
cp "$deps/net-snmp/COPYING" "$build/licenses/net-snmp.txt"

configure() {
    cmake --preset unix-full -B "$build/cmake" \
        -DCMAKE_PREFIX_PATH="$libs" -DOPENSSL_ROOT_DIR="$libs" -DOPENSSL_USE_STATIC_LIBS=ON \
        -DSQLite3_INCLUDE_DIR="$libs/include" -DSQLite3_LIBRARY="$libs/lib/libsqlite3.a" \
        -DNETMON_PCAP_INCLUDE_DIR="$libs/include" -DNETMON_PCAP_LIBRARY="$libs/lib/libpcap.a" \
        -DNETMON_SNMP_INCLUDE="$deps/net-snmp/include" \
        -DNETMON_SNMP_LIBRARY="$deps/net-snmp/lib/libnetsnmp.a" \
        -DNETMON_ENABLE_PCAP=ON -DNETMON_REQUIRE_PCAP=ON -DNETMON_ENABLE_NETSNMP=ON \
        -DNETMON_ENABLE_WEBHOOKS=ON -DNETMON_HARDENED=ON -DPKG_CONFIG_EXECUTABLE=/bin/false \
        -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
        -DCMAKE_CXX_STANDARD_LIBRARIES="-ldl -lm" \
        -DNETMON_LICENSE_DIR="$build/licenses" "$@"
}
configure -DNETMON_SYSTEM_PACKAGE=OFF
cmake --build "$build/cmake"
ctest --test-dir "$build/cmake" --output-on-failure
(cd "$build/cmake" && cpack -G TGZ -B "$out")
configure -DNETMON_SYSTEM_PACKAGE=ON
cmake --build "$build/cmake" --target eye_horus
# The protections of cmake/Hardening.cmake are really in the program that is shipped.
headers=$(readelf -hldW "$build/cmake/eye_horus")
for wanted in 'Type: *DYN' GNU_RELRO 'BIND_NOW\|Flags:.*NOW'; do
    grep -q "$wanted" <<< "$headers" || { echo "Not hardened: $wanted"; exit 1; }
done
(cd "$build/cmake" && cpack -G "DEB;RPM" -B "$out")
rm -rf -- "${out:?}/_CPack_Packages"
ls -l "$out"
