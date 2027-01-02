#!/usr/bin/env bash
# Builds only the Net-SNMP client library, static. Usage: build.sh <prefix> [OpenSSL prefix]
set -euo pipefail
version=5.9.5.2
sha256=dc67748f382f7c0d2c17b62aabb1445724d80bb20a09081b7f010c9c86b84d45
prefix=$(realpath -m "$1")
openssl=${2:-}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -fsSL --retry 3 -o "$work/net-snmp.tar.gz" \
    "https://github.com/net-snmp/net-snmp/archive/refs/tags/v$version.tar.gz"
echo "$sha256  $work/net-snmp.tar.gz" | sha256sum -c -
tar xzf "$work/net-snmp.tar.gz" -C "$work"
cd "$work/net-snmp-$version"
CFLAGS="-O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2" LIBS="-ldl -pthread" ./configure --prefix="$prefix" --with-defaults \
    --disable-shared --enable-static --with-openssl${openssl:+="$openssl"} \
    --disable-agent --disable-applications --disable-manuals --disable-scripts --disable-mibs \
    --disable-embedded-perl --without-perl-modules --without-rpm --without-nl --without-systemd \
    --without-pcre --with-security-modules=usm --with-out-transports="TCP Unix Callback" \
    > "$work/configure.log" 2>&1 || { tail -40 "$work/configure.log"; exit 1; }
grep -q 'SHA256' "$work/configure.log" || { echo "OpenSSL was not found by Net-SNMP"; exit 1; }
make -C snmplib -j"$(nproc)" > "$work/make.log" 2>&1 || { tail -40 "$work/make.log"; exit 1; }
make -C snmplib install > /dev/null 2>&1
make installheaders > /dev/null 2>&1
# installheaders leaves out transport headers that the public ones include.
cp include/net-snmp/library/*.h "$prefix/include/net-snmp/library/"
install -D -m 644 COPYING "$prefix/COPYING"
test -f "$prefix/lib/libnetsnmp.a"
