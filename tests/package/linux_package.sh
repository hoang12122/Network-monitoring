#!/bin/sh
# Runs inside a clean distribution, without compiler or libraries of ours.
# Usage: linux_package.sh <directory with the .tar.gz, .deb and .rpm>
set -eu
dist=$(cd "$1" && pwd)
fail() { echo "FAIL: $1"; exit 1; }
try() { # program
    "$1" --version
    "$1" --demo > /dev/null || fail "$1 --demo"
    "$1" --dashboard --smoke || fail "$1 --smoke"
    "$1" --field check | tee /tmp/check.txt
    grep -q 'Packet capture: [1-9]' /tmp/check.txt || fail "no capture interface"
    "$1" --ops --help | grep -q snmp || fail "$1 --ops"
    "$1" --advisor tools --en > /tmp/tools.txt
    head -3 /tmp/tools.txt
    if grep -q '^ID=kali' /etc/os-release; then
        grep -q 'made for security testing' /tmp/tools.txt || fail "Kali not recognised"
    fi
    "$1" --advisor trace 192.168.1.5 --en | grep -q 'Keep evidence' || fail "$1 --advisor trace"
    "$1" --advisor ask test > /tmp/ask.txt 2>&1 && fail "AI must be off by default"
    grep -q 'AI is off' /tmp/ask.txt || fail "no HTTPS client built in"
    # A wrong key shows whether the certificates of this system are found.
    if [ -e /etc/ssl/certs/ca-certificates.crt ] || [ -e /etc/pki/tls/certs/ca-bundle.crt ]; then
        ANTHROPIC_API_KEY=wrong EYE_HORUS_AI_MODEL=none "$1" --advisor ask test > /tmp/ask.txt 2>&1 || true
        cat /tmp/ask.txt
        if grep -Eqi 'certificate|SSL' /tmp/ask.txt; then fail "certificates of this system not found"; fi
    fi
}
screen() { # command, file: opens the dashboard in a terminal for a few seconds
    if ! command -v script > /dev/null; then echo "(no script command: dashboard not opened)"; return; fi
    TERM=xterm-256color script -qec "stty rows 45 cols 150; timeout --foreground -s TERM 4 $1" "$2" \
        < /dev/null > /dev/null 2>&1 || true
    grep -q 'Cloudflare' "$2" || fail "dashboard of $1 does not show the sample devices"
    echo "dashboard OK: $1"
}

gui() { # program: the graphical interface answers on this system
    "$1" --gui --no-open --data-dir /tmp/gui > /tmp/gui.txt &
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        grep -q 'key=' /tmp/gui.txt && break
        sleep 1
    done
    grep -q 'http://127.0.0.1:8765/?key=' /tmp/gui.txt || fail "no address from $1 --gui"
    # Starting it again finds the running one, which only its own key and ticket allow.
    "$1" --gui --no-open --data-dir /tmp/gui | grep -q 'open=' || fail "$1 --gui does not answer"
    kill -TERM $!
    wait $! || fail "$1 --gui does not stop in order"
    rm -rf /tmp/gui
    echo "graphical interface OK: $1"
}

mkdir /tmp/portable
tar xzf "$dist"/*.tar.gz -C /tmp/portable --strip-components=1
ldd /tmp/portable/bin/eye_horus
ldd /tmp/portable/bin/eye_horus | grep -q 'not found' && fail "missing library"
ldd /tmp/portable/bin/eye_horus | grep -Eq 'libstdc|ssl|crypto|pcap|snmp|sqlite' && fail "library not built in"
ls /tmp/portable/licenses
try /tmp/portable/bin/eye_horus
gui /tmp/portable/bin/eye_horus
screen '/tmp/portable/eye-horus.sh --terminal' /tmp/portable.txt

if command -v dpkg > /dev/null; then
    dpkg -i "$dist"/*.deb
    remove='dpkg -r eye-horus'
else
    dnf install -y -q "$dist"/*.rpm
    remove='rpm -e eye-horus'
fi
cd /
try eye_horus
gui eye_horus
export HOME=/tmp/home
mkdir "$HOME"
screen eye-horus /tmp/system.txt
if command -v script > /dev/null; then
    test -s "$HOME/.local/share/eye-horus/devices.csv" || fail "no data directory for the user"
fi
$remove
[ -e /usr/bin/eye_horus ] && fail "program left after removal"
echo "PACKAGE OK"
