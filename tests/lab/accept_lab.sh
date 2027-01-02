#!/usr/bin/env bash
# Runs the acceptance kit with real tcpdump, Suricata and sshd on a virtual cable.
# Needs root, python3, iproute2, tcpdump, suricata and systemd-journald.
set -euo pipefail
app=$(realpath "$1")
kit=$(realpath "$(dirname "$0")/../../scripts/accept/accept.py")
export SUDO_UID=${SUDO_UID:-65534} # as with sudo: Eye Horus gives up root where it can
lab=$(mktemp -d /tmp/eye_horus_accept.XXXXXX)
sshd=
cleanup() {
    if [ $? -ne 0 ]; then # what the last test wrote, so that a failure in CI can be understood
        find "$lab/out" -type f -path '*-login/*' -exec tail -n 60 {} + 2> /dev/null || true
        journalctl --quiet --no-pager --output=short -n 20 _COMM=sshd + _COMM=sshd-session || true
    fi
    [ -z "$sshd" ] || kill "$sshd" 2> /dev/null || true
    ip link del ehacc0 2> /dev/null || true
    ip netns del ehacc 2> /dev/null || true
    rm -rf "$lab"
}
trap cleanup EXIT
ip netns add ehacc
ip link add ehacc0 type veth peer name ehacc1 netns ehacc
ip addr add 10.99.7.1/24 dev ehacc0
ip link set ehacc0 up
ip -n ehacc addr add 10.99.7.2/24 dev ehacc1
ip -n ehacc link set ehacc1 up
run() { python3 -B "$kit" --app "$app" --out "$lab/out" "$@"; }

run app
run capture suricata -i ehacc0 --target 10.99.7.2
if [ -x /usr/sbin/sshd ]; then
    mkdir -p /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f "$lab/key"
    printf '%s\n' "HostKey $lab/key" 'PasswordAuthentication yes' 'UsePAM yes' \
        'ListenAddress 127.0.0.1:2299' > "$lab/sshd_config"
    /usr/sbin/sshd -D -f "$lab/sshd_config" &
    sshd=$!
    sleep 1
    run login --ssh-port 2299
fi
run report > "$lab/report.txt" || [ $? -eq 3 ]
grep -q 'CHƯA đủ điều kiện Stable' "$lab/report.txt" # no hardware here, so never "Stable"
echo "ACCEPTANCE LAB OK"
