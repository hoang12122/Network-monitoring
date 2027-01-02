#!/usr/bin/env bash
# The installed package as in production: the systemd service with its few rights, tested by the
# acceptance kit with real sshd, journald, Suricata and tcpdump. Only the cable is virtual.
# Needs root, systemd as the init system and an installed eye-horus package.
set -euo pipefail
kit=(python3 /usr/share/eye-horus/accept.py --out "$(mktemp -d)/out")
fail() { echo "FAIL: $1"; exit 1; }
cleanup() {
    [ $? -eq 0 ] || journalctl --no-pager --quiet -u eye-horus -n 60
    rm -rf /run/systemd/system/eye-horus.service.d
    systemctl daemon-reload
    ip link del ehprod0 2> /dev/null || true
    ip netns del ehprod 2> /dev/null || true
}
trap cleanup EXIT
property() { systemctl show -p "$1" --value eye-horus; }
session() { cat /var/lib/eye-horus/gui-session; }
api() { # page [value]...: what the page in the browser would ask
    local port key page=$1
    read -r port key < <(session)
    shift
    curl -fsS --noproxy '*' -H "Cookie: eye_horus_$port=$key" -H 'X-Eye-Horus: 1' "${@/#/-d}" \
        "http://127.0.0.1:$port/api/$page"
}

ip netns add ehprod
ip link add ehprod0 type veth peer name ehprod1 netns ehprod
ip addr add 10.99.8.1/24 dev ehprod0
ip link set ehprod0 up
ip -n ehprod addr add 10.99.8.2/24 dev ehprod1
ip -n ehprod link set ehprod1 up

systemctl is-active --quiet eye-horus && fail "the package must not start the service by itself"
systemctl enable --now eye-horus
api device name=lab ip=10.99.8.2 > /dev/null
"${kit[@]}" app service
systemctl start ssh 2> /dev/null || systemctl start sshd
"${kit[@]}" capture login suricata -i ehprod0 --target 10.99.8.2

# The service really pings with the rights it has.
for _ in $(seq 40); do
    api state | grep -q '"health":"online"\|"status":"online"' && break
    sleep 1
done
api state | grep -q '"health":"online"\|"status":"online"' || fail "the service cannot ping"

# A program that hangs is replaced, not only one that crashed.
mkdir -p /run/systemd/system/eye-horus.service.d
printf '[Service]\nWatchdogSec=30\n' > /run/systemd/system/eye-horus.service.d/lab.conf
systemctl daemon-reload
systemctl restart eye-horus
sleep 45
[ "$(property NRestarts)" = 0 ] || fail "the watchdog stopped a healthy service"
hung=$(property MainPID)
kill -STOP "$hung"
for _ in $(seq 60); do
    [ "$(property MainPID)" != "$hung" ] && [ "$(property ActiveState)" = active ] && break
    sleep 1
done
[ "$(property MainPID)" != "$hung" ] && [ "$(property ActiveState)" = active ] || fail "a hung service was not replaced"
api state | grep -q '10.99.8.2' || fail "devices lost"

"${kit[@]}" soak --minutes 1 || [ $? -eq 3 ]
"${kit[@]}" status || [ $? -eq 3 ]

# Removing the program stops the service and keeps the data, which may be evidence.
if command -v dpkg > /dev/null; then dpkg -r eye-horus; else rpm -e eye-horus; fi
systemctl is-active --quiet eye-horus && fail "the service survived the package"
[ -s /var/lib/private/eye-horus/devices.csv ] || [ -s /var/lib/eye-horus/devices.csv ] || fail "data deleted"
echo "PRODUCTION LAB OK"
