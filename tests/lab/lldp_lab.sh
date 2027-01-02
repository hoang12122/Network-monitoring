#!/usr/bin/env bash
# Real LLDP agents (lldpd) and SNMP agents (snmpd) on virtual cables:
#   pc eth0 --- p1 sw1 p2 --- p7 sw2
# Needs root, iproute2, lldpd, snmpd and a build with Net-SNMP. Everything lives
# in network namespaces; the host's network configuration is not changed.
set -euo pipefail
app=$(realpath "$1")
lab=$(mktemp -d /tmp/eye_horus_lab.XXXXXX)
chmod 755 "$lab"
nodes=(ehpc ehsw1 ehsw2)
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for node in "${nodes[@]}"; do ip netns del "$node" 2>/dev/null || true; done
}
trap cleanup EXIT
fail() { echo "FAIL: $1"; exit 1; }

for node in "${nodes[@]}"; do ip netns add "$node"; ip -n "$node" link set lo up; done
ip link add eth0 netns ehpc type veth peer name p1 netns ehsw1
ip link add p2 netns ehsw1 type veth peer name p7 netns ehsw2
ip -n ehpc addr add 10.0.0.2/24 dev eth0
ip -n ehsw1 addr add 10.0.0.1/24 dev p1
ip -n ehsw1 addr add 10.0.1.1/24 dev p2
ip -n ehsw2 addr add 10.0.1.2/24 dev p7
ip -n ehpc link set eth0 up
ip -n ehsw1 link set p1 up
ip -n ehsw1 link set p2 up
ip -n ehsw2 link set p7 up
ip -n ehpc route add 10.0.1.0/24 via 10.0.0.1
ip -n ehsw2 route add 10.0.0.0/24 via 10.0.1.1
ip netns exec ehsw1 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

mkdir -p /run/lldpd
for node in "${nodes[@]}"; do
    mkdir -p "$lab/$node"
    extra=()
    if [ "$node" != ehpc ]; then
        cat > "$lab/$node/snmpd.conf" <<EOF
agentaddress udp:161
rocommunity labonly
createUser labuser SHA-256 labauthpass AES labprivpass
rouser labuser priv
master agentx
agentXSocket $lab/$node/agentx
EOF
        SNMP_PERSISTENT_DIR="$lab/$node/state" ip netns exec "$node" \
            snmpd -f -Lf "$lab/$node/snmpd.log" -C -c "$lab/$node/snmpd.conf" -p "$lab/$node/snmpd.pid" &
        pids+=($!)
        sleep 1
        extra=(-x -X "$lab/$node/agentx")
    fi
    ip netns exec "$node" unshare -u sh -c 'hostname "$1"; shift; exec lldpd "$@"' _ "$node" \
        -d -c -u "$lab/$node/lldpd.socket" -p "$lab/$node/lldpd.pid" "${extra[@]}" \
        2> "$lab/$node/lldpd.log" &
    pids+=($!)
done
sleep 4
for node in "${nodes[@]}"; do
    lldpcli -u "$lab/$node/lldpd.socket" configure lldp tx-interval 2
done
sleep 4

export NETMON_SNMP_ALLOW_LEGACY=1 NETMON_SNMP_COMMUNITY=labonly
export NETMON_SNMP_USER=labuser NETMON_SNMP_AUTH=labauthpass NETMON_SNMP_PRIV=labprivpass
field() { ip netns exec ehpc unshare -u sh -c 'hostname ehpc; exec "$@"' _ "$app" --field "$@"; }

field listen eth0 8 "$lab/data" | tee "$lab/1.txt"
grep -q 'ehpc \[eth0\] ---> ehsw1 \[p1\]' "$lab/1.txt" || fail "LLDP heard on the cable"
field snmp 10.0.0.1 2c "$lab/data" | tee "$lab/2.txt"
grep -q 'ehpc \[eth0\] <==> ehsw1 \[p1\].*BOTH ENDS AGREE' "$lab/2.txt" || fail "computer to switch"
field snmp 10.0.1.2 3 "$lab/data" | tee "$lab/3.txt"
grep -q 'ehsw1 \[p2\] <==> ehsw2 \[p7\].*BOTH ENDS AGREE' "$lab/3.txt" || fail "switch to switch"
field capture eth0 6 "$lab/lab.pcap" > "$lab/4.txt"
field pcap "$lab/lab.pcap" eth0 "$lab/data2" | tee "$lab/5.txt"
grep -q 'ehsw1 \[p1\]' "$lab/5.txt" || fail "LLDP from the saved capture"

# The acceptance kit compares the same answers with tcpdump and snmpwalk.
if command -v python3 > /dev/null && command -v tcpdump > /dev/null && command -v snmpwalk > /dev/null; then
    kit() {
        ip netns exec ehpc unshare -u sh -c 'hostname ehpc; exec "$@"' _ \
            python3 -B "$(dirname "$0")/../../scripts/accept/accept.py" --app "$app" --out "$lab/accept" "$@"
    }
    kit cable -i eth0 --seconds 8 --label p1 || fail "acceptance: cable"
    if kit cable -i eth0 --seconds 8 --label p9; then fail "acceptance: a wrong port must not pass"; fi
    kit snmp --target 10.0.0.1 --snmp 2c || fail "acceptance: SNMPv2c"
    kit snmp --target 10.0.1.2 --snmp 3 || fail "acceptance: SNMPv3"
fi
echo "LAB OK"
