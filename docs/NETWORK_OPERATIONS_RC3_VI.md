# Network Monitor v2.0 RC3 — Deep Packet & Network Diagnostics

C++17 / CMake; cumulative update for original commit d9413d410014cb3ff728a8bd30d028913bd861d7. No Python runtime, no directory moves. Do not stack this patch on RC1/RC2. All operations require an authorized network; capture is explicit, selected-interface, non-promiscuous. No payload dump, credentials, decryption, injection, automatic privilege escalation or SNMP SET.

## New diagnostics

| Command | Behavior |
|---|---|
| `--inspect-pcap <file>` | Classic PCAP, per-frame L2–L7 metadata, max 64 MiB / 10000 frames; no pcapng |
| `--capture-interfaces` / `--capture <name>` | Selected-interface 5-second capture, 2048-byte snap length, 100000-frame cap, counts and unverified LLDP/CDP peers |
| `--dns-check <resolver-IPv4:name>` | Explicit observed configured IPv4 resolver, UDP/53, A query, 2-second receive timeout; validates transaction, question and direct IN A record |
| `--trace <IPv4>` | Local connected IPv4 destination or loopback; Linux UDP TTL / error queue; Windows ICMP implementation not tested; maximum 16 hops, 600 ms per hop |
| `--topology-import <file>` | Read a trusted manager's sanitized SNMP-derived adjacency export; not authenticated by this app, not live polling |
| `--traffic-sample <name>` / `--traffic-watch <name>` | Store capture windows (1 or up to 60, five seconds each), stop on capture/DB error |
| `--counter-interfaces` / `--counter-sample <name>` / `--counter-watch <name>` | OS RX/TX counters without capture privileges; separate Windows ifindex:N names, Linux/macOS interface names; 1 or up to 60 windows |
| `--traffic-history <name>` | Read up to 100 capture and 100 interface-counter windows within 30 days; database retention 90 days |

`--data-dir <path>` selects data storage. Network screen N lists commands; commands run through CLI, not an interactive packet-inspector screen. Use the same executable. Capture/counters are not automatically started by the device monitoring scheduler.

## Layer analysis

L1: only OS counters and earlier interface/Wi-Fi telemetry; no wire waveform/FCS guarantee. L2: Ethernet MACs, EtherType, up to four VLAN IDs, ARP structure, LLDP mandatory TLVs and CDP SNAP/TLV evidence. L3: IPv4/IPv6 addresses, header size, TTL/hop limit, DSCP/ECN, fragmentation and bounded extension traversal. L4: TCP ports, flags, sequence/ack, window and option count; UDP ports/length; ICMP type/code. L5-L7: frame-local DNS header and bounded DNS message validation, TLS record candidate, HTTP/1 start-line (status only), DHCP header, SSH banner, NTP candidate and limited SNMP short BER envelope. No user payload text, DNS names from capture, authentication fields, URLs or decrypted content are printed. Offline metadata includes network addresses and TCP sequence numbers: treat outputs as internal network data. No TCP stream reconstruction, IP fragment reassembly, TLS/QUIC decryption, full DPI, HTTP/2/3 or SNMP PDU decoding. Unknowns stay unknown. 2048-byte live snap length limits classification; truncated frames are not classified at L7. MAC neighbor observations are not authenticated, not an exact port-level topology; advertised TTL is not a persistent adjacency expiry mechanism.

SNMP import format (one whitespace-separated edge per line; no credentials; # comments):

```
192.0.2.1 Gi1/1 192.0.2.2 Gi1/2
```

Replace documentation addresses with authorized topology data obtained from an existing SNMPv3 manager. Active SNMPv3 polling, authPriv, MIB traversal and cross-correlation with LLDP remote-port tables are not implemented. DNS checks do not follow CNAME, do not retry TCP on TC and do not perform DNSSEC validation. No IPv6 active traceroute; macOS native hop tracing unavailable. Linux loopback trace verified, not multi-hop path or Windows/macOS.

## Storage

Existing operations-v1.sqlite3 gains traffic_window and interface_window, prepared statements, transactions and retention maintenance. Capture windows measure delivered bytes, interface counters measure OS RX/TX deltas. Do not add these two sources together. Reject counter reset/decrease, failed capture, missing time. Unobserved intervals and overlaps are not extrapolated. Window timestamps use UTC epoch at end; duration uses monotonic time. No guaranteed uptime or 99.9% inference. Counter names can be reused after interface changes; not a persistent unique hardware identity.

## Verification

Native library targets extracted from cumulative patch built on Linux with original ProbeResult.h/Types.h matching GitHub blob hashes. 20 CTest cases GCC and 20 Clang ASan/UBSan passed (13 retained native/operations checks + 7 new). Original scheduler/socket suite, full AppController, FTXUI, MSVC/AppleClang, live pcap, hardware and CI not rerun. See report and audit. No guaranteed absence of vulnerabilities.
