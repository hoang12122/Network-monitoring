# Eye Horus RC12 — Native Layer 2 Discovery & Unified Device Identity

Candidate based on RC11 native tree. C++17; Git/CMake/CTest/CPack. No live scanning, packet capture, remote listener, or authentication changes.

## Implemented
- Linux RTM_GETNEIGH local kernel cache query, explicit numeric interface index and user-defined scope. IPv4 and IPv6, including scoped link-local address evidence. No ARP/ND network requests. Kernel cache may contain stale entries; VLAN remains unknown. Windows GetIpNetTable2 backend source included but not built on Windows. macOS native backend remains pending. Existing offline PCAP/PCAPNG and metadata import are unchanged apart from scoped IPv6 address normalization.
- Scoped MAC grouping and IP-to-profile candidate lookup, no automatic verified identity or cross-VLAN merge. Source count is not independent corroboration: different observations can originate from the same source device or import. MAC randomization, proxy entries, and recycled interface indices require review. The scope is caller-defined and must distinguish hosts/links; interface index by itself is not a persistent global identifier. Unknown VLAN does not imply untagged. Times are import times, not capture or neighbor observation times.
- Restore exact validated ServiceSnapshot from existing schema v1: profiles, per-device bounded samples, current/resolved incidents, links and audit. Preserves optional values and uint64 counters. Latest checkpoint uses insertion order, not wall clock, and excludes archival runs. Runtime restarts scheduler deadlines and rejects non-increasing sample/incident timestamps. Wi-Fi event baseline, task queues, credentials and worker deadlines are not persisted. Saved data is historical, not a live health claim. SQLite is trusted local storage, not tamper-proof/authentication. Single owner writer; no concurrent replay writers. Checkpoint only after a complete replay; interrupted input leaves previous committed run intact. Existing 32-run cap remains: archive DB and start a new checkpoint lifecycle before full; no automatic deletion.
- Optional Core archive adapter uses actual AppController::getSnapshot() when Core is built; rejects busy controller, imports configured devices and historical recent probes into legacy summary, then opens as a Runtime for reporting. The --core-snapshot command requires an offline copy of devices.csv, probes.csv and events.csv. Not live polling, not continuous AppController synchronization; original events not mapped to incident state. Full Core path NOT built or validated in this environment (missing original Core source files); build it and test before use.

## Build & test
CMake >=3.21; SQLite >=3.38 and OpenSSL >=3.0 dev SDK; C++17 compiler. Native tested on Linux GCC Release and Clang Debug ASan/UBSan; 89 tests each. Six additional tests: normalized cached neighbors (IPv4 and IPv6), scope/VLAN conflict isolation, configured profile matching, checkpoint recovery and continued incident lifecycle, corrupt sample rejection, local Linux loopback kernel cache. Kernel cache test may return zero rows; no live neighbor enumeration evidence is claimed. Windows/macOS unverified. Live capture, FDB live acquisition, LLDP/CDP live collection, full Core build, and independent audit pending.

## Sample commands (synthetic/offline only)
```
eye_horus --mac-pcap lab.db lab-link mac_sample.pcap
eye_horus --identity lab.db lab-link:i0 untagged
eye_horus --mac-import lab.db mac_evidence.tsv
eye_horus --identity lab.db lab-switch-port1 10
eye_horus --checkpoint-replay replay.tsv lab.db checkpoint-01
eye_horus --restore-db lab.db
eye_horus --checkpoint-replay replay_continue.tsv lab.db checkpoint-02
eye_horus --restore-db lab.db
eye_horus --identity-profile lab.db checkpoint-02 lab-a lab-switch-port1 20
```
Use unique run names and new DB for repeat demonstrations. Replaying old timestamps fails. Do not use test data to infer real device status. Local cache backend accepts only an explicitly selected local interface index and scope, not an IP range; read-only network cache, no active network traffic. Avoid using personal or operational network data in fixtures. Keep DB private and use OS file permissions. Back up with the writer stopped; verify restore from a copy. The executable is linked to external system libraries, not a standalone installer.
