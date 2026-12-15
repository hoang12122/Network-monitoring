# Eye Horus RC13 — Continuous Monitoring, Persistent Core & Network Topology

C++17 upgrade against RC12. Native Linux tested; not a stable production release.

## Implemented and tested in Native build

- SQLite schema 2: Wi-Fi baseline stored per checkpoint/interface (BSSID, connection flag, optional RSSI/noise, observation time). No SSID, credentials, or captured packet payload saved. A v1 database can be opened read-only; opening in write mode migrates transactionally. Back up before migrating; older application versions do not read schema 2.
- `Runtime::checkpoint()` includes Wi-Fi baseline; restart preserves BSSID comparison and rejects non-increasing per-interface timestamps. If no readings exist, no fabricated disconnect. Baseline does not prove the timing or success of roaming while the program was offline. Wi-Fi events are emitted, not persisted as a separate event history.
- Rolling checkpoint: transactional replacement of the latest named runtime checkpoint, not of historical archives. All tables including Wi-Fi baseline change in one transaction. One owner/writer only; no concurrent writer guarantee. Window still retains 256 samples/device, not an unlimited historical time series. Existing 32 distinct-run cap remains; replacement does not consume a new slot. In `--continuous-replay`, each completed TSV cycle commits; if a later line is invalid, earlier committed cycles remain. Ordinary `--checkpoint-replay` still commits once on successful replay.
- `checkpointLegacyCycle` accepts an exact completed cycle and stable configured inventory; duplicate, stale, missing ICMP, unconfigured probe and changed inventory rejected. Does not infer freshness from old CSV. Tests use synthetic data. Current bridge uses ICMP/TCP; SNMP metrics remain in original RC7 operations journal and are not imported by this bridge. Runtime thresholds can be restored; port configuration remains in Core inventory. Core snapshot delta rejects truncated/wrapped history; a future direct cycle publication hook is required for indefinite operation.
- Layer 2 discovery frame selector uses inherited bounded parser and only retains ARP/NDP/LLDP/CDP evidence and corresponding source MAC. Other frames discarded. VLAN tags reflect observation point, not physical topology. Topology candidates query LLDP/CDP/imported FDB scoped by interface and VLAN. No inferred verified port-to-port links.

## Source implementation not independently compiled or executed here

- macOS `sysctl` route neighbor dump (`NET_RT_FLAGS`/`RTF_LLINFO`), IPv4/IPv6 and explicit interface index; checks message sizes and link addresses. Darwin SDK/runtime validation required. Windows IP Helper remains RC12 source-only here.
- Optional libpcap/Npcap backend (`NETMON_ENABLE_PCAP=ON`, `NETMON_REQUIRE_PCAP=ON` for fail-closed SDK configuration). Explicit enumerated local Ethernet interface, non-promiscuous, discovery candidate BPF, bounded 1–10 seconds/10,000 frames; no transmit or raw capture file. Tagged and ICMPv6 candidate frames are parsed in memory; only validated discovery metadata retained. SDK absent here; actual capture branch not compiled, no live capture performed. Disabled backend reports unavailable, not success. Only use in authorized isolated lab; metadata is sensitive, restrict database access. Capture can miss frames and VLAN offload may alter observed tags. Scope is user assigned and must correspond to the selected interface.
- `monitorCoreCheckpoints` / `--core-monitor` (Core build only): explicit bounded sessions reuse `AppController::startProbeCycle` and `waitForBackgroundTask` then archive append-only fresh history into rolling checkpoint. Stops on truncation/rollover, stale UTC, changed inventory, incomplete cycle or SQLite error. Does not enable network discovery or new protocols. AppController/FTXUI not automatically wired, full checkout and Core build still required. Core data directory must be exclusively owned by the process and contain only authorized lab targets. Does not persist Core SNMP profile secrets or make SQLite and legacy CSV one atomic transaction.

## Native build and offline smoke tests

```sh
cmake -S native_validation -B build/native -DNETMON_NATIVE_CHECKS_ONLY=ON -DNETMON_REQUIRE_JOURNAL=ON -DNETMON_REQUIRE_SNMP_CRYPTO=ON -DNETMON_WARNINGS_AS_ERRORS=ON -DNETMON_ENABLE_PCAP=OFF
cmake --build build/native --config Release --parallel
ctest --test-dir build/native -C Release --output-on-failure --no-tests=error
```

On Linux single-config generator, executable is `build/native/eye_horus`; on Visual Studio multi-config builds, `build/native/Release/eye_horus.exe`. Use a NEW lab database. These fixtures are synthetic; no network requests.

```sh
build/native/eye_horus --continuous-replay native_validation/tests/eye_horus/replay.tsv lab.db continuous
build/native/eye_horus --continuous-replay native_validation/tests/eye_horus/replay_continue.tsv lab.db continuous
build/native/eye_horus --restore-db lab.db
build/native/eye_horus --capture-backend
```

The last command returns 3 when SDK is unavailable. `--wifi-checkpoint <DB>` reads local Wi-Fi observations and updates an existing latest checkpoint only; no readings -> unchanged. Local Wi-Fi and live SDK branches require authorized lab validation. Avoid mixing synthetic replay DBs and operational telemetry.

## Acceptance evidence

GCC Release and Clang Debug ASan/UBSan each 96/96 Native tests (7 new cases: Wi-Fi recovery, rolling transaction, v1 migration, discovery frame filter/missing SDK, fresh Core cycle, topology candidates, Core delta). Tests do not establish live network capture, macOS/Windows compatibility, real Wi-Fi roaming, full AppController linking or production security. CPack ZIP/TGZ only packages built native executable targets; dynamic libraries remain external dependencies. No remote changes.
