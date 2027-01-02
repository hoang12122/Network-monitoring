# RC14 Unified update

Current evidence is in [UNIFIED_VALIDATION.md](UNIFIED_VALIDATION.md). The original acceptance register below is historical. Direct AppController test now covers 270 simulated cycles / 4590 probes; hardware and independent audit remain pending.

# RC14 — Acceptance evidence register

Status vocabulary: **PASS** only for an actually executed and successful check; **BLOCKED** if prerequisites are unavailable; **PENDING** when implementation or review is not complete. Native is not Full. All hardware validation is restricted to an isolated, explicitly authorized lab; do not export identifiers or payloads.

| Gate | Required evidence | Status in this kit |
|---|---|---|
| 1. Clean Core | Original commit verified; all patches/overlay apply; new Core build; full Core CTest including rc14_full_core_publication; compiler and dependency versions | PASS for Linux GCC Core with PCAP disabled: original source archive integrated, 106/106 CTest; strict PCAP-enabled gate and other OS builds remain pending |
| 2. Direct publication | Actual AppController cycle publishes coherent ICMP/TCP results, monotonically numbered; cancelled/incomplete/changed inventory does not advance; actual Core test and review | PASS for actual AppController 3-cycle simulation test; additional cancellation/inventory-change acceptance still pending |
| 3. Continuous monitoring | Actual controller continues past 4096 retained probe records; no lost cycle; stop on write failure; restart from last committed checkpoint; extended isolated lab run with resource measurements | Native 5000 publications/270 commits PASS; actual long-running controller PENDING |
| 4. Live capture | SDK backend compiled; permission and unsupported-interface checks; authorized lab capture compared against known fixture metadata; empty captures not considered positive evidence; no payload persisted | BLOCKED: SDK and authorized physical lab unavailable |
| 5. Real Wi-Fi | On a permitted lab adapter, compare connected/disconnected state and available measurements with OS; restart baseline preserved; validate a controlled transition and absence of fabricated measurements | Fixture PASS; real adapter BLOCKED |
| 6. Physical topology | For each claimed link, obtain reciprocal device/chassis/port evidence, matching scope and time, and physical inspection or authoritative port documentation; ambiguous/conflicting/stale links remain candidates; evidence reviewed and recorded | PENDING: no physical evidence; verified promotion remains disabled |
| 7. FTXUI Full | Full build and CTest; non-interactive version check; interactive start, display, navigation, complete cycle publication, DB save/restore, errors, clean exit in a fixture; verify actual runtime/UI integration | BLOCKED: full source now present, FTXUI and GoogleTest dependency sources unavailable; interactive integration not yet accepted |
| 8. Independent audit | Separate qualified reviewer with access to complete source, build artifacts, dependency inventory and lab; threat model, findings, remediation and re-test sign-off | PENDING: no independent reviewer/audit |

## Evidence fields for each gate

- Git commit and patch hashes; OS and compiler version; CMake options; dependency versions.
- Tester identity/role, test date, fixture or explicitly authorized lab scope.
- Expected and actual results; exit status; redacted logs; reproducible test identifier.
- Blocker, open defects, remediation, retest evidence and reviewer sign-off.

## Internal review scope (not an independent audit)

Review source-level bounds, SQLite transaction rollback, cycle loss detection, no false verified topology promotion, capture backend unavailable handling, and sanitizer regression. These checks do not establish overall security. Remaining review areas: parsing of untrusted metadata, privilege boundaries, OS-specific capture and Wi-Fi backends, credentials, database permissions, concurrency and cancellation, dependency provenance, update distribution, storage retention, authentication and authorization. Do not mark the independent-audit gate PASS on the basis of these notes.

## RC15 update

- Gate 7: the Full build runs in CI on Linux, macOS and Windows. The terminal UI was also exercised by hand on Linux: start, navigation, manual and automatic cycles, discovery, an alert after three failed cycles, CSV save and load, language switch and clean exit. Interactive use on Windows and macOS is still unverified.
- Gate 4: the libpcap backend is compiled in CI on Linux and captured header metadata in an isolated container. Comparison against a physical lab is still pending.
- Gate 4: on Windows, capture through the built-in Packet Monitor recorded real traffic on Windows Server 2022 and 2025 virtual machines (`tests/lab/windows_capture.ps1`, run in CI). Windows 10/11, Wi-Fi adapters and the Npcap path are still pending.
- Gates 4 and 6: LLDP, CDP, SNMPv2c and SNMPv3 were exercised between real `lldpd`/`snmpd` agents on virtual cables (`tests/lab/lldp_lab.sh`, also run in CI). Links are marked as agreed only when both ends report each other. Physical switches and mirrored ports are still pending.
- Gate 5: access point survey, RSSI, noise and frequency are implemented for Linux, Windows and macOS; no run on a physical adapter yet.
- Gates 3 to 7 now have a runnable check against independent tools, see [ACCEPTANCE_VI.md](ACCEPTANCE_VI.md); its last table lists what has been run.
- Gate 8 is unchanged. Equipment needed for the pending gates is listed in [FIELD_GUIDE_VI.md](FIELD_GUIDE_VI.md).
