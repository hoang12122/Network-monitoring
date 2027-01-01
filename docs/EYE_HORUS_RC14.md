# Eye Horus 2.0.0 RC14 — Full Core Validation & Release Stabilization

**Release candidate, not Stable.** C++17, no Python build/runtime requirement. All checks in this kit are local and must use a permitted, isolated lab. No remote deployment or repository push.

## Changes

- `CyclePublication`: a monotonic sequence and one immutable-by-copy completed-cycle payload, independent of the controller's display/history ring. Consumers must join the producer and consume each publication before launching the next cycle. A gap is reported instead of silently guessing a delta. It is not an unlimited queue or full historical archive.
- `ApplyCorePublication.cmake`: verifies the two expected post-RC7 Git blob hashes and exact anchors; integrates direct publication into the real AppController after the preceding patches. It publishes only complete, unchanged-inventory ICMP/TCP cycles; canceled, skipped, oversized or incomplete cycles do not advance publication. SNMP stays in the existing operations journal. This overlay is not compiled against the full checkout in this environment.
- `CoreBridge`: uses the completed cycle directly instead of diffing a rolling history. The consumer no longer has a 1000-cycle cap, but accepts an explicitly bounded positive cycle count. It stops if publication or database commit fails. It does not claim unattended indefinite operation or crash recovery of a cycle not yet committed.
- `checkpointLegacyCycle`: requires ICMP and every configured TCP port result before committing. Rolling checkpoint keeps the last 256 samples per device, not an unlimited archival history. Legacy history delta function remains only for compatibility/regression tests.
- `CorePublicationCases.cpp`: real AppController + SimulationMonitor + SQLite test registered only in Core/Full builds. No live traffic. Not executed here.
- `ValidateFull.cmake`: requires complete checkout, a new build directory, C++ compiler and SDKs, enables tests, explicitly checks the new Core integration test and Full version test. The version test does not exercise interactive FTXUI screens.

## Verified here

- GCC Release Native: 99/99 tests, including 5000 publication handoffs and sequence-gap detection, worker thread handoff, 270 SQLite commits with retention of 256 samples, rejection of incomplete TCP cycle.
- Clang ASan/UBSan Native: 99/99 tests.
- Missing libpcap SDK is rejected when required; the binary reports capture unavailable (exit 3). No local Wi-Fi readings (exit 3). These are blockers, not live test passes.
- Native-only source is rejected by Full validation gate.

## Clean build on a permitted development machine

Keep the original repository and databases backed up. The full source is not bundled: the kit integrates with the original exact Git commit. Run from the extracted kit:

```powershell
cmake -DSOURCE_REPO="F:/NetworkMonitor/Repository" -DDEST="F:/EyeHorus-RC14" -P tools/Integrate.cmake
cmake -DSOURCE="F:/EyeHorus-RC14" -DBUILD="F:/EyeHorus-RC14-build-core" -DMODE=Core -P tools/ValidateFull.cmake
cmake -DSOURCE="F:/EyeHorus-RC14" -DBUILD="F:/EyeHorus-RC14-build-full" -DMODE=Full -P tools/ValidateFull.cmake
```

CMake >=3.21, C++17 compiler, SQLite/OpenSSL SDKs, libpcap/Npcap SDK and FTXUI/GoogleTest source dependencies are required. Follow normal approved dependency installation and offline source-tree procedures. `NETMON_OFFLINE=ON`, `FETCHCONTENT_SOURCE_DIR_FTXUI`, `FETCHCONTENT_SOURCE_DIR_GOOGLETEST`, `CMAKE_TOOLCHAIN_FILE` and explicit PCAP library/include options can be forwarded to the validation script. A Core-only test without capture SDK may use `-DREQUIRE_PCAP=OFF` for preliminary compilation, but does not meet Live Capture acceptance. Do not count a configure/build failure or skipped test as a pass.

## Acceptance and release gates

See `ACCEPTANCE_RC14.md` for separate source, simulation, hardware, GUI and independent review gates. Keep evidence local and redact network identifiers, credentials and payloads. Do not deploy to a production or operational network. Release Stable requires actual evidence for all eight gates; the Native ZIP does not fulfill them.
