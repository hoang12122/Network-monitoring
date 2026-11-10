## Summary

<!-- Describe what this PR changes and why in 1-3 sentences. -->

## Related Issue

<!-- Link the tracking issue, e.g. Closes #12 -->

## Affected Modules

- [ ] `core` (`AppState`, `AppController`, `AlertManager`, `StatisticsManager`)
- [ ] `devices` (`NetworkDevice`, `DeviceManager`)
- [ ] `monitoring` (`NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`, `UdpPortMonitor`)
- [ ] `scanning` (`LANScanner`, `PortScanner`)
- [ ] `ui` / `storage` (`Dashboard`, `StorageService`, `data/`)
- [ ] `build` / `ci` / `docs`

## Checklist

- [ ] Uses encapsulated `class` design (`private`/`protected` members, no `struct` domain types) and compiles with zero warnings
- [ ] Shared headers in `include/` were not modified (or changes were agreed with the core lead)
- [ ] Builds and passes `ctest` with `LANMON_ENABLE_UDP=OFF`
- [ ] Formatted with `clang-format`
- [ ] Unit or simulation tests added/updated (covering both valid and invalid/edge-case inputs)
- [ ] No blocking network/file I/O on the UI thread and no direct `std::cout` in business/probe layers

## Verification

<!-- Paste compiler/ctest output, OS tested, or attach a terminal screenshot for Dashboard UI changes. -->
