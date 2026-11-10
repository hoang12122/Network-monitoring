## Summary

<!-- Describe which SDLC Task (e.g. T2.1, T2.2, T2.3) this PR completes in 1-3 sentences. -->

## Related Issue

<!-- Link the tracking issue, e.g. Closes #1 -->

## Role & Task Scope

- [ ] `TV1` (`include/*.h`, `src/ui/Dashboard.cpp`, `src/core/AppController.cpp`, `CMakeLists.txt`, `.github/`)
- [ ] `TV2` (`src/devices/DeviceManager.cpp`, `src/core/AppState.cpp` | Cross-Test: `tests/monitor_cases.cpp`)
- [ ] `TV3` (`src/monitoring/*.cpp` | Cross-Test: `tests/scan_alert_cases.cpp`)
- [ ] `TV4` (`src/scanning/*.cpp`, `src/core/AlertManager.cpp` | Cross-Test: `tests/storage_stats_cases.cpp`)
- [ ] `TV5` (`src/storage/StorageService.cpp`, `src/core/StatisticsManager.cpp`, `data/` | Cross-Test: `tests/device_cases.cpp`)

## Checklist

- [ ] Uses encapsulated `class` design (`private`/`protected` members, no `struct` domain types) and compiles with zero warnings
- [ ] Respects shared header contracts in `include/`
- [ ] Formatted with `clang-format` and passes `ctest`
- [ ] Follows independent cross-testing rule (author of `src/` module did not modify that module's own test file)
- [ ] No blocking network/file I/O on the UI thread and no direct `std::cout` in business/probe layers

## Verification

<!-- Paste compiler/ctest output, OS tested, or attach a terminal screenshot. -->
