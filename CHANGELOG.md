## 2.0.0 RC14 Unified

- Consolidated the uploaded Full Source; removed old build caches and parallel source copies.
- Explicit Visual Studio 2022 x64 and Ninja presets; single public executable dispatches Core, diagnostics, administration and optional FTXUI.
- Extended actual AppController publication regression beyond the display history rollover; updated packaging and CI.
- Hardware and Full acceptance remain pending.

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.0.0] - 2026-12-14

### Added
- Implemented `netmonitor` across all five team modules (`NetworkDevice`, `DeviceManager`, `AppState`, `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`, `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager`, `StatisticsManager`, `StorageService`, `AppController`, `Dashboard`).
- CLI flags `-h`/`--help`, `-v`/`--version`, `--data-dir <path>`, and `--smoke` in `src/main.cpp`.
- FTXUI dashboard `[Enter]` Device Details modal (`[E]` Edit, `[T]` Toggle, `[Esc]` Close), `[L]` English / plain ASCII Vietnamese UI toggle, and padded table columns with guaranteed gutters.
- Universal live sample targets (`127.0.0.1`, `1.1.1.1`, `8.8.8.8`) in `data/devices.csv`.
- Cross-platform live OS networking (`IcmpSendEcho` / `WinSock2` on Windows, `SOCK_RAW` with unprivileged `SOCK_DGRAM` ICMP fallback and `select()` TCP on Linux/macOS) plus `/24` LAN discovery skipping loopback and prioritizing physical adapters over virtual/VPN and APIPA (`169.254.x.x`) interfaces.
- Static-CRT (`/MT`) Windows Release configuration (`msvc-release`) so `netmonitor.exe` runs without the VC++ Redistributable, plus CI checks (`clang-format`, class-only `no struct` check, Debug + Release `ctest`, and `netmonitor --smoke`).
- Cross-tested GoogleTest suite (`55` test cases: `tests/device_cases.cpp` 11, `tests/monitor_cases.cpp` 17, `tests/scan_alert_cases.cpp` 7, `tests/storage_stats_cases.cpp` 20).
- Contributor guide, pull request template, issue forms, architecture overview (`docs/architecture.md`), ADR (`docs/adr/0001-architecture-and-conventions.md`), and development diary (`docs/dev-diary.md`).

### Fixed
- Joined `LANScanner` / `PortScanner` worker threads safely with concurrency bounds, cleared `failureCounts_` on `AlertManager` recovery, added `removeByIp()`, and rejected TCP port `0` / invalid numeric rows in `StorageService::loadProbes()`.
- Added single-line FTXUI modal inputs, selection synchronization across CRUD actions, localized validation/alert/status strings in Vietnamese mode, and 100-column side-pane shrink support in `Dashboard.cpp`.
- Removed redundant `ftxui::screen` and `ftxui::dom` link entries in `CMakeLists.txt` to eliminate macOS duplicate-library linker warnings.

[1.0.0]: https://github.com/hoang12122/Network-monitoring/releases/tag/v1.0.0
