# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-12-14

### Added
- Implemented `netmonitor` across all five team modules (`NetworkDevice`, `DeviceManager`, `AppState`, `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`, `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager`, `StatisticsManager`, `StorageService`, `AppController`, `Dashboard`).
- Added FTXUI dashboard `[Enter]` Device Details modal (`[E]` Edit, `[T]` Toggle, `[Esc]` Close), `[L]` English / plain ASCII Vietnamese UI toggle, and padded table columns with guaranteed gutters.
- Added 3 universal live sample targets (`127.0.0.1`, `1.1.1.1`, `8.8.8.8`) in `data/devices.csv`.
- Cross-platform live OS networking (`IcmpSendEcho` / `WinSock2` on Windows, `SOCK_RAW` with unprivileged `SOCK_DGRAM` ICMP fallback and `select()` TCP on Linux/macOS) plus `/24` LAN discovery skipping loopback and prioritizing physical adapters over virtual/VPN and APIPA (`169.254.x.x`) interfaces.
- Static-CRT (`/MT`) Windows Release configuration (`msvc-release`) so `netmonitor.exe` runs without the VC++ Redistributable, plus CI checks (`clang-format`, class-only `no struct` check, Debug + Release `ctest`, and `netmonitor --smoke`).
- Cross-tested GoogleTest suite (`55` test cases: `tests/device_cases.cpp` 11, `tests/monitor_cases.cpp` 17, `tests/scan_alert_cases.cpp` 7, `tests/storage_stats_cases.cpp` 20).
- Contributor guide, pull request template, issue forms, architecture overview (`docs/architecture.md`), ADR (`docs/adr/0001-architecture-and-conventions.md`), and development diary (`docs/dev-diary.md`).
