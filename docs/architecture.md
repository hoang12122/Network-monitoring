# Architecture

## Overview

Network Monitor (`netmonitor`) is a C++17 terminal app for managing devices on a local IPv4 network,
scanning active hosts on a `/24` subnet, running ICMP Ping and TCP port checks, and saving logs to UTF-8 CSV files.

```mermaid
flowchart TD
    UI["Dashboard (FTXUI)"] -->|"User actions"| Ctrl["AppController"]
    Ctrl -->|"Mutex lock"| State["AppState"]
    Ctrl -->|"AppSnapshot"| UI
    Ctrl -->|"Target"| Mon["PingMonitor / TcpPortMonitor / SimulationMonitor"]
    Ctrl -->|"IPv4 targets"| Scan["LANScanner / PortScanner"]
    Ctrl -->|"CRUD + search"| Dev["DeviceManager"]
    Scan -->|"NetworkMonitor&"| Mon
    Mon -->|"ProbeResult"| Ctrl
    Ctrl -->|"ProbeResult"| Alert["AlertManager & StatisticsManager"]
    Ctrl -->|"CSV I/O"| Store["StorageService (CSV)"]
```

## Class Hierarchy

```mermaid
classDiagram
    class NetworkMonitor {
        <<abstract>>
        +check(target: const Target&) ProbeResult
        +name() const std::string
    }
    NetworkMonitor <|-- PingMonitor
    NetworkMonitor <|-- TcpPortMonitor
    NetworkMonitor <|-- SimulationMonitor
    LANScanner --> NetworkMonitor : uses
    PortScanner --> NetworkMonitor : uses
```

- **Classes only (`no struct`)**: Domain data classes (`Target`, `ProbeResult`, `NetworkDevice`, `AlertRecord`,
  `NetworkStats`, `AppSnapshot`) and controllers/services use `class` with `private` or `protected` fields.
  `NetworkDevice`, `AlertManager`, and `StorageService` validate inputs in their public methods, while
  `StatisticsManager` holds stateless calculation methods.
- **Polymorphism**: `NetworkMonitor` defines `virtual ProbeResult check(const Target&) = 0` and
  `virtual std::string name() const = 0`. `PingMonitor` sends OS ICMP echo requests (`IcmpSendEcho` on
  Windows; `SOCK_RAW` with automatic unprivileged `SOCK_DGRAM` fallback on macOS and Linux, plus
  virtual/VPN adapter filtering for local subnet auto-detection), `TcpPortMonitor` opens timed TCP
  sockets (`WinSock2` on Windows, POSIX `<sys/socket.h>` + `select()` on macOS and Linux), and
  `SimulationMonitor` returns preset results during `ctest` and `--smoke` runs.
- **Alerts & cleanup**: `AlertManager` tracks consecutive ICMP/high-RTT failures toward an active
  alert, records recovery timestamps, deduplicates loaded CSV alerts, and exposes `removeByIp()` so
  `AppController` clears stale alerts when a device is deleted, disabled, or changes IPv4 address.
- **STL & file I/O**: Domain services and UI filters use `std::vector`, `std::map`, `std::string`, and
  `<algorithm>` where appropriate. `StorageService` reads and writes UTF-8 CSV files via `std::ifstream`
  and `std::ofstream`.
- **Cross-tested suite & sample data**: `55` GoogleTest unit tests across `tests/device_cases.cpp` (`11`),
  `tests/monitor_cases.cpp` (`17`), `tests/scan_alert_cases.cpp` (`7`), and `tests/storage_stats_cases.cpp` (`20`).
  `data/devices.csv` ships with `3` sample devices (`127.0.0.1`, `1.1.1.1`, `8.8.8.8`).

## Directory Layout

```text
.
├── CMakeLists.txt
├── CMakePresets.json
├── include/            # Shared class headers
├── src/
│   ├── main.cpp
│   ├── core/           # AppState, AppController, AlertRecord, AlertManager, StatisticsManager
│   ├── devices/        # NetworkDevice, DeviceManager
│   ├── monitoring/     # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor
│   ├── scanning/       # LANScanner, PortScanner
│   ├── storage/        # StorageService (devices.csv, probes.csv, events.csv)
│   └── ui/             # FTXUI Dashboard
├── data/               # 3 sample devices in devices.csv
├── tests/              # GoogleTest suites
├── assets/             # SVG diagrams & animated banners
└── docs/
    ├── architecture.md
    ├── dev-diary.md
    ├── guides/
    └── adr/
```

## Module Ownership & Cross-Testing

Planned module ownership and cross-testing assignments (`TV2` merged PR #25 and `TV4` merged PR #23 directly to `main`; `TV1` completed `tests/device_cases.cpp`, `tests/scan_alert_cases.cpp`, and final integration fixes in PR #26):

- `TV1`: `include/*.h`, `src/ui/Dashboard.cpp`, `src/core/AppController.cpp`, `src/main.cpp`, `CMakeLists.txt`, CI.
- `TV2`: `src/devices/`, `src/core/AppState.cpp` | Tests `TV3` in `tests/monitor_cases.cpp`.
- `TV3`: `src/monitoring/` | Tests `TV4` in `tests/scan_alert_cases.cpp`.
- `TV4`: `src/scanning/`, `src/core/AlertRecord.cpp`, `src/core/AlertManager.cpp` | Tests `TV5` in `tests/storage_stats_cases.cpp`.
- `TV5`: `src/storage/`, `src/core/StatisticsManager.cpp`, `data/` | Tests `TV2` in `tests/device_cases.cpp`.
