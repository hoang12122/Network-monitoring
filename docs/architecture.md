# Architecture

## Overview

Network Monitor (`netmonitor`) is a C++17 terminal app for managing devices on a local IPv4 network, scanning active hosts on a `/24` subnet, running ICMP Ping and TCP port checks, and saving logs to UTF-8 CSV files.

```mermaid
flowchart TD
    UI["Dashboard (FTXUI)"] -->|"User actions"| Ctrl["AppController"]
    Ctrl -->|"Mutex lock"| State["AppState"]
    State -->|"Snapshot"| UI
    Ctrl -->|"IPv4 targets"| Scan["LANScanner / PortScanner"]
    Ctrl -->|"CRUD + search"| Dev["DeviceManager"]
    Scan -->|"NetworkMonitor*"| Mon["PingMonitor / TcpPortMonitor / SimulationMonitor"]
    Mon -->|"ProbeResult"| Alert["AlertManager & StatisticsManager"]
    Alert -->|"Records & alerts"| State
    Ctrl -->|"ifstream / ofstream"| Store["StorageService (CSV)"]
```

## Class Hierarchy

```mermaid
classDiagram
    class NetworkMonitor {
        <<abstract>>
        +check(target: Target) ProbeResult*
        +name() string*
    }
    NetworkMonitor <|-- PingMonitor
    NetworkMonitor <|-- TcpPortMonitor
    NetworkMonitor <|-- SimulationMonitor
    LANScanner --> NetworkMonitor : Ping
    PortScanner --> NetworkMonitor : TCP
```

- **Classes only (`no struct`)**: All entities and services (`Target`, `ProbeResult`, `NetworkDevice`, `DeviceRecord`, `AlertRecord`) are `class` types with `private` or `protected` fields, constructors, and getters/setters.
- **Polymorphism**: `NetworkMonitor` defines `virtual ProbeResult check(const Target&) = 0` and `virtual std::string name() const = 0`. `PingMonitor` sends OS ICMP echo requests, `TcpPortMonitor` opens timed TCP sockets (`WinSock2` on Windows, POSIX `<sys/socket.h>` + `select()` on macOS and Linux), and `SimulationMonitor` returns preset results during `ctest` runs.
- **STL & file I/O**: `DeviceManager`, `AlertManager`, and `StatisticsManager` use `std::vector`, `std::map`, `std::string`, and `<algorithm>` (`std::find_if`, `std::sort`, `std::remove_if`). `StorageService` reads and writes UTF-8 CSV files via `std::ifstream` and `std::ofstream`.

## Directory Layout

```text
.
├── CMakeLists.txt
├── CMakePresets.json
├── include/            # Shared class headers
├── src/
│   ├── main.cpp
│   ├── core/           # AppState, AppController, AlertManager, StatisticsManager
│   ├── devices/        # NetworkDevice, DeviceManager
│   ├── monitoring/     # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor
│   ├── scanning/       # LANScanner, PortScanner
│   ├── storage/        # StorageService (devices.csv, probes.csv, events.csv)
│   └── ui/             # FTXUI Dashboard
├── data/               # Sample devices.csv
├── tests/              # GoogleTest suites
├── assets/             # SVG diagrams
└── docs/
    ├── architecture.md
    └── adr/
```

## Module Ownership & Cross-Testing

Each member writes unit tests for another member's module:

- `TV1`: `include/*.h`, `src/ui/Dashboard.cpp`, `src/core/AppController.cpp`, `src/main.cpp`, `CMakeLists.txt`, CI.
- `TV2`: `src/devices/`, `src/core/AppState.cpp` | Tests `TV3` in `tests/monitor_cases.cpp`.
- `TV3`: `src/monitoring/` | Tests `TV4` in `tests/scan_alert_cases.cpp`.
- `TV4`: `src/scanning/`, `src/core/AlertManager.cpp` | Tests `TV5` in `tests/storage_stats_cases.cpp`.
- `TV5`: `src/storage/`, `src/core/StatisticsManager.cpp`, `data/` | Tests `TV2` in `tests/device_cases.cpp`.
