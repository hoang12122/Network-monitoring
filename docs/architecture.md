# Architecture Overview

## System Structure

Network Monitor (`netmonitor`) is a C++17 terminal application for managing devices on a local IPv4 network, discovering active hosts on the local subnet, checking Ping and selected TCP ports, and saving history to UTF-8 CSV files. It separates terminal rendering, state coordination, network probing, and CSV persistence into dedicated classes across five module areas so five contributors can build and test components independently.

```mermaid
flowchart TD
    UI["Dashboard (FTXUI)"] -->|"User commands / callbacks"| Ctrl["AppController"]
    Ctrl -->|"Mutex-protected state"| State["AppState"]
    State -->|"Read-only render state"| UI
    Ctrl -->|"Validated targets"| Scan["LANScanner / PortScanner"]
    Ctrl -->|"CRUD + IPv4 validation"| Dev["DeviceManager"]
    Scan -->|"Polymorphic NetworkMonitor*"| Mon["NetworkMonitor -> PingMonitor / TcpPortMonitor / SimulationMonitor"]
    Mon -->|"ProbeResult"| Alert["AlertManager & StatisticsManager"]
    Alert -->|"Updated records & alerts"| State
    Ctrl -->|"std::ifstream / std::ofstream UTF-8 CSV"| Store["StorageService (devices, probes, events)"]
```

## Object-Oriented Design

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
    LANScanner --> NetworkMonitor : dispatches Ping
    PortScanner --> NetworkMonitor : dispatches TCP
```

- **Strict class encapsulation**: All domain and entity types (`Target`, `ProbeResult`, `NetworkDevice`, `DeviceRecord`, `AlertRecord`) are implemented as `class` definitions (never `struct`) with `private` or `protected` data members accessed via validated constructors, getters/setters, and behavior-driven methods.
- **Polymorphism and live network probes**: `NetworkMonitor` defines the abstract probe contract (`virtual ProbeResult check(const Target&) = 0` and `virtual std::string name() const = 0`). `PingMonitor` executes real OS-level ICMP Ping probes, `TcpPortMonitor` performs timed TCP socket handshakes using standard OS sockets (`WinSock2` on Windows, POSIX `<sys/socket.h>` + `select()` on macOS and Linux), and `LANScanner` sweeps the local `/24` IPv4 subnet to discover active hosts. `SimulationMonitor` is used for deterministic `ctest` unit tests.
- **STL and file persistence**: `DeviceManager`, `AlertManager`, and `StatisticsManager` use `std::vector`, `std::map`, `std::string`, and `<algorithm>` (`std::find_if`, `std::sort`, `std::remove_if`), while `StorageService` persists UTF-8 CSV state via `std::ifstream` and `std::ofstream` with structured exception handling.

## Directory Layout

```text
.
├── CMakeLists.txt
├── CMakePresets.json
├── include/            # Shared class headers (AppState, NetworkDevice, NetworkMonitor, Scanners, Dashboard...)
├── src/
│   ├── main.cpp
│   ├── core/           # AppState, AppController, AlertManager, StatisticsManager
│   ├── devices/        # NetworkDevice, DeviceManager (CRUD + IPv4 validation + search/filter)
│   ├── monitoring/     # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor
│   ├── scanning/       # LANScanner, PortScanner
│   ├── storage/        # StorageService (devices.csv, probes.csv, events.csv)
│   └── ui/             # FTXUI Dashboard
├── data/               # Sample devices.csv for local runs (TV5)
├── tests/              # Cross-tested GoogleTest suites (device_cases, monitor_cases, scan_alert_cases, storage_stats_cases)
├── assets/             # Terminal screenshots and diagrams for documentation
└── docs/
    ├── architecture.md
    └── adr/            # Architecture Decision Records
```

## SDLC Roles, Blast-Radius Isolation, and Cross-Testing

Work is partitioned into **20 tasks (4 per contributor)** so that:
- **`TV1` (PM · Architect · DevOps · UI)** locks `include/*.h` and ships compilable fallback stubs at Gate G1 alongside `CMakeLists.txt`, `CI`, `Dashboard` (`FTXUI`), and `AppController`. Even if a downstream module is delayed, the application compiles and runs cleanly.
- **Independent Cross-Testing Ring (`Author ≠ Tester`)**:
  - `TV2` implements `src/devices/DeviceManager.cpp` + `src/core/AppState.cpp` and writes `tests/monitor_cases.cpp` (testing `TV3`).
  - `TV3` implements `src/monitoring/{PingMonitor,TcpPortMonitor,SimulationMonitor}.cpp` and writes `tests/scan_alert_cases.cpp` (testing `TV4`).
  - `TV4` implements `src/scanning/{LANScanner,PortScanner}.cpp` + `src/core/AlertManager.cpp` and writes `tests/storage_stats_cases.cpp` (testing `TV5`).
  - `TV5` implements `src/storage/StorageService.cpp` + `src/core/StatisticsManager.cpp` and writes `tests/device_cases.cpp` (testing `TV2`).

## Key Invariants

1. **Scope validation**: `DeviceManager`, `LANScanner`, and `PortScanner` validate IPv4 addresses, local subnet ranges, and port lists before running probes.
2. **Probe semantics**:
   - `PingMonitor` and `TcpPortMonitor` run independently so a host that blocks ICMP Ping while accepting TCP connections can still be identified accurately.
   - `AlertManager` emits an offline warning when consecutive checks fail, avoids duplicate alert spam, and records a recovery event when the host responds again.
3. **UI responsiveness**: `Dashboard` reads `AppState` and triggers controller actions without calling socket or file APIs directly on the render loop, and lower layers never write directly to `std::cout`.
4. **CSV persistence**: `StorageService` reads and writes UTF-8 CSV files (`devices.csv`, `probes.csv`, `events.csv`) with ISO 8601 timestamps and handles empty, missing, or malformed rows cleanly without crashing.
