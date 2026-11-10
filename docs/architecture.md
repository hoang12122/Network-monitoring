# Architecture Overview

## System Structure

Network Monitor (`netmonitor`) is a C++17 terminal application for monitoring approved hosts and TCP ports inside a controlled lab network. It separates terminal rendering, state coordination, network probing, and CSV persistence into dedicated classes across five module areas so contributors can build and test components independently.

```mermaid
flowchart TD
    UI["Dashboard (FTXUI)"] -->|"User commands / callbacks"| Ctrl["AppController"]
    Ctrl -->|"Thread-safe snapshot"| State["AppState"]
    State -->|"Read-only render state"| UI
    Ctrl -->|"Validated targets"| Scan["LANScanner / PortScanner"]
    Ctrl -->|"CRUD + allowlist checks"| Dev["DeviceManager"]
    Scan -->|"Polymorphic NetworkMonitor*"| Mon["NetworkMonitor -> Ping / TcpPort / Simulation / UdpPort*"]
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
    NetworkMonitor <|-- UdpPortMonitor
    LANScanner --> NetworkMonitor : dispatches Ping
    PortScanner --> NetworkMonitor : dispatches TCP/UDP
```

- **Strict class encapsulation**: All domain and entity types (`Target`, `ProbeResult`, `NetworkDevice`, `DeviceRecord`, `AlertRecord`) are implemented as `class` definitions (never `struct`) with `private` or `protected` data members accessed via validated constructors, getters/setters, and behavior-driven methods.
- **Polymorphism and live network probes**: `NetworkMonitor` defines the abstract probe contract (`virtual ProbeResult check(const Target&) = 0` and `virtual std::string name() const = 0`). In production operation, `PingMonitor` executes real OS-level ICMP probes (`IcmpSendEcho` via `iphlpapi` on Windows; unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` or `SOCK_RAW` sockets on macOS and Linux) and `TcpPortMonitor` performs real timed TCP handshakes via `Boost.Asio`, while `LANScanner` sweeps the authorized local IPv4 subnet (such as `/24`) concurrently to discover live LAN devices. `SimulationMonitor` is reserved strictly for deterministic `ctest` unit and integration tests in CI.
- **STL and file persistence**: `DeviceManager`, `AlertManager`, and `StatisticsManager` use `std::vector`, `std::map`, `std::string`, and `<algorithm>` (`std::find_if`, `std::sort`, `std::remove_if`), while `StorageService` persists UTF-8 CSV state via `std::ifstream` and `std::ofstream` with structured error/exception handling.

## Directory Layout

```text
.
├── CMakeLists.txt
├── CMakePresets.json
├── include/            # Shared class headers (AppState, NetworkDevice, NetworkMonitor, Scanners, Dashboard...)
├── src/
│   ├── main.cpp
│   ├── core/           # AppState, AppController, AlertManager, StatisticsManager
│   ├── devices/        # NetworkDevice, DeviceManager (CRUD + IPv4/allowlist validation)
│   ├── monitoring/     # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor, optional UdpPortMonitor
│   ├── scanning/       # LANScanner, PortScanner (bounded concurrency, timeouts, cancellation)
│   ├── storage/        # StorageService (devices.csv, probes.csv, events.csv)
│   └── ui/             # FTXUI Dashboard
├── data/               # Sample devices.csv and non-sensitive demo inputs
├── tests/              # GoogleTest unit and simulation suites (device_cases, monitor_cases, scan_alert_cases, ui_storage_cases)
├── assets/             # Terminal screenshots and diagrams for documentation
└── docs/
    ├── architecture.md
    ├── build-guide.md
    └── adr/            # Architecture Decision Records
```

## Key Invariants

1. **Scope restriction**: `DeviceManager`, `LANScanner`, and `PortScanner` reject targets outside configured lab allowlists/subnets or approved port lists before any network task is created.
2. **Probe semantics**:
   - ICMP `NoReply` does not prove a host is offline, and TCP port checks run independently of Ping replies. `AlertManager` only emits an `offline-like` alert after consecutive failures reach the configured threshold, deduplicates active alerts, and records a recovery event when probes succeed again.
   - When optional UDP support is enabled (`LANMON_ENABLE_UDP=ON`), a silent timeout maps to `Unknown`, never `Closed`.
3. **Cycle lifecycle and UI responsiveness**: `AppController` prevents overlapping scan cycles (`Idle` / `Running` / `Publishing` / `Cancelled` / `Error`). `Dashboard` never performs socket or file I/O on the render thread, and lower layers never write directly to `std::cout`.
4. **CSV persistence**: `StorageService` reads and writes UTF-8 CSV files (`devices.csv`, `probes.csv`, `events.csv`) with ISO 8601 timestamps and handles empty, missing, or malformed rows cleanly without crashing.
