# ADR-0001: Core Stack, OOP Class Rules, Module Boundaries, and Probe Semantics

## Status

Accepted

## Date

2026-11-10

## Context

Five contributors are developing Network Monitor (`netmonitor`) in parallel across Windows, macOS, and Linux. Without agreed OOP rules, module boundaries, compiler warning checks, and zero-install dependencies upfront, parallel work risks header collisions, third-party library installation failures, UI freezes during network timeouts, and inconsistent probe results.

## Decision

1. **Language, warnings, and zero-install toolchain**: Standardize on strict ISO C++17 (`CMAKE_CXX_STANDARD 17`, `CMAKE_CXX_EXTENSIONS OFF`) built with CMake (`CMakePresets.json`), tested with GoogleTest/CTest, and checked with compiler warnings (`-Wall -Wextra -Wpedantic` on GCC/Clang, `/W4` on MSVC). Fetch `FTXUI` and `GoogleTest` automatically via CMake `FetchContent` and use native OS sockets (`WinSock2` / `iphlpapi` on Windows, POSIX sockets on macOS/Linux) so contributors do not need to install external C++ libraries such as Boost, Python, or Node.js.
2. **Strict OOP class design**:
   - Implement all domain models, records, services, and monitors exclusively using `class` hierarchies (do not use `struct` for project types). Keep all data members `private` or `protected` with validated constructors, getters/setters, and behavior-oriented methods.
   - Define `NetworkMonitor` as the abstract base class (`virtual ProbeResult check(const Target&) = 0`, `virtual std::string name() const = 0`) with three concrete derived classes: `PingMonitor` (real ICMP Ping), `TcpPortMonitor` (real timed TCP socket connect), and `SimulationMonitor` (deterministic mock for `ctest` unit tests).
   - Use standard C++ STL containers and algorithms (`std::vector`, `std::map`, `std::string`, `<algorithm>`) for collection management, searching, filtering, and sorting, and `std::ifstream` / `std::ofstream` with structured error/exception handling for CSV persistence.
3. **Module isolation and responsiveness**:
   - Keep `NetworkDevice` focused on device configuration (`id`, `name`, `ipv4`, `enabled`, `tags`); store live probe outcomes in `ProbeResult` / `AppState`.
   - Confine OS-specific socket/ICMP headers to `src/monitoring/`; keep `core`, `devices`, `scanning`, `storage`, and `ui` portable across Windows, Linux, and macOS.
   - Run network scans off the FTXUI render loop using standard C++ threads/futures (`<thread>`, `<future>`, `<mutex>`) with bounded timeouts and synchronized updates to `AppState`.

## Alternatives Considered

### Passive `struct` data bags with public fields
- **Pros**: Slightly less boilerplate for small records.
- **Cons**: Allows unvalidated state mutation across module boundaries and violates course OOP encapsulation standards.
- **Rejected**: All domain entities and probe records use encapsulated `class` definitions.

### Requiring pre-installed Boost (`Boost.Asio`) on contributor machines
- **Pros**: Rich async networking abstractions.
- **Cons**: High setup friction on Windows/MSVC and unnecessary for simple ICMP Ping and timed TCP connect checks.
- **Rejected**: Standard OS sockets (`select()` + non-blocking `connect()`) and OS ICMP APIs require zero external package installation.

## Consequences

- Shared headers in `include/` must be agreed upon at Gate G1 before independent module implementation begins.
- CI enforces `clang-format` plus Linux, macOS, and Windows builds and `ctest` runs on every pull request.
