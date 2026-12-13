# ADR-0001: Project Stack and Design Rules

## Status

Accepted (2026-11-10)

## Context

Five team members are building Network Monitor (`netmonitor`) on Windows, macOS, and Linux for the C++ OOP course. We need shared build settings, clear header boundaries, and zero external library installs so everyone can compile and run tests immediately after cloning.

## Decision

1. **Toolchain**: Use ISO C++17 (`CMAKE_CXX_STANDARD 17`, `CMAKE_CXX_EXTENSIONS OFF`) with CMake (`CMakePresets.json`), GoogleTest/CTest, and compiler warnings (`-Wall -Wextra -Wpedantic` on GCC/Clang, `/W4` on MSVC, enforced with `NETMON_WARNINGS_AS_ERRORS=ON` in CI). CMake fetches `FTXUI` and `GoogleTest` via `FetchContent`, and MSVC builds link the CRT statically (`/MT`) so Windows Release binaries run without needing the Visual C++ Redistributable. Network probes use OS sockets (`WinSock2` / `iphlpapi` on Windows, POSIX sockets on macOS and Linux) with no Boost, Python, or Node.js dependencies.
2. **OOP rules**:
   - Use `class` (never `struct`) for all domain models, records, monitors, and services, with `private` or `protected` member variables.
   - Derive `PingMonitor`, `TcpPortMonitor`, and `SimulationMonitor` from the abstract `NetworkMonitor` base class (`virtual ProbeResult check(const Target&) = 0`).
   - Use STL containers and algorithms (`std::vector`, `std::map`, `std::string`, `<algorithm>`) in memory, and `std::ifstream` / `std::ofstream` for CSV files.
3. **Boundaries**:
   - Keep OS socket headers inside `src/monitoring/`.
   - Run network scans on worker threads (`<thread>`, `<atomic>`, `<mutex>`) and pass state to the `FTXUI` UI through `AppState`.

## Consequences

- Shared headers in `include/` are defined upfront so modules and unit tests can be written in parallel.
- GitHub Actions runs `clang-format`, class-only (`no struct`) verification, `ctest`, and `netmonitor --smoke` on Linux, macOS, and Windows (Debug + Release) on every pull request.
