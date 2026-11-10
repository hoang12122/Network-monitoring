# ADR-0001: Core Stack, OOP Class Rules, Module Boundaries, and Probe Semantics

## Status

Accepted

## Date

2026-11-10

## Context

Five contributors are developing Network Monitor (`netmonitor`) in parallel across Windows, macOS, and Linux. Without fixed OOP rules, module contracts, compiler warning gates, and threading rules upfront, parallel work risks header collisions, platform-specific build breakage, UI freezes during network timeouts, and inconsistent probe statuses.

## Decision

1. **Language, warnings, and toolchain**: Standardize on strict ISO C++17 (`CMAKE_CXX_STANDARD 17`, `CMAKE_CXX_EXTENSIONS OFF`) built with CMake (`CMakePresets.json`), tested with GoogleTest/CTest, formatted with `clang-format`, and checked with `clang-tidy` and compiler warnings (`-Wall -Wextra -Wpedantic` on GCC/Clang, `/W4` on MSVC). Do not introduce Python or Node.js runtime dependencies.
2. **Strict OOP class design**:
   - Implement all domain models, records, services, and monitors exclusively using `class` hierarchies (do not use `struct` for project types). Keep all data members `private` or `protected` with validated constructors, getters/setters, and behavior-oriented methods.
   - Define `NetworkMonitor` as the abstract base class (`virtual ProbeResult check(const Target&) = 0`, `virtual std::string name() const = 0`). `PingMonitor` (Win32 `IcmpSendEcho` on Windows; `IPPROTO_ICMP` sockets on macOS/Linux) and `TcpPortMonitor` (`Boost.Asio`) perform real network probes on the local subnet, and `LANScanner` performs real bounded concurrent host discovery across the authorized local `/24` LAN subnet. `SimulationMonitor` is used strictly for deterministic `ctest` suites, never as a substitute for real LAN scanning in the application.
   - Use standard C++ STL containers and algorithms (`std::vector`, `std::map`, `std::string`, `<algorithm>`) for collection management, indexing, filtering, and sorting, and `std::ifstream` / `std::ofstream` with structured error/exception handling for CSV persistence.
3. **Core libraries and module isolation**:
   - Use `Boost.Asio` for timed TCP/UDP socket operations and `FTXUI` for the interactive terminal UI.
   - Keep `NetworkDevice` pure configuration metadata (`id`, `name`, `ipv4`, `enabled`, `tags`); store live probe outcomes in `ProbeResult` / `AppState` instead.
   - Confine OS-specific socket/ICMP headers to `src/monitoring/`; keep `core`, `devices`, `scanning`, `storage`, and `ui` portable across Windows, Linux, and macOS.
   - Execute all network probes off the FTXUI render thread with explicit timeouts, bounded concurrency, cycle overlap protection, cancellation support, and synchronized updates to `AppState`.
4. **Probe status and safety rules**:
   - Restrict targets to approved lab subnets/allowlists and user-selected ports; reject out-of-scope targets before creating network tasks.
   - Run TCP checks independently of ICMP Ping results, and treat ICMP `NoReply` as unresponsive rather than confirmed offline; require consecutive threshold failures before raising `offline-like` alerts.
   - Gate UDP probing behind `LANMON_ENABLE_UDP=OFF` by default so the core MVP remains unaffected; map UDP timeouts to `Unknown` rather than `Closed`.

## Alternatives Considered

### Passive `struct` data bags with public fields
- **Pros**: Slightly less boilerplate for small records.
- **Cons**: Allows unvalidated state mutation across module boundaries (for example, invalid IPv4 strings or out-of-range port numbers) and violates project OOP encapsulation standards.
- **Rejected**: All domain entities and probe records use encapsulated `class` definitions.

### Ad-hoc platform threads and blocking sockets on the UI loop
- **Pros**: Fewer abstractions initially.
- **Cons**: Unreachable hosts stall terminal rendering until socket timeouts expire, and raw WinSock vs POSIX headers leak across modules.
- **Rejected**: Breaks UI responsiveness and cross-platform builds.

### Enabling UDP scanning in the default build
- **Pros**: Single build configuration.
- **Cons**: Stateless UDP probes cannot distinguish open-but-silent ports from filtered ports without protocol-specific payloads, and premature integration risks delaying the core Ping/TCP MVP.
- **Rejected**: Kept behind `LANMON_ENABLE_UDP` (default `OFF`) until MVP integration passes.

## Consequences

- Shared headers in `include/` must be agreed upon at Gate G1 before independent module implementation begins, and any contract change requires review from the core owner.
- CI enforces formatting plus Linux (`debug`, `asan`), macOS (`debug`, `asan`), and Windows (`msvc-debug`) builds with `LANMON_ENABLE_UDP=OFF` on every pull request.
- Future changes to dependencies, threading, CSV schemas, or build options must be recorded as a new ADR (`docs/adr/0002-....md`).
