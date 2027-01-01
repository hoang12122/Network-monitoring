# Contributing Guide

## 1. Prerequisites

`FTXUI` and `GoogleTest` are downloaded automatically by CMake (`FetchContent`). You need `Git`, a C++17 compiler, CMake 3.21+, `clang-format`, and either `Ninja` or Visual Studio (on Windows):

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools
winget install Kitware.CMake
winget install Ninja-build.Ninja
winget install LLVM.LLVM
```
*(If using `Microsoft.VisualStudio.2022.BuildTools`, enable the `Desktop development with C++` workload in Visual Studio Installer.)*

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```
*(Homebrew `llvm` is keg-only; add `/opt/homebrew/opt/llvm/bin` or `/usr/local/opt/llvm/bin` to `PATH` before running `clang-format`.)*

**Linux (Ubuntu / Debian)**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

## 2. Build and Test

### Linux, macOS (or Windows with Ninja)
*(On Windows with Ninja, open Developer PowerShell for VS so `cl.exe` is on `PATH`.)*
```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --no-tests=error
./build/debug/netmonitor --help   # or .\build\debug\netmonitor.exe --help on Windows
```

### Windows (MSVC)
`cmake --preset msvc` auto-detects the installed Visual Studio x64 generator (no hardcoded Visual Studio 2022 requirement). The `msvc-release` build links the MSVC CRT statically (`/MT`) so `netmonitor.exe` runs without needing the Visual C++ Redistributable installed.
```powershell
cmake --preset msvc -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset msvc-debug
ctest --preset msvc-debug --no-tests=error
.\build\msvc\Debug\netmonitor.exe --help

cmake --build --preset msvc-release
ctest --preset msvc-release --no-tests=error
.\build\msvc\Release\netmonitor.exe --smoke
```

Supported CLI flags are `-h`/`--help`, `-v`/`--version`, `--data-dir <path>`, and `--smoke`. Normal startup loads `data/devices.csv` (3 sample devices: `127.0.0.1`, `1.1.1.1`, `8.8.8.8`) and uses live OS sockets, while `--smoke` uses `SimulationMonitor` for quick offline verification.
The unit test suite covers 66 GoogleTest cases (`device_cases.cpp`: 11, `monitor_cases.cpp`: 17, `scan_alert_cases.cpp`: 7, `storage_stats_cases.cpp`: 20, `mac_cases.cpp`: 3, `wifi_cases.cpp`: 3, `rf_register_cases.cpp`: 5).
In VS Code, open the project folder, install `.vscode/extensions.json`, run `CMake: Configure` first, and press `Ctrl+Shift+B` (`Cmd+Shift+B` on macOS) to run `CMake: Build (Debug)`.

## 3. Code Rules

- **Classes only**: Use `class` for all project types (no `struct`). Keep member variables `private` or `protected`.
- **Inheritance & STL**: Derive all probes (`PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) from `NetworkMonitor`. Use `std::vector`, `std::map`, `std::string`, `<algorithm>`, and `std::ifstream` / `std::ofstream`.
- **No compiler warnings**: Fix all `-Wall -Wextra -Wpedantic` (GCC/Clang) and `/W4` (MSVC) warnings before opening a pull request.
- **OS headers**: Keep `<winsock2.h>`, `<iphlpapi.h>`, `<windows.h>`, and `<sys/socket.h>` inside `.cpp` files, never in `include/`. Put `<winsock2.h>` and `<ws2tcpip.h>` first, each in its own block, because `<iphlpapi.h>` depends on them. Define `WIN32_LEAN_AND_MEAN` and `NOMINMAX` before Windows headers.

## 4. Team Assignments

Each active member (`TV1`–`TV5`, out of 6 on the class roster) implements their assigned C++ modules, writes unit tests for another member's code, and handles one project task:

| ID | Member | Code (`src/`) | Unit Tests (`tests/`) | Project Task / Notes |
|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức (`@ducle2502`) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `device_cases.cpp`, `scan_alert_cases.cpp` (integration PR #26) | Issue tracking, PR review, demo |
| `TV2` | Nguyễn Huy Hoàng (`@hoang12122`) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` (PR #25) | Repo administration, Windows/macOS test runs |
| `TV3` | Lê Văn Đức (`@LeVanDuc68`) | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` (planned; done in PR #26) | LAN Ping & TCP test runs |
| `TV4` | Nguyễn Thu Hà (`@ntha152300`) | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` (19 in PR #23, 20th in PR #26) | Fault/offline test runs & log |
| `TV5` | Trần Quốc Đăng (`@mi2-dangtq`) | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` (planned; done in PR #26) | `data/devices.csv`, report & slides |
| Unassigned | Ngô Viết Hoài | *Unassigned* | *Unassigned* | Unreachable since course start (not assigned to active tasks) |

> **Integration note:** `TV2` authored and merged `tests/monitor_cases.cpp` (PR #25), `TV4` authored 19 tests in `tests/storage_stats_cases.cpp` in PR #23 (merged by `TV1`), and `TV1` completed `tests/device_cases.cpp`, `tests/scan_alert_cases.cpp`, the 20th storage test, and cross-module integration fixes in PR #26.

## 5. Git Workflow

1. Do not push directly to `main`. Create a branch for your task (`feat/tv2-device-manager`, `test/tv2-monitor-cases`, `fix/...`).
2. Format code with `clang-format --dry-run --Werror`, run the Python class-only (`no struct`) check from `Format Check` in `.github/workflows/ci.yml`, and check that `ctest --no-tests=error` passes locally.
3. Open a pull request to `main` and merge with **Create a merge commit** so everyone's commits stay in the repository history.
