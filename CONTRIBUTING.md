# Contributing Guide

## 1. Prerequisites

`FTXUI` and `GoogleTest` are downloaded automatically by CMake (`FetchContent`). You only need a C++17 compiler, CMake 3.21+, Ninja, and `clang-format`:

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools Kitware.CMake Ninja-build.Ninja LLVM.LLVM
```

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```

**Linux (Ubuntu / Debian)**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

## 2. Build and Test

### Linux and macOS
```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

### Windows (MSVC)
```powershell
cmake --preset msvc
cmake --build --preset msvc-debug
ctest --preset msvc-debug
```

In VS Code, open the project folder, install the recommended extensions from `.vscode/extensions.json`, select a CMake preset in the bottom bar, and press `Ctrl+Shift+B` (`Cmd+Shift+B` on macOS) to build.

## 3. Code Rules

- **Classes only**: Use `class` for all project types (no `struct`). Keep member variables `private` or `protected`.
- **Inheritance & STL**: Derive all probes (`PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) from `NetworkMonitor`. Use `std::vector`, `std::map`, `std::string`, `<algorithm>`, and `std::ifstream` / `std::ofstream`.
- **No compiler warnings**: Fix all `-Wall -Wextra -Wpedantic` (GCC/Clang) and `/W4` (MSVC) warnings before opening a pull request.
- **OS headers**: Keep `<winsock2.h>`, `<windows.h>`, and `<sys/socket.h>` inside `src/monitoring/`. Define `WIN32_LEAN_AND_MEAN` and `NOMINMAX` before Windows headers.

## 4. Team Assignments

Each active member (`TV1`–`TV5`, out of 6 on the class roster) implements two C++ modules, writes unit tests for another member's code, and handles one project task:

| ID | Member | Code (`src/`) | Unit Tests (`tests/`) | Project Task / Notes |
|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức (`@ducle2502`) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `CMakeLists.txt`, `CMakePresets.json`, CI | Issue tracking, PR review, demo |
| `TV2` | Nguyễn Huy Hoàng (`@hoang12122`) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` (tests `TV3`) | Branch rules, integration checks |
| `TV3` | Lê Văn Đức | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` (tests `TV4`) | LAN Ping & TCP test runs |
| `TV4` | Nguyễn Thu Hà | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` (tests `TV5`) | Fault/offline test runs & log |
| `TV5` | Trần Quốc Đăng | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` (tests `TV2`) | `data/devices.csv`, report & slides |
| `—` | Ngô Viết Hoài | *Unassigned* | *Unassigned* | Unreachable (`VKP` sessions 1–3, marked `Cấm thi` on class roster) |

## 5. Git Workflow

1. Do not push directly to `main`. Create a branch for your task (`feat/tv2-devices`, `test/tv2-monitors`, `fix/...`).
2. Format code with `clang-format` and verify `ctest` passes locally.
3. Open a pull request to `main` and merge with **Create a merge commit** so everyone's commits stay in the repository history.
