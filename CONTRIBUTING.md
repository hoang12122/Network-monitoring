# Contributing Guide

This guide covers local toolchain setup across Windows, macOS, and Linux, VS Code configuration, OOP and portability rules, module boundaries, and pull request workflow.

## 1. Environment Setup

`FTXUI` and `GoogleTest` are fetched automatically by CMake (`FetchContent`) during configure, and network probes use native OS sockets (`WinSock2` / `iphlpapi` on Windows, POSIX sockets on macOS and Linux). You only need a C++17 compiler, CMake (3.21+), Ninja, and `clang-format`:

### Windows (PowerShell)

Install **Visual Studio 2022 Build Tools** (Desktop development with C++ workload) or install via `winget`:

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools Kitware.CMake Ninja-build.Ninja LLVM.LLVM
```

### macOS (Homebrew)

```bash
xcode-select --install
brew install cmake ninja llvm
```

### Linux (Ubuntu / Debian)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

## 2. Working in VS Code (Recommended)

The repository includes shared `.vscode/` settings (`extensions.json`, `settings.json`, `tasks.json`) that work across Windows, macOS, and Linux:

1. Open the repository folder in VS Code and click **Install** when prompted for recommended extensions (`C/C++`, `CMake Tools`, `CMake`, `EditorConfig`).
2. Select a Configure Preset from the bottom status bar (or run `CMake: Select Configure Preset` from the Command Palette):
   - **Linux / macOS**: `Debug (Ninja)`
   - **Windows**: `Visual Studio 2022 x64` (or `Debug (Ninja)` inside a Developer Command Prompt)
3. Build, test, and debug directly from VS Code:
   - **Build**: `Ctrl+Shift+B` (`Cmd+Shift+B` on macOS) or click **Build** in the status bar.
   - **Run tests**: open the **Testing** sidebar or run `Tasks: Run Test Task`.
   - **Format**: saving any `.h` or `.cpp` file runs `clang-format` automatically using `.clang-format`.

## 3. Command-Line Build and Test

All contributors use `CMakePresets.json` so local builds match CI.

### Linux and macOS (or Windows with Ninja)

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

## 4. OOP Design and Cross-Platform Portability Rules

Every pull request builds on **Ubuntu**, **macOS**, and **Windows** with compiler warnings enabled (`-Wall -Wextra -Wpedantic` on GCC/Clang, `/W4` on MSVC). Follow these rules across all modules:

- **Class-only OOP design**: implement all domain models, records, services, and monitors as `class` definitions (never use `struct` for project types). Keep data members `private` or `protected` and expose state through validated constructors, getters/setters, and behavior-driven methods.
- **Polymorphism, STL, and file I/O**: derive all probes (`PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) from the abstract `NetworkMonitor` base class (`virtual ProbeResult check(const Target&) = 0`), leverage C++ STL (`std::vector`, `std::map`, `std::string`, `<algorithm>`), and read/write CSV files via `std::ifstream` and `std::ofstream` with structured error/exception handling.
- **Zero compiler warnings and strict ISO C++17**: compiler extensions (`-std=gnu++17`, VLAs) are disabled (`CMAKE_CXX_EXTENSIONS=OFF`). Fix all compiler warnings before opening a pull request.
- **UTF-8 everywhere**: keep all source and CSV files encoded in UTF-8 with `LF` line endings (`.gitattributes` and `.editorconfig` enforce this automatically; MSVC builds pass `/utf-8`).
- **OS header isolation**: never include `<windows.h>`, `<winsock2.h>`, `<sys/socket.h>`, or `<arpa/inet.h>` outside `src/monitoring/`. On Windows, define `WIN32_LEAN_AND_MEAN` and `NOMINMAX` before any Win32/WinSock header so `min`/`max` macros do not break `std::min`/`std::max`.
- **Paths and types**: use `std::filesystem::path` instead of hardcoded `/` or `\` separators, and use `<cstdint>` fixed-width integers (`std::uint16_t`, `std::uint32_t`) for ports, IPv4 addresses, and counters.

## 5. Team Roles, 20-Task SDLC Matrix, and Independent Cross-Testing

Work is divided evenly into **20 SDLC tasks (4 tasks per member: 2 C++ implementation tasks + 1 independent cross-testing task + 1 SDLC/operations task)**. No contributor writes unit tests for their own implementation, and `TV1` provides compilable fallback stubs in `include/` and `src/` at Gate G1 so the project always compiles and runs even while individual modules are in progress:

| Member & Role | 2 Implementation Tasks (`src/`) | 1 Independent Test Task (`tests/`) | 1 SDLC / Operations Task |
|---|---|---|---|
| **`TV1` · Lê Minh Hồng Đức** (`@ducle2502`)<br>*(PM · Architect · DevOps · UI)* | **`T1.1`**: Lock `include/*.h` contracts & fallback stubs.<br>**`T1.2`**: `src/ui/Dashboard.cpp`, `src/core/AppController.cpp`, `src/main.cpp`. | **`T1.3`**: `CMakeLists.txt`, `CMakePresets.json`, `.github/workflows/ci.yml`. | **`T1.4`**: Issue triage, PR reviews, release integration, live demo lead. |
| **`TV2` · Nguyễn Huy Hoàng** (`@hoang12122`)<br>*(Repo Admin · Core Domain)* | **`T2.1`**: `NetworkDevice` & IPv4 validation.<br>**`T2.2`**: `src/devices/DeviceManager.cpp` & `src/core/AppState.cpp`. | **`T2.3`**: `tests/monitor_cases.cpp` *(verifies `TV3`)*. | **`T2.4`**: GitHub branch protection & multi-OS integration checks. |
| **`TV3` · Lê Văn Đức**<br>*(Network Probe Engineer)* | **`T3.1`**: `NetworkMonitor` & `src/monitoring/PingMonitor.cpp`.<br>**`T3.2`**: `src/monitoring/TcpPortMonitor.cpp` & `SimulationMonitor.cpp`. | **`T3.3`**: `tests/scan_alert_cases.cpp` *(verifies `TV4`)*. | **`T3.4`**: Live LAN Ping/TCP trial runs & latency evidence capture. |
| **`TV4` · Nguyễn Thu Hà**<br>*(Discovery & Alert Engineer)* | **`T4.1`**: `src/scanning/LANScanner.cpp` & `PortScanner.cpp`.<br>**`T4.2`**: `AlertRecord` & `src/core/AlertManager.cpp`. | **`T4.3`**: `tests/storage_stats_cases.cpp` *(verifies `TV5`)*. | **`T4.4`**: Negative/fault UAT trials (invalid IPs, offline hosts) & test log. |
| **`TV5` · Ngô Viết Hoài**<br>*(Persistence, Stats & Docs)* | **`T5.1`**: `src/storage/StorageService.cpp` (`std::ifstream` / `std::ofstream`).<br>**`T5.2`**: `src/core/StatisticsManager.cpp` (`Mean RTT`, counts). | **`T5.3`**: `tests/device_cases.cpp` *(verifies `TV2`)*. | **`T5.4`**: Sample `data/devices.csv`, UI screenshots, final report & slides. |

## 6. Git Workflow and Recording Decisions

1. **Commit from your own GitHub account regularly**: direct pushes to `main` (and `develop`) are prohibited. Create a short-lived feature branch (`feature/<module>-<topic>`, `fix/<topic>`, `test/<topic>`), commit incremental progress with your own account, and merge via Pull Request using **Merge Commit** so individual commit history is preserved.
2. Use Conventional Commits (`feat(devices): ...`, `fix(scanning): ...`, `test(monitoring): ...`, `docs(adr): ...`).
3. Verify `clang-format` and `ctest` pass locally before opening a pull request, and link the tracking issue (`Closes #12`).
4. Record decisions in their canonical place:
   - **Data contracts**: `include/*.h` class comments and `docs/architecture.md`.
   - **Architectural decisions**: `docs/adr/NNNN-short-title.md`.
   - **Release history**: `CHANGELOG.md`.
