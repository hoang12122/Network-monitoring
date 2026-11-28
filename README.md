<a id="top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.gif">
  <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.gif">
  <img alt="Network Monitor (netmonitor)" src="./assets/banner-dark.gif" width="100%">
</picture>

<br>

[![CI](https://github.com/hoang12122/Network-monitoring/actions/workflows/ci.yml/badge.svg)](https://github.com/hoang12122/Network-monitoring/actions/workflows/ci.yml) ![Standard](https://img.shields.io/badge/standard-C%2B%2B17-0969da?style=flat-square&labelColor=161b22) ![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-3fb950?style=flat-square&labelColor=161b22) [![License](https://img.shields.io/badge/license-GPL--3.0-58a6ff?style=flat-square&labelColor=161b22)](./LICENSE)

**Tiếng Việt** · [English ↓](#english) · [Chức năng](#chức-năng-chính) · [Cài đặt](#cài-đặt-và-chạy-thử) · [Cấu trúc](#cấu-trúc-mã-nguồn) · [Thành viên](#thành-viên-nhóm) · [Nhật ký](./docs/dev-diary.md)

</div>

**Network Monitor** (`netmonitor`) là ứng dụng terminal viết bằng `C++17` dùng để quản lý thiết bị trong mạng LAN, quét các máy đang hoạt động trên dải `IPv4 /24`, đo độ trễ `ICMP Ping` và kiểm tra cổng `TCP`. Chương trình dùng giao diện [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (tự tải qua `CMake`), gọi trực tiếp socket của hệ điều hành và lưu dữ liệu `CSV` chuẩn `UTF-8`.

<p align="center">
  <img alt="Giao diện Network Monitor" src="./assets/tui-preview.svg" width="100%">
</p>

## Chức năng chính

| # | Chức năng | Các lớp (`class`) | Chi tiết kỹ thuật C++17 |
|---|---|---|---|
| `1` | Quản lý thiết bị (`Thêm`, `Sửa`, `Xóa`, `Tìm kiếm`) | `NetworkDevice`, `DeviceManager` | Đóng gói `private`, kiểm tra chuỗi `IPv4`, `std::vector`, `std::map`, `std::find_if`, `std::remove_if` |
| `2` | Đo `ICMP Ping` và kiểm tra cổng `TCP` | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Kế thừa lớp trừu tượng `NetworkMonitor`, đa hình qua `virtual check()`, socket hệ điều hành |
| `3` | Quét các máy đang mở trong dải `/24` nội bộ | `LANScanner`, `PortScanner` | Chia lô bằng `<future>` và `<thread>`, đặt giới hạn thời gian chờ và dừng lượt quét |
| `4` | Cảnh báo mất kết nối và ghi nhận khôi phục | `AlertRecord`, `AlertManager` | Báo lỗi khi mất phản hồi liên tiếp, gom cảnh báo trùng và ghi trạng thái `RECOVERED` |
| `5` | Thống kê số lượng và độ trễ trung bình | `StatisticsManager` | Đếm máy `Online` / `Offline`, tính tỷ lệ phản hồi và `Mean RTT` (bỏ qua mẫu `N/A`) |
| `6` | Đọc và xuất lịch sử `CSV` | `StorageService` | Lưu `devices.csv`, `probes.csv`, `events.csv` (`UTF-8`) bằng `std::ifstream` và `std::ofstream` |
| `7` | Giao diện bảng điều khiển trên terminal | `Dashboard`, `AppController`, `AppState` | Hiển thị bằng `FTXUI`, điều khiển qua phím tắt, đồng bộ dữ liệu bằng `std::mutex` |

## Cài đặt và chạy thử

Máy chỉ cần trình biên dịch `C++17` (`GCC 11+`, `Clang 14+` hoặc `MSVC 2022`), `CMake 3.21+` và `Ninja` (hoặc Visual Studio 2022 trên Windows). `CMake` sẽ tự tải `FTXUI` và `GoogleTest` ở bước cấu hình.

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Lệnh cài công cụ biên dịch (Windows, macOS, Ubuntu)</b></summary>

<br>

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools Kitware.CMake Ninja-build.Ninja LLVM.LLVM
```

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

</details>

### Linux và macOS

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

### Windows (PowerShell / Visual Studio 2022)

```powershell
cmake --preset msvc
cmake --build --preset msvc-debug
ctest --preset msvc-debug
```

Nếu dùng **VS Code**, mở thư mục dự án, cài các tiện ích gợi ý trong `.vscode/extensions.json`, chọn preset `CMake` ở thanh dưới đáy rồi nhấn <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> trên macOS) để biên dịch.

### Phím tắt

| Phím | Tác dụng |
|---|---|
| `D` | Quét dải mạng nội bộ (ví dụ `192.168.1.0/24`) để tìm thiết bị đang bật |
| `S` | Chạy lượt kiểm tra `Ping` và cổng `TCP` trên danh sách thiết bị |
| `C` | Dừng lượt quét đang chạy |
| `R` | Làm mới màn hình từ `AppState` |
| `A` | Thêm, sửa, xóa hoặc tìm thiết bị `NetworkDevice` |
| `H` | Lưu hoặc đọc `CSV` (`devices.csv`, `probes.csv`, `events.csv`) |
| `j` / `k` | Di chuyển dòng đang chọn trong bảng |
| `Q` | Thoát chương trình |

## Cấu trúc mã nguồn

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/architecture-light.svg">
  <img alt="Sơ đồ cấu trúc Network Monitor" src="./assets/architecture-dark.svg" width="100%">
</picture>

Tất cả đối tượng dữ liệu, bộ kiểm tra mạng, bộ quét và phần đọc/ghi `CSV` đều viết bằng `class` trong `C++17` (thuộc tính `private`/`protected`, không dùng `struct`) và kế thừa từ lớp cơ sở `NetworkMonitor`. Khi chạy `ctest`, chương trình dùng `SimulationMonitor` để kiểm thử tự động; khi chạy thực tế, chương trình gọi socket của hệ điều hành.

```text
.
├── CMakePresets.json     # Cấu hình build và test cho Ninja / MSVC 2022
├── include/              # File header (.h) dùng chung cho cả nhóm
├── src/
│   ├── core/             # AppController, AppState, AlertManager, StatisticsManager
│   ├── devices/          # NetworkDevice, DeviceManager
│   ├── monitoring/       # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor
│   ├── scanning/         # LANScanner (/24), PortScanner (TCP)
│   ├── storage/          # StorageService (đọc/ghi CSV bằng ifstream / ofstream)
│   └── ui/               # Giao diện FTXUI Dashboard
├── tests/                # Bài kiểm thử đơn vị (GoogleTest / CTest)
├── data/                 # File mẫu devices.csv
└── docs/                 # Sơ đồ lớp (architecture.md), ADR và nhật ký phát triển (dev-diary.md)
```

Xem thêm sơ đồ lớp tại [docs/architecture.md](./docs/architecture.md), quyết định kỹ thuật tại [ADR-0001](./docs/adr/0001-architecture-and-conventions.md), nhật ký phát triển tại [docs/dev-diary.md](./docs/dev-diary.md) và quy định làm việc chung tại [CONTRIBUTING.md](./CONTRIBUTING.md).

## Thành viên nhóm

Dự án do **Nhóm 2** thực hiện (6 thành viên theo danh sách lớp: 5 thành viên tham gia phát triển `TV1`–`TV5`, 1 thành viên không liên hệ được). Mỗi thành viên `TV1`–`TV5` phụ trách code một phân hệ riêng và viết bài kiểm thử (`unit test`) cho phân hệ của thành viên khác:

| Mã | Họ và tên | Mã SV | GitHub | Phân hệ code (`src/`) | Kiểm thử chéo (`tests/`) | Công việc chung / Ghi chú |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `CMakeLists.txt`, `CMakePresets.json`, `CI` | Chia việc, duyệt `pull request`, phụ trách demo |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(test `TV3`)* | Quản lý repo GitHub, chạy thử trên Windows/macOS |
| `TV3` | Lê Văn Đức | `K26DTCN261` | `<@github>` | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` *(test `TV4`)* | Chạy thử `Ping` và kiểm tra cổng `TCP` thực tế trên LAN |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | `<@github>` | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` *(test `TV5`)* | Chạy thử các ca lỗi (nhập sai IP, rút mạng, máy tắt) |
| `TV5` | Trần Quốc Đăng | `K25DTVT063` | `<@github>` | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` *(test `TV2`)* | Tạo dữ liệu mẫu `data/devices.csv`, tổng hợp báo cáo & slide |
| `—` | Ngô Viết Hoài | `K26DTCN262` | — | *Chưa phân công* | *Chưa phân công* | Không liên hệ được (vắng `VKP` buổi 1–3, trạng thái `Cấm thi` trên danh sách lớp) |

<details>
<summary><b>Hướng dẫn tạo nhánh, commit và gộp nhánh (TV1 đến TV5)</b></summary>

<br>

**1. Điền tài khoản GitHub vào `README.md` (dành cho `TV3`, `TV4`, `TV5`)**

```bash
git checkout main && git pull origin main
git checkout -b docs/github-tv3          # Đổi tv3 thành tv4 hoặc tv5 theo mã của bạn
# Thay `<@github>` ở dòng của bạn trong README.md bằng tài khoản GitHub thật
git add README.md
git commit -m "docs(team): add GitHub handle for TV3"
git push -u origin docs/github-tv3
```

**2. Tạo nhánh làm việc và đẩy code / bài kiểm thử (`TV1` đến `TV5`)**

| Mã | Nhánh code (`src/`) | Nhánh viết test (`tests/`) | Mẫu `git commit -m` |
|---|---|---|---|
| `TV1` | `feat/tv1-ui-controller` | `ci/tv1-cmake-workflow` | `"feat(ui): add FTXUI Dashboard and AppController"` |
| `TV2` | `feat/tv2-device-manager` | `test/tv2-monitor-cases` | `"feat(devices): add NetworkDevice and DeviceManager"` |
| `TV3` | `feat/tv3-network-monitors` | `test/tv3-scan-alert-cases` | `"feat(monitoring): add PingMonitor and TcpPortMonitor"` |
| `TV4` | `feat/tv4-scanner-alerts` | `test/tv4-storage-stats-cases` | `"feat(scanning): add LANScanner and AlertManager"` |
| `TV5` | `feat/tv5-storage-stats` | `test/tv5-device-cases` | `"feat(storage): add StorageService and StatisticsManager"` |

```bash
git checkout main && git pull origin main
git checkout -b <tên-nhánh-theo-bảng-trên>
# Viết code hoặc viết test, sau đó build và chạy ctest tại máy
git add .
git commit -m "<thông-điệp-commit-theo-bảng-trên>"
git push -u origin <tên-nhánh-theo-bảng-trên>
```

**3. Mở `pull request` về nhánh `main`**

Mở `pull request` trên GitHub về nhánh `main`, chờ `GitHub Actions CI` chạy xong và gộp bằng tùy chọn `Create a merge commit` để giữ nguyên lịch sử đóng góp của từng người.

</details>

Dự án phát hành theo giấy phép [GNU General Public License v3.0](./LICENSE).

---

<a id="english"></a>

<div align="center">

[↑ Tiếng Việt](#top) · **English** · [Features](#features) · [Build & Run](#build-and-run) · [Structure](#project-structure) · [Team](#team) · [Dev Diary](./docs/dev-diary.md)

</div>

**Network Monitor** (`netmonitor`) is a `C++17` terminal application for managing devices on a local IPv4 network, scanning active hosts across a `/24` subnet, measuring ICMP Ping latency, and checking TCP ports. It uses [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (fetched by CMake), standard OS sockets, and UTF-8 CSV files with no external library installs required.

## Features

| # | Feature | Classes (`class`) | C++17 details |
|---|---|---|---|
| `1` | Device management (`Add`, `Edit`, `Remove`, `Search`) | `NetworkDevice`, `DeviceManager` | `private` fields, IPv4 validation, `std::vector`, `std::map`, `std::find_if`, `std::remove_if` |
| `2` | `ICMP Ping` and `TCP` port checks | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Abstract `NetworkMonitor` base class, `virtual check()` polymorphism, native OS sockets |
| `3` | Local `/24` subnet scan | `LANScanner`, `PortScanner` | Batched `<future>` and `<thread>` workers with timeouts and cancellation |
| `4` | Offline alerts and recovery logs | `AlertRecord`, `AlertManager` | Consecutive failure threshold, duplicate suppression, and `RECOVERED` events |
| `5` | Summary counts and average latency | `StatisticsManager` | `Online` / `Offline` counts, response rate, and `Mean RTT` (ignoring `N/A` timeouts) |
| `6` | CSV import and export | `StorageService` | UTF-8 `devices.csv`, `probes.csv`, and `events.csv` via `std::ifstream` and `std::ofstream` |
| `7` | Terminal dashboard | `Dashboard`, `AppController`, `AppState` | `FTXUI` layout, keyboard shortcuts, and `std::mutex` state updates |

## Build and run

Requires a `C++17` compiler (`GCC 11+`, `Clang 14+`, or `MSVC 2022`), `CMake 3.21+`, and `Ninja` (or Visual Studio 2022 on Windows). CMake downloads `FTXUI` and `GoogleTest` during configure.

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Install compiler and CMake tools (Windows, macOS, Ubuntu)</b></summary>

<br>

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools Kitware.CMake Ninja-build.Ninja LLVM.LLVM
```

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

</details>

### Linux and macOS

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

### Windows (PowerShell / Visual Studio 2022)

```powershell
cmake --preset msvc
cmake --build --preset msvc-debug
ctest --preset msvc-debug
```

In VS Code, open the project folder, install the recommended extensions from `.vscode/extensions.json`, pick a CMake preset in the status bar, and press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> on macOS) to build.

### Keyboard shortcuts

| Key | Action |
|---|---|
| <kbd>D</kbd> | Scan the local subnet (for example `192.168.1.0/24`) for active hosts |
| <kbd>S</kbd> | Run a Ping and TCP check across configured devices |
| <kbd>C</kbd> | Stop the active scan |
| <kbd>R</kbd> | Refresh the view from `AppState` |
| <kbd>A</kbd> | Add, edit, remove, or search `NetworkDevice` entries |
| <kbd>H</kbd> | Save or load CSV files (`devices.csv`, `probes.csv`, `events.csv`) |
| <kbd>j</kbd> / <kbd>k</kbd> | Move the selection up or down |
| <kbd>Q</kbd> | Quit |

## Project structure

All data models, monitors, scanners, and file services are `C++17` classes with `private` or `protected` fields (no `struct` types) and polymorphic dispatch through `NetworkMonitor`. `SimulationMonitor` is used in `ctest` unit tests while the application runs live socket checks.

- `include/` and `src/core/`: shared headers, `AppState`, `AppController`, `AlertManager`, `StatisticsManager`.
- `src/devices/`: `NetworkDevice` and `DeviceManager`.
- `src/monitoring/`: `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`.
- `src/scanning/`: `LANScanner` and `PortScanner`.
- `src/ui/` and `src/storage/`: `Dashboard` (`FTXUI`) and `StorageService` (CSV I/O).

See [docs/architecture.md](./docs/architecture.md), [ADR-0001](./docs/adr/0001-architecture-and-conventions.md), [docs/dev-diary.md](./docs/dev-diary.md), and [CONTRIBUTING.md](./CONTRIBUTING.md) for details.

## Team

Developed by **Group 2** (6 members on the class roster: 5 active contributors `TV1`–`TV5`, 1 unreachable member). Each active member (`TV1`–`TV5`) implements their assigned modules and writes unit tests for another member's code:

| ID | Full Name | Student ID | GitHub | Code (`src/`) | Unit Tests (`tests/`) | Project Tasks / Notes |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `CMakeLists.txt`, `CMakePresets.json`, `CI` | Issue tracking, PR review, live demo |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(tests `TV3`)* | GitHub repo settings, Windows/Linux test runs |
| `TV3` | Lê Văn Đức | `K26DTCN261` | `<@github>` | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` *(tests `TV4`)* | Live LAN Ping and TCP port test runs |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | `<@github>` | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` *(tests `TV5`)* | Fault/offline test runs (bad IPs, unplugged LAN) |
| `TV5` | Trần Quốc Đăng | `K25DTVT063` | `<@github>` | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` *(tests `TV2`)* | Sample `data/devices.csv`, report and slides |
| `—` | Ngô Viết Hoài | `K26DTCN262` | — | *Unassigned* | *Unassigned* | Unreachable (`VKP` sessions 1–3, marked `Cấm thi` / barred on class roster) |

<details>
<summary><b>Git branch, commit, and pull request commands (TV1 to TV5)</b></summary>

<br>

**1. Add your GitHub handle to `README.md` (`TV3`, `TV4`, `TV5`)**

```bash
git checkout main && git pull origin main
git checkout -b docs/github-tv3          # Change tv3 to tv4 or tv5 for your ID
# Replace `<@github>` on your row in README.md with your GitHub handle
git add README.md
git commit -m "docs(team): add GitHub handle for TV3"
git push -u origin docs/github-tv3
```

**2. Create your branch and push commits (`TV1` to `TV5`)**

| ID | Code Branch (`src/`) | Test Branch (`tests/`) | Sample `git commit -m` |
|---|---|---|---|
| `TV1` | `feat/tv1-ui-controller` | `ci/tv1-cmake-workflow` | `"feat(ui): add FTXUI Dashboard and AppController"` |
| `TV2` | `feat/tv2-device-manager` | `test/tv2-monitor-cases` | `"feat(devices): add NetworkDevice and DeviceManager"` |
| `TV3` | `feat/tv3-network-monitors` | `test/tv3-scan-alert-cases` | `"feat(monitoring): add PingMonitor and TcpPortMonitor"` |
| `TV4` | `feat/tv4-scanner-alerts` | `test/tv4-storage-stats-cases` | `"feat(scanning): add LANScanner and AlertManager"` |
| `TV5` | `feat/tv5-storage-stats` | `test/tv5-device-cases` | `"feat(storage): add StorageService and StatisticsManager"` |

```bash
git checkout main && git pull origin main
git checkout -b <your-branch-from-table>
# Write your code or unit tests, then build and run ctest locally
git add .
git commit -m "<commit-message-from-table>"
git push -u origin <your-branch-from-table>
```

**3. Open a pull request to `main`**

Open a pull request on GitHub targeting `main`, wait for `GitHub Actions CI` to pass, and merge with `Create a merge commit` to keep individual commit history.

</details>

Licensed under the [GNU General Public License v3.0](./LICENSE).
