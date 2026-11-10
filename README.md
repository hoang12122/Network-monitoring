<a id="top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.svg">
  <img alt="Network Monitor (netmonitor) - Cross-platform C++17 terminal network monitor" src="./assets/banner-dark.svg" width="100%">
</picture>

<br>

[![CI](https://github.com/hoang12122/Network-monitoring/actions/workflows/ci.yml/badge.svg)](https://github.com/hoang12122/Network-monitoring/actions/workflows/ci.yml) ![Standard](https://img.shields.io/badge/standard-C%2B%2B17-0969da?style=flat-square&labelColor=161b22) ![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-3fb950?style=flat-square&labelColor=161b22) [![License](https://img.shields.io/badge/license-GPL--3.0-58a6ff?style=flat-square&labelColor=161b22)](./LICENSE)

**Tiếng Việt** · [English ↓](#english) · [Tổng quan](#tổng-quan) · [Cài đặt nhanh](#cài-đặt-nhanh) · [Phím tắt](#trạng-thái-kết-nối-và-phím-điều-khiển) · [Kiến trúc](#kiến-trúc-hệ-thống) · [Thành viên](#thành-viên-nhóm-và-đóng-góp)

</div>

**Network Monitor** (`netmonitor`) là ứng dụng dòng lệnh đa nền tảng viết bằng `C++17`, dùng để quản lý danh sách thiết bị, quét các máy đang hoạt động trong cùng lớp mạng nội bộ (`IPv4 /24`), đo độ trễ `ICMP Ping` trực tiếp và kiểm tra các cổng `TCP` được chọn. Chương trình dựng giao diện bằng [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (được `CMake` tự động tải khi biên dịch), sử dụng socket có sẵn của hệ điều hành, lưu lịch sử ra tệp `CSV` chuẩn `UTF-8` và không cần cài thêm thư viện ngoài.

<p align="center">
  <img alt="Giao diện terminal FTXUI của Network Monitor (netmonitor) hiển thị kết quả quét dải 192.168.1.0/24, trạng thái ICMP Ping và cổng TCP trên 5 thiết bị nội bộ, độ trễ trung bình 2,0 ms và nhật ký cảnh báo" src="./assets/tui-preview.svg" width="100%">
</p>

## Tổng quan

<table>
<tr>
<td width="50%" valign="top">

`01` **Quét mạng nội bộ và Ping thật trên cùng lớp mạng**

Bộ quét `LANScanner` và `PingMonitor` kiểm tra kết nối thực tế trên dải địa chỉ nội bộ (như `192.168.1.0/24`) bằng hàm hệ thống có sẵn trên Windows, macOS và Linux kèm giới hạn thời gian chờ rõ ràng.

</td>
<td width="50%" valign="top">

`02` **Kiểm tra cổng TCP độc lập với kết quả Ping**

Lớp `TcpPortMonitor` mở kết nối socket `TCP` có giới hạn thời gian tách biệt với gói tin `ICMP`. Máy chủ chặn Ping ở tường lửa nhưng vẫn mở cổng `:22` hoặc `:443` vẫn được ghi nhận chính xác thay vì báo mất kết nối nhầm.

</td>
</tr>
<tr>
<td width="50%" valign="top">

`03` **Quản lý thiết bị, tìm kiếm STL và cảnh báo thông minh**

Lớp `DeviceManager` kiểm tra định dạng `IPv4`, chặn trùng địa chỉ và hỗ trợ lọc/tìm kiếm theo tên hoặc IP bằng `std::vector`, `std::map` cùng `<algorithm>`. `AlertManager` gom chuỗi lỗi liên tiếp thành cảnh báo và ghi nhận khi thiết bị phản hồi lại.

</td>
<td width="50%" valign="top">

`04` **Giao diện FTXUI mượt và lưu trữ CSV chuẩn UTF-8**

Các tác vụ dò mạng cập nhật dữ liệu qua `AppState` có khóa bảo vệ để màn hình `FTXUI` không bị đơ khi chờ mạng. Danh sách thiết bị, mẫu đo và lịch sử cảnh báo được đọc/ghi ra tệp `CSV` bằng `std::ifstream` và `std::ofstream`.

</td>
</tr>
</table>

### Chức năng chính và triển khai kỹ thuật C++17

| # | Nhóm chức năng | Lớp phụ trách (`class`) | Kỹ thuật C++17 áp dụng |
|---|---|---|---|
| `1` | Quản lý thiết bị (`Thêm`, `Sửa`, `Xóa`, `Tìm kiếm`) | `NetworkDevice`, `DeviceManager` | Đóng gói `private`, kiểm tra chuỗi `IPv4`, `std::vector`, `std::map`, `std::find_if`, `std::remove_if` |
| `2` | Đo kết nối `ICMP Ping` và kiểm tra cổng `TCP` | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Kế thừa từ lớp trừu tượng `NetworkMonitor`, đa hình qua `virtual check()`, socket hệ điều hành |
| `3` | Quét thiết bị đang hoạt động trong dải `/24` nội bộ | `LANScanner`, `PortScanner` | Quét theo lô bằng `<future>` / `<thread>`, giới hạn thời gian chờ và hỗ trợ hủy lượt quét |
| `4` | Cảnh báo mất kết nối và theo dõi khôi phục | `AlertRecord`, `AlertManager` | Phát cảnh báo khi mất phản hồi liên tiếp, chống lặp log và ghi sự kiện `RECOVERED` |
| `5` | Thống kê tổng hợp và độ trễ trung bình | `StatisticsManager` | Đếm tổng thiết bị, tỷ lệ phản hồi và tính `Mean RTT` tự loại mẫu `N/A` khỏi mẫu số |
| `6` | Lưu và nạp lịch sử kiểm tra | `StorageService` | Đọc/ghi `devices.csv`, `probes.csv`, `events.csv` chuẩn `UTF-8` (`ISO 8601`) bằng `std::ifstream` / `std::ofstream` |
| `7` | Giao diện bảng điều khiển trên terminal | `Dashboard`, `AppController`, `AppState` | Bảng trực quan bằng `FTXUI`, điều khiển bằng phím tắt, tách riêng luồng vẽ và luồng kiểm tra mạng |

## Cài đặt nhanh

Dự án chỉ cần trình biên dịch hỗ trợ `C++17` (`GCC 11+`, `Clang 14+` hoặc `MSVC 2022`), `CMake 3.21+` và `Ninja` (hoặc `MSBuild` đi kèm Visual Studio 2022 trên Windows). Hai thư viện `FTXUI` và `GoogleTest` được `CMake` tự động tải về khi cấu hình nên các thành viên không phải cài thêm thư viện ngoài.

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Lệnh cài bộ công cụ biên dịch (Windows, macOS, Ubuntu)</b></summary>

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

Trên **VS Code**, bạn mở thư mục dự án, cài 4 tiện ích gợi ý sẵn trong `.vscode/extensions.json`, chọn cấu hình `CMake` ở thanh trạng thái dưới đáy rồi nhấn <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> trên macOS) để biên dịch.

## Trạng thái kết nối và phím điều khiển

> [!IMPORTANT]
> Chỉ quét dải mạng và cổng dịch vụ trong mạng nội bộ thuộc quyền quản lý của bạn hoặc mạng phòng lab được phép. Các lớp `DeviceManager`, `LANScanner` và `PortScanner` luôn kiểm tra địa chỉ `IPv4` trước khi mở kết nối.

### Diễn giải trạng thái kiểm tra

| Phương thức | Khi nhận phản hồi | Khi không phản hồi / từ chối | Quy tắc kết luận |
|---|---|---|---|
| `ICMP` *(Ping hệ điều hành)* | `Responding` (ghi nhận độ trễ `ms`) | `NoReply` / `Timeout` / `Error` | Một lần `NoReply` chưa đủ kết luận máy tắt; chỉ phát cảnh báo khi mất phản hồi liên tiếp đủ ngưỡng. |
| `TCP` *(Socket hệ điều hành)* | `Responding` (cổng đang mở) | `Refused` / `Timeout` / `Error` | Phân biệt từ chối kết nối (`Refused`) với hết hạn chờ (`Timeout`), chạy độc lập với `Ping`. |

### Phím tắt trên giao diện

| Phím | Chức năng |
|---|---|
| `D` | Quét dải mạng nội bộ (ví dụ `192.168.1.0/24`) để tìm các máy đang hoạt động |
| `S` | Chạy một lượt kiểm tra `Ping` và cổng `TCP` trên danh sách thiết bị |
| `C` | Dừng lượt quét đang chạy |
| `R` | Làm mới bảng hiển thị từ dữ liệu `AppState` gần nhất |
| `A` | Thêm, sửa, xóa hoặc tìm kiếm thiết bị `NetworkDevice` |
| `H` | Lưu hoặc nạp lịch sử từ tệp `CSV` chuẩn `UTF-8` (`devices.csv`, `probes.csv`, `events.csv`) |
| `j` / `k` | Di chuyển vệt sáng chọn thiết bị trong bảng |
| `Q` | Đóng ứng dụng an toàn |

## Kiến trúc hệ thống

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/architecture-light.svg">
  <img alt="Sơ đồ phân tầng kiến trúc C++17 của Network Monitor (netmonitor) gồm UI, Core, Devices, Scanning, Monitoring và Storage" src="./assets/architecture-dark.svg" width="100%">
</picture>

Toàn bộ thực thể nghiệp vụ, bộ dò mạng, bộ quét và dịch vụ lưu trữ đều được thiết kế bằng `class` đóng gói thuộc tính `private`/`protected` trong `C++17` (không dùng `struct`), kết hợp đa hình qua lớp cơ sở trừu tượng `NetworkMonitor`. Lớp giả lập `SimulationMonitor` phục vụ bộ kiểm thử tự động `ctest`, còn ứng dụng chính thực hiện kiểm tra kết nối thật trên mạng nội bộ.

```text
.
├── CMakePresets.json     # Cấu hình biên dịch và kiểm thử dùng chung cho Ninja và MSVC 2022
├── include/              # Các tệp header khai báo lớp và giao kèo dữ liệu giữa 5 thành viên
├── src/
│   ├── core/             # AppController, AppState, AlertManager, StatisticsManager
│   ├── devices/          # NetworkDevice, DeviceManager (thêm/sửa/xóa, kiểm tra IPv4 và tìm kiếm)
│   ├── monitoring/       # NetworkMonitor, PingMonitor, TcpPortMonitor, SimulationMonitor
│   ├── scanning/         # LANScanner (dò mạng /24), PortScanner (kiểm tra danh sách cổng TCP)
│   ├── storage/          # StorageService (đọc/ghi CSV chuẩn UTF-8 bằng std::ifstream / std::ofstream)
│   └── ui/               # Giao diện bảng điều khiển FTXUI Dashboard
├── tests/                # Bộ kiểm thử đơn vị trên GoogleTest / CTest
├── data/                 # Dữ liệu mẫu devices.csv phục vụ chạy thử tại chỗ
└── docs/                 # Sơ đồ kiến trúc và hồ sơ quyết định kỹ thuật (ADR)
```

Tài liệu [docs/architecture.md](./docs/architecture.md) mô tả chi tiết sơ đồ lớp cùng luồng dữ liệu giữa năm phân hệ, còn [ADR-0001](./docs/adr/0001-architecture-and-conventions.md) ghi lại lý do chọn cấu trúc lớp và cơ chế tách luồng. Hướng dẫn cài đặt công cụ và quy trình mở `pull request` nằm trong [CONTRIBUTING.md](./CONTRIBUTING.md).

## Thành viên nhóm và đóng góp

Dự án do **Nhóm 2** thực hiện theo nguyên tắc **người viết code không tự viết bài kiểm thử cho phân hệ của mình** (`Author ≠ Tester`), chia đều **4 tác vụ/thành viên** trên tổng số **20 tác vụ**:

| Mã | Họ và tên | Mã SV | GitHub | Vai trò | Phân hệ code (`src/`) | Kiểm thử độc lập (`tests/` / `CI`) |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | Nhóm trưởng · UI · DevOps | `Dashboard`, `AppController`, `include/*.h` | `CMake`, `GitHub Actions CI` |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | Quản trị repo · Core Domain | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(kiểm thử `TV3`)* |
| `TV3` | Lê Văn Đức | `K26DTCN261` | `<@github>` | Kỹ sư giao thức mạng | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor` | `tests/scan_alert_cases.cpp` *(kiểm thử `TV4`)* |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | `<@github>` | Kỹ sư quét mạng & cảnh báo | `LANScanner`, `PortScanner`, `AlertManager` | `tests/storage_stats_cases.cpp` *(kiểm thử `TV5`)* |
| `TV5` | Ngô Viết Hoài | `K26DTCN262` | `<@github>` | Kỹ sư lưu trữ & thống kê | `StorageService`, `StatisticsManager`, `data/` | `tests/device_cases.cpp` *(kiểm thử `TV2`)* |

<details>
<summary><b>Chi tiết 20 tác vụ vòng đời phần mềm (4 tác vụ / thành viên)</b></summary>

<br>

| Mã | Tác vụ 1 (Lập trình) | Tác vụ 2 (Lập trình) | Tác vụ 3 (Kiểm thử chéo) | Tác vụ 4 (Vận hành & chạy thử) |
|---|---|---|---|---|
| `TV1` | Khóa hợp đồng `include/*.h` và khung chạy sẵn (`Stub`) | Thiết kế `Dashboard` (`FTXUI`), `AppController`, `src/main.cpp` | Cấu hình `CMakeLists.txt`, `CMakePresets.json`, `GitHub Actions CI` | Chia việc qua GitHub Issues, duyệt `pull request`, điều phối buổi bảo vệ |
| `TV2` | Xây dựng `NetworkDevice` và hàm kiểm tra định dạng `IPv4` | Hiện thực `DeviceManager` (`std::vector`, `std::map`, `<algorithm>`) và `AppState` | Lập bộ `tests/monitor_cases.cpp` kiểm thử `Ping` và `TCP` của `TV3` | Quản trị nhánh GitHub (`Branch Protection`), chạy kiểm thử tích hợp đa nền tảng |
| `TV3` | Hiện thực lớp trừu tượng `NetworkMonitor` và `PingMonitor` (Ping thật) | Lập trình `TcpPortMonitor` (socket có thời gian chờ) và `SimulationMonitor` | Xây dựng `tests/scan_alert_cases.cpp` kiểm thử bộ quét và cảnh báo của `TV4` | Chạy thử nghiệm `Ping` và kiểm tra cổng thực tế trên mạng nội bộ, chụp độ trễ |
| `TV4` | Lập trình `LANScanner` (quét dải `/24`) và `PortScanner` | Phát triển `AlertRecord` và `AlertManager` (cảnh báo lỗi liên tiếp và khôi phục) | Soạn `tests/storage_stats_cases.cpp` kiểm thử đọc/ghi CSV và thống kê của `TV5` | Chạy thử nghiệm tình huống lỗi (rút mạng, nhập IP sai, tắt máy đích), lập biên bản |
| `TV5` | Phát triển `StorageService` đọc/ghi `CSV` bằng `std::ifstream` và `std::ofstream` | Tính toán `StatisticsManager` (đếm Online/Offline, tính `Mean RTT`) | Thiết lập `tests/device_cases.cpp` kiểm thử `DeviceManager` của `TV2` | Chuẩn bị dữ liệu mẫu `data/devices.csv`, chụp màn hình, biên tập báo cáo và bài trình chiếu |

</details>

<details>
<summary><b>Hướng dẫn tạo nhánh, commit và gộp nhánh cho cả nhóm (TV1 đến TV5)</b></summary>

<br>

**1. Điền tài khoản GitHub vào `README.md` (dành cho `TV3`, `TV4`, `TV5`)**

```bash
git checkout main && git pull origin main
git checkout -b docs/github-tv3          # Thay tv3 bằng tv4 hoặc tv5 theo mã của bạn
# Thay `<@github>` ở dòng của bạn trong README.md bằng tài khoản GitHub thật
git add README.md
git commit -m "docs(team): add GitHub handle for TV3"
git push -u origin docs/github-tv3
```

**2. Tạo nhánh làm việc và đẩy code / bài kiểm thử (`TV1` đến `TV5`)**

| Mã | Nhánh lập trình (`src/`) | Nhánh kiểm thử (`tests/`) | Mẫu thông điệp `git commit -m` |
|---|---|---|---|
| `TV1` | `feat/tv1-ui-controller` | `ci/tv1-cmake-workflow` | `"feat(ui): implement FTXUI Dashboard and AppController"` |
| `TV2` | `feat/tv2-device-manager` | `test/tv2-monitor-cases` | `"feat(devices): implement NetworkDevice and DeviceManager"` |
| `TV3` | `feat/tv3-network-monitors` | `test/tv3-scan-alert-cases` | `"feat(monitoring): implement PingMonitor and TcpPortMonitor"` |
| `TV4` | `feat/tv4-scanner-alerts` | `test/tv4-storage-stats-cases` | `"feat(scanning): implement LANScanner and AlertManager"` |
| `TV5` | `feat/tv5-storage-stats` | `test/tv5-device-cases` | `"feat(storage): implement StorageService and StatisticsManager"` |

```bash
git checkout main && git pull origin main
git checkout -b <tên-nhánh-theo-bảng-trên>
# Viết code hoặc bài kiểm thử, sau đó biên dịch và chạy CTest tại máy
git add .
git commit -m "<thông-điệp-commit-theo-bảng-trên>"
git push -u origin <tên-nhánh-theo-bảng-trên>
```

**3. Mở `pull request` về nhánh `main`**

Sau khi đẩy nhánh lên GitHub, bạn mở `pull request` về nhánh `main`, chờ `GitHub Actions CI` báo xanh và gộp bằng tùy chọn `Create a merge commit` để giữ nguyên lịch sử đóng góp cá nhân.

</details>

Nhóm phát triển làm việc trên các nhánh tính năng ngắn hạn và gộp code qua `pull request` sau khi vượt qua kiểm tra `clang-format` cùng `CTest` trên cả ba hệ điều hành; xem chi tiết tại [CONTRIBUTING.md](./CONTRIBUTING.md). Dự án phát hành theo giấy phép [GNU General Public License v3.0](./LICENSE).

---

<a id="english"></a>

<div align="center">

[↑ Tiếng Việt](#top) · **English** · [Overview](#overview) · [Quickstart](#quickstart) · [Controls](#probe-states-and-controls) · [Architecture](#architecture) · [Team](#team-and-contributing)

</div>

**Network Monitor** (`netmonitor`) is a cross-platform `C++17` terminal application for managing devices on a local IPv4 network, discovering active hosts across a `/24` subnet, measuring native ICMP Ping latency, and checking selected TCP ports. It uses [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (fetched automatically by CMake), standard OS sockets, and UTF-8 CSV files without requiring external library installations.

## Overview

<table>
<tr>
<td width="50%" valign="top">

`01` **Live local-subnet discovery and ICMP Ping**

`LANScanner` and `PingMonitor` check live reachability across your local IPv4 subnet (such as `192.168.1.0/24`) using built-in OS networking calls on Windows, macOS, and Linux with explicit timeouts.

</td>
<td width="50%" valign="top">

`02` **Independent TCP port checks**

`TcpPortMonitor` runs timed TCP socket handshakes separately from ICMP echo replies. A host that drops Ping packets at a firewall while accepting connections on `:22` or `:443` is reported accurately instead of triggering a false offline warning.

</td>
</tr>
<tr>
<td width="50%" valign="top">

`03` **Device management, STL search, and deduplicated alerts**

`DeviceManager` validates IPv4 strings, rejects duplicate addresses, and supports searching and filtering through `std::vector`, `std::map`, and `<algorithm>`. `AlertManager` groups consecutive failures into a single alert and records a recovery event when the host responds again.

</td>
<td width="50%" valign="top">

`04` **Non-blocking FTXUI dashboard and UTF-8 CSV persistence**

Scan workers update `AppState` through a mutex so the `FTXUI` interface stays responsive during network timeouts. Device lists, probe results, and alert logs are saved to UTF-8 CSV files via `std::ifstream` and `std::ofstream`.

</td>
</tr>
</table>

### Key capabilities and C++17 implementation

| # | Capability | Classes (`class`) | C++17 implementation |
|---|---|---|---|
| `1` | Device management (`Add`, `Edit`, `Remove`, `Search`) | `NetworkDevice`, `DeviceManager` | `private` encapsulation, IPv4 validation, `std::vector`, `std::map`, `std::find_if`, `std::remove_if` |
| `2` | Live `ICMP Ping` and `TCP` port checks | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Abstract `NetworkMonitor` base class, `virtual check()` polymorphism, native OS sockets |
| `3` | Local `/24` subnet host discovery | `LANScanner`, `PortScanner` | Batched `<future>` / `<thread>` tasks with per-probe timeouts and cancellation |
| `4` | Offline warnings and recovery tracking | `AlertRecord`, `AlertManager` | Consecutive failure threshold, alert deduplication, and `RECOVERED` events |
| `5` | Summary analytics and latency stats | `StatisticsManager` | Online/Offline counts, reachability rate, and mean RTT excluding `N/A` timeouts |
| `6` | CSV import and export persistence | `StorageService` | UTF-8 `devices.csv`, `probes.csv`, and `events.csv` (`ISO 8601`) via `std::ifstream` / `std::ofstream` |
| `7` | Interactive terminal UI | `Dashboard`, `AppController`, `AppState` | `FTXUI` split-pane layout, keyboard shortcuts, and thread-safe state snapshots |

## Quickstart

Building from source requires only a `C++17` compiler (`GCC 11+`, `Clang 14+`, or `MSVC 2022`), `CMake 3.21+`, and `Ninja` (or Visual Studio 2022 MSBuild on Windows). CMake downloads `FTXUI` and `GoogleTest` automatically during configure.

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

## Probe states and controls

> [!IMPORTANT]
> Only scan subnets and ports on networks you own or have permission to test. `DeviceManager`, `LANScanner`, and `PortScanner` validate IPv4 targets before opening sockets.

### Protocol states

| Protocol | Reply received | No reply / rejection | Interpretation rule |
|---|---|---|---|
| `ICMP` *(OS Ping)* | `Responding` (live RTT ms) | `NoReply` / `Timeout` / `Error` | A single `NoReply` does not prove a host is down; alerts require consecutive failures. |
| `TCP` *(OS socket)* | `Responding` (port open) | `Refused` / `Timeout` / `Error` | Separates active `RST` (`Refused`) from silent drop (`Timeout`), independent of Ping. |

### Keyboard controls

| Key | Action |
|---|---|
| <kbd>D</kbd> | Sweep the local subnet (for example `192.168.1.0/24`) to discover active LAN hosts |
| <kbd>S</kbd> | Run a Ping and TCP check cycle across configured devices |
| <kbd>C</kbd> | Cancel the active scan cycle |
| <kbd>R</kbd> | Refresh panels from the latest `AppState` snapshot |
| <kbd>A</kbd> | Add, edit, remove, or search `NetworkDevice` entries |
| <kbd>H</kbd> | Save or load UTF-8 CSV records (`devices.csv`, `probes.csv`, `events.csv`) |
| <kbd>j</kbd> / <kbd>k</kbd> | Move the row highlight up or down in the host table |
| <kbd>Q</kbd> | Exit the application cleanly |

## Architecture

Domain models, monitors, scanners, and storage services are `C++17` classes with `private` or `protected` state and polymorphic dispatch through `NetworkMonitor` (no public `struct` records). `SimulationMonitor` runs inside `ctest` suites while the live application executes real local-network probes.

- `include/` and `src/core/` hold `Target`, `ProbeResult`, `AppState`, `AppController`, `AlertManager`, and `StatisticsManager`.
- `src/devices/` holds `NetworkDevice` and `DeviceManager` for CRUD operations, IPv4 validation, duplicate rejection, and search/filter queries.
- `src/monitoring/` holds the abstract `NetworkMonitor` base class along with `PingMonitor`, `TcpPortMonitor`, and test-only `SimulationMonitor`.
- `src/scanning/` holds `LANScanner` and `PortScanner` with per-probe timeouts and cancellation.
- `src/ui/` and `src/storage/` hold the `FTXUI` `Dashboard` and `StorageService` (`std::ifstream` / `std::ofstream` UTF-8 CSV persistence).

[docs/architecture.md](./docs/architecture.md) covers module boundaries, data flow, and UML class diagrams, while [ADR-0001](./docs/adr/0001-architecture-and-conventions.md) records the core stack and OOP design rules. Local toolchain setup and pull request checks live in [CONTRIBUTING.md](./CONTRIBUTING.md), and milestone changes are tracked in [CHANGELOG.md](./CHANGELOG.md).

## Team and contributing

Developed by **Group 2** under an **independent cross-testing workflow** (`Author != Tester`), divided into **20 SDLC tasks** (**4 tasks per member**):

| ID | Full Name | Student ID | GitHub | Role | Implementation (`src/`) | Independent QA (`tests/` / `CI`) |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | Team Lead · UI · DevOps | `Dashboard`, `AppController`, `include/*.h` | `CMake`, `GitHub Actions CI` |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | Repo Admin · Core Domain | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(tests `TV3`)* |
| `TV3` | Lê Văn Đức | `K26DTCN261` | `<@github>` | Network Probe Engineer | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor` | `tests/scan_alert_cases.cpp` *(tests `TV4`)* |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | `<@github>` | Discovery & Alert Engineer | `LANScanner`, `PortScanner`, `AlertManager` | `tests/storage_stats_cases.cpp` *(tests `TV5`)* |
| `TV5` | Ngô Viết Hoài | `K26DTCN262` | `<@github>` | Persistence, Stats & Docs | `StorageService`, `StatisticsManager`, `data/` | `tests/device_cases.cpp` *(tests `TV2`)* |

<details>
<summary><b>Detailed 20-task SDLC breakdown (4 tasks per member)</b></summary>

<br>

| ID | Task 1 (Implementation) | Task 2 (Implementation) | Task 3 (Independent QA) | Task 4 (Operations & Trial) |
|---|---|---|---|---|
| `TV1` | Lock `include/*.h` contracts and fallback stubs | Implement `Dashboard` (`FTXUI`), `AppController`, `src/main.cpp` | Maintain `CMakeLists.txt`, `CMakePresets.json`, 3-OS `GitHub Actions CI` | Manage GitHub Issues, review pull requests, lead live demo |
| `TV2` | Implement `NetworkDevice` and IPv4 validation | Implement `DeviceManager` (`std::vector`, `std::map`, `<algorithm>`) and `AppState` | Write `tests/monitor_cases.cpp` for `TV3` monitors | Manage branch protection and cross-platform integration checks |
| `TV3` | Implement abstract `NetworkMonitor` and live `PingMonitor` | Implement `TcpPortMonitor` (timed socket) and `SimulationMonitor` | Write `tests/scan_alert_cases.cpp` for `TV4` scanners and alerts | Run live LAN Ping and TCP trials and capture latency evidence |
| `TV4` | Implement `LANScanner` (`/24` sweep) and `PortScanner` | Implement `AlertRecord` and `AlertManager` (threshold and recovery) | Write `tests/storage_stats_cases.cpp` for `TV5` CSV and stats | Run negative/fault trials (invalid IPs, offline targets) and log results |
| `TV5` | Implement `StorageService` CSV I/O (`std::ifstream` / `std::ofstream`) | Implement `StatisticsManager` (Online/Offline counts, `Mean RTT`) | Write `tests/device_cases.cpp` for `TV2` device CRUD | Maintain `data/devices.csv`, capture UI screenshots, assemble report/slides |

</details>

<details>
<summary><b>Git branch, commit, and pull request commands (TV1 to TV5)</b></summary>

<br>

**1. Add your GitHub handle to `README.md` (`TV3`, `TV4`, `TV5`)**

```bash
git checkout main && git pull origin main
git checkout -b docs/github-tv3          # Replace tv3 with tv4 or tv5 for your ID
# Replace `<@github>` on your row in README.md with your GitHub handle
git add README.md
git commit -m "docs(team): add GitHub handle for TV3"
git push -u origin docs/github-tv3
```

**2. Create your feature or test branch and push commits (`TV1` to `TV5`)**

| ID | Implementation Branch (`src/`) | QA / CI Branch (`tests/`) | Sample `git commit -m` |
|---|---|---|---|
| `TV1` | `feat/tv1-ui-controller` | `ci/tv1-cmake-workflow` | `"feat(ui): implement FTXUI Dashboard and AppController"` |
| `TV2` | `feat/tv2-device-manager` | `test/tv2-monitor-cases` | `"feat(devices): implement NetworkDevice and DeviceManager"` |
| `TV3` | `feat/tv3-network-monitors` | `test/tv3-scan-alert-cases` | `"feat(monitoring): implement PingMonitor and TcpPortMonitor"` |
| `TV4` | `feat/tv4-scanner-alerts` | `test/tv4-storage-stats-cases` | `"feat(scanning): implement LANScanner and AlertManager"` |
| `TV5` | `feat/tv5-storage-stats` | `test/tv5-device-cases` | `"feat(storage): implement StorageService and StatisticsManager"` |

```bash
git checkout main && git pull origin main
git checkout -b <your-branch-from-table>
# Implement your module or test cases, then build and run CTest locally
git add .
git commit -m "<commit-message-from-table>"
git push -u origin <your-branch-from-table>
```

**3. Open a pull request to `main`**

Open a pull request on GitHub targeting `main`, wait for 3-OS `GitHub Actions CI` to pass, and merge using `Create a merge commit` so every member's commit history stays visible.

</details>

Work happens on short-lived feature branches merged through pull requests after `clang-format` and 3-OS `CTest` checks pass; see [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. Network Monitor is licensed under the [GNU General Public License v3.0](./LICENSE).
