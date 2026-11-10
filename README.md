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

Dự án do **Nhóm 2** thực hiện theo mô hình **20 tác vụ vòng đời phần mềm (SDLC)**, chia đều **4 tác vụ/người** (`2 tác vụ lập trình` + `1 tác vụ kiểm thử chéo` + `1 tác vụ vận hành/chạy thử/báo cáo`). Không thành viên nào tự viết bài kiểm thử cho code của mình:

| Thành viên & Vai trò SDLC | 2 Tác vụ lập trình (`src/`) | 1 Tác vụ kiểm thử chéo (`tests/`) | 1 Tác vụ vận hành / Chạy thử / Báo cáo |
|---|---|---|---|
| **`TV1` · Lê Minh Hồng Đức**<br>`K26DTCN260` · [`@ducle2502`](https://github.com/ducle2502)<br>*(PM · Architect · DevOps · UI)* | **`T1.1`**: Khóa header `include/*.h` & khung Stub.<br>**`T1.2`**: Viết `Dashboard` (`FTXUI`), `AppController`, `src/main.cpp`. | **`T1.3`**: Cấu hình `CMakeLists.txt`, `CMakePresets.json`, `GitHub Actions CI` 3 hệ điều hành. | **`T1.4`**: Chia việc qua GitHub Issues, duyệt `pull request`, điều phối kịch bản Demo. |
| **`TV2` · Nguyễn Huy Hoàng**<br>`K26DTCN069` · [`@hoang12122`](https://github.com/hoang12122)<br>*(Repo Admin · Core Domain)* | **`T2.1`**: Viết `NetworkDevice` & kiểm tra định dạng `IPv4`.<br>**`T2.2`**: Viết `DeviceManager` (`std::vector`, `std::map`, `<algorithm>`) và `AppState`. | **`T2.3`**: Viết `tests/monitor_cases.cpp` kiểm thử độc lập bộ `Ping` / `TCP` của `TV3`. | **`T2.4`**: Quản trị nhánh GitHub (`Branch Protection`), chạy kiểm thử tích hợp trên Windows/Linux. |
| **`TV3` · Lê Văn Đức**<br>`K26DTCN261` · `<@github>`<br>*(Network Probe Engineer)* | **`T3.1`**: Viết lớp trừu tượng `NetworkMonitor` & `PingMonitor` (Ping thật).<br>**`T3.2`**: Viết `TcpPortMonitor` (socket có timeout) & `SimulationMonitor`. | **`T3.3`**: Viết `tests/scan_alert_cases.cpp` kiểm thử độc lập bộ quét & cảnh báo của `TV4`. | **`T3.4`**: Chạy thử nghiệm `Ping` và kiểm tra cổng thực tế trên mạng LAN, chụp bằng chứng độ trễ. |
| **`TV4` · Nguyễn Thu Hà**<br>`K26DTCN280` · `<@github>`<br>*(Discovery & Alert Engineer)* | **`T4.1`**: Viết `LANScanner` (quét dải `/24`) & `PortScanner`.<br>**`T4.2`**: Viết `AlertRecord` & `AlertManager` (cảnh báo lỗi liên tiếp & khôi phục). | **`T4.3`**: Viết `tests/storage_stats_cases.cpp` kiểm thử độc lập đọc/ghi CSV & thống kê của `TV5`. | **`T4.4`**: Chạy thử nghiệm tình huống lỗi (rút mạng, nhập IP sai, tắt máy đích), lập bảng kết quả kiểm thử. |
| **`TV5` · Ngô Viết Hoài**<br>`K26DTCN262` · `<@github>`<br>*(Persistence, Stats & Docs)* | **`T5.1`**: Viết `StorageService` đọc/ghi `CSV` bằng `std::ifstream` / `std::ofstream`.<br>**`T5.2`**: Viết `StatisticsManager` (đếm Online/Offline, tính `Mean RTT`). | **`T5.3`**: Viết `tests/device_cases.cpp` kiểm thử độc lập `DeviceManager` của `TV2`. | **`T5.4`**: Chuẩn bị dữ liệu mẫu `data/devices.csv`, tổng hợp ảnh chụp màn hình, biên tập Báo cáo & Slide. |

<details>
<summary><b>Hướng dẫn tạo commit đầu tiên để điền tên và tài khoản GitHub</b></summary>

<br>

```bash
git checkout -b docs/member-tv2
# Điền Họ và tên, Mã sinh viên, @github vào dòng TV của bạn ở cả bảng Tiếng Việt và Tiếng Anh trong README.md
git add README.md
git commit -m "docs(team): add TV2 contributor info"
git push -u origin docs/member-tv2
```

Sau khi đẩy nhánh lên GitHub, bạn mở `pull request` về nhánh `main` và gộp bằng tùy chọn `Create a merge commit` để giữ nguyên lịch sử đóng góp cá nhân.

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

Developed by **Group 2** across **20 SDLC tasks** (**4 tasks per member**: `2 C++ implementation tasks` + `1 independent cross-test task` + `1 SDLC operations/trial/report task`). No contributor writes unit tests for their own code:

| Member & SDLC Role | 2 Implementation Tasks (`src/`) | 1 Independent QA Task (`tests/`) | 1 SDLC / Trial / Documentation Task |
|---|---|---|---|
| **`TV1` · Lê Minh Hồng Đức**<br>`K26DTCN260` · [`@ducle2502`](https://github.com/ducle2502)<br>*(PM · Architect · DevOps · UI)* | **`T1.1`**: Lock `include/*.h` contracts & fallback stubs.<br>**`T1.2`**: Implement `Dashboard` (`FTXUI`), `AppController`, `src/main.cpp`. | **`T1.3`**: Maintain `CMakeLists.txt`, `CMakePresets.json`, and 3-OS `GitHub Actions CI`. | **`T1.4`**: Manage GitHub Issues, review/merge pull requests, and lead the live demo. |
| **`TV2` · Nguyễn Huy Hoàng**<br>`K26DTCN069` · [`@hoang12122`](https://github.com/hoang12122)<br>*(Repo Admin · Core Domain)* | **`T2.1`**: Implement `NetworkDevice` & `IPv4` validation.<br>**`T2.2`**: Implement `DeviceManager` (`std::vector`, `std::map`, `<algorithm>`) & `AppState`. | **`T2.3`**: Write `tests/monitor_cases.cpp` to independently test `TV3` monitors. | **`T2.4`**: Manage GitHub branch protection and run cross-platform integration checks. |
| **`TV3` · Lê Văn Đức**<br>`K26DTCN261` · `<@github>`<br>*(Network Probe Engineer)* | **`T3.1`**: Implement abstract `NetworkMonitor` & `PingMonitor` (live ICMP).<br>**`T3.2`**: Implement `TcpPortMonitor` (timed socket) & `SimulationMonitor`. | **`T3.3`**: Write `tests/scan_alert_cases.cpp` to independently test `TV4` scanners & alerts. | **`T3.4`**: Execute live LAN Ping and TCP port trials and capture latency evidence. |
| **`TV4` · Nguyễn Thu Hà**<br>`K26DTCN280` · `<@github>`<br>*(Discovery & Alert Engineer)* | **`T4.1`**: Implement `LANScanner` (`/24` sweep) & `PortScanner`.<br>**`T4.2`**: Implement `AlertRecord` & `AlertManager` (threshold & recovery). | **`T4.3`**: Write `tests/storage_stats_cases.cpp` to independently test `TV5` CSV & stats. | **`T4.4`**: Run negative/fault UAT trials (invalid IPs, offline targets) and compile test logs. |
| **`TV5` · Ngô Viết Hoài**<br>`K26DTCN262` · `<@github>`<br>*(Persistence, Stats & Docs)* | **`T5.1`**: Implement `StorageService` CSV I/O (`std::ifstream` / `std::ofstream`).<br>**`T5.2`**: Implement `StatisticsManager` (Online/Offline counts, `Mean RTT`). | **`T5.3`**: Write `tests/device_cases.cpp` to independently test `TV2` device CRUD. | **`T5.4`**: Maintain sample `data/devices.csv`, capture UI screenshots, and assemble report/slides. |

Work happens on short-lived feature branches merged through pull requests after `clang-format` and 3-OS `CTest` checks pass; see [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. Network Monitor is licensed under the [GNU General Public License v3.0](./LICENSE).
