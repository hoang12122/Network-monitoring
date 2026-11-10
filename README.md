<a id="top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.svg">
  <img alt="Network Monitor (netmonitor) - Cross-platform C++17 terminal network monitor" src="./assets/banner-dark.svg" width="100%">
</picture>

<br>

[![CI](https://img.shields.io/github/actions/workflow/status/hoang12122/Network-monitoring/ci.yml?branch=main&style=flat-square&label=CI&labelColor=161b22)](https://github.com/hoang12122/Network-monitoring/actions/workflows/ci.yml)
![Standard](https://img.shields.io/badge/standard-C%2B%2B17-0969da?style=flat-square&labelColor=161b22)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-3fb950?style=flat-square&labelColor=161b22)
[![License](https://img.shields.io/badge/license-GPL--3.0-58a6ff?style=flat-square&labelColor=161b22)](./LICENSE)

**Tiếng Việt** · [English ↓](#english) · [Tổng quan](#tổng-quan) · [Cài đặt nhanh](#cài-đặt-nhanh) · [Phím tắt](#quy-tắc-kiểm-tra-mạng-và-phím-điều-khiển) · [Kiến trúc](#kiến-trúc-hệ-thống) · [Tài liệu](#tiến-độ-và-tài-liệu)

</div>

**Network Monitor** (`netmonitor`) là ứng dụng dòng lệnh đa nền tảng viết bằng `C++17`, dùng để dò tìm thiết bị đang hoạt động trong cùng lớp mạng nội bộ (`IPv4`), đo độ trễ `ICMP Ping` trực tiếp từ hệ điều hành và kiểm tra các cổng `TCP` được chọn. Chương trình dựng giao diện bằng [FTXUI](https://github.com/ArthurSonzogni/FTXUI), xử lý kết nối qua [Boost.Asio](https://www.boost.org/doc/libs/release/doc/html/boost_asio.html), biên dịch ra một tệp thực thi độc lập, lưu lịch sử vào tệp `CSV` chuẩn `UTF-8` và không phụ thuộc `Python`, `Node.js` hay kịch bản ngoài.

<p align="center">
  <img alt="Giao diện terminal FTXUI của Network Monitor (netmonitor) hiển thị kết quả quét dải 192.168.1.0/24, trạng thái ICMP Ping và cổng TCP trên 5 thiết bị nội bộ, độ trễ trung bình 2,0 ms và nhật ký cảnh báo" src="./assets/tui-preview.svg" width="100%">
</p>

## Tổng quan

<table>
<tr>
<td width="50%" valign="top">

`01` **Quét dải mạng nội bộ và Ping thật không cần quyền quản trị**

Bộ quét `LANScanner` rà toàn bộ dải địa chỉ nội bộ được cấp phép (như `192.168.1.0/24`) bằng hàm hệ thống không đòi quyền quản trị: gọi `IcmpSendEcho` trên Windows và socket `IPPROTO_ICMP` trên macOS cùng Linux, giới hạn số luồng chạy song song kèm thời gian chờ dưới một giây.

</td>
<td width="50%" valign="top">

`02` **Kiểm tra cổng TCP độc lập với kết quả Ping**

Lớp `TcpPortMonitor` mở kết nối `Boost.Asio` có giới hạn thời gian tách biệt hẳn với gói tin `ICMP`. Máy chủ chặn Ping ở tường lửa nhưng vẫn mở cổng `:22` hoặc `:443` sẽ giữ trạng thái đang hoạt động thay vì phát cảnh báo sập mạng nhầm.

</td>
</tr>
<tr>
<td width="50%" valign="top">

`03` **Khóa phạm vi trước khi mở kết nối và chống lặp cảnh báo**

Lớp `DeviceManager` đối chiếu mọi địa chỉ `IPv4`, dải `CIDR` và danh sách cổng với vùng mạng cho phép trước khi cấp phát socket. Chuỗi lỗi liên tiếp vượt ngưỡng sẽ gộp thành một cảnh báo `offline-like` duy nhất cho tới khi thiết bị phản hồi lại, đồng thời phép tính độ trễ trung bình tự loại mẫu `N/A` khỏi mẫu số.

</td>
<td width="50%" valign="top">

`04` **Giao diện TUI tách luồng và lưu trữ CSV thuần văn bản**

Các luồng dò mạng cập nhật bản chụp trạng thái đồng bộ vào `AppState` để khung hình `FTXUI` vẫn phản hồi tức thời ngay cả khi mạng đứt kết nối. Danh sách thiết bị, mẫu đo và nhật ký sự kiện ghi thẳng ra tệp `CSV` chuẩn `UTF-8` theo mốc giờ quốc tế `ISO 8601`.

</td>
</tr>
</table>

### So sánh với các công cụ quen thuộc

| Tiêu chí | Kịch bản `ping` rời | `nmap` | Prometheus + Blackbox | **Network Monitor (`netmonitor`)** |
|---|---|---|---|---|
| Giao diện theo dõi trực tiếp trên terminal | Không | Không (chạy từng lượt) | Giao diện web kèm cơ sở dữ liệu riêng | **Có (`FTXUI` TUI)** |
| Dò máy đang mở trong dải `/24` nội bộ | Tuần tự, chậm | Có | Cần bộ dò ngoài | **Có (đa luồng có trần)** |
| Tách riêng kết luận `Ping` và cổng `TCP` | Chỉ có `ICMP` | Có | Tách thành nhiều luồng thu thập | **Có (gộp trên cùng dòng máy)** |
| Chặn địa chỉ ngoài danh sách trước khi mở socket | Tự kiểm thủ công | Cờ tùy chọn | Cấu hình tệp | **Bắt buộc ngay từ đầu vào** |
| Tài nguyên cài đặt | Shell và lệnh hệ điều hành | Một tệp chạy | Cụm dịch vụ chạy nền | **Một tệp `C++17` và `CSV`** |

### Khi nào nên chọn công cụ khác

`Network Monitor` (`netmonitor`) phù hợp khi cần theo dõi liên tục nhóm máy và cổng dịch vụ đã biết trong phòng máy hoặc mạng nội bộ nhỏ. Nếu cần rà quét diện rộng và nhận diện hệ điều hành, hãy dùng `nmap`. Nếu cần bắt và giải mã từng gói tin thô trên giao diện mạng, hãy dùng `tcpdump` hoặc `Wireshark`. Với hệ thống hàng trăm máy chủ cần lưu chuỗi thời gian dài hạn và gọi trực ca tự động, `Prometheus Blackbox Exporter` sẽ đáp ứng tốt hơn.

## Cài đặt nhanh

Máy biên dịch cần trình dịch chuẩn `C++17` (`GCC 11+`, `Clang 14+` hoặc `MSVC 2022`), `CMake 3.21+`, `Ninja` (hoặc `MSBuild` đi kèm Visual Studio 2022 trên Windows) và thư viện `Boost` (`Boost.Asio`).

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
brew install cmake ninja boost llvm
```

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libboost-system-dev clang-format clang-tidy
```

</details>

### Linux và macOS

```bash
# Cấu hình, biên dịch và chạy bộ kiểm thử GoogleTest (mặc định tắt UDP)
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

# Chạy kiểm thử kèm bộ dò lỗi vùng nhớ AddressSanitizer và UndefinedBehaviorSanitizer
cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

### Windows (PowerShell / Visual Studio 2022)

```powershell
cmake --preset msvc
cmake --build --preset msvc-debug
ctest --preset msvc-debug
```

Trên **VS Code**, bạn mở thư mục dự án, cài 4 tiện ích gợi ý sẵn trong `.vscode/extensions.json`, chọn cấu hình `CMake` ở thanh trạng thái dưới đáy rồi nhấn <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> trên macOS) để biên dịch. Khi cần bật phần thăm dò `UDP` trong phòng lab sau giai đoạn kiểm chứng cốt lõi, truyền thêm cờ `-DLANMON_ENABLE_UDP=ON` lúc cấu hình `CMake`.

## Quy tắc kiểm tra mạng và phím điều khiển

> [!IMPORTANT]
> Chỉ quét dải mạng và cổng dịch vụ thuộc quyền quản lý của bạn hoặc đã có sự đồng ý rõ ràng từ người quản trị mạng. Các lớp `DeviceManager`, `LANScanner` và `PortScanner` luôn từ chối mục tiêu nằm ngoài danh sách cho phép trước khi mở kết nối.

### Diễn giải trạng thái giao thức

| Giao thức | Khi nhận phản hồi | Khi không phản hồi / từ chối | Quy tắc kết luận |
|---|---|---|---|
| `ICMP` *(Ping hệ điều hành)* | `Responding` (ghi nhận độ trễ `ms`) | `NoReply` / `Timeout` / `Error` | `NoReply` chưa đủ kết luận máy tắt; chỉ phát cảnh báo `offline-like` khi lỗi lặp liên tiếp đủ ngưỡng. |
| `TCP` *(Socket Boost.Asio)* | `Responding` (cổng đang mở) | `Refused` / `Timeout` / `Error` | Phân biệt gói `RST` từ chối chủ động (`Refused`) với hết hạn chờ (`Timeout`), chạy độc lập với `Ping`. |
| `UDP` *(tùy chọn, mặc định `OFF`)* | `Responding` (bản tin đáp hợp lệ) | `Unknown` / `Error` | Hết thời gian chờ `UDP` luôn ghi nhận là `Unknown`, không tự suy diễn thành `Closed`. |

### Phím tắt trên giao diện

| Phím | Chức năng |
|---|---|
| `D` | Quét dải mạng nội bộ được phép (ví dụ `192.168.1.0/24`) để tìm các máy đang hoạt động |
| `S` | Chạy một chu kỳ kiểm tra `Ping` và `TCP` có giới hạn thời gian trên danh sách thiết bị |
| `C` | Hủy chu kỳ quét đang chạy và thu hồi tài nguyên kết nối |
| `R` | Làm mới bảng hiển thị từ bản chụp trạng thái `AppState` gần nhất |
| `A` | Thêm, sửa hoặc bật/tắt thiết bị `NetworkDevice` trong danh sách cho phép |
| `H` | Xem hoặc xuất lịch sử ra tệp `CSV` chuẩn `UTF-8` (`devices.csv`, `probes.csv`, `events.csv`) |
| `j` / `k` | Di chuyển vệt sáng chọn thiết bị trong bảng |
| `Q` | Dừng các tác vụ vào/ra còn dở và đóng ứng dụng an toàn |

## Kiến trúc hệ thống

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/architecture-light.svg">
  <img alt="Sơ đồ phân tầng kiến trúc C++17 của Network Monitor (netmonitor) gồm UI, Core, Devices, Scanning, Monitoring và Storage" src="./assets/architecture-dark.svg" width="100%">
</picture>

Toàn bộ thực thể nghiệp vụ, bộ dò mạng, bộ quét và dịch vụ lưu trữ đều viết bằng `class` đóng gói thuộc tính `private`/`protected` trong `C++17` (không dùng `struct` làm túi chứa dữ liệu công khai), kết hợp đa hình qua lớp cơ sở trừu tượng `NetworkMonitor`. Lớp giả lập `SimulationMonitor` chỉ chạy trong bộ kiểm thử tự động `ctest`, còn ứng dụng chính luôn gửi gói tin thật trên mạng nội bộ.

```text
.
├── CMakePresets.json     # Cấu hình biên dịch và kiểm thử dùng chung cho Ninja, ASan/UBSan, MSVC 2022
├── include/              # Các tệp header khai báo lớp và giao kèo dữ liệu giữa các nhánh
├── src/
│   ├── core/             # AppController, AppState, AlertManager, StatisticsManager
│   ├── devices/          # NetworkDevice, DeviceManager (thêm/sửa/xóa và kiểm tra dải IPv4/CIDR)
│   ├── monitoring/       # NetworkMonitor, PingMonitor, TcpPortMonitor, UdpPortMonitor*
│   ├── scanning/         # LANScanner (dò mạng /24), PortScanner (dò cổng TCP giới hạn luồng)
│   ├── storage/          # StorageService (đọc/ghi CSV chuẩn UTF-8 bằng std::ifstream / std::ofstream)
│   └── ui/               # Giao diện bảng điều khiển FTXUI Dashboard
├── tests/                # Bộ kiểm thử đơn vị và giả lập trên GoogleTest / CTest
├── data/                 # Dữ liệu mẫu devices.csv phục vụ chạy thử tại chỗ
└── docs/                 # Sơ đồ kiến trúc và hồ sơ quyết định kỹ thuật (ADR)
```

## Tiến độ và tài liệu

| Cột mốc | Hạng mục thực hiện | Trạng thái |
|---|---|---|
| `G1` | Cấu hình `CMake` đa nền tảng, luồng `CI`/đóng gói trên 3 hệ điều hành, cấu hình VS Code, chốt header lớp dùng chung | Đang thực hiện |
| `G2` | Hiện thực độc lập `DeviceManager`, `PingMonitor` / `TcpPortMonitor` thật, `LANScanner` và khung màn hình `FTXUI` | Kế hoạch |
| `G3` | Ghép chu kỳ điều phối đầu-cuối, chống lặp cảnh báo, lưu trữ `CSV` chuẩn `UTF-8` và tính thống kê | Kế hoạch |
| `G4` | Kiểm chứng ma trận kiểm thử đa hệ điều hành, đóng gói bản phát hành và nhánh `LANMON_ENABLE_UDP` phòng lab | Kế hoạch |

Tài liệu [docs/architecture.md](./docs/architecture.md) mô tả chi tiết sơ đồ lớp cùng luồng dữ liệu giữa năm nhánh chức năng, còn [ADR-0001](./docs/adr/0001-architecture-and-conventions.md) lưu lại lý do chọn thư viện và cơ chế tách luồng. Hướng dẫn cài đặt công cụ, quy chuẩn mã nguồn và cách mở `pull request` nằm trong [CONTRIBUTING.md](./CONTRIBUTING.md); lịch sử thay đổi qua từng mốc được ghi tại [CHANGELOG.md](./CHANGELOG.md).

## Thành viên nhóm và đóng góp

Mỗi thành viên phụ trách một nhánh chức năng độc lập và tự cập nhật thông tin cá nhân vào bảng dưới đây qua `pull request` đầu tiên:

| Vai trò | Họ và tên | Mã sinh viên | Tài khoản GitHub | Phân hệ phụ trách |
|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `Core / Build / Tích hợp` (`CMakeLists.txt`, `src/main.cpp`, `AppState`, `AppController`) |
| `TV2` | `<Họ và tên>` | `<Mã SV>` | `<@github>` | `Quản lý thiết bị & Kiểm tra IP` (`NetworkDevice`, `DeviceManager`, `tests/device_cases.cpp`) |
| `TV3` | `<Họ và tên>` | `<Mã SV>` | `<@github>` | `Ping, TCP & Đa hình OOP` (`NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) |
| `TV4` | `<Họ và tên>` | `<Mã SV>` | `<@github>` | `Quét mạng LAN & Cảnh báo` (`LANScanner`, `PortScanner`, `AlertManager`, `tests/scan_alert_cases.cpp`) |
| `TV5` | `<Họ và tên>` | `<Mã SV>` | `<@github>` | `Giao diện FTXUI, Lưu trữ CSV & Thống kê` (`Dashboard`, `StorageService`, `StatisticsManager`) |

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

Nhóm phát triển làm việc trên các nhánh tính năng ngắn hạn và gộp code qua `pull request` sau khi vượt qua kiểm tra `clang-format`, `clang-tidy` cùng `CTest` trên cả ba hệ điều hành; xem chi tiết tại [CONTRIBUTING.md](./CONTRIBUTING.md). Dự án phát hành theo giấy phép [GNU General Public License v3.0](./LICENSE).

---

<a id="english"></a>

<div align="center">

[↑ Tiếng Việt](#top) · **English** · [Overview](#overview) · [Quickstart](#quickstart) · [Probe semantics](#probe-semantics-and-controls) · [Architecture](#architecture) · [Status & docs](#status-and-documentation)

</div>

**Network Monitor** (`netmonitor`) is a cross-platform `C++17` terminal application that discovers active hosts on your local IPv4 subnet, measures native ICMP latency, and checks selected TCP ports. It uses [FTXUI](https://github.com/ArthurSonzogni/FTXUI) for the terminal interface and [Boost.Asio](https://www.boost.org/doc/libs/release/doc/html/boost_asio.html) for socket operations, builds to a single native binary, stores history in UTF-8 CSV files, and runs without Python, Node.js, or shell-script wrappers.

## Overview

<table>
<tr>
<td width="50%" valign="top">

`01` **Live subnet discovery and unprivileged ICMP**

`LANScanner` sweeps your authorized local subnet (such as `192.168.1.0/24`) through unprivileged OS calls: Win32 `IcmpSendEcho` on Windows and `IPPROTO_ICMP` datagram sockets on macOS and Linux, with bounded worker threads and sub-second timeouts.

</td>
<td width="50%" valign="top">

`02` **Independent TCP port checks**

`TcpPortMonitor` runs timed `Boost.Asio` TCP handshakes separately from ICMP echo replies. A server that drops Ping packets at a firewall while accepting connections on `:22` or `:443` stays online instead of raising a false outage alert.

</td>
</tr>
<tr>
<td width="50%" valign="top">

`03` **Pre-dispatch allowlists and deduplicated alerts**

`DeviceManager` checks every IPv4 address, CIDR block, and port list against your local allowlist before any socket opens. Consecutive failures combine into one `offline-like` alert until recovery, and mean RTT excludes `N/A` timeouts from the sample count.

</td>
<td width="50%" valign="top">

`04` **Non-blocking TUI and plain UTF-8 CSV files**

Worker threads publish synchronized snapshots to `AppState` so the `FTXUI` render loop stays responsive when hosts time out. Device records, probe samples, and alert transitions are written to UTF-8 CSV files with ISO 8601 UTC timestamps.

</td>
</tr>
</table>

### Why Network Monitor

| Capability | Ad-hoc `ping` scripts | `nmap` | Prometheus + Blackbox | **Network Monitor (`netmonitor`)** |
|---|---|---|---|---|
| Live terminal dashboard | No | No (single pass) | Web UI + external TSDB | **Yes (`FTXUI` TUI)** |
| Local `/24` host discovery | Slow sequential loop | Yes | Needs external discovery | **Yes (bounded concurrent)** |
| Separate Ping and TCP verdicts | ICMP only | Yes | Separate scrape jobs | **Yes (per-host row)** |
| Pre-dispatch subnet allowlist | Manual | Optional flags | Config file | **Checked before socket open** |
| Runtime footprint | Shell + OS tools | Native binary | Multi-daemon stack | **Single `C++17` binary + CSV** |

### When to use something else

`Network Monitor` (`netmonitor`) fits continuous checks across a known set of hosts and ports on a lab or office subnet. For wide network reconnaissance or OS fingerprinting, use `nmap`. For packet capture and protocol inspection, use `tcpdump` or Wireshark. For multi-cluster retention and on-call paging, use Prometheus Blackbox Exporter.

## Quickstart

Building from source requires a `C++17` compiler (`GCC 11+`, `Clang 14+`, or `MSVC 2022`), `CMake 3.21+`, `Ninja` (or Visual Studio 2022 MSBuild on Windows), and `Boost` (`Boost.Asio`).

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Install toolchain packages (Windows, macOS, Ubuntu)</b></summary>

<br>

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools Kitware.CMake Ninja-build.Ninja LLVM.LLVM
```

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja boost llvm
```

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libboost-system-dev clang-format clang-tidy
```

</details>

### Linux and macOS

```bash
# Configure, build, and run the GoogleTest suite (UDP disabled by default)
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

# Run with AddressSanitizer and UndefinedBehaviorSanitizer
cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

### Windows (PowerShell / Visual Studio 2022)

```powershell
cmake --preset msvc
cmake --build --preset msvc-debug
ctest --preset msvc-debug
```

In VS Code, open the project folder, install the recommended extensions from `.vscode/extensions.json`, pick a CMake preset in the status bar, and press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> on macOS) to build. Pass `-DLANMON_ENABLE_UDP=ON` at configure time to enable the optional lab UDP probe module after core verification.

## Probe semantics and controls

> [!IMPORTANT]
> Only scan subnets and ports on networks you own or have explicit permission to test. `DeviceManager`, `LANScanner`, and `PortScanner` reject targets outside the configured local-network allowlist before allocating sockets.

### Protocol states

| Protocol | Reply received | No reply / rejection | Interpretation rule |
|---|---|---|---|
| `ICMP` *(native OS Ping)* | `Responding` (live RTT ms) | `NoReply` / `Timeout` / `Error` | `NoReply` does not prove a host is offline; `offline-like` alerts require consecutive failures. |
| `TCP` *(Boost.Asio socket)* | `Responding` (port open) | `Refused` / `Timeout` / `Error` | Separates active `RST` (`Refused`) from silent drop (`Timeout`), independent of Ping. |
| `UDP` *(optional, default `OFF`)* | `Responding` (valid echo reply) | `Unknown` / `Error` | Silent UDP timeout always maps to `Unknown`, never `Closed`. |

### Keyboard controls

| Key | Action |
|---|---|
| <kbd>D</kbd> | Sweep the allowlisted local subnet (for example `192.168.1.0/24`) to discover active LAN hosts |
| <kbd>S</kbd> | Run a bounded Ping + TCP check cycle across configured devices |
| <kbd>C</kbd> | Cancel the active scan or discovery cycle and reclaim sockets |
| <kbd>R</kbd> | Refresh panels from the latest `AppState` snapshot |
| <kbd>A</kbd> | Add, edit, or toggle an allowlisted `NetworkDevice` |
| <kbd>H</kbd> | Inspect or export UTF-8 CSV records (`devices.csv`, `probes.csv`, `events.csv`) |
| <kbd>j</kbd> / <kbd>k</kbd> | Move the row highlight up or down in the host table |
| <kbd>Q</kbd> | Cancel pending I/O and exit cleanly |

## Architecture

Domain models, monitors, scanners, and storage services are `C++17` classes with `private` or `protected` state and polymorphic dispatch through `NetworkMonitor` (no public `struct` records). `SimulationMonitor` runs only inside `ctest` suites; the application itself sends live network probes.

- `include/` and `src/core/` hold `AppState`, `AppController` (`Idle` / `Running` / `Publishing` / `Cancelled` / `Error` cycle guard), `AlertManager`, and `StatisticsManager`.
- `src/devices/` holds `NetworkDevice` and `DeviceManager` for CRUD operations, IPv4/CIDR validation, duplicate rejection, and allowlist checks.
- `src/monitoring/` holds the abstract `NetworkMonitor` base class along with `PingMonitor`, `TcpPortMonitor`, optional `UdpPortMonitor`, and test-only `SimulationMonitor`.
- `src/scanning/` holds `LANScanner` and `PortScanner` with concurrency caps, per-probe deadlines, and cancellation.
- `src/ui/` and `src/storage/` hold the `FTXUI` `Dashboard` and `StorageService` (`std::ifstream` / `std::ofstream` UTF-8 CSV persistence).

## Status and documentation

| Milestone | Scope | State |
|---|---|---|
| `G1` | Cross-platform presets, 3-OS CI/Release pipelines, VS Code config, shared class headers | In progress |
| `G2` | Independent `DeviceManager`, native `PingMonitor` / `TcpPortMonitor`, `LANScanner`, `FTXUI` layout | Planned |
| `G3` | End-to-end controller cycle, deduplicated alerts, UTF-8 CSV persistence, statistics | Planned |
| `G4` | Multi-OS test matrix verification, release packaging, optional `LANMON_ENABLE_UDP` lab probe | Planned |

[docs/architecture.md](./docs/architecture.md) covers module boundaries, data flow, and UML class diagrams, while [ADR-0001](./docs/adr/0001-architecture-and-conventions.md) records the core stack, threading, and probe-status decisions. Local toolchain setup, coding standards, and pull request checks live in [CONTRIBUTING.md](./CONTRIBUTING.md), and milestone changes are tracked in [CHANGELOG.md](./CHANGELOG.md).

## Team and contributing

Each team member owns a dedicated module boundary and records their name, student ID, and GitHub handle in the table below through their first pull request:

| Role | Full name | Student ID | GitHub | Module ownership |
|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `Core / Build / Integration` (`CMakeLists.txt`, `src/main.cpp`, `AppState`, `AppController`) |
| `TV2` | `<Full name>` | `<Student ID>` | `<@github>` | `Device Manager & Validation` (`NetworkDevice`, `DeviceManager`, `tests/device_cases.cpp`) |
| `TV3` | `<Full name>` | `<Student ID>` | `<@github>` | `Ping, TCP & OOP Polymorphism` (`NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) |
| `TV4` | `<Full name>` | `<Student ID>` | `<@github>` | `LAN / Port Orchestration & Alerts` (`LANScanner`, `PortScanner`, `AlertManager`, `tests/scan_alert_cases.cpp`) |
| `TV5` | `<Full name>` | `<Student ID>` | `<@github>` | `FTXUI Dashboard, CSV Storage & Stats` (`Dashboard`, `StorageService`, `StatisticsManager`) |

Work happens on short-lived feature branches merged through pull requests after `clang-format`, `clang-tidy`, and 3-OS `CTest` checks pass; see [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. Network Monitor is licensed under the [GNU General Public License v3.0](./LICENSE).
