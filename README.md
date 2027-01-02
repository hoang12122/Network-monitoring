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

**Eye Horus 2.0** là phiên bản tiếp theo của **Network Monitor** (`netmonitor`), ứng dụng terminal viết bằng C++17 để giám sát mạng LAN. Chương trình quét các máy đang bật trong dải mạng local, đo độ trễ ICMP Ping, kiểm tra cổng TCP theo chu kỳ tự động, cảnh báo khi mất kết nối và lưu lịch sử dài hạn vào SQLite. Giao diện dựng bằng [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (tự tải qua `CMake`), gọi trực tiếp socket của hệ điều hành và lưu dữ liệu CSV chuẩn UTF-8.

<p align="center">
  <img alt="Giao diện Network Monitor" src="./assets/tui-preview.svg" width="100%">
</p>

## Chức năng chính

| # | Chức năng | Các lớp (`class`) | Chi tiết kỹ thuật C++17 |
|---|---|---|---|
| `1` | Quản lý thiết bị (Thêm, Sửa, Xóa, Tìm kiếm) | `NetworkDevice`, `DeviceManager` | Đóng gói `private`, kiểm tra chuỗi IPv4, `std::vector`, `std::find_if`, `erase` |
| `2` | Đo `ICMP Ping` và kiểm tra cổng `TCP` | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Kế thừa lớp trừu tượng `NetworkMonitor`, đa hình qua `virtual check()`, socket hệ điều hành |
| `3` | Quét các máy đang mở trong dải `/24` nội bộ | `LANScanner`, `PortScanner` | Chạy song song bằng `<thread>` và `<atomic>`, đặt giới hạn thời gian chờ và dừng lượt quét |
| `4` | Cảnh báo mất kết nối và ghi nhận khôi phục | `AlertRecord`, `AlertManager` | Báo lỗi khi mất phản hồi liên tiếp, `std::remove_if` dọn theo IP, trạng thái `Resolved` |
| `5` | Thống kê số lượng và độ trễ trung bình | `StatisticsManager` | Đếm máy `Online` / `Offline`, tính tỷ lệ phản hồi và `Mean RTT` (bỏ qua mẫu `N/A`) |
| `6` | Đọc và xuất lịch sử `CSV` | `StorageService` | Lưu `devices.csv`, `probes.csv`, `events.csv` (`UTF-8`) bằng `std::ifstream` và `std::ofstream` |
| `7` | Giao diện bảng điều khiển trên terminal | `Dashboard`, `AppController`, `AppState` | Hiển thị bằng `FTXUI`, điều khiển qua phím tắt, đồng bộ dữ liệu bằng `std::mutex` |
| `8` | Giám sát tự động 5/15/30/60 giây, sáu mức sức khỏe thiết bị | `MonitoringScheduler`, `HealthEvaluator` | Luồng nền với `std::condition_variable`, RTT trung bình/P95, jitter, tỷ lệ mất gói |
| `9` | Nhật ký dài hạn và SLI từng dịch vụ TCP | `OperationsJournal` | SQLite, giao dịch `BEGIN IMMEDIATE`, giữ dữ liệu 90 ngày |
| `10` | Chẩn đoán mạng, gói tin, SNMP, Wi-Fi, MAC | `NetworkEnvironment`, `PcapInspector`, `SnmpDecoder`, `WifiTelemetry`, `MacResolver` | CIDR, định tuyến, DNS, traceroute, đọc PCAP, bộ đếm RX/TX |

## Tải về và chạy ngay

Vào [trang phát hành](https://github.com/hoang12122/Network-monitoring/releases) và chọn một file, không cần build hay cài thêm thư viện:

- **Windows 10/11:** bộ cài `…-windows-x64-setup.exe`, hoặc `…-windows-x64.zip` (giải nén rồi mở `eye-horus.cmd`).
- **Linux:** `.deb` (Ubuntu, Debian, Kali), `.rpm` (Fedora, RHEL) rồi gõ `eye-horus`; hoặc `.tar.gz` rồi chạy `./eye-horus.sh`.

Eye Horus mở giao diện đồ họa trong cửa sổ riêng (hoặc trình duyệt với `--browser`), và có thể chia sẻ cho người được mời xem qua Cloudflare. Hướng dẫn: [docs/GUI_VI.md](docs/GUI_VI.md).

Mỗi tính năng giám sát xuất được báo cáo riêng, hoặc gộp thành một báo cáo, dạng PDF, HTML, JSON, CSV: nút **Xuất báo cáo** trên từng trang hoặc lệnh `eye_horus --report`. Hướng dẫn: [docs/REPORTS_VI.md](docs/REPORTS_VI.md).

<img alt="Giao diện đồ họa: lưu lượng trực tiếp, độ trễ và tình trạng thiết bị" src="./assets/gui-overview.png" width="100%">

## Cài đặt và chạy thử

Máy chỉ cần `Git`, trình biên dịch `C++17` (`GCC 11+`, `Clang 14+` hoặc `MSVC`),
`CMake 3.21+` và `Ninja` (hoặc Visual Studio trên Windows). `CMake` tự tải `FTXUI` và `GoogleTest` qua mạng ở bước cấu hình.

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Lệnh cài công cụ biên dịch (Windows, macOS, Ubuntu)</b></summary>

<br>

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools
winget install Kitware.CMake
winget install Ninja-build.Ninja
winget install LLVM.LLVM
```
*(Nếu dùng `Microsoft.VisualStudio.2022.BuildTools`, cần chọn thêm gói công cụ `Desktop development with C++` trong Visual Studio Installer.)*

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```
*(Trên macOS, Homebrew `llvm` không tự thêm vào `PATH`, nên cần thêm `/opt/homebrew/opt/llvm/bin` hoặc `/usr/local/opt/llvm/bin` nếu chạy `clang-format`.)*

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

</details>

### Bản đầy đủ Eye Horus (khuyên dùng)

Ngoài các công cụ ở trên, bản đầy đủ cần SDK `SQLite 3.38+` và `OpenSSL 3.0+`:

```bash
# Ubuntu / Debian (thêm libpcap-dev nếu muốn bắt gói tin)
sudo apt-get install -y ninja-build libsqlite3-dev libssl-dev
# macOS
brew install ninja sqlite openssl@3

cmake --preset unix-full      # macOS: thêm -DCMAKE_PREFIX_PATH="$(brew --prefix sqlite);$(brew --prefix openssl@3)"
cmake --build --preset unix-full
ctest --preset unix-full
./build/unix-full/eye_horus --gui         # graphical interface
./build/unix-full/eye_horus --dashboard   # inside the terminal
```

Trên Windows, cài SDK bằng [vcpkg](https://github.com/microsoft/vcpkg) rồi chạy `BUILD_WINDOWS.cmd`. Hướng dẫn từng bước nằm trong [START_HERE.md](./START_HERE.md).

Các preset `debug` và `msvc` dưới đây vẫn chạy được khi máy không có hai SDK này; khi đó nhật ký SQLite và xác thực SNMP bị tắt.

### Linux, macOS (hoặc Windows với Ninja)

*(Trên Windows dùng preset `debug`, mở từ Developer PowerShell for VS để `cl.exe` có sẵn trong `PATH`.)*

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --no-tests=error
./build/debug/netmonitor --help   # hoặc .\build\debug\netmonitor.exe --help trên Windows
```

### Windows (PowerShell / Visual Studio)

Preset `msvc` tự nhận diện bản Visual Studio x64 đang cài trên máy (không ép riêng Visual Studio 2022). Bản `msvc-release` liên kết CRT tĩnh (`/MT`), nên tệp `netmonitor.exe` chỉ dùng các DLL có sẵn của Windows (`WS2_32.dll`, `IPHLPAPI.DLL`, `KERNEL32.dll`) mà không cần cài thêm Visual C++ Redistributable.

```powershell
cmake --preset msvc -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset msvc-debug
ctest --preset msvc-debug --no-tests=error
.\build\msvc\Debug\netmonitor.exe --help

# Bản Release liên kết CRT tĩnh (/MT)
cmake --build --preset msvc-release
ctest --preset msvc-release --no-tests=error
.\build\msvc\Release\netmonitor.exe --smoke
```

Các cờ dòng lệnh hỗ trợ: `-h`/`--help`, `-v`/`--version`, `--data-dir <đường-dẫn>`, `--smoke`.
- Chạy bình thường (`netmonitor` / `netmonitor.exe`): tự tìm tệp `data/devices.csv` từ thư mục hiện tại hoặc thư mục cha của tệp thực thi. Tệp này mặc định có 3 thiết bị mẫu (`127.0.0.1`, `1.1.1.1` và `8.8.8.8`) để chạy `PingMonitor` và `TcpPortMonitor` bằng socket thật.
- `--smoke`: chạy kiểm tra không tương tác qua `SimulationMonitor` để kiểm thử nhanh chu kỳ đo và cảnh báo.
- Quyền ICMP theo hệ điều hành: Windows dùng `IcmpSendEcho` và không cần quyền Administrator. Linux và macOS thử `SOCK_RAW` trước rồi tự chuyển sang `SOCK_DGRAM` (`IPPROTO_ICMP`) khi gặp lỗi quyền `EPERM`/`EACCES`. Trên Linux, nếu cấu hình `ping_group_range` chặn `SOCK_DGRAM`, cấp quyền bằng `sudo setcap cap_net_raw+ep ./build/debug/netmonitor`.

Các phân hệ miền, đo mạng, quét LAN, cảnh báo và lưu trữ đã hoàn thiện với 66 ca kiểm thử GoogleTest (`device_cases.cpp`: 11, `monitor_cases.cpp`: 17, `scan_alert_cases.cpp`: 7, `storage_stats_cases.cpp`: 20, `mac_cases.cpp`: 3, `wifi_cases.cpp`: 3, `rf_register_cases.cpp`: 5). Cùng các ca CTest cho lõi, SNMP, ICMP và SQLite, bản đầy đủ trên Linux có 205 ca. Phần giao diện `Dashboard` và khởi chạy CLI được kiểm tra qua `netmonitor --smoke`, cùng 1 ca dọn cảnh báo tích hợp trong `scan_alert_cases.cpp`.
Nếu dùng **VS Code**, mở thư mục dự án, cài tiện ích trong `.vscode/extensions.json`, chạy tác vụ `CMake: Configure` trước rồi nhấn <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> trên macOS) để chạy `CMake: Build (Debug)`.

### Phím tắt (giao diện terminal)

| Phím | Tác dụng |
|---|---|
| `Space` / `P` | Bật, tắt giám sát tự động / đổi chu kỳ 5, 15, 30, 60 giây |
| `D` / `N` | Mở màn hình mạng; chọn card rồi nhấn `D` để quét dải mạng đó (tối đa 1024 máy) |
| `W` / `F` | Thông số Wi-Fi của máy / màn hình chẩn đoán RF |
| `O` | Trợ lý công cụ bảo mật: gợi ý theo cổng đang mở, danh sách công cụ đã cài, các bước điều tra |
| `S` | Chạy lượt kiểm tra `Ping` và cổng `TCP` trên danh sách thiết bị |
| `C` | Dừng lượt quét đang chạy |
| `R` | Làm mới màn hình từ `AppState` |
| `Enter` | Mở hộp thoại chi tiết thiết bị đang chọn (`E` sửa, `T` bật/tắt, `M` tra MAC, `J` xem SLI, `Esc` đóng) |
| `A` | Thêm, sửa, xóa hoặc tìm thiết bị `NetworkDevice` |
| `H` | Lưu hoặc đọc `CSV` (`devices.csv`, `probes.csv`, `events.csv`) |
| `L` | Chuyển đổi ngôn ngữ giao diện giữa tiếng Anh và tiếng Việt không dấu (`[L] Tieng Viet` / `[L] English`) |
| `j` / `k`, `↓` / `↑` | Di chuyển dòng đang chọn trong bảng |
| `Esc` | Đóng hộp thoại hiện tại (`Enter`, `A` hoặc `H`) |
| `Q` | Thoát chương trình |

### Chẩn đoán MAC, Wi-Fi và RF (C++17)

- `Enter` rồi `M`: tra cứu MAC thiết bị cùng Layer 2 qua ARP/Neighbor.
- **Phạm vi được phép quét và nhật ký ai quét gì, khi nào** (phải khai báo trước lần quét đầu tiên): xem [docs/AUTHORIZATION_VI.md](docs/AUTHORIZATION_VI.md).
- **Ứng cứu ransomware (LockBit…)**: quy trình cô lập, thu chứng cứ, xác định dòng mã độc, xử lý; và truy vết trong mạng nội bộ từ một máy sạch: xem [docs/RANSOMWARE_VI.md](docs/RANSOMWARE_VI.md).
- **Trợ lý công cụ bảo mật** cho Kali và các bản Linux khác: xem [docs/TOOL_ASSISTANT_VI.md](docs/TOOL_ASSISTANT_VI.md).
- **Kiến trúc và quy trình chung: thu thập, phát hiện, đánh giá, điều tra, trợ lý**: xem [docs/SYSTEM_DESIGN_VI.md](docs/SYSTEM_DESIGN_VI.md).
- **Liên kết với Zabbix, Prometheus, Checkmk, OpManager, Wazuh, Elastic và OASM, kèm SIEM nhỏ**: xem [docs/INTEGRATIONS_VI.md](docs/INTEGRATIONS_VI.md).
- **Học nền, giảm báo động giả**: xem [docs/BASELINE_VI.md](docs/BASELINE_VI.md).
- **Dùng với thiết bị thật** (quét Wi-Fi, bắt gói trong lab, sơ đồ dây vật lý): xem [docs/FIELD_GUIDE_VI.md](docs/FIELD_GUIDE_VI.md), bắt đầu bằng `eye_horus --field doctor`.
- **Chạy như dịch vụ (production)**: gói cài, systemd, quyền tối thiểu, sao lưu, nâng cấp, xem [docs/PRODUCTION_VI.md](docs/PRODUCTION_VI.md).
- **Nghiệm thu bản Stable** trên máy Kali và thiết bị thật: xem [docs/ACCEPTANCE_VI.md](docs/ACCEPTANCE_VI.md).
- `W`: thông số Wi-Fi của máy local. `F`: mở màn hình RF Diagnostics (Hardware / Wi-Fi).
- Trong màn hình RF: `1/2` đổi tab, `j/k` chọn card, `←/→` đổi trang register,
  `R` làm mới, `G` đọc thanh ghi PHY được hỗ trợ, `I` nhập snapshot,
  `X` bỏ snapshot, `Esc/F` quay lại.
- CLI: `--mac <IPv4>`, `--wifi`, `--rf`, `--rf-snapshot <path>`.
- Thư viện `RFRegisterReader` có cơ chế đăng ký backend theo chipset và driver.
  Backend thử nghiệm Linux ath9k (AR9280 PCIe) đọc báo cáo PHY qua driver;
  chưa xác minh trên card thật và không đọc thanh ghi RF analog. Snapshot nhập
  không phải dữ liệu live. Không suy diễn MAC thiết bị ở VLAN khác.
- Không cần Python runtime. Chi tiết: [Native diagnostics](./docs/NATIVE_WIFI_CXX17_VI.md).

### Network Monitor v2.0 — giám sát liên tục

- Space: bật/tạm dừng tự động kiểm tra các thiết bị đã bật; P: đổi chu kỳ 5/15/30/60 giây (mặc định 15 giây). D/N mở cấu hình mạng; chọn phạm vi local rồi D để quét. C dừng và tắt tự động.
- Dashboard hiển thị sáu trạng thái sức khỏe theo chu kỳ quan sát gần nhất; Enter hiển thị ICMP loss, RTT trung bình/P95, jitter, thời điểm kiểm tra và trạng thái TCP từng cổng đã cấu hình.
- Chỉ kết luận Unreachable sau ba chu kỳ đầy đủ không phản hồi; lỗi phép đo không phải bằng chứng mất kết nối. Dữ liệu lịch sử có thể cũ, kiểm tra thời điểm Last check.
- Chế độ `NETMON_NATIVE_CHECKS_ONLY=ON` kiểm thử lõi và TCP loopback thực không cần FTXUI hay GoogleTest. Chi tiết tại [docs/MONITORING_V2_VI.md](./docs/MONITORING_V2_VI.md).

### Network operations RC2 / RC3

- N/D: IP, CIDR, DNS, route và lựa chọn subnet local. Không tự quét khi khởi động.
- J trong chi tiết thiết bị: SLI TCP và cảnh báo dịch vụ từ SQLite (nếu có).
- CLI: `--network-info`, `--route <IPv4>`, `--discover <CIDR>`,
  `--capture-interfaces`, `--capture <name>`, `--history <IP:port>`.
- Capture chỉ thống kê header trên interface được chọn, không lưu payload, không promiscuous.
- RC3: `--inspect-pcap <file>` phân tích từng frame L2–L7 (metadata, không lưu payload), `--dns-check <IPv4:name>`, `--trace <IPv4>`, `--topology-import <file>`, `--traffic-sample`, `--traffic-watch`, `--traffic-history <interface>`; `--counter-interfaces`, `--counter-sample <name>`, `--counter-watch <name>` đọc bộ đếm RX/TX của hệ điều hành.
- LLDP/CDP là quan sát thụ động không xác minh danh tính; SNMP là nhập dữ liệu từ công cụ quản trị, chưa polling SNMPv3 trực tiếp. Xem [RC3](./docs/NETWORK_OPERATIONS_RC3_VI.md).
- RC4: phân tích SNMPv1/v2c/v3-USM metadata, Trap 0xA4 và xác thực HMAC-SHA-96 tùy chọn cho phiên quản trị được cấp quyền. Bổ sung traceroute ICMP datagram thử nghiệm macOS; chưa xác minh Windows/macOS. Xem [RC4](./docs/NETWORK_OPERATIONS_RC4_VI.md).
- SLO 99,9% là mục tiêu đo, không phải cam kết uptime. Xem [docs/NETWORK_OPERATIONS_RC2_VI.md](./docs/NETWORK_OPERATIONS_RC2_VI.md).

## Cấu trúc mã nguồn

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/architecture-light.svg">
  <img alt="Sơ đồ cấu trúc Network Monitor" src="./assets/architecture-dark.svg" width="100%">
</picture>

Tất cả đối tượng dữ liệu, bộ kiểm tra mạng, bộ quét và phần đọc/ghi CSV đều viết bằng `class` trong C++17 (thuộc tính `private` hoặc `protected`, không dùng `struct`). Các bộ kiểm tra `PingMonitor`, `TcpPortMonitor` và `SimulationMonitor` kế thừa lớp trừu tượng `NetworkMonitor`. Khi chạy `ctest`, chương trình dùng `SimulationMonitor` để kiểm thử tự động. Khi chạy thực tế, chương trình gọi socket của hệ điều hành.

```text
.
├── CMakePresets.json     # Thiết lập build và test cho Ninja, MSVC
├── include/              # Tệp header (.h) dùng chung
├── src/
│   ├── core/             # Điều phối, trạng thái, cảnh báo, thống kê
│   ├── devices/          # NetworkDevice và DeviceManager
│   ├── monitoring/       # NetworkMonitor, Ping, TCP và SimulationMonitor
│   ├── scanning/         # LANScanner (/24) và PortScanner (TCP)
│   ├── storage/          # StorageService đọc, ghi CSV
│   └── ui/               # Giao diện terminal FTXUI
├── tests/                # 66 ca GoogleTest và các ca CTest cho lõi, SNMP, SQLite
├── data/                 # Dữ liệu mẫu (3 thiết bị)
└── docs/                 # Sơ đồ lớp, ADR và nhật ký phát triển
```

Xem thêm sơ đồ lớp tại [docs/architecture.md](./docs/architecture.md), quyết định kỹ thuật tại [ADR-0001](./docs/adr/0001-architecture-and-conventions.md), nhật ký phát triển tại [docs/dev-diary.md](./docs/dev-diary.md), nhật ký thay đổi tại [CHANGELOG.md](./CHANGELOG.md) và quy định làm việc chung tại [CONTRIBUTING.md](./CONTRIBUTING.md).

## Thành viên nhóm

Dự án do **Nhóm 2** thực hiện (6 thành viên theo danh sách lớp: 5 thành viên tham gia phát triển `TV1`–`TV5`, 1 thành viên không liên hệ được). Mỗi thành viên `TV1`–`TV5` phụ trách code một phân hệ riêng và viết bài kiểm thử (`unit test`) cho phân hệ của thành viên khác:

| Mã | Họ và tên | Mã SV | GitHub | Phân hệ code (`src/`) | Kiểm thử chéo (`tests/`) | Công việc chung / Ghi chú |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `device_cases.cpp`, `scan_alert_cases.cpp` *(tích hợp PR #26)* | Chia việc, duyệt pull request, phụ trách demo |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(PR #25)* | Quản lý repo GitHub, chạy thử trên Windows/macOS |
| `TV3` | Lê Văn Đức | `K26DTCN261` | [`@LeVanDuc68`](https://github.com/LeVanDuc68) | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` *(phân công gốc; làm ở PR #26)* | Chạy thử `Ping` và kiểm tra cổng `TCP` thực tế trên LAN |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | [`@ntha152300`](https://github.com/ntha152300) | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` *(19 ca PR #23, ca 20 ở PR #26)* | Chạy thử các ca lỗi (nhập sai IP, rút mạng, máy tắt) |
| `TV5` | Trần Quốc Đăng | `K25DTVT063` | [`@mi2-dangtq`](https://github.com/mi2-dangtq) | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` *(phân công gốc; làm ở PR #26)* | Tạo dữ liệu mẫu `data/devices.csv`, tổng hợp báo cáo & slide |
| Chưa phân | Ngô Viết Hoài | `K26DTCN262` | Không có | *Chưa phân công* | *Chưa phân công* | Chưa liên hệ được từ đầu học phần |

> **Ghi chú tích hợp:** `TV2` tự viết và gộp `tests/monitor_cases.cpp` (PR #25), còn `TV4` viết 19 ca trong `tests/storage_stats_cases.cpp` ở PR #23 (do `TV1` gộp). Phần hoàn thiện `tests/device_cases.cpp`, `tests/scan_alert_cases.cpp`, ca thứ 20 của `storage_stats_cases.cpp` và sửa lỗi tích hợp nằm ở PR #26 (`TV1`).

<details>
<summary><b>Hướng dẫn tạo nhánh, commit và gộp nhánh (TV1 đến TV5)</b></summary>

<br>

**1. Tạo nhánh làm việc và đẩy code / bài kiểm thử (`TV1` đến `TV5`)**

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
# Chạy clang-format, chạy bước Python cấm struct trong .github/workflows/ci.yml, rồi build và ctest
git add <các-tệp-đã-sửa>
git commit -m "<thông-điệp-commit-theo-bảng-trên>"
git push -u origin <tên-nhánh-theo-bảng-trên>
```

**2. Mở pull request về nhánh `main`**

Mở pull request trên GitHub về nhánh `main`, chờ GitHub Actions chạy xong và gộp bằng tùy chọn `Create a merge commit` để giữ nguyên lịch sử đóng góp của từng người.

</details>

Dự án phát hành theo giấy phép [GNU General Public License v3.0](./LICENSE).

---

<a id="english"></a>

<div align="center">

[↑ Tiếng Việt](#top) · **English** · [Features](#features) · [Build & Run](#build-and-run) · [Structure](#project-structure) · [Team](#team) · [Dev Diary](./docs/dev-diary.md)

</div>

**Eye Horus 2.0** is the next version of **Network Monitor** (`netmonitor`), a `C++17` terminal application for monitoring a local IPv4 network.
It discovers active hosts, measures ICMP latency, checks TCP ports on a schedule, raises alerts, and keeps long-term history in SQLite.
It uses [FTXUI](https://github.com/ArthurSonzogni/FTXUI) (fetched by CMake), native OS sockets, and UTF-8 CSV files.

## Features

| # | Feature | Classes (`class`) | C++17 details |
|---|---|---|---|
| `1` | Device management (Add, Edit, Remove, Search) | `NetworkDevice`, `DeviceManager` | `private` fields, IPv4 validation, `std::vector`, `std::find_if`, `erase` |
| `2` | `ICMP Ping` and `TCP` port checks | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | Abstract `NetworkMonitor` base class, `virtual check()` polymorphism, native OS sockets |
| `3` | Local `/24` subnet scan | `LANScanner`, `PortScanner` | Worker pool with `<thread>` and `<atomic>`, timeouts, and cancellation |
| `4` | Offline alerts and recovery logs | `AlertRecord`, `AlertManager` | Consecutive failure threshold, `std::remove_if` IP cleanup, and `Resolved` events |
| `5` | Summary counts and average latency | `StatisticsManager` | `Online` / `Offline` counts, response rate, and `Mean RTT` (ignoring `N/A` timeouts) |
| `6` | CSV import and export | `StorageService` | UTF-8 `devices.csv`, `probes.csv`, and `events.csv` via `std::ifstream` and `std::ofstream` |
| `7` | Terminal dashboard | `Dashboard`, `AppController`, `AppState` | `FTXUI` layout, keyboard shortcuts, and `std::mutex` state updates |
| `8` | Automatic monitoring every 5/15/30/60 s with six health states | `MonitoringScheduler`, `HealthEvaluator` | Background worker with `std::condition_variable`, mean/P95 RTT, jitter, loss |
| `9` | Long-term journal and per-service TCP SLI | `OperationsJournal` | SQLite, `BEGIN IMMEDIATE` transactions, 90-day retention |
| `10` | Network, packet, SNMP, Wi-Fi, and MAC diagnostics | `NetworkEnvironment`, `PcapInspector`, `SnmpDecoder`, `WifiTelemetry`, `MacResolver` | CIDR, routes, DNS, traceroute, PCAP reader, RX/TX counters |

## Download and run

Pick a file from the [releases page](https://github.com/hoang12122/Network-monitoring/releases); nothing else has to be installed. Windows: the `-setup.exe` installer, or the `.zip` and its `eye-horus.cmd`. Linux: `.deb` or `.rpm`, then `eye-horus`; or the `.tar.gz`, then `./eye-horus.sh`.

A graphical interface opens in a window of its own (or in the browser with `--browser`). It can be shown to invited people online through a Cloudflare Tunnel, view only. Details: [docs/GUI_VI.md](docs/GUI_VI.md) (Vietnamese).

Every monitoring feature has a report of its own, and one report joins them all, as PDF, HTML, JSON or CSV: **Export report** on each page, or `eye_horus --report`. Details: [docs/REPORTS_VI.md](docs/REPORTS_VI.md) (Vietnamese).

Everything goes through one workflow: collect, detect, assess, respond, advise. Alerts of all sources about one device become one case, judged by fixed evidence rules. Design: [docs/SYSTEM_DESIGN_VI.md](docs/SYSTEM_DESIGN_VI.md) (Vietnamese).

Scans, pentest plans and attack suggestions work only for targets declared in the authorised scope (`eye_horus --scope add <target> "<permission>"`); everything else is blocked. Who did what and when goes to a hash-chained audit log (`eye_horus --audit list`). Details: [docs/AUTHORIZATION_VI.md](docs/AUTHORIZATION_VI.md) (Vietnamese).

Ransomware trace: `eye_horus --ransom scan 192.168.1.0/24` looks for ransom notes and encrypted files on the shares of a private network. It only reads names; run it on a clean computer. `eye_horus --ransom plan <address>` guides the response: isolate, collect evidence, identify, respond. Details: [docs/RANSOMWARE_VI.md](docs/RANSOMWARE_VI.md) (Vietnamese).

It reads Zabbix, Prometheus, Checkmk, OpManager, Wazuh and Elastic Security and joins them with its own data and OASM into one asset inventory ranked by risk. It also has a small SIEM for syslog, and can export its own metrics to Prometheus. Details: [docs/INTEGRATIONS_VI.md](docs/INTEGRATIONS_VI.md) (Vietnamese).

## Build and run

Requires `Git`, a `C++17` compiler (`GCC 11+`, `Clang 14+`, or `MSVC`),
`CMake 3.21+`, and `Ninja` (or Visual Studio on Windows). CMake downloads `FTXUI` and `GoogleTest` over the network during configure.

```bash
git clone https://github.com/hoang12122/Network-monitoring.git
cd Network-monitoring
```

<details>
<summary><b>Install compiler and CMake tools (Windows, macOS, Ubuntu)</b></summary>

<br>

**Windows (PowerShell)**
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools
winget install Kitware.CMake
winget install Ninja-build.Ninja
winget install LLVM.LLVM
```
*(If using `Microsoft.VisualStudio.2022.BuildTools`, include the `Desktop development with C++` workload in Visual Studio Installer.)*

**macOS (Homebrew)**
```bash
xcode-select --install
brew install cmake ninja llvm
```
*(Homebrew `llvm` is keg-only on macOS, so add `/opt/homebrew/opt/llvm/bin` or `/usr/local/opt/llvm/bin` to `PATH` before running `clang-format`.)*

**Ubuntu / Debian**
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build clang-format clang-tidy
```

</details>

### Full Eye Horus build (recommended)

The full build also needs the `SQLite 3.38+` and `OpenSSL 3.0+` SDKs:

```bash
# Ubuntu / Debian (add libpcap-dev for packet capture)
sudo apt-get install -y ninja-build libsqlite3-dev libssl-dev
# macOS
brew install ninja sqlite openssl@3

cmake --preset unix-full      # macOS: add -DCMAKE_PREFIX_PATH="$(brew --prefix sqlite);$(brew --prefix openssl@3)"
cmake --build --preset unix-full
ctest --preset unix-full
./build/unix-full/eye_horus --gui         # graphical interface
./build/unix-full/eye_horus --dashboard   # inside the terminal
```

On Windows, install the SDKs with [vcpkg](https://github.com/microsoft/vcpkg) and run `BUILD_WINDOWS.cmd`; see [START_HERE.md](./START_HERE.md).

The `debug` and `msvc` presets below still build without those SDKs, with the SQLite journal and SNMP authentication disabled.

### Linux, macOS (or Windows with Ninja)

*(For the `debug` Ninja preset on Windows, run from Developer PowerShell for VS so `cl.exe` is on `PATH`.)*

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --no-tests=error
./build/debug/netmonitor --help   # or .\build\debug\netmonitor.exe --help on Windows
```

### Windows (PowerShell / Visual Studio)

The `msvc` preset auto-detects the installed Visual Studio x64 generator (no hardcoded Visual Studio 2022 requirement). The `msvc-release` build links the MSVC runtime statically (`/MT`), so `netmonitor.exe` runs on Windows using only built-in OS DLLs (`WS2_32.dll`, `IPHLPAPI.DLL`, `KERNEL32.dll`) without requiring the Visual C++ Redistributable.

```powershell
cmake --preset msvc -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset msvc-debug
ctest --preset msvc-debug --no-tests=error
.\build\msvc\Debug\netmonitor.exe --help

# Release build with static CRT (/MT)
cmake --build --preset msvc-release
ctest --preset msvc-release --no-tests=error
.\build\msvc\Release\netmonitor.exe --smoke
```

Supported CLI flags: `-h`/`--help`, `-v`/`--version`, `--data-dir <path>`, and `--smoke`.
- Normal launch (`netmonitor` / `netmonitor.exe`): searches the current directory and executable parent directories for `data/devices.csv` (3 sample devices: `127.0.0.1`, `1.1.1.1`, `8.8.8.8`), then runs live OS ICMP and TCP probes.
- `--smoke`: runs a fast non-interactive check using `SimulationMonitor`.
- OS ICMP permissions: Windows uses `IcmpSendEcho` (no Administrator privileges needed); Linux and macOS try `SOCK_RAW` first and automatically fall back to unprivileged `SOCK_DGRAM` (`IPPROTO_ICMP`) when `EPERM`/`EACCES` occurs (on Linux hosts where `ping_group_range` blocks `SOCK_DGRAM`, grant capability with `sudo setcap cap_net_raw+ep ./build/debug/netmonitor`).

Domain, probe, scanner, alert, and storage modules are covered by 66 GoogleTest cases (`device_cases.cpp`: 11, `monitor_cases.cpp`: 17, `scan_alert_cases.cpp`: 7, `storage_stats_cases.cpp`: 20, `mac_cases.cpp`: 3, `wifi_cases.cpp`: 3, `rf_register_cases.cpp`: 5); with the core, SNMP, ICMP, and SQLite checks, the full Linux build runs 205 CTest cases. `Dashboard` and CLI startup (`TV1`) are verified via `netmonitor --smoke` (and one cleanup integration test in `scan_alert_cases.cpp`).
In VS Code, open the project folder, install the recommended extensions from `.vscode/extensions.json`, run `CMake: Configure` first, then press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> (<kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> on macOS) to run `CMake: Build (Debug)`.

### Keyboard shortcuts

| Key | Action |
|---|---|
| <kbd>Space</kbd> / <kbd>P</kbd> | Toggle automatic monitoring / change the 5, 15, 30, 60 s interval |
| <kbd>D</kbd> / <kbd>N</kbd> | Open the network screen; pick an interface and press <kbd>D</kbd> to scan it (up to 1024 hosts) |
| <kbd>W</kbd> / <kbd>F</kbd> | Local Wi-Fi telemetry / RF diagnostics screen |
| <kbd>S</kbd> | Run a Ping and TCP check across configured devices |
| <kbd>C</kbd> | Stop the active scan |
| <kbd>R</kbd> | Refresh the view from `AppState` |
| <kbd>Enter</kbd> | Open Device Details modal for the selected row (`E` edit, `T` toggle, `M` MAC lookup, `J` SLI, `Esc` close) |
| <kbd>A</kbd> | Add, edit, remove, or search `NetworkDevice` entries |
| <kbd>H</kbd> | Save or load CSV files (`devices.csv`, `probes.csv`, `events.csv`) |
| <kbd>L</kbd> | Toggle dashboard UI language between English and plain ASCII Vietnamese (`[L] Tieng Viet` / `[L] English`) |
| <kbd>j</kbd> / <kbd>k</kbd>, <kbd>↓</kbd> / <kbd>↑</kbd> | Move the selection up or down |
| <kbd>Esc</kbd> | Close the active modal dialog (`Enter`, `A`, or `H`) |
| <kbd>Q</kbd> | Quit |

### Native MAC, Wi-Fi and RF diagnostics (C++17)

For real equipment (Wi-Fi survey, lab capture, physical link map) run
`eye_horus --field --help`. Use `Enter` then `M` for on-link MAC lookup, `W` for local Wi-Fi telemetry,
and `F` to open the full-screen RF diagnostics view. In that view, `1/2` switch
tabs, `j/k` select adapters, `Left/Right` page registers, `R` refreshes, `I`
imports a snapshot, `X` clears it and `Esc/F` returns. CLI modes: `--mac <IPv4>`, `--wifi`,
`--rf`, `--rf-snapshot <path>`. The RF library supports extensible backends
and imported vendor snapshots. Press `G` for experimental Linux ath9k PHY
register diagnostics on a matching local adapter; hardware validation is pending.
Analog RF registers are not supported.
See [native diagnostics](./docs/NATIVE_WIFI_CXX17_VI.md).

## Project structure

All data models, monitors, scanners, and file services are `C++17` classes with `private` or `protected` fields (no `struct` types) and polymorphic dispatch through `NetworkMonitor`. `SimulationMonitor` is used in `ctest` unit tests while the application runs live socket checks.

- `include/` and `src/core/`: shared headers, `AppState`, `AppController`, `AlertRecord`, `AlertManager`, `StatisticsManager`.
- `src/devices/`: `NetworkDevice` and `DeviceManager`.
- `src/monitoring/`: `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`.
- `src/scanning/`: `LANScanner` and `PortScanner`.
- `src/ui/` and `src/storage/`: `Dashboard` (`FTXUI`) and `StorageService` (CSV I/O).

See [docs/architecture.md](./docs/architecture.md), [ADR-0001](./docs/adr/0001-architecture-and-conventions.md), [docs/dev-diary.md](./docs/dev-diary.md), [CHANGELOG.md](./CHANGELOG.md), and [CONTRIBUTING.md](./CONTRIBUTING.md) for details.

## Team

Developed by **Group 2** (6 members on the class roster: 5 active contributors `TV1`–`TV5`, 1 unreachable member). Each active member (`TV1`–`TV5`) implements their assigned modules and writes unit tests for another member's code:

| ID | Full Name | Student ID | GitHub | Code (`src/`) | Unit Tests (`tests/`) | Project Tasks / Notes |
|---|---|---|---|---|---|---|
| `TV1` | Lê Minh Hồng Đức | `K26DTCN260` | [`@ducle2502`](https://github.com/ducle2502) | `include/*.h`, `Dashboard`, `AppController`, `src/main.cpp` | `device_cases.cpp`, `scan_alert_cases.cpp` *(integration PR #26)* | Issue tracking, PR review, live demo |
| `TV2` | Nguyễn Huy Hoàng | `K26DTCN069` | [`@hoang12122`](https://github.com/hoang12122) | `NetworkDevice`, `DeviceManager`, `AppState` | `tests/monitor_cases.cpp` *(PR #25)* | GitHub repo settings, Windows/macOS test runs |
| `TV3` | Lê Văn Đức | `K26DTCN261` | [`@LeVanDuc68`](https://github.com/LeVanDuc68) | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` *(planned; done in PR #26)* | Live LAN Ping and TCP port test runs |
| `TV4` | Nguyễn Thu Hà | `K26DTCN280` | [`@ntha152300`](https://github.com/ntha152300) | `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager` | `tests/storage_stats_cases.cpp` *(19 in PR #23, 20th in PR #26)* | Fault/offline test runs (bad IPs, unplugged LAN) |
| `TV5` | Trần Quốc Đăng | `K25DTVT063` | [`@mi2-dangtq`](https://github.com/mi2-dangtq) | `StorageService`, `StatisticsManager` | `tests/device_cases.cpp` *(planned; done in PR #26)* | Sample `data/devices.csv`, report and slides |
| Unassigned | Ngô Viết Hoài | `K26DTCN262` | None | *Unassigned* | *Unassigned* | Unreachable since course start (not assigned to active tasks) |

> **Integration note:** `TV2` authored and merged `tests/monitor_cases.cpp` (PR #25), while `TV4` authored 19 tests in `tests/storage_stats_cases.cpp` in PR #23 (merged by `TV1`). In PR #26, `TV1` added the 20th storage test, `tests/device_cases.cpp`, `tests/scan_alert_cases.cpp`, and integration/UI fixes.

<details>
<summary><b>Git branch, commit, and pull request commands (TV1 to TV5)</b></summary>

<br>

**1. Create your branch and push commits (`TV1` to `TV5`)**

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
# Run clang-format, run the Python no-struct check in .github/workflows/ci.yml, then build and ctest
git add <changed-files>
git commit -m "<commit-message-from-table>"
git push -u origin <your-branch-from-table>
```

**2. Open a pull request to `main`**

Open a pull request on GitHub targeting `main`, wait for `GitHub Actions CI` to pass, and merge with `Create a merge commit` to keep individual commit history.

</details>

Licensed under the [GNU General Public License v3.0](./LICENSE).
