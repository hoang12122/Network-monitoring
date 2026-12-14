# Nhật ký phát triển Network Monitor

Học phần: Lập trình C++ (`INT1339`, 3 tín chỉ) | Nhóm 2 | Kho lưu trữ: `hoang12122/Network-monitoring`

Cập nhật: 14/12/2026 trên nhánh phát triển cuối kỳ (73 tệp đang theo dõi, đủ cả 5 phân hệ và 55 ca kiểm thử GoogleTest).

## Phạm vi và tiêu chí chấm điểm

Chương trình dòng lệnh (`netmonitor`) quản lý thiết bị IPv4, gửi Ping ICMP, quét địa chỉ mạng `/24`, kiểm tra cổng TCP, theo dõi cảnh báo, thống kê và đọc ghi CSV.

| Tiêu chí | Trọng số | Yêu cầu chấm điểm |
| :--- | :---: | :--- |
| Chạy ổn định | 25% | Biên dịch không cảnh báo, xử lý đầu vào sai và không treo khi vận hành. |
| Nghiệp vụ | 25% | Quản lý thiết bị, Ping thật, quét `/24`, kiểm tra TCP, cảnh báo, thống kê và CSV. |
| Kiến trúc OOP | 25% | Không khai báo `struct` theo quy ước đề bài, đóng gói `private`/`protected`, đa hình, STL và luồng tệp. |
| Quy trình Git | 15% | Thành viên đẩy mã bằng tài khoản riêng, tách nhánh, mở PR và không đẩy trực tiếp lên `main`. |
| Báo cáo và trình diễn | 10% | Báo cáo rõ ràng, chạy thử trực tiếp và giải thích được cấu trúc mã nguồn. |

## Phân công nhóm

Đồ án có năm thành viên tham gia trực tiếp, phân công từ `TV1` đến `TV5`.

| Mã | Thành viên | Phạm vi mã nguồn | Kiểm thử chéo |
| :--- | :--- | :--- | :--- |
| `TV1` | Lê Minh Hồng Đức (`@ducle2502`) | `include/*.h`, `main.cpp`, `AppController`, `Dashboard`, CMake, CI | Quản lý Issue và duyệt PR |
| `TV2` | Nguyễn Huy Hoàng (`@hoang12122`) | `NetworkDevice`, `DeviceManager`, `AppState`, quản trị repo | `tests/monitor_cases.cpp` (`TV3`) |
| `TV3` | Lê Văn Đức (`@LeVanDuc68`) | `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` | `tests/scan_alert_cases.cpp` (`TV4`) |
| `TV4` | Nguyễn Thu Hà (`@ntha152300`) | `AlertRecord`, `AlertManager`, `LANScanner`, `PortScanner` | `tests/storage_stats_cases.cpp` (`TV5`) |
| `TV5` | Trần Quốc Đăng (`@mi2-dangtq`) | `StorageService`, `StatisticsManager`, `data/devices.csv` | `tests/device_cases.cpp` (`TV2`) |

Theo kế hoạch, bốn thành viên `TV2`–`TV5` kiểm thử chéo xoay vòng trong `tests/` để người cài đặt lớp không tự viết ca kiểm thử cho mã của mình.

## Các mốc phát triển

### 06/11: Khởi tạo kho và xác định phạm vi kiểm tra mạng

`TV2` tạo kho lưu trữ ở commit `26fe0e4` (`LICENSE`, `README.md`). Theo yêu cầu của giảng viên khi duyệt đề tài,
chương trình phải gửi Ping thật và quét thiết bị trên mạng nội bộ `/24` thay vì chỉ giả lập.

### 10/11: Dựng cấu hình CMake, CI và thay đổi lựa chọn thư viện

`TV1` đẩy trực tiếp 16 commit (`a4b520d`–`09af89e`) lên nhánh `main` để dựng hệ thống biên dịch,
`docs/adr/0001-architecture-and-conventions.md` (gọi tắt `ADR-0001`), `.clang-format`, `.clang-tidy` và quy trình
GitHub Actions (`ci.yml`). Commit `09af89e` cập nhật nền tảng chạy thử của `TV2` trong `README.md` tiếng Việt
sang Windows và macOS (bảng phân công bản tiếng Anh trước đây ghi `Windows/Linux`, đã đồng bộ lại sang `Windows/macOS`).

Lúc `13:38`, commit `48b6cd2` ghi trong `ADR-0001` phương án dùng `Boost.Asio` cho `TcpPortMonitor`, đặt
`LANMON_ENABLE_UDP=OFF`, bật `clang-tidy` và `asan` trên CI. Đến `13:56`, hai commit `9464242` và `a372e14` bỏ
`Boost.Asio`, UDP, `asan`, `clang-tidy` trên CI và `release.yml`, chuyển sang `WinSock2`/`iphlpapi` trên Windows và
POSIX `select()` trên macOS/Linux. Cấu hình `CMakeLists.txt` dùng `FetchContent` tải `FTXUI v6.1.9` và
`GoogleTest v1.15.2` ở bước cấu hình, nên máy vẫn cần trình biên dịch C++17, CMake, generator và mạng khi dựng
lần đầu. Hiện `.clang-tidy` chỉ chạy cục bộ qua VS Code.

### 19/11: PR đầu tiên và bài học lệch header

`TV4` mở PR #1 trên nhánh `feature/k26dtcn280` (`2eccb30`, `07ec496`) trước khi dự án có `CMakeLists.txt`.
Nhánh này dùng `.clang-format` cũ nên lỗi ở `Format Check`, tạo nhầm `src/core/AlertManager.h` ngoài `include/`
và thiếu các hàm mới như `processProbeResult()`, `getActiveAlerts()`, `loadRecords()` và `clear()`.

### 28/11: Đưa khung dự án lên `main` và mở Issue phân việc

`TV1` lần lượt gộp PR #2 (`97fa4d3`, ảnh động `README.md`), PR #3 (`584d85c`, cập nhật phân công `TV5`), PR #4
(`2d70767`: `616f64f`, `999542a`), PR #5 (`2a057e4`), commit `3955bf3` (xóa tệp PDF cũ), PR #6 (`38201ce`),
PR #7 (`7725bf8`), PR #12 (`c764960`) và PR #13 (`1994a19`). Toàn bộ PR #2–#7 và #12–#13 dùng Merge Commit
để giữ nguyên lịch sử từng commit.

Qua PR #4, `TV1` tạo 18 tệp `.h` trong `include/`, cài đặt ba tệp của `TV1`, thêm 4 ca `CompilesAndLinks` trong
`tests/` và tạo 13 tệp khung `// TODO` cho `TV2`–`TV5`. Ngày 28/11, `TV1` phản hồi `CHANGES_REQUESTED`, đóng PR #1
(nhánh gốc `feature/k26dtcn280` vẫn còn trên máy chủ) và mở bốn Issue `#8`–`#11` giao việc đợt 1 (`feat/...`) và
đợt 2 (`test/...`). Tệp `.github/CODEOWNERS` gợi ý người duyệt tự động, nhưng chưa bắt buộc phê duyệt cho tới khi bật bảo vệ nhánh `main` trên GitHub.

### 04/12: Sửa CI Windows (PR #17), gộp phân hệ `TV4` (PR #14), tách định tuyến cảnh báo (PR #18) và duyệt PR #15

`TV1` gộp PR #17 (`9882eaa`, gồm `120fdd5`) để khắc phục việc CI `windows-latest` báo đạt giả:
bỏ điều kiện `hashFiles`, tách các bước `pwsh`, tạm bỏ `--preset msvc` lúc đó và bật
`--no-tests=error` trên cả ba hệ điều hành.

Cùng ngày, `TV4` (`@ntha152300`) hoàn thiện mã nguồn `AlertRecord`, `AlertManager`, `LANScanner` và `PortScanner` (`0deb539`) và `TV1` gộp PR #14 (`ea4858d`) lên `main`.
Sau đó `TV1` gộp PR #18 (`c6992ad`, gồm `7a2a2c8`) để chỉ định tuyến kết quả `ICMP` vào
`AlertManager`, giữ kết quả quét cổng `TCP` trong lịch sử đo nhằm tránh cảnh báo sai.

Với phân hệ `TV5`, `@mi2-dangtq` mở PR #15 (`feat/tv5-storage-stats`) cài đặt `StorageService`,
`StatisticsManager` và `data/devices.csv`. `TV1` đã duyệt và trả trạng thái `CHANGES_REQUESTED`
tại commit `e3de362`.

### 05/12: Đóng gói phân hệ `TV5` (PR #15), gia cố `AppController` / `Dashboard` (PR #19) và nhật ký (PR #20)

Tác giả `TV5` đẩy bản sửa `3448177` hoàn thiện phân hệ lưu trữ, sau đó `TV1` gộp PR #19 (`dcfe14b`, gồm `f2e1ab2`, `b7602a1`, `6bdf9d3`, `cd6a274`) đồng bộ cấu hình biên dịch và sửa lỗi điều phối.
Cùng ngày, `TV1` gộp `PR #20` (`5fd3bca`) cập nhật nhật ký phát triển và gộp `PR #15` (`2e6dd15`) cho phân hệ `TV5`.
Tệp `CMakeLists.txt` thu hẹp cờ cảnh báo `/W4` và `-Wall -Wextra -Wpedantic` vào các mục tiêu dự án cùng tùy chọn `NETMON_WARNINGS_AS_ERRORS`.
Tệp `CMakePresets.json` bỏ generator cố định để khôi phục `--preset msvc` trên Windows CI.
Bước kiểm tra cấm `struct` cũng mở rộng sang `tests/`, còn `AppController.cpp`, `Dashboard.cpp` và `src/main.cpp` được sửa lỗi đồng bộ luồng và `--data-dir`.

Khi rà soát mã nguồn `TV4` sau `dcfe14b`, `TV1` ghi nhận ba nhóm điểm cần xử lý trước khi nộp:
- Ghép luồng an toàn trong `LANScanner` và `PortScanner` để tránh `std::terminate()` nếu tạo luồng ném ngoại lệ.
- Kiểm tra IPv4 có số `0` ở đầu và cổng `0`, đồng thời thống nhất quy ước đầu vào sai trong các bộ quét.
- Trong `AlertManager`, tránh tự chèn khóa IP giá trị `0` khi phục hồi, làm rõ quy ước `timestamp_` và thêm hàm dọn cảnh báo theo IP.

### 12–13/12: Gộp phân hệ `TV2` (PR #24, #25), `TV3` (PR #21) và kiểm thử `TV4` (PR #23)

- Ngày 12/12, `TV2` (`@hoang12122`) hoàn thiện và gộp `PR #24` (`d454995`) cho `NetworkDevice`, `DeviceManager` và `AppState`.
- Ngày 13/12, `TV1` gộp `PR #21` (`48d15e3`, mã do `TV3` viết) cho các lớp `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor` và `SimulationMonitor`, rồi gộp `PR #23` (`dbc5e69`, 19 ca kiểm thử do `TV4` viết trong `tests/storage_stats_cases.cpp`). Tối cùng ngày, `TV2` viết và gộp `PR #25` (`41a80fb`, 17 ca kiểm thử `tests/monitor_cases.cpp`).

### 13–14/12: Đợt tích hợp cuối (`PR #26`, đang mở chờ gộp)

- Ở `PR #26`, `TV1` xử lý phần còn lại của Issue `#10` và `#11` (`LANScanner`/`PortScanner` ghép luồng `try/catch` kèm giới hạn luồng, `AlertManager` xóa `failureCounts_` và thêm `removeByIp()`). Cùng đợt này, `StorageService::loadProbes()` kiểm tra kỹ `toDouble()`, dòng trắng đầu CSV và cổng TCP `0`, đồng thời bổ sung ca thứ 20 cho `storage_stats_cases.cpp` cùng `device_cases.cpp` và `scan_alert_cases.cpp`.
- Bản chạy trên Windows, macOS và Linux cũng được rà soát lại. Khi gặp lỗi quyền `EPERM`/`EACCES` trên macOS/Linux, `PingMonitor` tự chuyển từ `SOCK_RAW` sang `SOCK_DGRAM` (`IPPROTO_ICMP`), bỏ qua giao diện vòng lặp (`loopback`) và ưu tiên giao diện mạng vật lý trước mạng ảo/VPN hay dải APIPA `169.254.x.x` khi dò `/24`. Bản Windows Release liên kết CRT tĩnh (`/MT`) để chạy trực tiếp không cần cài VC++ Redistributable, còn `data/devices.csv` lưu 3 địa chỉ mẫu (`127.0.0.1`, `1.1.1.1`, `8.8.8.8`). Giao diện FTXUI bổ sung khoảng đệm cột, hộp thoại chi tiết khi nhấn `Enter` (`E`, `T`, `Esc`) và phím `L` chuyển sang tiếng Việt không dấu.
- Toàn bộ 4 tệp kiểm thử trong `tests/` đạt `55` ca GoogleTest (11 ca `device_cases.cpp`, 17 ca `monitor_cases.cpp`, 7 ca `scan_alert_cases.cpp`, 20 ca `storage_stats_cases.cpp`) và chạy `netmonitor --smoke` + `msvc-release` ngay trong CI (`4/4` tác vụ đạt).

## Các lỗi đã xử lý

### Tự kẹt `controllerMutex_` trước commit `616f64f`

Khi thử tùy chọn dòng lệnh `--smoke` ở máy cá nhân trước PR #4, `AppController::startProbeCycle()` giữ
`std::lock_guard<std::mutex>` trên `controllerMutex_` lúc gọi `notifyUi()`, trong khi `notifyUi()` cũng chờ mutex
đó. `TV1` thu hẹp khối khóa trong `{ ... }` trước khi gọi `notifyUi()`, nên bản `616f64f` đẩy lên `main` không
còn lỗi này.

### Lỗi `clang-format 21.1.8` trên CI ở PR #4

Bộ kiểm tra định dạng trên `ubuntu-latest` báo lỗi tùy chọn `RefQualifierAlignment: Left` trong `.clang-format`.
Commit `999542a` xóa dòng này và định dạng lại bốn tệp `.cpp`.

### Kiểm tra lỏng chuỗi cổng ở `Dashboard.cpp`

Hàm `parsePorts()` trước đây dùng `std::stoi(trimmed)` không kiểm tra ký tự thừa, nên chuỗi `"80abc"` vẫn nhận
thành cổng `80`. PR #12 (`407906d`) bổ sung điều kiện `parsedLen != trimmed.size()` và gắn tài khoản GitHub của
`TV4` vào `.github/CODEOWNERS`. Đến PR #19 (`6bdf9d3`), `Dashboard.cpp` tiếp tục chuyển sang phân tích từng chữ số
trong `1..65535` mà không dùng `std::stoi`.

### Kiểm tra quy ước không dùng `struct`

Trình biên dịch C++ không tự chặn `struct`. PR #13 (`3b1ca1a`) thêm bước Python kiểm tra quy ước này trong
`include/` và `src/` vào tác vụ `Format Check` của `.github/workflows/ci.yml`, sau đó PR #19 (`f2e1ab2`) mở rộng
phạm vi quét sang cả `tests/`.

## Kết quả hiện tại (14/12/2026)

- Cài đặt xong cả 5 phân hệ `TV1`–`TV5` và không còn tệp khung `// TODO`. Chương trình có đủ giao diện `FTXUI`, đo Ping/TCP bằng socket thật, quét `/24` song song, cảnh báo 3 lần lỗi liên tiếp, thống kê và đọc ghi CSV UTF-8.
- Biên dịch và CI: biên dịch sạch không cảnh báo (`-Wall -Wextra -Wpedantic -Werror` trên GCC/Clang, `/W4 /WX` trên MSVC), đạt kiểm tra `clang-format` và bước Python cấm `struct` trên toàn bộ `include/`, `src/`, `tests/`.
- Kiểm thử: `55/55` ca kiểm thử GoogleTest (`ctest`) và `netmonitor --smoke` đạt ở cả cấu hình Debug và Release.

## Phụ lục: Danh mục 73 tệp trong dự án

Danh sách dưới đây khớp 73 đường dẫn từ `git ls-files`.

<details>
<summary>Nhóm A: Mã nguồn, tiêu đề, dữ liệu và kiểm thử (39 tệp)</summary>

| Tệp | Vai trò trong dự án | Trạng thái / Ghi chú |
| :--- | :--- | :--- |
| `include/Types.h` | Khai báo `Protocol`, `ProbeStatus`, hàm chuỗi và giờ. | Đã dùng chung |
| `include/Target.h` | Lớp `Target` lưu IPv4, cổng, giao thức, ngưỡng chờ. | Đã cố định |
| `include/ProbeResult.h` | Lớp `ProbeResult` chứa kết quả đo RTT, trạng thái. | Đã cố định |
| `include/AlertRecord.h` | Lớp `AlertRecord` và `AlertStatus` (3 hàm tạo). | Đã dùng ở PR #4, #14 |
| `include/NetworkDevice.h` | Lớp `NetworkDevice` lưu ID, tên, IPv4, cổng. | Đã cố định |
| `include/DeviceManager.h` | Lớp quản lý thêm, sửa, xóa, tìm thiết bị. | Đã cố định |
| `include/AppState.h` | Lớp `AppSnapshot` và `AppState` dùng mutex. | Đã cố định |
| `include/NetworkMonitor.h` | Lớp cơ sở trừu tượng có `check()`, `name()`. | Trục đa hình chính |
| `include/PingMonitor.h` | Khai báo lớp đo ICMP thật và tìm dải `/24`. | Đã hoàn thiện (`IcmpSendEcho` / `SOCK_RAW` + `SOCK_DGRAM`) |
| `include/TcpPortMonitor.h` | Khai báo lớp mở kết nối TCP có ngưỡng chờ. | Đã hoàn thiện |
| `include/SimulationMonitor.h` | Khai báo lớp trả kết quả đặt trước. | Dùng cho `ctest` và `--smoke` |
| `include/LANScanner.h` | Khai báo lớp quét `/24` đa luồng, hủy ngang. | Đã hoàn thiện |
| `include/PortScanner.h` | Khai báo lớp quét nhiều cổng TCP giới hạn luồng. | Đã hoàn thiện |
| `include/AlertManager.h` | Khai báo đếm lỗi, ngưỡng 200 ms, phục hồi, `removeByIp()`. | Đã hoàn thiện |
| `include/StorageService.h` | Khai báo dịch vụ đọc ghi ba tệp CSV. | Đã hoàn thiện |
| `include/StatisticsManager.h` | Khai báo `NetworkStats`, tỷ lệ, Mean RTT. | Đã hoàn thiện |
| `include/AppController.h` | Khai báo bộ điều phối luồng nền và phân hệ. | Đã cố định |
| `include/Dashboard.h` | Khai báo giao diện FTXUI nhận `AppController&`. | Đã cố định |
| `src/main.cpp` | Tùy chọn dòng lệnh, `--smoke` và chạy TUI. | Kiểm tra kết quả nạp CSV |
| `src/core/AppController.cpp` | Điều phối luồng nền, mutex và các phân hệ. | Xóa cảnh báo theo IP khi sửa/xóa |
| `src/ui/Dashboard.cpp` | Giao diện FTXUI, bảng thiết bị có khoảng đệm cột, hộp thoại chi tiết (`Enter`), chuyển ngôn ngữ (`L`) và `parsePorts()`. | Đã hoàn thiện |
| `src/devices/NetworkDevice.cpp` | Cài đặt thiết bị và `isValidIPv4`. | Đã hoàn thiện (`TV2`) |
| `src/devices/DeviceManager.cpp` | Quản lý danh sách thiết bị `std::vector`. | Đã hoàn thiện (`TV2`) |
| `src/core/AppState.cpp` | Đồng bộ trạng thái qua `std::mutex` và `AppSnapshot`. | Đã hoàn thiện (`TV2`) |
| `src/monitoring/NetworkMonitor.cpp` | 5 hàm tiện ích từ `Types.h` và `currentIsoTimestamp()`. | Đã hoàn thiện (`TV3`) |
| `src/monitoring/PingMonitor.cpp` | ICMP Ping thật trên Windows, macOS và Linux. | Đã hoàn thiện (`TV3`) |
| `src/monitoring/TcpPortMonitor.cpp` | Socket TCP non-blocking có ngưỡng chờ `select()`. | Đã hoàn thiện (`TV3`) |
| `src/monitoring/SimulationMonitor.cpp` | Bộ đo giả lập theo IP, port và hàng đợi. | Đã hoàn thiện (`TV3`) |
| `src/core/AlertRecord.cpp` | Định nghĩa ba hàm tạo, trạng thái cảnh báo. | Đã hoàn thiện (`TV4`) |
| `src/core/AlertManager.cpp` | Đếm lỗi, phục hồi, khử trùng, `removeByIp()`. | Đã hoàn thiện (`TV4`) |
| `src/scanning/LANScanner.cpp` | Quét `/24` và danh sách IP đa luồng, ghép luồng `try/catch`. | Đã hoàn thiện (`TV4`) |
| `src/scanning/PortScanner.cpp` | Quét nhiều cổng TCP giới hạn luồng, ghép luồng `try/catch`. | Đã hoàn thiện (`TV4`) |
| `src/storage/StorageService.cpp` | Đọc ghi ba tệp CSV, kiểm tra lỗi số và cổng TCP `0`. | Đã hoàn thiện (`TV5`) |
| `src/core/StatisticsManager.cpp` | Tính `NetworkStats` (9 chỉ số) và thống kê RTT. | Đã hoàn thiện (`TV5`) |
| `data/devices.csv` | Dữ liệu mẫu gồm máy cục bộ (`127.0.0.1`) và DNS công cộng (`1.1.1.1`, `8.8.8.8`). | 3 thiết bị mẫu |
| `tests/device_cases.cpp` | Kiểm thử phần `TV2` (phân công `TV5`, hoàn thiện ở PR #26). | 11 ca GoogleTest (`TV1`) |
| `tests/monitor_cases.cpp` | Kiểm thử chéo phần `TV3` do `TV2` tự viết và gộp ở PR #25. | 17 ca GoogleTest (`TV2`) |
| `tests/scan_alert_cases.cpp` | Kiểm thử phần `TV4` (phân công `TV3`, hoàn thiện ở PR #26). | 7 ca GoogleTest (`TV1`) |
| `tests/storage_stats_cases.cpp` | Kiểm thử phần `TV5` (19 ca của `TV4` ở PR #23, ca 20 ở PR #26). | 20 ca GoogleTest (`TV4` & `TV1`) |

</details>

<details>
<summary>Nhóm B: Cấu hình biên dịch, CI và quy trình Git (16 tệp)</summary>

| Tệp | Vai trò trong dự án | Trạng thái / Ghi chú |
| :--- | :--- | :--- |
| `CMakeLists.txt` | Cấu hình `netmonitor_core`, app, `FetchContent`, `/MT`. | Tải `FTXUI`, `GoogleTest` |
| `CMakePresets.json` | Bộ thiết lập biên dịch C++17 cho Ninja, MSVC. | Dùng chung ở máy và CI |
| `.clang-format` | Thụt 4 dấu cách, tối đa 100 cột LLVM. | CI kiểm ở `Format Check` |
| `.clang-tidy` | Phân tích tĩnh dùng trong VS Code. | Bỏ khỏi CI từ `9464242` |
| `.editorconfig` | Quy ước UTF-8, LF, tab 4 chỗ. | Áp dụng cho trình soạn thảo |
| `.gitattributes` | LF cho mã C++, CRLF cho lệnh Windows. | Đã cấu hình |
| `.gitignore` | Loại `build/`, `out/` và tệp nhị phân. | Đã cấu hình |
| `.vscode/extensions.json` | Gợi ý 4 tiện ích C++ và CMake. | Tùy chọn VS Code |
| `.vscode/settings.json` | Thiết lập chuẩn C++17, định dạng, `clang-tidy`. | Dùng ở máy thành viên |
| `.vscode/tasks.json` | Tác vụ chạy CMake, `clang-tidy`. | Dùng ở máy thành viên |
| `.github/workflows/ci.yml` | Chạy `Format Check`, cấm `struct`, biên dịch Debug/Release + `--smoke`. | Bật ở `main`, `develop` |
| `.github/CODEOWNERS` | Gợi ý người duyệt PR (`TV1`–`TV5`). | Chưa bắt buộc khi chưa bật bảo vệ |
| `.github/PULL_REQUEST_TEMPLATE.md` | Mẫu PR ghi module, Issue, `ctest`. | Dùng khi mở PR mới |
| `.github/ISSUE_TEMPLATE/bug.yml` | Biểu mẫu báo lỗi theo module. | Đã cấu hình |
| `.github/ISSUE_TEMPLATE/task.yml` | Biểu mẫu giao việc `TV1`–`TV5`. | Đã tạo `#8`–`#11` |
| `.github/ISSUE_TEMPLATE/config.yml` | Bật mở Issue trống ngoài mẫu sẵn. | Đã cấu hình |

</details>

<details>
<summary>Nhóm C: Tài liệu, hướng dẫn và hình ảnh (18 tệp)</summary>

| Tệp | Vai trò trong dự án | Trạng thái / Ghi chú |
| :--- | :--- | :--- |
| `README.md` | Trang giới thiệu song ngữ, dựng bài, phân công. | Đã đồng bộ song ngữ |
| `CONTRIBUTING.md` | Quy ước nhánh, commit, kiểm thử chéo. | Cập nhật ở nhánh tài liệu |
| `CHANGELOG.md` | Tóm tắt mốc thay đổi bản `1.0.0`. | Cập nhật `14/12/2026` |
| `LICENSE` | Giấy phép GNU GPL v3 cho repo. | Khởi tạo ở `26fe0e4` |
| `docs/architecture.md` | Tổng quan kiến trúc, kế thừa lớp, phân công. | Đồng bộ theo `include/*.h` |
| `docs/adr/0001-architecture-and-conventions.md` | Lựa chọn kỹ thuật và quy ước OOP ban đầu. | Đã bỏ Boost từ `a372e14` |
| `docs/dev-diary.md` | Nhật ký mốc Git, lỗi và danh mục 73 tệp. | Cập nhật `14/12/2026` |
| `assets/banner-dark.gif` | Ảnh động `README.md` cho nền tối. | Thêm ở PR #2 |
| `assets/banner-light.gif` | Ảnh động `README.md` cho nền sáng. | Thêm ở PR #2 |
| `assets/banner-dark.svg` | Ảnh vector nền tối trước `.gif`. | Bản dự phòng |
| `assets/banner-light.svg` | Ảnh vector nền sáng trước `.gif`. | Bản dự phòng |
| `assets/tui-preview.svg` | Ảnh chụp giao diện FTXUI thực tế. | Chạy thực tế trên terminal |
| `assets/architecture-dark.svg` | Sơ đồ khối 6 phân hệ, nền tối. | Nhúng trong `README.md` |
| `assets/architecture-light.svg` | Sơ đồ khối 6 phân hệ, nền sáng. | Nhúng trong `README.md` |
| `docs/guides/02_Phan_viec_Nguyen_Huy_Hoang.pdf` | Hướng dẫn phần việc, kiểm thử của `TV2`. | Cập nhật ở PR #6 |
| `docs/guides/03_Phan_viec_Le_Van_Duc.pdf` | Hướng dẫn phần việc, kiểm thử của `TV3`. | Cập nhật ở PR #6 |
| `docs/guides/04_Phan_viec_Nguyen_Thu_Ha.pdf` | Hướng dẫn phần việc, kiểm thử của `TV4`. | Cập nhật ở PR #6 |
| `docs/guides/05_Phan_viec_Tran_Quoc_Dang.pdf` | Hướng dẫn phần việc, kiểm thử của `TV5`. | Cập nhật ở PR #6 |

</details>
