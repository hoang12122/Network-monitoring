# Nhật ký phát triển Network Monitor

Học phần: Lập trình C++ (`INT1339`, 3 tín chỉ) | Nhóm 2 | Kho lưu trữ: `hoang12122/Network-monitoring`

Cập nhật: 05/12/2026 tại commit `dcfe14b` trên nhánh `main` (73 tệp đang theo dõi).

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

Bốn thành viên `TV2`–`TV5` kiểm thử chéo xoay vòng trong `tests/` để người cài đặt lớp không tự viết ca kiểm thử cho mã của mình.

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
đợt 2 (`test/...`). Tệp `.github/CODEOWNERS` gợi ý người duyệt tự động, nhưng chưa bắt buộc phê duyệt cho tới khi
`TV2` bật cấu hình bảo vệ nhánh `main` trên GitHub.

### 04/12: Sửa CI Windows (PR #17), gộp phân hệ `TV4` (PR #14), tách định tuyến cảnh báo (PR #18) và duyệt PR #15

`TV1` gộp PR #17 (`9882eaa`, gồm `120fdd5`) để khắc phục việc CI `windows-latest` báo đạt giả:
bỏ điều kiện `hashFiles`, tách các bước `pwsh`, tạm bỏ `--preset msvc` lúc đó và bật
`--no-tests=error` trên cả ba hệ điều hành.

Cùng ngày, `TV4` (`@ntha152300`) hoàn thiện và gộp PR #14 (`ea4858d`, gồm `0deb539`) cho 4 tệp
`AlertRecord`, `AlertManager`, `LANScanner` và `PortScanner` (0 `// TODO` còn lại ở phân hệ `TV4`).
Sau đó `TV1` gộp PR #18 (`c6992ad`, gồm `7a2a2c8`) để chỉ định tuyến kết quả `ICMP` vào
`AlertManager`, giữ kết quả quét cổng `TCP` trong lịch sử probe nhằm tránh cảnh báo sai.

Khi rà mã nguồn `TV4` trên `main` (`dcfe14b`), `TV1` ghi nhận ba nhóm điểm cần trao đổi với
`TV4` (`@ntha152300`) và `TV3`: nguy cơ `std::terminate()` nếu tạo luồng ném ngoại lệ trong
`LANScanner` / `PortScanner`, kiểm tra IPv4 có số `0` ở đầu, cổng `0` và thống nhất quy ước
đầu vào không hợp lệ trước khi `TV3` viết `tests/scan_alert_cases.cpp`, cùng việc sửa tự chèn
key IP với giá trị `0` khi phục hồi, làm rõ quy ước `timestamp_` và thêm hàm dọn theo IP ở `AlertManager`.

Với phân hệ `TV5`, `@mi2-dangtq` mở PR #15 (`feat/tv5-storage-stats`) cài đặt `StorageService`,
`StatisticsManager` và `data/devices.csv`. `TV1` đã duyệt và trả trạng thái `CHANGES_REQUESTED`
tại commit `e3de362` trên nhánh PR #15; tác giả đã đẩy bản sửa `3448177`, đang chờ kiểm tra lại.

### 05/12: Gia cố `AppController` / `Dashboard` và đồng bộ cấu hình biên dịch / CI (PR #19)

`TV1` gộp PR #19 (`dcfe14b`, gồm `f2e1ab2`, `b7602a1`, `6bdf9d3`, `cd6a274`): thu hẹp cờ cảnh báo
`/W4` và `-Wall -Wextra -Wpedantic` vào mục tiêu dự án trong `CMakeLists.txt` (thêm
`NETMON_WARNINGS_AS_ERRORS`), bỏ generator cố định khỏi `CMakePresets.json` để khôi phục
`--preset msvc` trên Windows CI, mở rộng kiểm tra cấm `struct` sang `tests/`, gia cố luồng
nền trong `AppController.cpp`, sửa TOCTOU/cuộn ở `Dashboard.cpp`, sửa `--data-dir` và định dạng lại mã.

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

## Hiện trạng tại commit dcfe14b

- Đã có cài đặt: Phân hệ `TV1` (`src/main.cpp`, `src/core/AppController.cpp`, `src/ui/Dashboard.cpp`, `18` tệp `.h`
  trong `include/`) và phân hệ `TV4` (`src/core/AlertRecord.cpp`, `src/core/AlertManager.cpp`,
  `src/scanning/LANScanner.cpp`, `src/scanning/PortScanner.cpp` từ PR #14). Vì `TV2`, `TV3`, `TV5` chưa gộp vào
  `main`, luồng nghiệp vụ đầy đủ chưa chạy trọn vẹn và `--smoke` vẫn phụ thuộc các hàm khung `// TODO` của
  `TV2`, `TV3` và `TV5` (`DeviceManager`, `AppState`, `SimulationMonitor`, `StatisticsManager`).
- Biên dịch và CI: Tại `dcfe14b`, cả 4 tác vụ CI (`Format Check`, `Linux (GCC/Ninja)`, `macOS (Clang/Ninja)` và
  `Windows (MSVC)` chạy `cmake --preset msvc -DNETMON_WARNINGS_AS_ERRORS=ON`) đều đạt với `--no-tests=error`.
  Bốn tệp trong `tests/` hiện mới chạy bốn ca `CompilesAndLinks`, chưa kiểm tra xử lý đầu vào sai hay nghiệp vụ thật.
- Chưa hoàn thiện hoặc chưa bật: Còn 9 tệp khung `.cpp` của `TV2`, `TV3`, `TV5` (tổng 46 ghi chú `// TODO` trong
  `src/` và 4 ghi chú `// TODO` trong `tests/`, gồm 5 hàm khung trong `src/monitoring/NetworkMonitor.cpp`, nơi
  `currentIsoTimestamp()` vẫn trả mốc giả). PR #15 của `TV5` (`@mi2-dangtq`) đang chờ kiểm tra lại sau khi
  tác giả đẩy bản sửa `3448177` cho yêu cầu chỉnh ở `e3de362`. `data/devices.csv` trên `main` mới có tiêu đề
  và một dòng `127.0.0.1`; bảo vệ nhánh `main` chưa bật trên GitHub. Tài khoản GitHub của `TV1`–`TV5` đã được
  cập nhật đầy đủ trong `README.md`, `CONTRIBUTING.md` và `.github/CODEOWNERS`.

## Phụ lục: Danh mục 73 tệp trên nhánh main

Danh sách dưới đây khớp 73 đường dẫn từ `git ls-files` tại commit `dcfe14b`.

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
| `include/PingMonitor.h` | Khai báo lớp đo ICMP thật và tìm dải `/24`. | Chờ cài đặt `TV3` |
| `include/TcpPortMonitor.h` | Khai báo lớp mở kết nối TCP có ngưỡng chờ. | Chờ cài đặt `TV3` |
| `include/SimulationMonitor.h` | Khai báo lớp trả kết quả đặt trước. | Chờ cài đặt `TV3` |
| `include/LANScanner.h` | Khai báo lớp quét `/24` đa luồng, hủy ngang. | Đã dùng ở PR #14 |
| `include/PortScanner.h` | Khai báo lớp quét nhiều cổng TCP giới hạn luồng. | Đã dùng ở PR #14 |
| `include/AlertManager.h` | Khai báo đếm lỗi, ngưỡng 200 ms, phục hồi. | Đã dùng ở PR #14 |
| `include/StorageService.h` | Khai báo dịch vụ đọc ghi ba tệp CSV. | Chờ cài đặt `TV5` |
| `include/StatisticsManager.h` | Khai báo `NetworkStats`, tỷ lệ, Mean RTT. | Chờ cài đặt `TV5` |
| `include/AppController.h` | Khai báo bộ điều phối luồng nền và phân hệ. | Đã cố định |
| `include/Dashboard.h` | Khai báo giao diện FTXUI nhận `AppController&`. | Đã cố định |
| `src/main.cpp` | Tùy chọn dòng lệnh, `--smoke` và chạy TUI. | Cập nhật ở PR #19 |
| `src/core/AppController.cpp` | Điều phối luồng nền, mutex và các phân hệ. | Cập nhật ở PR #19 |
| `src/ui/Dashboard.cpp` | Giao diện FTXUI, hộp thoại, `parsePorts()`. | Cập nhật ở PR #19 |
| `src/devices/NetworkDevice.cpp` | Cài đặt thiết bị và `isValidIPv4`. | Khung `// TODO` (`TV2`) |
| `src/devices/DeviceManager.cpp` | Định nghĩa tạm cho danh sách `std::vector`. | Khung `// TODO` (`TV2`) |
| `src/core/AppState.cpp` | Định nghĩa tạm cho bản sao trạng thái mutex. | Khung `// TODO` (`TV2`) |
| `src/monitoring/NetworkMonitor.cpp` | Khung 5 hàm tiện ích từ `Types.h`. | 5 `// TODO` (`TV3`) |
| `src/monitoring/PingMonitor.cpp` | Định nghĩa tạm cho ICMP Ping hệ điều hành. | Khung `// TODO` (`TV3`) |
| `src/monitoring/TcpPortMonitor.cpp` | Định nghĩa tạm cho socket TCP có ngưỡng chờ. | Khung `// TODO` (`TV3`) |
| `src/monitoring/SimulationMonitor.cpp` | Định nghĩa tạm cho bộ đo giả lập IP, cổng. | Khung `// TODO` (`TV3`) |
| `src/core/AlertRecord.cpp` | Định nghĩa ba hàm tạo, trạng thái cảnh báo. | Đã cài đặt ở PR #14 (`TV4`) |
| `src/core/AlertManager.cpp` | Cài đặt đếm lỗi, phục hồi, tải lại cảnh báo. | Đã cài đặt ở PR #14 (`TV4`) |
| `src/scanning/LANScanner.cpp` | Cài đặt quét `/24` và danh sách IP đa luồng. | Đã cài đặt ở PR #14 (`TV4`) |
| `src/scanning/PortScanner.cpp` | Cài đặt quét nhiều cổng TCP giới hạn luồng. | Đã cài đặt ở PR #14 (`TV4`) |
| `src/storage/StorageService.cpp` | Định nghĩa tạm đọc ghi hai chiều CSV. | Khung `// TODO` (`TV5`) |
| `src/core/StatisticsManager.cpp` | Định nghĩa tạm `NetworkStats` (9 chỉ số) và thống kê. | Khung `// TODO` (`TV5`) |
| `data/devices.csv` | Dữ liệu mẫu ban đầu: 6 cột, `127.0.0.1`. | 2 dòng, `TV5` thêm sau |
| `tests/device_cases.cpp` | Kiểm thử chéo phần `TV2` do `TV5` viết. | Mới có `CompilesAndLinks` |
| `tests/monitor_cases.cpp` | Kiểm thử chéo phần `TV3` do `TV2` viết. | Mới có `CompilesAndLinks` |
| `tests/scan_alert_cases.cpp` | Kiểm thử chéo phần `TV4` do `TV3` viết. | Mới có `CompilesAndLinks` |
| `tests/storage_stats_cases.cpp` | Kiểm thử chéo phần `TV5` do `TV4` viết. | Mới có `CompilesAndLinks` |

</details>

<details>
<summary>Nhóm B: Cấu hình biên dịch, CI và quy trình Git (16 tệp)</summary>

| Tệp | Vai trò trong dự án | Trạng thái / Ghi chú |
| :--- | :--- | :--- |
| `CMakeLists.txt` | Cấu hình `netmonitor_core`, app, `FetchContent`. | Tải `FTXUI`, `GoogleTest` |
| `CMakePresets.json` | Bộ cấu hình C++17 cho Ninja, MSVC. | Dùng chung ở máy và CI |
| `.clang-format` | Thụt 4 dấu cách, tối đa 100 cột LLVM. | CI kiểm ở `Format Check` |
| `.clang-tidy` | Phân tích tĩnh dùng trong VS Code. | Bỏ khỏi CI từ `9464242` |
| `.editorconfig` | Quy ước UTF-8, LF, tab 4 chỗ. | Áp dụng cho trình soạn thảo |
| `.gitattributes` | LF cho mã C++, CRLF cho lệnh Windows. | Đã cấu hình |
| `.gitignore` | Loại `build/`, `out/` và tệp nhị phân. | Đã cấu hình |
| `.vscode/extensions.json` | Gợi ý 4 tiện ích C++ và CMake. | Tùy chọn VS Code |
| `.vscode/settings.json` | Cấu hình C++17, định dạng, `clang-tidy`. | Dùng ở máy thành viên |
| `.vscode/tasks.json` | Tác vụ chạy CMake, `clang-tidy`. | Dùng ở máy thành viên |
| `.github/workflows/ci.yml` | Chạy `Format Check`, cấm `struct`, biên dịch 3 hệ. | Bật ở `main`, `develop` |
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
| `CHANGELOG.md` | Tóm tắt mốc cấu hình và tài liệu. | Dừng ở `Unreleased` |
| `LICENSE` | Giấy phép GNU GPL v3 cho repo. | Khởi tạo ở `26fe0e4` |
| `docs/architecture.md` | Tổng quan kiến trúc, kế thừa lớp, phân công. | Đồng bộ theo `include/*.h` |
| `docs/adr/0001-architecture-and-conventions.md` | Lựa chọn kỹ thuật và quy ước OOP ban đầu. | Đã bỏ Boost từ `a372e14` |
| `docs/dev-diary.md` | Nhật ký mốc Git, lỗi và 73 tệp. | Bản hiện tại (`dcfe14b`) |
| `assets/banner-dark.gif` | Ảnh động `README.md` cho nền tối. | Thêm ở PR #2 |
| `assets/banner-light.gif` | Ảnh động `README.md` cho nền sáng. | Thêm ở PR #2 |
| `assets/banner-dark.svg` | Ảnh vector nền tối trước `.gif`. | Bản dự phòng |
| `assets/banner-light.svg` | Ảnh vector nền sáng trước `.gif`. | Bản dự phòng |
| `assets/tui-preview.svg` | Phác thảo bố cục giao diện FTXUI. | Ảnh minh họa thiết kế |
| `assets/architecture-dark.svg` | Sơ đồ 4 cột khối (6 phân hệ), nền tối. | Nhúng trong `README.md` |
| `assets/architecture-light.svg` | Sơ đồ 4 cột khối (6 phân hệ), nền sáng. | Nhúng trong `README.md` |
| `docs/guides/02_Phan_viec_Nguyen_Huy_Hoang.pdf` | Hướng dẫn phần việc, kiểm thử của `TV2`. | Cập nhật ở PR #6 |
| `docs/guides/03_Phan_viec_Le_Van_Duc.pdf` | Hướng dẫn phần việc, kiểm thử của `TV3`. | Cập nhật ở PR #6 |
| `docs/guides/04_Phan_viec_Nguyen_Thu_Ha.pdf` | Hướng dẫn phần việc, kiểm thử của `TV4`. | Cập nhật ở PR #6 |
| `docs/guides/05_Phan_viec_Tran_Quoc_Dang.pdf` | Hướng dẫn phần việc, kiểm thử của `TV5`. | Cập nhật ở PR #6 |

</details>
