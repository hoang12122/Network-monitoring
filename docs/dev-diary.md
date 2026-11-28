# Nhật ký phát triển Network Monitor

Học phần: Lập trình C++ (`INT1339`, 3 tín chỉ) · Nhóm 2 (`hoang12122/Network-monitoring`)

Cập nhật: 28/11/2026 (`main` tại `38201ce`)

## Khung điểm đồ án

Đồ án chiếm `20%` tổng điểm học phần, chấm theo 5 tiêu chí bắt buộc:

| Tiêu chí | Trọng số | Yêu cầu chấm điểm bắt buộc |
| :--- | :---: | :--- |
| Chạy ổn định (`Runs & Stability`) | 25% | Biên dịch không cảnh báo, xử lý đầu vào lỗi và không treo khi chạy. |
| Nghiệp vụ (`Business Requirements`) | 25% | Quản lý thiết bị, `Ping` thật, quét mạng nội bộ thật, kiểm tra `TCP`, cảnh báo, thống kê và đọc/ghi `CSV`. |
| Kiến trúc `OOP` (`OOP Architecture`) | 25% | Thuần `class` (bỏ `struct`), đóng gói `private`/`protected`, đa hình qua lớp cơ sở trừu tượng, dùng `STL` và đọc/ghi tệp. |
| Quy trình Git (`Git Workflow`) | 15% | Từng thành viên commit bằng tài khoản riêng, không đẩy trực tiếp lên `main`, tách nhánh và mở `Pull Request`. |
| Báo cáo và demo (`Report & Demo`) | 10% | Báo cáo rõ ràng, chạy thử trực tiếp không lỗi và giải thích được logic mã nguồn. |

## Phân công nhóm

Danh sách lớp của Nhóm 2 có 6 người. Năm thành viên (`TV1`–`TV5`) tham gia làm đồ án, còn `Ngô Viết Hoài` (`K26DTCN262`, trạng thái `Cấm thi`) mất liên lạc nên không phân công phần việc (`PR #3`, `584d85c`):

| Mã | Thành viên | Vai trò và phần việc phụ trách |
| :--- | :--- | :--- |
| `TV1` | Lê Minh Hồng Đức (`@ducle2502`) | Trưởng nhóm: soạn `ADR-0001`, cố định 18 tệp `.h`, `CMake`, `CI`, `Dashboard`, `AppController`, `main.cpp`, duyệt `PR` và demo. |
| `TV2` | Nguyễn Huy Hoàng (`@hoang12122`) | Quản trị kho: tạo repo `26fe0e4`, quản trị cấu hình kho, chạy thử `Windows`/`macOS`, viết `NetworkDevice`, `DeviceManager`, `AppState`, viết kiểm thử chéo cho `TV3`. |
| `TV3` | Lê Văn Đức | Viết `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor` và viết kiểm thử chéo cho `TV4`. |
| `TV4` | Nguyễn Thu Hà (`@ntha152300`) | Viết `AlertRecord`, `AlertManager`, `LANScanner`, `PortScanner` và viết kiểm thử chéo cho `TV5`. |
| `TV5` | Trần Quốc Đăng | Viết `StorageService`, `StatisticsManager`, bổ sung dữ liệu mẫu `data/devices.csv`, viết kiểm thử chéo cho `TV2` và tổng hợp báo cáo. |

Bốn thành viên `TV2`–`TV5` viết kiểm thử chéo xoay vòng trong `tests/` để người viết mã nguồn không tự viết `unit test` cho phần mình làm.

## Các mốc chính

### 06/11: Duyệt đề tài

Nguyễn Huy Hoàng (`TV2`) khởi tạo kho `Network-monitoring` ở commit `26fe0e4`. Khi nhóm đề xuất đề tài, giảng viên yêu cầu chương trình phải gửi `Ping` thật và quét thiết bị thật trong cùng lớp mạng thay vì chỉ mô phỏng. Nhóm chấp nhận điều kiện này nên đưa phần gọi trực tiếp `API` mạng của hệ điều hành và quét trên luồng nền vào danh sách tính năng bắt buộc (nhóm tiêu chí nghiệp vụ `25%`).

### 10/11: Thống nhất kiến trúc C++17

Lê Minh Hồng Đức (`TV1`) đẩy trực tiếp 16 commit (`a4b520d`–`09af89e`) lên `main` trong giai đoạn khởi tạo để dựng hệ thống biên dịch và quy ước mã nguồn trước khi vào phần nghiệp vụ:

- Thiết lập `CMakePresets.json`, `.clang-format`, `.clang-tidy`, quy trình `GitHub Actions` cho `Linux`, `macOS`, `Windows`, cùng `ADR-0001` và `CONTRIBUTING.md`. Ở commit `09af89e`, `TV1` chỉnh lại hệ điều hành chạy thử của `TV2` sang `Windows` và `macOS`.
- Cắt bỏ `Boost.Asio` và quét cổng `UDP` khỏi thiết kế ban đầu trong `ADR-0001` và `docs/architecture.md` (khởi tạo ở `48b6cd2`, tinh giản tại `9464242` và `a372e14`). Trên `Windows` dùng `Visual Studio`, việc cài `Boost` dễ vướng lỗi đường dẫn. Riêng `UDP` không có cơ chế bắt tay nên khó phân biệt cổng đang mở nhưng không phản hồi với cổng bị tường lửa chặn. Nhóm chuyển sang dùng `WinSock2`/`iphlpapi` (`Windows`) và `POSIX socket` (`macOS`/`Linux`), còn `CMake` tự tải `FTXUI` và `GoogleTest` qua `FetchContent`.
- Áp dụng chuẩn `OOP` (`25%`): mọi thực thể đều viết bằng `class` (bỏ `struct`), giữ biến thành viên ở `private`/`protected`, kế thừa lớp trừu tượng `NetworkMonitor` và xử lý dữ liệu bằng `STL` và `std::ifstream`/`std::ofstream`.

### 19/11: Pull Request đầu tiên

Nguyễn Thu Hà (`TV4`, tài khoản `@ntha152300`, hiện trên bảng thành viên `README.md` vẫn để `<@github>` chờ cập nhật cùng đợt nộp chính) mở sớm `PR #1` trên nhánh `feature/k26dtcn280` với `AlertRecord` (`2eccb30`) và `AlertManager` (`07ec496`). Mã nguồn đã có hai trạng thái `Active`/`Resolved`, bộ đếm lỗi `failureCounts_`, `hasActiveAlert()` và `recordRecovery()`. Do `PR #1` mở trước khi có `CMakeLists.txt` (`PR #4`) và đặt `AlertManager.h` trong `src/core/` thay vì `include/`, nhóm tạm giữ `PR #1` ở trạng thái mở để `TV4` chỉnh lại cho khớp với bộ tệp `.h` mới.

### 28/11: Dựng khung mã nguồn

Trong ngày 28/11, `TV1` mở và tự gộp các `Pull Request` từ `#2` đến `#6` để dựng xong khung mã nguồn cho nhóm (các thành viên `TV2`, `TV3`, `TV5` hiện chưa có commit nghiệp vụ hoặc kiểm thử trên `main`):

- Gộp `PR #2` (`7df9034`, gộp `97fa4d3`) để thêm banner vào `README.md` và `PR #3` (`2b8c412`, gộp `584d85c`) để phân công lại `TV5` theo đúng danh sách lớp.
- Trong `PR #4` (`616f64f`, sửa định dạng `999542a`, gộp `2d70767`), `TV1` cố định `18` tệp `.h` trong `include/` để tránh lệch chữ ký hàm khi ghép mã nguồn cuối kỳ. Để tương thích với chữ ký cũ từ `PR #1`, `TV1` chuyển `AlertManager.h` lên `include/` và đặt `hasActiveAlert()` ở phạm vi `public`. Ngoài ra, `TV1` thêm tham số mặc định cho hàm khởi tạo, `processProbeResult()` với ngưỡng trễ `200,0 ms` cùng các hàm truy vấn và nạp lại dữ liệu. Trên nhánh này, `TV1` hoàn thiện phần điều phối và giao diện (`Dashboard.cpp`, `AppController.cpp`, `main.cpp`), `2` dòng mẫu khởi đầu của `data/devices.csv`, `4` bài kiểm tra `CompilesAndLinks` và `13` tệp khung `// TODO` cho `TV2`–`TV5`.
- Qua `PR #5` (`1352cf2`, gộp `2a057e4`), một commit dọn tệp đẩy trực tiếp trên `main` (`3955bf3`) và `PR #6` (`8cf4c63`..`1dc6798`, gộp `38201ce`), trưởng nhóm hoàn tất `4` tệp PDF hướng dẫn (`TV2`–`TV5`) trong `docs/guides/`. Quy ước mới yêu cầu nộp 2 đợt (`feat/...` trước rồi tới `test/...`) để tránh lỗi `CI`. Toàn bộ `PR #2`–`#6` đều gộp bằng `Create a merge commit` nên lịch sử từng commit vẫn còn nguyên trên `main`.

## Lỗi kỹ thuật đã xử lý

### Treo luồng trong AppController

Khi kiểm tra hàm `AppController::startProbeCycle()` ở `616f64f`, `TV1` phát hiện lỗi treo luồng (`deadlock`) khi chạy cờ `--smoke` trên cả `GCC` và `MSVC`. Hàm giữ `std::lock_guard<std::mutex>` trên `controllerMutex_` nhưng lại gọi `notifyUi()`, trong khi chính `notifyUi()` cũng chiếm lại `mutex` đó để sao chép `onStateChanged_`. `TV1` thu gọn khối khóa quanh phần cập nhật kết quả, cảnh báo và trạng thái, thoát khối để nhả khóa rồi mới gọi `notifyUi()`. Cờ `--smoke` trên `main` hiện chưa thể chạy qua hết lượt kiểm tra vì `13` tệp nghiệp vụ của `TV2`–`TV5` vẫn là khung `// TODO`.

### Lỗi clang-format trên CI

Khi mở `PR #4`, cả 3 bước biên dịch `Linux`, `Windows` và `macOS` đều đạt, nhưng `Format Check` báo lỗi ngay bước đọc cấu hình. Nguyên nhân là `clang-format 21.1.8` trên `ubuntu-latest` không nhận tùy chọn `RefQualifierAlignment: Left` đang khai báo trong `.clang-format`. `TV1` đẩy commit sửa `999542a` xóa tùy chọn này và định dạng lại 4 tệp `.cpp`. Tất cả 4 bước `CI` đều đạt trước khi gộp vào `main`.

## Hiện trạng theo khung điểm

Tính đến `28/11/2026` (commit `38201ce` trên `main`), mức hoàn thành theo 5 tiêu chí như sau:

| Tiêu chí | Đã có trên `main` | Việc cần làm tiếp để đạt 10/10 |
| :--- | :--- | :--- |
| Chạy ổn định (25%) | Đã tách phạm vi `mutex` trong `AppController.cpp`, đạt 4 bài kiểm tra `CompilesAndLinks` trên 3 hệ điều hành. | Gộp mã nguồn để chạy hết 3 lượt `--smoke` và kiểm thử đủ các tình huống lỗi `IPv4`, dừng quét, mất mạng. |
| Nghiệp vụ (25%) | Hoàn chỉnh 3 tệp điều phối/giao diện (`Dashboard.cpp`, `AppController.cpp`, `main.cpp`), còn `13` tệp `.cpp` nghiệp vụ là khung `// TODO` (`0/7` nghiệp vụ thật đã chạy). | `TV2`–`TV5` gộp đủ mã nguồn (`Ping` thật, quét `/24`, `TCP`, cảnh báo, `CSV`) vào `main`. |
| Kiến trúc `OOP` (25%) | Cố định `18` tệp `.h` trong `include/` (chỉ dùng `class`, `enum class`), tách `NetworkMonitor` trừu tượng. | Cài đặt đầy đủ các lớp trong `src/`, dùng `STL`, đọc/ghi `CSV` và xử lý ngoại lệ. |
| Quy trình Git (15%) | `TV2` tạo kho `26fe0e4`, `TV4` mở `PR #1`, `TV1` mở và gộp `PR #2`–`#6` (nhưng từng đẩy trực tiếp `16` commit ngày `10/11` và `3955bf3` lên `main`). | Bật khóa bảo vệ nhánh `main`, xử lý `PR #1`, `TV2`–`TV5` đẩy đủ nhánh `feat/...` và `test/...` bằng tài khoản riêng. |
| Báo cáo và demo (10%) | Đủ `README.md`, `ADR-0001`, `dev-diary.md` và `4` tệp PDF hướng dẫn (`TV2`–`TV5`) trong `docs/guides/`. | Chạy thử bản hoàn chỉnh trên `main`, chụp màn hình thực tế, hoàn thiện báo cáo và tập trình bày demo 5 phút. |
