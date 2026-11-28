# Nhật ký phát triển dự án Network Monitor

Người ghi chép: Trưởng nhóm (Lê Minh Hồng Đức · [leminhhongduc.com](https://leminhhongduc.com))

Mốc ghi nhận: 06/11/2026 đến 28/11/2026.

Tài liệu này ghi lại các quyết định kỹ thuật, lỗi thực tế khi kiểm thử và cách điều chỉnh quy trình làm việc của Nhóm 2. Mọi mốc thời gian đều bám sát lịch sử commit trên GitHub để các em và giảng viên tiện đối chiếu.

## Ngày 06/11/2026: Khởi tạo repo trên GitHub

Nhóm tạo repo `Network-monitoring` ở commit đầu tiên (`26fe0e4`).

Đề tài `netmonitor` là ứng dụng terminal viết bằng `C++17`, dùng để quản lý thiết bị mạng nội bộ, quét dải `IPv4 /24`, đo `ICMP Ping`, kiểm tra cổng `TCP` và lưu `CSV`.

## Ngày 10/11/2026: Thu gọn phạm vi, bỏ Boost và chốt kiểm thử chéo

### Dựng nền biên dịch cho cả ba hệ điều hành

Trưởng nhóm cấu hình `CMakePresets.json`, `.clang-format`, `.clang-tidy` và quy trình `GitHub Actions` chạy kiểm tra biên dịch trên `Linux`, `macOS` và `Windows`.

Cùng lượt đó, Trưởng nhóm đưa khung thư mục `include/`, `src/`, `tests/` cùng ba tài liệu nền (`docs/architecture.md`, `docs/adr/0001-architecture-and-conventions.md`, `CONTRIBUTING.md`) lên `main`. Cả nhóm từ đó dùng chung một chuẩn mã.

### Quyết định bỏ Boost và quét UDP

Bản nháp đầu tiên dự kiến dùng `Boost.Asio` cho kết nối mạng và thêm cả tính năng quét cổng `UDP`. Hướng đó quá nặng cho đồ án.

Cài `Boost` trên Windows cùng Visual Studio rất hay vướng lỗi môi trường, dễ khiến các em mất hàng giờ sửa cấu hình thay vì tập trung viết mã nghiệp vụ cho đồ án. Với cổng `UDP`, gói tin không có trạng thái kết nối nên khó phân biệt cổng đang mở im lặng với cổng bị tường lửa chặn.

Nhóm cắt bỏ hẳn `Boost` lẫn `UDP` tại commit `a372e14`. Theo `ADR-0001`, mã nguồn chuyển sang gọi trực tiếp socket hệ điều hành (`WinSock2` và `iphlpapi` trên Windows, `POSIX socket` trên macOS và Linux), còn `FTXUI` và `GoogleTest` do `CMake` tự tải qua `FetchContent`.

Máy cài đủ trình biên dịch là chạy được.

### Quy ước hướng đối tượng và vòng kiểm thử chéo

Nhóm thống nhất viết toàn bộ lớp dữ liệu và dịch vụ bằng `class`, bỏ `struct`, đồng thời đặt mọi thuộc tính ở phạm vi `private` hoặc `protected`. Tầng đo mạng kế thừa đa hình từ lớp trừu tượng `NetworkMonitor` gồm `PingMonitor`, `TcpPortMonitor` và `SimulationMonitor`, còn dữ liệu bộ nhớ dùng `std::vector`, `std::map`, `<algorithm>` cùng `std::ifstream` và `std::ofstream`.

Để tránh thói quen tự viết mã rồi tự viết bài kiểm tra theo đúng giả định cũ, nhóm áp dụng vòng kiểm thử chéo (`8b9e89b`). Mỗi em cài đặt một phân hệ riêng và viết bộ `unit test` bằng `GoogleTest` cho phân hệ của một bạn khác trong nhóm.

Trong ngày, nhóm cũng cập nhật lại nền tảng thử nghiệm trên `README.md` sang Windows và macOS (`09af89e`) cho đúng máy các em đang dùng.

## Ngày 19/11/2026: Tiếp nhận Pull Request đầu tiên về cảnh báo

Em phụ trách phân hệ quét mạng và cảnh báo nộp `Pull Request #1` sớm nhất nhóm với hai lớp `AlertRecord` (`2eccb30`) và `AlertManager` (`07ec496`). Mốc này mở đầu phần mã nghiệp vụ.

Phần cài đặt đã có `AlertStatus` gồm hai trạng thái `Active` và `Resolved`, bộ đếm lỗi liên tiếp `failureCounts_`, hàm chống trùng cảnh báo `hasActiveAlert()` và hàm ghi nhận khôi phục `recordRecovery()`. Hai điểm cần chỉnh trước khi ghép vào khung chung là chuyển `AlertManager.h` từ `src/core/` lên `include/` và thêm hàm nhận trực tiếp `ProbeResult` cho `AppController`.

Trưởng nhóm ghi lại hai điểm chỉnh này để xử lý gọn lúc cố định bộ tệp tiêu đề dùng chung, giữ nguyên công sức em đã làm.

## Ngày 28/11/2026: Rà soát danh sách lớp, cố định khung lõi và sửa lỗi treo luồng

### Cập nhật trang giới thiệu và danh sách thành viên

Buổi trưa, nhóm thay ảnh tĩnh đầu `README.md` bằng banner terminal động cho hai giao diện tối và sáng qua `Pull Request #2` (`97fa4d3`). Nối tiếp đó, nhóm rà soát lại danh sách thành viên trên `README.md` và `CONTRIBUTING.md` ở `Pull Request #3` (`584d85c`).

Khi rà soát lại danh sách lớp cho kỳ chấm điểm, nhóm ghi nhận đủ 6 thành viên đăng ký trên `README.md`. Trong đó có 5 thành viên tham gia thực hiện và 1 thành viên chưa liên hệ được nên chưa phân công mô-đun.

### Cố định 18 tệp tiêu đề và giữ tương thích với Pull Request #1

Nếu để từng em tự khai báo tệp tiêu đề riêng rồi mới ghép vào tuần cuối, lỗi lệch tên hàm và kiểu dữ liệu rất khó tránh. Trưởng nhóm cố định trước đủ `18` tệp tiêu đề trong `include/`.

Danh sách gồm `Types.h`, `Target.h`, `ProbeResult.h`, `NetworkDevice.h`, `DeviceManager.h`, `NetworkMonitor.h`, `PingMonitor.h`, `TcpPortMonitor.h`, `SimulationMonitor.h`, `LANScanner.h`, `PortScanner.h`, `AlertRecord.h`, `AlertManager.h`, `StatisticsManager.h`, `StorageService.h`, `AppState.h`, `AppController.h` và `Dashboard.h`.

Đi kèm bộ tiêu đề là `CMakeLists.txt`, giao diện `FTXUI` (`Dashboard`), bộ điều phối `AppController`, `src/main.cpp` và phần khung tạm cho bốn phân hệ còn lại. Với `AlertRecord` và `AlertManager`, bộ tiêu đề giữ nguyên mọi hàm dựng và phương thức từ `Pull Request #1`, chuyển `AlertManager.h` lên `include/` và bổ sung `processProbeResult()` cùng ngưỡng độ trễ cao `200.0 ms`.

Phần mã em đã nộp vẫn ghép khớp hoàn toàn.

### Xử lý lỗi treo luồng trong AppController khi chạy kiểm tra nhanh

Để kiểm tra luồng điều phối mà không cần mở màn hình tương tác, `src/main.cpp` có thêm cờ `--smoke` chạy `3` vòng đo liên tiếp bằng `SimulationMonitor`. Lần chạy đầu lập tức gặp lỗi.

Chương trình dừng treo ngay ở vòng đo đầu tiên trên cả `GCC 16` lẫn `MSVC`. Truy vết luồng nền trong `AppController::startProbeCycle()` cho thấy đoạn mã đang giữ `std::lock_guard<std::mutex>` trên `controllerMutex_` nhưng lại gọi ngay `notifyUi()`, trong khi chính `notifyUi()` cũng xin giữ `controllerMutex_` một lần nữa để sao chép `onStateChanged_`.

Vì `std::mutex` không cho cùng một luồng chiếm lại khóa đang giữ, tiến trình treo cứng do lỗi `deadlock`.

Cách sửa lỗi thực tế khá gọn. Trưởng nhóm thu gọn khối `{ std::lock_guard<std::mutex> lock(controllerMutex_); ... }` quanh phần cập nhật `latestResults_`, `alertManager_.processProbeResult()` và `syncStateLocked()`, thoát khỏi khối để nhả khóa xong mới gọi `notifyUi()`.

Lệnh `--smoke` chạy lại trên `GCC 16` và `MSVC`. Cả hai bản biên dịch đều báo đạt.

### Thử nghiệm đo mạng thực tế trên mạng nội bộ

Trưởng nhóm thử đo thật trên mạng nội bộ.

Cổng mạng `192.168.1.1` phản hồi `ICMP Ping` ở mức `2.0 ms`, còn địa chỉ cục bộ `127.0.0.1` phản hồi ở mức `0.5 ms`. Kết quả xác nhận socket hệ điều hành chạy ổn.

## Chia duyệt Pull Request làm hai đợt và tài liệu phân việc

Thứ tự gộp nhánh quyết định trực tiếp trạng thái của `CI`. Nếu nhánh kiểm thử chéo (`test/...`) gộp vào `main` trước khi mã nguồn đích (`feat/...`) kịp lên, `GitHub Actions` sẽ báo đỏ ngay dù bài kiểm thử không hề sai.

Nhóm tách quy trình nộp bài thành hai đợt:

- **Đợt 1 (`feat/...`)**: Các em hoàn thiện phần cài đặt phân hệ của mình, tự biên dịch cùng kiểm thử tại máy rồi mở `Pull Request` về `main`. Trưởng nhóm rà soát và gộp hết Đợt 1 trước để nhánh chính có đủ mã nguồn chạy thật.
- **Đợt 2 (`test/...`)**: Khi mã nguồn của bạn cùng nhóm đã vào `main`, từng em kéo bản mới về, hoàn thiện bài kiểm thử chéo và mở `Pull Request` thứ hai. Lúc này `CI` trên cả ba hệ điều hành sẽ kiểm chứng trực tiếp.

Trưởng nhóm cũng soạn sẵn bộ hướng dẫn phân việc cho từng vai trò trong `docs/guides/` để các em tự cài công cụ và thao tác Git đúng quy trình.

## Việc cần hoàn thành tiếp theo

- Duyệt và gộp đủ các nhánh cài đặt Đợt 1 (`feat/...`) vào `main`, bảo đảm sạch cảnh báo biên dịch trên `GCC`, `Clang` và `MSVC`.
- Hoàn thiện Đợt 2 cho bốn tệp kiểm thử chéo trong `tests/` và xác nhận toàn bộ `ctest` đều xanh trên `GitHub Actions`.
- Chạy thử các ca lỗi thực tế trên mạng nội bộ gồm nhập sai `IPv4`, rút dây mạng giữa lượt quét và tắt máy đích để kiểm tra cảnh báo.
- Tổng hợp số liệu đo thực tế, ảnh chụp màn hình `FTXUI` rồi hoàn thiện báo cáo và bản trình bày cuối kỳ.
