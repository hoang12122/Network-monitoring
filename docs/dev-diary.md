# Nhật ký phát triển dự án Network Monitor

Người ghi chép: Lê Minh Hồng Đức (`TV1`, trưởng nhóm, tài khoản `@ducle2502`, [leminhhongduc.com](https://leminhhongduc.com))

Khoảng thời gian: 06/11/2026 đến 28/11/2026.

Tài liệu này ghi lại quá trình Nhóm 2 xây dựng đồ án `netmonitor` (`C++17`) cho học phần `INT1339` (3 tín chỉ). Toàn bộ quyết định kỹ thuật, lỗi phát sinh và phân công (`TV1` đến `TV5`) đều đối chiếu theo lịch sử Git và khung điểm của môn học.

## Khung điểm đồ án

Theo đề cương `INT1339`, đồ án hướng đối tượng chiếm `20%` tổng điểm học phần (thuộc khối đánh giá quá trình). Ngay từ đầu, nhóm bám sát 5 tiêu chí chấm điểm sau:

| Tiêu chí | Trọng số | Yêu cầu bắt buộc từ đề tài và giảng viên |
| :--- | :---: | :--- |
| Chạy ổn định (`Runs & Stability`) | 25% | Biên dịch không cảnh báo, xử lý đầu vào lỗi và không treo hay sập khi chạy. |
| Nghiệp vụ (`Business Requirements`) | 25% | Đủ quản lý thiết bị, `Ping` thật, quét mạng nội bộ thật, kiểm tra `TCP`, cảnh báo, thống kê và `CSV`. |
| Kiến trúc `OOP` (`OOP Architecture & Quality`) | 25% | Chỉ dùng `class` (bỏ `struct`), đóng gói `private`/`protected`, đa hình qua lớp cơ sở trừu tượng, dùng `STL` và đọc/ghi tệp. |
| Quy trình Git (`Git Workflow & History`) | 15% | Từng thành viên tự đẩy commit từ tài khoản riêng, không đẩy trực tiếp lên `main`, tách nhánh và mở `Pull Request`. |
| Tài liệu và trình diễn (`Report & Demo`) | 10% | Báo cáo, nhật ký rõ ràng, chạy demo trực tiếp trôi chảy và giải thích được logic mã nguồn. |

## Ngày 06/11/2026: Khởi tạo kho và chốt điều kiện duyệt đề tài

Nhóm khởi tạo kho `Network-monitoring` tại commit `26fe0e4` (`TV2`, `@hoang12122`) và gửi đề xuất đề tài giám sát mạng cơ bản bằng `C++17` lên giảng viên. Khi xem bản đề xuất, thầy hỏi chương trình có tự gửi `Ping` và quét thiết bị thật trong cùng lớp mạng hay chỉ giả lập. Nhóm xác nhận làm thật cả hai phần. Thầy duyệt đề tài ngay buổi đó.

Vì yêu cầu đó, nhóm không thể giả lập hoặc gọi ké lệnh `ping` bên ngoài. Mình đưa phần gọi trực tiếp `API` mạng và quét đa luồng ở nền vào tính năng bắt buộc. Nhóm chỉ giữ lại lớp mô phỏng cho phần `unit test` tự động.

## Ngày 10/11/2026: Tinh gọn kiến trúc và chốt vòng kiểm thử chéo

Trong ngày 10/11, mình đẩy liên tiếp 16 commit (`a4b520d` đến `09af89e`) để dựng xong cấu hình `build`, chuẩn hóa kiến trúc `OOP` và quy trình `Pull Request` trước khi cả nhóm viết mã nghiệp vụ.

### Cấu hình biên dịch đa nền tảng và tài liệu thiết kế

Mình thiết lập `.clang-format`, `.clang-tidy`, `CMakePresets.json` và quy trình `GitHub Actions` cho `Linux`, `macOS`, `Windows` (`a4b520d`, `652877a`, `4d66299`). Các tài liệu nền gồm `docs/architecture.md`, `ADR-0001`, `CONTRIBUTING.md` và `README.md` song ngữ cũng hoàn thành trong ngày (`48b6cd2`, `8fcce8e`). Vì đa số thành viên dùng Windows hoặc macOS, commit `09af89e` điều chỉnh cột nền tảng chạy thử của `TV2` trên `README.md` sang hai hệ điều hành này.

### Lý do bỏ Boost và quét cổng UDP khỏi thiết kế v3

Bản đề xuất thiết kế `v3` (trước khi chốt `ADR-0001`) dự kiến dùng `Boost.Asio` cùng tính năng quét cổng `UDP` dự phòng. Tuy nhiên, cài `Boost` trên Windows với Visual Studio rất hay vướng lỗi đường dẫn. Các bạn mới làm quen lập trình dễ mất cả buổi sửa môi trường thay vì viết mã. Còn với `UDP`, vì không có bước bắt tay kết nối nên khó phân biệt cổng đang mở nhưng không phản hồi với trường hợp bị tường lửa chặn gói tin.

Nhóm loại bỏ hẳn `Boost` lẫn phần `UDP` tại hai commit `9464242` và `a372e14`. Theo `ADR-0001`, phần đo mạng gọi trực tiếp `WinSock2` cùng `iphlpapi` trên Windows và `POSIX socket` trên macOS/Linux, còn thư viện `FTXUI` với `GoogleTest` do `CMake` tự tải qua `FetchContent`. Máy có trình biên dịch, `CMake` và mạng là chạy được. Nhóm bỏ được khâu cài thư viện ngoài.

### Chuẩn hóa lớp OOP và vòng kiểm thử chéo

Để đáp ứng chuẩn `OOP` của môn học, mọi thực thể và lớp xử lý đều viết bằng `class` (bỏ hẳn `struct`), giữ biến thành viên ở `private` hoặc `protected`. Các lớp đo (`PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`) kế thừa lớp trừu tượng `NetworkMonitor` để gọi đa hình. Dữ liệu trong bộ nhớ xử lý qua `std::vector`, `std::map`, `<algorithm>`, còn phần lưu trữ `CSV` dùng `std::ifstream` và `std::ofstream`.

Từ commit `56f323d` đến `8b9e89b`, nhóm chia 5 vai trò (`TV1`–`TV5`) và cập nhật `CODEOWNERS` (danh sách tài khoản đầy đủ nằm tại `README.md` và `CONTRIBUTING.md`). `TV1` phụ trách khung lõi, giao diện `Dashboard` và bộ kiểm tra biên dịch cơ bản. Bốn thành viên `TV2`–`TV5` kiểm thử chéo xoay vòng trên 4 tệp trong `tests/` để người viết mã không tự viết bài kiểm tra cho phần của mình.

## Ngày 19/11/2026: Tiếp nhận Pull Request đầu tiên về cảnh báo

Thành viên `TV4` (`@ntha152300`) mở `Pull Request #1` sớm nhất trên nhánh riêng với hai lớp `AlertRecord` (`2eccb30`) và `AlertManager` (`07ec496`). Phần mã này đã có đủ hai trạng thái `Active`/`Resolved`, bộ đếm lỗi liên tiếp `failureCounts_`, hàm kiểm tra trùng `hasActiveAlert()` và hàm ghi nhận khôi phục `recordRecovery()`.

Khi rà soát để chuẩn bị ghép khung chung, mình ghi nhận hai điểm cần chỉnh gồm đưa `AlertManager.h` từ `src/core/` lên `include/` và bổ sung phương thức nhận trực tiếp `ProbeResult`. Nhóm vẫn giữ mở `Pull Request #1` để `TV4` đối chiếu hoặc tách nhánh cập nhật phần quét mạng `LANScanner`, `PortScanner` sau khi khung lõi lên `main`.

## Ngày 28/11/2026 (sáng – đầu chiều): Chốt thành viên, dựng khung lõi và xử lý hai sự cố

### Đổi banner README và cập nhật danh sách thành viên

Buổi trưa, `Pull Request #2` (commit `7df9034`, merge `97fa4d3`) thay ảnh tĩnh đầu `README.md` bằng banner terminal động cho hai nền sáng và tối. Tiếp đó, `Pull Request #3` (commit `2b8c412`, merge `584d85c`) cập nhật danh sách thành viên Nhóm 2 làm căn cứ chấm điểm. Thực tế có `5/6` thành viên tham gia thực hiện `TV1`–`TV5`. Một thành viên không liên hệ được nên nhóm không giao mô-đun để giữ tiến độ. Các thay đổi được đồng bộ vào `CONTRIBUTING.md`, `CODEOWNERS` và mẫu Issue.

### Cố định 18 tệp `.h` và giữ tương thích Pull Request #1

Nếu để từng thành viên tự đặt chữ ký hàm rồi cuối kỳ mới ghép, rủi ro lệch kiểu dữ liệu rất cao. Trong `Pull Request #4` (commit `616f64f`, sửa định dạng `999542a`, merge `2d70767`), mình chốt xong toàn bộ 18 tệp `.h` trong `include/` cùng `CMakeLists.txt`. Bản này cũng có phần vỏ giao diện `Dashboard`, bộ điều phối `AppController`, `src/main.cpp`, 4 bài kiểm tra biên dịch/liên kết `CompilesAndLinks` (đều đạt) và phần khung `// TODO` cho bốn phân hệ `TV2`–`TV5`.

Với `AlertRecord` và `AlertManager`, bộ `.h` giữ tương thích lời gọi từ `Pull Request #1`, chuyển `AlertManager.h` lên `include/` và mở `public` cho `hasActiveAlert()`. Ngoài ra, mình thêm tham số mặc định cho hàm khởi tạo, bổ sung `processProbeResult()` với ngưỡng trễ `200,0 ms` cùng các hàm truy vấn và nạp lại dữ liệu. Phần mã đã nộp của `TV4` vẫn khớp chữ ký.

### Sự cố 1: Lỗi treo luồng trong AppController và giới hạn kiểm thử hiện tại

Để thử luồng điều phối mà không cần mở màn hình tương tác, `src/main.cpp` có cờ `--smoke` chạy 3 lượt đo bằng `SimulationMonitor`. Lần chạy thử đầu tiên trên bản dựng cục bộ bị treo ngay ở lượt đo đầu tiên. Hiện tượng xảy ra giống hệt nhau trên cả `GCC 16` lẫn `MSVC`. Truy vết trong `AppController::startProbeCycle()` cho thấy hàm đang giữ khóa `std::lock_guard<std::mutex>` trên `controllerMutex_` nhưng lại gọi `notifyUi()`, trong khi chính `notifyUi()` cũng khóa lại chính `mutex` đó để sao chép `onStateChanged_`.

Do `std::mutex` không cho phép một luồng tự khóa hai lần liên tiếp, luồng xử lý bị treo cứng (`self-deadlock`). Mình thu gọn khối khóa quanh phần cập nhật kết quả, cảnh báo và trạng thái, thoát khối để nhả khóa xong mới gọi `notifyUi()`. Sau khi sửa trên bản thử nghiệm cục bộ đầy đủ (trước khi tách phần khung `// TODO` đưa lên `main`), cờ `--smoke` chạy trơn tru và lượt thử `ICMP Ping` ghi nhận `2,0 ms` tới `router/gateway` `192.168.1.1` cùng `0,5 ms` tới `127.0.0.1`. Tuy nhiên, trên `main`, các phân hệ `TV2`–`TV5` hiện vẫn ở dạng khung `// TODO` nên `Ping` thật và `--smoke` chưa chạy đủ dữ liệu từ `main`.

### Sự cố 2: Lỗi bước Format Check trên GitHub Actions

Khi mở `Pull Request #4`, cả 3 bước `build` trên `Linux`, `Windows` và `macOS` đều đạt, nhưng `Format Check` báo lỗi ngay lúc đọc cấu hình. Nguyên nhân là môi trường `ubuntu-latest` chạy `clang-format 21.1.8` đã bỏ tùy chọn `RefQualifierAlignment: Left` trong `.clang-format`. Mình đẩy commit sửa riêng `999542a` xóa dòng này (giữ `PointerAlignment: Left`) và định dạng lại `AppController.cpp`, `StatisticsManager.cpp`, `main.cpp`, `Dashboard.cpp`. Cả 4 bước kiểm tra sau đó đều đạt. Nhánh được gộp ở commit `2d70767`.

## Ngày 28/11/2026 (chiều): Bộ hướng dẫn người mới, hai vòng tinh gọn và dọn nhánh

Để các bạn chưa từng dùng Git hay `CMake` nắm được cách cài máy và nộp bài, mình thêm nhật ký phát triển cùng tài liệu hướng dẫn vào `docs/` qua `Pull Request #5` (commit `1352cf2`, merge `2a057e4`). Do nhóm kiểm thử chéo theo vòng tròn, quy trình tách làm 2 đợt. Các bạn nộp xong nhánh cài đặt (`feat/...`) vào `main` rồi mới mở nhánh kiểm thử (`test/...`) để `CI` không báo lỗi thiếu mã nguồn phụ thuộc.

Ngay sau khi gộp `Pull Request #5`, mình thực hiện một commit dọn trực tiếp trên `main` (`3955bf3`) để gỡ tệp hướng dẫn riêng của trưởng nhóm khỏi `docs/guides/`. Thao tác dọn dẹp này là ngoại lệ nhỏ giúp thư mục công khai chỉ còn đúng 4 tệp cho `TV2`–`TV5`. Các chỉnh sửa sau đó đi đúng quy trình `Pull Request`.

Khi rà lại 4 tệp PDF cho người mới dùng Git và `CMake`, mình chỉnh gọn thêm hai lượt ở `Pull Request #6` (các commit `8cf4c63`, `459f287`, `1dc6798`, merge `38201ce`). Lượt đầu bỏ toàn bộ đoạn nhắc tới tệp tham khảo ngoài kho chung. Lượt sau rút mỗi bản PDF từ bản nháp 7 trang (khoảng 2.600 từ) xuống 6 trang (khoảng 1.300 từ). Nội dung mới đi theo 5 bước tuyến tính và bớt chi tiết `API` chưa cần lúc khởi đầu.

Sau khi `main` chạy xanh ở `38201ce`, mình xóa 3 nhánh đã gộp (`feat/tv1-core-scaffold`, `docs/dev-diary-and-guides`, `docs/clean-public-guides`) cả ở máy cá nhân lẫn trên GitHub. Mọi lịch sử commit vẫn còn nguyên trên `main`. Nhóm dùng `Create a merge commit` để giữ đủ đóng góp của từng người.

## Đối chiếu hiện trạng theo khung điểm và việc còn lại

Tính đến ngày `28/11/2026` tại commit `38201ce` trên `main`, mức hoàn thành thực tế đối chiếu theo 5 tiêu chí chấm điểm như sau:

| Tiêu chí (Trọng số) | Đã kiểm chứng trên `main` | Phần chưa hoàn thành |
| :--- | :--- | :--- |
| Chạy ổn định (25%) | Đã sửa `self-deadlock` trong `AppController` và đạt 4 bài `CompilesAndLinks` trên 3 hệ điều hành. | Chưa kiểm thử xử lý lỗi `IPv4`, ngắt mạng và độ trễ cao trên `main`. |
| Nghiệp vụ (25%) | Mới hoàn thiện vỏ `Dashboard`, `AppController`, `main.cpp` và khung `// TODO` (`0/7` nghiệp vụ thật đã chạy trên `main`). | Chưa gộp phần cài đặt `TV2`–`TV5` (`Ping` thật, quét LAN, `TCP`, cảnh báo, `CSV`) vào `main`. |
| Kiến trúc `OOP` (25%) | Đã cố định 18 tệp `.h` trong `include/` (bỏ `struct`, chỉ dùng `class` và `enum class`) và tách `NetworkMonitor` trừu tượng. | Hoàn tất thân lớp trong `src/`, `STL`, đọc/ghi tệp `CSV` và xử lý ngoại lệ. |
| Quy trình Git (15%) | `TV1` đã gộp `PR #2`–`#6` bằng `Create a merge commit` (xanh cả 4 bước `CI`), `TV2` khởi tạo repo, `TV4` đã mở `PR #1`. | `TV3`, `TV5` chưa đẩy commit, nên nhóm cần dứt điểm `PR #1` rồi hoàn tất Đợt 1 và Đợt 2 (không đẩy thẳng lên `main`). |
| Tài liệu và trình diễn (10%) | Đủ `README.md`, `ADR-0001`, nhật ký này và 4 PDF hướng dẫn (mỗi bản 6 trang). | Chạy thử tổng thể bản hoàn chỉnh trên `main`, chụp màn hình thực tế, viết báo cáo cuối kỳ và làm slide. |

### Việc cần hoàn tất trước ngày chấm bài

- Xử lý xong `Pull Request #1` rồi để `TV2`–`TV5` tách nhánh từ `main` (`38201ce`) nộp Đợt 1 (`feat/...`), bảo đảm không phát sinh cảnh báo biên dịch và đạt chuẩn `clang-format`.
- Khi đủ 4 nhánh Đợt 1 vào `main`, từng thành viên mở nhánh Đợt 2 (`test/...`) hoàn thiện đủ 4 tệp kiểm thử chéo trong `tests/` để kiểm chứng toàn bộ bằng `ctest` trên `GitHub Actions`.
- Chạy kiểm tra thực tế trên mạng nội bộ với các tình huống nhập sai `IPv4`, dừng quét giữa chừng và ngắt thiết bị đích để xác nhận việc sinh cảnh báo cùng xuất tệp `CSV`.
- Tổng hợp số liệu đo thực tế cùng ảnh chụp màn hình `FTXUI` vào báo cáo cuối kỳ, rồi chạy thử phần demo và thuyết trình 5 phút.
