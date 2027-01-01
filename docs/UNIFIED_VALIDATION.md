# Eye Horus RC14 Unified — hồ sơ kiểm thử

## Phạm vi hợp nhất

Nguồn chính: `Network Monitoring/EyeHorus_v2_RC14_FullSource/EyeHorus-RC14` trong RAR người dùng cung cấp. Đây là source Full RC14 đã chứa RC7–RC14 và Core/Dashboard gốc. Các cây Network-monitoring cũ, Native Validation, bản ZIP, patch cũ, cache NMake và `.git` không được sao chép sang cây bàn giao. Các bản 2026-11-29 (Unified CPP17), Subnet Dynamic, MAC Lookup/HealthCheck, Native WiFi và Patch Fix V2 có kiến trúc hoặc implementation cũ/khác; không trộn đè lên RC14. Không tuyên bố đã chuyển mọi tính năng độc lập (ví dụ UDP monitor riêng) từ những bản thử nghiệm đó sang RC14. Giữ license và tài liệu lịch sử nguồn chính. Data mẫu mặc định chỉ còn loopback bị vô hiệu hóa.

## Thay đổi RC14 Unified

- CMakePresets cho Visual Studio 2022 x64 và Ninja, Core/Full tách thư mục build. BUILD_WINDOWS.cmd kiểm tra lỗi từng bước, không chuyển mode tự động; SDK cài riêng. Sửa nguyên nhân chọn NMake không mong muốn trong preset và tài liệu, không thay thế compiler.
- `eye_horus` là executable đóng gói chính. `--check`, `--admin`, `--ops`, `--dashboard` điều phối các entry point C++ hiện có; `--dashboard` chỉ khả dụng với Full đã build. Giữ các target cũ phục vụ tương thích/test. Hợp nhất điểm khởi chạy không đồng nghĩa GUI và Runtime đã dùng chung toàn bộ state SQLite trực tiếp.
- Test AppController thực tế bằng SimulationMonitor: 270 chu kỳ × 17 probe = 4.590 kết quả, buffer UI giới hạn 4.096, checkpoint giữ 256 health sample mới nhất, sequence và timestamp cuối = 270. Không gửi traffic thực tế.
- CI thay workflow cũ bằng Core Linux, Full Linux/macOS/Windows, có trigger release/**. Thay kiểm tra class-only (không phù hợp struct dữ liệu RC14) bằng kiểm thử build/test; chưa xác minh workflow trên GitHub, vẫn cần review format/static analysis độc lập.
- CPack cài đúng một executable public; runtime dependency ngoài vẫn có thể cần thiết. Source ZIP không chứa các executable hay package khác, để dễ đưa lên Git.

## Kết quả thực thi trong môi trường bàn giao

| Gate | Kết quả | Giới hạn |
|---|---|---|
| GCC 14.2 Linux Release Core | PASS 109/109 | Initial clean build + final incremental rebuild; warnings-as-errors, SQLite/OpenSSL bắt buộc, PCAP OFF |
| Clang Linux Debug Core ASan/UBSan | PASS 109/109 | Clean build, warnings-as-errors; PCAP OFF |
| Direct publication qua AppController | PASS | 270 chu kỳ, 4.590 probe giả lập; vượt 4.096 record display buffer; không phải soak test hardware |
| CPack ZIP và smoke sau giải nén | PASS | Một executable Linux, demo/check/admin/ops help; Core dashboard trả 3 như thiết kế |
| Full FTXUI/GoogleTest | BLOCKED | CMake FetchContent không phân giải được github.com; chưa build GUI hợp nhất |
| Windows/macOS | PENDING | Preset và code có sẵn, chưa chạy trên OS tương ứng |
| Live libpcap/Npcap / Net-SNMP | PENDING | Thiếu SDK/lab, không có kiểm thử live |
| Wi-Fi thiết bị thật / topology vật lý | PENDING | Cần bằng chứng lab được phép; fixture không thay thế thiết bị thật |
| Independent security audit | PENDING | Sanitizer và rà soát nội bộ không thay thế đánh giá độc lập |

Bản này không được gọi là Stable. Source Full đã hợp nhất không đồng nghĩa installer Windows self-contained hoặc Full Build đã nghiệm thu.

Tài liệu này ghi lại kết quả của gói RC14 Unified. Từ RC15, kết quả build và kiểm thử trên ba hệ điều hành nằm ở tab Actions của repository.
