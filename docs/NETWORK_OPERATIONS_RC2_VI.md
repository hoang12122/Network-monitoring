# Network operations v2.0 RC2

Phạm vi: chạy local trên mạng được cấp quyền quản lý. Không tự động dò toàn bộ mạng, không tự nâng quyền, không lưu nội dung gói tin. C++17/CMake, giữ layout repository. Đây là release candidate chưa nghiệm thu production.

## Vận hành

- `N`/`D` trên Dashboard: đọc địa chỉ interface IPv4, CIDR thực, bảng route quan sát được và DNS cấu hình; `j/k` chọn interface, `D` bắt đầu discovery đúng phạm vi local, giới hạn 1024 host. Nếu lớn hơn, chọn CIDR con qua CLI `--discover <CIDR>`. Không quét ngoài subnet của interface đã quan sát. API /24 cũ vẫn tồn tại để tương thích các caller và test cũ.
- `--network-info`: inventory local, không gửi probe; `--route <IPv4>`: tra cứu route quan sát theo longest prefix và metric, không phải traceroute. Linux đọc main IPv4 route; Windows GetIpForwardTable2; macOS on-link + default gateway. Policy route, VRF, ECMP, split DNS và physical topology chưa xác minh.
- `--capture-interfaces`: danh sách interface do backend cung cấp; `--capture <name>`: 5s capture, tối đa 100.000 frame. Không promiscuous, không monitor mode, không ghi PCAP, không giữ payload hay địa chỉ nguồn/đích; thống kê EtherType, ARP, IPv4/IPv6, TCP/UDP/ICMP, SYN/RST, frame truncated và drop do backend báo. Header IPv6 extension/VLAN được xử lý có giới hạn, fragment không tái lắp. Chỉ thấy frame được interface/driver cấp, không cam kết bắt tất cả mạng. Linux có AF_PACKET fallback; Windows/macOS cần SDK libpcap/Npcap đúng nền tảng và quyền được cấp. Không vượt quyền truy cập; nếu lỗi hiển thị lý do.
- `Space`: chỉ chạy chu kỳ trên thiết bị đã cấu hình; `P`: chu kỳ; `Enter`, `J`: báo cáo SLI dịch vụ đã ghi. `--history <IPv4:port>` xem báo cáo 30 ngày và tối đa 7 daily bucket có dữ liệu. TCP connect không xác nhận sức khỏe ứng dụng, DNS cấu hình không xác nhận DNS health, không tự dò tất cả cổng. RF, Wi-Fi, MAC giữ như RC1.

## SQLite và 99,9%

SQLite >=3.38 là dependency native C API, lớp ứng dụng C++17. Lưu mẫu ICMP/TCP đã commit với timestamp epoch giây trong `operations-v1.sqlite3`, bảng trạng thái và chuyển trạng thái theo IP/port. 3 thất bại TCP liên tiếp -> active, 2 thành công -> phục hồi. Lỗi phép đo reset streak nhưng không resolve. Khoảng nghỉ >300s reset streak; trạng thái cũ được đánh dấu stale. Retention 90 ngày dọn tối đa mỗi ngày khi ghi; giới hạn page count, WAL có thể tăng ngoài giới hạn file chính. Báo lỗi ghi, không suy diễn kết quả thiếu. Không phải archive vô hạn, chưa load-test 90 ngày. IP/port có thể được tái sử dụng; không tự nhận dạng lại identity vật lý.

SLI TCP = good/(good+bad), unknown riêng; budget mẫu = 0.001*(good+bad)-bad. Wilson lower 95% tính cả unknown như không thành công, chỉ diễn giải theo giả định IID; mẫu chuỗi thời gian có tương quan. Không đo khoảng thời gian bị bỏ qua, không nội suy missing thành success. Không dùng SLI này để khẳng định uptime theo thời gian. Với 30 ngày, 99,9% availability theo thời gian tương ứng 43 phút 12 giây budget, nếu coverage đầy đủ và định nghĩa downtime đã được xác định. Chưa có điều kiện xác nhận SLA.

## Build và kiểm thử

CMake hiện có 3 chế độ:
- `NETMON_NATIVE_CHECKS_ONLY=ON`: native diagnostics + TCP real loopback, không controller/FTXUI.
- `NETMON_CORE_CHECKS_ONLY=ON`: build toàn bộ controller và kiểm thử tích hợp trên checkout thật, không FTXUI/GoogleTest.
- cả hai OFF: build ứng dụng FTXUI + GoogleTest + controller integration test.

`NETMON_REQUIRE_JOURNAL=ON`: fail nếu thiếu SQLite; `NETMON_REQUIRE_PCAP=ON`: fail nếu thiếu SDK pcap (đặc biệt Windows/macOS). `NETMON_OFFLINE=ON` cần source FTXUI v6.1.9 và GoogleTest v1.15.2 như RC1. Không viết driver thay cho SDK. Tất cả lệnh CMake chạy với C++17 và cảnh báo như lỗi. Xem HUONG_DAN.md của gói để biết lệnh chính xác.

## Kiểm soát an toàn và giới hạn

Input CIDR/IPv4 kiểm tra nghiêm, giới hạn số host, parser kiểm tra bounds và extension depth, capture có giới hạn thời gian/frame, SQLite prepared statements/transaction/NOFOLLOW, lỗi quyền truy cập không tự nâng quyền. Đây là biện pháp giảm rủi ro, không phải bằng chứng không có lỗ hổng. Cần code review, dependency audit, static analysis, fuzzing có coverage, kiểm thử MSVC/AppleClang, chạy FTXUI thật và kiểm thử tải/soak trong môi trường được phép. Không thay đổi cài đặt firewall, switch hoặc driver tự động. SNMP/LLDP/CDP, SPAN/TAP, L7 synthetic check, DNS query, full traceroute, lưu traffic time-series và topology vật lý chưa triển khai; không được coi là tính năng đã hoàn thành.
