# Network Monitor v2.0 — Monitoring Engine

Ứng dụng C++17 chạy local. Không cần Python hoặc dịch vụ web. Chỉ giám sát hệ thống thuộc phạm vi được phép quản lý.

## Thao tác

- `Space`: bật/tạm dừng lịch kiểm tra tự động. Mặc định tắt khi mở ứng dụng; xác nhận danh sách thiết bị/cổng trước khi bật. Lịch chỉ kiểm tra thiết bị đã bật, không tự khám phá subnet.
- `P`: đổi khoảng kiểm tra 5/15/30/60 giây (mặc định 15 giây). Khi lượt trước đang chạy, bỏ qua lần kích hoạt; không chạy chồng. Khoảng này là nhịp kiểm tra khả năng khởi động lượt, không bảo đảm chu kỳ hoàn tất đúng số giây.
- `S`: kiểm tra một lượt. `D`: tạm dừng lịch và yêu cầu LAN discovery theo cơ chế /24 gốc. `C`: tắt lịch và hủy lượt đang chạy. `Q`: dừng lịch, hủy và join luồng trước khi thoát.
- `Enter`: chi tiết chất lượng kết nối, trạng thái dịch vụ TCP trong chu kỳ gần nhất, thời điểm kiểm tra/nhìn thấy. `M`: MAC. `W`: Wi-Fi. `F`: RF Diagnostics. `H`: lưu/đọc CSV. Các thao tác khác giữ nguyên.

## Health và dữ liệu

- Online: ICMP phản hồi, các cổng được cấu hình đều phản hồi, RTT không vượt 200 ms.
- Degraded: có bằng chứng phản hồi ICMP/TCP (TCP refused chỉ là phản hồi từ đường mạng, không phải dịch vụ hoạt động), nhưng có vấn đề hoặc thiếu phép đo. Không xem TCP refused là bằng chứng dịch vụ tốt.
- Unreachable: ba chu kỳ liên tiếp đủ phép đo mà ICMP và mọi cổng đã cấu hình đều không phản hồi. Không chứng minh thiết bị bị tắt hoặc mất điện.
- Probe error: không có bằng chứng phản hồi và có lỗi phép đo. Lỗi phép đo làm ngắt chuỗi lỗi trong AlertManager, không tự xóa cảnh báo đang mở.
- Unknown: chưa đủ dữ liệu, phép đo chưa đủ hoặc chưa đạt ngưỡng. Disabled: tắt giám sát.

Một chu kỳ của từng thiết bị được công bố sau khi ICMP/TCP hoàn tất. Nếu người dùng hủy hoặc đổi cổng trong lúc đo, kết quả của chu kỳ đó không được công bố. Kết quả ICMP gốc vẫn lưu đúng vào latestResults và CSV; TCP không ghi đè ICMP. Cảnh báo host sử dụng bằng chứng của cả chu kỳ. AlertManager cũ vẫn theo IP và giữ cơ chế cảnh báo RTT cao; chưa có event riêng bền vững theo từng dịch vụ.

Lịch sử gần nhất tối đa 4096 probe toàn hệ thống. Chỉ số mỗi thiết bị tính trên tối đa 20 mẫu ICMP gần nhất còn trong lịch sử: mất phản hồi = (NoReply + Timeout)/(Responding + NoReply + Timeout). Error không vào mẫu số. RTT chỉ từ Responding có RTT hợp lệ; P95 là nearest rank; jitter là trung bình chênh lệch tuyệt đối giữa hai RTT thành công liên tiếp, không nối qua mẫu lỗi. N/A nếu không đủ dữ liệu. Loss là mất phản hồi ICMP theo mẫu, không phải đo mất gói trên toàn bộ lưu lượng. Last seen gồm bằng chứng phản hồi TCP; Last check là thời điểm mẫu ICMP cuối. Dashboard là trạng thái quan sát gần nhất, có thể cũ khi chưa chạy/tạm dừng hoặc mới nạp CSV. Không tính uptime theo thời gian thực từ lịch sử này.

## Kiểm thử

```sh
cmake -S . -B build/native-check -DNETMON_NATIVE_CHECKS_ONLY=ON -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build build/native-check --config Debug
ctest --test-dir build/native-check -C Debug --output-on-failure --no-tests=error
```

12 test CTest: 8 native diagnostics + 4 engine groups (health, metrics, scheduler, loopback). Test TCP dùng đúng TcpPortMonitor và socket lắng nghe loopback tạo bởi test; không quét mạng bên ngoài. Chế độ native không biên dịch AppController, Dashboard, FTXUI, hoặc 55 GoogleTest gốc.

Full build sử dụng preset gốc; FTXUI v6.1.9 và GoogleTest v1.15.2 cần tải hoặc có sẵn trong chế độ NETMON_OFFLINE. Các cổng chỉ định và phạm vi discovery phải được quản lý cho phép.

## Phạm vi chưa hoàn thành

FTXUI và AppController mới chỉ được tích hợp vào patch, chưa chạy build/render toàn ứng dụng do thiếu phụ thuộc/source checkout. Chưa xác minh MSVC/AppleClang. Chưa hoàn thành NIC RX/TX counters, topology, route/CIDR động, lưu time-series dài hạn, cảnh báo riêng theo dịch vụ, UI tab NOC đầy đủ, refresh live RF; backend RF ath9k vẫn thử nghiệm chưa kiểm thử card vật lý. Không coi phiên bản này đã được nghiệm thu production.
