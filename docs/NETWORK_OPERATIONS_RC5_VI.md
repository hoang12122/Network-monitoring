# Network Monitor v2.0 RC5 — Trạng thái toàn dự án

Baseline GitHub: hoang12122/Network-monitoring, main, d9413d410014cb3ff728a8bd30d028913bd861d7. Các RC trước chưa có trong main tại lần đọc. Bản cập nhật cộng dồn, không push/deploy. C++17 cho toàn bộ mã ứng dụng, CMake là cấu hình build; thư viện native bên ngoài có thể được viết bằng C. Không đổi tên hoặc di chuyển file gốc.

| Phân hệ | Trạng thái trong RC5 | Giới hạn/điều kiện nghiệm thu |
|---|---|---|
| DeviceManager, AppState, AppController | Build Linux GCC/Clang, integration test | Cần chạy suite GoogleTest gốc và test tải/concurrency dài hạn |
| Scheduler/health, RTT/P95/jitter/loss | Native tests, TCP loopback | Chỉ quan sát mẫu; mất phản hồi không đồng nghĩa mất điện |
| TCP service | Kiểm tra kết nối cấu hình, cảnh báo per IP/port | Chưa kiểm tra đầy đủ nội dung HTTP/HTTPS hay mọi ứng dụng |
| CIDR, local interfaces, DNS, route | Module và kiểm thử native Linux | Discovery chọn phạm vi local, giới hạn 1024 host, IPv4 chủ yếu |
| MAC, ARP, Wi-Fi | Parser, backend native | Chưa xác minh card Wi-Fi thật, MAC không định danh thiết bị qua router |
| RF | ath9k PHY experimental, snapshot import | Không có backend RF analog tổng quát; chưa test card thật |
| Packet capture | Backend code trong RC4 kế thừa | Kernel sandbox từ chối capture; Npcap/libpcap chưa có trong môi trường |
| L2/L3/L4 | Ethernet/VLAN/ARP/IP/TCP/UDP headers | Không FCS validation, không IP fragment/TCP stream reassembly |
| L5/L6/L7 | Metadata DNS/HTTP/TLS/DHCP/SSH/NTP/SNMP | Không full DPI, không giải mã dữ liệu riêng tư |
| ICMPv4/v6 | Decoder checksum, Echo, errors, MTU, quoted IP, ND | Unknown types giới hạn; ND không tự chứng minh topology; không tạo/inject raw traffic |
| SNMPv1/v2c/v3 | BER, PDU, Trap, USM metadata | Không xuất community/username/nội dung bí mật |
| SNMP HMAC | SHA1-96 và SHA2 RFC 7860; kiểm thử synthetic | Chỉ xác minh MAC với khóa localized do phiên quản trị được cấp quyền cung cấp. Không polling/USM timeliness/replay/AES decrypt |
| DNS synthetic | A query/response validator | Chưa test DNS server thật, TCP fallback/CNAME/DNSSEC/định kỳ chưa hoàn tất |
| Route/traceroute | Linux loopback đã kiểm thử; Windows/macOS code | Chưa có test nhiều hop, chưa build Windows/macOS |
| Topology | Logical inventory, LLDP/CDP parser, SNMP import | Không SNMPv3 polling, không Bridge-MIB graph thật |
| PCAP | Offline classic PCAP | Không PCAPNG, không UI Packet Inspector tương tác đầy đủ |
| SQLite history | Probe/service/traffic counters, retention | Cần nghiệm thu 90 ngày, tải, disk-full/backup |
| SLI/SLO | Availability mẫu, error budget | Không đảm bảo 99.9% thực tế; theo dõi coverage/unknown |
| FTXUI | Source tích hợp từ RC4 | Chưa full build/render, thiếu FTXUI/GoogleTest |
| Cross-platform | Windows/MSVC, macOS/AppleClang source | Chưa chạy hai OS này hoặc 4 job CI |
| Security | Bounds checks, sanitizer tests | Chưa independent audit, không cam kết zero vulnerabilities |

## RC5 protocol changes
- ICMP là Layer 3; IPv4 protocol 1 và IPv6 upper-layer next header 58 (có thể sau extension header). Common header là 4 byte, các trường sau phụ thuộc type.
- ICMPv4 kiểm tra Internet checksum; ICMPv6 gồm IPv6 pseudo-header. Không coi frame thiếu, phân mảnh hay endpoint hiệu dụng chưa xác định là checksum sai. Checksum sai trên capture có thể do offload hoặc dữ liệu chưa đầy đủ.
- Echo ID/sequence, error types, MTU, quoted header; IPv6 ND RS/RA/NS/NA/Redirect và giới hạn option. Metadata không lưu payload. Không tự kết luận neighbor hợp lệ chỉ dựa trên parser.
- SNMP L7 thường trên UDP 161/162; ASN.1 BER biểu diễn dữ liệu. HMAC-SHA2 dùng đúng algorithm và độ dài khóa localized đã cấu hình, không suy ra chỉ từ độ dài MAC. Không đồng nghĩa USM authPriv session được xác thực đầy đủ.
- OpenSSL >=3 Crypto được dùng cho HMAC; không tự viết mật mã. Parser có thể chạy khi không có crypto nhưng xác minh báo Unsupported.

## Chứng cứ nghiệm thu trong môi trường hiện tại
CMakeLists.txt gốc, 18 header và 14 core translation units được khôi phục theo SHA GitHub trước khi áp dụng phần patch tương ứng. Core checks build netmonitor_core thực, không stub. GCC 37/37 và Clang ASan/UBSan 37/37, -Werror, SQLite và OpenSSL bắt buộc. Không phải toàn bộ GoogleTest gốc. Các test dữ liệu giao thức là synthetic, TCP loopback là kết nối thật. Không kiểm chứng đầy đủ checkout/assets/FTXUI; patch check dùng fixture ngữ cảnh cộng với kiểm tra core files thật. Không có Windows/macOS runtime. No deployment.
