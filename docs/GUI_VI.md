# Giao diện đồ họa và xem online

## Mở

| Cách cài | Cửa sổ riêng | Trình duyệt |
|---|---|---|
| `.deb`, `.rpm` | menu ứng dụng, hoặc `eye-horus` | `eye-horus --browser` |
| `.tar.gz` | `./eye-horus.sh` | `./eye-horus.sh --browser` |
| Windows | Start menu: Eye Horus, hoặc `eye-horus.cmd` | Start menu: Eye Horus (browser) |
| Tự build | `./build/unix-full/eye_horus --gui` | thêm `--browser` |

- Cửa sổ riêng cần Edge, Chrome, Chromium hoặc Brave trên máy. Không có thì Eye Horus mở trong trình duyệt mặc định. Trên Kali: `sudo apt install chromium`.
- Đóng cửa sổ riêng thì Eye Horus lưu dữ liệu và dừng sau khoảng 10 giây, trừ khi đang chia sẻ online. Mở bằng trình duyệt thì dừng bằng nút **Dừng Eye Horus** hoặc Ctrl+C.
- Mở chương trình lần hai sẽ hiện lại phiên đang chạy.
- Giao diện cũ trong terminal: thêm `--terminal` (`eye-horus --terminal`), hoặc `eye_horus --dashboard`. Không có màn hình đồ họa (ví dụ qua SSH) thì `eye-horus` tự dùng giao diện này.

Bắt gói cần quyền quản trị: `sudo eye-horus` trên Linux, **Eye Horus (Administrator)** trên Windows.

## Các trang

Trang nào cũng đặt vấn đề lên đầu, cài đặt ở cuối và thu gọn; bấm tên mục để mở.

Mỗi phát hiện ghi máy nào, mức độ, **Dẫn chứng** và việc làm tiếp. Dẫn chứng gồm nguồn (công cụ quét, nhật ký hay hệ thống đã nối), thời điểm, và dòng nhật ký, cổng hoặc file đã thấy. Hai ghi chú cần để ý:

- **Kết luận là suy đoán, chưa kiểm tra**: điều nhìn thấy là thật, ví dụ cổng đang mở, nhưng chưa ai thử xem có khai thác được không.
- **không rõ thời điểm**: dữ liệu do bản cũ ghi. Quét lại máy đó để có thời điểm và chi tiết.

Thanh bên xếp theo năm nhóm việc, đúng thứ tự của [quy trình chung](SYSTEM_DESIGN_VI.md).

- **Tổng quan**: máy nào đang có vấn đề, mức độ, dẫn chứng và nút xử lý, gấp nhất trước. Bên dưới là lưu lượng, độ trễ và cảnh báo gần đây.
- **Quy trình**: danh sách việc cần làm tiếp của mọi máy, gấp nhất trước. Mỗi việc có một nút dẫn tới đúng chỗ xử lý. Mở **Phần nào đang chạy** để xem năm nhóm.

**Thu thập**

- **Thiết bị**: thêm, sửa, xóa, tìm, quét mạng, biểu đồ và lịch sử từng máy.
- **Lưu lượng**: tải xuống và tải lên từ 1 phút đến 7 ngày. Số liệu là của máy chạy Eye Horus, không phải của cả mạng. Muốn xem từng cổng của switch hoặc router, thêm nó ở phần **Thiết bị mạng (SNMP)** cuối trang, xem [INTEGRATIONS_VI.md](INTEGRATIONS_VI.md).
- **Sơ đồ mạng** (tự vẽ bằng SNMP, tô màu theo rủi ro), **Wi-Fi**, **Bắt gói** (biểu đồ trực tiếp, máy dùng nhiều nhất, tải PCAP), **Chẩn đoán** (ping, cổng, DNS, dò đường, tuyến đi, MAC).
- **Liên kết**: nối Zabbix, Prometheus, Checkmk, OpManager, Wazuh, Elastic, AiSOC; gộp thiết bị, lỗ hổng và cảnh báo thành một danh mục, rủi ro cao trước. Xem [INTEGRATIONS_VI.md](INTEGRATIONS_VI.md).

**Phát hiện**

- **Cảnh báo** của Eye Horus.
- **Nhật ký bảo mật**: SIEM nhỏ, tìm dấu hiệu dò mật khẩu, dò cổng, đăng nhập lạ. Xem [INTEGRATIONS_VI.md](INTEGRATIONS_VI.md#nhật-ký-bảo-mật-siem). Để bớt báo nhầm, bật học nền: [BASELINE_VI.md](BASELINE_VI.md).

**Đánh giá lỗ hổng**

- **Phạm vi, nhật ký**: khai báo máy và dải được phép quét, xem ai đã quét gì, khi nào, tải nhật ký. Xem [AUTHORIZATION_VI.md](AUTHORIZATION_VI.md).
- **Quét lỗ hổng**: quét một máy của bạn bằng nmap, naabu, nuclei; chấm điểm mạng theo Zero Trust.

**Điều tra, phản ứng**

- **Vụ việc**: cảnh báo của mọi nguồn về một máy gộp thành một vụ. Xem [SYSTEM_DESIGN_VI.md](SYSTEM_DESIGN_VI.md#vụ-việc).
- **Điều tra từng bước**: các bước và lệnh cho từng máy, lần theo một IP, tải hồ sơ sự cố.

**Trợ lý, tư vấn**

- **Trợ lý bảo mật**: gợi ý theo mạng của bạn, danh mục công cụ, hỏi AI. Xem [TOOL_ASSISTANT_VI.md](TOOL_ASSISTANT_VI.md).

Người xem online không thấy Quy trình, Vụ việc và các trang bảo mật.

Tự giám sát bật sẵn, mỗi 15 giây. Với danh sách mẫu, máy sẽ ping `1.1.1.1` và `8.8.8.8`; tắt ở góc trên bên phải.

## Xuất báo cáo

Nút **Xuất báo cáo** ở đầu trang lập báo cáo của riêng tính năng đó, hoặc báo cáo tổng hợp, dạng PDF, HTML, JSON hay CSV. Xem [REPORTS_VI.md](REPORTS_VI.md).

## Xem online qua Cloudflare

Cần cài [cloudflared](https://developers.cloudflare.com/tunnel/downloads/), chương trình miễn phí của Cloudflare. Trang **Xem online** hiện lệnh cài cho máy của bạn.

### Link tạm thời, không cần tên miền

1. Vào **Xem online**, bấm **Bật xem online**. Link dạng `https://….trycloudflare.com` hiện sau vài giây.
2. Gõ tên từng người ở mục **Người được mời** (kể cả bạn), bấm **Mời**, rồi **Chép lời mời** và gửi cho họ.

Mỗi lần bật lại, link sẽ khác. Cloudflare dành loại link này để dùng thử và không cam kết luôn chạy.

### Tên miền riêng, địa chỉ cố định

Tên miền phải nằm trong tài khoản Cloudflare của bạn.

1. Trên [dash.cloudflare.com](https://dash.cloudflare.com/): **Networking** > **Tunnels** > **Create Tunnel**. Chép lệnh cài đặt mà Cloudflare hiện ra; không cần chạy.
2. Trong tunnel: **Add route** > **Published application**. Hostname là địa chỉ bạn muốn, ví dụ `eye.tenmien.com`. Service URL là `http://127.0.0.1:8766`.
3. Trong Eye Horus: **Xem online** > **Tên miền của tôi**, nhập địa chỉ và dán lệnh vừa chép vào ô Token, rồi bật.

Eye Horus tự bật lại phần này mỗi lần mở, cho đến khi bạn tắt. Máy không có màn hình: chạy `eye-horus --gui --no-open`.

### Ai xem được gì

- Ai có link cũng mở được trang đăng nhập, nhưng chỉ người có mã mời mới thấy dữ liệu. Bấm **Thu hồi** là mã hết tác dụng ngay.
- Người xem thấy lưu lượng, thiết bị (tên, IP, cổng), cảnh báo, sơ đồ mạng và Wi-Fi.
- Người xem không quét, không bắt gói, không sửa gì được, và không thấy ghi chú, file PCAP hay địa chỉ MAC của các máy. Máy chủ riêng cho phần online không có lệnh nào để gọi.
- Router không phải mở cổng nào. Dữ liệu đi qua máy chủ của Cloudflare.
- Mã mời và token nằm trong `share.conf` ở thư mục dữ liệu, chỉ chủ máy đọc được trên Linux và macOS. Đừng gửi file này cho ai.

## An toàn trên máy của bạn

Giao diện chỉ nhận kết nối từ chính máy này (`127.0.0.1`) và cần khóa ngẫu nhiên của mỗi lần chạy. Trang web khác và người dùng khác trên máy không gọi được. Nội dung tin nhắn và mật khẩu trong gói tin không được đọc hay lưu.

## Chưa thử

CI chạy máy chủ giao diện trên Windows, macOS và Linux. Cửa sổ riêng và các trang mới được xem bằng mắt trên Linux. Kết nối thật tới Cloudflare và card Wi-Fi thật chưa được thử trong quá trình phát triển.
