# Nghiệm thu Eye Horus trên thiết bị thật

Tài liệu này dùng để trả lời một câu: bản này đã được gọi là **Stable** chưa? CI chỉ chạy trên máy ảo, nên phần còn lại phải chạy trên máy Kali thật và thiết bị của bạn.

Mỗi bài cho Eye Horus làm một việc thật, rồi đối chiếu với một công cụ độc lập (`iw`, `tcpdump`, `snmpwalk`, `journalctl`, API của từng hệ).

Chỉ chạy trong mạng của bạn hoặc mạng bạn được phép kiểm tra. Bộ này không quét cổng, không khai thác và không tấn công máy nào. Nó chỉ nghe, đọc, ping gateway, và thử đăng nhập sai 6 lần vào **chính máy này**.

Từ 02/01/2027, Stable chỉ tính cho **gói đã cài và dịch vụ `eye-horus` đang chạy**, với thiết bị thật của bạn. Kết quả trên bản trong thư mục build chỉ để lập trình viên dùng.

## 1. Chuẩn bị

Chỉ chạy trên máy sạch. Nếu mạng đang có sự cố (ví dụ ransomware), xử lý xong rồi mới nghiệm thu: bài `login` và `suricata` tạo ra báo động thử.

1. Cài gói và bật dịch vụ theo [PRODUCTION_VI.md](PRODUCTION_VI.md).
2. Mở giao diện bằng `eye-horus --service`, thêm các thiết bị thật bạn muốn theo dõi.
3. Cài các công cụ đối chiếu, rồi xem máy còn thiếu gì:

```bash
sudo apt install -y python3 iw tcpdump iputils-ping snmp suricata openssh-server
sudo eye_horus --field doctor
```

Mỗi dòng `[THIẾU]` hoặc `[!]` nói rõ lý do, và có lệnh sửa nếu sửa được bằng lệnh.

Kết quả được ghi vào thư mục `nghiem-thu` tại chỗ bạn đứng. Hãy chạy mọi lệnh từ cùng một thư mục, ví dụ thư mục nhà. Nếu `/tmp` đã đầy (`df -h /tmp`), thêm `TMPDIR=$HOME/tmp-nghiem-thu` ngay sau `sudo`.

## 2. Các bài bắt buộc

Mất khoảng 3 phút. Dịch vụ bị dừng đột ngột và khởi động lại một lần trong bài `service`, nên việc theo dõi ngắt vài giây.

```bash
cd ~
sudo systemctl start ssh
sudo python3 /usr/share/eye-horus/accept.py all
sudo systemctl stop ssh
```

Bỏ dòng cuối nếu bình thường bạn vẫn bật SSH.

| Bài | Việc thật | Đạt khi |
|---|---|---|
| `app` | Chạy chương trình, tự kiểm tra, mở giao diện | Không lỗi, thoát sạch |
| `service` | Xem quyền của dịch vụ, dừng đột ngột, khởi động lại | Không chạy bằng root, không có quyền thừa, máy khác không mở được giao diện, khóa không lọt vào nhật ký, file của gói còn nguyên, tự phục hồi và không mất thiết bị, tự chạy khi mở máy |
| `wifi` | Quét Wi-Fi mới bằng card của bạn | Trùng điểm phát với `iw`, đúng kênh, RSSI lệch không quá 6 dB |
| `capture` | Dịch vụ bắt gói cùng lúc với `tcpdump` trong khi ping gateway | Thấy ít nhất 95% số gói `tcpdump` thấy, và file không chứa nội dung gói |
| `login` | 6 lần đăng nhập SSH sai vào chính máy này, bằng người dùng không tồn tại | Dịch vụ báo "Dò mật khẩu" từ đúng nguồn |
| `suricata` | Suricata thật canh card mạng với một luật vô hại cho gói ping | Cảnh báo hiện đúng nguồn và đích |

Hai báo động thử của `login` và `suricata` nằm lại trong trang **Nhật ký bảo mật**. Bạn có thể đóng chúng.

Gateway không trả lời ping hoặc máy có nhiều card: thêm `--interface <card>` và `--target <địa chỉ một máy của bạn>`.

Bài thứ bảy theo dõi dịch vụ 8 giờ với thiết bị và lưu lượng thật, nên để qua đêm và tắt chế độ ngủ của máy:

```bash
sudo systemd-inhibit --what=sleep python3 /usr/share/eye-horus/accept.py soak
```

Đạt khi giao diện luôn trả lời, dịch vụ không phải khởi động lại, bộ nhớ và số file mở không tăng dần.

## 3. Các bài theo thiết bị

Chạy những bài bạn có thiết bị. Ba bài đọc qua mạng **không cần sudo** (`sudo` sẽ bỏ mất các biến đã đặt). Gõ một dấu cách trước `export` để mật khẩu không nằm lại trong lịch sử lệnh.

### Dây mạng và cổng switch

Cần switch quản lý được, đã bật LLDP (xem [FIELD_GUIDE_VI.md](FIELD_GUIDE_VI.md)). Cắm dây từ máy vào switch, nhìn số cổng ghi trên switch, rồi:

```bash
sudo python3 /usr/share/eye-horus/accept.py cable --interface eth0 --label "Gi0/5"
```

### Switch qua SNMP

```bash
 export NETMON_SNMP_USER=... NETMON_SNMP_AUTH=... NETMON_SNMP_PRIV=...
python3 /usr/share/eye-horus/accept.py snmp --target 192.168.1.2
```

Switch chỉ có v2c: đặt `NETMON_SNMP_COMMUNITY=...` và `NETMON_SNMP_ALLOW_LEGACY=1`, rồi thêm `--snmp 2c`.

### Wazuh

```bash
 export EYE_HORUS_ELASTIC_URL=https://192.168.1.14:9200 EYE_HORUS_ELASTIC_USER=... EYE_HORUS_ELASTIC_PASSWORD=...
python3 /usr/share/eye-horus/accept.py wazuh
```

- Địa chỉ là **Wazuh indexer**, cổng 9200, không phải trang web.
- Báo chưa tin chứng chỉ: chép `root-ca.pem` của Wazuh vào `/usr/local/share/ca-certificates/wazuh.crt`, rồi chạy `sudo update-ca-certificates`.
- Báo chưa có cảnh báo từ mức 7: chạy bài `login` trên máy có Wazuh agent, đợi một phút rồi chạy lại.

### OpManager

```bash
 export EYE_HORUS_OPMANAGER_URL=http://192.168.1.13:8060 EYE_HORUS_OPMANAGER_KEY=...
python3 /usr/share/eye-horus/accept.py opmanager
```

Phần OpManager viết theo tài liệu của hãng và chưa ai chạy với máy chủ thật, nên bài này dễ lỗi nhất. Gói báo cáo có cấu trúc câu trả lời (tên trường, không có giá trị), đủ để sửa.

## 4. Kết luận

```bash
python3 /usr/share/eye-horus/accept.py status
```

| Kết quả | Nghĩa |
|---|---|
| ĐẠT | Khớp với công cụ độc lập |
| LỖI | Eye Horus sai. Gửi báo cáo về |
| BỎ QUA | Chưa kiểm được; dòng chi tiết nói thiếu gì. **Không tính là đạt** |
| CẦN XEM | Máy không tự kết luận được, làm theo dòng chi tiết |

Đủ điều kiện Stable khi **cả bảy bài bắt buộc và mọi bài theo thiết bị đều ĐẠT trên cùng một gói đã cài**. Cài bản khác thì phải chạy lại, vì kết quả cũ thuộc chương trình cũ.

Không có thiết bị nào đó thì khai rõ, ví dụ `status --waive opmanager --waive cable`. Kết luận và ghi chú phát hành khi đó phải nói phần ấy chưa được kiểm chứng. Không bỏ qua được bảy bài bắt buộc.

Bộ này không thay cho kiểm tra an ninh độc lập mã nguồn (cổng 8 trong [ACCEPTANCE_RC14.md](ACCEPTANCE_RC14.md)).

## 5. Gửi lỗi về

```bash
python3 /usr/share/eye-horus/accept.py report
```

Lệnh này tạo `nghiem-thu/nghiem-thu-<ngày giờ>.tar.gz`. Trong đó MAC chỉ còn 3 byte đầu, còn IP ngoài, tên Wi-Fi, tên máy, tên người dùng và mật khẩu đã bị che. Địa chỉ IP nội bộ vẫn còn. File bắt gói không được đưa vào. Hãy mở xem trước, rồi gửi file đó trong cuộc trò chuyện của dự án, kèm một câu mô tả bạn thấy gì.

## 6. Đã kiểm chứng đến đâu (02/01/2027)

| Phần | Đã chạy | Bắt buộc phải có của bạn |
|---|---|---|
| Build và test | Kali 2026.4, máy thật, 251/251 test đạt | |
| Gói và dịch vụ | Gói đã cài, systemd, sshd và journald thật, trên máy chủ thử; sập và treo đều tự phục hồi | Máy Kali của bạn |
| Wi-Fi | Card Intel 8265 trên Kali: danh sách có sẵn khớp `iw` | Card Wi-Fi, quyền root để quét mới |
| Bắt gói | Khớp `tcpdump` 40/40 gói trên card mạng ảo | Card vật lý, lưu lượng thật |
| Suricata | Suricata thật, trên card mạng ảo | Card vật lý, lưu lượng thật |
| Wazuh | Wazuh 4.14.1 thật (Docker) | Wazuh có agent trên máy thật |
| LLDP, SNMP | `lldpd` và `snmpd` thật nối bằng dây ảo | Switch quản lý được và dây mạng |
| OpManager | Chỉ với máy chủ giả viết theo tài liệu | OpManager của bạn, toàn bộ |
| Chạy 8 giờ | Chưa | Dịch vụ trên máy của bạn |
