# Chạy Eye Horus như dịch vụ (production)

Dùng cho máy Linux luôn bật và có systemd, như Kali, Debian, Ubuntu, Fedora. Eye Horus chạy nền bằng một người dùng riêng, tự chạy khi mở máy, tự khởi động lại khi sập hoặc treo.

Bản này vẫn là ứng viên phát hành (RC15). Xem [ACCEPTANCE_VI.md](ACCEPTANCE_VI.md) để biết khi nào được gọi là Stable.

## 1. Cài gói

Tải gói `.deb` (hoặc `.rpm`) của dự án, rồi:

```bash
sudo dpkg -i EyeHorus-*-linux-x64.deb      # Fedora, AlmaLinux: sudo rpm -Uvh EyeHorus-*.rpm
sudo systemctl enable --now eye-horus
systemctl status eye-horus
```

Phải thấy `active (running)`. Gói không tự bật dịch vụ: bạn quyết định.

Muốn tự build gói từ mã nguồn:

```bash
sudo apt install -y build-essential cmake ninja-build pkg-config git dpkg-dev \
  libsqlite3-dev libssl-dev libpcap-dev libsnmp-dev libcurl4-openssl-dev
cmake --preset production
cmake --build --preset production
(cd build/production && cpack -G DEB)
sudo apt install ./build/production/EyeHorus-*.deb
```

Preset `production` build tối ưu, bỏ phần test, bật các lớp bảo vệ của trình biên dịch. Gói tự build chỉ dùng được trên cùng bản Linux.

## 2. Mở giao diện

```bash
eye-horus --service
```

Lệnh hỏi mật khẩu `sudo`, vì chỉ root đọc được khóa của dịch vụ. Giao diện chỉ nghe ở `127.0.0.1:8765`, máy khác không mở được. Nút **Dừng Eye Horus** chỉ làm dịch vụ khởi động lại; muốn dừng hẳn thì dùng `sudo systemctl stop eye-horus`.

Việc đầu tiên: thêm thiết bị, khai báo phạm vi được phép quét ở trang **Phạm vi, nhật ký**, bật **Nhật ký bảo mật**. Mọi thao tác trong giao diện được ghi nhật ký dưới tên người dùng `eye-horus`. Nếu nhiều người cùng quản trị, hãy tự ghi ai đã thao tác.

Dữ liệu của dịch vụ nằm ở `/var/lib/eye-horus`, riêng với dữ liệu khi bạn gõ `eye-horus` thường (`~/.local/share/eye-horus`). Đừng chạy cả hai cùng lúc: cả hai đều muốn cổng nhật ký UDP 5514.

## 3. Mật khẩu của các hệ khác

```bash
sudo install -d -m 700 /etc/eye-horus
sudo install -m 600 /dev/null /etc/eye-horus/eye-horus.env
sudo nano /etc/eye-horus/eye-horus.env
sudo systemctl restart eye-horus
```

Mỗi dòng một biến, không có `export`:

```
NETMON_SNMP_USER=...
NETMON_SNMP_AUTH=...
NETMON_SNMP_PRIV=...
EYE_HORUS_OPMANAGER_URL=http://192.168.1.13:8060
EYE_HORUS_OPMANAGER_KEY=...
```

Tạo ở mỗi hệ một tài khoản **chỉ đọc** dành riêng cho Eye Horus. Tên đầy đủ của các biến: [INTEGRATIONS_VI.md](INTEGRATIONS_VI.md).

## 4. Dịch vụ được làm gì

| Quyền | Lý do |
|---|---|
| Người dùng riêng `eye-horus`, không phải root | Lỗi của Eye Horus không thành quyền root |
| `CAP_NET_RAW` | Bắt gói và ping |
| Nhóm `systemd-journal` | Đọc đăng nhập, `sudo`, tường lửa của máy này |
| Chỉ ghi vào `/var/lib/eye-horus` | Phần còn lại của hệ thống chỉ đọc, `/home` bị ẩn |

Quét Wi-Fi **mới** cần thêm `CAP_NET_ADMIN`, quyền này đổi được cấu hình mạng, nên mặc định không có. Dịch vụ vẫn thấy danh sách Wi-Fi hệ thống đã biết. Cần quét mới một lần: `sudo eye_horus --field wifi`. Cần luôn có trong giao diện: `sudo systemctl edit eye-horus`, thêm

```
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
```

Quét bằng `nmap` và truy vết ransomware bằng `smbclient` đã chạy được trong dịch vụ (`sudo apt install nmap smbclient`). Chưa thử trong dịch vụ: nuclei, naabu, hỗ trợ từ xa máy Windows bị nhiễm, và chia sẻ qua Cloudflare. Cần những phần này thì dừng dịch vụ rồi dùng `eye-horus` thường.

Thiết bị khác gửi nhật ký tới máy này qua UDP 5514. Nếu máy có tường lửa, chỉ mở cổng đó cho mạng quản trị, ví dụ `sudo ufw allow from 192.168.1.0/24 to any port 5514 proto udp`.

## 5. Vận hành

| Việc | Lệnh |
|---|---|
| Xem tình trạng | `systemctl status eye-horus` |
| Xem nhật ký của dịch vụ | `sudo journalctl -u eye-horus -n 50` |
| Khởi động lại | `sudo systemctl restart eye-horus` |
| Sao lưu | `sudo systemctl stop eye-horus && sudo tar czf eye-horus-$(date +%F).tar.gz -C /var/lib/private eye-horus; sudo systemctl start eye-horus` |
| Nâng cấp | `sudo dpkg -i <gói mới>.deb`; dịch vụ tự khởi động lại bằng bản mới |
| Quay về bản cũ | Giữ gói cũ, rồi `sudo dpkg -i <gói cũ>.deb` |
| Gỡ | `sudo apt remove eye-horus`; dữ liệu được giữ lại vì có thể là bằng chứng |

Sao lưu trước khi nâng cấp. File sao lưu chứa dữ liệu mạng của bạn, hãy cất ở chỗ kín.
