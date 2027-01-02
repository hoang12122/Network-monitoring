# Dùng Eye Horus với thiết bị thật

Chỉ dùng trên mạng của bạn hoặc mạng lab mà bạn được phép kiểm tra.

Trên Windows, mở PowerShell bằng quyền Administrator và thay `./eye_horus` bằng `.\eye_horus.exe`. Trên Linux và macOS, thêm `sudo` trước các lệnh bắt gói và quét Wi-Fi.

## Bước 1: xem máy đang có gì

```
./eye_horus --field check
```

Lệnh này liệt kê card Wi-Fi, tín hiệu đang đo được, và card mạng nào bắt được gói. Muốn biết máy còn thiếu gì và sửa bằng lệnh nào, chạy `./eye_horus --field doctor`.

Muốn kiểm tra cả chương trình trên thiết bị thật rồi gửi kết quả về, xem [ACCEPTANCE_VI.md](ACCEPTANCE_VI.md).

## Cần thiết bị gì

| Việc | Thiết bị | Cần chuẩn bị |
|---|---|---|
| Quét Wi-Fi, đo RSSI | Máy có card Wi-Fi, chạy thẳng trên máy (máy ảo thường không thấy card) | Windows 11: bật Location. macOS: cho phép Location với Terminal. Linux: quyền root để quét mới |
| Đo nhiễu (noise, SNR) | Card và driver có báo noise | Linux và macOS. Windows không cung cấp số này nên luôn hiện N/A |
| Bắt gói của chính máy | Card mạng bất kỳ | Windows 10 bản 2004 trở lên: không cần cài gì, chỉ cần quyền Administrator |
| Bắt gói giữa các máy khác | Switch có cổng mirror (SPAN), máy cắm vào cổng đó | Thêm `promisc` vào lệnh |
| Biết máy đang cắm vào cổng switch nào | Switch quản lý được, có LLDP hoặc CDP; dây mạng | Bật LLDP trên switch. Sóng Wi-Fi và switch không quản lý không cho biết thông tin này |
| Vẽ dây giữa các switch | Từ hai switch quản lý được, có LLDP và SNMP | Bật LLDP, tạo tài khoản SNMP chỉ đọc |
| Thanh ghi PHY | Card Atheros AR9280 (PCI `168c:002a`), driver `ath9k`, Linux | debugfs và quyền root. Các card khác chưa đọc được |

## Wi-Fi và RF

```
./eye_horus --field wifi
```

Mỗi dòng là một điểm phát: BSSID, RSSI, kênh, băng tần, tên. Dấu `*` là mạng đang kết nối. Trong giao diện, bấm `F`, rồi `S` để quét.

Cách kiểm tra kết quả: so với `netsh wlan show networks mode=bssid` (Windows), `iw dev <card> scan` (Linux), hoặc giữ phím Option và bấm biểu tượng Wi-Fi (macOS). BSSID và kênh phải trùng; RSSI lệch vài dB là bình thường.

## Bắt gói trong lab

```
./eye_horus --field interfaces
./eye_horus --field capture <card> 30 lab.pcap
./eye_horus --field capture <card> 30 mirror.pcap promisc
```

`<card>` là tên hoặc số thứ tự do lệnh `interfaces` in ra.

File mở được bằng Wireshark. Chương trình chỉ lưu phần header; nội dung như mật khẩu hay tin nhắn bị cắt trước khi ghi xuống đĩa. Chương trình không ghi đè file đã có.

### Windows không cần Npcap

Giấy phép của [Npcap](https://github.com/nmap/npcap/blob/master/LICENSE) không cho đóng gói Npcap vào phần mềm khác, trừ khi mua bản OEM. Vì vậy Eye Horus dùng Packet Monitor (`pktmon`), bộ bắt gói đã ký có sẵn trong Windows. Máy nào đã cài Npcap thì chương trình tự dùng Npcap.

Khi dùng Packet Monitor:

- Trong lúc bắt, Windows ghi một file tạm chứa tối đa 256 byte đầu của mỗi gói. Chương trình xóa file này ngay sau khi lọc lấy header.
- Mỗi lúc chỉ chạy được một phiên Packet Monitor. Nếu máy đang có phiên khác, chương trình báo lỗi và không động vào phiên đó.
- `promisc` cần card có địa chỉ IPv4. Một số card Wi-Fi không hỗ trợ chế độ này.
- CDP có thể không tới nếu card không vào được chế độ promiscuous. LLDP thì Windows tự nghe sẵn.

Cách kiểm tra kết quả: chạy Wireshark song song trên cùng card, rồi ping một máy khác. Số gói ICMP và địa chỉ phải khớp.

## Sơ đồ dây vật lý

Bật LLDP trên switch Cisco:

```
configure terminal
lldp run
snmp-server community <ten-rieng> RO
end
```

Từ máy cắm dây vào switch:

```
./eye_horus --field listen <card> 65
```

Đọc bảng láng giềng của từng switch (PowerShell đặt biến bằng `$env:TEN = "gia tri"`):

```
export NETMON_SNMP_ALLOW_LEGACY=1
export NETMON_SNMP_COMMUNITY=<ten-rieng>
./eye_horus --field snmp 192.168.1.2 2c
./eye_horus --field map
```

SNMPv3 dùng `NETMON_SNMP_USER`, `NETMON_SNMP_AUTH` (SHA-256), `NETMON_SNMP_PRIV` (AES-128), và số `3` thay cho `2c`.

Trong PowerShell, đặt biến bằng `$env:NETMON_SNMP_COMMUNITY = "<ten-rieng>"` thay cho `export`.

Bản macOS tự build chưa bật SNMP. Hãy lưu kết quả của Net-SNMP rồi nhập vào:

```
snmpwalk -On -v2c -c <ten-rieng> 192.168.1.2 1.0.8802.1.1.2 > sw1.txt
./eye_horus --field walk sw1.txt
```

Ý nghĩa trạng thái:

- `BOTH ENDS AGREE`: cả hai thiết bị cùng báo một dây, đúng cổng của nhau.
- `ONE END ONLY`: mới đọc được một đầu. Hãy đọc thêm switch ở đầu kia.
- `SEVERAL NEIGHBOURS`: một cổng thấy nhiều thiết bị, thường do hub hoặc switch không quản lý ở giữa.
- `OLD DATA`: quá 24 giờ chưa thấy lại.

LLDP và CDP không có xác thực, nên một thiết bị có thể tự khai sai. Với dây quan trọng, hãy lần theo dây để đối chiếu. `--field dot` xuất sơ đồ cho Graphviz: `./eye_horus --field dot | dot -Tpng -o map.png`. Trong giao diện, bấm `F` rồi `3`.

## Đã kiểm chứng đến đâu

| Phần | Đã chạy thật | Chưa chạy |
|---|---|---|
| Bắt gói, lưu PCAP | Linux, trên card mạng ảo; `tcpdump` đọc được file | Card mạng vật lý, cổng mirror, macOS |
| Bắt gói trên Windows không cần Npcap | Máy ảo Windows Server 2022 và 2025 với lưu lượng thật; CI chạy lại bài này (`tests/lab/windows_capture.ps1`) | Windows 10/11, card Wi-Fi, LLDP từ switch thật, Npcap |
| SNMP v2c và v3 trên Windows | Máy ảo Windows Server 2022 và 2025, đọc một switch mô phỏng (`tests/package/snmp_client.py`) | Switch vật lý |
| LLDP, CDP, SNMP v2c và v3 | Linux, giữa các tác tử `lldpd` và `snmpd` thật nối bằng dây ảo; CI chạy lại bài này (`tests/lab/lldp_lab.sh`) | Switch vật lý |
| Wi-Fi | Kali 2026.4 với card Intel 8265: kết nối hiện tại và danh sách điểm phát có sẵn khớp với `iw` | Quét mới bằng quyền root; Windows và macOS với card thật |
| Thanh ghi PHY | Bộ phân tích trên dữ liệu mẫu | Card AR9280 thật |
