# Native Wi-Fi + MAC + RF Diagnostics / C++17 / Windows + Linux + macOS

## Mục tiêu và ranh giới triển khai

Tất cả mã ứng dụng mới là C++17 (`.h`/`.cpp`), không có script `.py`, Python interpreter,
HTTP service, hoặc cơ sở dữ liệu ngoài. CMake được dùng làm hệ thống build.

**Không thể** dùng một NDIS/OID miniport driver duy nhất cho Windows, Linux và macOS.
NDIS và Native Wi-Fi là nền tảng Windows. Linux dùng `nl80211` qua Generic Netlink và
`cfg80211`; macOS dùng CoreWLAN thông qua Objective-C runtime gọi trực tiếp từ C++.

Không viết kernel driver mới hoặc đọc trực tiếp thanh ghi RF analog. Backend thử nghiệm
Linux ath9k cung cấp một tập thanh ghi PHY đọc qua giao diện chẩn đoán của driver;
không đọc bộ nhớ vật lý, không ghi thanh ghi và không tự nâng quyền.

## Chuỗi truy vấn Wi-Fi thực tế

Windows:
`C++ -> WlanOpenHandle/WlanEnumInterfaces/WlanQueryInterface -> WLAN Service -> NDIS/WDI miniport -> NIC`

Linux:
`C++ -> NETLINK_GENERIC nl80211 -> cfg80211/mac80211 -> Wi-Fi driver -> NIC`

macOS:
`C++ -> Objective-C runtime -> CoreWLAN -> Apple Wi-Fi stack/driver -> NIC`

Các API **đọc dữ liệu của card Wi-Fi trên máy local**: SSID, BSSID (MAC AP), cường độ tín hiệu
nếu driver hỗ trợ, tốc độ liên kết, thông tin card. Chúng **không** tự trả RSSI của mỗi
thiết bị IP từ xa. Không suy ra số dBm từ một tỷ lệ % trên Windows; trường RSSI giữ `N/A`
trong trường hợp Native Wi-Fi chỉ trả `wlanSignalQuality`.

## Địa chỉ MAC (khác với BSSID)

`MacResolver` cố gắng tìm MAC của thiết bị nằm cùng liên kết Layer 2:
- Windows: `GetAdaptersAddresses` / `SendARP`.
- Linux: địa chỉ MAC local từ sysfs và MAC đích từ bảng ARP kernel (`/proc/net/arp`).
- macOS: địa chỉ MAC local qua `getifaddrs`/`AF_LINK`; MAC đích từ bảng neighbor
  của hệ điều hành bằng `sysctl(PF_ROUTE, NET_RT_FLAGS, RTF_LLINFO)`.

`ArpPacketParser` kiểm tra các frame Ethernet+ARP và VLAN tag theo byte, dùng cho hướng
mở rộng `Npcap/libpcap`, nhưng bản này **chưa** tự chạy packet capture nền.

Qua router/VLAN khác, MAC ở hop Ethernet sẽ là MAC next-hop; nếu muốn MAC thật của
thiết bị xa cần SNMP read-only trên switch/controller, agent trong VLAN hoặc dữ liệu DHCP.

## Sử dụng (sau khi áp dụng git patch và build)

Windows:
```powershell
cmake --preset msvc -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset msvc-debug
ctest --preset msvc-debug --output-on-failure --no-tests=error
.\build\msvc\Debug\netmonitor.exe --wifi
.\build\msvc\Debug\netmonitor.exe --mac 192.168.1.1
```

Linux/macOS:
```bash
cmake --preset debug -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset debug
ctest --preset debug --output-on-failure --no-tests=error
./build/debug/netmonitor --wifi
./build/debug/netmonitor --mac 192.168.1.1
```

Dashboard: nhấn `W` để xem thông tin card Wi-Fi local; nhấn `Enter` trên một thiết bị,
nhấn `M` để tra cứu MAC của địa chỉ IPv4 của thiết bị đó. Nếu trả `N/A`, không xem
đó là thiết bị offline. Nhấn `F` để mở màn hình chẩn đoán RF riêng.
Dashboard hiển thị mẫu card đầu tiên; các lệnh `--wifi` và `--rf` liệt kê tất cả card
được hệ điều hành phát hiện. Các truy vấn được thực hiện theo yêu cầu của người dùng.

Dòng header cũ `Offline` khi trạng thái check là `Error` dễ gây hiểu lầm; bản vá
đổi thành `Not responding` nhưng không thay đổi API hoặc logic thống kê trung tâm.
Để thống kê bốn trạng thái riêng `Online/NoReply/ProbeError/Unknown`, cần chỉnh lớp
`NetworkStats/StatisticsManager` trong PR kế tiếp với ca kiểm thử tương ứng.

## RFRegisterReader: thư viện C++17 liên kết tĩnh

CMake chọn backend inventory theo nền tảng, không di chuyển 18 header ban đầu. Các tệp
mới nằm trong `include/`, `src/monitoring/`, `src/scanning/`, `tests/` và `docs/`.
Thư viện `RFRegisterReader` liên kết vào `netmonitor_core`; không có chương trình phụ
bắt buộc, kernel driver mới, script cài đặt hoặc runtime Python.

- `--rf`: liệt kê card Wi-Fi local, PCI/USB ID, hãng và phiên bản driver nếu hệ điều hành công bố.
- `--rf-snapshot <path>`: nhập bản export chẩn đoán đã chuẩn hóa, đối chiếu đúng Hardware ID,
  driver và version. Chỉ dùng dữ liệu từ nguồn bạn có quyền truy cập.
- `RegisterBackend` là interface mở rộng theo chipset/driver. `G` gọi riêng backend
  thử nghiệm ath9k cho AR9280 PCIe; các chipset khác trả `Unsupported`.
- `ImportedSnapshot` là dữ liệu từ file, không xác thực nguồn và không phải phép đo trực tiếp.
  `LiveRead` chỉ được trả khi đọc được đầy đủ tập giá trị từ giao diện driver thật.
  Backend ath9k chưa được xác minh trên card vật lý tại môi trường phát triển.
- Phân loại PCI ID Intel, Realtek, Qualcomm, MediaTek, Broadcom, Apple, Atheros không xác
  định chắc chắn revision, model chipset hoặc register map. USB VID/PID không tự suy ra hãng chip.
- Trên macOS, SystemConfiguration có thể chỉ cung cấp tên interface; không đoán hãng/driver.

Lệnh kiểm tra (Windows):

```powershell
.\build\msvc\Debug\netmonitor.exe --rf
.\build\msvc\Debug\netmonitor.exe --rf-snapshot "C:\Lab\vendor-export.txt"
```

Định dạng nhập snapshot được quy định bởi `VendorSnapshotBackend`: `format=RF-SNAPSHOT-1`,
`hardware_id=...`, `driver=...`, `driver_version=...`, `source=...`, tiếp theo là các dòng
`tên địa_chỉ_hex giá_trị_hex` (mỗi giá trị có tiền tố `0x`). Các trường trên phải theo đúng
thứ tự. Tối đa 65.536 byte và 256 mẫu; các địa chỉ trong file chỉ là dữ liệu để hiển thị,
không bao giờ được sử dụng để truy cập bộ nhớ hoặc gửi yêu cầu RF register tùy ý.

## Yêu cầu đặc thù hệ điều hành

- Windows: `WlanSvc` hoạt động, card hỗ trợ Native Wi-Fi; quyền location / WLAN
  privacy có thể hạn chế SSID/BSSID và thông tin kết nối. Build link `wlanapi`.
- Linux: kernel hỗ trợ `nl80211`, driver công bố dữ liệu; việc `GET_SCAN` trả BSS
  là cache hệ điều hành, không phát động Wi-Fi scan chủ động. Bản này không yêu
  cầu `libnl` và không thực hiện packet sniffing. Linux host không có Wi-Fi trả
  `No readable local Wi-Fi adapter`.
- macOS: `CoreWLAN` có các API deprecated trên bản macOS mới. SSID/BSSID có thể
  cần cấp quyền Location Services. C++ gọi Objective-C runtime (`objc_msgSend`)
  từ `.cpp`, không cần `.mm` hay Swift, không cài kernel extension.

## Mức xác minh

- Đã biên dịch GCC/Clang C++17 trên Linux với `-Werror`, chạy mẫu kiểm thử
  7 nhóm hợp đồng của module Wi-Fi/MAC/RF (bao gồm kiểm tra inventory local).
- Chưa chạy build MSVC, AppleClang/macOS hoặc NIC thật trong môi trường này.
- Cần chạy `clang-format` trên mã mới bằng `.clang-format` gốc trước khi gửi PR.

## Giới hạn của bản hợp nhất

Bản này tích hợp các phần mở rộng MAC/Wi-Fi/RF vào đúng main gốc, giữ nguyên ICMP/TCP,
LANScanner `/24`, CSV, AppController/AppState và workflow CI hiện hữu. Không nhập lại
các dự án độc lập cũ khác API. Không bổ sung live packet capture, quét RF từ xa hoặc
đọc thanh ghi phần cứng không có SDK được hỗ trợ. Các phép tra cứu chỉ dành cho thiết bị
và mạng mà người vận hành được phép quản lý.

## Tài liệu API

- Microsoft: https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanqueryinterface
- Microsoft: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/network-oids
- Linux: https://docs.kernel.org/driver-api/80211/cfg80211.html
- Apple: https://developer.apple.com/documentation/CoreWLAN

## Màn hình RF Diagnostics trong FTXUI

Từ Dashboard nhấn `F`. Chọn `1` để xem Hardware, `2` để xem Wi-Fi Telemetry.
Hai danh sách adapter độc lập, không suy diễn tương quan theo thứ tự giữa API.
Dùng `j/k` hoặc ↑/↓ để chọn card, ←/→ để chuyển trang register (5 dòng/trang),
`R` làm mới, `G` đọc PHY qua driver được hỗ trợ, `L` đổi ngôn ngữ,
`Esc` hoặc `F` quay về Dashboard.
Màn hình hiển thị hardware ID, driver/version, nguồn, trạng thái RF, và tên/địa chỉ/
giá trị register nếu backend cung cấp. Tab Wi-Fi chỉ hiển thị dữ liệu OS; SNR được
tính bằng RSSI trừ noise khi cả hai có sẵn, không quy đổi phần trăm thành dBm.

`I` đọc `rf_snapshot.txt` trong thư mục data đang cấu hình (`--data-dir`), chỉ
khi người dùng yêu cầu. Dùng đúng định dạng RF-SNAPSHOT-1 và dữ liệu export từ
công cụ được cấp quyền. `X` bỏ dữ liệu nhập khỏi phiên hiện tại; không xóa file.
Snapshot không khớp hardware ID/driver/version không hiển thị register.
Dữ liệu nhập luôn mang nhãn ImportedSnapshot, không phải live. Backend mặc định
vẫn Unsupported; không có đọc/ghi thanh ghi RF trực tiếp đã xác minh.

F/R/I/X truy vấn đồng bộ khi người dùng yêu cầu, có thể mất thời gian tùy API OS.
Không có polling nền trong màn hình RF; các tác vụ dashboard đã chạy vẫn tiếp tục.


## Backend PHY thử nghiệm và build offline

Backend chỉ hoạt động trên Linux với PCI ID `168c:002a` (AR9280 PCIe), driver `ath9k`
và giao diện chẩn đoán đọc được bằng quyền hiện tại. Không hỗ trợ truy cập địa chỉ
thanh ghi do người dùng nhập, không ghi thanh ghi, không điều chỉnh công suất phát,
không tự nâng quyền và không xuất toàn bộ báo cáo driver. Mở màn hình F hoặc làm
mới R không đọc thanh ghi; chọn Hardware và nhấn G để đọc theo yêu cầu. Backend
kiểm tra lại danh tính card, giới hạn báo cáo 256 KiB, chỉ trả ba thanh ghi PHY
chẩn đoán được định danh trong driver. Không coi các giá trị raw là dBm/dB. Giao
diện driver có thể thay đổi giữa các kernel; chưa thử trên card vật lý. Driver
có thể đánh thức card khi đọc; thao tác G đồng bộ nên UI có thể tạm chờ driver.
`PermissionDenied` và `Unavailable` không có nghĩa card bị lỗi hoặc offline.
Không thay đổi quyền hoặc cấu hình hệ thống để cố đọc thanh ghi. Windows/macOS và
các chipset khác vẫn có telemetry/inventory nhưng không có backend register live.

CMake offline dùng đúng source FTXUI v6.1.9 và GoogleTest v1.15.2, do người vận hành
chuẩn bị và xác minh từ nguồn chính thức bên ngoài repo. Không dùng thư viện giả:

```bash
cmake --preset debug -DNETMON_OFFLINE=ON \
  -DFETCHCONTENT_SOURCE_DIR_FTXUI=/path/to/FTXUI-6.1.9 \
  -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest-1.15.2 \
  -DNETMON_WARNINGS_AS_ERRORS=ON
cmake --build --preset debug --parallel
ctest --preset debug --output-on-failure --no-tests=error
./build/debug/netmonitor --smoke
```

Với Windows dùng preset configure `msvc` và build/test `msvc-debug`. CMake kiểm
tra thư mục nguồn tồn tại, không tự xác thực phiên bản hoặc checksum. Không có
FTXUI/GoogleTest thật trong môi trường hiện tại; full build chưa được xác minh.

Nguồn kỹ thuật: https://wireless.docs.kernel.org/en/latest/en/users/drivers/ath9k/debug.html
và https://codebrowser.dev/linux/linux/drivers/net/wireless/ath/ath9k/ar9002_phy.h.html .
