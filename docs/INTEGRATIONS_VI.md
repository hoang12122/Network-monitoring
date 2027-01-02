# Liên kết với Zabbix, Prometheus, Checkmk, OpManager, OASM và AiSOC

Trang **Liên kết** đọc các hệ giám sát bạn đang dùng, rồi gộp với những gì Eye Horus tự biết thành một danh mục: mỗi thiết bị một dòng, kèm trạng thái, lỗ hổng, cảnh báo và lý do nên xử lý trước hay sau. Không có hệ nào khác thì trang này vẫn chạy với dữ liệu của riêng Eye Horus.

Eye Horus **chỉ đọc**. Nó không sửa và không xóa gì trong các hệ kia. Nó chỉ gửi cảnh báo sang OASM hoặc AiSOC khi bạn xem trước rồi bấm gửi.

## Mỗi hệ góp phần gì

| Mặt | Nguồn | Eye Horus lấy |
|---|---|---|
| Mạng, máy chủ | Zabbix | thiết bị, trạng thái, CPU, RAM, ổ đĩa, sự cố đang mở |
| Sức khỏe | Prometheus | target, `probe_success`, số liệu node_exporter và windows_exporter, cảnh báo |
| Sơ đồ | Checkmk | thiết bị, quan hệ cha con, dịch vụ đang lỗi |
| Tài sản | ManageEngine OpManager | thiết bị, loại, trạng thái, cảnh báo |
| SIEM | Wazuh, Elastic Security, nhật ký bảo mật của Eye Horus | cảnh báo an ninh, cuộc tấn công đang diễn ra |
| Vụ việc | AiSOC | cảnh báo đã phân loại, kết luận của AI bên đó, kỹ thuật ATT&CK, vụ việc đang mở |
| Lỗ hổng | `eye_horus --asm`, OASM | cổng mở, lỗ hổng, CVE |
| Switch, router | SNMP, đọc trực tiếp | lưu lượng và lỗi của từng cổng, CPU, cổng nào cắm máy nào |
| Mạng nội bộ | Eye Horus | ping, cổng, bảng ARP, LLDP/CDP, cảnh báo |

## Chúng hỗ trợ nhau thế nào

- **Một máy, nhiều tên**: các hệ được ghép theo địa chỉ IPv4, rồi theo tên máy.
- **Nhiều hệ cùng báo hỏng** thì đáng tin hơn một hệ. Nếu một hệ thấy máy chạy còn hệ kia không tới được, Eye Horus nói lỗi có thể ở đường mạng hoặc tường lửa.
- **Nguyên nhân gốc**: sơ đồ cho biết máy nào nằm sau máy nào. Switch hỏng làm mười máy mất kết nối thì switch lên đầu, mười máy kia chỉ ghi "không tới được vì switch".
- **Lỗ hổng và cảnh báo trên cùng một máy** được đẩy lên trước.
- **Máy tấn công nằm trong mạng** cũng được đánh dấu, vì có thể chính nó đã bị nhiễm.
- **Máy lạ**: có trong mạng nhưng không hệ nào biết.
- **Thiếu giám sát**: có trong hệ này mà chưa có trong hệ kia.
- Từ một máy bấm thẳng sang **Hướng dẫn xử lý**, quét lỗ hổng hoặc thêm vào danh sách của Eye Horus.

## Nối

Vào **Liên kết**, bấm **Nối** ở hệ cần dùng, nhập địa chỉ và khóa. Eye Horus thử kết nối trước, đúng mới lưu. Nên tạo tài khoản chỉ đọc riêng cho Eye Horus.

### Zabbix

1. **Users > User roles**: dùng vai trò `User role`, và cho nhóm người dùng quyền **Read** với các nhóm máy cần xem.
2. **Users > API tokens > Create API token**, chọn người dùng đó, chép token.
3. Địa chỉ là trang web của Zabbix, ví dụ `http://192.168.1.10/zabbix`. Cần Zabbix 6.4 trở lên.

### Prometheus

Địa chỉ ví dụ `http://192.168.1.11:9090`. Token chỉ cần khi có proxy đăng nhập ở trước.

### Checkmk

1. **Setup > Users**: tạo người dùng kiểu **Automation user** với vai trò chỉ xem (Guest user) và quyền thấy mọi máy.
2. Địa chỉ gồm cả tên site, ví dụ `http://192.168.1.12/mysite`.

### OpManager

Chép API key trong phần **Settings** của OpManager (tìm "API Key"). Địa chỉ ví dụ `http://192.168.1.13:8060`. Phần này viết theo tài liệu của ManageEngine và **chưa thử trên OpManager thật**; bạn có thể kiểm tra bằng [ACCEPTANCE_VI.md](ACCEPTANCE_VI.md).

### Wazuh hoặc Elastic Security

- Địa chỉ là Elasticsearch hoặc **Wazuh indexer**, thường là cổng 9200, ví dụ `https://192.168.1.14:9200`. Không phải trang web của Wazuh.
- Tạo người dùng chỉ có quyền đọc các index cảnh báo. Với Elastic có thể dùng API key thay cho mật khẩu.
- Eye Horus đọc cảnh báo 24 giờ qua: Wazuh 4 từ mức 7, Wazuh 5 trừ mức `informational`, Elastic trừ cảnh báo đã đóng. Cảnh báo giống nhau trên một máy được gộp lại. Các mục cấu hình chưa đạt (SCA) không phải là tấn công, nên mỗi máy chỉ hiện một dòng với số mục.
- Wazuh indexer thường dùng chứng chỉ tự ký: xem phần An toàn bên dưới.

### AiSOC

[AiSOC](https://github.com/beenuar/AiSOC) là trung tâm an ninh mã nguồn mở dùng AI để phân loại cảnh báo. Nó là chương trình riêng, giấy phép AGPL-3.0; Eye Horus chỉ gọi API và không chứa mã của nó.

Không cần cài AiSOC để có vụ việc và nhận định: Eye Horus có sẵn một bàn xử lý như vậy, xem [SYSTEM_DESIGN_VI.md](SYSTEM_DESIGN_VI.md#vụ-việc). Chỉ nối khi bạn đã chạy một máy chủ AiSOC; cảnh báo của nó sẽ vào cùng vụ việc.

1. Cài AiSOC theo hướng dẫn của dự án. Nó cần Docker và khoảng 8 GB RAM.
2. Tạo API key với hai quyền `alerts:read` và `cases:read` (`POST /api/v1/api-keys`, hoặc trang cài đặt của AiSOC).
3. Địa chỉ là API, không phải trang web, ví dụ `http://192.168.1.15:8000`. Mặc định AiSOC chỉ nghe trên chính máy nó; đặt `AISOC_BIND_ADDR` nếu Eye Horus chạy ở máy khác.

Eye Horus đọc tối đa 1000 cảnh báo chưa xử lý, ưu tiên cao trước, và các vụ việc đang mở. Cảnh báo được gắn vào máy theo `affected_ips`, rồi theo `affected_hosts`. Cảnh báo mà AiSOC kết luận vô hại vẫn hiện nhưng không làm tăng điểm rủi ro.

**Gửi cảnh báo** đưa cảnh báo và các cuộc tấn công Eye Horus thấy sang AiSOC. Bạn xem trước nội dung rồi mới gửi, và khóa phải có thêm quyền `alerts:write`. Gửi lại cùng nội dung không tạo cảnh báo trùng.

### OASM

Xem [TOOL_ASSISTANT_VI.md](TOOL_ASSISTANT_VI.md). Lỗ hổng từ `eye_horus --asm scan` hiện ngay trên trang Liên kết. Với OASM, bấm **Đọc phát hiện từ OASM** ở trang Trợ lý bảo mật trước.

## Nhật ký bảo mật (SIEM)

Chưa có SIEM thì dùng trang **Nhật ký bảo mật**. Trang này mặc định tắt. Khi bật, Eye Horus:

- đọc nhật ký đăng nhập, `sudo` và tường lửa của máy này qua `journalctl` (Linux). Nếu không thấy gì, thêm bạn vào nhóm đọc nhật ký: `sudo usermod -aG adm $USER` rồi đăng nhập lại.
- mở cổng UDP 5514 để nhận syslog từ máy khác, router và IDS. Chỉ nhận từ địa chỉ nội bộ. Trang này có sẵn lệnh cho rsyslog và MikroTik.

| Dấu hiệu | Khi nào báo |
|---|---|
| Dò mật khẩu | 5 lần sai trong 5 phút từ một nguồn vào một máy |
| Một nguồn thử nhiều máy | sai trên 3 máy trong 10 phút |
| Có thể đã bị vào | đăng nhập được ngay sau 5 lần sai. Mức nghiêm trọng, giữ tới khi bạn bấm **Đã xử lý** |
| Dò cổng | 10 cổng khác nhau bị tường lửa chặn trong 1 phút |
| IDS | cảnh báo của Suricata hoặc Snort |
| Quyền quản trị | 3 lần sai `sudo`, hoặc người không có quyền dùng `sudo` |
| Tài khoản mới | `useradd` tạo người dùng |

Đây là ngưỡng chung khi chưa học. Nên cho Eye Horus **học nền** vài ngày để nó so với thói quen của từng máy và bớt báo nhầm; cách bật và tinh chỉnh ở [BASELINE_VI.md](BASELINE_VI.md).

### Tấn công tự động

Công cụ tấn công dùng nhiều tác tử AI, như ARTEX, làm việc nhanh và tự đổi cách. Chúng [không có dấu hiệu riêng](https://www.sophos.com/en-us/cybersecurity-explained/what-is-artex), nên Eye Horus tìm theo hành vi:

| Dấu hiệu | Khi nào báo | Cần nhật ký |
|---|---|---|
| Dò trang web | 20 yêu cầu đáng ngờ trong 1 phút, hoặc trình quét tự xưng tên | nginx, Apache |
| Có thể lộ tệp nhạy cảm | máy chủ web trả lời 200 cho `.env`, `.git`, bản sao lưu… | nginx, Apache |
| Nhiều kiểu tấn công | 3 kiểu khác nhau từ một nguồn trong 5 phút | web, Suricata, SSH |
| Tốc độ máy | 30 thao tác trong 1 phút, từ hai loại trở lên hoặc trên 3 máy | bất kỳ |
| Chuỗi tấn công | 3 bước trong 10 phút: dò quét, dò mật khẩu, khai thác, đăng nhập được, lấy quyền, tấn công tiếp, gọi AI, đưa dữ liệu ra. Mức nghiêm trọng nếu đã đăng nhập được | bất kỳ |
| Gọi dịch vụ AI | máy trong mạng gọi API của dịch vụ AI. Mức thấp ở lần đầu, trung bình từ 30 lần trong 10 phút, cao nếu máy đó đang dính tới một cuộc tấn công | DNS, Squid, Suricata |
| Gửi nhiều dữ liệu ra ngoài | 500 MB trong 1 giờ | Suricata (`flow`) |

- Việc máy nạn nhân làm sau đó được nối vào cùng chuỗi với kẻ tấn công ban đầu.
- Máy dùng AI hoặc sao lưu bình thường: bấm **Bình thường** hoặc **Cho phép**. Máy đó vẫn bị báo nếu dính tới một cuộc tấn công.
- Trang chat mở bằng trình duyệt không bị tính, chỉ tính API. Kẻ tấn công dùng mô hình AI chạy tại chỗ hoặc DNS mã hóa thì dấu hiệu này không thấy được; các dấu hiệu còn lại vẫn có tác dụng.
- Chính bạn quét mạng cũng có thể bị báo. Thêm máy quét vào **Ngoại lệ** trong lúc quét.
- Trang Nhật ký bảo mật cho biết đang có loại nhật ký nào, cách gửi loại còn thiếu, và việc nên làm trước: MFA, quyền tối thiểu, WAF và giới hạn số lần thử, kiểm soát kết nối ra ngoài.

Eye Horus chỉ báo và đề nghị cách xử lý, không tự chặn. Nhật ký chỉ được nhận khi giao diện đang chạy. 3000 sự kiện gần nhất nằm trong `events.jsonl` ở thư mục dữ liệu.

Nên để từng máy gửi thẳng tới Eye Horus. Nếu gửi qua một máy trung gian, sự kiện sẽ được tính cho máy trung gian đó.

Muốn đưa cảnh báo của Eye Horus sang SIEM khác, điền máy chủ syslog ở cuối trang. Tin được gửi dạng RFC 5424 qua UDP, chỉ tới địa chỉ nội bộ.

## Sơ đồ tự vẽ và đồ thị SNMP

Hai phần này cần switch hoặc router có bật SNMP **chỉ đọc**. Cách bật trên switch: xem [FIELD_GUIDE_VI.md](FIELD_GUIDE_VI.md). Sau đó bấm **Tài khoản SNMP** ở trang **Sơ đồ mạng** hoặc **Lưu lượng** rồi nhập community (v2c) hoặc người dùng và mật khẩu (v3). Nên dùng SNMPv3 nếu thiết bị có, vì v2c gửi community ở dạng đọc được.

**Tự vẽ sơ đồ** (trang Sơ đồ mạng):

1. Quét mạng ở trang **Thiết bị** trước, để Eye Horus biết có những địa chỉ nào.
2. Bấm **Tự vẽ sơ đồ**. Eye Horus hỏi SNMP từng địa chỉ nội bộ đã biết, rồi hỏi tiếp các switch mà chúng giới thiệu qua LLDP.
3. Dây giữa các switch lấy từ LLDP. Máy cắm ở cổng nào lấy từ bảng địa chỉ MAC của switch. Nếu nhiều switch cùng thấy một máy, Eye Horus chọn cổng có ít máy nhất, vì đó thường là cổng cắm thẳng.

Màu viền là điểm rủi ro của máy. Sơ đồ này cũng được dùng để tìm nguyên nhân gốc ở trang Liên kết. Cổng có hơn 8 máy được coi là đường nối sang thiết bị khác và không được vẽ từng máy.

**Đồ thị lưu lượng** (trang Lưu lượng, phần **Thiết bị mạng (SNMP)**): nhập địa chỉ, bấm **Theo dõi**. Eye Horus đọc mỗi 26 giây khi giao diện đang chạy. Bấm vào tên cổng để xem đồ thị từ 1 giờ đến 90 ngày. Các dấu hiệu sau được đưa sang trang Liên kết: cổng dùng từ 80% băng thông, có từ 10 lỗi mới, cổng vừa mất kết nối, thiết bị ngừng trả lời SNMP.

## Dùng dòng lệnh

```bash
eye_horus --hub systems   # hệ nào đã nối, cần đặt gì
eye_horus --hub assets    # mọi thiết bị, rủi ro cao trước, kèm lý do
eye_horus --hub map       # sơ đồ dạng cây
eye_horus --hub next      # việc cần làm tiếp cho từng máy
eye_horus --hub cases     # vụ việc đang mở, kèm bằng chứng
eye_horus --hub events    # cuộc tấn công đang mở
eye_horus --hub baseline  # đã học được gì về mạng của bạn
eye_horus --hub csv > tai-san.csv
eye_horus --hub metrics   # số liệu dạng Prometheus
```

Có thể đặt bằng biến môi trường thay cho giao diện; biến môi trường được ưu tiên:

| Hệ | Biến |
|---|---|
| Zabbix | `EYE_HORUS_ZABBIX_URL`, `EYE_HORUS_ZABBIX_TOKEN` |
| Prometheus | `EYE_HORUS_PROMETHEUS_URL`, `EYE_HORUS_PROMETHEUS_TOKEN` (tùy chọn) |
| Checkmk | `EYE_HORUS_CHECKMK_URL`, `EYE_HORUS_CHECKMK_USER`, `EYE_HORUS_CHECKMK_SECRET` |
| OpManager | `EYE_HORUS_OPMANAGER_URL`, `EYE_HORUS_OPMANAGER_KEY` |
| Wazuh, Elastic | `EYE_HORUS_ELASTIC_URL`, `EYE_HORUS_ELASTIC_USER`, `EYE_HORUS_ELASTIC_PASSWORD`, `EYE_HORUS_ELASTIC_KEY`, `EYE_HORUS_ELASTIC_INDEX` (chỉ bắt buộc địa chỉ) |

## Điểm rủi ro

Từ 0 đến 100, là tổng các lý do hiện trên trang. Đây là thứ tự nên xem trước, không phải điểm CVSS.

| Lý do | Cộng |
|---|---|
| Một hệ báo máy hỏng / nhiều hệ cùng báo | 25 / 35 |
| Các hệ nói khác nhau | 10 |
| Làm máy khác mất kết nối | 20 |
| Bị mất kết nối vì máy phía trước | 5 |
| Lỗ hổng nặng nhất: thấp, trung bình, cao, nghiêm trọng | 3, 12, 30, 45 |
| Lỗ hổng đang bị khai thác ngoài thực tế | 20 |
| Mỗi cổng rủi ro đang mở | 6, tối đa 18 |
| Cảnh báo nặng nhất: thấp, trung bình, cao, nghiêm trọng | 3, 8, 14, 20 |
| Vừa có lỗ hổng nặng vừa có cảnh báo | 10 |
| CPU, RAM hoặc ổ đĩa từ 90% | 8 mỗi loại |
| Có dấu hiệu đã bị đăng nhập trái phép | 40 |
| Máy lạ | 5 |

Máy bạn đánh dấu quan trọng được nhân 1,25, rất quan trọng nhân 1,5.

## Cho các hệ khác đọc số liệu của Eye Horus

Bật **Chia sẻ số liệu** ở cuối trang. Số liệu nằm ở `http://127.0.0.1:9477/metrics`, chỉ đọc được từ chính máy này, nên Prometheus hoặc agent phải chạy cùng máy.

Prometheus:

```yaml
scrape_configs:
  - job_name: eye-horus
    static_configs:
      - targets: ["127.0.0.1:9477"]
rule_files: [eye-horus.rules.yml]
```

```yaml
# eye-horus.rules.yml
groups:
  - name: eye-horus
    rules:
      - alert: EyeHorusRuiRoCao
        expr: eye_horus_asset_risk >= 70
        for: 5m
```

Zabbix agent trên cùng máy: tạo item `web.page.get[127.0.0.1,/metrics,9477]` rồi dùng bước tiền xử lý Prometheus pattern.

Số liệu gồm: `eye_horus_device_up`, `eye_horus_device_rtt_seconds`, `eye_horus_device_loss_ratio`, `eye_horus_service_up`, `eye_horus_asset_risk`, `eye_horus_asset_weaknesses`, `eye_horus_asset_open_alerts`.

## An toàn

- SNMP chỉ hỏi địa chỉ nội bộ và chỉ đọc. Việc dò để vẽ sơ đồ chỉ chạy khi bạn bấm và xác nhận. Nó gửi community tới mọi máy nội bộ được hỏi, nên hãy dùng SNMPv3 hoặc community riêng nếu trong mạng có máy bạn không tin.
- Syslog không được mã hóa và có thể bị giả mạo. Chỉ bật trong mạng bạn tin.
- Khóa nằm trong `integrations.conf` ở thư mục dữ liệu, chỉ chủ máy đọc được trên Linux và macOS. Giao diện không hiện lại khóa. Ghi chú tài sản nằm trong `assets.json`.
- Máy chủ ngoài mạng nội bộ phải dùng `https://`. Trong mạng nội bộ `http://` được chấp nhận, nhưng khóa đi qua mạng ở dạng đọc được.
- Đổi sang địa chỉ máy chủ khác thì phải nhập lại khóa, để khóa cũ không bị gửi sang máy lạ.
- Máy chủ dùng chứng chỉ tự ký: thêm CA của bạn vào kho chứng chỉ của hệ thống (`/usr/local/share/ca-certificates/`, rồi `sudo update-ca-certificates`).
- Người xem online qua Cloudflare không thấy trang này.

## Bản tự build

Linux tự dùng libcurl nếu máy có: `sudo apt install libcurl4-openssl-dev` rồi chạy lại `cmake`. Hệ khác thêm `-DNETMON_ENABLE_WEBHOOKS=ON`. Muốn có sơ đồ tự vẽ và đồ thị SNMP thì cài thêm `libsnmp-dev libssl-dev libsqlite3-dev` và thêm `-DNETMON_ENABLE_NETSNMP=ON`. Bản macOS tự build chưa bật SNMP. Các gói tải về đã có sẵn.

## Đã thử gì

Ngày 02/01/2027, trên Linux, với Zabbix 7.4, Prometheus và Checkmk 2.4 chạy thật trong phòng lab nhỏ. Phần SIEM đã thử với nhật ký của OpenSSH thật và Elasticsearch 8.19 chứa cảnh báo mẫu theo dạng Wazuh 4; đã thử thêm với Wazuh 4.14.1 và Suricata 7.0.3 thật trên máy chủ đám mây; chưa thử với Elastic Security hay MikroTik thật. Phần tấn công tự động đã thử với nhật ký thật của nginx và dnsmasq trên một máy; Squid, unbound, BIND và Suricata mới thử bằng dòng mẫu. Chưa thử với một cuộc tấn công thật hay với chính ARTEX. Phần SNMP đã thử với hai `snmpd` thật chứa bảng LLDP và bảng MAC mẫu; chưa thử với switch vật lý. Phần AiSOC viết theo tài liệu API và mã nguồn bản 25.4, mới thử với máy chủ giả lập, chưa thử với AiSOC thật. Chưa thử trên OpManager thật, và chưa thử với hàng nghìn thiết bị.
