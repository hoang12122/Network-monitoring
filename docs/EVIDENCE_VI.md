# Gói bằng chứng sự cố

Gói bằng chứng giữ hồ sơ sự cố và các file liên quan sao cho người khác kiểm tra lại được về sau: từng file có mã băm SHA-256, từng việc có mốc giờ UTC và tên người làm, các bước nối thành một chuỗi không sửa lén được nếu đã ghi dấu vân tay ở nơi khác.

Eye Horus chỉ chép và ghi lại. Nó không chạy lệnh thu thập nào, không gửi gì ra ngoài và không thay đổi file gốc.

## Làm nhanh

```bash
# 1. Mở gói cho một thiết bị nghi ngờ
eye_horus --evidence new 192.168.1.66 --by "Nguyễn Lan"

# 2. Thêm file bạn đã thu thập (pcap, log…). <gói> là tên EH-... vừa in ra
eye_horus --evidence add <gói> case-192.168.1.66.pcap --by "Nguyễn Lan" --note "tcpdump tại cổng mirror"

# 3. Kiểm tra
eye_horus --evidence verify <gói> --fingerprint <dấu vân tay đã ghi>
```

Sau mỗi lần thay đổi, Eye Horus in ra **dấu vân tay**. Hãy ghi nó vào biên bản, email hoặc tin nhắn, tức là ở nơi khác với gói.

Nếu cài từ `.deb` hoặc `.rpm`, thêm thư mục dữ liệu và dùng đường dẫn đầy đủ của gói: `eye_horus --evidence new 192.168.1.66 ~/.local/share/eye-horus`.

Trong giao diện đồ họa: trang điều tra, mở thiết bị, bấm **Tạo gói bằng chứng**. Bảng **Gói bằng chứng** bên dưới cho phép kiểm tra, đối chiếu dấu vân tay, ghi chú, thêm file bắt gói và tải về. Thêm file khác, bàn giao và nhận thì dùng dòng lệnh.

## Trong gói có gì

| File | Nội dung |
| --- | --- |
| `items/` | Hướng dẫn kiểm tra, hồ sơ sự cố (`.md`, `.json`), bản chép dữ liệu của Eye Horus và các file bạn thêm |
| `custody.jsonl` | Nhật ký bàn giao, mỗi dòng một bước |
| `SHA256SUMS` | Danh sách mã băm cho `sha256sum -c` |

Dữ liệu của Eye Horus được chép nguyên file: danh sách thiết bị, kết quả kiểm tra, cảnh báo, nhật ký bảo mật, vụ việc, kết quả quét và [nhật ký ai quét gì, khi nào](AUTHORIZATION_VI.md). Các file này **có cả thông tin của thiết bị khác trong mạng**; hãy xem lại trước khi đưa gói cho người ngoài. Khóa và mật khẩu không được chép.

Mỗi bước trong nhật ký ghi: giờ UTC đến mili giây, tình trạng đồng hồ, việc đã làm, tên người làm, tài khoản và tên máy tính, phiên bản phần mềm. Với file còn có đường dẫn gốc, lần sửa cuối của bản gốc, kích thước và SHA-256. Trường `prev` là SHA-256 của nguyên dòng trước đó.

## Bàn giao

```bash
eye_horus --evidence handover <gói> --to "Trần Minh" --by "Nguyễn Lan" --note "Biên bản 01"
eye_horus --evidence export <gói> --by "Nguyễn Lan"      # tạo file .tar để gửi
# Người nhận giải nén rồi:
eye_horus --evidence verify <thư mục> --fingerprint <dấu vân tay nhận qua đường khác>
eye_horus --evidence receive <thư mục> --by "Trần Minh"
```

- Chỉ người đang giữ mới ghi thêm được. Sau khi bàn giao, gói chờ đúng người được ghi tên xác nhận.
- Gói không còn nguyên vẹn thì Eye Horus từ chối ghi thêm.
- Không có `--by` thì tên lấy từ biến `EYE_HORUS_OPERATOR`, rồi đến tài khoản máy tính.
- Ghi việc đã làm với bằng chứng: `eye_horus --evidence note <gói> "Mở bằng Wireshark trên bản sao" --by "Trần Minh"`.
- Hãy phân tích trên bản sao, không mở trực tiếp file trong gói.

## Kiểm tra không cần Eye Horus

```bash
sha256sum -c SHA256SUMS                  # từng file (macOS: shasum -a 256 -c SHA256SUMS)
tail -n 1 custody.jsonl | sha256sum      # dấu vân tay hiện tại
sed -n 6p custody.jsonl | sha256sum      # dấu vân tay tại bước 6
```

File `items/001-HUONG_DAN_KIEM_TRA.txt` trong gói có đủ các bước, kể cả lệnh kiểm tra chuỗi và lệnh cho Windows.

## Giờ có đáng tin không

Giờ lấy từ đồng hồ của máy, đổi sang UTC (giờ Việt Nam = UTC + 7). Trên Linux, Eye Horus hỏi hệ điều hành xem đồng hồ đã đồng bộ chưa và ghi câu trả lời vào từng bước. Trên Windows và macOS, tình trạng này luôn là `unknown`. Trước khi thu thập, hãy bật đồng bộ giờ:

```bash
timedatectl set-ntp true && timedatectl     # Kali: cần "System clock synchronized: yes"
```

Khi cần bên thứ ba xác nhận giờ, xin dấu thời gian RFC 3161 cho `custody.jsonl`. Chỉ mã băm được gửi đi, không gửi nội dung:

```bash
openssl ts -query -data custody.jsonl -sha256 -cert -out ../custody.tsq
curl -H "Content-Type: application/timestamp-query" --data-binary @../custody.tsq <địa chỉ máy chủ TSA> -o ../custody.tsr
openssl ts -verify -data custody.jsonl -in ../custody.tsr -CAfile <chứng thư CA của TSA>
```

Lưu `.tsq` và `.tsr` **ngoài** gói, vì file lạ trong gói bị báo là sai. Nếu sau đó gói có thêm bước, lấy lại đúng phần đã đóng dấu bằng `head -n <số bước> custody.jsonl`.

## Giới hạn

- Mã băm cho thấy gói có bị sửa hay không, không cho biết ai sửa. Người viết lại toàn bộ gói rồi tính lại mọi mã băm chỉ bị lộ khi đối chiếu với dấu vân tay đã ghi ở nơi khác.
- Tên người làm do người dùng tự khai. Gói không có chữ ký số; muốn ký, dùng `gpg --armor --output ../custody.asc --detach-sign custody.jsonl`.
- Gói chứng minh file không đổi **từ lúc được đưa vào gói**, không chứng minh điều gì trước đó. Hãy đưa file vào ngay sau khi thu thập.
- Đây là biện pháp kỹ thuật. Giá trị pháp lý còn tùy quy định và quy trình của nơi tiếp nhận.
