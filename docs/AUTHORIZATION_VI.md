# Phạm vi được phép quét và nhật ký

Quét máy của người khác khi chưa được phép có thể là phạm pháp. Vì vậy Eye Horus chỉ quét những gì bạn đã khai báo là được phép, và ghi lại ai đã làm gì, khi nào.

## Khai báo phạm vi

Lúc mới cài, phạm vi còn trống nên **mọi lượt quét đều bị chặn**. Khai báo một lần là dùng được.

- **Giao diện đồ họa**: trang **Phạm vi, nhật ký**. Bấm vào dải mạng máy đang nối hoặc nhập IP, dải, tên máy. Ghi ai cho phép rồi bấm **Thêm vào phạm vi**. Khi bấm quét một máy ngoài phạm vi, Eye Horus chặn lại và hỏi ngay tại chỗ.
- **Dòng lệnh**:

```bash
eye_horus --scope networks                                  # mạng máy này đang nối
eye_horus --scope add 192.168.1.0/24 "mạng nhà tôi"         # thêm
eye_horus --scope list                                      # xem
eye_horus --scope remove 192.168.1.0/24                     # xóa
```

Quy tắc:

- Nhận IPv4, dải IPv4 (CIDR) và tên máy. Tên máy phải trùng đúng tên đã khai báo; khai báo IP không tự cho phép tên trỏ tới IP đó.
- Mục tiêu công cộng (ngoài mạng nội bộ) bắt buộc ghi ai cho phép, và mỗi lần tối đa một dải /24.
- Dải cần quét phải nằm trọn trong phạm vi.
- File phạm vi bị hỏng thì không cho phép gì cả.

Eye Horus không kiểm tra được giấy phép của bạn có thật hay không. Người khai báo chịu trách nhiệm, và tên người đó nằm trong nhật ký.

## Việc gì bị chặn

| Việc | Ngoài phạm vi | Ghi nhật ký |
|---|---|---|
| Quét lỗ hổng (`--asm scan`) | chặn, mã thoát 4 | có |
| Quét mạng tìm máy, quét cổng ở trang Chẩn đoán | chặn | có |
| Kế hoạch pentest của AI | chặn | có |
| Gợi ý tấn công, lệnh quét trong phần điều tra và Zero Trust | ẩn; cách sửa và cách chặn vẫn hiện | không |
| Truy vết một địa chỉ, hồ sơ sự cố | vẫn làm, vì đây là phòng thủ | có |
| Mở gói bằng chứng, thêm file, ghi chú, bàn giao, xuất | vẫn làm | có |
| Câu hỏi cho AI | vẫn trả lời | có, kèm mục tiêu được nhắc tới |
| Vẽ sơ đồ mạng bằng SNMP | vẫn làm | có |

Không thuộc phạm vi và không ghi nhật ký: giám sát các thiết bị trong danh sách, ping, dò đường, DNS, bắt gói, và OASM mở bằng `--oasm` (OASM tự quản lý mục tiêu của nó).

Eye Horus cũng không kiểm soát được lệnh bạn tự chép ra và chạy ở Terminal.

Trong phạm vi, mọi thứ vẫn như trước: Eye Horus chỉ gợi ý, không tự khai thác.

## Nhật ký

Mỗi dòng gồm thời điểm, tài khoản và tên máy tính, làm từ giao diện hay dòng lệnh, việc gì, mục tiêu nào và kết quả: bắt đầu, xong, lỗi hoặc bị chặn. Chạy bằng `sudo` thì có cả tên người gọi `sudo`. Thêm và xóa phạm vi cũng được ghi.

```bash
eye_horus --audit list 50              # 50 dòng mới nhất
eye_horus --audit verify               # kiểm tra có ai sửa không
eye_horus --audit export nhat-ky.csv   # để đọc, mở bằng Excel
eye_horus --audit export nhat-ky.jsonl # bản gốc có hash, dùng làm bằng chứng
```

Trang **Phạm vi, nhật ký** có cùng các phần này. Người xem online không thấy trang đó.

Không ghi được nhật ký thì Eye Horus không quét.

### Chống sửa

Mỗi dòng mang mã SHA-256 tính từ nội dung của nó và mã của dòng trước. Sửa, xóa hay chèn một dòng ở giữa thì `--audit verify` báo đúng dòng sai và trả mã thoát 1.

Giới hạn: người dùng chung tài khoản máy tính có thể viết lại **toàn bộ** file cho khớp. Hai cách chống:

1. Chép **dấu niêm** (mã của dòng mới nhất, hiện trên trang và trong `--audit verify`) ra nơi khác, ví dụ gửi email cho người giám sát. Nhật ký bị viết lại thì dấu niêm cũ không còn trong file.
2. Trên Linux, chỉ cho phép ghi thêm: `sudo chattr +a <thư mục dữ liệu>/audit.jsonl`. Gỡ bằng `chattr -a`.

Giờ trong nhật ký là giờ của máy tính, nên hãy bật đồng bộ giờ.

## File ở đâu

Trong thư mục dữ liệu: `scope.json`, `audit.jsonl`, `audit.head`. Thư mục này là `data` cạnh chương trình, hoặc `~/.local/share/eye-horus` nếu cài từ `.deb`, `.rpm`. Với hai lệnh trên, chọn thư mục khác bằng `--data-dir <thư mục>`. Mỗi thư mục dữ liệu có phạm vi và nhật ký riêng.
