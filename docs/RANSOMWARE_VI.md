# Truy vết ransomware trong mạng nội bộ

`eye_horus --ransom` tìm xem máy nào trong mạng có dấu vết của LockBit và các ransomware khác, máy nào có dấu vết sớm nhất và tài khoản nào đã tạo ghi chú tống tiền.

Khi truy vết qua mạng, Eye Horus **chỉ đọc tên file và tên chủ sở hữu**. Nó không sửa, không xóa file, không chặn máy nào và **không giải mã được**.

## Đang bị nhiễm: làm ngay

1. Rút dây mạng các máy bị nhiễm, **đừng tắt nguồn hay khởi động lại**: khóa giải mã có thể còn trong RAM.
2. Ngắt các bản sao lưu khỏi mạng.
3. Giữ nguyên ghi chú tống tiền, file `.txt` trong `C:\Users\Public`, nhật ký Windows và nhật ký phần mềm diệt virus.
4. Truy vết bằng các lệnh bên dưới, từ **một máy sạch** (ví dụ Kali).

Danh sách đầy đủ: `eye_horus --ransom guide`.

## Truy vết cả mạng

Trên Kali hoặc Linux cần `smbclient`: `sudo apt install smbclient`.

```bash
# Không có tài khoản: chỉ thấy các thư mục chia sẻ mở cho mọi người
eye_horus --ransom scan 192.168.12.0/24

# Có tài khoản: thấy được nhiều hơn. Mật khẩu được hỏi riêng, không hiện trên dòng lệnh
eye_horus --ransom scan 192.168.12.0/24 --user CONGTY\\kiemtra

# Một vài máy, mỗi máy tối đa 10 phút
eye_horus --ransom scan 192.168.12.105,192.168.12.10-20 --user CONGTY\\kiemtra --seconds 600
```

**Chọn tài khoản:** mạng đang có kẻ xấu, nên đừng dùng tài khoản quản trị miền. Hãy tạo một tài khoản tạm chỉ để kiểm tra và khóa nó ngay khi xong. Muốn đọc cả ổ hệ thống (`C$`), tài khoản phải là quản trị viên của máy đó. Nếu chỉ có quyền thường, hãy dùng cách kiểm tra từng máy ở dưới.

Mỗi lượt truy vết được ghi vào [nhật ký audit](AUTHORIZATION_VI.md). Đây là việc phòng thủ nên không cần khai báo phạm vi quét, nhưng chỉ chạy được với địa chỉ nội bộ, tối đa 1024 địa chỉ mỗi lần.

Trên Windows, Eye Horus dùng tài khoản đang đăng nhập. Muốn dùng tài khoản khác, hãy chạy trước `net use \\192.168.12.105\IPC$ /user:CONGTY\kiemtra *`.

Trong giao diện đồ họa: trang **Ransomware**, mục Phát hiện.

## Đọc kết quả

| Kết quả | Nghĩa là |
| --- | --- |
| CÓ DẤU VẾT | Có ghi chú tống tiền, file bị mã hóa hoặc file của mã độc |
| NGHI NGỜ | Tên file giống ghi chú tống tiền, nhiều tài liệu cùng có một đuôi lạ, hoặc nhật ký bảo mật thấy máy này đi tấn công máy khác |
| KHÔNG THẤY | Không có dấu hiệu trong những file **đọc được**. Không có nghĩa là máy sạch |
| CHƯA RÕ | Chưa kiểm tra được: đóng cổng 445, sai tài khoản hoặc không có quyền |

- **Nạn nhân hay thủ phạm:** mã độc ở một máy có thể mã hóa thư mục chia sẻ của máy khác. Máy có dấu vết trên thư mục chia sẻ chưa chắc đã chạy mã độc.
- **Tìm nơi bắt đầu:** xem máy có ghi chú sớm nhất và tài khoản đã tạo ghi chú. Đồng hồ các máy có thể lệch nhau.
- Máy đã bị đánh dấu vẫn giữ dấu khi bị cô lập khỏi mạng. Cài lại xong thì chạy `eye_horus --ransom clear <IP>`.

Kết quả được đưa vào các phần khác: **Sơ đồ mạng** tô riêng máy có dấu vết, **Vụ việc** mở một vụ cho từng máy, và gói bằng chứng chép kèm kết quả.

```bash
eye_horus --ransom list                                # xem lại
eye_horus --ransom mark 192.168.12.5 "server SQL"      # máy bạn đã biết bị nhiễm
eye_horus --ransom export truy-vet.csv
eye_horus --evidence new 192.168.12.5                  # giữ bằng chứng
```

## Kiểm tra từng máy

Cách này không cần mở cổng hay gửi mật khẩu qua mạng. Nó còn so mã băm các file `.exe` và nhận ra file do InternalTool2M mã hóa.

```bash
eye_horus --ransom folder /mnt/o-dia-nghi-nhiem        # ổ đĩa hoặc bản sao đã gắn vào máy sạch
eye_horus --ransom folder D:\                          # trên Windows
```

Trên máy Windows chưa cài gì, mở PowerShell quyền quản trị và chạy lệnh chỉ đọc này:

```powershell
Get-ChildItem C:\,D:\ -Recurse -Force -ErrorAction SilentlyContinue -Include LOCKBIT-README.md,*.lockbit,elst.txt |
  Sort-Object LastWriteTime | Select-Object -First 50 LastWriteTime,Length,FullName,@{n='Owner';e={(Get-Acl -LiteralPath $_.FullName).Owner}}
```

## Dấu hiệu đang dùng

`eye_horus --ransom signs` in ra toàn bộ. Nguồn chính:

- **InternalTool2M**, mã độc giả danh LockBit 3.0, xuất hiện cuối tháng 12/2026: [bài phân tích của OALABS](https://research.openanalysis.net/internaltool2m/ransomware/lockbit/potato/2026/12/29/internaltool2m.html). Nó tạo `LOCKBIT-README.md`, thêm đuôi `.lockbit`, chỉ mã hóa file trên 2 MB và mã hóa cả ổ mạng. Bài phân tích không thấy nó tự lây sang máy khác. Bộ công cụ đi kèm leo quyền từ tài khoản dịch vụ như IIS hoặc SQL Server.
- **LockBit**: cảnh báo [AA23-075A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-075a) của CISA.

LockBit 3 và 5 thường dùng đuôi ngẫu nhiên, nên Eye Horus còn báo nghi ngờ khi thấy từ 10 tài liệu trở lên cùng có một đuôi lạ.

Thêm dấu hiệu mới, không cần cập nhật phần mềm:

```bash
eye_horus --ransom add note "TEN-GHI-CHU.txt" "Họ mã độc"
eye_horus --ransom add ext .duoila
eye_horus --ransom add hash <SHA-256>
```

Chúng nằm trong `ransomware-ioc.txt` của thư mục dữ liệu, mỗi dòng dạng `loại|giá trị|họ mã độc`.

## Báo sớm qua nhật ký

Khi [Nhật ký bảo mật](INTEGRATIONS_VI.md) đang bật và các máy Windows gửi syslog tới (ví dụ bằng NXLog), Eye Horus báo khi thấy: xóa shadow copy hoặc bản sao lưu, tắt khôi phục Windows, xóa nhật ký sự kiện, PsExec được cài từ xa, CryptoGuard báo mã hóa hàng loạt, hoặc liên lạc với địa chỉ phát tán đã biết.

## Giới hạn

- Đã thử với máy chủ Samba thật và các thư mục mẫu, chưa thử với máy Windows nhiễm thật hay mẫu mã độc thật.
- Máy có thể nhiễm mà chưa mã hóa gì; cách này không thấy được. Hãy quét thêm bằng phần mềm diệt virus hoặc EDR.
- Không có tài khoản đọc được thì phần lớn máy sẽ ở mức CHƯA RÕ.
