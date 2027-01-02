# Ứng cứu và truy vết ransomware

Eye Horus giúp hai việc:

- **Quy trình ứng cứu** (`--ransom plan`): cô lập, thu chứng cứ, xác định dòng mã độc, rồi mới xử lý. Mỗi bước có lệnh gợi ý để bạn tự chạy, và file thu được được niêm phong vào [gói bằng chứng](EVIDENCE_VI.md).
- **Truy vết trong mạng** (`--ransom scan`): từ một máy sạch, tìm xem máy nào khác cũng có dấu vết.

- **Can thiệp từ xa** (`--ransom isolate`, `collect`, `release`): cô lập và thu chứng cứ trên một máy Windows khi không có ai tại chỗ.

Truy vết không thay cho điều tra số. Eye Horus không bao giờ tự can thiệp: mỗi việc đều do bạn ra lệnh cho từng máy. Nó **không giải mã được**.

> **Đừng chạy Eye Horus hay công cụ quét nào trên máy bị nhiễm.** Mỗi thao tác ghi đè RAM, nhật ký và thời gian truy cập file, tức là làm mất dấu vết.

## Quy trình ứng cứu

```bash
eye_horus --ransom plan 192.168.12.105                       # các bước, lệnh gợi ý, việc nào đã xong
eye_horus --ransom done 192.168.12.105 offline "rút cổng 7" --by "Nguyễn Lan"
eye_horus --ransom seal 192.168.12.105 memory ram.raw --by "Nguyễn Lan"
eye_horus --ransom identify LOCKBIT-README.md
```

Trong giao diện đồ họa: trang **Ransomware**, khung **Quy trình ứng cứu**.

1. **Cô lập** (`offline`, `handsoff`, `backup`): rút mạng, không tắt nguồn, không đụng vào máy. Khi `offline` xong, máy được đánh dấu và các lượt truy vết sau sẽ không kết nối tới nó.
2. **Thu thập chứng cứ**, từ thứ dễ mất nhất: RAM (`memory`), kết nối và tiến trình (`state`), registry (`registry`), nhật ký, Prefetch, Scheduled Tasks, CryptoGuard (`logs`), cuối cùng là nguyên ổ đĩa (`disk`).
3. **Xác định dòng mã độc** (`family`, `trace`): `identify` nhận ra theo tên ghi chú, đuôi file, SHA-256 và dấu `LBG1` ở đầu file của InternalTool2M. Chỉ khớp theo tên thì chưa chắc chắn, vì tên có thể bị bắt chước.
4. **Ứng cứu** (`accounts`, `ports`, `ransom`, `restore`, `report`): chỉ dọn và cài lại khi đã đủ chứng cứ.

Lưu ý khi thu thập:

- Chụp RAM vẫn phải chạy một công cụ trên máy bị nhiễm và để lại một ít dấu vết. Đó là thao tác duy nhất đáng đánh đổi, vì tắt máy là mất hẳn RAM. Máy ảo thì nên tạo snapshot kèm bộ nhớ từ máy chủ ảo hóa, không cần chạy gì bên trong.
- Nếu sắp chụp nguyên ổ đĩa, bỏ qua `registry` và `logs` rồi lấy chúng từ bản sao. Đánh dấu hai bước đó bằng `done` kèm ghi chú.
- Để công cụ trên USB khóa ghi và chỉ cắm ổ ngoài trong lúc ghi: mã độc còn chạy có thể mã hóa cả ổ đó.
- `seal` tính SHA-256, chép file vào gói và ghi tên người làm. File từ 8 GB trở lên không được chép: gói chỉ ghi mã băm và đường dẫn, bạn tự giữ file gốc. Hãy ghi dấu vân tay in ra ở nơi khác.
- Thứ tự này theo [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227) và [hướng dẫn StopRansomware của CISA](https://www.cisa.gov/stopransomware/ransomware-guide). Công cụ gợi ý: [WinPmem](https://github.com/Velocidex/WinPmem), FTK Imager. Các lệnh Windows trong quy trình chưa được chạy thử trên máy thật; hãy thử trước trên một máy sạch.

## Giải mã

Eye Horus **không tự giải mã**. Nó chỉ ra công cụ miễn phí mà các hãng bảo mật và cảnh sát đã công bố, điều kiện dùng, và các cách lấy lại dữ liệu khác.

```bash
eye_horus --ransom identify <bản sao ghi chú hoặc file bị mã hóa>   # dòng nào, có công cụ không
eye_horus --ransom decrypt Phobos                                   # tra một dòng
eye_horus --ransom decrypt                                          # cả danh sách và các cách khác
```

Trong giao diện đồ họa: trang **Ransomware**, khung **Giải mã**.

- Danh sách có khoảng 180 dòng, lấy từ [No More Ransom](https://www.nomoreransom.org/en/decryption-tools.html) và [Kaspersky](https://noransom.kaspersky.com/) ngày 01/01/2027. Hãy xem trang gốc để có bản mới nhất.
- Có công cụ không có nghĩa là chắc chắn giải mã được: nhiều công cụ chỉ hợp với bản cũ. Điều kiện của Akira, BlackBasta, LockBit 3, Mallox, Phobos, REvil và STOP đã được đối chiếu với trang của hãng hoặc bài báo; các dòng khác thì chưa.
- **InternalTool2M** (giả danh LockBit) chưa có công cụ nào. Công cụ của LockBit 3.0 không dùng được cho nó.
- Chưa có trong danh sách: Play, Medusa, Qilin, RansomHub, Interlock, SafePay, Lynx, INC, DragonForce, BlackCat, LockBit 5 và các bản Akira mới.
- Chỉ chạy công cụ trên **bản sao** của file, sau khi đã thu đủ chứng cứ và diệt mã độc.

## Can thiệp từ xa

Rút dây mạng, tắt cổng switch hoặc snapshot máy ảo kèm bộ nhớ luôn tốt hơn. Chỉ dùng cách dưới đây khi không làm được những việc đó. Chạy từ một máy sạch:

```bash
sudo apt install smbclient samba-common-bin                          # Kali, một lần

eye_horus --ransom isolate 192.168.12.105 --user Administrator       # 1. cô lập
eye_horus --ransom collect 192.168.12.105 --user Administrator       # 2. thu chứng cứ và niêm phong
eye_horus --ransom release 192.168.12.105 --user Administrator       # khi đã xử lý xong
```

Trong giao diện đồ họa: trang **Ransomware**, khung **Can thiệp từ xa**.

- **isolate** lưu lại tường lửa hiện có của máy đó, rồi chỉ cho máy đang chạy Eye Horus kết nối tới. Ổ mạng, Internet và mọi máy khác bị ngắt. Dùng `--allow IP,IP` để chọn những máy khác được phép.
- **collect** lấy kết nối, tiến trình, người đăng nhập, registry, Event Log, Prefetch, Scheduled Tasks, CryptoGuard, nhật ký SQL Server và IIS, rồi niêm phong vào [gói bằng chứng](EVIDENCE_VI.md).
- Chụp RAM trước khi lấy các thứ khác: thêm `--memory winpmem_mini_x64.exe --memory-drive D`. File RAM được ghi tạm vào ổ D của máy đó, nên cần đủ chỗ trống và sẽ ghi đè phần trống của ổ. Hãy chọn ổ không cần khôi phục file đã xóa.
- **release** trả lại đúng tường lửa cũ.

Cần biết trước khi dùng:

- **Tài khoản:** dùng `Administrator` có sẵn của chính máy đó. Windows mặc định không cho tài khoản quản trị nội bộ khác vào từ xa. Đừng dùng tài khoản quản trị miền: sau khi cô lập, máy không hỏi được máy chủ miền nên bạn cũng mất đường vào.
- **Cổng:** cổng 445 của máy đó phải mở cho máy bạn.
- **Dấu vết để lại:** một lần đăng nhập, một dịch vụ tạm tên `EyeHorus…` và hai thư mục `C:\Windows\EyeHorus-isolation`, `C:\Windows\EyeHorus-evidence`. Chỉ quản trị viên đọc được hai thư mục này. Phần mềm diệt virus có thể cảnh báo hoặc chặn.
- **Giới hạn:** mã độc có quyền quản trị có thể gỡ tường lửa. Chính sách tường lửa từ máy chủ miền (GPO) có thể vẫn cho qua một số kết nối. Hãy rút mạng ngay khi có người tới.
- **Đã thử:** cả ba lệnh trên Windows Server 2022 và 2025 thật (máy thử của GitHub), chạy từ Windows và từ Linux. Máy điều khiển và máy bị điều khiển khi đó là một, nên chưa chứng minh được đường vào còn giữ qua mạng thật. Chưa thử bước chụp RAM và máy chịu GPO tường lửa. Nếu có thể, hãy thử trước với một máy Windows sạch trong mạng.

## Truy vết cả mạng

Chỉ chạy **từ một máy sạch**, ví dụ Kali, **sau khi đã cô lập máy bị nhiễm**. Eye Horus chỉ đọc tên file và tên chủ sở hữu, không mở và không ghi file nào. Tuy vậy, mỗi lần đọc vẫn để lại một lần đăng nhập trong nhật ký của máy được đọc, nên hãy đánh dấu trước những máy cần giữ nguyên:

```bash
eye_horus --ransom mark 192.168.12.105 "server SQL, đã rút mạng"
```

Máy đã đánh dấu sẽ hiện **BỎ QUA** và không bị kết nối tới.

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
eye_horus --ransom export truy-vet.csv
```

## Kiểm tra bản sao ổ đĩa

Gắn bản sao ở chế độ **chỉ đọc** vào máy sạch rồi tìm trong đó. Cách này còn so mã băm các file `.exe` và nhận ra file do InternalTool2M mã hóa.

```bash
eye_horus --ransom folder /mnt/ban-sao                 # bản sao đã gắn chỉ đọc
```

Với máy **chưa có dấu hiệu gì** mà không đọc được qua mạng, mở PowerShell quyền quản trị trên máy đó và chạy lệnh dưới đây. Đừng dùng cho máy đã nhiễm: nó đọc toàn bộ ổ đĩa.

```powershell
Get-ChildItem C:\,D:\ -Recurse -Force -ErrorAction SilentlyContinue -Include LOCKBIT-README.md,*.lockbit,elst.txt |
  Sort-Object LastWriteTime | Select-Object -First 50 LastWriteTime,Length,FullName,@{n='Owner';e={(Get-Acl -LiteralPath $_.FullName).Owner}}
```

## Dấu hiệu đang dùng

`eye_horus --ransom signs` in ra toàn bộ. Nguồn chính:

- **InternalTool2M**, mã độc giả danh LockBit 3.0, xuất hiện cuối tháng 12/2026: [bài phân tích của OALABS](https://research.openanalysis.net/internaltool2m/ransomware/lockbit/potato/2026/12/29/internaltool2m.html). Nó tạo `LOCKBIT-README.md`, thêm đuôi `.lockbit`, chỉ mã hóa file trên 2 MB và mã hóa cả ổ mạng. Bài phân tích không thấy nó tự lây sang máy khác. Bộ công cụ đi kèm leo quyền từ tài khoản dịch vụ như IIS hoặc SQL Server.
- **Interlock** ([AA25-203A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a)), **Medusa** ([AA25-071A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a)), **Play** ([AA23-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a)).
- Khoảng 50 dòng khác (Akira, BlackBasta, Rhysida, Phobos, Dharma, STOP/Djvu, GandCrab, Ryuk, WannaCry…): tên ghi chú và đuôi file đã được biết rộng rãi, chưa đối chiếu từng dòng với nguồn. Tên dễ trùng với file thường chỉ được tính là nghi ngờ, hoặc không đưa vào.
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
