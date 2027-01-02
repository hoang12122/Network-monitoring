# Học nền và giảm báo động giả

Dành cho trang **Nhật ký bảo mật**. Mặc định, Eye Horus so mọi máy với cùng một bộ ngưỡng. Sau khi **học nền**, nó so từng máy với thói quen của chính máy đó, nên ít báo nhầm hơn và thấy thêm những việc mà ngưỡng chung bỏ sót.

Eye Horus chỉ báo. Nó không tự chặn và không tấn công lại.

## Bật học nền

1. Mở **Nhật ký bảo mật**, bật **Nhận nhật ký**. Mở **Nguồn nhật ký** trong phần Cài đặt để kiểm tra: loại nào chưa gửi tới thì Eye Horus không học được về loại đó.
2. Ở **Cài đặt**, mục **Học nền**, chọn số ngày (nên là 7, để có đủ việc hằng tuần; tối đa 30) rồi bấm **Bắt đầu học**.
3. Để giao diện chạy như thường ngày. Chỉ những ngày có nhật ký mới được tính. Tắt máy giữa chừng thì lần sau học tiếp.
4. Khi đủ ngày, nền tự được dùng. Muốn dùng sớm thì bấm **Dùng ngay phần đã học**.
5. Mở **Xem những gì đã học**. Thấy điều lạ thì bấm **Xóa**.

Trong lúc học, Eye Horus vẫn báo theo ngưỡng chung. Nên học khi bạn tin mạng đang sạch, và đừng tự quét mạng trong những ngày đó.

## Nó học gì

| Thói quen | Của | Dùng để |
|---|---|---|
| Lượng dữ liệu gửi ra internet trong 1 giờ | từng máy | báo khi vượt 1,5 lần mức cao nhất đã thấy, thấp nhất là 100 MB. Máy chưa từng gửi nhiều vẫn theo ngưỡng 500 MB |
| Số lần gọi dịch vụ AI, và gọi dịch vụ nào | từng máy | không báo việc quen; báo khi có dịch vụ mới, hoặc vượt 1,5 lần mức cao nhất (thấp nhất là 30 lần) |
| Ai đăng nhập vào đâu, từ máy nào | từng máy, từng người | báo **đăng nhập từ nơi lạ**; nhận ra người quen chỉ gõ nhầm mật khẩu |
| Lần sai và cổng bị chặn trong 1 giờ | từng cặp máy | báo **dò mật khẩu chậm** (từ 15 lần) và **dò cổng chậm** (từ 20 cổng), là kiểu đi dưới ngưỡng 1 phút và 5 phút |
| Giờ hoạt động | từng máy gửi dữ liệu hoặc gọi AI | tăng mức tin cậy nếu xảy ra ngoài giờ quen |

Việc **trông giống tấn công** (dò cổng, dò mật khẩu, quét web…) không bao giờ tự thành bình thường. Nếu một máy trong mạng lặp lại việc đó từ 3 ngày trở lên, Eye Horus đưa nó vào danh sách **cần bạn xem**, và bạn quyết định.

Máy đang dính tới một cuộc tấn công thì những gì nó làm hôm đó không được học. Học xong, nền đứng yên: nếu nó tự thay đổi theo, kẻ tấn công có thể tăng dần từng chút để không bị báo. Khi mạng có thay đổi lớn hoặc sau khoảng 90 ngày, bấm **Học lại**; nền cũ vẫn được dùng tới khi học xong.

## Mức tin cậy

Mỗi cảnh báo có **mức nặng** (hậu quả nếu đúng) và **mức tin cậy** từ 0 đến 99% (khả năng đúng là tấn công), kèm lý do. Đây là điểm theo luật cố định, không phải xác suất đo được.

| Làm tăng | Làm giảm |
|---|---|
| gấp 3 hoặc 10 lần ngưỡng | đã lặp lại từ 3 ngày khi học nền |
| cùng nguồn còn có dấu hiệu khác | người này vẫn hay đăng nhập từ máy đó |
| chưa từng thấy khi học nền, hoặc ngoài giờ quen | |
| máy đang dính tới một cuộc tấn công | |

Cảnh báo dưới 40% nằm riêng trong mục **ít chắc chắn**. Chúng không tính vào rủi ro, không lập vụ việc và không được gửi đi. Đổi con số này ở mục **Mức báo**. Cảnh báo nghiêm trọng luôn được hiện.

## Khi gặp một cảnh báo nhầm

| Bạn muốn | Làm gì |
|---|---|
| Đã xem, tạm đừng nhắc | **Đã xử lý**. Im lặng 1 giờ (đổi được, tối đa 168), trừ khi việc đó tăng hơn 1,5 lần hoặc nặng hơn |
| Việc này là bình thường ở đây | **Bình thường**. Chỉ báo lại khi nhiều hơn 1,5 lần mức đó. Với IDS thì chỉ bỏ qua đúng dấu hiệu đó giữa đúng hai máy đó |
| Máy này được dùng AI hoặc sao lưu thoải mái | **Cho phép** |
| Bỏ qua một máy trong một thời gian, ví dụ khi bạn tự quét | mục **Ngoại lệ**: chọn luật, máy nguồn, máy đích, thời hạn, và ghi lý do |
| Một luật quá nhạy với cả mạng | mục **Mức báo**, **Ngưỡng của từng luật**. Số bạn nhập thay cho nền ở mọi máy; để trống là theo nền |

Nên thử theo đúng thứ tự trên: việc ở trên bỏ qua ít hơn việc ở dưới.

**Không bỏ qua được**: dấu hiệu đã bị đăng nhập trái phép và chuỗi tấn công. Máy được phép dùng AI hoặc gửi nhiều dữ liệu vẫn bị báo nếu nó dính tới một cuộc tấn công.

Nhiều cảnh báo của cùng một nguồn trong cùng khoảng thời gian được gom dưới cảnh báo nặng nhất.

## Với công cụ tấn công tự động (ARTEX và tương tự)

- **Gọi dịch vụ AI**: phần mềm AI bạn vẫn dùng không bị báo nữa. Máy chưa từng gọi AI, hoặc gọi dịch vụ mới, thì bị báo.
- **Nhiều kiểu tấn công**: một lần gõ sai mật khẩu không còn tính là một kiểu (cần từ 3 lần). Ghi chú `INFO` và `POLICY` của Suricata cũng không tính.
- **Tốc độ máy**: đăng nhập thành công vào nhiều máy, như Ansible, không còn bị coi là tấn công nếu không kèm lần sai hay lần bị chặn.
- **Chuỗi tấn công**: chỉ nối những bước có tin cậy từ 40%.

## Xem bằng dòng lệnh

```bash
eye_horus --hub baseline   # đã học gì, việc nào cần bạn xem
eye_horus --hub events     # cuộc tấn công đang mở, kèm mức tin cậy và lý do
```

Nền nằm trong `baseline.jsonl`, ngoại lệ và ngưỡng nằm trong `events.jsonl`, ở thư mục dữ liệu. Chỉ tài khoản của bạn đọc được trên Linux và macOS. Muốn bỏ hết nền: dừng Eye Horus rồi xóa `baseline.jsonl`.

## Giới hạn

- Kẻ tấn công đã ở trong mạng từ trước khi học có thể được coi là bình thường. Hãy xem danh sách đã học.
- Thói quen gắn với địa chỉ IP. Máy đổi IP (DHCP) bị coi là máy khác; nên đặt IP cố định cho máy chủ.
- Syslog có thể bị giả mạo, nên chỉ học trong mạng bạn tin. Nền giữ tối đa 5000 thói quen.
- Mới thử với lưu lượng mô phỏng: một mạng nhỏ do chúng tôi tự viết ra, mỗi ngày có gõ nhầm mật khẩu, phần mềm AI, sao lưu đêm, máy in dò cổng và Ansible. Số cảnh báo nhầm mỗi ngày giảm từ 6 (bản trước) xuống 5 khi chưa học, và 1 khi đã học và xác nhận máy in. Các việc lạ đưa vào sau đó đều được báo. Con số trên mạng thật của bạn sẽ khác.
