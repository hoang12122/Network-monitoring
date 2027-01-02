# Xuất báo cáo

Mỗi tính năng giám sát có báo cáo riêng. Ngoài ra có một báo cáo tổng hợp, và hồ sơ cho từng máy hoặc từng vụ việc.

## Từ giao diện

Bấm **Xuất báo cáo** ở đầu trang. Hộp thoại chọn sẵn báo cáo của trang đó; đổi ở mục **Nội dung** nếu muốn báo cáo khác. Nhập tên đơn vị và người lập để in trên bìa, chọn định dạng, rồi bấm **Lưu báo cáo**. **Mở để xem** mở báo cáo trong tab mới.

Trang **Vụ việc** có nút **Xuất hồ sơ vụ**, trang **Điều tra từng bước** có nút **Xuất hồ sơ sự cố** cho từng máy.

## Bằng lệnh

```
eye_horus --report                                   # tổng hợp, PDF
eye_horus --report ransom                            # chỉ ransomware
eye_horus --report traffic luu-luong.pdf --days 30   # lưu lượng 30 ngày
eye_horus --report siem nhat-ky.csv                  # bảng cho Excel
eye_horus --report incident 192.168.1.77             # hồ sơ một máy
eye_horus --report case EH-0001                      # hồ sơ một vụ việc
```

Thêm `--org "Tên đơn vị"`, `--by "Người lập"`, `--en` cho bản tiếng Anh. `eye_horus --report --help` liệt kê đầy đủ.

| Tên | Báo cáo |
|---|---|
| `all` | Tổng hợp mọi phần |
| `hub` | Thiết bị và rủi ro |
| `ransom` | Ransomware |
| `siem` | Nhật ký bảo mật |
| `soc` | Vụ việc |
| `assess` | Quét lỗ hổng |
| `zerotrust` | Zero Trust |
| `devices` | Giám sát thiết bị |
| `alerts` | Cảnh báo giám sát |
| `traffic` | Lưu lượng mạng |
| `capture` | Bắt gói: lượt vừa bắt trên giao diện, hoặc file PCAP lưu gần nhất |
| `wifi` | Wi-Fi |
| `map` | Sơ đồ mạng |
| `audit` | Phạm vi được phép quét và nhật ký kiểm toán |

## Trong báo cáo có gì

1. **Tóm tắt**: kết luận và các con số chính.
2. **Việc cần làm trước** (báo cáo tổng hợp): máy gấp nhất đứng đầu.
3. **Chi tiết**: mỗi phát hiện có mức độ, thiết bị, việc cần làm và dẫn chứng đánh số (nguồn, thời điểm, dòng nhật ký, cổng hoặc file). Kết luận chưa kiểm tra được ghi rõ là suy đoán.
4. **Phụ lục**: danh mục dẫn chứng và nguồn dữ liệu.

Phần chưa có dữ liệu được ghi là chưa kết luận được, không ghi là an toàn.

## Định dạng

- **PDF**: để gửi và in. Cần Chrome, Edge, Chromium hoặc Brave trên máy, và Eye Horus không chạy bằng root. Chạy bằng `sudo` vẫn được: trình duyệt chạy bằng tài khoản của bạn. Nếu không tạo được PDF, lệnh lưu bản HTML; mở file đó rồi chọn In, Lưu thành PDF.
- **HTML**: một file, mở bằng mọi trình duyệt, không tải gì từ mạng.
- **JSON**: đủ mọi dữ liệu, cả tiếng Việt và tiếng Anh, giờ UTC.
- **CSV**: mở bằng Excel; bảng dữ liệu của tính năng, hoặc danh sách phát hiện.

Lập báo cáo không quét thiết bị nào và không gửi gì ra ngoài. Mỗi lần xuất được ghi vào nhật ký kiểm toán. Báo cáo có địa chỉ máy, dòng nhật ký và điểm yếu: chỉ gửi cho người cần xem. Người được mời xem online không xuất được báo cáo.
