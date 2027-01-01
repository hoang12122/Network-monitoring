# Trợ lý công cụ bảo mật

Trợ lý tìm các công cụ bảo mật đã cài trên máy, gợi ý công cụ hợp với những gì Eye Horus vừa thấy, và hướng dẫn bước đầu. Nó chạy trên mọi hệ điều hành và nhận ra Kali, Parrot, BlackArch, BackBox và Pentoo.

Chỉ dùng các công cụ này trên hệ thống của bạn, hoặc hệ thống mà chủ sở hữu cho phép bạn kiểm thử bằng văn bản.

## Cách dùng

Trong giao diện, nhấn `O`. Phím `1` xem gợi ý, `2` xem tất cả công cụ.

Bằng lệnh:

```bash
eye_horus --advisor                  # gợi ý theo dữ liệu trong thư mục data
eye_horus --advisor tools            # công cụ đã cài [x] và chưa cài [ ]
eye_horus --advisor explain nmap     # dùng để làm gì, bắt đầu thế nào, cách cài
```

Lệnh `--advisor` đọc `probes.csv` và `events.csv`. Hãy lưu dữ liệu từ giao diện trước bằng phím `H`. Nếu cài từ `.deb` hoặc `.rpm`, thêm thư mục dữ liệu: `eye_horus --advisor suggest ~/.local/share/eye-horus`.

## Gợi ý dựa vào đâu

| Eye Horus thấy | Gợi ý |
|---|---|
| Telnet, FTP | Chuyển sang SSH, SFTP; `nmap` để xác nhận dịch vụ |
| SSH | `ssh-audit`, bật `fail2ban` |
| HTTP, HTTPS | `nikto`, `sslscan` |
| SMB, Remote Desktop, cơ sở dữ liệu | `nmap` để kiểm tra cấu hình, chặn cổng từ mạng ngoài |
| Cảnh báo đang mở | `tcpdump` để xem lưu lượng của thiết bị |
| Máy chưa có IDS | `suricata` |

## Giới hạn có chủ ý

- Trợ lý không tự chạy công cụ nào.
- Lệnh chỉ được điền sẵn địa chỉ nội bộ (10.x, 172.16-31.x, 192.168.x). Với địa chỉ ngoài Internet, trợ lý không gợi ý quét.
- Công cụ tấn công như Metasploit, Hydra, sqlmap, Aircrack-ng được giải thích kèm cách phòng và tài liệu chính thức, nhưng không có lệnh nhắm vào mục tiêu. Hãy tập trên máy ảo làm ra để luyện, như Metasploitable hoặc DVWA, trong mạng cách ly.

## Hỏi AI (tắt mặc định)

Các gợi ý ở trên dùng bảng quy tắc có sẵn và không cần Internet. Nếu muốn hỏi tự do bằng Claude, bạn cần khóa API riêng (có tính phí):

```bash
export ANTHROPIC_API_KEY=<khóa của bạn>
export EYE_HORUS_AI_MODEL=<tên model>
eye_horus --advisor ask "Cổng 445 đang mở, tôi nên kiểm tra và khóa lại thế nào?"
```

Tên model nằm ở [danh sách của Anthropic](https://platform.claude.com/docs/en/about-claude/models).

Mỗi lần hỏi, chương trình gửi câu hỏi của bạn, tên hệ điều hành, tên các công cụ đã cài, số cổng đang mở và số cảnh báo. Địa chỉ IP, tên thiết bị và gói tin không được gửi, trừ khi bạn tự viết chúng vào câu hỏi. Câu trả lời của AI có thể sai: hãy đọc kỹ trước khi chạy lệnh.

Bản tự build cần thêm `-DNETMON_ENABLE_WEBHOOKS=ON` và libcurl để hỏi AI. Các gói tải về đã có sẵn.
