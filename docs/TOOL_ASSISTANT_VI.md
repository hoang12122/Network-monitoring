# Trợ lý công cụ bảo mật

Trợ lý tìm các công cụ bảo mật đã cài trên máy, gợi ý công cụ hợp với những gì Eye Horus vừa thấy, và hướng dẫn bước đầu. Nó chạy trên mọi hệ điều hành và nhận ra Kali, Parrot, BlackArch, BackBox và Pentoo.

Chỉ dùng các công cụ này trên hệ thống của bạn, hoặc hệ thống mà chủ sở hữu cho phép bạn kiểm thử bằng văn bản.

## Cách dùng

Trong giao diện đồ họa, mở trang **Trợ lý bảo mật**. Trong giao diện terminal, nhấn `O`: phím `1` xem gợi ý, `2` xem tất cả công cụ, `3` xem các bước điều tra.

Bằng lệnh:

```bash
eye_horus --advisor                  # gợi ý theo dữ liệu trong thư mục data
eye_horus --advisor investigate      # các bước điều tra cho từng thiết bị đáng ngờ
eye_horus --advisor trace 192.168.1.5  # các bước cho một địa chỉ bạn nghi ngờ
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

## Điều tra từng bước

Trợ lý gom mọi dấu hiệu của một thiết bị vào một hồ sơ: cảnh báo đang mở, cổng rủi ro (Telnet, FTP, SMB, Remote Desktop, cơ sở dữ liệu) và lỗ hổng do OASM tìm thấy. Hồ sơ nghiêm trọng nhất đứng đầu. Bạn cũng có thể nhập một địa chỉ bất kỳ thấy trong phần bắt gói hay nhật ký.

| Bước | Việc làm | Công cụ |
|---|---|---|
| 1. Xác nhận | Thiết bị có thật sự ở đó không, máy này có đang nối với nó không | `arp-scan`, `mtr`, `ss`, `whois` |
| 2. Giữ bằng chứng | Ghi lưu lượng và nhật ký vào file, lưu mã băm | `tcpdump`, `journalctl`, `sha256sum` |
| 3. Phân tích | Ai nói chuyện với ai, tên miền nào, có khớp dấu hiệu tấn công không | `tshark`, `suricata`; trên chính máy này thêm `rkhunter`, `clamav` |
| 4. Kiểm tra dịch vụ | Xem kỹ từng cổng, chỉ trong mạng nội bộ | `nmap`, `ssh-audit`, `sslscan`, `nikto` |
| 5. Ngăn chặn | Cách ly thiết bị hoặc chặn địa chỉ, kèm lệnh hoàn tác | `nft` hoặc `ufw` |
| 6. Khắc phục | Sửa nguyên nhân, kiểm tra lại, ghi biên bản | `lynis` |

Thiết bị chỉ mất kết nối hoặc chậm thì có ít bước hơn và không có bước chặn. Trợ lý không đưa lệnh chặn cổng mạng (gateway) hay chính máy đang dùng. Trên Windows và macOS, lệnh được đổi sang công cụ có sẵn nếu có.

Dấu hiệu nêu ở đây là lý do để kiểm tra, không phải kết luận rằng thiết bị đã bị tấn công.

## Lấy lỗ hổng và cổng mở từ OASM

[OASM](https://github.com/oasm-platform/open-asm) (Open Attack Surface Management) là phần mềm nguồn mở tự cài, chuyên tìm và theo dõi lỗ hổng của các máy chủ bạn đưa ra Internet. Eye Horus đọc danh sách lỗ hổng đang mở từ OASM và đưa vào các bước điều tra ở trên.

1. Cài OASM theo hướng dẫn của họ và quét các máy chủ của bạn.
2. Trong OASM, tạo API key có quyền `vulnerability.read`. Thêm `asset.read` nếu muốn Eye Horus đọc cả các cổng rủi ro mà OASM thấy đang mở; không có quyền này thì phần còn lại vẫn chạy.
3. Trước khi mở Eye Horus, đặt:

```bash
export EYE_HORUS_OASM_URL=http://localhost:6276
export EYE_HORUS_OASM_KEY=<khóa oasm_...>
```

Lệnh `investigate` và `trace` tự đọc OASM. Trong giao diện đồ họa, bấm **Đọc phát hiện từ OASM**. Giao diện terminal (phím `O`) không đọc OASM.

- Eye Horus chỉ đọc: không ra lệnh quét và không gửi dữ liệu mạng của bạn sang OASM.
- Chỉ lỗ hổng từ mức trung bình trở lên, hoặc đang bị khai thác ngoài thực tế, mới thành hồ sơ. Mỗi lần đọc tối đa 300 lỗ hổng, nghiêm trọng nhất trước.
- Cổng rủi ro là Telnet, FTP, SMB, Remote Desktop, cơ sở dữ liệu và các cổng tương tự mà trợ lý có lời khuyên. Mỗi lần đọc tối đa 100 cổng. Với máy ở địa chỉ công khai, trợ lý xếp mức cao và chỉ hướng dẫn khắc phục, không đưa lệnh quét.
- OASM chỉ nhận mục tiêu là địa chỉ công khai hoặc tên miền khi thêm trực tiếp, còn Eye Horus xem mạng nội bộ. Hai phần mềm bổ sung cho nhau.
- Máy chủ OASM ngoài mạng nội bộ phải dùng `https://`. Trong mạng nội bộ, `http://` được chấp nhận nhưng khóa đi qua mạng ở dạng đọc được, nên `https://` vẫn tốt hơn.
- OASM dùng giấy phép AGPL-3.0 và là chương trình riêng. Eye Horus nói chuyện với nó qua API, không chứa mã của OASM và không cài OASM giúp bạn.
- Đã thử với OASM bản `oasm/oasm-api:latest` ngày 01/01/2027. API của họ có thể đổi ở bản sau.

Bản tự build cần thêm `-DNETMON_ENABLE_WEBHOOKS=ON` và libcurl. Các gói tải về đã có sẵn.

### Các connector của OASM

[oasm-connectors](https://github.com/oasm-platform/oasm-connectors) (giấy phép Apache-2.0) là các bộ quét của OASM, ví dụ nuclei, nmap, naabu, httpx, nikto và trivy, đóng gói dạng container. Chúng chỉ chạy dưới một OASM worker, nên bạn cài và bật chúng trong OASM, không phải trong Eye Horus. Kết quả của chúng về OASM rồi Eye Horus đọc từ đó: hồ sơ điều tra ghi tên bộ quét đã báo lỗi, ví dụ `OASM / nuclei: ...`.

Danh mục của trợ lý cũng có nuclei, httpx, naabu, rustscan và gitleaks để bạn tự chạy trên hệ thống của mình. Kali có sẵn gói cho cả năm; trên bản Linux khác, trợ lý dẫn tới trang chính thức cho bốn công cụ đầu. Chỉ quét hệ thống của bạn hoặc hệ thống bạn được phép kiểm tra.

## Giới hạn có chủ ý

- Trợ lý không tự chạy công cụ nào.
- Lệnh gửi gói tin tới thiết bị chỉ được điền sẵn địa chỉ nội bộ (10.x, 172.16-31.x, 192.168.x). Với địa chỉ ngoài Internet, trợ lý không gợi ý quét; các bước điều tra chỉ có lệnh không chạm tới địa chỉ đó: xem kết nối sẵn có, ghi lưu lượng, tra chủ sở hữu và chặn trên máy này.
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
