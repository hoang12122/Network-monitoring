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
eye_horus --advisor oasm-preview     # xem những gì sẽ gửi sang OASM, chưa gửi gì
eye_horus --advisor oasm-send        # gửi các mục đó sang OASM của bạn
```

Lệnh `--advisor` đọc `probes.csv` và `events.csv`. Hãy lưu dữ liệu từ giao diện trước bằng phím `H`. Nếu cài từ `.deb` hoặc `.rpm`, thêm thư mục dữ liệu: `eye_horus --advisor suggest ~/.local/share/eye-horus`.

## Gợi ý dựa vào đâu

| Eye Horus thấy | Gợi ý |
|---|---|
| Telnet, FTP | Chuyển sang SSH, SFTP; `nmap` để xác nhận dịch vụ |
| SSH | `ssh-audit`, bật `fail2ban` |
| HTTP, HTTPS | `nikto`, `sslscan` |
| SMB, Remote Desktop, cơ sở dữ liệu | `nmap` để kiểm tra cấu hình, chặn cổng từ mạng ngoài |
| Docker không mật khẩu, VNC, LDAP, rsync, camera RTSP | `nmap` với script chỉ đọc thông tin của dịch vụ |
| NFS, DNS | `showmount`, `dig` |
| MQTT, MikroTik Winbox, thư điện tử, máy in | `nmap` để xác nhận dịch vụ |
| Cảnh báo đang mở | `tcpdump` để xem lưu lượng của thiết bị |
| Thiết bị không trả lời | `arp-scan` để biết máy tắt hay chỉ chặn ping |
| Thiết bị phản hồi chậm | `mtr` để tìm chặng bị chậm |
| Máy Linux chưa có tường lửa, giám sát ARP hoặc giám sát file | `ufw`, `arpwatch`, `aide` |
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

### Hồ sơ sự cố (gom bằng chứng → cô lập → vá → egress)

Khi một thiết bị đáng ngờ, bạn có thể xuất cả chuỗi phản ứng phòng thủ ra một **hồ sơ sự cố** để lưu và đối chiếu:

```bash
eye_horus --advisor incident 192.168.1.66      # in ra hồ sơ dạng Markdown
```

Trong giao diện đồ họa, mỗi hồ sơ điều tra có nút **Xuất hồ sơ sự cố**: PDF, HTML, JSON, CSV, hoặc bản Markdown kèm JSON như trước (xem [REPORTS_VI.md](REPORTS_VI.md)).

Hồ sơ gom sẵn, theo đúng thứ tự chuỗi: **phát hiện → thu thập bằng chứng → phân tích → cô lập/chặn nguồn (mỗi lệnh chặn đều kèm lệnh hoàn tác) → vá điểm yếu → giám sát egress** (lệnh chỉ đọc để phát hiện kết nối ra ngoài bất thường, dấu hiệu C2 hoặc rò rỉ dữ liệu), kèm mốc thời gian. Eye Horus không tự chạy lệnh nào và không tấn công ngược; bạn bấm chạy từng lệnh và tự quyết định.

Muốn dùng hồ sơ làm bằng chứng về sau, hãy mở **gói bằng chứng** có mã băm, mốc giờ UTC và nhật ký bàn giao: `eye_horus --evidence new 192.168.1.66`, hoặc nút **Tạo gói bằng chứng**. Xem [EVIDENCE_VI.md](EVIDENCE_VI.md).

### Gợi ý cách kiểm thử tấn công

Mỗi hồ sơ điều tra, ở cuối, có mục **Kiểm thử tấn công**: với từng cổng rủi ro và từng CVE, trợ lý nêu công cụ phù hợp (hydra, Metasploit, sqlmap…) và cách kiểm thử để tự chứng minh lỗ hổng.

- Chỉ làm trên hệ thống của bạn hoặc hệ thống bạn được phép kiểm thử bằng văn bản.
- Eye Horus **không tự chạy** công cụ nào và **không tự khai thác CVE**. Lệnh mẫu luôn để trống `<host>`, `<user>`, `<wordlist>`… để bạn tự điền; phần mềm không bao giờ nhắm sẵn vào một địa chỉ.
- Mục này chỉ hiện cho địa chỉ nội bộ, máy của bạn, hoặc địa chỉ bạn tự yêu cầu truy vết. Địa chỉ ngoài mạng nội bộ không có mục này.
- Với Metasploit, gợi ý là chạy action `check` để xác minh, không chạy exploit.

## Đánh giá Zero Trust và kiến trúc lỗ hổng

Zero Trust (không tin theo vị trí: luôn xác thực và xác minh, đặc quyền tối thiểu, vi phân đoạn, xác minh liên tục, giả định đã bị xâm nhập) là khung để Eye Horus chấm điểm mạng của bạn.

```bash
eye_horus --advisor zerotrust        # chấm điểm từ dữ liệu đã có
eye_horus --advisor zerotrust data   # chỉ định thư mục dữ liệu
```

Trong giao diện đồ họa, trang **Quét lỗ hổng** có panel **Zero Trust: kiến trúc lỗ hổng** với nút **Đánh giá Zero Trust**. Hãy **quét mục tiêu ở panel trên trước** (`--asm scan`) để Eye Horus có nhiều dữ liệu hơn.

Eye Horus đọc những gì nó đã thấy (thiết bị, cổng mở, luồng từ `--asm`, OASM và các lần kiểm tra gần nhất) và cho:

- **Điểm Zero Trust 0–100**: càng cao, mạng càng chặt.
- **Kiến trúc lỗ hổng**: mỗi điểm yếu là một chỗ mạng tin cậy ngầm — cổng quản trị lộ ra mạng chung, dịch vụ mở mà không cần đăng nhập (vd Docker API, Redis), phân đoạn phẳng không vi phân đoạn, kênh không mã hóa (Telnet, SNMP, VNC). Mỗi mục nêu: vi phạm nguyên tắc nào, vì sao, và **cách khắc phục theo Zero Trust** (đặt sau bastion/VPN có MFA, mặc định từ chối, chia VLAN, dùng giao thức mã hóa…).
- **Đường tấn công khả dĩ**: từ một chỗ đứng trong phân đoạn phẳng, kẻ tấn công với tới dịch vụ nào và di chuyển ngang ra sao.
- **Cách kiểm thử có ủy quyền** cho từng điểm yếu: công cụ + lệnh (dùng lại danh mục cổng), để tự chứng minh rủi ro trên hệ thống bạn được phép.

Giới hạn an toàn giữ nguyên: Eye Horus **chỉ đánh giá và gợi ý**, không tự chạy công cụ, **không tự khai thác**, **không tấn công ngược**. Lệnh kiểm thử luôn để trống `<host>`/`<subnet>`/`<user>` để bạn tự điền, không nhắm sẵn vào địa chỉ thật.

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

- Eye Horus không ra lệnh quét. Nó cũng không gửi dữ liệu mạng của bạn sang OASM, trừ khi bạn tự bật và bấm gửi như ở phần dưới.
- Chỉ lỗ hổng từ mức trung bình trở lên, hoặc đang bị khai thác ngoài thực tế, mới thành hồ sơ. Mỗi lần đọc tối đa 300 lỗ hổng, nghiêm trọng nhất trước.
- Cổng rủi ro là Telnet, FTP, SMB, Remote Desktop, cơ sở dữ liệu và các cổng tương tự mà trợ lý có lời khuyên. Mỗi lần đọc tối đa 100 cổng. Với máy ở địa chỉ công khai, trợ lý xếp mức cao và chỉ hướng dẫn khắc phục, không đưa lệnh quét.
- OASM chỉ nhận mục tiêu là địa chỉ công khai hoặc tên miền khi thêm trực tiếp, còn Eye Horus xem mạng nội bộ. Hai phần mềm bổ sung cho nhau.
- Máy chủ OASM ngoài mạng nội bộ phải dùng `https://`. Trong mạng nội bộ, `http://` được chấp nhận nhưng khóa đi qua mạng ở dạng đọc được, nên `https://` vẫn tốt hơn.
- OASM dùng giấy phép AGPL-3.0 và là chương trình riêng. Eye Horus nói chuyện với nó qua API, không chứa mã của OASM và không cài OASM giúp bạn.
- Đã thử với OASM bản `oasm/oasm-api:latest` ngày 01/01/2027. API của họ có thể đổi ở bản sau.

Bản tự build trên Linux tự dùng libcurl nếu máy có (`sudo apt install libcurl4-openssl-dev`); hệ khác thêm `-DNETMON_ENABLE_WEBHOOKS=ON`. Các gói tải về đã có sẵn.

### Gửi cảnh báo của Eye Horus sang OASM

Phần này **mặc định tắt**, vì nó đưa địa chỉ nội bộ và điểm yếu của thiết bị trong mạng bạn sang máy chủ OASM. Nên dùng OASM do bạn tự quản lý. Để bật:

1. Trong OASM, chọn một máy chủ đã có để gắn cảnh báo vào, ví dụ tên miền của văn phòng. OASM không nhận địa chỉ nội bộ làm mục tiêu nên cần bước này.
2. Tạo API key có `asset.read`, `vulnerability.read` và `vulnerability.write`. Quyền ghi của OASM cũng cho phép ra lệnh quét và duyệt lỗ hổng, nên hãy giữ khóa này cẩn thận. Eye Horus không dùng các chức năng đó.
3. Đặt thêm `export EYE_HORUS_OASM_ASSET=<tên máy chủ đó>` rồi mở lại Eye Horus.

Trong giao diện đồ họa, bấm **Gửi cảnh báo sang OASM** để xem đúng những dòng sẽ gửi, rồi bấm **Gửi**. Bằng lệnh, dùng `oasm-preview` rồi `oasm-send`; lệnh `oasm-send` gửi ngay, không hỏi lại. Không có gì được gửi tự động.

- Mỗi thiết bị là một mục: địa chỉ, cổng rủi ro, lý do và cách khắc phục. Tên thiết bị, địa chỉ MAC và lưu lượng mạng không được gửi.
- Thiết bị mất kết nối hoặc chậm được gửi ở mức `info`, vì đó không phải lỗ hổng.
- Mục mới nằm trong hàng chờ duyệt của OASM. Gửi lại thì mục cũ được cập nhật, không tạo thêm.
- Mỗi lần gửi tối đa 20 thiết bị, nghiêm trọng nhất trước. OASM nhận tối đa 60 mục mỗi giờ từ một khóa.

### Các connector của OASM

[oasm-connectors](https://github.com/oasm-platform/oasm-connectors) (giấy phép Apache-2.0) là các bộ quét của OASM, ví dụ nuclei, nmap, naabu, httpx, nikto và trivy, đóng gói dạng container. Chúng chỉ chạy dưới một OASM worker, nên bạn cài và bật chúng trong OASM, không phải trong Eye Horus. Kết quả của chúng về OASM rồi Eye Horus đọc từ đó: hồ sơ điều tra ghi tên bộ quét đã báo lỗi, ví dụ `OASM / nuclei: ...`.

Danh mục của trợ lý cũng có nuclei, httpx, naabu, rustscan, gitleaks và trivy để bạn tự chạy trên hệ thống của mình. Kali có sẵn gói cho năm công cụ đầu. Với trivy, và với bốn công cụ đầu trên bản Linux khác, trợ lý dẫn tới trang chính thức. Chỉ quét hệ thống của bạn hoặc hệ thống bạn được phép kiểm tra.

## Tự quét bằng C++ ngay trong Eye Horus — `eye_horus --asm`

Eye Horus có sẵn một module quét bề mặt tấn công viết bằng C++, không cần Docker hay OASM riêng. Nó điều khiển các bộ quét thật đã cài trên máy Kali của bạn (nmap, naabu, nuclei), đọc kết quả và lưu vào SQLite nội bộ.

```bash
eye_horus --asm tools                 # xem bộ quét nào đã/chưa cài
eye_horus --scope add 192.168.1.0/24 "mạng nhà tôi"   # khai báo phạm vi được phép, làm một lần
eye_horus --asm scan 192.168.1.66     # quét một mục tiêu bạn được phép
eye_horus --asm scan 192.168.1.0/24   # quét cả dải mạng
eye_horus --asm list                  # xem kết quả đã lưu
eye_horus --advisor investigate       # advisor dùng kết quả để gợi ý công cụ + cách tấn công
```

Kết quả (cổng mở, lỗ hổng, CVE) được lưu vào `data/asm.db` (SQLite) và advisor cùng giao diện đồ họa tự đọc lên: mỗi lỗ hổng sẽ kèm gợi ý công cụ và cách kiểm thử tấn công như phần trên.

Quan trọng về an toàn:
- Mục tiêu chỉ nhận tên máy, IPv4 và IPv4/CIDR; mọi ký tự lạ bị từ chối nên không thể chèn lệnh shell.
- Mục tiêu phải nằm trong phạm vi được phép mà bạn đã khai báo, nếu không lượt quét bị chặn. Mỗi lượt quét và mỗi lần bị chặn đều vào nhật ký. Xem [AUTHORIZATION_VI.md](AUTHORIZATION_VI.md).
- Eye Horus chỉ chạy **bộ quét** (nmap/naabu/nuclei). Nó **không bao giờ tự chạy exploit** và **không tự khai thác CVE**; các lệnh tấn công gợi ý vẫn giữ placeholder `<host>` để bạn tự quyết định.

Trước khi quét, lệnh in ra đúng những dòng lệnh sẽ chạy để không giấu gì.

### Quét máy mục tiêu ngay trong giao diện đồ họa

Mở `eye_horus --gui`, vào trang **Quét lỗ hổng**: nhập IP, tên máy hoặc dải (ví dụ `192.168.1.0/24`) của máy bạn được phép quét rồi bấm **Quét máy này**. Nếu máy chưa có trong phạm vi, Eye Horus chặn lại và hỏi ai cho phép. Eye Horus chạy các bộ quét đã cài, hiện cổng mở và lỗ hổng của máy đó, kèm gợi ý công cụ và cách kiểm thử tấn công cho từng lỗ hổng. Phần này cũng cho biết bộ quét nào chưa cài. Kết quả lưu vào `data/asm.db` nên phần điều tra và "Nghi ngờ một địa chỉ khác?" cũng dùng lại được.

## Tự cài và chạy OASM thật (Docker, trên Kali/Linux)

Nếu bạn muốn có một OASM thật để quét thật, Eye Horus tự lo phần hạ tầng cho bạn. Trên máy Kali/Linux có Docker và Git:

```bash
eye_horus --oasm up        # clone open-asm, tạo .env với khóa ngẫu nhiên, docker compose up,
                           # tạo admin + workspace + API key, ghi file env cho Eye Horus
source ~/.local/share/eye-horus/oasm/eye-horus-oasm.env
eye_horus --advisor suggest   # giờ trợ lý đọc được lỗ hổng và cổng từ OASM

eye_horus --oasm status    # xem container, tình trạng và đường dẫn file env
eye_horus --oasm key       # tạo API key mới và ghi lại file env
eye_horus --oasm down      # dừng OASM (giữ dữ liệu); thêm --purge để xóa luôn dữ liệu
```

Console OASM mở ở `http://localhost:3000`. `--oasm up` mặc định clone một commit cố định của open-asm; đặt `OASM_REF=main` nếu muốn bản mới nhất.

Điều quan trọng: chính các bộ quét của OASM (nmap, nuclei, naabu...) chạy trong container của OASM worker và thực hiện quét thật. Eye Horus không tự chạy bộ quét nào; nó chỉ thao tác hạ tầng Docker/Git trên máy của bạn rồi đọc kết quả qua REST API của OASM. API key được tạo có quyền đọc lỗ hổng/tài sản và ghi lỗ hổng (để dùng `--advisor oasm-send`); file env chứa khóa nên được giữ kín (quyền 600).

## Giới hạn có chủ ý

- Trợ lý không tự chạy công cụ nào.
- Lệnh gửi gói tin tới thiết bị chỉ được điền sẵn địa chỉ nội bộ (10.x, 172.16-31.x, 192.168.x). Với địa chỉ ngoài Internet, trợ lý không gợi ý quét; các bước điều tra chỉ có lệnh không chạm tới địa chỉ đó: xem kết nối sẵn có, ghi lưu lượng, tra chủ sở hữu và chặn trên máy này.
- Công cụ tấn công như Metasploit, Hydra, sqlmap, Aircrack-ng được giải thích kèm cách phòng và tài liệu chính thức, nhưng không có lệnh nhắm vào mục tiêu. Hãy tập trên máy ảo làm ra để luyện, như Metasploitable hoặc DVWA, trong mạng cách ly.

## Hỏi AI — trợ lý bảo mật (miễn phí qua Ollama cục bộ)

Các gợi ý ở trên dùng bảng quy tắc có sẵn và không cần Internet. Ngoài ra còn một trợ lý hỏi-đáp tự do: nó đọc đúng những gì Eye Horus đang thấy — công cụ đã cài, cổng mở, lỗ hổng và CVE từ lần quét `--asm`, số cảnh báo — để tư vấn theo từng tình huống: với mỗi điểm yếu, nên dùng công cụ nào và cách nào để kiểm thử, rồi cách phát hiện và khắc phục.

**Mặc định là miễn phí.** Trợ lý chạy bằng một model ngôn ngữ cục bộ ngay trên máy bạn qua [Ollama](https://ollama.com): không cần khóa API, không tốn tiền, và dữ liệu không rời khỏi máy. Nhà cung cấp trả phí (Anthropic, OpenAI) chỉ là tùy chọn nếu bạn muốn.

> **Lưu ý thật lòng:** không thể "nhúng thẳng" một model thật vào file cài — model nặng nhiều GB và phải tải về. Cách miễn phí đúng nghĩa là chạy model cục bộ qua Ollama (tải một lần). Nếu chưa cài Ollama, phần gợi ý theo quy tắc ở trên vẫn chạy bình thường mà không cần AI.

### Cách bật miễn phí (Ollama)

Cài Ollama rồi tải một model mở, một lần:

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.1          # hoặc qwen2.5, mistral...
eye_horus --advisor ask "Cổng 445 đang mở, tôi nên kiểm thử và khóa lại thế nào?"
```

Eye Horus tự phát hiện Ollama ở `http://localhost:11434` và tự chọn model đã cài (hoặc đặt `EYE_HORUS_AI_MODEL` để chọn model cụ thể khi bạn có nhiều model). Muốn trỏ tới Ollama trên máy khác thì đặt `EYE_HORUS_OLLAMA_HOST=http://máy-kia:11434`.

Trên Kali, nếu chưa có GPU thì một model nhỏ (ví dụ `llama3.1:8b` hoặc `qwen2.5:7b`) vẫn chạy được trên CPU, chỉ chậm hơn.

### Tùy chọn: nhà cung cấp trả phí

Nếu muốn dùng dịch vụ trả phí thay cho model cục bộ, đặt `EYE_HORUS_AI_PROVIDER`:

| Nhà cung cấp | `EYE_HORUS_AI_PROVIDER` | Khóa cần đặt | Endpoint mặc định |
| --- | --- | --- | --- |
| Ollama cục bộ (miễn phí) | *(để trống)* hoặc `ollama` | không cần | `http://localhost:11434/v1/chat/completions` |
| Anthropic (Claude) | `anthropic` | `ANTHROPIC_API_KEY` | `https://api.anthropic.com/v1/messages` |
| OpenAI / tương thích OpenAI | `openai` | `OPENAI_API_KEY` | `https://api.openai.com/v1/chat/completions` |

- Đặt `EYE_HORUS_AI_MODEL` là tên model (ví dụ một model trong [danh sách của Anthropic](https://platform.claude.com/docs/en/about-claude/models), hoặc một model OpenAI).
- Muốn dùng endpoint tương thích OpenAI khác thì đặt `EYE_HORUS_AI_URL`. Khóa cũng có thể đặt chung ở `EYE_HORUS_AI_KEY` nếu muốn một tên biến duy nhất.
- Nếu bạn để trống `EYE_HORUS_AI_PROVIDER` nhưng đã đặt sẵn `ANTHROPIC_API_KEY` hoặc `OPENAI_API_KEY`, Eye Horus sẽ tự dùng nhà cung cấp tương ứng; ngược lại mặc định là Ollama cục bộ.

Ví dụ với một endpoint tương thích OpenAI:

```bash
export EYE_HORUS_AI_PROVIDER=openai
export OPENAI_API_KEY=<khóa của bạn>
export EYE_HORUS_AI_MODEL=<tên model>
export EYE_HORUS_AI_URL=https://máy-chủ-của-bạn/v1/chat/completions   # tùy chọn
eye_horus --advisor ask "Lỗ hổng vừa tìm được nên xử lý theo thứ tự nào?"
```

### Trong giao diện đồ họa

Mở trang "Trợ lý bảo mật", kéo xuống khung **Hỏi AI (trợ lý bảo mật)**. Khi đã bật, khung này là một ô chat nhiều lượt: bạn hỏi tiếp dựa trên câu trả lời trước, và Eye Horus tự đính kèm ngữ cảnh mới nhất (cổng mở, lỗ hổng, CVE) vào mỗi câu hỏi. Khung hiển thị đang chạy miễn phí bằng model cục bộ nào (qua Ollama), hay qua nhà cung cấp trả phí nào. Khi chưa có model cục bộ, khung ghi sẵn đúng lệnh cài Ollama và tải model để bạn sao chép; nếu bạn chọn dịch vụ trả phí thì khung ghi rõ cần đặt biến nào.

### Lập kế hoạch pentest từng bước

Ngoài hỏi-đáp tự do, trợ lý có thể tự lập một kế hoạch kiểm thử xâm nhập cho một mục tiêu bạn được phép kiểm thử. Bạn đưa mục tiêu bằng lời, trợ lý trả về kế hoạch đánh số từ thu thập thông tin (recon) đến kiểm chứng thủ công, mỗi bước ghi rõ mục đích, công cụ, một lệnh cụ thể và kết quả cần để ý. Kế hoạch dựa trên đúng những gì Eye Horus đã quét được (`--asm`, nmap/naabu/nuclei, OASM).

```bash
eye_horus --advisor plan "192.168.1.66"      # máy bạn được phép kiểm thử
```

Trong giao diện đồ họa, khung Hỏi AI có ô **"Mục tiêu cần lập kế hoạch"** và nút **Lập kế hoạch**; kết quả hiện ngay trong ô chat để bạn hỏi tiếp.

**Bạn là người bấm chạy từng lệnh.** Eye Horus không tự chạy lệnh nào, không tự nối các bước thành vòng recon → quét → khai thác tự động, và không có phần tự khai thác. Lệnh chỉ dành cho địa chỉ nội bộ hoặc mục tiêu bạn được ủy quyền; hãy đọc kỹ trước khi chạy.

### An toàn

Với model cục bộ (Ollama), toàn bộ câu hỏi và câu trả lời ở lại trên máy bạn — không có gì gửi ra Internet, không cần khóa. Mỗi lần hỏi, Eye Horus gửi (cho model đang dùng) câu hỏi của bạn, các lượt chat gần đây, tên hệ điều hành, tên các công cụ đã cài, số cổng đang mở, danh sách lỗ hổng/CVE (theo tên, không kèm địa chỉ) và số cảnh báo. Địa chỉ IP, tên thiết bị và gói tin không được gửi, trừ khi bạn tự viết chúng vào câu hỏi. Nếu bạn chọn nhà cung cấp trả phí thì dữ liệu chỉ đi tới đúng nhà cung cấp đó, không đi đâu khác; khóa chỉ nằm ở máy bạn (biến môi trường). Trợ lý không tự chạy công cụ và không tự khai thác. Câu trả lời của AI có thể sai: hãy đọc kỹ trước khi chạy lệnh.

Bản tự build trên Linux cần `libcurl4-openssl-dev` để hỏi AI; hệ khác thêm `-DNETMON_ENABLE_WEBHOOKS=ON`. Các gói tải về đã có sẵn.
