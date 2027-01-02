# Kiến trúc và quy trình chung

Mọi phần của Eye Horus, và mọi hệ thống nối vào nó, đi chung một quy trình năm bước. Xem trên trang **Quy trình**, hoặc chạy `eye_horus --hub next`.

```mermaid
flowchart TB
  subgraph C["1. Thu thập"]
    C1["Ping, cổng, SNMP, Wi-Fi, bắt gói"]
    C2["Zabbix, Prometheus, Checkmk, OpManager"]
  end
  subgraph D["2. Phát hiện"]
    D1["Cảnh báo, nhật ký bảo mật (SIEM)"]
    D2["Wazuh, Elastic, AiSOC"]
  end
  subgraph A["3. Đánh giá lỗ hổng"]
    A1["nmap, naabu, nuclei"]
    A2["OASM"]
    A3["Zero Trust"]
  end
  G["Danh mục thiết bị chung, tính rủi ro"]
  C --> G
  D --> G
  A --> G
  G --> S["4. Điều tra, phản ứng: vụ việc, các bước, hồ sơ"]
  S --> H["5. Trợ lý, tư vấn: công cụ, kế hoạch, AI"]
  S --> P{{"Bạn quyết định và tự chạy"}}
  H --> P
  P -->|quét lại, sửa, thêm máy| C
```

## Ai làm gì

| Nhóm | Tự động | Chờ bạn bấm |
|---|---|---|
| Thu thập | ping, đọc SNMP và các hệ đã nối | thêm máy vào giám sát |
| Phát hiện | so nhật ký với luật, đọc cảnh báo nơi khác | bật nhận nhật ký |
| Đánh giá lỗ hổng | gắn lỗ hổng vào đúng máy | quét, chấm điểm Zero Trust |
| Điều tra, phản ứng | gộp cảnh báo thành vụ, chấm theo bằng chứng | đổi trạng thái, chạy lệnh, cô lập máy |
| Trợ lý, tư vấn | gợi ý theo quy tắc | hỏi AI, chạy lệnh AI gợi ý |

Eye Horus không tự tấn công, không tự chặn và không tự sửa máy nào.

Quét, lập kế hoạch pentest và gợi ý tấn công chỉ có cho mục tiêu trong **phạm vi được phép** đã khai báo, và đều vào nhật ký. Xem [AUTHORIZATION_VI.md](AUTHORIZATION_VI.md).

Các phần gặp nhau ở **một danh mục thiết bị**. Cùng địa chỉ IP, MAC hoặc tên là một máy, nên cảnh báo của Wazuh, lỗ hổng của nuclei và lần mất kết nối của Zabbix nằm cạnh nhau. Cách ghép: [INTEGRATIONS_VI.md](INTEGRATIONS_VI.md).

## Việc cần làm tiếp

Danh sách trên trang **Quy trình** lấy từ danh mục đó, gấp nhất trước:

- Máy có vụ mới: mở vụ.
- Vụ đang điều tra mà máy chưa quét: quét.
- Lỗ hổng mức cao mà chưa bị tấn công: xem cách sửa.
- Máy lạ trong mạng: kiểm tra và đưa vào giám sát.

Mỗi máy chỉ hiện một việc, là bước kế tiếp của nó.

## Vụ việc

Trang **Vụ việc** làm việc như trung tâm an ninh [AiSOC](https://github.com/beenuar/AiSOC), viết lại bằng C++ ngay trong Eye Horus. Không cần Docker, không cần máy chủ riêng, không dùng mã của AiSOC.

1. **Gộp.** Mỗi máy có tối đa một vụ đang mở. Cảnh báo mới của máy đó, từ bất kỳ nguồn nào, vào cùng vụ. Máy hỏng vì thiết bị phía trước hỏng thì không có vụ riêng.
2. **Nhận định.** Điểm cộng từ bằng chứng, và mỗi điểm đều ghi rõ lý do:

   | Bằng chứng | Điểm |
   |---|---|
   | Cảnh báo an ninh nặng nhất: thấp, vừa, cao, nghiêm trọng | 5, 15, 25, 35 |
   | Từ hai nguồn an ninh trở lên | 20 |
   | Có dấu hiệu đã vào được bên trong | 40 |
   | AiSOC kết luận là tấn công thật | 30 |
   | Chính máy này đang đi tấn công | 20 |
   | Có lỗ hổng mức cao; đang bị khai thác ngoài thực tế | 10; 20 |
   | Hai giai đoạn tấn công khác nhau; từ ba | 10; 20 |

   Từ 60 điểm: nhiều khả năng là tấn công. Từ 25: cần người xem. Thấp hơn: dấu hiệu yếu. Không có cảnh báo an ninh: sự cố vận hành. Các mức này do nhóm phát triển chọn, chưa đo trên dữ liệu tấn công lớn.
3. **Xử lý.** Các bước xác nhận, giữ bằng chứng, phân tích, ngăn chặn (kèm lệnh hoàn tác) và khắc phục. Bạn chạy lệnh rồi bấm **Đã làm** hoặc **Bỏ qua**.
4. **Trạng thái.** Mới, đang điều tra, đã cô lập, đã xử lý, đã đóng. Mở lại thì phải ghi lý do. Sự cố vận hành mà chưa ai nhận sẽ tự đóng sau khi hết 10 phút.
5. **Hồ sơ.** Diễn biến ghi ai làm gì, lúc nào. **Xuất hồ sơ vụ** cho PDF, HTML, JSON, CSV hoặc `.md`.

Cảnh báo đã đóng cùng vụ không mở vụ mới khi nó vẫn còn đó. Nếu nó hết rồi quay lại, Eye Horus mở vụ mới.

**Hỏi AI về vụ này** là tùy chọn, mặc định dùng Ollama trên máy bạn. AI chỉ nhận bằng chứng, không nhận địa chỉ hay tên máy, và không đổi điểm. Eye Horus so câu trả lời với bằng chứng và chỉ ra mã CVE, mã kỹ thuật hoặc địa chỉ mà AI tự nghĩ ra. Các chi tiết khác trong câu trả lời thì bạn phải tự kiểm tra.

Vụ việc chỉ được lập và cập nhật khi giao diện đang chạy, mỗi phút một lần. Chúng nằm trong `cases.json` ở thư mục dữ liệu, chỉ tài khoản của bạn đọc được.

## Trong mã nguồn

| Lớp | Việc |
|---|---|
| `HubClients`, `SiemCenter`, `SnmpWatch`, `LocalAsm`, `OasmClient` | đọc từng nguồn |
| `Baseline` | thói quen của từng máy, để `SiemCenter` bớt báo nhầm |
| `AssetGraph` | ghép thành một danh mục, tính rủi ro |
| `ZeroTrust` | chấm mạng theo nguyên tắc Zero Trust |
| `SocDesk` | vụ việc, nhận định, lịch sử |
| `Workflow` | năm nhóm và việc cần làm tiếp |
| `Investigation`, `ToolAdvisor`, `AiAssistant` | các bước, công cụ, AI |
| `MonitorHub` | giữ các phần trên và cập nhật chúng |

Nối thêm một hệ: viết phần đọc trong `HubClients`, trả về thiết bị và cảnh báo. Danh mục, vụ việc và quy trình tự nhận chúng. Chỉ cần khai tên của nó trong `Workflow::parts`, và trong `SocDesk::securitySource` nếu nó là nguồn an ninh.

## Chưa thử

AiSOC thật (chỉ thử với máy chủ giả lập theo API của nó), và một mô hình AI thật cho phần ý kiến về vụ việc.
