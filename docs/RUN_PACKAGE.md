# Eye Horus RC15

Chương trình chạy được ngay, không cần cài thêm thư viện. Đây là ứng viên phát hành, chưa phải bản Stable.

## Mở chương trình

- Windows: bấm đúp `eye-horus.cmd`, hoặc mục Eye Horus trong Start menu nếu dùng bộ cài.
- Linux, bản giải nén: `./eye-horus.sh`.
- Linux, bản `.deb` hoặc `.rpm`: gõ `eye-horus`, hoặc mở từ menu ứng dụng.

Giao diện mở trong cửa sổ riêng nếu máy có Edge, Chrome, Chromium hoặc Brave, nếu không thì trong trình duyệt. Thêm `--browser` để luôn dùng trình duyệt, `--terminal` để dùng giao diện trong terminal. Hướng dẫn, gồm cách cho người khác xem online qua Cloudflare: `GUI_VI.md` trong thư mục tài liệu.

## Chạy nền như dịch vụ (Linux, `.deb` và `.rpm`)

`sudo systemctl enable --now eye-horus`, rồi mở giao diện bằng `eye-horus --service`. Quyền, mật khẩu, sao lưu, nâng cấp: `PRODUCTION_VI.md`.

## Bắt gói và quét Wi-Fi

- Windows: mở `eye-horus-admin.cmd` (Start menu: Eye Horus (Administrator)). Không cần Npcap. Cần dòng lệnh có quyền quản trị: `eye-horus-admin.cmd --prompt`.
- Linux: `sudo eye-horus`. Lệnh kiểm tra: `sudo eye_horus --field check`. Bản giải nén: `sudo ./bin/eye_horus --field check`.

Máy còn thiếu gì: `eye_horus --field doctor`. Nghiệm thu trên thiết bị thật: `ACCEPTANCE_VI.md`.

Hướng dẫn đầy đủ: `FIELD_GUIDE_VI.md` trong thư mục tài liệu.

## Trợ lý công cụ bảo mật

Mở trang Trợ lý bảo mật, nhấn `O` trong giao diện terminal, hoặc chạy `eye_horus --advisor tools`. Hướng dẫn: `TOOL_ASSISTANT_VI.md`.

## Dữ liệu

- Bộ cài Windows và hai bản giải nén: thư mục `data` cạnh chương trình. Gỡ cài đặt trên Windows không xóa thư mục này.
- `.deb` và `.rpm`: `~/.local/share/eye-horus`. Chạy nền như dịch vụ: `/var/lib/eye-horus`.

Trước lần quét đầu tiên, khai báo máy được phép quét ở trang **Phạm vi, nhật ký**. Hướng dẫn: `AUTHORIZATION_VI.md`.

## English

Everything is built in; nothing else has to be installed. Open `eye-horus.cmd` (Windows), `./eye-horus.sh` (extracted Linux archive) or `eye-horus` (`.deb`, `.rpm`). The interface opens in a window of its own, or in the browser with `--browser`; `--terminal` keeps the old one. Packet capture needs an administrator window on Windows and `sudo` on Linux. Licences of the built-in libraries are in `licenses`.
