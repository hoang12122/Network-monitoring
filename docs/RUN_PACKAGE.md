# Eye Horus RC15

Chương trình chạy được ngay, không cần cài thêm thư viện. Đây là ứng viên phát hành, chưa phải bản Stable.

## Mở chương trình

- Windows: bấm đúp `eye-horus.cmd`, hoặc mục Eye Horus trong Start menu nếu dùng bộ cài.
- Linux, bản giải nén: `./eye-horus.sh`.
- Linux, bản `.deb` hoặc `.rpm`: gõ `eye-horus`, hoặc mở từ menu ứng dụng.

Nhấn `S` để kiểm tra các thiết bị mẫu, `L` để đổi sang tiếng Việt, `Q` để thoát.

## Bắt gói và quét Wi-Fi

- Windows: mở `eye-horus-admin.cmd` (Start menu: Eye Horus (Administrator)). Không cần Npcap.
- Linux: thêm `sudo`, ví dụ `sudo eye_horus --field check`. Bản giải nén: `sudo ./bin/eye_horus --field check`.

Hướng dẫn đầy đủ: `FIELD_GUIDE_VI.md` trong thư mục tài liệu.

## Trợ lý công cụ bảo mật

Nhấn `O` trong giao diện, hoặc chạy `eye_horus --advisor tools`. Hướng dẫn: `TOOL_ASSISTANT_VI.md`.

## Dữ liệu

- Bộ cài Windows và hai bản giải nén: thư mục `data` cạnh chương trình. Gỡ cài đặt trên Windows không xóa thư mục này.
- `.deb` và `.rpm`: `~/.local/share/eye-horus`.

## English

Everything is built in; nothing else has to be installed. Open `eye-horus.cmd` (Windows), `./eye-horus.sh` (extracted Linux archive) or `eye-horus` (`.deb`, `.rpm`). Packet capture needs an administrator window on Windows and `sudo` on Linux. Licences of the built-in libraries are in `licenses`.
