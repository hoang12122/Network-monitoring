Tải một file rồi chạy, không cần build và không cần cài thêm thư viện.

| Máy của bạn | File |
|---|---|
| Windows 10/11 (64-bit), có bộ cài | `EyeHorus-…-windows-x64-setup.exe` |
| Windows 10/11 (64-bit), không cần cài | `EyeHorus-…-windows-x64.zip`, giải nén rồi mở `eye-horus.cmd` |
| Kali, Ubuntu 20.04+, Debian 10+, Linux Mint | `EyeHorus-…-linux-x64.deb`, cài bằng `sudo apt install ./<tên file>` |
| Fedora, RHEL/AlmaLinux/Rocky 8+ | `EyeHorus-…-linux-x64.rpm`, cài bằng `sudo dnf install ./<tên file>` |
| Linux khác (glibc 2.28+) | `EyeHorus-…-linux-x64.tar.gz`, giải nén rồi chạy `./eye-horus.sh` |

Trên Linux, sau khi cài hãy gõ `eye-horus` để mở giao diện đồ họa. Cách dùng và cách cho người khác xem online: [docs/GUI_VI.md](https://github.com/hoang12122/Network-monitoring/blob/main/docs/GUI_VI.md).

File cho Windows chưa có chữ ký số nên SmartScreen có thể cảnh báo: chọn **More info**, rồi **Run anyway**. Bạn có thể đối chiếu file với `SHA256SUMS.txt`.

Đây là ứng viên phát hành. CI đã cài và chạy các gói này trên Windows Server 2022, 2025 và sáu bản Linux, gồm Kali. Card Wi-Fi thật, switch thật và Windows 10/11 chưa được thử. Hướng dẫn: [docs/FIELD_GUIDE_VI.md](https://github.com/hoang12122/Network-monitoring/blob/main/docs/FIELD_GUIDE_VI.md).
