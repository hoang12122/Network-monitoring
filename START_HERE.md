# Eye Horus 2.0.0 RC15 — bắt đầu tại đây

**Một cây source C++17, một ứng dụng chính `eye_horus`, hai cấu hình build (Core/Full) trên cùng mã nguồn.** Không áp dụng patch RC7–RC14, không cần Python. Đây là ứng viên phát hành, chưa được chứng nhận Stable.

## Windows 10/11 x64

1. Cài Visual Studio 2022 hoặc Build Tools 2022, chọn Desktop development with C++, MSVC x64/x86 và Windows SDK; cài CMake >= 3.21 và Git. Kiểm tra `cmake --help` có generator `Visual Studio 17 2022`. Đây là generator được đặt tường minh, không dùng NMake. Nếu chỉ cài phiên bản Visual Studio khác, chọn đúng generator qua `cmake -S . -B build/my-core -G "<tên generator trong cmake --help>" -A x64 ...` với các tùy chọn ở dưới; không dùng cache cũ.
2. Cài SDK SQLite >= 3.38 và OpenSSL >= 3.0. Ví dụ nếu đã cài vcpkg: `vcpkg install sqlite3:x64-windows-static openssl:x64-windows-static`. Triplet static phù hợp cấu hình /MT của dự án. Trong cmd, đặt `set VCPKG_ROOT=D:\vcpkg` theo đường dẫn thật. Nếu dùng SDK ngoài vcpkg, CMake cần tìm được SDK qua CMAKE_PREFIX_PATH hoặc các đường dẫn thư viện phù hợp.
3. Mở Command Prompt tại thư mục chứa CMakeLists.txt, chạy `BUILD_WINDOWS.cmd core` để kiểm tra Core trước. Chạy `BUILD_WINDOWS.cmd full` để build Core + FTXUI + GoogleTest. Script mặc định full và dừng ngay khi lỗi, không tự hạ xuống Core. Full tải FTXUI v6.1.9 và GoogleTest v1.15.2 khi chưa có dependency.

### Git Bash (thao tác thủ công)

```bash
cmake --preset windows-core
cmake --build --preset windows-core
ctest --preset windows-core
./build/windows-core/Release/eye_horus.exe --demo
```

Nếu dùng vcpkg, thay dòng configure đầu tiên bằng `cmake --preset windows-core -DCMAKE_TOOLCHAIN_FILE="D:/vcpkg/scripts/buildsystems/vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static`. Thay `windows-core` bằng `windows-full` trong cả ba lệnh để build Full. Chỉ Full mới có `--dashboard`. Giao diện đồ họa: `./build/windows-full/Release/eye_horus.exe --gui`; trong terminal: `--dashboard`.

Không dùng thư mục build từ ZIP/RAR cũ. Nếu đã cấu hình sai generator, dùng thư mục build mới hoặc xóa riêng thư mục build đã xác minh không chứa source/dữ liệu cần giữ. Không xóa source hay `.git`.

## Linux/macOS

Cần compiler C++17, CMake >= 3.21, Ninja, SQLite và OpenSSL SDK. Linux Debian/Ubuntu: `sudo apt install build-essential cmake ninja-build libsqlite3-dev libssl-dev`. macOS có thể dùng SDK qua Homebrew (`ninja sqlite openssl@3`), truyền CMAKE_PREFIX_PATH khi cần.

```bash
cmake --preset unix-core
cmake --build --preset unix-core
ctest --preset unix-core
./build/unix-core/eye_horus --demo
```

`unix-full` cùng quy trình nếu có dependency. `--gui` mở giao diện đồ họa (có cả trong Core, xem [docs/GUI_VI.md](docs/GUI_VI.md)); `--dashboard` chạy giao diện terminal FTXUI.

## Một chương trình, các chế độ sử dụng

- `eye_horus --help` / `--version`: danh sách chế độ và phiên bản.
- `eye_horus --demo`: dữ liệu giả lập, không gửi gói tin.
- `eye_horus --check --help`: bộ chẩn đoán theo quy tắc offline.
- `eye_horus --admin --demo`: demo quản trị cục bộ, không có server từ xa.
- `eye_horus --ops --help`: các tiện ích Core (chỉ Core/Full).
- `eye_horus --dashboard --version`: xác minh Full đã liên kết FTXUI; `--dashboard` mở giao diện.
- `eye_horus --continuous-replay tests/eye_horus/replay.tsv lab.db lab`: kiểm tra SQLite bằng fixture. Dùng database lab mới.

Các chế độ giám sát chỉ dùng trong môi trường được phép. Tệp devices.csv đi kèm có ba thiết bị mẫu (127.0.0.1, 1.1.1.1, 8.8.8.8); giao diện terminal chỉ đo khi bạn nhấn S hoặc Space, giao diện đồ họa tự đo mỗi 15 giây cho đến khi bạn tắt. Không có dữ liệu thực tế/credential. Cấp quyền tối thiểu.

## Tùy chọn nâng cao và đóng gói

Cả hai preset đặt PCAP OFF để dễ kiểm thử không phụ thuộc SDK capture; không đồng nghĩa live capture đã nghiệm thu. Full ngoại tuyến cần source FTXUI và GoogleTest đúng phiên bản: `-DNETMON_OFFLINE=ON -DFETCHCONTENT_SOURCE_DIR_FTXUI=... -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=...`. Có SDK libpcap/Npcap phù hợp thì cấu hình `-DNETMON_ENABLE_PCAP=ON -DNETMON_REQUIRE_PCAP=ON` để kiểm tra nghiêm ngặt; phần cứng phải nghiệm thu riêng. Net-SNMP và webhook vẫn là tùy chọn (OFF mặc định), cần SDK tương ứng. Không lưu thông tin xác thực lên Git.

```bash
cpack --config build/windows-full/CPackConfig.cmake -C Release -G ZIP -B dist
```

Thay đường dẫn build theo preset đã thành công. CPack xuất một executable chính cùng tài liệu và fixture. Gói tạo theo cách này trên Linux vẫn cần thư viện của máy build.

Các gói phát hành (chạy được ngay, không cần thư viện ngoài) do CI tạo:

- Linux: `VCPKG_ROOT=<vcpkg> packaging/linux/build.sh dist` tạo `.tar.gz`, `.deb` và `.rpm`. Chạy trên máy có glibc cũ nhất mà bạn muốn hỗ trợ; CI dùng AlmaLinux 8 (glibc 2.28).
- Windows: job `full-windows` trong `.github/workflows/ci.yml` build Net-SNMP tĩnh (`packaging/net-snmp/build.ps1`), tạo `.zip`, rồi tạo bộ cài bằng Inno Setup (`packaging/windows/eye-horus.iss`).
- Đẩy tag `v*` lên GitHub thì CI build, thử các gói rồi tạo trang phát hành.

## Dùng với thiết bị thật

Quét Wi-Fi, bắt gói trong lab và vẽ sơ đồ dây vật lý: xem [docs/FIELD_GUIDE_VI.md](docs/FIELD_GUIDE_VI.md). Bắt đầu bằng `eye_horus --field check`.

## Trạng thái phát hành

CI trên GitHub build và chạy toàn bộ kiểm thử tự động trên Linux, macOS và Windows; kết quả từng lần chạy nằm ở tab Actions. Phần chưa nghiệm thu vì cần thiết bị thật: card Wi-Fi, bắt gói tin trong mạng lab, topology vật lý, thanh ghi RF và đánh giá bảo mật độc lập. Chi tiết trong [docs/ACCEPTANCE_RC14.md](docs/ACCEPTANCE_RC14.md). Vì vậy đây vẫn là ứng viên phát hành (RC15), chưa phải bản Stable.
