# Eye Horus 2.0.0 RC14 Unified — bắt đầu tại đây

**Một cây source C++17, một ứng dụng chính `eye_horus`, hai cấu hình build (Core/Full) trên cùng mã nguồn.** Không áp dụng patch RC7–RC14, không cần Python. Đây là ứng viên phát hành, chưa được chứng nhận Stable.

## Windows 10/11 x64

1. Cài Visual Studio 2022 hoặc Build Tools 2022, chọn Desktop development with C++, MSVC x64/x86 và Windows SDK; cài CMake >= 3.21 và Git. Kiểm tra `cmake --help` có generator `Visual Studio 17 2022`. Đây là generator được đặt tường minh, không dùng NMake. Nếu chỉ cài phiên bản Visual Studio khác, chọn đúng generator qua `cmake -S . -B build/my-core -G "<tên generator trong cmake --help>" -A x64 ...` với các tùy chọn ở dưới; không dùng cache cũ.
2. Cài SDK SQLite >= 3.38 và OpenSSL >= 3.0. Ví dụ nếu đã cài vcpkg: `vcpkg install sqlite3:x64-windows-static openssl:x64-windows-static`. Triplet static phù hợp cấu hình /MT của dự án. Trong cmd, đặt `set VCPKG_ROOT=D:\vcpkg` theo đường dẫn thật. Nếu dùng SDK ngoài vcpkg, CMake cần tìm được SDK qua CMAKE_PREFIX_PATH hoặc các đường dẫn thư viện phù hợp.
3. Mở Command Prompt tại thư mục chứa CMakeLists.txt, chạy `BUILD_WINDOWS.cmd core` để kiểm tra Core trước. Chạy `BUILD_WINDOWS.cmd full` để build Core + FTXUI + GoogleTest. Script mặc định full và dừng ngay khi lỗi, không tự hạ xuống Core. Full tải FTXUI v6.1.9 và GoogleTest v1.15.2 khi chưa có dependency. Windows chưa được kiểm thử trong môi trường tạo gói.

### Git Bash (thao tác thủ công)

```bash
cmake --preset windows-core
cmake --build --preset windows-core
ctest --preset windows-core
./build/windows-core/Release/eye_horus.exe --demo
```

Nếu dùng vcpkg, thay dòng configure đầu tiên bằng `cmake --preset windows-core -DCMAKE_TOOLCHAIN_FILE="D:/vcpkg/scripts/buildsystems/vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static`. Thay `windows-core` bằng `windows-full` trong cả ba lệnh để build Full. Chỉ Full mới có `--dashboard`. Để chạy GUI: `./build/windows-full/Release/eye_horus.exe --dashboard`.

Không dùng thư mục build từ ZIP/RAR cũ. Nếu đã cấu hình sai generator, dùng thư mục build mới hoặc xóa riêng thư mục build đã xác minh không chứa source/dữ liệu cần giữ. Không xóa source hay `.git`.

## Linux/macOS

Cần compiler C++17, CMake >= 3.21, Ninja, SQLite và OpenSSL SDK. Linux Debian/Ubuntu: `sudo apt install build-essential cmake ninja-build libsqlite3-dev libssl-dev`. macOS có thể dùng SDK qua Homebrew (`ninja sqlite openssl@3`), truyền CMAKE_PREFIX_PATH khi cần.

```bash
cmake --preset unix-core
cmake --build --preset unix-core
ctest --preset unix-core
./build/unix-core/eye_horus --demo
```

`unix-full` cùng quy trình nếu có dependency. `--dashboard` chạy GUI terminal FTXUI.

## Một chương trình, các chế độ sử dụng

- `eye_horus --help` / `--version`: danh sách chế độ và phiên bản.
- `eye_horus --demo`: dữ liệu giả lập, không gửi gói tin.
- `eye_horus --check --help`: bộ chẩn đoán theo quy tắc offline.
- `eye_horus --admin --demo`: demo quản trị cục bộ, không có server từ xa.
- `eye_horus --ops --help`: các tiện ích Core (chỉ Core/Full).
- `eye_horus --dashboard --version`: xác minh Full đã liên kết FTXUI; `--dashboard` mở giao diện.
- `eye_horus --continuous-replay tests/eye_horus/replay.tsv lab.db lab`: kiểm tra SQLite bằng fixture. Dùng database lab mới.

Các chế độ giám sát chỉ dùng trong môi trường được phép. Tệp devices.csv đi kèm chỉ có loopback bị vô hiệu hóa mặc định. Không có dữ liệu thực tế/credential. Cấp quyền tối thiểu.

## Tùy chọn nâng cao và đóng gói

Cả hai preset đặt PCAP OFF để dễ kiểm thử không phụ thuộc SDK capture; không đồng nghĩa live capture đã nghiệm thu. Full ngoại tuyến cần source FTXUI và GoogleTest đúng phiên bản: `-DNETMON_OFFLINE=ON -DFETCHCONTENT_SOURCE_DIR_FTXUI=... -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=...`. Có SDK libpcap/Npcap phù hợp thì cấu hình `-DNETMON_ENABLE_PCAP=ON -DNETMON_REQUIRE_PCAP=ON` để kiểm tra nghiêm ngặt; phần cứng phải nghiệm thu riêng. Net-SNMP và webhook vẫn là tùy chọn (OFF mặc định), cần SDK tương ứng. Không lưu thông tin xác thực lên Git.

```bash
cpack --config build/windows-full/CPackConfig.cmake -C Release -G ZIP -B dist
```

Thay đường dẫn build theo preset đã thành công. CPack xuất một executable chính cùng tài liệu và fixture. Không phải installer tự chứa toàn bộ runtime/SDK; chạy trên máy có thư viện cần thiết. Các target cũ còn để tương thích test, không đóng gói riêng.

## Git Bash — nhánh mới độc lập

Giải nén gói vào thư mục mới. Kiểm tra `ls -la` thấy `CMakeLists.txt`, `src`, `include`, `tests`. Gói không chứa `.git`. Nếu muốn lịch sử độc lập với main và có quyền trên repo:

```bash
git init -b release/eye-horus-2.0-rc14-unified
git remote add origin https://github.com/hoang12122/Network-monitoring.git
git add .
git diff --cached --stat
git diff --cached --check
git status
```

Kiểm tra file stage, không đưa credential, database, packet capture thật lên repo. Sau khi rà soát:

```bash
git commit -m "Release Eye Horus RC14 Unified"
git ls-remote --heads origin release/eye-horus-2.0-rc14-unified
```

Chỉ khi lệnh kiểm tra remote thành công và không có kết quả, `git push -u origin release/eye-horus-2.0-rc14-unified`. Không force push, không merge main. Nếu tên nhánh đã tồn tại, chọn tên mới. Chưa tự động push.

## Trạng thái phát hành

Xem docs/UNIFIED_VALIDATION.md và docs/unified_validation/. Mã nguồn chính gồm Full Core + Runtime + source Dashboard; Full build cần FTXUI/GoogleTest. Không dùng nhãn Stable cho đến khi Full đa nền tảng, live capture, thiết bị Wi-Fi, topology vật lý và audit độc lập đều đạt.
