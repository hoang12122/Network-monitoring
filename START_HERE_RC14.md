# Eye Horus v2.0.0 RC14 — Full Source

Cây mã nguồn C++17 đã hợp nhất RC7–RC14 trên bản archive repository do người dùng cung cấp (commit nền d9413d410014cb3ff728a8bd30d028913bd861d7). Không cần áp dụng patch hoặc Python để build. Giữ nguyên lịch sử tài liệu và license của repository. Gói này không chứa .git, thư mục build hoặc database vận hành. Source đầy đủ không đồng nghĩa với bộ cài hoàn chỉnh hoặc chứng nhận Stable.

## Build và kiểm thử Core (Visual Studio Developer PowerShell hoặc Git Bash)

Cần CMake >= 3.21, compiler C++17, SQLite >= 3.38, OpenSSL >= 3.0. Dùng một thư mục build mới.

```bash
cmake -S . -B build/core -DNETMON_CORE_CHECKS_ONLY=ON -DNETMON_NATIVE_CHECKS_ONLY=OFF -DNETMON_BUILD_TESTS=ON -DNETMON_REQUIRE_JOURNAL=ON -DNETMON_REQUIRE_SNMP_CRYPTO=ON -DNETMON_ENABLE_PCAP=OFF -DNETMON_WARNINGS_AS_ERRORS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release --parallel
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error
```

Windows Visual Studio generator: `./build/core/Release/eye_horus.exe --demo`.
Linux/macOS single-config generator: `./build/core/eye_horus --demo`.
Demo sử dụng dữ liệu giả lập. Không dùng dữ liệu hoặc thiết bị mạng không được phép.

## Full FTXUI

```bash
cmake -S . -B build/full -DNETMON_CORE_CHECKS_ONLY=OFF -DNETMON_NATIVE_CHECKS_ONLY=OFF -DNETMON_BUILD_TESTS=ON -DNETMON_REQUIRE_JOURNAL=ON -DNETMON_REQUIRE_SNMP_CRYPTO=ON -DNETMON_ENABLE_PCAP=OFF -DNETMON_WARNINGS_AS_ERRORS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/full --config Release --parallel
ctest --test-dir build/full -C Release --output-on-failure --no-tests=error
```

FTXUI v6.1.9 và GoogleTest v1.15.2 được CMake tải từ GitHub; offline phải có source tin cậy và truyền `-DNETMON_OFFLINE=ON`, `-DFETCHCONTENT_SOURCE_DIR_FTXUI=...`, `-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=...`. Dependencies không được đóng gói sẵn. Tùy chọn PCAP OFF là cấu hình kiểm thử offline, không phải nghiệm thu live capture. Strict validation có thể dùng tools/ValidateFull.cmake khi đã có SDK.

## Bằng chứng

- GCC 14.2 Linux x86_64, Release, warnings-as-errors, SQLite và OpenSSL bắt buộc, PCAP OFF: build Core đạt, 106/106 CTest đạt, gồm rc14_full_core_publication (3 chu kỳ bằng SimulationMonitor).
- CPack ZIP Core đạt; không phải installer độc lập, có thể cần thư viện hệ thống.
- Full FTXUI chưa cấu hình thành công: thiếu source phụ thuộc và DNS GitHub không hoạt động trong môi trường build. Chưa nghiệm thu MSVC/macOS, live capture, Wi-Fi thực, topology vật lý, audit độc lập. Chưa kiểm thử CI gốc: workflow hiện chỉ kích hoạt main/develop; quy tắc format/OOP cũ có thể cần điều chỉnh cho các module RC7–RC14. Không gắn nhãn Stable.
- Xem `docs/rc14_validation/` và `docs/ACCEPTANCE_RC14.md`.

## Git

Có thể khởi tạo repository mới với lịch sử độc lập hoặc nhập source vào một nhánh phát hành kế thừa commit nền. Kiểm tra `git status`, `git diff --cached --stat`, `git diff --cached --check` và nội dung trước khi push. Không force push, không commit dữ liệu vận hành hoặc thông tin xác thực. Không tự động merge main.
