#include "eye_horus/AuditLog.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/ToolAdvisor.h"
#include <cstddef>
#include <iostream>
#include <string>
#include <vector>

using namespace eyehorus;
namespace {

const char* severityLabel(Severity s, bool vi) {
    switch (s) {
        case Severity::Critical:
            return vi ? "NGHIÊM TRỌNG" : "CRITICAL";
        case Severity::High:
            return vi ? "CAO" : "HIGH";
        case Severity::Medium:
            return vi ? "TRUNG BÌNH" : "MEDIUM";
        case Severity::Low:
            return vi ? "THẤP" : "LOW";
        case Severity::Info:
            break;
    }
    return vi ? "THÔNG TIN" : "INFO";
}

std::string subjectOf(const OasmService& s) {
    return !s.address.empty() ? s.address : s.host;
}
std::string subjectOf(const OasmFinding& f) {
    return !f.address.empty() ? f.address : f.host;
}

void printResult(const OasmResult& result, bool vi) {
    std::cout << (vi ? "Cổng mở (" : "Open ports (") << result.services.size() << "):\n";
    for (const auto& s : result.services) {
        const auto& advice = ToolAdvisor::adviceFor(s.port);
        std::cout << "  " << subjectOf(s) << ':' << s.port;
        if (advice.risky)
            std::cout << (vi ? "  [rủi ro]" : "  [risky]");
        std::cout << '\n';
    }
    std::cout << (vi ? "Lỗ hổng (" : "Vulnerabilities (") << result.findings.size() << "):\n";
    for (const auto& f : result.findings) {
        std::cout << "  [" << severityLabel(f.severity, vi) << "] " << f.name;
        if (!subjectOf(f).empty())
            std::cout << " — " << subjectOf(f);
        for (auto port : f.ports)
            std::cout << ':' << port;
        if (!f.cves.empty()) {
            std::cout << " (";
            for (std::size_t i = 0; i < f.cves.size() && i < 4; ++i)
                std::cout << (i ? ", " : "") << f.cves[i];
            std::cout << ')';
        }
        if (!f.scanner.empty())
            std::cout << "  [" << f.scanner << ']';
        std::cout << '\n';
        if (!f.solution.empty())
            std::cout << "     " << (vi ? "Khắc phục: " : "Fix: ") << f.solution << '\n';
    }
}

int runScan(const std::string& target, const std::string& dataDir, bool vi) {
    if (!LocalAsm::validTarget(target)) {
        std::cerr << (vi ? "Mục tiêu không hợp lệ (chỉ tên máy, IPv4, IPv4/CIDR).\n"
                         : "Invalid target (host names, IPv4, IPv4/CIDR only).\n");
        return 2;
    }
    // Before anything else: nobody may scan what was not declared. Throws without an audit log.
    const AuditLog log(dataDir);
    if (!ScanScope::load(dataDir).allows(target)) {
        try {
            ScanScope::authorise(dataDir, "scan", target);
        } catch (const OutsideScope& e) {
            std::cerr << (vi ? e.vi() : e.what())
                      << (vi ? "\nNếu bạn được phép quét, khai báo rồi chạy lại:\n"
                             : "\nIf you may scan it, declare it and run this again:\n")
                      << "  eye_horus --scope add " << target
                      << (vi ? " \"ai cho phép\"" : " \"who gave permission\"") << " --data-dir "
                      << dataDir << '\n';
            return 4;
        }
    }
    std::vector<std::string> missing;
    for (const auto& tool : LocalAsm::tools())
        if (!tool.installed)
            missing.push_back(tool.name);
    const auto planned = LocalAsm::commandsFor(target);
    if (planned.empty()) {
        std::cerr << (vi ? "Chưa cài công cụ quét nào. Trên Kali: sudo apt install nmap naabu "
                           "nuclei\n"
                         : "No scanner installed. On Kali: sudo apt install nmap naabu nuclei\n");
        return 3;
    }
    std::cout << (vi ? "Quét bề mặt tấn công: " : "Attack-surface scan: ") << target << '\n';
    std::cout << (vi ? "Lệnh sẽ chạy (công cụ tự quét thật, Eye Horus không khai thác):\n"
                     : "Commands to run (the scanners do the real work; no exploitation):\n");
    for (const auto& command : planned)
        std::cout << "  $ " << command << '\n';
    if (!missing.empty()) {
        std::cout << (vi ? "Chưa cài (bỏ qua): " : "Not installed (skipped): ");
        for (std::size_t i = 0; i < missing.size(); ++i)
            std::cout << (i ? ", " : "") << missing[i];
        std::cout << '\n';
    }
    std::string tools;
    for (const auto& tool : LocalAsm::tools())
        if (tool.installed)
            tools += (tools.empty() ? "" : ", ") + tool.name;
    ScanScope::authorise(dataDir, "scan", target, tools);
    OasmResult result;
    try {
        result = LocalAsm::scan(target);
        log.write("scan", target, "done",
                  std::to_string(result.services.size()) + " open ports, " +
                      std::to_string(result.findings.size()) + " weaknesses");
    } catch (const std::exception& e) {
        log.write("scan", target, "failed", e.what());
        std::cerr << (vi ? "Quét lỗi: " : "Scan failed: ") << e.what() << '\n';
        return 1;
    }
    printResult(result, vi);
    const std::string path = LocalAsm::defaultPath(dataDir);
    try {
        LocalAsm::save(path, target, result);
        std::cout << (vi ? "Đã lưu vào " : "Saved to ") << path
                  << (vi ? ". Xem gợi ý tấn công/điều tra: eye_horus --advisor investigate "
                         : ". See attack/investigation advice: eye_horus --advisor investigate ")
                  << dataDir << '\n';
    } catch (const std::exception& e) {
        std::cerr << (vi ? "Không lưu được: " : "Could not save: ") << e.what() << '\n';
        return 1;
    }
    return 0;
}

int printTools(bool vi) {
    std::cout << (vi ? "Công cụ quét Eye Horus điều khiển (lưu vào "
                     : "Scanners Eye Horus drives (stored in ")
              << (LocalAsm::sqliteBacked() ? "SQLite" : "JSON") << "):\n";
    for (const auto& tool : LocalAsm::tools())
        std::cout << "  " << (tool.installed ? "[x] " : "[ ] ") << tool.name << " — " << tool.role
                  << (tool.installed ? ""
                                     : (vi ? "  (cài: sudo apt install "
                                           : "  (install: sudo apt "
                                             "install ") +
                                           tool.package + ")")
                  << '\n';
    return 0;
}

int printList(const std::string& dataDir, bool vi) {
    const std::string path = LocalAsm::defaultPath(dataDir);
    const OasmResult result = LocalAsm::load(path);
    if (result.findings.empty() && result.services.empty()) {
        std::cout << (vi ? "Chưa có kết quả quét trong " : "No stored scan in ") << path
                  << (vi ? ". Chạy: eye_horus --asm scan <mục tiêu>\n"
                         : ". Run: eye_horus --asm scan <target>\n");
        return 0;
    }
    std::cout << (vi ? "Kết quả quét đã lưu (" : "Stored scan (") << path << "):\n";
    printResult(result, vi);
    return 0;
}

void usage(std::ostream& out, bool vi) {
    out << (vi ? "Quét bề mặt tấn công ngay trong Eye Horus (không cần Docker/OASM riêng).\n"
               : "Native attack-surface scanning inside Eye Horus (no separate Docker/OASM).\n")
        << "  --asm tools                 "
        << (vi ? "Công cụ quét đã/chưa cài trên máy này\n" : "Which scanners are installed here\n")
        << "  --asm scan <target> [data]  "
        << (vi ? "Quét một mục tiêu bạn được phép, lưu kết quả\n"
               : "Scan an authorized target and store the result\n")
        << "  --asm list [data]           "
        << (vi ? "Xem kết quả quét đã lưu\n" : "Show the stored scan\n")
        << (vi ? "Kết quả được advisor và giao diện dùng để gợi ý công cụ và cách kiểm thử.\n"
                 "Eye Horus chỉ chạy công cụ quét, không bao giờ tự khai thác CVE.\n"
               : "The advisor and the GUI use the result to suggest tools and test methods.\n"
                 "Eye Horus only runs scanners; it never auto-exploits a CVE.\n");
}

} // namespace

int eyeHorusAsmMain(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    bool vi = true;
    if (!args.empty() && args.back() == "--en") {
        vi = false;
        args.pop_back();
    }
    if (args.empty() || args[0] == "--help" || args[0] == "help") {
        usage(std::cout, vi);
        return 0;
    }
    const std::string mode = args[0];
    if (mode == "tools" && args.size() == 1)
        return printTools(vi);
    if (mode == "scan" && (args.size() == 2 || args.size() == 3))
        return runScan(args[1], args.size() == 3 ? args[2] : "data", vi);
    if (mode == "list" && args.size() <= 2)
        return printList(args.size() == 2 ? args[1] : "data", vi);
    usage(std::cerr, vi);
    return 2;
}
