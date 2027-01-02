// eye_horus --scope and --audit: what may be scanned, and who did what.
#include "JsonReader.h"
#include "NetworkOperations.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/ScanScope.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace eyehorus;
namespace {
class Options {
public:
    std::vector<std::string> words;
    std::string dataDir = "data";
    bool vi = true, good = true;

    Options(int argc, char** argv) {
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--en")
                vi = false;
            else if (arg == "--data-dir" && i + 1 < argc)
                dataDir = argv[++i];
            else if (arg.rfind("--", 0) == 0 && arg != "--help")
                good = false;
            else
                words.push_back(arg);
        }
        if (words.empty())
            words.emplace_back("list");
    }
    const char* say(const char* vietnamese, const char* english) const {
        return vi ? vietnamese : english;
    }
};
int scopeHelp(const Options& o, int code) {
    (code == 0 ? std::cout : std::cerr)
        << o.say("Phạm vi được phép quét. Ngoài phạm vi này, mọi lượt quét bị chặn.\n",
                 "The authorised scope. Scans of anything else are blocked.\n")
        << "  --scope list\n  --scope networks\n"
        << o.say("  --scope add <IP | dải | tên máy> \"<ai cho phép, văn bản nào>\"\n",
                 "  --scope add <address | network | host name> \"<who gave permission>\"\n")
        << o.say("  --scope remove <mục tiêu>\n", "  --scope remove <target>\n")
        << o.say("  Thêm --data-dir <thư mục> nếu dữ liệu không nằm ở data/; --en: tiếng Anh\n",
                 "  Add --data-dir <folder> when the data is not in data/\n");
    return code;
}
int auditHelp(const Options& o, int code) {
    (code == 0 ? std::cout : std::cerr)
        << o.say("Nhật ký ai quét gì, khi nào.\n", "The log of who scanned what, and when.\n")
        << o.say("  --audit list [số dòng]          Các dòng mới nhất\n",
                 "  --audit list [lines]            The newest entries\n")
        << o.say("  --audit verify                  Kiểm tra nhật ký có bị sửa không\n",
                 "  --audit verify                  Whether the log was changed\n")
        << o.say("  --audit export <file.csv|file.jsonl>\n",
                 "  --audit export <file.csv|file.jsonl>\n")
        << o.say("  Thêm --data-dir <thư mục> nếu dữ liệu không nằm ở data/; --en: tiếng Anh\n",
                 "  Add --data-dir <folder> when the data is not in data/\n");
    return code;
}
// The refusals a person meets when declaring a target.
std::string reason(const std::string& text, bool vi) {
    static constexpr const char* known[][2] = {
        {"Outside the local network",
         "mục tiêu ngoài mạng nội bộ cần ghi ai cho phép hoặc văn bản nào"},
        {"Scope: an IPv4", "hãy nhập một IPv4, một dải như 192.168.1.0/24, hoặc một tên máy"},
        {"This range is too wide", "dải quá rộng; ngoài mạng nội bộ, mỗi lần tối đa một dải /24"},
        {"This target is not", "mục tiêu này không có trong phạm vi"}};
    for (const auto& item : known)
        if (vi && text.rfind(item[0], 0) == 0)
            return item[1];
    return text;
}
int verify(const AuditLog& log, const Options& o) {
    const auto check = log.check();
    if (!check.intact) {
        std::cout << o.say("NHẬT KÝ ĐÃ BỊ THAY ĐỔI. ", "THE LOG WAS CHANGED. ")
                  << (o.vi ? check.problemVi : check.problemEn) << '\n';
        return 1;
    }
    std::cout << o.say("Nhật ký nguyên vẹn, ", "The log is intact, ") << check.count
              << o.say(" dòng.\nDấu niêm: ", " entries.\nSeal: ")
              << (check.seal.empty() ? "-" : check.seal) << '\n'
              << o.say("Chép dấu niêm ra nơi khác để sau này đối chiếu.\n",
                       "Keep the seal somewhere else to compare it later.\n");
    return 0;
}
} // namespace

int eyeHorusScopeMain(int argc, char** argv) {
    const Options o(argc, argv);
    const auto& words = o.words;
    try {
        if (words[0] == "--help" || words[0] == "help")
            return scopeHelp(o, 0);
        if (!o.good)
            return scopeHelp(o, 2);
        if (words[0] == "list" && words.size() == 1) {
            const auto scope = ScanScope::load(o.dataDir);
            if (scope.damaged()) {
                std::cerr << o.say("Không đọc được scope.json; mọi lượt quét bị chặn.\n",
                                   "scope.json cannot be read; every scan is blocked.\n");
                return 1;
            }
            if (scope.entries().empty())
                std::cout << o.say("Chưa khai báo phạm vi nào, nên mọi lượt quét bị chặn.\n",
                                   "Nothing is declared, so every scan is blocked.\n");
            for (const auto& entry : scope.entries())
                std::cout << entry.target << "  " << netops::printableText(entry.note) << "  ("
                          << entry.by << ", " << entry.added << ")\n";
            return 0;
        }
        if (words[0] == "networks" && words.size() == 1) {
            const auto env = netops::NetworkEnvironment::collect();
            for (const auto& item : env.interfaces())
                std::cout << item.cidr().text() << "  " << item.name() << '\n';
            return 0;
        }
        if (words[0] == "add" && (words.size() == 2 || words.size() == 3)) {
            const auto entry =
                ScanScope::add(o.dataDir, words[1], words.size() == 3 ? words[2] : "");
            std::cout << o.say("Đã thêm vào phạm vi: ", "Added to the scope: ") << entry.target
                      << '\n';
            return 0;
        }
        if (words[0] == "remove" && words.size() == 2) {
            ScanScope::remove(o.dataDir, words[1]);
            std::cout << o.say("Đã xóa khỏi phạm vi: ", "Removed from the scope: ") << words[1]
                      << '\n';
            return 0;
        }
        return scopeHelp(o, 2);
    } catch (const std::exception& e) {
        std::cerr << o.say("Không thực hiện được: ", "Failed: ") << reason(e.what(), o.vi) << '\n';
        return 1;
    }
}
int eyeHorusAuditMain(int argc, char** argv) {
    const Options o(argc, argv);
    const auto& words = o.words;
    try {
        if (words[0] == "--help" || words[0] == "help")
            return auditHelp(o, 0);
        const AuditLog log(o.dataDir);
        if (!o.good)
            return auditHelp(o, 2);
        if (words[0] == "list" && words.size() <= 2) {
            std::size_t most = 50;
            if (words.size() == 2) {
                if (words[1].empty() || words[1].size() > 6 ||
                    words[1].find_first_not_of("0123456789") != std::string::npos)
                    return auditHelp(o, 2);
                most = std::stoul(words[1]);
            }
            const auto entries = log.entries();
            for (auto i = entries.size() > most ? entries.size() - most : 0; i < entries.size();
                 ++i) {
                const auto& e = entries[i];
                std::cout << e.serial << "  " << e.time << "  " << e.user << '@' << e.host << "  "
                          << AuditLog::actionName(e.action, o.vi) << "  ["
                          << netops::printableText(e.target) << "]  "
                          << AuditLog::resultName(e.result, o.vi)
                          << (e.detail.empty() ? "" : "  " + netops::printableText(e.detail))
                          << '\n';
            }
            return verify(log, o);
        }
        if (words[0] == "verify" && words.size() == 1)
            return verify(log, o);
        if (words[0] == "export" && words.size() == 2) {
            const std::filesystem::path to(words[1]);
            if (to.extension() != ".csv" && to.extension() != ".jsonl")
                return auditHelp(o, 2);
            if (std::filesystem::exists(to)) {
                std::cerr << o.say("File này đã có: ", "This file exists: ") << words[1] << '\n';
                return 1;
            }
            log.write("audit-export", to.filename().string(), "done");
            std::ofstream out(to, std::ios::binary);
            out << (to.extension() == ".csv" ? log.csv() : log.raw());
            out.flush();
            if (!out) {
                std::cerr << o.say("Không ghi được: ", "Cannot write: ") << words[1] << '\n';
                return 1;
            }
            std::cout << o.say("Đã xuất: ", "Exported: ") << words[1] << '\n';
            return verify(log, o);
        }
        return auditHelp(o, 2);
    } catch (const std::exception& e) {
        std::cerr << o.say("Không thực hiện được: ", "Failed: ") << e.what() << '\n';
        return 1;
    }
}
