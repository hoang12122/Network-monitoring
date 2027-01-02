// eye_horus --evidence: evidence of an incident that anybody can check later.
#include "JsonReader.h"
#include "StorageService.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/ScanScope.h"

#include <filesystem>
#include <iostream>
#include <map>

using namespace eyehorus;
namespace {
void help() {
    std::cout
        << "Eye Horus 2.0.0 RC15 - gói bằng chứng sự cố / incident evidence packages\n"
           "  --evidence new <IPv4> [data]        Mở gói: hồ sơ sự cố và dữ liệu Eye Horus đang "
           "có\n"
           "  --evidence add <gói> <file>         Chép thêm một file (pcap, log) vào gói\n"
           "  --evidence note <gói> \"<việc>\"      Ghi một việc đã làm vào nhật ký\n"
           "  --evidence handover <gói> --to <tên>  Bàn giao cho người khác\n"
           "  --evidence receive <gói> --by <tên>   Người nhận kiểm tra và xác nhận\n"
           "  --evidence verify <gói>             Kiểm tra toàn vẹn (mã thoát 0: nguyên vẹn, 1: "
           "không)\n"
           "  --evidence show <gói>               Xem nhật ký bàn giao\n"
           "  --evidence export <gói> [thư mục]   Đóng gói thành một file .tar\n"
           "  --evidence list [data]              Các gói đã có\n"
           "  Tùy chọn: --by <tên người làm>  --note <ghi chú>  --fingerprint <dấu vân tay>  --en\n"
           "  <gói> là đường dẫn thư mục, hoặc tên gói trong data/evidence.\n"
           "  <gói> is a folder, or the name of a package in data/evidence. Add --en for "
           "English.\n";
}
std::filesystem::path packageFolder(const std::string& name) {
    const auto path = std::filesystem::u8path(name);
    std::error_code ec;
    if (EvidencePackage::validId(name) && !std::filesystem::exists(path, ec))
        return EvidencePackage::root("data") / path;
    return path;
}
// Text of a package may come from somebody else and must not drive the terminal.
std::string safe(const std::string& text) {
    return netops::printableText(text);
}
std::string actionName(const std::string& action, bool vi) {
    static const std::map<std::string, EvidenceText> names{
        {"open", {"mở gói", "opened"}},    {"collect", {"thu thập", "collected"}},
        {"note", {"ghi chú", "note"}},     {"handover", {"bàn giao", "handed over"}},
        {"receive", {"nhận", "received"}}, {"export", {"xuất file", "exported"}},
    };
    const auto it = names.find(action);
    return it == names.end() ? safe(action) : vi ? it->second.vi : it->second.en;
}
void printSteps(const EvidenceCheck& check, bool vi) {
    for (const auto& step : check.steps) {
        std::cout << step.number << ". " << safe(step.time) << "  " << actionName(step.action, vi)
                  << "  " << safe(step.person) << " (" << safe(step.account) << " @ "
                  << safe(step.host) << ")";
        if (!step.to.empty())
            std::cout << " -> " << safe(step.to);
        std::cout << '\n';
        if (!step.item.empty())
            std::cout << "     " << safe(step.item) << "  " << step.size << " byte\n"
                      << "     SHA-256 " << safe(step.sha256) << '\n'
                      << "     " << (vi ? "từ " : "from ") << safe(step.from)
                      << (step.modified.empty()
                              ? ""
                              : (vi ? ", sửa lần cuối " : ", last written ") + safe(step.modified))
                      << '\n';
        if (!step.note.empty())
            std::cout << "     " << safe(step.note) << '\n';
        if (step.clock != "synchronised")
            std::cout << "     "
                      << (vi ? "đồng hồ: chưa xác nhận đã đồng bộ" : "clock: not known to be right")
                      << '\n';
    }
}
void printFingerprint(const std::string& fingerprint, bool vi) {
    std::cout
        << (vi ? "Dấu vân tay: " : "Fingerprint: ") << fingerprint << '\n'
        << (vi ? "Hãy ghi dấu vân tay này ở nơi khác (biên bản, email) để sau này đối chiếu.\n"
               : "Write this fingerprint down elsewhere (minutes, e-mail) to compare later.\n");
}
int printCheck(const EvidenceCheck& check, const std::string& fingerprint, bool vi) {
    const auto text = [vi](const EvidenceText& item) { return safe(vi ? item.vi : item.en); };
    for (const auto& item : check.problems)
        std::cout << (vi ? "  [SAI] " : "  [BAD] ") << text(item) << '\n';
    for (const auto& item : check.warnings)
        std::cout << (vi ? "  [LƯU Ý] " : "  [NOTE] ") << text(item) << '\n';
    if (!check.intact()) {
        std::cout << (vi ? "KHÔNG CÒN NGUYÊN VẸN\n" : "NOT INTACT\n");
        return 1;
    }
    std::cout << (vi ? "NGUYÊN VẸN: " : "INTACT: ") << check.steps.size()
              << (vi ? " bước nối tiếp, người giữ: " : " steps in a row, held by: ")
              << safe(check.holder) << '\n';
    if (!check.awaiting.empty())
        std::cout << (vi ? "Đang chờ xác nhận nhận: " : "Waiting for: ") << safe(check.awaiting)
                  << '\n';
    if (fingerprint.empty()) {
        std::cout
            << (vi ? "Chưa đối chiếu dấu vân tay nên chưa loại trừ được việc viết lại cả gói. "
                     "Thêm --fingerprint <dấu vân tay đã ghi ở nơi khác>.\n"
                   : "No fingerprint was compared, so a rewrite of the whole package is not "
                     "ruled out. Add --fingerprint <the one written down elsewhere>.\n");
    } else {
        std::cout << (vi ? "Dấu vân tay khớp bước " : "The fingerprint matches step ")
                  << check.matchedStep << "/" << check.steps.size() << '\n';
    }
    std::cout << (vi ? "Dấu vân tay hiện tại: " : "Current fingerprint: ") << check.fingerprint()
              << '\n';
    return 0;
}
// The step is already in the custody log of the package, so a full audit log is a warning only.
void record(const std::string& dataDir, const std::string& target, const std::string& detail,
            bool vi) {
    try {
        AuditLog(dataDir).write("evidence", target, "done", detail);
    } catch (const std::exception& e) {
        std::cerr << (vi ? "Không ghi được nhật ký: " : "The audit log was not written: ")
                  << safe(e.what()) << '\n';
    }
}
// A package in <data>/evidence belongs to that data folder, any other one to the usual folder.
std::string dataOf(const EvidencePackage& package) {
    std::error_code ec;
    const auto parent = std::filesystem::absolute(package.folder(), ec).parent_path();
    return !ec && parent.filename() == "evidence" ? parent.parent_path().string() : "data";
}
IncidentReport reportOn(const std::string& address, const std::string& dataDir, bool vi) {
    const StorageService storage(dataDir);
    OasmResult found;
    if (OasmClient::configured()) {
        try {
            found = OasmClient::fetch();
        } catch (const std::exception& e) {
            std::cerr << (vi ? "Không đọc được OASM: " : "OASM was not read: ") << e.what() << '\n';
        }
    }
    LocalAsm::merge(found, LocalAsm::load(LocalAsm::defaultPath(dataDir)));
    const ToolAdvisor advisor;
    auto context = advisorContext(storage.loadProbes(), storage.loadEvents());
    context.authorised = ScanScope::checker(dataDir);
    const Investigation work(advisor, context, ThisComputer::look(), std::move(found));
    return IncidentReport(work.trace(address));
}
} // namespace

int eyeHorusEvidenceMain(int argc, char** argv) {
    std::vector<std::string> args;
    std::map<std::string, std::string> options;
    bool vi = true;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--en") {
            vi = false;
        } else if (arg == "--by" || arg == "--to" || arg == "--note" || arg == "--fingerprint") {
            if (++i == argc) {
                help();
                return 2;
            }
            options[arg] = argv[i];
        } else {
            args.push_back(arg);
        }
    }
    const auto person = options.count("--by") ? options["--by"] : EvidencePackage::defaultPerson();
    const auto& note = options["--note"];
    const auto count = args.size();
    const std::string mode = count ? args[0] : "--help";
    try {
        if (mode == "new" && (count == 2 || count == 3)) {
            const std::string dataDir = count == 3 ? args[2] : "data";
            const auto report = reportOn(args[1], dataDir, vi);
            const auto package = EvidencePackage::create(
                EvidencePackage::root(dataDir), args[1], person,
                {{"ho-so.md", report.markdown(true)}, {"ho-so.json", report.json()}},
                EvidencePackage::records(dataDir));
            record(dataDir, args[1], "new " + package.id(), vi);
            const auto check = package.verify();
            printSteps(check, vi);
            std::cout << (vi ? "Gói bằng chứng: " : "Evidence package: ")
                      << package.folder().u8string() << '\n';
            printFingerprint(check.fingerprint(), vi);
            return 0;
        }
        if (mode == "list" && count <= 2) {
            const auto root = EvidencePackage::root(count == 2 ? args[1] : "data");
            const auto all = EvidencePackage::list(root);
            for (const auto& id : all)
                std::cout << (root / id).u8string() << '\n';
            if (all.empty())
                std::cout << (vi ? "Chưa có gói nào trong " : "No package in ") << root.u8string()
                          << '\n';
            return 0;
        }
        if (mode == "verify" && count == 2) {
            const auto& fingerprint = options["--fingerprint"];
            return printCheck(EvidencePackage(packageFolder(args[1])).verify(fingerprint),
                              fingerprint, vi);
        }
        if (mode == "show" && count == 2) {
            const auto check = EvidencePackage(packageFolder(args[1])).verify();
            printSteps(check, vi);
            return printCheck(check, {}, vi);
        }
        if (mode == "export" && (count == 2 || count == 3)) {
            EvidencePackage package(packageFolder(args[1]));
            const auto file = package.exportTo(count == 3 ? args[2] : ".", person);
            record(dataOf(package), package.id(), mode, vi);
            std::cout << file.file.u8string() << "\nSHA-256 (.tar): " << file.sha256 << '\n';
            printFingerprint(file.fingerprint, vi);
            return 0;
        }
        const bool add = mode == "add" && count == 3, text = mode == "note" && count == 3,
                   give = mode == "handover" && count == 2 && options.count("--to"),
                   take = mode == "receive" && count == 2;
        if (add || text || give || take) {
            EvidencePackage package(packageFolder(args[1]));
            const auto step = add    ? package.collect(std::filesystem::path(args[2]), person, note)
                              : text ? package.note(person, args[2])
                              : give ? package.handOver(person, options["--to"], note)
                                     : package.receive(person, note);
            record(dataOf(package), package.id(), mode, vi);
            EvidenceCheck shown;
            shown.steps.push_back(step);
            printSteps(shown, vi);
            printFingerprint(step.fingerprint, vi);
            return 0;
        }
    } catch (const EvidenceError& e) {
        std::cerr << safe(vi ? e.vi() : e.what()) << '\n';
        return 3;
    }
    help();
    return mode == "--help" || mode == "help" ? 0 : 2;
}
