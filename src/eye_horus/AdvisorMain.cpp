#include "AiAssistant.h"
#include "StorageService.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/ZeroTrust.h"

#include <iostream>

using namespace eyehorus;
namespace {
void help() {
    std::cout
        << "Eye Horus 2.0.0 RC15 - trợ lý công cụ bảo mật / security tool assistant\n"
           "  --advisor [suggest] [data]     Gợi ý theo những gì Eye Horus đã thấy\n"
           "  --advisor investigate [data]   Các bước điều tra cho từng thiết bị đáng ngờ\n"
           "  --advisor trace <IPv4> [data]  Các bước điều tra cho một địa chỉ bạn nghi ngờ\n"
           "  --advisor incident <IPv4> [data] Hồ sơ sự cố đầy đủ (gom bằng chứng, cô lập, vá)\n"
           "  --advisor zerotrust [data]     Chấm điểm Zero Trust và kiến trúc lỗ hổng\n"
           "  --advisor tools                Công cụ đã cài và chưa cài trên máy này\n"
           "  --advisor explain <tool>       Công cụ dùng để làm gì, bắt đầu thế nào\n"
           "  --advisor ask \"<câu hỏi>\" [data] Hỏi AI (miễn phí qua Ollama cục bộ)\n"
           "  --advisor plan \"<mục tiêu>\" [data] Trợ lý lập kế hoạch pentest từng bước\n"
           "  --advisor oasm-preview [data]  Xem những gì sẽ gửi sang OASM, chưa gửi gì\n"
           "  --advisor oasm-send [data]     Gửi các mục đó sang máy chủ OASM của bạn\n"
           "  Thêm --en để đọc tiếng Anh / add --en for English.\n"
           "  Mỗi lỗ hổng có thêm gợi ý công cụ và cách kiểm thử tấn công (có ủy quyền).\n"
           "  Không lệnh nào ở đây tự chạy công cụ / nothing here starts a tool.\n";
}
} // namespace

int eyeHorusAdvisorMain(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    bool vi = true;
    if (!args.empty() && args.back() == "--en") {
        vi = false;
        args.pop_back();
    }
    const std::string mode = args.empty() ? "suggest" : args[0];
    const auto count = args.empty() ? std::size_t{1} : args.size();
    const auto observed = [&](std::size_t index) {
        const auto folder = count > index ? args[index] : "data";
        const StorageService storage(folder);
        auto context = advisorContext(storage.loadProbes(), storage.loadEvents());
        context.authorised = ScanScope::checker(folder);
        return context;
    };
    if (mode == "suggest" && count <= 2) {
        const ToolAdvisor advisor;
        printLines(std::cout, suggestionLines(advisor, observed(1), vi));
        return 0;
    }
    // OASM findings when the user has set it up; an unreachable server hides nothing else.
    const auto findings = [&] {
        OasmResult result;
        if (!OasmClient::configured())
            return result;
        try {
            result = OasmClient::fetch();
            std::cerr << "OASM: " << result.findings.size()
                      << (vi ? " lỗ hổng đang mở" : " open vulnerabilities") << ", "
                      << result.services.size()
                      << (vi ? " cổng rủi ro đang mở" : " risky open ports")
                      << (result.complete ? ""
                          : vi            ? " (chỉ đọc phần nghiêm trọng nhất)"
                                          : " (only the most severe were read)")
                      << (result.servicesRead ? ""
                          : vi ? "; khóa chưa có quyền asset.read nên chưa đọc được cổng"
                               : "; the key has no asset.read, so ports were not read")
                      << '\n';
        } catch (const std::exception& e) {
            std::cerr << (vi ? "Không đọc được OASM: " : "OASM was not read: ") << e.what() << '\n';
        }
        return result;
    };
    // Findings from a local scan (eye_horus --asm scan) stored on disk, merged
    // in so the advice covers what this machine found itself, not only OASM.
    const auto withLocal = [&](const std::string& dataDir) {
        OasmResult result = findings();
        const OasmResult local = LocalAsm::load(LocalAsm::defaultPath(dataDir));
        if (!local.findings.empty() || !local.services.empty()) {
            LocalAsm::merge(result, local);
            std::cerr << (vi ? "Quét nội bộ: " : "Local scan: ") << local.findings.size()
                      << (vi ? " lỗ hổng, " : " vulnerabilities, ") << local.services.size()
                      << (vi ? " cổng mở\n" : " open ports\n");
        }
        return result;
    };
    if (mode == "investigate" && count <= 2) {
        const ToolAdvisor advisor;
        const Investigation work(advisor, observed(1), ThisComputer::look(),
                                 withLocal(count > 1 ? args[1] : "data"));
        printLines(std::cout, investigationLines(advisor, work.cases(), vi));
        return 0;
    }
    if (mode == "trace" && (count == 2 || count == 3)) {
        const ToolAdvisor advisor;
        const Investigation work(advisor, observed(2), ThisComputer::look(),
                                 withLocal(count > 2 ? args[2] : "data"));
        const auto item = work.trace(args[1]);
        AuditLog(count > 2 ? args[2] : "data").write("trace", item.subject, "done");
        printLines(std::cout, investigationLines(advisor, {item}, vi));
        return 0;
    }
    if (mode == "incident" && (count == 2 || count == 3)) {
        // One address becomes a full incident dossier: detect, evidence, contain (with undo),
        // patch and egress. Eye Horus runs nothing; the operator runs each command.
        const ToolAdvisor advisor;
        const Investigation work(advisor, observed(2), ThisComputer::look(),
                                 withLocal(count > 2 ? args[2] : "data"));
        const auto item = work.trace(args[1]);
        AuditLog(count > 2 ? args[2] : "data").write("incident", item.subject, "done");
        std::cout << IncidentReport(item).markdown(vi);
        return 0;
    }
    if (mode == "zerotrust" && count <= 2) {
        // Scores what Eye Horus has seen against Zero Trust, turns the violations into a
        // vulnerability architecture and suggests authorized tests. It runs nothing.
        const ToolAdvisor advisor;
        const ZeroTrust model(advisor, observed(1), ThisComputer::look(),
                              withLocal(count > 1 ? args[1] : "data"));
        printLines(std::cout, zeroTrustLines(advisor, model.assess(), vi));
        return 0;
    }
    if ((mode == "oasm-preview" || mode == "oasm-send") && count <= 2) {
        const auto reports = Investigation::reports(ToolAdvisor(), observed(1), vi);
        printLines(std::cout, oasmReportLines(reports, vi));
        if (mode == "oasm-preview" || reports.empty())
            return 0;
        const auto sent = OasmClient::send(reports);
        std::cout << (vi ? "Đã gửi sang OASM: " : "Sent to OASM: ") << sent.created
                  << (vi ? " mục mới, " : " new, ") << sent.updated
                  << (vi ? " mục cập nhật, " : " updated, ") << sent.rejected
                  << (vi ? " mục bạn đã từ chối trước đó.\nVào OASM để duyệt.\n"
                         : " rejected earlier.\nReview them in OASM.\n");
        return 0;
    }
    if (mode == "tools" && count == 1) {
        printLines(std::cout, toolLines(ToolAdvisor(), vi));
        return 0;
    }
    if (mode == "explain" && count == 2) {
        const auto* tool = ToolAdvisor::find(args[1]);
        if (!tool) {
            std::cerr << (vi ? "Không có trong danh mục; xem --advisor tools\n"
                             : "Not in the catalogue; see --advisor tools\n");
            return 2;
        }
        printLines(std::cout, explainLines(ToolAdvisor(), *tool, vi));
        return 0;
    }
    if (mode == "ask" && (count == 2 || count == 3)) {
        // Questions are not refused, but targets they name go on record.
        std::string named;
        for (const auto& target : ScanScope::targetsIn(args[1]))
            named += (named.empty() ? "" : ", ") + target;
        AuditLog(count > 2 ? args[2] : "data").write("ask", named, "done");
        std::cout << netops::AiAssistant::ask(args[1],
                                              aiContext(ToolAdvisor(), observed(2),
                                                        withLocal(count > 2 ? args[2] : "data")))
                  << '\n';
        return 0;
    }
    if (mode == "plan" && (count == 2 || count == 3)) {
        // A step-by-step pentest plan for a target given in words. The operator runs each
        // command; Eye Horus only plans and suggests, using what it has already scanned.
        try {
            ScanScope::authoriseText(count > 2 ? args[2] : "data", "plan", args[1]);
        } catch (const OutsideScope& e) {
            std::cerr << (vi ? e.vi() : e.what())
                      << (vi ? "\nKhai báo bằng: eye_horus --scope add <mục tiêu> \"ai cho phép\"\n"
                             : "\nDeclare it: eye_horus --scope add <target> \"who allowed it\"\n");
            return 4;
        }
        std::cout << netops::AiAssistant::ask(netops::AiAssistant::planQuestion(args[1]),
                                              aiContext(ToolAdvisor(), observed(2),
                                                        withLocal(count > 2 ? args[2] : "data")))
                  << '\n';
        return 0;
    }
    help();
    return mode == "--help" ? 0 : 2;
}
