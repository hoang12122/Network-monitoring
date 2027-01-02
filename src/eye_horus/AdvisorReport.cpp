#include "eye_horus/AdvisorReport.h"

#include <map>
#include <ostream>
#include <set>
#include <sstream>
#include <utility>

namespace eyehorus {
namespace {
std::string permission(bool vi) {
    return vi ? "Chỉ dùng trên hệ thống của bạn hoặc hệ thống bạn được phép kiểm thử bằng văn bản."
              : "Use these only on systems you own or may test with written permission.";
}
std::string sideName(ToolSide side, bool vi) {
    switch (side) {
        case ToolSide::Observe:
            return vi ? "Quan sát" : "Observe";
        case ToolSide::Defend:
            return vi ? "Phòng thủ" : "Defend";
        case ToolSide::Assess:
            return vi ? "Kiểm tra điểm yếu" : "Assess";
        case ToolSide::Exploit:
            return vi ? "Tấn công thử (chỉ trong lab)" : "Exploit (lab only)";
    }
    return {};
}
std::string systemLine(const ToolAdvisor& advisor, bool vi) {
    const auto name =
        advisor.system().empty() ? std::string(vi ? "không rõ" : "unknown") : advisor.system();
    return (vi ? "Hệ điều hành: " : "System: ") + name +
           (advisor.securitySystem()
                ? vi ? " (bản dành cho kiểm thử bảo mật)" : " (made for security testing)"
                : "");
}
} // namespace
AdvisorContext advisorContext(const std::vector<ProbeResult>& probes,
                              const std::vector<AlertRecord>& events) {
    std::map<std::pair<std::string, std::uint16_t>, const ProbeResult*> latest;
    for (const auto& probe : probes) {
        if (probe.getProtocol() != Protocol::Tcp || probe.getPort() == 0)
            continue;
        auto& last = latest[{probe.getIpAddress(), probe.getPort()}];
        if (!last || probe.getTimestamp() >= last->getTimestamp())
            last = &probe;
    }
    AdvisorContext context;
    for (const auto& item : latest)
        if (item.second->isResponding())
            context.services.push_back(
                {item.first.first, item.first.second, Proof::seconds(item.second->getTimestamp())});
    for (const auto& event : events)
        if (event.isActive())
            context.alerts.push_back(
                {event.getIpAddress(), event.getMessage(), event.getTimestamp()});
    context.activeAlerts = static_cast<unsigned>(context.alerts.size());
    return context;
}
std::vector<std::string> suggestionLines(const ToolAdvisor& advisor, const AdvisorContext& context,
                                         bool vi) {
    std::vector<std::string> out{systemLine(advisor, vi), permission(vi), ""};
    if (context.services.empty())
        out.push_back(
            vi ? "Chưa thấy cổng mở nào. Chạy một lượt kiểm tra thiết bị (phím S) để có gợi ý "
                 "sát hơn."
               : "No open port seen yet. Check your devices (key S) for closer advice.");
    for (const auto& item : advisor.suggest(context)) {
        out.push_back("* " + (vi ? item.reasonVi : item.reasonEn));
        out.push_back("    " + (vi ? item.actionVi : item.actionEn));
        const auto* tool = ToolAdvisor::find(item.tool);
        if (!tool)
            continue;
        out.push_back("    " + item.command);
        const auto install = advisor.installCommand(*tool);
        if (!item.installed)
            out.push_back("    " + item.tool + (vi ? " chưa cài" : " is not installed") +
                          (install.empty() ? "" : ": " + install));
    }
    return out;
}
std::string severityName(Severity severity, bool vi) {
    switch (severity) {
        case Severity::Critical:
            return vi ? "NGHIÊM TRỌNG" : "CRITICAL";
        case Severity::High:
            return vi ? "CAO" : "HIGH";
        case Severity::Medium:
            return vi ? "TRUNG BÌNH" : "MEDIUM";
        default:
            return vi ? "THẤP" : "LOW";
    }
}
std::string phaseName(CasePhase phase, bool vi) {
    switch (phase) {
        case CasePhase::Confirm:
            return vi ? "Xác nhận" : "Confirm";
        case CasePhase::Preserve:
            return vi ? "Giữ bằng chứng" : "Keep evidence";
        case CasePhase::Analyse:
            return vi ? "Phân tích" : "Analyse";
        case CasePhase::Check:
            return vi ? "Kiểm tra dịch vụ" : "Check services";
        case CasePhase::Contain:
            return vi ? "Ngăn chặn" : "Contain";
        case CasePhase::Recover:
            return vi ? "Khắc phục và theo dõi" : "Recover and watch";
    }
    return {};
}
std::vector<std::string> caseLines(const ToolAdvisor& advisor, const InvestigationCase& item,
                                   bool vi) {
    std::vector<std::string> out{"=== " + item.subject + " [" + severityName(item.severity, vi) +
                                 "]"};
    const auto& reasons = vi ? item.reasonsVi : item.reasonsEn;
    for (std::size_t i = 0; i < reasons.size(); ++i) {
        out.push_back("  ! " + reasons[i]);
        if (i < item.proofs.size() && !item.proofs[i].empty())
            out.push_back((vi ? "      Dẫn chứng: " : "      Evidence: ") +
                          item.proofs[i].text(vi));
    }
    std::set<std::string> told; // tools whose installation was explained
    int number = 0;
    const CaseStep* last = nullptr;
    for (const auto& step : item.steps) {
        if (!last || last->phase != step.phase)
            out.push_back("  " + std::to_string(++number) + ". " + phaseName(step.phase, vi));
        last = &step;
        out.push_back("     - " + (vi ? step.textVi : step.textEn));
        if (!step.command.empty())
            out.push_back("         " + step.command);
        if (!step.undo.empty())
            out.push_back((vi ? "         Hoàn tác: " : "         Undo: ") + step.undo);
        const auto* tool = ToolAdvisor::find(step.tool);
        if (tool && !step.installed && told.insert(step.tool).second) {
            const auto install = advisor.installCommand(*tool);
            out.push_back("         " + step.tool + (vi ? " chưa cài" : " is not installed") +
                          (install.empty() ? "" : ": " + install));
        }
    }
    if (item.outsideScope)
        out.push_back(vi ? "  Ngoài phạm vi được phép: cách tấn công thử bị ẩn."
                         : "  Outside the authorised scope: test attacks are hidden.");
    if (!item.attacks.empty()) {
        out.push_back(vi ? "  Tấn công thử để xác minh (thay <...> bằng giá trị của bạn):"
                         : "  Attacks that prove it (replace <...> with your own values):");
        for (const auto& attack : item.attacks) {
            out.push_back("     - " + (vi ? attack.methodVi : attack.methodEn));
            if (!attack.command.empty())
                out.push_back("         " + attack.command);
            const auto* tool = ToolAdvisor::find(attack.tool);
            if (tool && !attack.installed && told.insert(attack.tool).second) {
                const auto install = advisor.installCommand(*tool);
                out.push_back("         " + attack.tool + (vi ? " chưa cài" : " is not installed") +
                              (install.empty() ? "" : ": " + install));
            }
        }
    }
    return out;
}
std::vector<std::string> zeroTrustLines(const ToolAdvisor& advisor, const ZeroTrustReport& report,
                                        bool vi) {
    const auto seen = std::to_string(report.ports) + (vi ? " cổng mở trên " : " open ports on ") +
                      std::to_string(report.hosts) + (vi ? " máy" : " devices");
    std::vector<std::string> out{(vi ? "=== Tư thế Zero Trust: " : "=== Zero Trust posture: ") +
                                 std::to_string(report.score) + "/100"};
    if (report.empty()) {
        out.push_back(vi ? "  Chưa thấy vi phạm Zero Trust nào trong " + seen +
                               " mà Eye Horus đã thấy. Chưa quét thì chưa kết luận được; quét "
                               "thêm bằng --asm scan."
                         : "  No Zero Trust violations in the " + seen +
                               " Eye Horus has seen. What was not scanned is not known; scan more "
                               "with --asm scan.");
        return out;
    }
    std::size_t guesses = 0;
    for (const auto& finding : report.findings)
        guesses += finding.proof.guess ? 1U : 0U;
    out.push_back((vi ? "  Đã xem: " : "  Looked at: ") + seen);
    if (guesses != 0)
        out.push_back(
            "  " + std::to_string(guesses) + "/" + std::to_string(report.findings.size()) +
            (vi ? " điểm yếu là suy đoán từ số cổng hoặc địa chỉ, cần kiểm tra lại"
                : " weak points are guesses from a port number or an address; check them"));
    out.push_back("  " + permission(vi));
    out.push_back(vi ? "Kiến trúc lỗ hổng (điểm yếu, nặng nhất trước):"
                     : "Vulnerability architecture (weak points, most severe first):");
    std::set<std::string> told;
    for (const auto& finding : report.findings) {
        out.push_back("");
        out.push_back("=== " + finding.subject + " [" + severityName(finding.severity, vi) + "] " +
                      principleName(finding.principle, vi));
        out.push_back("  ! " + (vi ? finding.reasonVi : finding.reasonEn));
        out.push_back((vi ? "      Dẫn chứng: " : "      Evidence: ") + finding.proof.text(vi));
        out.push_back((vi ? "  Khắc phục (Zero Trust): " : "  Fix (Zero Trust): ") +
                      (vi ? finding.fixVi : finding.fixEn));
        if (finding.outsideScope)
            out.push_back(vi ? "  Ngoài phạm vi được phép: cách tấn công thử bị ẩn."
                             : "  Outside the authorised scope: test attacks are hidden.");
        if (!finding.attacks.empty()) {
            out.push_back(vi ? "  Tấn công thử để xác minh (thay <...> bằng giá trị của bạn):"
                             : "  Attacks that prove it (replace <...> with your own values):");
            for (const auto& attack : finding.attacks) {
                out.push_back("     - " + (vi ? attack.methodVi : attack.methodEn));
                if (!attack.command.empty())
                    out.push_back("         " + attack.command);
                const auto* tool = ToolAdvisor::find(attack.tool);
                if (tool && !attack.installed && told.insert(attack.tool).second) {
                    const auto install = advisor.installCommand(*tool);
                    out.push_back("         " + attack.tool +
                                  (vi ? " chưa cài" : " is not installed") +
                                  (install.empty() ? "" : ": " + install));
                }
            }
        }
    }
    const auto& paths = vi ? report.pathsVi : report.pathsEn;
    if (!paths.empty()) {
        out.push_back("");
        out.push_back(vi ? "Đường tấn công khả dĩ (suy luận từ cổng đang mở, chưa thử):"
                         : "Possible attack paths (concluded from the open ports, not tried):");
        for (const auto& path : paths)
            out.push_back("  -> " + path);
    }
    return out;
}
std::vector<std::string> investigationLines(const ToolAdvisor& advisor,
                                            const std::vector<InvestigationCase>& cases, bool vi) {
    constexpr std::size_t kShown = 20;
    std::vector<std::string> out{systemLine(advisor, vi), permission(vi),
                                 vi ? "Làm theo thứ tự. Eye Horus không tự chạy lệnh nào."
                                    : "Follow the order. Eye Horus runs none of the commands."};
    if (cases.empty())
        out.push_back(vi ? "Không có cảnh báo, cổng rủi ro hay phát hiện nào cần điều tra."
                         : "No alert, risky port or finding needs an investigation.");
    for (std::size_t i = 0; i < cases.size() && i < kShown; ++i) {
        out.push_back("");
        const auto lines = caseLines(advisor, cases[i], vi);
        out.insert(out.end(), lines.begin(), lines.end());
    }
    if (cases.size() > kShown) {
        out.push_back("");
        out.push_back(std::to_string(cases.size() - kShown) +
                      (vi ? " thiết bị ít nghiêm trọng hơn không hiện ở đây; xem từng máy bằng "
                            "eye_horus --advisor trace <địa chỉ>"
                          : " less severe devices are not shown; see each with "
                            "eye_horus --advisor trace <address>"));
    }
    return out;
}
std::vector<std::string> toolLines(const ToolAdvisor& advisor, bool vi) {
    std::vector<std::string> out{systemLine(advisor, vi), permission(vi)};
    const auto& all = ToolAdvisor::catalog();
    for (const auto side :
         {ToolSide::Observe, ToolSide::Defend, ToolSide::Assess, ToolSide::Exploit}) {
        out.push_back("");
        out.push_back(sideName(side, vi));
        for (std::size_t i = 0; i < all.size(); ++i)
            if (all[i].side == side)
                out.push_back(std::string(advisor.installed(i) ? "  [x] " : "  [ ] ") +
                              all[i].name + " - " + (vi ? all[i].purposeVi : all[i].purposeEn));
    }
    return out;
}
std::vector<std::string> explainLines(const ToolAdvisor& advisor, const SecurityTool& tool,
                                      bool vi) {
    std::vector<std::string> out{tool.name + " - " + sideName(tool.side, vi),
                                 vi ? tool.purposeVi : tool.purposeEn,
                                 (vi ? "Bắt đầu: " : "Start with: ") + tool.command};
    const auto install = advisor.installCommand(tool);
    if (!install.empty())
        out.push_back((vi ? "Cài: " : "Install: ") + install);
    if (tool.side == ToolSide::Exploit) {
        out.push_back(
            vi ? "Tập trong lab cách ly với máy ảo làm ra để luyện, như Metasploitable hoặc DVWA."
               : "Practise in an isolated lab on machines made for it, such as Metasploitable "
                 "or DVWA.");
        out.push_back((vi ? "Cách phòng: " : "Defence: ") + (vi ? tool.defenceVi : tool.defenceEn));
    }
    out.push_back((vi ? "Tài liệu: " : "Manual: ") + tool.link);
    if (tool.side == ToolSide::Assess || tool.side == ToolSide::Exploit)
        out.push_back(permission(vi));
    return out;
}
std::string aiContext(const ToolAdvisor& advisor, const AdvisorContext& context,
                      const OasmResult& findings) {
    std::string out = "System: " + advisor.system() + "\nInstalled tools:";
    const auto& all = ToolAdvisor::catalog();
    for (std::size_t i = 0; i < all.size(); ++i)
        out += advisor.installed(i) ? " " + all[i].name : "";
    std::set<std::uint16_t> ports;
    for (const auto& service : context.services)
        if (ToolAdvisor::localAddress(service.address))
            ports.insert(service.port);
    for (const auto& service : findings.services)
        ports.insert(service.port);
    out += "\nOpen TCP ports:";
    for (const auto port : ports)
        out += ' ' + std::to_string(port);
    // Risky ports and what service each usually is, so the assistant can advise per situation.
    std::string risky;
    for (const auto port : ports) {
        const auto& advice = ToolAdvisor::adviceFor(port);
        if (advice.risky)
            risky += "\n  - port " + std::to_string(port) + ": " + advice.reasonEn;
    }
    if (!risky.empty())
        out += "\nRisky open ports:" + risky;
    // Vulnerabilities Eye Horus found, names and CVEs only (no address, no device name).
    if (!findings.findings.empty()) {
        out += "\nVulnerabilities found:";
        std::size_t shown = 0;
        for (const auto& f : findings.findings) {
            if (shown++ >= 30)
                break;
            out += "\n  - [" + severityName(f.severity, false) + "] " + f.name;
            for (std::size_t i = 0; i < f.cves.size() && i < 4; ++i)
                out += (i == 0 ? " (" : ", ") + f.cves[i];
            out += f.cves.empty() ? "" : ")";
            if (!f.scanner.empty())
                out += " [" + f.scanner + "]";
        }
    }
    return out + "\nOpen alerts: " + std::to_string(context.activeAlerts) + '\n';
}
void printLines(std::ostream& out, const std::vector<std::string>& lines) {
    for (const auto& line : lines)
        out << line << '\n';
}
std::vector<std::string> oasmReportLines(const std::vector<OasmReport>& reports, bool vi) {
    std::vector<std::string> out;
    if (reports.empty())
        out.push_back(vi ? "Không có cảnh báo hay cổng rủi ro nào để gửi."
                         : "There is no alert or risky port to send.");
    for (const auto& item : reports) {
        out.push_back(item.address + " [" + severityName(item.severity, vi) + "]");
        for (const auto* text : {&item.description, &item.solution}) {
            std::istringstream lines(*text);
            std::string line;
            while (std::getline(lines, line))
                out.push_back((text == &item.description ? "  ! " : "  - ") + line);
        }
    }
    return out;
}
} // namespace eyehorus
