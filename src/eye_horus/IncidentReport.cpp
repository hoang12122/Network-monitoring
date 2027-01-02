#include "eye_horus/IncidentReport.h"

#include "eye_horus/AdvisorReport.h"
#include "eye_horus/Json.h"

#include <ctime>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
namespace {
// The order of the work: confirm, keep evidence, analyse, check, contain, recover.
std::string stageName(CasePhase phase, bool vi) {
    switch (phase) {
        case CasePhase::Confirm:
            return vi ? "Phát hiện & xác nhận" : "Detect & confirm";
        case CasePhase::Preserve:
            return vi ? "Thu thập bằng chứng" : "Collect evidence";
        case CasePhase::Analyse:
            return vi ? "Phân tích" : "Analyse";
        case CasePhase::Check:
            return vi ? "Kiểm tra dịch vụ" : "Check services";
        case CasePhase::Contain:
            return vi ? "Cô lập / chặn nguồn" : "Contain / block the source";
        case CasePhase::Recover:
            return vi ? "Vá & khôi phục" : "Patch & recover";
    }
    return {};
}
std::string phaseKey(CasePhase phase) {
    switch (phase) {
        case CasePhase::Confirm:
            return "confirm";
        case CasePhase::Preserve:
            return "preserve";
        case CasePhase::Analyse:
            return "analyse";
        case CasePhase::Check:
            return "check";
        case CasePhase::Contain:
            return "contain";
        case CasePhase::Recover:
            return "recover";
    }
    return "step";
}
// Read-only commands to watch this computer's outbound connections. Nothing here changes the
// system, so no undo is needed. Unexpected destinations, rare high ports, steady beacons or
// large uploads can mean command-and-control or data being taken out.
std::vector<std::string> egressCommands() {
#if defined(_WIN32)
    return {"Get-NetTCPConnection -State Established | Sort-Object RemoteAddress", "netstat -ano"};
#elif defined(__APPLE__)
    return {"sudo lsof -nP -i -sTCP:ESTABLISHED"};
#else
    return {"sudo ss -tunp state established",
            "sudo conntrack -L -p tcp 2>/dev/null | awk '{print $6}' | sort | uniq -c | sort -rn"};
#endif
}
} // namespace

IncidentReport::IncidentReport(InvestigationCase incident, std::string isoTime)
    : incident_(std::move(incident)), time_(isoTime.empty() ? nowIso() : std::move(isoTime)) {}

std::string IncidentReport::nowIso() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buffer;
}

std::string IncidentReport::markdown(bool vi) const {
    const auto say = [vi](const char* inVi, const char* inEn) { return vi ? inVi : inEn; };
    std::string out;
    const auto line = [&](const std::string& text) { out += text + '\n'; };
    const auto& reasons = vi ? incident_.reasonsVi : incident_.reasonsEn;
    const auto& proofs = incident_.proofs;

    // What happened, on which device, how bad, what now.
    line(say("# Hồ sơ sự cố: ", "# Incident dossier: ") + incident_.subject);
    line("");
    line(say("## Tóm tắt", "## Summary"));
    line("");
    line(say("- **Máy:** ", "- **Device:** ") + incident_.subject);
    line(say("- **Mức độ:** ", "- **Severity:** ") + severityName(incident_.severity, vi));
    line(say("- **Vấn đề:** ", "- **Problem:** ") +
         (reasons.empty() ? say("chưa thấy dấu hiệu cụ thể", "no specific sign seen")
                          : reasons.front()));
    if (!incident_.riskyPorts.empty()) {
        std::string ports;
        for (const auto port : incident_.riskyPorts)
            ports += (ports.empty() ? "" : ", ") + std::to_string(port);
        line(say("- **Cổng rủi ro:** ", "- **Risky ports:** ") + ports);
    }
    if (!incident_.steps.empty())
        line(say("- **Việc đầu tiên:** ", "- **First step:** ") +
             (vi ? incident_.steps.front().textVi : incident_.steps.front().textEn));
    line(say("- **Lập lúc (UTC):** ", "- **Written (UTC):** ") + time_);
    line("");

    line(say("## Dẫn chứng", "## Evidence"));
    line("");
    if (reasons.empty())
        line(say("Eye Horus chưa thấy gì ở máy này. Điều đó không có nghĩa là máy sạch.",
                 "Eye Horus has seen nothing on this device. That does not mean it is clean."));
    for (std::size_t i = 0; i < reasons.size(); ++i) {
        line(std::to_string(i + 1) + ". " + reasons[i]);
        if (i < proofs.size() && !proofs[i].empty())
            line(say("   - Nguồn: ", "   - Source: ") + proofs[i].text(vi));
    }
    line("");

    line(say("## Việc cần làm", "## What to do"));
    line("");
    line(say("Làm theo thứ tự. Eye Horus không tự chạy lệnh nào; bạn là người chạy.",
             "Follow the order. Eye Horus runs nothing; you run each command."));
    std::set<std::string> missing;
    const CaseStep* last = nullptr;
    int number = 0;
    for (const auto& step : incident_.steps) {
        if (!last || last->phase != step.phase) {
            line("");
            line("### " + std::to_string(++number) + ". " + stageName(step.phase, vi));
            line("");
        }
        last = &step;
        line("- [ ] " + (vi ? step.textVi : step.textEn));
        if (!step.command.empty())
            line("  - `" + step.command + "`");
        if (!step.undo.empty())
            line(say("  - Hoàn tác: `", "  - Undo: `") + step.undo + "`");
        if (!step.tool.empty() && !step.installed)
            missing.insert(step.tool);
    }
    line("");
    if (!missing.empty()) {
        std::string tools;
        for (const auto& tool : missing)
            tools += (tools.empty() ? "" : ", ") + tool;
        line(say("Máy này chưa cài: ", "Not installed on this computer: ") + tools + ".");
        line("");
    }

    line(say("## Phụ lục", "## Appendix"));
    line("");
    line(say("### Niêm phong bằng chứng", "### Seal the evidence"));
    line("");
    line(say("- Cho các file đã thu thập vào gói có SHA-256, rồi ghi dấu vân tay ra nơi khác:",
             "- Put the collected files into a package with SHA-256, and write its fingerprint "
             "down elsewhere:"));
    line("  - `eye_horus --evidence new " + incident_.subject + "`");
    line(say("  - `eye_horus --evidence add <gói> <file>`",
             "  - `eye_horus --evidence add <package> <file>`"));
    line("");
    line(say("### Giám sát egress (chỉ đọc)", "### Watch egress (read-only)"));
    line("");
    line(say("- Tìm đích lạ, kết nối lặp đều đặn hoặc lượng gửi ra lớn:",
             "- Look for unknown destinations, steady connections or large uploads:"));
    for (const auto& command : egressCommands())
        line("  - `" + command + "`");
    line("");
    if (!incident_.attacks.empty()) {
        line(say("### Tấn công thử để xác minh lỗ hổng", "### Attacks that prove the weakness"));
        line("");
        line(say("Chỉ trên hệ thống bạn được phép kiểm thử. Thay <...> bằng giá trị của bạn.",
                 "Only on systems you are allowed to test. Replace <...> with your values."));
        line("");
        for (const auto& attack : incident_.attacks) {
            line("- " + (vi ? attack.methodVi : attack.methodEn));
            if (!attack.command.empty())
                line("  - `" + attack.command + "`");
        }
        line("");
    }
    line(say("_Eye Horus chỉ phát hiện và gợi ý; không tự hành động và không tấn công ngược "
             "(hack-back)._",
             "_Eye Horus only detects and suggests; it takes no action on its own and never hacks "
             "back._"));
    return out;
}

std::string IncidentReport::json() const {
    Json json;
    json.open('{');
    json.field("subject", incident_.subject);
    json.field("time", time_);
    json.field("severity", severityName(incident_.severity, false));
    json.field("weakness", incident_.weakness);
    json.key("reasons").open('[');
    for (const auto& reason : incident_.reasonsEn)
        json.value(reason);
    json.close(']');
    json.key("evidence").open('['); // one for each reason
    for (const auto& proof : incident_.proofs)
        proof.write(json);
    json.close(']');
    json.key("riskyPorts").open('[');
    for (const auto port : incident_.riskyPorts)
        json.value(static_cast<unsigned>(port));
    json.close(']');
    json.key("steps").open('[');
    for (const auto& step : incident_.steps) {
        json.open('{');
        json.field("phase", phaseKey(step.phase));
        json.field("text", step.textEn);
        json.field("command", step.command);
        json.field("undo", step.undo);
        json.field("tool", step.tool);
        json.field("installed", step.installed);
        json.close('}');
    }
    json.close(']');
    json.key("egress").open('[');
    for (const auto& command : egressCommands())
        json.value(command);
    json.close(']');
    json.key("attacks").open('[');
    for (const auto& attack : incident_.attacks) {
        json.open('{');
        json.field("method", attack.methodEn);
        json.field("command", attack.command);
        json.field("tool", attack.tool);
        json.close('}');
    }
    json.close(']');
    json.close('}');
    return json.text();
}
} // namespace eyehorus
