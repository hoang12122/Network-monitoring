#include "eye_horus/IncidentReport.h"

#include "eye_horus/AdvisorReport.h"
#include "eye_horus/Json.h"

#include <ctime>
#include <string>
#include <vector>

namespace eyehorus {
namespace {
// The chain stage each phase belongs to: detect -> evidence -> analyse -> check -> contain ->
// patch. Egress watch is added as its own closing section.
std::string stageName(CasePhase phase, bool vi) {
    switch (phase) {
        case CasePhase::Confirm:
            return vi ? "1. Phát hiện & xác nhận" : "1. Detect & confirm";
        case CasePhase::Preserve:
            return vi ? "2. Thu thập bằng chứng" : "2. Collect evidence";
        case CasePhase::Analyse:
            return vi ? "3. Phân tích" : "3. Analyse";
        case CasePhase::Check:
            return vi ? "4. Kiểm tra dịch vụ" : "4. Check services";
        case CasePhase::Contain:
            return vi ? "5. Cô lập / chặn nguồn" : "5. Contain / block the source";
        case CasePhase::Recover:
            return vi ? "6. Vá & khôi phục" : "6. Patch & recover";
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
    std::string out;
    const auto line = [&](const std::string& text) { out += text + '\n'; };
    line("# " + std::string(vi ? "Hồ sơ sự cố — " : "Incident dossier — ") + incident_.subject);
    line("");
    line("- " + std::string(vi ? "Thời gian (UTC): " : "Time (UTC): ") + time_);
    line("- " + std::string(vi ? "Mức độ: " : "Severity: ") + severityName(incident_.severity, vi));
    line("- " + std::string(vi ? "Chuỗi phản ứng: phát hiện → truy vết → cô lập → vá → giám sát "
                                 "egress. Eye Horus không tự chạy lệnh nào; bạn bấm chạy."
                               : "Response chain: detect -> trace -> contain -> patch -> watch "
                                 "egress. Eye Horus runs nothing; you run each command."));
    line("");

    line("## " + std::string(vi ? "Dấu hiệu" : "Why"));
    const auto& reasons = vi ? incident_.reasonsVi : incident_.reasonsEn;
    if (reasons.empty())
        line(vi ? "- (không có lý do cụ thể)" : "- (no specific reason)");
    for (const auto& reason : reasons)
        line("- " + reason);
    line("");

    if (!incident_.riskyPorts.empty()) {
        std::string ports;
        for (const auto port : incident_.riskyPorts)
            ports += (ports.empty() ? "" : ", ") + std::to_string(port);
        line("## " + std::string(vi ? "Cổng rủi ro: " : "Risky ports: ") + ports);
        line("");
    }

    line("## " + std::string(vi ? "Các bước" : "Steps"));
    const CaseStep* last = nullptr;
    for (const auto& step : incident_.steps) {
        if (!last || last->phase != step.phase) {
            line("");
            line("### " + stageName(step.phase, vi));
        }
        last = &step;
        line("- " + (vi ? step.textVi : step.textEn));
        if (!step.command.empty())
            line("  - `" + step.command + "`");
        if (!step.undo.empty())
            line("  - " + std::string(vi ? "Hoàn tác: `" : "Undo: `") + step.undo + "`");
        if (!step.tool.empty() && !step.installed)
            line("  - " + step.tool + (vi ? " chưa cài" : " is not installed"));
    }
    line("");

    line("## " + std::string(vi ? "Niêm phong bằng chứng" : "Seal the evidence"));
    line(
        vi ? "- Mở gói bằng chứng có SHA-256, mốc UTC và nhật ký bàn giao, rồi cho các file đã thu "
             "thập vào gói:"
           : "- Open an evidence package with SHA-256, UTC times and a custody log, then add the "
             "files you collected:");
    line("  - `eye_horus --evidence new " + incident_.subject + "`");
    line(vi ? "  - `eye_horus --evidence add <gói> <file>`"
            : "  - `eye_horus --evidence add <package> <file>`");
    line(vi ? "- Ghi dấu vân tay được in ra ở một nơi khác để sau này đối chiếu."
            : "- Write the printed fingerprint down elsewhere to compare later.");
    line("");

    if (!incident_.attacks.empty()) {
        line("## " + std::string(vi ? "Kiểm thử tấn công (chỉ trên hệ thống bạn được phép; Eye "
                                      "Horus không tự chạy; thay <...> bằng giá trị của bạn)"
                                    : "Offensive testing (only on systems you are allowed to "
                                      "test; Eye Horus runs nothing; replace <...> with your "
                                      "values)"));
        for (const auto& attack : incident_.attacks) {
            line("- " + (vi ? attack.methodVi : attack.methodEn));
            if (!attack.command.empty())
                line("  - `" + attack.command + "`");
        }
        line("");
    }

    line("## " + std::string(vi ? "Giám sát egress (chỉ đọc)" : "Watch egress (read-only)"));
    line(vi ? "- Theo dõi kết nối ra ngoài: đích lạ, cổng cao lặp lại, lưu lượng đều đặn hoặc "
              "lượng gửi ra lớn có thể là C2 hoặc rò rỉ dữ liệu."
            : "- Watch outbound connections: unknown destinations, repeated high ports, steady "
              "beacons or large uploads can mean C2 or data exfiltration.");
    for (const auto& command : egressCommands())
        line("  - `" + command + "`");
    line("");

    line(vi ? "_Eye Horus chỉ phát hiện, gợi ý và điều tra; không tự hành động và không tấn công "
              "ngược (hack-back)._"
            : "_Eye Horus only detects, suggests and investigates; it takes no action on its own "
              "and never hacks back._");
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
