#include "eye_horus/AdvisorReport.h"

#include <map>
#include <ostream>
#include <set>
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
            context.services.push_back({item.first.first, item.first.second});
    for (const auto& event : events)
        context.activeAlerts += event.isActive() ? 1U : 0U;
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
std::string aiContext(const ToolAdvisor& advisor, const AdvisorContext& context) {
    std::string out = "System: " + advisor.system() + "\nInstalled tools:";
    const auto& all = ToolAdvisor::catalog();
    for (std::size_t i = 0; i < all.size(); ++i)
        out += advisor.installed(i) ? " " + all[i].name : "";
    std::set<std::uint16_t> ports;
    for (const auto& service : context.services)
        if (ToolAdvisor::localAddress(service.address))
            ports.insert(service.port);
    out += "\nOpen TCP ports on local devices:";
    for (const auto port : ports)
        out += ' ' + std::to_string(port);
    return out + "\nOpen alerts: " + std::to_string(context.activeAlerts) + '\n';
}
void printLines(std::ostream& out, const std::vector<std::string>& lines) {
    for (const auto& line : lines)
        out << line << '\n';
}
} // namespace eyehorus
