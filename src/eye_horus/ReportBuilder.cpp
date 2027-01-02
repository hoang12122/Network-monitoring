#include "eye_horus/ReportBuilder.h"
#include "JsonReader.h"
#include "MonitoringEngine.h"
#include "OperationsRuntime.h"
#include "WifiTelemetry.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/Investigation.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/RansomPlan.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/Topology.h"
#include "eye_horus/ZeroTrust.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <numeric>
#include <set>
#include <stdexcept>

namespace eyehorus {
namespace {
using Row = std::vector<ReportText>;

std::string str(std::size_t count) {
    return std::to_string(count);
}
std::string decimal(double value, const char* unit = "") {
    if (value < 0)
        return "-";
    char text[48];
    std::snprintf(text, sizeof text, "%.*f%s", value < 10 ? 1 : 0, value, unit);
    return text;
}
std::string times(std::uint64_t seconds) {
    return Report::clock(seconds);
}
std::string times(const std::string& iso) {
    return Report::clock(Proof::seconds(iso));
}
template <typename Items> std::string joined(const Items& items, const char* between = ", ") {
    std::string out;
    for (const auto& item : items) {
        out += out.empty() ? "" : between;
        if constexpr (std::is_arithmetic_v<std::decay_t<decltype(item)>>)
            out += std::to_string(item);
        else
            out += item;
    }
    return out;
}
ReportText level(Severity severity) {
    return {Report::levelName(severity, true), Report::levelName(severity, false)};
}
std::size_t count(const std::vector<ReportFinding>& findings, Severity least) {
    return static_cast<std::size_t>(
        std::count_if(findings.begin(), findings.end(),
                      [&](const auto& finding) { return finding.level >= least; }));
}
void sort(std::vector<ReportFinding>& findings) {
    std::stable_sort(findings.begin(), findings.end(),
                     [](const auto& a, const auto& b) { return a.level > b.level; });
}
ReportText joinedName(const std::string& name, const std::string& address) {
    if (name.empty() || name == address)
        return address;
    return name + (address.empty() ? "" : " (" + address + ")");
}
// What the monitoring wrote down, in words.
ReportText alertText(const std::string& raw) {
    double value = 0, limit = 0;
    if (std::sscanf(raw.c_str(), "High RTT: %lf ms (threshold: %lf ms)", &value, &limit) == 2)
        return {"Độ trễ cao: " + decimal(value, " ms") + " (ngưỡng " + decimal(limit, " ms") + ")",
                "High latency: " + decimal(value, " ms") + " (limit " + decimal(limit, " ms") +
                    ")"};
    if (raw.rfind("TIMEOUT", 0) == 0 || raw.rfind("NO_REPLY", 0) == 0)
        return {"Không phản hồi", "No reply"};
    if (raw.rfind("REFUSED", 0) == 0)
        return {"Từ chối kết nối", "Connection refused"};
    return Proof::clean(raw);
}
ReportText stateText(HostState state) {
    return state == HostState::Up     ? ReportText("hoạt động", "up")
           : state == HostState::Down ? ReportText("mất kết nối", "down")
                                      : ReportText("chưa rõ", "unknown");
}
std::string advice(const std::string& given) {
    return given.empty() ? std::string() : Proof::clean(given, 500);
}
constexpr const char* kIsolate =
    "Rút dây mạng hoặc cách ly ở switch, không tắt nguồn, không chạy Eye Horus trên máy này. Thu "
    "chứng cứ trước, chưa đủ chứng cứ thì chưa dọn.";
constexpr const char* kIsolateEn =
    "Unplug it or isolate it at the switch, do not power it off, and do not run Eye Horus on it. "
    "Collect the evidence first; clean nothing before that.";
// The rest of a dossier from that heading on.
std::string from(const std::string& text, const char* heading) {
    const auto at = text.find(heading);
    return at == std::string::npos ? text : text.substr(at);
}
ReportFinding finding(const SocCase& item) {
    ReportFinding out;
    out.level = item.severity;
    out.device = joinedName(item.name, item.address).en;
    out.title = {item.id + ": " + item.titleVi(), item.id + ": " + item.titleEn()};
    out.action = item.status == CaseStatus::New
                     ? ReportText("Cử người nhận vụ, giữ bằng chứng trước khi chặn",
                                  "Assign somebody, and keep the evidence before blocking")
                 : item.status == CaseStatus::Investigating
                     ? ReportText("Kết luận từ bằng chứng, rồi cách ly máy nếu đúng là tấn "
                                  "công",
                                  "Decide from the evidence, then isolate the device if it "
                                  "is an attack")
                     : ReportText("Khôi phục, rồi theo dõi xem dấu hiệu có quay lại không",
                                  "Recover, then watch whether the signs come back");
    out.points.push_back({{std::string("Nhận định: ") + SocDesk::verdictText(item.verdict, true) +
                               " (" + std::to_string(item.confidence) +
                               "/100). Trạng thái: " + SocDesk::statusText(item.status, true),
                           std::string("Verdict: ") + SocDesk::verdictText(item.verdict, false) +
                               " (" + std::to_string(item.confidence) +
                               "/100). State: " + SocDesk::statusText(item.status, false)}});
    for (const auto& receipt : item.receipts)
        out.points.push_back({{receipt.vi, receipt.en}, receipt.proof});
    return out;
}
} // namespace

ReportBuilder::ReportBuilder(AppController& controller, MonitorHub& hub,
                             const TrafficRecorder& traffic, OasmResult weaknesses)
    : controller_(controller), hub_(hub), traffic_(traffic), weaknesses_(std::move(weaknesses)),
      graph_(AssetInput()) {
    LocalAsm::merge(weaknesses_, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
}
const std::vector<ReportModule>& ReportBuilder::modules() {
    static const std::vector<ReportModule> all{
        {"hub", {"Thiết bị và rủi ro", "Devices and risk"}},
        {"ransom", {"Ransomware", "Ransomware"}},
        {"siem", {"Nhật ký bảo mật", "Security log"}},
        {"soc", {"Vụ việc", "Cases"}},
        {"assess", {"Quét lỗ hổng", "Weakness scan"}},
        {"zerotrust", {"Zero Trust", "Zero Trust"}},
        {"devices", {"Giám sát thiết bị", "Device monitoring"}},
        {"alerts", {"Cảnh báo giám sát", "Monitoring alerts"}},
        {"traffic", {"Lưu lượng mạng", "Network traffic"}},
        {"capture", {"Bắt gói", "Packets"}},
        {"wifi", {"Wi-Fi", "Wi-Fi"}},
        {"map", {"Sơ đồ mạng", "Network map"}},
        {"audit", {"Phạm vi và nhật ký kiểm toán", "Scope and audit log"}}};
    return all;
}
std::string ReportBuilder::nameOf(const std::string& address) const {
    for (const auto& asset : graph_.assets())
        if (asset.address == address)
            return joinedName(asset.name, address).en;
    return address;
}
ReportText ReportBuilder::period() const {
    return {str(days_) + " ngày gần nhất",
            days_ == 1 ? "the last day" : "the last " + str(days_) + " days"};
}

Report ReportBuilder::build(const ReportOrder& order) {
    if (order.days < 1 || order.days > kDays)
        throw std::invalid_argument("Days must be a number from 1 to 30");
    const auto& all = modules();
    const auto known = std::find_if(all.begin(), all.end(),
                                    [&](const auto& one) { return one.id == order.module; });
    const bool whole = order.module == "all", incidentOnly = order.module == "incident",
               caseOnly = order.module == "case";
    if (known == all.end() && !whole && !incidentOnly && !caseOnly)
        throw std::invalid_argument("Unknown report: " + Proof::clean(order.module, 40));
    if (incidentOnly && !NetworkDevice::isValidIPv4(order.target))
        throw std::invalid_argument("An incident report needs the IPv4 address of a device");
    now_ = Proof::now();
    days_ = order.days;
    score_ = -1;
    snapshot_ = controller_.getSnapshot();
    graph_ = hub_.graph(weaknesses_);

    Report report;
    report.module =
        order.module +
        (order.target.empty() || known != all.end() || whole ? std::string() : "-" + order.target);
    report.created = now_;
    report.organisation = Proof::clean(order.organisation, 120);
    report.person =
        Proof::clean(order.person.empty() ? EvidencePackage::defaultPerson() : order.person, 120);
    report.computer = localHostEnd("", "").name;
    report.period = {"Trạng thái lúc lập", "The state at that time"};
    if (whole || order.module == "traffic" || order.module == "alerts" || order.module == "audit")
        report.period = {"Trạng thái lúc lập; cảnh báo, lưu lượng và nhật ký trong " + period().vi,
                         "The state at that time; alerts, traffic and log of " + period().en};
    if (whole) {
        report.title = {"Báo cáo an ninh và giám sát mạng", "Network security and monitoring"};
        for (const auto& one : all)
            report.sections.push_back(section(one.id));
    } else if (incidentOnly) {
        report.title = {"Hồ sơ sự cố: " + order.target, "Incident: " + order.target};
        report.sections.push_back(incident(order.target));
    } else if (caseOnly) {
        report.title = {"Hồ sơ vụ việc " + order.target, "Case " + order.target};
        report.sections.push_back(oneCase(order.target));
    } else {
        report.title = {"Báo cáo: " + known->title.vi, "Report: " + known->title.en};
        report.sections.push_back(section(order.module));
    }
    summarise(report);
    report.appendix = appendix(order.module);
    return report;
}
ReportSection ReportBuilder::section(const std::string& module) {
    ReportSection out = module == "hub"         ? linked()
                        : module == "ransom"    ? ransom()
                        : module == "siem"      ? siem()
                        : module == "soc"       ? cases()
                        : module == "assess"    ? weaknesses()
                        : module == "zerotrust" ? zeroTrust()
                        : module == "devices"   ? devices()
                        : module == "alerts"    ? alerts()
                        : module == "traffic"   ? traffic()
                        : module == "capture"   ? capture()
                        : module == "audit"     ? audit()
                        : module == "wifi"      ? wifi()
                                                : map();
    out.id = module;
    for (const auto& one : modules())
        if (one.id == module)
            out.title = one.title;
    sort(out.findings);
    return out;
}
void ReportBuilder::summarise(Report& report) const {
    const auto figure = [&](const char* vi, const char* en, const ReportText& value) {
        report.figures.push_back({{vi, en}, value});
    };
    if (report.sections.size() == 1) {
        const auto& only = report.sections[0];
        report.summary = only.lead;
        if (only.findings.size() < 2)
            return;
        for (const auto one : {Severity::Critical, Severity::High, Severity::Medium, Severity::Low})
            report.figures.push_back(
                {level(one), str(static_cast<std::size_t>(std::count_if(
                                 only.findings.begin(), only.findings.end(),
                                 [&](const auto& finding) { return finding.level == one; })))});
        return;
    }
    // The devices come first: what several parts found about one device is one problem.
    auto& devices = report.sections[0].findings;
    const auto urgent = count(devices, Severity::High);
    const auto most = std::min<std::size_t>(devices.size(), 5);
    const auto cut = devices.begin() + static_cast<std::ptrdiff_t>(most);
    report.first.assign(devices.begin(), cut);
    devices.erase(devices.begin(), cut);
    // Cases and alerts are about the same devices; their tables are enough here.
    for (auto& one : report.sections)
        if (one.id == "soc" || one.id == "alerts")
            one.findings.clear();
    const auto total = graph_.assets().size();
    if (urgent) {
        report.summary = {str(urgent) + " trong " + str(total) +
                              " thiết bị cần xử lý ngay. Gấp "
                              "nhất là " +
                              report.first[0].device + ": " + report.first[0].title.vi + ".",
                          str(urgent) + " of " + str(total) +
                              " devices need attention now. The "
                              "most urgent is " +
                              report.first[0].device + ": " + report.first[0].title.en + "."};
    } else {
        report.summary = {"Không thấy vấn đề mức Cao trở lên trên " + str(total) +
                              " thiết bị, trong phạm vi dữ liệu đã có.",
                          "No problem of level High or above on " + str(total) +
                              " devices, as far as the data goes."};
    }
    std::vector<std::string> vi, en;
    for (const auto& one : report.sections)
        if (!one.known) {
            vi.push_back(one.title.vi);
            en.push_back(one.title.en);
        }
    if (!vi.empty()) {
        report.summary.vi += " Chưa có dữ liệu để kết luận về: " + joined(vi) + ".";
        report.summary.en += " There is no data yet to judge: " + joined(en) + ".";
    }
    figure("thiết bị đã biết", "devices known", str(total));
    figure("cần xử lý ngay", "need attention now", str(urgent));
    const auto open = hub_.desk().cases();
    figure("vụ đang mở", "open cases",
           str(static_cast<std::size_t>(std::count_if(
               open.begin(), open.end(), [](const auto& one) { return one.open(); }))));
    figure("lỗ hổng mức Cao trở lên", "weaknesses High or above",
           str(static_cast<std::size_t>(
               std::count_if(weaknesses_.findings.begin(), weaknesses_.findings.end(),
                             [](const auto& one) { return one.severity >= Severity::High; }))));
    if (score_ >= 0)
        figure("điểm Zero Trust", "Zero Trust score", std::to_string(score_) + "/100");
}

// --- Monitoring ---

ReportSection ReportBuilder::devices() const {
    ReportSection out;
    std::map<std::string, std::vector<ProbeResult>> history;
    for (const auto& probe : snapshot_.getRecentProbes())
        history[probe.getIpAddress()].push_back(probe);
    ReportTable table;
    table.title = {"Mọi thiết bị đang giám sát", "All monitored devices"};
    table.columns = {{{"Thiết bị", "Device"}, false},
                     {{"Trạng thái", "State"}, false},
                     {{"Trễ TB", "Mean latency"}, true},
                     {{"Trễ p95", "p95 latency"}, true},
                     {{"Mất gói", "Loss"}, true},
                     {{"Cổng trả lời", "Ports that answer"}, false},
                     {{"Kiểm tra cuối", "Last check"}, false}};
    std::size_t up = 0, watched = 0, unknown = 0;
    for (const auto& device : snapshot_.getDevices()) {
        const auto health = nethealth::HealthEvaluator::evaluate(
            device.getIpv4(), device.isEnabled(), device.getPorts(), history[device.getIpv4()]);
        using nethealth::Health;
        const auto status = health.status();
        static constexpr const char* names[][2] = {{"hoạt động", "up"},
                                                   {"chập chờn", "degraded"},
                                                   {"mất kết nối", "unreachable"},
                                                   {"lỗi khi đo", "check failed"},
                                                   {"chưa kiểm tra", "not checked"},
                                                   {"đang tắt giám sát", "paused"}};
        const auto& name = names[static_cast<std::size_t>(status)];
        watched += status != Health::Disabled ? 1U : 0U;
        unknown += status == Health::Unknown ? 1U : 0U;
        up += status == Health::Online ? 1U : 0U;
        const auto label = joinedName(device.getName(), device.getIpv4());
        std::vector<std::string> open;
        std::string closed;
        for (const auto& service : health.services())
            if (service.second.isResponding())
                open.push_back(std::to_string(service.first));
            else
                closed += (closed.empty() ? "" : ", ") + std::to_string(service.first);
        const auto loss = health.validChecks() ? decimal(health.lossPercent(), "%") : "-";
        table.rows.push_back({label,
                              {name[0], name[1]},
                              decimal(health.meanRtt(), " ms"),
                              decimal(health.p95Rtt(), " ms"),
                              loss,
                              open.empty() ? "-" : joined(open),
                              times(health.lastCheck())});
        if (status != Health::Degraded && status != Health::Unreachable &&
            status != Health::MonitoringError)
            continue;
        ReportFinding finding;
        finding.device = label.en;
        finding.title = {std::string("Thiết bị ") + name[0], std::string("Device ") + name[1]};
        finding.level = status == Health::Unreachable ? Severity::High
                        : status == Health::Degraded  ? Severity::Medium
                                                      : Severity::Low;
        finding.action =
            status == Health::Unreachable
                ? ReportText("Kiểm tra nguồn, dây và cổng switch; nếu máy vẫn chạy, xem tường lửa "
                             "có chặn ping không",
                             "Check power, cable and switch port; when it runs, see whether a "
                             "firewall blocks ping")
            : status == Health::Degraded
                ? ReportText("So với các máy cùng switch để biết lỗi ở máy này hay ở đường truyền",
                             "Compare with devices on the same switch to tell the device from the "
                             "line")
                : ReportText("Chạy lại với quyền quản trị; lỗi nằm ở máy đo, chưa nói gì về thiết "
                             "bị",
                             "Run again with administrator rights; the fault is on this computer "
                             "and says nothing about the device");
        const auto checks = str(health.lostChecks()) + "/" + str(health.validChecks());
        std::string detail = "ping: " + checks + " lost";
        if (health.meanRtt() >= 0)
            detail += ", mean " + decimal(health.meanRtt(), " ms") + ", p95 " +
                      decimal(health.p95Rtt(), " ms");
        ReportText what{"Mất " + checks + " lần kiểm tra gần nhất",
                        checks + " of the latest checks were lost"};
        if (health.meanRtt() >= 0) {
            what.vi += ", độ trễ trung bình " + decimal(health.meanRtt(), " ms");
            what.en += ", mean latency " + decimal(health.meanRtt(), " ms");
        }
        if (!health.lastSeen().empty()) {
            what.vi += ", trả lời lần cuối " + times(health.lastSeen());
            what.en += ", last answer " + times(health.lastSeen());
        }
        finding.points.push_back(
            {what, {"Eye Horus", Proof::seconds(health.lastCheck()), detail, false}});
        if (!closed.empty())
            finding.points.push_back(
                {{"Cổng không trả lời: " + closed, "Ports without an answer: " + closed}});
        out.findings.push_back(std::move(finding));
    }
    const auto total = snapshot_.getDevices().size();
    out.known = watched > unknown;
    if (total == 0)
        out.lead = {"Chưa có thiết bị nào trong danh sách giám sát.",
                    "No device is being monitored yet."};
    else if (!out.known)
        out.lead = {"Có " + str(total) + " thiết bị trong danh sách nhưng chưa kiểm tra lần nào.",
                    str(total) + " devices are listed but were never checked."};
    else
        out.lead = {str(up) + "/" + str(watched) + " thiết bị đang hoạt động, " +
                        str(out.findings.size()) + " có vấn đề.",
                    str(up) + " of " + str(watched) + " devices are up, " +
                        str(out.findings.size()) + " have a problem."};
    if (!table.rows.empty())
        out.tables.push_back(table);
    out.data = std::move(table);
    return out;
}
ReportSection ReportBuilder::alerts() const {
    ReportSection out;
    ReportTable table;
    table.title = {"Cảnh báo trong " + period().vi, "Alerts of " + period().en};
    table.columns = {{{"Thời điểm", "Time"}, false},
                     {{"Thiết bị", "Device"}, false},
                     {{"Nội dung", "What"}, false},
                     {{"Trạng thái", "State"}, false}};
    const auto& all = snapshot_.getAlerts();
    const auto from = now_ - std::uint64_t{days_} * 86400;
    std::map<std::string, std::size_t> often;
    for (auto it = all.rbegin(); it != all.rend(); ++it) {
        const auto time = Proof::seconds(it->getTimestamp());
        if (!it->isActive() && time < from)
            continue;
        const auto device = nameOf(it->getIpAddress());
        const auto text = alertText(it->getMessage());
        ++often[device];
        table.rows.push_back(
            {times(time), device, text,
             it->isActive() ? ReportText("đang mở", "open") : ReportText("đã hết", "ended")});
        if (!it->isActive())
            continue;
        ReportFinding finding;
        finding.device = device;
        finding.title = text;
        finding.level =
            it->getMessage().rfind("High RTT", 0) == 0 ? Severity::Medium : Severity::High;
        finding.action = {"Xem thiết bị này ở trang Chẩn đoán; cảnh báo tự đóng khi máy trả lời "
                          "bình thường",
                          "Look at the device on the Diagnose page; the alert closes by itself "
                          "once it answers normally"};
        finding.points.push_back({{"Mở từ " + times(time), "Open since " + times(time)},
                                  {"Eye Horus", time, it->getMessage(), false}});
        out.findings.push_back(std::move(finding));
    }
    out.known = !snapshot_.getRecentProbes().empty() || !all.empty();
    out.lead = {str(out.findings.size()) + " cảnh báo đang mở; " + str(table.rows.size()) +
                    " cảnh báo trong " + period().vi + ".",
                str(out.findings.size()) + " alerts are open; " + str(table.rows.size()) +
                    " alerts in " + period().en + "."};
    const auto top = std::max_element(often.begin(), often.end(), [](const auto& a, const auto& b) {
        return a.second < b.second;
    });
    if (top != often.end() && top->second > 2) {
        out.lead.vi += " Nhiều nhất: " + top->first + ", " + str(top->second) + " lần.";
        out.lead.en += " Most often: " + top->first + ", " + str(top->second) + " times.";
    }
    if (!out.known)
        out.lead = {"Chưa kiểm tra thiết bị nào nên chưa có cảnh báo.",
                    "No device was checked yet, so there are no alerts."};
    if (!table.rows.empty())
        out.tables.push_back(table);
    out.data = std::move(table);
    return out;
}
ReportSection ReportBuilder::traffic() const {
    ReportSection out;
    ReportTable table;
    table.title = {"Card mạng của máy này", "Network cards of this computer"};
    table.columns = {{{"Card", "Card"}, false},           {{"Tải xuống TB", "Mean download"}, true},
                     {{"Cao nhất", "Highest"}, true},     {{"Tải lên TB", "Mean upload"}, true},
                     {{"Cao nhất", "Highest"}, true},     {{"Tổng đã ghi", "Recorded total"}, true},
                     {{"Gói lỗi", "Packet errors"}, true}};
    out.data.columns = {{{"Thời điểm (Unix ms)", "Time (Unix ms)"}, true},
                        {{"Thời điểm", "Time"}, false},
                        {{"Card", "Card"}, false},
                        {{"Tải xuống (byte/s)", "Download (byte/s)"}, true},
                        {{"Tải lên (byte/s)", "Upload (byte/s)"}, true}};
    double busiest = -1;
    std::uint64_t peakAt = 0;
    double peak = 0;
    std::string peakCard, peakWhat;
    const auto span = std::uint64_t{days_} * 86400;
    for (const auto& card : traffic_.interfaces()) {
        const auto points = traffic_.series(card.total.name, span, 100000);
        const auto errors = card.total.rxErrors + card.total.txErrors;
        if (points.empty() && errors == 0)
            continue;
        double rx = 0, tx = 0, mostRx = 0, mostTx = 0;
        for (const auto& point : points) {
            rx += point.rxBytes;
            tx += point.txBytes;
            mostRx = std::max(mostRx, point.rxBytes);
            mostTx = std::max(mostTx, point.txBytes);
            out.data.rows.push_back({std::to_string(point.unixMs), times(point.unixMs / 1000),
                                     card.total.label, std::to_string(std::llround(point.rxBytes)),
                                     std::to_string(std::llround(point.txBytes))});
            const auto now = std::max(point.rxBytes, point.txBytes);
            if (now > peak && card.total.name != "lo") {
                peak = now;
                peakAt = point.unixMs / 1000;
                peakCard = card.total.label;
            }
        }
        const auto n = static_cast<double>(std::max<std::size_t>(points.size(), 1));
        // Each point stands for one minute.
        table.rows.push_back({card.total.label, Report::rate(rx / n), Report::rate(mostRx),
                              Report::rate(tx / n), Report::rate(mostTx),
                              Report::size((rx + tx) * 60), std::to_string(errors)});
        if (rx + tx > busiest && points.size() > 1 && card.total.name != "lo") {
            busiest = rx + tx;
            ReportChart chart;
            const auto minutes = str((points.size() + 499) / 500);
            chart.title = {"Lưu lượng " + card.total.label + ", " + period().vi +
                               " (mỗi điểm là trung bình " + minutes + " phút)",
                           "Traffic of " + card.total.label + ", " + period().en +
                               " (each point is the mean of " + minutes + " min)"};
            chart.curves = {{{"Tải xuống", "Download"}, {}}, {{"Tải lên", "Upload"}, {}}};
            for (const auto& point : TrafficRecorder::thin(points, 500)) {
                chart.times.push_back(point.unixMs);
                chart.curves[0].values.push_back(point.rxBytes);
                chart.curves[1].values.push_back(point.txBytes);
            }
            out.charts = {std::move(chart)};
        }
        const auto packets = card.total.rxPackets + card.total.txPackets;
        if (errors * 1000 > packets) { // more than one in a thousand
            ReportFinding finding;
            finding.device = card.total.label;
            finding.title = {"Card mạng có nhiều gói lỗi", "Many packet errors on a network card"};
            finding.action = {"Thay dây mạng, rồi kiểm tra cổng switch và tốc độ hai đầu",
                              "Replace the cable, then check the switch port and the speed of both "
                              "ends"};
            finding.points.push_back(
                {{str(errors) + " gói lỗi trên " + str(packets) + " gói",
                  str(errors) + " errors in " + str(packets) + " packets"},
                 {"Eye Horus", now_,
                  card.total.name + ": errors " + str(errors) + ", packets " + str(packets),
                  false}});
            out.findings.push_back(std::move(finding));
        }
    }
    if (!table.rows.empty())
        out.tables.push_back(table);

    // Switches and routers that are read by SNMP.
    Json json;
    json.open('{');
    hub_.snmp().write(json);
    const auto watched = netops::JsonValue::parse(json.close('}').text(), "Eye Horus");
    ReportTable ports;
    ports.title = {"Cổng của switch, router (SNMP)", "Ports of switches and routers (SNMP)"};
    ports.columns = {{{"Thiết bị", "Device"}, false},  {{"Cổng", "Port"}, false},
                     {{"Trạng thái", "State"}, false}, {{"Vào TB", "Mean in"}, true},
                     {{"Cao nhất", "Highest"}, true},  {{"Ra TB", "Mean out"}, true},
                     {{"Cao nhất", "Highest"}, true}};
    if (const auto* devices = watched.field("devices"))
        for (const auto& device : devices->items)
            if (const auto* all = device.field("ports"))
                for (const auto& port : all->items) {
                    const auto name = port.string("name");
                    const auto points = hub_.snmp().series(device.string("address"), name,
                                                           std::max<std::uint64_t>(span, 3601));
                    if (points.empty())
                        continue;
                    double rx = 0, tx = 0, mostRx = 0, mostTx = 0;
                    for (const auto& point : points) {
                        rx += point.rxBytes;
                        tx += point.txBytes;
                        mostRx = std::max(mostRx, point.rxBytes);
                        mostTx = std::max(mostTx, point.txBytes);
                    }
                    const auto n = static_cast<double>(points.size());
                    const auto* up = port.field("up");
                    const auto alias = port.string("alias");
                    ports.rows.push_back(
                        {joinedName(device.string("name"), device.string("address")),
                         alias.empty() ? name : name + " " + alias,
                         up && up->text == "true" ? ReportText("có kết nối", "up")
                                                  : ReportText("không kết nối", "down"),
                         Report::rate(rx / n), Report::rate(mostRx), Report::rate(tx / n),
                         Report::rate(mostTx)});
                }
    for (const auto& problem : hub_.snmp().reading().problems) {
        ReportFinding finding;
        finding.level = problem.severity;
        finding.device = joinedName(problem.host, problem.address).en;
        finding.title = {problem.textVi.empty() ? problem.text : problem.textVi, problem.text};
        finding.points.push_back(
            {finding.title,
             {"SNMP", problem.since, problem.evidence.empty() ? problem.text : problem.evidence,
              false}});
        out.findings.push_back(std::move(finding));
    }
    if (!ports.rows.empty())
        out.tables.push_back(std::move(ports));

    out.known = !out.data.rows.empty() || out.tables.size() > 1;
    if (peak > 0)
        out.lead = {"Cao nhất trong " + period().vi + ": " + Report::rate(peak) + " trên " +
                        peakCard + ", lúc " + times(peakAt) + ".",
                    "Highest in " + period().en + ": " + Report::rate(peak) + " on " + peakCard +
                        ", at " + times(peakAt) + "."};
    else
        out.lead = {"Chưa ghi được lưu lượng nào trong " + period().vi +
                        ". Eye Horus chỉ ghi khi giao diện đang chạy.",
                    "No traffic was recorded in " + period().en +
                        ". Eye Horus records only while its interface runs."};
    if (out.known)
        out.notes.push_back(
            {"Ghi trung bình từng phút, chỉ ghi khi Eye Horus chạy; số của "
             "máy này, không phải của cả mạng.",
             "Recorded as the mean of each minute, only while Eye Horus "
             "runs; it is the traffic of this computer, not of the whole network."});
    return out;
}
ReportSection ReportBuilder::wifi() const {
    ReportSection out;
    const auto samples = WifiTelemetry::collect();
    const auto scan = WifiTelemetry::scan(false);
    const auto amount = [](int value, const char* unit) {
        return value == -1 ? std::string("-") : std::to_string(value) + unit;
    };
    ReportTable table;
    table.title = {"Mạng Wi-Fi nghe được, mạnh nhất trước",
                   "Wi-Fi networks in range, strongest first"};
    table.columns = {{{"Tên mạng", "Network"}, false}, {{"BSSID", "BSSID"}, false},
                     {{"Băng tần", "Band"}, false},    {{"Kênh", "Channel"}, true},
                     {{"RSSI", "RSSI"}, true},         {{"Đang dùng", "In use"}, false}};
    std::map<int, std::size_t> crowd;
    for (const auto& one : scan.networks) {
        ++crowd[one.channel()];
        table.rows.push_back({one.ssid.empty() ? ReportText("(ẩn tên)", "(hidden)")
                                               : ReportText(Proof::clean(one.ssid)),
                              one.bssid, one.band(), std::to_string(one.channel()),
                              one.rssiDbm         ? std::to_string(*one.rssiDbm) + " dBm"
                              : one.signalPercent ? std::to_string(*one.signalPercent) + "%"
                                                  : std::string("-"),
                              one.associated ? ReportText("có", "yes") : ReportText("")});
    }
    bool connected = false;
    for (const auto& one : samples) {
        if (!one.connected())
            continue;
        connected = true;
        const auto name = Proof::clean(one.ssid());
        const auto channel = WifiTelemetry::channelFromFrequency(one.frequencyMhz());
        const auto seen =
            Proof{WifiTelemetry::backendName(), now_,
                  one.interfaceName() + ": " + name + ", RSSI " + amount(one.rssiDbm(), " dBm") +
                      ", " + amount(one.frequencyMhz(), " MHz"),
                  false};
        out.lead = {"Đang dùng " + name + ", kênh " + std::to_string(channel) + ", tín hiệu " +
                        amount(one.rssiDbm(), " dBm") + "; nghe được " + str(scan.networks.size()) +
                        " mạng.",
                    "Connected to " + name + ", channel " + std::to_string(channel) + ", signal " +
                        amount(one.rssiDbm(), " dBm") + "; " + str(scan.networks.size()) +
                        " networks in range."};
        const auto add = [&](const ReportText& title, const ReportText& action,
                             const ReportText& why) {
            ReportFinding finding;
            finding.level = Severity::Medium;
            finding.device = one.interfaceName();
            finding.title = title;
            finding.action = action;
            finding.points.push_back({why, seen});
            out.findings.push_back(std::move(finding));
        };
        if (one.rssiDbm() != -1 && one.rssiDbm() < -75)
            add({"Tín hiệu Wi-Fi yếu", "Weak Wi-Fi signal"},
                {"Đưa máy lại gần điểm phát hoặc thêm điểm phát",
                 "Move closer to the access point or add one"},
                {"Dưới -75 dBm thì tốc độ giảm và hay rớt",
                 "Below -75 dBm it gets slow and drops out"});
        if (channel > 0 && crowd[channel] > 4)
            add({"Kênh Wi-Fi đông", "Crowded Wi-Fi channel"},
                {"Đổi điểm phát sang kênh ít mạng hơn, tốt nhất ở 5 GHz",
                 "Move the access point to a channel with fewer networks, best on 5 GHz"},
                {str(crowd[channel]) + " mạng cùng kênh " + std::to_string(channel),
                 str(crowd[channel]) + " networks share channel " + std::to_string(channel)});
    }
    out.known = connected || !table.rows.empty();
    if (!out.known)
        out.lead = {samples.empty() ? "Máy này không có card Wi-Fi đọc được."
                                    : "Card Wi-Fi chưa kết nối và chưa có kết quả quét.",
                    samples.empty() ? "This computer has no Wi-Fi card that can be read."
                                    : "The Wi-Fi card is not connected and has no scan results."};
    else if (!connected)
        out.lead = {"Chưa kết nối Wi-Fi; nghe được " + str(table.rows.size()) + " mạng.",
                    "Not connected to Wi-Fi; " + str(table.rows.size()) + " networks in range."};
    if (out.known)
        out.notes.push_back({"Kết quả quét do hệ điều hành lưu, nghe từ vị trí của máy này.",
                             "Scan results kept by the operating system, as heard from where this "
                             "computer stands."});
    if (!table.rows.empty())
        out.tables.push_back(table);
    out.data = std::move(table);
    return out;
}
ReportSection ReportBuilder::map() const {
    ReportSection out;
    ReportTable cables;
    cables.title = {"Dây nối do thiết bị tự báo (LLDP, CDP, bảng MAC)",
                    "Cables reported by the devices (LLDP, CDP, MAC tables)"};
    cables.columns = {{{"Đầu này", "This end"}, false},  {{"Cổng", "Port"}, false},
                      {{"Đầu kia", "Other end"}, false}, {{"Cổng", "Port"}, false},
                      {{"Nguồn", "Source"}, false},      {{"Xác nhận", "Confirmed"}, false},
                      {{"Thấy lúc", "Seen"}, false}};
    const auto name = [](const LinkEnd& end) {
        return Proof::clean(end.name.empty() ? end.id : end.name);
    };
    std::size_t both = 0;
    const auto links = buildTopology(TopologyStore(controller_.getDataDir()).load(), now_);
    for (const auto& item : links) {
        static constexpr const char* states[][2] = {{"cả hai đầu", "both ends"},
                                                    {"một đầu", "one end"},
                                                    {"nhiều máy một cổng", "several on one port"},
                                                    {"cũ hơn 24 giờ", "older than 24 hours"}};
        const auto& state = states[static_cast<std::size_t>(item.status)];
        const auto& link = item.link;
        both += item.status == LinkStatus::BothEnds ? 1U : 0U;
        cables.rows.push_back({name(link.local),
                               Proof::clean(link.local.port),
                               name(link.remote),
                               Proof::clean(link.remote.port),
                               link.source,
                               {state[0], state[1]},
                               times(link.observedAt)});
        if (item.status != LinkStatus::Multiple)
            continue;
        const auto port = name(link.local) + " " + Proof::clean(link.local.port);
        const ReportPoint point{
            {"Cổng này thấy " + name(link.remote), "This port sees " + name(link.remote)},
            {link.source, link.observedAt,
             port + " - " + name(link.remote) + " " + link.remote.port, false}};
        const auto same = std::find_if(out.findings.begin(), out.findings.end(),
                                       [&](const auto& one) { return one.device == port; });
        if (same != out.findings.end()) {
            same->points.push_back(point);
            continue;
        }
        ReportFinding finding;
        finding.device = port;
        finding.title = {"Nhiều thiết bị trên cùng một cổng", "Several devices on one port"};
        finding.action = {"Xem ở cổng này có hub hoặc switch không quản lý cắm thêm không",
                          "See whether a hub or an unmanaged switch was added at this port"};
        finding.points.push_back(point);
        out.findings.push_back(std::move(finding));
    }
    ReportTable paths;
    paths.title = {"Đường nối suy ra, tính từ máy này", "Derived links, seen from this computer"};
    paths.columns = {{{"Từ", "From"}, false},
                     {{"Tới", "To"}, false},
                     {{"Cổng", "Port"}, false},
                     {{"Dựa trên", "Based on"}, false}};
    const auto device = [&](const std::string& id) {
        for (const auto& asset : graph_.assets())
            if (asset.id == id)
                return joinedName(asset.name.empty() ? asset.id : asset.name, asset.address).en;
        return id;
    };
    for (const auto& edge : graph_.edges())
        paths.rows.push_back({device(edge.from), device(edge.to), edge.label,
                              edge.source == "route"
                                  ? ReportText("địa chỉ và gateway", "addresses and the gateway")
                                  : ReportText(SocDesk::sourceName(edge.source))});
    out.known = !links.empty() || !paths.rows.empty();
    out.lead = {"Có " + str(links.size()) + " dây nối do thiết bị tự báo, " + str(both) +
                    " được cả hai đầu xác nhận; " + str(paths.rows.size()) + " đường nối suy ra.",
                str(links.size()) + " cables reported by the devices, " + str(both) +
                    " confirmed by both ends; " + str(paths.rows.size()) + " derived links."};
    if (!out.known)
        out.lead = {"Chưa có dữ liệu sơ đồ. Chạy tự vẽ bằng SNMP ở trang Sơ đồ mạng.",
                    "No map data yet. Draw it by SNMP on the Network map page."};
    else
        out.notes.push_back({"LLDP và CDP không có xác thực: đây là điều thiết bị tự khai, không "
                             "phải bằng chứng về dây thật.",
                             "LLDP and CDP have no authentication: this is what devices say, not "
                             "proof of a cable."});
    if (!cables.rows.empty())
        out.tables.push_back(cables);
    if (!paths.rows.empty())
        out.tables.push_back(paths);
    out.data = cables.rows.empty() ? std::move(paths) : std::move(cables);
    return out;
}

// --- Security ---

ReportSection ReportBuilder::linked() const {
    ReportSection out;
    const auto flow = hub_.flow(graph_);
    ReportTable table;
    table.title = {"Mọi thiết bị, rủi ro cao nhất trước", "All devices, highest risk first"};
    table.columns = {{{"Thiết bị", "Device"}, false},   {{"Rủi ro", "Risk"}, true},
                     {{"Trạng thái", "State"}, false},  {{"Cổng mở", "Open ports"}, false},
                     {{"Lỗ hổng", "Weaknesses"}, true}, {{"Cảnh báo", "Alerts"}, true},
                     {{"Biết từ", "Known from"}, false}};
    out.data.columns = {{"name", false},      {"address", false},  {"mac", false},
                        {"vendor", false},    {"group", false},    {"role", false},
                        {"owner", false},     {"location", false}, {"importance", true},
                        {"state", false},     {"risk", true},      {"ports", false},
                        {"weaknesses", true}, {"alerts", true},    {"sources", false},
                        {"missing", false},   {"reasons", false}};
    for (const auto& asset : graph_.assets()) {
        const auto label = joinedName(asset.name.empty() ? asset.id : asset.name, asset.address);
        std::vector<std::string> sources;
        for (const auto& source : asset.sources)
            sources.push_back(source == "scan"    ? "nmap/OASM"
                              : source == "arp"   ? "ARP"
                              : source == "lldp"  ? "LLDP"
                              : source == "alert" ? "alert"
                                                  : SocDesk::sourceName(source));
        ReportText reasons;
        for (const auto& reason : asset.reasons) {
            reasons.vi += (reasons.vi.empty() ? "" : "; ") + reason.vi;
            reasons.en += (reasons.en.empty() ? "" : "; ") + reason.en;
        }
        const auto weak = static_cast<std::size_t>(
            std::count_if(asset.findings.begin(), asset.findings.end(),
                          [](const auto& one) { return one.severity > Severity::Info; }));
        table.rows.push_back({label, std::to_string(asset.risk), stateText(asset.state),
                              asset.ports.empty() ? "-" : joined(asset.ports), str(weak),
                              str(asset.problems.size()), joined(sources)});
        out.data.rows.push_back(
            {asset.name, asset.address, asset.mac, asset.vendor, asset.group, asset.note.role,
             asset.note.owner, asset.note.location, std::to_string(asset.note.importance),
             stateText(asset.state), std::to_string(asset.risk), joined(asset.ports), str(weak),
             str(asset.problems.size()), joined(sources), joined(asset.missing), reasons});
        if (asset.level < Severity::Medium || asset.reasons.empty())
            continue;
        ReportFinding finding;
        finding.level = asset.level;
        finding.device = label.en;
        const auto& worst = asset.reasons[0];
        const auto risk = std::to_string(asset.risk) + "/100)";
        finding.title = {worst.vi + " (rủi ro " + risk, worst.en + " (risk " + risk};
        finding.points.push_back({{}, worst.proof});
        for (std::size_t i = 1; i < asset.reasons.size(); ++i) {
            const auto& reason = asset.reasons[i];
            finding.points.push_back({{reason.vi, reason.en}, reason.proof});
        }
        for (const auto& task : flow.tasks())
            if (task.asset == asset.id) {
                if (task.action == "case")
                    finding.action = {"Mở vụ " + task.caseId +
                                          ", giữ bằng chứng trước, rồi mới chặn hoặc cách ly",
                                      "Open case " + task.caseId +
                                          ", keep the evidence first, then block or isolate"};
                else
                    finding.action = {task.vi, task.en};
            }
        if (std::any_of(asset.problems.begin(), asset.problems.end(), [](const auto& problem) {
                return problem.source == "ransomware" && problem.severity == Severity::Critical;
            }))
            finding.action = {kIsolate, kIsolateEn};
        out.findings.push_back(std::move(finding));
    }
    ReportTable systems;
    systems.title = {"Hệ giám sát đã nối", "Connected monitoring systems"};
    systems.columns = {{{"Hệ", "System"}, false},
                       {{"Thiết bị", "Devices"}, true},
                       {{"Cảnh báo", "Alerts"}, true},
                       {{"Đọc lúc", "Read at"}, false},
                       {{"Kết quả", "Result"}, false}};
    for (const auto& reading : hub_.readings())
        systems.rows.push_back(
            {SocDesk::sourceName(reading.system), str(reading.hosts.size()),
             str(reading.problems.size()), times(reading.readAt),
             !reading.error.empty() ? ReportText("lỗi: " + Proof::clean(reading.error),
                                                 "error: " + Proof::clean(reading.error))
             : reading.complete     ? ReportText("đủ", "complete")
                                    : ReportText("chưa đọc hết", "not all was read")});
    const auto urgent = count(out.findings, Severity::High);
    const auto total = graph_.assets().size();
    out.lead = {
        str(urgent) + " trong " + str(total) + " thiết bị có rủi ro mức Cao trở lên" +
            (systems.rows.empty() ? ". Chưa nối hệ giám sát nào khác."
                                  : "; đã nối " + str(systems.rows.size()) + " hệ giám sát khác."),
        str(urgent) + " of " + str(total) + " devices have a risk of High or above" +
            (systems.rows.empty()
                 ? ". No other monitoring system is connected."
                 : "; " + str(systems.rows.size()) + " other monitoring systems are connected.")};
    if (!systems.rows.empty())
        out.tables.push_back(std::move(systems));
    out.tables.push_back(std::move(table));
    return out;
}
ReportSection ReportBuilder::siem() const {
    ReportSection out;
    const auto open = hub_.siem().open(now_);
    Json json;
    json.open('{');
    hub_.siem().write(json);
    const auto state = netops::JsonValue::parse(json.close('}').text(), "Eye Horus");
    const auto* events = state.field("events");
    const auto seen = events ? events->items.size() : 0;
    std::size_t sure = 0;
    for (const auto& item : open) {
        ReportFinding finding;
        finding.level = item.severity;
        finding.device = joinedName(item.host, item.address).en;
        finding.title = {item.textVi, item.textEn};
        finding.action = {item.adviceVi, item.adviceEn};
        Proof proof;
        proof.source = "SIEM";
        for (const auto& line : item.lines) {
            proof.at = proof.at ? proof.at : line.time;
            proof.detail += (proof.detail.empty() ? "" : " | ") + Proof::clean(line.text);
        }
        if (item.lines.empty())
            proof.at = item.last;
        sure += item.confidence >= Correlator::kSure ? 1U : 0U;
        const auto span = times(item.first) +
                          (item.last > item.first + 59 ? " - " + times(item.last) : std::string());
        const auto amount = std::to_string(item.confidence) + "%";
        finding.points.push_back(
            {{std::to_string(item.count) + " sự kiện, " + span + ". Độ tin cậy " + amount +
                  (item.whyVi.empty() ? "" : ": " + item.whyVi),
              std::to_string(item.count) + " events, " + span + ". Confidence " + amount +
                  (item.whyEn.empty() ? "" : ": " + item.whyEn)},
             proof});
        out.findings.push_back(std::move(finding));
    }
    out.known = seen > 0 || !open.empty();
    if (!open.empty())
        out.lead = {str(open.size()) + " cuộc tấn công hoặc dấu hiệu đang mở, " + str(sure) +
                        " đủ tin cậy.",
                    str(open.size()) + " open attacks or signs of one, " + str(sure) +
                        " certain enough."};
    else if (out.known)
        out.lead = {"Không có cuộc tấn công nào đang mở trong nhật ký đã nhận.",
                    "No open attack in the logs that were received."};
    else
        out.lead = {"Chưa nhận được nhật ký bảo mật nào, nên chưa kết luận được.",
                    "No security log was received yet, so nothing can be concluded."};
    if (out.known)
        out.notes.push_back({"Chỉ thấy được máy nào gửi nhật ký về Eye Horus, trong lúc Eye Horus "
                             "đang chạy.",
                             "Covers only devices that send their log to Eye Horus, while it "
                             "runs."});
    return out;
}
ReportSection ReportBuilder::cases() const {
    ReportSection out;
    ReportTable table;
    table.title = {"Mọi vụ việc", "All cases"};
    table.columns = {{{"Vụ", "Case"}, false},           {{"Thiết bị", "Device"}, false},
                     {{"Nội dung", "What"}, false},     {{"Mức", "Level"}, false},
                     {{"Nhận định", "Verdict"}, false}, {{"Trạng thái", "State"}, false},
                     {{"Mở lúc", "Opened"}, false}};
    std::size_t attacks = 0;
    for (const auto& item : hub_.desk().cases()) {
        const auto device = joinedName(item.name, item.address);
        const ReportText state{SocDesk::statusText(item.status, true),
                               SocDesk::statusText(item.status, false)};
        const ReportText verdict{SocDesk::verdictText(item.verdict, true),
                                 SocDesk::verdictText(item.verdict, false)};
        table.rows.push_back({item.id,
                              device,
                              {item.titleVi(), item.titleEn()},
                              level(item.severity),
                              verdict,
                              state,
                              times(item.opened)});
        if (!item.open())
            continue;
        attacks += item.verdict == CaseVerdict::Attack ? 1U : 0U;
        out.findings.push_back(finding(item));
    }
    out.lead = {str(out.findings.size()) + " vụ đang mở, " + str(attacks) +
                    " vụ nhiều khả năng là tấn công thật.",
                str(out.findings.size()) + " open cases, " + str(attacks) +
                    " of them most likely real attacks."};
    if (!table.rows.empty())
        out.tables.push_back(table);
    out.data = std::move(table);
    return out;
}
ReportSection ReportBuilder::weaknesses() const {
    ReportSection out;
    std::set<std::string> hosts;
    std::uint64_t latest = 0;
    for (const auto& item : weaknesses_.findings) {
        hosts.insert(item.address.empty() ? item.host : item.address);
        latest = std::max(latest, item.seen);
        if (item.severity == Severity::Info)
            continue; // what a scanner only notes is no weakness
        ReportFinding finding;
        finding.level = item.severity;
        finding.device = joinedName(item.host, item.address).en +
                         (item.ports.empty() ? "" : ", TCP " + joined(item.ports));
        finding.title = item.name;
        finding.action = item.solution.empty()
                             ? ReportText("Cập nhật hoặc tắt dịch vụ này, rồi quét lại để xác nhận",
                                          "Update or turn off this service, then scan again to "
                                          "confirm")
                             : ReportText(advice(item.solution));
        ReportText what{item.cves.empty() ? "Máy quét báo lỗ hổng này" : joined(item.cves),
                        item.cves.empty() ? "Reported by the scanner" : joined(item.cves)};
        if (item.knownExploited) {
            what.vi += ", đang bị khai thác ngoài thực tế (CISA KEV)";
            what.en += ", exploited in the wild (CISA KEV)";
        }
        finding.points.push_back({what, item.proof()});
        out.findings.push_back(std::move(finding));
    }
    ReportTable table;
    table.title = {"Cổng đang mở", "Open ports"};
    table.columns = {{{"Thiết bị", "Device"}, false},
                     {{"Cổng", "Port"}, true},
                     {{"Dịch vụ trả lời", "Service that answered"}, false},
                     {{"Đánh giá", "Assessment"}, false},
                     {{"Nguồn", "Source"}, false},
                     {{"Thấy lúc", "Seen"}, false}};
    std::size_t risky = 0;
    for (const auto& item : weaknesses_.services) {
        hosts.insert(item.address.empty() ? item.host : item.address);
        latest = std::max(latest, item.seen);
        const auto& port = ToolAdvisor::adviceFor(item.port);
        risky += port.risky ? 1U : 0U;
        table.rows.push_back(
            {joinedName(item.host, item.address), std::to_string(item.port),
             item.evidence.empty() ? "-" : Proof::clean(item.evidence, 120),
             port.risky ? ReportText("rủi ro: " + port.reasonVi, "risky: " + port.reasonEn)
                        : ReportText("-"),
             item.proof().source, times(item.seen)});
    }
    out.known = !hosts.empty();
    const auto serious = count(out.findings, Severity::High);
    out.lead = out.known ? ReportText(str(out.findings.size()) + " lỗ hổng, " + str(serious) +
                                          " mức Cao trở lên, và " + str(risky) +
                                          " cổng rủi ro trên " + str(hosts.size()) + " thiết bị." +
                                          (latest ? " Quét lần cuối " + times(latest) + "." : ""),
                                      str(out.findings.size()) + " weaknesses, " + str(serious) +
                                          " High or above, and " + str(risky) + " risky ports on " +
                                          str(hosts.size()) + " devices." +
                                          (latest ? " Last scan " + times(latest) + "." : ""))
                         : ReportText("Chưa quét lần nào, nên chưa biết có lỗ hổng hay không.",
                                      "Nothing was scanned yet, so weaknesses are not known.");
    if (!weaknesses_.complete)
        out.notes.push_back({"OASM còn kết quả chưa đọc hết.", "OASM holds more than was read."});
    if (out.known)
        out.notes.push_back({"Chỉ nói về máy và cổng đã quét. Máy quét có thể báo sai; hãy kiểm "
                             "tra lại trước khi sửa hệ thống quan trọng.",
                             "Covers only what was scanned. Scanners can be wrong; check again "
                             "before changing an important system."});
    if (!table.rows.empty())
        out.tables.push_back(std::move(table));
    return out;
}
ReportSection ReportBuilder::zeroTrust() {
    ReportSection out;
    const ToolAdvisor advisor;
    auto context = advisorContext(snapshot_.getRecentProbes(), snapshot_.getAlerts());
    context.authorised = ScanScope::checker(controller_.getDataDir());
    const auto result =
        ZeroTrust(advisor, std::move(context), ThisComputer::look(), weaknesses_).assess();
    std::size_t guesses = 0;
    for (const auto& item : result.findings) {
        guesses += item.proof.guess ? 1U : 0U;
        ReportFinding finding;
        finding.level = item.severity;
        finding.device = item.subject;
        finding.title = {item.reasonVi, item.reasonEn};
        finding.action = {item.fixVi, item.fixEn};
        finding.points.push_back({{"Nguyên tắc: " + principleName(item.principle, true),
                                   "Principle: " + principleName(item.principle, false)},
                                  item.proof});
        out.findings.push_back(std::move(finding));
    }
    out.known = result.ports > 0;
    if (!out.known) {
        out.lead = {"Chưa thấy cổng mở nào để đánh giá. Hãy quét trong phạm vi được phép trước.",
                    "No open port was seen, so there is nothing to assess. Scan the authorised "
                    "scope first."};
        return out;
    }
    score_ = result.score;
    out.lead = {"Đạt " + std::to_string(result.score) + "/100 điểm, dựa trên " + str(result.ports) +
                    " cổng mở của " + str(result.hosts) + " thiết bị.",
                "A score of " + std::to_string(result.score) + "/100, from " + str(result.ports) +
                    " open ports of " + str(result.hosts) + " devices."};
    ReportTable paths;
    paths.title = {"Kẻ tấn công có thể đi tiếp thế nào", "How an attacker could move on"};
    paths.columns = {{{"Đường đi", "Path"}, false}};
    for (std::size_t i = 0; i < std::min(result.pathsVi.size(), result.pathsEn.size()); ++i)
        paths.rows.push_back({{result.pathsVi[i], result.pathsEn[i]}});
    if (!paths.rows.empty())
        out.tables.push_back(std::move(paths));
    if (guesses)
        out.notes.push_back(
            {str(guesses) + "/" + str(result.findings.size()) +
                 " điểm yếu suy ra từ số cổng hoặc địa chỉ, chưa đăng nhập thử.",
             str(guesses) + " of " + str(result.findings.size()) +
                 " weak points follow from a port number or an address and were not tested."});
    return out;
}
ReportSection ReportBuilder::ransom() const {
    ReportSection out;
    std::vector<RansomHost> hosts;
    std::map<std::string, RansomPlan::Case> plans;
    try {
        hosts = RansomStore(controller_.getDataDir()).hosts();
        plans = RansomPlan(controller_.getDataDir()).cases();
    } catch (const std::exception& e) { // a damaged file must not look like a clean network
        out.known = false;
        out.lead = {std::string("Không đọc được kết quả truy vết: ") + e.what(),
                    std::string("The result of the trace cannot be read: ") + e.what()};
        return out;
    }
    ReportTable table;
    table.title = {"Mọi máy đã thử", "All computers that were tried"};
    table.columns = {{{"Máy", "Computer"}, false},
                     {{"Kết quả", "Result"}, false},
                     {{"Chi tiết", "Details"}, false},
                     {{"Dấu vết sớm nhất", "Earliest trace"}, false},
                     {{"Kiểm tra lúc", "Checked at"}, false}};
    std::size_t hit = 0, suspect = 0, unchecked = 0;
    for (const auto& host : hosts) {
        const ReportText name = host.name.empty() ? ReportText(nameOf(host.address))
                                                  : joinedName(host.name, host.address);
        static constexpr const char* names[][2] = {{"CHƯA KIỂM TRA ĐƯỢC", "NOT CHECKED"},
                                                   {"không thấy dấu hiệu", "no sign seen"},
                                                   {"nghi ngờ", "suspect"},
                                                   {"có dấu vết", "traces found"}};
        const auto& verdict = names[static_cast<std::size_t>(host.verdict)];
        hit += host.verdict == RansomVerdict::Hit ? 1U : 0U;
        suspect += host.verdict == RansomVerdict::Suspect ? 1U : 0U;
        unchecked += host.verdict == RansomVerdict::Unchecked ? 1U : 0U;
        table.rows.push_back({name,
                              {verdict[0], verdict[1]},
                              {host.summary(true), host.summary(false)},
                              times(host.first),
                              times(host.checked)});
        if (!host.marked())
            continue;
        ReportFinding finding;
        finding.device = name.en;
        finding.level = host.verdict == RansomVerdict::Hit ? Severity::Critical : Severity::High;
        finding.title = host.verdict == RansomVerdict::Hit
                            ? ReportText("Có dấu vết ransomware", "Traces of ransomware")
                            : ReportText("Nghi có ransomware", "Ransomware is suspected");
        if (!host.family.empty()) {
            finding.title.vi += ": " + host.family;
            finding.title.en += ": " + host.family;
        }
        finding.action = {kIsolate, kIsolateEn};
        if (host.finds.size() != 1) // otherwise it repeats the only sign
            finding.points.push_back({{host.summary(true), host.summary(false)}});
        for (std::size_t i = 0; i < std::min<std::size_t>(host.finds.size(), 10); ++i) {
            const auto& find = host.finds[i];
            finding.points.push_back(
                {{find.vi, find.en},
                 {host.byUser() ? "Eye Horus" : "Eye Horus --ransom",
                  find.time ? find.time : host.checked, find.where, !find.sure}});
        }
        const auto plan = plans.find(host.address);
        const auto& steps = RansomPlan::steps();
        const auto done = plan == plans.end() ? 0 : plan->second.done.size();
        ReportText progress{
            "Quy trình ứng cứu: xong " + str(done) + "/" + str(steps.size()) + " bước",
            "Response: " + str(done) + " of " + str(steps.size()) + " steps are done"};
        if (plan == plans.end() || !RansomPlan::collected(plan->second)) {
            progress.vi += ", CHƯA thu đủ chứng cứ";
            progress.en += ", the evidence is NOT complete";
        }
        finding.points.push_back({progress});
        out.findings.push_back(std::move(finding));
    }
    for (const auto& plan : plans) {
        ReportTable steps;
        steps.title = {"Nhật ký ứng cứu: " + nameOf(plan.first),
                       "Response log: " + nameOf(plan.first)};
        steps.columns = {{{"Giai đoạn", "Phase"}, false},
                         {{"Bước", "Step"}, false},
                         {{"Người làm", "Person"}, false},
                         {{"Lúc", "At"}, false},
                         {{"Ghi chú", "Note"}, false}};
        for (const auto& step : RansomPlan::steps()) {
            const auto done = plan.second.done.find(step.id);
            const bool has = done != plan.second.done.end();
            steps.rows.push_back(
                {{RansomPlan::phaseName(step.phase, true),
                  RansomPlan::phaseName(step.phase, false)},
                 {step.vi, step.en},
                 has ? ReportText(done->second.person) : ReportText("chưa làm", "not done"),
                 has ? times(done->second.time) : "",
                 has ? Proof::clean(done->second.note) : ""});
        }
        out.tables.push_back(std::move(steps));
    }
    out.known = !hosts.empty();
    out.lead =
        out.known
            ? ReportText(str(hit) + " máy có dấu vết ransomware, " + str(suspect) +
                             " máy nghi ngờ, " + str(unchecked) +
                             " máy chưa kiểm tra được, trong " + str(hosts.size()) + " máy đã thử.",
                         str(hit) + " computers with traces of ransomware, " + str(suspect) +
                             " suspected, " + str(unchecked) + " could not be checked, of " +
                             str(hosts.size()) + " that were tried.")
            : ReportText("Chưa truy vết ransomware lần nào, nên chưa kết luận được.",
                         "No trace for ransomware was made yet, so nothing can be "
                         "concluded.");
    if (out.known)
        out.notes.push_back(
            {"\"Không thấy dấu hiệu\" chỉ nói về tên file ở các thư mục chia sẻ đọc được. Không có "
             "nghĩa là máy sạch.",
             "\"No sign seen\" speaks only for file names on the shares that could be read. It "
             "does not mean that the computer is clean."});
    if (!table.rows.empty())
        out.tables.insert(out.tables.begin(), table);
    out.data = std::move(table);
    return out;
}

// --- One device or case: the dossiers that exist already ---

ReportSection ReportBuilder::incident(const std::string& address) const {
    ReportSection out;
    out.id = "incident";
    const ToolAdvisor advisor;
    auto context = advisorContext(snapshot_.getRecentProbes(), snapshot_.getAlerts());
    context.authorised = ScanScope::checker(controller_.getDataDir());
    context.signs = hub_.signs(weaknesses_);
    const auto item = Investigation(advisor, std::move(context), ThisComputer::look(), weaknesses_)
                          .trace(address);
    out.title = {"Hồ sơ sự cố", "Incident"};
    ReportFinding finding;
    finding.level = item.severity;
    finding.device = nameOf(address);
    for (std::size_t i = 0; i < std::min(item.reasonsVi.size(), item.reasonsEn.size()); ++i)
        finding.points.push_back({{item.reasonsVi[i], item.reasonsEn[i]},
                                  i < item.proofs.size() ? item.proofs[i] : Proof()});
    // Asked about a device without any sign, the trace gives one reason that has no evidence.
    out.known = finding.points.size() > 1 ||
                (finding.points.size() == 1 && !finding.points[0].proof.source.empty());
    if (out.known) {
        finding.title = finding.points[0].text;
        finding.points[0].text = {};
        if (!item.steps.empty())
            finding.action = {item.steps[0].textVi, item.steps[0].textEn};
        out.lead = {finding.device + ": " + finding.title.vi + ".",
                    finding.device + ": " + finding.title.en + "."};
        out.findings.push_back(std::move(finding));
    } else {
        out.lead = {"Eye Horus chưa thấy gì ở máy này. Điều đó không có nghĩa là máy sạch.",
                    "Eye Horus has seen nothing on this device. That does not mean it is clean."};
    }
    // From "What to do" on: what is above it is the summary and evidence just shown.
    const IncidentReport dossier(item);
    out.document = {from(dossier.markdown(true), "## Việc cần làm"),
                    from(dossier.markdown(false), "## What to do")};
    return out;
}
ReportSection ReportBuilder::oneCase(const std::string& id) const {
    const auto item = hub_.desk().find(id);
    ReportSection out;
    out.id = "case";
    out.title = {"Vụ việc", "Case"};
    out.lead = {joinedName(item.name, item.address).vi + ": " + item.titleVi() +
                    ". Nhận định: " + SocDesk::verdictText(item.verdict, true) + " (" +
                    std::to_string(item.confidence) + "/100), " +
                    SocDesk::statusText(item.status, true) + ".",
                joinedName(item.name, item.address).en + ": " + item.titleEn() +
                    ". Verdict: " + SocDesk::verdictText(item.verdict, false) + " (" +
                    std::to_string(item.confidence) + "/100), " +
                    SocDesk::statusText(item.status, false) + "."};
    out.findings.push_back(finding(item));
    // The evidence is in the finding; alerts, techniques, opinion and history follow.
    out.document = {from(SocDesk::report(item, true), "## Cảnh báo"),
                    from(SocDesk::report(item, false), "## Alerts")};
    return out;
}

// --- Sources ---

std::vector<ReportTable> ReportBuilder::appendix(const std::string& module) const {
    const bool whole =
        module == "all" || module == "incident" || module == "case" || module == "hub";
    const auto about = [&](std::initializer_list<const char*> names) {
        return whole || std::any_of(names.begin(), names.end(),
                                    [&](const char* name) { return module == name; });
    };
    ReportTable sources;
    sources.title = {"Nguồn dữ liệu", "Sources"};
    sources.columns = {{{"Nguồn", "Source"}, false},
                       {{"Số bản ghi", "Records"}, true},
                       {{"Mới nhất", "Latest"}, false}};
    const auto add = [&](const ReportText& name, std::size_t records, std::uint64_t latest) {
        sources.rows.push_back(
            {name, str(records),
             records ? ReportText(times(latest)) : ReportText("chưa có", "none")});
    };
    if (about({"devices", "alerts"})) {
        const auto& probes = snapshot_.getRecentProbes();
        std::uint64_t latest = 0;
        for (const auto& probe : probes)
            latest = std::max(latest, Proof::seconds(probe.getTimestamp()));
        add({"Lần kiểm tra thiết bị (ping, cổng TCP)", "Device checks (ping, TCP ports)"},
            probes.size(), latest);
    }
    if (about({"assess", "zerotrust"})) {
        std::uint64_t local = 0, server = 0;
        std::size_t here = 0, there = 0;
        const auto take = [&](const auto& items) {
            for (const auto& item : items)
                if (item.server) {
                    ++there;
                    server = std::max(server, item.seen);
                } else {
                    ++here;
                    local = std::max(local, item.seen);
                }
        };
        take(weaknesses_.findings);
        take(weaknesses_.services);
        add({"Quét nội bộ (nmap, naabu, nuclei)", "Local scan (nmap, naabu, nuclei)"}, here, local);
        if (there)
            add("OASM", there, server);
    }
    if (about({"siem", "soc"})) {
        const auto open = hub_.siem().open(now_);
        std::uint64_t latest = 0;
        for (const auto& item : open)
            latest = std::max(latest, item.last);
        add({"Cảnh báo từ nhật ký bảo mật", "Alerts from the security log"}, open.size(), latest);
    }
    if (about({"ransom"})) {
        std::size_t hosts = 0;
        std::uint64_t latest = 0;
        try {
            for (const auto& host : RansomStore(controller_.getDataDir()).hosts()) {
                ++hosts;
                latest = std::max(latest, host.checked);
            }
        } catch (const std::exception&) {
            hosts = 0; // the section says so
        }
        add({"Máy đã truy vết ransomware", "Computers traced for ransomware"}, hosts, latest);
    }
    if (about({"map"})) {
        const auto links = TopologyStore(controller_.getDataDir()).load();
        std::uint64_t latest = 0;
        for (const auto& link : links)
            latest = std::max(latest, link.observedAt);
        add({"Dây nối (LLDP, CDP, SNMP)", "Cables (LLDP, CDP, SNMP)"}, links.size(), latest);
    }
    if (module == "all" || module == "traffic") {
        std::size_t minutes = 0;
        std::uint64_t latest = 0;
        for (const auto& card : traffic_.interfaces())
            for (const auto& point :
                 traffic_.series(card.total.name, std::uint64_t{days_} * 86400, 100000)) {
                ++minutes;
                latest = std::max(latest, point.unixMs / 1000);
            }
        add({"Lưu lượng từng phút của các card", "Traffic of the cards, minute by minute"}, minutes,
            latest);
    }
    if (module == "all" || module == "capture")
        add({"Gói tin của lượt bắt gần nhất", "Packets of the newest capture"}, captured_.frames,
            captured_.startedMs / 1000);
    if (module == "all" || module == "audit") {
        const auto entries = AuditLog(controller_.getDataDir()).entries();
        add({"Nhật ký kiểm toán", "Audit log"}, entries.size(),
            entries.empty() ? 0 : Proof::seconds(entries.back().time));
    }
    if (module == "wifi")
        add({"Mạng Wi-Fi hệ điều hành đã quét", "Wi-Fi networks scanned by the system"},
            WifiTelemetry::scan(false).networks.size(), now_);
    if (whole)
        for (const auto& reading : hub_.readings())
            add(SocDesk::sourceName(reading.system), reading.hosts.size() + reading.problems.size(),
                reading.readAt);
    std::vector<ReportTable> out;
    if (!sources.rows.empty())
        out.push_back(std::move(sources));
    if (about({"assess", "zerotrust"})) {
        ReportTable scope;
        scope.title = {"Phạm vi được phép quét", "Authorised scope"};
        scope.columns = {{{"Mục tiêu", "Target"}, false},
                         {{"Ai cho phép", "Permission"}, false},
                         {{"Người khai báo", "Declared by"}, false},
                         {{"Lúc", "At"}, false}};
        const auto declared = ScanScope::load(controller_.getDataDir());
        for (const auto& entry : declared.entries())
            scope.rows.push_back({entry.target, Proof::clean(entry.note), Proof::clean(entry.by),
                                  times(entry.added)});
        if (!scope.rows.empty())
            out.push_back(std::move(scope));
    }
    return out;
}
} // namespace eyehorus
