// Reports of what was recorded: the newest packet capture, and who scanned what.
#include "eye_horus/AuditLog.h"
#include "eye_horus/ReportBuilder.h"
#include "eye_horus/ScanScope.h"

#include <algorithm>
#include <filesystem>
#include <map>

namespace eyehorus {
namespace {
std::string str(std::uint64_t value) {
    return std::to_string(value);
}
// Services that send passwords in the clear, by the end of a conversation name.
const std::vector<std::pair<std::string, std::string>>& openServices() {
    static const std::vector<std::pair<std::string, std::string>> all{
        {" TCP 21", "FTP"}, {" TCP 23", "Telnet"}, {" TCP 110", "POP3"}, {" TCP 143", "IMAP"}};
    return all;
}
bool endsWith(const std::string& text, const std::string& end) {
    return text.size() >= end.size() &&
           text.compare(text.size() - end.size(), end.size(), end) == 0;
}
} // namespace

ReportSection ReportBuilder::capture() {
    if (!captured_.frames || captured_.request.discovery) {
        captured_ = {};
        const auto& folder = controller_.getDataDir();
        if (const auto file = CaptureJob::newestFile(folder); !file.empty())
            captured_ =
                CaptureJob::read((std::filesystem::path(folder) / "captures" / file).string());
    }
    const auto& r = captured_;
    ReportSection out;
    out.known = r.frames != 0;
    if (!out.known) {
        out.lead = {"Chưa có lượt bắt gói nào để báo cáo. Bắt ở trang Bắt gói, hoặc lưu file PCAP.",
                    "There is no capture to report. Make one on the Packets page, or save a PCAP "
                    "file."};
        return out;
    }
    const auto at = r.startedMs / 1000;
    const auto source = r.file.empty() ? "Eye Horus, " + r.request.interfaceName : r.file;
    out.lead = {"Lượt bắt lúc " + Report::clock(at) + ": " + str(r.frames) + " gói, " +
                    Report::size(static_cast<double>(r.bytes)) + ".",
                "Capture of " + Report::clock(at) + ": " + str(r.frames) + " packets, " +
                    Report::size(static_cast<double>(r.bytes)) + "."};
    const auto busiest = CaptureJob::top(r.hosts);
    if (!busiest.empty()) {
        const auto amount = Report::size(static_cast<double>(busiest[0].second.bytes));
        out.lead.vi += " Dùng nhiều nhất: " + nameOf(busiest[0].first) + ", " + amount + ".";
        out.lead.en += " Busiest: " + nameOf(busiest[0].first) + ", " + amount + ".";
    }
    for (const auto& service : openServices()) {
        ReportFinding finding;
        for (const auto& talk : r.conversations)
            if (endsWith(talk.first, service.first) && finding.points.size() < 5)
                finding.points.push_back(
                    {{str(talk.second.frames) + " gói", str(talk.second.frames) + " packets"},
                     {source, at, talk.first, true}});
        if (finding.points.empty())
            continue;
        finding.title = {service.second + " không mã hóa: mật khẩu đọc được trên đường truyền",
                         service.second + " without encryption: passwords can be read on the way"};
        finding.action = {"Đổi sang bản có mã hóa (SSH, SFTP, IMAPS), rồi tắt dịch vụ này",
                          "Change to an encrypted one (SSH, SFTP, IMAPS), then turn this off"};
        out.findings.push_back(std::move(finding));
    }

    static const ReportText kinds[] = {{"TCP"}, {"UDP"},  {"ICMP"},
                                       {"ARP"}, {"IPv6"}, {"Khác", "Other"}};
    ReportChart chart;
    chart.title = {"Lưu lượng mỗi giây", "Traffic per second"};
    chart.curves = {{{"Tổng", "Total"}, {}}};
    for (const auto& second : r.perSecond) {
        std::uint64_t sum = 0;
        for (const auto bytes : second.second)
            sum += bytes;
        chart.times.push_back(second.first * 1000);
        chart.curves[0].values.push_back(static_cast<double>(sum));
    }
    out.charts.push_back(std::move(chart));

    const auto volumes = [](const ReportText& title, const ReportText& first) {
        ReportTable table;
        table.title = title;
        table.columns = {
            {first, false}, {{"Số gói", "Packets"}, true}, {{"Dung lượng", "Volume"}, true}};
        return table;
    };
    const auto row = [](const ReportText& name, const CaptureJob::Volume& volume) {
        return std::vector<ReportText>{name, str(volume.frames),
                                       Report::size(static_cast<double>(volume.bytes))};
    };
    ReportTable facts;
    facts.title = {"Số liệu của lượt bắt", "Figures of the capture"};
    facts.columns = {{{"Mục", "Item"}, false}, {{"Giá trị", "Value"}, true}};
    facts.rows = {{{"Thời gian bắt", "Duration"},
                   {str(r.request.seconds) + " giây", str(r.request.seconds) + " s"}},
                  {{"Kết nối mới (SYN)", "New connections (SYN)"}, str(r.syns)},
                  {{"Kết nối bị ngắt (RST)", "Resets (RST)"}, str(r.resets)},
                  {{"Gói hỏng", "Damaged packets"}, str(r.malformed)},
                  {{"Gói bỏ sót", "Packets missed"},
                   r.dropped < 0 ? ReportText("không rõ", "not known")
                                 : ReportText(std::to_string(r.dropped))}};
    out.tables.push_back(std::move(facts));
    auto protocols = volumes({"Giao thức", "Protocols"}, {"Giao thức", "Protocol"});
    for (std::size_t i = 0; i < CaptureJob::kGroups; ++i)
        if (r.groups[i].frames)
            protocols.rows.push_back(row(kinds[i], r.groups[i]));
    out.tables.push_back(std::move(protocols));
    auto hosts = volumes({"Máy dùng nhiều nhất", "Busiest addresses"}, {"Máy", "Device"});
    for (const auto& host : busiest)
        hosts.rows.push_back(row(nameOf(host.first), host.second));
    out.tables.push_back(std::move(hosts));
    auto talks = volumes({"Cặp máy trao đổi nhiều nhất", "Busiest conversations"},
                         {"Giữa hai máy", "Between"});
    for (const auto& talk : CaptureJob::top(r.conversations))
        talks.rows.push_back(row(talk.first, talk.second));
    out.tables.push_back(std::move(talks));

    out.data.columns = {{{"Giữa hai máy", "Between"}, false},
                        {{"Số gói", "Packets"}, true},
                        {{"Byte", "Bytes"}, true}};
    for (const auto& talk : r.conversations)
        out.data.rows.push_back({talk.first, str(talk.second.frames), str(talk.second.bytes)});
    out.notes.push_back({"Chỉ là những gói card này thấy trong lượt bắt, không phải cả mạng. Eye "
                         "Horus chỉ đọc phần đầu gói, không đọc nội dung.",
                         "Only the packets this card saw in that time, not the whole network. Eye "
                         "Horus reads packet headers, not their contents."});
    if (!r.error.empty())
        out.notes.push_back({"Lượt bắt không trọn vẹn: " + Proof::clean(r.error),
                             "The capture is not complete: " + Proof::clean(r.error)});
    return out;
}

ReportSection ReportBuilder::audit() const {
    ReportSection out;
    const AuditLog log(controller_.getDataDir());
    const auto check = log.check();
    const auto entries = log.entries();
    const auto scope = ScanScope::load(controller_.getDataDir());
    const auto from = now_ - std::uint64_t{days_} * 86400;
    if (!check.intact) {
        ReportFinding finding;
        finding.level = Severity::High;
        finding.title = {"Nhật ký kiểm toán đã bị thay đổi", "The audit log was changed"};
        finding.action = {
            "Giữ nguyên file audit.jsonl, rồi so với dấu niêm đã chép ra nơi khác",
            "Keep audit.jsonl as it is, then compare it with the seal kept elsewhere"};
        finding.points.push_back(
            {{check.problemVi, check.problemEn}, {"audit.jsonl", now_, "", false}});
        out.findings.push_back(std::move(finding));
    }
    if (scope.damaged()) {
        ReportFinding finding;
        finding.level = Severity::High;
        finding.title = {"Không đọc được phạm vi quét", "The scope cannot be read"};
        finding.action = {"Khai báo lại phạm vi; đến lúc đó mọi lượt quét bị chặn",
                          "Declare the scope again; every scan is blocked until then"};
        finding.points.push_back({{}, {"scope.json", now_, "", false}});
        out.findings.push_back(std::move(finding));
    }

    ReportTable table;
    table.title = {"Ai làm gì, trong " + period().vi, "Who did what, " + period().en};
    table.columns = {{{"Lúc", "When"}, false},       {{"Ai", "Who"}, false},
                     {{"Việc", "Action"}, false},    {{"Mục tiêu", "Target"}, false},
                     {{"Kết quả", "Result"}, false}, {{"Chi tiết", "Detail"}, false}};
    class Blocked {
    public:
        std::size_t times = 0;
        AuditEntry last;
    };
    std::map<std::pair<std::string, std::string>, Blocked> blocked;
    std::size_t refused = 0;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        const auto at = Proof::seconds(it->time);
        if (at < from)
            continue;
        const auto who = Proof::clean(it->user + "@" + it->host, 120);
        table.rows.push_back({Report::clock(at), who,
                              ReportText(AuditLog::actionName(it->action, true),
                                         AuditLog::actionName(it->action, false)),
                              Proof::clean(it->target),
                              ReportText(AuditLog::resultName(it->result, true),
                                         AuditLog::resultName(it->result, false)),
                              Proof::clean(it->detail)});
        if (it->result != "blocked")
            continue;
        ++refused;
        auto& one = blocked[{it->action, it->target}];
        if (one.times++ == 0)
            one.last = *it;
    }
    for (const auto& one : blocked) {
        const auto& last = one.second.last;
        ReportFinding finding;
        finding.device = Proof::clean(last.target);
        finding.title = {"Bị chặn: " + AuditLog::actionName(last.action, true),
                         "Blocked: " + AuditLog::actionName(last.action, false)};
        finding.action = {"Nếu được phép quét, khai báo mục tiêu vào phạm vi; nếu không, hỏi người "
                          "đã chạy",
                          "If it may be scanned, declare the target in the scope; if not, ask who "
                          "ran it"};
        finding.points.push_back(
            {{str(one.second.times) + " lần", str(one.second.times) + " times"},
             {"audit.jsonl", Proof::seconds(last.time),
              "#" + str(last.serial) + " " + last.user + "@" + last.host +
                  (last.detail.empty() ? "" : ": " + last.detail),
              false}});
        out.findings.push_back(std::move(finding));
    }

    out.known = !entries.empty() || !scope.entries().empty() || !out.findings.empty();
    if (out.known)
        out.lead = {
            str(scope.entries().size()) + " mục tiêu được phép quét; " + str(table.rows.size()) +
                " việc trong " + period().vi + ", " + str(refused) + " bị chặn. " +
                (check.intact ? "Nhật ký nguyên vẹn." : "Nhật ký đã bị thay đổi."),
            str(scope.entries().size()) + " targets may be scanned; " + str(table.rows.size()) +
                " actions in " + period().en + ", " + str(refused) + " blocked. " +
                (check.intact ? "The log is intact." : "The log was changed.")};
    else
        out.lead = {"Chưa khai báo phạm vi và chưa có dòng nhật ký nào.",
                    "No scope is declared and the log has no entries."};

    ReportTable allowed;
    allowed.title = {"Phạm vi được phép quét", "Authorised scope"};
    allowed.columns = {{{"Mục tiêu", "Target"}, false},
                       {{"Ai cho phép", "Permission"}, false},
                       {{"Người khai báo", "Declared by"}, false},
                       {{"Lúc", "At"}, false}};
    for (const auto& entry : scope.entries())
        allowed.rows.push_back({entry.target,
                                entry.note.empty() ? ReportText("không ghi", "not written")
                                                   : ReportText(Proof::clean(entry.note)),
                                Proof::clean(entry.by),
                                Report::clock(Proof::seconds(entry.added))});
    if (!allowed.rows.empty())
        out.tables.push_back(std::move(allowed));
    out.data = table;
    if (!table.rows.empty())
        out.tables.push_back(std::move(table));
    if (!check.seal.empty())
        out.notes.push_back({"Dấu niêm của dòng mới nhất: " + check.seal,
                             "Seal of the newest entry: " + check.seal});
    return out;
}
} // namespace eyehorus
