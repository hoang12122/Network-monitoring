// Exported reports: what they say, that text from the network stays text, and every format.
#include "JsonReader.h"
#include "PcapWriter.h"
#include "SimulationMonitor.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/ReportBuilder.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/WebConsole.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>

using namespace eyehorus;
namespace {
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}
bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
class Folder {
public:
    Folder()
        : path_(std::filesystem::temp_directory_path() /
                ("eye-horus-report-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directory(path_);
    }
    ~Folder() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    std::string text() const {
        return path_.string();
    }

private:
    std::filesystem::path path_;
};
std::vector<netops::InterfaceCounters> noCards() {
    return {};
}
class Desk { // a program without any real network access
public:
    Desk()
        : controller(std::make_unique<SimulationMonitor>(), std::make_unique<SimulationMonitor>(),
                     folder.text()),
          hub(controller), traffic(folder.text(), noCards) {
        controller.loadInitialData();
    }
    void scanned() const {
        OasmResult result;
        OasmFinding finding;
        finding.name = "Old web server <script>alert(1)</script>";
        finding.address = "192.168.7.20";
        finding.ports = {80};
        finding.cves = {"CVE-2021-41773"};
        finding.solution = "Update it";
        finding.scanner = "nuclei";
        finding.severity = Severity::Critical;
        finding.evidence = "http://192.168.7.20/ [CVE-2021-41773]";
        finding.seen = 1798800000;
        result.findings.push_back(finding);
        OasmService service;
        service.address = "192.168.7.20";
        service.port = 23;
        service.scanner = "nmap";
        service.seen = 1798800000;
        result.services.push_back(service);
        LocalAsm::save(LocalAsm::defaultPath(folder.text()), "192.168.7.0/24", result);
    }
    Report build(const std::string& module, const std::string& target = {}) {
        ReportOrder order;
        order.module = module;
        order.target = target;
        order.organisation = "ACME & <b>Sons</b>";
        order.person = "Dana";
        return ReportBuilder(controller, hub, traffic).build(order);
    }
    Folder folder;
    AppController controller;
    MonitorHub hub;
    TrafficRecorder traffic;
};
void page() {
    require(Report::escape("<a href=\"x\">'&\x01") == "&lt;a href=&quot;x&quot;&gt;&#39;&amp;",
            "escape");
    const auto html = Report::markdown("# T <i>\n\n- one `a<b`\n  - two **bold**\n- three\n\n"
                                       "1. first\n\n> said\n_end_\n");
    require(has(html, "<h3>T &lt;i&gt;</h3>"), "heading");
    require(has(html, "<ul><li>one <code>a&lt;b</code><ul><li>two <b>bold</b></li></ul>"
                      "</li><li>three</li></ul>"),
            "lists: " + html);
    require(has(html, "<ol><li>first</li></ol><blockquote>said</blockquote><p><em>end</em></p>"),
            "numbers, quotes: " + html);
    require(Report::rate(125000) == "1.00 Mb/s" && Report::size(1536) == "1.50 KB", "units");

    Desk desk;
    desk.scanned();
    const auto report = desk.build("assess");
    for (const bool vi : {true, false}) {
        const auto text = report.html(vi);
        require(!has(text, "<script") && !has(text, "<b>Sons"), "text from outside is escaped");
        require(has(text, "ACME &amp; &lt;b&gt;Sons&lt;/b&gt;") && has(text, "Dana"), "cover");
        require(has(text, "CVE-2021-41773") && has(text, "nuclei") &&
                    has(text, "<code>http://192.168.7.20/ [CVE-2021-41773]</code>"),
                "evidence");
        require(has(text, vi ? "Dẫn chứng E1" : "Evidence E1"), "numbered evidence");
    }
    require(has(desk.build("zerotrust").html(true), "Kết luận là suy đoán"), "guesses are marked");
}
void formats() {
    Desk desk;
    desk.scanned();
    const auto report = desk.build("all");
    require(report.sections.size() == ReportBuilder::modules().size(), "every feature");
    require(!report.first.empty() && report.first[0].device == "192.168.7.20", "first thing to do");
    require(has(report.summary.vi, "192.168.7.20"), "summary: " + report.summary.vi);
    const auto parsed = netops::JsonValue::parse(report.json(), "report");
    require(parsed.string("format") == "eye-horus-report" &&
                parsed.field("sections")->items.size() == report.sections.size(),
            "json");
    const auto csv = report.csv(true);
    require(csv.rfind("\xEF\xBB\xBF\"Phần\"", 0) == 0 && has(csv, "\"Nghiêm trọng\""), "csv");
    const auto table = desk.build("hub").csv(false);
    require(has(table, "\"name\",\"address\"") && has(table, "192.168.7.20"), "table as csv");
    require(report.fileName("pdf").rfind("eye-horus-all-", 0) == 0, "file name");

    Report risky;
    risky.sections.emplace_back();
    risky.sections[0].data.columns = {{"a", false}};
    risky.sections[0].data.rows = {{"=1+1\"x"}};
    require(has(risky.csv(false), "\"'=1+1\"\"x\""), "no formula for a spreadsheet");
}
// Without data no report may look like good news.
void nothing() {
    Desk desk;
    for (const auto& one : ReportBuilder::modules()) {
        const auto report = desk.build(one.id);
        require(!report.summary.vi.empty() && !report.summary.en.empty(), one.id);
        require(has(report.html(true), "</html>") && !report.csv(true).empty(), one.id);
        netops::JsonValue::parse(report.json(), one.id);
    }
    for (const char* id : {"ransom", "siem", "assess", "zerotrust"})
        require(!desk.build(id).sections[0].known, std::string(id) + " has no data");
    require(has(desk.build("ransom").summary.vi, "chưa kết luận được"), "ransom");
    require(has(desk.build("all").summary.vi, "Chưa có dữ liệu để kết luận về"), "all");
    require(has(desk.build("incident", "192.168.7.99").summary.vi, "không có nghĩa là máy sạch"),
            "incident");
    for (const auto& wrong : std::vector<std::pair<std::string, std::string>>{
             {"nonsense", ""}, {"incident", "x"}, {"incident", ""}, {"case", "EH-9999"}}) {
        bool refused = false;
        try {
            desk.build(wrong.first, wrong.second);
        } catch (const std::invalid_argument&) {
            refused = true;
        }
        require(refused, wrong.first + " " + wrong.second);
    }
}
void ransom() {
    Desk desk;
    const RansomStore store(desk.folder.text());
    store.mark("192.168.7.40", "note on the screen", 1798800000);
    RansomHost clean;
    clean.address = "192.168.7.41";
    clean.verdict = RansomVerdict::NotSeen;
    clean.files = 12;
    clean.checked = 1798800000;
    store.keep(clean);
    RansomHost closed;
    closed.address = "192.168.7.42";
    closed.problem = "closed";
    store.keep(closed);
    const auto report = desk.build("ransom");
    const auto& section = report.sections[0];
    require(section.findings.size() == 1 && section.findings[0].level == Severity::Critical, "hit");
    require(has(section.findings[0].action.vi, "không tắt nguồn") &&
                has(section.findings[0].action.vi, "chưa đủ chứng cứ thì chưa dọn"),
            "what to do");
    const auto html = report.html(true);
    require(has(html, "CHƯA KIỂM TRA ĐƯỢC") && has(html, "Không có nghĩa là máy sạch"),
            "unchecked is not clean");
    require(has(desk.build("all").first[0].device, "192.168.7.40"), "first of all");
    const auto hub = desk.build("hub");
    require(!has(hub.html(true), "đăng nhập trái phép"), "a mark does not prove a login");
    const auto incident = desk.build("incident", "192.168.7.40");
    require(has(incident.html(false), "What to do"), "the dossier is part of it");
}
void records() {
    Desk desk;
    require(!desk.build("capture").sections[0].known && !desk.build("audit").sections[0].known,
            "no records yet");
    // IPv4 TCP 192.168.7.10:50000 to 192.168.7.20:23.
    std::vector<unsigned char> frame{
        2, 0,  0, 0, 0,  1, 2, 0, 0,   0,   0,    2,  8,    0,    0x45, 0,  0,   40,
        0, 0,  0, 0, 64, 6, 0, 0, 192, 168, 7,    10, 192,  168,  7,    20, 195, 80,
        0, 23, 0, 0, 0,  1, 0, 0, 0,   0,   0x50, 2,  0xff, 0xff, 0,    0,  0,   0};
    const auto folder = std::filesystem::path(desk.folder.text()) / "captures";
    std::filesystem::create_directory(folder);
    {
        netops::PcapWriter writer((folder / "capture-1798800000.pcap").string());
        for (std::uint64_t second = 0; second < 3; ++second)
            require(writer.write(frame.data(), frame.size(), frame.size(), 1,
                                 (1798800000U + second) * 1000000U),
                    "write");
        require(writer.finish(), "finish");
    }
    require(CaptureJob::newestFile(desk.folder.text()) == "capture-1798800000.pcap", "newest");
    const auto captured = desk.build("capture");
    const auto html = captured.html(true);
    require(captured.sections[0].known && has(captured.summary.vi, "3 gói"), captured.summary.vi);
    require(has(html, "Telnet không mã hóa") && has(html, "192.168.7.10 - 192.168.7.20 TCP 23") &&
                has(html, "Kết luận là suy đoán"),
            "a guess from the port, with its evidence");
    require(has(captured.csv(false), "\"192.168.7.10 - 192.168.7.20 TCP 23\",\"3\""), "csv");

    ScanScope::add(desk.folder.text(), "192.168.7.0/24", "my network");
    bool refused = false;
    try {
        ScanScope::authorise(desk.folder.text(), "scan", "10.9.9.9");
    } catch (const OutsideScope&) {
        refused = true;
    }
    require(refused, "outside");
    const auto log = desk.build("audit");
    require(has(log.summary.vi, "1 bị chặn. Nhật ký nguyên vẹn."), log.summary.vi);
    require(log.sections[0].findings.size() == 1 &&
                log.sections[0].findings[0].device == "10.9.9.9" &&
                has(log.html(false), "my network"),
            "blocked attempt and scope");
    std::ofstream(std::filesystem::path(desk.folder.text()) / "audit.jsonl", std::ios::trunc)
        << "{}\n";
    require(has(desk.build("audit").summary.en, "The log was changed."), "tampering shows");
}
void web() {
    Desk desk;
    desk.scanned();
    WebConsole console(desk.controller, desk.traffic, "k");
    console.setPort(9);
    const auto ask = [&](const std::map<std::string, std::string>& values, bool key = true) {
        HttpRequest request;
        request.method = "GET";
        request.path = "/api/report";
        request.headers["host"] = "127.0.0.1:9";
        request.values = values;
        if (key)
            request.values["key"] = "k";
        return console.handle(request);
    };
    const auto header = [](const HttpResponse& response, const std::string& name) {
        for (const auto& one : response.headers)
            if (one.first == name)
                return one.second;
        return std::string();
    };
    require(ask({{"format", "html"}}, false).status == 403, "needs the key");
    const auto page = ask({{"module", "assess"}, {"format", "html"}, {"show", "1"}});
    require(page.status == 200 && has(page.body, "192.168.7.20"), "html");
    require(header(page, "Content-Disposition").rfind("inline", 0) == 0, "shown");
    require(has(header(page, "Content-Security-Policy"), "default-src 'none'"), "no scripts");
    const auto json = ask({{"format", "json"}});
    require(has(header(json, "Content-Disposition"), ".json\""), "saved");
    netops::JsonValue::parse(json.body, "report");
    require(has(ask({{"format", "csv"}, {"lang", "en"}}).body, "\"Part\""), "csv");
    for (const auto& wrong : std::vector<std::map<std::string, std::string>>{
             {{"format", "exe"}}, {{"days", "0"}}, {{"days", "999"}}, {{"module", "../x"}}}) {
        bool refused = false;
        try {
            ask(wrong);
        } catch (const std::invalid_argument&) {
            refused = true;
        }
        require(refused, "wrong values");
    }
    HttpRequest guest;
    guest.method = "GET";
    guest.path = "/api/report";
    require(console.guestView(guest).status == 403, "not for online guests");
    std::size_t logged = 0;
    for (const auto& entry : AuditLog(desk.folder.text()).entries())
        logged += entry.action == "report" ? 1U : 0U;
    require(logged == 3, "exports are on record");
}
} // namespace

int main(int argc, char** argv) {
    const std::string name = argc > 1 ? argv[1] : "";
    try {
        if (name == "page")
            page();
        else if (name == "formats")
            formats();
        else if (name == "nothing")
            nothing();
        else if (name == "ransom")
            ransom();
        else if (name == "records")
            records();
        else if (name == "web")
            web();
        else
            return 2;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
    return 0;
}
