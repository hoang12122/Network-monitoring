#include "HttpCall.h"
#include "JsonReader.h"
#include "SimulationMonitor.h"
#include "eye_horus/Investigation.h"
#include "eye_horus/MonitorHub.h"
#include "eye_horus/OutboundLog.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <set>
#include <stdexcept>
#include <thread>

using namespace eyehorus;
namespace {
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}
bool refused(const std::function<void()>& work) {
    try {
        work();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}
class Folder {
public:
    Folder()
        : path_(std::filesystem::temp_directory_path() /
                ("eye-horus-hub-" +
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
LinkedAsset asset(const AssetGraph& graph, const std::string& id) {
    const auto& all = graph.assets();
    const auto found =
        std::find_if(all.begin(), all.end(), [&](const auto& item) { return item.id == id; });
    require(found != all.end(), "asset " + id + " exists");
    return *found;
}
bool says(const LinkedAsset& item, const std::string& text) {
    return std::any_of(item.reasons.begin(), item.reasons.end(), [&](const auto& reason) {
        return reason.en.find(text) != std::string::npos;
    });
}

void addresses() {
    require(HubClients::serverUrl("http://192.168.1.5/zabbix/") == "http://192.168.1.5/zabbix",
            "path is kept");
    require(HubClients::serverUrl("http://zabbix:8080") == "http://zabbix:8080", "local name");
    require(HubClients::serverUrl("https://mon.example.com") == "https://mon.example.com", "https");
    for (const char* bad : {"http://mon.example.com", "http://8.8.8.8", "ftp://a", "http://a:0",
                            "http://a b", "http://u:p@a", "http://a/../b", "http://a/?q=1", ""})
        require(refused([&] { HubClients::serverUrl(bad); }), std::string("refused: ") + bad);
    require(HubClients::hostOf("10.0.0.1:9100") == "10.0.0.1", "instance");
    require(HubClients::hostOf("https://a.b:1/x") == "a.b", "url");
    require(HubClients::hostOf("[::1]:9100") == "::1", "IPv6");
    require(HubClients::escape("a b&c") == "a%20b%26c", "escape");
    const auto* zabbix = HubClients::find("zabbix");
    HubValues values{{"EYE_HORUS_ZABBIX_URL", "http://10.0.0.1"}};
    require(!HubClients::configured(*zabbix, values), "token is needed");
    values["EYE_HORUS_ZABBIX_TOKEN"] = "abc\r\nX-Other: 1";
    require(refused([&] { HubClients::validate(*zabbix, values); }), "no second header");
}
void zabbix() {
    const std::string hosts =
        R"({"result":[{"hostid":"1","host":"r1","name":"Router","interfaces":[{"ip":"10.0.0.9","main":"0","available":"0"},{"ip":"10.0.0.1","main":"1","available":"2"}],"inventory":{"type":"Router","vendor":"Cisco","location":"P1"}},{"hostid":"2","host":"s1","name":"Server","interfaces":[{"ip":"10.0.0.2","main":"1","available":"1"}],"inventory":[]}]})";
    const std::string items =
        R"({"result":[{"hostid":"1","key_":"icmpping","lastvalue":"0","lastclock":"100"},{"hostid":"2","key_":"icmpping[,5]","lastvalue":"0","lastclock":"0"},{"hostid":"2","key_":"icmppingloss","lastvalue":"100","lastclock":"9"},{"hostid":"2","key_":"system.cpu.util","lastvalue":"95.5","lastclock":"9"}]})";
    const auto read = HubClients::zabbixHosts(hosts, items);
    require(read.size() == 2 && read[0].address == "10.0.0.1", "main interface");
    require(read[0].state == HostState::Down && read[0].vendor == "Cisco", "ping decides");
    require(read[1].state == HostState::Up, "value never collected is ignored");
    require(read[1].metrics.size() == 1 && read[1].metrics[0].second > 95, "cpu");
    const auto problems = HubClients::zabbixProblems(
        R"({"result":[{"description":"No ping","priority":"4","lastchange":"50","hosts":[{"hostid":"1"}]}]})",
        hosts);
    require(problems.size() == 1 && problems[0].host == "Router" &&
                problems[0].severity == Severity::High && problems[0].since == 50,
            "problem");
}
void prometheus() {
    auto reading = HubClients::prometheusTargets(
        R"({"data":{"activeTargets":[{"labels":{"instance":"10.0.0.2:9100","job":"node"},"health":"up"},{"labels":{"instance":"10.0.0.3:9100","job":"node"},"health":"down","lastError":"refused"}]}})");
    require(reading.hosts.size() == 2 && reading.hosts[0].state == HostState::Up, "up");
    require(reading.hosts[1].state == HostState::Unknown && reading.problems.size() == 1,
            "a dead exporter is not a dead host");
    HubClients::prometheusProbes(
        reading,
        R"({"data":{"result":[{"metric":{"instance":"http://10.0.0.4/x"},"value":[1,"0"]},{"metric":{"instance":"10.0.0.3"},"value":[1,"1"]}]}})");
    require(reading.hosts.size() == 3 && reading.hosts[2].state == HostState::Down, "probe down");
    require(reading.hosts[1].state == HostState::Up, "probe up");
    HubClients::prometheusMetric(
        reading, "cpu",
        R"({"data":{"result":[{"metric":{"instance":"10.0.0.2:9100"},"value":[1,"93.5"]},{"metric":{"instance":"10.0.0.2:9100"},"value":[1,"NaN"]}]}})");
    require(reading.hosts[0].metrics.size() == 1, "metric without NaN");
    const auto alerts = HubClients::prometheusAlerts(
        R"({"data":{"alerts":[{"labels":{"alertname":"Watchdog"},"state":"firing"},{"labels":{"alertname":"A","instance":"10.0.0.2:9100","severity":"critical"},"annotations":{"summary":"s"},"state":"firing"},{"labels":{"alertname":"B"},"state":"pending"}]}})");
    require(alerts.size() == 1 && alerts[0].text == "A: s" &&
                alerts[0].severity == Severity::Critical,
            "alerts");
}
void checkmk() {
    const auto hosts = HubClients::checkmkHosts(
        R"({"value":[{"extensions":{"name":"sw","address":"10.0.0.5","state":0,"has_been_checked":1,"parents":[]}},{"extensions":{"name":"pc","address":"10.0.0.6","state":1,"has_been_checked":1,"parents":["sw"]}},{"extensions":{"name":"new","address":"","state":0,"has_been_checked":0,"parents":[]}}]})");
    require(hosts.size() == 3 && hosts[1].state == HostState::Down && hosts[1].parents[0] == "sw",
            "hosts");
    require(hosts[2].state == HostState::Unknown, "pending is unknown");
    const auto problems = HubClients::checkmkProblems(
        R"({"value":[{"extensions":{"host_name":"sw","description":"CPU","state":2,"plugin_output":"high","last_state_change":7}},{"extensions":{"host_name":"sw","description":"ok","state":0}}]})");
    require(problems.size() == 1 && problems[0].text == "CPU: high", "problems");
}
void opmanager() {
    auto reading = HubClients::opManagerDevices(
        R"({"total":1,"page":1,"records":3,"rows":[{"displayName":"core","ipaddress":"10.0.0.7","statusNum":"1","category":"Switch","vendorName":"HP"}]})");
    require(!reading.complete && reading.hosts[0].vendor == "HP", "device");
    HubClients::opManagerAlarms(
        reading,
        R"([{"numericSeverity":1,"displayName":"core","ipAddress":"10.0.0.7","message":"Device down","eventType":"Device Down","modTimeLong":"5000"},{"numericSeverity":5,"displayName":"core"}])");
    require(reading.problems.size() == 1 && reading.problems[0].since == 5 &&
                reading.hosts[0].state == HostState::Down,
            "alarm");
    reading.hosts[0].address = "127.0.0.1";
    HubClients::relocate(reading, "10.9.9.9");
    require(reading.hosts[0].address == "10.9.9.9", "loopback of the other computer");
}
HubReading reading(const std::string& system, const std::vector<HubHost>& hosts) {
    HubReading out;
    out.system = system;
    out.hosts = hosts;
    return out;
}
HubHost host(const std::string& name, const std::string& address, HostState state,
             const std::vector<std::string>& parents = {}) {
    HubHost out;
    out.name = name;
    out.address = address;
    out.state = state;
    out.parents = parents;
    return out;
}
void graph() {
    AssetInput input;
    input.ownName = "me";
    input.own = {"10.0.0.50"};
    input.gateway = "10.0.0.1";
    input.onLink = [](const std::string& ip) { return ip.rfind("10.0.0.", 0) == 0; };
    input.devices = {{"10.0.0.2", "Web", HostState::Down}, {"8.8.8.8", "DNS", HostState::Up}};
    input.neighbours = {{"10.0.0.2", "aa:bb:cc:dd:ee:ff"}, {"10.0.0.99", "aa:bb:cc:dd:ee:00"}};
    auto zabbixReading = reading("zabbix", {host("web-01", "10.0.0.2", HostState::Up),
                                            host("monitor", "10.0.0.50", HostState::Up)});
    HubProblem problem;
    problem.source = "zabbix";
    problem.host = "web-01"; // by name only, as Zabbix reports it
    problem.text = "=Many requests";
    problem.severity = Severity::High;
    zabbixReading.problems = {problem};
    input.readings = {zabbixReading};
    OasmFinding finding;
    finding.address = "10.0.0.2";
    finding.name = "CVE";
    finding.severity = Severity::Critical;
    finding.ports = {445};
    input.weaknesses.findings = {finding};
    input.notes["10.0.0.2"].importance = 2;
    const AssetGraph result(input);
    const auto& web = result.assets().front();
    require(web.id == "10.0.0.2" && web.risk == 100, "the worst comes first");
    require(web.name == "Web" && web.mac == "aa:bb:cc:dd:ee:ff" && web.problems.size() == 1 &&
                web.findings.size() == 1,
            "one device out of four sources");
    require(web.state == HostState::Up && says(web, "Eye Horus cannot reach it while Zabbix can"),
            "different views are explained");
    require(says(web, "at once"), "weakness and alert together");
    require(says(asset(result, "10.0.0.99"), "in no inventory"), "unknown device");
    const auto self = asset(result, "127.0.0.1");
    require(self.self && self.views.count("zabbix") == 1, "this computer under its own address");
    require(asset(result, "8.8.8.8").upstream == "10.0.0.1", "outside through the gateway");
    require(asset(result, "8.8.8.8").missing == std::vector<std::string>{"zabbix"}, "not covered");
    require(result.edges().size() + 1 == result.assets().size(), "every device is on the map");
    require(result.csv().find("\"Web\",\"10.0.0.2\"") != std::string::npos, "csv");
}
void outage() {
    AssetInput input;
    input.ownName = "me";
    input.readings = {reading("checkmk", {host("pc", "10.0.0.6", HostState::Down, {"sw"}),
                                          host("sw", "10.0.0.5", HostState::Down, {"core"}),
                                          host("core", "10.0.0.4", HostState::Up)})};
    NeighborLink cable;
    cable.local = {"host:me", "me", "eth0", "", ""};
    cable.remote = {"00:11:22:33:44:55", "core", "Gi1", "", ""};
    input.cables = {cable};
    const AssetGraph result(input);
    require(asset(result, "10.0.0.4").upstream == "127.0.0.1", "cable joins by name");
    require(asset(result, "10.0.0.6").cause == "10.0.0.5", "the switch is the cause");
    require(asset(result, "10.0.0.5").cause.empty(), "the cause has no cause");
    require(asset(result, "10.0.0.5").affected.count("10.0.0.6") == 1, "effect");
    require(asset(result, "10.0.0.5").risk > asset(result, "10.0.0.6").risk, "fix the cause first");

    // Parents in a circle must not hang it.
    input.readings = {reading("checkmk", {host("a", "10.0.0.1", HostState::Down, {"b"}),
                                          host("b", "10.0.0.2", HostState::Down, {"a"})})};
    require(AssetGraph(input).assets().size() == 4, "circle");
}
void notes() {
    const Folder folder;
    require(AssetNotes::load(folder.text()).empty(), "none yet");
    std::map<std::string, AssetNote> all;
    all["10.0.0.1"].owner = "Phòng \"IT\"";
    all["10.0.0.1"].importance = 2;
    all["10.0.0.2"] = {};
    AssetNotes::save(folder.text(), all);
    const auto read = AssetNotes::load(folder.text());
    require(read.size() == 1 && read.at("10.0.0.1").owner == "Phòng \"IT\"" &&
                read.at("10.0.0.1").importance == 2,
            "kept");
}
void settings() {
    const Folder folder;
    std::ofstream(std::filesystem::path(folder.text()) / "integrations.conf")
        << "EYE_HORUS_PROMETHEUS_URL=http://127.0.0.1:1\nEYE_HORUS_PROMETHEUS_TOKEN=hidden-token\n"
           "PATH=/tmp\n";
    AppController controller(std::make_unique<SimulationMonitor>(),
                             std::make_unique<SimulationMonitor>(), folder.text());
    controller.addDevice("quote\"d", "127.0.0.1", {443});
    MonitorHub hub(controller);
    hub.refresh();
    require(hub.readings().size() == 1 && !hub.readings()[0].error.empty(), "error is kept");
    Json json;
    json.open('{');
    hub.write(json);
    require(json.text().find("hidden-token") == std::string::npos, "secrets are never shown");
    require(json.text().find("http://127.0.0.1:1") != std::string::npos, "address is shown");
    bool failed = false;
    try {
        hub.connect("prometheus", {{"EYE_HORUS_PROMETHEUS_URL", "http://127.0.0.1:2"}});
    } catch (const std::runtime_error&) {
        failed = true;
    }
    require(failed, "a server that does not answer is not stored");
    hub.disconnect("prometheus");
    require(hub.readings().empty(), "disconnected");
    std::ifstream in(std::filesystem::path(folder.text()) / "integrations.conf");
    const std::string kept{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    require(kept.find("hidden-token") == std::string::npos, "secret is gone");

    HttpRequest request;
    request.method = "GET";
    request.path = "/metrics";
    request.headers["host"] = "127.0.0.1:9477";
    const auto page = hub.metricsPage(request);
    require(page.status == 200 && page.body.find("eye_horus_asset_risk") != std::string::npos,
            "metrics");
    request.headers["host"] = "evil.example:9477";
    require(hub.metricsPage(request).status == 403, "foreign name");
}
void elastic() {
    // Wazuh 4, Wazuh 5 and Elastic Security side by side; Elastic keeps dots in the names.
    const auto found = HubClients::elasticAlerts(
        R"({"hits":{"hits":[
        {"_source":{"@timestamp":"2027-01-02T03:04:05.123Z","agent":{"name":"web","ip":"10.0.0.5"},
          "rule":{"level":12,"description":"Shellshock attack"},"data":{"srcip":"10.0.0.66"}}},
        {"_source":{"@timestamp":"2027-01-02T03:00:00Z","agent":{"name":"web","ip":"10.0.0.5"},
          "rule":{"level":12,"description":"Shellshock attack"},"data":{"srcip":"10.0.0.66"}}},
        {"_source":{"@timestamp":"2027-01-02T03:00:00Z","wazuh":{"agent":{"name":"db"},
          "rule":{"title":"Rootkit","level":"critical"}}}},
        {"_source":{"@timestamp":"2027-01-02T03:00:00Z","kibana.alert.rule.name":"Malware",
          "kibana.alert.severity":"high","host":{"name":"pc","ip":["fe80::1","10.0.0.7"]}}},
        {"_source":{"@timestamp":"2027-01-02T03:00:00Z"}}]},
        "aggregations":{"sca":{"doc_count":94,"devices":{"buckets":[{"key":"web","doc_count":94,
          "checks":{"value":47},"address":{"buckets":[{"key":"10.0.0.5","doc_count":94}]}}]}}}})");
    require(found.size() == 4, "equal alerts are joined");
    require(found[3].address == "10.0.0.5" && found[3].severity == Severity::Low &&
                found[3].text == "Wazuh SCA: 47 hardening checks failed",
            "hardening checks count once for each device: " + found[3].text);
    require(found[0].address == "10.0.0.5" && found[0].severity == Severity::High &&
                found[0].text == "Shellshock attack (10.0.0.66) x2" && found[0].since == 1798858800,
            "Wazuh 4: " + found[0].text + " " + std::to_string(found[0].since));
    require(found[1].host == "db" && found[1].severity == Severity::Critical, "Wazuh 5");
    require(found[2].address == "10.0.0.7" && found[2].text == "Malware", "Elastic");
}
void aisoc() {
    const std::string cases =
        R"([{"id":"c1","case_number":"CASE-7","title":"Web server","severity":"high",
             "status":"investigating","alert_ids":["a1"],"opened_at":"2027-01-02T03:00:00Z"},
            {"id":"c2","case_number":"CASE-8","title":"Phishing","severity":"low","status":"new",
             "alert_ids":[],"opened_at":"2027-01-02T03:00:00+00:00"}])";
    const std::string alerts =
        R"({"items":[
        {"id":"a1","title":"Web shell","severity":"critical","status":"triaged","case_id":null,
         "disposition":"true_positive","mitre_techniques":["T1505.003"],"ai_summary":"Upload.",
         "connector_type":"wazuh","affected_ips":["8.8.8.8","10.0.0.5"],"affected_hosts":["web"],
         "event_time":"2027-01-02T03:00:00Z"},
        {"id":"a2","title":"Scan","severity":"high","status":"new","disposition":"false_positive",
         "affected_ips":["10.0.0.6","10.0.0.7"],"affected_hosts":[],"created_at":null},
        {"id":"a3","title":"Login","severity":"medium","affected_ips":["fe80::1"],
         "affected_hosts":["db"]},
        {"id":"a4","title":"Ours","severity":"high","connector_type":"eye-horus",
         "affected_ips":["10.0.0.5"]},
        {"id":"a5","title":"Nobody","severity":"low"}],"total":5,"page":1,"pages":1})";
    const auto found = HubClients::aisocProblems({alerts}, cases);
    require(found.size() == 6,
            "one for each device, and the case without alerts: " + std::to_string(found.size()));
    const auto& first = found[0];
    require(first.address == "10.0.0.5" && first.host == "web" &&
                first.severity == Severity::Critical && first.text == "Web shell (8.8.8.8)" &&
                first.since == 1798858800,
            "joined to the local device: " + first.text);
    require(first.detail == "Case CASE-7 (investigating). AiSOC verdict: a real attack. "
                            "MITRE ATT&CK: T1505.003. AI: Upload.",
            first.detail);
    require(found[1].address == "10.0.0.6" && found[2].address == "10.0.0.7" &&
                found[1].severity == Severity::Info,
            "harmless alerts do not raise the risk");
    require(found[3].host == "db" && found[3].address.empty(), "by name");
    require(found[4].text == "Nobody" && found[4].host.empty(), "without a device");
    require(found[5].text == "CASE-8: Phishing", found[5].text);
    bool refused = false;
    try {
        HubClients::aisocProblems({R"({"detail":"no"})"}, "[]");
    } catch (const std::runtime_error&) {
        refused = true;
    }
    require(refused, "an answer without alerts is an error, not an empty list");

    OasmReport report;
    report.name = "Port \"scan\"";
    report.address = "10.0.0.5";
    report.description = "Many ports";
    report.ports = {22, 445};
    report.severity = Severity::High;
    const auto body = netops::JsonValue::parse(HubClients::aisocBody(report), "test");
    require(body.string("title") == report.name && body.string("severity") == "high" &&
                body.field("events")->items[0].field("client")->string("ipAddress") == "10.0.0.5",
            "report");
    const auto key = HubClients::aisocKey(report);
    require(key == HubClients::aisocKey(report) && key.size() <= 128 &&
                key.rfind("eye-horus:10.0.0.5:", 0) == 0,
            key);
    report.description = "More ports";
    require(key != HubClients::aisocKey(report), "another report is another alert");

    // Joined with the rest: on the device, and no gap in an inventory AiSOC does not have.
    AssetInput input;
    HubReading reading;
    reading.system = "aisoc";
    reading.problems = found;
    for (auto& problem : reading.problems)
        problem.source = "aisoc";
    input.readings = {reading};
    input.devices.push_back({"10.0.0.5", "web", HostState::Up});
    const auto graph = AssetGraph(input);
    for (const auto& asset : graph.assets())
        require(std::find(asset.missing.begin(), asset.missing.end(), "aisoc") ==
                    asset.missing.end(),
                "AiSOC is no inventory");
    require(graph.assets().front().id == "10.0.0.5" && graph.assets().front().problems.size() == 1,
            "the alert is on the device");
}
HubProblem sign(const std::string& source, const std::string& text, Severity severity,
                std::vector<std::string> techniques = {}) {
    HubProblem out;
    out.source = source;
    out.text = text;
    out.severity = severity;
    out.techniques = std::move(techniques);
    return out;
}
LinkedAsset machine(const std::string& address, std::vector<HubProblem> problems) {
    LinkedAsset out;
    out.id = out.address = address;
    out.name = "web";
    out.state = HostState::Up;
    out.managed = true;
    out.problems = std::move(problems);
    return out;
}
bool refuses(const std::function<void()>& what) {
    try {
        what();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}
void desk() {
    const Folder folder;
    const auto dir = folder.text();
    SocDesk desk(dir);
    const auto guess = sign("siem", "Guessing passwords: 5 tries", Severity::High, {"T1110"});
    desk.update({machine("10.0.0.5", {guess}), machine("10.0.0.6", {})}, 1000);
    require(desk.cases().size() == 1, "one case, none for the quiet device");
    auto item = desk.cases().front();
    require(item.id == "EH-0001" && item.verdict == CaseVerdict::Unsure && item.confidence == 25,
            "one alert alone does not decide");
    // The same alert with another number is no second alert.
    desk.update({machine("10.0.0.5",
                         {sign("siem", "Guessing passwords: 9 tries", Severity::High, {"T1110"})})},
                1060);
    require(desk.find("EH-0001").alerts.size() == 1, "the alert only grew");

    auto shell = sign("aisoc", "Web shell", Severity::Critical, {"T1505.003"});
    shell.confirmed = true;
    shell.since = 1100;
    shell.evidence = "POST /up.php from 10.0.0.66 by alice";
    auto web = machine("10.0.0.5", {guess, shell});
    OasmFinding hole;
    hole.severity = Severity::High;
    hole.cves = {"CVE-2024-4577"};
    web.findings.push_back(hole);
    desk.update({web}, 1120);
    item = desk.find("EH-0001");
    require(item.verdict == CaseVerdict::Attack && item.confidence == 100 &&
                desk.cases().size() == 1,
            "two sources, a verdict and a weakness: " + std::to_string(item.confidence));
    unsigned sum = 0;
    bool proven = false;
    for (const auto& receipt : item.receipts) {
        sum += receipt.points;
        proven = proven || (receipt.proof.at == 1100 && receipt.proof.detail == shell.evidence);
    }
    require(proven, "the reason names the log line and its time");
    require(sum == 35 + 20 + 30 + 10 + 10, "every point has its reason");
    require(item.techniques().front().id == "T1505.003" && item.techniques().back().id == "T1110",
            "in the order of an attack");
    // The evidence stays when the alerts end.
    desk.update({machine("10.0.0.5", {})}, 1180);
    item = desk.find("EH-0001");
    require(item.verdict == CaseVerdict::Attack && !item.alerts.begin()->second.active,
            "an ended alert does not clear the case");

    // The AI gets no address or name, and what it makes up is pointed out.
    const auto question = SocDesk::question(item, true);
    require(question.find("10.0.0.5") == std::string::npos &&
                question.find("Web shell") == std::string::npos &&
                question.find("up.php") == std::string::npos &&
                question.find("alice") == std::string::npos &&
                question.find("T1110") != std::string::npos,
            question);
    desk.opinion("EH-0001", "T1110 and T1505 used CVE-2024-4577, later CVE-2021-44228 and T1041",
                 1200);
    const auto doubts = SocDesk::opinionIssues(desk.find("EH-0001"));
    require(doubts == std::vector<std::string>{"CVE-2021-44228", "T1041"}, "made up details");

    // States only change as allowed.
    require(refuses([&] { desk.move("EH-0001", "closed", "", 1210); }), "no closing from new");
    require(refuses([&] { desk.move("EH-9", "closed", "", 1210); }), "unknown case");
    require(refuses([&] { desk.step("EH-0001", "x", "x", "run", 1210); }), "unknown step state");
    desk.move("EH-0001", "investigating", "", 1210);
    desk.step("EH-0001", "Giữ bằng chứng", "Keep evidence", "done", 1220);
    desk.comment("EH-0001", "Called the owner", 1230);
    desk.update({web}, 1240);
    desk.move("EH-0001", "resolved", "", 1250);
    desk.move("EH-0001", "closed", "patched", 1260);
    desk.update({web}, 1300);
    require(desk.cases().size() == 1, "alerts that were closed with the case open no new one");
    desk.save();

    SocDesk again(dir);
    item = again.find("EH-0001");
    require(!item.open() && item.steps.at("Keep evidence") == "done" && item.confidence == 100 &&
                item.cves.count("CVE-2024-4577") == 1 &&
                item.history.size() == desk.find("EH-0001").history.size(),
            "kept in the data folder");
    again.update({web}, 1360);
    require(again.cases().size() == 1, "also after a restart");
    again.update({machine("10.0.0.5", {})}, 1420);
    again.update({web}, 1480);
    require(again.cases().size() == 2 && again.cases().front().id == "EH-0002", "it came back");
    require(refuses([&] { again.move("EH-0001", "investigating", "again", 1490); }),
            "one open case for each device");
    const auto report = SocDesk::report(item, false);
    require(report.find("Called the owner") != std::string::npos &&
                report.find("Not in the evidence: T1041") != std::string::npos,
            report);

    // A device that stopped: an outage, not an attack. It closes by itself when nobody took it.
    for (const char* name : {"/other", "/calm"})
        std::filesystem::create_directory(folder.text() + name);
    SocDesk outage(folder.text() + "/other");
    auto dead = machine("10.0.0.9", {});
    dead.state = HostState::Down;
    auto behind = machine("10.0.0.10", {});
    behind.state = HostState::Down;
    behind.cause = "10.0.0.9";
    dead.affected = {"10.0.0.10"};
    outage.update({dead, behind}, 1000);
    require(outage.cases().size() == 1 && outage.cases().front().verdict == CaseVerdict::Outage,
            "only the root cause has a case");
    dead.state = HostState::Up;
    outage.update({dead}, 1060);
    require(outage.cases().front().open(), "not at once");
    outage.update({dead}, 1700);
    require(!outage.cases().front().open(), "closed by itself");

    // What AiSOC found harmless opens nothing.
    SocDesk calm(folder.text() + "/calm");
    calm.update({machine("10.0.0.5", {sign("aisoc", "Scan", Severity::Info)})}, 1000);
    require(calm.cases().empty(), "harmless");
    std::ofstream(folder.text() + "/cases.json") << "{broken";
    SocDesk broken(dir);
    require(broken.cases().empty() &&
                std::filesystem::exists(folder.text() + "/cases.json.damaged"),
            "a damaged file is kept aside");
}
void workflow() {
    SocCase open;
    open.id = "EH-0001";
    open.asset = "10.0.0.5";
    open.severity = Severity::High;
    open.verdict = CaseVerdict::Attack;
    auto weak = machine("10.0.0.6", {});
    OasmFinding hole;
    hole.name = "Old TLS";
    hole.scanner = "nuclei";
    hole.severity = Severity::Critical;
    weak.findings.push_back(hole);
    weak.sources.insert("scan");
    auto stranger = machine("10.0.0.7", {});
    stranger.managed = false;
    auto done = machine("10.0.0.8", {});
    done.sources.insert("scan");
    const std::vector<LinkedAsset> assets{stranger, done, machine("10.0.0.5", {}), weak,
                                          machine("10.0.0.9", {})};
    WorkflowState state;
    state.connected = {"aisoc", "zabbix"};
    state.failing = {"zabbix"};
    const Workflow flow(assets, {open}, state);
    std::string order;
    for (const auto& task : flow.tasks())
        order += task.action + ":" + task.address.substr(7) + " ";
    require(order == "fix:6 case:5 scan:9 monitor:7 ", order);
    require(!flow.tasks().front().proof.empty(), "a fix names what found the weakness");
    open.status = CaseStatus::Investigating;
    require(Workflow({machine("10.0.0.5", {})}, {open}, state).tasks().front().action == "scan",
            "an attack under investigation on a device that was never scanned");
    bool aisoc = false, zabbix = false;
    for (const auto& part : flow.parts(FlowStage::Detect))
        aisoc = aisoc || (part.titleEn == "AiSOC" && part.state == FlowPart::State::On);
    for (const auto& part : flow.parts(FlowStage::Collect))
        zabbix = zabbix || (part.titleEn == "Zabbix" && part.state == FlowPart::State::Failing);
    require(aisoc && zabbix, "what is connected, and what fails");

    // The alerts of other sources lead to investigation steps.
    AdvisorContext context;
    context.signs.push_back({"10.0.0.5", "AiSOC: x", "AiSOC: x", Severity::Critical});
    ThisComputer computer;
    computer.card = [](const std::string&) { return std::string(); };
    const ToolAdvisor advisor;
    const auto cases = Investigation(advisor, context, computer).cases();
    require(cases.size() == 1 && cases.front().subject == "10.0.0.5" &&
                cases.front().severity == Severity::Critical && !cases.front().steps.empty(),
            "investigated");
}
SecurityEvent event(const std::string& line, const std::string& sender = "10.0.0.5") {
    SecurityEvent out;
    require(LogParser::parse(line, sender, 1000, out), "understood: " + line);
    return out;
}
void logs() {
    using Kind = SecurityEvent::Kind;
    auto e = event("<86>Jan  2 03:04:05 web sshd[812]: Failed password for invalid user admin from "
                   "10.0.0.66 port 51234 ssh2");
    require(e.kind == Kind::LoginFailed && e.host == "web" && e.address == "10.0.0.5" &&
                e.user == "admin" && e.source == "10.0.0.66",
            "sshd");
    e = event(
        "<86>1 2027-01-02T03:04:05.1Z web sshd-session 812 - [x@1 a=\"]\"] Accepted publickey "
        "for root from 10.0.0.9 port 1 ssh2: ED25519 SHA256:abc");
    require(e.kind == Kind::LoginOk && e.user == "root" && e.source == "10.0.0.9", "RFC 5424");
    e = event("Jan  2 03:04:05 web sshd[1]: Failed password for invalid user x from 1.1.1.1 port 1 "
              "ssh2 from 10.0.0.66 port 2 ssh2");
    require(e.source == "10.0.0.66", "a forged user name cannot blame another address");
    e = event("Jan  2 03:04:05 web sshd[1]: message repeated 4 times: [ Failed password for root "
              "from 10.0.0.66 port 2 ssh2]");
    require(e.count == 4 && e.source == "10.0.0.66", "repeated");
    e = event("<4>Jan  2 03:04:05 web kernel: [12.3] [UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.66 "
              "DST=10.0.0.5 LEN=44 PROTO=TCP SPT=40000 DPT=445 WINDOW=1024 SYN URGP=0");
    require(e.kind == Kind::Blocked && e.port == 445, "firewall");
    e = event("<85>Jan  2 03:04:05 web sudo:    eve : user NOT in sudoers ; TTY=pts/0 ; COMMAND=x");
    require(e.kind == Kind::SudoFailed, "sudo");
    e = event("<86>Jan  2 03:04:05 web useradd[9]: new user: name=evil, UID=1001, GID=1001");
    require(e.kind == Kind::AccountNew && e.user == "evil", "account");
    e = event("<14>Jan  2 03:04:05 ids suricata[1]: [1:2010935:3] ET SCAN Suspicious inbound to "
              "MSSQL port 1433 [**] [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} "
              "10.0.0.66:5 -> 10.0.0.8:1433");
    require(e.kind == Kind::Intrusion && e.address == "10.0.0.8" && e.port == 1433 &&
                e.severity == Severity::Medium &&
                e.text == "ET SCAN Suspicious inbound to MSSQL port 1433",
            "fast.log: " + e.text);
    e = event(R"(<14>Jan  2 03:04:05 ids suricata: {"event_type":"alert","src_ip":"10.0.0.66",)"
              R"("dest_ip":"10.0.0.8","dest_port":80,"alert":{"signature":"ET X","severity":1}})");
    require(e.severity == Severity::High && e.text == "ET X", "eve.json");
    e = event("system,error,critical login failure for user admin from 10.0.0.66 via ssh",
              "10.0.0.1");
    require(e.kind == Kind::LoginFailed && e.address == "10.0.0.1", "RouterOS");
    SecurityEvent none;
    for (const std::string line :
         {"", "<", "<34>", "<34>1 ", "1 2 3 4 5 6 7 8 9", "<86>1 a b sshd - - [", "[", "[1:] -> } ",
          "<86>Jan  2 03:04:05 web CRON[1]: session opened", "{\"event_type\":\"alert\"",
          "Jan  2 03:04:05 web sshd[1]: message repeated 4 times: [ ",
          "Jan  2 03:04:05 web sshd[1]: Failed", "] [1] [Priority: 1] } -> "})
        require(!LogParser::parse(line, "10.0.0.5", 1, none), "ignored: " + line);
}
void attacks() {
    const Folder folder;
    const auto fail = [](const std::string& host) {
        return "Jan  2 03:04:05 " + host +
               " sshd[1]: Failed password for root from 10.0.0.66 port 2 ssh2";
    };
    std::string id;
    {
        SiemCenter siem(folder.text());
        for (std::uint64_t i = 0; i < 4; ++i)
            siem.take(fail("web"), "10.0.0.5", 1000 + i);
        require(siem.open(1010).empty(), "four mistakes are no attack");
        siem.take(fail("web"), "10.0.0.5", 1005);
        require(siem.open(1010).size() == 1 && siem.open(1010)[0].rule == "bruteforce", "guessing");
        siem.take("Jan  2 03:04:05 web sshd[1]: Accepted password for root from 10.0.0.66 port 3 "
                  "ssh2",
                  "10.0.0.5", 1010);
        require(siem.open(1010).back().rule == "breach", "success after failures");
        siem.take(fail("db"), "10.0.0.6", 1011);
        siem.take(fail("nas"), "10.0.0.7", 1012);
        require(siem.open(1012).back().rule == "spray", "one source on three devices");
        for (int port = 1; port <= 10; ++port)
            siem.take("Jan  2 03:04:05 web kernel: [UFW BLOCK] IN=e SRC=10.0.0.77 DST=10.0.0.5 "
                      "PROTO=TCP DPT=" +
                          std::to_string(port) + " SYN",
                      "10.0.0.5", 1013);
        require(siem.open(1013).back().rule == "portscan", "port scan");
        id = siem.open(1013).back().id;
        siem.save();
    }
    SiemCenter again(folder.text());
    require(again.open(1013).size() == 4, "kept after a restart");
    for (const auto& incident : again.open(1013))
        require(!incident.lines.empty() && incident.lines.front().time >= 1000 &&
                    incident.lines.front().text.find("10.0.0.") != std::string::npos,
                "every attack keeps the log lines it rests on: " + incident.rule);
    require(again.close(id) && again.open(1013).size() == 3, "closed");
    require(again.open(1013 + 90000).size() == 1, "only a possible break-in stays open");

    // The same facts seen from the devices: the victim and the local attacker.
    AssetInput input;
    input.alerts = again.problems(1013);
    OasmFinding weak;
    weak.name = "weak";
    weak.address = "10.0.0.5";
    weak.severity = Severity::High;
    input.weaknesses.findings.push_back(weak);
    const AssetGraph graph(std::move(input));
    const auto victim = asset(graph, "10.0.0.5"), attacker = asset(graph, "10.0.0.66");
    require(graph.assets().front().id == "10.0.0.5" && victim.level == Severity::Critical &&
                says(victim, "already got in"),
            "the victim comes first");
    require(!attacker.problems.empty() &&
                attacker.problems[0].text.rfind("Attacks from this device", 0) == 0,
            "the attacker is shown too");
}
// An attack tool that works by itself: fast, in several ways, one step after another.
void automation() {
    const auto rules = [](const SiemCenter& siem, std::uint64_t now) {
        std::map<std::string, Incident> out;
        for (const auto& item : siem.open(now))
            out[item.rule + "|" + item.address] = item;
        return out;
    };
    const auto web = [](const std::string& request, int status, const std::string& agent = "x") {
        return "<190>Jan  2 03:04:05 shop nginx: 10.0.0.66 - - [02/Jan/2027:03:04:05 +0700] \"" +
               request + "\" " + std::to_string(status) + " 153 \"-\" \"" + agent + "\"";
    };
    const auto dns = [](const std::string& host, const std::string& from) {
        return "<30>Jan  2 03:04:05 pi dnsmasq[9]: query[A] " + host + " from " + from;
    };
    SecurityEvent e;
    require(
        LogParser::parse(web("GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1", 400), "10.0.0.5", 1, e) &&
            e.technique == "traversal" && e.source == "10.0.0.66" && e.address == "10.0.0.5",
        "a web request");
    require(!LogParser::parse(web("GET /index.html HTTP/1.1", 200), "10.0.0.5", 1, e) &&
                e.feed == "web",
            "ordinary requests are no events");
    require(LogParser::parse(web("GET /a\\\" 200 HTTP/1.1", 404), "10.0.0.5", 1, e) &&
                e.technique == "refused",
            "a quote in the request");
    for (const std::string& line :
         {dns("api.openai.com", "10.0.0.8"),
          std::string("<30>Jan  2 03:04:05 gw unbound[7]: [7:0] info: 10.0.0.8 x. A IN"),
          std::string("<30>Jan  2 03:04:05 gw unbound: info: 10.0.0.8 api.openai.com. A IN"),
          std::string("<30>Jan  2 03:04:05 gw named[7]: client @0x7f 10.0.0.8#5 (api.openai.com): "
                      "query: api.openai.com IN A +E (10.0.0.1)"),
          std::string("<30>Jan  2 03:04:05 gw squid[7]: 1798858800.123 92 10.0.0.8 TCP_TUNNEL/200 "
                      "507 CONNECT api.openai.com:443 - HIER_DIRECT/1.2.3.4 -"),
          std::string("<30>Jan  2 03:04:05 gw suricata: {\"event_type\":\"tls\",\"src_ip\":"
                      "\"10.0.0.8\",\"dest_ip\":\"1.2.3.4\",\"tls\":{\"sni\":"
                      "\"api.openai.com\"}}")})
        require(LogParser::parse(line, "10.0.0.1", 1, e) ==
                        (line.find(" x. ") == std::string::npos) &&
                    (line.find(" x. ") != std::string::npos ||
                     (e.kind == SecurityEvent::Kind::AiCall && e.address == "10.0.0.8")),
                line);
    require(OutboundLog::aiService("BEDROCK-runtime.eu-west-1.amazonaws.com") &&
                !OutboundLog::aiService("api.openai.com.evil.example") &&
                !OutboundLog::aiService("notapi.openai.com.") &&
                !OutboundLog::aiService("claude.ai"),
            "AI services");

    const Folder folder;
    {
        SiemCenter siem(folder.text());
        siem.take(dns("api.openai.com", "10.0.0.8"), "10.0.0.1", 1000);
        auto now = rules(siem, 1000);
        require(now.size() == 1 && now["ai|10.0.0.8"].severity == Severity::Low, "first AI call");
        for (std::uint64_t i = 0; i < 30; ++i)
            siem.take(dns("api.openai.com", "10.0.0.8"), "10.0.0.1", 1001 + i);
        require(rules(siem, 1031)["ai|10.0.0.8"].severity == Severity::Medium, "many AI calls");
        siem.allow("ai", "10.0.0.8", true);
        siem.take(dns("api.openai.com", "10.0.0.8"), "10.0.0.1", 1032);
        require(siem.open(1032).empty(), "allowed");
        require(refused([&] { siem.allow("breach", "10.0.0.8", true); }), "only these rules");

        // Scan, three ways in, passwords, then a login: all within two minutes.
        for (int port = 1; port <= 12; ++port)
            siem.take("Jan  2 03:04:05 shop kernel: [UFW BLOCK] IN=e SRC=10.0.0.66 DST=10.0.0.5 "
                      "PROTO=TCP DPT=" +
                          std::to_string(port) + " SYN",
                      "10.0.0.5", 2000);
        siem.take(web("GET /.env HTTP/1.1", 200), "10.0.0.5", 2010);
        now = rules(siem, 2010);
        require(now.count("exposed|10.0.0.5") && !now.count("techniques|10.0.0.5"), "private file");
        siem.take(web("GET /?id=1+UNION+SELECT+1 HTTP/1.1", 500), "10.0.0.5", 2011);
        siem.take(web("GET /../../etc/passwd HTTP/1.1", 400), "10.0.0.5", 2012);
        require(rules(siem, 2012).count("techniques|10.0.0.5"), "three techniques");
        for (int i = 0; i < 20; ++i)
            siem.take("Jan  2 03:04:05 shop sshd[1]: Failed password for root from 10.0.0.66 port "
                      "2 ssh2",
                      "10.0.0.5", 2020);
        now = rules(siem, 2020);
        require(now.count("automated|10.0.0.5") && now["chain|10.0.0.5"].count == 3 &&
                    now["chain|10.0.0.5"].severity == Severity::High,
                "machine speed and a chain");
        siem.take("Jan  2 03:04:05 shop sshd[1]: Accepted password for root from 10.0.0.66 port 3 "
                  "ssh2",
                  "10.0.0.5", 2040);
        require(rules(siem, 2040)["chain|10.0.0.5"].severity == Severity::Critical, "it got in");
        // The victim goes on: that is still the same attack.
        siem.take(dns("api.groq.com", "10.0.0.5"), "10.0.0.1", 2050);
        now = rules(siem, 2050);
        require(now["ai|10.0.0.5"].severity == Severity::High && now["chain|10.0.0.5"].count == 5 &&
                    now["chain|10.0.0.5"].source == "10.0.0.66",
                "AI calls of a victim");
        siem.save();
    }
    SiemCenter again(folder.text());
    again.take(dns("api.openai.com", "10.0.0.8"), "10.0.0.1", 2100);
    require(!rules(again, 2100).count("ai|10.0.0.8"), "still allowed after a restart");
    require(rules(again, 2100 + 90000).count("chain|10.0.0.5"), "a break-in waits for somebody");

    const Folder other;
    SiemCenter quiet(other.text());
    const auto flow = [&](const std::string& to, std::uint64_t at) {
        quiet.take("{\"event_type\":\"flow\",\"src_ip\":\"10.0.0.9\",\"dest_ip\":\"" + to +
                       "\",\"flow\":{\"bytes_toserver\":300000000}}",
                   "10.0.0.1", at);
    };
    flow("1.2.3.4", 100);
    flow("10.0.0.2", 101);
    require(quiet.open(101).empty(), "300 MB is not much, and local copies do not count");
    flow("1.2.3.4", 102);
    require(rules(quiet, 102).count("egress|10.0.0.9"), "600 MB in an hour");
}
// One ordinary network, written by hand for these tests: not recorded traffic.
constexpr std::uint64_t kMonday = 1798416000, kOneDay = 86400;
class OrdinaryNetwork {
public:
    explicit OrdinaryNetwork(SiemCenter& siem) : siem_(siem) {}
    static std::string ssh(const std::string& what, const std::string& user,
                           const std::string& from) {
        return "Jan  2 03:04:05 web sshd[1]: " + what + " password for " + user + " from " + from +
               " port 2 ssh2";
    }
    static std::string blocked(const std::string& from, int port) {
        return "Jan  2 03:04:05 web kernel: [UFW BLOCK] IN=e SRC=" + from +
               " DST=10.0.0.5 PROTO=TCP DPT=" + std::to_string(port) + " SYN";
    }
    static std::string asks(const std::string& host, const std::string& from) {
        return "<30>Jan  2 03:04:05 pi dnsmasq[9]: query[A] " + host + " from " + from;
    }
    static std::string uploads(const std::string& from, int megabytes) {
        return "{\"event_type\":\"flow\",\"src_ip\":\"" + from +
               "\",\"dest_ip\":\"1.2.3.4\",\"flow\":{\"bytes_toserver\":" +
               std::to_string(megabytes) + "000000}}";
    }
    void take(const std::string& line, const std::string& sender, std::uint64_t at) {
        siem_.take(line, sender, at);
    }
    void day(std::uint64_t from) {
        // Somebody mistypes five times, then gets in.
        for (std::uint64_t i = 0; i < 5; ++i)
            take(ssh("Failed", "an", "10.0.0.20"), "10.0.0.5", from + 3 * 3600 + i * 10);
        take(ssh("Accepted", "an", "10.0.0.20"), "10.0.0.5", from + 3 * 3600 + 60);
        take(ssh("Accepted", "an", "10.0.0.20"), "10.0.0.5", from + 8 * 3600);
        // A program that uses an AI service all day.
        for (std::uint64_t i = 0; i < 40; ++i)
            take(asks("api.openai.com", "10.0.0.30"), "10.0.0.1", from + 4 * 3600 + i * 10);
        // The backup of every night, and a printer that searches for its server.
        for (std::uint64_t i = 0; i < 3; ++i)
            take(uploads("10.0.0.40", 300), "10.0.0.1", from + 18 * 3600 + i * 60);
        for (int port = 9100; port < 9112; ++port)
            take(blocked("10.0.0.50", port), "10.0.0.5", from + 5 * 3600);
        // Ansible logs in to many devices at once.
        for (int i = 0; i < 40; ++i)
            take(ssh("Accepted", "ansible", "10.0.0.10"), "10.0.0." + std::to_string(100 + i % 8),
                 from + 6 * 3600);
    }

private:
    SiemCenter& siem_;
};
std::map<std::string, Incident> byRule(const std::vector<Incident>& incidents) {
    std::map<std::string, Incident> out;
    for (const auto& item : incidents)
        out[item.rule] = item;
    return out;
}
void baseline() {
    using Net = OrdinaryNetwork;
    const Folder folder;
    std::size_t before = 0;
    auto at = kMonday;
    {
        SiemCenter siem(folder.text());
        Net network(siem);
        require(refused([&] { siem.learn(0); }) && refused([&] { siem.stopLearning(true); }),
                "nothing to learn from");
        siem.learn(7, at);
        for (int i = 0; i < 7; ++i, at += kOneDay)
            network.day(at);
        for (const auto& item : siem.alarms(at - 3600))
            before += item.last + kOneDay >= at ? 1U : 0U; // on the last day
        require(before >= 4, "alerts go on while learning: " + std::to_string(before));
        siem.save();
    }
    SiemCenter siem(folder.text()); // learning survives a restart
    Net network(siem);
    network.day(at);
    Json learned;
    siem.writeBaseline(learned);
    require(learned.text().find("\"learning\":false,\"ready\":true") != std::string::npos,
            "the learning ends by itself: " + learned.text().substr(0, 200));
    require(learned.text().find("\"rule\":\"egress\",\"source\":\"\",\"address\":\"10.0.0.40\","
                                "\"detail\":\"\",\"peak\":900") != std::string::npos,
            "the backup was learned");
    // The printer looks like a scan every day. Only the user can say that it is fine.
    const auto printer = Baseline::name({"portscan", "10.0.0.50", "10.0.0.5", ""});
    require(siem.acceptRepeated(printer, at) && !siem.acceptRepeated("x", at), "the printer");
    at += kOneDay + 7200; // later than yesterday's alerts
    for (const auto& item : siem.open(at))
        siem.close(item.id, at - 7200);
    network.day(at);
    const auto after = siem.alarms(at + 20 * 3600);
    for (const auto& item : after)
        require(item.rule == "breach" && item.severity == Severity::Medium,
                "a false alarm: " + item.textEn + " " + item.whyEn);
    std::cout << before << " alerts on an ordinary day before, " << after.size() << " after\n";
    require(after.size() <= 1 && before > after.size(), "fewer false alarms");

    // The same devices do something else: that is no longer excused.
    at += kOneDay;
    network.take(Net::uploads("10.0.0.40", 1400), "10.0.0.1", at);
    network.take(Net::asks("api.groq.com", "10.0.0.30"), "10.0.0.1", at);
    network.take(Net::asks("api.openai.com", "10.0.0.31"), "10.0.0.1", at);
    for (int port = 1; port <= 30; ++port)
        network.take(Net::blocked("10.0.0.50", port), "10.0.0.5", at);
    network.take(Net::ssh("Accepted", "an", "8.8.4.4"), "10.0.0.5", at);
    std::set<std::string> found;
    for (const auto& item : siem.alarms(at))
        if (item.last == at)
            found.insert(item.rule + " " + (item.source.empty() ? item.address : item.source));
    for (const auto* expected : {"egress 10.0.0.40", "portscan 10.0.0.50", "login 8.8.4.4",
                                 "ai 10.0.0.30", "ai 10.0.0.31"})
        require(found.count(expected) == 1, std::string("missed: ") + expected);

    // Guessing too slowly for the usual limit.
    at += kOneDay;
    for (std::uint64_t i = 0; i < 16; ++i)
        network.take(Net::ssh("Failed", "root", "10.0.0.66"), "10.0.0.5", at + i * 200);
    require(byRule(siem.alarms(at + 3600)).count("slowguess"), "slow guessing");
}
// A device that attacks while the baseline is learned must not become normal.
void poison() {
    using Net = OrdinaryNetwork;
    const Folder folder;
    SiemCenter siem(folder.text());
    Net network(siem);
    auto at = kMonday;
    siem.learn(3, at);
    for (int day = 0; day < 4; ++day, at += kOneDay) {
        network.take(Net::uploads("10.0.0.66", 2000), "10.0.0.1", at);
        for (int i = 0; i < 20; ++i)
            network.take(Net::ssh("Failed", "root", "10.0.0.66"), "10.0.0.5", at + 60);
        network.take(Net::uploads("10.0.0.66", 2000), "10.0.0.1", at + 120);
    }
    Json json;
    siem.writeBaseline(json);
    require(json.text().find("\"ready\":true") != std::string::npos &&
                json.text().find("\"rule\":\"egress\",\"source\"") == std::string::npos,
            "nothing learned from an attacker");
    network.take(Net::uploads("10.0.0.66", 600), "10.0.0.1", at);
    require(byRule(siem.alarms(at)).count("egress"), "still reported");

    Baseline text;
    text.start(1, kMonday);
    text.observe(Baseline::name({"login", "10.0.0.1", "10.0.0.2", "a|b\nc"}), 1, kMonday);
    text.seen("login", kMonday);
    require(text.finish(kMonday), "ended early");
    for (std::size_t i = 0; i < 2 * Baseline::kHabits; ++i)
        text.observe(std::to_string(i), 1, kMonday);
    require(text.habits().size() == 2 && text.habits().count("login|10.0.0.1|10.0.0.2|a/b/c"),
            "a user name cannot pass for another part");
    text.start(1, kMonday);
    for (std::size_t i = 0; i < 2 * Baseline::kHabits; ++i)
        text.observe(std::to_string(i), 1, kMonday);
    text.seen("", kMonday);
    require(text.finish(kMonday) && text.habits().size() == Baseline::kHabits, "bounded");
}
void tuning() {
    using Net = OrdinaryNetwork;
    const Folder folder;
    const std::uint64_t at = kMonday;
    std::string id;
    const auto guess = [&](SiemCenter& siem, const std::string& from, int times, std::uint64_t t) {
        for (int i = 0; i < times; ++i)
            siem.take(Net::ssh("Failed", "root", from), "10.0.0.5", t);
    };
    {
        SiemCenter siem(folder.text());
        guess(siem, "10.0.0.66", 6, at);
        require(siem.open(at).size() == 1 && siem.open(at)[0].confidence == 60 &&
                    !siem.open(at)[0].whyVi.empty(),
                "how sure it is, and why");
        id = siem.open(at)[0].id;
        require(siem.close(id, at), "handled");
        guess(siem, "10.0.0.66", 2, at + 10);
        require(siem.open(at + 10).empty(), "quiet after that");
        guess(siem, "10.0.0.66", 10, at + 20);
        require(siem.open(at + 20).size() == 1, "but not when it grows");
        siem.take(Net::ssh("Accepted", "root", "10.0.0.66"), "10.0.0.5", at + 30);
        const auto breach = byRule(siem.open(at + 30))["breach"];
        require(breach.severity == Severity::Critical &&
                    refused([&] { siem.normal(breach.id, at); }),
                "a break-in is never normal");
        siem.take(Net::ssh("Accepted", "root", "10.0.0.66"), "10.0.0.5", at + 35);
        require(byRule(siem.open(at + 35))["breach"].id == breach.id, "one break-in");
        siem.close(breach.id, at + 31);
        siem.take(Net::ssh("Accepted", "root", "10.0.0.66"), "10.0.0.5", at + 40);
        require(byRule(siem.open(at + 40)).count("breach"), "nor quiet");

        require(refused([&] { siem.tune({{"bruteforce", "8"}, {"portscan", "1"}}); }) &&
                    refused([&] { siem.tune({{"breach", "9"}}); }) &&
                    refused([&] { siem.tune({{"bruteforce", "8x"}}); }),
                "limits out of range");
        guess(siem, "10.0.0.67", 5, at + 50);
        require(siem.open(at + 50).back().source == "10.0.0.67", "the refused limits changed");
        siem.tune({{"bruteforce", "8"}, {"quiet", "0"}, {"confidence", "70"}});
        guess(siem, "10.0.0.68", 7, at + 60);
        require(siem.open(at + 60).back().source == "10.0.0.67", "an own limit");

        Exception exception;
        exception.rule = "breach";
        exception.source = "10.0.0.70";
        require(refused([&] { siem.except(exception); }), "a break-in has no exception");
        exception.rule.clear();
        exception.source.clear();
        require(refused([&] { siem.except(exception); }), "not for the whole network");
        exception.source = "10.0.0.70";
        exception.until = at + 1000;
        siem.except(exception);
        siem.save();
    }
    SiemCenter again(folder.text());
    guess(again, "10.0.0.70", 9, at + 100);
    for (const auto& item : again.open(at + 100))
        require(item.source != "10.0.0.70", "excepted");
    again.take(Net::ssh("Accepted", "root", "10.0.0.70"), "10.0.0.5", at + 110);
    require(again.open(at + 110).back().source == "10.0.0.70" &&
                again.open(at + 110).back().rule == "breach",
            "a break-in is reported all the same");
    guess(again, "10.0.0.70", 9, at + 2000);
    require(again.open(at + 2000).back().rule == "bruteforce", "the exception ended");
    for (const auto& item : again.alarms(at + 2000))
        require(item.confidence >= 70 || item.severity == Severity::Critical, "sure enough");

    // "Normal here" on an alert, without any learning.
    const Folder other;
    SiemCenter siem(other.text());
    guess(siem, "10.0.0.66", 8, at);
    require(siem.normal(siem.open(at)[0].id, at) && siem.open(at).empty(), "normal");
    guess(siem, "10.0.0.66", 10, at + 7200);
    require(siem.open(at + 7200).empty(), "about as many as before");
    guess(siem, "10.0.0.66", 10, at + 7210);
    require(siem.open(at + 7210).size() == 1, "many more");
    require(siem.forget(Baseline::name({"bruteforce", "10.0.0.66", "10.0.0.5", ""})) &&
                !siem.forget("x"),
            "taken back");

    // Several alerts about one source are one attack.
    for (int port = 1; port <= 12; ++port)
        siem.take(Net::blocked("10.0.0.66", port), "10.0.0.5", at + 7220);
    const auto groups = Correlator::groups(siem.open(at + 7220));
    require(groups.size() + 1 == siem.open(at + 7220).size() && !groups.empty(), "one attack");

    // Notes of an IDS are no attacks, and logging in everywhere is work.
    const Folder third;
    SiemCenter calm(third.text());
    for (int i = 0; i < 5; ++i)
        calm.take("<14>Jan  2 03:04:05 ids suricata[1]: [1:" + std::to_string(i) +
                      ":3] ET INFO thing " + std::to_string(i) +
                      " [**] [Classification: x] [Priority: 2] {TCP} 10.0.0.20:5 -> 10.0.0.8:80",
                  "10.0.0.1", at);
    for (int i = 0; i < 60; ++i)
        calm.take(Net::ssh("Accepted", "ansible", "10.0.0.10"),
                  "10.0.0." + std::to_string(100 + i % 8), at);
    const auto rules = byRule(calm.open(at));
    require(!rules.count("techniques") && !rules.count("automated"), "no automated attack");
}
void receiver() {
    const Folder folder;
    SiemCenter siem(folder.text());
    siem.start(0);
    const auto target = "127.0.0.1:" + std::to_string(siem.port());
    for (int i = 0; i < 5; ++i)
        require(SiemCenter::send(target,
                                 "<86>1 2027-01-02T03:04:05Z web sshd 1 - - Failed password "
                                 "for root from 10.0.0.66 port 2 ssh2"),
                "sent");
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    for (int i = 0; i < 100 && siem.open(now).empty(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    require(siem.open(now).size() == 1, "received over the network");
    siem.stop();
    require(!siem.running(), "stopped");
    require(SiemCenter::syslog("my pc", Severity::High, "a\nb", 1798858800)
                    .rfind("<131>1 2027-01-02T03:00:00Z mypc eye-horus - - - ", 0) == 0,
            "RFC 5424 message");
    for (const auto* bad : {"8.8.8.8", "10.0.0.1:0", "10.0.0.1:99999", "host", ""})
        require(refused([&] { SiemCenter::checkTarget(bad); }), bad);
}
// Answers like a device with these rows; other addresses stay silent.
class FakeSnmp {
public:
    std::map<std::string, std::vector<netops::SnmpRow>> devices;
    std::vector<std::string> asked;
    std::vector<netops::SnmpRow> operator()(const netops::SnmpProfile& profile,
                                            const std::string& root, int) {
        asked.push_back(profile.address());
        const auto found = devices.find(profile.address());
        if (found == devices.end())
            throw std::runtime_error("SNMP timeout");
        std::vector<netops::SnmpRow> out;
        for (const auto& row : found->second)
            if (row.oid.rfind(root + ".", 0) == 0)
                out.push_back(row);
        return out;
    }
};
void addPort(std::vector<netops::SnmpRow>& rows, const std::string& index, const std::string& name,
             std::uint64_t rx, std::uint64_t tx, bool up = true) {
    const std::string basic = ".1.3.6.1.2.1.2.2.1.", more = ".1.3.6.1.2.1.31.1.1.1.";
    rows.push_back({more + "1." + index, name});
    rows.push_back({more + "6." + index, std::to_string(rx)});
    rows.push_back({more + "10." + index, std::to_string(tx)});
    rows.push_back({more + "15." + index, "100"});
    rows.push_back({basic + "8." + index, up ? "1" : "2"});
    rows.push_back({basic + "14." + index, std::to_string(rx / 100000000)});
}
void snmp() {
    const Folder folder;
    FakeSnmp fake;
    auto& rows = fake.devices["10.0.0.2"];
    rows.push_back({".1.3.6.1.2.1.1.5.0", "sw1"});
    rows.push_back({".1.3.6.1.2.1.25.3.3.1.2.1", "30"});
    rows.push_back({".1.3.6.1.2.1.25.3.3.1.2.2", "50"});
    const auto base = rows;
    addPort(rows, "1", "Gi0/1", 5000000000, 1000);
    addPort(rows, "2", "Gi0/2", 10, 10);
    const auto walk = [&fake](const netops::SnmpProfile& p, const std::string& r, int t) {
        return fake(p, r, t);
    };
    {
        SnmpWatch watch(folder.text(), walk);
        require(refused([&] { watch.add("8.8.8.8", netops::SnmpVersion::V2c); }), "local only");
        watch.add("10.0.0.2", netops::SnmpVersion::V2c);
        const auto steady =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::steady_clock::now().time_since_epoch())
                                           .count());
        const auto utc = static_cast<std::uint64_t>(std::time(nullptr)) * 1000;
        rows = base;
        addPort(rows, "1", "Gi0/1", 5000000000 + 292500000, 1000); // 90 Mbit/s for 26 s
        addPort(rows, "2", "Gi0/2", 10, 10, false);
        watch.poll(steady + 26000, utc + 26000);
        const auto reading = watch.reading();
        require(reading.hosts.size() == 1 && reading.hosts[0].name == "sw1" &&
                    reading.hosts[0].state == HostState::Up &&
                    reading.hosts[0].metrics.at(0).second == 40,
                "device");
        const auto points = watch.series("10.0.0.2", "Gi0/1", 3600);
        require(points.size() == 1 && points[0].rxBytes > 11000000 && points[0].rxBytes < 11500000,
                "rate");
        std::string all;
        for (const auto& problem : reading.problems)
            all += problem.text + "\n";
        require(all.find("Gi0/1 uses 90%") != std::string::npos, "busy port: " + all);
        fake.devices.clear();
        watch.poll(steady + 52000, utc + 52000);
        require(watch.reading().problems.at(0).text == "SNMP stopped answering", "silence");
    }
    SnmpWatch again(folder.text(), walk);
    require(again.reading().hosts.size() == 1, "kept after a restart");
    again.remove("10.0.0.2");
    require(again.reading().hosts.empty(), "removed");
}
void switches() {
    const Folder folder;
    FakeSnmp fake;
    // sw1 port 1 leads to sw2; a computer hangs on sw1 port 2, another on sw2 port 5.
    const auto build = [](const std::string& name, const std::string& chassis) {
        const std::string lldp = ".1.0.8802.1.1.2.1.";
        return std::vector<netops::SnmpRow>{{".1.3.6.1.2.1.1.5.0", name},
                                            {lldp + "3.1.0", "4"},
                                            {lldp + "3.2.0", chassis},
                                            {lldp + "3.3.0", name}};
    };
    const std::string mac1("\x02\0\0\0\0\x01", 6), mac2("\x02\0\0\0\0\x02", 6);
    auto one = build("sw1", mac1), two = build("sw2", mac2);
    const auto cable = [](std::vector<netops::SnmpRow>& rows, const std::string& port,
                          const std::string& chassis, const std::string& far) {
        const std::string lldp = ".1.0.8802.1.1.2.1.";
        rows.push_back({lldp + "3.7.1.2." + port, "5"});
        rows.push_back({lldp + "3.7.1.3." + port, "p" + port});
        rows.push_back({lldp + "4.1.1.4.0." + port + ".1", "4"});
        rows.push_back({lldp + "4.1.1.5.0." + port + ".1", chassis});
        rows.push_back({lldp + "4.1.1.6.0." + port + ".1", "5"});
        rows.push_back({lldp + "4.1.1.7.0." + port + ".1", far});
    };
    cable(one, "1", mac2, "p9");
    cable(two, "9", mac1, "p1");
    const auto sees = [](std::vector<netops::SnmpRow>& rows, const std::string& root,
                         const std::string& last, const std::string& port) {
        rows.push_back({root + ".2.0.0.0.0." + last, port});
        rows.push_back({".1.3.6.1.2.1.17.1.4.1.2." + port, "100" + port});
        rows.push_back({".1.3.6.1.2.1.31.1.1.1.1.100" + port, "p" + port});
    };
    const std::string plain = ".1.3.6.1.2.1.17.4.3.1.2", vlan = ".1.3.6.1.2.1.17.7.1.2.2.1.2.10";
    sees(one, plain, "17", "2"); // 02:..:11
    sees(one, plain, "18", "1"); // 02:..:12 behind sw2
    sees(two, vlan, "18", "5");
    sees(two, vlan, "17", "9");
    fake.devices = {{"10.0.0.2", one}, {"10.0.0.3", two}};
    const auto walk = [&fake](const netops::SnmpProfile& p, const std::string& r, int t) {
        return fake(p, r, t);
    };
    MapDiscovery discovery(folder.text(), walk);
    discovery.work({"10.0.0.2", "10.0.0.50", "8.8.8.8"}, netops::SnmpVersion::V2c,
                   {{"02:00:00:00:00:02", "10.0.0.3"},
                    {"02:00:00:00:00:11", "10.0.0.11"},
                    {"02:00:00:00:00:12", "10.0.0.12"}});
    require(std::count(fake.asked.begin(), fake.asked.end(), "8.8.8.8") == 0,
            "the password never leaves the local network");
    require(std::count(fake.asked.begin(), fake.asked.end(), "10.0.0.3") > 0,
            "the neighbour is asked as well");
    AssetInput input;
    input.cables = TopologyStore(folder.text()).load();
    input.switches = MapDiscovery::addresses(folder.text());
    require(input.cables.size() == 4, std::to_string(input.cables.size()) + " cables");
    const AssetGraph graph(std::move(input));
    require(asset(graph, "10.0.0.2").name == "sw1" && asset(graph, "10.0.0.3").name == "sw2",
            "switches have addresses");
    const auto joined = [&](const std::string& a, const std::string& b) {
        return std::any_of(graph.edges().begin(), graph.edges().end(), [&](const auto& edge) {
            return (edge.from == a && edge.to == b) || (edge.from == b && edge.to == a);
        });
    };
    require(joined("10.0.0.2", "10.0.0.3") && joined("10.0.0.2", "10.0.0.11") &&
                joined("10.0.0.3", "10.0.0.12"),
            "each device hangs on its own port");
}
} // namespace

int main(int argc, char** argv) {
    const std::map<std::string, void (*)()> cases{
        {"addresses", addresses},   {"zabbix", zabbix},       {"prometheus", prometheus},
        {"checkmk", checkmk},       {"opmanager", opmanager}, {"graph", graph},
        {"outage", outage},         {"notes", notes},         {"settings", settings},
        {"elastic", elastic},       {"aisoc", aisoc},         {"desk", desk},
        {"workflow", workflow},     {"logs", logs},           {"attacks", attacks},
        {"automation", automation}, {"baseline", baseline},   {"poison", poison},
        {"tuning", tuning},         {"receiver", receiver},   {"snmp", snmp},
        {"switches", switches}};
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        cases.at(name)();
        std::cout << name << " OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
}
