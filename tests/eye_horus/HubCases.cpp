#include "HttpCall.h"
#include "SimulationMonitor.h"
#include "eye_horus/MonitorHub.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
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
        {"_source":{"@timestamp":"2027-01-02T03:00:00Z"}}]}})");
    require(found.size() == 3, "equal alerts are joined");
    require(found[0].address == "10.0.0.5" && found[0].severity == Severity::High &&
                found[0].text == "Shellshock attack (10.0.0.66) x2" && found[0].since == 1798858800,
            "Wazuh 4: " + found[0].text + " " + std::to_string(found[0].since));
    require(found[1].host == "db" && found[1].severity == Severity::Critical, "Wazuh 5");
    require(found[2].address == "10.0.0.7" && found[2].text == "Malware", "Elastic");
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
} // namespace

int main(int argc, char** argv) {
    const std::map<std::string, void (*)()> cases{
        {"addresses", addresses}, {"zabbix", zabbix},       {"prometheus", prometheus},
        {"checkmk", checkmk},     {"opmanager", opmanager}, {"graph", graph},
        {"outage", outage},       {"notes", notes},         {"settings", settings},
        {"elastic", elastic},     {"logs", logs},           {"attacks", attacks},
        {"receiver", receiver}};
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
