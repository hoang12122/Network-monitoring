#include "eye_horus/WebConsole.h"
#include "AiAssistant.h"
#include "JsonReader.h"
#include "MacResolver.h"
#include "NetworkDiagnostics.h"
#include "NetworkOperations.h"
#include "OperationsRuntime.h"
#include "PingMonitor.h"
#include "PortScanner.h"
#include "TcpPortMonitor.h"
#include "WifiTelemetry.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/Topology.h"

#include <algorithm>
#include <charconv>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace eyehorus {
namespace {
constexpr std::size_t kPortLimit = 128;

unsigned number(const HttpRequest& request, const std::string& name, unsigned fallback,
                unsigned low, unsigned high) {
    const auto text = request.value(name);
    if (text.empty())
        return fallback;
    unsigned result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || result < low ||
        result > high)
        throw std::invalid_argument(name + " must be a number from " + std::to_string(low) +
                                    " to " + std::to_string(high));
    return result;
}
std::vector<std::uint16_t> ports(const std::string& text) {
    std::set<std::uint16_t> found;
    for (std::size_t at = 0; at < text.size();) {
        if (text[at] == ' ' || text[at] == ',' || text[at] == ';') {
            ++at;
            continue;
        }
        unsigned port = 0;
        const auto parsed = std::from_chars(text.data() + at, text.data() + text.size(), port);
        if (parsed.ec != std::errc{} || port == 0 || port > 65535)
            throw std::invalid_argument("Ports are numbers from 1 to 65535, for example 22, 80");
        found.insert(static_cast<std::uint16_t>(port));
        at = static_cast<std::size_t>(parsed.ptr - text.data());
    }
    if (found.size() > kPortLimit)
        throw std::invalid_argument("At most " + std::to_string(kPortLimit) + " ports");
    return {found.begin(), found.end()};
}
std::string address(const HttpRequest& request) {
    const auto text = request.value("target");
    if (!NetworkDevice::isValidIPv4(text))
        throw std::invalid_argument("Enter an IPv4 address, for example 192.168.1.1");
    return text;
}
void writeLines(Json& json, const std::vector<std::string>& lines) {
    json.key("lines").open('[');
    for (const auto& line : lines)
        json.value(line);
    json.close(']');
}
void optionalNumber(Json& json, const std::string& name, double value) {
    json.key(name);
    if (value < 0)
        json.null();
    else
        json.value(value);
}
// "capture-1767225600.pcap": made by CaptureJob, never a path.
bool captureName(const std::string& name) {
    const std::string front = "capture-", back = ".pcap";
    return name.size() > front.size() + back.size() && name.size() < 64 &&
           name.compare(0, front.size(), front) == 0 &&
           name.compare(name.size() - back.size(), back.size(), back) == 0 &&
           name.substr(front.size(), name.size() - front.size() - back.size())
                   .find_first_not_of("0123456789") == std::string::npos;
}
std::string readFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("No such file");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
void writeEnd(Json& json, const std::string& name, const LinkEnd& end) {
    json.key(name).open('{').field("id", end.id).field("name", end.name).field("port", end.port);
    json.field("description", end.description).close('}');
}
} // namespace

std::string WebConsole::makeKey() {
    std::random_device random;
    const char* digits = "0123456789abcdef";
    std::string key;
    while (key.size() < 32)
        key += digits[random() & 15U];
    return key;
}
WebConsole::WebConsole(AppController& controller, TrafficRecorder& traffic, std::string key)
    : controller_(controller), traffic_(traffic), capture_(controller.getDataDir()),
      key_(std::move(key)),
      share_(controller.getDataDir(),
             [this](const HttpRequest& request) { return guestView(request); }),
      hub_(controller), ransom_(controller.getDataDir()), remote_(controller.getDataDir()) {
    registerReads();
    registerActions();
    registerEvidence();
    registerRansom();
    registerReport();
    controller_.setOnStateChanged([this] {
        ++revision_;
        changed_ = true;
    });
}
WebConsole::~WebConsole() {
    scheduler_.stop();
    controller_.setOnStateChanged(nullptr);
}

// --- Access ---

bool WebConsole::authorised(const HttpRequest& request) const {
    const auto given = request.values.count("key")
                           ? request.value("key")
                           : request.cookie("eye_horus_" + std::to_string(port_));
    if (given.size() != key_.size())
        return false;
    unsigned difference = 0;
    for (std::size_t i = 0; i < key_.size(); ++i)
        difference |= static_cast<unsigned char>(given[i]) ^ static_cast<unsigned char>(key_[i]);
    return difference == 0;
}
std::string WebConsole::makeTicket() {
    const std::lock_guard<std::mutex> lock(ticketMutex_);
    const auto now = Clock::now();
    for (auto it = tickets_.begin(); it != tickets_.end();)
        it = it->second < now ? tickets_.erase(it) : std::next(it);
    auto ticket = makeKey();
    tickets_[ticket] = now + std::chrono::minutes(1);
    return ticket;
}
bool WebConsole::takeTicket(const std::string& ticket) {
    const std::lock_guard<std::mutex> lock(ticketMutex_);
    const auto it = tickets_.find(ticket);
    const bool good = it != tickets_.end() && it->second >= Clock::now();
    if (it != tickets_.end())
        tickets_.erase(it);
    return good;
}
bool WebConsole::watched(bool followed) const {
    const auto last = Clock::time_point(Clock::duration(asked_.load()));
    return Clock::now() - last < std::chrono::seconds(followed && !second_ ? 10 : 90);
}
HttpResponse WebConsole::page(const HttpRequest& request) {
    HttpResponse response;
    const auto* asset = findWebAsset(request.path == "/" ? "/index.html" : request.path);
    if (!asset) {
        response.status = 404;
        response.body = "{\"error\":\"Not found\"}";
        return response;
    }
    response.type = asset->type;
    if (request.path == "/") {
        if (!authorised(request) && !takeTicket(request.value("open"))) {
            response.status = 403;
            response.type = "text/html; charset=utf-8";
            response.body =
                "<!doctype html><meta charset=utf-8><title>Eye Horus</title><p>Hãy mở địa chỉ đầy "
                "đủ mà Eye Horus in ra trong cửa sổ dòng lệnh, hoặc mở lại chương trình."
                "<p lang=en>Open the full address printed in the Eye Horus terminal window, or "
                "start the program again.";
            return response;
        }
        response.headers.emplace_back("Set-Cookie", "eye_horus_" + std::to_string(port_) + "=" +
                                                        key_ +
                                                        "; Path=/; HttpOnly; SameSite=Strict");
        response.headers.emplace_back(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src "
            "'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'");
    }
    response.body.assign(reinterpret_cast<const char*>(asset->bytes), asset->size);
    return response;
}
HttpResponse WebConsole::handle(const HttpRequest& request) {
    HttpResponse response;
    const auto refuse = [&](int status, const char* text) {
        response.status = status;
        response.body = Json().open('{').field("error", text).close('}').text();
        return response;
    };
    const auto port = std::to_string(port_);
    const auto host = request.header("host");
    // Another name here means a foreign site resolved to 127.0.0.1 (DNS rebinding).
    if (host != "127.0.0.1:" + port && host != "localhost:" + port)
        return refuse(403, "Wrong host name");
    const bool get = request.method == "GET";
    if (!get && request.method != "POST")
        return refuse(405, "Method not allowed");
    if (request.path.rfind("/api/", 0) != 0)
        return get ? page(request) : refuse(405, "Method not allowed");
    if (!authorised(request))
        return refuse(403, "This page belongs to an earlier run; open Eye Horus again");
    asked_ = Clock::now().time_since_epoch().count();
    const auto name = request.path.substr(5);
    if (get && (name == "export" || name == "captures/file" || name == "evidence/file"))
        return download(request);
    if (get && name == "report")
        return report(request);
    if (!get) {
        // Other sites cannot add this header without permission, which is never given.
        const auto origin = request.header("origin");
        if (request.header("x-eye-horus") != "1" || (!origin.empty() && origin != "http://" + host))
            return refuse(403, "Request did not come from Eye Horus");
    }
    const auto& table = get ? reads_ : actions_;
    const auto action = table.find(name);
    if (action == table.end())
        return refuse(404, "Not found");
    Json json;
    json.open('{');
    action->second(request, json);
    response.body = json.close('}').text();
    return response;
}
HttpResponse WebConsole::download(const HttpRequest& request) {
    HttpResponse response;
    const std::filesystem::path data(controller_.getDataDir());
    std::string name = request.value("name");
    if (request.path == "/api/export") {
        const bool assets = name == "assets";
        if (name == "audit" || name == "audit-log") {
            const AuditLog log(controller_.getDataDir());
            record("audit-export", name == "audit" ? "audit.csv" : "audit.jsonl");
            response.type = name == "audit" ? "text/csv; charset=utf-8" : "application/jsonl";
            response.body = name == "audit" ? log.csv() : log.raw();
            response.headers.emplace_back("Content-Disposition",
                                          std::string("attachment; filename=\"") +
                                              (name == "audit" ? "audit.csv\"" : "audit.jsonl\""));
            return response;
        }
        if (name != "devices" && name != "probes" && name != "events" && !assets)
            throw std::invalid_argument("Unknown table");
        save();
        name += ".csv";
        response.type = "text/csv; charset=utf-8";
        response.body = assets ? hub_.graph(weaknesses()).csv() : readFile(data / name);
    } else if (request.path == "/api/evidence/file") {
        if (!EvidencePackage::validId(name) || name.size() < 5 ||
            name.compare(name.size() - 4, 4, ".tar") != 0)
            throw std::invalid_argument("Unknown evidence file");
        response.type = "application/x-tar";
        response.body = readFile(EvidencePackage::root(data) / "exports" / name);
    } else {
        if (!captureName(name))
            throw std::invalid_argument("Unknown capture");
        response.type = "application/vnd.tcpdump.pcap";
        response.body = readFile(data / "captures" / name);
    }
    response.headers.emplace_back("Content-Disposition", "attachment; filename=\"" + name + "\"");
    return response;
}

// --- Background work ---

void WebConsole::setMonitoring(bool on, unsigned seconds) {
    const std::lock_guard<std::mutex> lock(schedulerMutex_);
    scheduler_.stop();
    interval_ = seconds;
    if (on)
        scheduler_.start(std::chrono::seconds(seconds), [this] {
            const auto snapshot = controller_.getSnapshot();
            const auto& devices = snapshot.getDevices();
            if (!controller_.isOperationRunning() &&
                std::any_of(devices.begin(), devices.end(),
                            [](const NetworkDevice& device) { return device.isEnabled(); }))
                controller_.startProbeCycle();
        });
    ++revision_;
}
void WebConsole::save() {
    controller_.saveAllData();
    changed_ = false;
    saved_ = std::chrono::steady_clock::now();
}
void WebConsole::saveWhenDue() {
    if (changed_ && !controller_.isOperationRunning() &&
        std::chrono::steady_clock::now() - saved_ > std::chrono::minutes(1))
        save();
}

// --- What the page reads ---

HttpResponse WebConsole::guestView(const HttpRequest& request) const {
    static const std::set<std::string> shown{"state", "traffic",  "network",
                                             "wifi",  "topology", "history"};
    HttpResponse response;
    const auto name = request.path.substr(5);
    if (request.method != "GET" || !shown.count(name)) {
        response.status = 403;
        response.body = "{\"error\":\"View only\"}";
        return response;
    }
    auto asked = request;
    asked.values["guest"] = "1";
    asked.values.erase("scan"); // a new Wi-Fi scan is an action
    Json json;
    json.open('{');
    reads_.at(name)(asked, json);
    response.body = json.close('}').text();
    return response;
}

void WebConsole::registerReads() {
    reads_["ping"] = [](const HttpRequest&, Json& json) { json.field("app", "eye-horus"); };
    // For a second start of the program, which opens this interface instead of its own.
    reads_["ticket"] = [this](const HttpRequest&, Json& json) {
        second_ = true;
        json.field("ticket", makeTicket());
    };
    reads_["share"] = [this](const HttpRequest&, Json& json) { share_.write(json); };
    reads_["state"] = [this](const HttpRequest& r, Json& json) { writeState(r, json); };
    reads_["traffic"] = [this](const HttpRequest& r, Json& json) { writeTraffic(r, json); };
    reads_["network"] = [this](const HttpRequest& r, Json& json) { writeNetwork(r, json); };
    reads_["wifi"] = [this](const HttpRequest& r, Json& json) { writeWifi(r, json); };
    reads_["topology"] = [this](const HttpRequest& r, Json& json) { writeTopology(r, json); };
    reads_["advisor"] = [this](const HttpRequest& r, Json& json) { writeAdvisor(r, json); };
    reads_["advisor/incident"] = [this](const HttpRequest& r, Json& json) {
        // A full incident dossier for one address: detect, evidence, contain (with undo), patch
        // and egress, ready to save. Eye Horus runs nothing.
        const auto target = r.value("address");
        if (target.empty())
            throw std::invalid_argument("Give an address to build an incident dossier for");
        const ToolAdvisor advisor;
        OasmResult oasm;
        {
            const std::lock_guard<std::mutex> lock(oasmMutex_);
            oasm = oasm_;
        }
        LocalAsm::merge(oasm, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
        const Investigation work(advisor, evidence(), ThisComputer::look(), std::move(oasm));
        const IncidentReport dossier(work.trace(target));
        record("incident", dossier.subject());
        json.field("subject", dossier.subject());
        json.field("markdownVi", dossier.markdown(true));
        json.field("markdownEn", dossier.markdown(false));
        json.field("dossierJson", dossier.json());
    };
    reads_["advisor/zerotrust"] = [this](const HttpRequest&, Json& json) {
        // The Zero Trust posture of everything Eye Horus has seen: a score, the weak points
        // (the vulnerability architecture) and the attack paths they open. It runs nothing.
        static constexpr const char* levels[] = {"info", "low", "medium", "high", "critical"};
        const ToolAdvisor advisor;
        OasmResult oasm;
        {
            const std::lock_guard<std::mutex> lock(oasmMutex_);
            oasm = oasm_;
        }
        LocalAsm::merge(oasm, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
        const ZeroTrust model(advisor, observed(), ThisComputer::look(), std::move(oasm));
        const ZeroTrustReport report = model.assess();
        json.field("score", report.score);
        json.field("hosts", report.hosts).field("ports", report.ports);
        json.key("findings").open('[');
        for (const auto& finding : report.findings) {
            json.open('{').field("subject", finding.subject);
            json.field("severity", levels[static_cast<std::size_t>(finding.severity)]);
            json.field("principleVi", principleName(finding.principle, true));
            json.field("principleEn", principleName(finding.principle, false));
            json.field("reasonVi", finding.reasonVi).field("reasonEn", finding.reasonEn);
            finding.proof.write(json.key("proof"));
            json.field("fixVi", finding.fixVi).field("fixEn", finding.fixEn);
            json.key("attacks").open('[');
            for (const auto& attack : finding.attacks) {
                const auto* tool = ToolAdvisor::find(attack.tool);
                json.open('{')
                    .field("methodVi", attack.methodVi)
                    .field("methodEn", attack.methodEn);
                json.field("tool", attack.tool).field("command", attack.command);
                json.field("installed", attack.installed);
                json.field("install", tool ? advisor.installCommand(*tool) : std::string())
                    .close('}');
            }
            json.close(']').field("outsideScope", finding.outsideScope).close('}');
        }
        json.close(']').key("pathsVi").open('[');
        for (const auto& path : report.pathsVi)
            json.value(path);
        json.close(']').key("pathsEn").open('[');
        for (const auto& path : report.pathsEn)
            json.value(path);
        json.close(']');
    };
    reads_["scope"] = [this](const HttpRequest& r, Json& json) { writeScope(r, json); };
    reads_["audit"] = [this](const HttpRequest& r, Json& json) { writeAudit(r, json); };
    reads_["asm"] = [this](const HttpRequest& r, Json& json) { writeAsm(r, json); };
    reads_["snmp"] = [this](const HttpRequest& r, Json& json) {
        hub_.writeSnmp(json);
        json.key("points").open('[');
        const auto seconds = number(r, "seconds", 3600, 60, 7776000);
        for (const auto& p : hub_.snmp().series(r.value("device"), r.value("port"), seconds))
            json.open('[').value(p.unixMs).value(p.rxBytes).value(p.txBytes).close(']');
        json.close(']');
    };
    reads_["siem"] = [this](const HttpRequest&, Json& json) { hub_.writeSiem(json); };
    reads_["flow"] = [this](const HttpRequest&, Json& json) { hub_.writeFlow(json, weaknesses()); };
    reads_["soc"] = [this](const HttpRequest&, Json& json) { hub_.writeCases(json, weaknesses()); };
    reads_["soc/report"] = [this](const HttpRequest& r, Json& json) {
        const auto item = hub_.desk().find(r.value("id"));
        record("case-file", item.id + " " + item.asset);
        json.field("vi", SocDesk::report(item, true)).field("en", SocDesk::report(item, false));
    };
    reads_["hub"] = [this](const HttpRequest&, Json& json) { hub_.write(json, weaknesses()); };
    reads_["capture"] = [this](const HttpRequest& r, Json& json) { writeCaptures(r, json); };
    reads_["history"] = [this](const HttpRequest& r, Json& json) {
        const auto port = static_cast<std::uint16_t>(number(r, "port", 0, 1, 65535));
        writeLines(json,
                   netops::OperationsJournal::report(controller_.getDataDir(), address(r), {port}));
    };
}
void WebConsole::writeState(const HttpRequest& request, Json& json) const {
    const auto revision = revision_.load();
    json.field("revision", revision);
    if (request.value("revision") == std::to_string(revision))
        return; // nothing new since the page last asked
    const auto snapshot = controller_.getSnapshot();
    const auto& stats = snapshot.getStats();
#if defined(_WIN32)
    json.field("platform", "windows");
#elif defined(__APPLE__)
    json.field("platform", "macos");
#else
    json.field("platform", "linux");
#endif
    const bool guest = request.value("guest") == "1";
    json.field("dataDir", guest ? std::string() : controller_.getDataDir());
    json.field("journal", netops::OperationsJournal::supported());
    json.field("busy", snapshot.isScanning())
        .field("message", guest ? std::string() : snapshot.getStatusMessage());
    json.field("subnet", snapshot.getActiveSubnet());
    json.field("monitoring", scheduler_.running()).field("interval", interval_.load());
    json.field("online", stats.getOnlineCount()).field("offline", stats.getOfflineCount());
    optionalNumber(json, "meanRtt", stats.getMeanRttMs());
    json.field("responseRate", stats.getResponseRatePercent());

    std::map<std::string, std::vector<ProbeResult>> history;
    for (const auto& probe : snapshot.getRecentProbes())
        history[probe.getIpAddress()].push_back(probe);
    const auto& devices = snapshot.getDevices();
    const std::size_t points = devices.size() <= 24 ? 120 : 30;
    json.key("devices").open('[');
    for (const auto& device : devices) {
        const auto& own = history[device.getIpv4()];
        const auto health = nethealth::HealthEvaluator::evaluate(
            device.getIpv4(), device.isEnabled(), device.getPorts(), own);
        json.open('{').field("id", device.getId()).field("name", device.getName());
        json.field("ip", device.getIpv4()).field("enabled", device.isEnabled());
        json.field("notes", guest ? std::string() : device.getNotes());
        json.key("ports").open('[');
        for (const auto port : device.getPorts())
            json.value(port);
        json.close(']');
        static constexpr const char* names[] = {"online", "degraded", "down",
                                                "error",  "unknown",  "off"};
        json.field("health", names[static_cast<std::size_t>(health.status())]);
        optionalNumber(json, "rtt", health.currentRtt());
        optionalNumber(json, "mean", health.meanRtt());
        optionalNumber(json, "min", health.minRtt());
        optionalNumber(json, "max", health.maxRtt());
        optionalNumber(json, "p95", health.p95Rtt());
        optionalNumber(json, "jitter", health.jitter());
        optionalNumber(json, "loss", health.validChecks() ? health.lossPercent() : -1.0);
        json.field("checks", health.validChecks()).field("seen", health.lastSeen());
        json.field("checked", health.lastCheck());
        json.key("services").open('[');
        for (const auto& service : health.services()) {
            json.open('{').field("port", service.first);
            json.field("status", probeStatusToString(service.second.getStatus()));
            optionalNumber(json, "rtt", service.second.getRttMs());
            json.close('}');
        }
        json.close(']').key("history").open('[');
        std::vector<const ProbeResult*> pings;
        for (const auto& probe : own)
            if (probe.getProtocol() == Protocol::Icmp)
                pings.push_back(&probe);
        for (auto i = pings.size() > points ? pings.size() - points : 0; i < pings.size(); ++i) {
            json.open('[').value(pings[i]->getTimestamp());
            if (pings[i]->isResponding() && pings[i]->hasValidRtt())
                json.value(pings[i]->getRttMs());
            else
                json.null();
            json.close(']');
        }
        json.close(']').close('}');
    }
    json.close(']').key("alerts").open('[');
    const auto& alerts = snapshot.getAlerts();
    const std::size_t shown = std::min<std::size_t>(alerts.size(), 500);
    for (auto it = alerts.rbegin(); it != alerts.rbegin() + static_cast<std::ptrdiff_t>(shown);
         ++it)
        json.open('{')
            .field("ip", it->getIpAddress())
            .field("message", it->getMessage())
            .field("time", it->getTimestamp())
            .field("active", it->isActive())
            .close('}');
    json.close(']');
}
void WebConsole::writeTraffic(const HttpRequest& request, Json& json) const {
    const auto all = traffic_.interfaces();
    json.key("interfaces").open('[');
    for (const auto& item : all) {
        json.open('{').field("name", item.total.name).field("label", item.total.label);
        json.field("rx", item.now.rxBytes).field("tx", item.now.txBytes);
        json.field("rxPackets", item.now.rxPackets).field("txPackets", item.now.txPackets);
        json.field("rxTotal", item.sessionRx).field("txTotal", item.sessionTx);
        json.field("rxSinceBoot", item.total.rx).field("txSinceBoot", item.total.tx);
        json.field("errors", item.total.rxErrors + item.total.txErrors).close('}');
    }
    json.close(']').key("points").open('[');
    const auto seconds = number(request, "seconds", 300, 60, 2592000);
    for (const auto& p : traffic_.series(request.value("interface"), seconds))
        json.open('[')
            .value(p.unixMs)
            .value(p.rxBytes)
            .value(p.txBytes)
            .value(p.rxPackets)
            .value(p.txPackets)
            .close(']');
    json.close(']');
}
void WebConsole::writeNetwork(const HttpRequest& request, Json& json) const {
    const auto env = netops::NetworkEnvironment::collect();
    json.key("interfaces").open('[');
    for (const auto& item : env.interfaces())
        json.open('{')
            .field("name", item.name())
            .field("ip", item.ip())
            .field("cidr", item.cidr().text())
            .field("hosts", item.cidr().hostCount())
            .field("scan", env.allowedDiscovery(item.cidr()))
            .close('}');
    json.close(']').key("routes").open('[');
    for (const auto& route : env.routes())
        json.open('{')
            .field("interface", route.interfaceName())
            .field("gateway", route.gateway())
            .field("network", route.network().text())
            .field("metric", route.metric())
            .close('}');
    json.close(']').key("dns").open('[');
    for (const auto& server : env.dns())
        json.value(server);
    json.close(']').key("neighbors").open('[');
    if (request.value("guest") != "1")
        for (const auto& item : netops::NeighborInventory::collect())
            json.open('{')
                .field("ip", item.ip())
                .field("mac", item.mac())
                .field("interface", item.interfaceName())
                .close('}');
    json.close(']');
    // The interface of the default route, by the name the traffic counters use.
    std::string main;
    unsigned best = ~0U;
    for (const auto& route : env.routes())
        if (route.network().prefix() == 0 && route.metric() < best) {
            best = route.metric();
            main = route.interfaceName();
        }
    if (main.rfind("ifIndex=", 0) == 0)
        main = "ifindex:" + main.substr(8);
    json.field("main", main).field("host", localHostEnd("", "").name);
    const auto scope = env.automaticScope();
    json.field("scope", scope ? scope->text() : "");
}
void WebConsole::writeWifi(const HttpRequest& request, Json& json) const {
    const auto amount = [&](const char* name, int value) {
        json.key(name);
        if (value == -1)
            json.null();
        else
            json.value(value);
    };
    const bool guest = request.value("guest") == "1";
    json.field("backend", WifiTelemetry::backendName()).key("adapters").open('[');
    for (const auto& s : WifiTelemetry::collect()) {
        json.open('{').field("name", s.interfaceName()).field("connected", s.connected());
        json.field("ssid", s.ssid()).field("bssid", guest ? "" : s.bssid()).field("note", s.note());
        amount("signal", s.signalPercent());
        amount("rssi", s.rssiDbm());
        amount("noise", s.noiseDbm());
        amount("frequency", s.frequencyMhz());
        optionalNumber(json, "txRate", s.txRateMbps());
        optionalNumber(json, "rxRate", s.rxRateMbps());
        json.close('}');
    }
    const auto scan = WifiTelemetry::scan(request.value("scan") == "1");
    json.close(']').field("fresh", scan.fresh).field("note", scan.note);
    json.key("networks").open('[');
    for (const auto& n : scan.networks) {
        json.open('{')
            .field("ssid", n.ssid)
            .field("bssid", guest ? "" : n.bssid)
            .field("band", n.band());
        json.field("channel", n.channel()).field("connected", n.associated);
        amount("rssi", n.rssiDbm.value_or(-1));
        amount("signal", n.signalPercent.value_or(-1));
        json.close('}');
    }
    json.close(']');
}
void WebConsole::writeTopology(const HttpRequest&, Json& json) const {
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    json.field("snmp", netops::nativeSnmpSupported()).key("links").open('[');
    for (const auto& item : buildTopology(TopologyStore(controller_.getDataDir()).load(), now)) {
        json.open('{');
        writeEnd(json, "local", item.link.local);
        writeEnd(json, "remote", item.link.remote);
        static constexpr const char* names[] = {"both", "one", "multiple", "stale"};
        json.field("address", item.link.address).field("source", item.link.source);
        json.field("seen", item.link.observedAt);
        json.field("status", names[static_cast<std::size_t>(item.status)]).close('}');
    }
    json.close(']');
}
OasmResult WebConsole::weaknesses() const {
    const std::lock_guard<std::mutex> lock(oasmMutex_);
    return oasm_;
}
AdvisorContext WebConsole::observed() const {
    const auto snapshot = controller_.getSnapshot();
    auto context = advisorContext(snapshot.getRecentProbes(), snapshot.getAlerts());
    context.authorised = ScanScope::checker(controller_.getDataDir());
    return context;
}
AdvisorContext WebConsole::evidence() const {
    auto context = observed();
    context.signs = hub_.signs(weaknesses());
    return context;
}
void WebConsole::readOasm(Json& json) {
    auto result = OasmClient::fetch();
    json.field("count", result.findings.size()).field("complete", result.complete);
    json.field("ports", result.services.size()).field("portsRead", result.servicesRead);
    const std::lock_guard<std::mutex> lock(oasmMutex_);
    oasm_ = std::move(result);
}
void WebConsole::previewReports(const HttpRequest& request, Json& json) {
    auto reports = Investigation::reports(ToolAdvisor(), observed(), request.value("lang") != "en");
    json.field("host", OasmClient::reportHost()).field("count", reports.size());
    json.key("lines").open('[');
    for (const auto& line : oasmReportLines(reports, request.value("lang") != "en"))
        json.value(line);
    json.close(']');
    const std::lock_guard<std::mutex> lock(oasmMutex_);
    reports_ = std::move(reports);
}
void WebConsole::sendReports(Json& json) {
    std::vector<OasmReport> reports;
    {
        const std::lock_guard<std::mutex> lock(oasmMutex_);
        reports.swap(reports_);
    }
    if (reports.empty())
        throw std::invalid_argument("Look at what will be sent first");
    const auto sent = OasmClient::send(reports);
    json.field("created", sent.created).field("updated", sent.updated);
    json.field("rejected", sent.rejected);
}
void WebConsole::previewAisoc(const HttpRequest& request, Json& json) {
    const bool vi = request.value("lang") != "en";
    auto reports = hub_.attackReports(vi);
    const auto more = Investigation::reports(ToolAdvisor(), observed(), vi);
    reports.insert(reports.end(), more.begin(), more.end());
    json.field("count", reports.size()).key("lines").open('[');
    for (const auto& line : oasmReportLines(reports, vi))
        json.value(line);
    json.close(']');
    const std::lock_guard<std::mutex> lock(oasmMutex_);
    aisocReports_ = std::move(reports);
}
void WebConsole::sendAisoc(Json& json) {
    std::vector<OasmReport> reports;
    {
        const std::lock_guard<std::mutex> lock(oasmMutex_);
        reports.swap(aisocReports_);
    }
    if (reports.empty())
        throw std::invalid_argument("Look at what will be sent first");
    json.field("sent", hub_.sendAisoc(reports));
}
void WebConsole::writeCase(Json& json, const ToolAdvisor& advisor, const InvestigationCase& item) {
    static constexpr const char* levels[] = {"info", "low", "medium", "high", "critical"};
    json.open('{').field("subject", item.subject);
    json.field("severity", levels[static_cast<std::size_t>(item.severity)]);
    json.key("reasonsVi").open('[');
    for (const auto& text : item.reasonsVi)
        json.value(text);
    json.close(']').key("reasonsEn").open('[');
    for (const auto& text : item.reasonsEn)
        json.value(text);
    json.close(']').key("proofs").open('[');
    for (const auto& proof : item.proofs)
        proof.write(json);
    json.close(']').key("steps").open('[');
    for (const auto& step : item.steps) {
        const auto* tool = ToolAdvisor::find(step.tool);
        json.open('{').field("phaseVi", phaseName(step.phase, true));
        json.field("phaseEn", phaseName(step.phase, false));
        json.field("textVi", step.textVi).field("textEn", step.textEn);
        json.field("tool", step.tool).field("command", step.command).field("undo", step.undo);
        json.field("installed", step.installed);
        json.field("install", tool ? advisor.installCommand(*tool) : std::string()).close('}');
    }
    json.close(']').key("attacks").open('[');
    for (const auto& attack : item.attacks) {
        const auto* tool = ToolAdvisor::find(attack.tool);
        json.open('{').field("methodVi", attack.methodVi).field("methodEn", attack.methodEn);
        json.field("tool", attack.tool).field("command", attack.command);
        json.field("installed", attack.installed);
        json.field("install", tool ? advisor.installCommand(*tool) : std::string()).close('}');
    }
    json.close(']').field("outsideScope", item.outsideScope).close('}');
}
void WebConsole::writeAdvisor(const HttpRequest& request, Json& json) const {
    const ToolAdvisor advisor;
    OasmResult oasm;
    {
        const std::lock_guard<std::mutex> lock(oasmMutex_);
        oasm = oasm_;
    }
    // Findings from a local scan (eye_horus --asm scan) stored on disk.
    LocalAsm::merge(oasm, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
    const Investigation work(advisor, evidence(), ThisComputer::look(), std::move(oasm));
    if (request.values.count("trace")) {
        const auto item = work.trace(request.value("trace"));
        record("trace", item.subject);
        json.key("case");
        writeCase(json, advisor, item);
        return;
    }
    json.key("cases").open('[');
    for (const auto& item : work.cases())
        writeCase(json, advisor, item);
    json.close(']');
    json.field("oasm", OasmClient::supported() && OasmClient::configured());
    json.field("oasmBuilt", OasmClient::supported());
    json.field("oasmReports", OasmClient::supported() && OasmClient::reportsConfigured());
    json.field("system", advisor.system()).field("security", advisor.securitySystem());
    // AI status. The free default is a local Ollama model; detect it once here.
    const bool aiBuilt = netops::AiAssistant::supported();
    const bool aiLocal = netops::AiAssistant::usesLocal();
    const std::string aiActiveModel = aiBuilt ? netops::AiAssistant::activeModel() : std::string();
    const bool aiReady =
        aiBuilt && (aiLocal ? !aiActiveModel.empty() : netops::AiAssistant::configured());
    json.field("ai", aiReady);
    json.field("aiBuilt", aiBuilt);
    json.field("aiProvider", netops::AiAssistant::provider());
    json.field("aiModel", aiActiveModel);
    json.field("aiKeyName", netops::AiAssistant::keyName());
    json.field("aiLocal", aiLocal);
    json.key("suggestions").open('[');
    for (const auto& item : advisor.suggest(observed())) {
        const auto* tool = ToolAdvisor::find(item.tool);
        json.open('{').field("reasonVi", item.reasonVi).field("reasonEn", item.reasonEn);
        json.field("actionVi", item.actionVi).field("actionEn", item.actionEn);
        json.field("tool", item.tool).field("command", item.command);
        json.field("installed", item.installed);
        json.field("install", tool ? advisor.installCommand(*tool) : std::string()).close('}');
    }
    json.close(']').key("tools").open('[');
    const auto& all = ToolAdvisor::catalog();
    for (std::size_t i = 0; i < all.size(); ++i) {
        static constexpr const char* sides[] = {"observe", "defend", "assess", "exploit"};
        json.open('{').field("name", all[i].name).field("installed", advisor.installed(i));
        json.field("side", sides[static_cast<std::size_t>(all[i].side)]);
        json.field("purposeVi", all[i].purposeVi).field("purposeEn", all[i].purposeEn);
        json.field("command", all[i].command).field("link", all[i].link);
        json.field("defenceVi", all[i].defenceVi).field("defenceEn", all[i].defenceEn);
        json.field("install", advisor.installCommand(all[i])).close('}');
    }
    json.close(']');
}
namespace {
// The scanners the native attack-surface module drives, and whether each is
// installed on this machine, as a JSON array under "scanners".
void writeScanners(Json& json) {
    json.key("scanners").open('[');
    for (const auto& tool : LocalAsm::tools()) {
        json.open('{').field("name", tool.name).field("installed", tool.installed);
        json.field("package", tool.package).close('}');
    }
    json.close(']');
}
} // namespace
void WebConsole::writeAsm(const HttpRequest&, Json& json) const {
    writeScanners(json);
    json.field("sqlite", LocalAsm::sqliteBacked());
}
void WebConsole::scanAsm(const HttpRequest& request, Json& json) const {
    const auto target = request.value("target");
    if (!LocalAsm::validTarget(target))
        throw std::invalid_argument("Target: a host name, IPv4 or IPv4/CIDR only");
    const auto& folder = controller_.getDataDir();
    const auto planned = LocalAsm::commandsFor(target);
    if (planned.empty() && ScanScope::load(folder).allows(target))
        throw std::runtime_error("No scanner is installed (nmap, naabu or nuclei)");
    std::string tools;
    for (const auto& tool : LocalAsm::tools())
        if (tool.installed)
            tools += (tools.empty() ? "" : ", ") + tool.name;
    ScanScope::authorise(folder, "scan", target, tools);
    const AuditLog log(folder);
    OasmResult result;
    try {
        result = LocalAsm::scan(target);
        LocalAsm::save(LocalAsm::defaultPath(folder), target, result);
    } catch (const std::exception& e) {
        log.write("scan", target, "failed", e.what());
        throw;
    }
    log.write("scan", target, "done",
              std::to_string(result.services.size()) + " open ports, " +
                  std::to_string(result.findings.size()) + " weaknesses");
    json.field("target", target);
    json.field("findings", result.findings.size()).field("services", result.services.size());
    json.key("commands").open('[');
    for (const auto& command : planned)
        json.value(command);
    json.close(']');
    writeScanners(json);
}
void WebConsole::writeScope(const HttpRequest& request, Json& json) const {
    const auto scope = ScanScope::load(controller_.getDataDir());
    json.field("damaged", scope.damaged());
    if (request.values.count("check"))
        json.field("allowed", scope.allows(request.value("check")));
    json.key("entries").open('[');
    for (const auto& entry : scope.entries())
        json.open('{')
            .field("target", entry.target)
            .field("note", entry.note)
            .field("by", entry.by)
            .field("added", entry.added)
            .close('}');
    json.close(']').key("networks").open('[');
    std::set<std::string> shown;
    const auto env = netops::NetworkEnvironment::collect();
    for (const auto& item : env.interfaces()) {
        const auto network = item.cidr().text();
        if (network.rfind("127.", 0) != 0 && !scope.allows(network) && shown.insert(network).second)
            json.value(network);
    }
    json.close(']');
}
void WebConsole::writeAudit(const HttpRequest& request, Json& json) const {
    const bool vi = request.value("lang") != "en";
    const AuditLog log(controller_.getDataDir());
    const auto check = log.check();
    json.field("intact", check.intact).field("count", check.count).field("seal", check.seal);
    json.field("problem", vi ? check.problemVi : check.problemEn);
    const auto entries = log.entries();
    const auto most = std::size_t{number(request, "most", 200, 1, 5000)};
    json.key("entries").open('[');
    for (std::size_t i = entries.size(); i-- > 0 && entries.size() - i <= most;) {
        const auto& e = entries[i];
        json.open('{').field("serial", e.serial).field("time", e.time);
        json.field("user", e.user).field("host", e.host).field("via", e.via);
        json.field("action", AuditLog::actionName(e.action, vi)).field("target", e.target);
        json.field("state", e.result).field("result", AuditLog::resultName(e.result, vi));
        json.field("detail", e.detail).close('}');
    }
    json.close(']');
}
void WebConsole::record(const std::string& action, const std::string& target,
                        const std::string& detail) const {
    AuditLog(controller_.getDataDir()).write(action, target, "done", detail);
}
void WebConsole::writeCaptures(const HttpRequest& request, Json& json) const {
    json.key("job");
    capture_.write(json);
    if (request.value("list") != "1")
        return;
    std::string problem;
    json.key("interfaces").open('[');
    for (const auto& item : netops::PacketTelemetry::describedInterfaces(&problem))
        json.open('{')
            .field("name", item.name)
            .field("description", item.description)
            .field("mac", item.mac)
            .close('}');
    json.close(']').field("problem", problem).key("files").open('[');
    std::vector<std::string> files;
    std::error_code ec;
    for (std::filesystem::directory_iterator
             it(std::filesystem::path(controller_.getDataDir()) / "captures", ec),
         end;
         !ec && it != end; it.increment(ec))
        if (captureName(it->path().filename().string()))
            files.push_back(it->path().filename().string());
    std::sort(files.rbegin(), files.rend());
    for (const auto& file : files)
        json.value(file);
    json.close(']');
}

// --- What the page can do ---

void WebConsole::registerActions() {
    const auto ok = [](Json& json, bool done) { json.field("ok", done); };
    actions_["monitor"] = [this, ok](const HttpRequest& r, Json& json) {
        const auto seconds = number(r, "interval", interval_, 5, 3600);
        setMonitoring(r.value("on") == "1", seconds);
        ok(json, true);
    };
    actions_["probe"] = [this, ok](const HttpRequest&, Json& json) {
        ok(json, controller_.startProbeCycle());
    };
    actions_["cancel"] = [this, ok](const HttpRequest&, Json& json) {
        controller_.cancelActiveOperation();
        ok(json, true);
    };
    actions_["discover"] = [this, ok](const HttpRequest& r, Json& json) {
        const auto cidr = netops::Cidr::parse(r.value("cidr"));
        if (!cidr || !netops::NetworkEnvironment::collect().allowedDiscovery(*cidr))
            throw std::invalid_argument(
                "Choose a network this computer is connected to, of at most 1024 addresses");
        // The controller checks as well and logs the start; here the page gets the reason.
        if (!ScanScope::load(controller_.getDataDir()).allows(cidr->text()))
            ScanScope::authorise(controller_.getDataDir(), "discover", cidr->text());
        ok(json, controller_.startLanDiscovery(cidr->text()));
    };
    actions_["device"] = [this](const HttpRequest& r, Json& json) { saveDevice(r, json); };
    actions_["device/delete"] = [this, ok](const HttpRequest& r, Json& json) {
        bool all = true;
        std::istringstream ids(r.value("ids"));
        for (std::string id; std::getline(ids, id, ',');) {
            HttpRequest one;
            one.values["id"] = id;
            all = controller_.removeDevice(static_cast<int>(number(one, "id", 0, 1, 1000000000))) &&
                  all;
        }
        save();
        ok(json, all);
    };
    actions_["alerts/clear"] = [this](const HttpRequest&, Json& json) {
        json.field("removed", controller_.clearResolvedAlerts());
        save();
    };
    actions_["capture"] = [this](const HttpRequest& r, Json& json) { startCapture(r, json); };
    actions_["capture/stop"] = [this, ok](const HttpRequest&, Json& json) {
        capture_.stop();
        ok(json, true);
    };
    actions_["topology/snmp"] = [this](const HttpRequest& r, Json& json) {
        const netops::SnmpProfile profile(address(r), r.value("version") == "3"
                                                          ? netops::SnmpVersion::V3
                                                          : netops::SnmpVersion::V2c);
        std::string name;
        const auto now =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count());
        const auto links =
            linksFromLldpMib(netops::snmpWalk(profile, ".1.0.8802.1.1.2.1"), now, &name);
        TopologyStore(controller_.getDataDir()).replaceDevice(links.front().local.id, links);
        MapDiscovery::remember(controller_.getDataDir(), links.front().local.id, profile.address());
        json.field("name", name)
            .field("links", links.front().remote.id.empty() ? 0U : links.size());
    };
    actions_["tool"] = [this](const HttpRequest& r, Json& json) { runTool(r, json); };
    actions_["scope/add"] = [this](const HttpRequest& r, Json& json) {
        json.field(
            "target",
            ScanScope::add(controller_.getDataDir(), r.value("target"), r.value("note")).target);
    };
    actions_["scope/remove"] = [this, ok](const HttpRequest& r, Json& json) {
        ScanScope::remove(controller_.getDataDir(), r.value("target"));
        ok(json, true);
    };
    actions_["asm/scan"] = [this](const HttpRequest& r, Json& json) { scanAsm(r, json); };
    actions_["advisor/oasm"] = [this](const HttpRequest&, Json& json) { readOasm(json); };
    actions_["advisor/oasm/preview"] = [this](const HttpRequest& r, Json& json) {
        previewReports(r, json);
    };
    actions_["advisor/oasm/send"] = [this](const HttpRequest&, Json& json) { sendReports(json); };
    // Ask the assistant one question, grounded in what Eye Horus has found. The question is
    // either the user's own, or a planning request framed from a target they named.
    const auto askAssistant = [this](const std::string& question, const HttpRequest& r,
                                     Json& json) {
        // The findings the assistant reasons over: OASM (if read) plus the local scan store, so
        // a plan follows what was actually scanned.
        OasmResult findings;
        {
            const std::lock_guard<std::mutex> lock(oasmMutex_);
            findings = oasm_;
        }
        LocalAsm::merge(findings, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
        // Earlier turns, so the chat can follow up. Sent as a JSON array of {role,text}.
        std::vector<netops::ChatTurn> history;
        const auto raw = r.value("history");
        if (!raw.empty() && raw.size() < 60000) {
            try {
                const auto doc = netops::JsonValue::parse(raw, "chat history");
                for (const auto& item : doc.items)
                    history.push_back({item.string("role"), item.string("text")});
            } catch (const std::exception&) {
                // Ignore a malformed history; answer the question on its own.
            }
        }
        json.field("answer",
                   netops::AiAssistant::ask(
                       question, aiContext(ToolAdvisor(), observed(), findings), history));
    };
    actions_["advisor/ask"] = [this, askAssistant](const HttpRequest& r, Json& json) {
        const auto question = r.value("question");
        if (question.empty() || question.size() > 4000)
            throw std::invalid_argument("Write a question of at most 4000 characters");
        // Questions are not refused, but targets they name go on record.
        std::string named;
        for (const auto& target : ScanScope::targetsIn(question))
            named += (named.empty() ? "" : ", ") + target;
        record("ask", named);
        askAssistant(question, r, json);
    };
    actions_["advisor/plan"] = [this, askAssistant](const HttpRequest& r, Json& json) {
        // A target described in words becomes a step-by-step plan; the operator runs each step.
        const auto scope = r.value("scope");
        if (scope.empty() || scope.size() > 2000)
            throw std::invalid_argument("Write a target of at most 2000 characters");
        ScanScope::authoriseText(controller_.getDataDir(), "plan", scope);
        askAssistant(netops::AiAssistant::planQuestion(scope), r, json);
    };
    actions_["hub/connect"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.connect(r.value("system"), r.values);
        ok(json, true);
    };
    actions_["hub/disconnect"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.disconnect(r.value("system"));
        ok(json, true);
    };
    const auto seconds = [] { return static_cast<std::uint64_t>(std::time(nullptr)); };
    actions_["soc/move"] = [this, ok, seconds](const HttpRequest& r, Json& json) {
        hub_.desk().move(r.value("id"), r.value("status"), r.value("reason"), seconds());
        hub_.desk().save();
        ok(json, true);
    };
    actions_["soc/step"] = [this, ok, seconds](const HttpRequest& r, Json& json) {
        hub_.desk().step(r.value("id"), r.value("vi"), r.value("en"), r.value("state"), seconds());
        hub_.desk().save();
        ok(json, true);
    };
    actions_["soc/note"] = [this, ok, seconds](const HttpRequest& r, Json& json) {
        hub_.desk().comment(r.value("id"), r.value("text"), seconds());
        hub_.desk().save();
        ok(json, true);
    };
    actions_["soc/ai"] = [this, ok, seconds](const HttpRequest& r, Json& json) {
        const auto item = hub_.desk().find(r.value("id"));
        const auto text =
            netops::AiAssistant::ask(SocDesk::question(item, r.value("lang") != "en"), "");
        hub_.desk().opinion(item.id, text, seconds());
        hub_.desk().save();
        ok(json, true);
    };
    actions_["hub/aisoc/preview"] = [this](const HttpRequest& r, Json& json) {
        previewAisoc(r, json);
    };
    actions_["hub/aisoc/send"] = [this](const HttpRequest&, Json& json) { sendAisoc(json); };
    actions_["hub/refresh"] = [this, ok](const HttpRequest&, Json& json) {
        hub_.refresh();
        ok(json, true);
    };
    actions_["hub/metrics"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.setMetrics(r.value("on") == "1");
        ok(json, true);
    };
    const auto snmpVersion = [](const HttpRequest& r) {
        return r.value("version") == "3" ? netops::SnmpVersion::V3 : netops::SnmpVersion::V2c;
    };
    actions_["snmp/account"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.setSnmpAccount(r.values, r.value("forget") == "1");
        ok(json, true);
    };
    actions_["snmp/add"] = [this, ok, snmpVersion](const HttpRequest& r, Json& json) {
        hub_.snmp().add(address(r), snmpVersion(r));
        ok(json, true);
    };
    actions_["snmp/remove"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.snmp().remove(r.value("address"));
        ok(json, true);
    };
    actions_["map/discover"] = [this, ok, snmpVersion](const HttpRequest& r, Json& json) {
        record("map", "SNMP");
        hub_.discover(snmpVersion(r));
        ok(json, true);
    };
    actions_["siem/set"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.setSiem(r.value("on") == "1", r.value("forward"));
        ok(json, true);
    };
    actions_["siem/close"] = [this, ok](const HttpRequest& r, Json& json) {
        const bool found = hub_.siem().close(r.value("id"));
        hub_.siem().save();
        ok(json, found);
    };
    actions_["siem/normal"] = [this, ok](const HttpRequest& r, Json& json) {
        const bool found = hub_.siem().normal(r.value("id"));
        hub_.siem().save();
        ok(json, found);
    };
    actions_["siem/learn"] = [this, ok](const HttpRequest& r, Json& json) {
        const auto what = r.value("do");
        if (what == "start")
            hub_.siem().learn(number(r, "days", Baseline::kUsual, 1, Baseline::kLongest));
        else if (what == "finish" || what == "cancel")
            hub_.siem().stopLearning(what == "finish");
        else
            throw std::invalid_argument("Unknown action");
        hub_.siem().save();
        ok(json, true);
    };
    actions_["siem/habit"] = [this, ok](const HttpRequest& r, Json& json) {
        const bool found = r.value("accept") == "1" ? hub_.siem().acceptRepeated(r.value("name"))
                                                    : hub_.siem().forget(r.value("name"));
        hub_.siem().save();
        ok(json, found);
    };
    actions_["siem/tune"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.siem().tune(r.values);
        hub_.siem().save();
        ok(json, true);
    };
    actions_["siem/except"] = [this, ok](const HttpRequest& r, Json& json) {
        bool done = true;
        if (r.value("remove") == "1") {
            done =
                hub_.siem().removeException(r.value("rule"), r.value("source"), r.value("address"));
        } else {
            Exception exception;
            exception.rule = r.value("rule");
            exception.source = r.value("source");
            exception.address = r.value("address");
            exception.note = r.value("note");
            if (const auto hours = number(r, "hours", 0, 0, 24 * 366))
                exception.until =
                    static_cast<std::uint64_t>(std::time(nullptr)) + std::uint64_t{hours} * 3600;
            hub_.siem().except(exception);
        }
        hub_.siem().save();
        ok(json, done);
    };
    actions_["siem/allow"] = [this, ok](const HttpRequest& r, Json& json) {
        hub_.siem().allow(r.value("rule"), r.value("address"), r.value("on") == "1");
        hub_.siem().save();
        ok(json, true);
    };
    actions_["hub/note"] = [this, ok](const HttpRequest& r, Json& json) {
        AssetNote note;
        note.owner = r.value("owner");
        note.location = r.value("location");
        note.role = r.value("role");
        note.importance = number(r, "importance", 0, 0, 2);
        for (const auto* text : {&note.owner, &note.location, &note.role})
            if (text->size() > 200)
                throw std::invalid_argument("At most 200 characters in each field");
        hub_.setNote(r.value("asset"), note);
        ok(json, true);
    };
    actions_["share/start"] = [this, ok](const HttpRequest& r, Json& json) {
        if (r.value("domain") == "1")
            share_.startDomain(r.value("hostname"), r.value("token"), r.value("keep") == "1");
        else
            share_.startTemporary();
        ok(json, true);
    };
    actions_["share/stop"] = [this, ok](const HttpRequest&, Json& json) {
        share_.stop();
        ok(json, true);
    };
    actions_["share/invite"] = [this, ok](const HttpRequest& r, Json& json) {
        share_.invite(r.value("name"));
        ok(json, true);
    };
    actions_["share/remove"] = [this, ok](const HttpRequest& r, Json& json) {
        share_.remove(r.value("code"));
        ok(json, true);
    };
    actions_["quit"] = [this, ok](const HttpRequest&, Json& json) {
        quit_ = true;
        ok(json, true);
    };
}
void WebConsole::saveDevice(const HttpRequest& request, Json& json) {
    const auto name = request.value("name"), ip = request.value("ip");
    const auto notes = request.value("notes");
    const bool enabled = request.value("enabled", "1") == "1";
    if (name.empty() || name.size() > 100 || notes.size() > 500)
        throw std::invalid_argument("A device needs a name of at most 100 characters");
    if (!NetworkDevice::isValidIPv4(ip))
        throw std::invalid_argument("Enter an IPv4 address, for example 192.168.1.1");
    const auto list = ports(request.value("ports"));
    const auto id = static_cast<int>(number(request, "id", 0, 1, 1000000000));
    if (id == 0)
        json.field("id", controller_.addDevice(name, ip, list, enabled, notes).getId());
    else if (controller_.updateDevice(id, name, ip, list, enabled, notes))
        json.field("id", id);
    else
        throw std::runtime_error("The device no longer exists, or another one has this address");
    save();
}
void WebConsole::startCapture(const HttpRequest& request, Json& json) {
    CaptureJob::Request job;
    job.interfaceName = request.value("interface");
    job.seconds = number(request, "seconds", 30, 1, 300);
    job.promiscuous = request.value("promiscuous") == "1";
    job.discovery = request.value("discovery") == "1";
    job.save = request.value("save") == "1";
    capture_.start(job);
    json.field("ok", true);
}
void WebConsole::runTool(const HttpRequest& request, Json& json) const {
    const auto kind = request.value("kind");
    const auto report = [&](const netops::DiagnosticResult& result) {
        json.field("ok", result.ok());
        writeLines(json, result.lines());
    };
    if (kind == "ping") {
        const Target target(address(request), 0, Protocol::Icmp, 1000);
        PingMonitor monitor;
        json.key("replies").open('[');
        for (int i = 0; i < 4; ++i) {
            const auto result = monitor.check(target);
            json.open('{').field("status", probeStatusToString(result.getStatus()));
            optionalNumber(json, "rtt", result.getRttMs());
            json.field("detail", result.getErrorDetail()).close('}');
        }
        json.close(']');
    } else if (kind == "ports") {
        const auto ip = address(request);
        const auto devices = controller_.getSnapshot().getDevices();
        const auto env = netops::NetworkEnvironment::collect();
        if (!ToolAdvisor::localAddress(ip) &&
            std::none_of(env.interfaces().begin(), env.interfaces().end(),
                         [&](const auto& item) { return item.cidr().contains(ip); }) &&
            std::none_of(devices.begin(), devices.end(),
                         [&](const NetworkDevice& device) { return device.getIpv4() == ip; }))
            throw std::invalid_argument(
                "Ports are checked on local addresses and on devices in your list only");
        const auto list = ports(request.value("ports"));
        if (list.empty())
            throw std::invalid_argument("Ports are numbers from 1 to 65535, for example 22, 80");
        ScanScope::authorise(controller_.getDataDir(), "ports", ip, request.value("ports"));
        TcpPortMonitor monitor;
        PortScanner scanner(monitor);
        json.key("ports").open('[');
        for (const auto& result : scanner.scanPorts(ip, list)) {
            json.open('{').field("port", result.getPort());
            json.field("status", probeStatusToString(result.getStatus()));
            optionalNumber(json, "rtt", result.getRttMs());
            json.close('}');
        }
        json.close(']');
    } else if (kind == "dns") {
        report(netops::NetworkDiagnostics::dnsCheck(address(request), request.value("name")));
    } else if (kind == "trace") {
        report(netops::NetworkDiagnostics::trace(address(request)));
    } else if (kind == "mac") {
        const auto result = MacResolver::resolve(address(request));
        json.field("ok", result.found());
        writeLines(json, {result.found() ? result.address() + " (" + result.source() + ")"
                                         : result.message()});
    } else if (kind == "route") {
        const auto route = netops::NetworkEnvironment::collect().bestRoute(address(request));
        json.field("ok", route.has_value());
        if (route)
            writeLines(json, {route->network().text() + " via " +
                              (route->gateway().empty() ? "on-link" : route->gateway()) + " dev " +
                              route->interfaceName()});
        else
            writeLines(json, {"No matching route"});
    } else {
        throw std::invalid_argument("Unknown tool");
    }
}
} // namespace eyehorus
