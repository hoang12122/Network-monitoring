#include "eye_horus/MonitorHub.h"
#include "HttpCall.h"
#include "MonitoringEngine.h"
#include "NetworkOperations.h"
#include "OperationsRuntime.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <locale>
#include <sstream>
#include <stdexcept>

namespace eyehorus {
namespace {
const std::string kMetrics = "EYE_HORUS_METRICS";
const std::string kSiem = "EYE_HORUS_SIEM", kForward = "EYE_HORUS_SYSLOG_TO";

std::uint64_t now() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}
const std::vector<std::string> kSnmpSecrets{"NETMON_SNMP_COMMUNITY", "NETMON_SNMP_USER",
                                            "NETMON_SNMP_AUTH", "NETMON_SNMP_PRIV"};
bool knownName(const std::string& name) {
    if (name == kMetrics || name == kSiem || name == kForward)
        return true;
    if (std::find(kSnmpSecrets.begin(), kSnmpSecrets.end(), name) != kSnmpSecrets.end())
        return true;
    const auto& all = HubClients::systems();
    return std::any_of(all.begin(), all.end(), [&](const HubSystem& system) {
        return std::any_of(system.fields.begin(), system.fields.end(),
                           [&](const HubField& field) { return field.name == name; });
    });
}
HostState stateOf(nethealth::Health health) {
    using nethealth::Health;
    return health == Health::Online || health == Health::Degraded ? HostState::Up
           : health == Health::Unreachable                        ? HostState::Down
                                                                  : HostState::Unknown;
}
// A label value of the Prometheus text format.
std::string label(const std::string& text) {
    std::string out = "\"";
    for (const char c : text) {
        if (c == '\\' || c == '"')
            out += '\\';
        out += c == '\n' ? ' ' : c;
    }
    return out + '"';
}
// The old versions send the community in clear text, so they need a yes: typing one is that.
void useSnmpSecrets(const HubValues& stored) {
    for (const auto& name : kSnmpSecrets) {
        const auto value = stored.find(name);
        netops::setSnmpSecret(name, value == stored.end() ? std::string() : value->second);
    }
    const auto community = stored.find(kSnmpSecrets[0]);
    netops::setSnmpSecret("NETMON_SNMP_ALLOW_LEGACY",
                          community != stored.end() && !community->second.empty() ? "1" : "");
}
constexpr const char* kLevels[] = {"info", "low", "medium", "high", "critical"};
} // namespace

MonitorHub::MonitorHub(AppController& controller)
    : controller_(controller),
      metricsServer_([this](const HttpRequest& request) { return metricsPage(request); }),
      siem_(controller.getDataDir()), desk_(controller.getDataDir()),
      snmp_(controller.getDataDir()), discovery_(controller.getDataDir()) {
    std::ifstream in(std::filesystem::path(controller_.getDataDir()) / "integrations.conf");
    for (std::string line; std::getline(in, line);) {
        const auto sign = line.find('=');
        if (sign != std::string::npos && knownName(line.substr(0, sign)))
            stored_[line.substr(0, sign)] = line.substr(sign + 1);
    }
    useSnmpSecrets(stored_);
}
MonitorHub::~MonitorHub() {
    stop();
}
HubValues MonitorHub::values() const {
    HubValues out;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        out = stored_;
    }
    for (const auto& system : HubClients::systems())
        for (const auto& field : system.fields)
            if (const char* value = std::getenv(field.name.c_str()); value && *value)
                out[field.name] = value;
    return out;
}
void MonitorHub::store() const {
    std::string text;
    for (const auto& item : stored_)
        if (!item.second.empty())
            text += item.first + "=" + item.second + "\n";
    const auto path = std::filesystem::path(controller_.getDataDir()) / "integrations.conf";
    if (!PrivateFile::write(path, text))
        throw std::runtime_error("Cannot write integrations.conf in the data folder");
}
void MonitorHub::connect(const std::string& id, const HubValues& given) {
    const auto* system = HubClients::find(id);
    if (!system)
        throw std::invalid_argument("Unknown system");
    auto all = values();
    const auto& address = system->fields.front().name;
    const auto typed = given.find(address);
    const bool moved =
        typed != given.end() && !typed->second.empty() && typed->second != all[address];
    for (const auto& field : system->fields) {
        const auto value = given.find(field.name);
        if (value != given.end() && !value->second.empty())
            all[field.name] = value->second;
        else if (moved && field.secret)
            all.erase(field.name); // a stored key never goes to another server
    }
    HubClients::validate(*system, all);
    const auto reading = HubClients::read(*system, all); // tried before it is kept
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& field : system->fields)
        stored_[field.name] = all[field.name];
    store();
    readings_.erase(std::remove_if(readings_.begin(), readings_.end(),
                                   [&](const HubReading& item) { return item.system == id; }),
                    readings_.end());
    readings_.push_back(reading);
}
void MonitorHub::disconnect(const std::string& id) {
    const auto* system = HubClients::find(id);
    if (!system)
        throw std::invalid_argument("Unknown system");
    for (const auto& field : system->fields)
        if (const char* value = std::getenv(field.name.c_str()); value && *value)
            throw std::invalid_argument(system->title + " is set by the environment variable " +
                                        field.name + "; remove it there");
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& field : system->fields)
        stored_.erase(field.name);
    store();
    readings_.erase(std::remove_if(readings_.begin(), readings_.end(),
                                   [&](const HubReading& item) { return item.system == id; }),
                    readings_.end());
}
void MonitorHub::setNote(const std::string& asset, const AssetNote& note) {
    if (asset.empty() || asset.size() > 253)
        throw std::invalid_argument("Unknown device");
    const std::lock_guard<std::mutex> lock(mutex_);
    auto notes = AssetNotes::load(controller_.getDataDir());
    notes[asset] = note;
    AssetNotes::save(controller_.getDataDir(), notes);
}

// --- Reading ---

void MonitorHub::refresh() {
    const std::lock_guard<std::mutex> one(refreshMutex_);
    const auto all = values();
    for (const auto& system : HubClients::systems()) {
        if (!HubClients::configured(system, all))
            continue;
        HubReading reading;
        try {
            reading = HubClients::read(system, all);
        } catch (const std::exception& e) {
            reading.system = system.id;
            reading.error = e.what();
        }
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto old = std::find_if(readings_.begin(), readings_.end(),
                                      [&](const auto& item) { return item.system == system.id; });
        const auto& address = system.fields.front().name;
        if (const auto kept = stored_.find(address);
            !std::getenv(address.c_str()) &&
            (kept == stored_.end() || kept->second != all.at(address)))
            continue; // changed by the user while it was being read
        // A state from before the connection broke would pass for the present one.
        if (old == readings_.end())
            readings_.push_back(std::move(reading));
        else
            *old = std::move(reading);
    }
}
void MonitorHub::work() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (!stopping_) {
        lock.unlock();
        refresh();
        forwardAlerts();
        siem_.save();
        try {
            desk_.update(graph().assets(), now());
            desk_.save();
        } catch (const std::exception&) {
            // Tried again in a minute; the pages show a reason when they need the cases.
        }
        lock.lock();
        wake_.wait_for(lock, std::chrono::minutes(1), [this] { return stopping_; });
    }
}
void MonitorHub::start() {
    bool on = false, logs = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        on = stored_[kMetrics] == "1";
        logs = stored_[kSiem] == "1";
    }
    if (logs)
        try {
            siem_.start();
        } catch (const std::exception& e) {
            const std::lock_guard<std::mutex> lock(mutex_);
            siemProblem_ = e.what();
        }
    if (on)
        try {
            metricsServer_.start(kMetricsPort);
        } catch (const std::exception& e) {
            const std::lock_guard<std::mutex> lock(mutex_);
            metricsProblem_ = e.what();
        }
    snmp_.start();
    thread_ = std::thread([this] { work(); });
}
void MonitorHub::stop() {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
    }
    wake_.notify_all();
    if (thread_.joinable())
        thread_.join();
    metricsServer_.stop();
    siem_.stop();
    discovery_.stop();
    snmp_.stop();
}
void MonitorHub::setSnmpAccount(const HubValues& given, bool forget) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto next = stored_;
    for (const auto& name : kSnmpSecrets) {
        const auto value = given.find(name);
        if (forget)
            next.erase(name);
        else if (value != given.end() && !value->second.empty())
            next[name] = value->second;
        const auto& kept = next[name];
        if (kept.size() > 128 ||
            std::any_of(kept.begin(), kept.end(), [](char c) { return c < ' ' || c > '~'; }))
            throw std::invalid_argument("Use at most 128 plain characters");
    }
    for (const auto* name : {"NETMON_SNMP_AUTH", "NETMON_SNMP_PRIV"})
        if (!next[name].empty() && next[name].size() < 8)
            throw std::invalid_argument("SNMPv3 passwords have at least 8 characters");
    stored_ = next;
    store();
    useSnmpSecrets(stored_);
}
void MonitorHub::discover(netops::SnmpVersion version) {
    const auto graph = this->graph();
    std::vector<std::string> first, rest;
    for (const auto& asset : graph.assets()) {
        if (asset.self || asset.address.empty() || asset.state == HostState::Down)
            continue;
        // The network devices first: they know the cables.
        const bool likely =
            !asset.affected.empty() || asset.sources.count("snmp") || asset.sources.count("lldp");
        (likely ? first : rest).push_back(asset.address);
    }
    first.insert(first.end(), rest.begin(), rest.end());
    std::map<std::string, std::string> macToAddress;
    for (const auto& item : netops::NeighborInventory::collect())
        macToAddress[item.mac()] = item.ip();
    for (const auto& item : netops::PacketTelemetry::describedInterfaces())
        if (!item.mac.empty())
            macToAddress[item.mac] = "127.0.0.1";
    discovery_.start(first, version, macToAddress);
}
void MonitorHub::writeSnmp(Json& json) const {
    snmp_.write(json);
    json.key("discovery").open('{');
    discovery_.write(json);
    json.close('}').key("account").open('{');
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& name : kSnmpSecrets) {
        const auto value = stored_.find(name);
        const char* set = std::getenv(name.c_str());
        json.field(name, (set && *set) || (value != stored_.end() && !value->second.empty()));
    }
    json.close('}');
}
void MonitorHub::setSiem(bool on, const std::string& forward) {
    if (!forward.empty())
        SiemCenter::checkTarget(forward);
    const std::lock_guard<std::mutex> one(metricsMutex_);
    if (on)
        siem_.start(); // throws when the port is in use
    else
        siem_.stop();
    const std::lock_guard<std::mutex> lock(mutex_);
    siemProblem_.clear();
    stored_[kSiem] = on ? "1" : "";
    if (stored_[kForward] != forward)
        forwarded_.clear();
    stored_[kForward] = forward;
    store();
}
void MonitorHub::writeSiem(Json& json) const {
    siem_.write(json);
    json.key("baseline").open('{');
    siem_.writeBaseline(json);
    json.close('}');
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto forward = stored_.find(kForward);
    json.field("forward", forward == stored_.end() ? std::string() : forward->second);
    json.field("problem", siemProblem_);
}
// Each alert goes out once when it starts.
void MonitorHub::forwardAlerts() {
    std::string target;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        target = stored_[kForward];
    }
    if (target.empty())
        return;
    const auto host = localHostEnd("", "").name;
    std::set<std::string> present;
    const auto tell = [&](const std::string& key, Severity severity, const std::string& text) {
        present.insert(key);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (forwarded_.count(key))
                return;
        }
        if (SiemCenter::send(target, SiemCenter::syslog(host, severity, text, now()))) {
            const std::lock_guard<std::mutex> lock(mutex_);
            forwarded_.insert(key);
        }
    };
    const auto forwardedBefore = [&](const std::string& key) {
        const std::lock_guard<std::mutex> lock(mutex_);
        return forwarded_.count(key) != 0;
    };
    const auto snapshot = controller_.getSnapshot();
    for (const auto& alert : snapshot.getAlerts())
        if (alert.isActive())
            tell(alert.getIpAddress() + alert.getTimestamp() + alert.getMessage(), Severity::Medium,
                 alert.getIpAddress() + ": " + alert.getMessage());
    const auto attacks = siem_.alarms(now());
    const auto groups = Correlator::groups(attacks);
    for (const auto& item : attacks) {
        if (groups.count(item.id) && !forwardedBefore(item.id))
            continue; // the alert that explains it goes out
        tell(item.id, item.severity,
             (item.address.empty() ? item.host : item.address) + ": " + item.textEn +
                 " (confidence " + std::to_string(item.confidence) + "%)");
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = forwarded_.begin(); it != forwarded_.end();)
        it = present.count(*it) ? std::next(it) : forwarded_.erase(it);
}
std::vector<HubReading> MonitorHub::readings() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return readings_;
}

std::vector<OasmReport> MonitorHub::attackReports(bool vi) const {
    std::vector<OasmReport> out;
    for (const auto& problem : siem_.problems(now())) {
        if (problem.address.empty())
            continue;
        OasmReport report;
        report.address = problem.address;
        report.name = vi && !problem.textVi.empty() ? problem.textVi : problem.text;
        report.description = report.name;
        report.severity = problem.severity;
        out.push_back(report);
    }
    return out;
}
std::size_t MonitorHub::sendAisoc(const std::vector<OasmReport>& reports) const {
    return HubClients::sendAisoc(values(), reports);
}

std::vector<SecuritySign> MonitorHub::signs(const OasmResult& more) const {
    std::vector<SecuritySign> out;
    const auto joined = graph(more); // knows the address of a device that is only named
    for (const auto& asset : joined.assets())
        for (const auto& problem : asset.problems) {
            if (!SocDesk::securitySource(problem.source) || problem.severity == Severity::Info ||
                asset.address.empty())
                continue;
            const auto* system = HubClients::find(problem.source);
            const auto from = system                           ? system->title
                              : problem.source == "ransomware" ? std::string("Ransomware")
                                                               : std::string("SIEM");
            const auto& vi = problem.textVi.empty() ? problem.text : problem.textVi;
            out.push_back({asset.address,
                           vi,
                           problem.text,
                           problem.severity,
                           {from, problem.since, problem.evidence, false}});
        }
    return out;
}
void MonitorHub::writeCases(Json& json, const OasmResult& more) {
    desk_.update(graph(more).assets(), now());
    desk_.save();
    json.key("cases").open('[');
    for (const auto& item : desk_.cases()) {
        json.open('{');
        SocDesk::write(json, item);
        json.key("next").open('[');
        for (const auto status : SocDesk::next(item.status))
            json.value(SocDesk::statusName(status));
        json.close(']').key("techniques").open('[');
        for (const auto& one : item.techniques())
            json.open('{')
                .field("id", one.id)
                .field("name", one.name)
                .field("vi", one.tacticVi)
                .field("en", one.tacticEn)
                .close('}');
        json.close(']').key("doubts").open('[');
        for (const auto& text : SocDesk::opinionIssues(item))
            json.value(text);
        json.close(']').close('}');
    }
    json.close(']');
}
void MonitorHub::writeFlow(Json& json, const OasmResult& more) {
    const auto joined = graph(more);
    desk_.update(joined.assets(), now());
    desk_.save();
    flow(joined).write(json);
}
Workflow MonitorHub::flow(const AssetGraph& joined) const {
    const auto all = values();
    WorkflowState state;
    for (const auto& system : HubClients::systems())
        if (HubClients::configured(system, all))
            state.connected.insert(system.id);
    for (const auto& reading : readings())
        if (!reading.error.empty())
            state.failing.insert(reading.system);
    state.siem = siem_.running();
    state.snmp = !snmp_.reading().hosts.empty();
    state.scanner = false;
    for (const auto& tool : LocalAsm::tools())
        state.scanner = state.scanner || tool.installed;
    state.oasm = OasmClient::supported() && OasmClient::configured();
    return Workflow(joined.assets(), desk_.cases(), state);
}

// --- Joining ---

AssetGraph MonitorHub::graph(const OasmResult& more) const {
    const auto snapshot = controller_.getSnapshot();
    const auto& dataDir = controller_.getDataDir();
    AssetInput input;
    std::map<std::string, std::vector<ProbeResult>> history;
    for (const auto& probe : snapshot.getRecentProbes())
        history[probe.getIpAddress()].push_back(probe);
    for (const auto& device : snapshot.getDevices()) {
        const auto health = nethealth::HealthEvaluator::evaluate(
            device.getIpv4(), device.isEnabled(), device.getPorts(), history[device.getIpv4()]);
        input.devices.push_back({device.getIpv4(), device.getName(), stateOf(health.status())});
    }
    for (const auto& alert : snapshot.getAlerts())
        if (alert.isActive()) {
            HubProblem problem;
            problem.source = "eye-horus";
            problem.address = alert.getIpAddress();
            const bool slow = alert.getMessage().rfind("High RTT", 0) == 0;
            problem.text = slow ? "Answers slowly: " + alert.getMessage() : alert.getMessage();
            problem.textVi =
                (slow ? "Trả lời chậm: " : "Kiểm tra không đạt: ") + alert.getMessage();
            problem.since = Proof::seconds(alert.getTimestamp());
            input.alerts.push_back(problem);
        }
    for (const auto& problem : siem_.problems(now()))
        input.alerts.push_back(problem);
    try {
        for (const auto& problem : RansomStore(dataDir).problems())
            input.alerts.push_back(problem);
    } catch (const std::exception& e) {
        HubProblem problem; // a damaged file must not look like a clean network
        problem.source = "eye-horus";
        problem.address = "127.0.0.1";
        problem.severity = Severity::High;
        problem.text =
            std::string("The result of the ransomware trace cannot be read: ") + e.what();
        problem.textVi = std::string("Không đọc được kết quả truy vết ransomware: ") + e.what();
        input.alerts.push_back(problem);
    }
    input.weaknesses = more;
    LocalAsm::merge(input.weaknesses, LocalAsm::load(LocalAsm::defaultPath(dataDir)));
    for (const auto& item : buildTopology(TopologyStore(dataDir).load(), now()))
        if (item.status != LinkStatus::Stale)
            input.cables.push_back(item.link);
    input.switches = MapDiscovery::addresses(dataDir);
    const auto env = netops::NetworkEnvironment::collect();
    unsigned best = ~0U;
    for (const auto& route : env.routes())
        if (route.network().prefix() == 0 && !route.gateway().empty() && route.metric() < best) {
            best = route.metric();
            input.gateway = route.gateway();
        }
    for (const auto& item : env.interfaces())
        input.own.insert(item.ip());
    input.onLink = [&env](const std::string& address) {
        return std::any_of(env.interfaces().begin(), env.interfaces().end(),
                           [&](const auto& item) { return item.cidr().contains(address); });
    };
    for (const auto& item : netops::NeighborInventory::collect())
        if (input.onLink(item.ip()) && item.mac().rfind("ff:ff", 0) != 0)
            input.neighbours[item.ip()] = item.mac();
    input.ownName = localHostEnd("", "").name;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        input.readings = readings_;
        input.notes = AssetNotes::load(dataDir);
    }
    if (auto snmp = snmp_.reading(); !snmp.hosts.empty())
        input.readings.push_back(std::move(snmp));
    return AssetGraph(std::move(input));
}
void MonitorHub::writeAsset(Json& json, const LinkedAsset& asset) {
    json.open('{').field("id", asset.id).field("name", asset.name).field("address", asset.address);
    json.field("mac", asset.mac).field("vendor", asset.vendor).field("group", asset.group);
    json.field("owner", asset.note.owner).field("location", asset.note.location);
    json.field("role", asset.note.role).field("importance", asset.note.importance);
    json.field("self", asset.self).field("managed", asset.managed);
    json.field("state", AssetGraph::stateName(asset.state)).field("risk", asset.risk);
    json.field("level", kLevels[static_cast<std::size_t>(asset.level)]);
    std::string ransom; // the map gives these a colour of their own
    for (const auto& problem : asset.problems)
        if (problem.source == "ransomware")
            ransom = problem.severity == Severity::Critical ? "hit"
                     : ransom.empty()                       ? "suspect"
                                                            : ransom;
    json.field("ransom", ransom);
    json.field("upstream", asset.upstream).field("cause", asset.cause);
    json.key("views").open('{');
    for (const auto& view : asset.views)
        json.field(view.first, AssetGraph::stateName(view.second));
    json.close('}').key("sources").open('[');
    for (const auto& source : asset.sources)
        json.value(source);
    json.close(']').key("missing").open('[');
    for (const auto& system : asset.missing)
        json.value(system);
    json.close(']').key("affected").open('[');
    for (const auto& id : asset.affected)
        json.value(id);
    json.close(']').key("metrics").open('{');
    for (const auto& metric :
         std::map<std::string, double>(asset.metrics.begin(), asset.metrics.end()))
        json.field(metric.first, metric.second);
    json.close('}').key("ports").open('[');
    for (const auto port : asset.ports) {
        json.open('{').field("port", port);
        json.field("risky", ToolAdvisor::adviceFor(port).risky);
        const auto seen = asset.seen.find(port);
        (seen == asset.seen.end() ? Proof{} : seen->second).write(json.key("proof"));
        json.close('}');
    }
    json.close(']').key("findings").open('[');
    for (const auto& finding : asset.findings) {
        json.open('{').field("name", finding.name).field("scanner", finding.scanner);
        json.field("severity", kLevels[static_cast<std::size_t>(finding.severity)]);
        json.field("solution", finding.solution);
        finding.proof().write(json.key("proof"));
        json.key("ports").open('[');
        for (const auto port : finding.ports)
            json.value(port);
        json.close(']').key("cves").open('[');
        for (const auto& cve : finding.cves)
            json.value(cve);
        json.close(']').close('}');
    }
    json.close(']').key("problems").open('[');
    for (const auto& problem : asset.problems)
        json.open('{')
            .field("source", problem.source)
            .field("text", problem.text)
            .field("textVi", problem.textVi)
            .field("detail", problem.detail)
            .field("detailVi", problem.detailVi)
            .field("severity", kLevels[static_cast<std::size_t>(problem.severity)])
            .field("since", problem.since)
            .field("evidence", problem.evidence)
            .close('}');
    json.close(']').key("reasons").open('[');
    for (const auto& reason : asset.reasons) {
        json.open('{').field("points", reason.points).field("vi", reason.vi);
        reason.proof.write(json.field("en", reason.en).key("proof"));
        json.close('}');
    }
    json.close(']').close('}');
}
void MonitorHub::write(Json& json, const OasmResult& more) const {
    const auto all = values();
    const auto known = readings();
    json.field("built", netops::HttpCall::supported()).key("systems").open('[');
    for (const auto& system : HubClients::systems()) {
        json.open('{').field("id", system.id).field("title", system.title);
        json.field("roleVi", system.roleVi).field("roleEn", system.roleEn);
        json.field("connected", HubClients::configured(system, all)).key("fields").open('[');
        for (const auto& field : system.fields) {
            const auto value = all.find(field.name);
            const bool set = value != all.end() && !value->second.empty();
            json.open('{').field("name", field.name).field("labelVi", field.labelVi);
            json.field("labelEn", field.labelEn).field("example", field.example);
            json.field("secret", field.secret).field("optional", field.optional).field("set", set);
            json.field("value", set && !field.secret ? value->second : std::string()).close('}');
        }
        json.close(']').key("reading");
        const auto reading = std::find_if(
            known.begin(), known.end(), [&](const auto& item) { return item.system == system.id; });
        if (reading == known.end())
            json.null();
        else
            json.open('{')
                .field("hosts", reading->hosts.size())
                .field("problems", reading->problems.size())
                .field("complete", reading->complete)
                .field("error", reading->error)
                .field("readAt", reading->readAt)
                .close('}');
        json.close('}');
    }
    json.close(']');
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto metrics = stored_.find(kMetrics);
        json.field("metrics", metrics != stored_.end() && metrics->second == "1");
        json.field("metricsProblem", metricsProblem_);
        json.field("metricsUrl", "http://127.0.0.1:" + std::to_string(kMetricsPort) + "/metrics");
    }
    const auto graph = this->graph(more);
    json.key("assets").open('[');
    for (const auto& asset : graph.assets())
        writeAsset(json, asset);
    json.close(']').key("edges").open('[');
    for (const auto& edge : graph.edges())
        json.open('{')
            .field("from", edge.from)
            .field("to", edge.to)
            .field("label", edge.label)
            .field("source", edge.source)
            .close('}');
    json.close(']');
}

// --- What other systems read from Eye Horus ---

void MonitorHub::setMetrics(bool on) {
    const std::lock_guard<std::mutex> one(metricsMutex_);
    metricsServer_.stop();
    if (on)
        metricsServer_.start(kMetricsPort); // throws when the port is in use
    const std::lock_guard<std::mutex> lock(mutex_);
    metricsProblem_.clear();
    stored_[kMetrics] = on ? "1" : "";
    store();
}
std::string MonitorHub::metrics() const {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    const auto head = [&](const char* name, const char* type, const char* help) {
        out << "# HELP eye_horus_" << name << ' ' << help << "\n# TYPE eye_horus_" << name << ' '
            << type << '\n';
    };
    const auto snapshot = controller_.getSnapshot();
    std::map<std::string, std::vector<ProbeResult>> history;
    for (const auto& probe : snapshot.getRecentProbes())
        history[probe.getIpAddress()].push_back(probe);
    std::ostringstream up, rtt, loss, service;
    for (auto* one : {&up, &rtt, &loss, &service})
        one->imbue(std::locale::classic());
    for (const auto& device : snapshot.getDevices()) {
        if (!device.isEnabled())
            continue;
        const auto health = nethealth::HealthEvaluator::evaluate(
            device.getIpv4(), true, device.getPorts(), history[device.getIpv4()]);
        const auto who = "{address=" + label(device.getIpv4()) + ",name=" + label(device.getName());
        const auto state = stateOf(health.status());
        if (state != HostState::Unknown)
            up << "eye_horus_device_up" << who << "} " << (state == HostState::Up) << '\n';
        if (health.currentRtt() >= 0)
            rtt << "eye_horus_device_rtt_seconds" << who << "} " << health.currentRtt() / 1000
                << '\n';
        if (health.validChecks())
            loss << "eye_horus_device_loss_ratio" << who << "} " << health.lossPercent() / 100
                 << '\n';
        for (const auto& item : health.services())
            service << "eye_horus_service_up" << who << ",port=\"" << item.first << "\"} "
                    << item.second.isResponding() << '\n';
    }
    head("device_up", "gauge", "1 when the device answers.");
    out << up.str();
    head("device_rtt_seconds", "gauge", "Latest round trip time.");
    out << rtt.str();
    head("device_loss_ratio", "gauge", "Lost share of the recent pings.");
    out << loss.str();
    head("service_up", "gauge", "1 when the TCP port accepts a connection.");
    out << service.str();
    const auto assets = graph();
    head("asset_risk", "gauge", "Risk from 0 to 100, from all connected sources.");
    for (const auto& asset : assets.assets())
        out << "eye_horus_asset_risk{address=" << label(asset.address)
            << ",name=" << label(asset.name) << "} " << asset.risk << '\n';
    head("asset_weaknesses", "gauge", "Known weaknesses by severity.");
    for (const auto& asset : assets.assets()) {
        std::map<Severity, unsigned> count;
        for (const auto& finding : asset.findings)
            ++count[finding.severity];
        for (const auto& item : count)
            out << "eye_horus_asset_weaknesses{address=" << label(asset.address)
                << ",name=" << label(asset.name) << ",severity=\""
                << kLevels[static_cast<std::size_t>(item.first)] << "\"} " << item.second << '\n';
    }
    head("asset_open_alerts", "gauge", "Open alerts by the system that raised them.");
    for (const auto& asset : assets.assets()) {
        std::map<std::string, unsigned> count;
        for (const auto& problem : asset.problems)
            ++count[problem.source];
        for (const auto& item : count)
            out << "eye_horus_asset_open_alerts{address=" << label(asset.address)
                << ",name=" << label(asset.name) << ",source=" << label(item.first) << "} "
                << item.second << '\n';
    }
    return out.str();
}
HttpResponse MonitorHub::metricsPage(const HttpRequest& request) const {
    HttpResponse response;
    response.type = "text/plain; version=0.0.4; charset=utf-8";
    const auto port = ":" + std::to_string(kMetricsPort);
    const auto host = request.header("host");
    // Another name means a web page that resolved its own name to this computer.
    if ((host != "127.0.0.1" + port && host != "localhost" + port) || request.method != "GET" ||
        request.path != "/metrics") {
        response.status = request.path == "/metrics" ? 403 : 404;
        response.body = "Only GET /metrics on this computer\n";
        return response;
    }
    response.body = metrics();
    return response;
}
} // namespace eyehorus
