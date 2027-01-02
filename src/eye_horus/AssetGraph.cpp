#include "eye_horus/AssetGraph.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/Json.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <cctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace eyehorus {
namespace {
std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}
std::string title(const std::string& system) {
    if (system == "eye-horus")
        return "Eye Horus";
    if (system == "siem")
        return "SIEM";
    if (system == "ransomware")
        return "Ransomware";
    if (system == "snmp")
        return "SNMP";
    const auto* known = HubClients::find(system);
    return known ? known->title : system;
}
std::string joined(const std::vector<std::string>& items) {
    std::string out;
    for (const auto& item : items)
        out += (out.empty() ? "" : ", ") + item;
    return out;
}
std::string cell(std::string text) {
    std::string out = "\"";
    if (!text.empty() && std::string("=+-@\t\r").find(text[0]) != std::string::npos)
        text.insert(0, "'"); // a spreadsheet would run it as a formula
    for (const char c : text) {
        if (c == '"')
            out += '"';
        out += c;
    }
    return out + '"';
}
constexpr const char* kLevels[] = {"info", "low", "medium", "high", "critical"};
constexpr const char* kLevelsVi[] = {"thông tin", "thấp", "trung bình", "cao", "nghiêm trọng"};
// "Apache 2.4.49 - Path Traversal (CVE-2021-41773)"
std::string nameOf(const OasmFinding& finding) {
    const auto name = Proof::clean(finding.name, 120);
    return finding.cves.empty() ? name : name + " (" + finding.cves.front() + ")";
}
} // namespace

// --- Notes of the user ---

std::map<std::string, AssetNote> AssetNotes::load(const std::string& dataDir) {
    std::map<std::string, AssetNote> out;
    std::ifstream in(std::filesystem::path(dataDir) / "assets.json", std::ios::binary);
    if (!in)
        return out;
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    const auto root = netops::JsonValue::parse(text, "assets.json");
    for (const auto& item : root.fields) {
        AssetNote note;
        note.owner = item.second.string("owner");
        note.location = item.second.string("location");
        note.role = item.second.string("role");
        const auto* importance = item.second.field("importance");
        note.importance = importance && importance->text == "2"   ? 2U
                          : importance && importance->text == "1" ? 1U
                                                                  : 0U;
        out[item.first] = note;
    }
    return out;
}
void AssetNotes::save(const std::string& dataDir, const std::map<std::string, AssetNote>& notes) {
    Json json;
    json.open('{');
    for (const auto& item : notes) {
        const auto& note = item.second;
        if (note.owner.empty() && note.location.empty() && note.role.empty() && !note.importance)
            continue;
        json.key(item.first).open('{').field("owner", note.owner).field("location", note.location);
        json.field("role", note.role).field("importance", note.importance).close('}');
    }
    if (!PrivateFile::write(std::filesystem::path(dataDir) / "assets.json", json.close('}').text()))
        throw std::runtime_error("Cannot write assets.json in the data folder");
}

// --- One asset for each device ---

const char* AssetGraph::stateName(HostState state) {
    return state == HostState::Up ? "up" : state == HostState::Down ? "down" : "unknown";
}
AssetGraph::AssetGraph(AssetInput input) : input_(std::move(input)) {
    gather();
    connect();
    explain();
    for (auto& asset : assets_)
        score(asset);
    std::stable_sort(assets_.begin(), assets_.end(),
                     [](const auto& a, const auto& b) { return a.risk > b.risk; });
}
// The address decides; a name alone joins the device that already has this name.
std::size_t AssetGraph::place(const std::string& givenAddress, const std::string& name) {
    auto address = NetworkDevice::isValidIPv4(givenAddress) ? givenAddress : std::string();
    if (address.empty() && NetworkDevice::isValidIPv4(name))
        address = name;
    const bool self = address == "127.0.0.1" || input_.own.count(address) != 0 ||
                      (address.empty() && lower(name) == "localhost");
    if (self)
        address = "127.0.0.1";
    const auto label = lower(name);
    const auto byAddress = address.empty() ? index_.end() : index_.find(address);
    const auto byName = label.empty() ? index_.end() : index_.find(label);
    std::size_t at = assets_.size();
    if (byAddress != index_.end()) {
        at = byAddress->second;
    } else if (byName != index_.end() &&
               (address.empty() || assets_[byName->second].address.empty())) {
        at = byName->second;
    } else {
        LinkedAsset asset;
        asset.id = address.empty() ? name : address;
        asset.name = self ? (input_.ownName.empty() ? name : input_.ownName) : name;
        assets_.push_back(asset);
    }
    auto& asset = assets_[at];
    if (asset.address.empty() && !address.empty()) {
        asset.address = asset.id = address;
        index_[address] = at;
    }
    asset.self = asset.self || self;
    if (asset.name.empty() || asset.name == asset.address)
        asset.name = name.empty() ? asset.address : name;
    if (!label.empty())
        index_.emplace(label, at); // of two devices with one name, the first keeps it
    return at;
}
void AssetGraph::gather() {
    place("127.0.0.1", input_.ownName);
    assets_.front().state = HostState::Up;
    for (const auto& device : input_.devices) {
        auto& asset = assets_[place(device.address, device.name)];
        asset.managed = true;
        asset.sources.insert("eye-horus");
        asset.views["eye-horus"] = device.state;
    }
    for (const auto& reading : input_.readings)
        for (const auto& host : reading.hosts) {
            auto& asset = assets_[place(host.address, host.name)];
            asset.sources.insert(reading.system);
            asset.views[reading.system] = host.state;
            if (asset.vendor.empty())
                asset.vendor = host.vendor;
            if (asset.group.empty())
                asset.group = host.group;
            if (asset.note.location.empty())
                asset.note.location = host.location;
            asset.metrics.insert(asset.metrics.end(), host.metrics.begin(), host.metrics.end());
        }
    for (const auto& reading : input_.readings)
        for (const auto& host : reading.hosts)
            for (const auto& parent : host.parents)
                known_.push_back({place("", parent), place(host.address, host.name), "", "parent"});
    for (const auto& item : input_.neighbours) {
        auto& asset = assets_[place(item.first, "")];
        asset.mac = item.second;
        asset.sources.insert("arp");
    }
    std::map<std::string, std::string> byMac;
    for (const auto& item : input_.neighbours)
        byMac[item.second] = item.first;
    for (const auto& cable : input_.cables) {
        if (cable.remote.id.empty())
            continue;
        const auto end = [&](const LinkEnd& one, std::string address) {
            if (const auto asked = input_.switches.find(one.id); asked != input_.switches.end())
                address = asked->second;
            else if (const auto known = byMac.find(one.id); address.empty() && known != byMac.end())
                address = known->second;
            const auto name = one.name.empty() && address.empty() ? one.id : one.name;
            const bool self = one.id == "host:" + input_.ownName;
            const auto at = place(self ? "127.0.0.1" : address, name);
            assets_[at].sources.insert("lldp");
            return at;
        };
        const auto from = end(cable.local, ""), to = end(cable.remote, cable.address);
        if (from != to)
            known_.push_back(
                {from, to,
                 cable.local.port + (cable.remote.port.empty() ? "" : " – " + cable.remote.port),
                 cable.source == "fdb" ? "fdb" : "lldp"});
    }
    if (!input_.gateway.empty())
        place(input_.gateway, "");
    for (const auto& service : input_.weaknesses.services) {
        auto& asset = assets_[place(service.address, service.host)];
        asset.ports.insert(service.port);
        asset.seen.emplace(service.port, service.proof());
        asset.sources.insert("scan");
    }
    for (const auto& finding : input_.weaknesses.findings) {
        if (finding.address.empty() && finding.host.empty())
            continue;
        auto& asset = assets_[place(finding.address, finding.host)];
        asset.findings.push_back(finding);
        asset.ports.insert(finding.ports.begin(), finding.ports.end());
        for (const auto port : finding.ports)
            asset.seen.emplace(port, finding.proof());
        asset.sources.insert("scan");
    }
    const auto attach = [&](const HubProblem& problem) {
        if (problem.address.empty() && problem.host.empty())
            return; // about the system itself, not about a device
        auto& asset = assets_[place(problem.address, problem.host)];
        asset.problems.push_back(problem);
        if (asset.sources.empty())
            asset.sources.insert("alert");
    };
    for (const auto& alert : input_.alerts)
        attach(alert);
    for (const auto& reading : input_.readings) {
        std::map<std::string, std::string> addresses; // a name means what this system means by it
        for (const auto& host : reading.hosts)
            addresses[host.name] = host.address;
        for (auto problem : reading.problems) {
            if (problem.address.empty())
                problem.address = addresses[problem.host];
            attach(problem);
        }
    }
    for (auto& asset : assets_) {
        const auto note = input_.notes.find(asset.id);
        if (note != input_.notes.end()) {
            const auto location = asset.note.location;
            asset.note = note->second;
            if (asset.note.location.empty())
                asset.note.location = location;
        }
        bool up = false, down = false;
        for (const auto& view : asset.views) {
            up = up || view.second == HostState::Up;
            down = down || view.second == HostState::Down;
        }
        // One system that reaches it is enough to know that it runs.
        asset.state = asset.self || up ? HostState::Up
                      : down           ? HostState::Down
                                       : HostState::Unknown;
        for (const auto& reading : input_.readings)
            if (reading.system != "snmp" && reading.system != "prometheus" &&
                reading.system != "elastic" && reading.system != "aisoc" && reading.error.empty() &&
                reading.complete && !asset.self && !asset.sources.count(reading.system))
                asset.missing.push_back(reading.system);
        if (!asset.managed && !asset.self && !asset.address.empty())
            asset.missing.push_back("eye-horus");
    }
}

// --- The map, seen from this computer ---

void AssetGraph::connect() {
    std::map<std::string, std::size_t> at;
    for (std::size_t i = 0; i < assets_.size(); ++i)
        at[assets_[i].id] = i;
    std::vector<std::vector<const Link*>> near(assets_.size());
    std::vector<bool> child(assets_.size());
    for (const auto& edge : known_) {
        if (edge.from == edge.to)
            continue;
        near[edge.from].push_back(&edge);
        near[edge.to].push_back(&edge);
        child[edge.to] = child[edge.to] || edge.source == "parent";
    }
    std::vector<bool> reached(assets_.size());
    std::deque<std::size_t> waiting;
    const auto attach = [&](std::size_t from, std::size_t to, const Link& edge) {
        reached[to] = true;
        assets_[to].upstream = assets_[from].id;
        edges_.push_back({assets_[from].id, assets_[to].id, edge.label, edge.source});
        waiting.push_back(to);
    };
    const auto spread = [&] {
        while (!waiting.empty()) {
            const auto from = waiting.front();
            waiting.pop_front();
            for (const auto* edge : near[from]) {
                const auto to = edge->from == from ? edge->to : edge->from;
                // A parent is nearer to the monitoring server, never behind its child.
                if (!reached[to] && !(edge->source == "parent" && to == edge->from))
                    attach(from, to, *edge);
            }
        }
    };
    const auto self = at["127.0.0.1"];
    reached[self] = true;
    waiting.push_back(self);
    spread();
    const auto gateway = at.find(input_.gateway);
    const Link route{0, 0, "", "route"};
    if (gateway != at.end() && !reached[gateway->second]) {
        attach(self, gateway->second, route);
        spread();
    }
    for (const bool withParent : {false, true})
        for (std::size_t i = 0; i < assets_.size(); ++i) {
            if (reached[i] || child[i] != withParent)
                continue;
            const auto& address = assets_[i].address;
            const bool direct =
                gateway == at.end() || address.empty() || (input_.onLink && input_.onLink(address));
            attach(direct ? self : gateway->second, i, route);
            spread();
        }
}

// --- Facts that explain each other ---

void AssetGraph::explain() {
    std::map<std::string, std::size_t> at;
    for (std::size_t i = 0; i < assets_.size(); ++i)
        at[assets_[i].id] = i;
    for (auto& asset : assets_) {
        if (asset.state != HostState::Down)
            continue;
        std::set<std::string> seen{asset.id};
        for (auto up = at.find(asset.upstream); up != at.end();
             up = at.find(assets_[up->second].upstream)) {
            if (!seen.insert(up->first).second)
                break;
            if (assets_[up->second].state == HostState::Down)
                asset.cause = up->first; // the last one found is the nearest to this computer
        }
        if (!asset.cause.empty())
            assets_[at[asset.cause]].affected.insert(asset.id);
    }
}
void AssetGraph::score(LinkedAsset& asset) const {
    const auto add = [&](unsigned points, const std::string& vi, const std::string& en,
                         const Proof& proof = {}) {
        asset.reasons.push_back({points, vi, en, proof});
    };
    // What a monitoring system says is as old as the last time it was read.
    const auto viewOf = [&](HostState state) {
        Proof proof;
        for (const auto& view : asset.views) {
            if (view.second != state)
                continue;
            proof.source += (proof.source.empty() ? "" : ", ") + title(view.first);
            for (const auto& reading : input_.readings)
                if (reading.system == view.first)
                    proof.at = std::max(proof.at, reading.readAt);
        }
        return proof;
    };
    const auto proofOf = [](const HubProblem& problem) {
        return Proof{title(problem.source), problem.since, problem.evidence, false};
    };
    // Availability: several systems that agree are worth more than one.
    std::vector<std::string> up, down;
    for (const auto& view : asset.views) {
        if (view.second == HostState::Up)
            up.push_back(title(view.first));
        if (view.second == HostState::Down)
            down.push_back(title(view.first));
    }
    if (!asset.cause.empty()) {
        add(5, "Không tới được vì " + asset.cause + " ở phía trước đang hỏng; hãy sửa máy đó trước",
            "Out of reach because " + asset.cause + " in front of it is down; fix that one first");
    } else if (!down.empty() && !up.empty()) {
        add(10,
            joined(down) + " không tới được, nhưng " + joined(up) +
                " vẫn thấy máy chạy: nhiều khả năng lỗi ở đường mạng hoặc tường lửa, không phải ở "
                "máy",
            joined(down) + " cannot reach it while " + joined(up) +
                " can: the path or a firewall is the likely fault, not the device",
            viewOf(HostState::Down));
    } else if (down.size() > 1) {
        add(35, joined(down) + " cùng xác nhận máy đã ngừng trả lời",
            joined(down) + " agree that it stopped answering", viewOf(HostState::Down));
    } else if (!down.empty()) {
        add(25, down.front() + " báo máy ngừng trả lời", down.front() + " reports it as down",
            viewOf(HostState::Down));
    }
    if (!asset.affected.empty()) {
        const auto count = std::to_string(asset.affected.size());
        add(20, "Kéo theo " + count + " thiết bị phía sau bị mất kết nối",
            count + " devices behind it are cut off");
    }
    // Weaknesses, and whether something is going on there right now.
    Severity worst = Severity::Info;
    const OasmFinding *top = nullptr, *exploited = nullptr;
    std::size_t weak = 0; // what a scanner only notes is no weakness
    for (const auto& finding : asset.findings) {
        weak += finding.severity > Severity::Info ? 1U : 0U;
        worst = std::max(worst, finding.severity);
        if (!top || finding.severity > top->severity)
            top = &finding;
        if (finding.knownExploited && !exploited)
            exploited = &finding;
    }
    static constexpr unsigned weight[] = {0, 3, 12, 30, 45};
    if (const auto points = weight[static_cast<std::size_t>(worst)]) {
        const auto level = static_cast<std::size_t>(worst);
        const auto count = std::to_string(weak);
        add(points,
            (weak == 1 ? "Lỗ hổng mức " + std::string(kLevelsVi[level])
                       : count + " lỗ hổng, nặng nhất mức " + kLevelsVi[level]) +
                ": " + nameOf(*top),
            (weak == 1 ? "A weakness, " + std::string(kLevels[level])
                       : count + " weaknesses, the worst " + kLevels[level]) +
                ": " + nameOf(*top),
            top->proof());
    }
    if (exploited)
        add(20, "Kẻ tấn công đang dùng lỗ hổng này ngoài thực tế: " + nameOf(*exploited),
            "Exploited in the wild: " + nameOf(*exploited),
            {"CISA KEV, " + exploited->proof().source, exploited->seen, "", false});
    std::vector<std::string> risky;
    Proof scan;
    for (const auto port : asset.ports)
        if (ToolAdvisor::adviceFor(port).risky) {
            risky.push_back(std::to_string(port));
            const auto seen = asset.seen.find(port);
            if (seen == asset.seen.end())
                continue;
            const auto& one = seen->second;
            if (scan.source.find(one.source) == std::string::npos)
                scan.source += (scan.source.empty() ? "" : ", ") + one.source;
            scan.at = std::max(scan.at, one.at);
            scan.detail += (scan.detail.empty() ? "" : "; ") + one.detail;
            scan.guess = scan.guess || one.guess;
        }
    if (!risky.empty())
        add(static_cast<unsigned>(std::min<std::size_t>(risky.size() * 6, 18)),
            "Cổng rủi ro đang mở: " + joined(risky), "Risky open ports: " + joined(risky), scan);
    Severity loudest = Severity::Info;
    const HubProblem *first = nullptr, *breach = nullptr;
    std::set<std::string> who;
    for (const auto& problem : asset.problems) {
        loudest = std::max(loudest, problem.severity);
        if (!first || problem.severity > first->severity)
            first = &problem;
        // Ransomware has its own reason below: a trace of it does not prove a login.
        if (problem.breach && !breach && problem.source != "ransomware")
            breach = &problem;
        who.insert(title(problem.source));
        if (problem.source == "ransomware" && problem.severity == Severity::Critical)
            add(100, "Có dấu vết ransomware: cô lập máy này trước",
                "Traces of ransomware: isolate this device first", proofOf(problem));
    }
    static constexpr unsigned noise[] = {0, 3, 8, 14, 20};
    if (const auto points = noise[static_cast<std::size_t>(loudest)];
        points && asset.cause.empty()) {
        const auto names = joined({who.begin(), who.end()});
        const auto count = std::to_string(asset.problems.size());
        const auto& vi = first->textVi.empty() ? first->text : first->textVi;
        add(points,
            count + " cảnh báo đang mở từ " + names + ", nặng nhất: " + Proof::clean(vi, 160),
            count + " open alerts from " + names + ", the worst: " + Proof::clean(first->text, 160),
            proofOf(*first));
        if (worst >= Severity::High)
            add(10, "Máy vừa có lỗ hổng nặng vừa đang có cảnh báo: hãy xem trước các máy khác",
                "A serious weakness and open alerts at once: look at this one first");
    }
    if (breach)
        add(40, "Có dấu hiệu đã bị đăng nhập trái phép: xem máy này ngay",
            "Signs that somebody already got in: look at this device now", proofOf(*breach));
    for (const auto& metric : asset.metrics)
        if (metric.second >= 90) {
            const auto amount = std::to_string(static_cast<int>(metric.second)) + "%";
            const auto vi = metric.first == "cpu"      ? "CPU"
                            : metric.first == "memory" ? "RAM"
                                                       : "Ổ đĩa";
            add(8, std::string(vi) + " đang dùng " + amount, metric.first + " use is at " + amount);
        }
    const bool known = asset.managed || asset.self ||
                       std::any_of(asset.sources.begin(), asset.sources.end(), [](const auto& id) {
                           return id == "snmp" || HubClients::find(id) != nullptr;
                       });
    if (!known && !asset.address.empty() && ToolAdvisor::localAddress(asset.address) &&
        asset.address != input_.gateway)
        add(5, "Có trong mạng nhưng chưa có trong danh mục nào: kiểm tra đây là máy của ai",
            "On the network but in no inventory: find out whose it is");

    std::stable_sort(asset.reasons.begin(), asset.reasons.end(),
                     [](const auto& a, const auto& b) { return a.points > b.points; });
    unsigned total = 0;
    for (const auto& reason : asset.reasons)
        total += reason.points;
    if (total && asset.note.importance) {
        total = total * (asset.note.importance == 2 ? 150U : 125U) / 100U;
        add(0, "Nhân thêm vì bạn đánh dấu đây là máy quan trọng",
            "Raised because you marked this device as important");
    }
    asset.risk = std::min(total, 100U);
    asset.level = asset.risk >= 70   ? Severity::Critical
                  : asset.risk >= 45 ? Severity::High
                  : asset.risk >= 20 ? Severity::Medium
                  : asset.risk > 0   ? Severity::Low
                                     : Severity::Info;
}

std::string AssetGraph::csv() const {
    std::string out = "name,address,mac,vendor,group,role,owner,location,importance,state,risk,"
                      "ports,weaknesses,alerts,sources,missing\r\n";
    for (const auto& a : assets_) {
        std::vector<std::string> ports;
        for (const auto port : a.ports)
            ports.push_back(std::to_string(port));
        const std::vector<std::string> row{a.self && a.name.empty() ? "localhost" : a.name,
                                           a.address,
                                           a.mac,
                                           a.vendor,
                                           a.group,
                                           a.note.role,
                                           a.note.owner,
                                           a.note.location,
                                           std::to_string(a.note.importance),
                                           stateName(a.state),
                                           std::to_string(a.risk),
                                           joined(ports),
                                           std::to_string(a.findings.size()),
                                           std::to_string(a.problems.size()),
                                           joined({a.sources.begin(), a.sources.end()}),
                                           joined(a.missing)};
        for (std::size_t i = 0; i < row.size(); ++i)
            out += (i ? "," : "") + cell(row[i]);
        out += "\r\n";
    }
    return out;
}
} // namespace eyehorus
