#include "eye_horus/SnmpWatch.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace eyehorus {
namespace {
using netops::SnmpRow;
using netops::SnmpVersion;
constexpr auto kPause = std::chrono::seconds(26);
constexpr std::uint64_t kWindowMs = 50000; // two readings, and below the limit of the journal
constexpr int kTimeoutMs = 1500, kDiscoverMs = 800;
const std::string kIfTable = ".1.3.6.1.2.1.2.2.1.", kIfMore = ".1.3.6.1.2.1.31.1.1.1.",
                  kName = ".1.3.6.1.2.1.1.5", kCpu = ".1.3.6.1.2.1.25.3.3.1.2",
                  kLldp = ".1.0.8802.1.1.2.1", kBridgePort = ".1.3.6.1.2.1.17.1.4.1.2",
                  kForward = ".1.3.6.1.2.1.17.4.3.1.2",
                  kForwardVlan = ".1.3.6.1.2.1.17.7.1.2.2.1.2";

template <typename Clock> std::uint64_t milliseconds() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch())
            .count());
}
std::uint64_t whole(const std::string& text) {
    std::uint64_t value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}
// A port name is also a key of the journal, which takes plain ASCII.
std::string plain(const std::string& text) {
    std::string out;
    for (const char c : text)
        if (c >= ' ' && c <= '~' && out.size() < 64)
            out += c;
    return out;
}
// "x.y" of an OID below base: the column of a table, and the rest as the row.
bool below(const std::string& oid, const std::string& base, std::string& rest) {
    if (oid.size() <= base.size() || oid.compare(0, base.size(), base) != 0)
        return false;
    rest = oid.substr(base.size());
    if (rest[0] == '.')
        rest.erase(0, 1);
    else if (base.back() != '.')
        return false;
    return !rest.empty();
}
std::string journalName(const std::string& address, const std::string& port) {
    return "snmp " + address + " " + port;
}
std::filesystem::path in(const std::string& dataDir, const char* name) {
    return std::filesystem::path(dataDir) / name;
}
std::string percent(double value) {
    return std::to_string(static_cast<int>(value + 0.5)) + "%";
}
double use(const SnmpPort& port, const TrafficPoint& now) {
    return port.bitsPerSecond > 0 ? std::max(now.rxBytes, now.txBytes) * 800.0 / port.bitsPerSecond
                                  : 0;
}
} // namespace

// --- Ports ---

std::vector<SnmpPort> SnmpWatch::ports(const std::vector<SnmpRow>& rows) {
    class Row {
    public:
        std::map<unsigned, std::string> basic, more; // by column
    };
    std::map<std::uint64_t, Row> found;
    std::string rest;
    for (const auto& row : rows) {
        const bool more = below(row.oid, kIfMore, rest);
        if (!more && !below(row.oid, kIfTable, rest))
            continue;
        const auto dot = rest.find('.');
        if (dot == std::string::npos || found.size() > 4096)
            continue;
        auto& one = found[whole(rest.substr(dot + 1))];
        (more ? one.more : one.basic)[static_cast<unsigned>(whole(rest.substr(0, dot)))] =
            row.value;
    }
    std::vector<SnmpPort> out;
    std::set<std::string> names;
    for (const auto& item : found) {
        const auto& basic = item.second.basic;
        const auto& more = item.second.more;
        const auto text = [](const std::map<unsigned, std::string>& from, unsigned column) {
            const auto value = from.find(column);
            return value == from.end() ? std::string() : value->second;
        };
        SnmpPort port;
        auto name = plain(text(more, 1));
        if (name.empty())
            name = plain(text(basic, 2));
        if (name.empty() || !names.insert(name).second)
            name += "#" + std::to_string(item.first);
        names.insert(name);
        port.counters.name = port.counters.label = name;
        port.alias = netops::printableText(text(more, 18)).substr(0, 100);
        port.up = text(basic, 8) == "1";
        const bool wide = more.count(6) && more.count(10);
        port.counters.rx = whole(wide ? text(more, 6) : text(basic, 10));
        port.counters.tx = whole(wide ? text(more, 10) : text(basic, 16));
        port.counters.rxErrors = whole(text(basic, 14));
        port.counters.txErrors = whole(text(basic, 20));
        port.bitsPerSecond = static_cast<double>(whole(text(more, 15))) * 1e6;
        if (port.bitsPerSecond <= 0)
            port.bitsPerSecond = static_cast<double>(whole(text(basic, 5)));
        if ((port.up || port.counters.rx + port.counters.tx > 0) && out.size() < kPorts)
            out.push_back(port);
    }
    return out;
}
SnmpWatch::Answer SnmpWatch::ask(const std::string& address, SnmpVersion version) const {
    const netops::SnmpProfile profile(address, version);
    Answer answer;
    const auto names = walk_(profile, kName, kTimeoutMs); // throws when nobody answers
    if (!names.empty())
        answer.name = netops::printableText(names.front().value).substr(0, 100);
    std::vector<SnmpRow> rows;
    const auto read = [&](const std::string& column) {
        const auto more = walk_(profile, column, kTimeoutMs);
        rows.insert(rows.end(), more.begin(), more.end());
        return !more.empty();
    };
    for (const char* column : {"1", "15", "18"})
        read(kIfMore + column);
    if (version == SnmpVersion::V1 || !read(kIfMore + "6") || !read(kIfMore + "10"))
        for (const char* column : {"2", "5", "10", "16"})
            read(kIfTable + column);
    for (const char* column : {"8", "14", "20"})
        read(kIfTable + column);
    answer.ports = ports(rows);
    double sum = 0;
    const auto cores = walk_(profile, kCpu, kTimeoutMs);
    for (const auto& core : cores)
        sum += static_cast<double>(std::min<std::uint64_t>(whole(core.value), 100));
    if (!cores.empty())
        answer.cpu = sum / static_cast<double>(cores.size());
    return answer;
}

// --- Devices ---

SnmpWatch::SnmpWatch(std::string dataDir, Walk walk)
    : dataDir_(std::move(dataDir)), walk_(std::move(walk)) {
    load();
}
SnmpWatch::~SnmpWatch() {
    stop();
}
std::shared_ptr<SnmpWatch::Device> SnmpWatch::make(const std::string& address,
                                                   SnmpVersion version) const {
    auto device = std::make_shared<Device>();
    device->address = address;
    device->version = version;
    auto* raw = device.get(); // the recorder belongs to the device
    device->recorder = std::make_unique<TrafficRecorder>(
        dataDir_,
        [raw] {
            std::vector<netops::InterfaceCounters> out;
            for (const auto& port : raw->ports) {
                out.push_back(port.counters);
                out.back().name = journalName(raw->address, port.counters.name);
            }
            return out;
        },
        kWindowMs);
    return device;
}
void SnmpWatch::load() {
    std::ifstream file(in(dataDir_, "snmp.conf"));
    for (std::string line; std::getline(file, line) && devices_.size() < kDevices;) {
        std::istringstream words(line);
        std::string address, version;
        if (words >> address >> version && NetworkDevice::isValidIPv4(address))
            devices_.push_back(make(address, version == "3"   ? SnmpVersion::V3
                                             : version == "1" ? SnmpVersion::V1
                                                              : SnmpVersion::V2c));
    }
}
void SnmpWatch::store() const {
    std::string text;
    for (const auto& device : devices_)
        text += device->address + (device->version == SnmpVersion::V3   ? " 3\n"
                                   : device->version == SnmpVersion::V1 ? " 1\n"
                                                                        : " 2c\n");
    if (!PrivateFile::write(in(dataDir_, "snmp.conf"), text))
        throw std::runtime_error("Cannot write snmp.conf in the data folder");
}
void SnmpWatch::add(const std::string& address, SnmpVersion version) {
    if (!NetworkDevice::isValidIPv4(address) || !ToolAdvisor::localAddress(address))
        throw std::invalid_argument("Enter the IPv4 address of a device in the local network");
    auto answer = ask(address, version);
    if (answer.ports.empty())
        throw std::runtime_error("This device answers SNMP but reports no ports");
    auto device = make(address, version);
    device->name = answer.name;
    device->ports = std::move(answer.ports);
    device->cpu = answer.cpu;
    device->readAt = milliseconds<std::chrono::system_clock>() / 1000;
    device->recorder->sample(milliseconds<std::chrono::steady_clock>(),
                             milliseconds<std::chrono::system_clock>());
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto same = std::find_if(devices_.begin(), devices_.end(),
                                   [&](const auto& item) { return item->address == address; });
    if (same == devices_.end() && devices_.size() >= kDevices)
        throw std::invalid_argument("At most " + std::to_string(kDevices) + " SNMP devices");
    if (same == devices_.end())
        devices_.push_back(device);
    else
        *same = device;
    store();
}
void SnmpWatch::remove(const std::string& address) {
    const std::lock_guard<std::mutex> lock(mutex_);
    devices_.erase(std::remove_if(devices_.begin(), devices_.end(),
                                  [&](const auto& item) { return item->address == address; }),
                   devices_.end());
    store();
}
void SnmpWatch::poll(std::uint64_t steadyMs, std::uint64_t unixMs) {
    std::vector<std::shared_ptr<Device>> all;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        all = devices_;
    }
    const auto began = milliseconds<std::chrono::steady_clock>();
    for (const auto& device : all) {
        Answer answer;
        std::string error;
        try {
            answer = ask(device->address, device->version);
        } catch (const std::exception& e) {
            error = e.what();
        }
        const auto late = milliseconds<std::chrono::steady_clock>() - began;
        const auto seconds = (unixMs + late) / 1000;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            device->error = error;
            if (!error.empty())
                continue;
            device->name = answer.name;
            device->cpu = answer.cpu;
            device->readAt = seconds;
            for (const auto& port : answer.ports) {
                const auto& name = port.counters.name;
                if (port.up) {
                    device->wasUp.insert(name);
                    device->wentDown.erase(name);
                } else if (device->wasUp.count(name)) {
                    device->wentDown.emplace(name, seconds);
                }
                const auto before =
                    std::find_if(device->ports.begin(), device->ports.end(),
                                 [&](const auto& old) { return old.counters.name == name; });
                const auto total = port.counters.rxErrors + port.counters.txErrors;
                const auto known = before == device->ports.end()
                                       ? total
                                       : before->counters.rxErrors + before->counters.txErrors;
                device->errors[name] = total > known ? total - known : 0;
            }
            device->ports = std::move(answer.ports);
        }
        // Only this thread changes the ports, so the recorder can read them without the lock.
        device->recorder->sample(steadyMs + late, unixMs + late);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_)
                return;
        }
    }
}
void SnmpWatch::run() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (!stopping_) {
        const auto next = std::chrono::steady_clock::now() + kPause;
        lock.unlock();
        poll(milliseconds<std::chrono::steady_clock>(), milliseconds<std::chrono::system_clock>());
        lock.lock();
        wake_.wait_until(lock, next, [this] { return stopping_; });
    }
}
void SnmpWatch::start() {
    if (!thread_.joinable())
        thread_ = std::thread([this] { run(); });
}
void SnmpWatch::stop() {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
    }
    wake_.notify_all();
    if (thread_.joinable())
        thread_.join();
}
HubReading SnmpWatch::reading() const {
    HubReading out;
    out.system = "snmp";
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& device : devices_) {
        HubHost host;
        host.name = device->name.empty() ? device->address : device->name;
        host.address = device->address;
        if (device->readAt && device->error.empty())
            host.state = HostState::Up; // silence can also mean a wrong password
        if (device->cpu >= 0 && device->error.empty())
            host.metrics.emplace_back("cpu", device->cpu);
        out.hosts.push_back(host);
        const auto tell = [&](Severity severity, std::uint64_t since, const std::string& en,
                              const std::string& vi) {
            HubProblem problem;
            problem.source = "snmp";
            problem.host = host.name;
            problem.address = host.address;
            problem.severity = severity;
            problem.since = since;
            problem.text = en;
            problem.textVi = vi;
            out.problems.push_back(problem);
        };
        if (!device->error.empty()) {
            tell(Severity::Medium, device->readAt, "SNMP stopped answering",
                 "Không còn trả lời SNMP");
            continue;
        }
        std::map<std::string, TrafficPoint> now;
        for (const auto& item : device->recorder->interfaces())
            now[item.total.name] = item.now;
        for (const auto& port : device->ports) {
            const auto& name = port.counters.name;
            const auto used = use(port, now[journalName(device->address, name)]);
            if (port.up && used >= 80)
                tell(Severity::Medium, 0,
                     "Port " + name + " uses " + percent(used) + " of its bandwidth",
                     "Cổng " + name + " đang dùng " + percent(used) + " băng thông");
            if (const auto errors = device->errors.find(name);
                errors != device->errors.end() && errors->second >= 10)
                tell(Severity::Medium, 0,
                     "Port " + name + ": " + std::to_string(errors->second) +
                         " damaged frames in half a minute, check the cable",
                     "Cổng " + name + ": " + std::to_string(errors->second) +
                         " gói hỏng trong nửa phút, hãy kiểm tra dây");
            if (const auto down = device->wentDown.find(name); down != device->wentDown.end())
                tell(Severity::Low, down->second, "Port " + name + " went down",
                     "Cổng " + name + " vừa mất kết nối");
        }
    }
    return out;
}
void SnmpWatch::write(Json& json) const {
    const std::lock_guard<std::mutex> lock(mutex_);
    json.field("built", netops::nativeSnmpSupported()).key("devices").open('[');
    for (const auto& device : devices_) {
        json.open('{').field("address", device->address).field("name", device->name);
        json.field("error", device->error).field("readAt", device->readAt);
        json.field("cpu", device->cpu).key("ports").open('[');
        std::map<std::string, TrafficPoint> now;
        for (const auto& item : device->recorder->interfaces())
            now[item.total.name] = item.now;
        for (const auto& port : device->ports) {
            const auto& rate = now[journalName(device->address, port.counters.name)];
            json.open('{').field("name", port.counters.name).field("alias", port.alias);
            json.field("up", port.up).field("speed", port.bitsPerSecond);
            json.field("rx", rate.rxBytes).field("tx", rate.txBytes).field("use", use(port, rate));
            json.field("errors", port.counters.rxErrors + port.counters.txErrors).close('}');
        }
        json.close(']').close('}');
    }
    json.close(']');
}
std::vector<TrafficPoint> SnmpWatch::series(const std::string& address, const std::string& port,
                                            std::uint64_t seconds) const {
    std::shared_ptr<Device> device;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : devices_)
            if (item->address == address)
                device = item;
    }
    return device ? device->recorder->series(journalName(address, port), seconds)
                  : std::vector<TrafficPoint>();
}

// --- The map ---

void SwitchTable::addForwarding(const std::vector<SnmpRow>& rows) {
    std::map<std::uint64_t, std::string> names;        // interface -> name
    std::map<std::uint64_t, std::uint64_t> interfaces; // bridge port -> interface
    std::string rest;
    for (const auto& row : rows) {
        if (below(row.oid, kIfMore + "1", rest))
            names[whole(rest)] = plain(row.value);
        else if (below(row.oid, kBridgePort, rest))
            interfaces[whole(rest)] = whole(row.value);
    }
    for (const auto& row : rows) {
        if (!below(row.oid, kForward, rest) && !below(row.oid, kForwardVlan, rest))
            continue;
        std::vector<std::uint64_t> parts;
        std::istringstream words(rest);
        for (std::string part; std::getline(words, part, '.');)
            parts.push_back(whole(part));
        const auto bridge = whole(row.value);
        if (parts.size() < 6 || bridge == 0)
            continue;
        static constexpr const char* digits = "0123456789abcdef";
        std::string mac;
        for (auto part = parts.end() - 6; part != parts.end(); ++part) {
            if (!mac.empty())
                mac += ':';
            mac += digits[(*part >> 4U) & 15U];
            mac += digits[*part & 15U];
        }
        if (parts[parts.size() - 6] & 1U)
            continue; // a group of devices, not one
        const auto port = interfaces.find(bridge);
        const auto name = names.find(port == interfaces.end() ? bridge : port->second);
        ports[name == names.end() || name->second.empty() ? "#" + std::to_string(bridge)
                                                          : name->second]
            .insert(mac);
    }
}
void SwitchTable::attach(std::vector<SwitchTable>& tables,
                         const std::map<std::string, std::string>& macToAddress,
                         std::uint64_t now) {
    constexpr std::size_t kBehind = 8; // more than that is a cable to another switch
    class Place {
    public:
        SwitchTable* table = nullptr;
        std::string port;
        std::size_t others = std::numeric_limits<std::size_t>::max();
    };
    std::map<std::string, Place> best;
    std::set<std::string> known; // devices that LLDP already placed
    for (const auto& table : tables) {
        known.insert(table.self.id);
        for (const auto& cable : table.cables)
            known.insert(cable.remote.id);
    }
    for (auto& table : tables) {
        std::set<std::string> cabled;
        for (const auto& cable : table.cables)
            if (!cable.remote.id.empty()) {
                cabled.insert(cable.local.port);
                cabled.insert(cable.local.description);
            }
        for (const auto& port : table.ports)
            if (!cabled.count(port.first) && port.second.size() <= kBehind)
                for (const auto& mac : port.second)
                    if (!known.count(mac) && port.second.size() < best[mac].others)
                        best[mac] = {&table, port.first, port.second.size()};
    }
    for (const auto& item : best) {
        if (!item.second.table)
            continue;
        NeighborLink link;
        link.local = item.second.table->self;
        link.local.port = item.second.port;
        link.remote.id = item.first;
        const auto address = macToAddress.find(item.first);
        if (address != macToAddress.end())
            link.address = address->second;
        link.source = "fdb";
        link.observedAt = now;
        item.second.table->cables.push_back(link);
    }
}

MapDiscovery::MapDiscovery(std::string dataDir, SnmpWatch::Walk walk)
    : dataDir_(std::move(dataDir)), walk_(std::move(walk)) {}
MapDiscovery::~MapDiscovery() {
    stop();
}
void MapDiscovery::stop() {
    cancelled_ = true;
    if (thread_.joinable())
        thread_.join();
}
void MapDiscovery::start(std::vector<std::string> addresses, SnmpVersion version,
                         std::map<std::string, std::string> macToAddress) {
    if (running_.exchange(true))
        throw std::runtime_error("The map is already being drawn");
    if (thread_.joinable())
        thread_.join();
    cancelled_ = false;
    thread_ = std::thread([this, addresses = std::move(addresses), version,
                           macToAddress = std::move(macToAddress)]() mutable {
        try {
            work(std::move(addresses), version, macToAddress);
        } catch (const std::exception& e) {
            const std::lock_guard<std::mutex> lock(mutex_);
            error_ = e.what();
        }
        running_ = false;
    });
}
void MapDiscovery::work(std::vector<std::string> addresses, SnmpVersion version,
                        const std::map<std::string, std::string>& macToAddress) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        asked_ = answered_ = cables_ = 0;
        total_ = addresses.size();
        finished_ = false;
        error_.clear();
    }
    std::deque<std::string> waiting(addresses.begin(), addresses.end());
    std::set<std::string> seen;
    std::vector<SwitchTable> tables;
    const auto now = milliseconds<std::chrono::system_clock>() / 1000;
    while (!waiting.empty() && seen.size() < kMost && !cancelled_) {
        const auto address = waiting.front();
        waiting.pop_front();
        // The password goes to each of them, so never outside the local network.
        if (!NetworkDevice::isValidIPv4(address) || address.rfind("127.", 0) == 0 ||
            !ToolAdvisor::localAddress(address) || !seen.insert(address).second)
            continue;
        SwitchTable table;
        bool answers = false;
        try {
            const netops::SnmpProfile profile(address, version);
            const auto names = walk_(profile, kName, kDiscoverMs);
            answers = true;
            table.address = address;
            table.self.id = "snmp:" + address;
            if (!names.empty())
                table.self.name = plain(names.front().value);
            const auto lldp = walk_(profile, kLldp, kDiscoverMs);
            if (!lldp.empty())
                try {
                    table.cables = linksFromLldpMib(lldp, now);
                    table.self.id = table.cables.front().local.id;
                    if (!table.cables.front().local.name.empty())
                        table.self.name = table.cables.front().local.name;
                } catch (const std::invalid_argument&) {
                    table.cables.clear(); // LLDP is off there
                }
            std::vector<SnmpRow> rows;
            for (const auto& root : {kForward, kForwardVlan, kBridgePort, kIfMore + "1"}) {
                const auto more = walk_(profile, root, kDiscoverMs);
                rows.insert(rows.end(), more.begin(), more.end());
            }
            table.addForwarding(rows);
        } catch (const std::exception&) {
            // Most devices do not speak SNMP; what was read until now still counts.
        }
        if (answers) {
            for (const auto& cable : table.cables)
                if (!cable.address.empty())
                    waiting.push_back(cable.address);
                else if (const auto known = macToAddress.find(cable.remote.id);
                         known != macToAddress.end())
                    waiting.push_back(known->second);
            tables.push_back(table);
        }
        const std::lock_guard<std::mutex> lock(mutex_);
        ++asked_;
        answered_ += answers;
        total_ = std::max(total_, asked_ + waiting.size());
    }
    if (cancelled_)
        return;
    SwitchTable::attach(tables, macToAddress, now);
    const TopologyStore store(dataDir_);
    std::size_t cables = 0;
    for (const auto& table : tables) {
        store.replaceDevice(table.self.id, table.cables);
        remember(dataDir_, table.self.id, table.address);
        cables += static_cast<std::size_t>(
            std::count_if(table.cables.begin(), table.cables.end(),
                          [](const auto& cable) { return !cable.remote.id.empty(); }));
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    cables_ = cables;
    finished_ = true;
}
void MapDiscovery::write(Json& json) const {
    const std::lock_guard<std::mutex> lock(mutex_);
    json.field("running", running_.load()).field("finished", finished_).field("asked", asked_);
    json.field("total", total_).field("answered", answered_).field("cables", cables_);
    json.field("error", error_);
}
std::map<std::string, std::string> MapDiscovery::addresses(const std::string& dataDir) {
    std::map<std::string, std::string> out;
    std::ifstream file(in(dataDir, "switches.tsv"));
    for (std::string line; std::getline(file, line) && out.size() < 1000;) {
        const auto tab = line.find('\t');
        if (tab != std::string::npos && NetworkDevice::isValidIPv4(line.substr(tab + 1)))
            out[line.substr(0, tab)] = line.substr(tab + 1);
    }
    return out;
}
void MapDiscovery::remember(const std::string& dataDir, const std::string& id,
                            const std::string& address) {
    auto all = addresses(dataDir);
    all[id] = address;
    std::string text;
    for (const auto& item : all)
        text += item.first + "\t" + item.second + "\n";
    PrivateFile::write(in(dataDir, "switches.tsv"), text);
}
} // namespace eyehorus
