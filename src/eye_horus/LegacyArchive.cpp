#include "eye_horus/CoreBridge.h"
#include "eye_horus/Runtime.h"
#include <algorithm>
#include <cstdint>
#include <memory>
#include <set>
#include <stdexcept>
#include <tuple>
namespace eyehorus {
void archiveLegacy(PersistentStore& db, const std::string& run, std::uint64_t utc,
                   const std::vector<LegacyDevice>& devices,
                   const std::vector<ProbeResult>& probes) {
    if (!utc || devices.empty() || devices.size() > 256 || probes.size() > 65536)
        throw std::invalid_argument("legacy archive limits");
    CentralService service({{"admin", Role::Administrator}, {"operator", Role::Operator}});
    std::map<std::string, DeviceProfile> byAddress;
    std::map<std::string, ProbeBatch> batches;
    std::set<int> ids;
    for (const auto& d : devices) {
        DeviceProfile p;
        p.id = "legacy-" + std::to_string(d.id);
        p.label = d.label;
        p.address = d.address;
        p.enabled = d.enabled;
        const auto a = canonicalAddress(d.address);
        if (d.id <= 0 || !ids.insert(d.id).second || !a || !validProfile(p) ||
            d.ports.size() > 256 || byAddress.count(*a))
            throw std::invalid_argument("invalid legacy device");
        std::set<std::uint16_t> ports(d.ports.begin(), d.ports.end());
        if (ports.count(0) || ports.size() != d.ports.size())
            throw std::invalid_argument("invalid legacy ports");
        p.address = *a;
        if (!service.setProfile("admin", p))
            throw std::runtime_error("legacy profile rejected");
        byAddress.emplace(*a, p);
        if (p.enabled)
            batches[*a].ports = d.ports;
    }
    for (const auto& probe : probes) {
        auto a = canonicalAddress(probe.getIpAddress());
        if (!a)
            continue;
        auto b = batches.find(*a);
        if (b == batches.end())
            continue;
        if (probe.getProtocol() != Protocol::Icmp && probe.getProtocol() != Protocol::Tcp)
            continue;
        if (probe.getProtocol() == Protocol::Tcp &&
            std::find(b->second.ports.begin(), b->second.ports.end(), probe.getPort()) ==
                b->second.ports.end())
            continue;
        auto& history = b->second.history;
        if (history.size() >= 4096)
            throw std::invalid_argument("legacy per-device history exceeds batch limit");
        history.push_back(probe);
        history.back().setIpAddress(*a);
    }
    for (const auto& item : batches) {
        const auto& p = byAddress.at(item.first);
        const auto& batch = item.second;
        if (batch.history.empty())
            continue;
        const auto sample = normalizeBatch(p, batch, utc);
        if (!service.ingest("operator", p.id, sample))
            throw std::runtime_error("legacy health summary rejected");
    }
    db.saveRun(run, "legacy-snapshot", utc, service);
}
std::vector<ProbeResult> freshCoreResults(const std::vector<ProbeResult>& before,
                                          const std::vector<ProbeResult>& after) {
    if (before.size() > 65536 || after.size() > 65536 || after.size() <= before.size())
        throw std::runtime_error(
            "Core history did not grow; rollover or no completed observations");
    for (std::size_t i = 0; i < before.size(); ++i) {
        const auto& a = before[i];
        const auto& b = after[i];
        if (a.getIpAddress() != b.getIpAddress() || a.getProtocol() != b.getProtocol() ||
            a.getPort() != b.getPort() || a.getStatus() != b.getStatus() ||
            a.getRttMs() != b.getRttMs() || a.getTimestamp() != b.getTimestamp() ||
            a.getErrorDetail() != b.getErrorDetail())
            throw std::runtime_error("Core history changed or wrapped; checkpoint not advanced");
    }
    return {after.begin() + static_cast<std::ptrdiff_t>(before.size()), after.end()};
}
void checkpointLegacyCycle(PersistentStore& db, const std::string& run, std::uint64_t utc,
                           const std::vector<LegacyDevice>& devices,
                           const std::vector<ProbeResult>& fresh) {
    if (!utc || devices.empty() || devices.size() > 256 || fresh.size() > 65536)
        throw std::invalid_argument("completed cycle limits");
    std::map<std::string, DeviceProfile> profiles;
    std::map<std::string, ProbeBatch> batches;
    std::set<int> ids;
    for (const auto& d : devices) {
        DeviceProfile p;
        p.id = "legacy-" + std::to_string(d.id);
        p.label = d.label;
        p.enabled = d.enabled;
        p.intervalSeconds = 1;
        auto address = canonicalAddress(d.address);
        if (!address || d.id <= 0 || !ids.insert(d.id).second)
            throw std::invalid_argument("invalid Core inventory");
        p.address = *address;
        std::set<std::uint16_t> ports(d.ports.begin(), d.ports.end());
        if (!validProfile(p) || ports.count(0) || ports.size() != d.ports.size() ||
            ports.size() > 256 || !profiles.emplace(p.address, p).second)
            throw std::invalid_argument("invalid Core inventory");
        if (p.enabled)
            batches[p.address].ports = d.ports;
    }
    std::set<std::tuple<std::string, int, std::uint16_t>> unique;
    for (const auto& r : fresh) {
        auto address = canonicalAddress(r.getIpAddress());
        if (!address || !batches.count(*address))
            throw std::invalid_argument("fresh probe outside configured enabled inventory");
        auto& batch = batches.at(*address);
        auto proto = r.getProtocol();
        if (proto != Protocol::Icmp && proto != Protocol::Tcp)
            continue;
        if ((proto == Protocol::Icmp && r.getPort() != 0) ||
            (proto == Protocol::Tcp &&
             std::find(batch.ports.begin(), batch.ports.end(), r.getPort()) == batch.ports.end()) ||
            !unique.emplace(*address, static_cast<int>(proto), r.getPort()).second)
            throw std::invalid_argument("duplicate/unconfigured cycle probe");
        batch.history.push_back(r);
        batch.history.back().setIpAddress(*address);
    }
    if (batches.empty())
        throw std::invalid_argument("no enabled devices");
    for (const auto& b : batches) {
        if (!unique.count({b.first, static_cast<int>(Protocol::Icmp), std::uint16_t{0}}))
            throw std::invalid_argument("incomplete cycle; missing ICMP result");
        for (auto port : b.second.ports)
            if (!unique.count({b.first, static_cast<int>(Protocol::Tcp), port}))
                throw std::invalid_argument("incomplete cycle; missing TCP result");
    }
    std::vector<DeviceProfile> inventory;
    for (const auto& p : profiles)
        inventory.push_back(p.second);
    std::unique_ptr<Runtime> runtime;
    const auto previous = db.latestCheckpoint();
    if (previous) {
        if (*previous != run)
            throw std::invalid_argument("Core checkpoint ID differs from latest checkpoint");
        auto saved = db.loadRun(run);
        if (saved.profiles.size() != inventory.size())
            throw std::invalid_argument("Core inventory changed");
        for (const auto& p : saved.profiles) {
            auto i = profiles.find(p.address);
            if (i == profiles.end() || i->second.id != p.id || i->second.label != p.label ||
                i->second.enabled != p.enabled || p.intervalSeconds != 1 || p.snmpV3)
                throw std::invalid_argument("Core inventory changed");
        }
        runtime = std::make_unique<Runtime>(saved, 4, 256);
    } else
        runtime = std::make_unique<Runtime>(inventory, std::vector<Link>{}, 4, 256);
    const auto result =
        runtime->cycle(DeviceScheduler::Clock::now(), utc,
                       [&](const DeviceProfile& p) { return batches.at(p.address); });
    if (result.failed || result.completed != batches.size())
        throw std::runtime_error("Core cycle not committed");
    db.saveCheckpoint(run, utc, runtime->checkpoint(), true);
}

} // namespace eyehorus
