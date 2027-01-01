#include "eye_horus/Runtime.h"
#include <algorithm>
#include <cmath>
#include <set>
#include <stdexcept>
namespace eyehorus {
HealthSample normalizeBatch(const DeviceProfile& p, const ProbeBatch& b, std::uint64_t utc) {
    HealthSample s;
    s.timestamp = utc;
    if (b.history.size() > 4096 || b.ports.size() > 256)
        throw std::invalid_argument("probe batch limit");
    const auto h = nethealth::HealthEvaluator::evaluate(p.address, p.enabled, b.ports, b.history);
    if (h.lossPercent() >= 0)
        s.path.lossPercent = h.lossPercent();
    if (h.currentRtt() >= 0 && std::isfinite(h.currentRtt()))
        s.path.latencyMs = h.currentRtt();
    // Do not confuse local errors or missing service data with service outage.
    s.path.monitoringError = h.status() == nethealth::Health::MonitoringError;
    if (!b.ports.empty()) {
        bool anyFailure = false, allGood = true;
        for (auto port : b.ports) {
            const auto it = h.services().find(port);
            if (it == h.services().end()) {
                allGood = false;
                continue;
            }
            const auto status = it->second.getStatus();
            if (status != ProbeStatus::Responding)
                allGood = false;
            if (status == ProbeStatus::Refused || status == ProbeStatus::NoReply ||
                status == ProbeStatus::Timeout)
                anyFailure = true;
            if (status == ProbeStatus::Error)
                s.path.monitoringError = true;
        }
        if (anyFailure)
            s.path.serviceAvailable = false;
        else if (allGood)
            s.path.serviceAvailable = true;
    }
    // A latest ICMP local error must not become an old successful sample.
    for (auto it = b.history.rbegin(); it != b.history.rend(); ++it) {
        if (it->getIpAddress() == p.address && it->getProtocol() == Protocol::Icmp) {
            if (it->getStatus() == ProbeStatus::Error || it->getStatus() == ProbeStatus::Refused)
                s.path.monitoringError = true;
            break;
        }
    }
    s.path.utilizationPercent = b.utilization;
    if (p.snmpV3 && b.snmp)
        s = mergeSnmp(s, *b.snmp);
    return s;
}
Runtime::Runtime(std::vector<DeviceProfile> profiles, std::vector<Link> links, std::size_t workers,
                 std::size_t capacity)
    : service_(
          {{"admin", Role::Administrator}, {"operator", Role::Operator}, {"viewer", Role::Viewer}}),
      pool_(workers, capacity), scheduler_(pool_) {
    std::set<std::string> ids;
    for (auto& p : profiles) {
        if (!ids.insert(p.id).second || !service_.setProfile("admin", p))
            throw std::invalid_argument("invalid/duplicate profile");
    }
    for (auto& link : links)
        if (!service_.addLink("admin", std::move(link)))
            throw std::invalid_argument("invalid/duplicate topology link");
    profiles_ = *service_.profiles("admin");
}
Runtime::Runtime(const ServiceSnapshot& saved, std::size_t workers, std::size_t capacity)
    : service_(
          {{"admin", Role::Administrator}, {"operator", Role::Operator}, {"viewer", Role::Viewer}}),
      pool_(workers, capacity), scheduler_(pool_) {
    if (!service_.restore("admin", saved))
        throw std::invalid_argument("invalid saved runtime state");
    profiles_ = *service_.profiles("admin");
    for (const auto& entry : saved.history)
        if (!entry.second.empty())
            lastUtc_ = std::max(lastUtc_, entry.second.back().timestamp);
    for (const auto& i : saved.incidents)
        lastUtc_ = std::max(lastUtc_, i.updated);
    if (saved.wifiBaseline.size() > 256)
        throw std::invalid_argument("Wi-Fi baseline limit");
    for (const auto& row : saved.wifiBaseline) {
        if (row.first != row.second.interfaceId || !validWifiObservation(row.second))
            throw std::invalid_argument("invalid Wi-Fi baseline");
    }
    wifi_ = saved.wifiBaseline;
}
CycleResult Runtime::cycle(DeviceScheduler::Clock::time_point now, std::uint64_t utc,
                           const Source& source) {
    if (!source || utc == 0 || utc <= lastUtc_)
        throw std::invalid_argument("non-increasing UTC cycle");
    lastUtc_ = utc;
    const auto before = pool_.stats();
    const auto missed = scheduler_.missed();
    // The scheduler owns timing; a barrier protects source lifetime and produces a coherent report.
    std::size_t n = 0;
    try {
        n = scheduler_.tick(now, profiles_, [this, source, utc](DeviceProfile p) {
            HealthSample s;
            try {
                s = normalizeBatch(p, source(p), utc);
            } catch (...) {
                s.timestamp = utc;
                s.path.monitoringError = true;
                if (!service_.ingest("operator", p.id, s))
                    throw std::runtime_error("error sample rejected");
                throw;
            }
            if (!service_.ingest("operator", p.id, s))
                throw std::runtime_error("sample rejected");
        });
    } catch (...) {
        pool_.waitIdle();
        throw;
    }
    pool_.waitIdle();
    const auto after = pool_.stats();
    return {n, after.completed - before.completed, after.failed - before.failed,
            scheduler_.missed() - missed};
}
std::vector<WifiEvent> Runtime::wifi(const std::vector<WifiSample>& samples, std::uint64_t utc) {
    if (samples.size() > 256 || !utc)
        throw std::invalid_argument("Wi-Fi sample limit/time");
    std::vector<WifiEvent> events;
    for (const auto& sample : samples) {
        auto current = fromWifiSample(sample, utc);
        if (!validWifiObservation(current))
            continue;
        auto it = wifi_.find(current.interfaceId);
        if (it != wifi_.end()) {
            if (utc <= it->second.timestamp)
                continue;
            if (auto event = wifiChange(it->second, current))
                events.push_back(*event);
            it->second = std::move(current);
        } else if (wifi_.size() < 256) {
            const auto id = current.interfaceId;
            wifi_.emplace(id, std::move(current));
        }
    }
    return events;
}
ServiceSnapshot Runtime::checkpoint() const {
    auto saved = service_.snapshot("admin");
    if (!saved)
        throw std::runtime_error("snapshot access denied");
    saved->wifiBaseline = wifi_;
    return *saved;
}
bool Runtime::transition(const std::string& actor, const std::string& id, IncidentState state,
                         std::uint64_t utc) {
    return service_.transition(actor, id, state, utc);
}
void Runtime::report(std::ostream& out, const std::string& actor) const {
    const auto r = service_.report(actor);
    if (!r) {
        out << "DENIED\n";
        return;
    }
    out << "devices=" << r->devices << " samples=" << r->samples
        << " open_incidents=" << r->openIncidents << " resolved_incidents=" << r->resolvedIncidents
        << " links=" << r->links << '\n';
    const auto metric = [&out](const char* name, const std::optional<double>& v) {
        out << name << '=';
        if (v)
            out << *v;
        else
            out << "N/A";
        out << '\n';
    };
    metric("mean_loss", r->meanLoss);
    metric("mean_rtt_ms", r->meanRtt);
    metric("mean_resolution_seconds", r->meanResolutionSeconds);
    const auto latest = service_.latest(actor);
    if (latest)
        for (const auto& entry : *latest) {
            out << "device " << entry.first << " utc=" << entry.second.timestamp
                << " monitoring_error=" << entry.second.path.monitoringError << '\n';
            metric("  loss", entry.second.path.lossPercent);
            metric("  rtt_ms", entry.second.path.latencyMs);
            metric("  cpu_pct", entry.second.path.cpuPercent);
            metric("  memory_pct", entry.second.memoryPercent);
        }
    const auto incidents = service_.incidents(actor);
    if (incidents)
        for (const auto& i : *incidents)
            out << "incident " << i.device << ' ' << i.code
                << " state=" << static_cast<int>(i.incident.state()) << '\n';
    const auto links = service_.links(actor);
    if (links)
        for (const auto& l : *links)
            out << "link " << l.a << ':' << l.portA << " -> " << l.b << ':' << l.portB
                << " evidence=" << (l.evidence == Evidence::Imported ? "imported" : "declared")
                << '\n';
}
} // namespace eyehorus
