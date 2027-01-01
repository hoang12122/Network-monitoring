#include "eye_horus/Platform.h"
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <tuple>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>

#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
namespace eyehorus {
namespace {
bool token(const std::string& s, std::size_t max = 64) {
    return !s.empty() && s.size() <= max && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '-' || c == '.';
    });
}
bool label(const std::string& s) {
    return !s.empty() && s.size() <= 128 &&
           std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c == 127; });
}
bool validPercent(const std::optional<double>& x) {
    return !x || (std::isfinite(*x) && *x >= 0 && *x <= 100);
}
bool disruptive(const std::string& s) {
    return s == "POSSIBLE_CONGESTION" || s == "PATH_DEGRADED" || s == "HIGH_CPU" ||
           s == "SERVICE_UNAVAILABLE" || s == "MONITOR_ERROR";
}
bool recovery(const HealthSample& s, const RuleThresholds& rules, const std::string& code) {
    const auto r = diagnose(s.path, rules);
    if (!r.valid || s.path.maintenance || s.path.monitoringError)
        return false;
    // Never close on missing evidence or a current disruptive finding.
    if (std::any_of(r.findings.begin(), r.findings.end(),
                    [](const Finding& f) { return disruptive(f.code); }))
        return false;
    const bool path = s.path.lossPercent && s.path.latencyMs;
    if (code == "HIGH_CPU")
        return s.path.cpuPercent.has_value();
    if (code == "SERVICE_UNAVAILABLE")
        return s.path.serviceAvailable && *s.path.serviceAvailable;
    if (code == "POSSIBLE_CONGESTION")
        return path && s.path.utilizationPercent &&
               *s.path.utilizationPercent < rules.utilizationPercent;
    if (code == "PATH_DEGRADED" || code == "MONITOR_ERROR")
        return path;
    return false;
}
} // namespace
WorkerPool::WorkerPool(std::size_t n, std::size_t cap) : capacity_(cap) {
    if (n < 1 || n > 32 || cap < 1 || cap > 4096)
        throw std::invalid_argument("pool limits");
    try {
        for (std::size_t i = 0; i < n; ++i)
            threads_.emplace_back([this] { work(); });
    } catch (...) {
        stop(false);
        throw;
    }
}
WorkerPool::~WorkerPool() {
    stop(true);
}
bool WorkerPool::submit(std::string key, std::function<void()> job) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopping_ || !token(key) || !job || queue_.size() >= capacity_ || keys_.count(key)) {
        ++stats_.rejected;
        return false;
    }
    keys_.insert(key);
    try {
        queue_.emplace_back(key, std::move(job));
    } catch (...) {
        keys_.erase(key);
        throw;
    }
    ++stats_.accepted;
    wake_.notify_one();
    return true;
}
void WorkerPool::work() {
    for (;;) {
        std::pair<std::string, std::function<void()>> item;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            wake_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
            if (queue_.empty())
                return;
            item = std::move(queue_.front());
            queue_.pop_front();
        }
        bool success = true;
        try {
            item.second();
        } catch (...) {
            success = false;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            keys_.erase(item.first);
            if (success)
                ++stats_.completed;
            else
                ++stats_.failed;
            if (keys_.empty())
                idle_.notify_all();
        }
    }
}
void WorkerPool::stop(bool drain) {
    std::lock_guard<std::mutex> lifecycle(stopMutex_);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
        if (!drain) {
            for (const auto& item : queue_)
                keys_.erase(item.first);
            stats_.cancelled += queue_.size();
            queue_.clear();
        }
    }
    idle_.notify_all();
    wake_.notify_all();
    for (auto& t : threads_)
        if (t.joinable())
            t.join();
}
void WorkerPool::waitIdle() {
    std::unique_lock<std::mutex> lock(mutex_);
    idle_.wait(lock, [this] { return keys_.empty(); });
}
WorkerPool::Stats WorkerPool::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}
std::optional<std::string> canonicalAddress(const std::string& s) {
    if (s.empty() || s.size() > 45 || s.find('\0') != std::string::npos ||
        s.find('%') != std::string::npos)
        return std::nullopt;
    unsigned char bytes[16] = {};
    char out[46] = {};
#ifdef _WIN32
    const auto parse = [](int af, const char* input, void* dest) {
        return InetPtonA(af, input, dest);
    };
    const auto format = [](int af, void* input, char* dest, std::size_t n) {
        return InetNtopA(af, input, dest, n);
    };
#else
    const auto parse = inet_pton;
    const auto format = inet_ntop;
#endif
    if (parse(AF_INET, s.c_str(), bytes) == 1) {
        if (bytes[0] == 0 || bytes[0] >= 224)
            return std::nullopt;
        if (format(AF_INET, bytes, out, sizeof out))
            return std::string(out);
    }
    if (parse(AF_INET6, s.c_str(), bytes) == 1) {
        const bool allzero = std::all_of(bytes, bytes + 16, [](unsigned char b) { return b == 0; });
        const bool mapped =
            std::all_of(bytes, bytes + 10, [](unsigned char b) { return b == 0; }) &&
            bytes[10] == 255 && bytes[11] == 255;
        if (allzero || mapped || bytes[0] == 255 || (bytes[0] == 254 && (bytes[1] & 192) == 128))
            return std::nullopt;
        if (format(AF_INET6, bytes, out, sizeof out))
            return std::string(out);
    }
    return std::nullopt;
}
bool validProfile(const DeviceProfile& p) {
    return token(p.id) && label(p.label) && canonicalAddress(p.address) && p.intervalSeconds >= 1 &&
           p.intervalSeconds <= 3600 && p.cpuIndex <= 2147483647U && p.memoryIndex <= 2147483647U &&
           p.interfaceIndex <= 2147483647U && validThresholds(p.rules);
}
std::size_t DeviceScheduler::tick(Clock::time_point now, const std::vector<DeviceProfile>& profiles,
                                  const std::function<void(DeviceProfile)>& poll) {
    if (profiles.size() > 4096 || !poll)
        throw std::invalid_argument("scheduler limits");
    std::set<std::string> enabled;
    std::size_t scheduled = 0;
    for (const auto& p : profiles) {
        if (!p.enabled || !validProfile(p) || !enabled.insert(p.id).second)
            continue;
        auto it = due_.try_emplace(p.id, now).first;
        if (now < it->second)
            continue;
        const auto interval = std::chrono::seconds(p.intervalSeconds);
        const auto late = (now - it->second) / interval;
        missed_ += static_cast<std::uint64_t>(late);
        it->second += interval * (late + 1);
        if (pool_.submit(p.id, [poll, p] { poll(p); }))
            ++scheduled;
        else
            ++missed_;
    }
    for (auto it = due_.begin(); it != due_.end();)
        if (!enabled.count(it->first))
            it = due_.erase(it);
        else
            ++it;
    return scheduled;
}
HealthSample mergeSnmp(HealthSample s, const SnmpValues& v) {
    s.path.cpuPercent.reset();
    s.memoryPercent.reset();
    s.uptimeTicks.reset();
    s.inOctets.reset();
    s.outOctets.reset();
    if (!v.responding)
        return s;
    if (v.cpu && *v.cpu <= 100)
        s.path.cpuPercent = static_cast<double>(*v.cpu);
    if (v.memoryUsed && v.memorySize && *v.memorySize && *v.memoryUsed <= *v.memorySize)
        s.memoryPercent =
            100.0 * static_cast<double>(*v.memoryUsed) / static_cast<double>(*v.memorySize);
    s.uptimeTicks = v.uptime;
    s.inOctets = v.inOctets;
    s.outOctets = v.outOctets;
    return s;
}
WifiObservation fromWifiSample(const WifiSample& s, std::uint64_t timestamp) {
    WifiObservation o;
    o.interfaceId = s.interfaceName();
    o.bssid = s.bssid();
    o.connected = s.connected();
    o.timestamp = timestamp;
    // Native backend uses -1 for unavailable; never invent RSSI/noise.
    if (s.rssiDbm() != -1 && s.rssiDbm() >= -120 && s.rssiDbm() <= 0)
        o.rssi = s.rssiDbm();
    if (s.noiseDbm() != -1 && s.noiseDbm() >= -140 && s.noiseDbm() <= 0)
        o.noise = s.noiseDbm();
    return o;
}
bool validWifiObservation(const WifiObservation& o) {
    return token(o.interfaceId) && o.timestamp > 0 && o.bssid.size() <= 64 &&
           std::all_of(o.bssid.begin(), o.bssid.end(),
                       [](unsigned char c) { return c >= 32 && c < 127; }) &&
           (!o.rssi || (*o.rssi >= -120 && *o.rssi <= 0)) &&
           (!o.noise || (*o.noise >= -140 && *o.noise <= 0));
}
std::optional<WifiEvent> wifiChange(const WifiObservation& a, const WifiObservation& b) {
    if (!token(a.interfaceId) || a.interfaceId != b.interfaceId || b.timestamp <= a.timestamp)
        return std::nullopt;
    WifiEvent out{"SAMPLE", std::nullopt};
    if (b.rssi && b.noise && *b.rssi >= -120 && *b.rssi <= 0 && *b.noise >= -140 && *b.noise <= 0 &&
        *b.rssi >= *b.noise)
        out.snr = *b.rssi - *b.noise;
    if (a.connected && !b.connected)
        out.kind = "DISCONNECTED";
    else if (!a.connected && b.connected)
        out.kind = "CONNECTED";
    else if (a.connected && b.connected && !a.bssid.empty() && !b.bssid.empty() &&
             a.bssid != b.bssid)
        out.kind = "BSSID_CHANGED";
    return out;
}
CentralService::CentralService(std::map<std::string, Role> actors) : actors_(std::move(actors)) {
    if (actors_.empty() || actors_.size() > 256)
        throw std::invalid_argument("actors");
    for (const auto& a : actors_)
        if (!token(a.first) || (a.second != Role::Viewer && a.second != Role::Operator &&
                                a.second != Role::Administrator))
            throw std::invalid_argument("actor");
}
bool CentralService::allowed(const std::string& actor, Role minimum) const {
    auto it = actors_.find(actor);
    return it != actors_.end() && static_cast<int>(it->second) >= static_cast<int>(minimum);
}
void CentralService::record(const std::string& a, const std::string& action,
                            const std::string& id) {
    if (audit_.size() == 4096)
        audit_.pop_front();
    audit_.push_back(a + " " + action + " " + id);
}
bool CentralService::setProfile(const std::string& actor, DeviceProfile p) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!allowed(actor, Role::Administrator) || !validProfile(p) ||
        (!profiles_.count(p.id) && profiles_.size() >= 256))
        return false;
    p.address = *canonicalAddress(p.address);
    auto it = profiles_.find(p.id);
    if (active_.count(p.id))
        return false;
    if (it != profiles_.end() && (it->second.address != p.address || !p.enabled)) {
        if (active_.count(p.id))
            return false;
        samples_.erase(p.id);
    }
    const auto id = p.id;
    profiles_[id] = std::move(p);
    record(actor, "PROFILE", id);
    return true;
}
bool CentralService::addLink(const std::string& actor, Link link) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!allowed(actor, Role::Administrator) || link.a == link.b || !profiles_.count(link.a) ||
        !profiles_.count(link.b) || !token(link.portA) || !token(link.portB) ||
        links_.size() >= 1024 || link.evidence == Evidence::Verified ||
        (link.evidence != Evidence::Declared && link.evidence != Evidence::Imported))
        return false;
    if (std::tie(link.b, link.portB) < std::tie(link.a, link.portA)) {
        std::swap(link.a, link.b);
        std::swap(link.portA, link.portB);
    }
    for (const auto& l : links_)
        if (std::tie(l.a, l.b, l.portA, l.portB) ==
            std::tie(link.a, link.b, link.portA, link.portB))
            return false;
    record(actor, "LINK", link.a);
    links_.push_back(std::move(link));
    return true;
}
bool CentralService::ingest(const std::string& actor, const std::string& id, HealthSample s) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto p = profiles_.find(id);
    if (!allowed(actor, Role::Operator) || p == profiles_.end() || !p->second.enabled ||
        !s.timestamp || !validPercent(s.memoryPercent))
        return false;
    const auto r = diagnose(s.path, p->second.rules);
    if (!r.valid)
        return false;
    auto& q = samples_[id];
    if (!q.empty() && s.timestamp <= q.back().timestamp)
        return false;
    if (q.size() == 256)
        q.pop_front();
    q.push_back(s);
    if (!active_.count(id))
        for (const auto& f : r.findings)
            if (disruptive(f.code)) {
                active_.emplace(
                    id, IncidentRecord{id, f.code, Incident{}, s.timestamp, 0, s.timestamp});
                record(actor, "DETECTED", id);
                break;
            }
    return true;
}
bool CentralService::transition(const std::string& actor, const std::string& id, IncidentState next,
                                std::uint64_t now) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = active_.find(id);
    if (!allowed(actor, Role::Operator) || it == active_.end() || now < it->second.updated)
        return false;
    bool ok = false;
    auto& rec = it->second;
    if (next == IncidentState::Acknowledged)
        ok = rec.incident.acknowledge();
    else if (next == IncidentState::Investigating)
        ok = rec.incident.investigate();
    else if (next == IncidentState::Resolved) {
        auto q = samples_.find(id);
        const bool fresh =
            q != samples_.end() && !q->second.empty() && q->second.back().timestamp > rec.opened &&
            q->second.back().timestamp <= now && now - q->second.back().timestamp <= 120 &&
            recovery(q->second.back(), profiles_.at(id).rules, rec.code);
        ok = rec.incident.resolve(fresh);
        if (ok) {
            rec.resolved = now;
            rec.updated = now;
            if (resolved_.size() == 4096)
                resolved_.pop_front();
            resolved_.push_back(rec);
            active_.erase(it);
        }
    }
    if (ok) {
        if (next != IncidentState::Resolved)
            rec.updated = now;
        record(actor, "TRANSITION", id);
    }
    return ok;
}
std::optional<Report> CentralService::report(const std::string& actor) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!allowed(actor, Role::Viewer))
        return std::nullopt;
    Report r;
    r.devices = profiles_.size();
    r.links = links_.size();
    r.openIncidents = active_.size();
    r.resolvedIncidents = resolved_.size();
    double loss = 0, rtt = 0, resolution = 0;
    std::size_t nloss = 0, nrtt = 0;
    for (const auto& item : samples_)
        for (const auto& s : item.second) {
            ++r.samples;
            if (!s.path.maintenance && !s.path.monitoringError) {
                if (s.path.lossPercent) {
                    loss += *s.path.lossPercent;
                    ++nloss;
                }
                if (s.path.latencyMs) {
                    rtt += *s.path.latencyMs;
                    ++nrtt;
                }
            }
        }
    for (const auto& item : resolved_)
        resolution += static_cast<double>(item.resolved - item.opened);
    if (nloss)
        r.meanLoss = loss / static_cast<double>(nloss);
    if (nrtt)
        r.meanRtt = rtt / static_cast<double>(nrtt);
    if (r.resolvedIncidents)
        r.meanResolutionSeconds = resolution / static_cast<double>(r.resolvedIncidents);
    return r;
}
std::optional<std::vector<DeviceProfile>> CentralService::profiles(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Viewer))
        return std::nullopt;
    std::vector<DeviceProfile> out;
    for (const auto& p : profiles_)
        out.push_back(p.second);
    return out;
}
std::optional<std::vector<IncidentRecord>> CentralService::incidents(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Viewer))
        return std::nullopt;
    std::vector<IncidentRecord> out(resolved_.begin(), resolved_.end());
    for (const auto& p : active_)
        out.push_back(p.second);
    return out;
}
std::optional<std::vector<std::string>> CentralService::audit(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Administrator))
        return std::nullopt;
    return std::vector<std::string>(audit_.begin(), audit_.end());
}
std::optional<std::vector<Link>> CentralService::links(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Viewer))
        return std::nullopt;
    return links_;
}
std::optional<std::map<std::string, HealthSample>>
CentralService::latest(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Viewer))
        return std::nullopt;
    std::map<std::string, HealthSample> out;
    for (const auto& item : samples_)
        if (!item.second.empty())
            out.emplace(item.first, item.second.back());
    return out;
}
std::optional<ServiceSnapshot> CentralService::snapshot(const std::string& a) const {
    std::lock_guard<std::mutex> l(mutex_);
    if (!allowed(a, Role::Administrator))
        return std::nullopt;
    ServiceSnapshot s;
    for (const auto& p : profiles_)
        s.profiles.push_back(p.second);
    s.history = samples_;
    s.incidents.assign(resolved_.begin(), resolved_.end());
    for (const auto& i : active_)
        s.incidents.push_back(i.second);
    s.links = links_;
    s.audit.assign(audit_.begin(), audit_.end());
    return s;
}
bool CentralService::restore(const std::string& actor, const ServiceSnapshot& snap) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!allowed(actor, Role::Administrator) || !profiles_.empty() || !samples_.empty() ||
        !active_.empty() || !resolved_.empty() || !links_.empty() || !audit_.empty() ||
        snap.profiles.size() > 256 || snap.history.size() > 256 || snap.incidents.size() > 4352 ||
        snap.links.size() > 1024 || snap.audit.size() > 4096)
        return false;
    CentralService staged({{"admin", Role::Administrator}});
    for (const auto& p : snap.profiles) {
        if (staged.profiles_.count(p.id) || !staged.setProfile("admin", p))
            return false;
    }
    for (const auto& link : snap.links)
        if (!staged.addLink("admin", link))
            return false;
    for (const auto& entry : snap.history) {
        auto p = staged.profiles_.find(entry.first);
        if (p == staged.profiles_.end() || entry.second.size() > 256 ||
            (!p->second.enabled && !entry.second.empty()))
            return false;
        std::uint64_t previous = 0;
        for (const auto& sample : entry.second) {
            if (sample.timestamp <= previous || !validPercent(sample.memoryPercent) ||
                !diagnose(sample.path, p->second.rules).valid)
                return false;
            previous = sample.timestamp;
        }
        staged.samples_.emplace(entry.first, entry.second);
    }
    std::set<std::tuple<std::string, std::string, std::uint64_t>> incidentKeys;
    for (const auto& i : snap.incidents) {
        auto p = staged.profiles_.find(i.device);
        const auto state = i.incident.state();
        if (p == staged.profiles_.end() || !disruptive(i.code) || !i.opened ||
            i.updated < i.opened || !incidentKeys.emplace(i.device, i.code, i.opened).second)
            return false;
        if (state == IncidentState::Resolved) {
            if (i.resolved != i.updated || staged.resolved_.size() >= 4096)
                return false;
            staged.resolved_.push_back(i);
        } else {
            if (!p->second.enabled || i.resolved || staged.active_.count(i.device) ||
                (state != IncidentState::Detected && state != IncidentState::Acknowledged &&
                 state != IncidentState::Investigating))
                return false;
            staged.active_.emplace(i.device, i);
        }
    }
    for (const auto& a : snap.audit)
        if (a.empty() || a.size() > 256 ||
            std::any_of(a.begin(), a.end(), [](unsigned char c) { return c < 32 || c == 127; }))
            return false;
    staged.audit_.assign(snap.audit.begin(), snap.audit.end());
    profiles_.swap(staged.profiles_);
    samples_.swap(staged.samples_);
    active_.swap(staged.active_);
    resolved_.swap(staged.resolved_);
    links_.swap(staged.links_);
    audit_.swap(staged.audit_);
    return true;
}

} // namespace eyehorus
