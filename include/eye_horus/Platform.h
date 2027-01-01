#pragma once
#include "WifiTelemetry.h"
#include "eye_horus/Diagnostics.h"
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// Bounded executor. Jobs must finish on their own and must not call stop().
class WorkerPool {
public:
    class Stats {
    public:
        std::uint64_t accepted = 0, completed = 0, failed = 0, rejected = 0, cancelled = 0;
    };
    WorkerPool(std::size_t workers, std::size_t capacity);
    ~WorkerPool();
    WorkerPool(const WorkerPool&) = delete;
    WorkerPool& operator=(const WorkerPool&) = delete;
    bool submit(std::string key, std::function<void()> job);
    void stop(bool drain = true);
    void waitIdle(); // owner thread only; callbacks must not wait on this pool
    Stats stats() const;

private:
    void work();
    mutable std::mutex mutex_;
    std::mutex stopMutex_;
    std::condition_variable wake_, idle_;
    std::deque<std::pair<std::string, std::function<void()>>> queue_;
    std::set<std::string> keys_;
    std::vector<std::thread> threads_;
    std::size_t capacity_;
    bool stopping_ = false;
    Stats stats_;
};
// IP literals only, no DNS, zone identifiers, discovery or network calls.
std::optional<std::string> canonicalAddress(const std::string& value);
class DeviceProfile {
public:
    std::string id, address, label;
    bool enabled = true, snmpV3 = false;
    unsigned intervalSeconds = 30, cpuIndex = 0, memoryIndex = 0, interfaceIndex = 0;
    RuleThresholds rules;
};
bool validProfile(const DeviceProfile& p);
// Called by an owner thread; monotonic deadlines; per-device non-overlap in pool.
class DeviceScheduler {
public:
    using Clock = std::chrono::steady_clock;
    explicit DeviceScheduler(WorkerPool& pool) : pool_(pool) {}
    std::size_t tick(Clock::time_point now, const std::vector<DeviceProfile>& profiles,
                     const std::function<void(DeviceProfile)>& poll);
    std::uint64_t missed() const {
        return missed_;
    }

private:
    WorkerPool& pool_;
    std::map<std::string, Clock::time_point> due_;
    std::uint64_t missed_ = 0;
};
class HealthSample {
public:
    std::uint64_t timestamp = 0; // caller-supplied UTC seconds; must increase per device
    Observation path;
    std::optional<double> memoryPercent;
    std::optional<std::uint64_t> uptimeTicks, inOctets, outOctets;
};
// SNMP input is a read-only result from a trusted backend; no credentials.
class SnmpValues {
public:
    bool responding = false;
    std::optional<std::uint64_t> cpu, memoryUsed, memorySize, uptime, inOctets, outOctets;
};
HealthSample mergeSnmp(HealthSample sample, const SnmpValues& values);
class WifiObservation {
public:
    std::string interfaceId, bssid;
    bool connected = false;
    std::optional<int> rssi, noise;
    std::uint64_t timestamp = 0;
};
class WifiEvent {
public:
    std::string kind;
    std::optional<int> snr;
};
WifiObservation fromWifiSample(const WifiSample& sample, std::uint64_t timestamp);
std::optional<WifiEvent> wifiChange(const WifiObservation& previous,
                                    const WifiObservation& current);
// No inferred physical links are marked verified automatically.
enum class Evidence { Declared, Imported, Verified };
class Link {
public:
    std::string a, b, portA, portB;
    Evidence evidence = Evidence::Declared;
};
enum class Role { Viewer, Operator, Administrator };
class IncidentRecord {
public:
    std::string device, code;
    Incident incident;
    std::uint64_t opened = 0, resolved = 0, updated = 0;
};
bool validWifiObservation(const WifiObservation& observation);
class ServiceSnapshot {
public:
    std::vector<DeviceProfile> profiles;
    std::map<std::string, std::deque<HealthSample>> history;
    std::vector<IncidentRecord> incidents;
    std::vector<Link> links;
    std::vector<std::string> audit;
    std::map<std::string, WifiObservation> wifiBaseline;
};
class Report {
public:
    std::size_t devices = 0, samples = 0, openIncidents = 0, resolvedIncidents = 0, links = 0;
    std::optional<double> meanLoss, meanRtt, meanResolutionSeconds;
};
// In-process server boundary. Actor identities are supplied by a TRUSTED local
// caller, never from unauthenticated transport. Not a login/session mechanism.
class CentralService {
public:
    explicit CentralService(std::map<std::string, Role> actors);
    bool setProfile(const std::string& actor, DeviceProfile profile);
    bool addLink(const std::string& actor, Link link);
    bool ingest(const std::string& actor, const std::string& device, HealthSample sample);
    bool transition(const std::string& actor, const std::string& device, IncidentState next,
                    std::uint64_t now);
    std::optional<Report> report(const std::string& actor) const;
    std::optional<std::vector<DeviceProfile>> profiles(const std::string& actor) const;
    std::optional<std::vector<IncidentRecord>> incidents(const std::string& actor) const;
    std::optional<std::vector<std::string>> audit(const std::string& actor) const;
    std::optional<std::vector<Link>> links(const std::string& actor) const;
    std::optional<std::map<std::string, HealthSample>> latest(const std::string& actor) const;
    std::optional<ServiceSnapshot> snapshot(const std::string& actor) const;
    // Restore a trusted local checkpoint only into a fresh service, atomically.
    bool restore(const std::string& actor, const ServiceSnapshot& snapshot);

private:
    bool allowed(const std::string& actor, Role minimum) const;
    void record(const std::string& actor, const std::string& action, const std::string& id);
    mutable std::mutex mutex_;
    const std::map<std::string, Role> actors_;
    std::map<std::string, DeviceProfile> profiles_;
    std::map<std::string, std::deque<HealthSample>> samples_;
    std::map<std::string, IncidentRecord> active_;
    std::deque<IncidentRecord> resolved_;
    std::vector<Link> links_;
    std::deque<std::string> audit_;
};
} // namespace eyehorus
