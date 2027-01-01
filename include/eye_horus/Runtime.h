#pragma once
#include "MonitoringEngine.h"
#include "eye_horus/Platform.h"
#include <ostream>
namespace eyehorus {
// A batch from the existing probe engine or an explicitly selected fixture.
// History is oldest-first; a source owns the validity and time window.
class ProbeBatch {
public:
    std::vector<ProbeResult> history;
    std::vector<std::uint16_t> ports;
    std::optional<SnmpValues> snmp;
    std::optional<double> utilization;
};
HealthSample normalizeBatch(const DeviceProfile& profile, const ProbeBatch& batch,
                            std::uint64_t timestamp);
class CycleResult {
public:
    std::size_t scheduled = 0;
    std::uint64_t completed = 0, failed = 0, missed = 0;
};
// Fixed, validated configuration for one session. One owner calls cycle/wifi;
// source callbacks may run concurrently and must be bounded by the source.
// No listeners, credential handling, or implicit network discovery.
class Runtime {
public:
    using Source = std::function<ProbeBatch(const DeviceProfile&)>;
    Runtime(std::vector<DeviceProfile> profiles, std::vector<Link> links, std::size_t workers = 4,
            std::size_t capacity = 256);
    explicit Runtime(const ServiceSnapshot& saved, std::size_t workers, std::size_t capacity);
    CycleResult cycle(DeviceScheduler::Clock::time_point now, std::uint64_t utc,
                      const Source& source);
    std::vector<WifiEvent> wifi(const std::vector<WifiSample>& samples, std::uint64_t utc);
    ServiceSnapshot checkpoint() const;
    const CentralService& service() const {
        return service_;
    }
    bool transition(const std::string& actor, const std::string& id, IncidentState state,
                    std::uint64_t utc);
    void report(std::ostream& out, const std::string& actor) const;

private:
    CentralService service_;
    std::vector<DeviceProfile> profiles_;
    std::map<std::string, WifiObservation> wifi_;
    std::uint64_t lastUtc_ = 0;
    WorkerPool pool_;
    DeviceScheduler scheduler_;
};
} // namespace eyehorus
