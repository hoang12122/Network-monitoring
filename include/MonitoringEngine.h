#pragma once

#include "ProbeResult.h"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace nethealth {

enum class Health { Online, Degraded, Unreachable, MonitoringError, Unknown, Disabled };

// A bounded observation window. ICMP loss excludes local errors and TCP results.
class DeviceHealth {
    friend class HealthEvaluator;

private:
    Health status_ = Health::Unknown;
    std::size_t validChecks_ = 0;
    std::size_t lostChecks_ = 0;
    std::size_t errors_ = 0;
    std::size_t failures_ = 0;
    double currentRtt_ = -1.0;
    double meanRtt_ = -1.0;
    double minRtt_ = -1.0;
    double maxRtt_ = -1.0;
    double p95Rtt_ = -1.0;
    double jitter_ = -1.0;
    std::string lastSeen_;
    std::string lastCheck_;
    std::map<std::uint16_t, ProbeResult> services_;

public:
    Health status() const;
    std::size_t validChecks() const;
    std::size_t lostChecks() const;
    std::size_t errors() const;
    std::size_t failures() const;
    double lossPercent() const;
    double currentRtt() const;
    double meanRtt() const;
    double minRtt() const;
    double maxRtt() const;
    double p95Rtt() const;
    double jitter() const;
    const std::string& lastSeen() const;
    const std::string& lastCheck() const;
    const std::map<std::uint16_t, ProbeResult>& services() const;
};

class HealthEvaluator {
public:
    // History is oldest-first; each ICMP observation starts a device cycle.
    // Only TCP observations after that ICMP sample belong to its cycle.
    static DeviceHealth evaluate(const std::string& ip, bool enabled,
                                 const std::vector<std::uint16_t>& ports,
                                 const std::vector<ProbeResult>& history,
                                 std::size_t window = 20, std::size_t threshold = 3,
                                 double highRttMs = 200.0);
    // Preserve the legacy host alert API without treating TCP refusal or local
    // socket errors as host-down evidence. Missing service samples are unknown.
    static ProbeResult hostAlertSample(const ProbeResult& ping,
                                       const std::vector<std::uint16_t>& ports,
                                       const std::vector<ProbeResult>& services);
};

const char* healthName(Health status);

// Runs only explicitly configured work. The callback must be bounded and must
// not call start/stop on this same scheduler. No overlap between callbacks.
class MonitoringScheduler {
private:
    mutable std::mutex mutex_;
    std::mutex lifecycleMutex_;
    std::condition_variable wake_;
    std::thread worker_;
    bool running_ = false;
    std::chrono::milliseconds interval_{5000};
    std::string lastError_;
    std::size_t ticks_ = 0;
    std::size_t missedTicks_ = 0;

public:
    MonitoringScheduler() = default;
    ~MonitoringScheduler();
    MonitoringScheduler(const MonitoringScheduler&) = delete;
    MonitoringScheduler& operator=(const MonitoringScheduler&) = delete;
    void start(std::chrono::milliseconds interval, std::function<void()> tick);
    void stop();
    bool running() const;
    std::size_t ticks() const;
    std::size_t missedTicks() const;
    std::string lastError() const;
};

} // namespace nethealth
