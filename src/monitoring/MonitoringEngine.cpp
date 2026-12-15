#include "MonitoringEngine.h"

#include <algorithm>
#include <cmath>
#include <exception>
#include <numeric>
#include <stdexcept>
#include <utility>

namespace nethealth {
namespace {

bool noReply(ProbeStatus status) {
    return status == ProbeStatus::NoReply || status == ProbeStatus::Timeout;
}

bool validRtt(const ProbeResult& p) {
    return p.isResponding() && std::isfinite(p.getRttMs()) && p.getRttMs() >= 0.0;
}

bool tcpEvidence(const ProbeResult& p) {
    return p.getStatus() == ProbeStatus::Responding || p.getStatus() == ProbeStatus::Refused;
}

class Cycle {
public:
    explicit Cycle(const ProbeResult& ping) : ping_(ping) {}
    const ProbeResult& ping() const {
        return ping_;
    }
    const std::map<std::uint16_t, ProbeResult>& services() const {
        return services_;
    }
    void add(const ProbeResult& p) {
        services_.insert_or_assign(p.getPort(), p);
    }

private:
    ProbeResult ping_;
    std::map<std::uint16_t, ProbeResult> services_;
};

Health classify(const ProbeResult& ping, const std::vector<std::uint16_t>& ports,
                const std::map<std::uint16_t, ProbeResult>& services, double highRttMs) {
    bool reachable = ping.isResponding();
    bool missing = false;
    bool serviceBad = false;
    bool serviceError = false;
    bool allNoReply = noReply(ping.getStatus());
    for (const auto port : ports) {
        const auto it = services.find(port);
        if (it == services.end()) {
            missing = true;
            allNoReply = false;
            continue;
        }
        const auto& sample = it->second;
        reachable = reachable || tcpEvidence(sample);
        serviceBad = serviceBad || !sample.isResponding();
        serviceError = serviceError || sample.getStatus() == ProbeStatus::Error;
        allNoReply = allNoReply && noReply(sample.getStatus());
    }
    if (reachable) {
        if (!ping.isResponding() || serviceBad || missing ||
            (validRtt(ping) && ping.getRttMs() > highRttMs)) {
            return Health::Degraded;
        }
        return Health::Online;
    }
    if (ping.getStatus() == ProbeStatus::Error || serviceError ||
        ping.getStatus() == ProbeStatus::Refused) {
        return Health::MonitoringError;
    }
    return allNoReply ? Health::Unreachable : Health::Unknown;
}

} // namespace

Health DeviceHealth::status() const {

    return status_;

}
std::size_t DeviceHealth::validChecks() const {
    return validChecks_;
}
std::size_t DeviceHealth::lostChecks() const {
    return lostChecks_;
}
std::size_t DeviceHealth::errors() const {
    return errors_;
}
std::size_t DeviceHealth::failures() const {
    return failures_;
}
double DeviceHealth::lossPercent() const {
    return validChecks_ == 0 ? -1.0 : 100.0 * static_cast<double>(lostChecks_) /
                                         static_cast<double>(validChecks_);
}
double DeviceHealth::currentRtt() const {
    return currentRtt_;
}
double DeviceHealth::meanRtt() const {
    return meanRtt_;
}
double DeviceHealth::minRtt() const {
    return minRtt_;
}
double DeviceHealth::maxRtt() const {
    return maxRtt_;
}
double DeviceHealth::p95Rtt() const {
    return p95Rtt_;
}
double DeviceHealth::jitter() const {
    return jitter_;
}
const std::string& DeviceHealth::lastSeen() const {
    return lastSeen_;
}
const std::string& DeviceHealth::lastCheck() const {
    return lastCheck_;
}
const std::map<std::uint16_t, ProbeResult>& DeviceHealth::services() const {
    return services_;
}

DeviceHealth HealthEvaluator::evaluate(const std::string& ip, bool enabled,
                                       const std::vector<std::uint16_t>& ports,
                                       const std::vector<ProbeResult>& history, std::size_t window,
                                       std::size_t threshold, double highRttMs) {
    DeviceHealth result;
    if (!enabled) {
        result.status_ = Health::Disabled;
        return result;
    }
    std::vector<Cycle> cycles;
    for (const auto& p : history) {
        if (p.getIpAddress() != ip) {
            continue;
        }
        if (p.getProtocol() == Protocol::Icmp) {
            cycles.emplace_back(p);
        } else if (p.getProtocol() == Protocol::Tcp && !cycles.empty() &&
                   std::find(ports.begin(), ports.end(), p.getPort()) != ports.end()) {
            cycles.back().add(p);
        }
        if (p.isResponding() || (p.getProtocol() == Protocol::Tcp && tcpEvidence(p))) {
            result.lastSeen_ = p.getTimestamp();
        }
    }
    if (cycles.empty()) {
        return result;
    }
    const Cycle& last = cycles.back();
    result.lastCheck_ = last.ping().getTimestamp();
    result.services_ = last.services();
    result.currentRtt_ = validRtt(last.ping()) ? last.ping().getRttMs() : -1.0;
    result.status_ = classify(last.ping(), ports, last.services(), highRttMs);
    for (auto it = cycles.rbegin(); it != cycles.rend(); ++it) {
        if (classify(it->ping(), ports, it->services(), highRttMs) != Health::Unreachable) {
            break;
        }
        ++result.failures_;
    }
    if (result.status_ == Health::Unreachable &&
        result.failures_ < std::max<std::size_t>(1, threshold)) {
        result.status_ = Health::Unknown;
    }
    std::vector<double> samples;
    std::optional<double> previous;
    double variation = 0.0;
    std::size_t pairs = 0;
    const auto count = std::min(cycles.size(), std::max<std::size_t>(1, window));
    for (std::size_t i = cycles.size() - count; i < cycles.size(); ++i) {
        const auto& ping = cycles[i].ping();
        if (ping.isResponding() || noReply(ping.getStatus())) {
            ++result.validChecks_;
            if (noReply(ping.getStatus())) {
                ++result.lostChecks_;
            }
        } else {
            ++result.errors_;
        }
        if (validRtt(ping)) {
            const double value = ping.getRttMs();
            samples.push_back(value);
            if (previous) {
                variation += std::abs(value - *previous);
                ++pairs;
            }
            previous = value;
        } else {
            previous.reset();
        }
    }
    if (!samples.empty()) {
        std::sort(samples.begin(), samples.end());
        result.minRtt_ = samples.front();
        result.maxRtt_ = samples.back();
        result.meanRtt_ = std::accumulate(samples.begin(), samples.end(), 0.0) /
                          static_cast<double>(samples.size());
        const auto rank =
            static_cast<std::size_t>(std::ceil(0.95 * static_cast<double>(samples.size())));
        result.p95Rtt_ = samples[rank - 1];
    }
    if (pairs != 0) {
        result.jitter_ = variation / static_cast<double>(pairs);
    }
    return result;
}

ProbeResult HealthEvaluator::hostAlertSample(const ProbeResult& ping,
                                             const std::vector<std::uint16_t>& ports,
                                             const std::vector<ProbeResult>& services) {
    if (ping.isResponding()) {
        return ping;
    }
    std::map<std::uint16_t, ProbeResult> current;
    for (const auto& sample : services) {
        if (sample.getIpAddress() == ping.getIpAddress() && sample.getProtocol() == Protocol::Tcp &&
            std::find(ports.begin(), ports.end(), sample.getPort()) != ports.end()) {
            current.insert_or_assign(sample.getPort(), sample);
        }
    }
    for (const auto& entry : current) {
        if (tcpEvidence(entry.second)) {
            return ProbeResult(ping.getIpAddress(), entry.first, Protocol::Tcp,
                               ProbeStatus::Responding, -1.0, entry.second.getTimestamp(),
                               "TCP reachability observed; ICMP not responding");
        }
    }
    if (classify(ping, ports, current, 200.0) == Health::Unreachable) {
        return ping;
    }
    return ProbeResult(ping.getIpAddress(), 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                       ping.getTimestamp(), "Incomplete or failed monitoring cycle");
}

const char* healthName(Health status) {
    switch (status) {
        case Health::Online:
            return "ONLINE";
        case Health::Degraded:
            return "DEGRADED";
        case Health::Unreachable:
            return "UNREACHABLE";
        case Health::MonitoringError:
            return "PROBE ERROR";
        case Health::Unknown:
            return "UNKNOWN";
        case Health::Disabled:
            return "DISABLED";
    }
    return "UNKNOWN";
}

MonitoringScheduler::~MonitoringScheduler() {

    stop();

}

void MonitoringScheduler::start(std::chrono::milliseconds interval, std::function<void()> tick) {
    if (!tick || interval.count() <= 0 || interval > std::chrono::hours(24)) {
        throw std::invalid_argument("Scheduler requires a callback and an interval in (0, 24h]");
    }
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    std::lock_guard<std::mutex> lock(mutex_);
    if (worker_.joinable()) {
        throw std::logic_error("Stop scheduler before restarting");
    }
    interval_ = interval;
    lastError_.clear();
    ticks_ = 0;
    missedTicks_ = 0;
    running_ = true;
    try {
        worker_ = std::thread([this, tick = std::move(tick)]() {
            std::unique_lock<std::mutex> guard(mutex_);
            auto deadline = std::chrono::steady_clock::now();
            while (running_) {
                deadline += interval_;
                guard.unlock();
                std::string error;
                try {
                    tick();
                } catch (const std::exception& ex) {
                    error = ex.what();
                } catch (...) {
                    error = "Unknown scheduler callback error";
                }
                guard.lock();
                ++ticks_;
                lastError_ = std::move(error);
                // Keep a monotonic fixed-rate cadence. Skip expired slots rather than
                // launch overlapping callbacks or a burst of catch-up work.
                const auto now = std::chrono::steady_clock::now();
                if (deadline <= now) {
                    const auto skipped = (now - deadline) / interval_ + 1;
                    missedTicks_ += static_cast<std::size_t>(skipped);
                    deadline += interval_ * skipped;
                }
                wake_.wait_until(guard, deadline, [this]() { return !running_; });
            }
        });
    } catch (...) {
        running_ = false;
        throw;
    }
}

void MonitoringScheduler::stop() {
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        running_ = false;
    }
    wake_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

bool MonitoringScheduler::running() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return running_;
}
std::size_t MonitoringScheduler::ticks() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ticks_;
}
std::size_t MonitoringScheduler::missedTicks() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return missedTicks_;
}
std::string MonitoringScheduler::lastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

} // namespace nethealth
