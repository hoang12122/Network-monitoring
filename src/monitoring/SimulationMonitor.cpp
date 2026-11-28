#include "SimulationMonitor.h"

#include "Types.h"

void SimulationMonitor::setResponseForIp(const std::string& ipAddress, const ProbeResult& result) {
    // TODO(TV3): Lock mutex_ and store simulated response rule for ipAddress.
    static_cast<void>(ipAddress);
    static_cast<void>(result);
}

void SimulationMonitor::setResponseForTarget(const std::string& ipAddress, std::uint16_t port,
                                             const ProbeResult& result) {
    // TODO(TV3): Lock mutex_ and store simulated response rule for (ipAddress, port).
    static_cast<void>(ipAddress);
    static_cast<void>(port);
    static_cast<void>(result);
}

void SimulationMonitor::enqueueResponse(const std::string& ipAddress, const ProbeResult& result) {
    // TODO(TV3): Lock mutex_ and push result to queuedResponses_[ipAddress].
    static_cast<void>(ipAddress);
    static_cast<void>(result);
}

void SimulationMonitor::setSimulatedDelayMs(int delayMs) {
    // TODO(TV3): Apply simulatedDelayMs_ sleep inside check() when > 0.
    std::lock_guard<std::mutex> lock(mutex_);
    simulatedDelayMs_ = delayMs > 0 ? delayMs : 0;
}

void SimulationMonitor::clearRules() {
    std::lock_guard<std::mutex> lock(mutex_);
    ipRules_.clear();
    targetRules_.clear();
    queuedResponses_.clear();
    simulatedDelayMs_ = 0;
}

ProbeResult SimulationMonitor::check(const Target& target) {
    // TODO(TV3): Return queued, target-specific, or IP-specific response; default to NoReply.
    return ProbeResult(target.getIpAddress(), target.getPort(), target.getProtocol(),
                       ProbeStatus::NoReply, -1.0, currentIsoTimestamp(), "Not implemented yet");
}

std::string SimulationMonitor::name() const {
    return "SimulationMonitor";
}
