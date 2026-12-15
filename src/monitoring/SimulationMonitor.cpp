#include "SimulationMonitor.h"

#include "Types.h"

#include <chrono>
#include <thread>

// Bo kiem tra gia lap cho unit test va --smoke (khong gui goi tin that).
// Thu tu uu tien: 1) hang doi theo IP, 2) quy tac (IP, cong), 3) quy tac theo IP, 4) NoReply.

void SimulationMonitor::setResponseForIp(const std::string& ipAddress, const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    ipRules_[ipAddress] = result;
}

void SimulationMonitor::setResponseForTarget(const std::string& ipAddress, std::uint16_t port,
                                             const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    targetRules_[{ipAddress, port}] = result;
}

void SimulationMonitor::enqueueResponse(const std::string& ipAddress, const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    queuedResponses_[ipAddress].push_back(result);
}

void SimulationMonitor::setSimulatedDelayMs(int delayMs) {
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
    ProbeResult matched(target.getIpAddress(), target.getPort(), target.getProtocol(),
                        ProbeStatus::NoReply, -1.0, "",
                        "No simulation rule configured for this target");
    int delayMs = 0;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        delayMs = simulatedDelayMs_;

        const auto queuedIt = queuedResponses_.find(target.getIpAddress());
        if (queuedIt != queuedResponses_.end() && !queuedIt->second.empty()) {
            matched = queuedIt->second.front();
            queuedIt->second.erase(queuedIt->second.begin());
        } else {
            const auto targetIt = targetRules_.find({target.getIpAddress(), target.getPort()});
            if (targetIt != targetRules_.end()) {
                matched = targetIt->second;
            } else {
                const auto ipIt = ipRules_.find(target.getIpAddress());
                if (ipIt != ipRules_.end()) {
                    matched = ipIt->second;
                }
            }
        }
    }

    if (delayMs > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
    }

    // Dong bo lai IP, cong, giao thuc va moc thoi gian theo target dang hoi.
    matched.setIpAddress(target.getIpAddress());
    matched.setPort(target.getPort());
    matched.setProtocol(target.getProtocol());
    matched.setTimestamp(currentIsoTimestamp());
    return matched;
}

std::string SimulationMonitor::name() const {
    return "SimulationMonitor";
}
