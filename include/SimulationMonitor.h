#pragma once

#include "NetworkMonitor.h"

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

// Bo kiem tra gia lap tra ket qua co dinh cho unit test va che do --smoke.
class SimulationMonitor : public NetworkMonitor {
private:
    mutable std::mutex mutex_;
    std::map<std::string, ProbeResult> ipRules_;
    std::map<std::pair<std::string, std::uint16_t>, ProbeResult> targetRules_;
    std::map<std::string, std::vector<ProbeResult>> queuedResponses_;
    int simulatedDelayMs_ = 0;

public:
    SimulationMonitor() = default;

    void setResponseForIp(const std::string& ipAddress, const ProbeResult& result);
    void setResponseForTarget(const std::string& ipAddress, std::uint16_t port,
                              const ProbeResult& result);
    void enqueueResponse(const std::string& ipAddress, const ProbeResult& result);
    void setSimulatedDelayMs(int delayMs);
    void clearRules();

    ProbeResult check(const Target& target) override;
    std::string name() const override;
};
