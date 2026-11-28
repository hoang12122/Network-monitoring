#pragma once

#include "NetworkMonitor.h"

#include <string>

class PingMonitor : public NetworkMonitor {
private:
    int defaultTimeoutMs_;

public:
    explicit PingMonitor(int defaultTimeoutMs = 1000);

    ProbeResult check(const Target& target) override;
    std::string name() const override;

    int getDefaultTimeoutMs() const;
    static std::string detectLocalSubnetPrefix();
};
