#pragma once

#include "NetworkMonitor.h"

#include <string>

class TcpPortMonitor : public NetworkMonitor {
private:
    int defaultTimeoutMs_;

public:
    explicit TcpPortMonitor(int defaultTimeoutMs = 1000);

    ProbeResult check(const Target& target) override;
    std::string name() const override;

    int getDefaultTimeoutMs() const;
};
