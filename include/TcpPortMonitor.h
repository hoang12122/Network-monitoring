#pragma once

#include "NetworkMonitor.h"

#include <string>

// Kiem tra cong TCP bang socket non-blocking co gioi han thoi gian cho.
class TcpPortMonitor : public NetworkMonitor {
private:
    int defaultTimeoutMs_;

public:
    explicit TcpPortMonitor(int defaultTimeoutMs = 1000);

    ProbeResult check(const Target& target) override;
    std::string name() const override;

    int getDefaultTimeoutMs() const;
};
