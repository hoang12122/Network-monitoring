#pragma once

#include "ProbeResult.h"
#include "Target.h"

#include <string>

// Lop co so truu tuong cho cac bo kiem tra Ping, TCP va gia lap.
class NetworkMonitor {
protected:
    NetworkMonitor() = default;

public:
    virtual ~NetworkMonitor() = default;
    NetworkMonitor(const NetworkMonitor&) = delete;
    NetworkMonitor& operator=(const NetworkMonitor&) = delete;
    NetworkMonitor(NetworkMonitor&&) = delete;
    NetworkMonitor& operator=(NetworkMonitor&&) = delete;

    virtual ProbeResult check(const Target& target) = 0;
    virtual std::string name() const = 0;
};
