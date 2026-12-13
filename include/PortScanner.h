#pragma once

#include "NetworkMonitor.h"
#include "ProbeResult.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Quet nhieu cong TCP tren cung mot IP voi so luong gioi han.
class PortScanner {
private:
    NetworkMonitor& monitor_;
    std::size_t maxConcurrency_;
    int timeoutMs_;
    std::atomic<bool> cancelled_{false};

public:
    explicit PortScanner(NetworkMonitor& monitor, std::size_t maxConcurrency = 16,
                         int timeoutMs = 1000);

    std::vector<ProbeResult> scanPorts(const std::string& ipAddress,
                                       const std::vector<std::uint16_t>& ports);

    void cancel();
    void resetCancel();
    bool isCancelled() const;
};
