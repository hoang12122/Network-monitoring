#pragma once

#include "NetworkMonitor.h"
#include "ProbeResult.h"

#include <atomic>
#include <cstddef>
#include <string>
#include <vector>

// Quet nhieu dia chi IP trong dai /24 bang nhieu luong song song.
class LANScanner {
private:
    NetworkMonitor& monitor_;
    std::size_t maxConcurrency_;
    int timeoutMs_;
    std::atomic<bool> cancelled_{false};

public:
    explicit LANScanner(NetworkMonitor& monitor, std::size_t maxConcurrency = 32,
                        int timeoutMs = 500);

    std::vector<ProbeResult> scanSubnet(const std::string& subnetPrefix, int startHost = 1,
                                        int endHost = 254);

    std::vector<ProbeResult> scanHosts(const std::vector<std::string>& ipAddresses);

    void cancel();
    void resetCancel();
    bool isCancelled() const;
};
