#include "StatisticsManager.h"

NetworkStats
StatisticsManager::compute(const std::vector<NetworkDevice>& devices,
                           const std::map<std::string, ProbeResult>& latestResults) const {
    // TODO(TV5): Compute total/online/offline counts, response rate, and mean/min/max RTT.
    static_cast<void>(devices);
    static_cast<void>(latestResults);
    return NetworkStats{};
}

double StatisticsManager::computeMeanRtt(const std::vector<ProbeResult>& results) const {
    // TODO(TV5): Compute average RTT over responding samples with rttMs >= 0.0; -1.0 if none.
    static_cast<void>(results);
    return -1.0;
}

double StatisticsManager::computeResponseRate(const std::vector<ProbeResult>& results) const {
    // TODO(TV5): Compute percentage (0.0-100.0) of responding probes; 0.0 if empty.
    static_cast<void>(results);
    return 0.0;
}
