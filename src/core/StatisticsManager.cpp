#include "StatisticsManager.h"

#include <algorithm>

NetworkStats
StatisticsManager::compute(const std::vector<NetworkDevice>& devices,
                           const std::map<std::string, ProbeResult>& latestResults) const {
    std::vector<ProbeResult> results;
    std::size_t online = 0;
    for (const NetworkDevice& device : devices) {
        auto it = latestResults.find(device.getIpv4());
        if (it == latestResults.end()) {
            continue;
        }
        results.push_back(it->second);
        if (it->second.getStatus() == ProbeStatus::Responding) {
            online++;
        }
    }

    double minRtt = -1.0;
    double maxRtt = -1.0;
    for (const ProbeResult& result : results) {
        double rtt = result.getRttMs();
        if (result.getStatus() != ProbeStatus::Responding || rtt < 0) {
            continue;
        }
        if (minRtt < 0 || rtt < minRtt) {
            minRtt = rtt;
        }
        if (rtt > maxRtt) {
            maxRtt = rtt;
        }
    }

    return NetworkStats(devices.size(), online, devices.size() - online, results.size(), online,
                        computeResponseRate(results), computeMeanRtt(results), minRtt, maxRtt);
}

double StatisticsManager::computeMeanRtt(const std::vector<ProbeResult>& results) const {
    double total = 0.0;
    int count = 0;
    for (const ProbeResult& result : results) {
        if (result.getStatus() == ProbeStatus::Responding && result.getRttMs() >= 0) {
            total += result.getRttMs();
            count++;
        }
    }
    if (count == 0) {
        return -1.0;
    }
    return total / count;
}

double StatisticsManager::computeResponseRate(const std::vector<ProbeResult>& results) const {
    if (results.empty()) {
        return 0.0;
    }
    auto responding = std::count_if(results.begin(), results.end(), [](const ProbeResult& r) {
        return r.getStatus() == ProbeStatus::Responding;
    });
    return 100.0 * static_cast<double>(responding) / static_cast<double>(results.size());
}
