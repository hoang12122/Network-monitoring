#include "StatisticsManager.h"

#include <algorithm>
#include <cmath>
#include <set>

namespace {

// Chi cac mau co trang thai Responding va RTT hop le moi tinh vao min/max/mean.
bool hasValidRtt(const ProbeResult& result) {
    double rtt = result.getRttMs();
    return result.getStatus() == ProbeStatus::Responding && std::isfinite(rtt) && rtt >= 0;
}

} // namespace

NetworkStats
StatisticsManager::compute(const std::vector<NetworkDevice>& devices,
                           const std::map<std::string, ProbeResult>& latestResults) const {
    std::set<std::string> seenIps;
    std::vector<ProbeResult> results;
    std::size_t online = 0;
    std::size_t offline = 0;
    for (const NetworkDevice& device : devices) {
        if (!seenIps.insert(device.getIpv4()).second) {
            continue; // Bo qua trung IP, chi tinh 1 lan.
        }
        if (!device.isEnabled()) {
            continue; // Thiet bi dang tat chi tinh vao tong so.
        }
        auto it = latestResults.find(device.getIpv4());
        if (it == latestResults.end()) {
            continue; // Chua do lan nao thi chua xep vao online/offline.
        }
        results.push_back(it->second);
        if (it->second.getStatus() == ProbeStatus::Responding) {
            online++;
        } else {
            offline++;
        }
    }

    double minRtt = -1.0;
    double maxRtt = -1.0;
    for (const ProbeResult& result : results) {
        if (!hasValidRtt(result)) {
            continue;
        }
        double rtt = result.getRttMs();
        if (minRtt < 0 || rtt < minRtt) {
            minRtt = rtt;
        }
        if (rtt > maxRtt) {
            maxRtt = rtt;
        }
    }

    return NetworkStats(seenIps.size(), online, offline, results.size(), online,
                        computeResponseRate(results), computeMeanRtt(results), minRtt, maxRtt);
}

double StatisticsManager::computeMeanRtt(const std::vector<ProbeResult>& results) const {
    double total = 0.0;
    int count = 0;
    for (const ProbeResult& result : results) {
        if (hasValidRtt(result)) {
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
