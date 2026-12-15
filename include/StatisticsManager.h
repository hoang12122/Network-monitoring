#pragma once

#include "NetworkDevice.h"
#include "ProbeResult.h"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

// Tong hop so lieu online/offline, ty le phan hoi va do tre RTT.
class NetworkStats {
private:
    std::size_t totalDevices_ = 0;
    std::size_t onlineCount_ = 0;
    std::size_t offlineCount_ = 0;
    std::size_t totalProbes_ = 0;
    std::size_t respondingProbes_ = 0;
    double responseRatePercent_ = 0.0;
    double meanRttMs_ = -1.0;
    double minRttMs_ = -1.0;
    double maxRttMs_ = -1.0;

public:
    NetworkStats() = default;

    NetworkStats(std::size_t totalDevices, std::size_t onlineCount, std::size_t offlineCount,
                 std::size_t totalProbes, std::size_t respondingProbes, double responseRatePercent,
                 double meanRttMs, double minRttMs, double maxRttMs)
        : totalDevices_(totalDevices), onlineCount_(onlineCount), offlineCount_(offlineCount),
          totalProbes_(totalProbes), respondingProbes_(respondingProbes),
          responseRatePercent_(responseRatePercent), meanRttMs_(meanRttMs), minRttMs_(minRttMs),
          maxRttMs_(maxRttMs) {}

    std::size_t getTotalDevices() const {
        return totalDevices_;
    }

    std::size_t getOnlineCount() const {
        return onlineCount_;
    }

    std::size_t getOfflineCount() const {
        return offlineCount_;
    }

    std::size_t getTotalProbes() const {
        return totalProbes_;
    }

    std::size_t getRespondingProbes() const {
        return respondingProbes_;
    }

    double getResponseRatePercent() const {
        return responseRatePercent_;
    }

    double getMeanRttMs() const {
        return meanRttMs_;
    }

    double getMinRttMs() const {
        return minRttMs_;
    }

    double getMaxRttMs() const {
        return maxRttMs_;
    }

    bool hasMeanRtt() const {
        return meanRttMs_ >= 0.0;
    }
};

// Tinh cac chi so thong ke tu danh sach thiet bi va ket qua moi nhat.
class StatisticsManager {
public:
    StatisticsManager() = default;

    NetworkStats compute(const std::vector<NetworkDevice>& devices,
                         const std::map<std::string, ProbeResult>& latestResults) const;

    double computeMeanRtt(const std::vector<ProbeResult>& results) const;
    double computeResponseRate(const std::vector<ProbeResult>& results) const;
};
