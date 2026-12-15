#pragma once

#include "AlertRecord.h"
#include "NetworkDevice.h"
#include "ProbeResult.h"
#include "StatisticsManager.h"

#include <cstddef>
#include <map>
#include <mutex>
#include <string>
#include <vector>

// Ban sao trang thai dung chung de giao dien doc an toan khong can khoa lau.
class AppSnapshot {
private:
    std::vector<NetworkDevice> devices_;
    std::map<std::string, ProbeResult> latestProbes_;
    std::vector<ProbeResult> recentProbes_;
    std::vector<AlertRecord> alerts_;
    NetworkStats stats_;
    bool scanning_ = false;
    std::string statusMessage_;
    std::string activeSubnet_;
    std::size_t selectedIndex_ = 0;

public:
    AppSnapshot() = default;

    AppSnapshot(std::vector<NetworkDevice> devices, std::map<std::string, ProbeResult> latestProbes,
                std::vector<ProbeResult> recentProbes, std::vector<AlertRecord> alerts,
                NetworkStats stats, bool scanning, std::string statusMessage,
                std::string activeSubnet, std::size_t selectedIndex);

    const std::vector<NetworkDevice>& getDevices() const;
    const std::map<std::string, ProbeResult>& getLatestProbes() const;
    const std::vector<ProbeResult>& getRecentProbes() const;
    const std::vector<AlertRecord>& getAlerts() const;
    const NetworkStats& getStats() const;
    bool isScanning() const;
    const std::string& getStatusMessage() const;
    const std::string& getActiveSubnet() const;
    std::size_t getSelectedIndex() const;
};

// Luu trang thai toan ung dung duoc bao ve bang mutex.
class AppState {
private:
    mutable std::mutex mutex_;
    std::vector<NetworkDevice> devices_;
    std::map<std::string, ProbeResult> latestProbes_;
    std::vector<ProbeResult> recentProbes_;
    std::vector<AlertRecord> alerts_;
    NetworkStats stats_;
    bool scanning_ = false;
    std::string statusMessage_;
    std::string activeSubnet_;
    std::size_t selectedIndex_ = 0;

public:
    AppState();
    ~AppState() = default;
    AppState(const AppState&) = delete;
    AppState& operator=(const AppState&) = delete;
    AppState(AppState&&) = delete;
    AppState& operator=(AppState&&) = delete;

    AppSnapshot snapshot() const;

    void setDevices(const std::vector<NetworkDevice>& devices);
    void updateProbeResult(const ProbeResult& result);
    void setLatestProbes(const std::map<std::string, ProbeResult>& probes);
    void setRecentProbes(const std::vector<ProbeResult>& probes);
    void setAlerts(const std::vector<AlertRecord>& alerts);
    void setStats(const NetworkStats& stats);
    void setScanning(bool scanning);
    void setStatusMessage(const std::string& message);
    void setActiveSubnet(const std::string& subnet);
    void setSelectedIndex(std::size_t index);
    void moveSelection(int delta);

    bool isScanning() const;
    std::size_t getSelectedIndex() const;
};
