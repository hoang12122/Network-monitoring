#include "AppState.h"

#include <utility>

// --- Ban sao trang thai AppSnapshot ---

AppSnapshot::AppSnapshot(std::vector<NetworkDevice> devices,
                         std::map<std::string, ProbeResult> latestProbes,
                         std::vector<ProbeResult> recentProbes, std::vector<AlertRecord> alerts,
                         NetworkStats stats, bool scanning, std::string statusMessage,
                         std::string activeSubnet, std::size_t selectedIndex)
    : devices_(std::move(devices)), latestProbes_(std::move(latestProbes)),
      recentProbes_(std::move(recentProbes)), alerts_(std::move(alerts)), stats_(stats),
      scanning_(scanning), statusMessage_(std::move(statusMessage)),
      activeSubnet_(std::move(activeSubnet)), selectedIndex_(selectedIndex) {}

const std::vector<NetworkDevice>& AppSnapshot::getDevices() const {
    return devices_;
}

const std::map<std::string, ProbeResult>& AppSnapshot::getLatestProbes() const {
    return latestProbes_;
}

const std::vector<ProbeResult>& AppSnapshot::getRecentProbes() const {
    return recentProbes_;
}

const std::vector<AlertRecord>& AppSnapshot::getAlerts() const {
    return alerts_;
}

const NetworkStats& AppSnapshot::getStats() const {
    return stats_;
}

bool AppSnapshot::isScanning() const {
    return scanning_;
}

const std::string& AppSnapshot::getStatusMessage() const {
    return statusMessage_;
}

const std::string& AppSnapshot::getActiveSubnet() const {
    return activeSubnet_;
}

std::size_t AppSnapshot::getSelectedIndex() const {
    return selectedIndex_;
}

// --- Khoi tao va cap nhat AppState co mutex ---

AppState::AppState() = default;

AppSnapshot AppState::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return AppSnapshot(devices_, latestProbes_, recentProbes_, alerts_, stats_, scanning_,
                       statusMessage_, activeSubnet_, selectedIndex_);
}

void AppState::setDevices(const std::vector<NetworkDevice>& devices) {
    std::lock_guard<std::mutex> lock(mutex_);
    devices_ = devices;
    if (devices_.empty()) {
        selectedIndex_ = 0;
    } else if (selectedIndex_ >= devices_.size()) {
        selectedIndex_ = devices_.size() - 1;
    }
}

void AppState::updateProbeResult(const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    latestProbes_[result.getIpAddress()] = result;
    recentProbes_.push_back(result);
}

void AppState::setLatestProbes(const std::map<std::string, ProbeResult>& probes) {
    std::lock_guard<std::mutex> lock(mutex_);
    latestProbes_ = probes;
}

void AppState::setRecentProbes(const std::vector<ProbeResult>& probes) {
    std::lock_guard<std::mutex> lock(mutex_);
    recentProbes_ = probes;
}

void AppState::setAlerts(const std::vector<AlertRecord>& alerts) {
    std::lock_guard<std::mutex> lock(mutex_);
    alerts_ = alerts;
}

void AppState::setStats(const NetworkStats& stats) {
    std::lock_guard<std::mutex> lock(mutex_);
    stats_ = stats;
}

void AppState::setScanning(bool scanning) {
    std::lock_guard<std::mutex> lock(mutex_);
    scanning_ = scanning;
}

void AppState::setStatusMessage(const std::string& message) {
    std::lock_guard<std::mutex> lock(mutex_);
    statusMessage_ = message;
}

void AppState::setActiveSubnet(const std::string& subnet) {
    std::lock_guard<std::mutex> lock(mutex_);
    activeSubnet_ = subnet;
}

void AppState::setSelectedIndex(std::size_t index) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (devices_.empty()) {
        selectedIndex_ = 0;
    } else if (index >= devices_.size()) {
        selectedIndex_ = devices_.size() - 1;
    } else {
        selectedIndex_ = index;
    }
}

void AppState::moveSelection(int delta) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (devices_.empty()) {
        selectedIndex_ = 0;
        return;
    }
    const std::size_t maxIdx = devices_.size() - 1;
    if (selectedIndex_ > maxIdx) {
        selectedIndex_ = maxIdx;
    }
    if (delta > 0) {
        const auto step = static_cast<std::size_t>(delta);
        selectedIndex_ = (maxIdx - selectedIndex_ < step) ? maxIdx : (selectedIndex_ + step);
    } else if (delta < 0) {
        const std::size_t step = static_cast<std::size_t>(-(delta + 1)) + 1U;
        selectedIndex_ = (selectedIndex_ > step) ? (selectedIndex_ - step) : 0U;
    }
}

bool AppState::isScanning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return scanning_;
}

std::size_t AppState::getSelectedIndex() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return selectedIndex_;
}
