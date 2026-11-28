#include "AppState.h"

#include <utility>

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

AppState::AppState() = default;

AppSnapshot AppState::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return AppSnapshot(devices_, latestProbes_, recentProbes_, alerts_, stats_, scanning_,
                       statusMessage_, activeSubnet_, selectedIndex_);
}

void AppState::setDevices(const std::vector<NetworkDevice>& devices) {
    // TODO(TV2): Lock mutex_, update devices_, and clamp selectedIndex_.
    static_cast<void>(devices);
}

void AppState::updateProbeResult(const ProbeResult& result) {
    // TODO(TV2): Lock mutex_, update latestProbes_, and append to recentProbes_.
    static_cast<void>(result);
}

void AppState::setLatestProbes(const std::map<std::string, ProbeResult>& probes) {
    // TODO(TV2): Lock mutex_ and replace latestProbes_.
    static_cast<void>(probes);
}

void AppState::setRecentProbes(const std::vector<ProbeResult>& probes) {
    // TODO(TV2): Lock mutex_ and replace recentProbes_.
    static_cast<void>(probes);
}

void AppState::setAlerts(const std::vector<AlertRecord>& alerts) {
    // TODO(TV2): Lock mutex_ and replace alerts_.
    static_cast<void>(alerts);
}

void AppState::setStats(const NetworkStats& stats) {
    // TODO(TV2): Lock mutex_ and replace stats_.
    static_cast<void>(stats);
}

void AppState::setScanning(bool scanning) {
    // TODO(TV2): Lock mutex_ and update scanning_.
    static_cast<void>(scanning);
}

void AppState::setStatusMessage(const std::string& message) {
    // TODO(TV2): Lock mutex_ and update statusMessage_.
    static_cast<void>(message);
}

void AppState::setActiveSubnet(const std::string& subnet) {
    // TODO(TV2): Lock mutex_ and update activeSubnet_.
    static_cast<void>(subnet);
}

void AppState::setSelectedIndex(std::size_t index) {
    // TODO(TV2): Lock mutex_ and clamp selectedIndex_ to valid device bounds.
    static_cast<void>(index);
}

void AppState::moveSelection(int delta) {
    // TODO(TV2): Lock mutex_ and move selectedIndex_ safely within [0, devices_.size() - 1].
    static_cast<void>(delta);
}

bool AppState::isScanning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return scanning_;
}

std::size_t AppState::getSelectedIndex() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return selectedIndex_;
}
