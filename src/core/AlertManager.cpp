#include "AlertManager.h"

AlertManager::AlertManager(std::size_t failureThreshold, double highRttThresholdMs)
    : failureThreshold_(failureThreshold > 0 ? failureThreshold : 1),
      highRttThresholdMs_(highRttThresholdMs > 0.0 ? highRttThresholdMs : 200.0) {}

bool AlertManager::recordFailure(const std::string& ipAddress, const std::string& message,
                                 const std::string& timestamp) {
    // TODO(TV4): Increment failureCounts_[ipAddress]; emit active AlertRecord at threshold.
    static_cast<void>(ipAddress);
    static_cast<void>(message);
    static_cast<void>(timestamp);
    return false;
}

bool AlertManager::recordRecovery(const std::string& ipAddress, const std::string& timestamp) {
    // TODO(TV4): Reset failure count and resolve active alert for ipAddress if present.
    static_cast<void>(ipAddress);
    static_cast<void>(timestamp);
    return false;
}

bool AlertManager::processProbeResult(const ProbeResult& result) {
    // TODO(TV4): Route Responding vs failed probes and check highRttThresholdMs_.
    static_cast<void>(result);
    return false;
}

bool AlertManager::hasActiveAlert(const std::string& ipAddress) const {
    // TODO(TV4): Return true if an active AlertRecord exists for ipAddress.
    static_cast<void>(ipAddress);
    return false;
}

const std::vector<AlertRecord>& AlertManager::getRecords() const {
    return records_;
}

std::vector<AlertRecord> AlertManager::getActiveAlerts() const {
    // TODO(TV4): Filter and return only AlertRecords where isActive() is true.
    return {};
}

std::size_t AlertManager::getConsecutiveFailures(const std::string& ipAddress) const {
    // TODO(TV4): Look up current consecutive failure count for ipAddress.
    static_cast<void>(ipAddress);
    return 0;
}

std::size_t AlertManager::getFailureThreshold() const {
    return failureThreshold_;
}

double AlertManager::getHighRttThresholdMs() const {
    return highRttThresholdMs_;
}

void AlertManager::loadRecords(const std::vector<AlertRecord>& records) {
    // TODO(TV4): Replace records_ and reset failureCounts_ cleanly.
    static_cast<void>(records);
}

void AlertManager::clear() {
    records_.clear();
    failureCounts_.clear();
}
