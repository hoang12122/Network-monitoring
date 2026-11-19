#include "AlertManager.h"

AlertManager::AlertManager(std::size_t failureThreshold)
    : failureThreshold_(failureThreshold == 0 ? 1 : failureThreshold) {}

bool AlertManager::hasActiveAlert(const std::string& ipAddress) const {

    for (const AlertRecord& record : records_) {
        if (record.getIpAddress() == ipAddress && record.isActive()) {
            return true;
        }
    }

    return false;
}

bool AlertManager::recordFailure(const std::string& ipAddress, const std::string& message,
                                 const std::string& timestamp) {

    // Increase consecutive failure count
    ++failureCounts_[ipAddress];

    // Check failure threshold
    if (failureCounts_[ipAddress] < failureThreshold_) {
        return false;
    }

    // Avoid duplicate active alerts
    if (hasActiveAlert(ipAddress)) {
        return false;
    }

    // Create a new alert
    records_.emplace_back(ipAddress, message, timestamp);

    return true;
}

bool AlertManager::recordRecovery(const std::string& ipAddress, const std::string& timestamp) {

    // Reset failure counter
    failureCounts_[ipAddress] = 0;

    // Find the active alert
    for (auto it = records_.rbegin(); it != records_.rend(); ++it) {

        if (it->getIpAddress() == ipAddress && it->isActive()) {

            // Resolve the previous alert
            it->setStatus(AlertStatus::Resolved);

            // Create recovery event
            AlertRecord recovered(ipAddress, "RECOVERED", timestamp);

            recovered.setStatus(AlertStatus::Resolved);

            records_.push_back(recovered);

            return true;
        }
    }

    return false;
}

const std::vector<AlertRecord>& AlertManager::getRecords() const {
    return records_;
}

std::size_t AlertManager::getConsecutiveFailures(const std::string& ipAddress) const {

    const auto it = failureCounts_.find(ipAddress);

    if (it == failureCounts_.end()) {
        return 0;
    }

    return it->second;
}
