#pragma once

#include "AlertRecord.h"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

class AlertManager {
private:
    // Store all alert records
    std::vector<AlertRecord> records_;

    // Count consecutive failures of each IP
    std::map<std::string, std::size_t> failureCounts_;

    // Number of failures required to create an alert
    std::size_t failureThreshold_;

    // Check whether an active alert already exists
    bool hasActiveAlert(const std::string& ipAddress) const;

public:
    explicit AlertManager(std::size_t failureThreshold = 3);

    // Record a device failure
    bool recordFailure(const std::string& ipAddress, const std::string& message,
                       const std::string& timestamp);

    // Record device recovery
    bool recordRecovery(const std::string& ipAddress, const std::string& timestamp);

    // Get all alert records
    const std::vector<AlertRecord>& getRecords() const;

    // Get consecutive failure count of an IP
    std::size_t getConsecutiveFailures(const std::string& ipAddress) const;
};
