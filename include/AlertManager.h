#pragma once

#include "AlertRecord.h"
#include "ProbeResult.h"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

// Dem so lan loi lien tiep, tao canh bao moi va danh dau khi thiet bi hoi phuc.
class AlertManager {
private:
    std::vector<AlertRecord> records_;
    std::map<std::string, std::size_t> failureCounts_;
    std::size_t failureThreshold_;
    double highRttThresholdMs_;

public:
    explicit AlertManager(std::size_t failureThreshold = 3, double highRttThresholdMs = 200.0);

    bool recordFailure(const std::string& ipAddress, const std::string& message,
                       const std::string& timestamp);

    bool recordRecovery(const std::string& ipAddress, const std::string& timestamp);

    bool processProbeResult(const ProbeResult& result);

    bool hasActiveAlert(const std::string& ipAddress) const;

    const std::vector<AlertRecord>& getRecords() const;
    std::vector<AlertRecord> getActiveAlerts() const;
    std::size_t getConsecutiveFailures(const std::string& ipAddress) const;
    std::size_t getFailureThreshold() const;
    double getHighRttThresholdMs() const;

    void loadRecords(const std::vector<AlertRecord>& records);
    bool removeByIp(const std::string& ipAddress);
    void clear();
    std::size_t removeResolved();
};
