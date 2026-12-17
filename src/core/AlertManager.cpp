#include "AlertManager.h"

#include <limits>

AlertManager::AlertManager(std::size_t failureThreshold, double highRttThresholdMs)
    : failureThreshold_(failureThreshold > 0 ? failureThreshold : 1),
      highRttThresholdMs_(highRttThresholdMs > 0.0 ? highRttThresholdMs : 200.0) {}

bool AlertManager::recordFailure(const std::string& ipAddress, const std::string& message,
                                 const std::string& timestamp) {
    if (ipAddress.empty()) {
        return false;
    }

    // Tang bo dem loi lien tiep cua IP.
    std::size_t& failureCount = failureCounts_[ipAddress];

    // Tranh tran so khi bo dem dat gia tri toi da.
    if (failureCount < std::numeric_limits<std::size_t>::max()) {
        ++failureCount;
    }

    // Chua du nguong thi chua tao canh bao.
    if (failureCount < failureThreshold_) {
        return false;
    }

    // Khong tao canh bao trung neu IP da co canh bao dang hoat dong.
    if (hasActiveAlert(ipAddress)) {
        return false;
    }

    // Tao canh bao moi.
    records_.emplace_back(ipAddress, message, timestamp);
    return true;
}

bool AlertManager::recordRecovery(const std::string& ipAddress, const std::string& timestamp) {
    if (ipAddress.empty()) {
        return false;
    }

    // Dat lai bo dem loi cua IP.
    failureCounts_.erase(ipAddress);
    ;

    bool recovered = false;

    // Tim canh bao dang hoat dong va chuyen sang trang thai Resolved.
    for (AlertRecord& record : records_) {
        if (record.getIpAddress() == ipAddress && record.isActive()) {
            record = AlertRecord(ipAddress, record.getMessage(), timestamp, AlertStatus::Resolved);
            recovered = true;
        }
    }

    return recovered;
}

bool AlertManager::processProbeResult(const ProbeResult& result) {
    const std::string& ipAddress = result.getIpAddress();

    if (ipAddress.empty()) {
        return false;
    }

    // Neu ket qua khong co timestamp thi lay thoi gian hien tai.
    const std::string timestamp =
        result.getTimestamp().empty() ? currentIsoTimestamp() : result.getTimestamp();

    // Truong hop host co phan hoi.
    if (result.isResponding()) {
        // RTT vuot nguong duoc xem la mot lan loi.
        if (result.hasValidRtt() && result.getRttMs() > highRttThresholdMs_) {
            const std::string message = "High RTT: " + std::to_string(result.getRttMs()) +
                                        " ms (threshold: " + std::to_string(highRttThresholdMs_) +
                                        " ms)";

            return recordFailure(ipAddress, message, timestamp);
        }

        // Phan hoi binh thuong: ghi nhan khoi phuc.
        return recordRecovery(ipAddress, timestamp);
    }

    // Truong hop khong phan hoi: ghi nhan loi.
    std::string message = probeStatusToString(result.getStatus());

    if (!result.getErrorDetail().empty()) {
        message += ": " + result.getErrorDetail();
    }

    return recordFailure(ipAddress, message, timestamp);
}

bool AlertManager::hasActiveAlert(const std::string& ipAddress) const {
    for (const AlertRecord& record : records_) {
        if (record.getIpAddress() == ipAddress && record.isActive()) {
            return true;
        }
    }

    return false;
}

const std::vector<AlertRecord>& AlertManager::getRecords() const {
    return records_;
}

std::vector<AlertRecord> AlertManager::getActiveAlerts() const {
    std::vector<AlertRecord> activeAlerts;

    for (const AlertRecord& record : records_) {
        if (record.isActive()) {
            activeAlerts.push_back(record);
        }
    }

    return activeAlerts;
}

std::size_t AlertManager::getConsecutiveFailures(const std::string& ipAddress) const {
    const auto it = failureCounts_.find(ipAddress);

    if (it == failureCounts_.end()) {
        return 0;
    }

    return it->second;
}

std::size_t AlertManager::getFailureThreshold() const {
    return failureThreshold_;
}

double AlertManager::getHighRttThresholdMs() const {
    return highRttThresholdMs_;
}

void AlertManager::loadRecords(const std::vector<AlertRecord>& records) {
    // Thay the danh sach canh bao hien tai bang danh sach moi.
    records_ = records;

    // Du lieu da nap khong cung cap lich su loi lien tiep.
    failureCounts_.clear();
}

void AlertManager::clear() {
    records_.clear();
    failureCounts_.clear();
}
