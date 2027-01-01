#include "AlertManager.h"

#include "NetworkDevice.h"

#include <algorithm>
#include <set>

namespace {

bool isBlankText(const std::string& text) {
    return text.find_first_not_of(" \t\r\n\v\f") == std::string::npos;
}

} // namespace

AlertManager::AlertManager(std::size_t failureThreshold, double highRttThresholdMs)
    : failureThreshold_(failureThreshold > 0 ? failureThreshold : 1),
      highRttThresholdMs_(highRttThresholdMs > 0.0 ? highRttThresholdMs : 200.0) {}

// --- Ghi nhan loi, phuc hoi va xu ly ket qua do ---

bool AlertManager::recordFailure(const std::string& ipAddress, const std::string& message,
                                 const std::string& timestamp) {
    if (ipAddress.empty()) {
        return false;
    }

    // Tang bo dem loi lien tiep cua IP.
    std::size_t& failureCount = failureCounts_[ipAddress];

    // Tranh tran so khi bo dem dat gia tri toi da.
    if (failureCount + 1 != 0) {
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

    // Xoa bo dem loi cua IP khoi map khi thiet bi da hoi phuc.
    failureCounts_.erase(ipAddress);

    bool recovered = false;

    // Tim canh bao dang hoat dong va chuyen sang trang thai Resolved.
    for (AlertRecord& record : records_) {
        if (record.getIpAddress() == ipAddress && record.isActive()) {
            if (!isBlankText(timestamp)) {
                record =
                    AlertRecord(ipAddress, record.getMessage(), timestamp, AlertStatus::Resolved);
            } else {
                record.setStatus(AlertStatus::Resolved);
            }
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

    // A local measurement error breaks the consecutive no-response streak.
    // It does not resolve an existing incident or prove remote unreachability.
    if (result.getStatus() == ProbeStatus::Error) {
        failureCounts_.erase(ipAddress);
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

// --- Truy van va quan ly danh sach canh bao ---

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
    records_.clear();
    records_.reserve(records.size());
    std::set<std::string> activeIps;

    for (const AlertRecord& record : records) {
        if (!NetworkDevice::isValidIPv4(record.getIpAddress()) ||
            isBlankText(record.getMessage()) || isBlankText(record.getTimestamp())) {
            continue;
        }
        if (record.isActive() && !activeIps.insert(record.getIpAddress()).second) {
            continue;
        }
        records_.push_back(record);
    }

    // Du lieu da nap khong cung cap lich su loi lien tiep.
    failureCounts_.clear();
}

bool AlertManager::removeByIp(const std::string& ipAddress) {
    if (ipAddress.empty()) {
        return false;
    }

    const std::size_t removedCount = failureCounts_.erase(ipAddress);
    const auto oldSize = records_.size();
    records_.erase(std::remove_if(records_.begin(), records_.end(),
                                  [&ipAddress](const AlertRecord& record) {
                                      return record.getIpAddress() == ipAddress;
                                  }),
                   records_.end());

    return removedCount > 0 || records_.size() < oldSize;
}

void AlertManager::clear() {
    records_.clear();
    failureCounts_.clear();
}

std::size_t AlertManager::removeResolved() {
    const auto before = records_.size();
    records_.erase(std::remove_if(records_.begin(), records_.end(),
                                  [](const AlertRecord& record) { return !record.isActive(); }),
                   records_.end());
    return before - records_.size();
}
