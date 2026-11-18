#include "AlertRecord.h"

AlertRecord::AlertRecord(const std::string& ipAddress, const std::string& message,
                         const std::string& timestamp)
    : ipAddress_(ipAddress), message_(message), timestamp_(timestamp),
      status_(AlertStatus::Active) {}

const std::string& AlertRecord::getIpAddress() const {
    return ipAddress_;
}

const std::string& AlertRecord::getMessage() const {
    return message_;
}

const std::string& AlertRecord::getTimestamp() const {
    return timestamp_;
}

AlertStatus AlertRecord::getStatus() const {
    return status_;
}

void AlertRecord::setStatus(AlertStatus status) {
    status_ = status;
}

bool AlertRecord::isActive() const {
    return status_ == AlertStatus::Active;
}
