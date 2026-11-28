#pragma once

#include <string>

enum class AlertStatus { Active, Resolved };

class AlertRecord {
private:
    std::string ipAddress_;
    std::string message_;
    std::string timestamp_;
    AlertStatus status_ = AlertStatus::Active;

public:
    AlertRecord();

    AlertRecord(const std::string& ipAddress, const std::string& message,
                const std::string& timestamp);

    AlertRecord(const std::string& ipAddress, const std::string& message,
                const std::string& timestamp, AlertStatus status);

    const std::string& getIpAddress() const;
    const std::string& getMessage() const;
    const std::string& getTimestamp() const;
    AlertStatus getStatus() const;

    void setStatus(AlertStatus status);
    bool isActive() const;
};
