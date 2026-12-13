#pragma once

#include "Types.h"

#include <cstdint>
#include <string>

// Ket qua mot lan kiem tra ICMP hoac TCP.
class ProbeResult {
private:
    std::string ipAddress_;
    std::uint16_t port_ = 0;
    Protocol protocol_ = Protocol::Icmp;
    ProbeStatus status_ = ProbeStatus::Error;
    double rttMs_ = -1.0;
    std::string timestamp_;
    std::string errorDetail_;

public:
    ProbeResult() = default;

    ProbeResult(const std::string& ipAddress, std::uint16_t port, Protocol protocol,
                ProbeStatus status, double rttMs = -1.0, const std::string& timestamp = "",
                const std::string& errorDetail = "")
        : ipAddress_(ipAddress), port_(port), protocol_(protocol), status_(status), rttMs_(rttMs),
          timestamp_(timestamp), errorDetail_(errorDetail) {}

    const std::string& getIpAddress() const {
        return ipAddress_;
    }

    std::uint16_t getPort() const {
        return port_;
    }

    Protocol getProtocol() const {
        return protocol_;
    }

    ProbeStatus getStatus() const {
        return status_;
    }

    double getRttMs() const {
        return rttMs_;
    }

    const std::string& getTimestamp() const {
        return timestamp_;
    }

    const std::string& getErrorDetail() const {
        return errorDetail_;
    }

    void setIpAddress(const std::string& ipAddress) {
        ipAddress_ = ipAddress;
    }

    void setPort(std::uint16_t port) {
        port_ = port;
    }

    void setProtocol(Protocol protocol) {
        protocol_ = protocol;
    }

    void setStatus(ProbeStatus status) {
        status_ = status;
    }

    void setRttMs(double rttMs) {
        rttMs_ = rttMs;
    }

    void setTimestamp(const std::string& timestamp) {
        timestamp_ = timestamp;
    }

    void setErrorDetail(const std::string& errorDetail) {
        errorDetail_ = errorDetail;
    }

    bool hasValidRtt() const {
        return rttMs_ >= 0.0;
    }

    bool isResponding() const {
        return status_ == ProbeStatus::Responding;
    }
};
