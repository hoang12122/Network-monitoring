#pragma once

#include "Types.h"

#include <cstdint>
#include <string>

// Thong tin mot muc tieu can kiem tra (IP, cong, giao thuc, timeout).
class Target {
private:
    std::string ipAddress_;
    std::uint16_t port_ = 0;
    Protocol protocol_ = Protocol::Icmp;
    int timeoutMs_ = 1000;

public:
    Target() = default;

    Target(const std::string& ipAddress, std::uint16_t port, Protocol protocol,
           int timeoutMs = 1000)
        : ipAddress_(ipAddress), port_(port), protocol_(protocol),
          timeoutMs_(timeoutMs > 0 ? timeoutMs : 1000) {}

    const std::string& getIpAddress() const {
        return ipAddress_;
    }

    std::uint16_t getPort() const {
        return port_;
    }

    Protocol getProtocol() const {
        return protocol_;
    }

    int getTimeoutMs() const {
        return timeoutMs_;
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

    void setTimeoutMs(int timeoutMs) {
        timeoutMs_ = timeoutMs > 0 ? timeoutMs : 1000;
    }
};
