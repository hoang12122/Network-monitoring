#include "NetworkDevice.h"

NetworkDevice::NetworkDevice() = default;

NetworkDevice::NetworkDevice(int id, const std::string& name, const std::string& ipv4,
                             const std::vector<std::uint16_t>& ports, bool enabled,
                             const std::string& notes)
    : id_(id), name_(name), ipv4_(ipv4), ports_(ports), enabled_(enabled), notes_(notes) {
    // TODO(TV2): Validate non-empty name and IPv4 format; throw std::invalid_argument on error.
}

bool NetworkDevice::isValidIPv4(const std::string& ip) {
    // TODO(TV2): Validate 4 decimal octets (0-255) without leading zeros or invalid characters.
    static_cast<void>(ip);
    return false;
}

int NetworkDevice::getId() const {
    return id_;
}

const std::string& NetworkDevice::getName() const {
    return name_;
}

const std::string& NetworkDevice::getIpv4() const {
    return ipv4_;
}

const std::vector<std::uint16_t>& NetworkDevice::getPorts() const {
    return ports_;
}

bool NetworkDevice::isEnabled() const {
    return enabled_;
}

const std::string& NetworkDevice::getNotes() const {
    return notes_;
}

void NetworkDevice::setId(int id) {
    id_ = id;
}

void NetworkDevice::setName(const std::string& name) {
    // TODO(TV2): Reject empty or whitespace-only names with std::invalid_argument.
    name_ = name;
}

void NetworkDevice::setIpv4(const std::string& ipv4) {
    // TODO(TV2): Validate IPv4 via isValidIPv4() and throw std::invalid_argument if invalid.
    ipv4_ = ipv4;
}

void NetworkDevice::setPorts(const std::vector<std::uint16_t>& ports) {
    ports_ = ports;
}

void NetworkDevice::setEnabled(bool enabled) {
    enabled_ = enabled;
}

void NetworkDevice::setNotes(const std::string& notes) {
    notes_ = notes;
}
