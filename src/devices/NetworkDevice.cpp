#include "NetworkDevice.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <stdexcept>

namespace {

bool isBlankText(const std::string& text) {
    return std::all_of(text.begin(), text.end(),
                       [](unsigned char ch) { return std::isspace(ch) != 0; });
}

} // namespace

// --- Khoi tao va kiem tra dinh dang IPv4 ---

NetworkDevice::NetworkDevice() = default;

NetworkDevice::NetworkDevice(int id, const std::string& name, const std::string& ipv4,
                             const std::vector<std::uint16_t>& ports, bool enabled,
                             const std::string& notes)
    : id_(id), ports_(ports), enabled_(enabled), notes_(notes) {
    setName(name);
    setIpv4(ipv4);
}

bool NetworkDevice::isValidIPv4(const std::string& ip) {
    if (ip.empty()) {
        return false;
    }
    int octets = 0;
    std::size_t start = 0;
    while (start <= ip.size()) {
        const std::size_t dot = ip.find('.', start);
        const std::size_t len = (dot == std::string::npos) ? (ip.size() - start) : (dot - start);
        if (len == 0 || len > 3) {
            return false;
        }
        if (len > 1 && ip[start] == '0') {
            return false;
        }
        int value = 0;
        for (std::size_t i = 0; i < len; ++i) {
            const char ch = ip[start + i];
            if (ch < '0' || ch > '9') {
                return false;
            }
            value = value * 10 + (ch - '0');
        }
        if (value > 255) {
            return false;
        }
        ++octets;
        if (octets > 4) {
            return false;
        }
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    return octets == 4;
}

// --- Doc va gan thuoc tinh thiet bi ---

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
    if (isBlankText(name)) {
        throw std::invalid_argument("Device name must not be empty or whitespace.");
    }
    name_ = name;
}

void NetworkDevice::setIpv4(const std::string& ipv4) {
    if (!isValidIPv4(ipv4)) {
        throw std::invalid_argument("Invalid IPv4 address: " + ipv4);
    }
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
