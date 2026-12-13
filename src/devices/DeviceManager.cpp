#include "DeviceManager.h"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <utility>

namespace {

bool isBlankText(const std::string& text) {
    return std::all_of(text.begin(), text.end(),
                       [](unsigned char ch) { return std::isspace(ch) != 0; });
}

std::string toLowerAscii(const std::string& text) {
    std::string lowered = text;
    std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return lowered;
}

} // namespace

// --- Them, cap nhat va xoa thiet bi ---

NetworkDevice DeviceManager::addDevice(const std::string& name, const std::string& ipv4,
                                       const std::vector<std::uint16_t>& ports, bool enabled,
                                       const std::string& notes) {
    NetworkDevice device(nextId_, name, ipv4, ports, enabled, notes);
    if (findByIp(ipv4).has_value()) {
        throw std::invalid_argument("Duplicate IPv4 address: " + ipv4);
    }
    ++nextId_;
    devices_.push_back(device);
    return device;
}

bool DeviceManager::addExistingDevice(const NetworkDevice& device) {
    if (device.getId() <= 0 || isBlankText(device.getName()) ||
        !NetworkDevice::isValidIPv4(device.getIpv4())) {
        return false;
    }
    if (findById(device.getId()).has_value() || findByIp(device.getIpv4()).has_value()) {
        return false;
    }
    devices_.push_back(device);
    if (device.getId() >= nextId_) {
        nextId_ = device.getId() + 1;
    }
    return true;
}

bool DeviceManager::updateDevice(int id, const std::string& name, const std::string& ipv4,
                                 const std::vector<std::uint16_t>& ports, bool enabled,
                                 const std::string& notes) {
    const auto it = std::find_if(devices_.begin(), devices_.end(),
                                 [id](const NetworkDevice& d) { return d.getId() == id; });
    if (it == devices_.end()) {
        return false;
    }
    NetworkDevice updated(id, name, ipv4, ports, enabled, notes);
    for (const NetworkDevice& existing : devices_) {
        if (existing.getId() != id && existing.getIpv4() == ipv4) {
            throw std::invalid_argument("Duplicate IPv4 address: " + ipv4);
        }
    }
    *it = std::move(updated);
    return true;
}

bool DeviceManager::removeDevice(int id) {
    const auto it = std::find_if(devices_.begin(), devices_.end(),
                                 [id](const NetworkDevice& d) { return d.getId() == id; });
    if (it == devices_.end()) {
        return false;
    }
    devices_.erase(it);
    return true;
}

bool DeviceManager::removeByIp(const std::string& ipv4) {
    const auto it = std::find_if(devices_.begin(), devices_.end(),
                                 [&ipv4](const NetworkDevice& d) { return d.getIpv4() == ipv4; });
    if (it == devices_.end()) {
        return false;
    }
    devices_.erase(it);
    return true;
}

// --- Tim kiem va liet ke danh sach thiet bi ---

std::optional<NetworkDevice> DeviceManager::findById(int id) const {
    const auto it = std::find_if(devices_.begin(), devices_.end(),
                                 [id](const NetworkDevice& d) { return d.getId() == id; });
    if (it == devices_.end()) {
        return std::nullopt;
    }
    return *it;
}

std::optional<NetworkDevice> DeviceManager::findByIp(const std::string& ipv4) const {
    const auto it = std::find_if(devices_.begin(), devices_.end(),
                                 [&ipv4](const NetworkDevice& d) { return d.getIpv4() == ipv4; });
    if (it == devices_.end()) {
        return std::nullopt;
    }
    return *it;
}

std::vector<NetworkDevice> DeviceManager::search(const std::string& query) const {
    if (query.empty()) {
        return devices_;
    }
    const std::string needle = toLowerAscii(query);
    std::vector<NetworkDevice> matches;
    for (const NetworkDevice& dev : devices_) {
        if (toLowerAscii(dev.getName()).find(needle) != std::string::npos ||
            toLowerAscii(dev.getIpv4()).find(needle) != std::string::npos ||
            toLowerAscii(dev.getNotes()).find(needle) != std::string::npos) {
            matches.push_back(dev);
        }
    }
    return matches;
}

std::vector<NetworkDevice> DeviceManager::listAll() const {
    return devices_;
}

std::vector<NetworkDevice> DeviceManager::listEnabled() const {
    std::vector<NetworkDevice> enabled;
    for (const NetworkDevice& dev : devices_) {
        if (dev.isEnabled()) {
            enabled.push_back(dev);
        }
    }
    return enabled;
}

std::size_t DeviceManager::count() const {
    return devices_.size();
}

void DeviceManager::clear() {
    devices_.clear();
    nextId_ = 1;
}
