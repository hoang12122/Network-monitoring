#include "DeviceManager.h"

NetworkDevice DeviceManager::addDevice(const std::string& name, const std::string& ipv4,
                                       const std::vector<std::uint16_t>& ports, bool enabled,
                                       const std::string& notes) {
    // TODO(TV2): Assign nextId_, prevent duplicate IPv4, store device, and return it.
    static_cast<void>(name);
    static_cast<void>(ipv4);
    static_cast<void>(ports);
    static_cast<void>(enabled);
    static_cast<void>(notes);
    return NetworkDevice{};
}

bool DeviceManager::addExistingDevice(const NetworkDevice& device) {
    // TODO(TV2): Insert loaded device if ID and IPv4 are unique; advance nextId_.
    static_cast<void>(device);
    return false;
}

bool DeviceManager::updateDevice(int id, const std::string& name, const std::string& ipv4,
                                 const std::vector<std::uint16_t>& ports, bool enabled,
                                 const std::string& notes) {
    // TODO(TV2): Update matching device by ID while validating name and unique IPv4.
    static_cast<void>(id);
    static_cast<void>(name);
    static_cast<void>(ipv4);
    static_cast<void>(ports);
    static_cast<void>(enabled);
    static_cast<void>(notes);
    return false;
}

bool DeviceManager::removeDevice(int id) {
    // TODO(TV2): Remove device with matching ID and return true if found.
    static_cast<void>(id);
    return false;
}

bool DeviceManager::removeByIp(const std::string& ipv4) {
    // TODO(TV2): Remove device with matching IPv4 and return true if found.
    static_cast<void>(ipv4);
    return false;
}

std::optional<NetworkDevice> DeviceManager::findById(int id) const {
    // TODO(TV2): Return matching NetworkDevice or std::nullopt.
    static_cast<void>(id);
    return std::nullopt;
}

std::optional<NetworkDevice> DeviceManager::findByIp(const std::string& ipv4) const {
    // TODO(TV2): Return matching NetworkDevice or std::nullopt.
    static_cast<void>(ipv4);
    return std::nullopt;
}

std::vector<NetworkDevice> DeviceManager::search(const std::string& query) const {
    // TODO(TV2): Case-insensitive substring search across name, ipv4, and notes.
    static_cast<void>(query);
    return {};
}

std::vector<NetworkDevice> DeviceManager::listAll() const {
    return devices_;
}

std::vector<NetworkDevice> DeviceManager::listEnabled() const {
    // TODO(TV2): Return only devices where isEnabled() is true.
    return {};
}

std::size_t DeviceManager::count() const {
    return devices_.size();
}

void DeviceManager::clear() {
    devices_.clear();
    nextId_ = 1;
}
