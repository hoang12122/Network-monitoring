#pragma once

#include "NetworkDevice.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Quan ly danh sach thiet bi: them, sua, xoa va tim kiem.
class DeviceManager {
private:
    std::vector<NetworkDevice> devices_;
    int nextId_ = 1;

public:
    DeviceManager() = default;

    NetworkDevice addDevice(const std::string& name, const std::string& ipv4,
                            const std::vector<std::uint16_t>& ports = {}, bool enabled = true,
                            const std::string& notes = "");

    bool addExistingDevice(const NetworkDevice& device);

    bool updateDevice(int id, const std::string& name, const std::string& ipv4,
                      const std::vector<std::uint16_t>& ports, bool enabled,
                      const std::string& notes);

    bool removeDevice(int id);
    bool removeByIp(const std::string& ipv4);

    std::optional<NetworkDevice> findById(int id) const;
    std::optional<NetworkDevice> findByIp(const std::string& ipv4) const;
    std::vector<NetworkDevice> search(const std::string& query) const;

    std::vector<NetworkDevice> listAll() const;
    std::vector<NetworkDevice> listEnabled() const;

    std::size_t count() const;
    void clear();
};
