#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Mo hinh mot thiet bi mang IPv4 va cac cong TCP can theo doi.
class NetworkDevice {
private:
    int id_ = 0;
    std::string name_;
    std::string ipv4_;
    std::vector<std::uint16_t> ports_;
    bool enabled_ = true;
    std::string notes_;

public:
    NetworkDevice();

    NetworkDevice(int id, const std::string& name, const std::string& ipv4,
                  const std::vector<std::uint16_t>& ports = {}, bool enabled = true,
                  const std::string& notes = "");

    static bool isValidIPv4(const std::string& ip);

    int getId() const;
    const std::string& getName() const;
    const std::string& getIpv4() const;
    const std::vector<std::uint16_t>& getPorts() const;
    bool isEnabled() const;
    const std::string& getNotes() const;

    void setId(int id);
    void setName(const std::string& name);
    void setIpv4(const std::string& ipv4);
    void setPorts(const std::vector<std::uint16_t>& ports);
    void setEnabled(bool enabled);
    void setNotes(const std::string& notes);
};
