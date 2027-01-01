#pragma once

#include <string>

// A MAC address is a local link-layer observation, not a globally routed device identity.
class MacLookupResult {
private:
    bool found_ = false;
    std::string address_;
    std::string source_;
    std::string message_;

public:
    MacLookupResult() = default;
    MacLookupResult(bool found, std::string address, std::string source, std::string message);

    bool found() const;
    const std::string& address() const;
    const std::string& source() const;
    const std::string& message() const;
};

class MacResolver {
public:
    // Windows: local NIC / SendARP; Linux/macOS: local NIC / neighbor cache.
    // Only resolves IPv4 targets on a directly connected subnet.
    static MacLookupResult resolve(const std::string& ipv4);

    static bool validMac(const std::string& text);
};
