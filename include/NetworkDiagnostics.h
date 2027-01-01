#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace netops {
class DiagnosticResult {
private:
    bool ok_ = false;
    std::vector<std::string> lines_;

public:
    DiagnosticResult(bool ok, std::vector<std::string> lines);
    bool ok() const {
        return ok_;
    }
    const std::vector<std::string>& lines() const {
        return lines_;
    }
};
class NetworkDiagnostics {
public:
    // Queries only explicitly selected configured resolver, IPv4 UDP/53; no fallback to another
    // resolver.
    static DiagnosticResult validateDnsReply(const unsigned char* data, std::size_t size,
                                             std::uint16_t transaction, const std::string& name);
    static DiagnosticResult dnsCheck(const std::string& resolver, const std::string& name);
    // Explicit single authorized destination, bounded hops and timeout; no bulk probing.
    static DiagnosticResult trace(const std::string& destination);
    // Import read-only SNMP manager export, never send SNMP SET or collect credentials.
    static DiagnosticResult importSnmpTopology(const std::string& file);
};
} // namespace netops
