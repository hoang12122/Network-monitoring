#pragma once
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>
namespace eyehorus {
// Metadata only. Scope names a link/capture interface, not a global network.
class MacEvidence {
public:
    std::string scope, vlan, mac, address, source;
    std::uint64_t observations = 1;
};
std::optional<std::string> canonicalEvidenceAddress(const std::string& address);
bool validScope(const std::string& scope);
bool validEvidence(const MacEvidence& e);
std::vector<MacEvidence> frameEvidence(const unsigned char* data, std::size_t captured,
                                       std::size_t wire, int link, const std::string& scope);
// Read only authorized offline files; never transmits or enables promiscuous mode.
std::vector<MacEvidence> captureEvidence(const std::string& path, const std::string& scope);
// Explicitly imported neighbor/FDB/BSSID metadata, not proof of identity.
std::vector<MacEvidence> importEvidence(const std::string& path);
// Linux cached IPv4 ARP records only: no probes, no packet capture, no active requests.
std::vector<MacEvidence> parseArpCache(std::istream& in, const std::string& interfaceId,
                                       const std::string& scope);
std::vector<MacEvidence> readLocalArpCache(const std::string& interfaceId,
                                           const std::string& scope);
} // namespace eyehorus
