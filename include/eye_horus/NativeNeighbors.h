#pragma once
#include "eye_horus/Layer2.h"
#include <array>
namespace eyehorus {
// Local kernel cache only; no ARP/ND requests, packet capture, or network scans.
class CachedNeighbor {
public:
    unsigned interfaceIndex = 0;
    std::string address;
    std::array<unsigned char, 6> mac{};
    bool usable = false;
};
std::vector<MacEvidence> normalizeNeighbors(const std::vector<CachedNeighbor>& rows,
                                            unsigned interfaceIndex, const std::string& scope);
std::vector<MacEvidence> localNeighbors(unsigned interfaceIndex, const std::string& scope);
} // namespace eyehorus
