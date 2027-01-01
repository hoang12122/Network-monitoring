#pragma once
#include "eye_horus/Layer2.h"
namespace eyehorus {
// Discovery metadata only; no payload retention or transmission.
std::vector<MacEvidence> discoveryFrameEvidence(const unsigned char* data, std::size_t captured,
                                                std::size_t wire, int link,
                                                const std::string& scope);
bool liveLayer2Available() noexcept;
std::vector<MacEvidence> collectLiveLayer2(const std::string& interfaceName,
                                           const std::string& scope, unsigned seconds);
} // namespace eyehorus
