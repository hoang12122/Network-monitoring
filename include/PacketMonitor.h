#pragma once
#include "NetworkOperations.h"
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace netops {
// Capture through Packet Monitor (pktmon.exe), the signed capture driver that is part
// of Windows 10 2004 and later. Used when Npcap is not installed; needs Administrator.
class PacketMonitor {
public:
    class Adapter {
    public:
        unsigned id = 0; // component number, changes after a restart
        std::string mac, name;
    };
    // Rows "<id> <MAC> <name>" of "pktmon list"; headings may be in any language.
    static std::vector<Adapter> parseAdapters(const std::string& text);
    // Older Wi-Fi drivers hand over 802.11 data frames; rebuilds the Ethernet frame.
    static std::optional<std::vector<unsigned char>> ethernetFromWifi(const unsigned char* bytes,
                                                                      std::size_t size);
#if defined(_WIN32)
    // Empty result: problem says what is missing.
    static std::vector<CaptureInterface> interfaces(std::string& problem);
    // Blocks for options.seconds. Returns an error text, empty on success.
    static std::string capture(const std::string& name, const CaptureOptions& options,
                               const CaptureOptions::Sink& sink, std::string& source);
#endif
};
} // namespace netops
