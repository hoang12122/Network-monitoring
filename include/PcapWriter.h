#pragma once
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>

namespace netops {
// Writes a classic PCAP file that Wireshark and tcpdump open. Frames are cut after
// the protocol headers, so application content (passwords, messages) never reaches
// the disk; ARP, LLDP and CDP have no such content and are kept whole.
class PcapWriter {
public:
    // Refuses to overwrite an existing file.
    explicit PcapWriter(const std::string& path);
    bool write(const unsigned char* bytes, std::size_t captured, std::size_t wire, int linkType,
               std::uint64_t unixMicros);
    bool finish(); // flush; false when the disk rejected any data
    std::uint64_t frames() const {
        return frames_;
    }
    static std::size_t headerLength(const unsigned char* bytes, std::size_t captured,
                                    std::size_t wire, int linkType);

private:
    void word(std::uint32_t value);
    std::ofstream out_;
    int linkType_ = -1;
    std::uint64_t frames_ = 0;
};
} // namespace netops
