#include "PcapWriter.h"
#include "PacketLayers.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>

namespace netops {
PcapWriter::PcapWriter(const std::string& path) {
    std::error_code ec;
    if (std::filesystem::exists(path, ec) || ec) {
        throw std::invalid_argument("capture file already exists or path is not accessible");
    }
    out_.open(path, std::ios::binary);
    if (!out_) {
        throw std::runtime_error("cannot create capture file");
    }
}
void PcapWriter::word(std::uint32_t value) {
    const char bytes[4] = {static_cast<char>(value & 255U), static_cast<char>((value >> 8U) & 255U),
                           static_cast<char>((value >> 16U) & 255U),
                           static_cast<char>((value >> 24U) & 255U)};
    out_.write(bytes, 4);
}
std::size_t PcapWriter::headerLength(const unsigned char* bytes, std::size_t captured,
                                     std::size_t wire, int linkType) {
    const auto layers = PacketLayers::inspect(bytes, captured, wire, linkType);
    const bool arp = linkType == 1 && captured >= 14 && bytes[12] == 8 && bytes[13] == 6;
    if (layers.hasNeighbor() || arp) {
        return captured;
    }
    // ICMP type, code, checksum and identifier/sequence; not the echoed data.
    const std::size_t icmp = layers.icmp() ? 8U : 0U;
    return std::min(captured, std::max<std::size_t>(layers.headerBytes() + icmp, 14U));
}
bool PcapWriter::write(const unsigned char* bytes, std::size_t captured, std::size_t wire,
                       int linkType, std::uint64_t unixMicros) {
    if (bytes == nullptr || captured == 0 || captured > wire || wire > 0xffffffffU) {
        return false;
    }
    if (linkType_ < 0) {
        linkType_ = linkType;
        word(0xa1b2c3d4U);
        word(0x00040002U); // version 2.4
        word(0);
        word(0);
        word(262144);
        word(static_cast<std::uint32_t>(linkType == 12 ? 101 : linkType)); // DLT_RAW on disk
    } else if (linkType != linkType_) {
        return false;
    }
    const auto keep = headerLength(bytes, captured, wire, linkType);
    word(static_cast<std::uint32_t>(unixMicros / 1000000U));
    word(static_cast<std::uint32_t>(unixMicros % 1000000U));
    word(static_cast<std::uint32_t>(keep));
    word(static_cast<std::uint32_t>(wire));
    out_.write(reinterpret_cast<const char*>(bytes), static_cast<std::streamsize>(keep));
    ++frames_;
    return static_cast<bool>(out_);
}
bool PcapWriter::finish() {
    out_.flush();
    return static_cast<bool>(out_);
}
} // namespace netops
