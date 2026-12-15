#include "ArpPacketParser.h"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <utility>

namespace {

std::uint16_t readNetwork16(const unsigned char* bytes) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(bytes[0]) << 8U) | bytes[1]);
}

std::string formatMac(const unsigned char* bytes) {
    std::ostringstream stream;
    stream << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < 6; ++i) {
        if (i != 0) {
            stream << ':';
        }
        stream << std::setw(2) << static_cast<unsigned>(bytes[i]);
    }
    return stream.str();
}

} // namespace

ArpPacketObservation::ArpPacketObservation(std::string senderIp, std::string senderMac,
                                           unsigned operation)
    : senderIp_(std::move(senderIp)), senderMac_(std::move(senderMac)), operation_(operation) {}

const std::string& ArpPacketObservation::senderIp() const {
    return senderIp_;
}

const std::string& ArpPacketObservation::senderMac() const {
    return senderMac_;
}

unsigned ArpPacketObservation::operation() const {
    return operation_;
}

std::optional<ArpPacketObservation> ArpPacketParser::parseEthernet(const unsigned char* frame,
                                                                   std::size_t length) {
    if (frame == nullptr || length < 14) {
        return std::nullopt;
    }
    std::size_t arpOffset = 14;
    std::uint16_t etherType = readNetwork16(frame + 12);

    for (int i = 0; i < 2 && (etherType == 0x8100 || etherType == 0x88A8); ++i) {
        if (length < arpOffset + 4) {
            return std::nullopt;
        }
        etherType = readNetwork16(frame + arpOffset + 2);
        arpOffset += 4;
    }

    if (etherType != 0x0806 || length < arpOffset + 28) {
        return std::nullopt;
    }

    const unsigned char* arp = frame + arpOffset;
    if (readNetwork16(arp) != 1 || readNetwork16(arp + 2) != 0x0800 || arp[4] != 6 ||
        arp[5] != 4) {
        return std::nullopt;
    }
    const unsigned opcode = readNetwork16(arp + 6);
    if (opcode != 1 && opcode != 2) {
        return std::nullopt;
    }

    const unsigned char* mac = arp + 8;
    const unsigned char* ipv4 = arp + 14;
    bool zeroMac = true;
    bool zeroIp = true;
    for (std::size_t i = 0; i < 6; ++i) {
        zeroMac = zeroMac && mac[i] == 0;
    }
    for (std::size_t i = 0; i < 4; ++i) {
        zeroIp = zeroIp && ipv4[i] == 0;
    }
    if (zeroMac || zeroIp || (mac[0] & 1U) != 0) {
        return std::nullopt;
    }

    const std::string ip = std::to_string(ipv4[0]) + "." + std::to_string(ipv4[1]) + "." +
                           std::to_string(ipv4[2]) + "." + std::to_string(ipv4[3]);
    return ArpPacketObservation(ip, formatMac(mac), opcode);
}
