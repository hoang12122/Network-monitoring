#pragma once

#include <cstddef>
#include <optional>
#include <string>

class ArpPacketObservation {
private:
    std::string senderIp_;
    std::string senderMac_;
    unsigned operation_ = 0;

public:
    ArpPacketObservation(std::string senderIp, std::string senderMac, unsigned operation);
    const std::string& senderIp() const;
    const std::string& senderMac() const;
    unsigned operation() const;
};

class ArpPacketParser {
public:
    // For an Ethernet II frame (DLT_EN10MB). Works with 0, 1 or 2 VLAN tags.
    // The caller must pass the *captured* size (pcap_pkthdr::caplen).
    static std::optional<ArpPacketObservation> parseEthernet(const unsigned char* frame,
                                                              std::size_t length);
};
