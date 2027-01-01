#pragma once
#include "IcmpDecoder.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace netops {
enum class AppProtocol : std::size_t {
    Unknown,
    Dns,
    TlsRecord,
    HttpStart,
    Dhcp,
    SshBanner,
    NtpCandidate,
    SnmpEnvelope,
    Lldp,
    Cdp,
    Count
};
class LayerAnalysis {
    friend class PacketLayers;

private:
    bool malformed_ = false, incomplete_ = false, fragment_ = false;
    unsigned ipVersion_ = 0, ttl_ = 0, protocol_ = 0, vlanCount_ = 0, tcpFlags_ = 0,
             tcpOptions_ = 0;
    std::uint16_t etherType_ = 0, sourcePort_ = 0, destinationPort_ = 0, neighborTtl_ = 0;
    std::array<unsigned char, 6> neighborMac_{}, sourceMac_{}, destinationMac_{};
    std::array<unsigned char, 16> sourceIp_{}, destinationIp_{};
    std::array<std::uint16_t, 4> vlans_{};
    bool ethernet_ = false;
    unsigned dscp_ = 0, ecn_ = 0, tcpWindow_ = 0, transportLength_ = 0;
    std::uint32_t tcpSeq_ = 0, tcpAck_ = 0;
    unsigned dnsQuestions_ = 0, dnsAnswers_ = 0, dnsRcode_ = 0, tlsType_ = 0, tlsLength_ = 0,
             httpStatus_ = 0;
    bool neighbor_ = false;
    std::string snmpDescription_;
    std::optional<IcmpSummary> icmp_;
    std::size_t layer2_ = 0, layer3_ = 0, layer4_ = 0, applicationBytes_ = 0;
    AppProtocol app_ = AppProtocol::Unknown;

public:
    bool malformed() const {
        return malformed_;
    }
    bool incomplete() const {
        return incomplete_;
    }
    bool fragmented() const {
        return fragment_;
    }
    unsigned ipVersion() const {
        return ipVersion_;
    }
    unsigned ttl() const {
        return ttl_;
    }
    unsigned transport() const {
        return protocol_;
    }
    unsigned vlanCount() const {
        return vlanCount_;
    }
    unsigned tcpFlags() const {
        return tcpFlags_;
    }
    unsigned tcpOptions() const {
        return tcpOptions_;
    }
    std::uint16_t sourcePort() const {
        return sourcePort_;
    }
    std::uint16_t destinationPort() const {
        return destinationPort_;
    }
    AppProtocol app() const {
        return app_;
    }
    const std::optional<IcmpSummary>& icmp() const {
        return icmp_;
    }
    bool hasNeighbor() const {
        return neighbor_;
    }
    std::uint16_t neighborTtl() const {
        return neighborTtl_;
    }
    // Link, network and transport headers; excludes application content.
    std::size_t headerBytes() const {
        return layer2_ + layer3_ + layer4_;
    }
    std::string neighborMac() const;
    // Empty for frames without an IP header.
    std::string sourceAddress() const;
    std::string destinationAddress() const;
    std::vector<std::string> describe() const;
};
class PacketLayers {
public:
    // Frame-local metadata only. No application content or credential storage.
    static LayerAnalysis inspect(const unsigned char* bytes, std::size_t captured, std::size_t wire,
                                 int linkType = 1);
    static const char* name(AppProtocol app);
    static bool validDnsEnvelope(const unsigned char* bytes, std::size_t size);
};
} // namespace netops
