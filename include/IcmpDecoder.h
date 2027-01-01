#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace netops {
enum class IcmpChecksum { NotChecked, Valid, Invalid };
enum class IcmpShape { Parsed, Incomplete, Malformed, Unsupported };

// Observational metadata only: no payload, no packet generation, no I/O.
class IcmpSummary {
    friend class IcmpDecoder;

private:
    IcmpShape shape_ = IcmpShape::Unsupported;
    IcmpChecksum checksum_ = IcmpChecksum::NotChecked;
    unsigned version_ = 0, type_ = 0, code_ = 0;
    std::size_t headerBytes_ = 0, observedBytes_ = 0, ndOptions_ = 0;
    std::optional<std::uint16_t> identifier_, sequence_, routerLifetime_;
    std::optional<std::uint32_t> mtu_, pointer_;
    unsigned quotedVersion_ = 0, quotedProtocol_ = 0;
    bool quoteHeader_ = false, neighborDiscovery_ = false, ndHeaderValid_ = false;

public:
    IcmpShape shape() const {
        return shape_;
    }
    IcmpChecksum checksumState() const {
        return checksum_;
    }
    unsigned version() const {
        return version_;
    }
    unsigned type() const {
        return type_;
    }
    unsigned code() const {
        return code_;
    }
    std::size_t headerBytes() const {
        return headerBytes_;
    }
    std::optional<std::uint16_t> identifier() const {
        return identifier_;
    }
    std::optional<std::uint16_t> sequence() const {
        return sequence_;
    }
    std::optional<std::uint32_t> mtu() const {
        return mtu_;
    }
    std::optional<std::uint32_t> pointer() const {
        return pointer_;
    }
    std::optional<std::uint16_t> routerLifetime() const {
        return routerLifetime_;
    }
    bool hasQuotedHeader() const {
        return quoteHeader_;
    }
    unsigned quotedVersion() const {
        return quotedVersion_;
    }
    unsigned quotedProtocol() const {
        return quotedProtocol_;
    }
    bool neighborDiscovery() const {
        return neighborDiscovery_;
    }
    bool ndHeaderValid() const {
        return ndHeaderValid_;
    }
    std::size_t ndOptions() const {
        return ndOptions_;
    }
    std::string describe() const;
};

class IcmpDecoder {
public:
    // Input is the ICMP message (not the IP or Ethernet header). `complete`
    // refers to the declared IP packet, not padding, and must be false for
    // truncated or fragmented messages. For IPv6 the effective pseudo-header
    // endpoints are required; pass nullptr when extension headers obscure them.
    static IcmpSummary inspect(const std::uint8_t* data, std::size_t size, unsigned ipVersion,
                               bool complete, unsigned hopLimit,
                               const std::array<std::uint8_t, 16>* source = nullptr,
                               const std::array<std::uint8_t, 16>* destination = nullptr);
};
} // namespace netops
