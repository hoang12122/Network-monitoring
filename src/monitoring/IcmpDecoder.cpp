#include "IcmpDecoder.h"

namespace netops {
namespace {
using Byte = std::uint8_t;
std::uint16_t read16(const Byte* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8U) | p[1]);
}
std::uint32_t read32(const Byte* p) {
    return (static_cast<std::uint32_t>(read16(p)) << 16U) | read16(p + 2);
}
// Fold each word so the accumulator cannot overflow, including odd lengths.
void addWords(std::uint32_t& sum, const Byte* p, std::size_t size) {
    while (size >= 2) {
        sum += read16(p);
        sum = (sum & 0xffffU) + (sum >> 16U);
        p += 2;
        size -= 2;
    }
    if (size) {
        sum += static_cast<unsigned>(p[0]) << 8U;
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
}
const char* kind(unsigned version, unsigned type) {
    if (version == 4) {
        switch (type) {
            case 0:
                return "Echo Reply";
            case 3:
                return "Destination Unreachable";
            case 5:
                return "Redirect";
            case 8:
                return "Echo Request";
            case 11:
                return "Time Exceeded";
            case 12:
                return "Parameter Problem";
            default:
                return "Other ICMP";
        }
    }
    switch (type) {
        case 1:
            return "Destination Unreachable";
        case 2:
            return "Packet Too Big";
        case 3:
            return "Time Exceeded";
        case 4:
            return "Parameter Problem";
        case 128:
            return "Echo Request";
        case 129:
            return "Echo Reply";
        case 133:
            return "Router Solicitation";
        case 134:
            return "Router Advertisement";
        case 135:
            return "Neighbor Solicitation";
        case 136:
            return "Neighbor Advertisement";
        case 137:
            return "Redirect";
        default:
            return "Other ICMPv6";
    }
}
} // namespace

IcmpSummary IcmpDecoder::inspect(const Byte* p, std::size_t n, unsigned version, bool complete,
                                 unsigned hopLimit, const std::array<Byte, 16>* source,
                                 const std::array<Byte, 16>* destination) {
    IcmpSummary out;
    out.version_ = version;
    out.observedBytes_ = n;
    if (version != 4 && version != 6)
        return out;
    auto shortMessage = [&]() {
        out.shape_ = complete ? IcmpShape::Malformed : IcmpShape::Incomplete;
        return out;
    };
    if (!p || n > 65535U) {
        out.shape_ = IcmpShape::Malformed;
        return out;
    }
    if (n < 4)
        return shortMessage();
    out.type_ = p[0];
    out.code_ = p[1];
    const bool v6 = version == 6;
    const unsigned type = out.type_;
    const bool echo = v6 ? (type == 128 || type == 129) : (type == 0 || type == 8);
    const bool error =
        v6 ? (type >= 1 && type <= 4) : (type == 3 || type == 5 || type == 11 || type == 12);
    const bool nd = v6 && type >= 133 && type <= 137;
    std::size_t header = 4;
    if (echo || error || nd)
        header = 8;
    if (nd && type == 134)
        header = 16;
    if (nd && (type == 135 || type == 136))
        header = 24;
    if (nd && type == 137)
        header = 40;
    if (n < header)
        return shortMessage();
    out.headerBytes_ = header;
    out.shape_ = complete ? IcmpShape::Parsed : IcmpShape::Incomplete;
    if (echo) {
        if (out.code_ != 0)
            out.shape_ = IcmpShape::Malformed;
        out.identifier_ = read16(p + 4);
        out.sequence_ = read16(p + 6);
    }
    if ((!v6 && type == 3 && out.code_ == 4))
        out.mtu_ = read16(p + 6);
    if (v6 && type == 2) {
        out.mtu_ = read32(p + 4);
        if (out.code_ != 0)
            out.shape_ = IcmpShape::Malformed;
    }
    if (!v6 && type == 12)
        out.pointer_ = p[4];
    if (v6 && type == 4)
        out.pointer_ = read32(p + 4);
    if (error && n > 8) {
        // ICMP errors quote the invoking packet; total length can legitimately
        // exceed the quote. Only read its fixed header, not application data.
        const Byte* q = p + 8;
        const auto left = n - 8;
        const unsigned qv = q[0] >> 4U;
        if (qv == 4 && left >= 20) {
            const auto ihl = static_cast<std::size_t>(q[0] & 15U) * 4U;
            if (ihl >= 20 && ihl <= left && read16(q + 2) >= ihl) {
                out.quoteHeader_ = true;
                out.quotedVersion_ = 4;
                out.quotedProtocol_ = q[9];
            }
        } else if (qv == 6 && left >= 40) {
            out.quoteHeader_ = true;
            out.quotedVersion_ = 6;
            out.quotedProtocol_ = q[6]; // initial Next Header, not final L4
        }
    }
    if (nd) {
        out.neighborDiscovery_ = true;
        bool valid = complete && hopLimit == 255 && out.code_ == 0;
        if (type == 134)
            out.routerLifetime_ = read16(p + 6);
        if ((type == 135 || type == 136 || type == 137) && p[8] == 0xff)
            valid = false;
        std::size_t pos = header;
        while (pos < n) {
            if (n - pos < 2 || !p[pos + 1]) {
                valid = false;
                if (complete)
                    out.shape_ = IcmpShape::Malformed;
                break;
            }
            const auto len = static_cast<std::size_t>(p[pos + 1]) * 8U;
            if (len > n - pos || out.ndOptions_ == 256) {
                valid = false;
                if (complete)
                    out.shape_ = IcmpShape::Malformed;
                break;
            }
            if (p[pos] == 5) {
                if (len != 8)
                    valid = false;
                else
                    out.mtu_ = read32(p + pos + 4);
            }
            if (p[pos] == 3 && (len != 32 || p[pos + 2] > 128))
                valid = false;
            ++out.ndOptions_;
            pos += len;
        }
        out.ndHeaderValid_ = valid;
    }
    if (complete && (!v6 || (source && destination))) {
        std::uint32_t sum = 0;
        if (v6) {
            addWords(sum, source->data(), source->size());
            addWords(sum, destination->data(), destination->size());
            // IPv6 upper-layer length (32 bit) and Next Header (58).
            const std::array<Byte, 8> pseudo{
                {0, 0, static_cast<Byte>(n >> 8U), static_cast<Byte>(n), 0, 0, 0, 58}};
            addWords(sum, pseudo.data(), pseudo.size());
        }
        addWords(sum, p, n);
        out.checksum_ = sum == 0xffffU ? IcmpChecksum::Valid : IcmpChecksum::Invalid;
    }
    if (nd && out.checksum_ != IcmpChecksum::Valid)
        out.ndHeaderValid_ = false;
    return out;
}

std::string IcmpSummary::describe() const {
    const char* state = shape_ == IcmpShape::Parsed       ? "parsed"
                        : shape_ == IcmpShape::Incomplete ? "incomplete"
                        : shape_ == IcmpShape::Malformed  ? "malformed"
                                                          : "unsupported";
    std::string s = "L3 ICMPv" + std::to_string(version_) + " " + kind(version_, type_) +
                    " type=" + std::to_string(type_) + " code=" + std::to_string(code_) +
                    " header bytes=" + std::to_string(headerBytes_) +
                    " observed bytes=" + std::to_string(observedBytes_) + " structure=" + state +
                    " checksum=" +
                    (checksum_ == IcmpChecksum::Valid     ? "valid"
                     : checksum_ == IcmpChecksum::Invalid ? "mismatch (capture offload possible)"
                                                          : "not checked");
    if (identifier_)
        s += " id=" + std::to_string(*identifier_);
    if (sequence_)
        s += " sequence=" + std::to_string(*sequence_);
    if (mtu_)
        s += " advertised MTU=" + std::to_string(*mtu_);
    if (pointer_)
        s += " parameter pointer=" + std::to_string(*pointer_);
    if (quoteHeader_)
        s += " quoted IPv" + std::to_string(quotedVersion_) +
             " initial protocol=" + std::to_string(quotedProtocol_);
    if (routerLifetime_)
        s += " router lifetime=" + std::to_string(*routerLifetime_);
    if (neighborDiscovery_)
        s += " ND options=" + std::to_string(ndOptions_) +
             (ndHeaderValid_ ? " basic checks passed (not authenticated)"
                             : " basic checks incomplete/failed");
    return s;
}
} // namespace netops
