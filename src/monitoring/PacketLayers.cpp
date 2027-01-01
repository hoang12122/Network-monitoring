#include "PacketLayers.h"
#include "SnmpDecoder.h"
#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace netops {
namespace {
using Byte = unsigned char;
unsigned u16(const Byte* p) {
    return (static_cast<unsigned>(p[0]) << 8U) | p[1];
}
std::uint32_t u32(const Byte* p) {
    return (static_cast<std::uint32_t>(u16(p)) << 16U) | u16(p + 2);
}
std::string macText(const std::array<Byte, 6>& value) {
    std::ostringstream s;
    s << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i) {
            s << ':';
        }
        s << std::setw(2) << static_cast<unsigned>(value[i]);
    }
    return s.str();
}
std::string ipText(const std::array<Byte, 16>& value, unsigned version) {
    std::ostringstream s;
    if (version == 4) {
        for (std::size_t i = 0; i < 4; ++i) {
            if (i) {
                s << '.';
            }
            s << static_cast<unsigned>(value[i]);
        }
    } else if (version == 6) {
        s << std::hex;
        for (std::size_t i = 0; i < 16; i += 2) {
            if (i) {
                s << ':';
            }
            s << u16(value.data() + i);
        }
    } else {
        return "N/A";
    }
    return s.str();
}
bool starts(const Byte* p, std::size_t n, const char* s) {
    const auto len = std::strlen(s);
    return n >= len && std::memcmp(p, s, len) == 0;
}
// Validate name encoding, including bounded backward compression references.
// Do not decode or retain names.
bool dnsName(const Byte* p, std::size_t n, std::size_t& pos) {
    std::size_t at = pos, resume = 0, expanded = 0;
    for (unsigned depth = 0; depth < 128; ++depth) {
        if (at >= n) {
            return false;
        }
        const unsigned len = p[at++];
        if (len == 0) {
            pos = resume ? resume : at;
            return expanded <= 255;
        }
        if ((len & 0xc0U) == 0xc0U) {
            if (at >= n) {
                return false;
            }
            const std::size_t offset = ((len & 63U) << 8U) | p[at++];
            if (offset < 12 || offset >= at - 2) {
                return false;
            }
            if (!resume) {
                resume = at;
            }
            at = offset;
        } else {
            if (len > 63 || len > n - at || expanded + len + 1 > 254) {
                return false;
            }
            expanded += len + 1;
            at += len;
        }
    }
    return false;
}
bool dns(const Byte* p, std::size_t n) {
    if (!p || n < 12 || n > 65535) {
        return false;
    }
    const unsigned q = u16(p + 4), rr = u16(p + 6) + u16(p + 8) + u16(p + 10);
    if (q > 32 || rr > 256 || ((p[2] >> 3U) & 15U) > 6) {
        return false;
    }
    std::size_t at = 12;
    for (unsigned i = 0; i < q; ++i) {
        if (!dnsName(p, n, at) || n - at < 4) {
            return false;
        }
        at += 4;
    }
    for (unsigned i = 0; i < rr; ++i) {
        if (!dnsName(p, n, at) || n - at < 10) {
            return false;
        }
        const auto len = u16(p + at + 8);
        at += 10;
        if (len > n - at) {
            return false;
        }
        at += len;
    }
    return at == n && (q || rr || (p[2] & 0x80U));
}
bool httpStart(const Byte* p, std::size_t n) {
    // Classification only. Never copy request target, header or body.
    if (starts(p, n, "HTTP/1.0 ") || starts(p, n, "HTTP/1.1 ")) {
        return n >= 13 && p[9] >= '1' && p[9] <= '5' && p[10] >= '0' && p[10] <= '9' &&
               p[11] >= '0' && p[11] <= '9' && p[12] == ' ';
    }
    bool method = false;
    for (const char* s :
         {"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}) {
        method = method || starts(p, n, s);
    }
    if (!method) {
        return false;
    }
    const auto max = std::min<std::size_t>(n, 512);
    for (std::size_t i = 0; i + 11 <= max; ++i) {
        if (starts(p + i, max - i, " HTTP/1.0\r\n") || starts(p + i, max - i, " HTTP/1.1\r\n")) {
            return true;
        }
        if (p[i] < 32 || p[i] == 127) {
            return false;
        }
    }
    return false;
}
bool lldp(const Byte* p, std::size_t n, std::uint16_t& ttl) {
    std::size_t at = 0;
    unsigned required = 1;
    for (unsigned i = 0; i < 128 && n - at >= 2; ++i) {
        const unsigned h = u16(p + at), kind = h >> 9U, len = h & 511U;
        at += 2;
        if (len > n - at) {
            return false;
        }
        if (required <= 3) {
            if (kind != required) {
                return false;
            }
            if (kind <= 2 && (len < 2 || p[at] == 0 || p[at] > 7)) {
                return false;
            }
            if (kind == 3) {
                if (len != 2) {
                    return false;
                }
                ttl = static_cast<std::uint16_t>(u16(p + at));
            }
            ++required;
        } else if (kind == 0) {
            return len == 0;
        } else if (kind <= 3) {
            return false;
        }
        at += len;
    }
    return false;
}
bool cdp(const Byte* p, std::size_t n, std::uint16_t& ttl) {
    if (n < 4 || (p[0] != 1 && p[0] != 2)) {
        return false;
    }
    ttl = p[1];
    std::size_t at = 4;
    bool device = false, port = false;
    for (unsigned i = 0; i < 128 && at < n; ++i) {
        if (n - at < 4) {
            return false;
        }
        const auto kind = u16(p + at), len = u16(p + at + 2);
        if (len < 4 || len > n - at) {
            return false;
        }
        if (kind == 1 && len > 4) {
            device = true;
        }
        if (kind == 3 && len > 4) {
            port = true;
        }
        at += len;
    }
    return at == n && device && port;
}
AppProtocol application(const Byte* p, std::size_t n, unsigned proto, unsigned a, unsigned b) {
    auto port = [&](unsigned x) { return a == x || b == x; };
    if (proto == 17) {
        if (port(53) && dns(p, n)) {
            return AppProtocol::Dns;
        }
        if (port(67) || port(68)) {
            if (n >= 240 && (p[0] == 1 || p[0] == 2) && p[2] <= 16 && p[236] == 99 &&
                p[237] == 130 && p[238] == 83 && p[239] == 99) {
                return AppProtocol::Dhcp;
            }
        }
        if (port(123) && n >= 48 && ((p[0] >> 3U) & 7U) >= 3 && ((p[0] >> 3U) & 7U) <= 4 &&
            (p[0] & 7U) != 0) {
            return AppProtocol::NtpCandidate;
        }
    } else if (proto == 6) {
        if (port(53) && n >= 2 && u16(p) == n - 2 && dns(p + 2, n - 2)) {
            return AppProtocol::Dns;
        }
        if (n >= 5 && p[0] >= 20 && p[0] <= 24 && p[1] == 3 && p[2] <= 4 && u16(p + 3) > 0 &&
            u16(p + 3) <= 18432 && u16(p + 3) <= n - 5) {
            return AppProtocol::TlsRecord;
        }
        if (httpStart(p, n)) {
            return AppProtocol::HttpStart;
        }
        if (starts(p, n, "SSH-2.0-") || starts(p, n, "SSH-1.99-")) {
            return AppProtocol::SshBanner;
        }
    }
    return AppProtocol::Unknown;
}
} // namespace
const char* PacketLayers::name(AppProtocol app) {
    constexpr std::array<const char*, static_cast<std::size_t>(AppProtocol::Count)> names{
        {"Unknown", "DNS message", "TLS record candidate", "HTTP/1 start-line", "DHCP header",
         "SSH banner", "NTP candidate", "SNMP BER/USM metadata", "LLDP", "CDP"}};
    const auto i = static_cast<std::size_t>(app);
    return i < names.size() ? names[i] : "Unknown";
}
bool PacketLayers::validDnsEnvelope(const Byte* p, std::size_t n) {
    return dns(p, n);
}
std::string LayerAnalysis::neighborMac() const {
    if (!neighbor_) {
        return {};
    }
    return macText(neighborMac_);
}
std::string LayerAnalysis::sourceAddress() const {
    return ipVersion_ ? ipText(sourceIp_, ipVersion_) : std::string();
}
std::string LayerAnalysis::destinationAddress() const {
    return ipVersion_ ? ipText(destinationIp_, ipVersion_) : std::string();
}
std::vector<std::string> LayerAnalysis::describe() const {
    std::vector<std::string> lines;
    std::ostringstream l2;
    l2 << "L2 bytes=" << layer2_ << " EtherType=0x" << std::hex << etherType_ << std::dec
       << " VLAN tags=" << vlanCount_;
    for (unsigned i = 0; i < vlanCount_; ++i) {
        l2 << " VLAN[" << i << "]=" << vlans_[i];
    }
    if (ethernet_) {
        l2 << " src=" << macText(sourceMac_) << " dst=" << macText(destinationMac_);
    }
    lines.push_back(l2.str());
    if (ipVersion_) {
        lines.push_back(
            "L3 IPv" + std::to_string(ipVersion_) + " src=" + ipText(sourceIp_, ipVersion_) +
            " dst=" + ipText(destinationIp_, ipVersion_) +
            " header bytes=" + std::to_string(layer3_) + " TTL/hop-limit=" + std::to_string(ttl_) +
            " DSCP=" + std::to_string(dscp_) + " ECN=" + std::to_string(ecn_) +
            " fragment=" + (fragment_ ? "yes" : "no"));
    } else {
        lines.push_back("L3 non-IP/unsupported; header bytes=" + std::to_string(layer3_));
    }
    std::string l4 =
        "L4 protocol=" + std::to_string(protocol_) + " header bytes=" + std::to_string(layer4_);
    if (layer4_ && (protocol_ == 6 || protocol_ == 17)) {
        l4 += " ports=" + std::to_string(sourcePort_) + "->" + std::to_string(destinationPort_);
    }
    if (layer4_ && protocol_ == 6) {
        l4 += " TCP flags=" + std::to_string(tcpFlags_) +
              " options=" + std::to_string(tcpOptions_) + " seq=" + std::to_string(tcpSeq_) +
              " ack=" + std::to_string(tcpAck_) + " window=" + std::to_string(tcpWindow_);
    }
    if (layer4_ && protocol_ == 17) {
        l4 += " UDP length=" + std::to_string(transportLength_);
    }
    if (icmp_) {
        lines.push_back(icmp_->describe());
    } else {
        lines.push_back(l4);
    }
    std::string l7 = "L5-L7 observation=" + std::string(PacketLayers::name(app_)) +
                     " observed application bytes=" + std::to_string(applicationBytes_);
    if (app_ == AppProtocol::Dns) {
        l7 += " DNS questions=" + std::to_string(dnsQuestions_) +
              " answers=" + std::to_string(dnsAnswers_) + " rcode=" + std::to_string(dnsRcode_);
    }
    if (app_ == AppProtocol::TlsRecord) {
        l7 += " TLS record type=" + std::to_string(tlsType_) +
              " declared length=" + std::to_string(tlsLength_);
    }
    if (app_ == AppProtocol::HttpStart && httpStatus_) {
        l7 += " HTTP status=" + std::to_string(httpStatus_);
    }
    if (app_ == AppProtocol::SnmpEnvelope) {
        l7 += " " + snmpDescription_;
    }
    if (neighbor_) {
        l7 += " observed peer MAC=" + neighborMac() +
              " advertised TTL=" + std::to_string(neighborTtl_);
    }
    lines.push_back(l7);
    lines.push_back("Bounds: " + std::string(malformed_    ? "malformed"
                                             : incomplete_ ? "incomplete"
                                                           : "parsed headers"));
    return lines;
}
LayerAnalysis PacketLayers::inspect(const Byte* b, std::size_t n, std::size_t wire, int link) {
    LayerAnalysis r;
    r.incomplete_ = n < wire;
    auto bad = [&]() {
        r.malformed_ = true;
        return r;
    };
    auto shortFrame = [&]() {
        if (n < wire) {
            r.incomplete_ = true;
            return r;
        }
        return bad();
    };
    if (!b || !n || n > wire || n > 262144) {
        return bad();
    }
    std::size_t pos = 0, end = n;
    unsigned type = 0;
    if (link == 1) {
        if (n < 14) {
            return shortFrame();
        }
        type = u16(b + 12);
        pos = 14;
        r.ethernet_ = true;
        std::copy_n(b, 6, r.destinationMac_.begin());
        std::copy_n(b + 6, 6, r.sourceMac_.begin());
    } else if (link == 113) {
        if (n < 16) {
            return shortFrame();
        }
        type = u16(b + 14);
        pos = 16;
    } else if (link == 276) {
        if (n < 20) {
            return shortFrame();
        }
        type = u16(b);
        pos = 20;
    } else if (link == 0 || link == 108) {
        if (n < 5) {
            return shortFrame();
        }
        pos = 4;
        type = (b[pos] >> 4U) == 4 ? 0x800 : (b[pos] >> 4U) == 6 ? 0x86dd : 0;
    } else if (link == 12 || link == 101) {
        type = (b[0] >> 4U) == 4 ? 0x800 : (b[0] >> 4U) == 6 ? 0x86dd : 0;
    } else {
        return r;
    }
    while (type == 0x8100 || type == 0x88a8 || type == 0x9100) {
        if (r.vlanCount_ >= 4) {
            return bad();
        }
        if (n - pos < 4) {
            return shortFrame();
        }
        r.vlans_[r.vlanCount_++] = static_cast<std::uint16_t>(u16(b + pos) & 0x0fffU);
        type = u16(b + pos + 2);
        pos += 4;
    }
    r.layer2_ = pos;
    r.etherType_ = static_cast<std::uint16_t>(type);
    if (link == 1 && (type == 0x88cc || type <= 1500)) {
        bool valid = false;
        AppProtocol app = AppProtocol::Unknown;
        if (type == 0x88cc) {
            valid = lldp(b + pos, n - pos, r.neighborTtl_);
            app = AppProtocol::Lldp;
        } else if (type <= wire - pos && type >= 8 && n - pos >= 8 && b[pos] == 0xaa &&
                   b[pos + 1] == 0xaa && b[pos + 2] == 3 && b[pos + 3] == 0 && b[pos + 4] == 0 &&
                   b[pos + 5] == 0x0c && u16(b + pos + 6) == 0x2000) {
            if (type > n - pos) {
                return shortFrame();
            }
            valid = cdp(b + pos + 8, type - 8, r.neighborTtl_);
            app = AppProtocol::Cdp;
        }
        if (app != AppProtocol::Unknown) {
            if (!valid) {
                return shortFrame();
            }
            r.app_ = app;
            r.neighbor_ = true;
            std::copy_n(b + 6, 6, r.neighborMac_.begin());
        }
        return r;
    }
    if (type == 0x806) {
        if (n - pos < 8) {
            return shortFrame();
        }
        const unsigned len = 8U + 2U * b[pos + 4] + 2U * b[pos + 5];
        if (len > n - pos) {
            return shortFrame();
        }
        r.layer3_ = len;
        return r;
    }
    const std::size_t ipStart = pos;
    bool completeIp = false, effectiveV6Endpoints = true;
    if (type == 0x800) {
        if (n - pos < 20) {
            return shortFrame();
        }
        if ((b[pos] >> 4U) != 4) {
            return bad();
        }
        r.ipVersion_ = 4;
        const unsigned ihl = (b[pos] & 15U) * 4U, total = u16(b + pos + 2);
        if (ihl < 20 || total < ihl || total > wire - pos) {
            return bad();
        }
        if (ihl > n - pos) {
            return shortFrame();
        }
        completeIp = total <= n - pos;
        end = pos + std::min<std::size_t>(total, n - pos);
        r.ttl_ = b[pos + 8];
        r.protocol_ = b[pos + 9];
        r.dscp_ = b[pos + 1] >> 2U;
        r.ecn_ = b[pos + 1] & 3U;
        std::copy_n(b + pos + 12, 4, r.sourceIp_.begin());
        std::copy_n(b + pos + 16, 4, r.destinationIp_.begin());
        const auto frag = u16(b + pos + 6);
        r.fragment_ = (frag & 0x3fffU) != 0;
        pos += ihl;
        r.layer3_ = ihl;
        if (frag & 0x1fffU) {
            return r;
        }
    } else if (type == 0x86dd) {
        if (n - pos < 40) {
            return shortFrame();
        }
        if ((b[pos] >> 4U) != 6) {
            return bad();
        }
        r.ipVersion_ = 6;
        const auto payload = u16(b + pos + 4);
        r.protocol_ = b[pos + 6];
        r.ttl_ = b[pos + 7];
        const unsigned traffic = ((b[pos] & 15U) << 4U) | (b[pos + 1] >> 4U);
        r.dscp_ = traffic >> 2U;
        r.ecn_ = traffic & 3U;
        std::copy_n(b + pos + 8, 16, r.sourceIp_.begin());
        std::copy_n(b + pos + 24, 16, r.destinationIp_.begin());
        pos += 40;
        r.layer3_ = 40;
        if (!payload) {
            return r;
        }
        if (payload > wire - pos) {
            return bad();
        }
        completeIp = payload <= n - pos;
        end = pos + std::min<std::size_t>(payload, n - pos);
        for (unsigned depth = 0; r.protocol_ == 0 || r.protocol_ == 43 || r.protocol_ == 44 ||
                                 r.protocol_ == 60 || r.protocol_ == 51;
             ++depth) {
            if (depth >= 8) {
                return bad();
            }
            if (r.protocol_ == 43 || r.protocol_ == 60) {
                effectiveV6Endpoints = false;
            }
            if (end - pos < 2) {
                return shortFrame();
            }
            const auto next = b[pos];
            const auto len = r.protocol_ == 44   ? 8U
                             : r.protocol_ == 51 ? (static_cast<unsigned>(b[pos + 1]) + 2U) * 4U
                                                 : (static_cast<unsigned>(b[pos + 1]) + 1U) * 8U;
            if (len > end - pos) {
                return shortFrame();
            }
            bool nonInitial = false;
            if (r.protocol_ == 44) {
                const auto f = u16(b + pos + 2);
                r.fragment_ = true;
                nonInitial = (f & 0xfff8U) != 0;
            }
            pos += len;
            r.layer3_ = pos - ipStart;
            r.protocol_ = next;
            if (nonInitial) {
                return r;
            }
        }
    } else {
        return r;
    }
    if (r.protocol_ == 6) {
        if (end - pos < 20) {
            return r.fragment_ ? r : shortFrame();
        }
        const auto h = (b[pos + 12] >> 4U) * 4U;
        if (h < 20) {
            return bad();
        }
        if (h > end - pos) {
            return r.fragment_ ? r : shortFrame();
        }
        r.sourcePort_ = static_cast<std::uint16_t>(u16(b + pos));
        r.destinationPort_ = static_cast<std::uint16_t>(u16(b + pos + 2));
        r.tcpFlags_ = b[pos + 13];
        r.tcpSeq_ = u32(b + pos + 4);
        r.tcpAck_ = u32(b + pos + 8);
        r.tcpWindow_ = u16(b + pos + 14);
        r.layer4_ = h;
        for (std::size_t i = 20; i < h;) {
            const unsigned opt = b[pos + i++];
            if (opt == 0) {
                break;
            }
            ++r.tcpOptions_;
            if (opt == 1) {
                continue;
            }
            if (i >= h) {
                return bad();
            }
            const unsigned len = b[pos + i++];
            if (len < 2 || len - 2 > h - i) {
                return bad();
            }
            i += len - 2;
        }
        pos += h;
    } else if (r.protocol_ == 17) {
        if (end - pos < 8) {
            return r.fragment_ ? r : shortFrame();
        }
        const auto len = u16(b + pos + 4);
        if (len < 8) {
            return bad();
        }
        if (len > end - pos && !r.fragment_) {
            if (!r.incomplete_) {
                return bad();
            }
            return r;
        }
        r.sourcePort_ = static_cast<std::uint16_t>(u16(b + pos));
        r.destinationPort_ = static_cast<std::uint16_t>(u16(b + pos + 2));
        r.layer4_ = 8;
        r.transportLength_ = len;
        end = pos + std::min<std::size_t>(len, end - pos);
        pos += 8;
    } else if ((r.ipVersion_ == 4 && r.protocol_ == 1) ||
               (r.ipVersion_ == 6 && r.protocol_ == 58)) {
        r.icmp_ = IcmpDecoder::inspect(b + pos, end - pos, r.ipVersion_, completeIp && !r.fragment_,
                                       r.ttl_, effectiveV6Endpoints ? &r.sourceIp_ : nullptr,
                                       effectiveV6Endpoints ? &r.destinationIp_ : nullptr);
        if (r.icmp_->shape() == IcmpShape::Malformed) {
            r.malformed_ = true;
        }
        if (r.icmp_->shape() == IcmpShape::Incomplete) {
            r.incomplete_ = true;
        }
        return r;
    } else {
        return r;
    }
    r.applicationBytes_ = end - pos;
    if (!r.fragment_ && !r.incomplete_) {
        r.app_ = application(b + pos, end - pos, r.protocol_, r.sourcePort_, r.destinationPort_);
        if (r.protocol_ == 17 && (r.sourcePort_ == 161 || r.sourcePort_ == 162 ||
                                  r.destinationPort_ == 161 || r.destinationPort_ == 162)) {
            const auto snmp = SnmpDecoder::inspect(b + pos, end - pos);
            if (snmp.valid()) {
                r.app_ = AppProtocol::SnmpEnvelope;
                r.snmpDescription_ = snmp.describe();
            }
        }
        if (r.app_ == AppProtocol::Dns) {
            const auto* dnsHeader = b + pos + (r.protocol_ == 6 ? 2 : 0);
            r.dnsQuestions_ = u16(dnsHeader + 4);
            r.dnsAnswers_ = u16(dnsHeader + 6);
            r.dnsRcode_ = dnsHeader[3] & 15U;
        }
        if (r.app_ == AppProtocol::TlsRecord) {
            r.tlsType_ = b[pos];
            r.tlsLength_ = u16(b + pos + 3);
        }
        if (r.app_ == AppProtocol::HttpStart &&
            (starts(b + pos, end - pos, "HTTP/1.0 ") || starts(b + pos, end - pos, "HTTP/1.1 "))) {
            r.httpStatus_ =
                (b[pos + 9] - '0') * 100U + (b[pos + 10] - '0') * 10U + (b[pos + 11] - '0');
        }
    }
    return r;
}
} // namespace netops
