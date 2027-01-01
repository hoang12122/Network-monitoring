#include "eye_horus/Layer2.h"
#include "ArpPacketParser.h"
#include "PacketLayers.h"
#include "PcapInspector.h"
#include "eye_horus/Platform.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <tuple>
#ifdef _WIN32
#include <winsock2.h>

#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
namespace eyehorus {
namespace {
using Byte = unsigned char;
unsigned u16(const Byte* p) {
    return (unsigned(p[0]) << 8U) | p[1];
}
std::string macText(const Byte* p) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned i = 0; i < 6; ++i) {
        if (i)
            out << ':';
        out << std::setw(2) << unsigned(p[i]);
    }
    return out.str();
}
bool unicast(const Byte* p) {
    return !(p[0] & 1U) && std::any_of(p, p + 6, [](Byte b) { return b != 0; });
}
int hex(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}
bool validMac(const std::string& s) {
    if (s.size() != 17)
        return false;
    std::array<Byte, 6> b{};
    for (unsigned i = 0; i < 6; ++i) {
        const auto a = hex(s[i * 3]), c = hex(s[i * 3 + 1]);
        if (a < 0 || c < 0 || (i < 5 && s[i * 3 + 2] != ':'))
            return false;
        b[i] = static_cast<Byte>(a * 16 + c);
    }
    return unicast(b.data());
}
bool ipUsable(const std::string& s) {
    auto ip = canonicalEvidenceAddress(s);
    return ip && *ip == s && s != "0.0.0.0" && s != "::" && s != "255.255.255.255" &&
           s.rfind("ff", 0) != 0 && ([&] {
               if (s.find(':') != std::string::npos)
                   return true;
               auto first = std::stoul(s.substr(0, s.find('.')));
               return first < 224 && first > 0;
           })();
}
std::string ip6(const Byte* p) {
    std::ostringstream out;
    out << std::hex;
    for (unsigned i = 0; i < 8; ++i) {
        if (i)
            out << ':';
        out << u16(p + 2 * i);
    }
    auto a = canonicalEvidenceAddress(out.str());
    return a.value_or("");
}
bool vlanValid(const std::string& s) {
    if (s == "untagged" || s == "unknown")
        return true;
    if (s.empty() || s.size() > 19)
        return false;
    unsigned count = 0, v = 0, digits = 0;
    for (char c : s) {
        if (c == '/') {
            if (!digits || v > 4094 || ++count >= 4)
                return false;
            v = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            if ((digits && v == 0) || ++digits > 4)
                return false;
            v = v * 10 + unsigned(c - '0');
        } else
            return false;
    }
    return digits && v <= 4094;
}
using Key = std::tuple<std::string, std::string, std::string, std::string, std::string>;
void collect(std::map<Key, MacEvidence>& rows, MacEvidence e) {
    if (!validEvidence(e))
        throw std::invalid_argument("invalid MAC evidence");
    Key k{e.scope, e.vlan, e.mac, e.address, e.source};
    auto i = rows.find(k);
    if (i == rows.end()) {
        if (rows.size() >= 40000)
            throw std::runtime_error("evidence limit");
        rows.emplace(std::move(k), std::move(e));
    } else
        ++i->second.observations;
}
std::vector<MacEvidence> values(std::map<Key, MacEvidence>& rows) {
    std::vector<MacEvidence> r;
    for (auto& entry : rows)
        r.push_back(std::move(entry.second));
    return r;
}
class Sink : public std::streambuf {
    int_type overflow(int_type c) override {
        return traits_type::not_eof(c);
    }
};
} // namespace
std::optional<std::string> canonicalEvidenceAddress(const std::string& address) {
    if (auto a = canonicalAddress(address))
        return a;
    // Link-local addresses are valid evidence only within the separately stored scope.
    if (address.empty() || address.size() > 45 || address.find('%') != std::string::npos ||
        address.find('\0') != std::string::npos)
        return {};
    unsigned char b[16]{};
    char text[46]{};
#ifdef _WIN32
    if (InetPtonA(AF_INET6, address.c_str(), b) != 1 || b[0] != 254 || (b[1] & 192) != 128 ||
        !InetNtopA(AF_INET6, b, text, sizeof text))
        return {};
#else
    if (inet_pton(AF_INET6, address.c_str(), b) != 1 || b[0] != 254 || (b[1] & 192) != 128 ||
        !inet_ntop(AF_INET6, b, text, sizeof text))
        return {};
#endif
    return std::string(text);
}
bool validScope(const std::string& s) {
    return !s.empty() && s.size() <= 96 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '-' || c == '_' || c == '.' || c == ':' || c == '/';
    });
}
bool validEvidence(const MacEvidence& e) {
    if (!validScope(e.scope) || !vlanValid(e.vlan) || !validMac(e.mac) || !e.observations ||
        e.observations > 1000000)
        return false;
    if (e.source == "ethernet" || e.source == "lldp" || e.source == "cdp" ||
        e.source == "bridge-fdb" || e.source == "wifi-bssid")
        return e.address.empty();
    if (e.source == "arp")
        return ipUsable(e.address) && e.address.find(':') == std::string::npos;
    if (e.source == "ndp")
        return ipUsable(e.address) && e.address.find(':') != std::string::npos;
    return (e.source == "neighbor" || e.source == "os-neighbor") && ipUsable(e.address);
}
std::vector<MacEvidence> frameEvidence(const Byte* b, std::size_t n, std::size_t wire, int link,
                                       const std::string& scope) {
    std::vector<MacEvidence> out;
    if (!validScope(scope) || link != 1 || !b || n < 14 || n > wire || n > 262144 ||
        !unicast(b + 6))
        return out;
    std::size_t pos = 14;
    unsigned type = u16(b + 12), tags = 0;
    std::string vlan;
    while (type == 0x8100 || type == 0x88a8 || type == 0x9100) {
        if (++tags > 4 || n - pos < 4)
            return {};
        const auto id = u16(b + pos) & 4095U;
        if (id == 4095)
            return {};
        if (!vlan.empty())
            vlan += '/';
        vlan += std::to_string(id);
        type = u16(b + pos + 2);
        pos += 4;
    }
    if (vlan.empty())
        vlan = "untagged";
    const auto mac = macText(b + 6);
    const auto emit = [&](const std::string& kind, const std::string& ip = "") {
        MacEvidence e{scope, vlan, mac, ip, kind, 1};
        if (validEvidence(e))
            out.push_back(std::move(e));
    };
    emit("ethernet"); // never associate a routed IP header with this source MAC
    if (type == 0x806) {
        auto a = ArpPacketParser::parseEthernet(b, n);
        if (a && a->senderMac() == mac)
            emit("arp", a->senderIp());
    }
    if (type == 0x88cc || type <= 1500) {
        const auto p = netops::PacketLayers::inspect(b, n, wire, link);
        if (!p.malformed() && !p.incomplete() && p.hasNeighbor() && p.neighborMac() == mac &&
            p.neighborTtl() > 0) {
            if (p.app() == netops::AppProtocol::Lldp)
                emit("lldp");
            if (p.app() == netops::AppProtocol::Cdp)
                emit("cdp");
        }
    }
    // Direct IPv6 Neighbor Solicitation / Advertisement only. No fragments or extension headers.
    if (type == 0x86dd && n - pos >= 40 && (b[pos] >> 4U) == 6 && b[pos + 6] == 58 &&
        b[pos + 7] == 255) {
        const auto len = u16(b + pos + 4);
        if (len < 24 || len > n - pos - 40)
            return out;
        const auto* icmp = b + pos + 40;
        if ((icmp[0] != 135 && icmp[0] != 136) || icmp[1] != 0)
            return out;
        std::array<Byte, 16> src{}, dst{};
        std::copy_n(b + pos + 8, 16, src.begin());
        std::copy_n(b + pos + 24, 16, dst.begin());
        const auto parsed = netops::IcmpDecoder::inspect(icmp, len, 6, true, 255, &src, &dst);
        if (!parsed.ndHeaderValid() || parsed.checksumState() != netops::IcmpChecksum::Valid ||
            !ipUsable(ip6(src.data())))
            return out;
        const unsigned wanted = icmp[0] == 135 ? 1U : 2U;
        const auto ip = ip6(icmp[0] == 135 ? src.data() : icmp + 8);
        unsigned matches = 0, seen = 0;
        for (std::size_t i = 24; i < len;) {
            if (len - i < 2 || !icmp[i + 1])
                return out;
            const std::size_t bytes = 8U * icmp[i + 1];
            if (bytes > len - i)
                return out;
            if (icmp[i] == wanted) {
                ++seen;
                if (bytes == 8 && std::equal(icmp + i + 2, icmp + i + 8, b + 6))
                    ++matches;
            }
            i += bytes;
        }
        if (seen == 1 && matches == 1)
            emit("ndp", ip); // advertisement is unauthenticated, may be proxy ND
    }
    return out;
}
std::vector<MacEvidence> captureEvidence(const std::string& path, const std::string& scope) {
    if (!validScope(scope) || scope.size() > 64)
        throw std::invalid_argument("scope must be 1-64 safe characters");
    std::map<Key, MacEvidence> rows;
    Sink sink;
    std::ostream out(&sink);
    const bool ok = netops::PcapInspector::inspectFile(
        path, out,
        [&](const Byte* b, std::size_t n, std::size_t wire, int link, const std::string& iface) {
            for (auto& e : frameEvidence(b, n, wire, link, scope + ":" + iface))
                collect(rows, std::move(e));
        });
    if (!ok)
        throw std::runtime_error("invalid/unsupported capture; no evidence committed");
    return values(rows);
}
std::vector<MacEvidence> importEvidence(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot open evidence TSV");
    in.seekg(0, std::ios::end);
    auto size = in.tellg();
    if (size < 0 || size > 4 * 1024 * 1024)
        throw std::invalid_argument("evidence file size");
    in.seekg(0);
    std::string line;
    const auto get = [&] {
        if (!std::getline(in, line))
            return false;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.size() > 512)
            throw std::invalid_argument("line too long");
        return true;
    };
    if (!get() || line != "scope\tvlan\tmac\taddress\tsource")
        throw std::invalid_argument("invalid evidence header");
    std::map<Key, MacEvidence> rows;
    std::size_t count = 0;
    while (get()) {
        if (++count > 40000)
            throw std::invalid_argument("row limit");
        std::vector<std::string> p;
        std::size_t start = 0;
        for (;;) {
            auto end = line.find('\t', start);
            p.push_back(line.substr(start, end - start));
            if (end == std::string::npos)
                break;
            start = end + 1;
        }
        if (p.size() != 5 || (p[4] != "neighbor" && p[4] != "bridge-fdb" && p[4] != "wifi-bssid"))
            throw std::invalid_argument("only explicit neighbor/FDB/BSSID imports");
        if (p[3] == "-")
            p[3].clear();
        std::transform(p[2].begin(), p[2].end(), p[2].begin(), [](char c) {
            return c >= 'A' && c <= 'F' ? static_cast<char>(c - 'A' + 'a') : c;
        });
        if (!p[3].empty()) {
            auto a = canonicalEvidenceAddress(p[3]);
            if (!a)
                throw std::invalid_argument("invalid IP");
            p[3] = *a;
        }
        collect(rows, {p[0], p[1], p[2], p[3], p[4], 1});
    }
    if (!in.eof())
        throw std::runtime_error("evidence read failure");
    return values(rows);
}
std::vector<MacEvidence> parseArpCache(std::istream& in, const std::string& iface,
                                       const std::string& scope) {
    if (!validScope(scope) || iface.empty() || iface.size() > 15 ||
        !std::all_of(iface.begin(), iface.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '-' || c == '_' || c == '.';
        }))
        throw std::invalid_argument("invalid local interface/scope");
    std::string line;
    if (!std::getline(in, line) || line.find("IP address") != 0)
        throw std::runtime_error("unknown ARP cache format");
    std::map<Key, MacEvidence> rows;
    std::size_t count = 0;
    while (std::getline(in, line)) {
        if (++count > 40000 || line.size() > 512)
            throw std::runtime_error("ARP cache limits");
        std::istringstream row(line);
        std::string ip, hw, flags, mac, mask, dev, extra;
        if (!(row >> ip >> hw >> flags >> mac >> mask >> dev) || (row >> extra) || dev != iface ||
            hw != "0x1")
            continue;
        std::size_t end = 0;
        unsigned long f = 0;
        try {
            f = std::stoul(flags, &end, 0);
        } catch (const std::exception&) {
            continue;
        }
        if (end != flags.size() || !(f & 2U))
            continue; // ATF_COM: complete cached entry
        auto addr = canonicalAddress(ip);
        if (!addr || addr->find(':') != std::string::npos)
            continue;
        MacEvidence e{scope, "unknown", mac, *addr, "os-neighbor", 1};
        if (validEvidence(e))
            collect(rows, std::move(e));
    }
    if (!in.eof())
        throw std::runtime_error("ARP cache read error");
    return values(rows);
}
std::vector<MacEvidence> readLocalArpCache(const std::string& iface, const std::string& scope) {
#ifdef __linux__
    std::ifstream in("/proc/net/arp");
    if (!in)
        throw std::runtime_error("local ARP cache unavailable");
    return parseArpCache(in, iface, scope);
#else
    (void)iface;
    (void)scope;
    throw std::runtime_error(
        "local ARP cache collector currently Linux only; use explicit metadata import");
#endif
}
} // namespace eyehorus
