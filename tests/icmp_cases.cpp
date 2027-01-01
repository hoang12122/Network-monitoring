#include "IcmpDecoder.h"
#include "PacketLayers.h"
#include <algorithm>
#include <array>
#include <iostream>
#include <random>
#include <stdexcept>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
using netops::IcmpChecksum;
using netops::IcmpDecoder;
using netops::IcmpShape;
void require(bool yes, const char* text) {
    if (!yes)
        throw std::runtime_error(text);
}
void put16(Bytes& b, std::size_t at, unsigned n) {
    b.at(at) = static_cast<std::uint8_t>(n >> 8U);
    b.at(at + 1) = static_cast<std::uint8_t>(n);
}
unsigned referenceChecksum(const Bytes& b) {
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < b.size(); ++i)
        sum += static_cast<unsigned>(b[i]) << ((i & 1U) ? 0U : 8U);
    while (sum >> 16U)
        sum = (sum & 0xffffU) + (sum >> 16U);
    return static_cast<unsigned>(~sum) & 0xffffU;
}
const std::array<std::uint8_t, 16> source{
    {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
const std::array<std::uint8_t, 16> destination{
    {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
void sign6(Bytes& message) {
    put16(message, 2, 0);
    Bytes p(source.begin(), source.end());
    p.insert(p.end(), destination.begin(), destination.end());
    const auto n = message.size();
    p.insert(p.end(),
             {0, 0, static_cast<std::uint8_t>(n >> 8U), static_cast<std::uint8_t>(n), 0, 0, 0, 58});
    p.insert(p.end(), message.begin(), message.end());
    put16(message, 2, referenceChecksum(p));
}
Bytes frame4(const Bytes& msg) {
    Bytes b(34, 0);
    b[12] = 8;
    b[14] = 0x45;
    b[22] = 64;
    b[23] = 1;
    put16(b, 16, static_cast<unsigned>(20 + msg.size()));
    b.insert(b.end(), msg.begin(), msg.end());
    return b;
}
Bytes frame6(const Bytes& msg, unsigned hop = 255) {
    Bytes b(54, 0);
    b[12] = 0x86;
    b[13] = 0xdd;
    b[14] = 0x60;
    b[20] = 58;
    b[21] = static_cast<std::uint8_t>(hop);
    put16(b, 18, static_cast<unsigned>(msg.size()));
    std::copy(source.begin(), source.end(), b.begin() + 22);
    std::copy(destination.begin(), destination.end(), b.begin() + 38);
    b.insert(b.end(), msg.begin(), msg.end());
    return b;
}
void echo4() {
    Bytes b{8, 0, 0xe5, 0xca, 0x12, 0x34, 0, 1};
    auto a = IcmpDecoder::inspect(b.data(), b.size(), 4, true, 64);
    require(a.shape() == IcmpShape::Parsed && a.checksumState() == IcmpChecksum::Valid,
            "known IPv4 checksum");
    require(a.identifier() == 0x1234 && a.sequence() == 1, "echo fields");
    b.push_back(0x41);
    put16(b, 2, 0);
    put16(b, 2, referenceChecksum(b));
    require(IcmpDecoder::inspect(b.data(), b.size(), 4, true, 64).checksumState() ==
                IcmpChecksum::Valid,
            "odd checksum");
    b.back() ^= 1;
    require(IcmpDecoder::inspect(b.data(), b.size(), 4, true, 64).checksumState() ==
                IcmpChecksum::Invalid,
            "changed byte");
    require(IcmpDecoder::inspect(b.data(), b.size(), 4, false, 64).checksumState() ==
                IcmpChecksum::NotChecked,
            "fragment not checked");
}
void errors() {
    Bytes b(8 + 20, 0);
    b[0] = 3;
    b[1] = 4;
    put16(b, 6, 1400);
    b[8] = 0x45;
    put16(b, 10, 1200);
    b[17] = 17;
    put16(b, 2, referenceChecksum(b));
    auto a = IcmpDecoder::inspect(b.data(), b.size(), 4, true, 64);
    require(a.mtu() == 1400U && a.hasQuotedHeader() && a.quotedProtocol() == 17,
            "IPv4 fragmentation required quote");
    b.assign(48, 0);
    b[0] = 2;
    b[6] = 5;
    b[8] = 0x60;
    b[14] = 6;
    sign6(b);
    a = IcmpDecoder::inspect(b.data(), b.size(), 6, true, 64, &source, &destination);
    require(a.mtu() == 1280U && a.hasQuotedHeader() && a.quotedVersion() == 6 &&
                a.quotedProtocol() == 6,
            "IPv6 Packet Too Big");
}
void echo6() {
    Bytes b{128, 0, 0, 0, 0x12, 0x34, 0, 1, 0x7a};
    sign6(b);
    auto a = IcmpDecoder::inspect(b.data(), b.size(), 6, true, 64, &source, &destination);
    require(a.checksumState() == IcmpChecksum::Valid && a.identifier() == 0x1234 &&
                a.sequence() == 1,
            "IPv6 pseudo-header and odd length");
    auto different = destination;
    different.back() = 3;
    require(IcmpDecoder::inspect(b.data(), b.size(), 6, true, 64, &source, &different)
                    .checksumState() == IcmpChecksum::Invalid,
            "IPv6 pseudo-header mismatch");
    require(IcmpDecoder::inspect(b.data(), b.size(), 6, true, 64).checksumState() ==
                IcmpChecksum::NotChecked,
            "missing endpoints");
}
void nd() {
    Bytes b(16, 0);
    b[0] = 134;
    put16(b, 6, 1800);
    b.insert(b.end(), {5, 1, 0, 0, 0, 0, 5, 0xdc});
    sign6(b);
    auto a = IcmpDecoder::inspect(b.data(), b.size(), 6, true, 255, &source, &destination);
    require(a.neighborDiscovery() && a.ndHeaderValid() && a.routerLifetime() == 1800 &&
                a.mtu() == 1500U && a.ndOptions() == 1,
            "RA fields");
    require(!IcmpDecoder::inspect(b.data(), b.size(), 6, true, 64, &source, &destination)
                 .ndHeaderValid(),
            "ND hop limit");
    b[17] = 0;
    sign6(b);
    require(IcmpDecoder::inspect(b.data(), b.size(), 6, true, 255, &source, &destination).shape() ==
                IcmpShape::Malformed,
            "zero option length");
    b.assign(24, 0);
    b[0] = 135;
    b[8] = 0xff;
    sign6(b);
    require(!IcmpDecoder::inspect(b.data(), b.size(), 6, true, 255, &source, &destination)
                 .ndHeaderValid(),
            "multicast target invalid");
}
void integration() {
    const Bytes msg{8, 0, 0xe5, 0xca, 0x12, 0x34, 0, 1};
    auto b = frame4(msg);
    auto a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.icmp() && a.icmp()->checksumState() == IcmpChecksum::Valid,
            "Ethernet IPv4 integration");
    bool l3 = false;
    for (const auto& line : a.describe())
        l3 = l3 || line.find("L3 ICMPv4") != std::string::npos;
    require(l3, "layer 3 output");
    a = netops::PacketLayers::inspect(b.data(), b.size() - 2, b.size());
    require(a.icmp() && a.incomplete() && a.icmp()->checksumState() == IcmpChecksum::NotChecked,
            "capture truncation");
    b[20] = 0x20;
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.icmp() && a.fragmented() && a.icmp()->checksumState() == IcmpChecksum::NotChecked,
            "IPv4 fragment");
    Bytes v6{128, 0, 0, 0, 0, 1, 0, 1};
    sign6(v6);
    b = frame6(v6);
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.icmp() && a.icmp()->checksumState() == IcmpChecksum::Valid,
            "Ethernet IPv6 integration");
    b.insert(b.begin() + 54, {58, 0, 0, 0, 0, 0, 0, 0});
    b[20] = 43;
    put16(b, 18, 16);
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.icmp() && a.icmp()->checksumState() == IcmpChecksum::NotChecked,
            "routing extension no false checksum");
}
void malformed() {
    std::mt19937 gen(19);
    Bytes bytes(512);
    for (unsigned i = 0; i < 100000; ++i) {
        for (auto& x : bytes)
            x = static_cast<std::uint8_t>(gen());
        const std::size_t n = i % bytes.size();
        (void)IcmpDecoder::inspect(bytes.data(), n, 4, true, 64);
        (void)IcmpDecoder::inspect(bytes.data(), n, 6, true, 255, &source, &destination);
    }
    require(IcmpDecoder::inspect(nullptr, 8, 4, true, 64).shape() == IcmpShape::Malformed,
            "null input");
    Bytes b{8, 0, 0, 0};
    require(IcmpDecoder::inspect(b.data(), b.size(), 4, true, 64).shape() == IcmpShape::Malformed,
            "short echo");
    std::cout << "200000 randomized ICMP decoder calls\n";
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        const std::string name = argv[1];
        if (name == "echo4")
            echo4();
        else if (name == "errors")
            errors();
        else if (name == "echo6")
            echo6();
        else if (name == "nd")
            nd();
        else if (name == "frame")
            integration();
        else if (name == "malformed")
            malformed();
        else
            return 2;
        std::cout << name << " passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
