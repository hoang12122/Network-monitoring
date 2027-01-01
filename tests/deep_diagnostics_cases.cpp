#include "NetworkDiagnostics.h"
#include "NetworkOperations.h"
#include "PacketLayers.h"
#include "PcapInspector.h"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <vector>
namespace {
using netops::AppProtocol;
using Bytes = std::vector<unsigned char>;
void require(bool v, const char* m) {
    if (!v) {
        throw std::runtime_error(m);
    }
}
void put(Bytes& b, std::size_t i, unsigned v) {
    b.at(i) = static_cast<unsigned char>(v >> 8U);
    b.at(i + 1) = static_cast<unsigned char>(v);
}
Bytes tcp(const Bytes& data) {
    Bytes b(54 + data.size(), 0);
    b[12] = 8;
    b[14] = 0x45;
    put(b, 16, static_cast<unsigned>(40 + data.size()));
    b[22] = 64;
    b[23] = 6;
    put(b, 34, 12345);
    put(b, 36, 80);
    b[46] = 0x50;
    b[47] = 0x18;
    std::copy(data.begin(), data.end(), b.begin() + 54);
    return b;
}
Bytes udp(const Bytes& data, unsigned port = 53) {
    Bytes b(42 + data.size(), 0);
    b[12] = 8;
    b[14] = 0x45;
    put(b, 16, static_cast<unsigned>(28 + data.size()));
    b[22] = 64;
    b[23] = 17;
    put(b, 34, 12345);
    put(b, 36, port);
    put(b, 38, static_cast<unsigned>(8 + data.size()));
    std::copy(data.begin(), data.end(), b.begin() + 42);
    return b;
}
Bytes dnsQuery() {
    return {0x12, 0x34, 1,   0, 0,   1,   0,   0,   0,   0, 0, 0, 4, 't',
            'e',  's',  't', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1};
}
void layers() {
    const std::string http = "GET /synthetic HTTP/1.1\r\nHost: lab.local\r\n\r\n";
    auto b = tcp(Bytes(http.begin(), http.end()));
    auto a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.app() == AppProtocol::HttpStart && a.ipVersion() == 4 && a.ttl() == 64 &&
                a.destinationPort() == 80,
            "HTTP classification");
    for (auto& s : a.describe()) {
        require(s.find("synthetic") == std::string::npos &&
                    s.find("lab.local") == std::string::npos,
                "payload not retained");
    }
    b = tcp({22, 3, 3, 0, 2, 1, 0});
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.app() == AppProtocol::TlsRecord, "TLS envelope");
    b[20] = 0x20;
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.fragmented() && a.app() == AppProtocol::Unknown, "fragment no L7");
    b = tcp({});
    b.insert(b.begin() + 12, {0x81, 0, 0, 23});
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.vlanCount() == 1 && !a.malformed(), "VLAN");
    Bytes ip6(14 + 40 + 8 + 8, 0);
    ip6[12] = 0x86;
    ip6[13] = 0xdd;
    ip6[14] = 0x60;
    ip6[19] = 16;
    ip6[20] = 0;
    ip6[21] = 64;
    ip6[54] = 17;
    ip6[55] = 0;
    put(ip6, 62, 1);
    put(ip6, 64, 53);
    put(ip6, 66, 8);
    a = netops::PacketLayers::inspect(ip6.data(), ip6.size(), ip6.size());
    require(a.ipVersion() == 6 && a.transport() == 17 && a.destinationPort() == 53,
            "IPv6 extension");
}
void dns() {
    auto q = dnsQuery();
    require(netops::PacketLayers::validDnsEnvelope(q.data(), q.size()), "DNS question");
    auto b = udp(q);
    require(netops::PacketLayers::inspect(b.data(), b.size(), b.size()).app() == AppProtocol::Dns,
            "DNS UDP");
    q[12] = 0xc0;
    q[13] = 12;
    require(!netops::PacketLayers::validDnsEnvelope(q.data(), q.size()),
            "DNS compression loop rejected");
    q = dnsQuery();
    q[2] = 0x81;
    q[3] = 0x80;
    q[7] = 1;
    q.insert(q.end(), {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1});
    require(netops::PacketLayers::validDnsEnvelope(q.data(), q.size()), "DNS compressed answer");
    require(
        netops::NetworkDiagnostics::validateDnsReply(q.data(), q.size(), 0x1234, "test.local").ok(),
        "matched DNS answer");
    require(!netops::NetworkDiagnostics::validateDnsReply(q.data(), q.size(), 0x1235, "test.local")
                 .ok(),
            "DNS transaction mismatch");
    require(!netops::NetworkDiagnostics::validateDnsReply(q.data(), q.size(), 0x1234, "other.local")
                 .ok(),
            "DNS question mismatch");
    q.pop_back();
    require(!netops::PacketLayers::validDnsEnvelope(q.data(), q.size()), "truncated DNS answer");
    require(!netops::NetworkDiagnostics::dnsCheck("0.0.0.0", "test.local").ok(),
            "invalid resolver rejected without sending");
}
std::filesystem::path temp() {
    return std::filesystem::temp_directory_path() /
           ("netmon-deep-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
}
void topology() {
    Bytes b(14, 0);
    b[6] = 2;
    b[12] = 0x88;
    b[13] = 0xcc;
    b.insert(b.end(), {2, 2, 7, 1, 4, 2, 7, 2, 6, 2, 0, 120, 0, 0});
    auto a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.app() == AppProtocol::Lldp && a.hasNeighbor() && a.neighborTtl() == 120 &&
                a.neighborMac() == "02:00:00:00:00:00",
            "LLDP evidence");
    b.pop_back();
    require(netops::PacketLayers::inspect(b.data(), b.size(), b.size()).malformed(),
            "incomplete LLDP");
    b.assign(14, 0);
    Bytes payload{0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 2, 60, 0,
                  0,    0,    1, 0, 5, 'D',  0,    3, 0, 5,  'P'};
    put(b, 12, static_cast<unsigned>(payload.size()));
    b.insert(b.end(), payload.begin(), payload.end());
    a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.app() == AppProtocol::Cdp && a.neighborTtl() == 60, "CDP TLV");
    const auto path = temp();
    {
        std::ofstream f(path);
        f << "192.0.2.1 Gi1/1 192.0.2.2 Gi1/2\n";
    }
    const auto result = netops::NetworkDiagnostics::importSnmpTopology(path.string());
    std::filesystem::remove(path);
    require(result.ok() && result.lines().size() == 2, "SNMP import");
}
void le(Bytes& b, unsigned v) {
    for (unsigned i = 0; i < 4; ++i) {
        b.push_back(static_cast<unsigned char>(v >> (i * 8U)));
    }
}
void pcap() {
    Bytes bytes{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0};
    le(bytes, 0);
    le(bytes, 0);
    le(bytes, 65535);
    le(bytes, 1);
    auto packet = udp(dnsQuery());
    le(bytes, 1);
    le(bytes, 0);
    le(bytes, static_cast<unsigned>(packet.size()));
    le(bytes, static_cast<unsigned>(packet.size()));
    bytes.insert(bytes.end(), packet.begin(), packet.end());
    const auto path = temp();
    auto write = [&]() {
        std::ofstream f(path, std::ios::binary);
        f.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    };
    write();
    std::ostringstream out;
    bool ok = netops::PcapInspector::inspectFile(path.string(), out);
    require(ok && out.str().find("DNS message") != std::string::npos &&
                out.str().find("test.local") == std::string::npos,
            "PCAP per-frame sanitized output");
    bytes.pop_back();
    write();
    std::ostringstream bad;
    ok = netops::PcapInspector::inspectFile(path.string(), bad);
    std::filesystem::remove(path);
    require(!ok, "PCAP truncation");
}
void pcapng() {
    auto path = temp();
    for (bool little : {true, false}) {
        Bytes file;
        auto word = [&](unsigned x) {
            for (unsigned i = 0; i < 4; ++i)
                file.push_back(static_cast<unsigned char>(x >> (8U * (little ? i : 3 - i))));
        };
        auto half = [&](unsigned x) {
            file.push_back(static_cast<unsigned char>(little ? x : x >> 8U));
            file.push_back(static_cast<unsigned char>(little ? x >> 8U : x));
        };
        word(0x0a0d0d0a);
        word(28);
        word(0x1a2b3c4d);
        half(1);
        half(0);
        word(0xffffffff);
        word(0xffffffff);
        word(28);
        word(1);
        word(20);
        half(1);
        half(0);
        word(65535);
        word(20);
        auto frame = udp(dnsQuery());
        const auto cap = static_cast<unsigned>(frame.size());
        const auto padded = (cap + 3U) & ~3U;
        word(6);
        word(32 + padded);
        word(0);
        word(0);
        word(0);
        word(cap);
        word(cap);
        file.insert(file.end(), frame.begin(), frame.end());
        file.resize(file.size() + padded - cap);
        word(32 + padded);
        auto write = [&]() {
            std::ofstream f(path, std::ios::binary);
            f.write(reinterpret_cast<const char*>(file.data()),
                    static_cast<std::streamsize>(file.size()));
        };
        write();
        std::ostringstream out;
        require(netops::PcapInspector::inspectFile(path.string(), out) &&
                    out.str().find("DNS message") != std::string::npos &&
                    out.str().find("test.local") == std::string::npos,
                "PCAPNG endian and sanitized metadata");
        file.back() ^= 1;
        write();
        std::ostringstream bad;
        require(!netops::PcapInspector::inspectFile(path.string(), bad),
                "PCAPNG trailing length mismatch");
    }
    std::filesystem::remove(path);
}
void malformed() {
    std::mt19937 rng(33);
    Bytes b(2048);
    for (unsigned i = 0; i < 40000; ++i) {
        const auto n = static_cast<std::size_t>(rng() % 2049);
        for (std::size_t j = 0; j < n; ++j) {
            b[j] = static_cast<unsigned char>(rng());
        }
        for (int link : {1, 12, 101, 113, 276, 0, 108, 999}) {
            (void)netops::PacketLayers::inspect(b.data(), n, n + rng() % 64, link);
        }
    }
    std::cout << "320000 randomized layer parser calls\n";
}
void trace() {
    require(!netops::NetworkDiagnostics::trace("0.0.0.0").ok(), "invalid trace target");
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
    const auto result = netops::NetworkDiagnostics::trace("127.0.0.1");
    for (const auto& l : result.lines()) {
        std::cout << l << '\n';
    }
    require(result.ok(), "actual local loopback hop trace");
#else
    std::cout << "SKIP: native hop trace not supported on this OS\n";
#endif
}
void traffic() {
    const auto dir = temp();
    require(!netops::OperationsJournal::recordTraffic(dir.string(), "lo", netops::CaptureReport())
                 .empty(),
            "reject unsampled traffic window");
    auto names = netops::TrafficCounters::interfaces();
    if (!names.empty() && netops::OperationsJournal::supported()) {
        const auto name = std::find(names.begin(), names.end(), "lo") != names.end()
                              ? std::string("lo")
                              : names.front();
        auto window = netops::TrafficCounters::sample(name, 150);
        require(window.error().empty() && window.durationMs() >= 100, "real OS counter read");
        for (const auto& l : window.describe()) {
            std::cout << l << '\n';
        }
        require(netops::OperationsJournal::recordCounters(dir.string(), name, window).empty(),
                "persist real counter sample");
        auto lines = netops::OperationsJournal::trafficHistory(dir.string(), name);
        require(std::any_of(
                    lines.begin(), lines.end(),
                    [](const std::string& l) { return l.find("RX bytes=") != std::string::npos; }),
                "counter history readback");
    } else {
        std::cout << "SKIP: counter interface or SQLite absent\n";
    }
    std::filesystem::remove_all(dir);
}
} // namespace
int main(int argc, char** argv) {
    try {
        const std::string s = argc > 1 ? argv[1] : "";
        if (s == "layers") {
            layers();
        } else if (s == "dns") {
            dns();
        } else if (s == "topology") {
            topology();
        } else if (s == "pcap") {
            pcap();
        } else if (s == "pcapng") {
            pcapng();
        } else if (s == "malformed") {
            malformed();
        } else if (s == "trace") {
            trace();
        } else if (s == "traffic") {
            traffic();
        } else {
            return 2;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
