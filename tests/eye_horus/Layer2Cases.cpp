#include "eye_horus/Layer2.h"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
using namespace eyehorus;
namespace {
using Bytes = std::vector<unsigned char>;
void require(bool x, const char* msg) {
    if (!x)
        throw std::runtime_error(msg);
}
Bytes ether(unsigned type) {
    Bytes b(14);
    b[0] = 0xff;
    b[6] = 2;
    b[11] = 1;
    b[12] = static_cast<unsigned char>(type >> 8U);
    b[13] = static_cast<unsigned char>(type);
    return b;
}
Bytes arp() {
    auto b = ether(0x0806);
    b.insert(b.end(), {0,   1, 8, 0,  6, 4, 0, 2, 2, 0, 0,   0, 0, 1,
                       192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 192, 0, 2, 11});
    return b;
}
std::vector<MacEvidence> read(const Bytes& b) {
    return frameEvidence(b.data(), b.size(), b.size(), 1, "lab");
}
bool has(const std::vector<MacEvidence>& e, const std::string& source, const std::string& ip = "") {
    return std::any_of(e.begin(), e.end(),
                       [&](const MacEvidence& r) { return r.source == source && r.address == ip; });
}
void ethernet() {
    auto b = ether(0x0800);
    auto r = read(b);
    require(r.size() == 1 && has(r, "ethernet") && r[0].address.empty(),
            "source MAC only, no routed IP inference");
    b[6] = 3;
    require(read(b).empty(), "multicast source rejected");
    require(frameEvidence(b.data(), 13, b.size(), 1, "lab").empty(), "short header rejected");
    require(frameEvidence(b.data(), b.size(), b.size(), 113, "lab").empty(),
            "unsupported link type ignored");
}
void arpCase() {
    auto b = arp();
    auto r = read(b);
    require(r.size() == 2 && has(r, "arp", "192.0.2.10"), "ARP match");
    b[14 + 13] = 9;
    require(!has(read(b), "arp", "192.0.2.10"), "mismatched sender MAC");
    b = arp();
    b[14 + 14] = 0;
    b[14 + 15] = 0;
    b[14 + 16] = 0;
    b[14 + 17] = 0;
    require(read(b).size() == 1, "zero IP no binding");
}
void vlan() {
    auto b = arp();
    b.insert(b.begin() + 12, {0x88, 0xa8, 0, 100, 0x81, 0, 0, 20});
    auto r = read(b);
    require(r.size() == 2 && r[0].vlan == "100/20" && r[1].vlan == "100/20", "QinQ scope");
    b[14] = 15;
    b[15] = 255;
    require(read(b).empty(), "reserved VLAN");
}
void neighbors() {
    auto b = ether(0x88cc);
    b.insert(b.end(), {2, 2, 7, 1, 4, 2, 7, 2, 6, 2, 0, 120, 0, 0});
    require(has(read(b), "lldp"), "LLDP evidence");
    b.pop_back();
    require(!has(read(b), "lldp"), "truncated LLDP");
    Bytes payload{0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 2, 60, 0,
                  0,    0,    1, 0, 5, 'D',  0,    3, 0, 5,  'P'};
    b = ether(static_cast<unsigned>(payload.size()));
    b.insert(b.end(), payload.begin(), payload.end());
    require(has(read(b), "cdp"), "CDP evidence");
}
void ndp() {
    auto b = ether(0x86dd);
    b.resize(14 + 40 + 32);
    auto* ip = b.data() + 14;
    ip[0] = 0x60;
    ip[5] = 32;
    ip[6] = 58;
    ip[7] = 255;
    ip[8] = 0x20;
    ip[9] = 1;
    ip[10] = 0x0d;
    ip[11] = 0xb8;
    ip[23] = 1;
    ip[24] = 0x20;
    ip[25] = 1;
    ip[26] = 0x0d;
    ip[27] = 0xb8;
    ip[39] = 2;
    auto* icmp = ip + 40;
    icmp[0] = 136;
    std::copy_n(ip + 8, 16, icmp + 8);
    icmp[24] = 2;
    icmp[25] = 1;
    std::copy_n(b.data() + 6, 6, icmp + 26);
    unsigned sum = 32 + 58;
    for (unsigned j = 8; j < 40; j += 2)
        sum += (unsigned(ip[j]) << 8U) | ip[j + 1];
    for (unsigned j = 0; j < 32; j += 2)
        sum += (unsigned(icmp[j]) << 8U) | icmp[j + 1];
    while (sum >> 16U)
        sum = (sum & 65535U) + (sum >> 16U);
    sum = (~sum) & 65535U;
    icmp[2] = static_cast<unsigned char>(sum >> 8U);
    icmp[3] = static_cast<unsigned char>(sum);
    require(has(read(b), "ndp", "2001:db8::1"), "valid NDP with checksum");
    icmp[3] ^= 1;
    require(!has(read(b), "ndp", "2001:db8::1"), "bad checksum ignored");
}
class Temp {
public:
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() /
        ("eye11-l2-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp() {
        require(std::filesystem::create_directory(dir), "temp dir");
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};
void capture() {
    Temp t;
    const auto path = t.dir / "lab.pcap";
    Bytes f{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0};
    auto le = [&](unsigned v) {
        for (unsigned i = 0; i < 4; ++i)
            f.push_back(static_cast<unsigned char>(v >> (8 * i)));
    };
    le(0);
    le(0);
    le(65535);
    le(1);
    const auto p = arp();
    for (int i = 0; i < 2; ++i) {
        le(1);
        le(0);
        le(static_cast<unsigned>(p.size()));
        le(static_cast<unsigned>(p.size()));
        f.insert(f.end(), p.begin(), p.end());
    }
    auto write = [&] {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(f.data()), static_cast<std::streamsize>(f.size()));
    };
    write();
    auto r = captureEvidence(path.string(), "lab");
    require(r.size() == 2 && r[0].scope == "lab:i0" && r[0].observations == 2, "offline dedup");
    f.pop_back();
    write();
    bool caught = false;
    try {
        (void)captureEvidence(path.string(), "lab");
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught, "whole bad capture rejected");
}
void captureNg() {
    Temp t;
    const auto path = t.dir / "lab.pcapng";
    for (bool little : {true, false}) {
        Bytes f;
        auto word = [&](unsigned x) {
            for (unsigned i = 0; i < 4; ++i)
                f.push_back(static_cast<unsigned char>(x >> (8U * (little ? i : 3 - i))));
        };
        auto half = [&](unsigned x) {
            f.push_back(static_cast<unsigned char>(little ? x : x >> 8U));
            f.push_back(static_cast<unsigned char>(little ? x >> 8U : x));
        };
        for (int section = 0; section < 2; ++section) {
            word(0x0a0d0d0a);
            word(28);
            word(0x1a2b3c4d);
            half(1);
            half(0);
            word(0xffffffff);
            word(0xffffffff);
            word(28);
            for (int i = 0; i < 2; ++i) {
                word(1);
                word(20);
                half(1);
                half(0);
                word(65535);
                word(20);
            }
            auto p = arp();
            const auto cap = static_cast<unsigned>(p.size()), padded = (cap + 3U) & ~3U;
            for (unsigned id = 0; id < 2; ++id) {
                word(6);
                word(32 + padded);
                word(id);
                word(0);
                word(0);
                word(cap);
                word(cap);
                f.insert(f.end(), p.begin(), p.end());
                f.resize(f.size() + padded - cap);
                word(32 + padded);
            }
        }
        {
            std::ofstream out(path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(f.data()),
                      static_cast<std::streamsize>(f.size()));
        }
        const auto rows = captureEvidence(path.string(), "lab");
        require(rows.size() == 8, "two sections and two interfaces stay separate");
    }
}
void cache() {
    std::istringstream in(
        "IP address       HW type     Flags       HW address            Mask     "
        "Device\n192.0.2.10 0x1 0x2 02:00:00:00:00:01 * lab0\n192.0.2.11 0x1 0x0 00:00:00:00:00:00 "
        "* lab0\n192.0.2.12 0x1 0x2 02:00:00:00:00:02 * lab1\n");
    const auto rows = parseArpCache(in, "lab0", "lab-cache");
    require(rows.size() == 1 && rows[0].source == "os-neighbor" && rows[0].vlan == "unknown" &&
                rows[0].address == "192.0.2.10",
            "read-only cache interface/complete filter");
}
void malformed() {
    std::mt19937 r(117);
    Bytes b(256);
    for (unsigned i = 0; i < 20000; ++i) {
        for (auto& c : b)
            c = static_cast<unsigned char>(r());
        const auto n = r() % 257;
        for (auto& e : frameEvidence(b.data(), n, n + r() % 5, 1, "lab"))
            require(validEvidence(e), "malformed parser invariant");
    }
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        const std::string c = argv[1];
        if (c == "ethernet")
            ethernet();
        else if (c == "arp")
            arpCase();
        else if (c == "vlan")
            vlan();
        else if (c == "neighbors")
            neighbors();
        else if (c == "ndp")
            ndp();
        else if (c == "pcap")
            capture();
        else if (c == "pcapng")
            captureNg();
        else if (c == "cache")
            cache();
        else if (c == "malformed")
            malformed();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
