#include "NetworkOperations.h"
#include "PacketMonitor.h"
#include "PcapInspector.h"
#include "PcapWriter.h"
#include "WifiTelemetry.h"
#include "eye_horus/Readiness.h"
#include "eye_horus/Topology.h"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#if defined(__linux__)
#include <linux/nl80211.h>
#endif

using namespace eyehorus;
namespace {
using Bytes = std::vector<unsigned char>;
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}
class TemporaryDirectory {
public:
    std::filesystem::path path;
    explicit TemporaryDirectory(const std::string& name)
        : path(std::filesystem::temp_directory_path() / ("eye_horus_field_" + name)) {
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~TemporaryDirectory() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
};
void channels() {
    const std::map<int, int> expected{{2412, 1},   {2437, 6}, {2472, 13},  {2484, 14}, {5180, 36},
                                      {5825, 165}, {5955, 1}, {7115, 233}, {2413, 0},  {0, 0}};
    for (const auto& [mhz, channel] : expected)
        require(WifiTelemetry::channelFromFrequency(mhz) == channel,
                "channel of " + std::to_string(mhz));
    WifiNetwork network;
    network.bssid = "02:00:00:00:00:01";
    network.ssid = std::string("evil\x1b[2J");
    network.frequencyMhz = 5180;
    network.rssiDbm = -61;
    const auto line = WifiTelemetry::formatNetwork(network);
    require(line.find('\x1b') == std::string::npos && line.find("-61 dBm") != std::string::npos &&
                line.find("5 GHz") != std::string::npos,
            "network line");
    WifiNetwork unknown, strong;
    strong.rssiDbm = -30;
    std::vector<WifiNetwork> list{unknown, network, strong};
    WifiTelemetry::sortNetworks(list);
    require(list[0].rssiDbm == -30 && !list[2].rssiDbm, "strongest first");
}
#if defined(__linux__)
void attribute(Bytes& out, unsigned type, const Bytes& value) {
    const auto length = static_cast<std::uint16_t>(value.size() + 4);
    const auto kind = static_cast<std::uint16_t>(type);
    const auto at = out.size();
    out.resize(at + 4);
    std::memcpy(out.data() + at, &length, 2);
    std::memcpy(out.data() + at + 2, &kind, 2);
    out.insert(out.end(), value.begin(), value.end());
    while (out.size() % 4)
        out.push_back(0);
}
template <typename T> Bytes raw(T value) {
    Bytes out(sizeof(T));
    std::memcpy(out.data(), &value, sizeof(T));
    return out;
}
#endif
void nl80211() {
#if defined(__linux__)
    Bytes bss, message;
    attribute(bss, NL80211_BSS_BSSID, {2, 0, 0, 0, 0, 9});
    attribute(bss, NL80211_BSS_FREQUENCY, raw<std::uint32_t>(5180));
    attribute(bss, NL80211_BSS_INFORMATION_ELEMENTS, {1, 1, 0x82, 0, 3, 'L', 'a', 'b'});
    attribute(bss, NL80211_BSS_SIGNAL_MBM, raw<std::int32_t>(-5700));
    attribute(bss, NL80211_BSS_STATUS, raw<std::uint32_t>(NL80211_BSS_STATUS_ASSOCIATED));
    attribute(message, NL80211_ATTR_BSS, bss);
    const auto network = nl80211wire::parseBss(message.data(), message.size());
    require(network && network->ssid == "Lab" && network->rssiDbm == -57 &&
                network->channel() == 36 && network->associated &&
                network->bssid == "02:00:00:00:00:09",
            "BSS entry");
    for (std::size_t cut = 0; cut < message.size(); ++cut)
        (void)nl80211wire::parseBss(message.data(), cut); // bounds, checked by sanitizers
    Bytes survey, other;
    attribute(survey, NL80211_SURVEY_INFO_NOISE, {static_cast<unsigned char>(-95)});
    attribute(other, NL80211_ATTR_SURVEY_INFO, survey);
    require(!nl80211wire::parseSurveyNoise(other.data(), other.size()),
            "noise of an unused channel is not ours");
    attribute(survey, NL80211_SURVEY_INFO_IN_USE, {});
    message.clear();
    attribute(message, NL80211_ATTR_SURVEY_INFO, survey);
    require(nl80211wire::parseSurveyNoise(message.data(), message.size()) == -95, "noise floor");
#endif
}
void capture() {
    const TemporaryDirectory directory("capture");
    const auto path = (directory.path / "lab.pcap").string();
    Bytes frame(14 + 20 + 8, 0);
    frame[12] = 8; // IPv4
    frame[14] = 0x45;
    const std::string secret = "password=hunter2";
    frame[17] = static_cast<unsigned char>(28 + secret.size());
    frame[22] = 64;
    frame[23] = 17; // UDP
    frame[35] = 99;
    frame[37] = 98;
    frame[39] = static_cast<unsigned char>(8 + secret.size());
    frame.insert(frame.end(), secret.begin(), secret.end());
    {
        netops::PcapWriter writer(path);
        require(
            writer.write(frame.data(), frame.size(), frame.size(), 1, 1700000000123456ULL) &&
                writer.write(frame.data(), frame.size(), frame.size(), 1, 1700000001000000ULL) &&
                !writer.write(frame.data(), frame.size(), frame.size(), 113, 0) &&
                writer.finish() && writer.frames() == 2,
            "write frames");
    }
    std::ifstream in(path, std::ios::binary);
    std::stringstream content;
    content << in.rdbuf();
    require(content.str().find("hunter2") == std::string::npos, "no application content on disk");
    require(content.str().size() == 24 + 2 * (16 + 42), "headers kept");
    std::ostringstream report;
    require(netops::PcapInspector::inspectFile(path, report) &&
                report.str().find("fraction=123456us captured=42 wire=58") != std::string::npos,
            "file is readable: " + report.str());
    bool refused = false;
    try {
        netops::PcapWriter again(path);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    require(refused, "existing file kept");
}
void pktmon() {
    const auto adapters = netops::PacketMonitor::parseAdapters(
        "\r\nB\xe1\xbb\x99 \xc4\x91i\xe1\xbb\x81u h\xe1\xbb\xa3p:\r\n"
        "   Id MAC Address       Name\r\n   -- -----------       ----\r\n"
        "   35 00-15-5D-AF-36-C5 vEthernet (nat)         \r\n"
        "   36 7C-ED-8D-83-7A-FE Microsoft NetVsc Nic #3 \r\n   9 not-a-mac-address! x\r\n");
    require(adapters.size() == 2 && adapters[1].id == 36 &&
                adapters[1].mac == "7c:ed:8d:83:7a:fe" &&
                adapters[1].name == "Microsoft NetVsc Nic #3",
            "adapter table");
    Bytes wifi{0x88, 0x42, 0, 0};            // QoS data from the access point, security header kept
    for (const unsigned last : {1U, 2U, 3U}) // receiver, BSSID, source
        wifi.insert(wifi.end(), {2, 0, 0, 0, 0, static_cast<unsigned char>(last)});
    wifi.insert(wifi.end(), {0, 0, 0, 0});                // sequence, QoS
    wifi.insert(wifi.end(), {1, 0, 0, 0x20, 0, 0, 0, 0}); // CCMP header
    wifi.insert(wifi.end(), {0xaa, 0xaa, 3, 0, 0, 0, 8, 6, 0x55});
    const auto frame = netops::PacketMonitor::ethernetFromWifi(wifi.data(), wifi.size());
    require(frame && *frame == Bytes{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 3, 8, 6, 0x55},
            "802.11 to Ethernet");
    for (std::size_t cut = 0; cut + 1 < wifi.size(); ++cut)
        require(!netops::PacketMonitor::ethernetFromWifi(wifi.data(), cut), "cut 802.11 frame");
    wifi[0] = 0x80; // beacon
    require(!netops::PacketMonitor::ethernetFromWifi(wifi.data(), wifi.size()), "beacon");
}
void times() {
    // PCAPNG with 100 ns timestamps, as written by Windows.
    const TemporaryDirectory directory("times");
    const auto path = (directory.path / "t.pcapng").string();
    Bytes file;
    const auto word = [&](std::uint32_t v) {
        for (unsigned i = 0; i < 4; ++i)
            file.push_back(static_cast<unsigned char>(v >> (8U * i)));
    };
    for (const std::uint32_t v : {0x0a0d0d0aU, 28U, 0x1a2b3c4dU, 1U, 0xffffffffU, 0xffffffffU, 28U,
                                  1U, 32U, 1U, 0U, 0x00010009U, 7U, 0U, 32U})
        word(v);
    const std::uint64_t ticks = 17000000001234567ULL;
    for (const std::uint32_t v : {6U, 48U, 0U, static_cast<std::uint32_t>(ticks >> 32U),
                                  static_cast<std::uint32_t>(ticks), 14U, 60U, 0U, 0U, 0U, 0U, 48U})
        word(v);
    std::ofstream(path, std::ios::binary)
        .write(reinterpret_cast<const char*>(file.data()),
               static_cast<std::streamsize>(file.size()));
    std::ostringstream report;
    std::uint64_t seen = 0;
    require(netops::PcapInspector::readFrames(path, report,
                                              [&](const unsigned char*, std::size_t, std::size_t,
                                                  int, const std::string&,
                                                  std::uint64_t micros) { seen = micros; }) &&
                seen == 1700000000123456ULL,
            "capture time " + std::to_string(seen) + report.str());
}
void tlv(Bytes& out, unsigned kind, const std::string& value) {
    const auto head = (kind << 9U) | static_cast<unsigned>(value.size());
    out.push_back(static_cast<unsigned char>(head >> 8U));
    out.push_back(static_cast<unsigned char>(head & 255U));
    out.insert(out.end(), value.begin(), value.end());
}
Bytes lldpFrame(unsigned ttl, bool vlan = false) {
    Bytes b{1, 0x80, 0xc2, 0, 0, 0x0e, 2, 0, 0, 0, 0, 5};
    if (vlan)
        b.insert(b.end(), {0x81, 0, 0, 10});
    b.insert(b.end(), {0x88, 0xcc});
    tlv(b, 1, std::string("\x04\x02\x00\x00\x00\x00\x01", 7));
    tlv(b, 2, std::string("\x05") + "Gi0/1");
    tlv(b, 3, std::string{static_cast<char>(ttl >> 8U), static_cast<char>(ttl & 255U)});
    tlv(b, 4, "Uplink\tto lab");
    tlv(b, 5, "sw1");
    tlv(b, 8, std::string("\x05\x01\xc0\x00\x02\x0a\x02\x00\x00\x00\x01\x00", 12));
    tlv(b, 0, "");
    return b;
}
Bytes cdpFrame() {
    Bytes body{2, 180, 0, 0};
    const auto add = [&](unsigned kind, const std::string& value) {
        const auto size = value.size() + 4;
        body.insert(body.end(),
                    {0, static_cast<unsigned char>(kind), 0, static_cast<unsigned char>(size)});
        body.insert(body.end(), value.begin(), value.end());
    };
    add(1, "sw1.lab");
    add(2, std::string("\x00\x00\x00\x01\x01\x01\xcc\x00\x04\xc0\x00\x02\x0b", 13));
    add(3, "GigabitEthernet0/1");
    add(6, "cisco WS-C2960");
    Bytes b{1,    0,    0x0c, 0xcc, 0xcc, 0xcc, 2,
            0,    0,    0,    0,    5,    0,    static_cast<unsigned char>(body.size() + 8),
            0xaa, 0xaa, 3,    0,    0,    0x0c, 0x20,
            0};
    b.insert(b.end(), body.begin(), body.end());
    return b;
}
void lldp() {
    for (const bool vlan : {false, true}) {
        const auto b = lldpFrame(120, vlan);
        const auto link = neighborFromFrame(b.data(), b.size(), b.size(), 1);
        require(link && link->source == "lldp" && link->remote.id == "02:00:00:00:00:01" &&
                    link->remote.port == "Gi0/1" && link->remote.name == "sw1" &&
                    link->remote.description == "Uplink to lab" && link->address == "192.0.2.10",
                "LLDP fields");
        for (std::size_t cut = 0; cut < b.size(); ++cut)
            require(!neighborFromFrame(b.data(), cut, b.size(), 1), "cut LLDP frame");
    }
    const auto bye = lldpFrame(0);
    require(!neighborFromFrame(bye.data(), bye.size(), bye.size(), 1), "shutdown notice");
}
void cdp() {
    const auto b = cdpFrame();
    const auto link = neighborFromFrame(b.data(), b.size(), b.size(), 1);
    require(link && link->source == "cdp" && link->remote.name == "sw1.lab" &&
                link->remote.port == "GigabitEthernet0/1" && link->address == "192.0.2.11",
            "CDP fields");
    for (std::size_t cut = 0; cut < b.size(); ++cut)
        require(!neighborFromFrame(b.data(), cut, b.size(), 1), "cut CDP frame");
    NeighborCollector collector(localHostEnd("eth0", "02:00:00:00:00:aa"));
    const auto l = lldpFrame(120);
    collector.add(b.data(), b.size(), b.size(), 1, 10);
    collector.add(l.data(), l.size(), l.size(), 1, 11);
    collector.add(b.data(), b.size(), b.size(), 1, 12);
    require(collector.links().size() == 1 && collector.links()[0].source == "lldp",
            "one device speaking both protocols is one neighbour");
    NeighborCollector self(localHostEnd("eth0", "02:00:00:00:00:05"));
    self.add(l.data(), l.size(), l.size(), 1, 10);
    require(self.links().empty(), "own announcements ignored");
}
std::string walkText(const std::string& mac, const std::string& name, const std::string& port,
                     const std::string& peerMac, const std::string& peerName,
                     const std::string& peerPort) {
    const std::string b = ".1.0.8802.1.1.2.1.";
    return b + "3.1.0 = INTEGER: macAddress(4)\n" + b + "3.2.0 = Hex-STRING: " + mac + " \n" + b +
           "3.3.0 = STRING: \"" + name + "\"\n" + b + "3.7.1.2.7 = INTEGER: 5\n" + b +
           "3.7.1.3.7 = STRING: \"" + port + "\"\n" + b +
           "3.7.1.4.7 = STRING: \"to \\\"lab\\\"\"\n" + b + "4.1.1.4.0.7.1 = INTEGER: 4\n" + b +
           "4.1.1.5.0.7.1 = Hex-STRING: " + peerMac + "\n" + b + "4.1.1.6.0.7.1 = INTEGER: 5\n" +
           b + "4.1.1.7.0.7.1 = STRING: \"" + peerPort + "\"\n" + b +
           "4.1.1.8.0.7.1 = Hex-STRING: 41 42 \n43 \n" + b + "4.1.1.9.0.7.1 = STRING: \"" +
           peerName + "\"\n";
}
std::vector<NeighborLink> switchTable(bool first, std::uint64_t utc) {
    std::istringstream in(
        first ? walkText("02 00 00 00 00 01", "sw1", "Gi0/1", "02 00 00 00 00 02", "sw2", "Gi0/2")
              : walkText("02 00 00 00 00 02", "sw2", "gi0/2", "02 00 00 00 00 01", "sw1", "Gi0/1"));
    return linksFromLldpMib(parseSnmpWalk(in), utc);
}
void walk() {
    const auto links = switchTable(true, 5);
    require(links.size() == 1 && links[0].local.id == "02:00:00:00:00:01" &&
                links[0].local.port == "Gi0/1" && links[0].local.description == "to \"lab\"" &&
                links[0].remote.id == "02:00:00:00:00:02" && links[0].remote.port == "Gi0/2" &&
                links[0].remote.description == "ABC" && links[0].remote.name == "sw2",
            "LLDP-MIB fields");
    for (const std::string bad : {"", "no rows here\n", ".1.3.6.1.2.1.1.5.0 = STRING: \"x\"\n",
                                  ".1.0.8802.1.1.2.1.3.2.0 = Hex-STRING: 0G\n",
                                  ".1.0.8802.1.1.2.1.3.2.0 = Hex-STRING: 0\n"}) {
        bool rejected = false;
        try {
            std::istringstream in(bad);
            (void)linksFromLldpMib(parseSnmpWalk(in), 1);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        require(rejected, "rejected walk: " + bad);
    }
}
void reciprocal() {
    constexpr std::uint64_t now = 1000000;
    auto links = switchTable(true, now);
    require(buildTopology(links, now)[0].status == LinkStatus::OneEnd, "one end read");
    const auto back = switchTable(false, now - 60);
    links.insert(links.end(), back.begin(), back.end());
    auto map = buildTopology(links, now);
    require(map.size() == 1 && map[0].status == LinkStatus::BothEnds, "both ends agree");
    require(formatLink(map[0]) == "sw1 [Gi0/1] <==> sw2 [Gi0/2]  (lldp-mib, BOTH ENDS AGREE)",
            formatLink(map[0]));
    // Evidence from different days does not describe the same cable.
    links[1].observedAt = now - 7200;
    require(buildTopology(links, now).size() == 2, "different times are not combined");
    links[1].observedAt = now;
    links[1].remote.port = "Gi0/9";
    require(buildTopology(links, now)[0].status == LinkStatus::OneEnd, "different port");
    auto shared = switchTable(true, now);
    shared.push_back(shared[0]);
    shared[1].remote.id = "02:00:00:00:00:03";
    map = buildTopology(shared, now);
    require(map.size() == 2 && map[0].status == LinkStatus::Multiple, "shared port");
    require(buildTopology(links, now + 25U * 3600U)[0].status == LinkStatus::Stale, "old data");
    // This computer heard sw1, and sw1 reports the address of our port.
    NeighborLink mine = links[0];
    mine.local = localHostEnd("eth0", "02:00:00:00:00:aa");
    mine.remote = links[0].local;
    NeighborLink theirs = links[0];
    theirs.remote = {"02:00:00:00:00:bb", "pc", "02:00:00:00:00:aa", "", ""};
    map = buildTopology({mine, theirs}, now);
    require(map.size() == 1 && map[0].status == LinkStatus::BothEnds, "computer to switch");
    std::ostringstream dot;
    map[0].link.remote.name = "sw\"1";
    writeDot(dot, map);
    require(dot.str().find("sw\\\"1") != std::string::npos, "escaped graph label");
}
void store() {
    const TemporaryDirectory directory("store");
    const TopologyStore files((directory.path / "data").string());
    require(files.load().empty(), "empty store");
    auto first = switchTable(true, 100);
    files.replaceDevice(first[0].local.id, first);
    files.replaceDevice("02:00:00:00:00:02", switchTable(false, 100));
    require(files.load().size() == 2, "two switches");
    first[0].remote.port = "Gi0/8";
    files.replaceDevice(first[0].local.id, first);
    auto rows = files.load();
    require(rows.size() == 2 && rows[1].remote.port == "Gi0/8", "a new walk replaces the old one");
    NeighborLink none;
    none.local = first[0].local;
    files.replaceDevice(first[0].local.id, {none});
    require(files.load().size() == 1, "an emptied table removes its links");
    NeighborLink heard;
    heard.local = localHostEnd("eth0", "");
    heard.remote = {"sw1", "sw1", "Gi0/1", "", ""};
    heard.source = "cdp";
    heard.observedAt = 5;
    files.update({heard});
    heard.source = "lldp";
    files.update({heard});
    rows = files.load();
    require(rows.size() == 2 && rows[1].source == "lldp" && rows[1].observedAt == 5,
            "LLDP replaces CDP on the same port");
    std::ofstream(directory.path / "data" / "topology.tsv", std::ios::app) << "damaged\n";
    bool rejected = false;
    try {
        (void)files.load();
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    require(rejected, "damaged file reported");
}
void readiness() {
    const auto state = [](const ReadinessFacts& facts, const std::string& id) {
        for (const auto& item : Readiness::judge(facts))
            if (item.id == id) {
                require(!item.detailVi.empty() && !item.detailEn.empty(), id + " explains itself");
                return item.state;
            }
        throw std::runtime_error("no item " + id);
    };
    ReadinessFacts facts;
    facts.linuxSystem = true;
    for (const char* id : {"wifi", "cable", "snmp", "https", "store", "ids"})
        require(state(facts, id) == ReadyState::Missing, std::string(id) + " missing");
    require(state(facts, "compare") == ReadyState::Limited, "tools missing");

    facts.cards = {{"eth0", false, false}, {"wlan0", true, true}};
    require(state(facts, "wifi") == ReadyState::Limited, "a new scan needs root");
    require(state(facts, "cable") == ReadyState::Missing, "Wi-Fi is not a cable");
    require(state(facts, "capture") == ReadyState::Limited, "capture needs root");
    facts.netAdmin = facts.rawCapture = facts.cards[0].carrier = true;
    require(state(facts, "wifi") == ReadyState::Ready && state(facts, "cable") == ReadyState::Ready,
            "both cards usable");
    facts.virtualMachine = true;
    require(state(facts, "cable") == ReadyState::Limited, "virtual switch");

    facts.snmpBuilt = facts.httpsBuilt = facts.storeBuilt = facts.journalReadable = true;
    require(state(facts, "snmp") == ReadyState::Limited, "no SNMP account");
    facts.snmpCredentials = true;
    facts.syslogPortFree = false;
    require(state(facts, "siem") == ReadyState::Limited, "port in use");
    facts.syslogPortFree = true;
    facts.virtualMachine = false;
    facts.tools = Readiness::usefulTools();
    for (const auto& item : Readiness::judge(facts))
        require(item.state == ReadyState::Ready && item.fix.empty(), item.id + " ready");

    facts.linuxSystem = false;
    for (const auto& item : Readiness::judge(facts))
        require(item.id != "siem" && item.id != "ids", "not examined on other systems");
    (void)Readiness::gather(); // only reads; works on every system
}
} // namespace
int main(int argc, char** argv) {
    const std::map<std::string, void (*)()> cases{
        {"channels", channels}, {"nl80211", nl80211},    {"capture", capture},
        {"pktmon", pktmon},     {"times", times},        {"lldp", lldp},
        {"cdp", cdp},           {"walk", walk},          {"reciprocal", reciprocal},
        {"store", store},       {"readiness", readiness}};
    try {
        cases.at(argc == 2 ? argv[1] : "")();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
