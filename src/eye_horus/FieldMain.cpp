// Work with real equipment: Wi-Fi survey, packet headers and the physical link map.
#include "NetworkOperations.h"
#include "PcapInspector.h"
#include "PcapWriter.h"
#include "WifiTelemetry.h"
#include "eye_horus/Readiness.h"
#include "eye_horus/Topology.h"
#ifdef EYE_HORUS_EMBEDDED_OPS
#include "HttpCall.h"
#include "SnmpMonitor.h"
#endif

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <ostream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <vector>

using namespace eyehorus;
namespace {
std::uint64_t utcNow() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}
unsigned seconds(const std::string& text) {
    if (text.empty() || text.size() > 3 ||
        text.find_first_not_of("0123456789") != std::string::npos || std::stoul(text) < 1 ||
        std::stoul(text) > 300)
        throw std::invalid_argument("seconds must be a number from 1 to 300");
    return static_cast<unsigned>(std::stoul(text));
}
void help() {
    std::cout
        << "Eye Horus field tools (use only on networks you are allowed to examine)\n\n"
           "  eye_horus --field check                      What this computer can do right now\n"
           "  eye_horus --field doctor [--en]              What is missing here, and the command "
           "that fixes it\n"
           "  eye_horus --field wifi                       Access points in range (new scan)\n"
           "  eye_horus --field wifi-cached                Access points already known to the OS\n"
           "  eye_horus --field interfaces                 Interfaces usable for capture\n"
           "  eye_horus --field capture <interface> <1-300 s> <new.pcap> [promisc]\n"
           "                                               Protocol headers only; opens in "
           "Wireshark\n"
           "  eye_horus --field listen <interface> <1-300 s> [data dir]\n"
           "                                               LLDP/CDP from the switch on this cable\n"
           "  eye_horus --field pcap <file> <interface name> [data dir]\n"
           "                                               LLDP/CDP from a capture made here\n"
           "  eye_horus --field snmp <switch IPv4> <2c|3> [data dir]\n"
           "                                               Read the neighbour table of a switch\n"
           "  eye_horus --field walk <saved snmpwalk -On file> [data dir]\n"
           "  eye_horus --field map [data dir]             Physical links collected so far\n"
           "  eye_horus --field dot [data dir]             The same map for Graphviz\n\n"
           "Switches send LLDP every 30 s and CDP every 60 s: listen for at least 65 s on a wired\n"
           "port. SNMP credentials come from NETMON_SNMP_* variables, see "
           "docs/FIELD_GUIDE_VI.md.\n";
}
int wifi(bool trigger) {
    if (trigger)
        std::cout << "Scanning...\n" << std::flush;
    const auto result = WifiTelemetry::scan(trigger);
    for (const auto& network : result.networks)
        std::cout << WifiTelemetry::formatNetwork(network) << '\n';
    std::cout << result.networks.size() << " access points, "
              << (result.fresh ? "new scan" : "system cache") << "; * = connected\n";
    if (!result.note.empty())
        std::cout << "Note: " << result.note << '\n';
    return result.networks.empty() ? 3 : 0;
}
int interfaces() {
    std::string problem;
    const auto found = netops::PacketTelemetry::describedInterfaces(&problem);
    for (std::size_t i = 0; i < found.size(); ++i)
        std::cout << i + 1 << ". " << found[i].name
                  << (found[i].mac.empty() ? "" : "  " + found[i].mac)
                  << (found[i].description.empty() ? "" : "  " + found[i].description) << '\n';
    if (found.empty())
        std::cerr << problem << '\n';
    return found.empty() ? 3 : 0;
}
// Accepts the name, or the number shown by "interfaces" (Windows names are long).
netops::CaptureInterface selectInterface(const std::string& choice) {
    std::string problem;
    const auto known = netops::PacketTelemetry::describedInterfaces(&problem);
    if (known.empty())
        throw std::runtime_error(problem);
    for (const auto& item : known)
        if (item.name == choice)
            return item;
    if (!choice.empty() && choice.size() <= 3 &&
        choice.find_first_not_of("0123456789") == std::string::npos) {
        const auto number = std::stoul(choice);
        if (number >= 1 && number <= known.size())
            return known[number - 1];
    }
    throw std::invalid_argument("unknown interface; see eye_horus --field interfaces");
}
int capture(const std::string& choice, unsigned duration, const std::string& path,
            bool promiscuous) {
    const auto name = selectInterface(choice).name;
    netops::PcapWriter writer(path);
    netops::CaptureOptions options;
    options.seconds = duration;
    options.promiscuous = promiscuous;
    bool stored = true;
    options.sink = [&](const unsigned char* bytes, std::size_t captured, std::size_t wire, int link,
                       std::uint64_t micros) {
        stored = writer.write(bytes, captured, wire, link, micros) && stored;
    };
    std::cout << "Capturing on " << name << " for " << duration << " s...\n" << std::flush;
    const auto report = netops::PacketTelemetry::capture(name, options);
    for (const auto& line : report.describe())
        std::cout << line << '\n';
    const bool saved = writer.finish() && stored;
    if (writer.frames() == 0) {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::cerr << "No frames captured; no file was written\n";
        return 2;
    }
    if (!saved) {
        std::cerr << "The capture file is incomplete (disk error)\n";
        return 2;
    }
    std::cout << "Saved " << writer.frames() << " frames to " << path
              << " (headers only, no application content)\n";
    return report.error().empty() ? 0 : 2;
}
int showMap(const std::string& directory, bool dot) {
    const auto links = buildTopology(TopologyStore(directory).load(), utcNow());
    if (dot) {
        writeDot(std::cout, links);
        return links.empty() ? 3 : 0;
    }
    for (const auto& link : links)
        std::cout << formatLink(link) << '\n';
    if (links.empty()) {
        std::cout << "No links collected yet; use listen, snmp, walk or pcap first\n";
        return 3;
    }
    const auto both = std::count_if(links.begin(), links.end(), [](const auto& item) {
        return item.status == LinkStatus::BothEnds;
    });
    std::cout << links.size() << " links, " << both
              << " reported by both ends. Devices announce themselves without authentication; "
                 "check important cables by hand.\n";
    return 0;
}
int listen(const std::string& choice, unsigned duration, const std::string& directory) {
    const auto selected = selectInterface(choice);
    const auto& name = selected.name;
    NeighborCollector collector(
        localHostEnd(selected.description.empty() ? name : selected.description, selected.mac));
    netops::CaptureOptions options;
    options.seconds = duration;
    options.promiscuous = true; // the card drops LLDP/CDP group addresses otherwise
    options.discoveryOnly = true;
    options.sink = [&](const unsigned char* bytes, std::size_t captured, std::size_t wire, int link,
                       std::uint64_t micros) {
        collector.add(bytes, captured, wire, link, micros / 1000000U);
    };
    std::cout << "Listening for LLDP/CDP on " << name << " for " << duration << " s...\n"
              << std::flush;
    const auto report = netops::PacketTelemetry::capture(name, options);
    if (!report.error().empty()) {
        std::cerr << report.error() << '\n';
        return 2;
    }
    const auto links = collector.links();
    if (links.empty()) {
        std::cout << "No LLDP or CDP heard (" << report.frames()
                  << " discovery frames). Use a wired port, listen 65 s or more, and check that "
                     "LLDP/CDP is enabled on the switch.\n";
        return 3;
    }
    TopologyStore(directory).update(links);
    return showMap(directory, false);
}
// The inspector prints a report; only its frame callback is needed here.
class NullBuffer : public std::streambuf {
    int_type overflow(int_type c) override {
        return traits_type::not_eof(c);
    }
};
int fromPcap(const std::string& file, const std::string& name, const std::string& directory) {
    const auto known = netops::PacketTelemetry::describedInterfaces();
    const auto found = std::find_if(known.begin(), known.end(),
                                    [&](const auto& item) { return item.name == name; });
    NeighborCollector collector(localHostEnd(name, found == known.end() ? "" : found->mac));
    NullBuffer buffer;
    std::ostream ignored(&buffer);
    const auto now = utcNow();
    if (!netops::PcapInspector::inspectFile(
            file, ignored,
            [&](const unsigned char* bytes, std::size_t captured, std::size_t wire, int link,
                const std::string&) { collector.add(bytes, captured, wire, link, now); }))
        throw std::runtime_error("unsupported or damaged capture file");
    const auto links = collector.links();
    if (links.empty()) {
        std::cout << "No LLDP or CDP in this file\n";
        return 3;
    }
    TopologyStore(directory).update(links);
    return showMap(directory, false);
}
int storeTable(const std::vector<netops::SnmpRow>& rows, const std::string& directory) {
    std::string name;
    const auto links = linksFromLldpMib(rows, utcNow(), &name);
    TopologyStore(directory).replaceDevice(links.front().local.id, links);
    const bool none = links.front().remote.id.empty();
    std::cout << name << ": " << (none ? 0 : links.size()) << " neighbours in its LLDP table\n";
    return showMap(directory, false);
}
int fromWalk(const std::string& file, const std::string& directory) {
    std::ifstream in(file, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot open " + file);
    return storeTable(parseSnmpWalk(in), directory);
}
int fromSnmp(const std::string& address, const std::string& version, const std::string& directory) {
#ifdef EYE_HORUS_EMBEDDED_OPS
    if (version != "2c" && version != "3")
        throw std::invalid_argument("SNMP version must be 2c or 3");
    const netops::SnmpProfile profile(address, version == "3" ? netops::SnmpVersion::V3
                                                              : netops::SnmpVersion::V2c);
    return storeTable(netops::snmpWalk(profile, ".1.0.8802.1.1.2.1"), directory);
#else
    (void)address;
    (void)version;
    (void)directory;
    throw std::runtime_error("SNMP is not part of this build; import a saved snmpwalk instead");
#endif
}
int check() {
    std::cout << "Eye Horus 2.0.0 RC15 - field readiness of this computer\n";
    const auto adapters = WifiTelemetry::collect();
    std::cout << "\nWi-Fi adapters: " << adapters.size() << " (" << WifiTelemetry::backendName()
              << ")\n";
    for (const auto& adapter : adapters) {
        const auto value = [](int number, const char* unit) {
            return number == -1 ? std::string("N/A") : std::to_string(number) + unit;
        };
        std::cout << "  " << adapter.interfaceName() << ": "
                  << (adapter.connected() ? "connected" : "not connected") << ", signal "
                  << value(adapter.rssiDbm(), " dBm") << ", noise "
                  << value(adapter.noiseDbm(), " dBm") << ", frequency "
                  << value(adapter.frequencyMhz(), " MHz") << '\n';
    }
    const auto scan = WifiTelemetry::scan(false);
    std::cout << "  Access points in the system cache: " << scan.networks.size()
              << (scan.note.empty() ? "" : " - " + scan.note) << '\n';
    std::cout << "\nPacket capture: ";
    std::string problem;
    const auto found = netops::PacketTelemetry::describedInterfaces(&problem);
    if (found.empty())
        std::cout << problem << '\n';
    else {
        std::cout << found.size() << " interfaces\n";
        bool refused = false;
        constexpr std::size_t kProbed = 12; // up to one second each
        for (std::size_t i = 0; i < std::min(found.size(), kProbed); ++i) {
            const auto& item = found[i];
            if (item.mac.empty())
                continue; // loopback and diagnostic pseudo-interfaces
            netops::CaptureOptions options;
            options.seconds = 1;
            options.frameLimit = 1;
            const auto report = netops::PacketTelemetry::capture(item.name, options);
            const bool opened = report.error().empty() || report.frames() != 0;
            refused = refused || report.error().find("ermi") != std::string::npos;
            std::cout << "  " << i + 1 << ". " << item.name
                      << (item.description.empty() ? "" : " (" + item.description + ")") << ": "
                      << (opened ? report.frames() != 0 ? "receives frames" : "opens, no traffic"
                                 : "cannot open - " + report.error())
                      << " [" << report.source() << "]\n";
        }
        if (refused)
            std::cout << "  Capture needs administrator rights: run this command again with sudo "
                         "(Windows: as Administrator)\n";
    }
    std::cout << "\nPhysical links: listen on a wired interface above, or read a switch by SNMP (";
#ifdef EYE_HORUS_EMBEDDED_OPS
    std::cout << (netops::nativeSnmpSupported() ? "built in" : "import a saved snmpwalk");
#else
    std::cout << "import a saved snmpwalk";
#endif
    std::cout << ")\n";
    return 0;
}
// 0: everything is ready; 3: something is missing or limited.
int doctor(bool vietnamese) {
    auto facts = Readiness::gather();
#ifdef EYE_HORUS_EMBEDDED_OPS
    facts.snmpBuilt = netops::nativeSnmpSupported();
    facts.httpsBuilt = netops::HttpCall::supported();
#endif
#ifdef EYE_HORUS_PERSISTENCE
    facts.storeBuilt = true;
#endif
#ifdef EYE_HORUS_FIELD_PCAP
    facts.captureBuilt = true;
#endif
    const auto items = Readiness::judge(facts);
    std::cout << "Eye Horus 2.0.0 RC15 - "
              << (vietnamese ? "máy này còn thiếu gì" : "what this computer lacks") << "\n\n"
              << Readiness::format(items, vietnamese);
    return std::all_of(items.begin(), items.end(),
                       [](const auto& item) { return item.state == ReadyState::Ready; })
               ? 0
               : 3;
}
} // namespace

int eyeHorusFieldMain(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    const std::string mode = args.empty() ? "--help" : args[0];
    const auto count = args.size();
    const auto directory = [&](std::size_t index) {
        return count > index ? args[index] : std::string("data");
    };
    if (count <= 1 && mode == "--help") {
        help();
        return 0;
    }
    if (mode == "check" && count == 1)
        return check();
    if (mode == "doctor" && (count == 1 || (count == 2 && args[1] == "--en")))
        return doctor(count == 1);
    if (mode == "wifi" && count == 1)
        return wifi(true);
    if (mode == "wifi-cached" && count == 1)
        return wifi(false);
    if (mode == "interfaces" && count == 1)
        return interfaces();
    if (mode == "capture" && (count == 4 || (count == 5 && args[4] == "promisc")))
        return capture(args[1], seconds(args[2]), args[3], count == 5);
    if (mode == "listen" && (count == 3 || count == 4))
        return listen(args[1], seconds(args[2]), directory(3));
    if (mode == "pcap" && (count == 3 || count == 4))
        return fromPcap(args[1], args[2], directory(3));
    if (mode == "snmp" && (count == 3 || count == 4))
        return fromSnmp(args[1], args[2], directory(3));
    if (mode == "walk" && (count == 2 || count == 3))
        return fromWalk(args[1], directory(2));
    if ((mode == "map" || mode == "dot") && count <= 2)
        return showMap(directory(1), mode == "dot");
    help();
    return 2;
}
