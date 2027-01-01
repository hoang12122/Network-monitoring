#include "eye_horus/LiveLayer2.h"
#include "PcapRuntime.h"
#include <algorithm>
#include <stdexcept>
#ifdef EYE_HORUS_HAVE_PCAP
#ifdef _WIN32
#include <winsock2.h>
#endif
#include <chrono>
#include <map>
#include <memory>
#include <pcap.h>
#include <thread>
#include <tuple>
#endif
namespace eyehorus {
std::vector<MacEvidence> discoveryFrameEvidence(const unsigned char* data, std::size_t captured,
                                                std::size_t wire, int link,
                                                const std::string& scope) {
    auto rows = frameEvidence(data, captured, wire, link, scope);
    if (std::none_of(rows.begin(), rows.end(), [](const auto& r) {
            return r.source == "arp" || r.source == "ndp" || r.source == "lldp" ||
                   r.source == "cdp";
        }))
        return {};
    return rows;
}
bool liveLayer2Available() noexcept {
#ifdef EYE_HORUS_HAVE_PCAP
    return netops::pcapRuntimeReady();
#else
    return false;
#endif
}
std::vector<MacEvidence> collectLiveLayer2(const std::string& name, const std::string& scope,
                                           unsigned seconds) {
    if (name.empty() || name.size() > 512 || name.find('\0') != std::string::npos ||
        name == "any" || !validScope(scope) || seconds < 1 || seconds > 10)
        throw std::invalid_argument(
            "explicit local Ethernet interface, scope and duration 1-10 seconds required");
#ifdef EYE_HORUS_HAVE_PCAP
    if (!netops::pcapRuntimeReady())
        throw std::runtime_error("Npcap is not installed; get it from https://npcap.com");
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* raw = nullptr;
    if (pcap_findalldevs(&raw, error) != 0)
        throw std::runtime_error("local capture interface enumeration failed");
    std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> list(raw, pcap_freealldevs);
    bool found = false;
    for (auto* i = raw; i; i = i->next)
        if (i->name && name == i->name)
            found = true;
    if (!found)
        throw std::invalid_argument("interface is not a listed local device");
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(
        pcap_open_live(name.c_str(), 2048, 0, 100, error), pcap_close);
    if (!handle || pcap_datalink(handle.get()) != DLT_EN10MB ||
        pcap_setnonblock(handle.get(), 1, error) != 0)
        throw std::runtime_error("local Ethernet capture unavailable");
    class Filter {
    public:
        bpf_program program{};
        bool ready = false;
        ~Filter() {
            if (ready)
                pcap_freecode(&program);
        }
    } filter;
    const char* expression = "arp or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or icmp6 or "
                             "ether proto 0x8100 or ether proto 0x88a8 or ether proto 0x9100";
    if (pcap_compile(handle.get(), &filter.program, expression, 1, PCAP_NETMASK_UNKNOWN) != 0)
        throw std::runtime_error("discovery filter unavailable");
    filter.ready = true;
    if (pcap_setfilter(handle.get(), &filter.program) != 0)
        throw std::runtime_error("discovery filter install failed");
    using Key = std::tuple<std::string, std::string, std::string, std::string, std::string>;
    std::map<Key, MacEvidence> rows;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    unsigned frames = 0;
    while (std::chrono::steady_clock::now() < end) {
        pcap_pkthdr* header = nullptr;
        const unsigned char* data = nullptr;
        const auto rc = pcap_next_ex(handle.get(), &header, &data);
        if (rc == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        if (rc != 1 || !header || !data)
            throw std::runtime_error("capture incomplete; no metadata committed");
        if (++frames > 10000)
            throw std::runtime_error("capture frame limit; no metadata committed");
        for (auto& e :
             discoveryFrameEvidence(data, header->caplen, header->len, DLT_EN10MB, scope)) {
            Key key{e.scope, e.vlan, e.mac, e.address, e.source};
            auto i = rows.find(key);
            if (i == rows.end()) {
                if (rows.size() >= 40000)
                    throw std::runtime_error("capture evidence limit");
                rows.emplace(std::move(key), std::move(e));
            } else
                ++i->second.observations;
        }
    }
    std::vector<MacEvidence> result;
    for (auto& row : rows)
        result.push_back(std::move(row.second));
    return result;
#else
    throw std::runtime_error("live libpcap/Npcap backend not built");
#endif
}
} // namespace eyehorus
