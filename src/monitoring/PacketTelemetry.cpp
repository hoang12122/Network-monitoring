#include "NetworkOperations.h"
#include "PacketMonitor.h"
#include "PcapRuntime.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>
#include <thread>

#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>
#elif defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if_dl.h>
#include <sys/socket.h>
#elif defined(__linux__)
#include <fstream>
#endif

#if defined(NETMON_HAVE_PCAP)
#include <pcap.h>
#elif defined(__linux__)
#include <arpa/inet.h>
#include <cerrno>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace netops {
namespace {
std::uint16_t u16(const unsigned char* b) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(b[0]) << 8U) | b[1]);
}
#if defined(NETMON_HAVE_PCAP) || defined(__linux__)
#if defined(_WIN32) || defined(__APPLE__)
std::string macText(const unsigned char* bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (unsigned i = 0; i < 6; ++i) {
        if (i != 0) {
            text += ':';
        }
        text += digits[bytes[i] >> 4U];
        text += digits[bytes[i] & 15U];
    }
    return text;
}
#endif
// Hardware address by capture name; empty when the system does not report one.
std::string interfaceMac(const std::string& name) {
#if defined(_WIN32)
    // Npcap names look like \Device\NPF_{adapter GUID}.
    const auto brace = name.find('{');
    ULONG size = 0;
    if (brace == std::string::npos ||
        GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW) {
        return {};
    }
    std::vector<unsigned char> buffer(size);
    auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, first, &size) != NO_ERROR) {
        return {};
    }
    for (const auto* a = first; a != nullptr; a = a->Next) {
        if (a->AdapterName != nullptr && name.substr(brace) == a->AdapterName &&
            a->PhysicalAddressLength == 6) {
            return macText(a->PhysicalAddress);
        }
    }
    return {};
#elif defined(__APPLE__)
    ifaddrs* first = nullptr;
    if (getifaddrs(&first) != 0) {
        return {};
    }
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(first, freeifaddrs);
    for (const auto* a = first; a != nullptr; a = a->ifa_next) {
        if (a->ifa_addr != nullptr && a->ifa_addr->sa_family == AF_LINK && name == a->ifa_name) {
            const auto* link = reinterpret_cast<const sockaddr_dl*>(a->ifa_addr);
            if (link->sdl_alen == 6) {
                return macText(reinterpret_cast<const unsigned char*>(LLADDR(link)));
            }
        }
    }
    return {};
#else
    std::ifstream in("/sys/class/net/" + name + "/address");
    std::string text;
    in >> text;
    return text.size() == 17 && text != "00:00:00:00:00:00" ? text : std::string();
#endif
}
#endif
#if defined(_WIN32)
bool npcapReady() {
#if defined(NETMON_HAVE_PCAP)
    return pcapRuntimeReady();
#else
    return false;
#endif
}
#endif
} // namespace
PacketKind PacketSummary::kind() const {
    return kind_;
}
bool PacketSummary::truncated() const {
    return truncated_;
}
bool PacketSummary::rst() const {
    return rst_;
}
bool PacketSummary::syn() const {
    return syn_;
}
std::uint16_t PacketSummary::sourcePort() const {
    return sourcePort_;
}
std::uint16_t PacketSummary::destinationPort() const {
    return destinationPort_;
}
std::uint64_t CaptureReport::frames() const {
    return frames_;
}
std::uint64_t CaptureReport::count(PacketKind kind) const {
    const auto index = static_cast<std::size_t>(kind);
    return index < counts_.size() ? counts_[index] : 0;
}
std::uint64_t CaptureReport::applicationCount(AppProtocol app) const {
    const auto i = static_cast<std::size_t>(app);
    return i < applications_.size() ? applications_[i] : 0;
}
const std::string& CaptureReport::error() const {
    return error_;
}
std::vector<std::string> CaptureReport::describe() const {
    std::vector<std::string> lines;
    lines.push_back("Capture backend: " + (source_.empty() ? "Unavailable" : source_));
    lines.push_back("Frames delivered=" + std::to_string(frames_) +
                    " wire bytes=" + std::to_string(bytes_));
    constexpr std::array<const char*, 8> labels{
        {"Other L2", "ARP", "TCP", "UDP", "ICMP/ICMPv6", "IPv6 other", "IPv4 other", "Malformed"}};
    for (std::size_t i = 0; i < labels.size(); ++i) {
        lines.push_back(std::string(labels[i]) + "=" + std::to_string(counts_[i]));
    }
    lines.push_back("Header-limited/truncated=" + std::to_string(truncated_) +
                    " SYN flags=" + std::to_string(syn_) + " RST flags=" + std::to_string(reset_));
    lines.push_back("Backend-reported dropped=" + (dropped_ ? std::to_string(*dropped_) : "N/A"));
    lines.push_back("Capture window ms=" + std::to_string(durationMs_) +
                    " malformed layer parses=" + std::to_string(malformedLayers_));
    for (std::size_t i = 0; i < applications_.size(); ++i) {
        if (applications_[i]) {
            lines.push_back(std::string(PacketLayers::name(static_cast<AppProtocol>(i))) +
                            " frames=" + std::to_string(applications_[i]));
        }
    }
    for (const auto& neighbor : neighbors_) {
        lines.push_back("Observed neighbor " + neighbor.first + " advertised TTL=" +
                        std::to_string(neighbor.second) + " s (unverified L2 evidence)");
    }
    if (!error_.empty()) {
        lines.push_back("Capture error: " + error_);
    }
    lines.push_back("Only frames delivered to selected interface; no payload retained. TCP flags "
                    "do not establish application health.");
    return lines;
}
PacketSummary PacketTelemetry::parse(const unsigned char* b, std::size_t n, std::size_t wire,
                                     int linkType) {
    PacketSummary out;
    out.truncated_ = n < wire;
    auto malformed = [&]() {
        out.kind_ = PacketKind::Malformed;
        return out;
    };
    if (!b || n == 0 || n > wire) {
        return malformed();
    }
    std::size_t pos = 0;
    std::uint16_t type = 0;
    if (linkType == 1) {
        if (n < 14) {
            return malformed();
        }
        type = u16(b + 12);
        pos = 14;
    } else if (linkType == 113) {
        if (n < 16) {
            return malformed();
        }
        type = u16(b + 14);
        pos = 16;
    } else if (linkType == 276) {
        if (n < 20) {
            return malformed();
        }
        type = u16(b);
        pos = 20;
    } else if (linkType == 0 || linkType == 108) {
        if (n < 5) {
            return malformed();
        }
        pos = 4;
        type = (b[pos] >> 4U) == 4 ? 0x0800U : (b[pos] >> 4U) == 6 ? 0x86ddU : 0;
    } else if (linkType == 12 || linkType == 101) {
        type = (b[0] >> 4U) == 4 ? 0x0800U : (b[0] >> 4U) == 6 ? 0x86ddU : 0;
    } else {
        return out;
    }
    for (unsigned i = 0; type == 0x8100U || type == 0x88a8U || type == 0x9100U; ++i) {
        if (i >= 4 || n - pos < 4) {
            return malformed();
        }
        type = u16(b + pos + 2);
        pos += 4;
    }
    if (type == 0x0806U) {
        out.kind_ = PacketKind::Arp;
        return out;
    }
    unsigned protocol = 0;
    std::size_t end = n;
    bool nonInitial = false;
    bool fragmented = false;
    if (type == 0x0800U) {
        if (n - pos < 20 || (b[pos] >> 4U) != 4) {
            return malformed();
        }
        const auto header = static_cast<std::size_t>(b[pos] & 15U) * 4U;
        const auto total = static_cast<std::size_t>(u16(b + pos + 2));
        if (header < 20 || total < header || header > n - pos) {
            return malformed();
        }
        if (total > wire - pos) {
            return malformed();
        }
        end = pos + std::min(total, n - pos);
        protocol = b[pos + 9];
        const auto frag = u16(b + pos + 6);
        nonInitial = (frag & 0x1fffU) != 0;
        fragmented = (frag & 0x3fffU) != 0;
        pos += header;
        out.kind_ = PacketKind::Ipv4Other;
    } else if (type == 0x86ddU) {
        if (n - pos < 40 || (b[pos] >> 4U) != 6) {
            return malformed();
        }
        const auto payload = static_cast<std::size_t>(u16(b + pos + 4));
        protocol = b[pos + 6];
        pos += 40;
        out.kind_ = PacketKind::Ipv6Other;
        if (payload == 0) {
            return out;
        } // jumbograms not parsed
        if (payload > wire - pos) {
            return malformed();
        }
        end = pos + std::min(payload, n - pos);
        for (unsigned depth = 0;
             protocol == 0 || protocol == 43 || protocol == 44 || protocol == 60 || protocol == 51;
             ++depth) {
            if (depth >= 8 || end - pos < 2) {
                return malformed();
            }
            const auto next = b[pos];
            const std::size_t len = protocol == 44 ? 8U
                                    : protocol == 51
                                        ? (static_cast<std::size_t>(b[pos + 1]) + 2U) * 4U
                                        : (static_cast<std::size_t>(b[pos + 1]) + 1U) * 8U;
            if (len > end - pos) {
                return malformed();
            }
            if (protocol == 44) {
                const auto frag = u16(b + pos + 2);
                nonInitial = (frag & 0xfff8U) != 0;
                fragmented = nonInitial || (frag & 1U) != 0;
            }
            pos += len;
            protocol = next;
            if (nonInitial) {
                break;
            }
        }
    } else {
        return out;
    }
    if (protocol == 6) {
        out.kind_ = PacketKind::Tcp;
    } else if (protocol == 17) {
        out.kind_ = PacketKind::Udp;
    } else if (protocol == 1 || protocol == 58) {
        out.kind_ = PacketKind::Icmp;
    }
    if (nonInitial) {
        return out;
    }
    if (out.kind_ == PacketKind::Tcp || out.kind_ == PacketKind::Udp) {
        const auto minimum = out.kind_ == PacketKind::Tcp ? 20U : 8U;
        if (end - pos < minimum) {
            if (out.truncated_ || fragmented) {
                return out;
            }
            return malformed();
        }
        if (out.kind_ == PacketKind::Tcp) {
            const auto offset = static_cast<unsigned>(b[pos + 12] >> 4U) * 4U;
            if (offset < 20 || (offset > end - pos && !out.truncated_ && !fragmented)) {
                return malformed();
            }
            out.rst_ = (b[pos + 13] & 4U) != 0;
            out.syn_ = (b[pos + 13] & 2U) != 0;
        } else {
            const auto length = u16(b + pos + 4);
            if (length < 8 || (length > end - pos && !out.truncated_ && !fragmented)) {
                return malformed();
            }
        }
        out.sourcePort_ = u16(b + pos);
        out.destinationPort_ = u16(b + pos + 2);
    }
    return out;
}
void PacketTelemetry::accumulate(CaptureReport& report, const unsigned char* bytes,
                                 std::size_t captured, std::size_t wire, int linkType) {
    const auto layers = PacketLayers::inspect(bytes, captured, wire, linkType);
    ++report.applications_[static_cast<std::size_t>(layers.app())];
    if (layers.malformed()) {
        ++report.malformedLayers_;
    }
    if (layers.hasNeighbor()) {
        const auto key = std::string(PacketLayers::name(layers.app())) + " " + layers.neighborMac();
        if (layers.neighborTtl() == 0) {
            report.neighbors_.erase(key);
        } else if (report.neighbors_.size() < 128 || report.neighbors_.count(key)) {
            report.neighbors_.insert_or_assign(key, layers.neighborTtl());
        }
    }
    const auto p = parse(bytes, captured, wire, linkType);
    ++report.frames_;
    report.bytes_ += wire;
    ++report.counts_[static_cast<std::size_t>(p.kind())];
    if (p.truncated()) {
        ++report.truncated_;
    }
    if (p.rst()) {
        ++report.reset_;
    }
    if (p.syn()) {
        ++report.syn_;
    }
}
std::vector<std::string> PacketTelemetry::interfaces() {
    std::vector<std::string> result;
    for (auto& item : describedInterfaces()) {
        result.push_back(std::move(item.name));
    }
    return result;
}
std::vector<CaptureInterface> PacketTelemetry::describedInterfaces(std::string* problem) {
    std::vector<CaptureInterface> result;
#if defined(_WIN32)
    if (!npcapReady()) {
        std::string reason;
        result = PacketMonitor::interfaces(reason);
        if (problem) {
            *problem = reason;
        }
        return result;
    }
#endif
#if defined(NETMON_HAVE_PCAP)
    pcap_if_t* list = nullptr;
    char error[PCAP_ERRBUF_SIZE]{};
    if (pcap_findalldevs(&list, error) == 0) {
        const std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> owner(list, pcap_freealldevs);
        for (auto* p = list; p; p = p->next) {
            if (p->name && std::strcmp(p->name, "any") != 0) {
                result.push_back(
                    {p->name, p->description ? p->description : "", interfaceMac(p->name)});
            }
        }
    }
#elif defined(__linux__)
    auto* list = if_nameindex();
    if (list) {
        for (auto* p = list; p->if_index != 0 && p->if_name; ++p) {
            result.push_back({p->if_name, "", interfaceMac(p->if_name)});
        }
        if_freenameindex(list);
    }
#endif
    if (problem && result.empty()) {
        *problem = "No capture interface available; root rights or a build with libpcap needed";
    }
    return result;
}
CaptureReport PacketTelemetry::capture(const std::string& name, unsigned seconds) {
    CaptureOptions options;
    options.seconds = seconds;
    return capture(name, options);
}
CaptureReport PacketTelemetry::capture(const std::string& name, const CaptureOptions& options) {
    CaptureReport report;
    if (options.seconds == 0 || options.seconds > 300) {
        report.error_ = "Capture duration must be 1-300 seconds";
        return report;
    }
    const auto names = interfaces();
    if (name.empty() || std::find(names.begin(), names.end(), name) == names.end()) {
        report.error_ = "Choose an enumerated local interface; capture backend may be missing";
        return report;
    }
    const auto start = std::chrono::steady_clock::now();
    const auto end = start + std::chrono::seconds(options.seconds);
    // Bounded transient bytes; enough for standard Ethernet and some L7 envelopes.
    constexpr std::size_t snaplen = 2048;
    const std::uint64_t frameLimit = options.frameLimit;
    const auto running = [&] {
        return std::chrono::steady_clock::now() < end && !(options.stopped && options.stopped());
    };
    const auto accept = [&](const unsigned char* bytes, std::size_t captured, std::size_t wire,
                            int link, std::uint64_t micros) {
        // The fallback below has no kernel filter, so discovery frames are selected here too.
        if (options.discoveryOnly &&
            !PacketLayers::inspect(bytes, captured, wire, link).hasNeighbor()) {
            return;
        }
        accumulate(report, bytes, captured, wire, link);
        if (options.sink) {
            options.sink(bytes, captured, wire, link, micros);
        }
    };
#if defined(_WIN32)
    if (!npcapReady()) {
        report.error_ = PacketMonitor::capture(name, options, accept, report.source_);
        report.durationMs_ = std::uint64_t{options.seconds} * 1000U;
        if (options.stopped && options.stopped()) {
            report.durationMs_ = std::min(
                report.durationMs_,
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                               std::chrono::steady_clock::now() - start)
                                               .count()));
        }
        if (report.error_.empty() && report.frames_ >= frameLimit) {
            report.error_ = "Frame limit reached; capture stopped early";
        }
        return report;
    }
#endif
#if defined(NETMON_HAVE_PCAP)
    report.source_ =
        options.promiscuous ? "libpcap/Npcap (promiscuous)" : "libpcap/Npcap (non-promiscuous)";
    char err[PCAP_ERRBUF_SIZE]{};
    const std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(
        pcap_open_live(name.c_str(), static_cast<int>(snaplen), options.promiscuous ? 1 : 0, 100,
                       err),
        pcap_close);
    if (!handle) {
        report.error_ = err;
        return report;
    }
    if (pcap_setnonblock(handle.get(), 1, err) != 0) {
        report.error_ = err;
        return report;
    }
    const int link = pcap_datalink(handle.get());
    if (options.discoveryOnly) {
        if (link != DLT_EN10MB) {
            report.error_ = "LLDP/CDP need an Ethernet interface";
            return report;
        }
        bpf_program program{};
        // LLDP and CDP, untagged or inside one VLAN tag.
        const char* filter = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or "
                             "(vlan and ether proto 0x88cc)";
        if (pcap_compile(handle.get(), &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
            report.error_ = pcap_geterr(handle.get());
            return report;
        }
        const int installed = pcap_setfilter(handle.get(), &program);
        pcap_freecode(&program);
        if (installed != 0) {
            report.error_ = pcap_geterr(handle.get());
            return report;
        }
    }
    while (running() && report.frames_ < frameLimit) {
        pcap_pkthdr* hdr = nullptr;
        const unsigned char* data = nullptr;
        const int r = pcap_next_ex(handle.get(), &hdr, &data);
        if (r == 1 && hdr) {
            accept(data, hdr->caplen, hdr->len, link,
                   static_cast<std::uint64_t>(hdr->ts.tv_sec) * 1000000U +
                       static_cast<std::uint64_t>(hdr->ts.tv_usec));
        } else if (r == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        } else {
            report.error_ = pcap_geterr(handle.get());
            break;
        }
    }
    pcap_stat stats{};
    if (pcap_stats(handle.get(), &stats) == 0) {
        report.dropped_ = stats.ps_drop;
    }
#elif defined(__linux__)
    report.source_ =
        options.promiscuous ? "Linux AF_PACKET (promiscuous)" : "Linux AF_PACKET (non-promiscuous)";
    const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        report.error_ = std::strerror(errno);
        return report;
    }
    class Socket {
    private:
        int fd_;

    public:
        explicit Socket(int fd) : fd_(fd) {}
        ~Socket() {
            close(fd_);
        }
    } owner(fd);
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = static_cast<int>(if_nametoindex(name.c_str()));
    if (address.sll_ifindex <= 0 ||
        bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        report.error_ = "Cannot bind selected interface";
        return report;
    }
    if (options.promiscuous) {
        packet_mreq membership{};
        membership.mr_ifindex = address.sll_ifindex;
        membership.mr_type = PACKET_MR_PROMISC; // released when the socket closes
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &membership, sizeof(membership)) !=
            0) {
            report.error_ = std::strerror(errno);
            return report;
        }
    }
    std::array<unsigned char, snaplen> buf{};
    while (running() && report.frames_ < frameLimit) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int r = poll(&pfd, 1, 20);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            report.error_ = "Capture poll failed";
            break;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }
        const auto len = recv(fd, buf.data(), buf.size(), MSG_TRUNC);
        if (len < 0 && (errno == EAGAIN || errno == EINTR)) {
            continue;
        }
        if (len < 0) {
            report.error_ = std::strerror(errno);
            break;
        }
        const auto wire = static_cast<std::size_t>(len);
        const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch());
        accept(buf.data(), std::min(wire, buf.size()), wire, 1,
               static_cast<std::uint64_t>(now.count()));
    }
    tpacket_stats stats{};
    socklen_t len = sizeof(stats);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &len) == 0) {
        report.dropped_ = stats.tp_drops;
    }
#else
    (void)running;
    (void)snaplen;
    (void)frameLimit;
    (void)accept;
    report.error_ = "Build with the supported libpcap/Npcap development library";
#endif
    report.durationMs_ =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now() - start)
                                       .count());
    if (report.frames_ == frameLimit) {
        report.error_ = "Frame limit reached; capture stopped early";
    }
    return report;
}
} // namespace netops
