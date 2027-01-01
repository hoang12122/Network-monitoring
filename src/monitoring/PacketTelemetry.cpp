#include "NetworkOperations.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>
#include <thread>

#if defined(NETMON_HAVE_PCAP)
#if defined(_WIN32)
#include <winsock2.h>
#endif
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
#if defined(NETMON_HAVE_PCAP)
    pcap_if_t* list = nullptr;
    char error[PCAP_ERRBUF_SIZE]{};
    if (pcap_findalldevs(&list, error) == 0) {
        const std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> owner(list, pcap_freealldevs);
        for (auto* p = list; p; p = p->next) {
            if (p->name && std::strcmp(p->name, "any") != 0) {
                result.emplace_back(p->name);
            }
        }
    }
#elif defined(__linux__)
    auto* list = if_nameindex();
    if (list) {
        for (auto* p = list; p->if_index != 0 && p->if_name; ++p) {
            result.emplace_back(p->if_name);
        }
        if_freenameindex(list);
    }
#endif
    return result;
}
CaptureReport PacketTelemetry::capture(const std::string& name, unsigned seconds) {
    CaptureReport report;
    if (seconds == 0 || seconds > 30) {
        report.error_ = "Capture duration must be 1-30 seconds";
        return report;
    }
    const auto names = interfaces();
    if (name.empty() || std::find(names.begin(), names.end(), name) == names.end()) {
        report.error_ = "Choose an enumerated local interface; capture backend may be missing";
        return report;
    }
    const auto start = std::chrono::steady_clock::now();
    const auto end = start + std::chrono::seconds(seconds);
    // Bounded transient bytes; enough for standard Ethernet and some L7 envelopes.
    constexpr std::size_t snaplen = 2048;
    constexpr std::uint64_t frameLimit = 100000;
#if defined(NETMON_HAVE_PCAP)
    report.source_ = "libpcap/Npcap (non-promiscuous)";
    char err[PCAP_ERRBUF_SIZE]{};
    const std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(
        pcap_open_live(name.c_str(), static_cast<int>(snaplen), 0, 100, err), pcap_close);
    if (!handle) {
        report.error_ = err;
        return report;
    }
    if (pcap_setnonblock(handle.get(), 1, err) != 0) {
        report.error_ = err;
        return report;
    }
    const int link = pcap_datalink(handle.get());
    while (std::chrono::steady_clock::now() < end && report.frames_ < frameLimit) {
        pcap_pkthdr* hdr = nullptr;
        const unsigned char* data = nullptr;
        const int r = pcap_next_ex(handle.get(), &hdr, &data);
        if (r == 1 && hdr) {
            accumulate(report, data, hdr->caplen, hdr->len, link);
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
    report.source_ = "Linux AF_PACKET (non-promiscuous)";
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
    std::array<unsigned char, snaplen> buf{};
    while (std::chrono::steady_clock::now() < end && report.frames_ < frameLimit) {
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
        accumulate(report, buf.data(), std::min(wire, buf.size()), wire, 1);
    }
    tpacket_stats stats{};
    socklen_t len = sizeof(stats);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &len) == 0) {
        report.dropped_ = stats.tp_drops;
    }
#else
    (void)end;
    (void)snaplen;
    (void)frameLimit;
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
