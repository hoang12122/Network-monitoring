#include "PingMonitor.h"

#include "Types.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#if defined(_WIN32)
// clang-format off
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>

#include <ws2tcpip.h>

#include <windows.h>

#include <iphlpapi.h>

#include <icmpapi.h>
// clang-format on
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif
#include <vector>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#endif
// Gui ICMP Echo bang API cua he dieu hanh (Windows IcmpSendEcho; POSIX SOCK_RAW hoac SOCK_DGRAM).

namespace {
// --- Ham dung chung tach dai mang /24 ---

constexpr int kDefaultTimeoutMs = 1000;
constexpr const char* kDefaultSubnetPrefix = "192.168.1";
constexpr char kPingPayload[] = "netmonitor-ping";

std::string extractSubnetPrefix(const std::string& ip) {
    const auto lastDot = ip.find_last_of('.');
    if (lastDot == std::string::npos) {
        return "";
    }
    return ip.substr(0, lastDot);
}

bool isLoopbackOrApipa(const std::string& ip) {
    return ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0;
}

bool updateSubnetCandidates(const std::string& ipText, bool physicalNonVirtual,
                            std::string& preferredPhysical, std::string& preferredRoutable,
                            std::string& fallbackPrefix) {
    const std::string prefix = extractSubnetPrefix(ipText);
    if (prefix.empty()) {
        return false;
    }
    const bool loopbackOrApipa = isLoopbackOrApipa(ipText);
    if (physicalNonVirtual && !loopbackOrApipa && preferredPhysical.empty()) {
        preferredPhysical = prefix;
        return true;
    }
    if (!loopbackOrApipa && preferredRoutable.empty()) {
        preferredRoutable = prefix;
    } else if (fallbackPrefix.empty()) {
        fallbackPrefix = prefix;
    }
    return false;
}

std::string pickSubnetCandidate(const std::string& preferredPhysical,
                                const std::string& preferredRoutable,
                                const std::string& fallbackPrefix) {
    if (!preferredPhysical.empty()) {
        return preferredPhysical;
    }
    if (!preferredRoutable.empty()) {
        return preferredRoutable;
    }
    if (!fallbackPrefix.empty()) {
        return fallbackPrefix;
    }
    return kDefaultSubnetPrefix;
}

} // namespace

PingMonitor::PingMonitor(int defaultTimeoutMs)
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : kDefaultTimeoutMs) {}

int PingMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}

#if defined(_WIN32)

// --- Cai dat ICMP va do card mang tren Windows ---

namespace {

class WinsockGuard {
private:
    bool initialized_ = false;

public:
    WinsockGuard() {
        WSADATA data{};
        initialized_ = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
    }

    ~WinsockGuard() {
        if (initialized_) {
            WSACleanup();
        }
    }

    WinsockGuard(const WinsockGuard&) = delete;
    WinsockGuard& operator=(const WinsockGuard&) = delete;
    WinsockGuard(WinsockGuard&&) = delete;
    WinsockGuard& operator=(WinsockGuard&&) = delete;
};

bool containsAsciiInsensitive(const wchar_t* wideText, const char* needle) {
    if (wideText == nullptr || needle == nullptr || needle[0] == '\0') {
        return false;
    }
    std::string ascii;
    for (const wchar_t* p = wideText; *p != L'\0'; ++p) {
        const wchar_t ch = *p;
        if (ch >= L'A' && ch <= L'Z') {
            ascii.push_back(static_cast<char>(ch - L'A' + L'a'));
        } else if (ch <= 127) {
            ascii.push_back(static_cast<char>(ch));
        } else {
            ascii.push_back('?');
        }
    }
    return ascii.find(needle) != std::string::npos;
}

bool isVirtualOrVpnAdapter(const IP_ADAPTER_ADDRESSES* adapter) {
    static const char* const kKeywords[] = {
        "virtual",   "vpn",       "tap",    "tun",       "hyper-v",  "wsl",
        "vmware",    "vbox",      "docker", "tailscale", "zerotier", "wireguard",
        "bluetooth", "vethernet", "npcap",  "loopback",  "pseudo",   "hamachi",
    };
    for (const char* keyword : kKeywords) {
        if (containsAsciiInsensitive(adapter->FriendlyName, keyword) ||
            containsAsciiInsensitive(adapter->Description, keyword)) {
            return true;
        }
    }
    return false;
}

} // namespace

ProbeResult PingMonitor::check(const Target& target) {
    static WinsockGuard winsockGuard;

    const std::string& ipAddress = target.getIpAddress();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    in_addr destAddr{};
    if (InetPtonA(AF_INET, ipAddress.c_str(), &destAddr) != 1) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Invalid IPv4 address: " + ipAddress);
    }

    const HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Failed to create ICMP handle (IcmpCreateFile error " +
                               std::to_string(GetLastError()) + ")");
    }

    char sendData[32] = {};
    std::memcpy(sendData, kPingPayload, sizeof(kPingPayload));
    const DWORD replySize = sizeof(ICMP_ECHO_REPLY) + sizeof(sendData) + 8;
    std::vector<unsigned char> replyBuffer(replySize);

    const DWORD returned =
        IcmpSendEcho(hIcmp, destAddr.S_un.S_addr, sendData, static_cast<WORD>(sizeof(sendData)),
                     nullptr, replyBuffer.data(), replySize, static_cast<DWORD>(timeoutMs));

    ProbeResult result;
    if (returned != 0) {
        const auto* echoReply = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuffer.data());
        if (echoReply->Status == IP_SUCCESS) {
            result =
                ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Responding,
                            static_cast<double>(echoReply->RoundTripTime), currentIsoTimestamp(),
                            "ICMP echo reply received");
        } else {
            result = ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply,
                                 -1.0, currentIsoTimestamp(),
                                 "ICMP reply error status " + std::to_string(echoReply->Status));
        }
    } else {
        const DWORD err = GetLastError();
        // Timeout hay host khong toi duoc tinh la khong phan hoi (NoReply).
        if (err == IP_REQ_TIMED_OUT || err == IP_DEST_HOST_UNREACHABLE ||
            err == IP_DEST_NET_UNREACHABLE || err == IP_TTL_EXPIRED_TRANSIT) {
            result = ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply,
                                 -1.0, currentIsoTimestamp(),
                                 "No ICMP reply or host unreachable (error " + std::to_string(err) +
                                     ")");
        } else {
            result = ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error,
                                 -1.0, currentIsoTimestamp(),
                                 "IcmpSendEcho failed (error " + std::to_string(err) + ")");
        }
    }

    IcmpCloseHandle(hIcmp);
    return result;
}

std::string PingMonitor::detectLocalSubnetPrefix() {
    ULONG bufferSize = 15000;
    std::vector<unsigned char> buffer(bufferSize);
    auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());

    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD ret = GetAdaptersAddresses(AF_INET, flags, nullptr, addresses, &bufferSize);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(bufferSize);
        addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        ret = GetAdaptersAddresses(AF_INET, flags, nullptr, addresses, &bufferSize);
    }
    if (ret != NO_ERROR) {
        return kDefaultSubnetPrefix;
    }

    std::string preferredPhysical;
    std::string preferredRoutable;
    std::string fallbackPrefix;

    for (auto* adapter = addresses; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) {
            continue;
        }
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }

        const bool physicalType =
            (adapter->IfType == IF_TYPE_ETHERNET_CSMACD || adapter->IfType == IF_TYPE_IEEE80211);
        const bool virtualAdapter = isVirtualOrVpnAdapter(adapter);

        for (auto* unicast = adapter->FirstUnicastAddress; unicast != nullptr;
             unicast = unicast->Next) {
            if (unicast->Address.lpSockaddr == nullptr ||
                unicast->Address.lpSockaddr->sa_family != AF_INET) {
                continue;
            }
            const auto* sockAddr =
                reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);
            char ipStr[INET_ADDRSTRLEN] = {0};
            if (InetNtopA(AF_INET, &sockAddr->sin_addr, ipStr, sizeof(ipStr)) == nullptr) {
                continue;
            }

            if (updateSubnetCandidates(ipStr, physicalType && !virtualAdapter, preferredPhysical,
                                       preferredRoutable, fallbackPrefix)) {
                break;
            }
        }
        if (!preferredPhysical.empty()) {
            return preferredPhysical;
        }
    }

    return pickSubnetCandidate(preferredPhysical, preferredRoutable, fallbackPrefix);
}

#else // Linux / macOS

// --- Cai dat raw/dgram ICMP theo RFC 792 tren Linux va macOS ---
namespace {

constexpr std::size_t kIcmpHeaderSize = 8;
constexpr std::size_t kIcmpPayloadSize = 32;
constexpr std::size_t kIcmpPacketSize = kIcmpHeaderSize + kIcmpPayloadSize;
constexpr std::size_t kRecvBufferSize = 128;
constexpr int kMinIpHeaderBytes = 20;
constexpr long long kMinSocketTimeoutUs = 1000;

unsigned short icmpChecksum(const void* data, int length) {
    const auto* buf = static_cast<const unsigned char*>(data);
    unsigned int sum = 0;

    while (length > 1) {
        unsigned short word = 0;
        std::memcpy(&word, buf, sizeof(word));
        sum += word;
        buf += 2;
        length -= 2;
    }
    if (length == 1) {
        sum += *buf;
    }

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return static_cast<unsigned short>(~sum);
}

std::uint16_t nextEchoSequence() {
    static std::atomic<std::uint16_t> counter{0};
    return counter.fetch_add(1, std::memory_order_relaxed);
}

bool isVirtualPosixInterface(const char* name) {
    if (name == nullptr) {
        return false;
    }
    std::string lower;
    for (const char* p = name; *p != '\0'; ++p) {
        const char ch = *p;
        if (ch >= 'A' && ch <= 'Z') {
            lower.push_back(static_cast<char>(ch - 'A' + 'a'));
        } else {
            lower.push_back(ch);
        }
    }
    static const char* const kPrefixes[] = {
        "docker", "veth",    "virbr", "utun", "tun",  "tap",   "wg",  "tailscale", "br-",
        "vmnet",  "vboxnet", "awdl",  "llw",  "anpi", "ipsec", "ppp", "p2p",
    };
    for (const char* prefix : kPrefixes) {
        if (lower.rfind(prefix, 0) == 0) {
            return true;
        }
    }
    return false;
}

int openIcmpSocket(bool& usingDgramSocket) {
    usingDgramSocket = false;
    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sockfd < 0 && (errno == EPERM || errno == EACCES)) {
        sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        usingDgramSocket = (sockfd >= 0);
    }
    return sockfd;
}

std::array<unsigned char, kIcmpPacketSize> buildEchoRequest(std::uint16_t echoId,
                                                            std::uint16_t echoSeq) {
    std::array<unsigned char, kIcmpPacketSize> packet{};
    packet[0] = static_cast<unsigned char>(ICMP_ECHO);
    packet[1] = 0;
    std::memcpy(packet.data() + 4, &echoId, sizeof(echoId));
    std::memcpy(packet.data() + 6, &echoSeq, sizeof(echoSeq));
    std::memcpy(packet.data() + kIcmpHeaderSize, kPingPayload, sizeof(kPingPayload));

    const unsigned short checksum = icmpChecksum(packet.data(), static_cast<int>(packet.size()));
    std::memcpy(packet.data() + 2, &checksum, sizeof(checksum));
    return packet;
}

bool isMatchingEchoReply(const unsigned char* buffer, ssize_t received, const sockaddr_in& fromAddr,
                         const sockaddr_in& destAddr, bool usingDgramSocket, std::uint16_t echoId,
                         std::uint16_t echoSeq) {
    if (received < 1 || fromAddr.sin_addr.s_addr != destAddr.sin_addr.s_addr) {
        return false;
    }

#if defined(__linux__)
    const bool hasIpHeader = !usingDgramSocket;
#else
    const bool hasIpHeader = true;
#endif

    std::size_t icmpOffset = 0;
    if (hasIpHeader) {
        if ((buffer[0] >> 4) != 4) {
            return false;
        }
        const int ipHeaderLen = (buffer[0] & 0x0F) * 4;
        if (ipHeaderLen < kMinIpHeaderBytes) {
            return false;
        }
        icmpOffset = static_cast<std::size_t>(ipHeaderLen);
    }
    if (static_cast<std::size_t>(received) < icmpOffset + kIcmpHeaderSize) {
        return false;
    }

    const unsigned char* icmpReply = buffer + icmpOffset;
    const unsigned char replyType = icmpReply[0];
    std::uint16_t replyId = 0;
    std::uint16_t replySeq = 0;
    std::memcpy(&replyId, icmpReply + 4, sizeof(replyId));
    std::memcpy(&replySeq, icmpReply + 6, sizeof(replySeq));

    const bool idMatches = usingDgramSocket || (replyId == echoId);
    return replyType == ICMP_ECHOREPLY && idMatches && replySeq == echoSeq;
}

} // namespace

ProbeResult PingMonitor::check(const Target& target) {
    const std::string& ipAddress = target.getIpAddress();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    sockaddr_in destAddr{};
    destAddr.sin_family = AF_INET;
    if (inet_pton(AF_INET, ipAddress.c_str(), &destAddr.sin_addr) != 1) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Invalid IPv4 address: " + ipAddress);
    }

    bool usingDgramSocket = false;
    const int sockfd = openIcmpSocket(usingDgramSocket);
    if (sockfd < 0) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Failed to create ICMP socket (requires root, CAP_NET_RAW, or "
                           "ping_group_range; error " +
                               std::to_string(errno) + ")");
    }

    const std::uint16_t echoId = static_cast<std::uint16_t>(getpid() & 0xFFFF);
    const std::uint16_t echoSeq = nextEchoSequence();
    const auto packet = buildEchoRequest(echoId, echoSeq);

    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::milliseconds(timeoutMs);

    const ssize_t sent = sendto(sockfd, packet.data(), packet.size(), 0,
                                reinterpret_cast<sockaddr*>(&destAddr), sizeof(destAddr));
    if (sent < 0) {
        const std::string detail =
            "Failed to send ICMP packet (error " + std::to_string(errno) + ")";
        close(sockfd);
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), detail);
    }

    std::array<unsigned char, kRecvBufferSize> buffer{};
    sockaddr_in fromAddr{};

    while (true) {
        const auto now = std::chrono::steady_clock::now();
        const long long remainingUs =
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
        if (remainingUs <= 0) {
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply,
                               -1.0, currentIsoTimestamp(), "ICMP echo request timed out");
        }

        // Giu it nhat 1 ms cho SO_RCVTIMEO de kernel khong lam tron xuong 0 (cho vo han).
        const long long timeoutUs =
            remainingUs < kMinSocketTimeoutUs ? kMinSocketTimeoutUs : remainingUs;
        timeval remainingTv{};
        remainingTv.tv_sec = static_cast<time_t>(timeoutUs / 1000000);
        remainingTv.tv_usec = static_cast<suseconds_t>(timeoutUs % 1000000);
        if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &remainingTv, sizeof(remainingTv)) != 0) {
            const std::string detail =
                "Failed to set ICMP socket timeout (error " + std::to_string(errno) + ")";
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error,
                               -1.0, currentIsoTimestamp(), detail);
        }

        socklen_t fromLen = sizeof(fromAddr);
        const ssize_t received = recvfrom(sockfd, buffer.data(), buffer.size(), 0,
                                          reinterpret_cast<sockaddr*>(&fromAddr), &fromLen);
        if (received < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
                continue;
            }
            const std::string detail =
                "Failed to receive ICMP reply (error " + std::to_string(errno) + ")";
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error,
                               -1.0, currentIsoTimestamp(), detail);
        }

        if (isMatchingEchoReply(buffer.data(), received, fromAddr, destAddr, usingDgramSocket,
                                echoId, echoSeq)) {
            const double elapsedMs =
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                    .count();
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Responding,
                               elapsedMs, currentIsoTimestamp(), "ICMP echo reply received");
        }
    }
}

std::string PingMonitor::detectLocalSubnetPrefix() {
    ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == -1) {
        return kDefaultSubnetPrefix;
    }

    std::string preferredPhysical;
    std::string preferredRoutable;
    std::string fallbackPrefix;

    for (ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if (ifa->ifa_flags & IFF_LOOPBACK) {
            continue;
        }
        if (!(ifa->ifa_flags & IFF_UP)) {
            continue;
        }

        const auto* sockAddr = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
        char ipStr[INET_ADDRSTRLEN] = {};
        if (inet_ntop(AF_INET, &sockAddr->sin_addr, ipStr, sizeof(ipStr)) == nullptr) {
            continue;
        }

        if (updateSubnetCandidates(ipStr, !isVirtualPosixInterface(ifa->ifa_name),
                                   preferredPhysical, preferredRoutable, fallbackPrefix)) {
            break;
        }
    }

    freeifaddrs(ifaddr);
    return pickSubnetCandidate(preferredPhysical, preferredRoutable, fallbackPrefix);
}

#endif // _WIN32

std::string PingMonitor::name() const {
    return "PingMonitor";
}
