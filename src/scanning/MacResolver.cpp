#include "MacResolver.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
// clang-format off
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
// clang-format on
#elif defined(__linux__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#if defined(__APPLE__)
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#endif
#endif

namespace {

bool parseIpv4(const std::string& text, std::uint32_t& result) {
    std::array<unsigned, 4> octets{};
    std::size_t index = 0;
    std::size_t start = 0;
    while (index < octets.size()) {
        const std::size_t dot = text.find('.', start);
        const std::size_t end = dot == std::string::npos ? text.size() : dot;
        if (start == end || end - start > 3) {
            return false;
        }
        unsigned value = 0;
        for (std::size_t i = start; i < end; ++i) {
            const unsigned char ch = static_cast<unsigned char>(text[i]);
            if (!std::isdigit(ch)) {
                return false;
            }
            value = value * 10 + static_cast<unsigned>(ch - '0');
            if (value > 255) {
                return false;
            }
        }
        octets[index++] = value;
        if (index == octets.size()) {
            if (dot != std::string::npos) {
                return false;
            }
        } else if (dot == std::string::npos) {
            return false;
        }
        start = end + 1;
    }
    result = (octets[0] << 24U) | (octets[1] << 16U) | (octets[2] << 8U) | octets[3];
    return true;
}

#if defined(_WIN32)
std::uint32_t maskFromPrefix(unsigned prefix) {
    return prefix == 0 ? 0U : (0xffffffffU << (32U - prefix));
}

#endif

#if defined(_WIN32) || defined(__APPLE__)
std::string formatMac(const unsigned char* bytes, std::size_t length) {
    if (length != 6 || bytes == nullptr || (bytes[0] & 1U) != 0) {
        return {};
    }
    bool allZero = true;
    bool allOnes = true;
    std::ostringstream stream;
    stream << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < length; ++i) {
        allZero = allZero && bytes[i] == 0;
        allOnes = allOnes && bytes[i] == 0xff;
        if (i > 0) {
            stream << ':';
        }
        stream << std::setw(2) << static_cast<unsigned>(bytes[i]);
    }
    return allZero || allOnes ? std::string() : stream.str();
}

#endif

[[maybe_unused]] bool sameSubnet(std::uint32_t first, std::uint32_t second, std::uint32_t mask) {
    return (first & mask) == (second & mask);
}

#if defined(_WIN32)

class AdapterMatch {
public:
    bool onLink = false;
    std::string localMac;
};

AdapterMatch findWindowsAdapter(std::uint32_t target) {
    AdapterMatch match;
    ULONG bytes = 0;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD error = GetAdaptersAddresses(AF_INET, flags, nullptr, nullptr, &bytes);
    if (error != ERROR_BUFFER_OVERFLOW || bytes == 0) {
        return match;
    }
    std::vector<unsigned char> buffer(bytes);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    error = GetAdaptersAddresses(AF_INET, flags, nullptr, adapters, &bytes);
    if (error != NO_ERROR) {
        return match;
    }

    for (const auto* adapter = adapters; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp ||
            adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        for (const auto* current = adapter->FirstUnicastAddress; current != nullptr;
             current = current->Next) {
            if (current->Address.lpSockaddr == nullptr ||
                current->Address.lpSockaddr->sa_family != AF_INET ||
                current->OnLinkPrefixLength == 0 || current->OnLinkPrefixLength > 32) {
                continue;
            }
            const auto* local =
                reinterpret_cast<const sockaddr_in*>(current->Address.lpSockaddr);
            const std::uint32_t localIp = ntohl(local->sin_addr.s_addr);
            const std::uint32_t mask = maskFromPrefix(current->OnLinkPrefixLength);
            const std::string mac = formatMac(adapter->PhysicalAddress,
                                               adapter->PhysicalAddressLength);
            if (target == localIp && !mac.empty()) {
                match.localMac = mac;
                match.onLink = true;
                return match;
            }
            if (sameSubnet(target, localIp, mask) && !mac.empty()) {
                match.onLink = true;
            }
        }
    }
    return match;
}

#elif defined(__linux__) || defined(__APPLE__)

class InterfaceMatch {
public:
    bool onLink = false;
    std::string localInterface;
    std::vector<std::string> interfaceNames;
};

InterfaceMatch findPosixInterface(std::uint32_t target) {
    InterfaceMatch match;
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0) {
        return match;
    }
    for (const ifaddrs* entry = all; entry != nullptr; entry = entry->ifa_next) {
        if (entry->ifa_addr == nullptr || entry->ifa_netmask == nullptr ||
            entry->ifa_name == nullptr || entry->ifa_addr->sa_family != AF_INET ||
            (entry->ifa_flags & IFF_UP) == 0 || (entry->ifa_flags & IFF_LOOPBACK) != 0) {
            continue;
        }
        const auto* addr = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
        const auto* mask = reinterpret_cast<const sockaddr_in*>(entry->ifa_netmask);
        const std::uint32_t localIp = ntohl(addr->sin_addr.s_addr);
        const std::uint32_t subnetMask = ntohl(mask->sin_addr.s_addr);
        if (localIp == target) {
            match.localInterface = entry->ifa_name;
            match.onLink = true;
        }
        if (subnetMask != 0 && sameSubnet(target, localIp, subnetMask)) {
            match.onLink = true;
            match.interfaceNames.emplace_back(entry->ifa_name);
        }
    }
    freeifaddrs(all);
    return match;
}

std::string getLocalMac(const std::string& interfaceName) {
#if defined(__linux__)
    std::ifstream input("/sys/class/net/" + interfaceName + "/address");
    std::string mac;
    if (input >> mac) {
        return MacResolver::validMac(mac) ? mac : std::string();
    }
#elif defined(__APPLE__)
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0) {
        return {};
    }
    std::string mac;
    for (const ifaddrs* entry = all; entry != nullptr; entry = entry->ifa_next) {
        if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr ||
            interfaceName != entry->ifa_name || entry->ifa_addr->sa_family != AF_LINK) {
            continue;
        }
        const auto* link = reinterpret_cast<const sockaddr_dl*>(entry->ifa_addr);
        mac = formatMac(reinterpret_cast<const unsigned char*>(LLADDR(link)), link->sdl_alen);
        if (!mac.empty()) {
            break;
        }
    }
    freeifaddrs(all);
    return mac;
#endif
    return {};
}

std::string lookupNeighbor(const std::string& ip, const std::vector<std::string>& names) {
#if defined(__linux__)
    std::ifstream input("/proc/net/arp");
    std::string line;
    std::getline(input, line); // Header.
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string address, hwType, flagsText, mac, mask, iface;
        if (!(fields >> address >> hwType >> flagsText >> mac >> mask >> iface) || address != ip) {
            continue;
        }
        unsigned flags = 0;
        std::istringstream hexFlags(flagsText);
        hexFlags >> std::hex >> flags;
        if (!hexFlags || (flags & 2U) == 0U || !MacResolver::validMac(mac)) {
            continue;
        }
        for (const std::string& name : names) {
            if (name == iface) {
                return mac;
            }
        }
    }
#elif defined(__APPLE__)
    // Read the kernel's cached on-link IPv4 neighbor entries via routing sysctl.
    // No subprocess, shell command, third-party package or kernel extension.
    const int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO};
    std::size_t required = 0;
    if (sysctl(const_cast<int*>(mib), 6, nullptr, &required, nullptr, 0) != 0 ||
        required == 0 || required > 8U * 1024U * 1024U) {
        return {};
    }
    std::vector<unsigned char> table(required);
    if (sysctl(const_cast<int*>(mib), 6, table.data(), &required, nullptr, 0) != 0) {
        return {};
    }
    for (std::size_t at = 0; at + sizeof(rt_msghdr) <= required;) {
        const auto* message = reinterpret_cast<const rt_msghdr*>(table.data() + at);
        if (message->rtm_msglen < sizeof(rt_msghdr) || message->rtm_msglen > required - at) {
            break;
        }
        const unsigned char* current = table.data() + at + sizeof(rt_msghdr);
        const unsigned char* end = table.data() + at + message->rtm_msglen;
        const sockaddr* dest = nullptr;
        const sockaddr* gateway = nullptr;
        for (int kind = 0; kind < RTAX_MAX && current + sizeof(sockaddr) <= end; ++kind) {
            if ((message->rtm_addrs & (1 << kind)) == 0) {
                continue;
            }
            const auto* address = reinterpret_cast<const sockaddr*>(current);
            const std::size_t bytes = address->sa_len == 0 ? sizeof(long) : address->sa_len;
            if (bytes > static_cast<std::size_t>(end - current)) {
                break;
            }
            if (kind == RTAX_DST) {
                dest = address;
            } else if (kind == RTAX_GATEWAY) {
                gateway = address;
            }
            const std::size_t aligned = (bytes + sizeof(long) - 1U) & ~(sizeof(long) - 1U);
            if (aligned > static_cast<std::size_t>(end - current)) {
                break;
            }
            current += aligned;
        }
        if (dest != nullptr && gateway != nullptr && dest->sa_family == AF_INET &&
            gateway->sa_family == AF_LINK) {
            const auto* targetAddress = reinterpret_cast<const sockaddr_in*>(dest);
            const auto* link = reinterpret_cast<const sockaddr_dl*>(gateway);
            char name[IF_NAMESIZE] = {};
            const bool allowedIface = if_indextoname(link->sdl_index, name) != nullptr &&
                std::find(names.begin(), names.end(), std::string(name)) != names.end();
            if (allowedIface && targetAddress->sin_addr.s_addr == inet_addr(ip.c_str())) {
                const std::string mac =
                    formatMac(reinterpret_cast<const unsigned char*>(LLADDR(link)), link->sdl_alen);
                if (MacResolver::validMac(mac)) {
                    return mac;
                }
            }
        }
        at += message->rtm_msglen;
    }
#endif
    return {};
}

#endif

} // namespace

MacLookupResult::MacLookupResult(bool found, std::string address, std::string source,
                                 std::string message)
    : found_(found), address_(std::move(address)), source_(std::move(source)),
      message_(std::move(message)) {}

bool MacLookupResult::found() const {
    return found_;
}

const std::string& MacLookupResult::address() const {
    return address_;
}

const std::string& MacLookupResult::source() const {
    return source_;
}

const std::string& MacLookupResult::message() const {
    return message_;
}

bool MacResolver::validMac(const std::string& text) {
    std::array<unsigned char, 6> bytes{};
    std::size_t at = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (at >= text.size()) {
            return false;
        }
        unsigned octet = 0;
        std::size_t digits = 0;
        while (at < text.size() && text[at] != ':') {
            const unsigned char ch = static_cast<unsigned char>(text[at]);
            if (!std::isxdigit(ch) || digits >= 2) {
                return false;
            }
            octet = octet * 16U + static_cast<unsigned>(
                        std::isdigit(ch) ? ch - '0' : (std::tolower(ch) - 'a' + 10));
            ++digits;
            ++at;
        }
        if (digits == 0) {
            return false;
        }
        bytes[i] = static_cast<unsigned char>(octet);
        if (i + 1 < bytes.size()) {
            if (at == text.size() || text[at] != ':') {
                return false;
            }
            ++at;
        }
    }
    if (at != text.size() || (bytes[0] & 1U) != 0) {
        return false;
    }
    bool zero = true;
    for (unsigned char byte : bytes) {
        zero = zero && byte == 0;
    }
    return !zero;
}

MacLookupResult MacResolver::resolve(const std::string& ipv4) {
    std::uint32_t target = 0;
    if (!parseIpv4(ipv4, target)) {
        return {false, {}, {}, "Invalid IPv4 address"};
    }
    if ((target >> 24U) == 127U) {
        return {false, {}, {}, "Loopback has no Ethernet MAC"};
    }
    if (target == 0U || target == 0xffffffffU || (target >> 28U) >= 14U) {
        return {false, {}, {}, "Not a unicast IPv4 target"};
    }

#if defined(_WIN32)
    const AdapterMatch adapter = findWindowsAdapter(target);
    if (!adapter.localMac.empty()) {
        return {true, adapter.localMac, "Local interface", "Local adapter physical address"};
    }
    if (!adapter.onLink) {
        return {false, {}, {}, "IP is not on a directly connected subnet"};
    }
    in_addr address{};
    address.S_un.S_addr = htonl(target);
    std::array<ULONG, 2> macBuffer{};
    ULONG macLength = 6;
    const DWORD error = SendARP(address.S_un.S_addr, 0, macBuffer.data(), &macLength);
    if (error != NO_ERROR) {
        return {false, {}, {}, "SendARP could not resolve this on-link IP (code " +
                                    std::to_string(error) + ")"};
    }
    const std::string mac = formatMac(reinterpret_cast<const unsigned char*>(macBuffer.data()),
                                      macLength);
    if (!MacResolver::validMac(mac)) {
        return {false, {}, {}, "Invalid ARP hardware address"};
    }
    return {true, mac, "Windows SendARP", "Observed on directly connected subnet"};
#elif defined(__linux__) || defined(__APPLE__)
    const InterfaceMatch match = findPosixInterface(target);
    if (!match.localInterface.empty()) {
        const std::string mac = getLocalMac(match.localInterface);
        if (MacResolver::validMac(mac)) {
            return {true, mac, "Local interface", "Local adapter physical address"};
        }
    }
    if (!match.onLink) {
        return {false, {}, {}, "IP is not on a directly connected subnet"};
    }
    const std::string mac = lookupNeighbor(ipv4, match.interfaceNames);
    if (MacResolver::validMac(mac)) {
        return {true, mac, "Neighbor/ARP cache", "Observed on directly connected subnet"};
    }
    return {false, {}, {}, "No ARP cache entry: run a probe then press M again"};
#else
    return {false, {}, {}, "This operating system is not supported"};
#endif
}
