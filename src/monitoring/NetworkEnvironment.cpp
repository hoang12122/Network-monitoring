#include "NetworkOperations.h"

#include <algorithm>
#include <fstream>
#include <memory>
#include <sstream>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>

#include <netioapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#endif
#endif

namespace netops {
namespace {
std::string numericAddress(const sockaddr* sa) {
    if (!sa) {
        return {};
    }
    char buffer[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        const auto* a = reinterpret_cast<const sockaddr_in*>(sa);
        return inet_ntop(AF_INET, &a->sin_addr, buffer, sizeof(buffer)) ? buffer : "";
    }
    if (sa->sa_family == AF_INET6) {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(sa);
        return inet_ntop(AF_INET6, &a->sin6_addr, buffer, sizeof(buffer)) ? buffer : "";
    }
    return {};
}
void addUnique(std::vector<std::string>& values, const std::string& value) {
    if (!value.empty() && std::find(values.begin(), values.end(), value) == values.end()) {
        values.push_back(value);
    }
}
#if !defined(_WIN32)
void readResolver(std::vector<std::string>& dns) {
    std::ifstream input("/etc/resolv.conf");
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream words(line);
        std::string key, value;
        if (words >> key >> value && key == "nameserver") {
            in_addr a4{};
            in6_addr a6{};
            if (inet_pton(AF_INET, value.c_str(), &a4) == 1 ||
                inet_pton(AF_INET6, value.c_str(), &a6) == 1) {
                addUnique(dns, value);
            }
        }
    }
}
#endif
#if defined(__linux__)
std::string routeHex(const std::string& text) {
    if (text.size() != 8 || text.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
        return {};
    }
    const auto v = static_cast<std::uint32_t>(std::stoul(text, nullptr, 16));
    // /proc/net/route prints the native integer representation of IPv4 bytes.
    return Cidr::formatAddress(ntohl(v));
}
#endif
#if defined(__APPLE__)
std::string cfText(CFTypeRef value) {
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) {
        return {};
    }
    char buf[1024]{};
    return CFStringGetCString(static_cast<CFStringRef>(value), buf, sizeof(buf),
                              kCFStringEncodingUTF8)
               ? buf
               : "";
}
#endif
} // namespace
NetworkEnvironment NetworkEnvironment::collect() {
    NetworkEnvironment result;
#if defined(_WIN32)
    WSADATA startup{};
    if (WSAStartup(MAKEWORD(2, 2), &startup) != 0) {
        result.notes_.push_back("Winsock initialization failed");
        return result;
    }
    class WinsockCleanup {
    public:
        ~WinsockCleanup() {
            WSACleanup();
        }
    } cleanup;
    ULONG size = 15000;
    std::vector<unsigned char> buffer(size);
    ULONG code = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && code == ERROR_BUFFER_OVERFLOW; ++attempt) {
        if (size > 4U * 1024U * 1024U) {
            break;
        }
        buffer.resize(size);
        code = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, nullptr,
                                    reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    if (code == NO_ERROR) {
        for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
                continue;
            }
            const std::string name = a->AdapterName ? a->AdapterName : "";
            for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
                if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) {
                    continue;
                }
                const auto ip = numericAddress(u->Address.lpSockaddr);
                const auto cidr = Cidr::parse(ip + "/" + std::to_string(u->OnLinkPrefixLength));
                if (cidr) {
                    result.interfaces_.emplace_back(name, ip, *cidr);
                }
            }
            for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
                addUnique(result.dns_, numericAddress(d->Address.lpSockaddr));
            }
        }
    } else {
        result.notes_.push_back("GetAdaptersAddresses failed: " + std::to_string(code));
    }
    MIB_IPFORWARD_TABLE2* table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) == NO_ERROR && table) {
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& row = table->Table[i];
            const auto cidr = Cidr::parse(
                numericAddress(reinterpret_cast<const sockaddr*>(&row.DestinationPrefix.Prefix)) +
                "/" + std::to_string(row.DestinationPrefix.PrefixLength));
            if (!cidr) {
                continue;
            }
            auto next = numericAddress(reinterpret_cast<const sockaddr*>(&row.NextHop));
            if (next == "0.0.0.0") {
                next.clear();
            }
            result.routes_.emplace_back("ifIndex=" + std::to_string(row.InterfaceIndex), next,
                                        *cidr, row.Metric);
        }
        FreeMibTable(table);
        result.notes_.push_back(
            "Windows route metric excludes interface metric; route selection is diagnostic only");
    } else {
        result.notes_.push_back("IPv4 route table unavailable");
    }
#else
    ifaddrs* first = nullptr;
    if (getifaddrs(&first) == 0) {
        const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(first, freeifaddrs);
        for (auto* a = first; a; a = a->ifa_next) {
            if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || !a->ifa_netmask ||
                !(a->ifa_flags & IFF_UP) || (a->ifa_flags & IFF_LOOPBACK)) {
                continue;
            }
            const auto ip = numericAddress(a->ifa_addr);
            const auto cidr = Cidr::fromMask(ip, numericAddress(a->ifa_netmask));
            if (cidr) {
                result.interfaces_.emplace_back(a->ifa_name, ip, *cidr);
            }
        }
    } else {
        result.notes_.push_back("getifaddrs failed");
    }
    readResolver(result.dns_);
#if defined(__linux__)
    std::ifstream routes("/proc/net/route");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line)) {
        std::istringstream in(line);
        std::string name, dest, gateway, flags, ref, use, subnetMask;
        unsigned metric = 0;
        if (!(in >> name >> dest >> gateway >> flags >> ref >> use >> metric >> subnetMask)) {
            continue;
        }
        if (flags.empty() || flags.size() > 8 ||
            flags.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos ||
            (std::stoul(flags, nullptr, 16) & 1U) == 0) {
            continue;
        }
        const auto cidr = Cidr::fromMask(routeHex(dest), routeHex(subnetMask));
        auto next = routeHex(gateway);
        if (next == "0.0.0.0") {
            next.clear();
        }
        if (cidr) {
            result.routes_.emplace_back(name, next, *cidr, metric);
        }
    }
    result.notes_.push_back(
        "Linux main IPv4 route table; policy routing/VRF and split DNS not resolved");
#elif defined(__APPLE__)
    const auto store = SCDynamicStoreCreate(nullptr, CFSTR("netmonitor"), nullptr, nullptr);
    if (store) {
        const auto ipv4 = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
        if (ipv4 && CFGetTypeID(ipv4) == CFDictionaryGetTypeID()) {
            const auto dict = static_cast<CFDictionaryRef>(ipv4);
            const auto router = cfText(CFDictionaryGetValue(dict, CFSTR("Router")));
            const auto name = cfText(CFDictionaryGetValue(dict, CFSTR("PrimaryInterface")));
            if (Cidr::address(router)) {
                result.routes_.emplace_back(name, router, *Cidr::parse("0.0.0.0/0"), 0);
            }
        }
        if (ipv4) {
            CFRelease(ipv4);
        }
        const auto dns = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/DNS"));
        if (dns && CFGetTypeID(dns) == CFDictionaryGetTypeID()) {
            const auto servers =
                CFDictionaryGetValue(static_cast<CFDictionaryRef>(dns), CFSTR("ServerAddresses"));
            if (servers && CFGetTypeID(servers) == CFArrayGetTypeID()) {
                const auto array = static_cast<CFArrayRef>(servers);
                for (CFIndex i = 0; i < CFArrayGetCount(array); ++i) {
                    addUnique(result.dns_, cfText(CFArrayGetValueAtIndex(array, i)));
                }
            }
        }
        if (dns) {
            CFRelease(dns);
        }
        CFRelease(store);
    }
    result.notes_.push_back("macOS logical on-link routes and primary default router only; scoped "
                            "VPN routes not resolved");
#endif
    for (const auto& i : result.interfaces_) {
        const auto exists =
            std::any_of(result.routes_.begin(), result.routes_.end(), [&](const auto& r) {
                return r.interfaceName() == i.name() && r.network().text() == i.cidr().text();
            });
        if (!exists) {
            result.routes_.emplace_back(i.name(), "", i.cidr(), 0);
        }
    }
#endif
    if (result.dns_.empty()) {
        result.notes_.push_back("No configured DNS resolver discovered");
    } else {
        result.notes_.push_back(
            "DNS addresses are configured resolvers, not proof of DNS health or upstream servers");
    }
    return result;
}
} // namespace netops
