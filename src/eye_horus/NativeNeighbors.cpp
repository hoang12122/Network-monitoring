#include "eye_horus/NativeNeighbors.h"
#include "eye_horus/Platform.h"
#include <algorithm>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#ifdef __linux__
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <arpa/inet.h>
#include <cstring>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#elif defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>
#endif
namespace eyehorus {
std::vector<MacEvidence> normalizeNeighbors(const std::vector<CachedNeighbor>& rows, unsigned index,
                                            const std::string& scope) {
    if (!index || !validScope(scope) || scope.size() > 64 || rows.size() > 40000)
        throw std::invalid_argument("invalid neighbor cache scope/index/size");
    std::map<std::pair<std::string, std::string>, MacEvidence> found;
    for (const auto& row : rows) {
        if (!row.usable || row.interfaceIndex != index)
            continue;
        const auto ip = canonicalEvidenceAddress(row.address);
        if (!ip)
            continue;
        std::ostringstream mac;
        mac << std::hex << std::setfill('0');
        for (unsigned i = 0; i < 6; ++i) {
            if (i)
                mac << ':';
            mac << std::setw(2) << unsigned(row.mac[i]);
        }
        MacEvidence e{
            scope + ":if" + std::to_string(index), "unknown", mac.str(), *ip, "os-neighbor", 1};
        if (validEvidence(e))
            found.emplace(std::make_pair(e.mac, e.address), std::move(e));
    }
    std::vector<MacEvidence> out;
    for (auto& v : found)
        out.push_back(std::move(v.second));
    return out;
}
std::vector<MacEvidence> localNeighbors(unsigned index, const std::string& scope) {
    if (!index || index > static_cast<unsigned>(std::numeric_limits<int>::max()) ||
        !validScope(scope) || scope.size() > 64)
        throw std::invalid_argument("explicit local interface index and scope required");
    std::vector<CachedNeighbor> rows;
#ifdef __linux__
    class Socket {
    public:
        int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        ~Socket() {
            if (fd >= 0)
                ::close(fd);
        }
    } sock;
    if (sock.fd < 0)
        throw std::runtime_error("local netlink socket unavailable");
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(sock.fd, reinterpret_cast<sockaddr*>(&local), sizeof local) < 0)
        throw std::runtime_error("local netlink bind failed");
    class Request {
    public:
        nlmsghdr header;
        ndmsg message;
    } req{};
    req.header.nlmsg_len = NLMSG_LENGTH(sizeof(ndmsg));
    req.header.nlmsg_type = RTM_GETNEIGH;
    req.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.header.nlmsg_seq = 1;
    req.message.ndm_family = AF_UNSPEC;
    req.message.ndm_ifindex = static_cast<int>(index);
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(sock.fd, &req, req.header.nlmsg_len, 0, reinterpret_cast<sockaddr*>(&kernel),
                 sizeof kernel) < 0)
        throw std::runtime_error("local kernel neighbor query failed");
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    bool done = false;
    unsigned messages = 0;
    while (!done) {
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                             deadline - std::chrono::steady_clock::now())
                             .count();
        if (remaining <= 0)
            throw std::runtime_error("local neighbor cache timeout");
        pollfd p{sock.fd, POLLIN, 0};
        const auto ready = ::poll(&p, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0 || !(p.revents & POLLIN))
            throw std::runtime_error("local neighbor cache incomplete");
        alignas(nlmsghdr) unsigned char buf[65536];
        sockaddr_nl sender{};
        iovec vec{buf, sizeof buf};
        msghdr msg{};
        msg.msg_name = &sender;
        msg.msg_namelen = sizeof sender;
        msg.msg_iov = &vec;
        msg.msg_iovlen = 1;
        auto n = ::recvmsg(sock.fd, &msg, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0 || msg.msg_flags & MSG_TRUNC || sender.nl_pid != 0)
            throw std::runtime_error("invalid kernel response");
        std::size_t len = static_cast<std::size_t>(n);
        auto* cursor = buf;
        while (len) {
            if (len < sizeof(nlmsghdr))
                throw std::runtime_error("truncated kernel message");
            auto* h = reinterpret_cast<nlmsghdr*>(cursor);
            const auto step = static_cast<std::size_t>(NLMSG_ALIGN(h->nlmsg_len));
            if (h->nlmsg_len < sizeof(nlmsghdr) || h->nlmsg_len > len || step > len)
                throw std::runtime_error("invalid kernel message length");
            cursor += step;
            len -= step;
            if (++messages > 50000 || h->nlmsg_seq != 1 || (h->nlmsg_flags & NLM_F_DUMP_INTR))
                throw std::runtime_error("neighbor dump interrupted or limit");
            if (h->nlmsg_type == NLMSG_DONE) {
                if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(int))) {
                    int error = 0;
                    std::memcpy(&error, NLMSG_DATA(h), sizeof error);
                    if (error)
                        throw std::runtime_error("kernel neighbor dump failed");
                }
                done = true;
                break;
            }
            if (h->nlmsg_type == NLMSG_ERROR)
                throw std::runtime_error("kernel neighbor dump error");
            if (h->nlmsg_type != RTM_NEWNEIGH || h->nlmsg_len < NLMSG_LENGTH(sizeof(ndmsg)))
                continue;
            const auto* nd = static_cast<const ndmsg*>(NLMSG_DATA(h));
            if (nd->ndm_ifindex <= 0 || static_cast<unsigned>(nd->ndm_ifindex) != index ||
                (nd->ndm_family != AF_INET && nd->ndm_family != AF_INET6) ||
                !(nd->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE |
                                   NUD_PERMANENT | NUD_NOARP)) ||
                (nd->ndm_state & (NUD_FAILED | NUD_INCOMPLETE)) || (nd->ndm_flags & NTF_PROXY))
                continue;
            const auto alen = nd->ndm_family == AF_INET ? 4U : 16U;
            int attrs = static_cast<int>(h->nlmsg_len - NLMSG_LENGTH(sizeof(ndmsg)));
            auto* a =
                reinterpret_cast<rtattr*>(reinterpret_cast<unsigned char*>(const_cast<ndmsg*>(nd)) +
                                          NLMSG_ALIGN(sizeof(ndmsg)));
            CachedNeighbor row;
            row.interfaceIndex = index;
            bool mac = false, addr = false;
            for (; RTA_OK(a, attrs); a = RTA_NEXT(a, attrs)) {
                if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) == alen) {
                    char text[INET6_ADDRSTRLEN]{};
                    if (::inet_ntop(nd->ndm_family, RTA_DATA(a), text, sizeof text)) {
                        row.address = text;
                        addr = true;
                    }
                }
                if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == 6) {
                    std::memcpy(row.mac.data(), RTA_DATA(a), 6);
                    mac = true;
                }
            }
            if (attrs != 0)
                throw std::runtime_error("invalid neighbor attributes");
            row.usable = mac && addr;
            if (row.usable) {
                if (rows.size() >= 40000)
                    throw std::runtime_error("neighbor row limit");
                rows.push_back(std::move(row));
            }
        }
        if (!done && len != 0)
            throw std::runtime_error("invalid neighbor message length");
    }
#elif defined(__APPLE__)
    // Route neighbor-cache records (RTF_LLINFO), scoped to explicit interface.
    // Darwin routing messages use 32-bit sockaddr alignment.
    for (int family : {AF_INET, AF_INET6}) {
        int mib[6] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_FLAGS, RTF_LLINFO};
        std::size_t size = 0;
        if (::sysctl(mib, 6, nullptr, &size, nullptr, 0) != 0 || size > 8U * 1024U * 1024U)
            throw std::runtime_error("macOS neighbor cache unavailable or exceeds limit");
        if (!size)
            continue;
        std::vector<unsigned char> data(size);
        if (::sysctl(mib, 6, data.data(), &size, nullptr, 0) != 0 || size > data.size())
            throw std::runtime_error("macOS neighbor cache changed; retry");
        for (std::size_t pos = 0; pos < size;) {
            if (size - pos < sizeof(rt_msghdr))
                throw std::runtime_error("short routing record");
            rt_msghdr h{};
            std::memcpy(&h, data.data() + pos, sizeof h);
            if (h.rtm_msglen < sizeof h || h.rtm_msglen > size - pos)
                throw std::runtime_error("invalid routing record length");
            const auto begin = pos;
            pos += h.rtm_msglen;
            if (h.rtm_version != RTM_VERSION || h.rtm_index != index ||
                !(h.rtm_flags & RTF_LLINFO) || (h.rtm_flags & RTF_GATEWAY))
                continue;
            const unsigned char* dst = nullptr;
            const unsigned char* gateway = nullptr;
            std::size_t dstLen = 0, gwLen = 0;
            std::size_t cursor = begin + sizeof h;
            for (int i = 0; i < RTAX_MAX; ++i) {
                if (!(h.rtm_addrs & (1 << i)))
                    continue;
                if (pos - cursor < 2)
                    throw std::runtime_error("short route sockaddr");
                const auto len = static_cast<std::size_t>(data[cursor]);
                const auto padded = len ? ((len + 3U) & ~std::size_t(3)) : 4U;
                if (padded > pos - cursor || len > pos - cursor)
                    throw std::runtime_error("invalid route sockaddr");
                if (i == RTAX_DST) {
                    dst = data.data() + cursor;
                    dstLen = len;
                }
                if (i == RTAX_GATEWAY) {
                    gateway = data.data() + cursor;
                    gwLen = len;
                }
                cursor += padded;
            }
            if (!dst || !gateway || dstLen < 2 || gwLen < offsetof(sockaddr_dl, sdl_data) ||
                gateway[1] != AF_LINK || dst[1] != family)
                continue;
            sockaddr_dl link{};
            std::memcpy(&link, gateway, std::min(gwLen, sizeof link));
            const auto offset = offsetof(sockaddr_dl, sdl_data) + link.sdl_nlen;
            if (link.sdl_alen != 6 || offset > gwLen || gwLen - offset < 6 ||
                link.sdl_index != index)
                continue;
            CachedNeighbor row;
            row.interfaceIndex = index;
            char text[INET6_ADDRSTRLEN]{};
            if (family == AF_INET) {
                if (dstLen < sizeof(sockaddr_in))
                    continue;
                sockaddr_in a{};
                std::memcpy(&a, dst, sizeof a);
                if (!::inet_ntop(AF_INET, &a.sin_addr, text, sizeof text))
                    continue;
            } else {
                if (dstLen < sizeof(sockaddr_in6))
                    continue;
                sockaddr_in6 a{};
                std::memcpy(&a, dst, sizeof a);
                if (IN6_IS_ADDR_LINKLOCAL(&a.sin6_addr)) {
                    a.sin6_addr.s6_addr[2] = 0;
                    a.sin6_addr.s6_addr[3] = 0;
                }
                if (!::inet_ntop(AF_INET6, &a.sin6_addr, text, sizeof text))
                    continue;
            }
            row.address = text;
            row.usable = true;
            std::copy_n(gateway + offset, 6, row.mac.begin());
            if (rows.size() >= 40000)
                throw std::runtime_error("neighbor row limit");
            rows.push_back(std::move(row));
        }
    }
#elif defined(_WIN32)
    class Table {
    public:
        PMIB_IPNET_TABLE2 p = nullptr;
        ~Table() {
            if (p)
                FreeMibTable(p);
        }
    } table;
    if (GetIpNetTable2(AF_UNSPEC, &table.p) != NO_ERROR || !table.p)
        throw std::runtime_error("IP Helper neighbor cache unavailable");
    if (table.p->NumEntries > 40000)
        throw std::runtime_error("neighbor row limit");
    for (ULONG i = 0; i < table.p->NumEntries; ++i) {
        const auto& n = table.p->Table[i];
        if (n.InterfaceIndex != index || n.PhysicalAddressLength != 6 ||
            n.State == NlnsIncomplete || n.State == NlnsUnreachable)
            continue;
        char text[46]{};
        const auto af = n.Address.si_family;
        if (af == AF_INET) {
            auto a = n.Address.Ipv4.sin_addr;
            if (!InetNtopA(AF_INET, &a, text, sizeof text))
                continue;
        } else if (af == AF_INET6) {
            auto a = n.Address.Ipv6.sin6_addr;
            if (!InetNtopA(AF_INET6, &a, text, sizeof text))
                continue;
        } else
            continue;
        CachedNeighbor r;
        r.interfaceIndex = index;
        r.address = text;
        r.usable = true;
        std::copy_n(n.PhysicalAddress, 6, r.mac.begin());
        rows.push_back(std::move(r));
    }
#else
    throw std::runtime_error(
        "native neighbor backend not built for this OS; use authorized offline import");
#endif
    return normalizeNeighbors(rows, index, scope);
}
} // namespace eyehorus
