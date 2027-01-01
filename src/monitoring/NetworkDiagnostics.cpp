#include "NetworkDiagnostics.h"
#include "NetworkOperations.h"
#include "PacketLayers.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <utility>
#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>

#include <icmpapi.h>
#else
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <netinet/ip_icmp.h>
#include <poll.h>
#endif
#endif
#if defined(__linux__)
#include <linux/errqueue.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#endif

namespace netops {
DiagnosticResult::DiagnosticResult(bool ok, std::vector<std::string> lines)
    : ok_(ok), lines_(std::move(lines)) {}
namespace {
#if defined(_WIN32)
using SocketHandle = SOCKET;
constexpr auto invalid = INVALID_SOCKET;
class SocketContext {
private:
    bool ok_;

public:
    SocketContext() : ok_(false) {
        WSADATA data{};
        ok_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~SocketContext() {
        if (ok_) {
            WSACleanup();
        }
    }
    bool ok() const {
        return ok_;
    }
};
void closeSocket(SocketHandle fd) {
    closesocket(fd);
}
#else
using SocketHandle = int;
constexpr SocketHandle invalid = -1;
class SocketContext {
public:
    bool ok() const {
        return true;
    }
};
void closeSocket(SocketHandle fd) {
    close(fd);
}
#endif
class SocketOwner {
private:
    SocketHandle fd_;

public:
    explicit SocketOwner(SocketHandle fd) : fd_(fd) {}
    ~SocketOwner() {
        if (fd_ != invalid) {
            closeSocket(fd_);
        }
    }
    SocketOwner(const SocketOwner&) = delete;
    SocketOwner& operator=(const SocketOwner&) = delete;
    SocketHandle get() const {
        return fd_;
    }
};
unsigned u16(const unsigned char* p) {
    return (static_cast<unsigned>(p[0]) << 8U) | p[1];
}
bool unicast(const std::string& address) {
    const auto a = Cidr::address(address);
    return a && (*a >> 24U) > 0 && (*a >> 24U) < 224 && *a != 0xffffffffU;
}
bool validLabel(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
}
bool question(const std::string& input, std::vector<unsigned char>& out) {
    if (input.empty() || input.size() > 254) {
        return false;
    }
    std::string name = input;
    if (name.back() == '.') {
        name.pop_back();
    }
    if (name.empty() || name.size() > 253) {
        return false;
    }
    std::size_t pos = 0;
    while (pos < name.size()) {
        auto dot = name.find('.', pos);
        if (dot == std::string::npos) {
            dot = name.size();
        }
        const auto len = dot - pos;
        if (!len || len > 63 || name[pos] == '-' || name[dot - 1] == '-') {
            return false;
        }
        out.push_back(static_cast<unsigned char>(len));
        for (std::size_t i = pos; i < dot; ++i) {
            const auto c = static_cast<unsigned char>(name[i]);
            if (!validLabel(c)) {
                return false;
            }
            out.push_back(c);
        }
        if (dot == name.size()) {
            break;
        }
        pos = dot + 1;
        if (pos == name.size()) {
            return false;
        }
    }
    out.insert(out.end(), {0, 0, 1, 0, 1});
    return true;
}
unsigned char lower(unsigned char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<unsigned char>(c + 32) : c;
}
bool matchedQuestion(const unsigned char* p, std::size_t n, const std::vector<unsigned char>& q) {
    return n >= 12 + q.size() &&
           std::equal(q.begin(), q.end(), p + 12,
                      [](unsigned char a, unsigned char b) { return lower(a) == lower(b); });
}
std::string elapsed(std::chrono::steady_clock::time_point start) {
    return std::to_string(
               std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                   .count()) +
           " ms";
}
} // namespace
DiagnosticResult NetworkDiagnostics::dnsCheck(const std::string& resolver,
                                              const std::string& name) {
    if (!unicast(resolver)) {
        return {false, {"Invalid IPv4 resolver"}};
    }
    const auto environment = NetworkEnvironment::collect();
    if (std::find(environment.dns().begin(), environment.dns().end(), resolver) ==
        environment.dns().end()) {
        return {false, {"Select an observed configured IPv4 DNS resolver"}};
    }
    std::vector<unsigned char> q;
    if (!question(name, q)) {
        return {false, {"Invalid ASCII DNS name"}};
    }
    std::random_device random;
    const auto id = static_cast<unsigned>(random()) & 0xffffU;
    std::vector<unsigned char> packet{static_cast<unsigned char>(id >> 8U),
                                      static_cast<unsigned char>(id),
                                      1,
                                      0,
                                      0,
                                      1,
                                      0,
                                      0,
                                      0,
                                      0,
                                      0,
                                      0};
    packet.insert(packet.end(), q.begin(), q.end());
    SocketContext context;
    if (!context.ok()) {
        return {false, {"Socket initialization failed"}};
    }
    SocketOwner fd(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (fd.get() == invalid) {
        return {false, {"DNS socket unavailable"}};
    }
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(53);
    if (inet_pton(AF_INET, resolver.c_str(), &dest.sin_addr) != 1) {
        return {false, {"Invalid resolver"}};
    }
    if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) != 0) {
        return {false, {"DNS route/socket error"}};
    }
#if !defined(_WIN32)
    if (fd.get() >= FD_SETSIZE) {
        return {false, {"DNS descriptor out of select range"}};
    }
#endif
    const auto start = std::chrono::steady_clock::now();
    if (send(fd.get(), reinterpret_cast<const char*>(packet.data()),
             static_cast<int>(packet.size()), 0) != static_cast<int>(packet.size())) {
        return {false, {"DNS query send failed"}};
    }
    fd_set read{};
    FD_SET(fd.get(), &read);
    timeval tv{};
    tv.tv_sec = 2;
#if defined(_WIN32)
    const int result = select(0, &read, nullptr, nullptr, &tv);
#else
    const int result = select(fd.get() + 1, &read, nullptr, nullptr, &tv);
#endif
    if (result <= 0) {
        return {false, {result == 0 ? "DNS timeout" : "DNS select failed"}};
    }
    std::array<unsigned char, 4096> data{};
    const auto got =
        recv(fd.get(), reinterpret_cast<char*>(data.data()), static_cast<int>(data.size()), 0);
    if (got < 12 || static_cast<std::size_t>(got) >= data.size()) {
        return {false, {"DNS response missing or truncated"}};
    }
    const auto n = static_cast<std::size_t>(got);
    const auto checked = validateDnsReply(data.data(), n, static_cast<std::uint16_t>(id), name);
    std::vector<std::string> lines{"DNS UDP resolver=" + resolver + " RTT=" + elapsed(start)};
    lines.insert(lines.end(), checked.lines().begin(), checked.lines().end());
    return {checked.ok(), std::move(lines)};
}
DiagnosticResult NetworkDiagnostics::validateDnsReply(const unsigned char* data, std::size_t n,
                                                      std::uint16_t id, const std::string& name) {
    std::vector<unsigned char> q;
    if (!data || n < 12 || n > 65535 || !question(name, q)) {
        return {false, {"Invalid DNS response input"}};
    }
    if (u16(data) != id || !(data[2] & 0x80U) || (data[2] & 0x78U) != 0 || u16(data + 4) != 1 ||
        !matchedQuestion(data, n, q)) {
        return {false, {"DNS response did not match request"}};
    }
    if (data[2] & 2U) {
        return {false, {"DNS TC flag set; UDP check inconclusive (TCP fallback not implemented)"}};
    }
    if (!PacketLayers::validDnsEnvelope(data, n)) {
        return {false, {"Malformed DNS response"}};
    }
    const auto rcode = data[3] & 15U, answers = u16(data + 6);
    // A NOERROR envelope alone is not proof of correct A resolution; validate answer owner/type
    // conservatively.
    std::size_t pos = 12 + q.size();
    bool directA = false;
    for (unsigned i = 0; i < answers; ++i) {
        const auto begin = pos;
        while (pos < n && data[pos] && data[pos] < 64) {
            pos += static_cast<std::size_t>(data[pos]) + 1;
        }
        if (pos >= n) {
            break;
        }
        bool direct = false;
        if ((data[pos] & 0xc0U) == 0xc0U) {
            if (n - pos < 2) {
                break;
            }
            direct = pos == begin && data[pos] == 0xc0 && data[pos + 1] == 12;
            pos += 2;
        } else if (data[pos] == 0) {
            ++pos;
            direct =
                pos - begin == q.size() - 4 &&
                std::equal(q.begin(), q.end() - 4, data + begin,
                           [](unsigned char a, unsigned char b) { return lower(a) == lower(b); });
        } else {
            break;
        }
        if (n - pos < 10) {
            break;
        }
        const unsigned type = u16(data + pos), cl = u16(data + pos + 2), len = u16(data + pos + 8);
        pos += 10;
        if (len > n - pos) {
            break;
        }
        directA = directA || (direct && type == 1 && cl == 1 && len == 4);
        pos += len;
    }
    const bool ok = rcode == 0 && directA;
    return {ok,
            {"RCODE=" + std::to_string(rcode) + " answer records=" + std::to_string(answers),
             ok ? "Direct A record observed (no DNSSEC validation)"
                : "Direct A record not verified (CNAME chains not followed)"}};
}
DiagnosticResult NetworkDiagnostics::trace(const std::string& destination) {
    if (!unicast(destination)) {
        return {false, {"Choose a single valid IPv4 destination on your authorized network"}};
    }
    const auto env = NetworkEnvironment::collect();
    // Only locally connected addresses or loopback. No external or bulk trace.
    const auto value = Cidr::address(destination);
    const bool local =
        (*value >> 24U) == 127U ||
        std::any_of(env.interfaces().begin(), env.interfaces().end(),
                    [&](const InterfaceAddress& a) { return a.cidr().contains(destination); });
    if (!local) {
        return {false, {"Trace restricted to an observed connected subnet or loopback"}};
    }
#if defined(__linux__)
    std::vector<std::string> lines{
        "IPv4 UDP TTL trace (one probe per hop, max 16); missing replies do not prove outage"};
    for (int ttl = 1; ttl <= 16; ++ttl) {
        SocketOwner fd(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP));
        if (fd.get() == invalid) {
            return {false, {"Trace socket unavailable"}};
        }
        const int yes = 1;
        if (setsockopt(fd.get(), IPPROTO_IP, IP_RECVERR, &yes, sizeof(yes)) != 0 ||
            setsockopt(fd.get(), IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) != 0) {
            return {false, {"Trace socket options unsupported"}};
        }
        sockaddr_in dest{};
        dest.sin_family = AF_INET;
        dest.sin_port = htons(33434);
        if (inet_pton(AF_INET, destination.c_str(), &dest.sin_addr) != 1) {
            return {false, {"Invalid destination"}};
        }
        if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) != 0) {
            return {false, {"Trace route unavailable"}};
        }
        const auto start = std::chrono::steady_clock::now();
        const char token = 0;
        if (send(fd.get(), &token, 1, 0) != 1) {
            lines.push_back(std::to_string(ttl) + " probe send failed");
            continue;
        }
        pollfd pfd{};
        pfd.fd = fd.get();
        pfd.events = POLLERR;
        const int ready = poll(&pfd, 1, 600);
        if (ready <= 0 || !(pfd.revents & POLLERR)) {
            lines.push_back(std::to_string(ttl) + " * no ICMP error received");
            continue;
        }
        alignas(cmsghdr) std::array<unsigned char, 512> control{};
        std::array<char, 32> bytes{};
        iovec io{};
        io.iov_base = bytes.data();
        io.iov_len = bytes.size();
        msghdr message{};
        message.msg_iov = &io;
        message.msg_iovlen = 1;
        message.msg_control = control.data();
        message.msg_controllen = control.size();
        if (recvmsg(fd.get(), &message, MSG_ERRQUEUE) < 0 || (message.msg_flags & MSG_CTRUNC)) {
            lines.push_back(std::to_string(ttl) + " * invalid error queue");
            continue;
        }
        bool found = false;
        for (auto* h = CMSG_FIRSTHDR(&message); h; h = CMSG_NXTHDR(&message, h)) {
            if (h->cmsg_level != IPPROTO_IP || h->cmsg_type != IP_RECVERR ||
                h->cmsg_len < CMSG_LEN(sizeof(sock_extended_err) + sizeof(sockaddr_in))) {
                continue;
            }
            sock_extended_err e{};
            sockaddr_in from{};
            std::memcpy(&e, CMSG_DATA(h), sizeof(e));
            std::memcpy(&from, CMSG_DATA(h) + sizeof(e), sizeof(from));
            if (e.ee_origin != SO_EE_ORIGIN_ICMP || from.sin_family != AF_INET) {
                continue;
            }
            char ip[INET_ADDRSTRLEN]{};
            if (!inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip))) {
                continue;
            }
            const bool reached = e.ee_type == ICMP_DEST_UNREACH && e.ee_code == ICMP_PORT_UNREACH &&
                                 destination == ip;
            lines.push_back(std::to_string(ttl) + " " + ip + " " + elapsed(start) +
                            " ICMP=" + std::to_string(e.ee_type) + "/" + std::to_string(e.ee_code));
            found = true;
            if (reached) {
                lines.push_back("Destination reached via ICMP port unreachable");
                return {true, std::move(lines)};
            }
            if (e.ee_type == ICMP_DEST_UNREACH) {
                lines.push_back("Terminal ICMP unreachable; destination not verified");
                return {false, std::move(lines)};
            }
            break;
        }
        if (!found) {
            lines.push_back(std::to_string(ttl) + " * no usable hop reply");
        }
    }
    lines.push_back("Destination not confirmed within probe budget");
    return {false, std::move(lines)};
#elif defined(_WIN32)
    SocketContext context;
    if (!context.ok()) {
        return {false, {"Socket initialization failed"}};
    }
    in_addr ip{};
    if (inet_pton(AF_INET, destination.c_str(), &ip) != 1) {
        return {false, {"Invalid IPv4"}};
    }
    HANDLE handle = IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE) {
        return {false, {"ICMP API unavailable"}};
    }
    class IcmpOwner {
    private:
        HANDLE h_;

    public:
        explicit IcmpOwner(HANDLE h) : h_(h) {}
        ~IcmpOwner() {
            IcmpCloseHandle(h_);
        }
    } owner(handle);
    std::vector<std::string> lines{"Windows ICMP TTL trace; max 16 hops"};
    for (unsigned ttl = 1; ttl <= 16; ++ttl) {
        IP_OPTION_INFORMATION options{};
        options.Ttl = static_cast<UCHAR>(ttl);
        char token = 0;
        alignas(ICMP_ECHO_REPLY) std::array<unsigned char, sizeof(ICMP_ECHO_REPLY) + 64> buffer{};
        const DWORD count = IcmpSendEcho(handle, ip.S_un.S_addr, &token, 1, &options, buffer.data(),
                                         static_cast<DWORD>(buffer.size()), 600);
        if (!count) {
            lines.push_back(std::to_string(ttl) + " * timeout/API error " +
                            std::to_string(GetLastError()));
            continue;
        }
        ICMP_ECHO_REPLY reply{};
        std::memcpy(&reply, buffer.data(), sizeof(reply));
        in_addr source{};
        source.S_un.S_addr = reply.Address;
        char text[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &source, text, sizeof(text))) {
            lines.push_back(std::to_string(ttl) + " invalid reply");
            continue;
        }
        lines.push_back(std::to_string(ttl) + " " + text + " " +
                        std::to_string(reply.RoundTripTime) +
                        " ms status=" + std::to_string(reply.Status));
        if (reply.Status == IP_SUCCESS && destination == text) {
            return {true, std::move(lines)};
        }
        if (reply.Status != IP_SUCCESS && reply.Status != IP_TTL_EXPIRED_TRANSIT &&
            reply.Status != IP_REQ_TIMED_OUT) {
            lines.push_back("Terminal ICMP status; destination not confirmed");
            return {false, std::move(lines)};
        }
    }
    return {false, std::move(lines)};
#elif defined(__APPLE__)
    // Darwin unprivileged ICMP datagram API. Explicit local destination only;
    // no raw socket fallback, no shell command and no elevation.
    SocketOwner fd(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP));
    if (fd.get() == invalid) {
        return {false, {"macOS ICMP datagram unavailable or access denied"}};
    }
    sockaddr_in dest{};
    dest.sin_len = sizeof(dest);
    dest.sin_family = AF_INET;
    if (inet_pton(AF_INET, destination.c_str(), &dest.sin_addr) != 1) {
        return {false, {"Invalid IPv4"}};
    }
    std::random_device random;
    const auto identifier = static_cast<unsigned>(random()) & 0xffffU;
    std::vector<std::string> lines{"macOS ICMP datagram TTL trace (experimental); max 16 hops"};
    const auto* destBytes = reinterpret_cast<const unsigned char*>(&dest.sin_addr);
    for (int ttl = 1; ttl <= 16; ++ttl) {
        if (setsockopt(fd.get(), IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) != 0) {
            return {false, {"IP_TTL unavailable"}};
        }
        std::array<unsigned char, 16> echo{};
        echo[0] = 8;
        echo[4] = static_cast<unsigned char>(identifier >> 8U);
        echo[5] = static_cast<unsigned char>(identifier);
        echo[6] = 0;
        echo[7] = static_cast<unsigned char>(ttl);
        for (std::size_t i = 8; i < echo.size(); ++i) {
            echo[i] = static_cast<unsigned char>(random());
        }
        unsigned sum = 0;
        for (std::size_t i = 0; i < echo.size(); i += 2) {
            sum += u16(echo.data() + i);
        }
        while (sum >> 16U) {
            sum = (sum & 0xffffU) + (sum >> 16U);
        }
        const auto checksum = (~sum) & 0xffffU;
        echo[2] = static_cast<unsigned char>(checksum >> 8U);
        echo[3] = static_cast<unsigned char>(checksum);
        const auto start = std::chrono::steady_clock::now(),
                   deadline = start + std::chrono::milliseconds(600);
        if (sendto(fd.get(), echo.data(), echo.size(), 0, reinterpret_cast<const sockaddr*>(&dest),
                   sizeof(dest)) != static_cast<ssize_t>(echo.size())) {
            return {false, {"ICMP send failed"}};
        }
        bool matched = false;
        for (unsigned attempts = 0; attempts < 32; ++attempts) {
            const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - std::chrono::steady_clock::now())
                                    .count();
            if (remain <= 0) {
                break;
            }
            pollfd poller{};
            poller.fd = fd.get();
            poller.events = POLLIN;
            if (poll(&poller, 1, static_cast<int>(remain)) <= 0 || !(poller.revents & POLLIN)) {
                break;
            }
            std::array<unsigned char, 2048> bytes{};
            sockaddr_in peer{};
            socklen_t peerLen = sizeof(peer);
            const auto received = recvfrom(fd.get(), bytes.data(), bytes.size(), MSG_DONTWAIT,
                                           reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (received < 28 || peerLen < sizeof(peer) || peer.sin_family != AF_INET) {
                continue;
            }
            const auto n = static_cast<std::size_t>(received);
            const auto header = static_cast<std::size_t>(bytes[0] & 15U) * 4U;
            if ((bytes[0] >> 4U) != 4 || header < 20 || header > n - 8 ||
                bytes[9] != IPPROTO_ICMP) {
                continue;
            }
            const auto* icmp = bytes.data() + header;
            const auto count = n - header;
            const unsigned kind = icmp[0], code = icmp[1];
            bool reached = false;
            if (kind == 0 && code == 0 && count >= echo.size() &&
                peer.sin_addr.s_addr == dest.sin_addr.s_addr && u16(icmp + 4) == identifier &&
                u16(icmp + 6) == static_cast<unsigned>(ttl) &&
                std::equal(echo.begin() + 8, echo.end(), icmp + 8)) {
                reached = true;
                matched = true;
            } else if ((kind == 11 && code == 0) || kind == 3) {
                // ICMP error quotes the original IP header and first 8 ICMP bytes.
                if (count < 36) {
                    continue;
                }
                const auto* quoted = icmp + 8;
                const auto quotedLen = count - 8;
                const auto qHeader = static_cast<std::size_t>(quoted[0] & 15U) * 4U;
                if ((quoted[0] >> 4U) != 4 || qHeader < 20 || qHeader > quotedLen - 8 ||
                    quoted[9] != IPPROTO_ICMP ||
                    !std::equal(destBytes, destBytes + 4, quoted + 16)) {
                    continue;
                }
                const auto* request = quoted + qHeader;
                if (request[0] != 8 || request[1] != 0 || u16(request + 4) != identifier ||
                    u16(request + 6) != static_cast<unsigned>(ttl)) {
                    continue;
                }
                matched = true;
            }
            if (!matched) {
                continue;
            }
            char text[INET_ADDRSTRLEN]{};
            if (!inet_ntop(AF_INET, &peer.sin_addr, text, sizeof(text))) {
                matched = false;
                continue;
            }
            lines.push_back(std::to_string(ttl) + " " + text + " " + elapsed(start) +
                            " ICMP=" + std::to_string(kind) + "/" + std::to_string(code));
            if (reached) {
                lines.push_back("Destination confirmed by matching echo reply");
                return {true, std::move(lines)};
            }
            if (kind == 3) {
                lines.push_back("Terminal unreachable; destination not confirmed");
                return {false, std::move(lines)};
            }
            break;
        }
        if (!matched) {
            lines.push_back(std::to_string(ttl) + " * no matching ICMP reply");
        }
    }
    lines.push_back("Destination not confirmed within probe budget");
    return {false, std::move(lines)};
#else
    return {false, {"Native hop tracing is not implemented for this OS; use route lookup"}};
#endif
}
DiagnosticResult NetworkDiagnostics::importSnmpTopology(const std::string& file) {
    // Explicitly imported evidence, not authenticated by this program. No raw MIB dump.
    std::error_code ec;
    if (!std::filesystem::is_regular_file(file, ec) || ec ||
        std::filesystem::file_size(file, ec) > 65536 || ec) {
        return {false, {"Expected regular topology file <=64 KiB"}};
    }
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        return {false, {"Cannot open SNMP topology export"}};
    }
    std::vector<std::string> lines{
        "Imported topology observations (not independently authenticated)"};
    std::string line;
    std::size_t total = 0;
    while (in.peek() != std::char_traits<char>::eof()) {
        line.clear();
        char ch = 0;
        while (in.get(ch)) {
            if (++total > 65536) {
                return {false, {"Topology export size limit exceeded"}};
            }
            if (ch == '\n') {
                break;
            }
            if (line.size() >= 256) {
                return {false, {"Topology line too long"}};
            }
            line.push_back(ch);
        }
        if (lines.size() > 256) {
            return {false, {"Topology record limit exceeded"}};
        }
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') {
            continue;
        }
        std::istringstream s(line);
        std::string local, port, remote, remotePort, extra;
        if (!(s >> local >> port >> remote >> remotePort) || (s >> extra) || !unicast(local) ||
            !unicast(remote)) {
            return {false,
                    {"Invalid topology record: expected local-ip local-port peer-ip peer-port"}};
        }
        auto safe = [](const std::string& p) {
            return !p.empty() && p.size() <= 48 &&
                   p.find_first_not_of(
                       "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-/.") ==
                       std::string::npos;
        };
        if (!safe(port) || !safe(remotePort)) {
            return {false, {"Invalid port identifier"}};
        }
        lines.push_back(local + " [" + port + "] -> " + remote + " [" + remotePort +
                        "] (SNMP export)");
    }
    if (in.bad() || lines.size() == 1) {
        return {false, {"No valid topology observations"}};
    }
    return {true, std::move(lines)};
}
} // namespace netops
