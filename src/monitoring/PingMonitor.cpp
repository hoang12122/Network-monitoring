#include "PingMonitor.h"

#include "Types.h"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <vector>

#if defined(_WIN32)
// clang-format off
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
// clang-format on
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <system_error>
#endif
// Gui goi tin ICMP Echo that bang ham he dieu hanh:
//   - Windows: IcmpSendEcho (Iphlpapi), khong can quyen quan tri.
//   - Linux / macOS: raw ICMP socket (SOCK_RAW), can quyen root hoac
//     CAP_NET_RAW (vd: `sudo setcap cap_net_raw+ep ./netmonitor`). Neu
//     khong co quyen, tra ve ProbeStatus::Error kem mo ta ro rang thay vi
//     gia vo thanh cong.
// Luu y: NoReply (het thoi gian cho) KHONG duoc dung o noi khac de ket
// luan thiet bi chac chan offline - chi la khong co phan hoi ICMP.

PingMonitor::PingMonitor(int defaultTimeoutMs)
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : 1000) {}

int PingMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}

#if defined(_WIN32)

namespace {

class WinsockGuard {
public:
    WinsockGuard() {
        WSADATA data{};
        WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~WinsockGuard() {
        WSACleanup();
    }
};

} // namespace

ProbeResult PingMonitor::check(const Target& target) {
    static WinsockGuard winsockGuard;

    const std::string& ipAddress = target.getIpAddress();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    in_addr destAddr{};
    if (InetPtonA(AF_INET, ipAddress.c_str(), &destAddr) != 1) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Dia chi IPv4 khong hop le: " + ipAddress);
    }

    const HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Khong the tao ICMP handle (IcmpCreateFile that bai, ma loi " +
                               std::to_string(GetLastError()) + ")");
    }

    char sendData[32] = "lanmon-ping-payload";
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
                            "Phan hoi ICMP hop le");
        } else {
            result =
                ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply, -1.0,
                            currentIsoTimestamp(),
                            "ICMP tra ve trang thai loi, ma: " + std::to_string(echoReply->Status));
        }
    } else {
        const DWORD err = GetLastError();
        // IP_REQ_TIMED_OUT va cac ma "khong toi duoc dich/trung gian" (host
        // unreachable, net unreachable, TTL het han giua duong) deu la bieu
        // hien cua "khong co phan hoi", KHONG phai loi noi bo cua chuong
        // trinh - nen xep chung vao NoReply thay vi Error.
        if (err == IP_REQ_TIMED_OUT || err == IP_DEST_HOST_UNREACHABLE ||
            err == IP_DEST_NET_UNREACHABLE || err == IP_TTL_EXPIRED_TRANSIT) {
            result = ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply,
                                 -1.0, currentIsoTimestamp(),
                                 "Khong nhan duoc phan hoi hoac muc tieu khong the toi (ma: " +
                                     std::to_string(err) + ")");
        } else {
            result = ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error,
                                 -1.0, currentIsoTimestamp(),
                                 "IcmpSendEcho that bai, ma loi he thong: " + std::to_string(err));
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
        return "192.168.1";
    }

    for (auto* adapter = addresses; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) {
            continue;
        }
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }

        for (auto* unicast = adapter->FirstUnicastAddress; unicast != nullptr;
             unicast = unicast->Next) {
            const auto* sockAddr = reinterpret_cast<sockaddr_in*>(unicast->Address.lpSockaddr);
            char ipStr[INET_ADDRSTRLEN] = {0};
            InetNtopA(AF_INET, &sockAddr->sin_addr, ipStr, sizeof(ipStr));

            const std::string ipText(ipStr);
            const auto lastDot = ipText.find_last_of('.');
            if (lastDot == std::string::npos) {
                continue;
            }

            return ipText.substr(0, lastDot);
        }
    }

    return "192.168.1";
}

#else // Linux / macOS

// Khong dung "struct icmphdr" (chi co tren Linux/glibc) hay "struct ip" de
// tranh phu thuoc kieu du lieu rieng cua tung he dieu hanh (macOS dung
// "struct icmp" voi ten truong khac han). Thay vao do, doc/ghi truc tiep
// cac byte theo dung bo cuc ICMP chuan (RFC 792), portable tren ca
// Linux va macOS:
//   byte 0      : type
//   byte 1      : code
//   byte 2-3    : checksum
//   byte 4-5    : identifier
//   byte 6-7    : sequence number
//   byte 8+     : payload
namespace {

constexpr std::size_t kIcmpHeaderSize = 8;
constexpr std::size_t kIcmpPayloadSize = 32;
constexpr std::size_t kIcmpPacketSize = kIcmpHeaderSize + kIcmpPayloadSize;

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

std::string posixSocketErrorMessage(int errnoValue) {
    // std::strerror khong dam bao an toan da luong (tra ve con tro vao
    // buffer tinh dung chung) - voi LANScanner chay toi 32 luong goi
    // check() song song, dung std::error_code de lay thong diep loi an
    // toan hon.
    return std::error_code(errnoValue, std::generic_category()).message();
}

std::uint16_t nextEchoSequence() {
    // Dung bo dem nguyen tu rieng cho moi lan goi check(), thay vi hang so
    // co dinh = 1, de phan biet duoc cac lan ping khac nhau khi nhieu
    // luong cung gui di dong thoi.
    static std::atomic<std::uint16_t> counter{0};
    return counter.fetch_add(1, std::memory_order_relaxed);
}

} // namespace

ProbeResult PingMonitor::check(const Target& target) {
    const std::string& ipAddress = target.getIpAddress();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    sockaddr_in destAddr{};
    destAddr.sin_family = AF_INET;
    if (inet_pton(AF_INET, ipAddress.c_str(), &destAddr.sin_addr) != 1) {
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Dia chi IPv4 khong hop le: " + ipAddress);
    }

    const int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sockfd < 0) {
        // Thieu quyen root / CAP_NET_RAW. Ghi ro de nhom biet can cap quyen
        // he thong (xem docs/architecture.md), KHONG tu fallback sang gia
        // lap ket qua o day.
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Khong the tao raw ICMP socket (can quyen root / CAP_NET_RAW): " +
                               posixSocketErrorMessage(errno));
    }

    unsigned char packet[kIcmpPacketSize] = {};
    packet[0] = static_cast<unsigned char>(ICMP_ECHO); // type
    packet[1] = 0;                                     // code

    const std::uint16_t echoId = static_cast<std::uint16_t>(getpid() & 0xFFFF);
    const std::uint16_t echoSeq = nextEchoSequence();
    std::memcpy(packet + 4, &echoId, sizeof(echoId));
    std::memcpy(packet + 6, &echoSeq, sizeof(echoSeq));
    std::memcpy(packet + kIcmpHeaderSize, "lanmon-ping-payload", 20);

    const unsigned short checksum = icmpChecksum(packet, static_cast<int>(kIcmpPacketSize));
    std::memcpy(packet + 2, &checksum, sizeof(checksum));

    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::milliseconds(timeoutMs);

    const ssize_t sent = sendto(sockfd, packet, kIcmpPacketSize, 0,
                                reinterpret_cast<sockaddr*>(&destAddr), sizeof(destAddr));
    if (sent < 0) {
        const std::string detail = "Gui goi tin ICMP that bai: " + posixSocketErrorMessage(errno);
        close(sockfd);
        return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), detail);
    }

    unsigned char buffer[128];
    sockaddr_in fromAddr{};
    socklen_t fromLen = sizeof(fromAddr);

    while (true) {
        // Kiem tra han chot tong the bang steady_clock truoc moi lan doc,
        // vi SO_RCVTIMEO chi gioi han tung lan goi recvfrom() rieng le -
        // neu lien tuc nhan duoc goi tin ICMP "khong phai cua minh" (rat de
        // xay ra khi nhieu luong cung mo raw socket), vong lap co the chay
        // vuot qua timeoutMs ma khong bao gio thoat neu khong co kiem tra
        // nay.
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::NoReply,
                               -1.0, currentIsoTimestamp(),
                               "Khong nhan duoc phan hoi trong thoi gian cho (timeout)");
        }

        const auto remainingMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        timeval remainingTv{};
        remainingTv.tv_sec = static_cast<long>(remainingMs / 1000);
        remainingTv.tv_usec = static_cast<long>((remainingMs % 1000) * 1000);
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &remainingTv, sizeof(remainingTv));

        const ssize_t received = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                                          reinterpret_cast<sockaddr*>(&fromAddr), &fromLen);
        if (received < 0) {
            const bool timedOut = (errno == EWOULDBLOCK || errno == EAGAIN);
            if (timedOut) {
                continue; // Quay lai dau vong lap de kiem tra deadline o tren.
            }
            const std::string detail =
                "Loi khi nhan phan hoi ICMP: " + posixSocketErrorMessage(errno);
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Error,
                               -1.0, currentIsoTimestamp(), detail);
        }

        // Socket SOCK_RAW + IPPROTO_ICMP tra ve ca IP header phia truoc
        // ICMP header, tren ca Linux va macOS. 4 bit thap cua byte dau
        // tien (IHL) nhan voi 4 cho do dai IP header theo byte (RFC 791).
        if (received < 1) {
            continue;
        }
        const int ipHeaderLen = (buffer[0] & 0x0F) * 4;
        if (ipHeaderLen < 20) {
            continue; // IP header ngan hon toi thieu hop le (RFC 791) - bo qua.
        }
        if (static_cast<std::size_t>(received) <
            static_cast<std::size_t>(ipHeaderLen) + kIcmpHeaderSize) {
            continue; // Goi tin qua ngan de la ICMP hop le, cho goi tiep theo.
        }

        // Raw ICMP socket nhan TAT CA goi ICMP den may (khong loc theo
        // dich), nen khi nhieu luong (LANScanner toi 32 luong) cung dang do
        // dong thoi, phai khop dia chi nguon voi dung muc tieu dang do -
        // neu khong se de nhan nham phan hoi danh cho muc tieu khac.
        if (fromAddr.sin_addr.s_addr != destAddr.sin_addr.s_addr) {
            continue;
        }

        const unsigned char* icmpReply = buffer + ipHeaderLen;
        const unsigned char replyType = icmpReply[0];
        std::uint16_t replyId = 0;
        std::uint16_t replySeq = 0;
        std::memcpy(&replyId, icmpReply + 4, sizeof(replyId));
        std::memcpy(&replySeq, icmpReply + 6, sizeof(replySeq));

        if (replyType == ICMP_ECHOREPLY && replyId == echoId && replySeq == echoSeq) {
            const double elapsedMs =
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                    .count();
            close(sockfd);
            return ProbeResult(ipAddress, target.getPort(), Protocol::Icmp, ProbeStatus::Responding,
                               elapsedMs, currentIsoTimestamp(), "Phan hoi ICMP hop le");
        }
        // Khong phai goi tin cua minh -> doc tiep cho den khi het deadline.
    }
}

std::string PingMonitor::detectLocalSubnetPrefix() {
    ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == -1) {
        return "192.168.1";
    }

    std::string result = "192.168.1";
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

        const std::string ipText(ipStr);
        const auto lastDot = ipText.find_last_of('.');
        if (lastDot == std::string::npos) {
            continue;
        }

        result = ipText.substr(0, lastDot);
        break; // Lay interface mang hop le dau tien tim duoc.
    }

    freeifaddrs(ifaddr);
    return result;
}

#endif // _WIN32

std::string PingMonitor::name() const {
    return "PingMonitor";
}
