#include "TcpPortMonitor.h"

#include "Types.h"

#include <chrono>
#include <cstring>
#include <string>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

// Mo ket noi thu vao mot cong TCP bang socket he dieu hanh truc tiep
// (WinSock2 tren Windows, POSIX sockets + select() tren Linux/macOS -
// dung quy uoc da chot trong docs/adr/0001-architecture-and-conventions.md,
// khong dung Boost). Socket duoc dat non-blocking truoc khi connect() de
// gioi han thoi gian cho bang select(), tranh lam dong ung dung.

namespace {

#if defined(_WIN32)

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

using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;

void closeSocket(SocketHandle socketHandle) {
    closesocket(socketHandle);
}

bool setNonBlocking(SocketHandle socketHandle) {
    u_long mode = 1;
    return ioctlsocket(socketHandle, FIONBIO, &mode) == 0;
}

int lastSocketError() {
    return WSAGetLastError();
}

bool isInProgress(int errorCode) {
    return errorCode == WSAEWOULDBLOCK;
}

bool isConnectionRefused(int errorCode) {
    return errorCode == WSAECONNREFUSED;
}

int selectNfds(SocketHandle) {
    return 0; // Bi bo qua boi Winsock select(), chi can fd_set la du.
}

#else // POSIX

using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;

void closeSocket(SocketHandle socketHandle) {
    close(socketHandle);
}

bool setNonBlocking(SocketHandle socketHandle) {
    const int flags = fcntl(socketHandle, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(socketHandle, F_SETFL, flags | O_NONBLOCK) == 0;
}

int lastSocketError() {
    return errno;
}

bool isInProgress(int errorCode) {
    return errorCode == EINPROGRESS;
}

bool isConnectionRefused(int errorCode) {
    return errorCode == ECONNREFUSED;
}

int selectNfds(SocketHandle socketHandle) {
    return static_cast<int>(socketHandle) + 1;
}

#endif

} // namespace

TcpPortMonitor::TcpPortMonitor(int defaultTimeoutMs)
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : 1000) {}

ProbeResult TcpPortMonitor::check(const Target& target) {
#if defined(_WIN32)
    static WinsockGuard winsockGuard;
#endif

    const std::string& ipAddress = target.getIpAddress();
    const std::uint16_t port = target.getPort();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    if (port == 0) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Cong TCP khong hop le (phai trong khoang 1-65535)");
    }

    sockaddr_in destAddr{};
    destAddr.sin_family = AF_INET;
    destAddr.sin_port = htons(port);
    if (inet_pton(AF_INET, ipAddress.c_str(), &destAddr.sin_addr) != 1) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Dia chi IPv4 khong hop le: " + ipAddress);
    }

    const SocketHandle sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kInvalidSocket) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Khong the tao TCP socket");
    }

    if (!setNonBlocking(sock)) {
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Khong the dat socket o che do non-blocking");
    }

    const auto start = std::chrono::steady_clock::now();
    const int connectResult =
        connect(sock, reinterpret_cast<sockaddr*>(&destAddr), sizeof(destAddr));

    if (connectResult == 0) {
        // Ket noi thanh cong ngay lap tuc (hiem gap, vd localhost).
        const double elapsedMs =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                .count();
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Responding, elapsedMs,
                           currentIsoTimestamp(), "Ket noi TCP thanh cong");
    }

    const int connectError = lastSocketError();
    if (!isInProgress(connectError)) {
        closeSocket(sock);
        const bool refused = isConnectionRefused(connectError);
        return ProbeResult(
            ipAddress, port, Protocol::Tcp, refused ? ProbeStatus::Refused : ProbeStatus::Error,
            -1.0, currentIsoTimestamp(),
            refused ? "Cong tu choi ket noi (RST / Connection refused)"
                    : ("Loi khi ket noi TCP, ma loi " + std::to_string(connectError)));
    }

#if !defined(_WIN32)
    // FD_SET ghi vao mang bit co kich thuoc co dinh FD_SETSIZE; truyen fd
    // >= FD_SETSIZE vao FD_SET la hanh vi khong xac dinh (co the ghi tran
    // bo nho). Chi can kiem tra tren POSIX vi Winsock's fd_set la mang
    // SOCKET dong, khong bi gioi han nay.
    if (sock >= FD_SETSIZE) {
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "File descriptor vuot qua FD_SETSIZE, khong the dung select()");
    }
#endif

    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock, &writeSet);

    // Tren Windows, mot ket noi khong dong bo that bai (vd bi tu choi)
    // duoc bao qua exceptfds thay vi writefds - neu khong truyen exceptSet
    // vao select(), no se khong bao gio bao san sang va select() se cho
    // het toan bo timeoutMs roi tra nham Timeout thay vi Refused.
    fd_set exceptSet;
    FD_ZERO(&exceptSet);
    FD_SET(sock, &exceptSet);

    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    const int selectResult = select(selectNfds(sock), nullptr, &writeSet, &exceptSet, &tv);

    if (selectResult == 0) {
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Timeout, -1.0,
                           currentIsoTimestamp(),
                           "Het thoi gian cho ket noi TCP (" + std::to_string(timeoutMs) + " ms)");
    }

    if (selectResult < 0) {
        const int errorCode = lastSocketError();
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Loi khi cho ket noi TCP, ma loi " + std::to_string(errorCode));
    }

    int socketError = 0;
    socklen_t errorLen = sizeof(socketError);
    const int getsockoptResult =
        getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&socketError), &errorLen);

    const double elapsedMs =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    closeSocket(sock);

    if (getsockoptResult != 0) {
        return ProbeResult(
            ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0, currentIsoTimestamp(),
            "getsockopt(SO_ERROR) that bai, ma loi " + std::to_string(lastSocketError()));
    }

    if (socketError == 0) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Responding, elapsedMs,
                           currentIsoTimestamp(), "Ket noi TCP thanh cong");
    }

    const bool refused = isConnectionRefused(socketError);
    if (refused) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Refused, -1.0,
                           currentIsoTimestamp(),
                           "Cong tu choi ket noi (RST / Connection refused)");
    }

    return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                       currentIsoTimestamp(),
                       "Loi khi ket noi TCP, ma loi " + std::to_string(socketError));
}

std::string TcpPortMonitor::name() const {
    return "TcpPortMonitor";
}

int TcpPortMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}
