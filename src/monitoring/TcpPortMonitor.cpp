#include "TcpPortMonitor.h"

#include "Types.h"

#include <chrono>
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

// Mo ket noi TCP non-blocking co gioi han timeout bang select().

namespace {

constexpr int kDefaultTimeoutMs = 1000;

#if defined(_WIN32)

// --- Lop boc Winsock va ham socket rieng tren Windows ---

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
    return 0; // Ignored by Winsock select().
}

#else // POSIX

// --- Ham socket rieng tren Linux va macOS ---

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
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : kDefaultTimeoutMs) {}

ProbeResult TcpPortMonitor::check(const Target& target) {
#if defined(_WIN32)
    static WinsockGuard winsockGuard;
#endif

    const std::string& ipAddress = target.getIpAddress();
    const std::uint16_t port = target.getPort();
    const int timeoutMs = target.getTimeoutMs() > 0 ? target.getTimeoutMs() : defaultTimeoutMs_;

    if (port == 0) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Invalid TCP port (must be 1-65535)");
    }

    sockaddr_in destAddr{};
    destAddr.sin_family = AF_INET;
    destAddr.sin_port = htons(port);
    if (inet_pton(AF_INET, ipAddress.c_str(), &destAddr.sin_addr) != 1) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Invalid IPv4 address: " + ipAddress);
    }

    const SocketHandle sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kInvalidSocket) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Failed to create TCP socket");
    }

    if (!setNonBlocking(sock)) {
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(), "Failed to set socket to non-blocking mode");
    }

    const auto start = std::chrono::steady_clock::now();
    const int connectResult =
        connect(sock, reinterpret_cast<sockaddr*>(&destAddr), sizeof(destAddr));

    if (connectResult == 0) {
        // Ket noi xong ngay lap tuc (thuong gap voi localhost).
        const double elapsedMs =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                .count();
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Responding, elapsedMs,
                           currentIsoTimestamp(), "TCP connection succeeded");
    }

    const int connectError = lastSocketError();
    if (!isInProgress(connectError)) {
        closeSocket(sock);
        const bool refused = isConnectionRefused(connectError);
        return ProbeResult(
            ipAddress, port, Protocol::Tcp, refused ? ProbeStatus::Refused : ProbeStatus::Error,
            -1.0, currentIsoTimestamp(),
            refused ? "Connection refused"
                    : ("TCP connect failed (error " + std::to_string(connectError) + ")"));
    }

#if !defined(_WIN32)
    // POSIX gioi han tap bit FD_SET toi da FD_SETSIZE.
    if (sock >= FD_SETSIZE) {
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "Socket descriptor exceeds FD_SETSIZE for select()");
    }
#endif

    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock, &writeSet);

    // Winsock bao ket noi async that bai qua exceptfds thay vi writefds.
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
                           "TCP connection timed out (" + std::to_string(timeoutMs) + " ms)");
    }

    if (selectResult < 0) {
        const int errorCode = lastSocketError();
        closeSocket(sock);
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                           currentIsoTimestamp(),
                           "TCP select failed (error " + std::to_string(errorCode) + ")");
    }

    int socketError = 0;
    socklen_t errorLen = sizeof(socketError);
    const int getsockoptResult =
        getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&socketError), &errorLen);
    const int getsockoptErrno = (getsockoptResult != 0) ? lastSocketError() : 0;

    const double elapsedMs =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    closeSocket(sock);

    if (getsockoptResult != 0) {
        return ProbeResult(
            ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0, currentIsoTimestamp(),
            "getsockopt(SO_ERROR) failed (error " + std::to_string(getsockoptErrno) + ")");
    }

    if (socketError == 0) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Responding, elapsedMs,
                           currentIsoTimestamp(), "TCP connection succeeded");
    }

    const bool refused = isConnectionRefused(socketError);
    if (refused) {
        return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Refused, -1.0,
                           currentIsoTimestamp(), "Connection refused");
    }

    return ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error, -1.0,
                       currentIsoTimestamp(),
                       "TCP connect failed (error " + std::to_string(socketError) + ")");
}

std::string TcpPortMonitor::name() const {
    return "TcpPortMonitor";
}

int TcpPortMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}
