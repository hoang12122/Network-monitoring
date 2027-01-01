#include "OperationsRuntime.h"
#include "MacResolver.h"
#include "NetworkDevice.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#ifdef NETMON_HAVE_CURL
#include "CaBundle.h"
#include <curl/curl.h>
#endif
namespace netops {
namespace {
std::string printable(std::string s, std::size_t max = 255) {
    if (s.size() > max)
        s.resize(max);
    for (char& c : s)
        if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) > 126)
            c = '?';
    return s;
}
std::string uppercase(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}
std::string prefix(const std::string& mac) {
    if (!MacResolver::validMac(mac))
        return {};
    std::string s;
    for (char c : mac)
        if (c != ':' && c != '-')
            s += c;
    return uppercase(s.substr(0, 6));
}
#ifdef _WIN32
class SocketInit {
    bool ok_;

public:
    SocketInit() {
        WSADATA d{};
        ok_ = WSAStartup(MAKEWORD(2, 2), &d) == 0;
    }
    ~SocketInit() {
        if (ok_)
            WSACleanup();
    }
    bool ok() const {
        return ok_;
    }
};
using Sock = SOCKET;
constexpr Sock invalid = INVALID_SOCKET;
void closeSock(Sock s) {
    closesocket(s);
}
#else
class SocketInit {
public:
    bool ok() const {
        return true;
    }
};
using Sock = int;
constexpr Sock invalid = -1;
void closeSock(Sock s) {
    close(s);
}
#endif
class SocketGuard {
    Sock s_;

public:
    explicit SocketGuard(Sock s) : s_(s) {}
    ~SocketGuard() {
        if (s_ != invalid)
            closeSock(s_);
    }
    Sock get() const {
        return s_;
    }
    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;
};
} // namespace
NeighborEntry::NeighborEntry(std::string ip, std::string mac, std::string interfaceName,
                             std::string vendor)
    : ip_(std::move(ip)), mac_(std::move(mac)),
      interface_(printable(std::move(interfaceName), 128)), vendor_(printable(std::move(vendor))) {}
std::vector<NeighborEntry> NeighborInventory::parseLinuxCache(const std::string& text) {
    std::vector<NeighborEntry> result;
    if (text.size() > 1024 * 1024)
        return result;
    std::istringstream in(text);
    std::string line;
    std::getline(in, line);
    while (result.size() < 4096 && std::getline(in, line)) {
        std::istringstream row(line);
        std::string ip, type, flags, mac, mask, dev;
        if (!(row >> ip >> type >> flags >> mac >> mask >> dev))
            continue;
        if (type != "0x1" || (flags != "0x2" && flags != "0x6") ||
            !NetworkDevice::isValidIPv4(ip) || !MacResolver::validMac(mac) ||
            mac == "00:00:00:00:00:00")
            continue;
        result.emplace_back(ip, uppercase(mac), dev);
    }
    return result;
}
std::vector<NeighborEntry> NeighborInventory::collect() {
#ifdef __linux__
    std::ifstream f("/proc/net/arp");
    std::string text, line;
    while (text.size() < 1024 * 1024 && std::getline(f, line)) {
        text += line;
        text += '\n';
    }
    return parseLinuxCache(text);
#elif defined(_WIN32)
    SocketInit init;
    if (!init.ok())
        return {};
    ULONG size = 0;
    if (GetIpNetTable(nullptr, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER || size > 1024 * 1024)
        return {};
    std::vector<unsigned char> data(size);
    auto* table = reinterpret_cast<MIB_IPNETTABLE*>(data.data());
    if (GetIpNetTable(table, &size, FALSE) != NO_ERROR)
        return {};
    std::vector<NeighborEntry> rows;
    for (DWORD i = 0; i < table->dwNumEntries && i < 4096; ++i) {
        const auto& r = table->table[i];
        if (r.dwPhysAddrLen != 6 || (r.dwType != 3 && r.dwType != 4))
            continue;
        in_addr addr{};
        addr.S_un.S_addr = r.dwAddr;
        char ip[INET_ADDRSTRLEN]{};
        if (!InetNtopA(AF_INET, &addr, ip, sizeof(ip)))
            continue;
        const char* hex = "0123456789ABCDEF";
        std::string mac;
        for (unsigned j = 0; j < 6; ++j) {
            if (j)
                mac += ':';
            mac += hex[r.bPhysAddr[j] >> 4];
            mac += hex[r.bPhysAddr[j] & 15];
        }
        if (mac != "00:00:00:00:00:00")
            rows.emplace_back(ip, mac, std::to_string(r.dwIndex));
    }
    return rows;
#else
    return {}; // explicit unsupported platform, do not invent cache entries
#endif
}
std::string NeighborInventory::vendor(const std::string& mac,
                                      const std::map<std::string, std::string>& oui) {
    const auto key = prefix(mac);
    if (key.empty())
        return {};
    // Locally administered addresses do not reliably identify a hardware vendor.
    const unsigned first = static_cast<unsigned>(std::stoul(key.substr(0, 2), nullptr, 16));
    if (first & 3U)
        return {};
    const auto it = oui.find(key);
    return it == oui.end() ? std::string{} : it->second;
}
std::map<std::string, std::string> NeighborInventory::loadOui(const std::string& file) {
    std::ifstream f(file);
    if (!f)
        throw std::runtime_error("Cannot open local OUI map");
    std::map<std::string, std::string> out;
    std::string line;
    std::size_t bytes = 0;
    while (std::getline(f, line)) {
        bytes += line.size() + 1;
        if (bytes > 8 * 1024 * 1024 || out.size() >= 100000)
            throw std::runtime_error("OUI map exceeds limit");
        auto split = line.find(',');
        if (split != 6)
            continue;
        auto key = uppercase(line.substr(0, 6));
        if (key.find_first_not_of("0123456789ABCDEF") != std::string::npos)
            continue;
        auto name = printable(line.substr(7));
        if (!name.empty())
            out.emplace(key, name);
    }
    return out;
}
std::optional<std::string> NeighborInventory::reverseName(const std::string& ip) {
    SocketInit init;
    if (!init.ok() || ip.size() > 64)
        return std::nullopt;
    char host[NI_MAXHOST]{};
    sockaddr_in v4{};
    sockaddr_in6 v6{};
    if (inet_pton(AF_INET, ip.c_str(), &v4.sin_addr) == 1) {
        v4.sin_family = AF_INET;
        if (getnameinfo(reinterpret_cast<sockaddr*>(&v4), sizeof(v4), host, sizeof(host), nullptr,
                        0, NI_NAMEREQD) != 0)
            return std::nullopt;
    } else if (inet_pton(AF_INET6, ip.c_str(), &v6.sin6_addr) == 1) {
        v6.sin6_family = AF_INET6;
        if (getnameinfo(reinterpret_cast<sockaddr*>(&v6), sizeof(v6), host, sizeof(host), nullptr,
                        0, NI_NAMEREQD) != 0)
            return std::nullopt;
    } else
        return std::nullopt;
    return printable(host);
}
std::optional<SnmpSummary> SnmpTrapListener::inspect(const unsigned char* bytes, std::size_t size) {
    if (!bytes || size == 0 || size > 65535) {
        return std::nullopt;
    }
    auto s = SnmpDecoder::inspect(bytes, size);
    if (!s.valid() || s.encrypted() || (s.pdu() != 0xA4 && s.pdu() != 0xA7 && s.pdu() != 0xA6))
        return std::nullopt;
    return s;
}
std::optional<SnmpSummary> SnmpTrapListener::receiveLocal(unsigned short port, unsigned timeoutMs) {
    if (port < 1024 || timeoutMs == 0 || timeoutMs > 30000)
        return std::nullopt;
    SocketInit init;
    if (!init.ok())
        return std::nullopt;
    SocketGuard sock(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (sock.get() == invalid)
        return std::nullopt;
#ifndef _WIN32
    if (sock.get() >= FD_SETSIZE)
        return std::nullopt;
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
        return std::nullopt;
    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(sock.get(), &ready);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(timeoutMs / 1000);
    timeout.tv_usec = static_cast<long>((timeoutMs % 1000) * 1000);
#ifdef _WIN32
    const int n = select(0, &ready, nullptr, nullptr, &timeout);
#else
    const int n = select(sock.get() + 1, &ready, nullptr, nullptr, &timeout);
#endif
    if (n <= 0) {
        return std::nullopt;
    }
    std::vector<unsigned char> buf(65535);
#ifdef _WIN32
    const int length =
        recv(sock.get(), reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
#else
    const auto length = recv(sock.get(), buf.data(), buf.size(), 0);
#endif
    if (length <= 0) {
        return std::nullopt;
    }
    return inspect(buf.data(), static_cast<std::size_t>(length));
}
void AlertTransitions::seed(const std::vector<AlertRecord>& records) {
    previous_.clear();
    for (const auto& r : records)
        if (NetworkDevice::isValidIPv4(r.getIpAddress()) && r.isActive())
            previous_[r.getIpAddress()] = true;
}
std::vector<AlertTransition> AlertTransitions::observe(const std::vector<AlertRecord>& records) {
    std::map<std::string, bool> active, resolved;
    for (const auto& r : records)
        if (NetworkDevice::isValidIPv4(r.getIpAddress())) {
            if (r.isActive())
                active[r.getIpAddress()] = true;
            else
                resolved[r.getIpAddress()] = true;
        }
    std::vector<AlertTransition> events;
    for (const auto& item : active)
        if (previous_.find(item.first) == previous_.end())
            events.emplace_back(item.first, true);
    for (const auto& item : previous_)
        if (active.find(item.first) == active.end() && resolved.find(item.first) != resolved.end())
            events.emplace_back(item.first, false);
    previous_ = std::move(active);
    return events;
}
PollingSession::~PollingSession() {
    stop();
}
void PollingSession::start(unsigned seconds, unsigned cycles,
                           std::function<void(const AlertTransition&)> sink) {
    if (seconds < 1 || seconds > 3600)
        throw std::invalid_argument("Interval must be 1..3600 seconds");
    if (scheduler_.running())
        throw std::logic_error("Polling already running");
    completed_ = 0;
    failedSaves_ = 0;
    transitions_.seed(controller_.getSnapshot().getAlerts());
    scheduler_.start(std::chrono::seconds(seconds), [this, cycles, sink = std::move(sink)]() {
        if (cycles && completed_.load() >= cycles)
            return;
        if (!controller_.startProbeCycle())
            throw std::runtime_error("No cycle started");
        controller_.waitForBackgroundTask();
        if (!controller_.saveAllData())
            ++failedSaves_;
        for (const auto& e : transitions_.observe(controller_.getSnapshot().getAlerts()))
            if (sink)
                sink(e);
        ++completed_;
    });
}
void PollingSession::stop() {
    scheduler_.stop();
}
std::string WebhookNotifier::message(const AlertTransition& e, bool includeIp) {
    std::string msg = e.active() ? "NetMonitor: monitoring alert active"
                                 : "NetMonitor: monitoring alert resolved";
    if (includeIp && NetworkDevice::isValidIPv4(e.ip())) {
        msg += " - " + e.ip();
    }
    return msg;
}
bool WebhookNotifier::supported() {
#ifdef NETMON_HAVE_CURL
    return true;
#else
    return false;
#endif
}
bool WebhookNotifier::send(NotificationProvider provider, const AlertTransition& e,
                           bool includeIp) {
#ifdef NETMON_HAVE_CURL
    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    if (!initialized)
        return false;
    const char* raw = std::getenv("NETMON_WEBHOOK_URL");
    if (!raw)
        return false;
    std::string url(raw);
    if (url.size() > 2048 || url.find_first_of("\r\n\t?#@\\") != std::string::npos)
        return false;
    // Strict prefixes and path alphabet prevent cross-host forwarding and query tricks.
    std::string base, key, body;
    const auto msg = message(e, includeIp);
    if (provider == NotificationProvider::Discord) {
        base = "https://discord.com/api/webhooks/";
        body = "{\"content\":\"" + msg + "\",\"allowed_mentions\":{\"parse\":[]}}";
    } else if (provider == NotificationProvider::Slack) {
        base = "https://hooks.slack.com/services/";
        body = "{\"text\":\"" + msg + "\"}";
    } else if (provider == NotificationProvider::Telegram) {
        base = "https://api.telegram.org/bot";
        const char* chat = std::getenv("NETMON_TELEGRAM_CHAT_ID");
        if (!chat)
            return false;
        key = chat;
        if (key.empty() || key.size() > 24 ||
            key.find_first_not_of("-0123456789") != std::string::npos)
            return false;
        body = "{\"chat_id\":\"" + key + "\",\"text\":\"" + msg + "\"}";
    } else
        return false;
    if (url.rfind(base, 0) != 0 || url.size() <= base.size())
        return false;
    const auto path = url.substr(base.size());
    if (path.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-/:") !=
        std::string::npos)
        return false;
    if (provider == NotificationProvider::Telegram &&
        (path.size() < 13 || path.substr(path.size() - 12) != "/sendMessage"))
        return false;
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> h(curl_easy_init(), &curl_easy_cleanup);
    if (!h)
        return false;
    curl_slist* header = curl_slist_append(nullptr, "Content-Type: application/json");
    if (!header)
        return false;
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(header,
                                                                        &curl_slist_free_all);
    auto discard = [](char*, std::size_t n, std::size_t count, void*) -> std::size_t {
        return n * count;
    };
    if (curl_easy_setopt(h.get(), CURLOPT_URL, url.c_str()) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_HTTPHEADER, header) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_POSTFIELDS, body.c_str()) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size())) !=
            CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_CONNECTTIMEOUT_MS, 3000L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_TIMEOUT_MS, 5000L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(h.get(), CURLOPT_WRITEFUNCTION, +discard) != CURLE_OK ||
        !useSystemCertificates(h.get()))
        return false;
    long code = 0;
    return curl_easy_perform(h.get()) == CURLE_OK &&
           curl_easy_getinfo(h.get(), CURLINFO_RESPONSE_CODE, &code) == CURLE_OK && code >= 200 &&
           code < 300;
#else
    (void)provider;
    (void)e;
    (void)includeIp;
    return false;
#endif
}
} // namespace netops
