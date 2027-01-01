#include "eye_horus/HttpServer.h"
#include "eye_horus/Json.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
constexpr std::size_t kHeadLimit = 16U * 1024U;
constexpr std::size_t kBodyLimit = 64U * 1024U;
constexpr std::size_t kWaitingLimit = 64;
constexpr unsigned kWorkers = 12; // a slow diagnosis must not stop the live charts

#if defined(_WIN32)
using Native = SOCKET;
using Length = int;
constexpr Native kInvalid = INVALID_SOCKET;
void closeNative(Native s) {
    closesocket(s);
}
class WinsockSession {
public:
    WinsockSession() {
        WSADATA data{};
        ok_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~WinsockSession() {
        if (ok_)
            WSACleanup();
    }

private:
    bool ok_ = false;
};
void startSockets() {
    static const WinsockSession session;
}
int waitReadable(Native s, int ms) {
    WSAPOLLFD item{};
    item.fd = s;
    item.events = POLLRDNORM;
    return WSAPoll(&item, 1, ms);
}
#else
using Native = int;
using Length = std::size_t;
constexpr Native kInvalid = -1;
void closeNative(Native s) {
    ::close(s);
}
void startSockets() {}
int waitReadable(Native s, int ms) {
    pollfd item{};
    item.fd = s;
    item.events = POLLIN;
    return poll(&item, 1, ms);
}
#endif
Native native(std::intptr_t value) {
    return static_cast<Native>(value);
}
void prepare(Native s) {
#if defined(_WIN32)
    const DWORD timeout = 5000;
    const auto* option = reinterpret_cast<const char*>(&timeout);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, option, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, option, sizeof(timeout));
    // Programs we start must not inherit it.
    SetHandleInformation(reinterpret_cast<HANDLE>(s), HANDLE_FLAG_INHERIT, 0);
#else
    timeval timeout{};
    timeout.tv_sec = 5;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    fcntl(s, F_SETFD, FD_CLOEXEC); // the browser we start must not inherit it
#if defined(SO_NOSIGPIPE)
    const int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
#endif
}
bool sendAll(Native s, const std::string& data) {
#if defined(MSG_NOSIGNAL)
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    std::size_t done = 0;
    while (done < data.size()) {
        const auto part = std::min<std::size_t>(data.size() - done, 65536U);
        const auto sent = send(s, data.data() + done, static_cast<Length>(part), flags);
        if (sent <= 0)
            return false;
        done += static_cast<std::size_t>(sent);
    }
    return true;
}
std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}
int hexDigit(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    c = static_cast<char>(c | 0x20);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
std::string decode(const std::string& text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '+') {
            out += ' ';
        } else if (text[i] == '%' && i + 2 < text.size() && hexDigit(text[i + 1]) >= 0 &&
                   hexDigit(text[i + 2]) >= 0) {
            out += static_cast<char>(hexDigit(text[i + 1]) * 16 + hexDigit(text[i + 2]));
            i += 2;
        } else {
            out += text[i];
        }
    }
    return out;
}
const char* reason(int status) {
    switch (status) {
        case 200:
            return "OK";
        case 303:
            return "See Other";
        case 401:
            return "Unauthorized";
        case 400:
            return "Bad Request";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 413:
            return "Content Too Large";
        default:
            return "Error";
    }
}
sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}
// Length of the valid UTF-8 sequence at i, or 0.
std::size_t sequence(const std::string& text, std::size_t i) {
    const auto at = [&](std::size_t n) { return static_cast<unsigned char>(text[n]); };
    const unsigned char lead = at(i);
    const std::size_t length = lead < 0x80                   ? 1
                               : lead >= 0xC2 && lead < 0xE0 ? 2
                               : lead >= 0xE0 && lead < 0xF0 ? 3
                               : lead >= 0xF0 && lead < 0xF5 ? 4
                                                             : 0;
    if (length == 0 || i + length > text.size())
        return 0;
    for (std::size_t n = 1; n < length; ++n)
        if ((at(i + n) & 0xC0U) != 0x80U)
            return 0;
    if ((lead == 0xE0 && at(i + 1) < 0xA0) || (lead == 0xED && at(i + 1) > 0x9F) ||
        (lead == 0xF0 && at(i + 1) < 0x90) || (lead == 0xF4 && at(i + 1) > 0x8F))
        return 0;
    return length;
}
} // namespace

// --- Json ---

Json& Json::value(const std::string& text) {
    separate();
    out_ += '"';
    for (std::size_t i = 0; i < text.size();) {
        const auto length = sequence(text, i);
        const auto c = static_cast<unsigned char>(text[i]);
        if (length == 0) {
            out_ += '?';
            ++i;
            continue;
        }
        if (c == '"' || c == '\\') {
            out_ += '\\';
            out_ += text[i];
        } else if (c < 0x20 || c == 0x7F) {
            std::array<char, 8> code{};
            std::snprintf(code.data(), code.size(), "\\u%04x", static_cast<unsigned>(c));
            out_ += code.data();
        } else {
            out_.append(text, i, length);
        }
        i += length;
    }
    out_ += '"';
    return *this;
}
Json& Json::real(double number) {
    if (!std::isfinite(number))
        return null();
    // Milliseconds and percentages: three decimals, and never a decimal comma.
    const double scaled = std::round(std::fabs(number) * 1000.0);
    if (scaled >= 9e15)
        return null();
    const auto whole = static_cast<std::uint64_t>(scaled);
    std::string text = number < 0 && whole ? "-" : "";
    text += std::to_string(whole / 1000U);
    if (const auto part = whole % 1000U) {
        auto digits = std::to_string(1000U + part).substr(1);
        digits.erase(digits.find_last_not_of('0') + 1);
        text += '.' + digits;
    }
    return raw(text);
}

// --- Requests ---

std::string HttpRequest::value(const std::string& name, const std::string& fallback) const {
    const auto it = values.find(name);
    return it == values.end() ? fallback : it->second;
}
std::string HttpRequest::header(const std::string& name) const {
    const auto it = headers.find(name);
    return it == headers.end() ? std::string() : it->second;
}
std::string HttpRequest::cookie(const std::string& name) const {
    const std::string all = header("cookie");
    for (std::size_t at = 0; at < all.size();) {
        auto end = all.find(';', at);
        if (end == std::string::npos)
            end = all.size();
        while (at < end && all[at] == ' ')
            ++at;
        if (all.compare(at, name.size() + 1, name + "=") == 0)
            return all.substr(at + name.size() + 1, end - at - name.size() - 1);
        at = end + 1;
    }
    return {};
}
void HttpServer::parseForm(const std::string& text, std::map<std::string, std::string>& out) {
    for (std::size_t at = 0; at < text.size();) {
        auto end = text.find('&', at);
        if (end == std::string::npos)
            end = text.size();
        const auto equals = text.find('=', at);
        if (equals != std::string::npos && equals < end)
            out[decode(text.substr(at, equals - at))] =
                decode(text.substr(equals + 1, end - equals - 1));
        at = end + 1;
    }
}
bool HttpServer::parseHead(const std::string& head, HttpRequest& request) {
    const auto lineEnd = head.find("\r\n");
    const auto line = head.substr(0, lineEnd);
    const auto first = line.find(' ');
    const auto second = line.rfind(' ');
    if (lineEnd == std::string::npos || first == std::string::npos || second <= first ||
        line.compare(second + 1, 7, "HTTP/1.") != 0 || line[first + 1] != '/')
        return false;
    request.method = line.substr(0, first);
    const auto target = line.substr(first + 1, second - first - 1);
    const auto question = target.find('?');
    request.path = decode(target.substr(0, question));
    if (question != std::string::npos)
        parseForm(target.substr(question + 1), request.values);
    for (std::size_t at = lineEnd + 2; at < head.size();) {
        auto end = head.find("\r\n", at);
        if (end == std::string::npos)
            end = head.size();
        if (end == at)
            break;
        const auto colon = head.find(':', at);
        if (colon == std::string::npos || colon >= end || colon == at)
            return false;
        auto begin = colon + 1;
        auto last = end;
        while (begin < last && (head[begin] == ' ' || head[begin] == '\t'))
            ++begin;
        while (last > begin && (head[last - 1] == ' ' || head[last - 1] == '\t'))
            --last;
        // A repeated Host or Content-Length is how requests get smuggled.
        if (!request.headers
                 .emplace(lower(head.substr(at, colon - at)), head.substr(begin, last - begin))
                 .second)
            return false;
        at = end + 2;
    }
    return true;
}

// --- Server ---

HttpServer::HttpServer(Handler handler) : handler_(std::move(handler)) {
    startSockets();
}
HttpServer::~HttpServer() {
    stop();
}
void HttpServer::start(std::uint16_t port) {
    if (running_)
        throw std::logic_error("server already started");
    const Native s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == kInvalid)
        throw std::runtime_error("cannot create a local socket");
    prepare(s);
    const int yes = 1;
#if defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&yes),
               sizeof(yes));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#endif
    auto address = loopback(port);
    socklen_t size = sizeof(address);
    if (bind(s, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(s, 32) != 0 || getsockname(s, reinterpret_cast<sockaddr*>(&address), &size) != 0) {
        closeNative(s);
        throw std::runtime_error("local port " + std::to_string(port) + " is not available");
    }
    listener_ = static_cast<std::intptr_t>(s);
    port_ = ntohs(address.sin_port);
    running_ = true;
    threads_.emplace_back(&HttpServer::accept, this);
    for (unsigned i = 0; i < kWorkers; ++i)
        threads_.emplace_back(&HttpServer::work, this);
}
void HttpServer::stop() {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        running_ = false;
    }
    wake_.notify_all();
    for (auto& thread : threads_)
        thread.join();
    threads_.clear();
    for (const auto socket : waiting_)
        closeNative(native(socket));
    waiting_.clear();
    if (listener_ != -1)
        closeNative(native(listener_));
    listener_ = -1;
}
void HttpServer::accept() {
    while (running_) {
        if (waitReadable(native(listener_), 200) <= 0)
            continue;
        const Native client = ::accept(native(listener_), nullptr, nullptr);
        if (client == kInvalid)
            continue;
        prepare(client);
        const std::lock_guard<std::mutex> lock(mutex_);
        if (waiting_.size() >= kWaitingLimit) {
            closeNative(client);
            continue;
        }
        waiting_.push_back(static_cast<std::intptr_t>(client));
        wake_.notify_one();
    }
}
void HttpServer::work() {
    while (true) {
        std::intptr_t client = -1;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            wake_.wait(lock, [this] { return !running_ || !waiting_.empty(); });
            if (!running_)
                return;
            client = waiting_.front();
            waiting_.pop_front();
        }
        serve(client);
        closeNative(native(client));
    }
}
void HttpServer::serve(std::intptr_t socket) {
    const Native s = native(socket);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::string data;
    std::array<char, 8192> buffer{};
    const auto receive = [&] {
        if (!running_ || std::chrono::steady_clock::now() > deadline)
            return false;
        const auto got = recv(s, buffer.data(), static_cast<Length>(buffer.size()), 0);
        if (got <= 0)
            return false;
        data.append(buffer.data(), static_cast<std::size_t>(got));
        return true;
    };
    std::size_t end = std::string::npos;
    while ((end = data.find("\r\n\r\n")) == std::string::npos)
        if (data.size() > kHeadLimit || !receive())
            return;
    HttpRequest request;
    HttpResponse response;
    std::size_t length = 0;
    const bool parsed = parseHead(data.substr(0, end + 2), request);
    const auto declared = request.header("content-length");
    const bool measured = declared.size() <= 7 &&
                          declared.find_first_not_of("0123456789") == std::string::npos &&
                          request.headers.count("transfer-encoding") == 0;
    if (parsed && measured && !declared.empty())
        length = std::stoul(declared);
    if (!parsed || !measured) {
        response.status = 400;
    } else if (length > kBodyLimit) {
        response.status = 413;
    } else {
        while (data.size() < end + 4 + length)
            if (!receive())
                return;
        request.body = data.substr(end + 4, length);
        if (request.header("content-type").rfind("application/x-www-form-urlencoded", 0) == 0)
            parseForm(request.body, request.values);
        try {
            response = handler_(request);
        } catch (const std::exception& e) {
            response = HttpResponse();
            response.status = 400;
            response.body = Json().open('{').field("error", e.what()).close('}').text();
        }
    }
    std::string head = "HTTP/1.1 " + std::to_string(response.status) + ' ' +
                       reason(response.status) + "\r\nContent-Type: " + response.type +
                       "\r\nContent-Length: " + std::to_string(response.body.size()) +
                       "\r\nConnection: close\r\nCache-Control: no-store"
                       "\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer"
                       "\r\nX-Frame-Options: DENY\r\n";
    for (const auto& item : response.headers)
        head += item.first + ": " + item.second + "\r\n";
    sendAll(s, head + "\r\n" + response.body);
}
std::string HttpServer::localGet(std::uint16_t port, const std::string& target) {
    startSockets();
    const Native s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == kInvalid)
        return {};
    prepare(s);
    const auto address = loopback(port);
    std::string data;
    if (connect(s, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
        sendAll(s, "GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
                       "\r\nConnection: close\r\n\r\n")) {
        std::array<char, 4096> buffer{};
        while (data.size() < kBodyLimit) {
            const auto got = recv(s, buffer.data(), static_cast<Length>(buffer.size()), 0);
            if (got <= 0)
                break;
            data.append(buffer.data(), static_cast<std::size_t>(got));
        }
    }
    closeNative(s);
    const auto body = data.find("\r\n\r\n");
    return body == std::string::npos || data.rfind("HTTP/1.1 200", 0) != 0 ? std::string()
                                                                           : data.substr(body + 4);
}
} // namespace eyehorus
