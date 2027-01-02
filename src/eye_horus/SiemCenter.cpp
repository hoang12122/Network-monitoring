#include "eye_horus/SiemCenter.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>

#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
constexpr const char* kLevels[] = {"info", "low", "medium", "high", "critical"};
constexpr unsigned kPerSecond = 2000; // more than that is a flood
constexpr std::uint64_t kDay = 86400;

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
bool waitReadable(Native s, int ms) {
    WSAPOLLFD item{};
    item.fd = s;
    item.events = POLLRDNORM;
    return WSAPoll(&item, 1, ms) > 0;
}
#else
using Native = int;
using Length = std::size_t;
constexpr Native kInvalid = -1;
void closeNative(Native s) {
    ::close(s);
}
void startSockets() {}
bool waitReadable(Native s, int ms) {
    pollfd item{};
    item.fd = s;
    item.events = POLLIN;
    return poll(&item, 1, ms) > 0;
}
#endif

std::uint64_t now() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}
std::uint64_t whole(const netops::JsonValue& item, const std::string& name) {
    std::uint64_t value = 0;
    if (const auto* field = item.field(name))
        std::from_chars(field->text.data(), field->text.data() + field->text.size(), value);
    return value;
}
Severity level(const std::string& name) {
    for (std::size_t i = 0; i < std::size(kLevels); ++i)
        if (name == kLevels[i])
            return static_cast<Severity>(i);
    return Severity::Low;
}
void writeEvent(Json& json, const SecurityEvent& event) {
    json.open('{').field("kind", SecurityEvent::kindName(event.kind)).field("time", event.time);
    json.field("host", event.host).field("address", event.address).field("source", event.source);
    json.field("user", event.user).field("text", event.text).field("port", event.port);
    json.field("severity", kLevels[static_cast<std::size_t>(event.severity)]);
    json.field("count", event.count).close('}');
}
void writeIncident(Json& json, const Incident& item) {
    json.open('{').field("id", item.id).field("rule", item.rule);
    json.field("severity", kLevels[static_cast<std::size_t>(item.severity)]);
    json.field("host", item.host).field("address", item.address).field("source", item.source);
    json.field("user", item.user).field("first", item.first).field("last", item.last);
    json.field("count", item.count).field("vi", item.textVi).field("en", item.textEn);
    json.field("adviceVi", item.adviceVi).field("adviceEn", item.adviceEn);
    json.field("closed", item.closed).close('}');
}
// The address and port of a syslog server; port 514 unless given.
std::pair<std::string, std::uint16_t> serverOf(const std::string& target) {
    const auto colon = target.find(':');
    const auto address = target.substr(0, colon);
    unsigned port = 514;
    if (colon != std::string::npos) {
        const char* end = target.data() + target.size();
        const auto parsed = std::from_chars(target.data() + colon + 1, end, port);
        if (parsed.ec != std::errc{} || parsed.ptr != end || port == 0 || port > 65535)
            port = 0;
    }
    if (!port || !NetworkDevice::isValidIPv4(address) || !ToolAdvisor::localAddress(address))
        throw std::invalid_argument(
            "Enter an address of the local network, such as 192.168.1.20:514");
    return {address, static_cast<std::uint16_t>(port)};
}
} // namespace

SiemCenter::SiemCenter(const std::string& dataDir)
    : path_((std::filesystem::path(dataDir) / "events.jsonl").string()) {
    load();
}
SiemCenter::~SiemCenter() {
    stop();
}

// --- What is kept ---

void SiemCenter::load() {
    std::ifstream in(path_);
    for (std::string line; std::getline(in, line);) {
        try {
            const auto root = netops::JsonValue::parse(line, "events.jsonl");
            if (const auto* item = root.field("event")) {
                SecurityEvent event;
                const auto kind = item->string("kind");
                for (int i = 0; i < SecurityEvent::kKinds; ++i)
                    if (kind == SecurityEvent::kindName(static_cast<SecurityEvent::Kind>(i)))
                        event.kind = static_cast<SecurityEvent::Kind>(i);
                event.time = whole(*item, "time");
                event.host = item->string("host");
                event.address = item->string("address");
                event.source = item->string("source");
                event.user = item->string("user");
                event.text = item->string("text");
                event.port = static_cast<std::uint16_t>(whole(*item, "port"));
                event.severity = level(item->string("severity"));
                event.count = static_cast<unsigned>(whole(*item, "count"));
                events_.push_back(event);
            } else if (const auto* known = root.field("incident")) {
                Incident incident;
                incident.id = known->string("id");
                incident.rule = known->string("rule");
                incident.severity = level(known->string("severity"));
                incident.host = known->string("host");
                incident.address = known->string("address");
                incident.source = known->string("source");
                incident.user = known->string("user");
                incident.first = whole(*known, "first");
                incident.last = whole(*known, "last");
                incident.count = static_cast<unsigned>(whole(*known, "count"));
                incident.textVi = known->string("vi");
                incident.textEn = known->string("en");
                incident.adviceVi = known->string("adviceVi");
                incident.adviceEn = known->string("adviceEn");
                const auto* closed = known->field("closed");
                incident.closed = closed && closed->text == "true";
                correlator_.restore(incident);
            } else if (const auto allowed = root.string("allow"); !allowed.empty()) {
                correlator_.allow(allowed, true);
            }
        } catch (const std::exception&) {
            continue; // one damaged line does not cost the others
        }
    }
}
void SiemCenter::save() {
    const std::lock_guard<std::mutex> one(saveMutex_);
    std::string text;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!changed_)
            return;
        for (const auto& event : events_) {
            Json json;
            json.open('{').key("event");
            writeEvent(json, event);
            text += json.close('}').text() + "\n";
        }
        for (const auto& incident : correlator_.incidents()) {
            Json json;
            json.open('{').key("incident");
            writeIncident(json, incident);
            text += json.close('}').text() + "\n";
        }
        for (const auto& key : correlator_.allowed()) {
            Json json;
            text += json.open('{').field("allow", key).close('}').text() + "\n";
        }
        changed_ = false;
    }
    if (!PrivateFile::write(path_, text)) {
        const std::lock_guard<std::mutex> lock(mutex_);
        changed_ = true; // tried again a minute later
    }
}

// --- Receiving ---

bool SiemCenter::take(const std::string& line, const std::string& sender, std::uint64_t time) {
    SecurityEvent event;
    const bool matters = LogParser::parse(line, sender, time, event);
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!event.feed.empty())
        feeds_[event.feed] = time;
    if (!matters)
        return false;
    correlator_.add(event);
    changed_ = true;
    // Equal lines of one minute become one with a count, so a flood cannot push out the rest.
    std::size_t looked = 0;
    for (auto known = events_.rbegin(); known != events_.rend() && ++looked <= 50; ++known)
        if (known->kind == event.kind && known->time + 60 >= time && known->host == event.host &&
            known->address == event.address && known->source == event.source &&
            known->user == event.user && known->technique == event.technique &&
            ((event.kind != SecurityEvent::Kind::Intrusion &&
              event.kind != SecurityEvent::Kind::AiCall) ||
             known->text == event.text)) {
            known->count += event.count;
            return true;
        }
    events_.push_back(event);
    if (events_.size() > kEvents)
        events_.pop_front();
    return true;
}
void SiemCenter::start(std::uint16_t port) {
    if (running_)
        return;
    stop();
    startSockets();
    const Native s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == kInvalid)
        throw std::runtime_error("Cannot open a UDP socket");
#if defined(_WIN32)
    SetHandleInformation(reinterpret_cast<HANDLE>(s), HANDLE_FLAG_INHERIT, 0);
#else
    fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    sockaddr_in here{};
    here.sin_family = AF_INET;
    here.sin_port = htons(port);
    here.sin_addr.s_addr = htonl(INADDR_ANY);
    socklen_t size = sizeof(here);
    if (bind(s, reinterpret_cast<const sockaddr*>(&here), size) != 0 ||
        getsockname(s, reinterpret_cast<sockaddr*>(&here), &size) != 0) {
        closeNative(s);
        throw std::runtime_error("UDP port " + std::to_string(port) +
                                 " is in use by another program");
    }
    socket_ = static_cast<std::intptr_t>(s);
    port_ = ntohs(here.sin_port);
    running_ = true;
    thread_ = std::thread([this] { receive(); });
    followJournal();
}
// Logins and firewall of this computer itself. The command name comes from the system, so
// another program cannot pretend to be sshd. Reading starts at a fixed time, not at the moment
// journalctl is ready: with a large journal that takes seconds, and logins would be missed.
void SiemCenter::followJournal() {
#if defined(__linux__)
    const auto journalctl = LocalPrograms::find("journalctl");
    if (!journalctl.empty())
        journal_ = journalReader_.start(
            {journalctl, "--follow", "--no-tail", "--since=@" + std::to_string(now()), "--quiet",
             "--output=short", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sudo", "_COMM=useradd",
             "_COMM=dnsmasq", "_COMM=pihole-FTL", "_COMM=unbound", "_COMM=named", "+",
             "_TRANSPORT=kernel"},
            {}, [this](const std::string& line) { take(line, "127.0.0.1", now()); });
#endif
}
void SiemCenter::receive() {
    const auto s = static_cast<Native>(socket_);
    std::array<char, 8193> buffer{};
    std::uint64_t second = 0;
    unsigned inSecond = 0;
    while (running_) {
        if (!waitReadable(s, 300))
            continue;
        sockaddr_in from{};
        socklen_t size = sizeof(from);
        const auto got = recvfrom(s, buffer.data(), static_cast<Length>(buffer.size()), 0,
                                  reinterpret_cast<sockaddr*>(&from), &size);
        if (got <= 0)
            continue;
        const auto time = now();
        if (time != second) {
            second = time;
            inSecond = 0;
        }
        char name[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &from.sin_addr, name, sizeof(name));
        const bool welcome = ++inSecond <= kPerSecond && ToolAdvisor::localAddress(name);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            ++(welcome ? received_ : dropped_);
        }
        if (welcome)
            take(std::string(buffer.data(), static_cast<std::size_t>(got)), name, time);
    }
}
void SiemCenter::stop() {
    running_ = false;
    journalReader_.stop();
    journal_ = false;
    if (thread_.joinable())
        thread_.join();
    if (socket_ != -1)
        closeNative(static_cast<Native>(socket_));
    socket_ = -1;
    save();
}

// --- What it found ---

bool SiemCenter::close(const std::string& incident) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    return correlator_.close(incident);
}
void SiemCenter::allow(const std::string& rule, const std::string& address, bool on) {
    if ((rule != "ai" && rule != "egress") || !NetworkDevice::isValidIPv4(address))
        throw std::invalid_argument("Unknown device");
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    correlator_.allow(rule + "|" + address, on);
}
std::vector<Incident> SiemCenter::open(std::uint64_t time) const {
    std::vector<Incident> out;
    const std::lock_guard<std::mutex> lock(mutex_);
    // A possible break-in stays until somebody has looked at it.
    for (const auto& item : correlator_.incidents())
        if (!item.closed && (item.severity == Severity::Critical || item.last + kDay > time))
            out.push_back(item);
    return out;
}
namespace {
// The technique of MITRE ATT&CK a rule stands for. Rules that say how an attack is made, and
// not what it does (automated, chain), have none.
std::vector<std::string> techniquesOf(const std::string& rule) {
    static const std::map<std::string, std::string> known{
        {"bruteforce", "T1110"}, {"spray", "T1110.003"}, {"breach", "T1078"},
        {"portscan", "T1046"},   {"webscan", "T1595"},   {"exposed", "T1190"},
        {"sudo", "T1548"},       {"account", "T1136"},   {"egress", "T1567"}};
    const auto found = known.find(rule);
    return found == known.end() ? std::vector<std::string>() : std::vector{found->second};
}
} // namespace
std::vector<HubProblem> SiemCenter::problems(std::uint64_t time) const {
    std::vector<HubProblem> out;
    for (const auto& item : open(time)) {
        HubProblem problem;
        problem.source = "siem";
        problem.host = item.host;
        problem.address = item.address;
        problem.text = item.textEn;
        problem.textVi = item.textVi;
        problem.severity = item.severity;
        problem.since = item.first;
        problem.breach = item.severity == Severity::Critical;
        problem.techniques = techniquesOf(item.rule);
        if (!problem.host.empty() || !problem.address.empty())
            out.push_back(problem);
        // The attacker is a device of this network: it may be infected itself.
        if (ToolAdvisor::localAddress(item.source) && item.source != item.address &&
            item.source.rfind("127.", 0) != 0) {
            problem.outgoing = true;
            problem.host.clear();
            problem.address = item.source;
            problem.text = "Attacks from this device: " + item.textEn;
            problem.textVi = "Máy này đang đi tấn công: " + item.textVi;
            out.push_back(problem);
        }
    }
    return out;
}
void SiemCenter::write(Json& json) const {
    auto active = open(now());
    std::stable_sort(active.begin(), active.end(), [](const auto& a, const auto& b) {
        if (a.severity != b.severity)
            return a.severity > b.severity;
        if ((a.rule == "chain") != (b.rule == "chain"))
            return a.rule == "chain"; // it explains the others
        return a.last > b.last;
    });
    const std::lock_guard<std::mutex> lock(mutex_);
    json.field("on", running_.load()).field("port", port_ ? port_ : kPort);
    json.field("journal", journal_).field("received", received_).field("dropped", dropped_);
    json.key("feeds").open('{');
    for (const auto& feed : feeds_)
        json.field(feed.first.c_str(), feed.second);
    json.close('}').key("allowed").open('[');
    for (const auto& key : correlator_.allowed())
        json.value(key);
    json.close(']').key("incidents").open('[');
    for (const auto& item : active)
        writeIncident(json, item);
    json.close(']').key("events").open('[');
    std::size_t shown = 0;
    for (auto event = events_.rbegin(); event != events_.rend() && ++shown <= 500; ++event)
        writeEvent(json, *event);
    json.close(']');
}

// --- Sending to another SIEM ---

void SiemCenter::checkTarget(const std::string& target) {
    serverOf(target);
}
std::string SiemCenter::syslog(const std::string& host, Severity severity, const std::string& text,
                               std::uint64_t time) {
    static constexpr unsigned levels[] = {6, 5, 4, 3, 2}; // syslog counts down to the worst
    const auto seconds = static_cast<std::time_t>(time);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &seconds);
#else
    gmtime_r(&seconds, &utc);
#endif
    std::array<char, 32> when{};
    std::strftime(when.data(), when.size(), "%Y-%m-%dT%H:%M:%SZ", &utc);
    std::string name;
    for (const char c : host)
        if (c > ' ' && c <= '~' && name.size() < 255)
            name += c;
    return "<" + std::to_string(16U * 8U + levels[static_cast<std::size_t>(severity)]) + ">1 " +
           when.data() + " " + (name.empty() ? "-" : name) + " eye-horus - - - " +
           netops::printableText(text);
}
bool SiemCenter::send(const std::string& target, const std::string& message) {
    const auto server = serverOf(target);
    startSockets();
    const Native s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == kInvalid)
        return false;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(server.second);
    inet_pton(AF_INET, server.first.c_str(), &to.sin_addr);
    const auto sent = sendto(s, message.data(), static_cast<Length>(message.size()), 0,
                             reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    closeNative(s);
    return sent > 0 && static_cast<std::size_t>(sent) == message.size();
}
} // namespace eyehorus
