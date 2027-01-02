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
    json.field("closed", item.closed).field("confidence", item.confidence);
    json.field("whyVi", item.whyVi).field("whyEn", item.whyEn).field("keys", item.keys);
    json.field("repeats", item.repeats).field("quiet", item.quiet).key("lines").open('[');
    for (const auto& line : item.lines)
        json.open('{').field("time", line.time).field("text", line.text).close('}');
    json.close(']');
}
void writeException(Json& json, const Exception& item) {
    json.open('{').field("rule", item.rule).field("source", item.source);
    json.field("address", item.address).field("note", item.note).field("until", item.until);
    json.field("hits", item.hits).close('}');
}
// One habit in the parts a person reads.
void writeHabit(Json& json, const std::string& name, const Habit& habit) {
    const auto parts = Baseline::parts(name);
    json.open('{').field("name", name).field("rule", parts[0]).field("source", parts[1]);
    json.field("address", parts[2]).field("detail", parts[3]).field("peak", habit.peak);
    json.field("days", habit.days).close('}');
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
    : path_((std::filesystem::path(dataDir) / "events.jsonl").string()),
      baselinePath_((std::filesystem::path(dataDir) / "baseline.jsonl").string()) {
    load();
}
SiemCenter::~SiemCenter() {
    stop();
}

// --- What is kept ---

void SiemCenter::load() {
    std::ifstream habits(baselinePath_);
    for (std::string line; std::getline(habits, line);) {
        try {
            correlator_.baseline().read(line);
        } catch (const std::exception&) {
            continue;
        }
    }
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
                if (known->field("confidence"))
                    incident.confidence = static_cast<int>(whole(*known, "confidence"));
                incident.whyVi = known->string("whyVi");
                incident.whyEn = known->string("whyEn");
                incident.keys = known->string("keys");
                incident.repeats = static_cast<unsigned>(whole(*known, "repeats"));
                incident.quiet = whole(*known, "quiet");
                if (const auto* lines = known->field("lines"))
                    for (const auto& line : lines->items)
                        incident.lines.push_back({whole(line, "time"), line.string("text")});
                correlator_.restore(incident);
            } else if (const auto allowed = root.string("allow"); !allowed.empty()) {
                correlator_.allow(allowed, true);
            } else if (const auto* kept = root.field("except")) {
                Exception exception;
                exception.rule = kept->string("rule");
                exception.source = kept->string("source");
                exception.address = kept->string("address");
                exception.note = kept->string("note");
                exception.until = whole(*kept, "until");
                exception.hits = static_cast<unsigned>(whole(*kept, "hits"));
                correlator_.except(exception);
            } else if (const auto* own = root.field("tuning")) {
                surest_ =
                    static_cast<unsigned>(std::min<std::uint64_t>(whole(*own, "confidence"), 100));
                correlator_.setQuietHours(static_cast<unsigned>(whole(*own, "quiet")));
                for (const auto& rule : Correlator::limits())
                    if (own->field(rule.rule))
                        correlator_.setLimit(rule.rule,
                                             static_cast<unsigned>(whole(*own, rule.rule)));
            }
        } catch (const std::exception&) {
            continue; // one damaged line does not cost the others
        }
    }
}
void SiemCenter::save() {
    const std::lock_guard<std::mutex> one(saveMutex_);
    std::string text, habits;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (correlator_.baseline().changed)
            habits = correlator_.baseline().text();
        correlator_.baseline().changed = false;
    }
    if (!habits.empty() && !PrivateFile::write(baselinePath_, habits)) {
        const std::lock_guard<std::mutex> lock(mutex_);
        correlator_.baseline().changed = true;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!changed_)
            return;
        Json tuning;
        tuning.open('{').key("tuning").open('{').field("confidence", surest_);
        tuning.field("quiet", correlator_.quietHours());
        for (const auto& own : correlator_.ownLimits())
            tuning.field(own.first, own.second);
        text += tuning.close('}').close('}').text() + "\n";
        // Before the incidents: reading these closes what they cover, and an alert about a
        // device that takes part in an attack stays open all the same.
        for (const auto& item : correlator_.exceptions()) {
            Json json;
            json.open('{').key("except");
            writeException(json, item);
            text += json.close('}').text() + "\n";
        }
        for (const auto& key : correlator_.allowed()) {
            Json json;
            text += json.open('{').field("allow", key).close('}').text() + "\n";
        }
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
            text += json.close('}').close('}').text() + "\n";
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
    correlator_.baseline().seen(event.feed, time);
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
            {}, [this](const std::string& line) { take(line, "127.0.0.1", now()); },
            true); // the person behind sudo may not be allowed to read the system journal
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

bool SiemCenter::close(const std::string& incident, std::uint64_t time) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    return correlator_.close(incident, time ? time : now());
}
bool SiemCenter::normal(const std::string& incident, std::uint64_t time) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    return correlator_.normal(incident, time ? time : now());
}
void SiemCenter::learn(unsigned days, std::uint64_t time) {
    const std::lock_guard<std::mutex> lock(mutex_);
    correlator_.baseline().start(days, time ? time : now());
}
void SiemCenter::stopLearning(bool keep, std::uint64_t time) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto& baseline = correlator_.baseline();
    if (!keep)
        baseline.cancel();
    else if (!baseline.finish(time ? time : now()))
        throw std::invalid_argument("Nothing was learned yet");
}
bool SiemCenter::acceptRepeated(const std::string& name, std::uint64_t time) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    return correlator_.acceptRepeated(name, time ? time : now());
}
bool SiemCenter::forget(const std::string& name) {
    const std::lock_guard<std::mutex> lock(mutex_);
    return correlator_.baseline().forget(name);
}
void SiemCenter::tune(const std::map<std::string, std::string>& values) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto next = correlator_; // all or nothing
    auto surest = surest_;
    for (const auto& item : values) {
        unsigned value = 0;
        const auto& text = item.second;
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
        if (!text.empty() && (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()))
            throw std::invalid_argument("Enter a whole number");
        if (item.first == "quiet") {
            next.setQuietHours(value);
        } else if (item.first == "confidence") {
            if (value > 90)
                throw std::invalid_argument("Enter 0 to 90");
            surest = value;
        } else {
            next.setLimit(item.first, value);
        }
    }
    correlator_ = std::move(next);
    surest_ = surest;
    changed_ = true;
}
void SiemCenter::except(const Exception& exception) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    correlator_.except(exception);
}
bool SiemCenter::removeException(const std::string& rule, const std::string& source,
                                 const std::string& address) {
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = true;
    return correlator_.removeException(rule, source, address);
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
std::vector<Incident> SiemCenter::alarms(std::uint64_t time) const {
    auto out = open(time);
    const std::lock_guard<std::mutex> lock(mutex_);
    out.erase(std::remove_if(out.begin(), out.end(),
                             [this](const Incident& item) {
                                 return item.severity != Severity::Critical &&
                                        item.confidence < static_cast<int>(surest_);
                             }),
              out.end());
    return out;
}
namespace {
// The technique of MITRE ATT&CK a rule stands for. Rules that say how an attack is made, and
// not what it does (automated, chain), have none.
std::vector<std::string> techniquesOf(const std::string& rule) {
    static const std::map<std::string, std::string> known{
        {"bruteforce", "T1110"}, {"spray", "T1110.003"}, {"breach", "T1078"},
        {"slowguess", "T1110"},  {"slowscan", "T1046"},  {"login", "T1078"},
        {"portscan", "T1046"},   {"webscan", "T1595"},   {"exposed", "T1190"},
        {"sudo", "T1548"},       {"account", "T1136"},   {"egress", "T1567"}};
    const auto found = known.find(rule);
    return found == known.end() ? std::vector<std::string>() : std::vector{found->second};
}
} // namespace
std::vector<HubProblem> SiemCenter::problems(std::uint64_t time) const {
    std::vector<HubProblem> out;
    for (const auto& item : alarms(time)) {
        HubProblem problem;
        problem.source = "siem";
        problem.host = item.host;
        problem.address = item.address;
        problem.text = item.textEn;
        problem.textVi = item.textVi;
        problem.severity = item.severity;
        problem.since = item.first;
        for (const auto& line : item.lines)
            problem.evidence += (problem.evidence.empty() ? "" : " | ") + line.text;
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
        if (a.confidence != b.confidence)
            return a.confidence > b.confidence;
        return a.last > b.last;
    });
    const auto groups = Correlator::groups(active);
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
    for (const auto& item : active) {
        const auto leader = groups.find(item.id);
        writeIncident(json, item);
        json.field("parent", leader == groups.end() ? std::string() : leader->second);
        json.field("sure", item.severity == Severity::Critical ||
                               item.confidence >= static_cast<int>(surest_));
        json.close('}');
    }
    json.close(']').key("events").open('[');
    std::size_t shown = 0;
    for (auto event = events_.rbegin(); event != events_.rend() && ++shown <= 500; ++event)
        writeEvent(json, *event);
    json.close(']');
}
Baseline SiemCenter::baseline() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return correlator_.baseline();
}
void SiemCenter::writeBaseline(Json& json) const {
    static constexpr std::size_t kShown = 200;
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto& baseline = correlator_.baseline();
    json.field("learning", baseline.learning()).field("ready", baseline.ready());
    json.field("days", baseline.days()).field("seenDays", baseline.seenDays());
    json.field("started", baseline.started()).field("finished", baseline.finished());
    json.field("old", baseline.ready() && baseline.finished() + 90 * kDay < now());
    json.field("full", baseline.full());
    // The largest first: an attack during the learning would stand out there.
    std::vector<std::pair<std::string, Habit>> habits;
    std::size_t logins = 0;
    for (const auto& item : baseline.habits()) {
        const auto rule = Baseline::parts(item.first)[0];
        logins += rule == "login" ? 1U : 0U;
        if (item.first.rfind("repeat:", 0) != 0 && rule != "feed" && rule != "logins")
            habits.push_back(item);
    }
    std::stable_sort(habits.begin(), habits.end(), [](const auto& a, const auto& b) {
        const auto ruleA = Baseline::parts(a.first)[0], ruleB = Baseline::parts(b.first)[0];
        return ruleA != ruleB ? ruleA < ruleB : a.second.peak > b.second.peak;
    });
    json.field("known", habits.size()).field("logins", logins);
    json.key("habits").open('[');
    std::map<std::string, std::size_t> shown;
    for (const auto& item : habits)
        if (++shown[Baseline::parts(item.first)[0]] <= kShown)
            writeHabit(json, item.first, item.second);
    json.close(']').key("repeated").open('[');
    for (const auto& name : baseline.repeated()) {
        Habit habit;
        habit.peak = baseline.repeatedPeak(name);
        writeHabit(json, name, habit);
    }
    json.close(']').key("accepted").open('[');
    for (const auto& item : baseline.approved())
        writeHabit(json, item.first, item.second);
    json.close(']').key("exceptions").open('[');
    for (const auto& item : correlator_.exceptions())
        writeException(json, item);
    json.close(']').key("limits").open('[');
    for (const auto& rule : Correlator::limits()) {
        const auto own = correlator_.ownLimits().find(rule.rule);
        json.open('{').field("rule", rule.rule).field("usual", rule.usual);
        json.field("own", own == correlator_.ownLimits().end() ? 0U : own->second);
        json.field("least", rule.least).field("most", rule.most).close('}');
    }
    json.close(']').field("confidence", surest_).field("quiet", correlator_.quietHours());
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
