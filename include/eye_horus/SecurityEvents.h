#pragma once
#include "eye_horus/OasmClient.h" // Severity
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
// One line of a log that matters for security.
class SecurityEvent {
public:
    enum class Kind { LoginFailed, LoginOk, Blocked, Intrusion, SudoFailed, AccountNew };
    Kind kind = Kind::LoginFailed;
    std::uint64_t time = 0;    // UTC seconds, when it arrived
    std::string host, address; // the device it happened on: name and IPv4
    std::string source;        // IPv4 it came from, when known
    std::string user, text;
    std::uint16_t port = 0;
    Severity severity = Severity::Low;
    unsigned count = 1;

    static const char* kindName(Kind kind);
};
// What several events mean together.
class Incident {
public:
    std::string id, rule; // bruteforce, spray, breach, portscan, intrusion, sudo, account
    Severity severity = Severity::Medium;
    std::string host, address, source, user;
    std::uint64_t first = 0, last = 0;
    unsigned count = 0;
    std::string textVi, textEn, adviceVi, adviceEn;
    bool closed = false;
};
class LogParser {
public:
    // A syslog message (RFC 5424, RFC 3164 or the output of journalctl) from that address.
    // False when it says nothing about security. The text is never trusted: a user name
    // chosen by an attacker cannot pass for another address.
    static bool parse(const std::string& line, const std::string& sender, std::uint64_t now,
                      SecurityEvent& event);
};
// Finds attacks in the stream of events. Its memory is bounded.
class Correlator {
public:
    static constexpr unsigned kFailures = 5;       // within 5 minutes: guessing passwords
    static constexpr std::size_t kPorts = 10;      // within 1 minute: port scan
    static constexpr std::size_t kHosts = 3;       // one source failing on that many devices
    static constexpr std::size_t kIncidents = 500; // the oldest are forgotten first

    void add(const SecurityEvent& event);
    void restore(const Incident& incident);
    bool close(const std::string& id);
    const std::deque<Incident>& incidents() const {
        return incidents_;
    }

private:
    class Window {
    public:
        std::deque<std::pair<std::uint64_t, unsigned>> failures;
        std::deque<std::pair<std::uint64_t, std::uint16_t>> ports;
        std::uint64_t last = 0;
    };
    void raise(const std::string& rule, Severity severity, const SecurityEvent& event,
               unsigned count, const std::string& detailVi, const std::string& detailEn);
    void forget(std::uint64_t now);

    std::map<std::string, Window> windows_;                               // source|device
    std::map<std::string, std::map<std::string, std::uint64_t>> targets_; // source -> device, time
    std::deque<Incident> incidents_;
    std::uint64_t serial_ = 0;
};
} // namespace eyehorus
