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
    enum class Kind {
        LoginFailed,
        LoginOk,
        Blocked,
        Intrusion,
        SudoFailed,
        AccountNew,
        Web,    // a request to a web server that looks like an attack, or was refused
        AiCall, // a local device calls the API of an AI service
        Upload  // a local device sent much data to the internet
    };
    static constexpr int kKinds = 9;
    Kind kind = Kind::LoginFailed;
    std::uint64_t time = 0;    // UTC seconds, when it arrived
    std::string host, address; // the device it happened on: name and IPv4
    std::string source;        // IPv4 it came from, when known
    std::string user, text;
    std::uint16_t port = 0;
    Severity severity = Severity::Low;
    unsigned count = 1;
    // Only for finding attacks, not kept.
    std::string technique; // what a web request tries
    std::string feed;      // kind of log: login, firewall, web, dns, ids. Set for any line of it
    bool served = false;   // the web server answered with the content
    std::uint64_t megabytes = 0;

    static const char* kindName(Kind kind);
};
// What several events mean together.
class Incident {
public:
    // bruteforce, spray, breach, portscan, intrusion, sudo, account, and the signs of an
    // automated attack: webscan, exposed, techniques, automated, chain, ai, egress
    std::string id, rule;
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
    static constexpr unsigned kWebRequests = 20;   // suspicious ones within 1 minute
    static constexpr std::size_t kTechniques = 3;  // different ones within 5 minutes
    static constexpr unsigned kActions = 30;       // of several kinds within 1 minute
    static constexpr std::size_t kSteps = 3;       // of one attack within 10 minutes
    static constexpr unsigned kAiCalls = 30;       // of one device within 10 minutes
    static constexpr std::uint64_t kUpload = 500;  // MB of one device within 1 hour

    void add(const SecurityEvent& event);
    void restore(const Incident& incident);
    bool close(const std::string& id);
    // Devices that may use AI services or send much data: "ai|192.168.1.5", "egress|…".
    // They are still reported when an attack involves them.
    void allow(const std::string& key, bool on);
    const std::set<std::string>& allowed() const {
        return allowed_;
    }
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
    // What one source did lately.
    class Action {
    public:
        std::uint64_t time = 0;
        SecurityEvent::Kind kind = SecurityEvent::Kind::Blocked;
        std::string device, technique;
        unsigned count = 1;
    };
    // The steps of one attack, each with the time it was last seen.
    class Chain {
    public:
        std::map<std::string, std::uint64_t> steps;
    };
    class Amount {
    public:
        std::deque<std::pair<std::uint64_t, std::uint64_t>> items;
        std::uint64_t within(std::uint64_t now, std::uint64_t seconds) const;
    };
    void outbound(const SecurityEvent& event);
    void behaviour(const SecurityEvent& event);
    void follow(const std::string& rule, const SecurityEvent& event);
    bool attacked(const std::string& address, std::uint64_t now) const;
    void raise(const std::string& rule, Severity severity, const SecurityEvent& event,
               unsigned count, const std::string& detailVi, const std::string& detailEn);
    void forget(std::uint64_t now);

    std::map<std::string, Window> windows_;                               // source|device
    std::map<std::string, std::map<std::string, std::uint64_t>> targets_; // source -> device, time
    std::map<std::string, std::deque<Action>> actions_;                   // by source
    std::map<std::string, Chain> chains_;                                 // by attacker
    std::map<std::string, std::pair<std::string, std::uint64_t>> taken_; // device -> attacker, time
    std::map<std::string, Amount> amounts_;                              // rule|device
    std::set<std::string> allowed_;
    std::deque<Incident> incidents_;
    std::uint64_t serial_ = 0;
};
} // namespace eyehorus
