#pragma once
#include "eye_horus/HubClients.h"
#include "eye_horus/Json.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/SecurityEvents.h"
#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// Small SIEM: receives security logs of this computer and of the local network, and finds
// attacks in them. Off until the user turns it on.
class SiemCenter {
public:
    static constexpr std::uint16_t kPort = 5514; // above 1024, so no administrator is needed
    static constexpr std::size_t kEvents = 3000; // the oldest are forgotten first

    explicit SiemCenter(const std::string& dataDir);
    ~SiemCenter();
    SiemCenter(const SiemCenter&) = delete;
    SiemCenter& operator=(const SiemCenter&) = delete;

    // Throws when the port is in use. Port 0 takes any free port.
    void start(std::uint16_t port = kPort);
    void stop();
    bool running() const {
        return running_;
    }
    std::uint16_t port() const {
        return port_;
    }
    // One log line from that address. False when it says nothing about security.
    bool take(const std::string& line, const std::string& sender, std::uint64_t now);
    // Quiet for some hours after that, unless the attack grows.
    bool close(const std::string& incident, std::uint64_t now = 0);
    // The user says it is normal here. Throws std::invalid_argument for a break-in.
    bool normal(const std::string& incident, std::uint64_t now = 0);

    // Learns what is normal in this network for some days. Alerts go on meanwhile.
    void learn(unsigned days, std::uint64_t now = 0);
    void stopLearning(bool keep, std::uint64_t now = 0); // keep: use what was learned so far
    bool acceptRepeated(const std::string& name, std::uint64_t now = 0);
    bool forget(const std::string& name);
    // Own limits by rule (0 follows the baseline), "confidence" and "quiet" (hours).
    // All or nothing. Throws std::invalid_argument.
    void tune(const std::map<std::string, std::string>& values);
    void except(const Exception& exception);
    bool removeException(const std::string& rule, const std::string& source,
                         const std::string& address);
    // That device may use AI services ("ai") or send much data ("egress"). Throws
    // std::invalid_argument.
    void allow(const std::string& rule, const std::string& address, bool on);
    void save();

    std::vector<Incident> open(std::uint64_t now) const;
    // The open ones that are sure enough to bother somebody.
    std::vector<Incident> alarms(std::uint64_t now) const;
    // These as alerts of the devices they are about, for the asset graph.
    std::vector<HubProblem> problems(std::uint64_t now) const;
    void write(Json& json) const;
    // What was learned, and what the user decided.
    void writeBaseline(Json& json) const;
    Baseline baseline() const;

    // "192.168.1.20" or "192.168.1.20:514"; only inside the local network, since plain
    // syslog can be read on the way. Throws std::invalid_argument.
    static void checkTarget(const std::string& target);
    static std::string syslog(const std::string& host, Severity severity, const std::string& text,
                              std::uint64_t now);
    static bool send(const std::string& target, const std::string& message);

private:
    void load();
    void receive();
    void followJournal();

    const std::string path_, baselinePath_;
    mutable std::mutex mutex_, saveMutex_;
    std::deque<SecurityEvent> events_;
    Correlator correlator_;
    unsigned surest_ = Correlator::kSure; // alerts below it are listed apart
    bool changed_ = false;
    std::map<std::string, std::uint64_t> feeds_; // kind of log -> last line
    std::uint64_t received_ = 0, dropped_ = 0;   // messages since the start
    std::intptr_t socket_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    bool journal_ = false;
    std::thread thread_;
    ChildProcess journalReader_;
};
} // namespace eyehorus
