#pragma once
#include "eye_horus/OasmClient.h" // Severity
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace eyehorus {
enum class HostState { Unknown, Up, Down };
// What another monitoring system knows about one device.
class HubHost {
public:
    std::string name, address; // address: a valid IPv4, or empty
    std::string group, vendor, location;
    HostState state = HostState::Unknown;
    std::vector<std::string> parents;                    // names, towards the monitoring server
    std::vector<std::pair<std::string, double>> metrics; // "cpu", "memory", "disk" in percent
};
class HubProblem {
public:
    std::string source; // "zabbix", ...; "eye-horus" for its own alerts
    std::string host, address, text;
    std::string textVi;           // empty: the same in Vietnamese
    std::string detail, detailVi; // what an analyst or an AI on the other side added
    std::string evidence;         // the log line or file it rests on, when the source gives it
    Severity severity = Severity::Medium;
    std::uint64_t since = 0;             // UTC seconds, 0: not known
    bool breach = false;                 // somebody may already be inside
    bool outgoing = false;               // the attack comes from this device
    bool confirmed = false;              // another system already judged it a real attack
    std::vector<std::string> techniques; // MITRE ATT&CK, such as T1110
};
class HubReading {
public:
    std::string system;
    std::vector<HubHost> hosts;
    std::vector<HubProblem> problems;
    bool complete = true; // false: the server holds more than was read
    std::string error;    // not empty: the last attempt failed
    std::uint64_t readAt = 0;
};
// One value the user gives to connect a system. The name is also an environment variable.
class HubField {
public:
    std::string name, labelVi, labelEn, example;
    bool secret = false, optional = false;
};
class HubSystem {
public:
    std::string id, title, roleVi, roleEn;
    std::vector<HubField> fields; // the first one is the address of the server
};
using HubValues = std::map<std::string, std::string>;

// Reads other monitoring systems of the user through their official APIs. Reading changes
// nothing there; only sendAisoc writes, when the user asked for it.
class HubClients {
public:
    static const std::vector<HubSystem>& systems();
    static const HubSystem* find(const std::string& id);
    static bool configured(const HubSystem& system, const HubValues& values);
    // Checks what the user typed. Throws std::invalid_argument with a readable reason.
    static void validate(const HubSystem& system, const HubValues& values);
    // Throws std::runtime_error or std::invalid_argument.
    static HubReading read(const HubSystem& system, const HubValues& values);

    // "http://192.168.1.5/zabbix" without the last slash. Plain HTTP only inside the local
    // network, because the key travels with each request. Throws std::invalid_argument.
    static std::string serverUrl(const std::string& text);
    static std::string
    hostOf(const std::string& urlOrInstance);           // "a.b:9100", "http://a/x" -> "a.b"
    static std::string escape(const std::string& text); // for a query string

    // Readers of the answers; they send nothing, so they can be tested.
    static std::vector<HubHost> zabbixHosts(const std::string& hosts, const std::string& items);
    static std::vector<HubProblem> zabbixProblems(const std::string& triggers,
                                                  const std::string& hosts);
    static HubReading prometheusTargets(const std::string& targets);
    static void prometheusProbes(HubReading& reading, const std::string& vector);
    static void prometheusMetric(HubReading& reading, const std::string& name,
                                 const std::string& vector);
    static std::vector<HubProblem> prometheusAlerts(const std::string& alerts);
    static std::vector<HubHost> checkmkHosts(const std::string& json);
    static std::vector<HubProblem> checkmkProblems(const std::string& json);
    static HubReading opManagerDevices(const std::string& json);
    static void opManagerAlarms(HubReading& reading, const std::string& json);
    // Alerts of Wazuh and Elastic Security; the same rule on one device becomes one problem.
    static std::vector<HubProblem> elasticAlerts(const std::string& json);
    // Open alerts and cases of AiSOC (https://github.com/beenuar/AiSOC), a separate program.
    // An alert on several devices becomes one problem for each. Without a device it is kept
    // with an empty host.
    static std::vector<HubProblem> aisocProblems(const std::vector<std::string>& alertPages,
                                                 const std::string& cases);
    static std::string aisocBody(const OasmReport& report);
    // Sent twice, the same report stays one alert there.
    static std::string aisocKey(const OasmReport& report);
    // Returns how many were accepted. Throws like read().
    static std::size_t sendAisoc(const HubValues& values, const std::vector<OasmReport>& reports);
    // 127.0.0.1 in the answer of another computer is that computer, not this one.
    static void relocate(HubReading& reading, const std::string& serverHost);
};
} // namespace eyehorus
