#pragma once
#include "AppController.h"
#include "eye_horus/AssetGraph.h"
#include "eye_horus/HttpServer.h"
#include "eye_horus/Json.h"
#include "eye_horus/SiemCenter.h"
#include "eye_horus/SnmpWatch.h"
#include "eye_horus/SocDesk.h"
#include "eye_horus/ToolAdvisor.h"
#include "eye_horus/Workflow.h"
#include <condition_variable>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// Connects Eye Horus with the other monitoring systems of the user: keeps how to reach them,
// reads them every minute while it runs, and joins what they say with what Eye Horus knows.
class MonitorHub {
public:
    static constexpr std::uint16_t kMetricsPort = 9477;

    explicit MonitorHub(AppController& controller);
    ~MonitorHub();
    MonitorHub(const MonitorHub&) = delete;
    MonitorHub& operator=(const MonitorHub&) = delete;

    // Background reading, and the metrics page when the user turned it on.
    void start();
    void stop();
    void refresh(); // reads every connected system now

    // Empty values keep what is stored, so a page never needs to show a secret again.
    void connect(const std::string& system, const HubValues& values);
    void disconnect(const std::string& system);
    void setMetrics(bool on);
    // Receives logs and finds attacks; forward: a syslog server for the alerts, or empty.
    void setSiem(bool on, const std::string& forward);
    SiemCenter& siem() {
        return siem_;
    }
    void writeSiem(Json& json) const;
    // Passwords for SNMP; empty values keep what is stored, forget removes all.
    void setSnmpAccount(const HubValues& given, bool forget);
    // Attacks found in the security log, as reports for another system.
    std::vector<OasmReport> attackReports(bool vi) const;
    // Sends reports the user has seen to AiSOC. Returns how many were accepted.
    std::size_t sendAisoc(const std::vector<OasmReport>& reports) const;
    SocDesk& desk() {
        return desk_;
    }
    // Takes in what every source says now, and writes the cases with their next states.
    void writeCases(Json& json, const OasmResult& more);
    // The five functions of Eye Horus, what is on in each, and what to do next.
    void writeFlow(Json& json, const OasmResult& more);
    Workflow flow(const AssetGraph& joined) const;
    // Open security alerts of every source, for the investigation steps.
    std::vector<SecuritySign> signs(const OasmResult& more) const;
    SnmpWatch& snmp() {
        return snmp_;
    }
    // Asks the known devices for their cables in the background.
    void discover(netops::SnmpVersion version);
    void writeSnmp(Json& json) const;
    void setNote(const std::string& asset, const AssetNote& note);

    AssetGraph graph(const OasmResult& more = {}) const;
    std::vector<HubReading> readings() const;
    void write(Json& json, const OasmResult& more = {}) const;
    static void writeAsset(Json& json, const LinkedAsset& asset);
    // Text format of Prometheus, which Zabbix and Checkmk can read as well.
    std::string metrics() const;
    HttpResponse metricsPage(const HttpRequest& request) const;

private:
    HubValues values() const; // environment first, then integrations.conf
    void store() const;
    void work();
    void forwardAlerts();

    AppController& controller_;
    mutable std::mutex mutex_;
    HubValues stored_;
    std::vector<HubReading> readings_;
    std::mutex refreshMutex_, metricsMutex_;
    std::condition_variable wake_;
    std::thread thread_;
    bool stopping_ = false;
    HttpServer metricsServer_;
    std::string metricsProblem_, siemProblem_;
    SiemCenter siem_;
    std::set<std::string> forwarded_;
    SocDesk desk_;
    SnmpWatch snmp_;
    MapDiscovery discovery_;
};
} // namespace eyehorus
