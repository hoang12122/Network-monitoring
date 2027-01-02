#pragma once
#include "AppController.h"
#include "eye_horus/AssetGraph.h"
#include "eye_horus/HttpServer.h"
#include "eye_horus/Json.h"
#include <condition_variable>
#include <mutex>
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

    AppController& controller_;
    mutable std::mutex mutex_;
    HubValues stored_;
    std::vector<HubReading> readings_;
    std::mutex refreshMutex_, metricsMutex_;
    std::condition_variable wake_;
    std::thread thread_;
    bool stopping_ = false;
    HttpServer metricsServer_;
    std::string metricsProblem_;
};
} // namespace eyehorus
