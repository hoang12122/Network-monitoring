#pragma once
#include "AppController.h"
#include "MonitoringEngine.h"
#include "eye_horus/CaptureJob.h"
#include "eye_horus/HttpServer.h"
#include "eye_horus/Investigation.h"
#include "eye_horus/Json.h"
#include "eye_horus/MonitorHub.h"
#include "eye_horus/OasmClient.h"
#include "eye_horus/OnlineShare.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/RemoteHelp.h"
#include "eye_horus/ToolAdvisor.h"
#include "eye_horus/TrafficRecorder.h"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>

namespace eyehorus {
// A file of the browser interface, built into the program from web/.
class WebAsset {
public:
    const char* path;
    const char* type;
    const unsigned char* bytes;
    std::size_t size;
};
const WebAsset* findWebAsset(const std::string& path);

// Graphical interface: answers the requests of the browser page with what AppController,
// the traffic recorder and the diagnostic classes report.
//
// Only requests that carry the secret key of this run are answered. That keeps out other
// users of the computer and, with the Host and header checks, web pages of other sites.
class WebConsole {
public:
    WebConsole(AppController& controller, TrafficRecorder& traffic, std::string key);
    ~WebConsole();
    WebConsole(const WebConsole&) = delete;
    WebConsole& operator=(const WebConsole&) = delete;

    void setPort(std::uint16_t port) {
        port_ = port;
    }
    HttpResponse handle(const HttpRequest& request);
    // The part of it that invited people see online: reading only, without private paths,
    // notes and hardware addresses.
    HttpResponse guestView(const HttpRequest& request) const;
    OnlineShare& share() {
        return share_;
    }
    MonitorHub& hub() {
        return hub_;
    }
    // Opens the page once, within a minute. The key itself would stay readable for other
    // users of the computer in the process list for as long as a window is open.
    std::string makeTicket();
    // Whether a page ever asked for something, and whether one did lately. A page in the
    // background of a window we do not follow may ask only once a minute.
    bool opened() const {
        return asked_ != 0;
    }
    bool watched(bool followed) const;
    void setMonitoring(bool on, unsigned seconds);
    // Saves the CSV files when something changed and a minute has passed.
    void saveWhenDue();
    void save();
    bool quitRequested() const {
        return quit_;
    }
    static std::string makeKey();

private:
    using Action = std::function<void(const HttpRequest&, Json&)>;
    using Clock = std::chrono::steady_clock;

    bool authorised(const HttpRequest& request) const;
    bool takeTicket(const std::string& ticket);
    HttpResponse page(const HttpRequest& request);
    HttpResponse download(const HttpRequest& request);
    void registerReads();
    void registerActions();
    void registerEvidence(); // WebEvidence.cpp
    void registerRansom();   // WebRansom.cpp
    void registerReport();   // WebReport.cpp
    HttpResponse report(const HttpRequest& request);

    void writeState(const HttpRequest& request, Json& json) const;
    void writeTraffic(const HttpRequest& request, Json& json) const;
    void writeNetwork(const HttpRequest& request, Json& json) const;
    void writeWifi(const HttpRequest& request, Json& json) const;
    void writeTopology(const HttpRequest& request, Json& json) const;
    void writeAdvisor(const HttpRequest& request, Json& json) const;
    void writeAsm(const HttpRequest& request, Json& json) const;
    void scanAsm(const HttpRequest& request, Json& json) const;
    void writeScope(const HttpRequest& request, Json& json) const;
    void writeAudit(const HttpRequest& request, Json& json) const;
    // Puts what was done on record, for actions that send nothing to the target.
    void record(const std::string& action, const std::string& target,
                const std::string& detail = "") const;
    void writeCaptures(const HttpRequest& request, Json& json) const;
    void saveDevice(const HttpRequest& request, Json& json);
    void startCapture(const HttpRequest& request, Json& json);
    void runTool(const HttpRequest& request, Json& json) const;
    AdvisorContext observed() const;
    AdvisorContext evidence() const; // also the security alerts of every other source
    OasmResult weaknesses() const;   // read from OASM
    void readOasm(Json& json);
    void previewReports(const HttpRequest& request, Json& json);
    void sendReports(Json& json);
    void previewAisoc(const HttpRequest& request, Json& json);
    void sendAisoc(Json& json);
    static void writeCase(Json& json, const ToolAdvisor& advisor, const InvestigationCase& item);

    AppController& controller_;
    TrafficRecorder& traffic_;
    CaptureJob capture_;
    nethealth::MonitoringScheduler scheduler_;
    std::mutex schedulerMutex_;
    std::map<std::string, Action> reads_, actions_;
    const std::string key_;
    std::uint16_t port_ = 0;
    std::atomic<std::uint64_t> revision_{1};
    std::atomic<unsigned> interval_{15};
    std::atomic<bool> changed_{false}, quit_{false}, second_{false};
    Clock::time_point saved_ = Clock::now();
    std::atomic<Clock::rep> asked_{0};
    std::mutex evidenceMutex_, reportMutex_;
    mutable std::mutex oasmMutex_;
    OasmResult oasm_; // from the last time the user asked for them
    // As shown to the user; only these can be sent.
    std::vector<OasmReport> reports_, aisocReports_;
    std::mutex ticketMutex_;
    std::map<std::string, Clock::time_point> tickets_;
    OnlineShare share_; // its server asks the members above
    MonitorHub hub_;
    RansomHunt ransom_;
    RemoteHelp remote_;
};
} // namespace eyehorus
