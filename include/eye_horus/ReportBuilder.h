#pragma once
#include "AppController.h"
#include "eye_horus/CaptureJob.h"
#include "eye_horus/MonitorHub.h"
#include "eye_horus/Report.h"
#include "eye_horus/TrafficRecorder.h"
#include <string>
#include <utility>
#include <vector>

namespace eyehorus {
// One feature that has a report of its own.
class ReportModule {
public:
    std::string id;
    ReportText title;
};
class ReportOrder {
public:
    std::string module = "all"; // or an id of modules(), "incident" or "case"
    std::string target;         // incident: an IPv4 address, case: EH-0001
    std::string organisation, person;
    unsigned days = 7; // for charts and past alerts
};
// Collects what Eye Horus knows about one feature, or about all of them, into a report.
// It reads only: nothing is scanned.
class ReportBuilder {
public:
    static constexpr unsigned kDays = 30;
    // weaknesses: read from OASM; the local scans are added here.
    ReportBuilder(AppController& controller, MonitorHub& hub, const TrafficRecorder& traffic,
                  OasmResult weaknesses = {});
    // The newest capture of the interface. Without one the newest saved file is read.
    void setCapture(CaptureJob::Result captured) {
        captured_ = std::move(captured);
    }

    static const std::vector<ReportModule>& modules(); // in reading order
    // Throws std::invalid_argument for an unknown module, target or number of days.
    Report build(const ReportOrder& order);

private:
    ReportSection section(const std::string& module);
    ReportSection devices() const;
    ReportSection alerts() const;
    ReportSection traffic() const;
    ReportSection capture(); // ReportRecords.cpp
    ReportSection audit() const;
    ReportSection wifi() const;
    ReportSection map() const;
    ReportSection linked() const;
    ReportSection siem() const;
    ReportSection cases() const;
    ReportSection weaknesses() const;
    ReportSection zeroTrust();
    ReportSection ransom() const;
    ReportSection incident(const std::string& address) const;
    ReportSection oneCase(const std::string& id) const;
    void summarise(Report& report) const;
    std::vector<ReportTable> appendix(const std::string& module) const;
    std::string nameOf(const std::string& address) const; // "web (192.168.1.5)"
    ReportText period() const;

    AppController& controller_;
    MonitorHub& hub_;
    const TrafficRecorder& traffic_;
    OasmResult weaknesses_;
    CaptureJob::Result captured_;
    AppSnapshot snapshot_;
    AssetGraph graph_;
    std::uint64_t now_ = 0;
    unsigned days_ = 7;
    int score_ = -1; // Zero Trust
};
} // namespace eyehorus
