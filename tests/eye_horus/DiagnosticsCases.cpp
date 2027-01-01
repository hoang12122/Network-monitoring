#include "eye_horus/Diagnostics.h"
#include <algorithm>
#include <iostream>
#include <limits>
#include <stdexcept>
using namespace eyehorus;
void require(bool value, const char* message) {
    if (!value)
        throw std::runtime_error(message);
}
bool has(const DiagnosticResult& r, const char* code) {
    return std::any_of(r.findings.begin(), r.findings.end(),
                       [code](const auto& f) { return f.code == code; });
}
int main(int argc, char** argv) {
    try {
        const std::string test = argc == 2 ? argv[1] : "";
        Observation o;
        if (test == "unknown") {
            const auto r = diagnose(o);
            require(r.valid && !r.sufficient && has(r, "INSUFFICIENT_PATH_DATA"), "unknown");
        } else if (test == "invalid") {
            o.cpuPercent = std::numeric_limits<double>::quiet_NaN();
            require(!diagnose(o).valid, "NaN");
            o.cpuPercent = 101;
            require(!diagnose(o).valid, "CPU bound");
            o.cpuPercent = 10;
            o.lossPercent = -1;
            require(!diagnose(o).valid, "negative loss");
        } else if (test == "congestion") {
            o.lossPercent = 10;
            o.latencyMs = 160;
            o.utilizationPercent = 90;
            require(has(diagnose(o), "POSSIBLE_CONGESTION"), "correlation");
            o.utilizationPercent.reset();
            require(!has(diagnose(o), "POSSIBLE_CONGESTION") && has(diagnose(o), "PATH_DEGRADED"),
                    "missing link data");
        } else if (test == "healthy") {
            o.lossPercent = 0;
            o.latencyMs = 10;
            o.cpuPercent = 5;
            require(diagnose(o).sufficient && diagnose(o).findings.empty(), "normal observations");
        } else if (test == "maintenance") {
            o.maintenance = true;
            o.lossPercent = 100;
            require(diagnose(o).findings.size() == 1 && has(diagnose(o), "MAINTENANCE"),
                    "maintenance suppression");
            o.maintenance = false;
            o.monitoringError = true;
            require(has(diagnose(o), "MONITOR_ERROR") && !has(diagnose(o), "PATH_DEGRADED"),
                    "local error");
        } else if (test == "service") {
            o.serviceAvailable = false;
            o.cpuPercent = 90;
            const auto r = diagnose(o);
            require(has(r, "SERVICE_UNAVAILABLE") && has(r, "HIGH_CPU"), "separate signals");
        } else if (test == "incident") {
            Incident i;
            require(!i.resolve(true) && !i.investigate() && i.acknowledge() && !i.acknowledge() &&
                        i.investigate() && !i.resolve(false) && i.resolve(true) &&
                        i.state() == IncidentState::Resolved && !i.investigate(),
                    "lifecycle and evidence gate");
        } else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
