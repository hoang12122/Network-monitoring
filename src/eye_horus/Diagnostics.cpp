#include "eye_horus/Diagnostics.h"
#include <cmath>

namespace eyehorus {
namespace {
bool valid(const std::optional<double>& v, double max) {
    return !v || (std::isfinite(*v) && *v >= 0 && *v <= max);
}
bool above(const std::optional<double>& value, double threshold) {
    return value && *value >= threshold;
}
} // namespace
bool validThresholds(const RuleThresholds& t) {
    return std::isfinite(t.lossPercent) && t.lossPercent > 0 && t.lossPercent <= 100 &&
           std::isfinite(t.latencyMs) && t.latencyMs > 0 && t.latencyMs <= 3600000 &&
           std::isfinite(t.utilizationPercent) && t.utilizationPercent > 0 &&
           t.utilizationPercent <= 100 && std::isfinite(t.cpuPercent) && t.cpuPercent > 0 &&
           t.cpuPercent <= 100;
}
DiagnosticResult diagnose(const Observation& o, const RuleThresholds& t) {
    DiagnosticResult r;
    if (!validThresholds(t)) {
        r.valid = false;
        r.findings.push_back({"INVALID_RULE", "Rule thresholds outside supported range",
                              "Review configured thresholds"});
        return r;
    }
    if (!valid(o.lossPercent, 100) || !valid(o.latencyMs, 3600000) ||
        !valid(o.utilizationPercent, 100) || !valid(o.cpuPercent, 100)) {
        r.valid = false;
        r.findings.push_back({"INVALID_SAMPLE", "Observation outside supported range",
                              "Check the source of the measurement"});
        return r;
    }
    if (o.maintenance) {
        r.findings.push_back(
            {"MAINTENANCE", "Maintenance flag enabled", "Confirm end of approved maintenance"});
        return r;
    }
    if (o.monitoringError) {
        r.findings.push_back({"MONITOR_ERROR", "Local monitoring error reported",
                              "Check monitoring process and permissions"});
        return r;
    }
    r.sufficient = o.lossPercent.has_value() && o.latencyMs.has_value();
    const bool loss = above(o.lossPercent, t.lossPercent),
               latency = above(o.latencyMs, t.latencyMs);
    if ((loss || latency) && above(o.utilizationPercent, t.utilizationPercent)) {
        r.findings.push_back({"POSSIBLE_CONGESTION",
                              "Elevated delay or loss with high interface utilization",
                              "Compare queue drops and utilization in the same interval"});
    } else if (loss || latency) {
        r.findings.push_back({"PATH_DEGRADED", "Elevated delay or loss observed",
                              "Compare authorized interface counters and baseline"});
    }
    if (above(o.cpuPercent, t.cpuPercent)) {
        r.findings.push_back({"HIGH_CPU", "Reported CPU meets configured threshold",
                              "Verify device CPU trend and workload"});
    }
    if (o.serviceAvailable && !*o.serviceAvailable) {
        r.findings.push_back({"SERVICE_UNAVAILABLE", "Configured service check unsuccessful",
                              "Verify service status; not proof of host power loss"});
    }
    if (!r.sufficient) {
        r.findings.push_back({"INSUFFICIENT_PATH_DATA", "Missing delay or loss observation",
                              "Collect fresh measurements before classifying the path"});
    }
    return r;
}
bool Incident::acknowledge() noexcept {
    if (state_ != IncidentState::Detected)
        return false;
    state_ = IncidentState::Acknowledged;
    return true;
}
bool Incident::investigate() noexcept {
    if (state_ != IncidentState::Acknowledged)
        return false;
    state_ = IncidentState::Investigating;
    return true;
}
bool Incident::resolve(bool confirmed) noexcept {
    if (!confirmed || state_ != IncidentState::Investigating)
        return false;
    state_ = IncidentState::Resolved;
    return true;
}
} // namespace eyehorus
