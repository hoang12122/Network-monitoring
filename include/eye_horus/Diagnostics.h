#pragma once
#include <optional>
#include <string>
#include <vector>

namespace eyehorus {
// All observations refer to one configured device and one fresh time window.
// Unknown values stay absent; hypotheses must never be treated as proven causes.
struct Observation {
    bool maintenance = false;
    bool monitoringError = false;
    std::optional<double> lossPercent, latencyMs, utilizationPercent, cpuPercent;
    std::optional<bool> serviceAvailable;
};
struct Finding {
    std::string code;
    std::string evidence;
    std::string nextCheck;
};
struct DiagnosticResult {
    bool valid = true;
    bool sufficient = false;
    std::vector<Finding> findings;
};
struct RuleThresholds {
    double lossPercent=5, latencyMs=150, utilizationPercent=85, cpuPercent=90;
};
bool validThresholds(const RuleThresholds& rules);
DiagnosticResult diagnose(const Observation& observation, const RuleThresholds& rules = {});

enum class IncidentState { Detected, Acknowledged, Investigating, Resolved };
class Incident {
public:
    IncidentState state() const noexcept { return state_; }
    bool acknowledge() noexcept;
    bool investigate() noexcept;
    bool resolve(bool recoveryConfirmed) noexcept;
private:
    IncidentState state_ = IncidentState::Detected;
};
}
