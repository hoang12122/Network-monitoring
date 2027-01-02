#pragma once
#include "NetworkMonitor.h"
#include "SnmpRow.h"
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace netops {
enum class SnmpVersion { V1, V2c, V3 };
enum class SnmpMetric {
    UptimeTicks,
    CpuPercent,
    MemoryUnits,
    MemorySize,
    MemoryUsed,
    InOctets,
    OutOctets
};
class SnmpReading {
private:
    ProbeStatus status_;
    double rtt_;
    std::string name_;
    std::map<SnmpMetric, std::uint64_t> values_;

public:
    SnmpReading(ProbeStatus status, double rtt = -1, std::string name = {},
                std::map<SnmpMetric, std::uint64_t> values = {});
    ProbeStatus status() const {
        return status_;
    }
    double rttMs() const {
        return rtt_;
    }
    const std::string& systemName() const {
        return name_;
    }
    std::optional<std::uint64_t> value(SnmpMetric metric) const;
    std::optional<double> memoryPercent() const;
};
// An explicitly configured read-only target. No default community or discovery of credentials.
class SnmpProfile {
private:
    std::string address_;
    SnmpVersion version_;
    unsigned cpu_, memory_, interface_;

public:
    SnmpProfile(std::string address, SnmpVersion version, unsigned cpu = 0, unsigned memory = 0,
                unsigned interfaceIndex = 0);
    const std::string& address() const {
        return address_;
    }
    SnmpVersion version() const {
        return version_;
    }
    unsigned cpuIndex() const {
        return cpu_;
    }
    unsigned memoryIndex() const {
        return memory_;
    }
    unsigned interfaceIndex() const {
        return interface_;
    }
};
class SnmpBackend {
public:
    virtual ~SnmpBackend() = default;
    virtual SnmpReading read(const SnmpProfile& profile, int timeoutMs) = 0;
};
class SnmpMonitor final : public NetworkMonitor {
private:
    SnmpProfile profile_;
    std::unique_ptr<SnmpBackend> backend_;

public:
    SnmpMonitor(SnmpProfile profile, std::unique_ptr<SnmpBackend> backend);
    SnmpReading poll(int timeoutMs = 1000);
    const SnmpProfile& profile() const {
        return profile_;
    }
    ProbeResult check(const Target& target) override;
    std::string name() const override {
        return "SnmpMonitor";
    }
};
// Uses locally supplied NETMON_SNMP_* environment variables only in an explicit
// management session. Does not acquire credentials from captured traffic.
std::unique_ptr<SnmpBackend> makeNativeSnmpBackend();
bool nativeSnmpSupported();
// A value the user typed in, used when the NETMON_SNMP_* variable of this name is not set.
void setSnmpSecret(const std::string& name, const std::string& value);
// Read-only, bounded walk of one table. Throws with a reason on failure.
std::vector<SnmpRow> snmpWalk(const SnmpProfile& profile, const std::string& root,
                              int timeoutMs = 2000);
} // namespace netops
