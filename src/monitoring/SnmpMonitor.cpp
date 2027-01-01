#include "SnmpMonitor.h"
#include "NetworkDevice.h"
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <utility>
namespace netops {
SnmpReading::SnmpReading(ProbeStatus status, double rtt, std::string name,
                         std::map<SnmpMetric, std::uint64_t> values)
    : status_(status), rtt_(std::isfinite(rtt) && rtt >= 0 ? rtt : -1), name_(std::move(name)),
      values_(std::move(values)) {
    if (status_ != ProbeStatus::Responding) {
        name_.clear();
        values_.clear();
        rtt_ = -1;
    }
    if (name_.size() > 255)
        name_.resize(255);
    for (char& c : name_)
        if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) > 126)
            c = '?';
    const auto cpu = values_.find(SnmpMetric::CpuPercent);
    if (cpu != values_.end() && cpu->second > 100)
        values_.erase(cpu);
}
std::optional<std::uint64_t> SnmpReading::value(SnmpMetric metric) const {
    const auto it = values_.find(metric);
    return it == values_.end() ? std::nullopt : std::optional<std::uint64_t>(it->second);
}
std::optional<double> SnmpReading::memoryPercent() const {
    const auto total = value(SnmpMetric::MemorySize), used = value(SnmpMetric::MemoryUsed);
    if (!total || !used || *total == 0 || *used > *total)
        return std::nullopt;
    return 100.0 * static_cast<double>(*used) / static_cast<double>(*total);
}
SnmpProfile::SnmpProfile(std::string address, SnmpVersion version, unsigned cpu, unsigned memory,
                         unsigned interfaceIndex)
    : address_(std::move(address)), version_(version), cpu_(cpu), memory_(memory),
      interface_(interfaceIndex) {
    if (!NetworkDevice::isValidIPv4(address_) || address_ == "0.0.0.0" ||
        address_ == "255.255.255.255" || cpu_ > 2147483647U || memory_ > 2147483647U ||
        interface_ > 2147483647U)
        throw std::invalid_argument("Invalid configured SNMP target/index");
    if (std::stoul(address_.substr(0, address_.find('.'))) >= 224U)
        throw std::invalid_argument("SNMP target must be unicast IPv4");
    if (version_ != SnmpVersion::V1 && version_ != SnmpVersion::V2c && version_ != SnmpVersion::V3)
        throw std::invalid_argument("Invalid SNMP version");
}
SnmpMonitor::SnmpMonitor(SnmpProfile profile, std::unique_ptr<SnmpBackend> backend)
    : profile_(std::move(profile)), backend_(std::move(backend)) {
    if (!backend_)
        throw std::invalid_argument("SNMP backend required");
}
SnmpReading SnmpMonitor::poll(int timeoutMs) {
    try {
        return backend_->read(profile_, std::clamp(timeoutMs, 100, 5000));
    } catch (...) {
        return SnmpReading(ProbeStatus::Error);
    }
}
ProbeResult SnmpMonitor::check(const Target& target) {
    if (target.getIpAddress() != profile_.address() || target.getPort() != 161 ||
        target.getProtocol() != Protocol::Snmp)
        return ProbeResult(target.getIpAddress(), target.getPort(), Protocol::Snmp,
                           ProbeStatus::Error, -1, currentIsoTimestamp(),
                           "Target does not match configured SNMP session");
    const auto sample = poll(target.getTimeoutMs());
    return ProbeResult(target.getIpAddress(), 161, Protocol::Snmp, sample.status(), sample.rttMs(),
                       currentIsoTimestamp(), "SNMP read-only health check");
}
} // namespace netops
