#include "PingMonitor.h"

#include "Types.h"

PingMonitor::PingMonitor(int defaultTimeoutMs)
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : 1000) {}

ProbeResult PingMonitor::check(const Target& target) {
    // TODO(TV3): Implement cross-platform ICMP ping (IcmpSendEcho on Windows, ping on POSIX).
    return ProbeResult(target.getIpAddress(), 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                       currentIsoTimestamp(), "Not implemented yet");
}

std::string PingMonitor::name() const {
    return "PingMonitor";
}

int PingMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}

std::string PingMonitor::detectLocalSubnetPrefix() {
    // TODO(TV3): Detect active LAN /24 prefix (e.g., "192.168.1") from local network adapters.
    return "192.168.1";
}
