#include "TcpPortMonitor.h"

#include "Types.h"

TcpPortMonitor::TcpPortMonitor(int defaultTimeoutMs)
    : defaultTimeoutMs_(defaultTimeoutMs > 0 ? defaultTimeoutMs : 1000) {}

ProbeResult TcpPortMonitor::check(const Target& target) {
    // TODO(TV3): Implement non-blocking TCP connect probe with select/poll timeout and RTT timing.
    return ProbeResult(target.getIpAddress(), target.getPort(), Protocol::Tcp, ProbeStatus::Error,
                       -1.0, currentIsoTimestamp(), "Not implemented yet");
}

std::string TcpPortMonitor::name() const {
    return "TcpPortMonitor";
}

int TcpPortMonitor::getDefaultTimeoutMs() const {
    return defaultTimeoutMs_;
}
