#include "PortScanner.h"

PortScanner::PortScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor), maxConcurrency_(maxConcurrency > 0 ? maxConcurrency : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : 1000) {}

std::vector<ProbeResult> PortScanner::scanPorts(const std::string& ipAddress,
                                                const std::vector<std::uint16_t>& ports) {
    // TODO(TV4): Probe each TCP port concurrently up to maxConcurrency_ while honoring cancel().
    static_cast<void>(ipAddress);
    static_cast<void>(ports);
    static_cast<void>(monitor_);
    static_cast<void>(maxConcurrency_);
    static_cast<void>(timeoutMs_);
    return {};
}

void PortScanner::cancel() {
    cancelled_.store(true);
}

void PortScanner::resetCancel() {
    cancelled_.store(false);
}

bool PortScanner::isCancelled() const {
    return cancelled_.load();
}
