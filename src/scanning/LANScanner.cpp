#include "LANScanner.h"

LANScanner::LANScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor), maxConcurrency_(maxConcurrency > 0 ? maxConcurrency : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : 500) {}

std::vector<ProbeResult> LANScanner::scanSubnet(const std::string& subnetPrefix, int startHost,
                                                int endHost) {
    // TODO(TV4): Build IPv4 host list for subnetPrefix.[startHost..endHost] and call scanHosts().
    static_cast<void>(subnetPrefix);
    static_cast<void>(startHost);
    static_cast<void>(endHost);
    return {};
}

std::vector<ProbeResult> LANScanner::scanHosts(const std::vector<std::string>& ipAddresses) {
    // TODO(TV4): Probe ipAddresses concurrently up to maxConcurrency_ while honoring cancel().
    static_cast<void>(ipAddresses);
    static_cast<void>(monitor_);
    static_cast<void>(maxConcurrency_);
    static_cast<void>(timeoutMs_);
    return {};
}

void LANScanner::cancel() {
    cancelled_.store(true);
}

void LANScanner::resetCancel() {
    cancelled_.store(false);
}

bool LANScanner::isCancelled() const {
    return cancelled_.load();
}
