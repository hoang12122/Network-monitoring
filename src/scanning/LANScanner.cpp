#include "LANScanner.h"

#include "NetworkDevice.h"

#include <algorithm>
#include <atomic>
#include <exception>
#include <stdexcept>
#include <thread>

namespace {

constexpr std::size_t kMaxScannerConcurrency = 64;
constexpr int kDefaultTimeoutMs = 500;

void joinWorkers(std::vector<std::thread>& workers) {
    for (std::thread& thread : workers) {
        if (thread.joinable()) {
            thread.join();
        }
    }
}

} // namespace

// --- Quet dai mang /24 va danh sach IP bang nhieu luong ---

LANScanner::LANScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor),
      maxConcurrency_(maxConcurrency > 0 ? std::min(maxConcurrency, kMaxScannerConcurrency) : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : kDefaultTimeoutMs) {}

std::vector<ProbeResult> LANScanner::scanSubnet(const std::string& subnetPrefix, int startHost,
                                                int endHost) {
    if (cancelled_.load()) {
        return {};
    }

    if (!NetworkDevice::isValidIPv4(subnetPrefix + ".1") || startHost < 1 || endHost > 254 ||
        startHost > endHost) {
        throw std::invalid_argument("Invalid subnet prefix or host range.");
    }

    std::vector<std::string> ipAddresses;
    ipAddresses.reserve(static_cast<std::size_t>(endHost - startHost + 1));

    for (int host = startHost; host <= endHost; ++host) {
        ipAddresses.push_back(subnetPrefix + "." + std::to_string(host));
    }

    return scanHosts(ipAddresses);
}

std::vector<ProbeResult> LANScanner::scanHosts(const std::vector<std::string>& ipAddresses) {
    if (cancelled_.load() || ipAddresses.empty()) {
        return {};
    }

    for (const std::string& ipAddress : ipAddresses) {
        if (!NetworkDevice::isValidIPv4(ipAddress)) {
            throw std::invalid_argument("Invalid IPv4 address: " + ipAddress);
        }
    }

    std::vector<ProbeResult> results(ipAddresses.size());
    std::vector<unsigned char> completed(ipAddresses.size(), 0);
    std::atomic<std::size_t> nextIndex{0};
    std::atomic<bool> localAbort{false};

    const std::size_t workerCount = std::min(maxConcurrency_, ipAddresses.size());

    auto worker = [&]() {
        while (!cancelled_.load() && !localAbort.load()) {
            const std::size_t index = nextIndex.fetch_add(1);
            if (index >= ipAddresses.size() || cancelled_.load() || localAbort.load()) {
                break;
            }

            const std::string& ipAddress = ipAddresses[index];
            const Target target(ipAddress, 0, Protocol::Icmp, timeoutMs_);

            try {
                results[index] = monitor_.check(target);
            } catch (const std::exception& error) {
                results[index] = ProbeResult(ipAddress, 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                                             currentIsoTimestamp(), error.what());
            } catch (...) {
                results[index] = ProbeResult(ipAddress, 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                                             currentIsoTimestamp(), "Unknown monitor error");
            }

            completed[index] = 1;
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(workerCount);
    try {
        for (std::size_t i = 0; i < workerCount; ++i) {
            if (cancelled_.load() || localAbort.load()) {
                break;
            }
            workers.emplace_back(worker);
        }
    } catch (...) {
        localAbort.store(true);
        joinWorkers(workers);
        throw;
    }

    joinWorkers(workers);

    // Giu thu tu ket qua dung theo thu tu IP dau vao.
    std::vector<ProbeResult> completedResults;
    completedResults.reserve(ipAddresses.size());

    for (std::size_t i = 0; i < results.size(); ++i) {
        if (completed[i]) {
            completedResults.push_back(results[i]);
        }
    }

    return completedResults;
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
