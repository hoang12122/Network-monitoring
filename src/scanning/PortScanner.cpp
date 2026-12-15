#include "PortScanner.h"

#include "NetworkDevice.h"

#include <algorithm>
#include <atomic>
#include <exception>
#include <stdexcept>
#include <thread>

namespace {

constexpr std::size_t kMaxScannerConcurrency = 64;
constexpr int kDefaultTimeoutMs = 1000;

void joinWorkers(std::vector<std::thread>& workers) {
    for (std::thread& thread : workers) {
        if (thread.joinable()) {
            thread.join();
        }
    }
}

} // namespace

// --- Quet danh sach cong TCP song song cho mot dia chi IP ---

PortScanner::PortScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor),
      maxConcurrency_(maxConcurrency > 0 ? std::min(maxConcurrency, kMaxScannerConcurrency) : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : kDefaultTimeoutMs) {}

std::vector<ProbeResult> PortScanner::scanPorts(const std::string& ipAddress,
                                                const std::vector<std::uint16_t>& ports) {
    if (cancelled_.load()) {
        return {};
    }

    if (!NetworkDevice::isValidIPv4(ipAddress)) {
        throw std::invalid_argument("Invalid IPv4 address: " + ipAddress);
    }

    if (ports.empty()) {
        return {};
    }

    for (const std::uint16_t port : ports) {
        if (port == 0) {
            throw std::invalid_argument("TCP port must be in range 1-65535.");
        }
    }

    std::vector<ProbeResult> results(ports.size());
    std::vector<unsigned char> completed(ports.size(), 0);
    std::atomic<std::size_t> nextIndex{0};
    std::atomic<bool> localAbort{false};

    const std::size_t workerCount = std::min(maxConcurrency_, ports.size());

    auto worker = [&]() {
        while (!cancelled_.load() && !localAbort.load()) {
            const std::size_t index = nextIndex.fetch_add(1);
            if (index >= ports.size() || cancelled_.load() || localAbort.load()) {
                break;
            }

            const std::uint16_t port = ports[index];
            const Target target(ipAddress, port, Protocol::Tcp, timeoutMs_);

            try {
                results[index] = monitor_.check(target);
            } catch (const std::exception& error) {
                results[index] = ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error,
                                             -1.0, currentIsoTimestamp(), error.what());
            } catch (...) {
                results[index] = ProbeResult(ipAddress, port, Protocol::Tcp, ProbeStatus::Error,
                                             -1.0, currentIsoTimestamp(), "Unknown monitor error");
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

    // Giu thu tu ket qua dung theo danh sach cong dau vao.
    std::vector<ProbeResult> completedResults;
    completedResults.reserve(ports.size());

    for (std::size_t i = 0; i < results.size(); ++i) {
        if (completed[i]) {
            completedResults.push_back(results[i]);
        }
    }

    return completedResults;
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
