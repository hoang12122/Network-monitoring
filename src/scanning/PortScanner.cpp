#include "PortScanner.h"

#include <algorithm>
#include <exception>
#include <thread>

PortScanner::PortScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor), maxConcurrency_(maxConcurrency > 0 ? maxConcurrency : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : 1000) {}

std::vector<ProbeResult> PortScanner::scanPorts(const std::string& ipAddress,
                                                const std::vector<std::uint16_t>& ports) {

    if (ipAddress.empty() || ports.empty() || cancelled_.load()) {
        return {};
    }

    // Luu ket qua theo vi tri cua port trong danh sach dau vao.
    std::vector<ProbeResult> results(ports.size());

    // Danh dau cac port da kiem tra xong.
    std::vector<unsigned char> completed(ports.size(), 0);

    // Cac thread se lay port tiep theo thong qua bien atomic.
    std::atomic<std::size_t> nextIndex{0};

    // Khong tao nhieu thread hon so port can kiem tra.
    const std::size_t workerCount = std::min(maxConcurrency_, ports.size());

    auto worker = [&]() {
        while (!cancelled_.load()) {
            const std::size_t index = nextIndex.fetch_add(1);

            if (index >= ports.size()) {
                break;
            }

            // Kiem tra yeu cau huy truoc khi gui probe.
            if (cancelled_.load()) {
                break;
            }

            const std::uint16_t port = ports[index];

            // Port scan su dung giao thuc TCP.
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

    // Tao cac thread kiem tra port.
    std::vector<std::thread> workers;
    workers.reserve(workerCount);

    for (std::size_t i = 0; i < workerCount; ++i) {
        if (cancelled_.load()) {
            break;
        }

        workers.emplace_back(worker);
    }

    // Cho tat ca thread ket thuc.
    for (std::thread& thread : workers) {
        thread.join();
    }

    // Chi tra ve ket qua cua cac port da kiem tra xong.
    // Thu tu ket qua giong thu tu ports dau vao.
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
