#include "LANScanner.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <exception>
#include <thread>

// Kiem tra subnetPrefix co dung dang A.B.C hay khong.
namespace {
bool isValidSubnetPrefix(const std::string& prefix) {
    int octetCount = 0;
    std::size_t start = 0;

    while (start <= prefix.size()) {
        std::size_t end = prefix.find('.', start);

        if (end == std::string::npos) {
            end = prefix.size();
        }

        // Moi octet phai co it nhat mot ky tu.
        if (end == start) {
            return false;
        }

        int value = 0;

        for (std::size_t i = start; i < end; ++i) {
            unsigned char ch = static_cast<unsigned char>(prefix[i]);

            if (!std::isdigit(ch)) {
                return false;
            }

            value = value * 10 + (ch - '0');

            if (value > 255) {
                return false;
            }
        }

        ++octetCount;

        if (octetCount > 3) {
            return false;
        }

        if (end == prefix.size()) {
            break;
        }

        start = end + 1;
    }

    return octetCount == 3;
}
} // namespace

LANScanner::LANScanner(NetworkMonitor& monitor, std::size_t maxConcurrency, int timeoutMs)
    : monitor_(monitor), maxConcurrency_(maxConcurrency > 0 ? maxConcurrency : 1),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : 500) {}

std::vector<ProbeResult> LANScanner::scanSubnet(const std::string& subnetPrefix, int startHost,
                                                int endHost) {
    std::vector<std::string> ipAddresses;

    // Kiem tra subnet va pham vi host.
    if (!isValidSubnetPrefix(subnetPrefix) || startHost < 1 || endHost > 254 ||
        startHost > endHost) {
        return {};
    }

    // Tao danh sach IP, vi du: 192.168.1.1 -> 192.168.1.254.
    for (int host = startHost; host <= endHost; ++host) {
        ipAddresses.push_back(subnetPrefix + "." + std::to_string(host));
    }

    // Chuyen danh sach IP sang ham quet dong thoi.
    return scanHosts(ipAddresses);
}

std::vector<ProbeResult> LANScanner::scanHosts(const std::vector<std::string>& ipAddresses) {
    if (ipAddresses.empty() || cancelled_.load()) {
        return {};
    }

    // Luu ket qua theo dung vi tri IP ban dau.
    std::vector<ProbeResult> results(ipAddresses.size());

    // Danh dau IP nao da duoc quet xong.
    std::vector<unsigned char> completed(ipAddresses.size(), 0);

    // Cac thread se lay chi so IP tiep theo mot cach an toan.
    std::atomic<std::size_t> nextIndex{0};

    // Khong tao nhieu thread hon so IP can quet.
    const std::size_t workerCount = std::min(maxConcurrency_, ipAddresses.size());

    auto worker = [&]() {
        while (!cancelled_.load()) {
            const std::size_t index = nextIndex.fetch_add(1);

            if (index >= ipAddresses.size()) {
                break;
            }

            // Kiem tra lai yeu cau huy truoc khi gui probe.
            if (cancelled_.load()) {
                break;
            }

            const std::string& ipAddress = ipAddresses[index];

            // LAN scan su dung ICMP, port = 0.
            const Target target(ipAddress, 0, Protocol::Icmp, timeoutMs_);

            try {
                results[index] = monitor_.check(target);
            } catch (const std::exception& error) {
                // Chuyen loi thanh ProbeResult thay vi lam dung chuong trinh.
                results[index] = ProbeResult(ipAddress, 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                                             currentIsoTimestamp(), error.what());
            } catch (...) {
                results[index] = ProbeResult(ipAddress, 0, Protocol::Icmp, ProbeStatus::Error, -1.0,
                                             currentIsoTimestamp(), "Unknown monitor error");
            }

            completed[index] = 1;
        }
    };

    // Tao cac thread quet IP.
    std::vector<std::thread> workers;
    workers.reserve(workerCount);

    for (std::size_t i = 0; i < workerCount; ++i) {
        if (cancelled_.load()) {
            break;
        }

        workers.emplace_back(worker);
    }

    // Cho tat ca thread ket thuc truoc khi doc ket qua.
    for (std::thread& thread : workers) {
        thread.join();
    }

    // Chi tra ve cac ket qua da quet xong.
    // Thu tu ket qua duoc giu giong thu tu IP dau vao.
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
