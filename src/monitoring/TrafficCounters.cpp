#include "TrafficCounters.h"
#include <array>
#include <chrono>
#include <fstream>
#include <map>
#include <sstream>
#include <thread>
#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <iphlpapi.h>

#include <netioapi.h>
#elif defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#endif
namespace netops {
namespace {
using Values = std::array<std::uint64_t, 4>;
std::map<std::string, Values> readCounters() {
    std::map<std::string, Values> out;
#if defined(__linux__)
    std::ifstream in("/proc/net/dev");
    std::string line;
    while (std::getline(in, line)) {
        const auto colon = line.rfind(':');
        if (colon == std::string::npos) {
            continue;
        }
        const auto begin = line.find_first_not_of(" \t");
        if (begin == std::string::npos || begin >= colon) {
            continue;
        }
        auto name = line.substr(begin, colon - begin);
        std::istringstream values(line.substr(colon + 1));
        std::array<std::uint64_t, 16> n{};
        bool ok = true;
        for (auto& x : n) {
            if (!(values >> x)) {
                ok = false;
                break;
            }
        }
        if (ok) {
            out.emplace(name, Values{{n[0], n[8], n[2], n[10]}});
        }
    }
#elif defined(_WIN32)
    PMIB_IF_TABLE2 table = nullptr;
    if (GetIfTable2(&table) == NO_ERROR && table) {
        class Owner {
        private:
            PMIB_IF_TABLE2 p_;

        public:
            explicit Owner(PMIB_IF_TABLE2 p) : p_(p) {}
            ~Owner() {
                FreeMibTable(p_);
            }
        } owner(table);
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& r = table->Table[i];
            out.emplace("ifindex:" + std::to_string(r.InterfaceIndex),
                        Values{{r.InOctets, r.OutOctets, r.InErrors, r.OutErrors}});
        }
    }
#elif defined(__APPLE__)
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) == 0) {
        class Owner {
        private:
            ifaddrs* p_;

        public:
            explicit Owner(ifaddrs* p) : p_(p) {}
            ~Owner() {
                freeifaddrs(p_);
            }
        } owner(list);
        for (auto* a = list; a; a = a->ifa_next) {
            if (!a->ifa_name || !a->ifa_addr || a->ifa_addr->sa_family != AF_LINK || !a->ifa_data) {
                continue;
            }
            const auto* d = static_cast<const struct if_data*>(a->ifa_data);
            out.emplace(a->ifa_name,
                        Values{{d->ifi_ibytes, d->ifi_obytes, d->ifi_ierrors, d->ifi_oerrors}});
        }
    }
#endif
    return out;
}
} // namespace
std::vector<std::string> TrafficCounters::interfaces() {
    std::vector<std::string> out;
    for (const auto& r : readCounters()) {
        out.push_back(r.first);
    }
    return out;
}
CounterWindow TrafficCounters::sample(const std::string& name, unsigned ms) {
    CounterWindow result;
    if (ms < 100 || ms > 30000) {
        result.error_ = "Counter interval must be 100-30000 ms";
        return result;
    }
    const auto before = readCounters();
    const auto a = before.find(name);
    if (a == before.end()) {
        result.error_ = "Unknown counter interface";
        return result;
    }
    const auto start = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    const auto after = readCounters();
    const auto b = after.find(name);
    if (b == after.end()) {
        result.error_ = "Interface disappeared";
        return result;
    }
    for (std::size_t i = 0; i < a->second.size(); ++i) {
        if (b->second[i] < a->second[i]) {
            result.error_ = "Counter reset or wrap; window rejected";
            return result;
        }
    }
    result.durationMs_ =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now() - start)
                                       .count());
    result.rx_ = b->second[0] - a->second[0];
    result.tx_ = b->second[1] - a->second[1];
    result.rxErrors_ = b->second[2] - a->second[2];
    result.txErrors_ = b->second[3] - a->second[3];
    return result;
}
std::vector<std::string> CounterWindow::describe() const {
    if (!error_.empty()) {
        return {error_};
    }
    return {"OS interface counter delta; not packet capture",
            "Duration ms=" + std::to_string(durationMs_) + " RX bytes=" + std::to_string(rx_) +
                " TX bytes=" + std::to_string(tx_) + " RX errors=" + std::to_string(rxErrors_) +
                " TX errors=" + std::to_string(txErrors_)};
}
} // namespace netops
