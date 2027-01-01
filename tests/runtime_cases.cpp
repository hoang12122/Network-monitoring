#include "NetworkOperations.h"
#include "OperationsRuntime.h"
#include "SimulationMonitor.h"
#include "SnmpMonitor.h"
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <thread>
namespace {
void require(bool x) {
    if (!x)
        throw std::runtime_error("runtime contract failed");
}
class Fixture final : public netops::SnmpBackend {
public:
    netops::SnmpReading read(const netops::SnmpProfile&, int) override {
        return netops::SnmpReading(ProbeStatus::Responding, 2, "Lab",
                                   {{netops::SnmpMetric::CpuPercent, 55},
                                    {netops::SnmpMetric::MemorySize, 100},
                                    {netops::SnmpMetric::MemoryUsed, 60}});
    }
};
} // namespace
int main() {
    try {
        using namespace netops;
        SnmpMonitor snmp(SnmpProfile("127.0.0.1", SnmpVersion::V3), std::make_unique<Fixture>());
        auto reading = snmp.poll();
        require(reading.memoryPercent() == 60 && reading.value(SnmpMetric::CpuPercent) == 55U);
        require(snmp.check(Target("127.0.0.1", 161, Protocol::Snmp)).isResponding());
        require(snmp.check(Target("127.0.0.2", 161, Protocol::Snmp)).getStatus() ==
                ProbeStatus::Error);
        require(stringToProtocol("SNMP") == Protocol::Snmp);
        auto cache = NeighborInventory::parseLinuxCache(
            "IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 00:11:22:33:44:55 "
            "* eth0\n192.0.2.2 0x1 0x0 00:00:00:00:00:00 * eth0\n");
        require(cache.size() == 1);
        require(NeighborInventory::vendor(cache[0].mac(), {{"001122", "Lab vendor"}}) ==
                "Lab vendor");
        require(NeighborInventory::vendor("02:11:22:33:44:55", {{"021122", "Lab vendor"}}).empty());
        require(!SnmpTrapListener::inspect(nullptr, 0));
        AlertTransitions transitions;
        transitions.seed({});
        auto active = AlertRecord("127.0.0.1", "High RTT", "2026-12-15T00:00:00Z");
        require(transitions.observe({active}).size() == 1);
        require(transitions.observe({active}).empty());
        active.setStatus(AlertStatus::Resolved);
        require(transitions.observe({active}).size() == 1);
        require(transitions.observe({active}).empty());
        require(WebhookNotifier::message(AlertTransition("127.0.0.1", true)).find("127.0.0.1") ==
                std::string::npos);
        auto dir = std::filesystem::temp_directory_path() /
                   ("netmon-runtime-" +
                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        {
            auto ping = std::make_unique<SimulationMonitor>();
            auto tcp = std::make_unique<SimulationMonitor>();
            ping->setResponseForIp("127.0.0.1", ProbeResult("127.0.0.1", 0, Protocol::Icmp,
                                                            ProbeStatus::Responding, 1));
            AppController c(std::move(ping), std::move(tcp), dir.string());
            c.addDevice("Loopback fixture", "127.0.0.1");
            require(!c.configureSnmp(SnmpProfile("127.0.0.2", SnmpVersion::V3, 1, 1),
                                     std::make_unique<Fixture>()));
            require(c.configureSnmp(SnmpProfile("127.0.0.1", SnmpVersion::V3, 1, 1),
                                    std::make_unique<Fixture>()));
            PollingSession poll(c);
            poll.start(1, 2);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            while (poll.completed() < 2 && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            poll.stop();
            require(poll.completed() == 2 && poll.failedSaves() == 0);
            require(c.getSnapshot().getRecentProbes().size() == 4);
            require(std::filesystem::exists(dir / "probes.csv"));
            if (OperationsJournal::supported()) {
                auto history = OperationsJournal::snmpHealthHistory(dir.string(), "127.0.0.1");
                require(history.size() == 1 && history[0].find("samples=2") != std::string::npos &&
                        history[0].find("CPU avg=55.000000") != std::string::npos &&
                        history[0].find("RAM avg=60.000000") != std::string::npos);
                require(OperationsJournal::recordSnmpHealth(dir.string(), "127.0.0.1", 1, 1,
                                                            ProbeStatus::Timeout, std::nullopt,
                                                            std::nullopt)
                            .empty());
                history = OperationsJournal::snmpHealthHistory(dir.string(), "127.0.0.1");
                require(history[0].find("samples=3") != std::string::npos &&
                        history[0].find("CPU valid=2") != std::string::npos);
                require(!OperationsJournal::recordSnmpHealth(dir.string(), "127.0.0.1", 1, 1,
                                                             ProbeStatus::Responding, 101.0, 60.0)
                             .empty());
            }
            require(c.updateDevice(1, "Loopback fixture", "127.0.0.1", {}, false, ""));
            require(!c.configureSnmp(SnmpProfile("127.0.0.1", SnmpVersion::V3, 1, 1),
                                     std::make_unique<Fixture>()));
        }
        std::filesystem::remove_all(dir);
        std::cout << "runtime contracts passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
