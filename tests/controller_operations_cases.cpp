#include "AppController.h"
#include "NetworkOperations.h"
#include "SimulationMonitor.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>

int main() {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("netmon-controller-ops-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        {
            auto ping = std::make_unique<SimulationMonitor>();
            auto tcp = std::make_unique<SimulationMonitor>();
            ping->setResponseForIp("127.0.0.1", ProbeResult("127.0.0.1", 0, Protocol::Icmp,
                                                            ProbeStatus::Responding, 2.0));
            tcp->setResponseForTarget(
                "127.0.0.1", 443,
                ProbeResult("127.0.0.1", 443, Protocol::Tcp, ProbeStatus::Refused));
            AppController controller(std::move(ping), std::move(tcp), dir.string());
            controller.addDevice("Local test", "127.0.0.1", {443});
            for (int i = 0; i < 3; ++i) {
                if (!controller.startProbeCycle()) {
                    throw std::runtime_error("Controller did not start");
                }
                controller.waitForBackgroundTask();
            }
            if (controller.getSnapshot().getRecentProbes().size() != 6U) {
                throw std::runtime_error("Expected three committed ICMP/TCP cycles");
            }
            if (netops::OperationsJournal::supported()) {
                const auto report =
                    netops::OperationsJournal::report(dir.string(), "127.0.0.1", {443});
                if (report.size() < 2 || report[1].find("ACTIVE") == std::string::npos) {
                    throw std::runtime_error("Expected persisted TCP alert");
                }
            } else {
                std::cout << "SQLite unavailable: persistence part not tested\n";
            }
        }
        std::filesystem::remove_all(dir);
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        std::error_code cleanup;
        std::filesystem::remove_all(dir, cleanup);
        return 1;
    }
}
