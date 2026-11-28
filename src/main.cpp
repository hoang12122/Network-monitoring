#include "AppController.h"
#include "Dashboard.h"
#include "SimulationMonitor.h"
#include "Types.h"

#include <exception>
#include <iostream>
#include <memory>
#include <string>

namespace {

void printUsage() {
    std::cout << "Network Monitor (netmonitor) 1.0.0\n"
              << "Usage: netmonitor [options]\n\n"
              << "Options:\n"
              << "  -h, --help             Show this help message\n"
              << "  -v, --version          Print version information\n"
              << "  --data-dir <path>      Directory for CSV files (default: data)\n"
              << "  --smoke                Run non-interactive check using SimulationMonitor\n";
}

int runSmokeCheck(const std::string& dataDir) {
    auto pingSim = std::make_unique<SimulationMonitor>();
    auto tcpSim = std::make_unique<SimulationMonitor>();

    pingSim->setResponseForIp("192.168.1.1",
                              ProbeResult("192.168.1.1", 0, Protocol::Icmp, ProbeStatus::Responding,
                                          4.2, currentIsoTimestamp()));
    pingSim->setResponseForIp("192.168.1.250",
                              ProbeResult("192.168.1.250", 0, Protocol::Icmp, ProbeStatus::Timeout,
                                          -1.0, currentIsoTimestamp(), "Timed out"));
    tcpSim->setResponseForTarget("192.168.1.1", 80,
                                 ProbeResult("192.168.1.1", 80, Protocol::Tcp,
                                             ProbeStatus::Responding, 6.5, currentIsoTimestamp()));

    AppController controller(std::move(pingSim), std::move(tcpSim), dataDir, 3);
    controller.addDevice("Gateway", "192.168.1.1", {80}, true, "Primary router");
    controller.addDevice("OfflineNode", "192.168.1.250", {}, true, "Simulated timeout host");

    for (int cycle = 0; cycle < 3; ++cycle) {
        if (!controller.startProbeCycle()) {
            std::cerr << "Smoke check failed: could not start probe cycle.\n";
            return 1;
        }
        controller.waitForBackgroundTask();
    }

    const AppSnapshot snap = controller.getSnapshot();
    const NetworkStats& stats = snap.getStats();
    const bool ok = stats.getTotalDevices() == 2 && stats.getOnlineCount() == 1 &&
                    stats.getOfflineCount() == 1 && !snap.getAlerts().empty();

    std::cout << "Smoke check " << (ok ? "PASSED" : "FAILED")
              << ": devices=" << stats.getTotalDevices() << ", online=" << stats.getOnlineCount()
              << ", offline=" << stats.getOfflineCount()
              << ", alerts=" << snap.getAlerts().size() << "\n";
    return ok ? 0 : 1;
}

} // namespace

int main(int argc, char* argv[]) {
    std::string dataDir = "data";
    bool smokeMode = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printUsage();
            return 0;
        }
        if (arg == "-v" || arg == "--version") {
            std::cout << "netmonitor 1.0.0\n";
            return 0;
        }
        if (arg == "--smoke") {
            smokeMode = true;
            continue;
        }
        if (arg == "--data-dir" && i + 1 < argc) {
            dataDir = argv[++i];
            continue;
        }
        std::cerr << "Unknown option: " << arg << "\n";
        printUsage();
        return 1;
    }

    try {
        if (smokeMode) {
            return runSmokeCheck(dataDir);
        }

        AppController controller(dataDir);
        controller.loadInitialData();
        Dashboard dashboard(controller);
        return dashboard.run();
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return 1;
    }
}
