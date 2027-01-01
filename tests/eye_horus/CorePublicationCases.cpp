#include "AppController.h"
#include "SimulationMonitor.h"
#include "eye_horus/CoreBridge.h"
#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>

int main() {
    const auto path = std::filesystem::temp_directory_path() /
                      ("eye-horus-core-publication-" +
                       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        if (!std::filesystem::create_directory(path))
            throw std::runtime_error("temporary directory not created");
        {
            auto ping = std::make_unique<SimulationMonitor>();
            auto tcp = std::make_unique<SimulationMonitor>();
            ping->setResponseForIp("127.0.0.1", ProbeResult("127.0.0.1", 0, Protocol::Icmp,
                                                            ProbeStatus::Responding, 2));
            std::vector<std::uint16_t> ports;
            for (std::uint16_t port = 10001; port <= 10016; ++port) {
                ports.push_back(port);
                tcp->setResponseForTarget(
                    "127.0.0.1", port,
                    ProbeResult("127.0.0.1", port, Protocol::Tcp, ProbeStatus::Responding, 3));
            }
            AppController controller(std::move(ping), std::move(tcp), path.string());
            controller.addDevice("Fixture", "127.0.0.1", ports);
            eyehorus::PersistentStore db((path / "checkpoint.db").string());
            std::uint64_t sequence = 0;
            for (std::uint64_t n = 1; n <= 270; ++n) {
                if (!controller.startProbeCycle())
                    throw std::runtime_error("cycle launch");
                controller.waitForBackgroundTask();
                auto cycle = controller.completedProbeCycleAfter(sequence);
                if (!cycle || cycle->sequence != n || cycle->probes.size() != 17 ||
                    cycle->inventory.size() != 1)
                    throw std::runtime_error("cycle publication");
                eyehorus::checkpointLegacyCycle(db, "core", n, cycle->inventory, cycle->probes);
                sequence = cycle->sequence;
            }
            const auto history = db.loadRun("core").history.at("legacy-1");
            if (history.size() != 256 || history.back().timestamp != 270 || sequence != 270)
                throw std::runtime_error("checkpoint history after ring rollover");
            if (controller.getSnapshot().getRecentProbes().size() != 4096)
                throw std::runtime_error("display history did not roll over");
        }
        std::filesystem::remove_all(path);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
        return 1;
    }
}
