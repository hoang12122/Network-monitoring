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
        ("eye-horus-core-publication-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        if (!std::filesystem::create_directory(path)) throw std::runtime_error("temporary directory not created");
        {
            auto ping = std::make_unique<SimulationMonitor>();
            auto tcp = std::make_unique<SimulationMonitor>();
            ping->setResponseForIp("127.0.0.1", ProbeResult("127.0.0.1",0,Protocol::Icmp,ProbeStatus::Responding,2));
            tcp->setResponseForTarget("127.0.0.1",443,ProbeResult("127.0.0.1",443,Protocol::Tcp,ProbeStatus::Responding,3));
            AppController controller(std::move(ping),std::move(tcp),path.string());
            controller.addDevice("Fixture","127.0.0.1",{443});
            eyehorus::PersistentStore db((path/"checkpoint.db").string());
            std::uint64_t sequence=0;
            for (std::uint64_t n=1;n<=3;++n) {
                if (!controller.startProbeCycle()) throw std::runtime_error("cycle launch");
                controller.waitForBackgroundTask();
                auto cycle=controller.completedProbeCycleAfter(sequence);
                if (!cycle || cycle->sequence!=n || cycle->probes.size()!=2 || cycle->inventory.size()!=1)
                    throw std::runtime_error("cycle publication");
                eyehorus::checkpointLegacyCycle(db,"core",n,cycle->inventory,cycle->probes);
                sequence=cycle->sequence;
            }
            if (db.loadRun("core").history.at("legacy-1").size()!=3)
                throw std::runtime_error("checkpoint history");
        }
        std::filesystem::remove_all(path);
        return 0;
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        std::error_code ignored;
        std::filesystem::remove_all(path,ignored);
        return 1;
    }
}
