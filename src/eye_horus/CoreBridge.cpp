#include "eye_horus/CoreBridge.h"
#include "AppController.h"
#include "StorageService.h"
#include "eye_horus/Runtime.h"
#include <chrono>
#include <filesystem>
#include <ostream>
#include <stdexcept>
#include <thread>
namespace eyehorus {
void checkpointCoreCycle(const AppController& controller, PersistentStore& db,
                         const std::string& run, std::uint64_t utc,
                         const std::vector<ProbeResult>& fresh) {
    const auto snapshot = controller.getSnapshot();
    if (snapshot.isScanning())
        throw std::runtime_error("controller cycle not complete");
    std::vector<LegacyDevice> devices;
    for (const auto& d : snapshot.getDevices())
        devices.push_back({d.getId(), d.getName(), d.getIpv4(), d.isEnabled(), d.getPorts()});
    checkpointLegacyCycle(db, run, utc, devices, fresh);
}
void archiveCoreSnapshot(const AppController& controller, PersistentStore& db,
                         const std::string& run, std::uint64_t utc) {
    const auto snapshot = controller.getSnapshot();
    if (snapshot.isScanning())
        throw std::runtime_error("controller must be idle before snapshot archive");
    std::vector<LegacyDevice> devices;
    for (const auto& d : snapshot.getDevices())
        devices.push_back({d.getId(), d.getName(), d.getIpv4(), d.isEnabled(), d.getPorts()});
    archiveLegacy(db, run, utc, devices, snapshot.getRecentProbes());
}
int importCoreSnapshot(const std::string& dataDir, const std::string& path, const std::string& run,
                       std::ostream& out) {
    // An explicitly selected offline copy; do not invoke a live controller cycle.
    const std::filesystem::path dir(dataDir);
    for (const auto* file : {"devices.csv", "probes.csv", "events.csv"}) {
        const auto p = dir / file;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(p, ec) || ec ||
            std::filesystem::file_size(p, ec) > 8U * 1024U * 1024U || ec)
            throw std::invalid_argument("expected bounded offline Core CSV copies");
    }
    StorageService validate(dataDir);
    (void)validate.loadDevices();
    if (validate.getLastSkippedRowCount())
        throw std::runtime_error("invalid device rows");
    (void)validate.loadProbes();
    if (validate.getLastSkippedRowCount())
        throw std::runtime_error("invalid probe rows");
    (void)validate.loadEvents();
    if (validate.getLastSkippedRowCount())
        throw std::runtime_error("invalid event rows");
    AppController controller(dataDir);
    if (!controller.loadInitialData())
        throw std::runtime_error("Core data load failed");
    PersistentStore db(path);
    archiveCoreSnapshot(controller, db, run, importTime());
    Runtime runtime(db.loadRun(run), 4, 256);
    out << "Historical Core snapshot imported into Runtime; not fresh health data. Legacy events "
           "are not reconstructed as RC12 incidents.\n";
    runtime.report(out, "viewer");
    return 0;
}
int importCore(const std::string& dataDir, const std::string& path, const std::string& run,
               std::ostream& out) {
    // Use an offline copy, never load or write the active controller directory.
    const std::filesystem::path dir(dataDir);
    for (const auto* file : {"devices.csv", "probes.csv"}) {
        const auto p = dir / file;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(p, ec) || ec ||
            std::filesystem::file_size(p, ec) > 8U * 1024U * 1024U || ec)
            throw std::invalid_argument("expected bounded legacy CSV files");
    }
    StorageService legacy(dataDir);
    const auto devices = legacy.loadDevices();
    if (legacy.getLastSkippedRowCount())
        throw std::runtime_error("legacy device rows rejected");
    const auto probes = legacy.loadProbes();
    if (legacy.getLastSkippedRowCount())
        throw std::runtime_error("legacy probe rows rejected");
    std::vector<LegacyDevice> input;
    for (const auto& d : devices)
        input.push_back({d.getId(), d.getName(), d.getIpv4(), d.isEnabled(), d.getPorts()});
    PersistentStore db(path);
    archiveLegacy(db, run, importTime(), input, probes);
    out << "Archived legacy Core CSV summary; no live monitoring. Sample timestamps are import "
           "times.\n";
    return 0;
}
int monitorCoreCheckpoints(const std::string& dataDir, const std::string& path,
                           const std::string& run, unsigned interval, unsigned cycles,
                           std::ostream& out) {
    if (interval < 1 || interval > 3600 || cycles < 1)
        throw std::invalid_argument("explicit positive Core session interval/cycles required");
    // Use only an explicitly supplied, operator-approved data directory.
    const std::filesystem::path dir(dataDir);
    std::error_code ec;
    const auto devices = dir / "devices.csv";
    if (!std::filesystem::is_regular_file(devices, ec) || ec ||
        std::filesystem::file_size(devices, ec) > 8U * 1024U * 1024U || ec)
        throw std::invalid_argument("explicit bounded Core inventory required");
    AppController controller(dataDir);
    if (!controller.loadInitialData())
        throw std::runtime_error("Core inventory load failed");
    PersistentStore db(path);
    const auto initial = controller.getSnapshot();
    if (initial.getDevices().empty() || initial.getDevices().size() > 256)
        throw std::invalid_argument("Core inventory limit");
    for (unsigned i = 0; i < cycles; ++i) {
        const auto start = std::chrono::steady_clock::now();
        const auto previous = controller.completedProbeSequence();
        if (controller.isOperationRunning() || !controller.startProbeCycle())
            throw std::runtime_error("Core cycle did not start");
        controller.waitForBackgroundTask();
        const auto completed = controller.completedProbeCycleAfter(previous);
        if (!completed)
            throw std::runtime_error(
                "Core cycle did not publish a complete result; checkpoint unchanged");
        checkpointLegacyCycle(db, run, importTime(), completed->inventory, completed->probes);
        out << "completed Core checkpoint cycle=" << i + 1 << '\n';
        if (!out)
            throw std::runtime_error("report write failed");
        if (i + 1 < cycles)
            std::this_thread::sleep_until(start + std::chrono::seconds(interval));
    }
    return 0;
}

} // namespace eyehorus
