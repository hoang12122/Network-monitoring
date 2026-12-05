#include "AppController.h"

#include "PingMonitor.h"
#include "TcpPortMonitor.h"

#include <exception>
#include <stdexcept>
#include <utility>

namespace {
constexpr std::size_t kMaxProbeHistory = 200;

class ScanningResetGuard {
private:
    AppState& appState_;
    std::mutex& controllerMutex_;
    bool active_ = true;

public:
    ScanningResetGuard(AppState& appState, std::mutex& controllerMutex)
        : appState_(appState), controllerMutex_(controllerMutex) {}

    void resetLocked() {
        if (!active_) {
            return;
        }
        appState_.setScanning(false);
        active_ = false;
    }

    ~ScanningResetGuard() {
        if (!active_) {
            return;
        }
        try {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setScanning(false);
        } catch (...) {
            // Destructor must not throw.
        }
    }

    ScanningResetGuard(const ScanningResetGuard&) = delete;
    ScanningResetGuard& operator=(const ScanningResetGuard&) = delete;
    ScanningResetGuard(ScanningResetGuard&&) = delete;
    ScanningResetGuard& operator=(ScanningResetGuard&&) = delete;
};
} // namespace

AppController::AppController(const std::string& dataDir)
    : AppController(std::make_unique<PingMonitor>(), std::make_unique<TcpPortMonitor>(), dataDir,
                    3) {
    const std::string detected = PingMonitor::detectLocalSubnetPrefix();
    if (!detected.empty()) {
        appState_.setActiveSubnet(detected);
    }
}

AppController::AppController(std::unique_ptr<NetworkMonitor> pingMonitor,
                             std::unique_ptr<NetworkMonitor> tcpMonitor, const std::string& dataDir,
                             std::size_t alertFailureThreshold)
    : pingMonitor_(std::move(pingMonitor)), tcpMonitor_(std::move(tcpMonitor)),
      alertManager_(alertFailureThreshold), storageService_(dataDir) {
    if (!pingMonitor_ || !tcpMonitor_) {
        throw std::invalid_argument("Network monitors must not be null.");
    }

    lanScanner_ = std::make_unique<LANScanner>(*pingMonitor_, 32, 500);
    portScanner_ = std::make_unique<PortScanner>(*tcpMonitor_, 16, 1000);
    appState_.setActiveSubnet("192.168.1");
    appState_.setStatusMessage("Ready. Press D to discover LAN or S to probe devices.");
}

AppController::~AppController() {
    try {
        setOnStateChanged(nullptr);
        cancelActiveOperation();
        waitForBackgroundTask();
    } catch (...) {
        // Destructor must not throw.
    }
}

void AppController::joinWorkerLocked() {
    if (workerThread_.joinable()) {
        workerThread_.join();
    }
}

void AppController::notifyUi() {
    std::function<void()> callback;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        callback = onStateChanged_;
    }
    if (callback) {
        callback();
    }
}

void AppController::appendProbeHistoryLocked(const ProbeResult& result) {
    probeHistory_.push_back(result);
    if (probeHistory_.size() > kMaxProbeHistory) {
        probeHistory_.erase(probeHistory_.begin());
    }
}

void AppController::syncStateLocked(const std::string& statusMessage) {
    const std::vector<NetworkDevice> devices = deviceManager_.listAll();
    const NetworkStats stats = statisticsManager_.compute(devices, latestResults_);
    appState_.setDevices(devices);
    appState_.setLatestProbes(latestResults_);
    appState_.setRecentProbes(probeHistory_);
    appState_.setAlerts(alertManager_.getRecords());
    appState_.setStats(stats);
    if (!statusMessage.empty()) {
        appState_.setStatusMessage(statusMessage);
    }
}

void AppController::setOnStateChanged(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(controllerMutex_);
    onStateChanged_ = std::move(callback);
}

bool AppController::loadInitialData() {
    bool blockedByScan = false;
    try {
        {
            std::lock_guard<std::mutex> workerLock(workerMutex_);
            if (appState_.isScanning()) {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setStatusMessage("Cannot load CSV while an operation is in progress.");
                blockedByScan = true;
            } else {
                joinWorkerLocked();

                const std::vector<NetworkDevice> devices = storageService_.loadDevices();
                std::size_t skipped = storageService_.getLastSkippedRowCount();
                const std::vector<ProbeResult> probes = storageService_.loadProbes();
                skipped += storageService_.getLastSkippedRowCount();
                const std::vector<AlertRecord> events = storageService_.loadEvents();
                skipped += storageService_.getLastSkippedRowCount();

                DeviceManager stagedDevices;
                for (const NetworkDevice& device : devices) {
                    if (!stagedDevices.addExistingDevice(device)) {
                        ++skipped;
                    }
                }

                std::map<std::string, ProbeResult> stagedLatest;
                std::vector<ProbeResult> stagedHistory;
                for (const ProbeResult& probe : probes) {
                    if (probe.getProtocol() == Protocol::Icmp) {
                        stagedLatest[probe.getIpAddress()] = probe;
                    } else {
                        const auto it = stagedLatest.find(probe.getIpAddress());
                        if (it == stagedLatest.end() ||
                            it->second.getProtocol() != Protocol::Icmp) {
                            stagedLatest[probe.getIpAddress()] = probe;
                        }
                    }
                    stagedHistory.push_back(probe);
                }
                if (stagedHistory.size() > kMaxProbeHistory) {
                    const auto excess =
                        static_cast<std::ptrdiff_t>(stagedHistory.size() - kMaxProbeHistory);
                    stagedHistory.erase(stagedHistory.begin(), stagedHistory.begin() + excess);
                }

                std::lock_guard<std::mutex> lock(controllerMutex_);
                deviceManager_ = std::move(stagedDevices);
                latestResults_ = std::move(stagedLatest);
                probeHistory_ = std::move(stagedHistory);
                alertManager_.loadRecords(events);

                std::string message = "Loaded " + std::to_string(deviceManager_.count()) +
                                      " device(s) from " + storageService_.getDataDir();
                if (skipped > 0) {
                    message +=
                        " (" + std::to_string(skipped) + " invalid/duplicate row(s) skipped)";
                }
                syncStateLocked(message);
            }
        }

        notifyUi();
        return !blockedByScan;
    } catch (const std::exception& ex) {
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage(std::string("Load failed: ") + ex.what());
        }
        notifyUi();
        return false;
    }
}

bool AppController::saveAllData() {
    try {
        bool allOk = false;
        {
            std::lock_guard<std::mutex> workerLock(workerMutex_);
            std::vector<NetworkDevice> devices;
            std::vector<ProbeResult> probes;
            std::vector<AlertRecord> events;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                devices = deviceManager_.listAll();
                probes = probeHistory_;
                events = alertManager_.getRecords();
            }

            const bool devicesOk = storageService_.saveDevices(devices);
            const bool probesOk = storageService_.saveProbes(probes);
            const bool eventsOk = storageService_.saveEvents(events);
            allOk = devicesOk && probesOk && eventsOk;

            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage(allOk ? "Saved CSV files to " + storageService_.getDataDir()
                                             : "Failed to save one or more CSV files.");
        }

        notifyUi();
        return allOk;
    } catch (const std::exception& ex) {
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage(std::string("Save failed: ") + ex.what());
        }
        notifyUi();
        return false;
    }
}

bool AppController::startLanDiscovery(const std::string& subnetPrefix, int startHost, int endHost) {
    bool started = false;
    {
        std::lock_guard<std::mutex> workerLock(workerMutex_);
        if (appState_.isScanning()) {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage("Operation already in progress.");
        } else {
            joinWorkerLocked();

            std::string targetSubnet = subnetPrefix;
            if (targetSubnet.empty()) {
                targetSubnet = appState_.snapshot().getActiveSubnet();
            }
            if (targetSubnet.empty()) {
                targetSubnet = "192.168.1";
            }

            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                cancelRequested_.store(false);
                lanScanner_->resetCancel();
                appState_.setActiveSubnet(targetSubnet);
                appState_.setScanning(true);
                appState_.setStatusMessage("Discovering " + targetSubnet + ".0/24...");
            }

            try {
                workerThread_ = std::thread([this, targetSubnet, startHost, endHost]() {
                    {
                        ScanningResetGuard scanGuard(appState_, controllerMutex_);
                        try {
                            const std::vector<ProbeResult> results =
                                lanScanner_->scanSubnet(targetSubnet, startHost, endHost);

                            std::size_t activeHosts = 0;
                            std::lock_guard<std::mutex> lock(controllerMutex_);
                            for (const ProbeResult& result : results) {
                                if (result.isResponding()) {
                                    ++activeHosts;
                                    auto existing = deviceManager_.findByIp(result.getIpAddress());
                                    if (!existing.has_value()) {
                                        try {
                                            existing = deviceManager_.addDevice(
                                                "Host-" + result.getIpAddress(),
                                                result.getIpAddress(), {}, true,
                                                "Discovered on LAN");
                                        } catch (const std::invalid_argument&) {
                                            continue;
                                        }
                                    }
                                    if (existing->isEnabled()) {
                                        latestResults_[result.getIpAddress()] = result;
                                        appendProbeHistoryLocked(result);
                                        alertManager_.processProbeResult(result);
                                    }
                                }
                            }

                            const std::string summary =
                                (cancelRequested_.load() ? "Discovery cancelled: "
                                                         : "Discovery complete: ") +
                                std::to_string(activeHosts) + " active host(s) on " +
                                targetSubnet + ".0/24";
                            syncStateLocked(summary);
                            scanGuard.resetLocked();
                        } catch (const std::exception& ex) {
                            std::lock_guard<std::mutex> lock(controllerMutex_);
                            appState_.setStatusMessage(std::string("Discovery error: ") +
                                                       ex.what());
                            scanGuard.resetLocked();
                        } catch (...) {
                            std::lock_guard<std::mutex> lock(controllerMutex_);
                            appState_.setStatusMessage("Discovery error: unknown exception.");
                            scanGuard.resetLocked();
                        }
                    }

                    notifyUi();
                });
                started = true;
            } catch (const std::exception& ex) {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setScanning(false);
                appState_.setStatusMessage(std::string("Discovery launch failed: ") + ex.what());
            } catch (...) {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setScanning(false);
                appState_.setStatusMessage("Discovery launch failed: unknown error.");
            }
        }
    }

    notifyUi();
    return started;
}

bool AppController::startProbeCycle() {
    bool started = false;
    {
        std::lock_guard<std::mutex> workerLock(workerMutex_);
        if (appState_.isScanning()) {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage("Operation already in progress.");
        } else {
            joinWorkerLocked();

            std::vector<NetworkDevice> enabledDevices;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                enabledDevices = deviceManager_.listEnabled();
            }

            if (enabledDevices.empty()) {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setStatusMessage("No enabled devices to probe.");
            } else {
                {
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    cancelRequested_.store(false);
                    lanScanner_->resetCancel();
                    portScanner_->resetCancel();
                    appState_.setScanning(true);
                    appState_.setStatusMessage("Probing " + std::to_string(enabledDevices.size()) +
                                               " enabled device(s)...");
                }

                try {
                    workerThread_ =
                        std::thread([this, enabledDevices = std::move(enabledDevices)]() {
                            {
                                ScanningResetGuard scanGuard(appState_, controllerMutex_);
                                try {
                                    std::size_t checkedCount = 0;
                                    for (const NetworkDevice& device : enabledDevices) {
                                        if (cancelRequested_.load()) {
                                            break;
                                        }

                                        {
                                            std::lock_guard<std::mutex> lock(controllerMutex_);
                                            const auto current =
                                                deviceManager_.findById(device.getId());
                                            if (!current.has_value() || !current->isEnabled() ||
                                                current->getIpv4() != device.getIpv4()) {
                                                continue;
                                            }
                                        }

                                        const Target pingTarget(device.getIpv4(), 0, Protocol::Icmp,
                                                                1000);
                                        const ProbeResult pingResult =
                                            pingMonitor_->check(pingTarget);

                                        std::vector<std::uint16_t> portsToScan;
                                        bool deviceStillValid = false;
                                        {
                                            std::lock_guard<std::mutex> lock(controllerMutex_);
                                            const auto current =
                                                deviceManager_.findById(device.getId());
                                            if (current.has_value() && current->isEnabled() &&
                                                current->getIpv4() == device.getIpv4()) {
                                                deviceStillValid = true;
                                                ++checkedCount;
                                                latestResults_[device.getIpv4()] = pingResult;
                                                appendProbeHistoryLocked(pingResult);
                                                alertManager_.processProbeResult(pingResult);
                                                portsToScan = current->getPorts();
                                                syncStateLocked("");
                                            }
                                        }
                                        if (deviceStillValid) {
                                            notifyUi();
                                        }

                                        if (deviceStillValid && !cancelRequested_.load() &&
                                            !portsToScan.empty()) {
                                            const std::vector<ProbeResult> tcpResults =
                                                portScanner_->scanPorts(device.getIpv4(),
                                                                        portsToScan);

                                            bool committedTcp = false;
                                            {
                                                std::lock_guard<std::mutex> lock(controllerMutex_);
                                                const auto current =
                                                    deviceManager_.findById(device.getId());
                                                if (current.has_value() && current->isEnabled() &&
                                                    current->getIpv4() == device.getIpv4()) {
                                                    committedTcp = true;
                                                    // Route only ICMP to AlertManager; keep TCP
                                                    // probes in history only.
                                                    for (const ProbeResult& tcpResult :
                                                         tcpResults) {
                                                        appendProbeHistoryLocked(tcpResult);
                                                    }
                                                    syncStateLocked("");
                                                }
                                            }
                                            if (committedTcp) {
                                                notifyUi();
                                            }
                                        }
                                    }

                                    std::lock_guard<std::mutex> lock(controllerMutex_);
                                    const std::string summary =
                                        (cancelRequested_.load() ? "Probe cycle cancelled after "
                                                                 : "Probe cycle complete: ") +
                                        std::to_string(checkedCount) + " device(s) checked.";
                                    syncStateLocked(summary);
                                    scanGuard.resetLocked();
                                } catch (const std::exception& ex) {
                                    std::lock_guard<std::mutex> lock(controllerMutex_);
                                    appState_.setStatusMessage(std::string("Probe error: ") +
                                                               ex.what());
                                    scanGuard.resetLocked();
                                } catch (...) {
                                    std::lock_guard<std::mutex> lock(controllerMutex_);
                                    appState_.setStatusMessage("Probe error: unknown exception.");
                                    scanGuard.resetLocked();
                                }
                            }

                            notifyUi();
                        });
                    started = true;
                } catch (const std::exception& ex) {
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    appState_.setScanning(false);
                    appState_.setStatusMessage(std::string("Probe launch failed: ") + ex.what());
                } catch (...) {
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    appState_.setScanning(false);
                    appState_.setStatusMessage("Probe launch failed: unknown error.");
                }
            }
        }
    }

    notifyUi();
    return started;
}

void AppController::cancelActiveOperation() {
    bool wasScanning = false;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        cancelRequested_.store(true);
        if (lanScanner_) {
            lanScanner_->cancel();
        }
        if (portScanner_) {
            portScanner_->cancel();
        }
        wasScanning = appState_.isScanning();
        if (wasScanning) {
            appState_.setStatusMessage("Cancelling active operation...");
        }
    }
    if (wasScanning) {
        notifyUi();
    }
}

NetworkDevice AppController::addDevice(const std::string& name, const std::string& ipv4,
                                       const std::vector<std::uint16_t>& ports, bool enabled,
                                       const std::string& notes) {
    NetworkDevice created;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        created = deviceManager_.addDevice(name, ipv4, ports, enabled, notes);
        syncStateLocked("Added device " + created.getName() + " (" + created.getIpv4() + ").");
    }
    notifyUi();
    return created;
}

bool AppController::updateDevice(int id, const std::string& name, const std::string& ipv4,
                                 const std::vector<std::uint16_t>& ports, bool enabled,
                                 const std::string& notes) {
    bool updated = false;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        const auto existing = deviceManager_.findById(id);
        updated = deviceManager_.updateDevice(id, name, ipv4, ports, enabled, notes);
        if (updated) {
            if (existing.has_value() && existing->getIpv4() != ipv4) {
                latestResults_.erase(existing->getIpv4());
            }
            if (!enabled) {
                latestResults_.erase(ipv4);
            }
            syncStateLocked("Updated device #" + std::to_string(id) + ".");
        }
    }
    if (updated) {
        notifyUi();
    }
    return updated;
}

bool AppController::removeDevice(int id) {
    bool removed = false;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        const auto existing = deviceManager_.findById(id);
        removed = deviceManager_.removeDevice(id);
        if (removed) {
            if (existing.has_value()) {
                latestResults_.erase(existing->getIpv4());
            }
            syncStateLocked("Removed device #" + std::to_string(id) + ".");
        }
    }
    if (removed) {
        notifyUi();
    }
    return removed;
}

std::vector<NetworkDevice> AppController::searchDevices(const std::string& query) const {
    std::lock_guard<std::mutex> lock(controllerMutex_);
    return deviceManager_.search(query);
}

void AppController::refreshState() {
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        syncStateLocked("View refreshed.");
    }
    notifyUi();
}

void AppController::waitForBackgroundTask() {
    std::lock_guard<std::mutex> workerLock(workerMutex_);
    joinWorkerLocked();
}

AppSnapshot AppController::getSnapshot() const {
    return appState_.snapshot();
}

void AppController::moveSelection(int delta) {
    appState_.moveSelection(delta);
}

void AppController::setSelectedIndex(std::size_t index) {
    appState_.setSelectedIndex(index);
}

const std::string& AppController::getDataDir() const {
    return storageService_.getDataDir();
}

std::string AppController::getActiveSubnet() const {
    return appState_.snapshot().getActiveSubnet();
}

bool AppController::isOperationRunning() const {
    return appState_.isScanning();
}
