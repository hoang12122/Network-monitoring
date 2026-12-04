#include "AppController.h"

#include "PingMonitor.h"
#include "TcpPortMonitor.h"

#include <exception>
#include <stdexcept>
#include <utility>

namespace {
constexpr std::size_t kMaxProbeHistory = 200;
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
    cancelActiveOperation();
    waitForBackgroundTask();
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
    try {
        const std::vector<NetworkDevice> devices = storageService_.loadDevices();
        std::size_t skipped = storageService_.getLastSkippedRowCount();
        const std::vector<ProbeResult> probes = storageService_.loadProbes();
        skipped += storageService_.getLastSkippedRowCount();
        const std::vector<AlertRecord> events = storageService_.loadEvents();
        skipped += storageService_.getLastSkippedRowCount();

        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            deviceManager_.clear();
            for (const NetworkDevice& device : devices) {
                deviceManager_.addExistingDevice(device);
            }

            latestResults_.clear();
            probeHistory_.clear();
            for (const ProbeResult& probe : probes) {
                if (probe.getProtocol() == Protocol::Icmp ||
                    latestResults_.find(probe.getIpAddress()) == latestResults_.end()) {
                    latestResults_[probe.getIpAddress()] = probe;
                }
                appendProbeHistoryLocked(probe);
            }

            alertManager_.loadRecords(events);

            std::string message = "Loaded " + std::to_string(deviceManager_.count()) +
                                  " device(s) from " + storageService_.getDataDir();
            if (skipped > 0) {
                message += " (" + std::to_string(skipped) + " invalid row(s) skipped)";
            }
            syncStateLocked(message);
        }

        notifyUi();
        return true;
    } catch (const std::exception& ex) {
        appState_.setStatusMessage(std::string("Load failed: ") + ex.what());
        notifyUi();
        return false;
    }
}

bool AppController::saveAllData() {
    try {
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
        const bool allOk = devicesOk && probesOk && eventsOk;

        appState_.setStatusMessage(allOk ? "Saved CSV files to " + storageService_.getDataDir()
                                         : "Failed to save one or more CSV files.");
        notifyUi();
        return allOk;
    } catch (const std::exception& ex) {
        appState_.setStatusMessage(std::string("Save failed: ") + ex.what());
        notifyUi();
        return false;
    }
}

bool AppController::startLanDiscovery(const std::string& subnetPrefix, int startHost, int endHost) {
    std::lock_guard<std::mutex> workerLock(workerMutex_);
    if (appState_.isScanning()) {
        appState_.setStatusMessage("Operation already in progress.");
        notifyUi();
        return false;
    }

    joinWorkerLocked();

    std::string targetSubnet = subnetPrefix;
    if (targetSubnet.empty()) {
        targetSubnet = appState_.snapshot().getActiveSubnet();
    }
    if (targetSubnet.empty()) {
        targetSubnet = "192.168.1";
    }

    cancelRequested_.store(false);
    lanScanner_->resetCancel();
    appState_.setActiveSubnet(targetSubnet);
    appState_.setScanning(true);
    appState_.setStatusMessage("Discovering " + targetSubnet + ".0/24...");
    notifyUi();

    workerThread_ = std::thread([this, targetSubnet, startHost, endHost]() {
        try {
            const std::vector<ProbeResult> results =
                lanScanner_->scanSubnet(targetSubnet, startHost, endHost);

            std::size_t activeHosts = 0;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                for (const ProbeResult& result : results) {
                    if (result.isResponding()) {
                        ++activeHosts;
                        if (!deviceManager_.findByIp(result.getIpAddress()).has_value()) {
                            deviceManager_.addDevice("Host-" + result.getIpAddress(),
                                                     result.getIpAddress(), {}, true,
                                                     "Discovered on LAN");
                        }
                        latestResults_[result.getIpAddress()] = result;
                        appendProbeHistoryLocked(result);
                        alertManager_.processProbeResult(result);
                    }
                }

                const std::string summary =
                    (cancelRequested_.load() ? "Discovery cancelled: " : "Discovery complete: ") +
                    std::to_string(activeHosts) + " active host(s) on " + targetSubnet + ".0/24";
                syncStateLocked(summary);
            }
        } catch (const std::exception& ex) {
            appState_.setStatusMessage(std::string("Discovery error: ") + ex.what());
        }

        appState_.setScanning(false);
        notifyUi();
    });

    return true;
}

bool AppController::startProbeCycle() {
    std::lock_guard<std::mutex> workerLock(workerMutex_);
    if (appState_.isScanning()) {
        appState_.setStatusMessage("Operation already in progress.");
        notifyUi();
        return false;
    }

    joinWorkerLocked();

    std::vector<NetworkDevice> enabledDevices;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        enabledDevices = deviceManager_.listEnabled();
    }

    if (enabledDevices.empty()) {
        appState_.setStatusMessage("No enabled devices to probe.");
        notifyUi();
        return false;
    }

    cancelRequested_.store(false);
    lanScanner_->resetCancel();
    portScanner_->resetCancel();
    appState_.setScanning(true);
    appState_.setStatusMessage("Probing " + std::to_string(enabledDevices.size()) +
                               " enabled device(s)...");
    notifyUi();

    workerThread_ = std::thread([this, enabledDevices]() {
        try {
            std::size_t checkedCount = 0;
            for (const NetworkDevice& device : enabledDevices) {
                if (cancelRequested_.load()) {
                    break;
                }

                const Target pingTarget(device.getIpv4(), 0, Protocol::Icmp, 1000);
                const ProbeResult pingResult = pingMonitor_->check(pingTarget);
                ++checkedCount;

                {
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    latestResults_[device.getIpv4()] = pingResult;
                    appendProbeHistoryLocked(pingResult);
                    alertManager_.processProbeResult(pingResult);
                    syncStateLocked("");
                }
                notifyUi();

                if (!cancelRequested_.load() && !device.getPorts().empty()) {
                    const std::vector<ProbeResult> tcpResults =
                        portScanner_->scanPorts(device.getIpv4(), device.getPorts());

                    {
                        std::lock_guard<std::mutex> lock(controllerMutex_);
                        // Route only ICMP to AlertManager; keep TCP probes in history only.
                        for (const ProbeResult& tcpResult : tcpResults) {
                            appendProbeHistoryLocked(tcpResult);
                        }
                        syncStateLocked("");
                    }
                    notifyUi();
                }
            }

            std::lock_guard<std::mutex> lock(controllerMutex_);
            const std::string summary = (cancelRequested_.load() ? "Probe cycle cancelled after "
                                                                 : "Probe cycle complete: ") +
                                        std::to_string(checkedCount) + " device(s) checked.";
            syncStateLocked(summary);
        } catch (const std::exception& ex) {
            appState_.setStatusMessage(std::string("Probe error: ") + ex.what());
        }

        appState_.setScanning(false);
        notifyUi();
    });

    return true;
}

void AppController::cancelActiveOperation() {
    cancelRequested_.store(true);
    if (lanScanner_) {
        lanScanner_->cancel();
    }
    if (portScanner_) {
        portScanner_->cancel();
    }
    if (appState_.isScanning()) {
        appState_.setStatusMessage("Cancelling active operation...");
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
        updated = deviceManager_.updateDevice(id, name, ipv4, ports, enabled, notes);
        if (updated) {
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
