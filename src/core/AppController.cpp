#include "AppController.h"

#include "PingMonitor.h"
#include "TcpPortMonitor.h"

#include <exception>
#include <stdexcept>
#include <utility>

namespace {
constexpr std::size_t kMaxProbeHistory = 200;
constexpr std::size_t kDefaultAlertThreshold = 3;
constexpr std::size_t kLanMaxConcurrency = 32;
constexpr int kLanTimeoutMs = 500;
constexpr std::size_t kPortMaxConcurrency = 16;
constexpr int kPortTimeoutMs = 1000;
constexpr int kPingTimeoutMs = 1000;
constexpr const char* kDefaultSubnet = "192.168.1";
} // namespace

// --- Khoi tao va don dep luong nen ---

AppController::AppController(const std::string& dataDir)
    : AppController(std::make_unique<PingMonitor>(), std::make_unique<TcpPortMonitor>(), dataDir,
                    kDefaultAlertThreshold) {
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

    lanScanner_ = std::make_unique<LANScanner>(*pingMonitor_, kLanMaxConcurrency, kLanTimeoutMs);
    portScanner_ = std::make_unique<PortScanner>(*tcpMonitor_, kPortMaxConcurrency, kPortTimeoutMs);
    appState_.setActiveSubnet(kDefaultSubnet);
    appState_.setStatusMessage("Ready. Press D to discover LAN or S to probe devices.");
}

AppController::~AppController() {
    try {
        setOnStateChanged(nullptr);
        cancelActiveOperation();
        waitForBackgroundTask();
    } catch (...) {
        // Ham huy khong duoc phep nem ngoai le.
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

void AppController::finishBackgroundTaskLocked(const std::string& statusMessage) {
    appState_.setScanning(false);
    syncStateLocked(statusMessage);
}

bool AppController::isTargetDeviceValidLocked(const NetworkDevice& snapshot) const {
    const auto current = deviceManager_.findById(snapshot.getId());
    return current.has_value() && current->isEnabled() && current->getIpv4() == snapshot.getIpv4();
}

// --- Cac tac vu quet LAN va do thiet bi tren luong nen ---

void AppController::runLanDiscoveryTask(const std::string& targetSubnet,
                                        const std::string& previousSubnet, int startHost,
                                        int endHost) {
    try {
        const std::vector<ProbeResult> results =
            lanScanner_->scanSubnet(targetSubnet, startHost, endHost);

        std::size_t activeHosts = 0;
        std::lock_guard<std::mutex> lock(controllerMutex_);
        for (const ProbeResult& result : results) {
            if (!result.isResponding()) {
                continue;
            }
            ++activeHosts;
            auto existing = deviceManager_.findByIp(result.getIpAddress());
            if (!existing.has_value()) {
                try {
                    existing = deviceManager_.addDevice("Host-" + result.getIpAddress(),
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

        const std::string summary =
            (cancelRequested_.load() ? "Discovery cancelled: " : "Discovery complete: ") +
            std::to_string(activeHosts) + " active host(s) on " + targetSubnet + ".0/24";
        finishBackgroundTaskLocked(summary);
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setActiveSubnet(previousSubnet.empty() ? kDefaultSubnet : previousSubnet);
        appState_.setScanning(false);
        appState_.setStatusMessage(std::string("Discovery error: ") + ex.what());
    } catch (...) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setActiveSubnet(previousSubnet.empty() ? kDefaultSubnet : previousSubnet);
        appState_.setScanning(false);
        appState_.setStatusMessage("Discovery error: unknown exception.");
    }

    notifyUi();
}

void AppController::runProbeCycleTask(std::vector<NetworkDevice> enabledDevices) {
    try {
        std::size_t checkedCount = 0;
        std::size_t skippedPortScans = 0;
        for (const NetworkDevice& device : enabledDevices) {
            if (cancelRequested_.load()) {
                break;
            }

            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                if (!isTargetDeviceValidLocked(device)) {
                    continue;
                }
            }

            const Target pingTarget(device.getIpv4(), 0, Protocol::Icmp, kPingTimeoutMs);
            const ProbeResult pingResult = pingMonitor_->check(pingTarget);

            std::vector<std::uint16_t> portsToScan;
            bool deviceStillValid = false;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                if (isTargetDeviceValidLocked(device)) {
                    deviceStillValid = true;
                    ++checkedCount;
                    latestResults_[device.getIpv4()] = pingResult;
                    appendProbeHistoryLocked(pingResult);
                    alertManager_.processProbeResult(pingResult);
                    portsToScan = deviceManager_.findById(device.getId())->getPorts();
                    syncStateLocked("");
                }
            }
            if (deviceStillValid) {
                notifyUi();
            }

            if (!deviceStillValid || cancelRequested_.load() || portsToScan.empty()) {
                continue;
            }

            try {
                const std::vector<ProbeResult> tcpResults =
                    portScanner_->scanPorts(device.getIpv4(), portsToScan);

                bool committedTcp = false;
                {
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    if (isTargetDeviceValidLocked(device)) {
                        committedTcp = true;
                        // Chi gui ket qua ICMP vao AlertManager; TCP luu vao lich su do.
                        for (const ProbeResult& tcpResult : tcpResults) {
                            appendProbeHistoryLocked(tcpResult);
                        }
                        syncStateLocked("");
                    }
                }
                if (committedTcp) {
                    notifyUi();
                }
            } catch (const std::invalid_argument& ex) {
                ++skippedPortScans;
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setStatusMessage(std::string("TCP port scan skipped: ") + ex.what());
            }
        }

        std::lock_guard<std::mutex> lock(controllerMutex_);
        std::string summary =
            (cancelRequested_.load() ? "Probe cycle cancelled after " : "Probe cycle complete: ") +
            std::to_string(checkedCount) + " device(s) checked.";
        if (skippedPortScans > 0) {
            summary += " (" + std::to_string(skippedPortScans) + " TCP scan(s) skipped)";
        }
        finishBackgroundTaskLocked(summary);
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setScanning(false);
        appState_.setStatusMessage(std::string("Probe error: ") + ex.what());
    } catch (...) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setScanning(false);
        appState_.setStatusMessage("Probe error: unknown exception.");
    }

    notifyUi();
}

void AppController::setOnStateChanged(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(controllerMutex_);
    onStateChanged_ = std::move(callback);
}

// --- Doc va luu du lieu CSV ---

bool AppController::loadInitialData() {
    try {
        std::unique_lock<std::mutex> workerLock(workerMutex_);
        if (appState_.isScanning()) {
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                appState_.setStatusMessage("Cannot load CSV while an operation is in progress.");
            }
            workerLock.unlock();
            notifyUi();
            return false;
        }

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
                if (it == stagedLatest.end() || it->second.getProtocol() != Protocol::Icmp) {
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

        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            deviceManager_ = std::move(stagedDevices);
            latestResults_ = std::move(stagedLatest);
            probeHistory_ = std::move(stagedHistory);
            alertManager_.loadRecords(events);

            std::string message = "Loaded " + std::to_string(deviceManager_.count()) +
                                  " device(s) from " + storageService_.getDataDir();
            if (skipped > 0) {
                message += " (" + std::to_string(skipped) + " invalid/duplicate row(s) skipped)";
            }
            syncStateLocked(message);
        }

        workerLock.unlock();
        notifyUi();
        return true;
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

// --- Dieu khien quet mang va thao tac CRUD thiet bi ---

bool AppController::startLanDiscovery(const std::string& subnetPrefix, int startHost, int endHost) {
    std::unique_lock<std::mutex> workerLock(workerMutex_);
    if (appState_.isScanning()) {
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage("Operation already in progress.");
        }
        workerLock.unlock();
        notifyUi();
        return false;
    }

    joinWorkerLocked();

    const std::string previousSubnet = appState_.snapshot().getActiveSubnet();
    std::string targetSubnet = subnetPrefix;
    if (targetSubnet.empty()) {
        targetSubnet = previousSubnet;
    }
    if (targetSubnet.empty()) {
        targetSubnet = kDefaultSubnet;
    }

    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        cancelRequested_.store(false);
        lanScanner_->resetCancel();
        appState_.setActiveSubnet(targetSubnet);
        appState_.setScanning(true);
        appState_.setStatusMessage("Discovering " + targetSubnet + ".0/24...");
    }

    bool started = false;
    try {
        workerThread_ = std::thread(&AppController::runLanDiscoveryTask, this, targetSubnet,
                                    previousSubnet, startHost, endHost);
        started = true;
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setActiveSubnet(previousSubnet.empty() ? kDefaultSubnet : previousSubnet);
        appState_.setScanning(false);
        appState_.setStatusMessage(std::string("Discovery launch failed: ") + ex.what());
    } catch (...) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setActiveSubnet(previousSubnet.empty() ? kDefaultSubnet : previousSubnet);
        appState_.setScanning(false);
        appState_.setStatusMessage("Discovery launch failed: unknown error.");
    }

    workerLock.unlock();
    notifyUi();
    return started;
}

bool AppController::startProbeCycle() {
    std::unique_lock<std::mutex> workerLock(workerMutex_);
    if (appState_.isScanning()) {
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage("Operation already in progress.");
        }
        workerLock.unlock();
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
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage("No enabled devices to probe.");
        }
        workerLock.unlock();
        notifyUi();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        cancelRequested_.store(false);
        lanScanner_->resetCancel();
        portScanner_->resetCancel();
        appState_.setScanning(true);
        appState_.setStatusMessage("Probing " + std::to_string(enabledDevices.size()) +
                                   " enabled device(s)...");
    }

    bool started = false;
    try {
        workerThread_ =
            std::thread(&AppController::runProbeCycleTask, this, std::move(enabledDevices));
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

    workerLock.unlock();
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
                alertManager_.removeByIp(existing->getIpv4());
            }
            if (!enabled) {
                latestResults_.erase(ipv4);
                alertManager_.removeByIp(ipv4);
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
                alertManager_.removeByIp(existing->getIpv4());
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
