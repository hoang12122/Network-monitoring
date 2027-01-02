#include "AppController.h"

#include "MonitoringEngine.h"
#include "NetworkOperations.h"
#include "PingMonitor.h"
#include "TcpPortMonitor.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/ScanScope.h"

#include <exception>
#include <stdexcept>
#include <utility>

namespace {
constexpr std::size_t kMaxProbeHistory = 4096;
constexpr std::size_t kDefaultAlertThreshold = 3;
constexpr std::size_t kLanMaxConcurrency = 32;
constexpr int kLanTimeoutMs = 500;
constexpr std::size_t kPortMaxConcurrency = 16;
constexpr int kPortTimeoutMs = 1000;
constexpr int kPingTimeoutMs = 1000;
constexpr const char* kDefaultSubnet = "192.168.1";

// "192.168.1" is the older way to write 192.168.1.0/24.
std::string discoveryScope(const std::string& subnet) {
    return subnet.find('/') == std::string::npos ? subnet + ".0/24" : subnet;
}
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
        std::vector<ProbeResult> results;
        if (targetSubnet.find('/') != std::string::npos) {
            const auto cidr = netops::Cidr::parse(targetSubnet);
            if (!cidr || !netops::NetworkEnvironment::collect().allowedDiscovery(*cidr)) {
                throw std::invalid_argument(
                    "CIDR is not an observed local scope or exceeds host limit");
            }
            results = lanScanner_->scanHosts(cidr->hosts());
        } else {
            // Retain legacy /24 API for existing tests and callers.
            results = lanScanner_->scanSubnet(targetSubnet, startHost, endHost);
        }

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
            std::to_string(activeHosts) + " active host(s) on " + targetSubnet +
            (targetSubnet.find('/') == std::string::npos ? ".0/24" : "");
        // Written down first: a caller may end the program as soon as the scan is over.
        eyehorus::AuditLog(storageService_.getDataDir())
            .write("discover", discoveryScope(targetSubnet),
                   cancelRequested_.load() ? "failed" : "done", summary);
        finishBackgroundTaskLocked(summary);
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        appState_.setActiveSubnet(previousSubnet.empty() ? kDefaultSubnet : previousSubnet);
        appState_.setScanning(false);
        appState_.setStatusMessage(std::string("Discovery error: ") + ex.what());
        try {
            eyehorus::AuditLog(storageService_.getDataDir())
                .write("discover", discoveryScope(targetSubnet), "failed", ex.what());
        } catch (const std::exception&) {
            // The start is on record; the failure is shown on the screen.
        }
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
        std::size_t journalFailures = 0;
        std::vector<ProbeResult> cycleProbes;
        std::vector<eyehorus::LegacyDevice> cycleInventory;
        bool canPublish = true;
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            const auto all = deviceManager_.listAll();
            if (all.size() > 256)
                canPublish = false;
            else
                for (const auto& d : all)
                    cycleInventory.push_back(
                        {d.getId(), d.getName(), d.getIpv4(), d.isEnabled(), d.getPorts()});
        }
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
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                if (!isTargetDeviceValidLocked(device) || cancelRequested_.load()) {
                    continue;
                }
                portsToScan = deviceManager_.findById(device.getId())->getPorts();
            }

            std::vector<ProbeResult> tcpResults;
            if (!portsToScan.empty() && !cancelRequested_.load()) {
                try {
                    tcpResults = portScanner_->scanPorts(device.getIpv4(), portsToScan);
                } catch (const std::invalid_argument&) {
                    ++skippedPortScans;
                }
            }
            std::shared_ptr<netops::SnmpMonitor> snmp;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                const auto it = snmpMonitors_.find(device.getId());
                if (!cancelRequested_.load() && isTargetDeviceValidLocked(device) &&
                    it != snmpMonitors_.end() &&
                    it->second->profile().address() == device.getIpv4())
                    snmp = it->second;
            }
            std::optional<netops::SnmpReading> reading;
            if (snmp && !cancelRequested_.load())
                reading = snmp->poll(1000);
            bool committed = false;
            {
                std::lock_guard<std::mutex> lock(controllerMutex_);
                if (!cancelRequested_.load() && isTargetDeviceValidLocked(device) &&
                    deviceManager_.findById(device.getId())->getPorts() == portsToScan) {
                    // Publish one coherent ICMP/TCP device cycle, not intermediate results.
                    ++checkedCount;
                    latestResults_[device.getIpv4()] = pingResult;
                    appendProbeHistoryLocked(pingResult);
                    for (const auto& tcpResult : tcpResults) {
                        appendProbeHistoryLocked(tcpResult);
                    }
                    alertManager_.processProbeResult(nethealth::HealthEvaluator::hostAlertSample(
                        pingResult, portsToScan, tcpResults));
                    if (reading && snmpMonitors_.count(device.getId()) &&
                        snmpMonitors_.at(device.getId()) == snmp) {
                        appendProbeHistoryLocked(ProbeResult(device.getIpv4(), 161, Protocol::Snmp,
                                                             reading->status(), reading->rttMs(),
                                                             currentIsoTimestamp(), "SNMP health"));
                    } else {
                        reading.reset();
                    }
                    syncStateLocked("");
                    committed = true;
                }
            }
            if (committed) {
                if (canPublish) {
                    // Capture committed measurements before any history truncation.
                    // ICMP/TCP only; SNMP remains in the operations journal.
                    if (tcpResults.size() != portsToScan.size() || cycleProbes.size() >= 65536 ||
                        tcpResults.size() > 65536 - cycleProbes.size() - 1 ||
                        portsToScan != device.getPorts()) {
                        canPublish = false;
                        cycleProbes.clear();
                    } else {
                        cycleProbes.push_back(pingResult);
                        cycleProbes.insert(cycleProbes.end(), tcpResults.begin(), tcpResults.end());
                    }
                }
                const auto error = netops::OperationsJournal::record(storageService_.getDataDir(),
                                                                     pingResult, tcpResults);
                if (!error.empty()) {
                    ++journalFailures;
                    std::lock_guard<std::mutex> lock(controllerMutex_);
                    appState_.setStatusMessage("Long-term journal: " + error);
                }
                if (reading) {
                    const auto& profile = snmp->profile();
                    const auto cpuValue = reading->value(netops::SnmpMetric::CpuPercent);
                    const auto cpu = cpuValue && profile.cpuIndex()
                                         ? std::optional<double>(static_cast<double>(*cpuValue))
                                         : std::nullopt;
                    const auto ram =
                        profile.memoryIndex() ? reading->memoryPercent() : std::nullopt;
                    const auto snmpError = netops::OperationsJournal::recordSnmpHealth(
                        storageService_.getDataDir(), profile.address(), profile.cpuIndex(),
                        profile.memoryIndex(), reading->status(), cpu, ram);
                    if (!snmpError.empty())
                        ++journalFailures;
                }
                notifyUi();
            }
        }

        std::lock_guard<std::mutex> lock(controllerMutex_);
        std::string summary =
            (cancelRequested_.load() ? "Probe cycle cancelled after " : "Probe cycle complete: ") +
            std::to_string(checkedCount) + " device(s) checked.";
        if (skippedPortScans > 0) {
            summary += " (" + std::to_string(skippedPortScans) + " TCP scan(s) skipped)";
        }
        if (journalFailures > 0) {
            summary += " Journal unavailable/write errors: " + std::to_string(journalFailures);
        }
        const auto finalInventory = deviceManager_.listAll();
        if (finalInventory.size() != cycleInventory.size())
            canPublish = false;
        if (canPublish) {
            for (std::size_t i = 0; i < finalInventory.size(); ++i) {
                const auto& d = finalInventory[i];
                const auto& before = cycleInventory[i];
                if (d.getId() != before.id || d.getName() != before.label ||
                    d.getIpv4() != before.address || d.isEnabled() != before.enabled ||
                    d.getPorts() != before.ports) {
                    canPublish = false;
                    break;
                }
            }
        }
        if (canPublish && !cancelRequested_.load() && checkedCount == enabledDevices.size() &&
            skippedPortScans == 0 && !cycleProbes.empty()) {
            completedProbeCycle_.publish(std::move(cycleInventory), std::move(cycleProbes));
            summary += " | Completed cycle #" + std::to_string(completedProbeCycle_.sequence());
        } else {
            summary += " | Cycle not published (incomplete, changed inventory or limit)";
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
            } else if (probe.getProtocol() == Protocol::Tcp) {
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
            snmpMonitors_.clear();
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

    try {
        eyehorus::ScanScope::authorise(storageService_.getDataDir(), "discover",
                                       discoveryScope(targetSubnet));
    } catch (const std::exception& ex) {
        {
            std::lock_guard<std::mutex> lock(controllerMutex_);
            appState_.setStatusMessage(ex.what());
        }
        workerLock.unlock();
        notifyUi();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        cancelRequested_.store(false);
        lanScanner_->resetCancel();
        appState_.setActiveSubnet(targetSubnet);
        appState_.setScanning(true);
        appState_.setStatusMessage(
            "Discovering " + targetSubnet +
            (targetSubnet.find('/') == std::string::npos ? ".0/24..." : "..."));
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

bool AppController::configureSnmp(const netops::SnmpProfile& profile,
                                  std::unique_ptr<netops::SnmpBackend> backend) {
    std::lock_guard<std::mutex> workerLock(workerMutex_);
    if (appState_.isScanning() || !backend)
        return false;
    joinWorkerLocked();
    std::lock_guard<std::mutex> lock(controllerMutex_);
    const auto device = deviceManager_.findByIp(profile.address());
    if (!device || !device->isEnabled() ||
        (snmpMonitors_.size() >= 32 && !snmpMonitors_.count(device->getId())))
        return false;
    snmpMonitors_[device->getId()] =
        std::make_shared<netops::SnmpMonitor>(profile, std::move(backend));
    return true;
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
            if (!enabled || (existing && existing->getIpv4() != ipv4))
                snmpMonitors_.erase(id);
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
            snmpMonitors_.erase(id);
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

std::size_t AppController::clearResolvedAlerts() {
    std::size_t removed = 0;
    {
        std::lock_guard<std::mutex> lock(controllerMutex_);
        removed = alertManager_.removeResolved();
        syncStateLocked("Removed " + std::to_string(removed) + " resolved alert(s).");
    }
    notifyUi();
    return removed;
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
