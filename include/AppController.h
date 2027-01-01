#pragma once

#include "AlertManager.h"
#include "AppState.h"
#include "DeviceManager.h"
#include "LANScanner.h"
#include "NetworkMonitor.h"
#include "PortScanner.h"
#include "SnmpMonitor.h"
#include "StatisticsManager.h"
#include "StorageService.h"
#include "eye_horus/CyclePublication.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Dieu phoi giua giao dien, luong quet nen, canh bao, thong ke va luu CSV.
class AppController {
private:
    std::unique_ptr<NetworkMonitor> pingMonitor_;
    std::unique_ptr<NetworkMonitor> tcpMonitor_;
    DeviceManager deviceManager_;
    AlertManager alertManager_;
    StatisticsManager statisticsManager_;
    StorageService storageService_;
    AppState appState_;
    std::unique_ptr<LANScanner> lanScanner_;
    std::unique_ptr<PortScanner> portScanner_;

    mutable std::mutex controllerMutex_;
    mutable std::mutex workerMutex_;
    std::thread workerThread_;
    std::atomic<bool> cancelRequested_{false};
    std::function<void()> onStateChanged_;
    std::vector<ProbeResult> probeHistory_;
    eyehorus::CyclePublication completedProbeCycle_;
    std::map<std::string, ProbeResult> latestResults_;
    std::map<int, std::shared_ptr<netops::SnmpMonitor>> snmpMonitors_;

    // Cac ham noi bo chay tren luong nen va dong bo AppState.
    void joinWorkerLocked();
    void notifyUi();
    void appendProbeHistoryLocked(const ProbeResult& result);
    void syncStateLocked(const std::string& statusMessage);
    void finishBackgroundTaskLocked(const std::string& statusMessage);
    bool isTargetDeviceValidLocked(const NetworkDevice& snapshot) const;
    void runLanDiscoveryTask(const std::string& targetSubnet, const std::string& previousSubnet,
                             int startHost, int endHost);
    void runProbeCycleTask(std::vector<NetworkDevice> enabledDevices);

public:
    explicit AppController(const std::string& dataDir = "data");

    AppController(std::unique_ptr<NetworkMonitor> pingMonitor,
                  std::unique_ptr<NetworkMonitor> tcpMonitor, const std::string& dataDir = "data",
                  std::size_t alertFailureThreshold = 3);

    ~AppController();
    AppController(const AppController&) = delete;
    AppController& operator=(const AppController&) = delete;
    AppController(AppController&&) = delete;
    AppController& operator=(AppController&&) = delete;

    void setOnStateChanged(std::function<void()> callback);

    bool loadInitialData();
    bool saveAllData();

    bool startLanDiscovery(const std::string& subnetPrefix = "", int startHost = 1,
                           int endHost = 254);
    bool startProbeCycle();
    std::uint64_t completedProbeSequence() const {
        return completedProbeCycle_.sequence();
    }
    std::optional<eyehorus::PublishedCycle> completedProbeCycleAfter(std::uint64_t sequence) const {
        return completedProbeCycle_.after(sequence);
    }
    // Explicit, session-only read-only profile for an enabled configured device.
    bool configureSnmp(const netops::SnmpProfile& profile,
                       std::unique_ptr<netops::SnmpBackend> backend);
    void cancelActiveOperation();

    NetworkDevice addDevice(const std::string& name, const std::string& ipv4,
                            const std::vector<std::uint16_t>& ports = {}, bool enabled = true,
                            const std::string& notes = "");

    bool updateDevice(int id, const std::string& name, const std::string& ipv4,
                      const std::vector<std::uint16_t>& ports, bool enabled,
                      const std::string& notes);

    bool removeDevice(int id);
    std::vector<NetworkDevice> searchDevices(const std::string& query) const;

    // Keeps open alerts; returns how many closed ones were removed.
    std::size_t clearResolvedAlerts();
    void refreshState();
    void waitForBackgroundTask();
    AppSnapshot getSnapshot() const;

    void moveSelection(int delta);
    void setSelectedIndex(std::size_t index);
    const std::string& getDataDir() const;
    std::string getActiveSubnet() const;
    bool isOperationRunning() const;
};
