#include "StatisticsManager.h"
#include "StorageService.h"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

// ============================================================
// Test fixture: tao thu muc tam rieng cho moi test
// ============================================================
class StorageStatsCases : public ::testing::Test {
protected:
    std::filesystem::path dataDir_;

    void SetUp() override {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();

        dataDir_ = std::filesystem::temp_directory_path() /
                   ("network_monitor_storage_stats_" + std::to_string(stamp));

        std::filesystem::create_directories(dataDir_);
    }

    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(dataDir_, error);
    }

    void writeFile(const std::string& fileName, const std::string& content) const {
        std::ofstream file(dataDir_ / fileName, std::ios::binary);

        ASSERT_TRUE(file.is_open());

        file << content;

        ASSERT_TRUE(file.good());
    }
};

// ============================================================
// 1. STORAGE SERVICE - DEVICES
// ============================================================

TEST_F(StorageStatsCases, DevicesCsvRoundTrip) {
    StorageService storage(dataDir_.string());

    std::vector<NetworkDevice> devices;
    devices.emplace_back(1, "Gateway", "192.168.1.1", std::vector<std::uint16_t>{80, 443}, true,
                         "Default gateway, web admin");
    devices.emplace_back(2, "Guest", "192.168.1.2", std::vector<std::uint16_t>{}, false,
                         "Disabled device");

    ASSERT_TRUE(storage.saveDevices(devices));

    const auto loaded = storage.loadDevices();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getId(), 1);
    EXPECT_EQ(loaded[0].getName(), "Gateway");
    EXPECT_EQ(loaded[0].getIpv4(), "192.168.1.1");
    EXPECT_EQ(loaded[0].getPorts(), (std::vector<std::uint16_t>{80, 443}));
    EXPECT_TRUE(loaded[0].isEnabled());
    EXPECT_EQ(loaded[0].getNotes(), "Default gateway, web admin");

    EXPECT_EQ(loaded[1].getId(), 2);
    EXPECT_FALSE(loaded[1].isEnabled());
}

// ============================================================
// 2. STORAGE SERVICE - PROBES
// ============================================================

TEST_F(StorageStatsCases, ProbesCsvRoundTrip) {
    StorageService storage(dataDir_.string());

    std::vector<ProbeResult> probes;

    probes.emplace_back("192.168.1.10", 443, Protocol::Tcp, ProbeStatus::Responding, 12.5,
                        "2026-12-08T10:00:00Z", "");

    probes.emplace_back("192.168.1.20", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0,
                        "2026-12-08T10:01:00Z", "Probe timeout");

    ASSERT_TRUE(storage.saveProbes(probes));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.10");
    EXPECT_EQ(loaded[0].getPort(), 443);
    EXPECT_EQ(loaded[0].getProtocol(), Protocol::Tcp);
    EXPECT_EQ(loaded[0].getStatus(), ProbeStatus::Responding);
    EXPECT_DOUBLE_EQ(loaded[0].getRttMs(), 12.5);

    EXPECT_EQ(loaded[1].getStatus(), ProbeStatus::Timeout);
    EXPECT_EQ(loaded[1].getErrorDetail(), "Probe timeout");
}

// ============================================================
// 3. STORAGE SERVICE - EVENTS
// ============================================================

TEST_F(StorageStatsCases, EventsCsvRoundTrip) {
    StorageService storage(dataDir_.string());

    std::vector<AlertRecord> events;

    events.emplace_back("192.168.1.10", "High RTT, threshold exceeded", "2026-12-08T10:00:00Z",
                        AlertStatus::Active);

    events.emplace_back("192.168.1.20", "Device recovered", "2026-12-08T10:05:00Z",
                        AlertStatus::Resolved);

    ASSERT_TRUE(storage.saveEvents(events));

    const auto loaded = storage.loadEvents();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.10");
    EXPECT_EQ(loaded[0].getMessage(), "High RTT, threshold exceeded");
    EXPECT_TRUE(loaded[0].isActive());

    EXPECT_EQ(loaded[1].getIpAddress(), "192.168.1.20");
    EXPECT_FALSE(loaded[1].isActive());
}

// ============================================================
// 4. STORAGE SERVICE - MISSING FILES
// ============================================================

TEST_F(StorageStatsCases, MissingCsvFilesReturnEmptyResults) {
    StorageService storage(dataDir_.string());

    EXPECT_TRUE(storage.loadDevices().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);

    EXPECT_TRUE(storage.loadProbes().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);

    EXPECT_TRUE(storage.loadEvents().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);
}

// ============================================================
// 5. STORAGE SERVICE - CSV VALIDATION, BOM, DUPLICATES
// ============================================================

TEST_F(StorageStatsCases, LoadDevicesSkipsInvalidRowsAndSupportsBom) {
    StorageService storage(dataDir_.string());

    const std::string csv = "\xEF\xBB\xBF"
                            "id,name,ipv4,ports,enabled,notes\n"
                            "1,Gateway,192.168.1.1,80;443,1,\"Default gateway, web admin\"\n"
                            "1,DuplicateId,192.168.1.2,80,1,duplicate id\n"
                            "2,DuplicateIp,192.168.1.1,80,1,duplicate ip\n"
                            "3,BadIp,999.1.1.1,80,1,bad ip\n"
                            "4,PortZero,192.168.1.4,80;0,1,bad port\n"
                            "5,TrailingPort,192.168.1.5,80;,1,bad port\n"
                            "6,Disabled,192.168.1.6,,0,disabled device\n";

    writeFile("devices.csv", csv);

    const auto loaded = storage.loadDevices();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getId(), 1);
    EXPECT_EQ(loaded[0].getNotes(), "Default gateway, web admin");

    EXPECT_EQ(loaded[1].getId(), 6);
    EXPECT_FALSE(loaded[1].isEnabled());

    EXPECT_EQ(storage.getLastSkippedRowCount(), 5U);
}

// ============================================================
// 6. STORAGE SERVICE - RESET SKIPPED ROW COUNT
// ============================================================

TEST_F(StorageStatsCases, EachLoadResetsSkippedRowCount) {
    StorageService storage(dataDir_.string());

    writeFile("devices.csv", "id,name,ipv4,ports,enabled,notes\n"
                             "bad,Router,192.168.1.1,80,1,invalid id\n");

    EXPECT_TRUE(storage.loadDevices().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 1U);

    writeFile("probes.csv", "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail\n");

    EXPECT_TRUE(storage.loadProbes().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);
}

// ============================================================
// 7. STORAGE SERVICE - READ ERROR
// ============================================================

TEST_F(StorageStatsCases, LoadingCsvPathThatIsDirectoryThrows) {
    StorageService storage(dataDir_.string());

    std::filesystem::create_directory(dataDir_ / "devices.csv");

    EXPECT_THROW(storage.loadDevices(), std::runtime_error);
}

// ============================================================
// 8. STATISTICS MANAGER - DEVICE COUNTS AND RTT
// ============================================================

TEST(StatisticsManagerCases, ComputeCountsEnabledDevicesAndValidProbes) {
    StatisticsManager manager;

    std::vector<NetworkDevice> devices;

    devices.emplace_back(1, "Online", "192.168.1.1", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(2, "Offline", "192.168.1.2", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(3, "Disabled", "192.168.1.3", std::vector<std::uint16_t>{80}, false);

    devices.emplace_back(4, "Not Probed", "192.168.1.4", std::vector<std::uint16_t>{80}, true);

    std::map<std::string, ProbeResult> latestResults;

    latestResults.emplace("192.168.1.1", ProbeResult("192.168.1.1", 80, Protocol::Tcp,
                                                     ProbeStatus::Responding, 10.0));

    latestResults.emplace(
        "192.168.1.2", ProbeResult("192.168.1.2", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0));

    latestResults.emplace(
        "192.168.1.3", ProbeResult("192.168.1.3", 80, Protocol::Tcp, ProbeStatus::Responding, 5.0));

    const NetworkStats stats = manager.compute(devices, latestResults);

    EXPECT_EQ(stats.getTotalDevices(), 4U);
    EXPECT_EQ(stats.getOnlineCount(), 1U);
    EXPECT_EQ(stats.getOfflineCount(), 1U);
    EXPECT_EQ(stats.getTotalProbes(), 2U);
    EXPECT_EQ(stats.getRespondingProbes(), 1U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 50.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), 10.0);
    EXPECT_DOUBLE_EQ(stats.getMinRttMs(), 10.0);
    EXPECT_DOUBLE_EQ(stats.getMaxRttMs(), 10.0);
}

// ============================================================
// 9. STATISTICS MANAGER - DISABLED DEVICE AND DUPLICATE IP
// ============================================================

TEST(StatisticsManagerCases, DisabledFirstDuplicateIpIsCountedOnlyInTotal) {
    StatisticsManager manager;

    std::vector<NetworkDevice> devices;

    devices.emplace_back(1, "Disabled", "192.168.1.10", std::vector<std::uint16_t>{80}, false);

    devices.emplace_back(2, "Enabled duplicate", "192.168.1.10", std::vector<std::uint16_t>{80},
                         true);

    std::map<std::string, ProbeResult> latestResults;

    latestResults.emplace("192.168.1.10", ProbeResult("192.168.1.10", 80, Protocol::Tcp,
                                                      ProbeStatus::Responding, 10.0));

    const NetworkStats stats = manager.compute(devices, latestResults);

    EXPECT_EQ(stats.getTotalDevices(), 1U);
    EXPECT_EQ(stats.getOnlineCount(), 0U);
    EXPECT_EQ(stats.getOfflineCount(), 0U);
    EXPECT_EQ(stats.getTotalProbes(), 0U);
    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), -1.0);
}

// ============================================================
// 10. STATISTICS MANAGER - DEVICE WITHOUT PROBE
// ============================================================

TEST(StatisticsManagerCases, EnabledDeviceWithoutProbeIsNotOffline) {
    StatisticsManager manager;

    std::vector<NetworkDevice> devices;

    devices.emplace_back(1, "Not Probed", "192.168.1.10", std::vector<std::uint16_t>{80}, true);

    const std::map<std::string, ProbeResult> latestResults;

    const NetworkStats stats = manager.compute(devices, latestResults);

    EXPECT_EQ(stats.getTotalDevices(), 1U);
    EXPECT_EQ(stats.getOnlineCount(), 0U);
    EXPECT_EQ(stats.getOfflineCount(), 0U);
    EXPECT_EQ(stats.getTotalProbes(), 0U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), -1.0);
    EXPECT_FALSE(stats.hasMeanRtt());
}

// ============================================================
// 11. STATISTICS MANAGER - MEAN RTT
// ============================================================

TEST(StatisticsManagerCases, ComputeMeanRttIgnoresInvalidAndNonRespondingResults) {
    StatisticsManager manager;

    std::vector<ProbeResult> results;

    results.emplace_back("192.168.1.1", 80, Protocol::Tcp, ProbeStatus::Responding, 10.0);

    results.emplace_back("192.168.1.2", 80, Protocol::Tcp, ProbeStatus::Responding, 20.0);

    results.emplace_back("192.168.1.3", 80, Protocol::Tcp, ProbeStatus::Timeout, 100.0);

    results.emplace_back("192.168.1.4", 80, Protocol::Tcp, ProbeStatus::Responding, -1.0);

    results.emplace_back("192.168.1.5", 80, Protocol::Tcp, ProbeStatus::Responding,
                         std::numeric_limits<double>::infinity());

    EXPECT_DOUBLE_EQ(manager.computeMeanRtt(results), 15.0);
}

// ============================================================
// 12. STATISTICS MANAGER - RESPONSE RATE
// ============================================================

TEST(StatisticsManagerCases, ComputeResponseRateCountsRespondingResults) {
    StatisticsManager manager;

    std::vector<ProbeResult> results;

    results.emplace_back("192.168.1.1", 80, Protocol::Tcp, ProbeStatus::Responding, 10.0);

    results.emplace_back("192.168.1.2", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0);

    results.emplace_back("192.168.1.3", 80, Protocol::Tcp, ProbeStatus::Responding, -1.0);

    EXPECT_NEAR(manager.computeResponseRate(results), 66.6666667, 0.0001);
    EXPECT_DOUBLE_EQ(manager.computeResponseRate({}), 0.0);
}
