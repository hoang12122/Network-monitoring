
#include "StatisticsManager.h"
#include "StorageService.h"
#include "Types.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <string>
#include <vector>

// ============================================================
// TEST FIXTURE
// Tao thu muc tam rieng cho tung test.
// ============================================================

class StorageStatsCases : public ::testing::Test {
protected:
    std::filesystem::path dataDir_;

    void SetUp() override {
        static std::atomic<int> sequence{0};

        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();

        const int uniqueId = sequence.fetch_add(1);

        dataDir_ = std::filesystem::temp_directory_path() /
                   ("network_monitor_storage_stats_" + std::to_string(stamp) + "_" +
                    std::to_string(uniqueId));

        std::filesystem::create_directories(dataDir_);
    }

    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(dataDir_, error);
    }

    // Ghi file CSV. Tra ve false neu ghi that bai.
    bool writeFile(const std::string& fileName, const std::string& content) const {
        std::ofstream file(dataDir_ / fileName, std::ios::binary);

        if (!file.is_open()) {
            return false;
        }

        file << content;
        file.close();

        return file.good();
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
    EXPECT_EQ(loaded[1].getName(), "Guest");
    EXPECT_EQ(loaded[1].getIpv4(), "192.168.1.2");
    EXPECT_FALSE(loaded[1].isEnabled());
}

// ============================================================
// 2. STORAGE SERVICE - DEVICES OVERWRITE
// ============================================================

TEST_F(StorageStatsCases, SaveDevicesOverwritesPreviousFile) {
    StorageService storage(dataDir_.string());

    std::vector<NetworkDevice> first;

    first.emplace_back(1, "Old Device", "192.168.1.1", std::vector<std::uint16_t>{80}, true);

    std::vector<NetworkDevice> second;

    second.emplace_back(2, "New Device", "192.168.1.2", std::vector<std::uint16_t>{443}, true);

    ASSERT_TRUE(storage.saveDevices(first));
    ASSERT_TRUE(storage.saveDevices(second));

    const auto loaded = storage.loadDevices();

    ASSERT_EQ(loaded.size(), 1U);
    EXPECT_EQ(loaded[0].getId(), 2);
    EXPECT_EQ(loaded[0].getName(), "New Device");
    EXPECT_EQ(loaded[0].getIpv4(), "192.168.1.2");
}

// ============================================================
// 3. STORAGE SERVICE - DEVICE VALIDATION, BOM, DUPLICATES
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

    ASSERT_TRUE(writeFile("devices.csv", csv));

    const auto loaded = storage.loadDevices();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getId(), 1);
    EXPECT_EQ(loaded[0].getNotes(), "Default gateway, web admin");

    EXPECT_EQ(loaded[1].getId(), 6);
    EXPECT_FALSE(loaded[1].isEnabled());

    EXPECT_EQ(storage.getLastSkippedRowCount(), 5U);
}

// ============================================================
// 4. STORAGE SERVICE - PROBES ROUND TRIP
// ============================================================

TEST_F(StorageStatsCases, ProbesCsvRoundTrip) {
    StorageService storage(dataDir_.string());

    std::vector<ProbeResult> probes;

    probes.emplace_back("192.168.1.10", 0, Protocol::Icmp, ProbeStatus::Responding, 12.5,
                        "2026-12-08T10:00:00Z", "");

    probes.emplace_back("192.168.1.20", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0,
                        "2026-12-08T10:01:00Z", "Probe timeout");

    ASSERT_TRUE(storage.saveProbes(probes));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.10");
    EXPECT_EQ(loaded[0].getPort(), 0);
    EXPECT_EQ(loaded[0].getProtocol(), Protocol::Icmp);
    EXPECT_EQ(loaded[0].getStatus(), ProbeStatus::Responding);
    EXPECT_DOUBLE_EQ(loaded[0].getRttMs(), 12.5);
    EXPECT_EQ(loaded[0].getTimestamp(), "2026-12-08T10:00:00Z");

    EXPECT_EQ(loaded[1].getIpAddress(), "192.168.1.20");
    EXPECT_EQ(loaded[1].getPort(), 80);
    EXPECT_EQ(loaded[1].getProtocol(), Protocol::Tcp);
    EXPECT_EQ(loaded[1].getStatus(), ProbeStatus::Timeout);
    EXPECT_DOUBLE_EQ(loaded[1].getRttMs(), -1.0);
    EXPECT_EQ(loaded[1].getTimestamp(), "2026-12-08T10:01:00Z");
    EXPECT_EQ(loaded[1].getErrorDetail(), "Probe timeout");
}

// ============================================================
// 5. STORAGE SERVICE - PROBES OVERWRITE
// ============================================================

TEST_F(StorageStatsCases, SaveProbesOverwritesPreviousFile) {
    StorageService storage(dataDir_.string());

    std::vector<ProbeResult> first;

    first.emplace_back("192.168.1.1", 80, Protocol::Tcp, ProbeStatus::Responding, 10.0);

    std::vector<ProbeResult> second;

    second.emplace_back("192.168.1.2", 443, Protocol::Tcp, ProbeStatus::Responding, 20.0);

    ASSERT_TRUE(storage.saveProbes(first));
    ASSERT_TRUE(storage.saveProbes(second));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 1U);
    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.2");
    EXPECT_EQ(loaded[0].getPort(), 443);
    EXPECT_DOUBLE_EQ(loaded[0].getRttMs(), 20.0);
}

// ============================================================
// 6. STORAGE SERVICE - NON-FINITE RTT AND N/A
// ============================================================

TEST_F(StorageStatsCases, SaveProbesHandlesNaNInfinityAndNegativeZero) {
    StorageService storage(dataDir_.string());

    std::vector<ProbeResult> probes;

    probes.emplace_back("192.168.1.1", 80, Protocol::Tcp, ProbeStatus::Responding,
                        std::numeric_limits<double>::quiet_NaN());

    probes.emplace_back("192.168.1.2", 80, Protocol::Tcp, ProbeStatus::Responding,
                        std::numeric_limits<double>::infinity());

    probes.emplace_back("192.168.1.3", 80, Protocol::Tcp, ProbeStatus::Responding, -0.0);

    probes.emplace_back("192.168.1.4", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0);

    ASSERT_TRUE(storage.saveProbes(probes));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 4U);

    // NaN duoc luu thanh N/A va doc lai thanh -1.0.
    EXPECT_DOUBLE_EQ(loaded[0].getRttMs(), -1.0);

    // Infinity duoc luu thanh N/A va doc lai thanh -1.0.
    EXPECT_DOUBLE_EQ(loaded[1].getRttMs(), -1.0);

    // -0.0 duoc chuan hoa thanh 0.0.
    EXPECT_DOUBLE_EQ(loaded[2].getRttMs(), 0.0);

    // RTT khong hop le/N/A duoc doc thanh -1.0.
    EXPECT_DOUBLE_EQ(loaded[3].getRttMs(), -1.0);
}

// ============================================================
// 7. STORAGE SERVICE - LOAD PROBES INVALID ROWS
// ============================================================

TEST_F(StorageStatsCases, LoadProbesSkipsInvalidRows) {
    StorageService storage(dataDir_.string());

    const std::string csv =
        "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail\n"
        "192.168.1.1,80," +
        protocolToString(Protocol::Tcp) + "," + probeStatusToString(ProbeStatus::Responding) +
        ",10.5,2026-12-08T10:00:00Z,\n"
        "192.168.1.2,0," +
        protocolToString(Protocol::Icmp) + "," + probeStatusToString(ProbeStatus::NoReply) +
        ",N/A,2026-12-08T10:01:00Z,\n"
        "bad-ip,80,TCP,RESPONDING,10.0,time,\n"
        "192.168.1.3,70000,TCP,RESPONDING,10.0,time,\n"
        "192.168.1.4,80,INVALID,RESPONDING,10.0,time,\n"
        "192.168.1.5,80,TCP,INVALID,10.0,time,\n"
        "192.168.1.6,80,TCP,RESPONDING,not-a-number,time,\n"
        "192.168.1.7,80\n"
        "192.168.1.8,80,TCP,RESPONDING,10.0,\"broken quote\n";

    ASSERT_TRUE(writeFile("probes.csv", csv));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.1");
    EXPECT_DOUBLE_EQ(loaded[0].getRttMs(), 10.5);

    EXPECT_EQ(loaded[1].getIpAddress(), "192.168.1.2");
    EXPECT_EQ(loaded[1].getProtocol(), Protocol::Icmp);
    EXPECT_EQ(loaded[1].getPort(), 0);
    EXPECT_DOUBLE_EQ(loaded[1].getRttMs(), -1.0);

    EXPECT_EQ(storage.getLastSkippedRowCount(), 7U);
}

// ============================================================
// 8. STORAGE SERVICE - EVENTS ROUND TRIP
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
    EXPECT_EQ(loaded[0].getTimestamp(), "2026-12-08T10:00:00Z");
    EXPECT_EQ(loaded[0].getStatus(), AlertStatus::Active);
    EXPECT_TRUE(loaded[0].isActive());

    EXPECT_EQ(loaded[1].getIpAddress(), "192.168.1.20");
    EXPECT_EQ(loaded[1].getMessage(), "Device recovered");
    EXPECT_EQ(loaded[1].getTimestamp(), "2026-12-08T10:05:00Z");
    EXPECT_EQ(loaded[1].getStatus(), AlertStatus::Resolved);
    EXPECT_FALSE(loaded[1].isActive());
}

// ============================================================
// 9. STORAGE SERVICE - EVENTS OVERWRITE
// ============================================================

TEST_F(StorageStatsCases, SaveEventsOverwritesPreviousFile) {
    StorageService storage(dataDir_.string());

    std::vector<AlertRecord> first;

    first.emplace_back("192.168.1.1", "Old event", "2026-12-08T10:00:00Z", AlertStatus::Active);

    std::vector<AlertRecord> second;

    second.emplace_back("192.168.1.2", "New event", "2026-12-08T11:00:00Z", AlertStatus::Resolved);

    ASSERT_TRUE(storage.saveEvents(first));
    ASSERT_TRUE(storage.saveEvents(second));

    const auto loaded = storage.loadEvents();

    ASSERT_EQ(loaded.size(), 1U);
    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.2");
    EXPECT_EQ(loaded[0].getMessage(), "New event");
    EXPECT_FALSE(loaded[0].isActive());
}

// ============================================================
// 10. STORAGE SERVICE - LOAD EVENTS INVALID ROWS
// ============================================================

TEST_F(StorageStatsCases, LoadEventsSkipsInvalidRows) {
    StorageService storage(dataDir_.string());

    const std::string csv = "ip_address,message,timestamp,status\n"
                            "192.168.1.1,Device offline,2026-12-08T10:00:00Z,ACTIVE\n"
                            "192.168.1.2,Device recovered,2026-12-08T10:05:00Z,RESOLVED\n"
                            "bad-ip,Invalid IP,2026-12-08T10:00:00Z,ACTIVE\n"
                            "192.168.1.3,,2026-12-08T10:00:00Z,ACTIVE\n"
                            "192.168.1.4,Missing timestamp,,ACTIVE\n"
                            "192.168.1.5,Invalid status,2026-12-08T10:00:00Z,UNKNOWN\n"
                            "192.168.1.6,Missing fields\n"
                            "192.168.1.7,\"Broken quote\n";

    ASSERT_TRUE(writeFile("events.csv", csv));

    const auto loaded = storage.loadEvents();

    ASSERT_EQ(loaded.size(), 2U);

    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.1");
    EXPECT_TRUE(loaded[0].isActive());

    EXPECT_EQ(loaded[1].getIpAddress(), "192.168.1.2");
    EXPECT_FALSE(loaded[1].isActive());

    EXPECT_EQ(storage.getLastSkippedRowCount(), 6U);
}

// ============================================================
// 11. STORAGE SERVICE - MISSING FILES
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
// 12. STORAGE SERVICE - RESET SKIPPED ROW COUNT
// ============================================================

TEST_F(StorageStatsCases, EachLoadResetsSkippedRowCount) {
    StorageService storage(dataDir_.string());

    ASSERT_TRUE(writeFile("devices.csv", "id,name,ipv4,ports,enabled,notes\n"
                                         "bad,Router,192.168.1.1,80,1,invalid id\n"));

    EXPECT_TRUE(storage.loadDevices().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 1U);

    ASSERT_TRUE(
        writeFile("probes.csv", "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail\n"));

    EXPECT_TRUE(storage.loadProbes().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);

    ASSERT_TRUE(writeFile("events.csv", "ip_address,message,timestamp,status\n"
                                        "bad-ip,Invalid event,2026-12-08T10:00:00Z,ACTIVE\n"));

    EXPECT_TRUE(storage.loadEvents().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 1U);

    ASSERT_TRUE(writeFile("devices.csv", "id,name,ipv4,ports,enabled,notes\n"));

    EXPECT_TRUE(storage.loadDevices().empty());
    EXPECT_EQ(storage.getLastSkippedRowCount(), 0U);
}

// ============================================================
// 13. STORAGE SERVICE - READ ERROR
// ============================================================

TEST_F(StorageStatsCases, LoadingCsvPathThatIsDirectoryThrows) {
    StorageService storage(dataDir_.string());

    std::filesystem::create_directory(dataDir_ / "devices.csv");
    std::filesystem::create_directory(dataDir_ / "probes.csv");
    std::filesystem::create_directory(dataDir_ / "events.csv");

    EXPECT_THROW(storage.loadDevices(), std::runtime_error);
    EXPECT_THROW(storage.loadProbes(), std::runtime_error);
    EXPECT_THROW(storage.loadEvents(), std::runtime_error);
}

// ============================================================
// 14. STATISTICS MANAGER - COUNTS AND RTT
// ============================================================

TEST(StatisticsManagerCases, ComputeCountsEnabledDevicesAndValidProbes) {
    StatisticsManager manager;

    std::vector<NetworkDevice> devices;

    devices.emplace_back(1, "Online", "192.168.1.1", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(2, "Offline", "192.168.1.2", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(3, "Disabled", "192.168.1.3", std::vector<std::uint16_t>{80}, false);

    devices.emplace_back(4, "Not Probed", "192.168.1.4", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(5, "Zero RTT", "192.168.1.5", std::vector<std::uint16_t>{80}, true);

    devices.emplace_back(6, "High RTT", "192.168.1.6", std::vector<std::uint16_t>{80}, true);

    std::map<std::string, ProbeResult> latestResults;

    latestResults.emplace("192.168.1.1", ProbeResult("192.168.1.1", 80, Protocol::Tcp,
                                                     ProbeStatus::Responding, 10.0));

    latestResults.emplace(
        "192.168.1.2", ProbeResult("192.168.1.2", 80, Protocol::Tcp, ProbeStatus::Timeout, -1.0));

    latestResults.emplace(
        "192.168.1.3", ProbeResult("192.168.1.3", 80, Protocol::Tcp, ProbeStatus::Responding, 5.0));

    latestResults.emplace(
        "192.168.1.5", ProbeResult("192.168.1.5", 80, Protocol::Tcp, ProbeStatus::Responding, 0.0));

    latestResults.emplace("192.168.1.6", ProbeResult("192.168.1.6", 80, Protocol::Tcp,
                                                     ProbeStatus::Responding, 20.0));

    const NetworkStats stats = manager.compute(devices, latestResults);

    EXPECT_EQ(stats.getTotalDevices(), 6U);
    EXPECT_EQ(stats.getOnlineCount(), 3U);
    EXPECT_EQ(stats.getOfflineCount(), 1U);
    EXPECT_EQ(stats.getTotalProbes(), 4U);
    EXPECT_EQ(stats.getRespondingProbes(), 3U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 75.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), 10.0);
    EXPECT_DOUBLE_EQ(stats.getMinRttMs(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMaxRttMs(), 20.0);
}

// ============================================================
// 15. STATISTICS MANAGER - DISABLED FIRST DUPLICATE IP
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
    EXPECT_EQ(stats.getRespondingProbes(), 0U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), -1.0);
}

// ============================================================
// 16. STATISTICS MANAGER - ENABLED DEVICE WITHOUT PROBE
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
    EXPECT_EQ(stats.getRespondingProbes(), 0U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), -1.0);
    EXPECT_DOUBLE_EQ(stats.getMinRttMs(), -1.0);
    EXPECT_DOUBLE_EQ(stats.getMaxRttMs(), -1.0);

    EXPECT_FALSE(stats.hasMeanRtt());
}

// ============================================================
// 17. STATISTICS MANAGER - EMPTY INPUT
// ============================================================

TEST(StatisticsManagerCases, EmptyInputReturnsDefaultStatistics) {
    StatisticsManager manager;

    const NetworkStats stats = manager.compute({}, {});

    EXPECT_EQ(stats.getTotalDevices(), 0U);
    EXPECT_EQ(stats.getOnlineCount(), 0U);
    EXPECT_EQ(stats.getOfflineCount(), 0U);
    EXPECT_EQ(stats.getTotalProbes(), 0U);
    EXPECT_EQ(stats.getRespondingProbes(), 0U);

    EXPECT_DOUBLE_EQ(stats.getResponseRatePercent(), 0.0);
    EXPECT_DOUBLE_EQ(stats.getMeanRttMs(), -1.0);
    EXPECT_DOUBLE_EQ(stats.getMinRttMs(), -1.0);
    EXPECT_DOUBLE_EQ(stats.getMaxRttMs(), -1.0);

    EXPECT_FALSE(stats.hasMeanRtt());

    EXPECT_DOUBLE_EQ(manager.computeMeanRtt({}), -1.0);
    EXPECT_DOUBLE_EQ(manager.computeResponseRate({}), 0.0);
}

// ============================================================
// 18. STATISTICS MANAGER - MEAN RTT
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

    results.emplace_back("192.168.1.6", 80, Protocol::Tcp, ProbeStatus::Responding,
                         std::numeric_limits<double>::quiet_NaN());

    EXPECT_DOUBLE_EQ(manager.computeMeanRtt(results), 15.0);
}

// ============================================================
// 19. STATISTICS MANAGER - RESPONSE RATE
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

// ============================================================
// 20. STORAGE SERVICE - EDGE CASES (TCP PORT 0, OVERFLOW, PRE-HEADER WHITESPACE)
// ============================================================

TEST_F(StorageStatsCases, LoadProbesRejectsTcpPortZeroAndRttOverflowAndPreHeaderWhitespace) {
    StorageService storage(dataDir_.string());

    const std::string overflowRtt(400, '9');
    const std::string underflowRtt = "0." + std::string(400, '0') + "1";
    const std::string csv = "   \t \n"
                            "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail\n"
                            "192.168.1.1,0,TCP,RESPONDING,10.0,2026-12-08T10:00:00Z,\n"
                            "192.168.1.2,0,ICMP,RESPONDING,5.0,2026-12-08T10:00:00Z,\n"
                            "192.168.1.3,80,TCP,RESPONDING," +
                            overflowRtt +
                            ",2026-12-08T10:00:00Z,\n"
                            "192.168.1.4,80,TCP,RESPONDING," +
                            underflowRtt + ",2026-12-08T10:00:00Z,\n";

    ASSERT_TRUE(writeFile("probes.csv", csv));

    const auto loaded = storage.loadProbes();

    ASSERT_EQ(loaded.size(), 1U);
    EXPECT_EQ(loaded[0].getIpAddress(), "192.168.1.2");
    EXPECT_EQ(loaded[0].getProtocol(), Protocol::Icmp);
    EXPECT_EQ(loaded[0].getPort(), 0);
    EXPECT_EQ(storage.getLastSkippedRowCount(), 3U);
}
