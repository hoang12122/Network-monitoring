#include "AlertManager.h"
#include "AlertRecord.h"
#include "AppController.h"
#include "LANScanner.h"
#include "PortScanner.h"
#include "SimulationMonitor.h"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

class ThrowingMonitor : public NetworkMonitor {
public:
    ProbeResult check(const Target&) override {
        throw std::runtime_error("simulated probe failure");
    }

    std::string name() const override {
        return "ThrowingMonitor";
    }
};

} // namespace

TEST(LANScannerCases, ScanSubnetPreservesOrderAndValidatesInputs) {
    SimulationMonitor monitor;
    monitor.setResponseForIp("192.168.10.2", ProbeResult("192.168.10.2", 0, Protocol::Icmp,
                                                         ProbeStatus::Responding, 5.0));

    LANScanner scanner(monitor, 4, 100);
    const std::vector<ProbeResult> results = scanner.scanSubnet("192.168.10", 1, 3);
    ASSERT_EQ(results.size(), 3U);
    EXPECT_EQ(results[0].getIpAddress(), "192.168.10.1");
    EXPECT_EQ(results[0].getStatus(), ProbeStatus::NoReply);
    EXPECT_EQ(results[1].getIpAddress(), "192.168.10.2");
    EXPECT_EQ(results[1].getStatus(), ProbeStatus::Responding);
    EXPECT_EQ(results[2].getIpAddress(), "192.168.10.3");

    for (const std::string& badPrefix :
         {std::string(""), std::string("192.168"), std::string("010.000.001"),
          std::string("256.1.1"), std::string("192.168.1."), std::string("192.168.1.1")}) {
        EXPECT_THROW(scanner.scanSubnet(badPrefix, 1, 2), std::invalid_argument);
    }

    EXPECT_THROW(scanner.scanSubnet("192.168.1", 0, 2), std::invalid_argument);
    EXPECT_THROW(scanner.scanSubnet("192.168.1", 1, 255), std::invalid_argument);
    EXPECT_THROW(scanner.scanSubnet("192.168.1", 10, 5), std::invalid_argument);
}

TEST(LANScannerCases, ScanHostsValidatesIpv4HandlesCancelAndMonitorExceptions) {
    SimulationMonitor monitor;
    LANScanner scanner(monitor, 0, 0);

    EXPECT_TRUE(scanner.scanHosts({}).empty());
    EXPECT_THROW(scanner.scanHosts({"192.168.1.1", "bad-ip"}), std::invalid_argument);
    EXPECT_THROW(scanner.scanHosts({"192.168.01.1"}), std::invalid_argument);

    scanner.cancel();
    EXPECT_TRUE(scanner.isCancelled());
    EXPECT_TRUE(scanner.scanHosts({"192.168.1.1"}).empty());
    EXPECT_TRUE(scanner.scanSubnet("bad", 1, 2).empty());

    scanner.resetCancel();
    EXPECT_FALSE(scanner.isCancelled());

    ThrowingMonitor throwing;
    LANScanner safeScanner(throwing, 999, 50);
    const std::vector<ProbeResult> errorResults = safeScanner.scanHosts({"192.168.1.5"});
    ASSERT_EQ(errorResults.size(), 1U);
    EXPECT_EQ(errorResults[0].getStatus(), ProbeStatus::Error);
    EXPECT_EQ(errorResults[0].getErrorDetail(), "simulated probe failure");
}

TEST(PortScannerCases, ScanPortsValidatesInputsHandlesCancelAndMonitorExceptions) {
    SimulationMonitor monitor;
    monitor.setResponseForTarget(
        "192.168.1.20", 443,
        ProbeResult("192.168.1.20", 443, Protocol::Tcp, ProbeStatus::Responding, 2.5));

    PortScanner scanner(monitor, 4, 100);
    EXPECT_TRUE(scanner.scanPorts("192.168.1.20", {}).empty());
    EXPECT_THROW(scanner.scanPorts("bad-ip", {80}), std::invalid_argument);
    EXPECT_THROW(scanner.scanPorts("999.0.0.1", {80}), std::invalid_argument);
    EXPECT_THROW(scanner.scanPorts("192.168.1.20", {80, 0}), std::invalid_argument);

    const std::vector<ProbeResult> results = scanner.scanPorts("192.168.1.20", {80, 443});
    ASSERT_EQ(results.size(), 2U);
    EXPECT_EQ(results[0].getPort(), 80);
    EXPECT_EQ(results[0].getStatus(), ProbeStatus::NoReply);
    EXPECT_EQ(results[1].getPort(), 443);
    EXPECT_EQ(results[1].getStatus(), ProbeStatus::Responding);

    scanner.cancel();
    EXPECT_TRUE(scanner.isCancelled());
    EXPECT_TRUE(scanner.scanPorts("bad-ip", {80}).empty());
    scanner.resetCancel();
    EXPECT_FALSE(scanner.isCancelled());

    ThrowingMonitor throwing;
    PortScanner safeScanner(throwing, 100, 50);
    const std::vector<ProbeResult> errorResults = safeScanner.scanPorts("192.168.1.20", {22});
    ASSERT_EQ(errorResults.size(), 1U);
    EXPECT_EQ(errorResults[0].getStatus(), ProbeStatus::Error);
    EXPECT_EQ(errorResults[0].getErrorDetail(), "simulated probe failure");
}

TEST(AlertRecordCases, ConstructorsAndStatusSetterWork) {
    AlertRecord active("192.168.1.10", "Timed out", "2026-12-13T10:00:00Z");
    EXPECT_EQ(active.getIpAddress(), "192.168.1.10");
    EXPECT_EQ(active.getMessage(), "Timed out");
    EXPECT_EQ(active.getTimestamp(), "2026-12-13T10:00:00Z");
    EXPECT_EQ(active.getStatus(), AlertStatus::Active);
    EXPECT_TRUE(active.isActive());

    active.setStatus(AlertStatus::Resolved);
    EXPECT_EQ(active.getStatus(), AlertStatus::Resolved);
    EXPECT_FALSE(active.isActive());

    const AlertRecord resolved("192.168.1.11", "Recovered", "2026-12-13T10:05:00Z",
                               AlertStatus::Resolved);
    EXPECT_FALSE(resolved.isActive());
}

TEST(AlertManagerCases, ThresholdSuppressionRecoveryAndHighRttWork) {
    AlertManager manager(3, 150.0);
    EXPECT_EQ(manager.getFailureThreshold(), 3U);
    EXPECT_DOUBLE_EQ(manager.getHighRttThresholdMs(), 150.0);

    const ProbeResult timeout("192.168.1.50", 0, Protocol::Icmp, ProbeStatus::Timeout, -1.0,
                              "2026-12-13T10:00:00Z", "No echo");
    EXPECT_FALSE(manager.processProbeResult(timeout));
    EXPECT_EQ(manager.getConsecutiveFailures("192.168.1.50"), 1U);
    EXPECT_FALSE(manager.processProbeResult(timeout));
    EXPECT_EQ(manager.getConsecutiveFailures("192.168.1.50"), 2U);
    EXPECT_TRUE(manager.processProbeResult(timeout));
    EXPECT_TRUE(manager.hasActiveAlert("192.168.1.50"));
    EXPECT_FALSE(manager.processProbeResult(timeout)); // duplicate active alert suppressed
    EXPECT_EQ(manager.getActiveAlerts().size(), 1U);

    // Recovery erases failureCounts_ and marks alert Resolved.
    const ProbeResult healthy("192.168.1.50", 0, Protocol::Icmp, ProbeStatus::Responding, 12.0,
                              "2026-12-13T10:01:00Z");
    EXPECT_TRUE(manager.processProbeResult(healthy));
    EXPECT_FALSE(manager.hasActiveAlert("192.168.1.50"));
    EXPECT_EQ(manager.getConsecutiveFailures("192.168.1.50"), 0U);
    ASSERT_EQ(manager.getRecords().size(), 1U);
    EXPECT_EQ(manager.getRecords()[0].getTimestamp(), "2026-12-13T10:01:00Z");

    // High RTT also increments consecutive failures toward threshold.
    const ProbeResult slow("192.168.1.60", 0, Protocol::Icmp, ProbeStatus::Responding, 220.0,
                           "2026-12-13T10:02:00Z");
    EXPECT_FALSE(manager.processProbeResult(slow));
    EXPECT_FALSE(manager.processProbeResult(slow));
    EXPECT_TRUE(manager.processProbeResult(slow));
    EXPECT_TRUE(manager.hasActiveAlert("192.168.1.60"));

    // Blank recovery timestamp keeps original alert timestamp via setStatus().
    EXPECT_TRUE(manager.recordRecovery("192.168.1.60", "  "));
    EXPECT_EQ(manager.getRecords()[1].getTimestamp(), "2026-12-13T10:02:00Z");
    EXPECT_FALSE(manager.getRecords()[1].isActive());
}

TEST(AlertManagerCases, LoadRecordsFiltersInvalidRowsDeduplicatesAndRemoveByIpWorks) {
    AlertManager manager(2, 200.0);
    manager.recordFailure("192.168.1.1", "Old failure", "2026-12-13T09:00:00Z");

    const std::vector<AlertRecord> input{
        AlertRecord("bad-ip", "Invalid IP", "2026-12-13T10:00:00Z", AlertStatus::Active),
        AlertRecord("192.168.1.10", "   ", "2026-12-13T10:00:00Z", AlertStatus::Active),
        AlertRecord("192.168.1.10", "Missing ts", "", AlertStatus::Active),
        AlertRecord("192.168.1.10", "First active", "2026-12-13T10:00:00Z", AlertStatus::Active),
        AlertRecord("192.168.1.10", "Duplicate active", "2026-12-13T10:01:00Z",
                    AlertStatus::Active),
        AlertRecord("192.168.1.10", "Past resolved", "2026-12-13T09:00:00Z", AlertStatus::Resolved),
    };

    manager.loadRecords(input);
    EXPECT_EQ(manager.getConsecutiveFailures("192.168.1.1"), 0U);
    ASSERT_EQ(manager.getRecords().size(), 2U);
    EXPECT_EQ(manager.getRecords()[0].getMessage(), "First active");
    EXPECT_EQ(manager.getRecords()[1].getStatus(), AlertStatus::Resolved);

    EXPECT_TRUE(manager.removeByIp("192.168.1.10"));
    EXPECT_FALSE(manager.removeByIp("192.168.1.10"));
    EXPECT_TRUE(manager.getRecords().empty());

    manager.recordFailure("192.168.1.2", "Err", "2026-12-13T10:00:00Z");
    manager.clear();
    EXPECT_EQ(manager.getConsecutiveFailures("192.168.1.2"), 0U);
    EXPECT_TRUE(manager.getRecords().empty());
}

TEST(AlertManagerCases, AppControllerClearsAlertsWhenDeviceRemovedOrIpChanged) {
    auto pingSim = std::make_unique<SimulationMonitor>();
    auto tcpSim = std::make_unique<SimulationMonitor>();
    pingSim->setResponseForIp("192.168.1.77", ProbeResult("192.168.1.77", 0, Protocol::Icmp,
                                                          ProbeStatus::Timeout, -1.0, "ts"));
    pingSim->setResponseForIp("192.168.1.88", ProbeResult("192.168.1.88", 0, Protocol::Icmp,
                                                          ProbeStatus::Timeout, -1.0, "ts"));

    const std::filesystem::path tempDir =
        std::filesystem::temp_directory_path() /
        ("netmon_scan_alert_controller_test_" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    {
        AppController controller(std::move(pingSim), std::move(tcpSim), tempDir.string(), 1);
        const NetworkDevice d1 = controller.addDevice("NodeA", "192.168.1.77");
        const NetworkDevice d2 = controller.addDevice("NodeB", "192.168.1.88");

        ASSERT_TRUE(controller.startProbeCycle());
        controller.waitForBackgroundTask();
        EXPECT_EQ(controller.getSnapshot().getAlerts().size(), 2U);

        EXPECT_TRUE(controller.updateDevice(d1.getId(), "NodeA", "192.168.1.78", {}, true, ""));
        ASSERT_EQ(controller.getSnapshot().getAlerts().size(), 1U);
        EXPECT_EQ(controller.getSnapshot().getAlerts()[0].getIpAddress(), "192.168.1.88");

        EXPECT_TRUE(controller.removeDevice(d2.getId()));
        EXPECT_TRUE(controller.getSnapshot().getAlerts().empty());
    }
    std::error_code removeError;
    std::filesystem::remove_all(tempDir, removeError);
}
