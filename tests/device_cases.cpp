#include "AppState.h"
#include "DeviceManager.h"
#include "NetworkDevice.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

TEST(NetworkDeviceCases, DefaultConstructorInitializesSafeDefaults) {
    const NetworkDevice device;
    EXPECT_EQ(device.getId(), 0);
    EXPECT_TRUE(device.getName().empty());
    EXPECT_TRUE(device.getIpv4().empty());
    EXPECT_TRUE(device.getPorts().empty());
    EXPECT_TRUE(device.isEnabled());
    EXPECT_TRUE(device.getNotes().empty());
}

TEST(NetworkDeviceCases, ParameterizedConstructorAndGettersWork) {
    const std::vector<std::uint16_t> ports{22, 80, 443};
    const NetworkDevice device(7, "Core Router", "192.168.1.1", ports, false, "Gateway node");

    EXPECT_EQ(device.getId(), 7);
    EXPECT_EQ(device.getName(), "Core Router");
    EXPECT_EQ(device.getIpv4(), "192.168.1.1");
    EXPECT_EQ(device.getPorts(), ports);
    EXPECT_FALSE(device.isEnabled());
    EXPECT_EQ(device.getNotes(), "Gateway node");
}

TEST(NetworkDeviceCases, ValidAndInvalidIpv4AddressesAreClassifiedCorrectly) {
    EXPECT_TRUE(NetworkDevice::isValidIPv4("0.0.0.0"));
    EXPECT_TRUE(NetworkDevice::isValidIPv4("127.0.0.1"));
    EXPECT_TRUE(NetworkDevice::isValidIPv4("192.168.1.10"));
    EXPECT_TRUE(NetworkDevice::isValidIPv4("255.255.255.255"));

    EXPECT_FALSE(NetworkDevice::isValidIPv4(""));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.1.1.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.1."));
    EXPECT_FALSE(NetworkDevice::isValidIPv4(".192.168.1.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192..168.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("256.0.0.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("01.2.3.4"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.00.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.1.01"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("192.168.1.a"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4("-1.0.0.1"));
    EXPECT_FALSE(NetworkDevice::isValidIPv4(" 192.168.1.1"));
}

TEST(NetworkDeviceCases, ConstructorAndSettersRejectBlankNameOrInvalidIpv4) {
    EXPECT_THROW(NetworkDevice(1, "", "192.168.1.1"), std::invalid_argument);
    EXPECT_THROW(NetworkDevice(1, "   \t\n", "192.168.1.1"), std::invalid_argument);
    EXPECT_THROW(NetworkDevice(1, "Router", "999.168.1.1"), std::invalid_argument);

    NetworkDevice device(1, "Router", "192.168.1.1");
    EXPECT_THROW(device.setName("   "), std::invalid_argument);
    EXPECT_THROW(device.setIpv4("not-an-ip"), std::invalid_argument);
    EXPECT_EQ(device.getName(), "Router");
    EXPECT_EQ(device.getIpv4(), "192.168.1.1");

    device.setId(42);
    device.setName("Updated");
    device.setIpv4("10.0.0.2");
    device.setPorts({8080});
    device.setEnabled(false);
    device.setNotes("Lab");
    EXPECT_EQ(device.getId(), 42);
    EXPECT_EQ(device.getName(), "Updated");
    EXPECT_EQ(device.getIpv4(), "10.0.0.2");
    EXPECT_EQ(device.getPorts(), (std::vector<std::uint16_t>{8080}));
    EXPECT_FALSE(device.isEnabled());
    EXPECT_EQ(device.getNotes(), "Lab");
}

TEST(DeviceManagerCases, AddDeviceAssignsIdsAndRejectsDuplicateIp) {
    DeviceManager manager;
    const NetworkDevice first = manager.addDevice("Gateway", "192.168.1.1", {80}, true, "Primary");
    const NetworkDevice second = manager.addDevice("DNS", "192.168.1.2", {53}, false, "Resolver");

    EXPECT_EQ(first.getId(), 1);
    EXPECT_EQ(second.getId(), 2);
    EXPECT_EQ(manager.count(), 2U);

    EXPECT_THROW(manager.addDevice("Duplicate", "192.168.1.1"), std::invalid_argument);
    EXPECT_THROW(manager.addDevice("   ", "192.168.1.3"), std::invalid_argument);
    EXPECT_THROW(manager.addDevice("BadIp", "192.168.1.999"), std::invalid_argument);
    EXPECT_EQ(manager.count(), 2U);
}

TEST(DeviceManagerCases, AddExistingDeviceValidatesAndAdvancesNextId) {
    DeviceManager manager;
    EXPECT_FALSE(manager.addExistingDevice(NetworkDevice(0, "ZeroId", "192.168.1.1")));
    EXPECT_FALSE(manager.addExistingDevice(NetworkDevice(-2, "NegId", "192.168.1.1")));
    EXPECT_FALSE(manager.addExistingDevice(NetworkDevice()));

    EXPECT_TRUE(manager.addExistingDevice(NetworkDevice(10, "Imported", "192.168.1.10")));
    EXPECT_FALSE(manager.addExistingDevice(NetworkDevice(10, "DupId", "192.168.1.11")));
    EXPECT_FALSE(manager.addExistingDevice(NetworkDevice(11, "DupIp", "192.168.1.10")));

    const NetworkDevice next = manager.addDevice("Next", "192.168.1.12");
    EXPECT_EQ(next.getId(), 11);
    EXPECT_EQ(manager.count(), 2U);
}

TEST(DeviceManagerCases, UpdateDeviceEnforcesValidationAndUniqueness) {
    DeviceManager manager;
    const NetworkDevice dev1 = manager.addDevice("Alpha", "192.168.1.1", {80}, true, "First");
    const NetworkDevice dev2 = manager.addDevice("Beta", "192.168.1.2", {443}, true, "Second");

    EXPECT_FALSE(manager.updateDevice(999, "Ghost", "192.168.1.9", {}, true, ""));
    EXPECT_THROW(manager.updateDevice(dev1.getId(), "Alpha", dev2.getIpv4(), {80}, true, ""),
                 std::invalid_argument);
    EXPECT_THROW(manager.updateDevice(dev1.getId(), "   ", "192.168.1.1", {80}, true, ""),
                 std::invalid_argument);

    EXPECT_TRUE(manager.updateDevice(dev1.getId(), "Alpha-New", "192.168.1.1", {22, 80}, false,
                                     "Updated note"));
    const auto loaded = manager.findById(dev1.getId());
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->getName(), "Alpha-New");
    EXPECT_EQ(loaded->getPorts(), (std::vector<std::uint16_t>{22, 80}));
    EXPECT_FALSE(loaded->isEnabled());
    EXPECT_EQ(loaded->getNotes(), "Updated note");
}

TEST(DeviceManagerCases, LookupRemoveSearchAndClearBehaveCorrectly) {
    DeviceManager manager;
    const NetworkDevice dev1 =
        manager.addDevice("Gateway Router", "192.168.1.1", {80}, true, "Main Uplink");
    manager.addDevice("Backup NAS", "192.168.1.20", {445}, false, "Storage");
    manager.addDevice("Web Server", "10.0.0.5", {443}, true, "DMZ host");

    EXPECT_TRUE(manager.findById(dev1.getId()).has_value());
    EXPECT_FALSE(manager.findById(404).has_value());
    EXPECT_TRUE(manager.findByIp("10.0.0.5").has_value());
    EXPECT_FALSE(manager.findByIp("10.0.0.99").has_value());

    EXPECT_EQ(manager.search("").size(), 3U);
    EXPECT_EQ(manager.search("ROUTER").size(), 1U);
    EXPECT_EQ(manager.search("10.0.0").size(), 1U);
    EXPECT_EQ(manager.search("dmz").size(), 1U);
    EXPECT_TRUE(manager.search("nonexistent").empty());

    EXPECT_EQ(manager.listAll().size(), 3U);
    EXPECT_EQ(manager.listEnabled().size(), 2U);

    EXPECT_TRUE(manager.removeByIp("192.168.1.20"));
    EXPECT_FALSE(manager.removeByIp("192.168.1.20"));
    EXPECT_TRUE(manager.removeDevice(dev1.getId()));
    EXPECT_FALSE(manager.removeDevice(dev1.getId()));
    EXPECT_EQ(manager.count(), 1U);

    manager.clear();
    EXPECT_EQ(manager.count(), 0U);
    EXPECT_EQ(manager.addDevice("Fresh", "192.168.1.50").getId(), 1);
}

TEST(AppStateCases, SelectionClampsOnEmptyResizeAndMoveBounds) {
    AppState state;
    EXPECT_FALSE(state.isScanning());
    EXPECT_EQ(state.getSelectedIndex(), 0U);

    state.setSelectedIndex(5);
    EXPECT_EQ(state.getSelectedIndex(), 0U);
    state.moveSelection(3);
    EXPECT_EQ(state.getSelectedIndex(), 0U);

    std::vector<NetworkDevice> three{
        NetworkDevice(1, "One", "192.168.1.1"),
        NetworkDevice(2, "Two", "192.168.1.2"),
        NetworkDevice(3, "Three", "192.168.1.3"),
    };
    state.setDevices(three);
    state.setSelectedIndex(10);
    EXPECT_EQ(state.getSelectedIndex(), 2U);

    state.moveSelection(std::numeric_limits<int>::max());
    EXPECT_EQ(state.getSelectedIndex(), 2U);
    state.moveSelection(std::numeric_limits<int>::min());
    EXPECT_EQ(state.getSelectedIndex(), 0U);
    state.moveSelection(1);
    EXPECT_EQ(state.getSelectedIndex(), 1U);

    state.setDevices({three[0]});
    EXPECT_EQ(state.getSelectedIndex(), 0U);
}

TEST(AppStateCases, SnapshotStoresAllStateFields) {
    AppState state;
    const NetworkDevice dev(1, "Gateway", "192.168.1.1");
    const ProbeResult probe("192.168.1.1", 0, Protocol::Icmp, ProbeStatus::Responding, 4.5,
                            "2026-12-13T00:00:00Z");
    const AlertRecord alert("192.168.1.1", "High RTT", "2026-12-13T00:00:00Z");
    const NetworkStats stats(1, 1, 0, 1, 1, 100.0, 4.5, 4.5, 4.5);

    state.setDevices({dev});
    state.updateProbeResult(probe);
    state.setAlerts({alert});
    state.setStats(stats);
    state.setScanning(true);
    state.setStatusMessage("Scanning subnet");
    state.setActiveSubnet("10.10.0");

    const AppSnapshot snap = state.snapshot();
    EXPECT_EQ(snap.getDevices().size(), 1U);
    EXPECT_EQ(snap.getLatestProbes().size(), 1U);
    EXPECT_EQ(snap.getRecentProbes().size(), 1U);
    EXPECT_EQ(snap.getAlerts().size(), 1U);
    EXPECT_EQ(snap.getStats().getOnlineCount(), 1U);
    EXPECT_TRUE(snap.isScanning());
    EXPECT_EQ(snap.getStatusMessage(), "Scanning subnet");
    EXPECT_EQ(snap.getActiveSubnet(), "10.10.0");

    state.setLatestProbes({});
    state.setRecentProbes({});
    state.setScanning(false);
    EXPECT_TRUE(state.snapshot().getLatestProbes().empty());
    EXPECT_TRUE(state.snapshot().getRecentProbes().empty());
    EXPECT_FALSE(state.isScanning());
}

TEST(AppStateCases, ConcurrentUpdatesAndSnapshotsDoNotCrashOrCorrupt) {
    AppState state;
    state.setDevices({
        NetworkDevice(1, "N1", "192.168.1.1"),
        NetworkDevice(2, "N2", "192.168.1.2"),
    });

    std::atomic<bool> done{false};
    std::thread writer([&]() {
        for (int i = 0; i < 200; ++i) {
            state.setScanning(i % 2 == 0);
            state.moveSelection(i % 2 == 0 ? 1 : -1);
            state.updateProbeResult(ProbeResult("192.168.1.1", 0, Protocol::Icmp,
                                                ProbeStatus::Responding, static_cast<double>(i),
                                                "2026-12-13T00:00:00Z"));
            state.setStatusMessage("Step " + std::to_string(i));
        }
        done.store(true);
    });

    while (!done.load()) {
        const AppSnapshot snap = state.snapshot();
        EXPECT_EQ(snap.getDevices().size(), 2U);
        EXPECT_LT(snap.getSelectedIndex(), 2U);
    }
    writer.join();
    EXPECT_EQ(state.snapshot().getRecentProbes().size(), 200U);
}
