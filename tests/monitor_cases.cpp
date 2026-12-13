#include "LANScanner.h"
#include "NetworkDevice.h"
#include "NetworkMonitor.h"
#include "PingMonitor.h"
#include "SimulationMonitor.h"
#include "TcpPortMonitor.h"
#include "Types.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

bool isValidUtcIsoTimestamp(const std::string& ts) {
    if (ts.size() != 20) {
        return false;
    }
    if (ts[4] != '-' || ts[7] != '-' || ts[10] != 'T' || ts[13] != ':' || ts[16] != ':' ||
        ts[19] != 'Z') {
        return false;
    }
    const std::vector<std::size_t> digitIndices = {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18};
    for (std::size_t idx : digitIndices) {
        if (!std::isdigit(static_cast<unsigned char>(ts[idx]))) {
            return false;
        }
    }
    return true;
}

} // namespace

// ============================================================
// Types.h helper tests (implemented in src/monitoring/NetworkMonitor.cpp)
// ============================================================

TEST(TypesHelpersTest, ProtocolStringConversionRoundTrip) {
    EXPECT_EQ(protocolToString(Protocol::Icmp), "ICMP");
    EXPECT_EQ(protocolToString(Protocol::Tcp), "TCP");

    EXPECT_EQ(stringToProtocol("ICMP"), Protocol::Icmp);
    EXPECT_EQ(stringToProtocol("icmp"), Protocol::Icmp);
    EXPECT_EQ(stringToProtocol("Icmp"), Protocol::Icmp);

    EXPECT_EQ(stringToProtocol("TCP"), Protocol::Tcp);
    EXPECT_EQ(stringToProtocol("tcp"), Protocol::Tcp);
    EXPECT_EQ(stringToProtocol("Tcp"), Protocol::Tcp);

    EXPECT_EQ(stringToProtocol(""), Protocol::Icmp);
    EXPECT_EQ(stringToProtocol("UDP"), Protocol::Icmp);
    EXPECT_EQ(stringToProtocol("unknown"), Protocol::Icmp);
}

TEST(TypesHelpersTest, ProbeStatusStringConversionRoundTrip) {
    EXPECT_EQ(probeStatusToString(ProbeStatus::Responding), "RESPONDING");
    EXPECT_EQ(probeStatusToString(ProbeStatus::NoReply), "NO_REPLY");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Refused), "REFUSED");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Timeout), "TIMEOUT");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Error), "ERROR");

    EXPECT_EQ(stringToProbeStatus("RESPONDING"), ProbeStatus::Responding);
    EXPECT_EQ(stringToProbeStatus("responding"), ProbeStatus::Responding);
    EXPECT_EQ(stringToProbeStatus("NO_REPLY"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("no_reply"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("NOREPLY"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("noreply"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("REFUSED"), ProbeStatus::Refused);
    EXPECT_EQ(stringToProbeStatus("refused"), ProbeStatus::Refused);
    EXPECT_EQ(stringToProbeStatus("TIMEOUT"), ProbeStatus::Timeout);
    EXPECT_EQ(stringToProbeStatus("timeout"), ProbeStatus::Timeout);
    EXPECT_EQ(stringToProbeStatus("ERROR"), ProbeStatus::Error);
    EXPECT_EQ(stringToProbeStatus("error"), ProbeStatus::Error);

    EXPECT_EQ(stringToProbeStatus(""), ProbeStatus::Error);
    EXPECT_EQ(stringToProbeStatus("INVALID_STATUS"), ProbeStatus::Error);
}

TEST(TypesHelpersTest, CurrentIsoTimestampProducesUtcIso8601Format) {
    const std::string ts = currentIsoTimestamp();
    EXPECT_TRUE(isValidUtcIsoTimestamp(ts)) << "Unexpected timestamp format: " << ts;
}

// ============================================================
// SimulationMonitor tests
// ============================================================

TEST(SimulationMonitorTest, NameAndPolymorphicDispatch) {
    std::unique_ptr<NetworkMonitor> monitor = std::make_unique<SimulationMonitor>();
    EXPECT_EQ(monitor->name(), "SimulationMonitor");

    const Target target("10.0.0.1", 0, Protocol::Icmp, 500);
    const ProbeResult result = monitor->check(target);
    EXPECT_EQ(result.getStatus(), ProbeStatus::NoReply);
    EXPECT_EQ(result.getIpAddress(), "10.0.0.1");
    EXPECT_EQ(result.getPort(), 0U);
    EXPECT_EQ(result.getProtocol(), Protocol::Icmp);
}

TEST(SimulationMonitorTest, UnconfiguredTargetReturnsNoReplyWithSyncedFields) {
    SimulationMonitor sim;
    const Target target("192.168.50.9", 443, Protocol::Tcp, 250);
    const ProbeResult result = sim.check(target);

    EXPECT_EQ(result.getIpAddress(), "192.168.50.9");
    EXPECT_EQ(result.getPort(), 443U);
    EXPECT_EQ(result.getProtocol(), Protocol::Tcp);
    EXPECT_EQ(result.getStatus(), ProbeStatus::NoReply);
    EXPECT_LT(result.getRttMs(), 0.0);
    EXPECT_FALSE(result.hasValidRtt());
    EXPECT_FALSE(result.isResponding());
    EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
    EXPECT_FALSE(result.getErrorDetail().empty());
}

TEST(SimulationMonitorTest, PrecedenceOrderQueueThenTargetThenIpAndMetadataSync) {
    SimulationMonitor sim;

    // Configure IP-wide rule with mismatched metadata to verify Target synchronization.
    sim.setResponseForIp("10.0.0.1", ProbeResult("9.9.9.9", 9999, Protocol::Icmp,
                                                 ProbeStatus::Responding, 12.5, "", "ip-rule"));
    // Configure target-specific rule for (10.0.0.1, 80).
    sim.setResponseForTarget(
        "10.0.0.1", 80,
        ProbeResult("8.8.8.8", 1234, Protocol::Icmp, ProbeStatus::Refused, -1.0, "", "port-rule"));
    // Enqueue two sequential responses for 10.0.0.1 (FIFO).
    sim.enqueueResponse("10.0.0.1", ProbeResult("7.7.7.7", 1, Protocol::Icmp, ProbeStatus::Timeout,
                                                -1.0, "", "queue-1"));
    sim.enqueueResponse("10.0.0.1", ProbeResult("6.6.6.6", 2, Protocol::Icmp,
                                                ProbeStatus::Responding, 3.0, "", "queue-2"));

    const Target tcp80("10.0.0.1", 80, Protocol::Tcp, 500);
    const Target tcp443("10.0.0.1", 443, Protocol::Tcp, 500);

    // 1st call pops queue-1.
    const ProbeResult r1 = sim.check(tcp80);
    EXPECT_EQ(r1.getStatus(), ProbeStatus::Timeout);
    EXPECT_EQ(r1.getErrorDetail(), "queue-1");
    EXPECT_EQ(r1.getIpAddress(), "10.0.0.1");
    EXPECT_EQ(r1.getPort(), 80U);
    EXPECT_EQ(r1.getProtocol(), Protocol::Tcp);
    EXPECT_TRUE(isValidUtcIsoTimestamp(r1.getTimestamp()));

    // 2nd call pops queue-2.
    const ProbeResult r2 = sim.check(tcp80);
    EXPECT_EQ(r2.getStatus(), ProbeStatus::Responding);
    EXPECT_DOUBLE_EQ(r2.getRttMs(), 3.0);
    EXPECT_TRUE(r2.hasValidRtt());
    EXPECT_TRUE(r2.isResponding());
    EXPECT_EQ(r2.getErrorDetail(), "queue-2");
    EXPECT_EQ(r2.getIpAddress(), "10.0.0.1");
    EXPECT_EQ(r2.getPort(), 80U);
    EXPECT_EQ(r2.getProtocol(), Protocol::Tcp);

    // 3rd call (queue drained) falls through to target-specific rule on port 80.
    const ProbeResult r3 = sim.check(tcp80);
    EXPECT_EQ(r3.getStatus(), ProbeStatus::Refused);
    EXPECT_EQ(r3.getErrorDetail(), "port-rule");
    EXPECT_EQ(r3.getPort(), 80U);
    EXPECT_EQ(r3.getProtocol(), Protocol::Tcp);

    // Different port on same IP falls through to IP-wide rule.
    const ProbeResult r4 = sim.check(tcp443);
    EXPECT_EQ(r4.getStatus(), ProbeStatus::Responding);
    EXPECT_DOUBLE_EQ(r4.getRttMs(), 12.5);
    EXPECT_EQ(r4.getErrorDetail(), "ip-rule");
    EXPECT_EQ(r4.getPort(), 443U);
    EXPECT_EQ(r4.getProtocol(), Protocol::Tcp);
}

TEST(SimulationMonitorTest, ClearRulesResetsAllRulesAndDelay) {
    SimulationMonitor sim;
    sim.setResponseForIp("10.0.0.5",
                         ProbeResult("10.0.0.5", 0, Protocol::Icmp, ProbeStatus::Responding, 2.0));
    sim.setResponseForTarget(
        "10.0.0.5", 80, ProbeResult("10.0.0.5", 80, Protocol::Tcp, ProbeStatus::Responding, 1.5));
    sim.enqueueResponse("10.0.0.5",
                        ProbeResult("10.0.0.5", 0, Protocol::Icmp, ProbeStatus::Timeout, -1.0));
    sim.setSimulatedDelayMs(500);

    sim.clearRules();

    const auto start = std::chrono::steady_clock::now();
    const ProbeResult result = sim.check(Target("10.0.0.5", 80, Protocol::Tcp, 100));
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - start)
                               .count();

    EXPECT_EQ(result.getStatus(), ProbeStatus::NoReply);
    EXPECT_LT(elapsedMs, 250);
}

TEST(SimulationMonitorTest, SimulatedDelayClampsNegativeAndSleepsWhenPositive) {
    SimulationMonitor sim;
    sim.setResponseForIp("10.0.0.2",
                         ProbeResult("10.0.0.2", 0, Protocol::Icmp, ProbeStatus::Responding, 1.0));

    sim.setSimulatedDelayMs(-50);
    const auto fastStart = std::chrono::steady_clock::now();
    const ProbeResult fastResult = sim.check(Target("10.0.0.2", 0, Protocol::Icmp, 100));
    const auto fastElapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - fastStart)
                                 .count();
    EXPECT_EQ(fastResult.getStatus(), ProbeStatus::Responding);
    EXPECT_LT(fastElapsed, 200);

    sim.setSimulatedDelayMs(25);
    const auto delayedStart = std::chrono::steady_clock::now();
    const ProbeResult delayedResult = sim.check(Target("10.0.0.2", 0, Protocol::Icmp, 100));
    const auto delayedElapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - delayedStart)
                                    .count();
    EXPECT_EQ(delayedResult.getStatus(), ProbeStatus::Responding);
    EXPECT_GE(delayedElapsed, 15);
}

TEST(SimulationMonitorTest, ThreadSafeUnderConcurrentScannerAndRuleMutations) {
    SimulationMonitor sim;
    for (int host = 1; host <= 16; ++host) {
        const std::string ip = "192.168.10." + std::to_string(host);
        sim.setResponseForIp(ip, ProbeResult(ip, 0, Protocol::Icmp, ProbeStatus::Responding, 1.5));
    }

    std::atomic<bool> stopWriter{false};
    std::thread writer([&]() {
        int iter = 0;
        while (!stopWriter.load()) {
            const int host = (iter % 16) + 1;
            const std::string ip = "192.168.10." + std::to_string(host);
            sim.setResponseForIp(ip,
                                 ProbeResult(ip, 0, Protocol::Icmp, ProbeStatus::Responding, 2.0));
            sim.enqueueResponse(ip,
                                ProbeResult(ip, 0, Protocol::Icmp, ProbeStatus::Responding, 2.5));
            ++iter;
        }
    });

    LANScanner scanner(sim, 8, 200);
    const std::vector<ProbeResult> results = scanner.scanSubnet("192.168.10", 1, 16);

    stopWriter.store(true);
    writer.join();

    ASSERT_EQ(results.size(), 16U);
    for (const ProbeResult& res : results) {
        EXPECT_EQ(res.getStatus(), ProbeStatus::Responding);
        EXPECT_EQ(res.getProtocol(), Protocol::Icmp);
        EXPECT_TRUE(isValidUtcIsoTimestamp(res.getTimestamp()));
    }
}

// ============================================================
// TcpPortMonitor tests
// ============================================================

TEST(TcpPortMonitorTest, NamePolymorphismAndDefaultTimeoutNormalization) {
    TcpPortMonitor defaultMonitor;
    EXPECT_EQ(defaultMonitor.name(), "TcpPortMonitor");
    EXPECT_EQ(defaultMonitor.getDefaultTimeoutMs(), 1000);

    TcpPortMonitor customMonitor(250);
    EXPECT_EQ(customMonitor.getDefaultTimeoutMs(), 250);

    TcpPortMonitor zeroTimeout(0);
    EXPECT_EQ(zeroTimeout.getDefaultTimeoutMs(), 1000);

    TcpPortMonitor negativeTimeout(-100);
    EXPECT_EQ(negativeTimeout.getDefaultTimeoutMs(), 1000);

    std::unique_ptr<NetworkMonitor> poly = std::make_unique<TcpPortMonitor>(300);
    EXPECT_EQ(poly->name(), "TcpPortMonitor");
}

TEST(TcpPortMonitorTest, PortZeroReturnsErrorWithoutNetworkCall) {
    TcpPortMonitor monitor(100);
    const ProbeResult result = monitor.check(Target("127.0.0.1", 0, Protocol::Tcp, 100));

    EXPECT_EQ(result.getIpAddress(), "127.0.0.1");
    EXPECT_EQ(result.getPort(), 0U);
    EXPECT_EQ(result.getProtocol(), Protocol::Tcp);
    EXPECT_EQ(result.getStatus(), ProbeStatus::Error);
    EXPECT_LT(result.getRttMs(), 0.0);
    EXPECT_FALSE(result.hasValidRtt());
    EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
    EXPECT_FALSE(result.getErrorDetail().empty());
}

TEST(TcpPortMonitorTest, InvalidIpv4AddressesReturnErrorGracefully) {
    TcpPortMonitor monitor(100);
    const std::vector<std::string> invalidIps = {"", "invalid-ip", "256.0.0.1", "127.0.0",
                                                 "127.0.0.1.5"};
    for (const std::string& ip : invalidIps) {
        const ProbeResult result = monitor.check(Target(ip, 80, Protocol::Tcp, 100));
        EXPECT_EQ(result.getIpAddress(), ip);
        EXPECT_EQ(result.getPort(), 80U);
        EXPECT_EQ(result.getProtocol(), Protocol::Tcp);
        EXPECT_EQ(result.getStatus(), ProbeStatus::Error) << "Expected Error for IP: " << ip;
        EXPECT_LT(result.getRttMs(), 0.0);
        EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
        EXPECT_FALSE(result.getErrorDetail().empty());
    }
}

TEST(TcpPortMonitorTest, LoopbackClosedPortCheckCompletesCleanly) {
    // Windows TCP/IP loopback retries SYN for ~1-2s before raising WSAECONNREFUSED,
    // whereas Linux/macOS return ECONNREFUSED immediately.
    TcpPortMonitor monitor(2500);
    const std::vector<std::uint16_t> candidatePorts = {65431, 65432, 65433};
    bool sawNonResponding = false;

    for (std::uint16_t port : candidatePorts) {
        const ProbeResult result = monitor.check(Target("127.0.0.1", port, Protocol::Tcp, 2500));
        EXPECT_EQ(result.getIpAddress(), "127.0.0.1");
        EXPECT_EQ(result.getPort(), port);
        EXPECT_EQ(result.getProtocol(), Protocol::Tcp);
        EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
        EXPECT_FALSE(result.getErrorDetail().empty());

        if (result.getStatus() == ProbeStatus::Refused ||
            result.getStatus() == ProbeStatus::Timeout) {
            sawNonResponding = true;
            EXPECT_LT(result.getRttMs(), 0.0);
            EXPECT_FALSE(result.hasValidRtt());
            EXPECT_FALSE(result.isResponding());
            break;
        }
        if (result.getStatus() == ProbeStatus::Responding) {
            EXPECT_GE(result.getRttMs(), 0.0);
            EXPECT_TRUE(result.hasValidRtt());
        }
    }

    EXPECT_TRUE(sawNonResponding);
}

// ============================================================
// PingMonitor tests
// ============================================================

TEST(PingMonitorTest, NamePolymorphismAndDefaultTimeoutNormalization) {
    PingMonitor defaultPing;
    EXPECT_EQ(defaultPing.name(), "PingMonitor");
    EXPECT_EQ(defaultPing.getDefaultTimeoutMs(), 1000);

    PingMonitor customPing(300);
    EXPECT_EQ(customPing.getDefaultTimeoutMs(), 300);

    PingMonitor zeroTimeout(0);
    EXPECT_EQ(zeroTimeout.getDefaultTimeoutMs(), 1000);

    PingMonitor negativeTimeout(-25);
    EXPECT_EQ(negativeTimeout.getDefaultTimeoutMs(), 1000);

    std::unique_ptr<NetworkMonitor> poly = std::make_unique<PingMonitor>(250);
    EXPECT_EQ(poly->name(), "PingMonitor");
}

TEST(PingMonitorTest, InvalidIpv4AddressesReturnErrorOnAllPlatforms) {
    PingMonitor monitor(200);
    const std::vector<std::string> invalidIps = {"", "not.an.ip", "999.1.1.1", "192.168.1"};

    for (const std::string& ip : invalidIps) {
        const ProbeResult result = monitor.check(Target(ip, 0, Protocol::Icmp, 200));
        EXPECT_EQ(result.getIpAddress(), ip);
        EXPECT_EQ(result.getPort(), 0U);
        EXPECT_EQ(result.getProtocol(), Protocol::Icmp);
        EXPECT_EQ(result.getStatus(), ProbeStatus::Error) << "Expected Error for IP: " << ip;
        EXPECT_LT(result.getRttMs(), 0.0);
        EXPECT_FALSE(result.hasValidRtt());
        EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
        EXPECT_FALSE(result.getErrorDetail().empty());
    }
}

TEST(PingMonitorTest, LoopbackPingRespectsPlatformCapabilities) {
    PingMonitor monitor(500);
    const ProbeResult result = monitor.check(Target("127.0.0.1", 0, Protocol::Icmp, 500));

    EXPECT_EQ(result.getIpAddress(), "127.0.0.1");
    EXPECT_EQ(result.getPort(), 0U);
    EXPECT_EQ(result.getProtocol(), Protocol::Icmp);
    EXPECT_TRUE(isValidUtcIsoTimestamp(result.getTimestamp()));
    EXPECT_FALSE(result.getErrorDetail().empty());

#if defined(_WIN32)
    // Windows IcmpSendEcho does not require elevated privileges for loopback ICMP.
    EXPECT_EQ(result.getStatus(), ProbeStatus::Responding);
    EXPECT_TRUE(result.isResponding());
    EXPECT_TRUE(result.hasValidRtt());
    EXPECT_GE(result.getRttMs(), 0.0);
#else
    // POSIX SOCK_RAW ICMP returns Responding when privileged (root/CAP_NET_RAW) or Error when
    // unprivileged (e.g., standard CI runners).
    const bool validStatus = (result.getStatus() == ProbeStatus::Responding) ||
                             (result.getStatus() == ProbeStatus::Error);
    EXPECT_TRUE(validStatus);
    if (result.getStatus() == ProbeStatus::Responding) {
        EXPECT_TRUE(result.hasValidRtt());
        EXPECT_GE(result.getRttMs(), 0.0);
    } else {
        EXPECT_FALSE(result.hasValidRtt());
        EXPECT_LT(result.getRttMs(), 0.0);
    }
#endif
}

TEST(PingMonitorTest, DetectLocalSubnetPrefixReturnsValidIpv4Prefix) {
    const std::string prefix = PingMonitor::detectLocalSubnetPrefix();
    EXPECT_FALSE(prefix.empty());
    EXPECT_TRUE(NetworkDevice::isValidIPv4(prefix + ".1")) << "Invalid detected prefix: " << prefix;
}
