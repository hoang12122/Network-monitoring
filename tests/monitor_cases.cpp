#include "NetworkDevice.h"
#include "PingMonitor.h"
#include "SimulationMonitor.h"
#include "TcpPortMonitor.h"
#include "Types.h"

#include <gtest/gtest.h>

#include <cctype>
#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <thread>
#include <vector>

TEST(TypesHelperCases, ProtocolAndStatusConversionsAreCaseInsensitive) {
    EXPECT_EQ(protocolToString(Protocol::Icmp), "ICMP");
    EXPECT_EQ(protocolToString(Protocol::Tcp), "TCP");

    EXPECT_EQ(stringToProtocol("TCP"), Protocol::Tcp);
    EXPECT_EQ(stringToProtocol("tcp"), Protocol::Tcp);
    EXPECT_EQ(stringToProtocol("ICMP"), Protocol::Icmp);
    EXPECT_EQ(stringToProtocol("unknown"), Protocol::Icmp);

    EXPECT_EQ(probeStatusToString(ProbeStatus::Responding), "RESPONDING");
    EXPECT_EQ(probeStatusToString(ProbeStatus::NoReply), "NO_REPLY");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Refused), "REFUSED");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Timeout), "TIMEOUT");
    EXPECT_EQ(probeStatusToString(ProbeStatus::Error), "ERROR");

    EXPECT_EQ(stringToProbeStatus("responding"), ProbeStatus::Responding);
    EXPECT_EQ(stringToProbeStatus("no_reply"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("NOREPLY"), ProbeStatus::NoReply);
    EXPECT_EQ(stringToProbeStatus("refused"), ProbeStatus::Refused);
    EXPECT_EQ(stringToProbeStatus("timeout"), ProbeStatus::Timeout);
    EXPECT_EQ(stringToProbeStatus("bogus"), ProbeStatus::Error);
}

TEST(TypesHelperCases, CurrentIsoTimestampMatchesUtcFormat) {
    const std::string ts = currentIsoTimestamp();
    ASSERT_EQ(ts.size(), 20U);
    EXPECT_EQ(ts[4], '-');
    EXPECT_EQ(ts[7], '-');
    EXPECT_EQ(ts[10], 'T');
    EXPECT_EQ(ts[13], ':');
    EXPECT_EQ(ts[16], ':');
    EXPECT_EQ(ts[19], 'Z');

    for (std::size_t idx :
         {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{5},
          std::size_t{6}, std::size_t{8}, std::size_t{9}, std::size_t{11}, std::size_t{12},
          std::size_t{14}, std::size_t{15}, std::size_t{17}, std::size_t{18}}) {
        EXPECT_TRUE(std::isdigit(static_cast<unsigned char>(ts[idx])) != 0);
    }
}

TEST(SimulationMonitorCases, PolymorphicDispatchAndDefaultFallbackWork) {
    std::unique_ptr<NetworkMonitor> monitor = std::make_unique<SimulationMonitor>();
    EXPECT_EQ(monitor->name(), "SimulationMonitor");

    const ProbeResult result = monitor->check(Target("192.168.1.99", 80, Protocol::Tcp, 200));
    EXPECT_EQ(result.getIpAddress(), "192.168.1.99");
    EXPECT_EQ(result.getPort(), 80);
    EXPECT_EQ(result.getProtocol(), Protocol::Tcp);
    EXPECT_EQ(result.getStatus(), ProbeStatus::NoReply);
    EXPECT_DOUBLE_EQ(result.getRttMs(), -1.0);
    EXPECT_FALSE(result.getTimestamp().empty());
}

TEST(SimulationMonitorCases, RulePrecedenceAndMetadataNormalizationWork) {
    SimulationMonitor sim;
    sim.setResponseForIp("192.168.1.10", ProbeResult("0.0.0.0", 999, Protocol::Icmp,
                                                     ProbeStatus::Timeout, -1.0, "stale"));
    sim.setResponseForTarget(
        "192.168.1.10", 443,
        ProbeResult("0.0.0.0", 999, Protocol::Icmp, ProbeStatus::Responding, 3.2, "stale"));
    sim.enqueueResponse("192.168.1.10",
                        ProbeResult("0.0.0.0", 999, Protocol::Tcp, ProbeStatus::Refused, -1.0));

    // 1. Queued FIFO response overrides target and IP rules.
    const ProbeResult r1 = sim.check(Target("192.168.1.10", 443, Protocol::Tcp, 100));
    EXPECT_EQ(r1.getStatus(), ProbeStatus::Refused);
    EXPECT_EQ(r1.getIpAddress(), "192.168.1.10");
    EXPECT_EQ(r1.getPort(), 443);
    EXPECT_EQ(r1.getProtocol(), Protocol::Tcp);

    // 2. Next call hits target-specific rule.
    const ProbeResult r2 = sim.check(Target("192.168.1.10", 443, Protocol::Tcp, 100));
    EXPECT_EQ(r2.getStatus(), ProbeStatus::Responding);
    EXPECT_DOUBLE_EQ(r2.getRttMs(), 3.2);

    // 3. Different port falls back to IP rule.
    const ProbeResult r3 = sim.check(Target("192.168.1.10", 80, Protocol::Tcp, 100));
    EXPECT_EQ(r3.getStatus(), ProbeStatus::Timeout);

    sim.clearRules();
    const ProbeResult r4 = sim.check(Target("192.168.1.10", 443, Protocol::Tcp, 100));
    EXPECT_EQ(r4.getStatus(), ProbeStatus::NoReply);
}

TEST(SimulationMonitorCases, DelayDoesNotBlockConcurrentThreads) {
    SimulationMonitor sim;
    sim.setResponseForIp(
        "192.168.1.1", ProbeResult("192.168.1.1", 0, Protocol::Icmp, ProbeStatus::Responding, 1.0));
    sim.setSimulatedDelayMs(-50); // negative clamped to 0
    const ProbeResult fast = sim.check(Target("192.168.1.1", 0, Protocol::Icmp));
    EXPECT_EQ(fast.getStatus(), ProbeStatus::Responding);

    sim.setSimulatedDelayMs(120);
    const auto start = std::chrono::steady_clock::now();
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&]() {
            const ProbeResult res = sim.check(Target("192.168.1.1", 0, Protocol::Icmp));
            EXPECT_EQ(res.getStatus(), ProbeStatus::Responding);
        });
    }
    for (std::thread& t : threads) {
        t.join();
    }
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - start)
                               .count();
    EXPECT_LT(elapsedMs, 420);
}

TEST(PingMonitorCases, TimeoutValidationAndInvalidIpReturnError) {
    EXPECT_EQ(PingMonitor().getDefaultTimeoutMs(), 1000);
    EXPECT_EQ(PingMonitor(0).getDefaultTimeoutMs(), 1000);
    EXPECT_EQ(PingMonitor(250).getDefaultTimeoutMs(), 250);

    PingMonitor ping(200);
    EXPECT_EQ(ping.name(), "PingMonitor");

    for (const std::string& badIp : {std::string(""), std::string("bad-ip"),
                                     std::string("999.1.1.1"), std::string("192.168.1")}) {
        const ProbeResult res = ping.check(Target(badIp, 0, Protocol::Icmp, 100));
        EXPECT_EQ(res.getStatus(), ProbeStatus::Error);
        EXPECT_DOUBLE_EQ(res.getRttMs(), -1.0);
        EXPECT_FALSE(res.getErrorDetail().empty());
    }
}

TEST(PingMonitorCases, LoopbackCheckAndLocalSubnetPrefixAreWellFormed) {
    PingMonitor ping(500);
    const ProbeResult loopback = ping.check(Target("127.0.0.1", 0, Protocol::Icmp, 500));
    EXPECT_EQ(loopback.getIpAddress(), "127.0.0.1");
    EXPECT_EQ(loopback.getProtocol(), Protocol::Icmp);
#if defined(_WIN32)
    EXPECT_EQ(loopback.getStatus(), ProbeStatus::Responding);
    EXPECT_TRUE(loopback.hasValidRtt());
#else
    EXPECT_TRUE(loopback.getStatus() == ProbeStatus::Responding ||
                loopback.getStatus() == ProbeStatus::Error);
    if (loopback.getStatus() == ProbeStatus::Responding) {
        EXPECT_TRUE(loopback.hasValidRtt());
    } else if (loopback.getStatus() == ProbeStatus::Error) {
        EXPECT_FALSE(loopback.getErrorDetail().empty());
    }
#endif

    const std::string prefix = PingMonitor::detectLocalSubnetPrefix();
    EXPECT_TRUE(NetworkDevice::isValidIPv4(prefix + ".1"));
    EXPECT_NE(prefix.rfind("127.", 0), 0U);
}

TEST(TcpPortMonitorCases, InvalidInputsAndClosedLoopbackPortReturnExpectedStatus) {
    EXPECT_EQ(TcpPortMonitor().getDefaultTimeoutMs(), 1000);
    EXPECT_EQ(TcpPortMonitor(-1).getDefaultTimeoutMs(), 1000);
    EXPECT_EQ(TcpPortMonitor(300).getDefaultTimeoutMs(), 300);

    TcpPortMonitor tcp(200);
    EXPECT_EQ(tcp.name(), "TcpPortMonitor");

    const ProbeResult zeroPort = tcp.check(Target("127.0.0.1", 0, Protocol::Tcp, 200));
    EXPECT_EQ(zeroPort.getStatus(), ProbeStatus::Error);
    EXPECT_DOUBLE_EQ(zeroPort.getRttMs(), -1.0);

    const ProbeResult badIp = tcp.check(Target("not-an-ip", 80, Protocol::Tcp, 200));
    EXPECT_EQ(badIp.getStatus(), ProbeStatus::Error);
    EXPECT_DOUBLE_EQ(badIp.getRttMs(), -1.0);

    const ProbeResult closedPort = tcp.check(Target("127.0.0.1", 65432, Protocol::Tcp, 200));
    EXPECT_FALSE(closedPort.isResponding());
    EXPECT_DOUBLE_EQ(closedPort.getRttMs(), -1.0);
    EXPECT_TRUE(closedPort.getStatus() == ProbeStatus::Refused ||
                closedPort.getStatus() == ProbeStatus::Timeout ||
                closedPort.getStatus() == ProbeStatus::Error);
}
