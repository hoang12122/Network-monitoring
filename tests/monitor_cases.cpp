#include "PingMonitor.h"
#include "SimulationMonitor.h"
#include "TcpPortMonitor.h"
#include "Types.h"

#include <gtest/gtest.h>

// TODO(TV2): Add unit tests for PingMonitor, TcpPortMonitor, SimulationMonitor, and Types helpers.
TEST(MonitorScaffold, CompilesAndLinks) {
    PingMonitor ping;
    TcpPortMonitor tcp;
    SimulationMonitor sim;
    EXPECT_EQ(ping.name(), "PingMonitor");
    EXPECT_EQ(tcp.name(), "TcpPortMonitor");
    EXPECT_EQ(sim.name(), "SimulationMonitor");
    EXPECT_EQ(protocolToString(Protocol::Icmp), "ICMP");
}
