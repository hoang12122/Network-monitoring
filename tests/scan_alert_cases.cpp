#include "AlertManager.h"
#include "LANScanner.h"
#include "PortScanner.h"
#include "SimulationMonitor.h"

#include <gtest/gtest.h>

// TODO(TV3): Add unit tests for LANScanner, PortScanner, AlertRecord, and AlertManager.
TEST(ScanAlertScaffold, CompilesAndLinks) {
    SimulationMonitor monitor;
    LANScanner lanScanner(monitor);
    PortScanner portScanner(monitor);
    AlertManager alertManager;
    EXPECT_FALSE(lanScanner.isCancelled());
    EXPECT_FALSE(portScanner.isCancelled());
    EXPECT_EQ(alertManager.getFailureThreshold(), 3U);
}
