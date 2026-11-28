#include "StatisticsManager.h"
#include "StorageService.h"

#include <gtest/gtest.h>

// TODO(TV4): Add unit tests for StorageService CSV round-trip and StatisticsManager calculations.
TEST(StorageStatsScaffold, CompilesAndLinks) {
    StorageService storage("data");
    StatisticsManager stats;
    EXPECT_EQ(storage.getDataDir(), "data");
    EXPECT_DOUBLE_EQ(stats.computeResponseRate({}), 0.0);
}
