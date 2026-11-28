#include "AppState.h"
#include "DeviceManager.h"
#include "NetworkDevice.h"

#include <gtest/gtest.h>

// TODO(TV5): Add unit tests for NetworkDevice validation, DeviceManager CRUD/search, and AppState.
TEST(DeviceScaffold, CompilesAndLinks) {
    DeviceManager manager;
    AppState state;
    EXPECT_EQ(manager.count(), 0U);
    EXPECT_FALSE(state.isScanning());
}
