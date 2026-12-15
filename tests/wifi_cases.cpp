#include "WifiTelemetry.h"

#include <gtest/gtest.h>

TEST(WifiSampleContracts, MissingMeasurementsRemainUnavailable) {
    WifiSample sample;
    EXPECT_FALSE(sample.connected());
    EXPECT_EQ(sample.rssiDbm(), -1);
    EXPECT_EQ(sample.noiseDbm(), -1);
    EXPECT_EQ(sample.frequencyMhz(), -1);
    EXPECT_EQ(sample.signalPercent(), -1);
    EXPECT_LT(sample.txRateMbps(), 0.0);
    EXPECT_LT(sample.rxRateMbps(), 0.0);
}

TEST(WifiSampleContracts, CanSeparateLocalNicMacFromApBssid) {
    WifiSample sample;
    sample.setInterfaceName("wlan0");
    sample.setInterfaceMac("02:11:22:33:44:55");
    sample.setBssid("12:34:56:78:9a:bc");
    sample.setSsid("lab-network");
    sample.setConnected(true);
    sample.setSource("test");
    sample.setRssiDbm(-58);
    sample.setTxRateMbps(144.4);

    const std::string line = WifiTelemetry::formatSample(sample);
    EXPECT_NE(line.find("NIC_MAC=02:11:22:33:44:55"), std::string::npos);
    EXPECT_NE(line.find("AP_BSSID=12:34:56:78:9a:bc"), std::string::npos);
    EXPECT_NE(line.find("RSSI=-58dBm"), std::string::npos);
    EXPECT_NE(line.find("TX=144.4Mbps"), std::string::npos);
}

TEST(WifiSampleContracts, BackendIsAlwaysDefined) {
    EXPECT_NE(WifiTelemetry::backendName(), nullptr);
    EXPECT_NE(std::string(WifiTelemetry::backendName()).size(), 0U);
    // collect() deliberately isn't part of the unit test: no Wi-Fi device is required.
}
