#pragma once

#include <string>
#include <vector>

// Local machine Wi-Fi adapter data, not RF metrics of a remote device.
// All fields are optional at the platform level; -1 means unavailable.
class WifiSample {
private:
    std::string interfaceName_;
    std::string interfaceMac_;
    std::string ssid_;
    std::string bssid_;
    std::string source_;
    std::string note_;
    bool connected_ = false;
    int signalPercent_ = -1;
    int rssiDbm_ = -1;
    int noiseDbm_ = -1;
    int frequencyMhz_ = -1;
    double txRateMbps_ = -1.0;
    double rxRateMbps_ = -1.0;

public:
    WifiSample() = default;

    void setInterfaceName(std::string value);
    void setInterfaceMac(std::string value);
    void setSsid(std::string value);
    void setBssid(std::string value);
    void setSource(std::string value);
    void setNote(std::string value);
    void setConnected(bool value);
    void setSignalPercent(int value);
    void setRssiDbm(int value);
    void setNoiseDbm(int value);
    void setFrequencyMhz(int value);
    void setTxRateMbps(double value);
    void setRxRateMbps(double value);

    const std::string& interfaceName() const;
    const std::string& interfaceMac() const;
    const std::string& ssid() const;
    const std::string& bssid() const;
    const std::string& source() const;
    const std::string& note() const;
    bool connected() const;
    int signalPercent() const;
    int rssiDbm() const;
    int noiseDbm() const;
    int frequencyMhz() const;
    double txRateMbps() const;
    double rxRateMbps() const;
};

class WifiTelemetry {
public:
    // Read-only operating-system interfaces; no direct chip register access.
    static std::vector<WifiSample> collect();
    static const char* backendName();
    static std::string formatSample(const WifiSample& sample);
};
