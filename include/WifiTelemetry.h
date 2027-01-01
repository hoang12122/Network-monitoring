#pragma once

#include <cstddef>
#include <optional>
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

// One access point heard by the local adapter. Unset optionals were not reported.
class WifiNetwork {
public:
    std::string interfaceName, ssid, bssid;
    std::optional<int> rssiDbm, signalPercent;
    int frequencyMhz = 0;
    bool associated = false;
    int channel() const;      // 0 when the frequency is unknown
    const char* band() const; // "2.4 GHz", "5 GHz", "6 GHz" or "?"
};

class WifiScanResult {
public:
    std::vector<WifiNetwork> networks; // strongest first
    bool fresh = false;                // false: results cached by the operating system
    std::string note;
};

class WifiTelemetry {
public:
    // Read-only operating-system interfaces; no direct chip register access.
    static std::vector<WifiSample> collect();
    // Access points in range. With trigger, asks the OS for a new scan first and
    // may block for several seconds; otherwise reads the OS cache immediately.
    static WifiScanResult scan(bool trigger);
    static int channelFromFrequency(int mhz);
    static void sortNetworks(std::vector<WifiNetwork>& networks);
    static std::string formatNetwork(const WifiNetwork& network);
    static const char* backendName();
    static std::string formatSample(const WifiSample& sample);
};

#if defined(__linux__)
// Decoders for kernel nl80211 attributes, separated from the socket for testing.
namespace nl80211wire {
std::optional<WifiNetwork> parseBss(const unsigned char* attributes, std::size_t size);
// Noise floor in dBm of the channel in use.
std::optional<int> parseSurveyNoise(const unsigned char* attributes, std::size_t size);
} // namespace nl80211wire
#endif
