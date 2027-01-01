#include "WifiTelemetry.h"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <utility>

void WifiSample::setInterfaceName(std::string value) {
    interfaceName_ = std::move(value);
}
void WifiSample::setInterfaceMac(std::string value) {
    interfaceMac_ = std::move(value);
}
void WifiSample::setSsid(std::string value) {
    ssid_ = std::move(value);
}
void WifiSample::setBssid(std::string value) {
    bssid_ = std::move(value);
}
void WifiSample::setSource(std::string value) {
    source_ = std::move(value);
}
void WifiSample::setNote(std::string value) {
    note_ = std::move(value);
}
void WifiSample::setConnected(bool value) {
    connected_ = value;
}
void WifiSample::setSignalPercent(int value) {
    signalPercent_ = value;
}
void WifiSample::setRssiDbm(int value) {
    rssiDbm_ = value;
}
void WifiSample::setNoiseDbm(int value) {
    noiseDbm_ = value;
}
void WifiSample::setFrequencyMhz(int value) {
    frequencyMhz_ = value;
}
void WifiSample::setTxRateMbps(double value) {
    txRateMbps_ = value;
}
void WifiSample::setRxRateMbps(double value) {
    rxRateMbps_ = value;
}

const std::string& WifiSample::interfaceName() const {
    return interfaceName_;
}
const std::string& WifiSample::interfaceMac() const {
    return interfaceMac_;
}
const std::string& WifiSample::ssid() const {
    return ssid_;
}
const std::string& WifiSample::bssid() const {
    return bssid_;
}
const std::string& WifiSample::source() const {
    return source_;
}
const std::string& WifiSample::note() const {
    return note_;
}
bool WifiSample::connected() const {
    return connected_;
}
int WifiSample::signalPercent() const {
    return signalPercent_;
}
int WifiSample::rssiDbm() const {
    return rssiDbm_;
}
int WifiSample::noiseDbm() const {
    return noiseDbm_;
}
int WifiSample::frequencyMhz() const {
    return frequencyMhz_;
}
double WifiSample::txRateMbps() const {
    return txRateMbps_;
}
double WifiSample::rxRateMbps() const {
    return rxRateMbps_;
}

std::string WifiTelemetry::formatSample(const WifiSample& sample) {
    std::ostringstream text;
    text << sample.interfaceName() << " [" << (sample.connected() ? "CONNECTED" : "NOT CONFIRMED")
         << "] backend=" << sample.source();
    if (!sample.ssid().empty()) {
        text << " SSID=" << sample.ssid();
    }
    if (!sample.interfaceMac().empty()) {
        text << " NIC_MAC=" << sample.interfaceMac();
    }
    if (!sample.bssid().empty()) {
        text << " AP_BSSID=" << sample.bssid();
    }
    if (sample.rssiDbm() != -1) {
        text << " RSSI=" << sample.rssiDbm() << "dBm";
    }
    if (sample.noiseDbm() != -1) {
        text << " NOISE=" << sample.noiseDbm() << "dBm";
    }
    if (sample.signalPercent() != -1) {
        text << " SIGNAL=" << sample.signalPercent() << "%";
    }
    if (sample.frequencyMhz() != -1) {
        text << " FREQ=" << sample.frequencyMhz() << "MHz";
    }
    if (sample.txRateMbps() >= 0.0) {
        text << " TX=" << std::fixed << std::setprecision(1) << sample.txRateMbps() << "Mbps";
    }
    if (sample.rxRateMbps() >= 0.0) {
        text << " RX=" << std::fixed << std::setprecision(1) << sample.rxRateMbps() << "Mbps";
    }
    if (!sample.note().empty()) {
        text << " note=" << sample.note();
    }
    return text.str();
}

int WifiTelemetry::channelFromFrequency(int mhz) {
    if (mhz == 2484) {
        return 14;
    }
    if (mhz >= 2412 && mhz <= 2472 && (mhz - 2407) % 5 == 0) {
        return (mhz - 2407) / 5;
    }
    if (mhz == 5935) {
        return 2; // 6 GHz operating class 136
    }
    if (mhz >= 5955 && mhz <= 7115 && (mhz - 5950) % 5 == 0) {
        return (mhz - 5950) / 5;
    }
    if (mhz >= 5160 && mhz <= 5885 && mhz % 5 == 0) {
        return (mhz - 5000) / 5;
    }
    return 0;
}

int WifiNetwork::channel() const {
    return WifiTelemetry::channelFromFrequency(frequencyMhz);
}

const char* WifiNetwork::band() const {
    if (frequencyMhz >= 2400 && frequencyMhz < 2500) {
        return "2.4 GHz";
    }
    if (frequencyMhz >= 5925 && frequencyMhz <= 7125) {
        return "6 GHz";
    }
    if (frequencyMhz >= 5000 && frequencyMhz < 5925) {
        return "5 GHz";
    }
    return "?";
}

void WifiTelemetry::sortNetworks(std::vector<WifiNetwork>& networks) {
    std::stable_sort(networks.begin(), networks.end(), [](const auto& a, const auto& b) {
        return a.rssiDbm.value_or(-1000) > b.rssiDbm.value_or(-1000);
    });
}

std::string WifiTelemetry::formatNetwork(const WifiNetwork& network) {
    std::ostringstream text;
    std::string name = network.ssid.empty() ? "<hidden>" : network.ssid;
    // Names arrive over the air: keep UTF-8, never pass control bytes to a terminal.
    for (char& ch : name) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte < 32 || byte == 127) {
            ch = '?';
        }
    }
    text << (network.associated ? "* " : "  ") << network.bssid << "  ";
    if (network.rssiDbm) {
        text << std::setw(4) << *network.rssiDbm << " dBm";
    } else {
        text << " N/A    ";
    }
    text << "  ch " << std::setw(3) << network.channel() << "  " << std::setw(7) << network.band()
         << "  " << name;
    return text.str();
}
