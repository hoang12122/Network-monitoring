#include "WifiTelemetry.h"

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
