#include "WifiTelemetry.h"

#if defined(__APPLE__)
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>

#include <string>
#include <vector>

namespace {

id sendObject(id receiver, const char* selector) {
    if (receiver == nil) {
        return nil;
    }
    const auto sender = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend);
    return sender(receiver, sel_registerName(selector));
}

std::string readString(id receiver) {
    if (receiver == nil) {
        return {};
    }
    const auto sender = reinterpret_cast<const char* (*)(id, SEL)>(objc_msgSend);
    const char* utf8 = sender(receiver, sel_registerName("UTF8String"));
    return utf8 == nullptr ? std::string() : std::string(utf8);
}

long readInteger(id receiver, const char* selector) {
    const auto sender = reinterpret_cast<long (*)(id, SEL)>(objc_msgSend);
    return sender(receiver, sel_registerName(selector));
}

double readDouble(id receiver, const char* selector) {
    const auto sender = reinterpret_cast<double (*)(id, SEL)>(objc_msgSend);
    return sender(receiver, sel_registerName(selector));
}

// Centre of the primary channel. CWChannelBand: 1 = 2.4 GHz, 2 = 5 GHz, 3 = 6 GHz.
int channelFrequency(id channel) {
    if (channel == nil) {
        return 0;
    }
    const long number = readInteger(channel, "channelNumber");
    const long band = readInteger(channel, "channelBand");
    if (number <= 0 || number > 233) {
        return 0;
    }
    const int value = static_cast<int>(number);
    if (band == 1) {
        return value == 14 ? 2484 : 2407 + 5 * value;
    }
    return band == 2 ? 5000 + 5 * value : band == 3 ? 5950 + 5 * value : 0;
}

id wifiInterfaces() {
    // The application is compiled as C++17; the Objective-C runtime is used
    // only as a native ABI bridge to the OS's existing CoreWLAN framework.
    static void* const framework =
        dlopen("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN", RTLD_NOW | RTLD_LOCAL);
    const Class clientClass = framework == nullptr ? Nil : objc_lookUpClass("CWWiFiClient");
    if (clientClass == Nil) {
        return nil;
    }
    const auto classMessage = reinterpret_cast<id (*)(Class, SEL)>(objc_msgSend);
    return sendObject(classMessage(clientClass, sel_registerName("sharedWiFiClient")),
                      "interfaces");
}

id objectAt(id array, unsigned long index) {
    const auto at = reinterpret_cast<id (*)(id, SEL, unsigned long)>(objc_msgSend);
    return at(array, sel_registerName("objectAtIndex:"), index);
}

} // namespace

WifiScanResult WifiTelemetry::scan(bool trigger) {
    WifiScanResult result;
    const id interfaces = wifiInterfaces();
    const auto count =
        interfaces == nil ? 0UL : static_cast<unsigned long>(readInteger(interfaces, "count"));
    if (count == 0) {
        result.note = "No Wi-Fi adapter found";
        return result;
    }
    result.fresh = trigger;
    bool nameless = false;
    for (unsigned long i = 0; i < count && i < 64; ++i) {
        const id interface = objectAt(interfaces, i);
        const std::string name = readString(sendObject(interface, "interfaceName"));
        const std::string current = readString(sendObject(interface, "bssid"));
        id found = nil;
        if (trigger) {
            const auto scanMessage = reinterpret_cast<id (*)(id, SEL, id, id*)>(objc_msgSend);
            id error = nil;
            found = scanMessage(interface, sel_registerName("scanForNetworksWithSSID:error:"), nil,
                                &error);
        }
        if (found == nil) {
            if (trigger) {
                result.fresh = false;
                result.note = "No new scan completed; showing the system cache";
            }
            found = sendObject(interface, "cachedScanResults");
        }
        const id networks = sendObject(found, "allObjects");
        const auto total =
            networks == nil ? 0UL : static_cast<unsigned long>(readInteger(networks, "count"));
        for (unsigned long k = 0; k < total && k < 4096; ++k) {
            const id item = objectAt(networks, k);
            WifiNetwork network;
            network.interfaceName = name;
            network.ssid = readString(sendObject(item, "ssid"));
            network.bssid = readString(sendObject(item, "bssid"));
            nameless = nameless || network.bssid.empty();
            const long rssi = readInteger(item, "rssiValue");
            if (rssi < 0 && rssi >= -127) {
                network.rssiDbm = static_cast<int>(rssi);
            }
            network.frequencyMhz = channelFrequency(sendObject(item, "wlanChannel"));
            network.associated = !current.empty() && current == network.bssid;
            result.networks.push_back(std::move(network));
        }
    }
    if (nameless) {
        result.note = "macOS hides names and BSSIDs until Location Services is allowed for the "
                      "terminal application";
    }
    sortNetworks(result.networks);
    return result;
}

const char* WifiTelemetry::backendName() {
    return "macOS CoreWLAN via Objective-C runtime from C++17 (read-only)";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    const id interfaces = wifiInterfaces();
    if (interfaces == nil) {
        return {};
    }
    const auto count = static_cast<unsigned long>(readInteger(interfaces, "count"));
    std::vector<WifiSample> samples;
    for (unsigned long i = 0; i < count && i < 64; ++i) {
        const id interface = objectAt(interfaces, i);
        if (interface == nil) {
            continue;
        }
        WifiSample sample;
        sample.setSource("CoreWLAN");
        sample.setInterfaceName(readString(sendObject(interface, "interfaceName")));
        sample.setSsid(readString(sendObject(interface, "ssid")));
        sample.setBssid(readString(sendObject(interface, "bssid")));
        sample.setInterfaceMac(readString(sendObject(interface, "hardwareAddress")));
        const int frequency = channelFrequency(sendObject(interface, "wlanChannel"));
        // BSSID is hidden without location permission; an active channel with a
        // transmit rate still proves the association.
        sample.setConnected(!sample.bssid().empty() ||
                            (frequency > 0 && readDouble(interface, "transmitRate") > 0.0));
        if (sample.connected()) {
            const long rssi = readInteger(interface, "rssiValue");
            const long noise = readInteger(interface, "noiseMeasurement");
            if (rssi >= -127 && rssi <= 0) {
                sample.setRssiDbm(static_cast<int>(rssi));
            }
            if (noise >= -127 && noise <= 0) {
                sample.setNoiseDbm(static_cast<int>(noise));
            }
            const double rate = readDouble(interface, "transmitRate");
            if (rate >= 0.0) {
                sample.setTxRateMbps(rate);
            }
            if (frequency > 0) {
                sample.setFrequencyMhz(frequency);
            }
        } else {
            sample.setNote("CoreWLAN can restrict SSID/BSSID without location permission");
        }
        samples.push_back(sample);
    }
    return samples;
}
#endif
