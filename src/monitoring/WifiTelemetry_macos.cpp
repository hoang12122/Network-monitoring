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

} // namespace

const char* WifiTelemetry::backendName() {
    return "macOS CoreWLAN via Objective-C runtime from C++17 (read-only)";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    // The application is compiled as C++17; the Objective-C runtime is used
    // only as a native ABI bridge to the OS's existing CoreWLAN framework.
    static void* const framework = dlopen("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN",
                             RTLD_NOW | RTLD_LOCAL);
    if (framework == nullptr) {
        return {};
    }
    Class clientClass = objc_lookUpClass("CWWiFiClient");
    if (clientClass == Nil) {
        return {};
    }
    const auto classMessage = reinterpret_cast<id (*)(Class, SEL)>(objc_msgSend);
    id client = classMessage(clientClass, sel_registerName("sharedWiFiClient"));
    if (client == nil) {
        return {};
    }
    const id interfaces = sendObject(client, "interfaces");
    if (interfaces == nil) {
        return {};
    }
    const auto count = static_cast<unsigned long>(readInteger(interfaces, "count"));
    const auto at = reinterpret_cast<id (*)(id, SEL, unsigned long)>(objc_msgSend);
    std::vector<WifiSample> samples;
    for (unsigned long i = 0; i < count && i < 64; ++i) {
        const id interface = at(interfaces, sel_registerName("objectAtIndex:"), i);
        if (interface == nil) {
            continue;
        }
        WifiSample sample;
        sample.setSource("CoreWLAN");
        sample.setInterfaceName(readString(sendObject(interface, "interfaceName")));
        sample.setSsid(readString(sendObject(interface, "ssid")));
        sample.setBssid(readString(sendObject(interface, "bssid")));
        sample.setConnected(!sample.bssid().empty());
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
        } else {
            sample.setNote("CoreWLAN can restrict SSID/BSSID without location permission");
        }
        samples.push_back(sample);
    }
    return samples;
}
#endif
