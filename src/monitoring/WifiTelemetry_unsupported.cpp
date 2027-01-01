#include "WifiTelemetry.h"

const char* WifiTelemetry::backendName() {
    return "Unsupported operating system";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    return {};
}

WifiScanResult WifiTelemetry::scan(bool) {
    WifiScanResult result;
    result.note = "Wi-Fi scanning is not supported on this operating system";
    return result;
}
