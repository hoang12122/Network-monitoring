#include "WifiTelemetry.h"

const char* WifiTelemetry::backendName() {
    return "Unsupported operating system";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    return {};
}
