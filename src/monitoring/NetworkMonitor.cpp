#include "NetworkMonitor.h"

#include "Types.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>

namespace {

std::string toUpperCopy(const std::string& text) {
    std::string upper = text;
    std::transform(upper.begin(), upper.end(), upper.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return upper;
}

} // namespace

// --- Khoi tao va quy doi loai/trang thai ---

std::string protocolToString(Protocol protocol) {
    switch (protocol) {
        case Protocol::Icmp:
            return "ICMP";
        case Protocol::Tcp:
            return "TCP";
        case Protocol::Snmp:
            return "SNMP";
    }
    return "ICMP";
}

std::string probeStatusToString(ProbeStatus status) {
    switch (status) {
        case ProbeStatus::Responding:
            return "RESPONDING";
        case ProbeStatus::NoReply:
            return "NO_REPLY";
        case ProbeStatus::Refused:
            return "REFUSED";
        case ProbeStatus::Timeout:
            return "TIMEOUT";
        case ProbeStatus::Error:
            return "ERROR";
    }
    return "ERROR";
}

Protocol stringToProtocol(const std::string& text) {
    const std::string upper = toUpperCopy(text);
    if (upper == "SNMP") {
        return Protocol::Snmp;
    }
    if (upper == "TCP") {
        return Protocol::Tcp;
    }
    return Protocol::Icmp;
}

ProbeStatus stringToProbeStatus(const std::string& text) {
    const std::string upper = toUpperCopy(text);
    if (upper == "RESPONDING") {
        return ProbeStatus::Responding;
    }
    if (upper == "NO_REPLY" || upper == "NOREPLY") {
        return ProbeStatus::NoReply;
    }
    if (upper == "REFUSED") {
        return ProbeStatus::Refused;
    }
    if (upper == "TIMEOUT") {
        return ProbeStatus::Timeout;
    }
    return ProbeStatus::Error;
}

// --- Dinh dang moc thoi gian UTC ---

std::string currentIsoTimestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t nowTimeT = std::chrono::system_clock::to_time_t(now);

    std::tm utcTm{};
#if defined(_WIN32)
    gmtime_s(&utcTm, &nowTimeT);
#else
    gmtime_r(&nowTimeT, &utcTm);
#endif

    char buf[32] = {};
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utcTm) == 0) {
        return "";
    }
    return std::string(buf);
}
