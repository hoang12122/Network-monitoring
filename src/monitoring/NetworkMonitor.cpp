#include "NetworkMonitor.h"

#include "Types.h"

std::string protocolToString(Protocol protocol) {
    // TODO(TV3): Verify string mapping matches CSV schema and docs/architecture.md.
    switch (protocol) {
        case Protocol::Icmp:
            return "ICMP";
        case Protocol::Tcp:
            return "TCP";
    }
    return "ICMP";
}

std::string probeStatusToString(ProbeStatus status) {
    // TODO(TV3): Verify string mapping matches CSV schema and docs/architecture.md.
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
    // TODO(TV3): Parse protocol strings case-insensitively and handle invalid inputs.
    if (text == "TCP") {
        return Protocol::Tcp;
    }
    return Protocol::Icmp;
}

ProbeStatus stringToProbeStatus(const std::string& text) {
    // TODO(TV3): Parse ProbeStatus strings case-insensitively.
    if (text == "RESPONDING") {
        return ProbeStatus::Responding;
    }
    if (text == "NO_REPLY") {
        return ProbeStatus::NoReply;
    }
    if (text == "REFUSED") {
        return ProbeStatus::Refused;
    }
    if (text == "TIMEOUT") {
        return ProbeStatus::Timeout;
    }
    return ProbeStatus::Error;
}

std::string currentIsoTimestamp() {
    // TODO(TV3): Format current UTC time as ISO-8601 (YYYY-MM-DDTHH:MM:SSZ).
    return "1970-01-01T00:00:00Z";
}
