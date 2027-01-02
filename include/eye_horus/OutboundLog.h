#pragma once
#include "eye_horus/SecurityEvents.h"
#include <string>

namespace netops {
class JsonValue;
}
namespace eyehorus {
// Logs that show what attack tools leave behind: requests to a web server, and local devices
// that talk to AI services or send much data out. All of it is text from outside.
class OutboundLog {
public:
    // The access log of nginx or Apache ("combined"). Only requests that look like an attack
    // and refused ones are events.
    static bool web(const std::string& text, SecurityEvent& event);
    // A DNS server (dnsmasq, Pi-hole, unbound, BIND) or the Squid proxy.
    static bool lookup(const std::string& text, SecurityEvent& event);
    // Suricata events of type dns, tls and flow.
    static bool suricata(const netops::JsonValue& root, SecurityEvent& event);

    // The API of a well-known AI service. Chat pages that people open are not in the list.
    static bool aiService(const std::string& host);

private:
    static bool aiCall(const std::string& client, const std::string& host, SecurityEvent& event);
};
} // namespace eyehorus
