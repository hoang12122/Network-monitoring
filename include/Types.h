#pragma once

#include <string>

enum class Protocol { Icmp, Tcp };

enum class ProbeStatus { Responding, NoReply, Refused, Timeout, Error };

std::string protocolToString(Protocol protocol);
std::string probeStatusToString(ProbeStatus status);
Protocol stringToProtocol(const std::string& text);
ProbeStatus stringToProbeStatus(const std::string& text);
std::string currentIsoTimestamp();
