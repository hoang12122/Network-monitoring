#pragma once

#include <string>

// Giao thuc va trang thai kiem tra mang dung chung.
enum class Protocol { Icmp, Tcp, Snmp };

enum class ProbeStatus { Responding, NoReply, Refused, Timeout, Error };

// Chuyen doi enum sang chuoi va lay moc thoi gian UTC.
std::string protocolToString(Protocol protocol);
std::string probeStatusToString(ProbeStatus status);
Protocol stringToProtocol(const std::string& text);
ProbeStatus stringToProbeStatus(const std::string& text);
std::string currentIsoTimestamp();
