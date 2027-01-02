#pragma once
#include <string>
#include <vector>

namespace eyehorus {
enum class ReadyState { Ready, Limited, Missing };
class NetworkCard {
public:
    std::string name;
    bool wireless = false, carrier = false;
};
// What was observed about this computer and this build. Gathering is separate from judging,
// so that the judgement can be tested without the hardware.
class ReadinessFacts {
public:
    bool linuxSystem = false;
    bool rawCapture = false, netAdmin = false; // may capture, may start a Wi-Fi scan
    bool captureBuilt = false, snmpBuilt = false, httpsBuilt = false, storeBuilt = false;
    bool snmpCredentials = false, journalReadable = false, syslogPortFree = true;
    bool virtualMachine = false;
    std::vector<NetworkCard> cards;
    std::vector<std::string> tools; // programs found

    bool has(const std::string& tool) const;
};
class ReadinessItem {
public:
    std::string id;
    ReadyState state = ReadyState::Missing;
    std::string titleVi, titleEn, detailVi, detailEn;
    std::string fix; // a command, or empty
};
class Readiness {
public:
    static const std::vector<std::string>& usefulTools();
    // Opens nothing on the network except, for a moment, the local syslog port.
    static ReadinessFacts gather();
    static std::vector<ReadinessItem> judge(const ReadinessFacts& facts);
    static std::string format(const std::vector<ReadinessItem>& items, bool vietnamese);
};
} // namespace eyehorus
