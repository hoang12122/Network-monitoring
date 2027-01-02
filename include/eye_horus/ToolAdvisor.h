#pragma once
#include "eye_horus/OasmClient.h" // Severity
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <string>
#include <vector>

namespace eyehorus {
enum class ToolSide {
    Observe, // looks at traffic or at this computer
    Defend,  // detects, blocks or hardens
    Assess,  // sends probes to a system to find weaknesses
    Exploit  // attacks; described, never given a target by this program
};
class SecurityTool {
public:
    std::string name, binary, package;
    ToolSide side = ToolSide::Observe;
    std::string purposeVi, purposeEn;
    std::string command; // a first safe step; <host> and <card> are for the user to fill in
    std::string defenceVi, defenceEn; // Exploit only: what stops it
    std::string link;
};
class OpenService {
public:
    std::string address;
    std::uint16_t port = 0;
    std::uint64_t seen = 0; // UTC seconds of the check, 0: not known

    Proof proof() const { // it answered; what it is follows from the port number only
        return {"Eye Horus", seen, "TCP " + std::to_string(port), true};
    }
};
class OpenAlert {
public:
    std::string address, message, time;

    bool slow() const {
        return message.rfind("High RTT", 0) == 0; // otherwise the device does not answer
    }
};
// A security alert of another source: the security log, Wazuh, Elastic or AiSOC.
class SecuritySign {
public:
    std::string address, textVi, textEn;
    Severity severity = Severity::Medium;
    Proof proof = {};
};
class AdvisorContext {
public:
    std::vector<OpenService> services; // answered in the latest check of each port
    unsigned activeAlerts = 0;
    std::vector<OpenAlert> alerts; // the active ones
    std::vector<SecuritySign> signs;
    // Whether the user may scan and test this address or network (ScanScope::checker).
    // Without it nothing is authorised, and no scan or attack is suggested.
    std::function<bool(const std::string& target)> authorised;

    bool allows(const std::string& target) const {
        return authorised && authorised(target);
    }
};
// What an open port means and which tool looks closer.
class PortAdvice {
public:
    std::vector<std::uint16_t> ports;
    bool risky = false; // worth an investigation even without an alert
    std::string tool, command;
    std::string reasonVi, reasonEn, actionVi, actionEn;
    bool severe = false; // readable passwords or full control without a login
    // Authorized testing only: which offensive tool probes this weakness and how. The
    // command keeps its <host>/<port> placeholders so this program never aims it at a
    // real address; the user fills them in on a system they are allowed to test.
    std::string attackTool = {}, attackVi = {}, attackEn = {}, attackCommand = {};

    std::string commandFor(const std::string& address, std::uint16_t port) const;
};
class Suggestion {
public:
    std::string reasonVi, reasonEn, actionVi, actionEn;
    std::string tool, command; // both empty: advice without a tool
    bool installed = false;
};
// Finds the security tools of this computer and suggests which one fits what was
// observed. It starts none of them and sends nothing.
class ToolAdvisor {
public:
    using Finder = std::function<bool(const std::string& binary)>;

private:
    std::vector<bool> installed_;
    std::string system_;
    bool securitySystem_ = false;
    bool debian_ = false;
    bool kali_ = false;

public:
    // The default looks for each program in PATH and reads /etc/os-release.
    ToolAdvisor();
    ToolAdvisor(const Finder& find, std::istream& osRelease);

    static const std::vector<SecurityTool>& catalog();
    static const SecurityTool* find(const std::string& name);
    // Advice for any port; the last resort is to identify the service.
    static const PortAdvice& adviceFor(std::uint16_t port);
    static std::vector<std::uint16_t> riskyPorts();
    // Private, loopback and link-local IPv4: the only addresses put into a command that
    // sends anything to them.
    static bool localAddress(const std::string& ipv4);

    bool has(const std::string& tool) const;
    bool installed(std::size_t catalogIndex) const {
        return installed_.at(catalogIndex);
    }
    const std::string& system() const {
        return system_;
    }
    // Kali, Parrot, BlackArch and similar.
    bool securitySystem() const {
        return securitySystem_;
    }
    // Empty when this system's package names are not known.
    std::string installCommand(const SecurityTool& tool) const;
    std::vector<Suggestion> suggest(const AdvisorContext& context) const;
};
} // namespace eyehorus
