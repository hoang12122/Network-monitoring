#pragma once
#include "eye_horus/OasmClient.h"
#include "eye_horus/ToolAdvisor.h"
#include <functional>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
// In the order of the work: evidence is kept before anything is changed.
enum class CasePhase { Confirm, Preserve, Analyse, Check, Contain, Recover };
class CaseStep {
public:
    CasePhase phase = CasePhase::Confirm;
    std::string textVi, textEn;
    std::string tool, command; // both may be empty: advice without a command
    std::string undo;          // not empty: the command changes this computer
    bool installed = true;
};
// An offensive check to run only on a system the user is allowed to test. The command keeps
// its <host>/<port> placeholders, so Eye Horus never aims it at a real address: the user fills
// them in. Eye Horus runs none of these.
class CaseAttack {
public:
    std::string methodVi, methodEn;
    std::string tool, command; // tool may be empty: the method is a command of its own
    bool installed = true;
};
class InvestigationCase {
public:
    std::string subject; // an IPv4 address, or a host name that only OASM knows
    Severity severity = Severity::Medium;
    std::vector<std::string> reasonsVi, reasonsEn;
    std::vector<Proof> proofs; // one for each reason; empty when there is nothing to show
    std::vector<CaseStep> steps;
    std::vector<std::uint16_t> riskyPorts;
    std::vector<CaseAttack> attacks; // authorized testing; placeholders, never run
    bool weakness = false;           // more than a lost or slow connection
    bool outsideScope = false;       // scans and attacks are left out: nobody allowed them

    // For OASM: what was seen and how to fix it, without any command.
    OasmReport report(bool vi) const;
};
// What the commands need to know about the computer they are typed on.
class ThisComputer {
public:
    std::set<std::string> addresses, gateways;
    std::function<std::string(const std::string& address)> card; // network card towards it

    static ThisComputer look();
};
// Turns alerts, risky open ports and OASM findings into one case for each device, with
// ordered steps. It runs nothing. Devices outside the local network only get steps that
// send nothing to them.
class Investigation {
public:
    Investigation(const ToolAdvisor& advisor, AdvisorContext context, ThisComputer computer,
                  OasmResult oasm = {});
    // Most severe first.
    std::vector<InvestigationCase> cases() const;
    // What Eye Horus itself saw, for OASM: at most OasmClient::kMostReports, worst first.
    static std::vector<OasmReport> reports(const ToolAdvisor& advisor,
                                           const AdvisorContext& context, bool vi);
    // For an address the user finds suspicious. Throws std::invalid_argument.
    InvestigationCase trace(const std::string& address) const;

private:
    InvestigationCase build(const std::string& subject, bool asked) const;
    const ToolAdvisor& advisor_;
    AdvisorContext context_;
    ThisComputer computer_;
    OasmResult oasm_;
};
} // namespace eyehorus
