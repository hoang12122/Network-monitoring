#pragma once
#include "eye_horus/Investigation.h" // CaseAttack, ThisComputer
#include "eye_horus/OasmClient.h"
#include "eye_horus/ToolAdvisor.h"
#include <string>
#include <vector>

namespace eyehorus {
// The Zero Trust principle a weak point breaks. The model never trusts by location:
// it authenticates and verifies every access, gives the least privilege, segments the
// network, and assumes the inside is already breached.
enum class ZeroTrustPrinciple {
    Identity,       // authenticate every access; no anonymous or implicitly trusted admin
    LeastPrivilege, // expose only what a role needs; data and admin off the open network
    Segmentation,   // microsegmentation; a foothold must not reach the whole network
    Verify,         // encrypt and verify every session; no plaintext or unverified channel
    AssumeBreach    // default-deny; watch and contain as if the inside is already breached
};
// One weak point of the "vulnerability architecture": a place the network trusts something it
// should verify, with an authorized way to test that trust. The command keeps its
// <host>/<subnet>/<user> placeholders, so Eye Horus never aims it at a real address.
class ZeroTrustFinding {
public:
    ZeroTrustPrinciple principle = ZeroTrustPrinciple::LeastPrivilege;
    std::string subject; // "192.168.1.66:445", an address, or "192.168.1.0/24"
    Severity severity = Severity::Medium;
    std::string reasonVi, reasonEn;  // the implicit trust that breaks the principle
    Proof proof;                     // who saw it and when; says when it is only a guess
    std::string fixVi, fixEn;        // the Zero Trust way to remove that trust
    std::vector<CaseAttack> attacks; // authorized tests; placeholders, never run
    bool outsideScope = false;       // tests are left out: nobody allowed them
};
// A Zero Trust reading of what Eye Horus has seen: a posture score, the weak points most
// severe first, and the attack paths they open across the network.
class ZeroTrustReport {
public:
    int score = 100;                  // 0..100 posture, higher is tighter
    std::size_t hosts = 0, ports = 0; // what the score rests on
    std::vector<ZeroTrustFinding> findings;
    std::vector<std::string> pathsVi, pathsEn;

    bool empty() const {
        return findings.empty();
    }
};
// Reads the devices, ports and flows Eye Horus has already seen (from --asm, OASM and the
// latest checks) and scores them against Zero Trust. It sends nothing and starts nothing;
// every attack it lists keeps its placeholders for a system the user is allowed to test.
class ZeroTrust {
public:
    ZeroTrust(const ToolAdvisor& advisor, AdvisorContext context, ThisComputer computer,
              OasmResult oasm = {});
    ZeroTrustReport assess() const;

private:
    const ToolAdvisor& advisor_;
    AdvisorContext context_;
    ThisComputer computer_;
    OasmResult oasm_;
};
std::string principleName(ZeroTrustPrinciple principle, bool vietnamese);
} // namespace eyehorus
