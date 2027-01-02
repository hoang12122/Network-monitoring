#pragma once
#include "AlertRecord.h"
#include "ProbeResult.h"
#include "eye_horus/Investigation.h"
#include "eye_horus/ToolAdvisor.h"
#include "eye_horus/ZeroTrust.h"
#include <iosfwd>

namespace eyehorus {
// Ports that answered in their latest check, and open alerts.
AdvisorContext advisorContext(const std::vector<ProbeResult>& probes,
                              const std::vector<AlertRecord>& events);
std::vector<std::string> suggestionLines(const ToolAdvisor& advisor, const AdvisorContext& context,
                                         bool vietnamese);
std::string severityName(Severity severity, bool vietnamese);
std::string phaseName(CasePhase phase, bool vietnamese);
std::vector<std::string> caseLines(const ToolAdvisor& advisor, const InvestigationCase& item,
                                   bool vietnamese);
std::vector<std::string> investigationLines(const ToolAdvisor& advisor,
                                            const std::vector<InvestigationCase>& cases,
                                            bool vietnamese);
std::vector<std::string> toolLines(const ToolAdvisor& advisor, bool vietnamese);
// The Zero Trust posture: score, weak points (the "vulnerability architecture") and the
// attack paths they open. Eye Horus runs none of the tests it lists.
std::vector<std::string> zeroTrustLines(const ToolAdvisor& advisor, const ZeroTrustReport& report,
                                        bool vietnamese);
std::vector<std::string> explainLines(const ToolAdvisor& advisor, const SecurityTool& tool,
                                      bool vietnamese);
// What an AI question carries: tool names, open port numbers and the vulnerabilities Eye Horus
// found (names, severities, CVEs), never an address or a device name.
std::string aiContext(const ToolAdvisor& advisor, const AdvisorContext& context,
                      const OasmResult& findings = {});
void printLines(std::ostream& out, const std::vector<std::string>& lines);
// Exactly what would be sent to OASM.
std::vector<std::string> oasmReportLines(const std::vector<OasmReport>& reports, bool vi);
} // namespace eyehorus
