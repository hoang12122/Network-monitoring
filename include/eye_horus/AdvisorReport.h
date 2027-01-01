#pragma once
#include "AlertRecord.h"
#include "ProbeResult.h"
#include "eye_horus/ToolAdvisor.h"
#include <iosfwd>

namespace eyehorus {
// Ports that answered in their latest check, and open alerts.
AdvisorContext advisorContext(const std::vector<ProbeResult>& probes,
                              const std::vector<AlertRecord>& events);
std::vector<std::string> suggestionLines(const ToolAdvisor& advisor, const AdvisorContext& context,
                                         bool vietnamese);
std::vector<std::string> toolLines(const ToolAdvisor& advisor, bool vietnamese);
std::vector<std::string> explainLines(const ToolAdvisor& advisor, const SecurityTool& tool,
                                      bool vietnamese);
// What an AI question carries: tool names and port numbers, no address and no name.
std::string aiContext(const ToolAdvisor& advisor, const AdvisorContext& context);
void printLines(std::ostream& out, const std::vector<std::string>& lines);
} // namespace eyehorus
