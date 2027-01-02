#pragma once
#include "eye_horus/Investigation.h"
#include <string>

namespace eyehorus {
// A coherent, exportable record of one incident, built from an investigation case. It gathers
// what Eye Horus already knows (subject, severity, reasons, risky ports and the time) together
// with the ordered response steps of the defensive chain: detect and confirm, keep evidence,
// analyse, contain the source (each block command carries its undo), recover and patch, then
// watch egress. Eye Horus runs nothing; the operator runs each command and decides.
class IncidentReport {
public:
    explicit IncidentReport(InvestigationCase incident, std::string isoTime = {});
    // The current time as 2027-01-02T03:40:00Z (UTC). Used when no time is given.
    static std::string nowIso();
    const std::string& subject() const {
        return incident_.subject;
    }
    Severity severity() const {
        return incident_.severity;
    }
    // A dossier a person reads and keeps, in Markdown.
    std::string markdown(bool vietnamese) const;
    // The same record for tooling, as JSON. Neutral English text, safe to store or compare.
    std::string json() const;

private:
    InvestigationCase incident_;
    std::string time_;
};
} // namespace eyehorus
