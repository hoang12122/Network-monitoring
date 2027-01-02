#pragma once
#include "eye_horus/AssetGraph.h"
#include "eye_horus/Json.h"
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
enum class CaseStatus { New, Investigating, Contained, Resolved, Closed };
// Unsure is an answer of its own: the evidence does not decide, so a person has to.
enum class CaseVerdict { Attack, Unsure, Weak, Outage };
// One point of evidence, with where it comes from, so each verdict can be checked.
class CaseReceipt {
public:
    unsigned points = 0;
    std::string vi, en; // the English text goes to the AI: no address, name or log line in it
    Proof proof = {};   // never sent to the AI
};
class CaseAlert {
public:
    std::string source, textVi, textEn;
    Severity severity = Severity::Medium;
    std::uint64_t since = 0, seen = 0; // UTC seconds
    bool active = true, security = false;
    std::vector<std::string> techniques;
    std::string evidence; // the log line or file it rests on
};
class CaseEntry { // one line of the history
public:
    std::uint64_t time = 0;
    std::string who, vi, en; // who: eye-horus, user or ai
};
class AttackTechnique {
public:
    std::string id, name, tacticVi, tacticEn;
    unsigned stage = 0; // order of the tactic in an attack, 0: not known
};
class SocCase {
public:
    std::string id;    // EH-0001
    std::string asset; // id in the asset graph
    std::string name, address;
    CaseStatus status = CaseStatus::New;
    CaseVerdict verdict = CaseVerdict::Unsure;
    unsigned confidence = 0; // 0-100: how much the evidence weighs
    Severity severity = Severity::Medium;
    std::uint64_t opened = 0, updated = 0, closed = 0;
    std::vector<CaseReceipt> receipts;
    std::map<std::string, CaseAlert> alerts; // by what they say, without numbers
    std::set<std::string> cves;              // known weaknesses of the device
    std::vector<CaseEntry> history;
    std::map<std::string, std::string> steps; // English text of a step -> done or skipped
    std::string opinion;                      // what the AI wrote, checked by opinionIssues

    bool open() const {
        return status != CaseStatus::Closed;
    }
    std::vector<AttackTechnique> techniques() const; // in the order of an attack
    std::string titleVi() const;
    std::string titleEn() const;
};
// The security operations desk of Eye Horus: joins the alerts of every source on one device
// into one case, weighs the evidence, and keeps what people decide. It follows the way of
// work of AI SOC platforms such as AiSOC, in code of its own. It runs and blocks nothing:
// each step waits for a person.
class SocDesk {
public:
    static constexpr std::size_t kCases = 500; // the oldest closed ones are forgotten first

    explicit SocDesk(const std::string& dataDir);
    // Takes what all systems say now. True when something changed.
    bool update(const std::vector<LinkedAsset>& assets, std::uint64_t now);
    std::vector<SocCase> cases() const;        // open first, most severe first
    SocCase find(const std::string& id) const; // throws std::invalid_argument

    // Decisions of the user; each one is written into the history. They throw
    // std::invalid_argument.
    void move(const std::string& id, const std::string& status, const std::string& reason,
              std::uint64_t now);
    void step(const std::string& id, const std::string& textVi, const std::string& textEn,
              const std::string& state, std::uint64_t now);
    void comment(const std::string& id, const std::string& text, std::uint64_t now);
    void opinion(const std::string& id, const std::string& text, std::uint64_t now);
    void save();

    // What a case may become next.
    static std::vector<CaseStatus> next(CaseStatus status);
    static const char* statusName(CaseStatus status);
    static const char* verdictName(CaseVerdict verdict);
    static const char* statusText(CaseStatus status, bool vi); // for people
    static const char* verdictText(CaseVerdict verdict, bool vi);
    static std::string sourceName(const std::string& source); // "siem" -> "SIEM"
    static bool securitySource(const std::string& source);
    static AttackTechnique technique(const std::string& id);
    // The question for the AI: evidence only, without addresses or device names.
    static std::string question(const SocCase& item, bool vi);
    // Addresses, CVEs and techniques the text names although the case does not know them.
    static std::vector<std::string> opinionIssues(const SocCase& item);
    static std::string report(const SocCase& item, bool vi);
    static void write(Json& json, const SocCase& item);

private:
    static bool worthy(const LinkedAsset& asset);
    static void weigh(SocCase& item, const LinkedAsset* asset);
    SocCase& at(const std::string& id);
    static void note(SocCase& item, const std::string& who, const std::string& vi,
                     const std::string& en, std::uint64_t now);
    void load();

    const std::string path_;
    mutable std::mutex mutex_;
    std::vector<SocCase> cases_; // in the order they were opened
    // Alerts that were still open when their case was closed: no new case until they end.
    std::map<std::string, std::set<std::string>> handled_; // by asset
    std::uint64_t serial_ = 0;
    bool changed_ = false;
};
} // namespace eyehorus
