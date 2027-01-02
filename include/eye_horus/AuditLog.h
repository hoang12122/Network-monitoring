#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace eyehorus {
class AuditEntry {
public:
    std::uint64_t serial = 0;
    std::string time; // UTC, "2027-01-02T08:20:00Z"
    std::string user, host;
    std::string via;    // "cli", "gui" or "terminal"
    std::string action; // see AuditLog::actionName
    std::string target;
    std::string result; // "started", "done", "failed" or "blocked"
    std::string detail;
};
class AuditCheck {
public:
    bool intact = true;
    std::uint64_t count = 0;
    std::string seal; // hash of the newest entry; it vouches for all entries before it
    std::string problemVi, problemEn;
};
// Who did what to which target, and when: one line of JSON for each event in audit.jsonl of
// the data folder. Each line carries the hash of the line before it, and audit.head the
// newest one, so a changed, removed or reordered line shows. The program only adds lines.
//
// It cannot stop someone with this account who rebuilds the whole file: for that a copy of
// the seal has to be kept elsewhere.
class AuditLog {
public:
    explicit AuditLog(const std::string& dataDir);

    // Throws std::runtime_error when the entry cannot be stored: what has to be on record must
    // not go on without it.
    void write(const std::string& action, const std::string& target, const std::string& result,
               const std::string& detail = "") const;
    // Oldest first; lines that cannot be read are left out (check() reports them).
    std::vector<AuditEntry> entries() const;
    AuditCheck check() const;
    std::string csv() const;
    std::string raw() const; // the file itself

    static std::string actionName(const std::string& action, bool vi);
    static std::string resultName(const std::string& result, bool vi);
    // Which part of the program the entries of this run come from; "cli" until set.
    static void setVia(const std::string& via);

private:
    std::filesystem::path path_, head_, lock_;
};
} // namespace eyehorus
