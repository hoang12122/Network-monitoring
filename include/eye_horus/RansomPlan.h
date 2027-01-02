#pragma once
#include "eye_horus/RansomCures.h"
#include "eye_horus/RansomSigns.h"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace eyehorus {
// A command that a person runs, never Eye Horus. <IP> stands for the computer.
class RansomCommand {
public:
    std::string vi, en; // where and with what
    std::string text;
};
class RansomStep {
public:
    std::string id, phase; // isolate, collect, identify or respond
    std::string vi, en;
    std::vector<RansomCommand> commands;
    bool evidence = false; // gives files that should be sealed
};
// What is known from one name or file.
class RansomFamily {
public:
    std::string family; // empty: unknown
    bool sure = false;  // by content or hash, not by name alone
    std::string vi, en; // how it was recognised
    std::vector<RansomCommand> advice;
    std::vector<RansomCure> cures; // free decryptors for this family
};
// The response to ransomware in order: isolate, keep evidence from the most volatile on, identify
// the malware, and only then respond. Keeps for each computer what was done, by whom and when, in
// ransomware-plan.json of the data folder. It guides and records; it runs nothing.
class RansomPlan {
public:
    static constexpr const char* kFile = "ransomware-plan.json";
    class Done {
    public:
        std::uint64_t time = 0;
        std::string person, note;
    };
    class Case {
    public:
        std::string package; // evidence package with the sealed files
        std::map<std::string, Done> done;
    };
    class Sealed {
    public:
        std::string folder, sha256, fingerprint;
        bool copied = true; // false: too large, so only its hash is on record
    };
    explicit RansomPlan(std::string dataDir) : dataDir_(std::move(dataDir)) {}

    static const std::vector<RansomStep>& steps();
    static std::string phaseName(const std::string& phase, bool vi);
    static std::string fill(const std::string& command, const std::string& address);
    static RansomFamily identify(const RansomSigns& signs, const std::string& nameOrPath,
                                 bool open = true); // open: look into the file as well

    std::map<std::string, Case> cases() const;
    Case of(const std::string& address) const;
    // True when every step that collects evidence is done.
    static bool collected(const Case& one);
    // All of these throw std::invalid_argument for a wrong address or step.
    void done(const std::string& address, const std::string& step, const std::string& person,
              const std::string& note) const;
    void undo(const std::string& address, const std::string& step) const;
    // Puts one file into the evidence package of this computer, which is opened when needed, and
    // marks the step as done. A file of `most` bytes or more stays where it is and only its
    // SHA-256 goes on record.
    Sealed seal(const std::string& address, const std::string& step, const std::string& file,
                const std::string& person, std::uint64_t most = std::uint64_t{1} << 33U) const;

private:
    void save(const std::map<std::string, Case>& all) const;
    std::string dataDir_;
};
} // namespace eyehorus
