#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

namespace eyehorus {
class EvidenceText {
public:
    std::string vi, en;
};
class EvidenceError : public std::runtime_error {
public:
    EvidenceError(std::string vi, const std::string& en)
        : std::runtime_error(en), vi_(std::move(vi)) {}
    const std::string& vi() const {
        return vi_;
    }

private:
    std::string vi_;
};
// The clock of this computer in UTC, and what the system itself says about that clock.
class EvidenceClock {
public:
    std::string utc;    // 2027-01-02T03:40:00.123Z
    std::string status; // "synchronised", "not synchronised" or "unknown"
    static EvidenceClock now();
};
// One line of the custody log.
class CustodyStep {
public:
    std::uint64_t number = 0;
    std::string time, clock;
    std::string action; // open, collect, note, handover, receive, export
    std::string person, account, host, tool;
    std::string item, sha256, from, modified; // of a collected file
    std::uint64_t size = 0;
    std::string to, note;
    std::string previous;    // SHA-256 of the line before
    std::string fingerprint; // SHA-256 of this line; not stored, always worked out
};
class EvidenceCheck {
public:
    std::vector<CustodyStep> steps;
    std::vector<EvidenceText> problems; // empty: nothing was changed
    std::vector<EvidenceText> warnings;
    std::string holder;            // who has the evidence now
    std::string awaiting;          // handed over to this person, who has not confirmed yet
    std::uint64_t matchedStep = 0; // the step that the given fingerprint belongs to
    bool intact() const {
        return problems.empty();
    }
    std::string fingerprint() const {
        return steps.empty() ? std::string() : steps.back().fingerprint;
    }
};
// A folder with the evidence of one incident that anybody can check later:
//   items/001-...   the files, byte for byte
//   custody.jsonl   who did what, when and from where; each line holds the SHA-256 of the line
//                   before, and the line of a file holds the SHA-256 of that file
//   SHA256SUMS      for "sha256sum -c"
// The SHA-256 of the last line is the fingerprint of the whole package. Lines are only added, so
// a fingerprint written down earlier stays valid. Hashes alone cannot stop somebody who rewrites
// the whole folder: that shows only against a fingerprint kept elsewhere.
//
// Every change first checks the package and is refused when something does not match, or when
// the person is not the one who holds the evidence.
class EvidencePackage {
public:
    class Text { // evidence that Eye Horus wrote itself
    public:
        std::string name, content;
    };
    explicit EvidencePackage(std::filesystem::path folder);

    // Opens a package below `root` and puts the texts and files in it.
    static EvidencePackage create(const std::filesystem::path& root, const std::string& subject,
                                  const std::string& person, const std::vector<Text>& texts,
                                  const std::vector<std::filesystem::path>& files);
    // What Eye Horus keeps about the network in its data folder. No keys or passwords.
    static std::vector<std::filesystem::path> records(const std::filesystem::path& dataDir);
    static std::filesystem::path root(const std::filesystem::path& dataDir);
    static bool validId(const std::string& id);
    static std::vector<std::string> list(const std::filesystem::path& root); // newest first
    // EYE_HORUS_OPERATOR, or the account (behind sudo) that runs this program.
    static std::string defaultPerson();

    const std::filesystem::path& folder() const {
        return folder_;
    }
    std::string id() const {
        return folder_.filename().u8string();
    }
    EvidenceCheck verify(const std::string& fingerprint = {}) const;
    CustodyStep collect(const std::filesystem::path& file, const std::string& person,
                        const std::string& note = {});
    CustodyStep note(const std::string& person, const std::string& text);
    CustodyStep handOver(const std::string& person, const std::string& to,
                         const std::string& note = {});
    CustodyStep receive(const std::string& person, const std::string& note = {});
    // One .tar file next to `target` folder; returns its path and SHA-256.
    class Archive {
    public:
        std::filesystem::path file;
        std::string sha256, fingerprint;
    };
    Archive exportTo(const std::filesystem::path& directory, const std::string& person);

private:
    EvidenceCheck ready(const std::string& action, const std::string& person) const;
    CustodyStep addFile(const std::filesystem::path& source, CustodyStep step,
                        const EvidenceCheck& before);
    CustodyStep addText(const Text& text, CustodyStep step, const EvidenceCheck& before);
    CustodyStep append(CustodyStep step, const EvidenceCheck& before);
    std::filesystem::path folder_;
};
} // namespace eyehorus
