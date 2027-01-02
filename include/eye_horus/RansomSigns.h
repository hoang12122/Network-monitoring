#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
// One known sign of ransomware.
class RansomSign {
public:
    // note: file name of a ransom note, with * and ?
    // ext: extension of encrypted files, with its dot
    // file: other trace, as the end of a path ("Users\Public\elst.txt")
    // hash: SHA-256 of a program.  ip: address a program was loaded from
    std::string kind, value, family;
    bool sure = true; // false: also seen for harmless reasons, so only a suspicion
    bool own = false; // added by the user
};
// Known signs, built in and from ransomware-ioc.txt of the data folder. Comparing is by name
// without upper and lower case, as Windows does.
class RansomSigns {
public:
    static constexpr const char* kFile = "ransomware-ioc.txt";
    explicit RansomSigns(const std::string& dataDir = {});

    const std::vector<RansomSign>& all() const {
        return signs_;
    }
    // A file by its path inside the share ("Users\Public\elst.txt").
    std::optional<RansomSign> file(const std::string& path) const;
    std::optional<RansomSign> hash(const std::string& sha256) const;
    const std::set<std::string>& addresses() const {
        return addresses_;
    }
    // "report.docx.qwxzy" -> "qwxzy": a document with something behind its real extension.
    // Empty for everything usual. Many files with the same one are a suspicion.
    static std::string addedExtension(const std::string& name);
    // What a log line tells about ransomware at work, or empty. English and Vietnamese.
    class LogSign {
    public:
        std::string vi, en;
    };
    std::optional<LogSign> log(const std::string& line) const;

    // "kind|value|family|sure". Throws std::invalid_argument.
    static RansomSign parse(const std::string& line);
    // Appends to the file of the user. Throws std::invalid_argument or std::runtime_error.
    static RansomSign add(const std::string& dataDir, const std::string& kind,
                          const std::string& value, const std::string& family);
    static bool matches(const std::string& pattern, const std::string& text);

private:
    void take(RansomSign sign);
    std::vector<RansomSign> signs_;
    std::map<std::string, std::size_t> names_, extensions_, hashes_;
    std::vector<std::size_t> patterns_, paths_;
    std::set<std::string> addresses_;
};
} // namespace eyehorus
