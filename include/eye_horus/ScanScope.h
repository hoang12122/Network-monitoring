#pragma once
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace eyehorus {
// What somebody gave permission to scan and test.
class ScopeEntry {
public:
    std::string target; // "192.168.1.0/24", "192.168.1.5" or a host name
    std::string note;   // whose permission it is, or which document
    std::string by;     // the person who declared it
    std::string added;  // UTC
};
// A target nobody declared. what() is English, vi() the same in Vietnamese.
class OutsideScope : public std::invalid_argument {
public:
    OutsideScope(std::string vi, const std::string& en)
        : std::invalid_argument(en), vi_(std::move(vi)) {}
    const std::string& vi() const {
        return vi_;
    }

private:
    std::string vi_;
};
// The authorised targets, in scope.json of the data folder. Nothing is authorised until the
// user declares it. Every scan, every pentest plan and every suggested attack asks here
// first; the monitoring of devices the user added does not.
class ScanScope {
public:
    // A file that cannot be read authorises nothing.
    static ScanScope load(const std::string& dataDir);

    const std::vector<ScopeEntry>& entries() const {
        return entries_;
    }
    bool damaged() const {
        return damaged_;
    }
    // An address, a network, a host name, or several with commas. All of it has to lie inside
    // what was declared. Host names count only as they were declared: nothing is looked up.
    bool allows(const std::string& target) const;
    // Addresses and host names in a sentence.
    static std::vector<std::string> targetsIn(const std::string& text);

    // Changes the file and writes the change to the audit log. Both throw
    // std::invalid_argument for a target that cannot be declared or is not there.
    // Targets outside the private ranges need a note that says who gave permission.
    static ScopeEntry add(const std::string& dataDir, const std::string& target,
                          const std::string& note);
    static void remove(const std::string& dataDir, const std::string& target);

    // Before each scan: puts it in the audit log, or throws OutsideScope when it is not
    // authorised (that is logged as well). Also throws when the log cannot be written.
    static void authorise(const std::string& dataDir, const std::string& action,
                          const std::string& target, const std::string& detail = "");
    // The same for a plan about a target given in words. Each address and host name in the
    // text has to be authorised, and something has to be declared at all.
    static void authoriseText(const std::string& dataDir, const std::string& action,
                              const std::string& text);
    // For the advisor: whether a target is authorised, as the file is now.
    static std::function<bool(const std::string&)> checker(const std::string& dataDir);

private:
    static OutsideScope refusal(const ScanScope& scope, const std::string& target);
    void save(const std::string& dataDir) const;

    std::vector<ScopeEntry> entries_;
    bool damaged_ = false;
};
} // namespace eyehorus
