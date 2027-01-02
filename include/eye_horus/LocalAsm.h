#pragma once
#include "eye_horus/OasmClient.h" // OasmResult, OasmFinding, OasmService, Severity
#include <functional>
#include <string>
#include <vector>

namespace eyehorus {
// A native, in-process attack-surface scan. Eye Horus drives the real scanners
// that are already installed on this machine (nmap, naabu, nuclei), collects
// what they report into the same shape the OASM client produces, stores it on
// disk (SQLite when built with it, otherwise a JSON file) and hands it to the
// advisor and the graphical interface.
//
// This replaces the need for a separate OASM server for local work: no Docker,
// no REST. It runs reconnaissance and vulnerability scanners only; it never
// runs an exploit, never launches an attack, and never auto-exploits a CVE.
// The user names the target on the command line, which is their authorisation
// to scan it.
class ScannerTool {
public:
    std::string name;    // e.g. "nmap"
    std::string role;    // what it does, one short phrase
    std::string package; // install hint, e.g. "nmap"
    bool installed = false;
};

class LocalAsm {
public:
    // The scanners Eye Horus knows how to drive, and whether each is on PATH now.
    static std::vector<ScannerTool> tools();
    static bool installed(const std::string& tool);

    // A target is only scanned when it matches this: host names, IPv4, IPv4/CIDR
    // and a comma-separated list of those. Anything else (shell metacharacters,
    // spaces) is rejected, so a target can never inject a command.
    static bool validTarget(const std::string& target);

    // ---- pure parsers (run no process), so they can be unit-tested ----
    static std::vector<OasmService> parseNmapGreppable(const std::string& text);
    static std::vector<OasmService> parseNaabu(const std::string& text);
    static std::vector<OasmFinding> parseNucleiJsonl(const std::string& text);
    static Severity severityFrom(const std::string& text);

    // ---- running ----
    // Runs whichever supported scanners are installed against `target` and
    // returns their combined result, most severe first. `runner` executes a
    // command line and returns its standard output; the default runs it with
    // the system shell. Scanners that are not installed are skipped. Throws
    // std::invalid_argument for an invalid target.
    using Runner = std::function<std::string(const std::string& command)>;
    static OasmResult scan(const std::string& target, const Runner& runner = {});

    // The shell commands scan() would run for `target`, in order. Shown to the
    // user so nothing is hidden, and used to build the real run.
    static std::vector<std::string> commandsFor(const std::string& target);

    // ---- store ----
    static std::string defaultPath(const std::string& dataDir);
    // Saves the result for `target` with the current time. Replaces any earlier
    // scan of the same target.
    static void save(const std::string& path, const std::string& target, const OasmResult& result);
    static OasmResult load(const std::string& path);
    static bool sqliteBacked(); // true when built with SQLite

    // JSON form, also used as the file store when SQLite is absent.
    static std::string toJson(const std::string& target, const OasmResult& result);
    static OasmResult fromJson(const std::string& json);

    // Adds `extra`'s findings and services into `into`, keeping most-severe
    // first and dropping exact duplicates.
    static void merge(OasmResult& into, const OasmResult& extra);
};
} // namespace eyehorus
