#pragma once
#include "eye_horus/Proof.h"
#include <cstdint>
#include <string>
#include <vector>

namespace eyehorus {
enum class Severity { Info, Low, Medium, High, Critical };
// One open vulnerability reported by OASM.
class OasmFinding {
public:
    std::string name, host, address; // address: a valid IPv4, or empty
    std::vector<std::uint16_t> ports;
    std::vector<std::string> cves;
    std::string solution;
    std::string scanner; // the connector that reported it, such as "nuclei"
    Severity severity = Severity::Info;
    bool knownExploited = false; // in the CISA catalogue
    std::string evidence;        // what matched: the address and the template
    std::uint64_t seen = 0;      // UTC seconds of the scan, 0: not known
    bool server = false;         // read from an OASM server, not scanned here

    Proof proof() const;
};
class OasmPage {
public:
    std::vector<OasmFinding> findings;
    bool more = false;
};
// A risky port that a port scanner connector found open.
class OasmService {
public:
    std::string host, address; // address: a valid IPv4, or empty
    std::uint16_t port = 0;
    std::string scanner;    // "nmap", "naabu", or empty
    std::string evidence;   // the service and version it answered with
    std::uint64_t seen = 0; // UTC seconds of the scan, 0: not known
    bool server = false;    // read from an OASM server, not scanned here

    // Without an answer of the service, what it is follows from the port number only.
    Proof proof() const;
};
class OasmResult {
public:
    std::vector<OasmFinding> findings;
    std::vector<OasmService> services;
    bool complete = true;      // false: the server holds more than was read
    bool servicesRead = false; // false: the key has no asset.read
};
// One device of this network as OASM will see it, in its review queue.
class OasmReport {
public:
    std::string name, address, description, solution;
    std::vector<std::uint16_t> ports;
    Severity severity = Severity::Info;
};
class OasmSent {
public:
    unsigned created = 0, updated = 0, rejected = 0; // rejected: earlier, by a reviewer in OASM
};
// Talks to the user's own OASM server (Open Attack Surface Management,
// https://github.com/oasm-platform/open-asm) through its REST API: reads open vulnerabilities and
// risky open ports, and sends reports only when the user asks for it. It starts no scan. OASM
// stays a separate program; none of its code is part of Eye Horus.
class OasmClient {
public:
    static bool supported(); // built with libcurl
    static bool configured();
    // "http://localhost:6276" from what the user typed. Plain HTTP only inside the local
    // network, because the key travels with each request. Throws std::invalid_argument.
    static std::string server(const std::string& url);
    static OasmPage readPage(const std::string& json);
    static std::vector<OasmService> readServices(const std::string& json);
    // Most severe first. Uses EYE_HORUS_OASM_URL and EYE_HORUS_OASM_KEY.
    static OasmResult fetch();

    // Reports are attached to one host that the user already has in OASM and names in
    // EYE_HORUS_OASM_ASSET, because OASM accepts no private address as a target.
    static constexpr std::size_t kMostReports = 20;
    static bool reportsConfigured();
    static std::string reportHost(); // throws when it is not set or not valid
    static std::string reportHostId(const std::string& json, const std::string& host);
    static std::string reportBody(const OasmReport& report, const std::string& hostId);
    // The same device is updated, not added again. Throws std::runtime_error, which tells how
    // many were sent before the problem.
    static OasmSent send(const std::vector<OasmReport>& reports);
};
} // namespace eyehorus
