#pragma once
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
    Severity severity = Severity::Info;
    bool knownExploited = false; // in the CISA catalogue
};
class OasmPage {
public:
    std::vector<OasmFinding> findings;
    bool more = false;
};
class OasmResult {
public:
    std::vector<OasmFinding> findings;
    bool complete = true; // false: the server holds more than was read
};
// Reads open vulnerabilities from the user's own OASM server (Open Attack Surface
// Management, https://github.com/oasm-platform/open-asm) through its REST API.
// Read-only: it starts no scan and sends nothing about this network. OASM stays a
// separate program; none of its code is part of Eye Horus.
class OasmClient {
public:
    static bool supported(); // built with libcurl
    static bool configured();
    // "http://localhost:6276" from what the user typed. Plain HTTP only inside the local
    // network, because the key travels with each request. Throws std::invalid_argument.
    static std::string server(const std::string& url);
    static OasmPage readPage(const std::string& json);
    // Most severe first. Uses EYE_HORUS_OASM_URL and EYE_HORUS_OASM_KEY.
    static OasmResult fetch();
};
} // namespace eyehorus
