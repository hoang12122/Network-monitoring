#include "eye_horus/LocalAsm.h"

#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace eyehorus;
namespace {
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}

const char* const kNmap =
    "Host: 192.168.1.5 ()\tPorts: 22/open/tcp//ssh//OpenSSH/, 445/open/tcp//microsoft-ds///, "
    "3306/closed/tcp//mysql///\tIgnored State: closed\n";
const char* const kNaabu = "10.0.0.3:8080\nhost.local:2375\n";
const char* const kNuclei =
    "{\"template-id\":\"CVE-2021-41773\",\"info\":{\"name\":\"Apache Path "
    "Traversal\",\"severity\":\"high\",\"classification\":{\"cve-id\":[\"CVE-2021-41773\"]},"
    "\"remediation\":\"Upgrade Apache\"},\"host\":\"192.168.1.6\",\"matched-at\":\"192.168.1.6:443/"
    "x\"}\n"
    "not json at all\n"
    "{\"template-id\":\"weak-tls\",\"info\":{\"name\":\"TLS 1.0\",\"severity\":\"low\"},\"host\":"
    "\"box.local\",\"matched-at\":\"box.local:8443\"}\n";

void parsers() {
    const auto services = LocalAsm::parseNmapGreppable(kNmap);
    require(services.size() == 2, "nmap keeps only open ports");
    require(services[0].port == 22 && services[0].address == "192.168.1.5", "nmap ipv4 -> address");
    require(services[1].port == 445, "nmap second open port");

    const auto naabu = LocalAsm::parseNaabu(kNaabu);
    require(naabu.size() == 2, "naabu host:port lines");
    require(naabu[1].host == "host.local" && naabu[1].port == 2375, "naabu name -> host");

    const auto findings = LocalAsm::parseNucleiJsonl(kNuclei);
    require(findings.size() == 2, "nuclei skips malformed lines");
    require(findings[0].severity == Severity::High, "nuclei severity");
    require(findings[0].cves.size() == 1 && findings[0].cves[0] == "CVE-2021-41773", "nuclei cve");
    require(findings[0].ports.size() == 1 && findings[0].ports[0] == 443, "nuclei port from match");
    require(findings[0].scanner == "nuclei", "nuclei scanner name");
    require(findings[0].solution == "Upgrade Apache", "nuclei remediation");
    require(findings[0].evidence == "192.168.1.6:443/x [CVE-2021-41773]", findings[0].evidence);
    require(services[0].proof().source == "nmap" && !services[0].proof().detail.empty(),
            "who saw the port");
    require(naabu[0].proof().guess, "without an answer the service is a guess");
}

void target() {
    require(LocalAsm::validTarget("192.168.1.0/24"), "cidr allowed");
    require(LocalAsm::validTarget("host-1.local"), "hostname allowed");
    require(!LocalAsm::validTarget("a; rm -rf /"), "shell metachars rejected");
    require(!LocalAsm::validTarget("$(id)"), "command substitution rejected");
    require(!LocalAsm::validTarget(""), "empty rejected");
    bool threw = false;
    try {
        LocalAsm::scan("bad;target", [](const std::string&) { return std::string(); });
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    require(threw, "scan rejects an invalid target");
}

void scanMerge() {
    // A supplied runner lets the test drive the tools without installing them.
    const auto runner = [](const std::string& command) -> std::string {
        if (command.find("nmap") != std::string::npos)
            return kNmap;
        if (command.find("naabu") != std::string::npos)
            return "192.168.1.5:9000\n";
        if (command.find("nuclei") != std::string::npos)
            return kNuclei;
        return "";
    };
    const auto result = LocalAsm::scan("192.168.1.5", runner);
    require(result.findings.size() == 2, "scan collects nuclei findings");
    require(result.findings[0].severity == Severity::High, "scan sorts most severe first");
    require(result.services.size() >= 3, "scan collects nmap and naabu ports");
    require(result.findings[0].seen > 1700000000 && result.services[0].seen > 1700000000,
            "scan notes the time");

    // merge drops exact duplicates.
    OasmResult again = result;
    LocalAsm::merge(again, result);
    require(again.findings.size() == result.findings.size(), "merge deduplicates findings");
    require(again.services.size() == result.services.size(), "merge deduplicates services");
}

void store() {
    const auto runner = [](const std::string& command) -> std::string {
        return command.find("nmap") != std::string::npos ? kNmap : std::string();
    };
    OasmResult result = LocalAsm::scan("192.168.1.5", runner);
    OasmFinding f;
    f.name = "SMB";
    f.address = "192.168.1.5";
    f.ports = {445};
    f.cves = {"CVE-2020-0796"};
    f.severity = Severity::Critical;
    f.evidence = "192.168.1.5:445";
    f.seen = 1798853400;
    result.findings.push_back(f);

    const std::string path =
        std::string(std::getenv("TMPDIR") ? std::getenv("TMPDIR") : "/tmp") + "/eh_asm_test_store";
    const std::string file = path + (LocalAsm::sqliteBacked() ? "/asm.db" : "/asm.json");
    std::remove(file.c_str());
    LocalAsm::save(file, "192.168.1.5", result);
    OasmResult back = LocalAsm::load(file);
    require(back.findings.size() == result.findings.size(), "store round-trips findings");
    require(back.services.size() == result.services.size(), "store round-trips services");
    bool hasCve = false;
    for (const auto& finding : back.findings)
        if (!finding.cves.empty() && finding.cves[0] == "CVE-2020-0796") {
            hasCve = true;
            require(finding.evidence == f.evidence && finding.seen == f.seen, "evidence, time");
        }
    require(back.services[0].seen == result.services[0].seen && back.services[0].scanner == "nmap",
            "store keeps source and time of a port");
    require(hasCve, "store keeps CVE ids");

    // Saving the same target again replaces, it does not append.
    LocalAsm::save(file, "192.168.1.5", result);
    OasmResult again = LocalAsm::load(file);
    require(again.findings.size() == result.findings.size(), "re-save replaces, no duplicates");
    std::remove(file.c_str());

    // An absent store loads as empty, never throws.
    OasmResult none = LocalAsm::load(path + "/does-not-exist");
    require(none.findings.empty() && none.services.empty(), "absent store is empty");
}

void json() {
    OasmFinding f;
    f.name = "X";
    f.address = "10.0.0.1";
    f.ports = {80, 443};
    f.cves = {"CVE-1", "CVE-2"};
    f.severity = Severity::Medium;
    f.evidence = "http://10.0.0.1/x";
    f.seen = 1798853400;
    OasmResult result;
    result.findings.push_back(f);
    const OasmResult back = LocalAsm::fromJson(LocalAsm::toJson("10.0.0.1", result));
    require(back.findings.size() == 1, "json round-trips one finding");
    require(back.findings[0].ports.size() == 2 && back.findings[0].ports[1] == 443, "json ports");
    require(back.findings[0].cves.size() == 2, "json cves");
    require(back.findings[0].evidence == f.evidence && back.findings[0].seen == f.seen,
            "json evidence and time");
    require(back.findings[0].severity == Severity::Medium, "json severity");
}
} // namespace

int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        if (name == "parsers")
            parsers();
        else if (name == "target")
            target();
        else if (name == "scan")
            scanMerge();
        else if (name == "store")
            store();
        else if (name == "json")
            json();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
