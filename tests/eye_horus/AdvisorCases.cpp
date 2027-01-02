#include "AiAssistant.h"
#include "JsonReader.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/Investigation.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <stdexcept>

using namespace eyehorus;
namespace {
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}
bool contains(const std::vector<std::string>& lines, const std::string& text) {
    return std::any_of(lines.begin(), lines.end(), [&](const std::string& line) {
        return line.find(text) != std::string::npos;
    });
}
ToolAdvisor advisorOn(const std::string& release, const std::vector<std::string>& binaries) {
    std::istringstream in(release);
    return ToolAdvisor(
        [&](const std::string& name) {
            return std::find(binaries.begin(), binaries.end(), name) != binaries.end();
        },
        in);
}
const char* const kKali = "PRETTY_NAME=\"Kali GNU/Linux Rolling\"\nID=kali\nID_LIKE=debian\n";

void system() {
    const auto kali = advisorOn(kKali, {"nmap"});
    require(kali.securitySystem() && kali.system() == "Kali GNU/Linux Rolling", "Kali recognised");
    require(kali.installCommand(*ToolAdvisor::find("suricata")) == "sudo apt install suricata",
            "package command");
    const auto fedora = advisorOn("ID=fedora\nPRETTY_NAME=Fedora\n", {});
    require(!fedora.securitySystem() && fedora.installCommand(*ToolAdvisor::find("nmap")).empty(),
            "no apt outside Debian");
    const auto debian = advisorOn("ID=debian\n", {});
    require(debian.installCommand(*ToolAdvisor::find("nuclei")).empty() &&
                kali.installCommand(*ToolAdvisor::find("nuclei")) == "sudo apt install nuclei",
            "packages that only Kali has");
    require(contains(toolLines(kali, false), "[x] nmap") &&
                contains(toolLines(kali, false), "[ ] suricata"),
            "installed and missing tools");
    for (const auto& tool : ToolAdvisor::catalog()) {
        require(!tool.purposeVi.empty() && !tool.purposeEn.empty() && !tool.command.empty() &&
                    tool.link.rfind("https://", 0) == 0,
                "complete entry: " + tool.name);
        const bool exploit = tool.side == ToolSide::Exploit;
        require(exploit == !tool.defenceVi.empty() && exploit == !tool.defenceEn.empty(),
                "a defence for each attack tool: " + tool.name);
        require(!exploit || tool.command.find('<') == std::string::npos,
                "attack tools have no target: " + tool.name);
    }
}
void addresses() {
    for (const char* good :
         {"10.1.2.3", "172.16.0.1", "172.31.9.9", "192.168.1.1", "127.0.0.1", "169.254.1.1"})
        require(ToolAdvisor::localAddress(good), good);
    for (const char* bad : {"8.8.8.8", "172.32.0.1", "172.15.0.1", "192.169.1.1", "10.0.0", "",
                            "10.0.0.256", "10.0.0.1;id", "10.0.0.1 x", "a.b.c.d"})
        require(!ToolAdvisor::localAddress(bad), std::string("rejected ") + bad);
}
void suggestions() {
    const auto kali = advisorOn(kKali, {"nmap", "suricata"});
    AdvisorContext context;
    context.authorised = [](const std::string& target) {
        return target.rfind("192.168.1.", 0) == 0;
    };
    context.services = {{"192.168.1.5", 23}, {"192.168.1.5", 9999}, {"8.8.8.8", 443}};
    context.activeAlerts = 2;
    const auto found = kali.suggest(context);
    for (const auto& item : found) {
        require(item.command.find("8.8.8.8") == std::string::npos,
                "no command for a public address");
        require(item.command.find('{') == std::string::npos, "filled command");
        const auto* tool = ToolAdvisor::find(item.tool);
        require(item.tool.empty() || tool, "known tool: " + item.tool);
        require(!tool || tool->side != ToolSide::Exploit, "attack tools are never suggested");
    }
    context.alerts = {{"192.168.1.7", "TIMEOUT", ""},
                      {"192.168.1.8", "High RTT: 300 ms", ""},
                      {"8.8.8.8", "TIMEOUT", ""}};
    const auto lines = suggestionLines(kali, context, false);
    require(contains(lines, "sudo arp-scan 192.168.1.7") &&
                contains(lines, "mtr -rwc 20 192.168.1.8") && !contains(lines, "8.8.8.8"),
            "a tool for each alert");
    require(contains(lines, "nmap -sV -p 23 192.168.1.5") && contains(lines, "Telnet") &&
                contains(lines, "nmap -sV -p 9999 192.168.1.5") &&
                contains(lines, "2 open alerts") && contains(lines, "1 addresses outside") &&
                contains(lines, "written permission") && !contains(lines, "no intrusion detection"),
            "suggestions follow what was observed");
    require(contains(suggestionLines(advisorOn(kKali, {}), {}, true), "sudo apt install suricata"),
            "intrusion detection when there is none");
}
void observed() {
    const auto probe = [](std::uint16_t port, ProbeStatus status, const char* time) {
        return ProbeResult("192.168.1.5", port, Protocol::Tcp, status, 1, time);
    };
    const auto context =
        advisorContext({probe(22, ProbeStatus::Responding, "2027-01-01T00:00:00Z"),
                        probe(22, ProbeStatus::Refused, "2027-01-02T00:00:00Z"),
                        probe(80, ProbeStatus::Responding, "2027-01-02T00:00:00Z"),
                        ProbeResult("192.168.1.6", 0, Protocol::Icmp, ProbeStatus::Responding)},
                       {AlertRecord("192.168.1.5", "x", "2027-01-01T00:00:00Z")});
    require(context.services.size() == 1 && context.services[0].port == 80 &&
                context.activeAlerts == 1,
            "latest state of each port");
    const auto text = aiContext(advisorOn(kKali, {"nmap"}), context);
    require(text.find("192.168") == std::string::npos && text.find(" 80") != std::string::npos &&
                text.find(" nmap") != std::string::npos,
            "no address in an AI question");
}
ThisComputer computer() {
    ThisComputer out;
    out.addresses = {"192.168.1.10"};
    out.gateways = {"192.168.1.1"};
    out.card = [](const std::string& address) {
        return std::string(address == "192.168.1.66" ? "eth0; rm -rf /" : "eth0");
    };
    return out;
}
std::string commands(const InvestigationCase& item) {
    std::string out;
    for (const auto& step : item.steps)
        out += step.command + '\n';
    return out;
}
bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
std::string attacks(const InvestigationCase& item) {
    std::string out;
    for (const auto& a : item.attacks)
        out += a.tool + " " + a.command + '\n';
    return out;
}
bool blocks(const InvestigationCase& item) {
    return std::any_of(item.steps.begin(), item.steps.end(), [](const CaseStep& step) {
        return step.phase == CasePhase::Contain && !step.command.empty();
    });
}
void investigation() {
    const auto kali = advisorOn(kKali, {"nmap", "tcpdump", "nft"});
    AdvisorContext context;
    context.authorised = [](const std::string& target) {
        return target.rfind("192.168.1.", 0) == 0;
    };
    context.services = {{"192.168.1.5", 23},   {"192.168.1.5", 22},   {"192.168.1.1", 21},
                        {"192.168.1.20", 443}, {"192.168.1.66", 445}, {"192.168.1.10", 3306}};
    context.alerts = {{"192.168.1.7", "TIMEOUT", "2027-01-01T00:00:00Z"},
                      {"192.168.1.8", "High RTT: 300 ms", "2027-01-01T00:00:00Z"}};
    OasmFinding web;
    web.name = "Old web server";
    web.address = "203.0.113.9";
    web.ports = {443};
    web.cves = {"CVE-2026-0001"};
    web.solution = "Update it; then run $(reboot)";
    web.severity = Severity::High;
    web.knownExploited = true;
    auto minor = web;
    minor.address = "192.168.1.99";
    minor.severity = Severity::Low;
    minor.knownExploited = false;
    auto named = web;
    named.address.clear();
    named.host = "shop.example.com;id";
    named.knownExploited = false;
    web.scanner = "nuclei";
    OasmService remote;
    remote.host = "db.example.com";
    remote.address = "203.0.113.20";
    remote.port = 3306;
    remote.server = true;
    OasmResult found;
    found.findings = {web, minor, named};
    found.services = {remote};
    const Investigation work(kali, context, computer(), found);
    const auto cases = work.cases();
    const auto of = [&](const std::string& subject) {
        for (const auto& item : cases)
            if (item.subject == subject)
                return item;
        throw std::runtime_error("no case for " + subject);
    };
    require(cases.size() == 9 && cases.front().subject == "203.0.113.9",
            "one case each, worst first");
    for (const auto& item : cases) {
        require(!item.reasonsVi.empty() && item.reasonsVi.size() == item.reasonsEn.size(),
                "reasons of " + item.subject);
        const CaseStep* last = nullptr;
        for (const auto& step : item.steps) {
            require(!last || last->phase <= step.phase, "order of " + item.subject);
            last = &step;
            require(!step.textVi.empty() && !step.textEn.empty(), "text");
            const auto* tool = ToolAdvisor::find(step.tool);
            require(step.tool.empty() || (tool && tool->side != ToolSide::Exploit),
                    "no attack tool: " + step.tool);
            require(!has(step.command, "reboot") && !has(step.command, ";id") &&
                        !has(step.command, "rm -rf") && !has(step.command, "{host}"),
                    "nothing from outside in a command: " + step.command);
            require(step.undo.empty() || step.phase == CasePhase::Contain, "changes only here");
            require((step.phase == CasePhase::Contain && !step.command.empty()) ==
                        !step.undo.empty(),
                    "each change can be undone");
        }
    }
    const auto telnet = of("192.168.1.5");
    require(telnet.severity == Severity::High &&
                has(commands(telnet), "nmap -sV -p 23 192.168.1.5") &&
                has(commands(telnet), "ssh-audit -p 22 192.168.1.5"),
            commands(telnet));
    // Offensive suggestions: a local weakness gets a tool and a method, with the target left as
    // a <host> placeholder, and nothing is ever auto-filled or run.
    require(has(attacks(telnet), "hydra") && has(attacks(telnet), "telnet://<host>"),
            "attack tool for telnet: " + attacks(telnet));
    for (const auto& item : cases)
        for (const auto& a : item.attacks) {
            require(!a.methodVi.empty() && !a.methodEn.empty(), "attack has a method");
            require(!has(a.command, item.subject),
                    "no real target in an attack command: " + item.subject + " / " + a.command);
            require(a.tool.empty() || ToolAdvisor::find(a.tool), "known attack tool: " + a.tool);
        }
    require(attacks(of("192.168.1.66")).find_first_not_of('\n') != std::string::npos &&
                has(attacks(of("192.168.1.66")), "smb_ms17_010"),
            "smb attack");
    require(of("203.0.113.9").attacks.empty(), "no attack aimed at an outside address");
    require(has(attacks(work.trace("192.168.1.5")), "hydra"), "a traced local host gets attacks");

    // Outside the declared scope neither a scan nor an attack is suggested; the rest stays.
    auto undeclared = context;
    undeclared.authorised = nullptr;
    const auto shut = Investigation(kali, undeclared, computer(), found).trace("192.168.1.5");
    require(shut.outsideScope && shut.attacks.empty(), "attacks hidden");
    // Block commands exist on Linux only; the scope must not change whether they are shown.
    require(blocks(shut) == blocks(work.trace("192.168.1.5")), "defence stays");
    for (const auto& item : shut.steps)
        require(item.phase != CasePhase::Check || item.command.empty(), "scan hidden");
    require(contains(investigationLines(kali, {shut}, false), "Outside the authorised scope"),
            "says why");
    require(!contains(suggestionLines(kali, undeclared, false), "nmap -sV"),
            "no scan suggested outside the scope");
    require(!blocks(of("192.168.1.1")) && !blocks(of("192.168.1.10")),
            "never blocks the gateway or this computer");
    require(!blocks(of("192.168.1.7")) && !blocks(of("192.168.1.8")), "no block for an outage");
    require(has(commands(of("192.168.1.8")), "mtr") && !has(commands(of("192.168.1.8")), "nmap"),
            "slow device");
    const auto outside = commands(of("203.0.113.9"));
    require(has(outside, "whois 203.0.113.9") && !has(outside, "nmap") &&
                !has(outside, "sslscan") && !has(outside, "mtr") && !blocks(of("203.0.113.9")),
            "nothing is sent to an outside address: " + outside);
    require(commands(of("shop.example.com;id")).find_first_not_of('\n') == std::string::npos,
            "no command for a name");

    const auto database = of("203.0.113.20");
    require(database.severity == Severity::High && !has(commands(database), "nmap") &&
                !blocks(database) && contains(database.reasonsEn, "TCP 3306") &&
                database.proofs.size() == database.reasonsEn.size() &&
                database.proofs.front().source == "OASM",
            "port seen from outside");

    const auto traced = work.trace("198.51.100.7");
    require(has(commands(traced), "198.51.100.7") && !has(commands(traced), "nmap"), "traced");
#ifndef _WIN32
    require(has(commands(traced), "tcpdump -i eth0 ") &&
                has(commands(of("192.168.1.66")), "tcpdump -i <card> "),
            "card of the route");
#endif
#ifdef __linux__
    require(blocks(traced) && has(commands(traced), "nft 'add table inet eye_horus_198_51_100_7"),
            commands(traced));
#endif
    for (const std::string bad :
         {"", "x", "0.0.0.0", "224.0.0.1", "255.255.255.255", "1.2.3.4;id", "1.2.3", " 1.2.3.4"}) {
        bool rejected = false;
        try {
            (void)work.trace(bad);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        require(rejected, "rejected address: " + bad);
    }
    const auto lines = investigationLines(kali, cases, false);
    require(contains(lines, "192.168.1.5 [HIGH]") && contains(lines, "exploited in the wild") &&
                contains(lines, "sudo apt install") && contains(lines, "written permission"),
            "report");
    require(contains(investigationLines(kali, {}, false), "needs an investigation"),
            "nothing found");
}
void incident() {
    const auto kali = advisorOn(kKali, {"nmap", "tcpdump", "nft"});
    AdvisorContext context;
    context.services = {{"192.168.1.66", 445, 1798853400}};
    const Investigation work(kali, context, computer());
    const IncidentReport dossier(work.trace("192.168.1.66"), "2027-01-02T03:40:00Z");
    require(dossier.subject() == "192.168.1.66", "dossier subject");
    const auto md = dossier.markdown(true);
    const auto mdEn = dossier.markdown(false);
    require(has(md, "192.168.1.66") && has(md, "2027-01-02T03:40:00Z"),
            "markdown has subject and time");
    // The reader sees first what, where and how bad, then who saw it and when.
    require(has(mdEn, "- **Severity:** ") && mdEn.find("## Summary") < mdEn.find("## Evidence") &&
                has(mdEn,
                    "Source: Eye Horus, 2027-01-02 01:30 UTC: TCP 445. The conclusion is a guess"),
            "markdown has a summary and evidence: " + mdEn);
    require(has(mdEn, "Contain / block the source") && has(mdEn, "Watch egress (read-only)"),
            "markdown has contain and egress stages");
    require(has(mdEn, "never hacks back") && has(md, "tấn công ngược"),
            "markdown states no hack-back in both languages");
    // Every block command the dossier prints carries its undo. macOS has no scriptable block
    // command, so there the Contain step is pf/disconnect guidance instead of a command + undo.
#if defined(__APPLE__)
    require(has(mdEn, "pf firewall") && has(md, "tường lửa pf"),
            "markdown gives the macOS block guidance");
#else
    require(has(md, "Hoàn tác:") && has(mdEn, "Undo:"), "markdown shows an undo for a block");
#endif
    // The dossier never carries anything pulled from outside into a command.
    require(!has(md, "rm -rf") && !has(md, ";id") && !has(md, "reboot"),
            "no injected command in the dossier");
    require(md.find("eye_horus --evidence new 192.168.1.66") != std::string::npos,
            "the dossier says how to seal the evidence");
    const auto js = dossier.json();
    const auto doc = netops::JsonValue::parse(js, "dossier");
    require(doc.string("subject") == "192.168.1.66" &&
                doc.string("time") == "2027-01-02T03:40:00Z" && !doc.string("severity").empty(),
            "json subject, time and severity");
    require(doc.field("steps") && !doc.field("steps")->items.empty(), "json has steps");
    require(doc.field("egress") && !doc.field("egress")->items.empty(), "json has egress");
    const auto now = IncidentReport::nowIso();
    require(now.size() == 20 && now.back() == 'Z' && now[4] == '-', "iso utc time format");
}
void zerotrust() {
    // nmap installed, hydra/metasploit not, so the "not installed" hint is exercised.
    const auto kali = advisorOn(kKali, {"nmap", "tcpdump"});
    AdvisorContext context;
    context.authorised = [](const std::string& target) {
        return target.rfind("192.168.1.", 0) == 0;
    };
    context.services = {{"192.168.1.66", 445},  // SMB: least privilege, lateral
                        {"192.168.1.66", 2375}, // Docker API: no login at all, critical
                        {"192.168.1.66", 443},  // HTTPS: not trust-relevant, must be skipped
                        {"192.168.1.80", 23},   // Telnet: plaintext admin
                        {"192.168.1.80", 3389}, // Remote Desktop
                        {"8.8.8.8", 23}};       // public: must be skipped
    const ZeroTrust model(kali, context, computer());
    const ZeroTrustReport report = model.assess();
    require(!report.empty(), "zero trust finds weak points");
    require(report.score > 0 && report.score < 100, "posture score is dented, not zero");
    require(report.findings.front().severity == Severity::Critical, "most severe weak point first");

    std::string subjects, reasonsEn, attackCommands;
    bool segment = false, dockerNoLogin = false, metasploitUninstalled = false;
    for (const auto& finding : report.findings) {
        subjects += finding.subject + "\n";
        reasonsEn += finding.reasonEn + "\n";
        if (finding.principle == ZeroTrustPrinciple::Segmentation &&
            finding.subject == "192.168.1.0/24")
            segment = true;
        if (has(finding.subject, "2375") && has(finding.reasonEn, "has not been tested"))
            dockerNoLogin = true;
        for (const auto& attack : finding.attacks) {
            attackCommands += attack.command + "\n";
            if (attack.tool == "metasploit" && !attack.installed)
                metasploitUninstalled = true;
        }
    }
    require(segment, "flat /24 raised as a microsegmentation weak point");
    require(dockerNoLogin, "a port alone does not prove that there is no login");
    require(metasploitUninstalled, "an uninstalled attack tool is marked");
    require(!has(subjects, "8.8.8.8") && !has(subjects, "192.168.1.10"),
            "public and this computer are not weak points");
    // Attack commands keep their placeholders and never aim at a real or injected address.
    require(has(attackCommands, "<host>") && has(attackCommands, "<subnet>"),
            "attack commands keep placeholders");
    require(!has(attackCommands, "192.168.1") && !has(attackCommands, "rm -rf") &&
                !has(attackCommands, "8.8.8.8"),
            "no real or injected address in an attack command");
    for (const auto& finding : report.findings)
        require(!finding.proof.source.empty() && finding.proof.guess, "says that it is a guess");
    require(report.hosts == 2 && report.ports == 5, "what the score rests on");
    // A scanner that got in is a proof, and its finding is named.
    OasmResult scanned;
    OasmFinding entered;
    entered.name = "Docker API - Unauthenticated Access";
    entered.address = "192.168.1.66";
    entered.ports = {2375};
    entered.scanner = "nuclei";
    entered.evidence = "http://192.168.1.66:2375/version";
    entered.severity = Severity::Critical;
    entered.seen = 1798853400;
    scanned.findings = {entered};
    const auto proved = ZeroTrust(kali, context, computer(), scanned).assess().findings.front();
    require(proved.subject == "192.168.1.66:2375" && !proved.proof.guess &&
                has(proved.reasonEn, "with no login") && has(proved.reasonEn, entered.name) &&
                has(proved.proof.text(false), "nuclei, 2027-01-02 01:30 UTC: http://192.168.1.66"),
            proved.proof.text(false));
    context.authorised = nullptr;
    for (const auto& finding : ZeroTrust(kali, context, computer()).assess().findings)
        require(finding.outsideScope && finding.attacks.empty(), "no test outside the scope");
    // An attack path names a reachable service across the flat segment.
    std::string paths;
    for (const auto& line : report.pathsEn)
        paths += line + "\n";
    require(has(paths, "192.168.1.0/24") && has(paths, ":445"),
            "an attack path crosses the flat segment");

    const auto lines = zeroTrustLines(kali, report, false);
    require(contains(lines, "Zero Trust posture") &&
                contains(lines, "Vulnerability architecture") &&
                contains(lines, "Microsegmentation") && contains(lines, "is not installed"),
            "english report renders posture, architecture and install hint");
    const auto vi = zeroTrustLines(kali, report, true);
    require(contains(vi, "Tư thế Zero Trust") && contains(vi, "Vi phân đoạn"),
            "vietnamese report renders");

    require(principleName(ZeroTrustPrinciple::Identity, false) == "Identity" &&
                principleName(ZeroTrustPrinciple::Verify, true) == "Xác minh liên tục",
            "principle names");

    // Nothing trust-relevant observed: a clean posture with a clear message.
    AdvisorContext quiet;
    quiet.services = {{"192.168.1.66", 443}};
    const ZeroTrustReport clean = ZeroTrust(kali, quiet, computer()).assess();
    require(clean.empty() && clean.score == 100, "a quiet network scores a clean posture");
    require(contains(zeroTrustLines(kali, clean, false), "No Zero Trust violations"),
            "clean posture is explained");
}
void reports() {
    const auto kali = advisorOn(kKali, {});
    AdvisorContext context;
    context.services = {{"192.168.1.5", 23}, {"192.168.1.5", 22}, {"192.168.1.6", 2375}};
    context.alerts = {{"192.168.1.7", "TIMEOUT \"x\"", "2027-01-01T00:00:00Z"}};
    const auto list = Investigation::reports(kali, context, false);
    require(list.size() == 3 && list[0].severity == Severity::High &&
                list[1].severity == Severity::High && list[2].address == "192.168.1.7" &&
                list[2].severity == Severity::Info,
            "weaknesses first, an outage as information");
    for (const auto& item : list)
        require(!has(item.description + item.solution, "sudo ") && !item.description.empty(),
                "no command is sent");
    require(list[0].ports == std::vector<std::uint16_t>{23} && has(list[0].solution, "SSH"),
            "risky ports only");
    const std::string id = "23c0609a-c376-47a2-ab2b-a49d689eab5d";
    const auto body = OasmClient::reportBody(list[2], id);
    require(has(body, "\"assetId\":\"" + id + "\"") && has(body, "\"severity\":\"info\"") &&
                has(body, "\\\"x\\\"") && has(body, "\"name\":\"Eye Horus: 192.168.1.7\""),
            body);
    require(OasmClient::readPage("{\"data\":[" + body + "]}").findings.empty(),
            "own reports are not read back");
    const std::string hosts = "{\"data\":[{\"id\":\"bad\",\"host\":\"a.example\"},{\"id\":\"" + id +
                              "\",\"host\":\"b.a.example\"}]}";
    require(OasmClient::reportHostId(hosts, "b.a.example") == id, "host");
    for (const std::string missing : {"a.example", "example"}) {
        bool rejected = false;
        try {
            (void)OasmClient::reportHostId(hosts, missing);
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        require(rejected, "no such host: " + missing);
    }
    context.services.clear();
    for (int i = 1; i < 60; ++i)
        context.services.push_back({"10.0.0." + std::to_string(i), 23});
    require(Investigation::reports(kali, context, true).size() == OasmClient::kMostReports,
            "limit");
}
void oasm() {
    const auto page = OasmClient::readPage(
        R"({"data":[{"name":"SMB\u001b[2J signing\noff","severity":"high","ipAddress":"10.0.0.5",)"
        R"("host":"files.lan","ports":["445","0","99999","x"],"cveId":["CVE-2026-1"],)"
        R"("solution":"Turn it on","isKnownExploited":true,"tool":{"name":"nuclei"}},)"
        R"({"name":"By name","severity":"strange","ipAddress":null,"host":"10.0.0.6","ports":null},)"
        R"({"name":"Bad address","severity":"low","ipAddress":"1.2.3.4; id","host":"a.example"},)"
        R"({"severity":"high"}],"total":250,"page":1,"limit":100,"hasNextPage":true,"pageCount":3})");
    require(page.more && page.findings.size() == 3, "page");
    const auto& first = page.findings[0];
    require(first.name == "SMB[2J signing off" && first.severity == Severity::High &&
                first.address == "10.0.0.5" && first.ports == std::vector<std::uint16_t>{445} &&
                first.cves.size() == 1 && first.scanner == "nuclei" && first.knownExploited,
            "fields: " + first.name);
    require(page.findings[1].address == "10.0.0.6" && page.findings[1].severity == Severity::Info,
            "host that is an address");
    require(page.findings[2].address.empty() && page.findings[2].host == "a.example",
            "bad address");
    const auto services = OasmClient::readServices(
        R"({"data":[{"value":"db.example.com:3306","port":3306,"ipAddresses":["::1","203.0.113.20"]},)"
        R"({"value":"old.example.com:23","port":23,"ipAddresses":[]},)"
        R"({"value":"x:99999","port":99999},{"value":"y","port":null}]})");
    require(services.size() == 2 && services[0].address == "203.0.113.20" &&
                services[1].host == "old.example.com" && services[1].address.empty(),
            "services");
    const auto rejects = [](const auto& work) {
        try {
            work();
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    for (const std::string bad : {"", "[]", "{}", "{\"data\":{}}", "<html>"})
        require(rejects([&] { (void)OasmClient::readPage(bad); }), "rejected answer: " + bad);
    require(OasmClient::server("http://localhost:6276/") == "http://localhost:6276" &&
                OasmClient::server("http://192.168.1.9:6276") == "http://192.168.1.9:6276" &&
                OasmClient::server("https://oasm.example.com") == "https://oasm.example.com",
            "servers");
    for (const std::string bad :
         {"", "localhost:6276", "ftp://localhost", "http://oasm.example.com", "http://8.8.8.8",
          "https://user@host", "https://a/b", "https://a?x", "http://localhost:0",
          "http://localhost:99999", "http://localhost:", "http://localhost.evil.com",
          "https://a\r\nX: y", "http://10.0.0.1.evil.com"})
        require(rejects([&] { (void)OasmClient::server(bad); }), "rejected server: " + bad);
}
void assistant() {
    using netops::AiAssistant;
    const auto body = AiAssistant::requestBody("a \"b\"\n\\ \x01", "ctx", "some-model");
    require(body.find("\"model\":\"some-model\"") != std::string::npos &&
                body.find("a \\\"b\\\"\\n\\\\ \\u0001") != std::string::npos,
            "escaped request");
    require(AiAssistant::answerText(
                "{\"type\":\"message\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"\"},"
                "{\"type\":\"text\",\"text\":\"Ch\\u00e0o \\ud83d\\ude00\\u001b[31m\\n\"}],"
                "\"stop_reason\":\"end_turn\",\"usage\":{\"output_tokens\":5}}") ==
                "Ch\xc3\xa0o \xf0\x9f\x98\x80[31m\n",
            "text of an answer without terminal control codes");
    for (const std::string bad :
         {"", "{", "[]", "{\"content\":[]}", "<html>", "{\"a\":\"\\ud800\"}", "{\"a\":1}x",
          "{\"type\":\"error\",\"error\":{\"type\":\"x\",\"message\":\"bad key\"}}",
          "{\"content\":[{\"type\":\"text\",\"text\":\"x\"}],\"stop_reason\":\"refusal\"}"}) {
        bool rejected = false;
        try {
            (void)AiAssistant::answerText(bad);
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        require(rejected, "rejected answer: " + bad);
    }
    bool deep = false;
    try {
        (void)AiAssistant::answerText(std::string(100000, '['));
    } catch (const std::runtime_error&) {
        deep = true;
    }
    require(deep, "nesting limit");
    // An OpenAI-compatible answer is parsed too, and its error shape is rejected.
    require(
        AiAssistant::answerText(
            "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"hi there\"}}]}") ==
            "hi there",
        "text of an OpenAI answer");
    bool openAiError = false;
    try {
        (void)AiAssistant::answerText("{\"error\":{\"message\":\"bad key\"}}");
    } catch (const std::runtime_error&) {
        openAiError = true;
    }
    require(openAiError, "rejected an OpenAI error");
    // A planning request names the scope and keeps the human in control, never an auto chain.
    const auto plan = AiAssistant::planQuestion("192.168.1.66");
    require(plan.find("192.168.1.66") != std::string::npos &&
                plan.find("step-by-step") != std::string::npos &&
                plan.find("I run each command by hand") != std::string::npos &&
                plan.find("do not present the steps as an automatic chain") != std::string::npos,
            "plan question frames steps and keeps the operator in control");
    require(AiAssistant::planQuestion("").find("authorized target in scope") != std::string::npos,
            "empty scope falls back to a safe phrase");
#ifndef _WIN32
    // Provider and key-name selection follows the environment.
    setenv("EYE_HORUS_AI_PROVIDER", "openai", 1);
    require(AiAssistant::provider() == "openai" && AiAssistant::keyName() == "OPENAI_API_KEY",
            "openai provider and key name");
    setenv("EYE_HORUS_AI_PROVIDER", "anthropic", 1);
    require(AiAssistant::provider() == "anthropic" && AiAssistant::keyName() == "ANTHROPIC_API_KEY",
            "anthropic provider and key name");
    setenv("EYE_HORUS_AI_KEY", "stub", 1);
    require(AiAssistant::keyName() == "EYE_HORUS_AI_KEY", "generic key name wins");
    unsetenv("EYE_HORUS_AI_KEY");
    // The free local path: Ollama needs no key, and provider() reports it.
    setenv("EYE_HORUS_AI_PROVIDER", "ollama", 1);
    require(AiAssistant::provider() == "ollama" && AiAssistant::keyName().empty() &&
                AiAssistant::usesLocal(),
            "ollama is free and keyless");
    // With no Ollama server reachable here, it is simply not configured (and never throws).
    require(!AiAssistant::configured() && AiAssistant::localModels().empty(),
            "no local model means off, without error");
    unsetenv("EYE_HORUS_AI_PROVIDER");
#endif
}
} // namespace
int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        if (name == "system")
            system();
        else if (name == "addresses")
            addresses();
        else if (name == "suggestions")
            suggestions();
        else if (name == "observed")
            observed();
        else if (name == "investigation")
            investigation();
        else if (name == "incident")
            incident();
        else if (name == "oasm")
            oasm();
        else if (name == "zerotrust")
            zerotrust();
        else if (name == "reports")
            reports();
        else if (name == "assistant")
            assistant();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
