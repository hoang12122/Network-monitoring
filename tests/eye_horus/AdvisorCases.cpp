#include "AiAssistant.h"
#include "eye_horus/AdvisorReport.h"

#include <algorithm>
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
    const auto lines = suggestionLines(kali, context, false);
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
