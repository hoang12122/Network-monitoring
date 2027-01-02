#include "eye_horus/Investigation.h"
#include "NetworkDevice.h"
#include "NetworkOperations.h"

#include <algorithm>
#include <set>
#include <stdexcept>
#include <utility>

namespace eyehorus {
namespace {
constexpr std::size_t kReasons = 6;

template <typename Item> std::string subjectOf(const Item& item) {
    return item.address.empty() ? item.host : item.address;
}
bool worthACase(const OasmFinding& finding) {
    return finding.severity >= Severity::Medium || finding.knownExploited;
}
// Interface names come from the system, yet end up in a command line.
std::string safeCard(const std::string& name) {
    const bool good = !name.empty() && name.size() < 64 && name[0] != '-' &&
                      name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                             "0123456789._-@:") == std::string::npos;
    return good ? name : "<card>";
}
class StepList {
private:
    const ToolAdvisor& advisor_;
    std::vector<CaseStep>& steps_;

public:
    StepList(const ToolAdvisor& advisor, std::vector<CaseStep>& steps)
        : advisor_(advisor), steps_(steps) {}
    void add(CasePhase phase, const std::string& vi, const std::string& en,
             const std::string& tool = "", const std::string& command = "",
             const std::string& undo = "") {
        if (!command.empty() && std::any_of(steps_.begin(), steps_.end(), [&](const auto& step) {
                return step.command == command;
            }))
            return;
        steps_.push_back({phase, vi, en, tool, command, undo, tool.empty() || advisor_.has(tool)});
    }
};
void addConnections(StepList& out, const std::string& address, bool own) {
    const std::string vi =
        own ? "Xem chương trình nào trên máy này đang mở cổng hoặc kết nối ra ngoài"
            : "Xem máy này có đang kết nối với địa chỉ đó không, và chương trình nào giữ kết nối";
    const std::string en =
        own ? "See which programs of this computer hold ports or connections"
            : "See whether this computer is connected to that address, and by which program";
#if defined(_WIN32)
    out.add(CasePhase::Confirm, vi, en, "",
            own ? "netstat -ano" : "netstat -ano | findstr /C:\"" + address + ":\"");
#elif defined(__APPLE__)
    out.add(CasePhase::Confirm, vi, en, "",
            own ? "sudo lsof -nP -i" : "sudo lsof -nP -i @" + address);
#else
    out.add(CasePhase::Confirm, vi, en, "ss",
            own ? "sudo ss -tunap" : "sudo ss -tunap dst " + address);
#endif
}
void addBlock(StepList& out, const ToolAdvisor& advisor, const std::string& address) {
    const std::string vi = "Chỉ khi bước phân tích cho thấy dấu hiệu tấn công: chặn địa chỉ này "
                           "trên máy đang dùng";
    const std::string en = "Only when the analysis shows signs of an attack: block this address on "
                           "this computer";
#if defined(_WIN32)
    (void)advisor;
    const std::string rule = "New-NetFirewallRule -DisplayName 'Eye Horus " + address +
                             "' -RemoteAddress " + address + " -Action Block -Direction ";
    out.add(CasePhase::Contain, vi + " (PowerShell, Administrator)",
            en + " (PowerShell, Administrator)", "", rule + "Inbound; " + rule + "Outbound",
            "Remove-NetFirewallRule -DisplayName 'Eye Horus " + address + "'");
#elif defined(__APPLE__)
    (void)advisor;
    out.add(CasePhase::Contain, vi + " bằng tường lửa pf, hoặc ngắt mạng của máy này",
            en + " with the pf firewall, or disconnect this computer from the network");
    (void)address;
#else
    if (advisor.has("ufw") && !advisor.has("nftables")) {
        out.add(
            CasePhase::Contain, vi + " (ufw phải đang bật)", en + " (ufw must be active)", "ufw",
            "sudo ufw prepend deny from " + address + " && sudo ufw prepend deny out to " + address,
            "sudo ufw delete deny from " + address + " && sudo ufw delete deny out to " + address);
        return;
    }
    // A table of its own works beside any firewall and goes away in one command.
    std::string table = "eye_horus_" + address;
    std::replace(table.begin(), table.end(), '.', '_');
    const auto chain = [&](const std::string& name, const std::string& field) {
        return "add chain inet " + table + " " + name + " { type filter hook " + name +
               "put priority -10; }; add rule inet " + table + " " + name + " ip " + field + " " +
               address + " drop";
    };
    out.add(CasePhase::Contain, vi, en, "nftables",
            "sudo nft 'add table inet " + table + "; " + chain("in", "saddr") + "; " +
                chain("out", "daddr") + "'",
            "sudo nft delete table inet " + table);
#endif
}
} // namespace

ThisComputer ThisComputer::look() {
    ThisComputer out;
    const auto env = netops::NetworkEnvironment::collect();
    for (const auto& item : env.interfaces())
        out.addresses.insert(item.ip());
    for (const auto& route : env.routes())
        if (!route.gateway().empty() && route.gateway() != "0.0.0.0")
            out.gateways.insert(route.gateway());
    out.card = [env](const std::string& address) {
        const auto route = env.bestRoute(address);
        return route ? route->interfaceName() : std::string();
    };
    return out;
}
OasmReport InvestigationCase::report(bool vi) const {
    OasmReport out;
    out.name = subject;
    out.address = subject;
    out.ports = riskyPorts;
    // A lost connection is no vulnerability: it goes along as information only.
    out.severity = weakness ? severity : Severity::Info;
    const auto& reasons = vi ? reasonsVi : reasonsEn;
    for (std::size_t i = 0; i < reasons.size(); ++i) {
        const auto proof = i < proofs.size() ? proofs[i] : Proof{};
        // What Eye Horus measured goes along in full. Lines of other logs may name people.
        const bool own = proof.source == "Eye Horus";
        out.description += (proof.source.empty() || own ? "" : proof.source + ": ") + reasons[i] +
                           (own ? " (" + proof.text(vi) + ")" : "") + '\n';
    }
    for (const auto& step : steps)
        if (step.phase == CasePhase::Recover && step.command.empty())
            out.solution += (vi ? step.textVi : step.textEn) + '\n';
    return out;
}
Investigation::Investigation(const ToolAdvisor& advisor, AdvisorContext context,
                             ThisComputer computer, OasmResult oasm)
    : advisor_(advisor), context_(std::move(context)), computer_(std::move(computer)),
      oasm_(std::move(oasm)) {}

std::vector<InvestigationCase> Investigation::cases() const {
    std::set<std::string> subjects;
    for (const auto& alert : context_.alerts)
        subjects.insert(alert.address);
    for (const auto& sign : context_.signs)
        subjects.insert(sign.address);
    for (const auto& service : context_.services)
        if (ToolAdvisor::adviceFor(service.port).risky)
            subjects.insert(service.address);
    for (const auto& finding : oasm_.findings)
        if (worthACase(finding))
            subjects.insert(subjectOf(finding));
    for (const auto& service : oasm_.services)
        if (ToolAdvisor::adviceFor(service.port).risky)
            subjects.insert(subjectOf(service));
    subjects.erase("");
    std::vector<InvestigationCase> out;
    for (const auto& subject : subjects)
        out.push_back(build(subject, false));
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.severity != b.severity ? a.severity > b.severity
                                        : a.reasonsVi.size() > b.reasonsVi.size();
    });
    return out;
}
std::vector<OasmReport> Investigation::reports(const ToolAdvisor& advisor,
                                               const AdvisorContext& context, bool vi) {
    std::vector<OasmReport> out;
    ThisComputer computer;
    computer.card = [](const std::string&) { return std::string(); }; // commands are not sent
    for (const auto& item : Investigation(advisor, context, computer).cases())
        if (NetworkDevice::isValidIPv4(item.subject))
            out.push_back(item.report(vi));
    std::stable_sort(out.begin(), out.end(),
                     [](const auto& a, const auto& b) { return a.severity > b.severity; });
    if (out.size() > OasmClient::kMostReports)
        out.resize(OasmClient::kMostReports);
    return out;
}
InvestigationCase Investigation::trace(const std::string& address) const {
    const auto first = NetworkDevice::isValidIPv4(address) ? std::stoi(address) : 0;
    if (first == 0 || first > 223)
        throw std::invalid_argument("Enter the IPv4 address of one device, such as 192.168.1.5");
    return build(address, true);
}
InvestigationCase Investigation::build(const std::string& subject, bool asked) const {
    using Phase = CasePhase;
    InvestigationCase out;
    out.subject = subject;
    const bool address = NetworkDevice::isValidIPv4(subject);
    const bool local = address && ToolAdvisor::localAddress(subject);
    const bool own =
        address && (subject.rfind("127.", 0) == 0 || computer_.addresses.count(subject));
    bool outage = false, delay = false, security = asked;

    // --- Why ---
    std::size_t hidden = 0;
    const auto reason = [&](const std::string& vi, const std::string& en, Severity severity,
                            const Proof& proof) {
        out.severity = std::max(out.severity, severity);
        if (out.reasonsVi.size() == kReasons) {
            ++hidden;
            return;
        }
        out.reasonsVi.push_back(vi);
        out.reasonsEn.push_back(en);
        out.proofs.push_back(proof);
    };
    for (const auto& alert : context_.alerts) {
        if (alert.address != subject)
            continue;
        (alert.slow() ? delay : outage) = true;
        reason(alert.slow() ? "Máy trả lời chậm" : "Máy không trả lời",
               alert.slow() ? "The device answers slowly" : "The device does not answer",
               Severity::Medium, {"Eye Horus", Proof::seconds(alert.time), alert.message, false});
    }
    for (const auto& sign : context_.signs)
        if (sign.address == subject) {
            security = true;
            reason(sign.textVi, sign.textEn, sign.severity, sign.proof);
        }
    std::vector<std::uint16_t> ports;
    for (const auto& service : context_.services) {
        if (service.address != subject)
            continue;
        ports.push_back(service.port);
        const auto& advice = ToolAdvisor::adviceFor(service.port);
        if (!advice.risky)
            continue;
        security = true;
        out.riskyPorts.push_back(service.port);
        const auto front = "TCP " + std::to_string(service.port) + ": ";
        reason(front + advice.reasonVi, front + advice.reasonEn,
               advice.severe ? Severity::High : Severity::Medium, service.proof());
    }
    std::vector<const OasmFinding*> found;
    for (const auto& finding : oasm_.findings)
        if (subjectOf(finding) == subject && worthACase(finding))
            found.push_back(&finding);
    std::stable_sort(found.begin(), found.end(), [](const auto* a, const auto* b) {
        return std::make_pair(a->knownExploited, a->severity) >
               std::make_pair(b->knownExploited, b->severity);
    });
    for (const auto* finding : found) {
        security = true;
        ports.insert(ports.end(), finding->ports.begin(), finding->ports.end());
        auto text = finding->name;
        for (std::size_t i = 0; i < finding->cves.size() && i < 3; ++i)
            text += (i == 0 ? " (" : ", ") + finding->cves[i];
        text += finding->cves.empty() ? "" : ")";
        reason(text + (finding->knownExploited ? " - đang bị khai thác ngoài thực tế" : ""),
               text + (finding->knownExploited ? " - exploited in the wild" : ""),
               finding->knownExploited ? Severity::Critical : finding->severity, finding->proof());
    }
    bool exposed = false;
    for (const auto& service : oasm_.services) {
        const auto& advice = ToolAdvisor::adviceFor(service.port);
        if (subjectOf(service) != subject || !advice.risky ||
            std::find(ports.begin(), ports.end(), service.port) != ports.end())
            continue;
        security = exposed = true;
        ports.push_back(service.port);
        const auto front = "TCP " + std::to_string(service.port) + ": ";
        reason(front + advice.reasonVi, front + advice.reasonEn,
               local ? Severity::Medium : Severity::High, service.proof());
    }
    if (asked && out.reasonsVi.empty())
        reason("Bạn yêu cầu truy vết địa chỉ này; Eye Horus chưa thấy dấu hiệu nào ở máy này",
               "You asked to trace this address; Eye Horus has seen no sign on it yet",
               Severity::Medium, {});
    if (hidden != 0) {
        out.reasonsVi.push_back("và " + std::to_string(hidden) + " lý do khác");
        out.reasonsEn.push_back("and " + std::to_string(hidden) + " more");
        out.proofs.push_back({});
    }

    StepList step(advisor_, out.steps);
    // --- 1. Confirm ---
    if (local && !own && (outage || security))
        step.add(
            Phase::Confirm,
            "Hỏi địa chỉ MAC trong mạng LAN. Hai MAC trả lời cùng một IP là trùng địa chỉ hoặc "
            "giả mạo ARP; không trả lời là máy tắt, đứt cáp hoặc ở VLAN khác",
            "Ask for the MAC address on the LAN. Two MACs for one IP mean an address conflict "
            "or ARP spoofing; no answer means off, unplugged or on another VLAN",
            "arp-scan", "sudo arp-scan " + subject);
    if (local && !own && (outage || delay))
        step.add(Phase::Confirm, "Tìm chặng làm chậm hoặc mất gói",
                 "Find the hop that delays or loses packets", "mtr", "mtr -rwc 20 " + subject);
    if (address && !local)
        step.add(Phase::Confirm, "Tra chủ sở hữu địa chỉ và nơi báo lạm dụng",
                 "Find the owner of the address and where to report abuse", "whois",
                 "whois " + subject);
    if (address && security)
        addConnections(step, subject, own);
    if (!address)
        step.add(Phase::Confirm,
                 "Mở phát hiện này trong OASM, xác nhận máy chủ thuộc về bạn và còn đang chạy",
                 "Open this finding in OASM and confirm that the host is yours and still in use");

    // --- 2. Preserve, 3. Analyse ---
    if (address) {
        const auto file = "case-" + subject + ".pcap";
        const auto card = safeCard(computer_.card && !own ? computer_.card(subject) : "");
        const std::string vi =
            "Giữ bằng chứng trước khi sửa: ghi lưu lượng vào file, dừng bằng Ctrl+C. Máy này chỉ "
            "thấy lưu lượng của chính nó, trừ khi cắm vào cổng mirror của switch";
        const std::string en =
            "Keep evidence before changing anything: record traffic to a file, stop with Ctrl+C. "
            "This computer sees only its own traffic unless it is on a mirror port of the switch";
#ifdef _WIN32
        step.add(Phase::Preserve, vi, en, "", "eye_horus --field capture <card> 60 " + file);
        step.add(Phase::Preserve, "Ghi mã băm để chứng minh file không bị sửa",
                 "Record a hash that proves the file was not changed", "",
                 "certutil -hashfile " + file + " SHA256");
#else
        step.add(Phase::Preserve, vi, en, "tcpdump",
                 "sudo tcpdump -i " + card + " -nn -c 20000 -w " + file + " host " + subject);
#ifdef __APPLE__
        const std::string hash = "shasum -a 256 ";
#else
        const std::string hash = "sha256sum ";
#endif
        step.add(Phase::Preserve, "Ghi mã băm để chứng minh file không bị sửa",
                 "Record a hash that proves the file was not changed", "",
                 hash + file + " | tee " + file + ".sha256");
#endif
#ifdef __linux__
        if (security)
            step.add(Phase::Preserve,
                     own ? "Lưu nhật ký 24 giờ của máy này"
                         : "Lưu các dòng nhật ký của máy này có nhắc tới địa chỉ đó",
                     own ? "Save the last 24 hours of this computer's log"
                         : "Save the lines of this computer's log that name the address",
                     "journalctl",
                     "sudo journalctl --since \"24 hours ago\" " +
                         (own ? std::string() : "| grep -wF " + subject + " ") + "> case-" +
                         subject + ".log");
#endif
        step.add(Phase::Analyse,
                 "Xem ai nói chuyện với ai. Chú ý: nhiều cổng trong thời gian ngắn là quét cổng, "
                 "lượng gửi ra lớn có thể là rò rỉ dữ liệu",
                 "See who talks to whom. Many ports in a short time is a port scan; much outgoing "
                 "data may be a leak",
                 "tshark", "tshark -r " + file + " -q -z conv,tcp -z conv,udp");
        if (security) {
            if (local || own)
                step.add(
                    Phase::Analyse, "Liệt kê tên miền được hỏi; tìm tên lạ hoặc lặp lại đều đặn",
                    "List the names that were looked up; watch for odd or regular ones", "tshark",
                    "tshark -r " + file + " -Y dns.flags.response==0 -T fields -e dns.qry.name");
            step.add(Phase::Analyse, "Xem tên trang web trong các kết nối HTTPS",
                     "See the site names in HTTPS connections", "tshark",
                     "tshark -r " + file +
                         " -Y tls.handshake.extensions_server_name -T fields -e ip.src -e ip.dst "
                         "-e tls.handshake.extensions_server_name");
            step.add(Phase::Analyse,
                     "So file với các dấu hiệu tấn công đã biết; kết quả ở fast.log (chạy "
                     "suricata-update trước để có bộ luật)",
                     "Compare the file with known attacks; the result is in fast.log (run "
                     "suricata-update first to get rules)",
                     "suricata",
                     "sudo suricata -c /etc/suricata/suricata.yaml -r " + file + " -l .");
        }
    }
    if (own && security) {
        step.add(Phase::Analyse, "Tìm dấu hiệu rootkit trên máy này",
                 "Look for signs of a rootkit on this computer", "rkhunter",
                 ToolAdvisor::find("rkhunter")->command);
        step.add(Phase::Analyse, "Quét mã độc trong thư mục tải về",
                 "Scan the download folder for malware", "clamav",
                 ToolAdvisor::find("clamav")->command);
    }

    // --- 4. Check, only on the local network ---
    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
    const bool authorised = context_.allows(subject);
    out.outsideScope = security && !authorised;
    if (local && security && !authorised) {
        step.add(Phase::Check,
                 "Lệnh quét và cách tấn công thử bị ẩn vì địa chỉ này ngoài phạm vi được phép. "
                 "Khai báo ở trang Phạm vi, nhật ký nếu bạn được phép kiểm thử",
                 "Scan commands and test attacks are hidden because this address is outside the "
                 "authorised scope. Declare it on the Scope and log page if you may test it");
    } else if (local && security) {
        for (const auto port : ports) {
            const auto& advice = ToolAdvisor::adviceFor(port);
            step.add(Phase::Check,
                     "Kiểm tra dịch vụ ở cổng " + std::to_string(port) +
                         " (gửi yêu cầu tới thiết bị; chỉ làm khi bạn được phép)",
                     "Check the service on port " + std::to_string(port) +
                         " (sends requests to the device; only with permission)",
                     advice.tool, advice.commandFor(subject, port));
        }
    } else if (security) {
        step.add(Phase::Check,
                 "Không quét địa chỉ ngoài mạng nội bộ từ đây. Nếu máy chủ là của bạn, kiểm tra "
                 "ngay trên máy đó",
                 "Do not scan addresses outside the local network from here. If the server is "
                 "yours, check it on the server itself");
    }

    out.weakness = security && !asked;

    // --- 5. Contain ---
    if (security && own)
        step.add(Phase::Contain,
                 "Nếu có dấu hiệu bị xâm nhập: rút cáp hoặc tắt Wi-Fi, đừng tắt máy vì bộ nhớ còn "
                 "bằng chứng; đổi mật khẩu từ một máy khác",
                 "When it looks compromised: unplug the cable or turn Wi-Fi off, but leave it "
                 "running because memory holds evidence; change passwords from another computer");
    else if (security && computer_.gateways.count(subject))
        step.add(Phase::Contain,
                 "Đây là cổng mạng (gateway) nên đừng chặn: máy này sẽ mất Internet. Đổi mật khẩu "
                 "quản trị, cập nhật firmware và tắt quản trị từ xa",
                 "This is the gateway, so do not block it: this computer would lose the internet. "
                 "Change its admin password, update its firmware and turn remote admin off");
    else if (security && !local && (exposed || !found.empty()))
        step.add(Phase::Contain,
                 "Cho tới khi sửa xong: giới hạn ai được vào dịch vụ này, bằng tường lửa của máy "
                 "chủ hoặc của nhà cung cấp đám mây",
                 "Until it is fixed: limit who can reach this service, with the firewall "
                 "of the server or of the cloud provider");
    else if (security && address) {
        if (local)
            step.add(
                Phase::Contain,
                "Chỉ khi có dấu hiệu tấn công: cách ly thiết bị, bằng cách tắt cổng switch của "
                "nó hoặc chuyển sang VLAN cách ly. Việc này bảo vệ cả mạng",
                "Only with signs of an attack: isolate the device by turning its switch port "
                "off or moving it to a quarantine VLAN. This protects the whole network");
        addBlock(step, advisor_, subject);
    }

    // --- 6. Recover ---
    if (outage)
        step.add(Phase::Recover, "Kiểm tra nguồn, cáp, cổng switch và lịch bảo trì của thiết bị",
                 "Check the power, cable, switch port and maintenance plan of the device");
    if (delay)
        step.add(Phase::Recover,
                 "Kiểm tra băng thông, sóng Wi-Fi và tải của thiết bị ở chặng bị chậm",
                 "Check the bandwidth, Wi-Fi signal and load at the slow hop");
    if (security && (local || own || exposed))
        for (const auto port : ports) {
            const auto& advice = ToolAdvisor::adviceFor(port);
            const auto front = "TCP " + std::to_string(port) + ": ";
            step.add(Phase::Recover, front + advice.actionVi, front + advice.actionEn);
        }
    std::set<std::string> told;
    for (const auto* finding : found)
        if (!finding->solution.empty() && told.size() < kReasons &&
            told.insert(finding->solution).second)
            step.add(Phase::Recover,
                     finding->proof().source + " khuyên: " + Proof::clean(finding->solution),
                     finding->proof().source + " advises: " + Proof::clean(finding->solution));
    if (own && security)
        step.add(Phase::Recover, "Kiểm tra lại cấu hình bảo mật của máy này",
                 "Audit the security settings of this computer", "lynis",
                 ToolAdvisor::find("lynis")->command);
    step.add(
        Phase::Recover,
        "Kiểm tra lại bằng Eye Horus (phím S) và theo dõi thêm 24 giờ; ghi lại thời gian, việc "
        "đã làm và mã băm của bằng chứng",
        "Check again with Eye Horus (key S) and watch for 24 hours; note the times, what you "
        "did and the hash of the evidence");

    // --- Authorized testing: which tools and methods probe each weakness ---
    // Only as advice, and only for a target inside the declared scope that is the user's own
    // device, a local address, or an address they asked to trace. Commands keep their <host>
    // placeholder, so nothing here is aimed at a real address and nothing is run.
    if (security && authorised && (local || own || asked)) {
        std::set<std::string> seen;
        const auto attack = [&](const std::string& vi, const std::string& en,
                                const std::string& tool, const std::string& command) {
            if (vi.empty() || !seen.insert(command.empty() ? vi : command).second)
                return;
            out.attacks.push_back({vi, en, tool, command, tool.empty() || advisor_.has(tool)});
        };
        for (const auto port : ports) {
            const auto& advice = ToolAdvisor::adviceFor(port);
            if (advice.risky)
                attack(advice.attackVi, advice.attackEn, advice.attackTool, advice.attackCommand);
        }
        for (const auto* finding : found)
            if (!finding->cves.empty()) {
                const auto& cve = finding->cves.front();
                attack("Tra " + cve +
                           " trong Metasploit và chạy action check để xác minh khả năng khai "
                           "thác; chỉ chạy exploit trên hệ thống của bạn",
                       "Look " + cve +
                           " up in Metasploit and run the check action to verify it is "
                           "exploitable; only run the exploit on your own system",
                       "metasploit", "msfconsole -q -x 'search cve:" + cve + "; exit'");
                break;
            }
    }
    return out;
}
} // namespace eyehorus
