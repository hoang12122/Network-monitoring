#include "eye_horus/ZeroTrust.h"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace eyehorus {
namespace {
using P = ZeroTrustPrinciple;

// What a Zero Trust assessment makes of one open port. Ports that say nothing about trust
// (plain web, unknown services) stay unknown and are left to the ordinary advisor.
class Role {
public:
    bool known = false;
    P principle = P::LeastPrivilege;
    Severity severity = Severity::Medium;
    std::string labelVi, labelEn;
    bool admin = false;     // remote administration: a foothold here is a foothold on the host
    bool lateral = false;   // a service an attacker uses to reach data or move sideways
    bool plaintext = false; // not encrypted in transit
    bool noAuth = false;    // commonly reachable with no login at all
};

Role role(P principle, Severity severity, const char* vi, const char* en, bool admin, bool lateral,
          bool plaintext, bool noAuth) {
    return {true, principle, severity, vi, en, admin, lateral, plaintext, noAuth};
}

Role roleFor(std::uint16_t port) {
    switch (port) {
        case 23:
            return role(P::Verify, Severity::High, "Telnet", "Telnet", true, true, true, false);
        case 21:
            return role(P::Verify, Severity::Medium, "FTP", "FTP", false, true, true, false);
        case 22:
            return role(P::Identity, Severity::Medium, "SSH", "SSH", true, true, false, false);
        case 3389:
            return role(P::Identity, Severity::High, "Remote Desktop", "Remote Desktop", true, true,
                        false, false);
        case 5900:
        case 5901:
            return role(P::Verify, Severity::High, "VNC", "VNC", true, true, true, false);
        case 5985:
            return role(P::Verify, Severity::High, "WinRM (HTTP)", "WinRM (HTTP)", true, true, true,
                        false);
        case 5986:
            return role(P::Identity, Severity::Medium, "WinRM (HTTPS)", "WinRM (HTTPS)", true, true,
                        false, false);
        case 2375:
            return role(P::Identity, Severity::Critical, "Docker API", "Docker API", true, true,
                        true, true);
        case 2376:
            return role(P::Identity, Severity::Medium, "Docker API (TLS)", "Docker API (TLS)", true,
                        true, false, false);
        case 139:
        case 445:
            return role(P::LeastPrivilege, Severity::High, "SMB", "SMB", false, true, false, false);
        case 2049:
            return role(P::LeastPrivilege, Severity::Medium, "NFS", "NFS", false, true, false,
                        false);
        case 161:
            return role(P::Verify, Severity::Medium, "SNMP", "SNMP", false, false, true, false);
        case 6379:
            return role(P::Identity, Severity::High, "Redis", "Redis", false, true, false, true);
        case 11211:
            return role(P::Identity, Severity::High, "Memcached", "Memcached", false, true, false,
                        true);
        case 9200:
            return role(P::LeastPrivilege, Severity::High, "Elasticsearch", "Elasticsearch", false,
                        true, false, true);
        case 27017:
            return role(P::LeastPrivilege, Severity::High, "MongoDB", "MongoDB", false, true, false,
                        true);
        case 1433:
        case 1521:
        case 3306:
        case 5432:
            return role(P::LeastPrivilege, Severity::High, "cơ sở dữ liệu", "a database", false,
                        true, false, false);
        default:
            return {};
    }
}

int penalty(Severity severity) {
    switch (severity) {
        case Severity::Critical:
            return 25;
        case Severity::High:
            return 15;
        case Severity::Medium:
            return 8;
        case Severity::Low:
            return 3;
        case Severity::Info:
            return 1;
    }
    return 0;
}

// The /24 an address sits in, e.g. "192.168.1.66" -> "192.168.1". Empty when it is not a
// dotted IPv4 with at least three parts.
std::string prefix24(const std::string& address) {
    std::size_t dots = 0;
    for (std::size_t i = 0; i < address.size(); ++i) {
        if (address[i] == '.' && ++dots == 3)
            return address.substr(0, i);
    }
    return {};
}

// The attack that tests this weak point, reused from the port catalogue so the command and
// its placeholders stay in step with the ordinary advisor. Empty when the port has none.
CaseAttack attackForPort(const ToolAdvisor& advisor, std::uint16_t port) {
    const auto& advice = ToolAdvisor::adviceFor(port);
    CaseAttack out;
    if (advice.attackCommand.empty())
        return out;
    out.methodVi = advice.attackVi;
    out.methodEn = advice.attackEn;
    out.tool = advice.attackTool;
    out.command = advice.attackCommand;
    out.installed = advice.attackTool.empty() || advisor.has(advice.attackTool);
    return out;
}

// What is known about one open port.
class Seen {
public:
    Proof proof;
    std::string finding; // a weakness a scanner found on this port
    bool open = false;   // that scanner got in without a login
};
bool withoutLogin(const std::string& name) {
    std::string lower;
    for (const char c : name)
        lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    for (const char* word : {"unauth", "anonymous", "no auth", "without auth", "no password"})
        if (lower.find(word) != std::string::npos)
            return true;
    return false;
}

void describe(const Role& role, const std::string& address, const Seen& seen, std::string& reasonVi,
              std::string& reasonEn, std::string& fixVi, std::string& fixEn) {
    if (role.noAuth && seen.open) {
        reasonEn = role.labelEn + " on " + address + " is open and answers with no login.";
        reasonVi =
            role.labelVi + " trên " + address + " đang mở và trả lời mà không cần đăng nhập.";
    } else if (role.noAuth) {
        reasonEn = role.labelEn + " on " + address +
                   " is open. With default settings it often asks for no login; whether this one "
                   "does has not been tested.";
        reasonVi = role.labelVi + " trên " + address +
                   " đang mở. Với cài đặt mặc định, dịch vụ này thường không đòi đăng nhập; chưa "
                   "kiểm tra máy này có đòi hay không.";
    } else if (role.admin) {
        reasonEn = role.labelEn + " on " + address +
                   " is open: whoever gets a password or key controls the whole device.";
        reasonVi = role.labelVi + " trên " + address +
                   " đang mở: ai có mật khẩu hoặc khóa là điều khiển được cả máy.";
    } else {
        reasonEn = role.labelEn + " on " + address +
                   " is open: an infected device can try to reach the data through it.";
        reasonVi = role.labelVi + " trên " + address +
                   " đang mở: một máy bị nhiễm có thể thử lấy dữ liệu qua đây.";
    }
    if (!seen.finding.empty()) {
        reasonEn += " A scanner also reports: " + seen.finding + ".";
        reasonVi += " Công cụ quét còn báo: " + seen.finding + ".";
    }
    if (role.noAuth) {
        fixEn = "Turn authentication on and let only the named devices that need it connect.";
        fixVi = "Bật xác thực, và chỉ cho đúng các máy cần dùng kết nối tới.";
    } else if (role.admin) {
        fixEn = "Allow it only from an administration computer or a VPN with two-factor login.";
        fixVi = "Chỉ cho vào từ máy quản trị hoặc VPN có đăng nhập hai lớp.";
    } else {
        fixEn = "Let only the devices that need it connect, and keep it off the general network.";
        fixVi = "Chỉ cho các máy thực sự cần kết nối tới, và tách khỏi mạng chung.";
    }
    if (role.plaintext) {
        reasonEn += " This protocol does not encrypt, so passwords can be read on the way.";
        reasonVi += " Giao thức này không mã hóa, nên mật khẩu có thể bị đọc trên đường truyền.";
        fixEn += " Replace it with an encrypted one.";
        fixVi += " Thay bằng giao thức có mã hóa.";
    }
}
} // namespace

ZeroTrust::ZeroTrust(const ToolAdvisor& advisor, AdvisorContext context, ThisComputer computer,
                     OasmResult oasm)
    : advisor_(advisor), context_(std::move(context)), computer_(std::move(computer)),
      oasm_(std::move(oasm)) {}

ZeroTrustReport ZeroTrust::assess() const {
    // Gather the local hosts Eye Horus has seen and the ports each answers on.
    std::map<std::string, std::map<std::uint16_t, Seen>> hosts;
    const auto note = [&](const std::string& address, std::uint16_t port, const Proof& proof) {
        if (port == 0 || !ToolAdvisor::localAddress(address))
            return;
        auto& seen = hosts[address][port];
        // What was tested says more than what was guessed, and the later of two more.
        if (seen.proof.empty() || (seen.proof.guess && !proof.guess) ||
            (seen.proof.guess == proof.guess && proof.at > seen.proof.at))
            seen.proof = proof;
    };
    for (const auto& service : context_.services)
        note(service.address, service.port, service.proof());
    for (const auto& service : oasm_.services)
        note(service.address, service.port, service.proof());
    for (const auto& finding : oasm_.findings) // the most severe first
        for (const auto port : finding.ports) {
            note(finding.address, port, finding.proof());
            const auto host = hosts.find(finding.address);
            if (host == hosts.end() || finding.severity < Severity::Medium)
                continue;
            auto& seen = host->second[port];
            const bool open = withoutLogin(finding.name);
            if (seen.finding.empty() || (open && !seen.open)) {
                seen.finding = Proof::clean(finding.name);
                seen.proof = finding.proof();
            }
            seen.open = seen.open || open;
        }

    ZeroTrustReport out;
    out.hosts = hosts.size();
    for (const auto& host : hosts)
        out.ports += host.second.size();
    // One weak point for each trust-relevant open port.
    for (const auto& host : hosts) {
        for (const auto& item : host.second) {
            const auto port = item.first;
            const Role role = roleFor(port);
            if (!role.known)
                continue;
            ZeroTrustFinding finding;
            finding.principle = role.principle;
            finding.subject = host.first + ":" + std::to_string(port);
            finding.severity = role.severity;
            finding.proof = item.second.proof;
            // That the port is open is a fact; what one may do there without a test is not.
            finding.proof.guess = finding.proof.guess || (role.noAuth && !item.second.open);
            describe(role, host.first, item.second, finding.reasonVi, finding.reasonEn,
                     finding.fixVi, finding.fixEn);
            const CaseAttack attack = attackForPort(advisor_, port);
            finding.outsideScope = !context_.allows(host.first);
            if (!attack.command.empty() && !finding.outsideScope)
                finding.attacks.push_back(attack);
            out.findings.push_back(std::move(finding));
        }
    }

    // Microsegmentation: a /24 with more than one live host is flat enough that a foothold on
    // one reaches the others. The attack paths name the hops that opens.
    std::map<std::string, std::vector<std::string>> segments;
    for (const auto& host : hosts) {
        const std::string net = prefix24(host.first);
        if (!net.empty())
            segments[net].push_back(host.first);
    }
    for (const auto& segment : segments) {
        if (segment.second.size() < 2)
            continue;
        // Worse when an administration or lateral-movement service lives on the segment.
        Severity severity = Severity::Medium;
        for (const auto& address : segment.second)
            for (const auto& item : hosts[address]) {
                const Role role = roleFor(item.first);
                if (role.known && (role.admin || role.lateral))
                    severity = Severity::High;
            }
        ZeroTrustFinding finding;
        finding.principle = P::Segmentation;
        finding.subject = segment.first + ".0/24";
        finding.severity = severity;
        const auto count = std::to_string(segment.second.size());
        finding.reasonEn = count + " devices with open ports share " + finding.subject +
                           ". Without a VLAN or firewall between them, one infected device "
                           "reaches the others.";
        finding.reasonVi = count + " máy có cổng mở cùng nằm trong " + finding.subject +
                           ". Nếu giữa chúng không có VLAN hoặc tường lửa, một máy bị nhiễm sẽ "
                           "với tới các máy còn lại.";
        finding.fixEn = "Split it into VLANs that block each other by default, and allow only the "
                        "connections the work needs.";
        finding.fixVi = "Chia thành các VLAN mặc định chặn nhau, chỉ mở kết nối mà công việc cần.";
        finding.proof = {"Eye Horus", 0, "", true};
        for (std::size_t i = 0; i < segment.second.size(); ++i) {
            if (i < 6)
                finding.proof.detail += (i ? ", " : "") + segment.second[i];
            for (const auto& item : hosts[segment.second[i]])
                finding.proof.at = std::max(finding.proof.at, item.second.proof.at);
        }
        if (segment.second.size() > 6)
            finding.proof.detail += ", ...";
        CaseAttack probe;
        probe.tool = "nmap";
        probe.methodEn =
            "From another device of this network, see whether the admin ports answer: if "
            "they do, nothing separates the devices.";
        probe.methodVi = "Từ một máy khác trong mạng này, xem các cổng quản trị có trả lời không: "
                         "nếu có thì giữa các máy không có gì ngăn.";
        probe.command = "nmap -sn <subnet> && nmap -p 22,445,3389,2375 <subnet>";
        probe.installed = advisor_.has("nmap");
        finding.outsideScope = !context_.allows(finding.subject);
        if (!finding.outsideScope)
            finding.attacks.push_back(std::move(probe));
        const std::string zone = finding.subject;
        out.findings.push_back(std::move(finding));

        // Attack paths: from a foothold anywhere on the segment to each admin/lateral service.
        for (const auto& address : segment.second)
            for (const auto& item : hosts[address]) {
                const auto port = item.first;
                const Role role = roleFor(port);
                if (!role.known || !(role.admin || role.lateral))
                    continue;
                if (out.pathsEn.size() >= 12)
                    break;
                const std::string target = address + ":" + std::to_string(port);
                out.pathsEn.push_back("Any infected device in " + zone + " -> " + target + " (" +
                                      role.labelEn + ")");
                out.pathsVi.push_back("Một máy bị nhiễm bất kỳ trong " + zone + " -> " + target +
                                      " (" + role.labelVi + ")");
            }
    }

    std::stable_sort(out.findings.begin(), out.findings.end(),
                     [](const ZeroTrustFinding& a, const ZeroTrustFinding& b) {
                         return static_cast<int>(a.severity) > static_cast<int>(b.severity);
                     });
    for (const auto& finding : out.findings)
        out.score -= penalty(finding.severity);
    out.score = std::max(0, out.score);
    return out;
}

std::string principleName(ZeroTrustPrinciple principle, bool vietnamese) {
    switch (principle) {
        case ZeroTrustPrinciple::Identity:
            return vietnamese ? "Danh tính" : "Identity";
        case ZeroTrustPrinciple::LeastPrivilege:
            return vietnamese ? "Đặc quyền tối thiểu" : "Least privilege";
        case ZeroTrustPrinciple::Segmentation:
            return vietnamese ? "Vi phân đoạn" : "Microsegmentation";
        case ZeroTrustPrinciple::Verify:
            return vietnamese ? "Xác minh liên tục" : "Continuous verification";
        case ZeroTrustPrinciple::AssumeBreach:
            return vietnamese ? "Giả định đã bị xâm nhập" : "Assume breach";
    }
    return {};
}
} // namespace eyehorus
