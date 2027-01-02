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

void describe(const Role& role, const std::string& address, std::string& reasonVi,
              std::string& reasonEn, std::string& fixVi, std::string& fixEn) {
    if (role.noAuth) {
        reasonEn = role.labelEn + " on " + address +
                   " is reachable with no login, so the network trusts whoever can connect to it.";
        reasonVi = role.labelVi + " trên " + address +
                   " mở mà không cần đăng nhập, nên mạng tin bất kỳ ai kết nối được tới nó.";
        fixEn = "Require authentication and put " + role.labelEn +
                " behind an identity-aware proxy; default-deny and allow only named, verified "
                "clients.";
        fixVi = "Bắt buộc xác thực và đặt " + role.labelVi +
                " sau một cổng kiểm soát danh tính; mặc định từ chối, chỉ cho các máy đã được định "
                "danh và xác minh.";
    } else if (role.admin) {
        reasonEn = role.labelEn + " gives remote administration of " + address +
                   " and is reachable from the open network, so a foothold here is a foothold on "
                   "the host.";
        reasonVi = role.labelVi + " cho quyền quản trị từ xa " + address +
                   " và mở ra mạng chung, nên có chỗ đứng ở đây là có chỗ đứng trên máy đó.";
        fixEn = "Allow " + role.labelEn +
                " only from a bastion or VPN with multi-factor authentication; never expose "
                "administration to a flat segment.";
        fixVi =
            "Chỉ cho " + role.labelVi +
            " từ một máy bastion hoặc VPN có xác thực đa yếu tố; đừng bao giờ lộ quyền quản trị "
            "ra một phân đoạn phẳng.";
    } else {
        reasonEn = role.labelEn + " on " + address +
                   " is reachable across the network, so a compromised host can read the data and "
                   "move laterally.";
        reasonVi = role.labelVi + " trên " + address +
                   " mở khắp mạng, nên một máy bị chiếm có thể đọc dữ liệu và di chuyển ngang.";
        fixEn = "Restrict " + role.labelEn +
                " to the hosts that truly need it, require strong authentication, and segment it "
                "off the general network.";
        fixVi =
            "Giới hạn " + role.labelVi +
            " cho đúng các máy thực sự cần, bắt buộc xác thực mạnh, và tách nó khỏi mạng chung.";
    }
    if (role.plaintext) {
        reasonEn += " Its traffic is not encrypted, so credentials and data can be read on the "
                    "wire.";
        reasonVi += " Lưu lượng của nó không mã hóa, nên mật khẩu và dữ liệu có thể bị đọc trên "
                    "đường truyền.";
        fixEn += " Replace it with an encrypted, server-verified protocol.";
        fixVi += " Thay bằng một giao thức có mã hóa và xác minh máy chủ.";
    }
}
} // namespace

ZeroTrust::ZeroTrust(const ToolAdvisor& advisor, AdvisorContext context, ThisComputer computer,
                     OasmResult oasm)
    : advisor_(advisor), context_(std::move(context)), computer_(std::move(computer)),
      oasm_(std::move(oasm)) {}

ZeroTrustReport ZeroTrust::assess() const {
    // Gather the local hosts Eye Horus has seen and the ports each answers on.
    std::map<std::string, std::set<std::uint16_t>> hosts;
    const auto note = [&](const std::string& address, std::uint16_t port) {
        if (port != 0 && ToolAdvisor::localAddress(address))
            hosts[address].insert(port);
    };
    for (const auto& service : context_.services)
        note(service.address, service.port);
    for (const auto& service : oasm_.services)
        note(service.address, service.port);
    for (const auto& finding : oasm_.findings)
        for (const auto port : finding.ports)
            note(finding.address, port);

    ZeroTrustReport out;
    // One weak point for each trust-relevant open port.
    for (const auto& host : hosts) {
        for (const auto port : host.second) {
            const Role role = roleFor(port);
            if (!role.known)
                continue;
            ZeroTrustFinding finding;
            finding.principle = role.principle;
            finding.subject = host.first + ":" + std::to_string(port);
            finding.severity = role.severity;
            describe(role, host.first, finding.reasonVi, finding.reasonEn, finding.fixVi,
                     finding.fixEn);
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
            for (const auto port : hosts[address]) {
                const Role role = roleFor(port);
                if (role.known && (role.admin || role.lateral))
                    severity = Severity::High;
            }
        ZeroTrustFinding finding;
        finding.principle = P::Segmentation;
        finding.subject = segment.first + ".0/24";
        finding.severity = severity;
        finding.reasonEn = "Eye Horus sees " + std::to_string(segment.second.size()) +
                           " hosts on the flat segment " + finding.subject +
                           ". With no microsegmentation a foothold on any one can reach the "
                           "others, so trust is implicit across the zone.";
        finding.reasonVi = "Eye Horus thấy " + std::to_string(segment.second.size()) +
                           " máy trên phân đoạn phẳng " + finding.subject +
                           ". Không có vi phân đoạn thì một chỗ đứng trên bất kỳ máy nào cũng với "
                           "tới các máy khác, nên cả vùng tin cậy lẫn nhau ngầm định.";
        finding.fixEn = "Split the segment into microsegments or VLANs with default-deny between "
                        "them; allow only the required flows and verify identity at each hop.";
        finding.fixVi = "Chia phân đoạn thành các vi phân đoạn hoặc VLAN, mặc định từ chối giữa "
                        "chúng; chỉ cho các luồng thực sự cần và xác minh danh tính ở mỗi chặng.";
        CaseAttack probe;
        probe.tool = "nmap";
        probe.methodEn = "Confirm the flat segment with authorization: discover live hosts, then "
                         "test whether admin ports answer across it (internal addresses only).";
        probe.methodVi = "Xác nhận phân đoạn phẳng khi được phép: dò các máy đang sống, rồi thử "
                         "xem các cổng quản trị có trả lời xuyên suốt không (chỉ địa chỉ nội bộ).";
        probe.command = "nmap -sn <subnet> && nmap -p 22,445,3389,2375 <subnet>";
        probe.installed = advisor_.has("nmap");
        finding.outsideScope = !context_.allows(finding.subject);
        if (!finding.outsideScope)
            finding.attacks.push_back(std::move(probe));
        const std::string zone = finding.subject;
        out.findings.push_back(std::move(finding));

        // Attack paths: from a foothold anywhere on the segment to each admin/lateral service.
        for (const auto& address : segment.second)
            for (const auto port : hosts[address]) {
                const Role role = roleFor(port);
                if (!role.known || !(role.admin || role.lateral))
                    continue;
                if (out.pathsEn.size() >= 12)
                    break;
                const std::string target = address + ":" + std::to_string(port);
                out.pathsEn.push_back("A foothold anywhere on " + zone + " can reach " + target +
                                      " (" + role.labelEn + ") and move laterally.");
                out.pathsVi.push_back("Một chỗ đứng bất kỳ trong " + zone + " có thể với tới " +
                                      target + " (" + role.labelVi + ") và di chuyển ngang.");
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
