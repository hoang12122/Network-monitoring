#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <system_error>

namespace eyehorus {
namespace {
bool inPath(const std::string& binary) {
    const char* raw = std::getenv("PATH");
#ifdef _WIN32
    constexpr char kSeparator = ';';
    const std::string file = binary + ".exe";
    std::string path = raw ? raw : "";
#else
    constexpr char kSeparator = ':';
    const std::string& file = binary;
    // Ordinary users often have no sbin in PATH, where many of these tools live.
    std::string path = std::string(raw ? raw : "") + ":/usr/local/sbin:/usr/sbin:/sbin";
#endif
    std::istringstream parts(path);
    std::string part;
    while (std::getline(parts, part, kSeparator)) {
        std::error_code ec;
        if (!part.empty() &&
            std::filesystem::is_regular_file(std::filesystem::path(part) / file, ec))
            return true;
    }
    return false;
}
const std::vector<PortAdvice>& portAdvice() {
    static const std::vector<PortAdvice> rules{
        {{23},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Telnet đang mở: mật khẩu đi qua mạng ở dạng đọc được",
         "Telnet is open: passwords cross the network readable",
         "Tắt Telnet trên thiết bị và chuyển sang SSH",
         "Turn Telnet off on the device and use SSH"},
        {{21},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "FTP đang mở: thường không mã hóa",
         "FTP is open: usually not encrypted",
         "Chuyển sang SFTP hoặc FTPS, tắt đăng nhập ẩn danh",
         "Use SFTP or FTPS and turn anonymous login off"},
        {{22},
         false,
         "ssh-audit",
         "ssh-audit -p {port} {host}",
         "SSH đang mở: nên kiểm tra thuật toán và cách đăng nhập",
         "SSH is open: check its algorithms and login methods",
         "Dùng khóa thay mật khẩu; trên máy chủ, bật fail2ban",
         "Use keys instead of passwords; run fail2ban on the server"},
        {{80, 8000, 8080},
         false,
         "nikto",
         "nikto -h http://{host}:{port}",
         "Trang web không mã hóa đang mở",
         "An unencrypted web service is open",
         "Chuyển sang HTTPS; trang quản trị chỉ cho mạng quản lý",
         "Move to HTTPS; allow admin pages only from the management network"},
        {{443, 8443},
         false,
         "sslscan",
         "sslscan {host}:{port}",
         "HTTPS đang mở: nên kiểm tra phiên bản TLS và chứng chỉ",
         "HTTPS is open: check its TLS versions and certificate",
         "Tắt TLS 1.0 và 1.1, thay chứng chỉ hết hạn",
         "Turn TLS 1.0 and 1.1 off and replace expired certificates"},
        {{139, 445},
         true,
         "nmap",
         "nmap -p {port} --script smb-protocols {host}",
         "Chia sẻ file Windows (SMB) đang mở",
         "Windows file sharing (SMB) is open",
         "Tắt SMBv1, chặn cổng này từ mạng ngoài, cập nhật bản vá",
         "Turn SMBv1 off, block the port from outside and install updates"},
        {{3389},
         true,
         "nmap",
         "nmap -p {port} --script rdp-enum-encryption {host}",
         "Remote Desktop đang mở",
         "Remote Desktop is open",
         "Bật NLA và chỉ cho truy cập qua VPN",
         "Require NLA and allow access only through a VPN"},
        {{1433, 3306, 5432, 6379, 27017},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Cơ sở dữ liệu nhận kết nối từ mạng",
         "A database accepts connections from the network",
         "Chỉ cho máy chủ ứng dụng kết nối và bắt buộc có mật khẩu",
         "Allow only the application server and require a password"},
    };
    return rules;
}
std::string fill(std::string text, const std::string& key, const std::string& value) {
    for (auto at = text.find(key); at != std::string::npos; at = text.find(key, at + value.size()))
        text.replace(at, key.size(), value);
    return text;
}
} // namespace

const std::vector<SecurityTool>& ToolAdvisor::catalog() {
    using Side = ToolSide;
    static const std::vector<SecurityTool> tools{
        {"tcpdump", "tcpdump", "tcpdump", Side::Observe, "Xem gói tin trên một card mạng",
         "Shows packets on a network card", "sudo tcpdump -i <card> -nn -c 100", "", "",
         "https://www.tcpdump.org/manpages/tcpdump.1.html"},
        {"wireshark", "wireshark", "wireshark", Side::Observe,
         "Phân tích gói tin bằng giao diện; mở được file của eye_horus --field capture",
         "Analyses packets in a window; opens files of eye_horus --field capture",
         "wireshark lab.pcap", "", "", "https://www.wireshark.org/docs/"},
        {"tshark", "tshark", "tshark", Side::Observe,
         "Wireshark trên dòng lệnh: tóm tắt file bắt gói khi truy vết",
         "Wireshark on the command line: summarises capture files for an investigation",
         "tshark -r lab.pcap -q -z conv,ip", "", "",
         "https://www.wireshark.org/docs/man-pages/tshark.html"},
        {"ss", "ss", "iproute2", Side::Observe,
         "Xem kết nối của máy này và chương trình đang giữ chúng",
         "Shows the connections of this computer and the programs that hold them", "sudo ss -tunap",
         "", "", "https://man7.org/linux/man-pages/man8/ss.8.html"},
        {"journalctl", "journalctl", "systemd", Side::Observe, "Đọc nhật ký hệ thống của máy này",
         "Reads the system log of this computer", "sudo journalctl --since \"1 hour ago\"", "", "",
         "https://man7.org/linux/man-pages/man1/journalctl.1.html"},
        {"whois", "whois", "whois", Side::Observe,
         "Tra chủ sở hữu và nơi báo lạm dụng của một địa chỉ Internet; không chạm tới địa chỉ đó",
         "Finds the owner and abuse contact of an internet address without contacting it",
         "whois <address>", "", "", "https://github.com/rfc1036/whois"},
        {"mtr", "mtr", "mtr-tiny", Side::Observe, "Đo độ trễ và mất gói ở từng chặng",
         "Measures delay and loss at each hop", "mtr -rwc 20 <host>", "", "",
         "https://github.com/traviscross/mtr"},
        {"arp-scan", "arp-scan", "arp-scan", Side::Observe,
         "Liệt kê máy trong mạng LAN của bạn bằng ARP", "Lists the computers of your LAN by ARP",
         "sudo arp-scan --localnet", "", "", "https://github.com/royhills/arp-scan"},
        {"kismet", "kismet", "kismet", Side::Observe,
         "Theo dõi Wi-Fi thụ động, phát hiện điểm phát lạ",
         "Watches Wi-Fi passively and finds unknown access points", "sudo kismet -c <card>", "", "",
         "https://www.kismetwireless.net/docs/"},
        {"suricata", "suricata", "suricata", Side::Defend,
         "Phát hiện xâm nhập: cảnh báo khi lưu lượng khớp dấu hiệu tấn công",
         "Intrusion detection: alerts when traffic matches an attack",
         "sudo suricata -c /etc/suricata/suricata.yaml -i <card>", "", "",
         "https://docs.suricata.io/"},
        {"zeek", "zeek", "zeek", Side::Defend, "Ghi nhật ký chi tiết mọi kết nối để điều tra",
         "Logs every connection in detail for investigation", "sudo zeek -i <card> local", "", "",
         "https://docs.zeek.org/"},
        {"fail2ban", "fail2ban-client", "fail2ban", Side::Defend,
         "Tự chặn địa chỉ đăng nhập sai nhiều lần", "Blocks addresses after repeated failed logins",
         "sudo fail2ban-client status", "", "", "https://github.com/fail2ban/fail2ban"},
        {"ufw", "ufw", "ufw", Side::Defend, "Tường lửa đơn giản cho máy này",
         "Simple firewall for this computer", "sudo ufw status verbose", "", "",
         "https://help.ubuntu.com/community/UFW"},
        {"nftables", "nft", "nftables", Side::Defend, "Tường lửa của nhân Linux",
         "The firewall of the Linux kernel", "sudo nft list ruleset", "", "",
         "https://wiki.nftables.org/"},
        {"lynis", "lynis", "lynis", Side::Defend,
         "Kiểm tra cấu hình bảo mật của máy này và gợi ý cách sửa",
         "Audits the security settings of this computer and suggests fixes",
         "sudo lynis audit system", "", "", "https://cisofy.com/documentation/lynis/"},
        {"rkhunter", "rkhunter", "rkhunter", Side::Defend, "Tìm dấu hiệu rootkit trên máy này",
         "Looks for signs of a rootkit on this computer", "sudo rkhunter --check", "", "",
         "https://rkhunter.sourceforge.net/"},
        {"clamav", "clamscan", "clamav", Side::Defend, "Quét mã độc trong file",
         "Scans files for malware", "clamscan -r --infected ~/Downloads", "", "",
         "https://docs.clamav.net/"},
        {"nmap", "nmap", "nmap", Side::Assess, "Tìm cổng mở và nhận diện dịch vụ",
         "Finds open ports and identifies services", "nmap -sV --top-ports 100 <host>", "", "",
         "https://nmap.org/book/man.html"},
        {"ssh-audit", "ssh-audit", "ssh-audit", Side::Assess, "Kiểm tra thuật toán của máy chủ SSH",
         "Checks the algorithms of an SSH server", "ssh-audit <host>", "", "",
         "https://github.com/jtesta/ssh-audit"},
        {"sslscan", "sslscan", "sslscan", Side::Assess, "Kiểm tra TLS và chứng chỉ",
         "Checks TLS and certificates", "sslscan <host>:443", "", "",
         "https://github.com/rbsec/sslscan"},
        {"nikto", "nikto", "nikto", Side::Assess,
         "Tìm lỗi cấu hình thường gặp của máy chủ web; gửi rất nhiều yêu cầu",
         "Finds common web server mistakes; sends very many requests", "nikto -h http://<host>", "",
         "", "https://github.com/sullo/nikto/wiki"},
        {"nuclei", "nuclei", "nuclei", Side::Assess,
         "Tìm lỗ hổng đã biết theo mẫu; gửi rất nhiều yêu cầu",
         "Finds known weaknesses from templates; sends very many requests",
         "nuclei -u http://<host>", "", "", "https://docs.projectdiscovery.io/tools/nuclei"},
        {"httpx", "httpx-toolkit", "httpx-toolkit", Side::Assess,
         "Xem tiêu đề, công nghệ và mã trả lời của trang web",
         "Shows the title, technologies and status of a web site",
         "httpx-toolkit -u <host> -title -tech-detect -status-code", "", "",
         "https://docs.projectdiscovery.io/tools/httpx"},
        {"naabu", "naabu", "naabu", Side::Assess, "Tìm cổng TCP mở rất nhanh",
         "Finds open TCP ports very quickly", "naabu -host <host>", "", "",
         "https://docs.projectdiscovery.io/tools/naabu"},
        {"rustscan", "rustscan", "rustscan", Side::Assess,
         "Tìm cổng mở rất nhanh rồi chuyển cho nmap", "Finds open ports quickly, then runs nmap",
         "rustscan -a <host>", "", "", "https://github.com/bee-san/RustScan"},
        {"gitleaks", "gitleaks", "gitleaks", Side::Defend,
         "Tìm mật khẩu và khóa bị lưu nhầm trong kho Git của bạn",
         "Finds passwords and keys left in your own Git repository", "gitleaks git -v .", "", "",
         "https://github.com/gitleaks/gitleaks"},
        {"greenbone", "gvm-start", "gvm", Side::Assess, "Quét lỗ hổng toàn diện (OpenVAS)",
         "Full vulnerability scanner (OpenVAS)", "sudo gvm-check-setup", "", "",
         "https://greenbone.github.io/docs/latest/"},
        {"metasploit", "msfconsole", "metasploit-framework", Side::Exploit,
         "Khung kiểm thử xâm nhập, chứng minh một lỗ hổng có khai thác được hay không",
         "Penetration testing framework that shows whether a weakness can be exploited",
         "msfconsole --version",
         "Cập nhật bản vá, tắt dịch vụ thừa, chia VLAN, theo dõi bằng Suricata",
         "Install updates, turn unused services off, split networks, watch with Suricata",
         "https://docs.metasploit.com/"},
        {"hydra", "hydra", "hydra", Side::Exploit, "Thử mật khẩu trên dịch vụ đăng nhập",
         "Tries passwords against login services", "hydra -h",
         "Đăng nhập bằng khóa, xác thực hai bước, fail2ban",
         "Key logins, two-factor authentication, fail2ban",
         "https://github.com/vanhauser-thc/thc-hydra"},
        {"sqlmap", "sqlmap", "sqlmap", Side::Exploit, "Kiểm tra lỗi SQL injection của ứng dụng web",
         "Tests web applications for SQL injection", "sqlmap -hh",
         "Dùng truy vấn có tham số, tài khoản cơ sở dữ liệu ít quyền",
         "Parameterised queries and a database account with few rights",
         "https://github.com/sqlmapproject/sqlmap/wiki"},
        {"burpsuite", "burpsuite", "burpsuite", Side::Exploit,
         "Xem và sửa yêu cầu web khi kiểm thử ứng dụng của bạn",
         "Shows and edits web requests while testing your application", "burpsuite",
         "Kiểm tra dữ liệu và quyền ở phía máy chủ", "Check input and permissions on the server",
         "https://portswigger.net/burp/documentation"},
        {"aircrack-ng", "aircrack-ng", "aircrack-ng", Side::Exploit,
         "Kiểm tra độ mạnh mật khẩu Wi-Fi của chính bạn",
         "Tests how strong the password of your own Wi-Fi is", "aircrack-ng --help",
         "WPA3, hoặc WPA2 với mật khẩu dài ngẫu nhiên; tắt WPS",
         "WPA3, or WPA2 with a long random password; turn WPS off",
         "https://www.aircrack-ng.org/documentation.html"},
        {"john", "john", "john", Side::Exploit, "Kiểm tra mật khẩu yếu từ file băm của bạn",
         "Finds weak passwords in your own hash file", "john --test=1",
         "Mật khẩu dài, băm bằng bcrypt hoặc Argon2", "Long passwords hashed with bcrypt or Argon2",
         "https://www.openwall.com/john/doc/"},
        {"hashcat", "hashcat", "hashcat", Side::Exploit,
         "Như john, dùng card đồ họa để chạy nhanh hơn", "Like john, faster on a graphics card",
         "hashcat -I", "Mật khẩu dài, băm bằng bcrypt hoặc Argon2",
         "Long passwords hashed with bcrypt or Argon2", "https://hashcat.net/wiki/"},
    };
    return tools;
}
std::string PortAdvice::commandFor(const std::string& address, std::uint16_t port) const {
    return fill(fill(command, "{host}", address), "{port}", std::to_string(port));
}
const PortAdvice& ToolAdvisor::adviceFor(std::uint16_t port) {
    static const PortAdvice other{{},
                                  false,
                                  "nmap",
                                  "nmap -sV -p {port} {host}",
                                  "Cổng đang mở",
                                  "Port is open",
                                  "Xác định dịch vụ; nếu không dùng thì tắt",
                                  "Identify it; turn it off if unused"};
    for (const auto& advice : portAdvice())
        if (std::find(advice.ports.begin(), advice.ports.end(), port) != advice.ports.end())
            return advice;
    return other;
}
std::vector<std::uint16_t> ToolAdvisor::riskyPorts() {
    std::vector<std::uint16_t> out;
    for (const auto& advice : portAdvice())
        if (advice.risky)
            out.insert(out.end(), advice.ports.begin(), advice.ports.end());
    return out;
}
const SecurityTool* ToolAdvisor::find(const std::string& name) {
    const auto& all = catalog();
    const auto found = std::find_if(all.begin(), all.end(), [&](const SecurityTool& tool) {
        return tool.name == name || tool.binary == name;
    });
    return found == all.end() ? nullptr : &*found;
}
bool ToolAdvisor::localAddress(const std::string& ipv4) {
    std::array<unsigned, 4> part{};
    std::istringstream in(ipv4);
    std::string rest;
    for (std::size_t i = 0; i < part.size(); ++i) {
        if (!(in >> part[i]) || part[i] > 255 || (i < 3 && in.get() != '.'))
            return false;
    }
    if (in >> rest)
        return false;
    return part[0] == 10 || part[0] == 127 || (part[0] == 172 && part[1] >= 16 && part[1] < 32) ||
           (part[0] == 192 && part[1] == 168) || (part[0] == 169 && part[1] == 254);
}
ToolAdvisor::ToolAdvisor() {
    std::ifstream release("/etc/os-release");
    *this = ToolAdvisor(inPath, release);
}
ToolAdvisor::ToolAdvisor(const Finder& find, std::istream& osRelease) {
    for (const auto& tool : catalog())
        installed_.push_back(find(tool.binary));
    std::string line, ids;
    while (std::getline(osRelease, line)) {
        const auto equals = line.find('=');
        if (equals == std::string::npos)
            continue;
        std::string value = line.substr(equals + 1);
        value.erase(std::remove(value.begin(), value.end(), '"'), value.end());
        const auto key = line.substr(0, equals);
        if (key == "PRETTY_NAME")
            system_ = value;
        else if (key == "ID" || key == "ID_LIKE")
            ids += ' ' + value;
    }
    std::istringstream words(ids);
    std::string id;
    while (words >> id) {
        securitySystem_ = securitySystem_ || id == "kali" || id == "parrot" || id == "blackarch" ||
                          id == "pentoo" || id == "backbox";
        kali_ = kali_ || id == "kali";
        debian_ = debian_ || id == "debian" || id == "ubuntu" || id == "kali" || id == "parrot";
    }
}
bool ToolAdvisor::has(const std::string& tool) const {
    const auto& all = catalog();
    for (std::size_t i = 0; i < all.size(); ++i)
        if (all[i].name == tool)
            return installed_[i];
    return false;
}
std::string ToolAdvisor::installCommand(const SecurityTool& tool) const {
    // Packaged by Kali, not by Debian or Ubuntu.
    static const std::set<std::string> kaliOnly{"nuclei", "httpx", "naabu", "rustscan"};
    if (kaliOnly.count(tool.name) && !kali_)
        return {};
    return debian_ ? "sudo apt install " + tool.package : std::string();
}
std::vector<Suggestion> ToolAdvisor::suggest(const AdvisorContext& context) const {
    std::vector<Suggestion> out;
    std::set<std::string> outside;
    const auto add = [&](const std::string& vi, const std::string& en, const std::string& actionVi,
                         const std::string& actionEn, const std::string& tool,
                         const std::string& command) {
        out.push_back({vi, en, actionVi, actionEn, tool, command, has(tool)});
    };
    if (context.activeAlerts != 0)
        add(std::to_string(context.activeAlerts) + " cảnh báo đang mở trong Eye Horus",
            std::to_string(context.activeAlerts) + " open alerts in Eye Horus",
            "Xem lưu lượng của thiết bị đó trước khi sửa cấu hình",
            "Look at the traffic of that device before changing its settings", "tcpdump",
            find("tcpdump")->command);
    for (const auto& service : context.services) {
        if (!localAddress(service.address)) {
            outside.insert(service.address);
            continue;
        }
        const auto where = service.address + ":" + std::to_string(service.port) + " - ";
        const auto& advice = adviceFor(service.port);
        add(where + advice.reasonVi, where + advice.reasonEn, advice.actionVi, advice.actionEn,
            advice.tool, advice.commandFor(service.address, service.port));
    }
    if (!outside.empty())
        out.push_back(
            {std::to_string(outside.size()) + " địa chỉ ngoài mạng nội bộ có cổng mở",
             std::to_string(outside.size()) +
                 " addresses outside the local network have open ports",
             "Không gợi ý quét: chỉ kiểm tra hệ thống mà chủ sở hữu cho phép bằng văn bản",
             "No scan suggested: test only systems whose owner agreed in writing", "", "", false});
    if (!has("suricata") && !has("zeek"))
        add("Máy này chưa có công cụ phát hiện xâm nhập",
            "This computer has no intrusion detection",
            "Cài Suricata và nghe cổng mirror của switch",
            "Install Suricata and listen on a mirror port of the switch", "suricata",
            find("suricata")->command);
#ifndef _WIN32
    add("Kiểm tra định kỳ máy đang chạy Eye Horus",
        "Regular check of the computer running Eye Horus", "Đọc mục Suggestions ở cuối báo cáo",
        "Read the Suggestions at the end of its report", "lynis", find("lynis")->command);
#endif
    return out;
}
} // namespace eyehorus
