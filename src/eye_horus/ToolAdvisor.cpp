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
         "Turn Telnet off on the device and use SSH",
         true,
         "hydra",
         "Thử mật khẩu yếu bằng hydra với danh sách đã thống nhất, để chứng minh đăng nhập được",
         "Try weak passwords with hydra from an agreed list to prove login works",
         "hydra -l <user> -P <wordlist> telnet://<host>"},
        {{21},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "FTP đang mở: thường không mã hóa",
         "FTP is open: usually not encrypted",
         "Chuyển sang SFTP hoặc FTPS, tắt đăng nhập ẩn danh",
         "Use SFTP or FTPS and turn anonymous login off",
         true,
         "hydra",
         "Kiểm tra đăng nhập ẩn danh và mật khẩu yếu bằng hydra",
         "Check anonymous login and weak passwords with hydra",
         "hydra -l <user> -P <wordlist> ftp://<host>"},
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
         "Turn SMBv1 off, block the port from outside and install updates",
         true,
         "metasploit",
         "Dùng module scanner SMB của Metasploit (chỉ action check) để dò MS17-010 và phiên bản "
         "SMB",
         "Use Metasploit's SMB scanner modules (check action only) for MS17-010 and the SMB "
         "version",
         "msfconsole -q -x 'use auxiliary/scanner/smb/smb_ms17_010; set RHOSTS <host>; run'"},
        {{3389},
         true,
         "nmap",
         "nmap -p {port} --script rdp-enum-encryption {host}",
         "Remote Desktop đang mở",
         "Remote Desktop is open",
         "Bật NLA và chỉ cho truy cập qua VPN",
         "Require NLA and allow access only through a VPN",
         true,
         "hydra",
         "Thử mật khẩu yếu cho Remote Desktop bằng hydra, ít luồng để không khoá tài khoản",
         "Try weak RDP passwords with hydra, few threads so accounts are not locked",
         "hydra -t 4 -l <user> -P <wordlist> rdp://<host>"},
        {{1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Cơ sở dữ liệu nhận kết nối từ mạng",
         "A database accepts connections from the network",
         "Chỉ cho máy chủ ứng dụng kết nối và bắt buộc có mật khẩu",
         "Allow only the application server and require a password",
         true,
         "hydra",
         "Thử mật khẩu cơ sở dữ liệu bằng hydra; nếu có ứng dụng web phía trước thì kiểm tra SQL "
         "injection bằng sqlmap",
         "Try database passwords with hydra; if a web app sits in front, test SQL injection with "
         "sqlmap",
         "hydra -l <user> -P <wordlist> mysql://<host>"},
        {{2375},
         true,
         "nmap",
         "nmap -p {port} --script docker-version {host}",
         "Docker nhận lệnh không cần mật khẩu: ai vào được cổng này là chiếm được cả máy",
         "Docker takes commands without a password: whoever reaches this port owns the computer",
         "Tắt cổng này, dùng Docker qua SSH hoặc TLS có chứng chỉ máy khách",
         "Close the port and use Docker over SSH or over TLS with client certificates",
         true,
         "",
         "Chứng minh truy cập chỉ bằng lệnh đọc, không tạo container",
         "Prove access with a read-only command that creates no container",
         "docker -H tcp://<host>:2375 info"},
        {{5900, 5901},
         true,
         "nmap",
         "nmap -p {port} --script vnc-info {host}",
         "Điều khiển màn hình từ xa (VNC) đang mở, thường không mã hóa",
         "Remote screen control (VNC) is open, usually not encrypted",
         "Chỉ cho truy cập qua VPN hoặc SSH và đặt mật khẩu mạnh",
         "Allow it only through a VPN or SSH and set a strong password",
         true,
         "hydra",
         "Thử mật khẩu VNC bằng hydra",
         "Try VNC passwords with hydra",
         "hydra -P <wordlist> vnc://<host>"},
        {{873},
         true,
         "nmap",
         "nmap -p {port} --script rsync-list-modules {host}",
         "Dịch vụ sao chép file rsync đang mở, không mã hóa",
         "The rsync file copy service is open and not encrypted",
         "Dùng rsync qua SSH; nếu phải giữ, giới hạn địa chỉ bằng hosts allow",
         "Use rsync over SSH; if it has to stay, limit addresses with hosts allow",
         true,
         "",
         "Liệt kê module và thử tải thử một module để chứng minh truy cập",
         "List modules and test-fetch one to prove access",
         "rsync rsync://<host>/"},
        {{2049},
         true,
         "showmount",
         "showmount -e {host}",
         "Chia sẻ file NFS đang mở",
         "NFS file sharing is open",
         "Chỉ chia sẻ cho từng địa chỉ cần dùng, giữ root_squash",
         "Share only with the addresses that need it and keep root_squash",
         true,
         "",
         "Thử mount chia sẻ ở chế độ chỉ đọc để chứng minh truy cập",
         "Try mounting a share read-only to prove access",
         "sudo mount -o ro,nolock <host>:/<export> /mnt/test"},
        {{389},
         true,
         "nmap",
         "nmap -p {port} --script ldap-rootdse {host}",
         "Danh bạ LDAP đang mở, không mã hóa",
         "An LDAP directory is open and not encrypted",
         "Chuyển sang LDAPS hoặc StartTLS, tắt truy vấn ẩn danh",
         "Move to LDAPS or StartTLS and turn anonymous queries off",
         true,
         "",
         "Thử truy vấn ẩn danh để xem thư mục lộ thông tin gì",
         "Try an anonymous query to see what the directory leaks",
         "ldapsearch -x -H ldap://<host> -b "
         " -s base"},
        {{554, 8554},
         true,
         "nmap",
         "nmap -p {port} --script rtsp-methods {host}",
         "Luồng hình của camera (RTSP) đang mở",
         "A camera stream (RTSP) is open",
         "Đổi mật khẩu mặc định, cập nhật firmware, đặt camera vào VLAN riêng",
         "Change the default password, update the firmware, put cameras into their own VLAN",
         true,
         "",
         "Thử mở luồng với tài khoản mặc định bằng trình phát, không ghi lại",
         "Open the stream with default credentials in a player, without recording",
         "ffplay rtsp://<user>:<password>@<host>:<port>"},
        {{1883},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Máy chủ MQTT của thiết bị IoT đang mở, không mã hóa",
         "An MQTT server for IoT devices is open and not encrypted",
         "Chuyển sang TLS (cổng 8883) và bắt buộc đăng nhập",
         "Move to TLS (port 8883) and require a login",
         true,
         "",
         "Đăng ký nhận mọi chủ đề để xem dữ liệu có mở không",
         "Subscribe to every topic to see whether the data is open",
         "mosquitto_sub -h <host> -t '#' -v"},
        {{8291},
         true,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Cổng quản trị router MikroTik (Winbox) đang mở",
         "The admin port of a MikroTik router (Winbox) is open",
         "Chỉ cho mạng quản lý truy cập và cập nhật RouterOS",
         "Allow only the management network and update RouterOS",
         true,
         "metasploit",
         "Dùng module scanner MikroTik của Metasploit để dò CVE đã biết, chỉ chạy check",
         "Use Metasploit's MikroTik scanner modules to probe known CVEs, check only",
         "msfconsole -q -x 'search mikrotik; exit'"},
        {{53},
         false,
         "dig",
         "dig -p {port} @{host} example.com",
         "Máy chủ DNS đang trả lời",
         "A DNS server answers",
         "Chỉ trả lời cho mạng của bạn, không cho Internet",
         "Answer your own network only, not the internet"},
        {{25, 110, 143},
         false,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Dịch vụ thư điện tử đang mở",
         "A mail service is open",
         "Bắt buộc TLS; cho người dùng đọc thư qua cổng 993 hoặc 995",
         "Require TLS; let users read mail on port 993 or 995"},
        {{9100, 631},
         false,
         "nmap",
         "nmap -sV -p {port} {host}",
         "Máy in nhận lệnh in từ mạng",
         "A printer accepts jobs from the network",
         "Đặt mật khẩu trang quản trị và chỉ cho máy chủ in kết nối",
         "Set a password for its admin page and allow only the print server"},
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
        {"dig", "dig", "bind9-dnsutils", Side::Observe,
         "Hỏi máy chủ DNS: tên miền trỏ về đâu, DNS có trả lời đúng không",
         "Asks a DNS server where a name points and whether it answers correctly",
         "dig example.com", "", "", "https://bind9.readthedocs.io/en/latest/manpages.html"},
        {"nethogs", "nethogs", "nethogs", Side::Observe,
         "Xem chương trình nào trên máy này đang dùng nhiều băng thông",
         "Shows which programs of this computer use the most bandwidth", "sudo nethogs <card>", "",
         "", "https://github.com/raboof/nethogs"},
        {"iperf3", "iperf3", "iperf3", Side::Observe,
         "Đo băng thông giữa hai máy của bạn; máy kia chạy iperf3 -s",
         "Measures the bandwidth between two computers of yours; the other one runs iperf3 -s",
         "iperf3 -c <host>", "", "", "https://software.es.net/iperf/"},
        {"snmpwalk", "snmpwalk", "snmp", Side::Observe,
         "Đọc trạng thái switch, router và máy in của bạn qua SNMPv3",
         "Reads the state of your switches, routers and printers over SNMPv3",
         "snmpwalk -v3 -l authPriv -u <user> -a SHA -A <password> -x AES -X <password> <host> "
         "system",
         "", "", "https://net-snmp.sourceforge.io/docs/man/snmpwalk.html"},
        {"showmount", "showmount", "nfs-common", Side::Observe,
         "Xem máy chủ NFS đang chia sẻ thư mục nào và cho ai",
         "Shows which folders an NFS server shares and with whom", "showmount -e <host>", "", "",
         "https://man7.org/linux/man-pages/man8/showmount.8.html"},
        {"sleuthkit", "fls", "sleuthkit", Side::Observe,
         "Điều tra ổ đĩa: liệt kê cả file đã xóa từ một bản sao ổ đĩa",
         "Disk forensics: lists files, deleted ones too, from a copy of a disk",
         "fls -r -p -o <offset> disk.img", "", "", "https://www.sleuthkit.org/sleuthkit/docs.php"},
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
        {"arpwatch", "arpwatch", "arpwatch", Side::Defend,
         "Báo khi có thiết bị mới hoặc một IP đổi địa chỉ MAC (dấu hiệu giả mạo ARP)",
         "Tells when a device is new or an IP changes its MAC address (a sign of ARP spoofing)",
         "sudo arpwatch -d -i <card>", "", "", "https://ee.lbl.gov/"},
        {"aide", "aide", "aide", Side::Defend,
         "Báo file hệ thống bị sửa; tạo bản gốc khi máy còn sạch",
         "Tells which system files were changed; make the baseline while the computer is clean",
         "sudo aideinit", "", "", "https://aide.github.io/"},
        {"auditd", "auditctl", "auditd", Side::Defend,
         "Ghi lại ai chạy lệnh gì và ai sửa file nào trên máy này",
         "Records who ran which command and who changed which file on this computer",
         "sudo auditctl -s", "", "", "https://man7.org/linux/man-pages/man8/auditd.8.html"},
        {"chkrootkit", "chkrootkit", "chkrootkit", Side::Defend,
         "Tìm dấu hiệu rootkit, dùng cùng rkhunter để đối chiếu",
         "Looks for signs of a rootkit; compare its result with rkhunter", "sudo chkrootkit -q", "",
         "", "https://www.chkrootkit.org/"},
        {"unhide", "unhide", "unhide", Side::Defend, "Tìm tiến trình bị giấu trên máy này",
         "Finds hidden processes on this computer", "sudo unhide quick", "", "",
         "https://www.unhide-forensics.info/"},
        {"yara", "yara", "yara", Side::Defend, "Tìm mã độc trong file theo bộ luật bạn chọn",
         "Finds malware in files with rules of your choice", "yara -r <rules.yar> ~/Downloads", "",
         "", "https://yara.readthedocs.io/"},
        {"trivy", "trivy", "trivy", Side::Defend,
         "Tìm thư viện có lỗ hổng trong mã nguồn hoặc container của bạn",
         "Finds vulnerable libraries in your own source code or containers", "trivy fs .", "", "",
         "https://trivy.dev/"},
        {"nmap", "nmap", "nmap", Side::Assess, "Tìm cổng mở và nhận diện dịch vụ",
         "Finds open ports and identifies services", "nmap -sV --top-ports 100 <host>", "", "",
         "https://nmap.org/book/man.html"},
        {"ssh-audit", "ssh-audit", "ssh-audit", Side::Assess, "Kiểm tra thuật toán của máy chủ SSH",
         "Checks the algorithms of an SSH server", "ssh-audit <host>", "", "",
         "https://github.com/jtesta/ssh-audit"},
        {"sslscan", "sslscan", "sslscan", Side::Assess, "Kiểm tra TLS và chứng chỉ",
         "Checks TLS and certificates", "sslscan <host>:443", "", "",
         "https://github.com/rbsec/sslscan"},
        {"testssl", "testssl", "testssl.sh", Side::Assess,
         "Kiểm tra TLS kỹ hơn sslscan: giao thức cũ và các lỗi đã biết",
         "Checks TLS more deeply than sslscan: old protocols and known flaws",
         "testssl https://<host>", "", "", "https://testssl.sh/"},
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
    // trivy comes from its own package source only.
    if (tool.name == "trivy" || (kaliOnly.count(tool.name) && !kali_))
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
    std::size_t shown = 0;
    for (const auto& alert : context.alerts) {
        if (!localAddress(alert.address) || ++shown > 5)
            continue;
        const auto where = alert.address + " - ";
        if (alert.slow())
            add(where + "phản hồi chậm", where + "answers slowly",
                "Tìm chặng bị chậm, rồi kiểm tra Wi-Fi và băng thông",
                "Find the slow hop, then check Wi-Fi and bandwidth", "mtr",
                "mtr -rwc 20 " + alert.address);
        else
            add(where + "không trả lời", where + "does not answer",
                "Hỏi bằng ARP: có MAC trả lời là máy vẫn bật và đang chặn ping hoặc cổng",
                "Ask by ARP: an answer means it is on and blocks ping or the port", "arp-scan",
                "sudo arp-scan " + alert.address);
    }
    for (const auto& service : context.services) {
        if (!localAddress(service.address)) {
            outside.insert(service.address);
            continue;
        }
        const auto where = service.address + ":" + std::to_string(service.port) + " - ";
        const auto& advice = adviceFor(service.port);
        if (context.allows(service.address))
            add(where + advice.reasonVi, where + advice.reasonEn, advice.actionVi, advice.actionEn,
                advice.tool, advice.commandFor(service.address, service.port));
        else
            add(where + advice.reasonVi, where + advice.reasonEn,
                advice.actionVi + ". Lệnh quét bị ẩn: địa chỉ này ngoài phạm vi được phép",
                advice.actionEn + ". The scan command is hidden: outside the authorised scope", "",
                "");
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
#ifdef __linux__
    if (!has("ufw") && !has("nftables"))
        add("Máy này chưa có công cụ tường lửa", "This computer has no firewall tool",
            "Cài ufw; nếu quản trị máy qua SSH, cho phép SSH trước khi bật",
            "Install ufw; when you manage it over SSH, allow SSH before turning it on", "ufw",
            find("ufw")->command);
    if (!has("arpwatch"))
        add("Chưa có gì báo khi thiết bị lạ vào mạng hoặc có giả mạo ARP",
            "Nothing tells you about unknown devices or ARP spoofing",
            "Chạy arpwatch trên card nối với mạng LAN", "Run arpwatch on the card of your LAN",
            "arpwatch", find("arpwatch")->command);
    if (!has("aide"))
        add("Chưa có gì báo khi file hệ thống bị sửa",
            "Nothing tells you when system files are changed",
            "Tạo bản gốc ngay khi máy còn sạch, rồi so lại định kỳ",
            "Make a baseline while the computer is clean, then compare regularly", "aide",
            find("aide")->command);
#endif
#ifndef _WIN32
    add("Kiểm tra định kỳ máy đang chạy Eye Horus",
        "Regular check of the computer running Eye Horus", "Đọc mục Suggestions ở cuối báo cáo",
        "Read the Suggestions at the end of its report", "lynis", find("lynis")->command);
#endif
    return out;
}
} // namespace eyehorus
