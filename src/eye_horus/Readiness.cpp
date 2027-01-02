#include "eye_horus/Readiness.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>
#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
bool environmentSet(const char* name) {
    const char* value = std::getenv(name);
    return value && *value;
}
bool programExists(const std::string& name) {
    const char* path = std::getenv("PATH");
#if defined(_WIN32)
    constexpr char separator = ';';
    const std::string file = name + ".exe";
    std::string places = path ? path : "";
#else
    constexpr char separator = ':';
    const auto& file = name;
    // An ordinary user of Debian and Kali does not have the sbin folders in PATH.
    std::string places = std::string(path ? path : "") + ":/usr/sbin:/sbin:/usr/local/sbin";
#endif
    std::istringstream in(places);
    std::string folder;
    while (std::getline(in, folder, separator)) {
        std::error_code ec;
        if (!folder.empty() &&
            std::filesystem::is_regular_file(std::filesystem::path(folder) / file, ec))
            return true;
    }
    return false;
}
#if defined(__linux__)
std::string firstLine(const std::filesystem::path& path) {
    std::ifstream in(path);
    std::string line;
    std::getline(in, line);
    return line;
}
std::uint64_t capabilities() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line))
        if (line.rfind("CapEff:", 0) == 0)
            return std::strtoull(line.c_str() + 7, nullptr, 16);
    return 0;
}
bool virtualMachine() {
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line))
        if (line.rfind("flags", 0) == 0)
            return line.find(" hypervisor") != std::string::npos;
    return false;
}
bool syslogPortFree() {
    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return true; // unknown: do not report a problem that was not seen
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(5514);
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    const bool free = ::bind(s, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
    ::close(s);
    return free;
}
bool journalReadable() {
    // Root, or a member of a group that owns the system journal.
    for (const char* folder : {"/var/log/journal", "/run/log/journal"}) {
        std::error_code ec;
        for (std::filesystem::directory_iterator it(folder, ec), end; !ec && it != end;
             it.increment(ec)) {
            const auto file = it->path() / "system.journal";
            if (::access(file.c_str(), R_OK) == 0)
                return true;
        }
    }
    return false;
}
std::vector<NetworkCard> networkCards() {
    std::vector<NetworkCard> out;
    std::error_code ec;
    for (std::filesystem::directory_iterator it("/sys/class/net", ec), end; !ec && it != end;
         it.increment(ec)) {
        std::error_code ignored;
        NetworkCard card;
        card.name = it->path().filename().string();
        card.wireless = std::filesystem::exists(it->path() / "phy80211", ignored);
        card.carrier = firstLine(it->path() / "carrier") == "1";
        // Bridges, tunnels and container cables have no device behind them.
        if (card.wireless || std::filesystem::exists(it->path() / "device", ignored))
            out.push_back(card);
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    return out;
}
#endif
std::string names(const std::vector<NetworkCard>& cards, bool wireless) {
    std::string out;
    for (const auto& card : cards)
        if (card.wireless == wireless)
            out += (out.empty() ? "" : ", ") + card.name;
    return out;
}
} // namespace

bool ReadinessFacts::has(const std::string& tool) const {
    return std::find(tools.begin(), tools.end(), tool) != tools.end();
}
const std::vector<std::string>& Readiness::usefulTools() {
    static const std::vector<std::string> all{"python3", "iw",       "tcpdump",    "tshark",
                                              "ping",    "snmpwalk", "journalctl", "suricata"};
    return all;
}
ReadinessFacts Readiness::gather() {
    ReadinessFacts facts;
    for (const auto& tool : usefulTools())
        if (programExists(tool))
            facts.tools.push_back(tool);
    facts.snmpCredentials =
        (environmentSet("NETMON_SNMP_USER") && environmentSet("NETMON_SNMP_AUTH") &&
         environmentSet("NETMON_SNMP_PRIV")) ||
        (environmentSet("NETMON_SNMP_COMMUNITY") && environmentSet("NETMON_SNMP_ALLOW_LEGACY"));
#if defined(__linux__)
    facts.linuxSystem = true;
    const auto rights = capabilities();
    facts.netAdmin = (rights >> 12U & 1U) != 0;
    facts.rawCapture = (rights >> 13U & 1U) != 0;
    facts.virtualMachine = virtualMachine();
    facts.syslogPortFree = syslogPortFree();
    facts.journalReadable = (rights >> 2U & 1U) != 0 || journalReadable();
    facts.cards = networkCards();
#endif
    return facts;
}
std::vector<ReadinessItem> Readiness::judge(const ReadinessFacts& facts) {
    std::vector<ReadinessItem> out;
    const auto add = [&](const char* id, const char* vi, const char* en) -> ReadinessItem& {
        out.emplace_back();
        out.back().id = id;
        out.back().titleVi = vi;
        out.back().titleEn = en;
        return out.back();
    };
    const auto say = [](ReadinessItem& item, ReadyState state, const std::string& vi,
                        const std::string& en, const std::string& fix = {}) {
        item.state = state;
        item.detailVi = vi;
        item.detailEn = en;
        item.fix = fix;
    };

    const auto wireless = names(facts.cards, true), wired = names(facts.cards, false);
    auto& wifi = add("wifi", "Quét Wi-Fi", "Wi-Fi survey");
    if (wireless.empty() && facts.virtualMachine)
        say(wifi, ReadyState::Missing,
            "Máy ảo không thấy card Wi-Fi của máy thật. Cắm card Wi-Fi USB và chuyển nó vào máy "
            "ảo, hoặc chạy Kali thẳng trên máy",
            "A virtual machine does not see the Wi-Fi card of its host. Pass a USB Wi-Fi card "
            "through, or run Kali on the computer itself");
    else if (wireless.empty())
        say(wifi, ReadyState::Missing, "Không thấy card Wi-Fi nào. Có thể thiếu driver",
            "No Wi-Fi card found. A driver may be missing", "lspci -nnk | grep -iA3 net; lsusb");
    else if (!facts.netAdmin)
        say(wifi, ReadyState::Limited,
            wireless + ": chỉ đọc được mạng hệ thống đã biết; quét mới cần quyền root",
            wireless + ": only networks the system already knows; a new scan needs root",
            "sudo eye_horus --field wifi");
    else
        say(wifi, ReadyState::Ready, wireless, wireless);

    auto& capture = add("capture", "Bắt gói", "Packet capture");
    if (!facts.rawCapture)
        say(capture, ReadyState::Limited, "Cần quyền root để bắt gói", "Capture needs root",
            "sudo eye_horus --field check");
    else
        say(capture, ReadyState::Ready, facts.captureBuilt ? "libpcap" : "AF_PACKET",
            facts.captureBuilt ? "libpcap" : "AF_PACKET");

    auto& cable = add("cable", "Dây mạng và cổng switch", "Cable and switch port");
    const bool plugged = std::any_of(facts.cards.begin(), facts.cards.end(), [](const auto& card) {
        return !card.wireless && card.carrier;
    });
    if (wired.empty())
        say(cable, ReadyState::Missing, "Không có card mạng dây", "No wired network card");
    else if (!plugged)
        say(cable, ReadyState::Missing, wired + ": chưa cắm dây", wired + ": no cable");
    else if (facts.virtualMachine)
        say(cable, ReadyState::Limited,
            wired + ": card của máy ảo; switch ảo thường không chuyển LLDP. Chọn chế độ bridged "
                    "hoặc chạy trên máy thật",
            wired + ": card of a virtual machine; virtual switches usually drop LLDP. Use bridged "
                    "mode or a real computer");
    else
        say(cable, ReadyState::Ready, wired, wired);

    auto& snmp = add("snmp", "Đọc switch bằng SNMP", "Reading switches by SNMP");
    if (!facts.snmpBuilt)
        say(snmp, ReadyState::Missing, "Bản build này chưa có SNMP. Cài thư viện rồi build lại",
            "This build has no SNMP. Install the library and build again",
            "sudo apt install libsnmp-dev libssl-dev && cmake --preset unix-full "
            "-DNETMON_ENABLE_NETSNMP=ON && cmake --build --preset unix-full");
    else if (!facts.snmpCredentials)
        say(snmp, ReadyState::Limited, "Có SNMP, chưa đặt tài khoản (biến NETMON_SNMP_*)",
            "SNMP is built in, no account set (NETMON_SNMP_* variables)");
    else
        say(snmp, ReadyState::Ready, "Đã có tài khoản", "Account is set");

    auto& https = add("https", "Nối Zabbix, OpManager, Wazuh, AI",
                      "Connections to Zabbix, OpManager, Wazuh, AI");
    if (facts.httpsBuilt)
        say(https, ReadyState::Ready, "libcurl", "libcurl");
    else
        say(https, ReadyState::Missing, "Bản build này thiếu libcurl", "This build has no libcurl",
            "sudo apt install pkg-config libcurl4-openssl-dev && cmake --preset unix-full && "
            "cmake --build --preset unix-full");

    auto& store = add("store", "Lưu lịch sử", "Stored history");
    if (facts.storeBuilt)
        say(store, ReadyState::Ready, "SQLite", "SQLite");
    else
        say(store, ReadyState::Missing, "Bản build này thiếu SQLite", "This build has no SQLite",
            "sudo apt install libsqlite3-dev && cmake --preset unix-full && "
            "cmake --build --preset unix-full");

    if (!facts.linuxSystem)
        return out; // the rest was not looked at on other systems

    auto& logs = add("siem", "Nhật ký bảo mật", "Security log");
    if (!facts.syslogPortFree)
        say(logs, ReadyState::Limited,
            "Cổng UDP 5514 đang bận, có thể do một Eye Horus khác đang chạy",
            "UDP port 5514 is busy, perhaps by another Eye Horus", "sudo ss -lunp 'sport = :5514'");
    else if (!facts.journalReadable)
        say(logs, ReadyState::Limited,
            "Nhận được syslog, nhưng chưa đọc được nhật ký của máy này. Đăng nhập lại sau khi "
            "chạy lệnh",
            "Syslog can be received, but the journal of this computer cannot be read. Log in "
            "again after the command",
            "sudo usermod -aG adm $USER");
    else
        say(logs, ReadyState::Ready, "UDP 5514, journald", "UDP 5514, journald");

    auto& ids = add("ids", "Suricata", "Suricata");
    if (facts.has("suricata"))
        say(ids, ReadyState::Ready, "Đã cài", "Installed");
    else
        say(ids, ReadyState::Missing, "Chưa cài", "Not installed", "sudo apt install suricata");

    auto& compare = add("compare", "Công cụ đối chiếu khi nghiệm thu",
                        "Tools to compare with during acceptance");
    std::string absent, packages;
    for (const auto& [tool, package] : {std::pair<const char*, const char*>{"python3", "python3"},
                                        {"iw", "iw"},
                                        {"tcpdump", "tcpdump"},
                                        {"ping", "iputils-ping"},
                                        {"snmpwalk", "snmp"}})
        if (!facts.has(tool)) {
            absent += (absent.empty() ? "" : ", ") + std::string(tool);
            packages += std::string(" ") + package;
        }
    if (absent.empty())
        say(compare, ReadyState::Ready, "Đủ", "Complete");
    else
        say(compare, ReadyState::Limited, "Thiếu " + absent, "Missing " + absent,
            "sudo apt install" + packages);
    return out;
}
std::string Readiness::format(const std::vector<ReadinessItem>& items, bool vietnamese) {
    std::ostringstream out;
    for (const auto& item : items) {
        const char* mark = item.state == ReadyState::Ready     ? "[OK]  "
                           : item.state == ReadyState::Limited ? "[!]   "
                                                               : "[THIẾU] ";
        if (!vietnamese && item.state == ReadyState::Missing)
            mark = "[MISSING] ";
        out << mark << (vietnamese ? item.titleVi : item.titleEn) << ": "
            << (vietnamese ? item.detailVi : item.detailEn) << '\n';
        if (!item.fix.empty())
            out << "        $ " << item.fix << '\n';
    }
    return out.str();
}
} // namespace eyehorus
