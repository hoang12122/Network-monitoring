#include "eye_horus/SecurityEvents.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/OutboundLog.h"
#include "eye_horus/RansomSigns.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <stdexcept>
#include <tuple>

namespace eyehorus {
namespace {
using Kind = SecurityEvent::Kind;
constexpr std::size_t kLongestLine = 8192, kLongestText = 300, kLongestName = 64;

bool starts(const std::string& text, const std::string& head) {
    return text.rfind(head, 0) == 0;
}
bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
unsigned number(const std::string& text) {
    unsigned value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}
std::uint16_t portOf(const std::string& text) {
    const auto value = number(text);
    return value < 65536U ? static_cast<std::uint16_t>(value) : std::uint16_t{0};
}
std::string ipv4(const std::string& text) {
    return NetworkDevice::isValidIPv4(text) ? text : std::string();
}
std::string cut(const std::string& text, std::size_t most) {
    auto out = netops::printableText(text);
    std::replace_if(out.begin(), out.end(), [](char c) { return c == '\n' || c == '\t'; }, ' ');
    if (out.size() <= most)
        return out;
    auto end = most;
    while (end > 0 && (static_cast<unsigned char>(out[end]) & 0xc0U) == 0x80U)
        --end;
    return out.substr(0, end);
}
// Takes the next word and the spaces after it.
std::string word(std::string& text) {
    const auto end = std::min(text.find(' '), text.size());
    const auto out = text.substr(0, end);
    text.erase(0, std::min(text.find_first_not_of(' ', end), text.size()));
    return out;
}
// The value after "KEY=" that stands at the start of a word.
std::string setting(const std::string& text, const std::string& key) {
    for (auto at = text.find(key); at != std::string::npos; at = text.find(key, at + 1))
        if (at == 0 || text[at - 1] == ' ') {
            const auto from = at + key.size();
            return text.substr(from, text.find(' ', from) - from);
        }
    return {};
}
// "USER from ADDRESS port N ssh2". The name can hold anything, also " from 1.2.3.4", so
// only the last " from " counts.
bool userAndSource(const std::string& text, SecurityEvent& event) {
    const auto from = text.rfind(" from ");
    if (from == std::string::npos)
        return false;
    auto rest = text.substr(from + 6);
    event.source = ipv4(word(rest));
    event.user = text.substr(0, from);
    if (starts(event.user, "invalid user "))
        event.user.erase(0, 13);
    return true;
}
bool parseSshd(std::string text, SecurityEvent& event) {
    if (starts(text, "message repeated ")) { // rsyslog joins equal lines
        const auto open = text.find(": [ ");
        if (open == std::string::npos || text.back() != ']')
            return false;
        event.count = std::clamp(number(text.substr(17)), 1U, 1000U);
        text = text.substr(open + 4, text.size() - open - 5);
        while (!text.empty() && text.back() == ' ')
            text.pop_back();
    }
    const bool failed = starts(text, "Failed "), accepted = starts(text, "Accepted ");
    if (!failed && !accepted)
        return false;
    word(text);
    const auto method = word(text);
    if (word(text) != "for" || method == "none" || !userAndSource(text, event))
        return false;
    event.kind = accepted ? Kind::LoginOk : Kind::LoginFailed;
    event.severity = accepted ? Severity::Info : Severity::Low;
    return true;
}
bool parseSudo(const std::string& text, SecurityEvent& event) {
    const auto colon = text.find(" : ");
    if (colon == std::string::npos)
        return false;
    const auto what = text.substr(colon + 3);
    const bool outsider = starts(what, "user NOT in sudoers");
    if (!outsider && what.find(" incorrect password attempt") > 6)
        return false;
    event.kind = Kind::SudoFailed;
    event.user = text.substr(0, colon);
    event.count = outsider ? 1U : std::clamp(number(what), 1U, 100U);
    event.severity = Severity::Medium;
    return true;
}
bool parseFirewall(const std::string& text, SecurityEvent& event) {
    event.source = ipv4(setting(text, "SRC="));
    const auto target = ipv4(setting(text, "DST="));
    event.port = portOf(setting(text, "DPT="));
    const auto prefix = text.substr(0, text.find("SRC="));
    const bool stopped = has(prefix, "BLOCK") || has(prefix, "DROP") || has(prefix, "REJECT") ||
                         has(prefix, "DENY") || has(prefix, "REFUSED");
    if (event.source.empty() || target.empty() || !event.port || !stopped || has(text, " RST "))
        return false;
    if (number(target) >= 224 || (target.size() > 4 && target.substr(target.size() - 4) == ".255"))
        return false; // ordinary broadcast of the local network
    event.kind = Kind::Blocked;
    event.severity = Severity::Info;
    return true;
}
Severity idsLevel(unsigned priority) {
    return priority == 1 ? Severity::High : priority == 2 ? Severity::Medium : Severity::Low;
}
// Suricata: one JSON object for each event.
bool parseEve(const std::string& text, SecurityEvent& event) {
    const auto root = netops::JsonValue::parse(text, "Suricata");
    const auto* alert = root.field("alert");
    event.feed = "ids";
    if (!alert)
        return OutboundLog::suricata(root, event);
    if (root.string("event_type") != "alert")
        return false;
    const auto* level = alert->field("severity");
    const auto* port = root.field("dest_port");
    event.kind = Kind::Intrusion;
    event.severity = idsLevel(level ? number(level->text) : 3);
    event.source = ipv4(root.string("src_ip"));
    event.port = port ? portOf(port->text) : std::uint16_t{0};
    event.address = ipv4(root.string("dest_ip"));
    event.text = alert->string("signature");
    return true;
}
// Suricata and Snort: "[1:2:3] NAME [**] [Classification: C] [Priority: 2] {TCP} A:1 -> B:2"
bool parseFast(const std::string& text, SecurityEvent& event) {
    const auto priority = text.find("[Priority: ");
    const auto arrow = text.rfind(" -> ");
    const auto brace = text.rfind("} ", arrow);
    const auto open = text.find('[');
    const auto rule = text.find("] ", open);
    if (priority == std::string::npos || arrow == std::string::npos || brace == std::string::npos ||
        open == std::string::npos || rule == std::string::npos || brace < priority)
        return false;
    auto from = text.substr(brace + 2, arrow - brace - 2);
    auto to = text.substr(arrow + 4);
    to = word(to);
    const auto colon = to.find(':');
    event.kind = Kind::Intrusion;
    event.severity = idsLevel(number(text.substr(priority + 11)));
    event.source = ipv4(from.substr(0, from.find(':')));
    event.address = ipv4(to.substr(0, colon));
    event.port = colon == std::string::npos ? std::uint16_t{0} : portOf(to.substr(colon + 1));
    auto start = rule + 2;
    if (text.compare(start, 5, "[**] ") == 0)
        start += 5;
    if (text.compare(start, 1, "[") == 0) // "[**] [1:2:3] NAME": that was only the first mark
        start = std::min(text.find("] ", start), text.size() - 2) + 2;
    const auto end = std::min({text.find(" [**]", start), text.find(" [Class", start), priority});
    event.text = end > start ? text.substr(start, end - start) : std::string("IDS alert");
    return !event.source.empty() || !event.address.empty();
}
// RouterOS: "login failure for user admin from 192.168.1.9 via ssh"
bool parseMikrotik(const std::string& text, SecurityEvent& event) {
    const auto at = text.find("login failure for user ");
    if (at == std::string::npos || !userAndSource(text.substr(at + 23), event))
        return false;
    event.kind = Kind::LoginFailed;
    event.severity = Severity::Low;
    return true;
}
// Other services that use PAM, such as FTP and mail. sshd and sudo say it themselves.
bool parsePam(const std::string& text, SecurityEvent& event) {
    const auto at = text.find("authentication failure; ");
    if (at == std::string::npos || !has(text, "pam_"))
        return false;
    event.source = ipv4(setting(text.substr(at), "rhost="));
    event.user = setting(text.substr(at), "user=");
    event.kind = Kind::LoginFailed;
    event.severity = Severity::Low;
    return !event.source.empty();
}
bool parseAccount(const std::string& text, SecurityEvent& event) {
    if (!starts(text, "new user: name="))
        return false;
    event.user = text.substr(15, text.find(',') - 15);
    event.kind = Kind::AccountNew;
    event.severity = Severity::Medium;
    return true;
}
bool month(const std::string& text) {
    static const std::set<std::string> names{"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    return names.count(text) != 0;
}
void headOff(std::string& rest, std::string& host, std::string& program) {
    if (!rest.empty() && rest[0] == '<') {
        const auto end = rest.find('>');
        if (end != std::string::npos && end <= 4)
            rest.erase(0, end + 1);
    }
    if (starts(rest, "1 ") && rest.size() > 12) { // RFC 5424
        word(rest);
        word(rest);
        host = word(rest);
        program = word(rest);
        word(rest);
        word(rest);
        if (starts(rest, "- ")) {
            word(rest);
        } else if (starts(rest, "[")) { // structured data; quotes may hide a bracket
            bool quoted = false;
            std::size_t i = 0;
            for (; i < rest.size(); ++i) {
                if (rest[i] == '\\')
                    ++i;
                else if (rest[i] == '"')
                    quoted = !quoted;
                else if (rest[i] == ']' && !quoted && (i + 1 == rest.size() || rest[i + 1] != '['))
                    break;
            }
            rest.erase(0, std::min(i + 2, rest.size()));
        }
        if (starts(rest, "\xEF\xBB\xBF"))
            rest.erase(0, 3);
        return;
    }
    if (month(rest.substr(0, 3))) { // RFC 3164: "Jan  2 03:04:05 host program[1]: text"
        word(rest);
        word(rest);
        word(rest);
        host = word(rest);
    } else if (rest.size() > 20 && rest[4] == '-' && rest[10] == 'T') { // newer rsyslog
        word(rest);
        host = word(rest);
    }
    const auto colon = rest.find(": ");
    if (colon != std::string::npos && rest.find(' ') > colon) {
        program = rest.substr(0, colon);
        program.erase(std::min(program.find('['), program.size()));
        rest.erase(0, colon + 2);
    }
}
std::string keyOf(const SecurityEvent& event) {
    return event.address.empty() ? event.host : event.address;
}
std::string place(const SecurityEvent& event) {
    return event.host.empty() || event.host == event.address ? event.address : event.host;
}
// One incident for the source, whatever the device.
bool wide(const std::string& rule) {
    return rule == "spray" || rule == "automated" || rule == "techniques" || rule == "chain";
}
// The habit this alert is about; empty when it can never be normal.
std::string habitOf(const std::string& rule, const SecurityEvent& event) {
    const auto& from = event.source;
    const auto on = keyOf(event);
    if (rule == "chain" || rule == "breach")
        return "";
    if (wide(rule) || rule == "webscan")
        return Baseline::name({rule, from, "", ""});
    if (rule == "ai" || rule == "egress")
        return Baseline::name({rule, "", on, ""});
    if (rule == "intrusion")
        return Baseline::name({rule, from, on, event.text});
    if (rule == "exposed")
        return Baseline::name({rule, "", on, event.text});
    if (rule == "sudo" || rule == "account")
        return Baseline::name({rule, "", on, event.user});
    if (rule == "login")
        return Baseline::name({rule, from, on, event.user});
    return Baseline::name({rule, from, on, ""}); // bruteforce, portscan and the slow ones
}
std::string serviceOf(const SecurityEvent& event) {
    return Baseline::name({"aiservice", "", event.address, event.text});
}
// These rules count something, so more than the accepted amount is reported again.
bool counts(const std::string& rule) {
    return rule != "intrusion" && rule != "exposed" && rule != "sudo" && rule != "account" &&
           rule != "login";
}
// What to do, in Vietnamese and English; null for a rule that says it itself.
const char* const* adviceFor(const std::string& rule) {
    static const std::map<std::string, std::array<const char*, 2>> all{
        {"webscan",
         {"Giới hạn số yêu cầu mỗi IP ở máy chủ web (limit_req, fail2ban), đặt WAF phía trước, và "
          "chặn nguồn này nếu không phải người của bạn đang kiểm tra",
          "Limit requests per address at the web server (limit_req, fail2ban), put a WAF in front, "
          "and block this source unless your own team is testing"}},
        {"exposed",
         {"Tự mở địa chỉ đó để kiểm tra. Nếu thấy nội dung thật: gỡ tệp khỏi thư mục web, đổi mọi "
          "mật khẩu và khóa nằm trong đó, rồi xem nhật ký từ lúc này trở đi",
          "Open that address yourself. If it shows real content: take the file out of the web "
          "folder, change every password and key in it, then read the logs from now on"}},
        {"techniques",
         {"Chặn nguồn này, quét lại máy bị nhắm để vá lỗ hổng trước khi nó được tìm ra, và bật WAF",
          "Block this source, scan the target again to fix its weaknesses first, and use a WAF"}},
        {"automated",
         {"Chặn nguồn này ở tường lửa ngay, vì tốc độ này nhanh hơn người xử lý. Bật giới hạn số "
          "lần thử và MFA. Nếu chính bạn đang quét thì bấm Đã xử lý",
          "Block this source at the firewall now: it is faster than people can react. Limit "
          "attempts and turn on MFA. If you are scanning yourself, press Handled"}},
        {"chain",
         {"Xử lý như một sự cố: cách ly máy bị nhắm khỏi mạng, giữ nhật ký, chặn nguồn, đổi mật "
          "khẩu và khóa. Sau đó bật MFA, bỏ quyền quản trị thừa và chỉ cho ra internet những gì "
          "cần",
          "Treat it as an incident: take the target off the network, keep the logs, block the "
          "source, change passwords and keys. Then use MFA, remove extra rights and limit what "
          "may go out"}},
        {"ai",
         {"Hỏi người dùng máy này. Nếu đúng là phần mềm của bạn, bấm Cho phép. Nếu không, tìm "
          "chương trình đang gọi (sudo ss -tnp) và chặn địa chỉ đó ở tường lửa",
          "Ask the user of this device. If it is your software, press Allow. If not, find the "
          "program that calls (sudo ss -tnp) and block that address at the firewall"}},
        {"login",
         {"Hỏi người dùng này có vừa đăng nhập từ máy đó không. Nếu đúng, bấm Bình thường. Nếu "
          "không, đổi mật khẩu và khóa của họ rồi kiểm tra `last`",
          "Ask this user if they just logged in from there. If so, press Normal. If not, change "
          "their password and keys, then check `last`"}},
        {"egress",
         {"Kiểm tra có phải sao lưu hay tải lên bình thường không. Nếu không, ngắt mạng máy này và "
          "tìm chương trình đang gửi (sudo ss -tnp)",
          "Check if it is a backup or an ordinary upload. If not, disconnect this device and find "
          "the program that sends (sudo ss -tnp)"}}};
    const auto found = all.find(rule);
    return found == all.end() ? nullptr : found->second.data();
}
} // namespace

const char* SecurityEvent::kindName(Kind kind) {
    static constexpr const char* names[] = {"failed",  "login", "blocked", "intrusion", "sudo",
                                            "account", "web",   "ai",      "upload"};
    return names[static_cast<std::size_t>(kind)];
}
bool LogParser::parse(const std::string& line, const std::string& sender, std::uint64_t now,
                      SecurityEvent& event) {
    if (line.size() > kLongestLine)
        return false;
    event = SecurityEvent();
    event.time = now;
    std::string rest = line, program;
    while (!rest.empty() && (rest.back() == '\n' || rest.back() == '\r' || rest.back() == '\0'))
        rest.pop_back();
    headOff(rest, event.host, program);
    if (rest.empty())
        return false;
    bool found = false;
    if (starts(program, "sshd")) { // also sshd-session
        event.feed = "login";
        found = parseSshd(rest, event);
    } else if (program == "sudo") {
        found = parseSudo(rest, event);
    } else if (program == "useradd") {
        found = parseAccount(rest, event);
    } else if (rest[0] == '{' && has(rest, "\"event_type\"")) {
        try {
            found = parseEve(rest, event);
        } catch (const std::exception&) {
            return false; // cut on the way
        }
    } else {
        found = OutboundLog::web(rest, event) || OutboundLog::lookup(rest, event) ||
                ((program == "kernel" || program.empty() || has(rest, "IN=")) &&
                 parseFirewall(rest, event)) ||
                parseFast(rest, event) || parseMikrotik(rest, event) || parsePam(rest, event);
    }
    // Windows logs forwarded as syslog, and contact with a known malware address in any log.
    static const RansomSigns ransomware;
    if (!starts(program, "sshd") && program != "sudo") // these repeat names typed by anybody
        if (const auto sign = ransomware.log(rest)) {
            const auto source = found ? event.source : std::string();
            const auto host = event.host;
            event = SecurityEvent();
            event.time = now;
            event.host = host;
            event.kind = Kind::Intrusion;
            event.severity = Severity::High;
            event.address = ToolAdvisor::localAddress(source) ? source : ipv4(sender);
            event.text = "Ransomware: " + sign->en;
            found = true;
        }
    if (!found)
        return false;
    if (event.kind == Kind::Blocked)
        event.feed = "firewall";
    else if (event.feed.empty())
        event.feed = event.kind == Kind::Intrusion ? "ids" : "login";
    // An IDS names the victim, and a DNS server its client: another device than the sender.
    if (event.kind != Kind::Intrusion && event.kind != Kind::AiCall && event.kind != Kind::Upload)
        event.address = ipv4(sender);
    else if (!event.address.empty() && event.address != sender)
        event.host.clear();
    if (event.host == "-")
        event.host.clear();
    event.host = cut(event.host, kLongestName);
    event.user = cut(event.user, kLongestName);
    event.text = cut(event.text.empty() ? rest : event.text, kLongestText);
    return !keyOf(event).empty();
}

// --- Correlation ---

void Correlator::raise(const std::string& rule, Severity severity, const SecurityEvent& event,
                       std::uint64_t amount, const std::string& detailVi,
                       const std::string& detailEn, bool suspect) {
    const auto count = static_cast<unsigned>(std::min<std::uint64_t>(amount, 0xffffffffU));
    const auto habit = habitOf(rule, event);
    // Nothing excuses a break-in, or a device that takes part in an attack.
    if (!habit.empty() && !suspect) {
        const auto* fine = baseline_.accepted(habit);
        if (fine && (!counts(rule) || amount <= Baseline::grown(fine->peak)) &&
            (rule != "ai" || baseline_.accepted(serviceOf(event)) ||
             baseline_.learned(serviceOf(event))))
            return;
        for (auto& item : exceptions_)
            if ((item.rule.empty() || item.rule == rule) &&
                (item.source.empty() || item.source == event.source) &&
                (item.address.empty() || item.address == event.address) &&
                (!item.until || event.time < item.until)) {
                ++item.hits;
                return;
            }
        // Seen again and again while learning: shown to the user, who decides.
        // What only counts traffic or logins is learned by itself.
        static const std::set<std::string> byItself{"ai", "egress", "login", "slowguess",
                                                    "slowscan"};
        if (!byItself.count(rule) &&
            (event.source.empty() || ToolAdvisor::localAddress(event.source)))
            baseline_.observe("repeat:" + habit, amount, event.time);
    }
    const auto where = wide(rule) ? std::string() : keyOf(event);
    Incident *found = nullptr, *handled = nullptr;
    for (auto& item : incidents_) {
        if (item.rule != rule || item.source != event.source ||
            (!wide(rule) && (item.address.empty() ? item.host : item.address) != where) ||
            ((rule == "intrusion" || rule == "account") && item.textEn != detailEn))
            continue;
        // A break-in waits for somebody, and the next one of the same kind joins it.
        const bool waits = item.severity == Severity::Critical && severity == item.severity;
        if (!item.closed && (event.time < item.last + 3600 || waits))
            found = &item;
        // Handled a moment ago and no worse now: the user knows about it.
        if (item.closed && event.time < item.quiet && severity <= item.severity &&
            severity != Severity::Critical &&
            (rule == "intrusion" || rule == "account" ||
             count <= (rule == "chain" ? item.count : Baseline::grown(item.count))))
            handled = &item;
    }
    if (!found && handled) {
        ++handled->repeats;
        if (rule != "chain" && handled->confidence >= kSure)
            follow(rule, event);
        return;
    }
    const bool isNew = !found;
    if (!found) {
        Incident fresh;
        fresh.rule = rule;
        fresh.severity = severity;
        fresh.confidence = 0;
        fresh.first = event.time;
        fresh.source = event.source;
        if (rule != "spray") {
            fresh.address = event.address;
            fresh.host = event.host;
        }
        fresh.id = std::to_string(event.time) + "-" + std::to_string(++serial_);
        incidents_.push_back(fresh);
        if (incidents_.size() > kIncidents)
            incidents_.pop_front();
        found = &incidents_.back();
    }
    found->last = event.time;
    found->severity = std::max(found->severity, severity);
    found->user = event.user;
    found->count = rule == "intrusion" ? found->count + count : std::max(found->count, count);
    found->textVi = detailVi;
    found->textEn = detailEn;
    if (!event.text.empty() &&
        std::none_of(found->lines.begin(), found->lines.end(),
                     [&](const LogLine& line) { return line.text == event.text; })) {
        if (found->lines.size() >= kLines)
            found->lines.erase(found->lines.begin() + 1); // the first one stays
        found->lines.push_back({event.time, event.text});
    }
    judge(*found, event, amount, suspect);
    const auto remember = [&](const std::string& key) {
        if (!key.empty() && found->keys.size() < 4000 &&
            ("\n" + found->keys).find("\n" + key + "\n") == std::string::npos)
            found->keys += key + "\n";
    };
    remember(habit);
    if (rule == "ai")
        remember(serviceOf(event));
    const bool sure = found->confidence >= kSure;
    if (isNew && sure && severity >= Severity::High && rule != "ai" && rule != "egress") {
        baseline_.distrust(event.source, event.time);
        if (rule == "breach" || rule == "exposed" || rule == "intrusion" || rule == "chain")
            baseline_.distrust(event.address, event.time);
    }
    const auto& from = event.source;
    if (rule == "breach") {
        found->adviceVi = "Coi như máy đã bị vào: kiểm tra `last` và `w`, đổi mật khẩu " +
                          event.user + ", xem ~/.ssh/authorized_keys, rồi chặn " + from;
        found->adviceEn = "Treat it as broken into: check `last` and `w`, change the password of " +
                          event.user + ", look at ~/.ssh/authorized_keys, then block " + from;
    } else if (rule == "bruteforce" || rule == "spray" || rule == "slowguess") {
        found->adviceVi =
            "Chặn " + from + ", tắt đăng nhập SSH bằng mật khẩu và dùng khóa, cài fail2ban";
        found->adviceEn = "Block " + from + ", turn SSH passwords off and use keys, add fail2ban";
    } else if (rule == "portscan" || rule == "slowscan") {
        found->adviceVi = "Xem " + from + " là máy của ai; nếu lạ thì chặn và đóng cổng không dùng";
        found->adviceEn =
            "Find out whose " + from + " is; if unknown, block it and close unused ports";
    } else if (rule == "intrusion") {
        found->adviceVi =
            "Mở Trợ lý bảo mật cho máy này, giữ lưu lượng làm bằng chứng trước khi sửa";
        found->adviceEn =
            "Open the security assistant for this device and keep traffic as evidence";
    } else if (const auto* known = adviceFor(rule)) {
        found->adviceVi = known[0];
        found->adviceEn = known[1];
    } else {
        found->adviceVi = "Hỏi người dùng máy này; nếu không ai làm việc đó, đổi mật khẩu ngay";
        found->adviceEn = "Ask the user of this device; if nobody did it, change passwords now";
    }
    if (rule != "chain" && sure)
        follow(rule, event);
}
bool Correlator::familiar(const SecurityEvent& event) const {
    const auto key = habitOf("login", event);
    return !event.source.empty() && !event.user.empty() &&
           (baseline_.accepted(key) || baseline_.regular(key));
}
void Correlator::judge(Incident& incident, const SecurityEvent& event, std::uint64_t count,
                       bool suspect) const {
    static const std::map<std::string, int> starts{
        {"breach", 80},   {"chain", 60},   {"automated", 70},  {"techniques", 65},
        {"spray", 65},    {"exposed", 60}, {"bruteforce", 60}, {"portscan", 60},
        {"webscan", 55},  {"sudo", 50},    {"account", 50},    {"slowguess", 50},
        {"slowscan", 50}, {"login", 45},   {"egress", 45},     {"ai", 30}};
    const auto& rule = incident.rule;
    const auto found = starts.find(rule);
    int sure = found != starts.end()                ? found->second
               : event.severity >= Severity::High   ? 65
               : event.severity == Severity::Medium ? 45
                                                    : 25;
    std::string vi, en;
    const auto because = [&](int points, const std::string& textVi, const std::string& textEn) {
        sure += points;
        vi += (vi.empty() ? "" : "; ") + textVi;
        en += (en.empty() ? "" : "; ") + textEn;
    };
    if (suspect)
        because(35, "máy này đang dính tới một cuộc tấn công",
                "this device takes part in an attack");
    if (rule == "chain")
        because(static_cast<int>(std::min<std::uint64_t>(count, 7)) * 5, "nhiều bước nối tiếp nhau",
                "several steps follow each other");
    const auto most = counts(rule) && rule != "chain" && rule != "breach"
                          ? limit(rule, event.source, keyOf(event))
                          : 0;
    if (most && count >= 10 * most)
        because(25, "gấp hơn 10 lần ngưỡng", "over 10 times the limit");
    else if (most && count >= 3 * most)
        because(15, "gấp hơn 3 lần ngưỡng", "over 3 times the limit");
    else if (rule == "ai" && most && count >= most)
        because(15, "nhiều hơn mức thường", "more than usual");
    // Another kind of sign from the same source makes each of them more likely.
    if (!event.source.empty() && rule != "chain" &&
        std::any_of(incidents_.begin(), incidents_.end(), [&](const Incident& other) {
            return !other.closed && other.source == event.source && other.rule != rule &&
                   other.rule != "chain" && other.rule != "login" && other.confidence >= kSure &&
                   other.last + 3600 >= event.time;
        }))
        because(15, "nguồn này còn có dấu hiệu khác", "this source shows other signs too");
    if ((rule == "bruteforce" || rule == "breach" || rule == "slowguess") && familiar(event))
        because(rule == "breach" ? -40 : -25,
                "người này vẫn hay đăng nhập từ máy đó, có thể chỉ gõ nhầm",
                "this person often logs in from there and may have mistyped");
    const auto habit = habitOf(rule, event);
    if (!baseline_.ready()) {
        because(0, "chưa học nền, chỉ so với ngưỡng chung",
                "no baseline yet, compared with the general limit only");
    } else if (!habit.empty()) {
        const auto* seen = baseline_.learned("repeat:" + habit);
        const bool local = event.source.empty() || ToolAdvisor::localAddress(event.source);
        if (seen && seen->days >= Baseline::kRegular && !suspect)
            because(-20, "đã lặp lại " + std::to_string(seen->days) + " ngày khi học nền",
                    "came back on " + std::to_string(seen->days) + " days while learning");
        else if (rule == "ai" && baseline_.learned(habit))
            because(baseline_.learned(serviceOf(event)) ? 0 : 10,
                    baseline_.learned(serviceOf(event)) ? "máy này vẫn hay dùng dịch vụ này"
                                                        : "dịch vụ này là mới với máy này",
                    baseline_.learned(serviceOf(event)) ? "this device often uses this service"
                                                        : "this service is new for this device");
        else if (rule == "egress" && baseline_.learned(habit))
            because(10, "vượt mức thường ngày của máy này", "above the usual of this device");
        else if (!seen && local)
            because(10, "chưa từng thấy khi học nền", "never seen while learning");
        if ((rule == "ai" || rule == "egress") && !baseline_.usualHour(habit, event.time))
            because(10, "ngoài giờ thường ngày", "at an unusual hour");
    }
    sure = std::clamp(sure, 5, 99);
    if (sure < incident.confidence)
        return; // the strongest moment counts
    incident.confidence = sure;
    incident.whyVi = vi;
    incident.whyEn = en;
}
void Correlator::forget(std::uint64_t now) {
    for (auto it = windows_.begin(); it != windows_.end();)
        it = it->second.last + 3600 < now ? windows_.erase(it) : std::next(it);
    for (auto it = targets_.begin(); it != targets_.end();) {
        auto& seen = it->second;
        for (auto at = seen.begin(); at != seen.end();)
            at = at->second + 600 < now ? seen.erase(at) : std::next(at);
        it = seen.empty() ? targets_.erase(it) : std::next(it);
    }
    for (auto it = actions_.begin(); it != actions_.end();)
        it = it->second.empty() || it->second.back().time + 600 < now ? actions_.erase(it)
                                                                      : std::next(it);
    for (auto it = chains_.begin(); it != chains_.end();)
        it = std::all_of(it->second.steps.begin(), it->second.steps.end(),
                         [&](const auto& step) { return step.second + 600 < now; })
                 ? chains_.erase(it)
                 : std::next(it);
    for (auto it = taken_.begin(); it != taken_.end();)
        it = it->second.second + 3600 < now ? taken_.erase(it) : std::next(it);
    // Still too many: a flood with forged addresses. Start again rather than grow.
    if (windows_.size() > 5000)
        windows_.clear();
    if (targets_.size() > 5000)
        targets_.clear();
    if (actions_.size() > 5000)
        actions_.clear();
    if (chains_.size() > 5000)
        chains_.clear();
    if (amounts_.size() > 5000)
        amounts_.clear();
    if (taken_.size() > 5000)
        taken_.clear();
}
void Correlator::add(const SecurityEvent& event) {
    const auto now = event.time;
    if (windows_.size() > 1000 || targets_.size() > 1000 || actions_.size() > 1000 ||
        chains_.size() > 1000 || amounts_.size() > 1000 || taken_.size() > 1000)
        forget(now);
    if (event.kind == Kind::AiCall || event.kind == Kind::Upload) {
        outbound(event);
        return;
    }
    if (!event.source.empty())
        behaviour(event);
    if (event.kind == Kind::Web)
        return;
    const auto device = place(event);
    const auto fromVi = event.source.empty() ? std::string() : " từ " + event.source;
    const auto fromEn = event.source.empty() ? std::string() : " from " + event.source;
    if (event.kind == Kind::Intrusion) {
        raise("intrusion", event.severity, event, event.count, event.text, event.text);
        return;
    }
    if (event.kind == Kind::AccountNew) {
        raise("account", Severity::Medium, event, 1, "Tài khoản mới trên máy: " + event.user,
              "New account on this device: " + event.user);
        return;
    }
    const auto key =
        event.source + "|" + keyOf(event) + (event.kind == Kind::SudoFailed ? "|sudo" : "");
    auto& window = windows_[key];
    window.last = now;
    const auto total = [&](std::uint64_t seconds) {
        unsigned sum = 0;
        for (const auto& item : window.failures)
            if (item.first + seconds >= now)
                sum += item.second;
        return sum;
    };
    if (event.kind == Kind::LoginFailed || event.kind == Kind::SudoFailed) {
        if (total(600) == 0)
            window.users.clear();
        if (window.users.size() < 5)
            window.users.insert(event.user);
        window.failures.emplace_back(now, event.count);
        while (window.failures.size() > 400 || window.failures.front().first + 3600 < now)
            window.failures.pop_front();
    }
    // Too slow for the other limits. Only what is usual here can tell it from noise.
    const auto slow = [&](const std::string& rule, std::uint64_t count, const std::string& vi,
                          const std::string& en) {
        if (event.source.empty())
            return;
        if (!attacked(event.source, now))
            baseline_.observe(habitOf(rule, event), count, now);
        // The end of a fast attack is not another one.
        const std::string fast = rule == "slowguess" ? "bruteforce" : "portscan";
        if (std::any_of(incidents_.begin(), incidents_.end(), [&](const Incident& item) {
                return item.rule == fast && item.source == event.source && item.last + 3600 >= now;
            }))
            return;
        if (baseline_.covers(rule == "slowguess" ? "login" : "firewall") &&
            count >= limit(rule, event.source, keyOf(event)))
            raise(rule, Severity::Medium, event, count, vi, en);
    };
    const auto failures = total(300);
    const auto times = std::to_string(failures);
    if (event.kind == Kind::SudoFailed) {
        if (failures >= 3 || has(event.text, "NOT in sudoers"))
            raise("sudo", Severity::Medium, event, failures,
                  event.user + " thử quyền quản trị không thành công " + times + " lần",
                  event.user + " failed to get administrator rights " + times + " times");
    } else if (event.kind == Kind::LoginFailed && !event.source.empty()) {
        if (failures >= limit("bruteforce", event.source, keyOf(event)))
            raise("bruteforce", Severity::High, event, failures,
                  "Dò mật khẩu" + fromVi + ": " + times + " lần sai trong 5 phút",
                  "Password guessing" + fromEn + ": " + times + " failures in 5 minutes");
        else
            slow("slowguess", total(3600),
                 "Dò mật khẩu chậm" + fromVi + ": " + std::to_string(total(3600)) +
                     " lần sai trong 1 giờ",
                 "Slow password guessing" + fromEn + ": " + std::to_string(total(3600)) +
                     " failures in 1 hour");
        auto& seen = targets_[event.source];
        seen[keyOf(event)] = now;
        const auto count = static_cast<std::size_t>(std::count_if(
            seen.begin(), seen.end(), [&](const auto& item) { return item.second + 600 >= now; }));
        if (count >= limit("spray", event.source, ""))
            raise("spray", Severity::High, event, count,
                  event.source + " thử đăng nhập vào " + std::to_string(count) +
                      " máy trong 10 phút",
                  event.source + " tried to log in to " + std::to_string(count) +
                      " devices in 10 minutes");
        if (seen.size() > 1000)
            seen.clear();
    } else if (event.kind == Kind::LoginOk) {
        // A job that is known to fail that often may also get in.
        const auto* fine = baseline_.accepted(habitOf("bruteforce", event));
        const auto wrong = total(600);
        if (wrong <
            std::max<std::uint64_t>(kFailures, fine ? 2 * Baseline::grown(fine->peak) : 0)) {
            login(event);
            return;
        }
        // The usual person at the usual computer who got it right at last.
        if (familiar(event) && wrong < 3 * kFailures && window.users.size() == 1 &&
            window.users.count(event.user) && !attacked(event.source, now)) {
            raise("breach", Severity::Medium, event, wrong,
                  event.user + " đăng nhập được" + fromVi + " sau " + std::to_string(wrong) +
                      " lần sai, có thể chỉ gõ nhầm",
                  event.user + " logged in" + fromEn + " after " + std::to_string(wrong) +
                      " wrong passwords, maybe mistyped");
            return;
        }
        raise("breach", Severity::Critical, event, wrong,
              "Đăng nhập được vào " + event.user + fromVi + " ngay sau nhiều lần sai mật khẩu",
              "Logged in as " + event.user + fromEn + " right after many wrong passwords");
    } else if (event.kind == Kind::Blocked) {
        window.ports.emplace_back(now, event.port);
        while (window.ports.size() > 500 || window.ports.front().first + 60 < now)
            window.ports.pop_front();
        std::set<std::uint16_t> distinct;
        for (const auto& item : window.ports)
            distinct.insert(item.second);
        auto& hour = window.hourPorts;
        for (auto it = hour.begin(); it != hour.end();)
            it = it->second + 3600 < now ? hour.erase(it) : std::next(it);
        if (hour.size() < 500)
            hour[event.port] = now;
        if (distinct.size() < limit("portscan", event.source, keyOf(event)))
            slow("slowscan", hour.size(),
                 "Dò cổng chậm" + fromVi + " vào " + device + ": " + std::to_string(hour.size()) +
                     " cổng trong 1 giờ",
                 "Slow port scan" + fromEn + " on " + device + ": " + std::to_string(hour.size()) +
                     " ports in 1 hour");
        else
            raise("portscan", Severity::Medium, event, distinct.size(),
                  "Dò cổng" + fromVi + " vào " + device + ": " + std::to_string(distinct.size()) +
                      " cổng trong 1 phút",
                  "Port scan" + fromEn + " on " + device + ": " + std::to_string(distinct.size()) +
                      " ports in 1 minute");
    }
}

// --- Automated attacks: fast, by several ways, one step after another ---

std::uint64_t Correlator::Amount::within(std::uint64_t now, std::uint64_t seconds) const {
    std::uint64_t sum = 0;
    for (const auto& item : items)
        if (item.first + seconds >= now)
            sum += item.second;
    return sum;
}
bool Correlator::attacked(const std::string& address, std::uint64_t now) const {
    return std::any_of(incidents_.begin(), incidents_.end(), [&](const Incident& item) {
        // A scan or wrong passwords alone say little about the device they are aimed at.
        const bool hit = item.rule == "breach" || item.rule == "exposed" ||
                         item.rule == "techniques" ||
                         (item.rule == "intrusion" && item.severity >= Severity::High);
        return !item.closed && item.confidence >= kSure && item.rule != "login" &&
               item.last + 3600 >= now &&
               (item.source == address || (hit && item.address == address));
    });
}
void Correlator::outbound(const SecurityEvent& event) {
    const bool ai = event.kind == Kind::AiCall;
    const std::string rule = ai ? "ai" : "egress";
    const std::uint64_t seconds = ai ? 600 : 3600;
    auto& amount = amounts_[rule + "|" + event.address];
    amount.items.emplace_back(event.time, ai ? event.count : event.megabytes);
    while (amount.items.size() > 500 || amount.items.front().first + seconds < event.time)
        amount.items.pop_front();
    const auto sum = amount.within(event.time, seconds);
    const auto much = std::to_string(sum);
    const bool suspect = attacked(event.address, event.time),
               many = sum >= limit(rule, "", event.address);
    if (!suspect) {
        baseline_.observe(habitOf(rule, event), sum, event.time);
        if (ai)
            baseline_.observe(serviceOf(event), 1, event.time);
        // A device that always used this service, no more than usual, is doing its work.
        const bool usual =
            ai && (baseline_.learned(serviceOf(event)) || baseline_.accepted(serviceOf(event)));
        if (allowed_.count(rule + "|" + event.address) || (!many && (!ai || usual)))
            return;
    }
    const auto severity = suspect ? Severity::High : many ? Severity::Medium : Severity::Low;
    if (ai)
        raise(rule, severity, event, sum,
              place(event) + " gọi API của dịch vụ AI " + event.text + ", " + much +
                  " lần trong 10 phút" +
                  (suspect ? ", và máy này cũng đang dính tới một cuộc tấn công" : ""),
              place(event) + " calls the API of the AI service " + event.text + ", " + much +
                  " times in 10 minutes" +
                  (suspect ? ", and this device is also part of an attack" : ""),
              suspect);
    else
        raise(rule, severity, event, sum,
              place(event) + " gửi " + much + " MB ra internet trong 1 giờ" +
                  (suspect ? ", và máy này cũng đang dính tới một cuộc tấn công" : ""),
              place(event) + " sent " + much + " MB to the internet in 1 hour" +
                  (suspect ? ", and this device is also part of an attack" : ""),
              suspect);
}
void Correlator::behaviour(const SecurityEvent& event) {
    const auto now = event.time;
    auto& done = actions_[event.source];
    Action action;
    action.time = now;
    action.kind = event.kind;
    action.harmless = event.kind == Kind::LoginOk;
    action.device = keyOf(event);
    action.count = event.count;
    if (event.kind == Kind::Web)
        action.technique = event.technique == "refused" ? "" : event.technique;
    else if (event.kind == Kind::Intrusion && event.severity >= Severity::Medium &&
             !has(event.text, " INFO ") && !has(event.text, " POLICY ")) // notes, no attacks
        action.technique = event.text;
    else if (event.kind == Kind::LoginFailed)
        action.technique = "password";
    done.push_back(action);
    while (done.size() > 400 || done.front().time + 300 < now)
        done.pop_front();
    std::set<Kind> kinds;
    std::set<std::string> devices, techniques;
    unsigned total = 0, web = 0, logins = 0, wrong = 0;
    auto first = now;
    for (const auto& item : done) {
        // One mistyped password is no kind of attack.
        wrong += item.technique == "password" ? item.count : 0;
        if (!item.technique.empty() && (item.technique != "password" || wrong >= 3) &&
            techniques.insert(item.technique).second)
            first = std::min(first, item.time);
        if (item.time + 60 < now)
            continue;
        if (item.harmless) {
            logins += item.count;
            continue;
        }
        kinds.insert(item.kind);
        devices.insert(item.device);
        total += item.count;
        web += item.kind == Kind::Web ? item.count : 0;
    }
    // Ansible and backups log in to many devices at once. That counts only next to failures.
    total += std::min(logins, total);
    const auto& from = event.source;
    if (event.kind == Kind::Web && event.severity == Severity::High)
        raise("exposed", Severity::High, event, 1,
              "Máy chủ web có thể đã để lộ tệp nhạy cảm cho " + from + ": " + event.text,
              "The web server may have given a private file to " + from + ": " + event.text);
    if (event.kind == Kind::Web &&
        (web >= limit("webscan", event.source, "") || event.technique == "scanner"))
        raise("webscan", Severity::Medium, event, web,
              "Dò trang web từ " + from + ": " + std::to_string(web) +
                  " yêu cầu đáng ngờ trong 1 phút",
              "Web scan from " + from + ": " + std::to_string(web) +
                  " suspicious requests in 1 minute");
    if (techniques.size() >= limit("techniques", event.source, ""))
        raise("techniques", Severity::High, event, techniques.size(),
              from + " thử " + std::to_string(techniques.size()) +
                  " kiểu tấn công khác nhau trong " + std::to_string(now - first + 1) + " giây",
              from + " tried " + std::to_string(techniques.size()) + " different attacks in " +
                  std::to_string(now - first + 1) + " seconds");
    if (total >= limit("automated", event.source, "") &&
        (kinds.size() >= 2 || devices.size() >= kHosts))
        raise("automated", Severity::High, event, total,
              "Tấn công tự động từ " + from + ": " + std::to_string(total) +
                  " thao tác trong 1 phút vào " + std::to_string(devices.size()) + " máy",
              "Automated attack from " + from + ": " + std::to_string(total) +
                  " actions in 1 minute on " + std::to_string(devices.size()) + " devices");
}
// Joins what happened into one attack. A device that was broken into belongs to its attacker:
// what it does next continues the same attack.
void Correlator::follow(const std::string& rule, const SecurityEvent& event) {
    static const std::map<std::string, std::string> stepOf{{"portscan", "scan"},
                                                           {"webscan", "scan"},
                                                           {"exposed", "exploit"},
                                                           {"techniques", "exploit"},
                                                           {"intrusion", "exploit"},
                                                           {"bruteforce", "guess"},
                                                           {"slowguess", "guess"},
                                                           {"slowscan", "scan"},
                                                           {"spray", "guess"},
                                                           {"breach", "enter"},
                                                           {"sudo", "rights"},
                                                           {"account", "rights"},
                                                           {"ai", "ai"},
                                                           {"egress", "upload"}};
    static const std::vector<std::pair<std::string, std::pair<const char*, const char*>>> names{
        {"scan", {"dò quét", "scanning"}},
        {"guess", {"dò mật khẩu", "password guessing"}},
        {"exploit", {"khai thác lỗ hổng", "exploiting"}},
        {"enter", {"đăng nhập được", "logging in"}},
        {"rights", {"lấy quyền hoặc tạo tài khoản", "taking rights or adding accounts"}},
        {"spread", {"tấn công tiếp từ máy nạn nhân", "attacking on from the victim"}},
        {"ai", {"gọi dịch vụ AI", "calling an AI service"}},
        {"upload", {"đưa dữ liệu ra ngoài", "sending data out"}}};
    const auto now = event.time;
    const auto step = stepOf.find(rule);
    if (step == stepOf.end())
        return;
    auto name = step->second;
    if (rule == "intrusion" && has(event.text, "SCAN"))
        name = "scan";
    const auto owner = [&](const std::string& address) {
        const auto found = taken_.find(address);
        return found != taken_.end() && found->second.second + 3600 >= now ? found->second.first
                                                                           : std::string();
    };
    const auto& doer = event.source.empty() ? event.address : event.source;
    if (doer.empty())
        return;
    const auto behind = owner(doer);
    const auto attacker = behind.empty() ? doer : behind;
    auto& steps = chains_[attacker].steps;
    steps[name] = now;
    chains_[attacker].lines[name] = {now, event.text};
    if (!behind.empty() && !event.source.empty())
        steps["spread"] = now;
    if ((name == "enter" ||
         (name == "exploit" && (rule != "intrusion" || event.severity >= Severity::High))) &&
        !event.address.empty() && event.address != attacker)
        taken_[event.address] = {attacker, now};
    std::string vi, en;
    std::size_t count = 0;
    auto first = now;
    bool inside = false;
    for (const auto& item : names) {
        const auto seen = steps.find(item.first);
        if (seen == steps.end() || seen->second + 600 < now)
            continue;
        ++count;
        first = std::min(first, seen->second);
        inside = inside || item.first == "enter" || item.first == "spread";
        vi += (vi.empty() ? "" : ", ") + std::string(item.second.first);
        en += (en.empty() ? "" : ", ") + std::string(item.second.second);
    }
    if (count < kSteps)
        return;
    auto whole = event;
    whole.source = attacker;
    const auto minutes = std::to_string((now - first) / 60 + 1);
    raise("chain", inside ? Severity::Critical : Severity::High, whole,
          static_cast<unsigned>(count),
          "Chuỗi tấn công từ " + attacker + ", " + std::to_string(count) + " bước trong " +
              minutes + " phút: " + vi,
          "Attack chain from " + attacker + ", " + std::to_string(count) + " steps in " + minutes +
              " minutes: " + en);
    // A chain rests on one line of each step, in the order they happened.
    for (auto& item : incidents_) {
        if (item.rule != "chain" || item.source != attacker || item.closed || item.last != now)
            continue;
        item.lines.clear();
        for (const auto& line : chains_[attacker].lines)
            if (!line.second.text.empty() && line.second.time + 600 >= now)
                item.lines.push_back(line.second);
        std::stable_sort(item.lines.begin(), item.lines.end(),
                         [](const auto& a, const auto& b) { return a.time < b.time; });
    }
}
void Correlator::allow(const std::string& key, bool on) {
    if (!on) {
        allowed_.erase(key);
        return;
    }
    if (allowed_.size() < 1000)
        allowed_.insert(key);
    for (auto& item : incidents_)
        if (item.rule + "|" + item.address == key)
            item.closed = true;
}
void Correlator::restore(const Incident& incident) {
    incidents_.push_back(incident);
}
bool Correlator::close(const std::string& id, std::uint64_t now) {
    for (auto& item : incidents_)
        if (item.id == id) {
            item.closed = true;
            item.quiet = now + std::uint64_t{quietHours_} * 3600;
            if (item.rule == "chain")
                chains_.erase(item.source);
            return true;
        }
    return false;
}

// --- What the user and the baseline say ---

void Correlator::login(const SecurityEvent& event) {
    if (event.source.empty() || event.user.empty())
        return;
    const auto key = habitOf("login", event);
    const auto any = Baseline::name({"logins", "", keyOf(event), ""});
    if (!attacked(event.source, event.time)) {
        baseline_.observe(key, 1, event.time);
        baseline_.observe(any, 1, event.time);
    }
    // Only for a device whose logins were seen while learning.
    if (!baseline_.learned(any) || baseline_.learned(key))
        return;
    raise("login", ToolAdvisor::localAddress(event.source) ? Severity::Low : Severity::Medium,
          event, 1,
          event.user + " đăng nhập vào " + place(event) + " từ " + event.source +
              ", nơi chưa từng thấy khi học nền",
          event.user + " logged in to " + place(event) + " from " + event.source +
              ", a place never seen while learning");
}
const std::vector<RuleLimit>& Correlator::limits() {
    static const std::vector<RuleLimit> all{
        {"bruteforce", kFailures, 3, 1000}, {"slowguess", kSlowFailures, 5, 5000},
        {"spray", kHosts, 2, 500},          {"portscan", kPorts, 3, 500},
        {"slowscan", kSlowPorts, 5, 500},   {"webscan", kWebRequests, 5, 10000},
        {"techniques", kTechniques, 2, 50}, {"automated", kActions, 10, 10000},
        {"ai", kAiCalls, 1, 1000000},       {"egress", kUpload, 1, 10000000}};
    return all;
}
std::uint64_t Correlator::limit(const std::string& rule, const std::string& source,
                                const std::string& address) const {
    if (const auto own = ownLimits_.find(rule); own != ownLimits_.end())
        return own->second;
    std::uint64_t usual = 1;
    for (const auto& item : limits())
        if (rule == item.rule)
            usual = item.usual;
    if (!baseline_.ready())
        return usual;
    const bool outbound = rule == "ai" || rule == "egress";
    const auto* habit =
        baseline_.learned(Baseline::name({rule, outbound ? std::string() : source, address, ""}));
    if (rule == "egress" && habit)
        return std::max(kQuietUpload, Baseline::grown(habit->peak));
    // A scan that happened once while learning is no habit.
    const bool once = !outbound && habit && habit->days < Baseline::kRegular;
    return habit && !once ? std::max(usual, Baseline::grown(habit->peak)) : usual;
}
void Correlator::setLimit(const std::string& rule, unsigned value) {
    for (const auto& item : limits())
        if (rule == item.rule) {
            if (!value) {
                ownLimits_.erase(rule);
                return;
            }
            if (value < item.least || value > item.most)
                throw std::invalid_argument("Enter a number from " + std::to_string(item.least) +
                                            " to " + std::to_string(item.most));
            ownLimits_[rule] = value;
            return;
        }
    throw std::invalid_argument("Unknown rule");
}
void Correlator::setQuietHours(unsigned hours) {
    if (hours > 168)
        throw std::invalid_argument("Enter 0 to 168 hours");
    quietHours_ = hours;
}
void Correlator::except(const Exception& exception) {
    static const std::set<std::string> rules{"bruteforce", "slowguess", "spray",      "portscan",
                                             "slowscan",   "webscan",   "intrusion",  "sudo",
                                             "account",    "exposed",   "techniques", "automated",
                                             "ai",         "egress",    "login"};
    if (!exception.rule.empty() && !rules.count(exception.rule))
        throw std::invalid_argument("A break-in and an attack chain are always reported");
    if (exception.source.empty() && exception.address.empty())
        throw std::invalid_argument("Enter a source or a device");
    for (const auto& address : {exception.source, exception.address})
        if (!address.empty() && !NetworkDevice::isValidIPv4(address))
            throw std::invalid_argument("Enter an IPv4 address");
    removeException(exception.rule, exception.source, exception.address);
    if (exceptions_.size() >= kExceptions)
        throw std::invalid_argument("Too many entries; remove some first");
    exceptions_.push_back(exception);
    exceptions_.back().note = cut(exception.note, 120);
    for (auto& item : incidents_)
        if (rules.count(item.rule) && (exception.rule.empty() || exception.rule == item.rule) &&
            (exception.source.empty() || exception.source == item.source) &&
            (exception.address.empty() || exception.address == item.address))
            item.closed = true;
}
bool Correlator::removeException(const std::string& rule, const std::string& source,
                                 const std::string& address) {
    const auto before = exceptions_.size();
    exceptions_.erase(std::remove_if(exceptions_.begin(), exceptions_.end(),
                                     [&](const Exception& item) {
                                         return item.rule == rule && item.source == source &&
                                                item.address == address;
                                     }),
                      exceptions_.end());
    return exceptions_.size() != before;
}
bool Correlator::normal(const std::string& id, std::uint64_t now) {
    for (auto& item : incidents_)
        if (item.id == id) {
            if (item.keys.empty())
                throw std::invalid_argument("A break-in and an attack chain are never normal");
            for (std::size_t from = 0; from < item.keys.size();) {
                const auto end = item.keys.find('\n', from);
                baseline_.accept(item.keys.substr(from, end - from), item.count, now);
                from = end == std::string::npos ? end : end + 1;
            }
            item.closed = true;
            return true;
        }
    return false;
}
bool Correlator::acceptRepeated(const std::string& name, std::uint64_t now) {
    const auto known = baseline_.repeated();
    if (std::find(known.begin(), known.end(), name) == known.end())
        return false;
    baseline_.accept(name, baseline_.repeatedPeak(name), now);
    for (auto& item : incidents_)
        if (("\n" + item.keys).find("\n" + name + "\n") != std::string::npos)
            item.closed = true;
    return true;
}
std::map<std::string, std::string> Correlator::groups(const std::vector<Incident>& incidents) {
    std::map<std::string, std::string> out;
    std::map<std::string, std::vector<const Incident*>> bySource;
    for (const auto& item : incidents)
        if (!item.source.empty())
            bySource[item.source].push_back(&item);
    for (auto& of : bySource) {
        auto& all = of.second;
        const auto weight = [](const Incident* item) {
            return std::make_tuple(item->rule == "chain", item->severity, item->confidence);
        };
        std::stable_sort(all.begin(), all.end(),
                         [&](const auto* a, const auto* b) { return weight(a) > weight(b); });
        // The heaviest one leads those of about the same time.
        for (std::size_t i = 0; i < all.size(); ++i)
            for (std::size_t j = i + 1; !out.count(all[i]->id) && j < all.size(); ++j)
                if (!out.count(all[j]->id) && all[j]->first <= all[i]->last + 3600 &&
                    all[i]->first <= all[j]->last + 3600)
                    out[all[j]->id] = all[i]->id;
    }
    return out;
}
} // namespace eyehorus
