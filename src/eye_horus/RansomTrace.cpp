#include "eye_horus/RansomTrace.h"
#include "JsonReader.h"
#include "NetworkOperations.h"
#include "OperationsRuntime.h"
#include "PortScanner.h"
#include "TcpPortMonitor.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/PrivateFile.h"
#include "eye_horus/Sha256.h"
#include "eye_horus/SiemCenter.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>

namespace eyehorus {
namespace {
namespace fs = std::filesystem;
constexpr const char* kVerdicts[] = {"unchecked", "notseen", "suspect", "hit"};
constexpr unsigned kMany = 10; // files with the same unknown extension
constexpr std::size_t kTogether = 12;

std::uint64_t clockNow() {
    return static_cast<std::uint64_t>(std::time(nullptr));
}
std::string when(std::uint64_t seconds) {
    const auto time = static_cast<std::time_t>(seconds);
    std::tm parts{};
#if defined(_WIN32)
    localtime_s(&parts, &time);
#else
    localtime_r(&time, &parts);
#endif
    char text[32];
    std::strftime(text, sizeof text, "%H:%M %d/%m/%Y", &parts);
    return text;
}
std::uint64_t whole(const netops::JsonValue& item, const char* name) {
    const auto* value = item.field(name);
    if (!value || value->text.empty() || value->text.size() > 19 ||
        value->text.find_first_not_of("0123456789") != std::string::npos)
        return 0;
    return std::stoull(value->text);
}
std::string upTo(const std::string& text, std::size_t most) {
    return text.size() <= most ? text : text.substr(0, most);
}
std::mutex& storeMutex() {
    static std::mutex one;
    return one;
}
bool same(const std::string& a, const char* b) {
    const std::string other = b;
    return a.size() == other.size() &&
           std::equal(a.begin(), a.end(), other.begin(), [](char x, char y) {
               const auto low = [](char c) {
                   return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
               };
               return low(x) == low(y);
           });
}
} // namespace

// --- What was found on one computer ---

std::string RansomHost::summary(bool vi) const {
    if (verdict == RansomVerdict::Suspect && !finds.empty())
        return (vi ? finds.front().vi : finds.front().en) +
               (finds.size() > 1 ? (vi ? ", và " : ", and ") + std::to_string(finds.size() - 1) +
                                       (vi ? " dấu hiệu khác" : " more")
                                 : std::string());
    if (marked()) {
        std::string out;
        if (notes)
            out += (out.empty() ? "" : ", ") + std::to_string(notes) +
                   (vi ? " ghi chú tống tiền" : " ransom notes");
        if (encrypted)
            out += (out.empty() ? "" : ", ") + std::to_string(encrypted) +
                   (vi ? " file bị mã hóa" : " encrypted files");
        if (out.empty() && !finds.empty())
            out = vi ? finds.front().vi : finds.front().en;
        if (!family.empty())
            out = family + ": " + out;
        if (first)
            out += (vi ? ", sớm nhất " : ", earliest ") + when(first);
        if (!owner.empty())
            out += (vi ? ", tài khoản tạo ghi chú: " : ", note written by ") + owner;
        return out;
    }
    if (verdict == RansomVerdict::NotSeen) {
        const auto count = std::to_string(files);
        return vi ? "Không thấy dấu hiệu trong " + count + " tên file đọc được" +
                        (complete ? "" : " (chưa đọc hết)")
                  : "No sign in the " + count + " file names that could be read" +
                        (complete ? "" : " (not all were read)");
    }
    if (problem == "denied" || problem == "login")
        return vi ? (problem == "login" ? "Chưa kiểm tra được: sai tài khoản hoặc mật khẩu"
                                        : "Chưa kiểm tra được: tài khoản này không có quyền đọc")
                  : (problem == "login" ? "Not checked: wrong account or password"
                                        : "Not checked: this account may not read there");
    if (problem == "tool")
        return vi ? "Chưa kiểm tra được: máy chạy Eye Horus chưa cài smbclient"
                  : "Not checked: smbclient is not installed on this computer";
    if (problem == "silent")
        return vi ? "Chưa kiểm tra được: máy đang bật nhưng chặn mọi cổng đã thử"
                  : "Not checked: it is on, but blocks every port that was tried";
    if (problem == "empty")
        return vi ? "Chưa kiểm tra được: không có thư mục chia sẻ nào đọc được"
                  : "Not checked: no share could be read";
    return vi ? "Chưa kiểm tra được: cổng chia sẻ file (445) đóng"
              : "Not checked: file sharing (port 445) is closed";
}
class RansomTrace::Tally {
public:
    Tally(const RansomSigns& signs, RansomHost& host) : signs_(signs), host_(host) {}
    void add(const std::string& share, const ShareFile& file) {
        if (file.directory)
            return;
        ++host_.files;
        const auto where = share.empty() ? file.path : share + "\\" + file.path;
        if (const auto sign = signs_.file(file.path)) {
            hit(*sign, where, file.time);
            if (sign->kind == "note" && sign->sure && (oldest_ == 0 || file.time < oldest_)) {
                oldest_ = file.time;
                noteShare = share;
                notePath = file.path;
            }
            return;
        }
        const auto added = RansomSigns::addedExtension(file.path);
        if (added.empty() || (strange_.size() >= 1000 && !strange_.count(added)))
            return;
        auto& seen = strange_[added];
        if (++seen.first == 1)
            seen.second = {where, file.time};
    }
    void hit(const RansomSign& sign, const std::string& where, std::uint64_t time) {
        RansomFind find;
        find.kind = sign.kind == "ext" ? "encrypted" : sign.kind;
        find.where = upTo(where, 400);
        find.time = time;
        find.sure = sign.sure;
        const auto& name = sign.family;
        if (sign.kind == "note") {
            ++host_.notes;
            find.vi = "Ghi chú tống tiền: " + name;
            find.en = "Ransom note: " + name;
        } else if (sign.kind == "ext") {
            ++host_.encrypted;
            find.vi = "File bị mã hóa: " + name;
            find.en = "Encrypted file: " + name;
        } else {
            find.vi = "Dấu vết của mã độc: " + name;
            find.en = "Trace of malware: " + name;
        }
        if ((sign.kind == "note" || sign.kind == "ext") && time) {
            host_.first = host_.first ? std::min(host_.first, time) : time;
            host_.last = std::max(host_.last, time);
        }
        if (sign.sure && (host_.family.empty() || sign.kind == "note"))
            host_.family = name;
        keep(std::move(find));
    }
    void keep(RansomFind find) {
        (find.sure ? sure_ : unsure_) = true;
        // A few of each kind tell more than many of one.
        if (host_.finds.size() < kFinds && ++kinds_[find.kind] <= 12)
            host_.finds.push_back(std::move(find));
    }
    void finish() {
        for (const auto& item : strange_)
            if (item.second.first >= kMany) {
                RansomFind find;
                find.kind = "extension";
                find.where = item.second.second.first;
                find.time = item.second.second.second;
                find.sure = false;
                const auto count = std::to_string(item.second.first);
                find.vi = count + " tài liệu có thêm đuôi lạ " + item.first;
                find.en = count + " documents with the unknown extra extension " + item.first;
                keep(std::move(find));
            }
        host_.verdict = sure_                 ? RansomVerdict::Hit
                        : unsure_             ? RansomVerdict::Suspect
                        : !host_.read.empty() ? RansomVerdict::NotSeen
                                              : RansomVerdict::Unchecked;
        std::stable_sort(host_.finds.begin(), host_.finds.end(),
                         [](const auto& a, const auto& b) { return a.sure > b.sure; });
        host_.checked = clockNow();
    }
    std::string noteShare, notePath; // of the oldest note

private:
    const RansomSigns& signs_;
    RansomHost& host_;
    std::map<std::string, std::pair<unsigned, std::pair<std::string, std::uint64_t>>> strange_;
    std::map<std::string, unsigned> kinds_;
    std::uint64_t oldest_ = 0;
    bool sure_ = false, unsure_ = false;
};

// --- Searching ---

RansomTrace::RansomTrace(RansomSigns signs, ShareReader& reader)
    : signs_(std::move(signs)), reader_(reader) {}

std::vector<std::string> RansomTrace::targets(const std::string& text) {
    std::vector<std::string> out;
    std::set<std::string> known;
    const auto wrong = [](const std::string& item) {
        return std::invalid_argument("Target \"" + item.substr(0, 60) +
                                     "\": use private addresses such as 192.168.1.0/24, "
                                     "192.168.1.10-50 or 192.168.1.5, at most 1024 in all");
    };
    const auto add = [&](const std::string& address, const std::string& item) {
        if (!ToolAdvisor::localAddress(address) || known.size() >= kHosts)
            throw wrong(item);
        if (known.insert(address).second)
            out.push_back(address);
    };
    std::string item;
    for (std::size_t i = 0; i <= text.size(); ++i) {
        if (i < text.size() && text[i] != ',' && text[i] != ' ' && text[i] != '\n') {
            item += text[i];
            continue;
        }
        if (item.empty())
            continue;
        const auto dash = item.find('-');
        if (item.find('/') != std::string::npos) {
            const auto network = netops::Cidr::parse(item);
            if (!network || network->hostCount() > kHosts)
                throw wrong(item);
            for (const auto& address : network->hosts(kHosts))
                add(address, item);
        } else if (dash != std::string::npos) {
            const auto from = netops::Cidr::address(item.substr(0, dash));
            const auto last = item.substr(dash + 1);
            if (!from || last.empty() || last.size() > 3 ||
                last.find_first_not_of("0123456789") != std::string::npos)
                throw wrong(item);
            const auto end = static_cast<std::uint32_t>(std::stoul(last));
            if (end > 255 || end < (*from & 255U))
                throw wrong(item);
            for (auto at = *from; (at & 255U) <= end; ++at) {
                add(netops::Cidr::formatAddress(at), item);
                if ((at & 255U) == 255U)
                    break;
            }
        } else if (netops::Cidr::address(item)) {
            add(item, item);
        } else {
            throw wrong(item);
        }
        item.clear();
    }
    if (out.empty())
        throw wrong(text);
    return out;
}
std::set<std::uint16_t> RansomTrace::openPorts(const std::string& address) {
    TcpPortMonitor monitor(700);
    PortScanner scanner(monitor, 8, 700);
    std::set<std::uint16_t> out;
    for (const auto& result : scanner.scanPorts(address, {445, 139, 135, 3389, 5985, 1433, 22, 80}))
        if (result.getStatus() == ProbeStatus::Responding)
            out.insert(result.getPort());
    return out;
}
RansomHost RansomTrace::check(const std::string& address, const std::set<std::uint16_t>& ports,
                              const ShareLogin& login, unsigned seconds,
                              const std::atomic<bool>& stop) {
    using Clock = ShareReader::Clock;
    RansomHost host;
    host.address = address;
    host.ports = ports;
    Tally tally(signs_, host);
    const auto until = Clock::now() + std::chrono::seconds(seconds);
    std::vector<std::string> shares;
    if (!ports.count(445) && !ports.count(139))
        host.problem = ports.empty() ? "silent" : "closed";
    else
        shares = reader_.shares(address, login, host.problem);
    bool again = false;
    const auto list = [&](const std::string& share, const std::string& folder, bool deep,
                          const ShareReader::Take& also = {}) {
        if (stop || Clock::now() > until) {
            host.complete = false;
            return true;
        }
        return reader_.list(
            address, share, folder, deep, login, until,
            [&](const ShareFile& file) {
                const auto slash = file.path.rfind('\\');
                if (again &&
                    (slash == std::string::npos || file.path.substr(0, slash) == "Users\\Public"))
                    return; // counted in the first round
                tally.add(share, file);
                if (also)
                    also(file);
            },
            host.complete);
    };
    // First what shows at once on every share, then the rest while there is time.
    std::vector<std::pair<std::string, std::string>> rest;
    for (const auto& share : shares) {
        std::vector<std::string> folders;
        if (!list(share, "", false, [&](const ShareFile& file) {
                if (file.directory)
                    folders.push_back(file.path);
            })) {
            host.refused.push_back(share);
            continue;
        }
        host.read.push_back(share);
        const auto known = [&](const char* name) {
            return std::any_of(folders.begin(), folders.end(),
                               [&](const auto& folder) { return same(folder, name); });
        };
        if (known("Windows") && known("Users")) { // a system drive
            list(share, "Users\\Public", false);
            list(share, "Windows\\CryptoGuard", true);
        } else {
            rest.emplace_back(share, "");
            continue;
        }
        // One by one, without those where there is nothing to learn.
        for (const auto& folder : folders)
            if (!same(folder, "Windows") && !same(folder, "ProgramData") &&
                !same(folder, "$Recycle.Bin") && !same(folder, "System Volume Information"))
                rest.emplace_back(share, folder);
    }
    again = true;
    for (const auto& item : rest)
        list(item.first, item.second, true);
    if (host.read.empty() && host.problem.empty())
        host.problem = host.refused.empty() ? "empty" : "denied";
    tally.finish();
    if (!tally.notePath.empty() && !stop)
        host.owner = reader_.owner(address, tally.noteShare, tally.notePath, login);
    return host;
}
RansomHost RansomTrace::folder(const std::string& path, const std::atomic<bool>& stop) {
    RansomHost host;
    const auto root = fs::u8path(path);
    std::error_code ec;
    if (!fs::is_directory(root, ec))
        throw std::invalid_argument("This folder cannot be read: " + path);
    Tally tally(signs_, host);
    const auto fileNow = fs::file_time_type::clock::now();
    const auto systemNow = clockNow();
    bool denied = false;
    std::vector<fs::path> waiting{root};
    while (!waiting.empty() && !stop) {
        const auto here = waiting.back();
        waiting.pop_back();
        fs::directory_iterator it(here, ec), end;
        if (ec) {
            denied = true;
            continue;
        }
        while (it != end && !stop) {
            const auto entry = *it;
            std::error_code one;
            if (entry.is_symlink(one)) {
                // could lead in circles
            } else if (entry.is_directory(one)) {
                waiting.push_back(entry.path());
            } else {
                ShareFile file;
                file.path = entry.path().lexically_relative(root).u8string();
                std::replace(file.path.begin(), file.path.end(), '/', '\\');
                file.size = entry.file_size(one);
                const auto written = entry.last_write_time(one);
                if (!one) {
                    const auto age =
                        std::chrono::duration_cast<std::chrono::seconds>(fileNow - written).count();
                    file.time =
                        age < static_cast<long long>(systemNow)
                            ? static_cast<std::uint64_t>(static_cast<long long>(systemNow) - age)
                            : 0;
                }
                const auto before = host.encrypted;
                tally.add("", file);
                const auto name = entry.path().filename().u8string();
                const bool program = name.size() > 4 && same(name.substr(name.size() - 4), ".exe");
                if (host.encrypted > before || (program && file.size <= 20U * 1024 * 1024)) {
                    std::ifstream in(entry.path(), std::ios::binary);
                    if (program) {
                        Sha256 sum;
                        std::vector<char> block(65536);
                        while (in.read(block.data(), static_cast<std::streamsize>(block.size())) ||
                               in.gcount() > 0)
                            sum.update(block.data(), static_cast<std::size_t>(in.gcount()));
                        if (const auto sign = signs_.hash(sum.finish()))
                            tally.hit(*sign, file.path, file.time);
                    } else {
                        char mark[4] = {};
                        if (in.read(mark, 4) && std::string(mark, 4) == "LBG1")
                            host.family = "InternalTool2M (LockBit giả / fake)";
                    }
                }
            }
            it.increment(ec);
            if (ec) {
                denied = true;
                break;
            }
        }
    }
    host.complete = !stop && !denied;
    host.read.push_back(path);
    tally.finish();
    return host;
}

// --- What is kept ---

RansomStore::RansomStore(std::string dataDir) : dataDir_(std::move(dataDir)) {}

const char* RansomStore::verdictName(RansomVerdict verdict) {
    return kVerdicts[static_cast<std::size_t>(verdict)];
}
void RansomStore::write(Json& json, const RansomHost& host) {
    json.open('{').field("address", host.address).field("name", host.name);
    json.field("verdict", verdictName(host.verdict)).field("family", host.family);
    json.field("files", host.files).field("notes", host.notes).field("encrypted", host.encrypted);
    json.field("first", host.first).field("last", host.last).field("owner", host.owner);
    json.field("problem", host.problem).field("complete", host.complete);
    json.field("checked", host.checked);
    json.field("vi", host.summary(true)).field("en", host.summary(false));
    json.key("ports").open('[');
    for (const auto port : host.ports)
        json.value(port);
    json.close(']').key("read").open('[');
    for (const auto& share : host.read)
        json.value(share);
    json.close(']').key("refused").open('[');
    for (const auto& share : host.refused)
        json.value(share);
    json.close(']').key("finds").open('[');
    for (const auto& find : host.finds)
        json.open('{')
            .field("kind", find.kind)
            .field("where", find.where)
            .field("vi", find.vi)
            .field("en", find.en)
            .field("time", find.time)
            .field("sure", find.sure)
            .close('}');
    json.close(']').close('}');
}
std::vector<RansomHost> RansomStore::hosts() const {
    std::vector<RansomHost> out;
    std::ifstream in(fs::u8path(dataDir_) / kFile, std::ios::binary);
    if (!in)
        return out;
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    const auto root = netops::JsonValue::parse(text, kFile);
    const auto* all = root.field("hosts");
    for (const auto& item : all ? all->items : std::vector<netops::JsonValue>()) {
        RansomHost host;
        host.address = item.string("address");
        if (!netops::Cidr::address(host.address))
            continue;
        host.name = item.string("name");
        host.family = item.string("family");
        host.owner = item.string("owner");
        host.problem = item.string("problem");
        const auto verdict = item.string("verdict");
        for (std::size_t i = 0; i < 4; ++i)
            if (verdict == kVerdicts[i])
                host.verdict = static_cast<RansomVerdict>(i);
        host.files = whole(item, "files");
        host.notes = whole(item, "notes");
        host.encrypted = whole(item, "encrypted");
        host.first = whole(item, "first");
        host.last = whole(item, "last");
        host.checked = whole(item, "checked");
        const auto* complete = item.field("complete");
        host.complete = !complete || complete->text != "false";
        if (const auto* ports = item.field("ports"))
            for (const auto& port : ports->items)
                if (!port.text.empty() && port.text.size() < 6 &&
                    port.text.find_first_not_of("0123456789") == std::string::npos)
                    host.ports.insert(static_cast<std::uint16_t>(std::stoul(port.text)));
        if (const auto* read = item.field("read"))
            for (const auto& share : read->items)
                host.read.push_back(share.text);
        if (const auto* refused = item.field("refused"))
            for (const auto& share : refused->items)
                host.refused.push_back(share.text);
        if (const auto* finds = item.field("finds"))
            for (const auto& one : finds->items) {
                RansomFind find;
                find.kind = one.string("kind");
                find.where = one.string("where");
                find.vi = one.string("vi");
                find.en = one.string("en");
                find.time = whole(one, "time");
                const auto* sure = one.field("sure");
                find.sure = !sure || sure->text != "false";
                host.finds.push_back(std::move(find));
            }
        out.push_back(std::move(host));
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        if (a.verdict != b.verdict)
            return a.verdict > b.verdict;
        if (a.marked() && a.first != b.first)
            return b.first == 0 || (a.first != 0 && a.first < b.first);
        return *netops::Cidr::address(a.address) < *netops::Cidr::address(b.address);
    });
    return out;
}
void RansomStore::save(const std::vector<RansomHost>& hosts) const {
    Json json;
    json.open('{').key("hosts").open('[');
    for (const auto& host : hosts)
        write(json, host);
    json.close(']').close('}');
    std::error_code ec;
    fs::create_directories(fs::u8path(dataDir_), ec);
    if (!PrivateFile::write(fs::u8path(dataDir_) / kFile, json.text()))
        throw std::runtime_error("Cannot write ransomware.json");
}
void RansomStore::keep(const RansomHost& host) const {
    const std::lock_guard<std::mutex> lock(storeMutex());
    auto all = hosts();
    const auto old = std::find_if(all.begin(), all.end(),
                                  [&](const auto& item) { return item.address == host.address; });
    if (old == all.end()) {
        all.push_back(host);
    } else if (old->marked() && host.verdict == RansomVerdict::Unchecked) {
        old->problem = host.problem; // isolated by now, which does not make it clean
    } else {
        // What the user said stays until the user takes it back.
        auto fresh = host;
        for (const auto& find : old->finds)
            if (find.kind == "user") {
                fresh.finds.insert(fresh.finds.begin(), find);
                fresh.verdict = RansomVerdict::Hit;
            }
        *old = std::move(fresh);
    }
    save(all);
}
void RansomStore::mark(const std::string& address, const std::string& note,
                       std::uint64_t now) const {
    if (!ToolAdvisor::localAddress(address))
        throw std::invalid_argument("Mark a private IPv4 address");
    RansomFind find;
    find.kind = "user";
    find.time = now;
    find.vi = "Bạn đánh dấu máy này bị nhiễm" + (note.empty() ? "" : ": " + upTo(note, 300));
    find.en = "You marked it as infected" + (note.empty() ? "" : ": " + upTo(note, 300));
    const std::lock_guard<std::mutex> lock(storeMutex());
    auto all = hosts();
    auto old = std::find_if(all.begin(), all.end(),
                            [&](const auto& item) { return item.address == address; });
    if (old == all.end()) {
        all.emplace_back();
        old = all.end() - 1;
        old->address = address;
    }
    old->verdict = RansomVerdict::Hit;
    old->finds.erase(std::remove_if(old->finds.begin(), old->finds.end(),
                                    [](const auto& item) { return item.kind == "user"; }),
                     old->finds.end());
    old->finds.insert(old->finds.begin(), find);
    old->checked = now;
    save(all);
}
bool RansomStore::clear(const std::string& address) const {
    const std::lock_guard<std::mutex> lock(storeMutex());
    auto all = hosts();
    const auto before = all.size();
    all.erase(std::remove_if(all.begin(), all.end(),
                             [&](const auto& item) { return item.address == address; }),
              all.end());
    if (all.size() == before)
        return false;
    save(all);
    return true;
}
std::vector<HubProblem> RansomStore::problems() const {
    std::vector<HubProblem> out;
    for (const auto& host : hosts()) {
        if (!host.marked())
            continue;
        HubProblem problem;
        problem.source = "ransomware";
        problem.address = host.address;
        const bool hit = host.verdict == RansomVerdict::Hit;
        problem.textVi =
            (hit ? "Dấu vết ransomware. " : "Nghi có ransomware. ") + host.summary(true);
        problem.text =
            (hit ? "Ransomware traces. " : "Possible ransomware. ") + host.summary(false);
        problem.severity = hit ? Severity::Critical : Severity::Medium;
        problem.breach = hit;
        problem.since = host.first ? host.first : host.checked;
        if (hit)
            problem.techniques = {"T1486"};
        out.push_back(std::move(problem));
    }
    return out;
}
std::string RansomStore::csv(const std::vector<RansomHost>& hosts) {
    const auto cell = [](std::string text) {
        // A spreadsheet must not run a file name as a formula.
        if (!text.empty() && std::string("=+-@\t\r").find(text[0]) != std::string::npos)
            text.insert(0, "'");
        std::string out = "\"";
        for (const char c : text)
            out += c == '"' ? std::string("\"\"") : std::string(1, c);
        return out + "\"";
    };
    std::string out = "address,verdict,family,notes,encrypted,first_utc,owner,summary,example\n";
    for (const auto& host : hosts)
        out += host.address + "," + verdictName(host.verdict) + "," + cell(host.family) + "," +
               std::to_string(host.notes) + "," + std::to_string(host.encrypted) + "," +
               std::to_string(host.first) + "," + cell(host.owner) + "," +
               cell(host.summary(false)) + "," +
               cell(host.finds.empty() ? "" : host.finds.front().where) + "\n";
    return out;
}

// --- Through the whole network ---

RansomHunt::~RansomHunt() {
    stop();
    wait();
}
void RansomHunt::stop() {
    stop_ = true;
}
void RansomHunt::wait() {
    const std::lock_guard<std::mutex> one(startMutex_);
    if (thread_.joinable())
        thread_.join();
}
RansomHunt::Progress RansomHunt::progress() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return progress_;
}
void RansomHunt::start(Order order, Seen seen) {
    const auto addresses = RansomTrace::targets(order.targets);
    for (const auto* text : {&order.login.user, &order.login.password})
        if (text->size() > 200 ||
            std::any_of(text->begin(), text->end(), [](unsigned char c) { return c < 32; }))
            throw std::invalid_argument("The account or password has characters that do not fit");
    order.seconds = std::max(10U, std::min(order.seconds, 3600U));
    const RansomSigns readable(dataDir_); // a broken list shows now, not as "nothing found"
    const std::lock_guard<std::mutex> one(startMutex_);
    if (progress().running)
        throw std::runtime_error("A ransomware trace is already running");
    if (thread_.joinable())
        thread_.join();
    // Defence of the own network: on record, but not held up by the scan scope.
    AuditLog(dataDir_).write("ransom", order.targets, "started",
                             order.login.user.empty() ? "" : "account " + order.login.user);
    stop_ = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        progress_ = Progress();
        progress_.running = true;
        progress_.total = addresses.size();
        progress_.targets = order.targets;
    }
    thread_ = std::thread([this, order = std::move(order), addresses, seen = std::move(seen)] {
        work(order, addresses, seen);
    });
}
void RansomHunt::work(const Order& order, const std::vector<std::string>& addresses,
                      const Seen& seen) {
    std::atomic<std::size_t> next{0};
    std::mutex report;
    std::set<std::string> silent;
    const RansomStore store(dataDir_);
    const auto failed = [&](const std::string& text) {
        const std::lock_guard<std::mutex> lock(mutex_);
        progress_.error = text;
    };
    // Computers that the security log saw attacking others.
    std::map<std::string, HubProblem> attackers;
    try {
        for (const auto& problem : SiemCenter(dataDir_).problems(clockNow()))
            if (problem.outgoing)
                attackers.emplace(problem.address, problem);
    } catch (const std::exception&) {
        attackers.clear(); // the search of the files goes on without it
    }
    const auto take = [&](RansomHost host) {
        const auto attack = attackers.find(host.address);
        if (attack != attackers.end()) {
            RansomFind find;
            find.kind = "log";
            find.vi = attack->second.textVi;
            find.en = attack->second.text;
            find.time = attack->second.since;
            find.sure = false;
            host.finds.push_back(std::move(find));
            host.verdict = std::max(host.verdict, RansomVerdict::Suspect);
        }
        const std::lock_guard<std::mutex> lock(report);
        store.keep(host);
        {
            const std::lock_guard<std::mutex> inner(mutex_);
            progress_.hit += host.verdict == RansomVerdict::Hit ? 1 : 0;
            progress_.suspect += host.verdict == RansomVerdict::Suspect ? 1 : 0;
            progress_.unchecked += host.verdict == RansomVerdict::Unchecked ? 1 : 0;
        }
        if (seen)
            seen(host);
    };
    const auto loop = [&] {
        try {
            const auto reader = ShareReader::system();
            RansomTrace trace(RansomSigns(dataDir_), *reader);
            for (std::size_t i; !stop_ && (i = next++) < addresses.size();) {
                const auto ports = RansomTrace::openPorts(addresses[i]);
                if (ports.empty()) {
                    const std::lock_guard<std::mutex> lock(report);
                    silent.insert(addresses[i]);
                } else if (!ShareReader::available()) {
                    RansomHost host;
                    host.address = addresses[i];
                    host.ports = ports;
                    host.problem = ports.count(445) || ports.count(139) ? "tool" : "closed";
                    host.checked = clockNow();
                    take(std::move(host));
                } else {
                    take(trace.check(addresses[i], ports, order.login, order.seconds, stop_));
                }
                const std::lock_guard<std::mutex> lock(mutex_);
                ++progress_.done;
            }
        } catch (const std::exception& e) {
            stop_ = true;
            failed(e.what());
        }
    };
    std::vector<std::thread> workers;
    for (std::size_t i = 0; i < std::min(kTogether, addresses.size()); ++i)
        workers.emplace_back(loop);
    for (auto& worker : workers)
        worker.join();
    // The system knows the hardware address of a computer that is on but answered no port.
    try {
        for (const auto& item : netops::NeighborInventory::collect())
            if (!stop_ && silent.count(item.ip()) && item.mac().rfind("ff:ff", 0) != 0 &&
                item.mac() != "00:00:00:00:00:00") {
                RansomHost host;
                host.address = item.ip();
                host.problem = "silent";
                host.checked = clockNow();
                take(std::move(host));
            }
    } catch (const std::exception& e) {
        failed(e.what());
    }
    std::string detail;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        progress_.stopped = stop_;
        detail = std::to_string(progress_.hit) + " hit, " + std::to_string(progress_.suspect) +
                 " suspect, " + std::to_string(progress_.unchecked) + " not checked";
    }
    try {
        AuditLog(dataDir_).write("ransom", order.targets,
                                 progress().error.empty() ? "done" : "failed", detail);
    } catch (const std::exception& e) {
        failed(e.what());
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    progress_.running = false;
}

const std::vector<RansomAdvice>& RansomAdvice::steps() {
    static const std::vector<RansomAdvice> all{
        {"Rút dây mạng hoặc tắt cổng switch của từng máy bị đánh dấu. Đừng tắt nguồn hay khởi "
         "động lại: khóa giải mã có thể còn trong RAM",
         "Unplug the network of every marked computer, or shut its switch port. Do not power off "
         "or restart: the key may still be in memory"},
        {"Ngắt các bản sao lưu khỏi mạng ngay, và chưa phục hồi gì vào mạng đang nhiễm",
         "Take the backups off the network now, and restore nothing into an infected network"},
        {"Giữ nguyên ghi chú tống tiền, file .txt trong C:\\Users\\Public, nhật ký Windows và nhật "
         "ký của phần mềm diệt virus. Chụp RAM và ổ đĩa trước khi dọn",
         "Keep the ransom notes, the .txt files in C:\\Users\\Public, the Windows logs and the "
         "antivirus logs. Take images of memory and disk before any cleaning"},
        {"Xem máy có ghi chú sớm nhất và tài khoản đã tạo ghi chú: đó là nơi nên tìm đường vào "
         "trước. Giờ trên các máy có thể lệch nhau",
         "Look at the computer with the earliest note and the account that wrote it: start the "
         "search for the way in there. The clocks of the computers may differ"},
        {"Từ một máy sạch, khóa tài khoản đó, đổi mật khẩu quản trị và tài khoản dịch vụ (SQL, "
         "IIS, sao lưu). Nếu có Active Directory, đổi cả mật khẩu krbtgt hai lần",
         "From a clean computer, disable that account and change the passwords of administrators "
         "and services (SQL, IIS, backup). With Active Directory, change krbtgt twice as well"},
        {"Chặn cổng 445, 3389 và 1433 từ Internet, và giữa các máy trạm với nhau",
         "Block ports 445, 3389 and 1433 from the internet, and between workstations"},
        {"Không trả tiền chuộc: không có gì bảo đảm lấy lại được dữ liệu. Giữ file đã mã hóa, vì "
         "có "
         "thể sau này có công cụ giải mã; xem nomoreransom.org",
         "Do not pay: nothing guarantees the data comes back. Keep the encrypted files, since a "
         "decryptor may appear later; see nomoreransom.org"},
        {"Cài lại máy bị nhiễm từ bộ cài sạch, phục hồi từ bản sao lưu có trước lúc bị nhiễm, rồi "
         "truy vết lại trước khi nối mạng",
         "Reinstall infected computers from clean media, restore a backup from before the "
         "infection, and trace again before they go back on the network"},
        {"Báo cho lãnh đạo và công an (địa phương, hoặc Cục An ninh mạng A05 của Bộ Công an)",
         "Tell the management and the authorities, such as the national CERT or the police"},
    };
    return all;
}
} // namespace eyehorus
