#include "eye_horus/AuditLog.h"
#include "JsonReader.h"
#include "eye_horus/Json.h"
#include "eye_horus/Operator.h"
#include "eye_horus/PrivateFile.h"
#include "eye_horus/Sha256.h"

#include <charconv>
#include <ctime>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
const std::string kHash = ",\"hash\":\"";

std::string& viaOfThisRun() {
    static std::string via = "cli";
    return via;
}
// One writer at a time, among the threads and the programs that share the data folder.
class FolderLock {
public:
    explicit FolderLock(const std::filesystem::path& path) : threads_(mutex()) {
        PrivateFile::ensure(path);
#ifdef _WIN32
        file_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
        OVERLAPPED whole{};
        if (file_ != INVALID_HANDLE_VALUE)
            held_ = LockFileEx(file_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &whole) != 0;
#else
        file_ = open(path.c_str(), O_RDWR | O_CLOEXEC);
        held_ = file_ >= 0 && flock(file_, LOCK_EX) == 0;
#endif
    }
    ~FolderLock() {
#ifdef _WIN32
        if (file_ != INVALID_HANDLE_VALUE)
            CloseHandle(file_);
#else
        if (file_ >= 0)
            close(file_);
#endif
    }
    FolderLock(const FolderLock&) = delete;
    FolderLock& operator=(const FolderLock&) = delete;
    bool held() const {
        return held_;
    }

private:
    static std::mutex& mutex() {
        static std::mutex one;
        return one;
    }
    std::lock_guard<std::mutex> threads_;
#ifdef _WIN32
    HANDLE file_ = INVALID_HANDLE_VALUE;
#else
    int file_ = -1;
#endif
    bool held_ = false;
};
// The place of a line in the chain.
class Link {
public:
    std::uint64_t serial = 0;
    std::string hash, previous;
    AuditEntry entry;
};
std::string textOf(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return in ? std::string{std::istreambuf_iterator<char>(in), {}} : std::string();
}
std::uint64_t whole(const std::string& text) {
    std::uint64_t value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}
// A line whose own hash is right, or nothing.
std::optional<Link> parse(const std::string& line) {
    const auto at = line.rfind(kHash);
    if (at == std::string::npos || line.size() != at + kHash.size() + 64 + 2)
        return std::nullopt;
    Link out;
    out.hash = line.substr(at + kHash.size(), 64);
    if (Sha256::hex(line.substr(0, at)) != out.hash)
        return std::nullopt;
    try {
        const auto root = netops::JsonValue::parse(line, "audit.jsonl");
        const auto* serial = root.field("seq");
        out.serial = serial ? whole(serial->text) : 0;
        out.previous = root.string("prev");
        out.entry = {out.serial,
                     root.string("time"),
                     root.string("user"),
                     root.string("host"),
                     root.string("via"),
                     root.string("action"),
                     root.string("target"),
                     root.string("result"),
                     root.string("detail")};
    } catch (const std::exception&) {
        return std::nullopt;
    }
    return out;
}
std::vector<std::string> linesOf(const std::string& text) {
    std::vector<std::string> out;
    for (std::size_t from = 0; from < text.size();) {
        const auto end = std::min(text.find('\n', from), text.size());
        out.push_back(text.substr(from, end - from));
        from = end + 1;
    }
    return out;
}
// The newest entry as audit.head remembers it.
Link headOf(const std::filesystem::path& path) {
    Link out;
    std::ifstream in(path);
    if (!(in >> out.serial >> out.hash) || out.hash.size() != 64)
        return {};
    return out;
}
// The end of the file is enough to go on from it.
std::string lastLine(const std::filesystem::path& path, bool& ended) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    ended = true;
    const auto size = in ? static_cast<std::streamoff>(in.tellg()) : std::streamoff{0};
    if (size <= 0)
        return {};
    const auto from = std::max<std::streamoff>(0, size - 65536);
    in.seekg(from);
    std::string tail{std::istreambuf_iterator<char>(in), {}};
    ended = tail.back() == '\n';
    if (ended)
        tail.pop_back();
    const auto start = tail.rfind('\n');
    return start == std::string::npos ? tail : tail.substr(start + 1);
}
std::string now() {
    const auto time = std::time(nullptr);
    std::tm parts{};
#ifdef _WIN32
    gmtime_s(&parts, &time);
#else
    gmtime_r(&time, &parts);
#endif
    char text[32];
    std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}
// At most so many bytes, not ending inside a character.
std::string cut(const std::string& text, std::size_t most) {
    if (text.size() <= most)
        return text;
    while (most > 0 && (static_cast<unsigned char>(text[most]) & 0xc0U) == 0x80U)
        --most;
    return text.substr(0, most) + "...";
}
std::string cell(std::string text) {
    // A spreadsheet must not take text for a formula.
    if (!text.empty() && std::string("=+-@\t\r").find(text[0]) != std::string::npos)
        text.insert(0, 1, '\'');
    std::string out = "\"";
    for (const char c : text)
        out += c == '"' ? std::string("\"\"") : std::string(1, c);
    return out + '"';
}
} // namespace

AuditLog::AuditLog(const std::string& dataDir)
    : path_(std::filesystem::path(dataDir) / "audit.jsonl"),
      head_(std::filesystem::path(dataDir) / "audit.head"),
      lock_(std::filesystem::path(dataDir) / "audit.lock") {}

void AuditLog::setVia(const std::string& via) {
    viaOfThisRun() = via;
}
void AuditLog::write(const std::string& action, const std::string& target,
                     const std::string& result, const std::string& detail) const {
    const auto failed = [] {
        return std::runtime_error("Cannot write audit.jsonl in the data folder; nothing was done");
    };
    std::error_code ignored;
    if (path_.has_parent_path())
        std::filesystem::create_directories(path_.parent_path(), ignored);
    const FolderLock lock(lock_);
    if (!lock.held() || !PrivateFile::ensure(path_))
        throw failed();
    bool ended = true;
    const auto last = lastLine(path_, ended);
    auto before = headOf(head_);
    // The file is ahead when the program stopped between the two writes. When it is behind,
    // lines are missing: going on from the head keeps that visible.
    if (const auto link = parse(last); link && link->serial > before.serial)
        before = *link;
    Json json;
    json.open('{').field("seq", before.serial + 1).field("time", now());
    json.field("user", cut(Operator::name(), 128)).field("host", cut(Operator::host(), 128));
    json.field("via", viaOfThisRun()).field("action", action).field("target", cut(target, 300));
    json.field("result", result).field("detail", cut(detail, 1000)).field("prev", before.hash);
    const auto hash = Sha256::hex(json.text());
    std::ofstream out(path_, std::ios::binary | std::ios::app);
    out << (ended ? "" : "\n") << json.text() << kHash << hash << "\"}\n";
    out.flush();
    if (!out || !PrivateFile::write(head_, std::to_string(before.serial + 1) + ' ' + hash + '\n'))
        throw failed();
}
std::string AuditLog::raw() const {
    const FolderLock lock(lock_);
    return textOf(path_);
}
std::vector<AuditEntry> AuditLog::entries() const {
    std::vector<AuditEntry> out;
    for (const auto& line : linesOf(raw()))
        if (const auto link = parse(line))
            out.push_back(link->entry);
    return out;
}
AuditCheck AuditLog::check() const {
    std::string text;
    Link head;
    {
        const FolderLock lock(lock_);
        text = textOf(path_);
        head = headOf(head_);
    }
    AuditCheck out;
    const auto problem = [&](const std::string& vi, const std::string& en) {
        if (out.intact) {
            out.problemVi = vi;
            out.problemEn = en;
        }
        out.intact = false;
    };
    Link before;
    std::string atHead;
    std::size_t number = 0;
    for (const auto& line : linesOf(text)) {
        const auto where = std::to_string(++number);
        const auto link = parse(line);
        if (!link) {
            problem("Dòng " + where + " đã bị sửa hoặc hỏng", "Line " + where + " was changed");
            continue;
        }
        if (link->serial != before.serial + 1 || link->previous != before.hash)
            problem("Trước dòng " + where + " có dòng bị xóa, thêm hoặc đổi chỗ",
                    "Lines before line " + where + " were removed, added or moved");
        before = *link;
        ++out.count;
        if (link->serial == head.serial)
            atHead = link->hash;
    }
    if (head.serial > before.serial)
        problem("Các dòng cuối đã bị xóa: nhật ký từng có " + std::to_string(head.serial) + " dòng",
                "The newest lines were removed: there were " + std::to_string(head.serial));
    else if (head.hash != atHead || (head.serial == 0 && out.count != 0))
        problem("audit.head không khớp với nhật ký", "audit.head does not match the log");
    out.seal = before.hash;
    return out;
}
std::string AuditLog::csv() const {
    std::string out = "seq,time_utc,user,host,via,action,target,result,detail\r\n";
    for (const auto& e : entries()) {
        out += std::to_string(e.serial);
        for (const auto* text :
             {&e.time, &e.user, &e.host, &e.via, &e.action, &e.target, &e.result, &e.detail})
            out += ',' + cell(*text);
        out += "\r\n";
    }
    return out;
}
std::string AuditLog::actionName(const std::string& action, bool vi) {
    static constexpr const char* names[][3] = {
        {"scan", "Quét lỗ hổng", "Weakness scan"},
        {"discover", "Quét tìm máy", "Network scan"},
        {"ports", "Kiểm tra cổng", "Port check"},
        {"map", "Vẽ sơ đồ bằng SNMP", "Map by SNMP"},
        {"plan", "Lập kế hoạch pentest", "Pentest plan"},
        {"ask", "Hỏi AI", "Question to the AI"},
        {"trace", "Lập các bước điều tra", "Investigation steps"},
        {"incident", "Dựng hồ sơ sự cố", "Incident dossier"},
        {"case-file", "Tải hồ sơ vụ", "Case file"},
        {"ransom", "Truy vết ransomware", "Ransomware trace"},
        {"ransom-mark", "Đánh dấu máy nhiễm", "Marked as infected"},
        {"ransom-remote", "Can thiệp máy nhiễm từ xa", "Remote action on an infected computer"},
        {"ransom-step", "Bước ứng cứu ransomware", "Ransomware response step"},
        {"ransom-clear", "Bỏ đánh dấu nhiễm", "Infection mark removed"},
        {"evidence", "Gói bằng chứng", "Evidence package"},
        {"scope-add", "Thêm phạm vi", "Scope added"},
        {"scope-remove", "Xóa phạm vi", "Scope removed"},
        {"report", "Xuất báo cáo", "Report exported"},
        {"audit-export", "Xuất nhật ký", "Log exported"},
    };
    for (const auto& name : names)
        if (action == name[0])
            return name[vi ? 1 : 2];
    return action;
}
std::string AuditLog::resultName(const std::string& result, bool vi) {
    static constexpr const char* names[][3] = {{"started", "bắt đầu", "started"},
                                               {"done", "xong", "done"},
                                               {"failed", "lỗi", "failed"},
                                               {"blocked", "bị chặn", "blocked"}};
    for (const auto& name : names)
        if (result == name[0])
            return name[vi ? 1 : 2];
    return result;
}
} // namespace eyehorus
